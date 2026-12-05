# Architecture

This document captures the design rationale, concurrency model, measurement invariants, and security boundaries of `link_ping_prometheus`. Inline code comments focus on local *why*; cross-cutting design decisions live here.

## Package Layout

```text
main.go                  CLI entrypoint: GOMEMLIMIT, log sink setup, foreground/service dispatch
internal/config/         Flag registration, validation, source/allowlist/auth resolution
internal/filetrust/      Symlink/FIFO/owner/DACL-verified file opens and bounded reads
internal/httpserver/     Metrics/status/healthz/readyz listener, Basic auth, TLS hot reload
internal/logging/        Hardened in-process log rotator, write-failure watcher, Windows DACL recheck
internal/prober/         UDP echo client, adaptive RTO, MTU sweep, hot-reload supervisor, UDP echo server
internal/service/        Windows SCM / Linux systemd / macOS launchd lifecycle & heap scavenger
```

## Concurrency & Goroutine Model

### Client Mode (`internal/prober/supervisor.go`, `client.go`, `client_reader.go`, `mtu.go`)

- **Supervisor goroutine (`RunClient`)**: Single-threaded owner of the `live` and `stragglers` maps. Reacts to `ctx.Done()`, `SIGHUP` (`ReloadSignal`), `ReloadInterval` polling, periodic straggler re-logging, and `freed` notifications from exiting stragglers. Because only the supervisor mutates `live`/`stragglers`, neither map needs a mutex.
- **Per-target probe loop (`probeTarget` + `echoLoop`)**: One goroutine per target drives a monotonic tick schedule (`next = next.Add(interval)`). If loop work exceeds `interval`, missed ticks are skipped rather than firing a catch-up burst.
- **Per-target reader goroutine (`runReader`)**: Owns all UDP reads on the connected socket, stamps receive time *before* validation/HMAC (preventing SHA-256 latency from biasing LAN RTT), validates size/magic/HMAC/payload, and pushes to `respCh` with priority over cancellation so already-received echoes are not miscounted as loss.
- **Per-target cancel watcher**: Closes the UDP socket immediately on `ctx.Done()` to unblock any stalled `Write` or `Read`.
- **Optional MTU sweep goroutine (`runMTUSweep`)**: Runs per target on its own DF-marked UDP socket so fragmentation behavior and counters stay completely isolated from the main probe loop. Tracked by `probeTarget` so reloads and shutdowns join it cleanly; uses sliced `500ms` read arms (`mtuReadArm`) so long adaptive RTOs still cancel promptly.

### Server Mode (`internal/prober/server.go`, `server_guard.go`)

- **Echo loop (`udpServer.serve`)**: Single goroutine reading from `net.PacketConn` and echoing in place. Both `rateLimiter` and `echoDupGuard` are owned exclusively by this goroutine and require no locking.
- **Dynamic client TTL sweeper (`dynClientCache.startSweeper`)**: Background 1-second ticker that evicts idle CIDR-matched client entries and deletes their Prometheus series (`ServerProbesReceived`, `ServerClockSkew`) after `DynClientTTL` (10m). Runs independently of traffic so decommissioned peers do not export frozen gauges forever. Exact-IP allowlist entries are pre-resolved once and never evicted.

### HTTP Management Server (`internal/httpserver/`)

- `/metrics` and `/status` are independently capped at `maxConcurrentScrapes = 2` (excess requests get HTTP 503) and gated by optional Basic auth.
- `/healthz` and `/readyz` stay unauthenticated and uncapped so orchestrators can always reach them. `/readyz` returns 200 in `server` mode, and in `client`/`both` mode returns 200 iff `StatusRegistry.AnyReady()` sees at least one non-straggler target with an active socket (`socket_age_seconds > 0`).
- Accepted TCP connections are capped (`maxConcurrentConnections = 256`), request headers are capped at 16 KiB, read/header timeouts are 10s, and write timeout is 30s (allowing large fleet scrapes to finish).
- `http.Server.ErrorLog` is routed through a rate-limited writer into `slog` so TLS handshake failures and recovered panics are visible under Windows SCM (where stderr is discarded) without flooding logs.

## Measurement & Metrics Invariants

### Why UDP
UDP never retransmits. A probe without an echo within its RTO is genuine wire loss, whereas TCP probing hides packet loss as inflated RTT.

### Monotonic RTT & Windows QPC
Send and receive instants are stored as `time.Time` (`sentAt`, `recvAt`) and subtracted with `Sub` so wall-clock jumps (NTP steps, VM snapshot restores) cannot produce negative RTTs or freeze pending entries. On Windows, `time.Now()` is quantized to the scheduler interrupt tick (~15.6ms), so `QueryPerformanceCounter` (`rtt_windows.go`) is preferred when both endpoints have valid QPC readings. Out-of-order timestamps publish `0` rather than negative values or fabricated loss; `probeExpired` defensively expires any `sentAt` in the future.

### Adaptive RTO (RFC 6298) & Effective Deadline
- First sample initializes `SRTT = R`, `RTTVAR = R/2`; subsequent samples use `alpha = 1/8`, `beta = 1/4`, `RTO = SRTT + max(1ms, 4*RTTVAR)`.
- Effective RTO is `max(DefaultMinRTO, 2*SRTT, min(rto, maxRTO))`, where `maxRTO = max(DefaultMaxRTO=3s, configured -timeout)`. The `2*SRTT` floor is intentionally uncapped by `DefaultMaxRTO` so links with RTT > 1.5s are not falsely timed out.
- Backoff doubles the effective RTO starting on the 2nd consecutive timeout, clamped by `maxRTO`.
- Timeout sweeps run at each probe tick *after* `drainResponses()`, so the effective deadline is the first tick after RTO expires (an echo up to one `-interval` late counts as latency rather than fabricated loss).

### Jitter (RFC 3550)
Smoothed `|ΔRTT|` (`J += (|D| - J)/16`) updated only on consecutive sequence numbers (`resp.seq == prevSeq + 1`). Sequence numbers are consumed only after a successful UDP write so local send failures never create artificial sequence gaps. Any gap resets jitter to `0` so post-outage recovery does not spike the gauge.

### Pending-Window Cap & Metrics Balance
`timeout / interval` is validated at startup and reload to stay `<= maxPendingWindow` (1000). Because adaptive `2*SRTT` can grow above the configured timeout at runtime, `sendProbe` enforces the cap dynamically and counts skipped sends in `link_probes_throttled_total` (a probe-rate reduction, not loss).

Every path out of `pending` accounts for each probe in exactly one terminal counter, maintaining:

```text
link_probes_sent_total = link_rtt_seconds_count
                       + link_probes_timed_out_total
                       + link_probes_corrupted_total
                       + link_probes_inflight
```

Exit paths (`drainResponses`, `sweepTimeouts`, periodic DNS reconnect flush, reader death, panic recovery, non-shutdown reload cleanup) always drain `respCh` before flushing remaining `pending` entries as timed out. MTU sweep counters (`link_mtu_probes_sent_total`, `link_mtu_probes_lost_total`), `link_probes_send_errors_total`, and `link_probes_throttled_total` remain outside this balance by design.

## Hot Reload & Straggler Lifecycle

Reloads (`SIGHUP` or `-targets-reload-interval`) re-read and re-validate the targets file through `LoadTargets`, apply `FilterSelfTargets` in mesh mode, and check `validatePendingWindow`. Invalid files keep the previous target set running.

When applying a new target list:
1. Removed or changed targets are cancelled up front and joined under **one shared `stragglerStopTimeout` (5s) budget** (`joinStopped`), so replacing N targets pays one timeout at most.
2. **Removed targets** have all Prometheus series deleted (`deleteTargetSeries`) and their `/status` entry removed so Prometheus staleness kicks in rather than exporting frozen `link_up=1`.
3. **Address changes** withdraw the old address's series/status and start fresh; **interval/timeout changes** keep existing series continuous.
4. Any loop that misses `stragglerStopTimeout` is recorded in `stragglers`, flagged `straggler: true` on `/status` (excluded from `/readyz`), and NOT replaced until it actually exits (`freed` channel) — preventing two concurrent loops from double-counting one target.

## Security & Provenance Model

### Echo Server Packet Pipeline (`internal/prober/server.go`)
Order is deliberate and load-bearing:
1. **Address parse + fail-closed allowlist**: Cheap non-allocating `netip.Addr` check ahead of all crypto and state. Empty allowlist refuses startup.
2. **Global rate charge (`MaxPktsGlobal = 10000/s`)**: Pre-validation, bounding total CPU (including HMAC-SHA256).
3. **Size (`header <= n <= header+1400`) & magic (`LNKPING\x00`)**: Drops junk cheaply.
4. **HMAC-SHA256 verification** (when `-echo-secret` is set): Dual-accepts full-frame (tried first for payload frames) and header-only (v0.7 interop), plus optional `-echo-secret-old` during rotation. Zero-length old secrets are rejected so an empty key can never be installed.
5. **Replay window (`±30s`)**: Enforces clock freshness against the server clock.
6. **Echo-loop / duplicate guard (`echoDupGuard`)**: 65,536-entry FIFO ring keyed by `(source IP, seq, ts)` — deliberately excluding source port so rotating-port replays of a captured frame cannot drain the victim's per-IP budget.
7. **Per-IP rate charge (`MaxPktsPerIP = 2000/s`)**: Post-auth and post-dup-guard, so spoofed or replayed traffic cannot cause fabricated loss for a legitimate client.
8. **Client metric handle resolution**: Exact IPs hit pre-resolved handles lock-free; CIDR-matched IPs resolve through `dynClientCache` capped at `MaxClientSeries` (1024).

### Trusted File Provenance (`internal/filetrust/`, `internal/logging/`)
Targets files, TLS cert/key pairs, and log files all pass through `VerifyExistingRegular`:
- `os.Lstat` rejects symlinks and non-regular files (FIFOs, devices, directories).
- Unix opens use `O_NOFOLLOW | O_NONBLOCK`; `os.SameFile` binds the `Lstat` decision to the open file descriptor.
- Ownership must be root/SYSTEM, Administrators, or the current process account.
- Unix mode checks reject group/world-writable targets/certs and group/world-readable TLS private keys; Windows enforces equivalent DACL checks via `GetSecurityInfo` + `GetAce` (failing closed on NULL DACLs or unknown grant ACE types).
- In-process log rotation (`internal/logging/rotator.go`) re-runs the verified open chain on every rotation rather than reopening by name, and Windows runs a periodic idempotent DACL recheck (`StartDACLRecheck`) using a cached process-constant descriptor.

### TLS Hot Reload & Basic Auth (`internal/httpserver/`)
- `ServeTLS` is invoked with empty cert/key paths so `TLSConfig.Certificates` stays empty and `GetCertificate` runs on every handshake (including IP-literal scrapes without SNI).
- `metricsCertReloader` fingerprints via `os.Lstat` `(mtime, size)`, reloads serialized under `reloadMu` without holding `mu` during I/O, keeps the previous working cert on transient write/parse errors, and retries failed fingerprints after `certReloadRetryCooldown` (30s).
- Basic auth hashes credentials with SHA-256 before `subtle.ConstantTimeCompare` (preventing length leaks), enforces monotonic per-IP failure throttling (60/min -> HTTP 429), and requires TLS unless `-metrics-allow-insecure` is set.

## Service Lifecycle, Failure Visibility & Runtime Tuning

- **Install/Run parity**: `-svc=install` and `Run()` share `resolveRuntimeConfig()` (`internal/service/service.go`), preventing invalid configurations from being persisted into Windows SCM where they would crash-loop silently.
- **Unclean fatal exits**: Under Windows SCM, internal fatal errors (including unexpected `/metrics` server exit or recovered echo server panics) exit non-zero (`os.Exit(1)`) so SCM recovery actions (`OnFailure=restart`) fire. Operator stops (`Program.Stop`) always return `nil` so SCM classifies maintenance stops as clean.
- **No frozen green (`link_up`)**: `link_up` drops to `0` after 3 consecutive probe misses, 3 consecutive local write failures, dial failures, or panic restarts; matched echoes only re-arm `link_up=1` while local writes are healthy.
- **Log durability**: `CountedWriter` tracks file sink write failures and `WatchSink` surfaces them every 30s to the Windows Event Log (or stderr in foreground).
- **Memory tuning**: `GOMEMLIMIT` defaults to `128MiB` when unset; `GOGC` is left at Go's default. `/metrics` gzip is off by default (avoiding ~0.7MB × `GOMAXPROCS` pooled flate compressors). `-mem-scavenge` is off by default (`>= 100ms` when enabled) and only calls `debug.FreeOSMemory()` when releasable idle heap (`HeapIdle - HeapReleased`) is `>= 4MiB`. `/status` caches `runtime.ReadMemStats` for 1s to avoid STW pause amplification.
