# Operations

## Offline config validation (`-check-config`) & version (`-version`)

Before restarting a live service or rolling out a new `targets.json` or TLS
certificate, validate the full configuration offline without binding any ports
or opening `-log-file`:

```sh
link_ping_prometheus -version
LINK_PING_ECHO_SECRET="$SECRET" link_ping_prometheus -check-config \
  -mode=both -targets=/etc/link_ping/targets.json -allow-from-targets
```

`-check-config` runs the exact same validation pipeline as live startup and
`-svc=install` (mode, allowlists, `targets.json` provenance/schema/windows,
TLS certificate/key permissions and pairing, and listen/metrics address syntax)
and prints a concise summary without ever echoing secret values.

## MTU discovery

`-mtu-sweep` (default `5m`, `0` disables) proves a path carries full-size
traffic. A 24-byte probe proves only that the path exists: VPN tunnels,
PPPoE/GRE/VXLAN overlays and broken PMTUD pass small packets while black-holing
full-size ones — "monitor says healthy, users say broken".

The sweep DF-marks probes on a dedicated socket and binary-searches the largest
frame that round-trips, published as `link_path_mtu_bytes`.

- Watch for a shrinking gauge or a rising `link_mtu_probes_lost_total` while
  `link_up` stays 1.
- `link_up` stays 1 through an MTU shrink, so the gauge is the MTU alarm.
- A failed size is retried once before the search steps down, so one lost probe
  cannot converge below the real MTU.
- Both counters count attempts, not distinct sizes.
- No ICMP or firewall changes are needed; the counters never enter the loss
  ratio.
- Alert on `link_path_mtu_bytes < max_over_time(link_path_mtu_bytes[24h])`, or
  on `rate(link_mtu_probes_lost_total[10m]) /
  rate(link_mtu_probes_sent_total[10m]) > 0.2`. A bare `> 0` fires on a
  retried probe, routine on a 1%-loss path.

## HTTP endpoints

`GET /healthz` and `GET /readyz` are unauthenticated liveness/readiness
endpoints on the metrics listener; `/metrics`, `/status`, and `/probe` are
auth-gated when Basic auth is enabled. Both health endpoints return `200 ok`
(`text/plain`) over HTTP and HTTPS.

- `/healthz` is always 200.
- `/readyz` is an O(1) lock-free check returning `503` while a static client-mode
  agent has no target with a working socket (`server` and `probe` modes are
  always 200).

`/metrics` serves at most 2 concurrent scrapes (a third gets `503`) under a 30s
write timeout.

`/status` returns a JSON snapshot containing the running `version`, a `targets`
array of live per-target probe state (`link_up`, `probes_inflight`,
`consecutive_misses`, `send_failures` reset on any successful write,
`rto_seconds`/`srtt_seconds`, `jitter_seconds`, `last_seq`,
`socket_age_seconds`, `path_mtu_bytes` where 0 = none yet,
`last_echo_age_seconds` where -1 = no echo yet, and boolean `straggler` true
while a replaced loop failed to join within 5s), and a `process` object.

The `process` object (`heap_alloc_bytes`,
`heap_sys_bytes`, `heap_idle_bytes`, `heap_released_bytes`,
`stack_inuse_bytes`, `gc_sys_bytes`, `sys_bytes`, `gc_count`, `goroutines`)
makes heap growth directly observable.
Like `/metrics`, `/status` is auth-gated and serves at most 2 concurrent
requests (a third gets `503`): the snapshot copies and sorts the registry, and
`process` runs a stop-the-world `runtime.ReadMemStats`.

The snapshot is re-read at most once per second, so a burst cannot inject
pauses into the probe loop.

## Resource footprint

Metric handles and per-target status slots resolve once per target at startup,
response queues start at 16 pointer-free slots (growing dynamically up to
`maxPendingWindow` on bursts and shrinking back after drain), and idle MTU
sweep buffers are pooled. On a 250-target adaptive + MTU + HMAC fleet
(`TestLargeTargetListFootprint`), steady-state live heap stays around
**~6.8–7.1 MiB** with **3.0 goroutines per target**. For very large fleets
(500+ targets or heavy scrape concurrency), raise `GOMEMLIMIT=256MiB` via
environment variable and restart.

## Memory and runtime tuning

`GOMEMLIMIT` defaults to 128MiB when unset and `GOGC` to Go's own default
(100); both are env-overridable. A binding `GOMEMLIMIT` does not shrink an idle
agent's footprint: it is a safety valve, not a footprint knob.

`/metrics` scrapes allocate (gather trees, text encoding, optional gzip) and
ratchet Go's heap high-water mark upward, which the runtime does not return
while the agent is idle.

`-mem-scavenge` (disabled by default; set a duration to enable, `0` disables)
forces a scavenge so the
high-water mark returns to the OS. Any other value below `100ms` is refused at
startup: each tick is a stop-the-world `runtime.ReadMemStats` (plus a
`debug.FreeOSMemory` above the releasable threshold), and in a process whose
job is measuring RTT a sub-100ms interval turns the latency it exports into GC
pauses. It is skipped unless at least 4MB of
*releasable* heap is held (`HEAP_IDLE - HEAP_RELEASED`) — not total process
memory — so an already-lean process pays nothing.

`GOGC` trades heap for CPU, and the right value depends on the scrape rate:

- Bursty scrape load: `GOGC=50` keeps the heap high-water mark lower, at the
  cost of extra CPU per scrape.
- Quiet agent: `GOGC=50` backfires — the runtime collects a small heap more
  often, burning CPU and GC metadata for no heap benefit.

Set `GOGC=50` only for scrape-heavy deployments; leave it unset (or raise it)
for a quiet one. `GOMAXPROCS=1` gives the lowest footprint, at the cost of GC
parallelism.

`-metrics-gzip` is off by default: `promhttp` pools one gzip writer per CPU,
each holding a ~0.7MB `flate` compressor, so compression can retain ~0.7MB x
`GOMAXPROCS` of live heap. Enable it (`-metrics-gzip=true`) for large
responses.
