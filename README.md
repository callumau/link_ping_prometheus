# Link Monitor (UDP + ICMP Ping Prometheus Exporter)

Continuous UDP echo and ICMP link monitor for Prometheus: true network loss
(UDP never retransmits), RTT, jitter and RFC 6298 adaptive RTO. Also ships an
optional localhost-only `/probe` endpoint for agentless on-demand ICMP probing.

## Quick Start (60 seconds)

### Option A — Agentless ICMP `/probe` (easiest, 1 node)

**Windows:** download the `.msi` from [Releases](../../releases/latest) and run
it — it installs a hardened service in localhost-only `/probe` mode on
`127.0.0.1:2112` automatically. Or run the standalone binary:

```powershell
link_ping_prometheus.exe -mode=probe -metrics=127.0.0.1:2112
```

**Linux:**

```sh
./link_ping_prometheus -mode=probe -metrics=127.0.0.1:2112
```

Test immediately:

```sh
curl 'http://127.0.0.1:2112/probe?target=1.1.1.1&protocol=icmp'
```

### Option B — Point-to-point UDP Echo (2 nodes)

```sh
# Node A — echo server (fail-closed: -allow is required)
./link_ping_prometheus -mode=server -listen=":4000" -allow=192.0.2.11 -metrics="127.0.0.1:2112"

# Node B — probe Node A
./link_ping_prometheus -mode=client -target="192.0.2.10:4000" -source="site-b" -metrics="127.0.0.1:2112"
```

Set `-echo-secret` on both ends so probes are HMAC-authenticated, and keep
clocks NTP-synchronized (±30s replay window). Then scrape `/metrics` and open
the [bundled dashboard](grafana-dashboard.json).

## Install

| Platform | Guide |
| --- | --- |
| Windows (`.msi` / `.exe`) | [Windows service](docs/windows-service.md) — MSI install, SCM crash recovery, ACL'd logs |
| Linux (systemd) | [Linux systemd](docs/linux-systemd.md) — hardened unit in `installer/linux/` |
| Containers | [Docker](docs/docker.md) — `ghcr.io/callumau/link_ping_prometheus` |
| Fleets | [Ansible](docs/ansible.md) — `deploy/ansible/playbook.yml` |
| Multiple sites | [Mesh deployment](docs/mesh-deployment.md) — one targets file, allowlist derived from it |

Every option runs the same binary and flags; [deployment](docs/deployment.md)
covers choosing one.

## Dashboard

[![Link Monitor dashboard](.docs/screenshot01.png)](.docs/screenshot01.png)

The repo ships a Grafana v2 dashboard ([`grafana-dashboard.json`](grafana-dashboard.json)).
It pins no datasource — panels use Grafana's default Prometheus datasource —
and filters by `source`/`target`, both defaulting to **All**, so it imports
without any site-specific configuration.

## Documentation

Full guides live in [`docs/`](docs/README.md):

- **Deployment** — [Windows service](docs/windows-service.md),
  [Linux systemd](docs/linux-systemd.md), [Docker](docs/docker.md),
  [Ansible](docs/ansible.md), [mesh](docs/mesh-deployment.md)
- **Configuration** — [targets file](docs/targets-file.md),
  [operations and tuning](docs/operations.md)
- **Monitoring** — [PromQL](docs/promql.md), [alert rules](docs/alerting.md),
  [scraping](docs/scraping.md)
- **Internals** — [wire protocol](docs/wire-protocol.md),
  [security](docs/security.md), [development](docs/development.md)

## Code signing policy

**Free code signing provided by [SignPath.io](https://about.signpath.io),
certificate by [SignPath Foundation](https://signpath.org).**

Windows releases are Authenticode-signed once the project's SignPath
application is approved; before that they are unsigned. Linux and macOS
releases are covered by the keyless cosign signature and SLSA attestation over
`checksums.txt`. Signing scope, team roles, the build process and the privacy
policy are in [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md); the technical
options and how to verify a signature are in
[release signing](docs/release-signing.md).

## Reference

```sh
link_ping_prometheus -mode=<mode> [flags]
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-mode` | `server` | Operation mode: `server`, `client`, `both` or `probe` |
| `-listen` | `:4000` | Server: UDP listen address |
| `-allow` | `""` | Server: fail-closed client IP allowlist — IPs or CIDRs like `203.0.113.0/24`; max 256 |
| `-allow-from-targets` | `false` | Server: derive the allowlist from `-targets`, skipping the target named by `-source` |
| `-target` | `""` | Client: single target `host:port` |
| `-targets` | `""` | Client: path to a JSON targets file |
| `-metrics` | `127.0.0.1:2112` | Metrics listener; localhost-only by default (`:2112` exposes it — firewall-restrict) |
| `-interval` | `500ms` | Client: probe interval (warns when `>= -timeout`: probes queue) |
| `-timeout` | `1s` | Client: base/initial probe timeout |
| `-reconnect-interval` | `5m` | Client: socket lifetime before re-dialing for DNS re-resolution |
| `-dscp` | `0` | Client: DSCP mark 0-63 on probes (46 = EF); best effort, Linux |
| `-payload` | `0` | Client: bytes beyond the header, up to 1400; a deterministic pattern validated on echo |
| `-targets-reload-interval` | `0` | Client: poll the `-targets` file and apply changes without a restart |
| `-mtu-sweep` | `5m` | Client: sweep DF-set probe sizes to find the largest frame the path carries (`0` disables) |
| `-adaptive` | `true` | Adaptive RFC 6298 RTO |
| `-source` | `""` | Source label on every series, e.g. the local site (`sydney-dc`); defaults to hostname |
| `-metrics-user` | `""` | Basic auth username for `/metrics` (env `LINK_PING_METRICS_USER`) |
| `-metrics-pass` | `""` | Basic auth password for `/metrics` (env `LINK_PING_METRICS_PASS`) |
| `-metrics-tls-cert` | `""` | TLS certificate file for `/metrics` (requires `-metrics-tls-key`) |
| `-metrics-tls-key` | `""` | TLS private key file for `/metrics` (requires `-metrics-tls-cert`) |
| `-metrics-allow-insecure` | `false` | Allow Basic Auth without TLS; plaintext auth is otherwise rejected |
| `-metrics-gzip` | `false` | Gzip-compress `/metrics` when the scraper offers it |
| `-mem-scavenge` | `0` | Force a heap scavenge at this interval so unused heap returns to the OS (`0` disables — the default; `100ms` minimum when enabled) |
| `-json-logs` | `false` | Log in JSON format |
| `-log-file` | `""` | Append logs to this file too (required under the Windows service) |
| `-log-file-max-mb` | `10` | Max log size in MB before rotation (`0` disables; requires `-log-file`) |
| `-log-file-max-backups` | `5` | Max rotated files to keep (`0` keeps all — pair with `-log-file-max-age`; requires `-log-file`) |
| `-log-file-max-age` | `28` | Max days to keep rotated files (requires `-log-file`) |
| `-svc` | `""` | Windows service action: `install`, `uninstall`, `start`, `stop`, `run` |
| `-echo-secret` | `""` | HMAC probe secret (env `LINK_PING_ECHO_SECRET`); set on both ends; frame grows to 32 bytes |
| `-echo-secret-old` | `""` | Server: previous HMAC secret accepted during a rotation (env `LINK_PING_ECHO_SECRET_OLD`); error without `-echo-secret` |
| `-hmac-coverage` | `full-frame` | Client: bytes the HMAC tag covers — `full-frame` (header + `-payload`) or `header` (v0.7) |
| `-probe-endpoint` | `false` | Enable the on-demand `/probe?target=...&protocol=icmp` or `udp` endpoint with idle TTL eviction (auto-enabled in `-mode=probe`; loopback `-metrics` bind required by default) |
| `-probe-idle-ttl` | `5m` | How long an on-demand `/probe` target keeps probing after its last scrape before stopping |
| `-probe-max-targets` | `256` | Maximum concurrent on-demand `/probe` targets |
| `-probe-allow` | `""` | Optional comma-separated IP/CIDR allowlist restricting destinations `/probe` may target |
| `-probe-allow-remote` | `false` | Allow `/probe` when `-metrics` is bound to a non-loopback address (requires `-metrics-user`/`-metrics-pass` and TLS) |
| `-probe-warmup` | `1s` | Max time the first `/probe` scrape of a new target waits for an initial echo before responding (`0` disables) |

Notes:

- `-mode` defaults to `server`, which only echoes: no target is loaded and no
  `link_up` series is exported. `-mode=probe` enables the loopback `/probe`
  endpoint for agentless ICMP (or UDP) checks on demand.
- `-interval` / `-timeout`: below `1ms` is rejected, as is an effective
  timeout over 1000x the interval (the in-flight window).
- `-allow-from-targets`: every target address must be an IP literal; combines
  with `-allow`.
- `-metrics-user`: prefer env vars for credentials; Basic auth requires TLS or
  `-metrics-allow-insecure`.
- `-log-file`: logs carry topology, so the file is ACL'd to SYSTEM,
  Administrators and the service account only; symlinked paths are refused.
- `-hmac-coverage`: `full-frame` closes payload substitution; `header` is the
  v0.7 interop escape hatch.
- Targets file: JSON array of `{"name": "...", "address": "host:port"}` with
  optional per-target `interval`/`timeout`. Max 1000 targets, 1 MB file. See
  the [targets file guide](docs/targets-file.md).

### Metrics

`/metrics` (default port 2112) exposes the series below. Client-side series
carry `{source, target, address}`; server-side series carry `{source, client}`;
`link_metrics_auth_failures_total` has no labels and `link_ping_build_info`
uses `{version}`. Wrap raw counters in `rate()` over a window matching the
shortest outage you want to read as 100% loss.

| Metric | Type | Description |
| --- | --- | --- |
| `link_up` | Gauge | 1 while probes get echoes; 0 after 3 consecutive timeouts or when probing is impossible |
| `link_probes_sent_total` | Counter | UDP probes sent; down-link probes still count and time out |
| `link_probes_timed_out_total` | Counter | Probes with no echo within their RTO — true network loss |
| `link_probes_corrupted_total` | Counter | Echoed payload bytes altered in flight (`-payload` only) |
| `link_mtu_probes_sent_total` | Counter | DF-set probes sent by the MTU sweep, counted per attempt |
| `link_mtu_probes_lost_total` | Counter | DF-set MTU probes with no echo, per attempt: lost/sent stays a per-probe ratio |
| `link_path_mtu_bytes` | Gauge | Largest DF-set probe frame that round-trips, excluding IP/UDP overhead; 0 until first success |
| `link_probes_send_errors_total` | Counter | Probes that failed to send locally; never on the wire or in `sent` |
| `link_probes_throttled_total` | Counter | Probes skipped while the pending window was full — a probe-rate cut, not loss |
| `link_prober_internal_errors_total` | Counter | Prober-internal failures, by `reason`: `panic`, `reader_dead`, `dial_retry`, `stop_timeout` |
| `link_probes_inflight` | Gauge | Probes sent but still awaiting a response or timeout |
| `link_rtt_seconds` | Histogram | RTT histogram; bucket edges below |
| `link_rtt_seconds_bucket/sum/count` | Histogram | Classic-bucket series; derive quantiles and means in PromQL |
| `link_rtt_jitter_seconds` | Gauge | Smoothed RTT jitter (RFC 3550 §6.4.1), computed in the exporter; reset on the first echo after a sequence gap |
| `link_rto_seconds` | Gauge | Applied adaptive RTO (RFC 6298), doubled on timeouts, floor `max(200ms, 2x SRTT)` |
| `link_rtt_srtt_seconds` | Gauge | Smoothed RTT estimate (RFC 6298 SRTT); 0 with adaptive mode off |
| `link_server_probes_received_total` | Counter | Valid probes received by the server, per remote client IP |
| `link_server_echo_errors_total` | Counter | Validated probes the server failed to echo (local UDP write error) |
| `link_server_probes_dropped_total` | Counter | Probes dropped by the server, by `reason` (see Notes) |
| `link_server_clock_skew_seconds` | Gauge | Last clock skew (server minus client timestamp) for HMAC probes; positive = client behind |
| `link_server_unauth_hmac_frames_total` | Counter | Bare 32-byte HMAC frames received by a server with no `-echo-secret` (see Notes) |
| `link_target_info` | Gauge | Target metadata, always 1; labels `{source, target, address, protocol}` identify the probe protocol (`udp` or `icmp`) |
| `link_metrics_auth_failures_total` | Counter | Rejected Basic auth attempts on `/metrics` and `/status` |
| `link_ping_build_info` | Gauge | Build version, always 1 |

Percentiles and loss are not precomputed: `rate()` and `histogram_quantile()`
derive them over any window (1m, 1h, 24h). `link_rtt_seconds` uses
explicit buckets `{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 3.0}`
seconds, alongside the library's `promhttp_metric_handler_requests_*` counters.

Notes:

- A full-size Ethernet path reads `link_path_mtu_bytes` 1424, or 1432 with
  `-echo-secret` (the header grows from 24 to 32 bytes).
- A probe is retired at the first tick after its RTO: with `-interval` <=
  `-timeout` an echo up to one interval late counts as latency, not loss.
- Samples above the 3s bucket edge land in `+Inf` whenever the applied RTO or
  `-timeout` exceeds 3s, or an echo runs up to one interval late.
- `link_mtu_probes_*` count per attempt (a failed size is retried once), so
  `sent` is a probe rate, not a rate of distinct sizes; never in the loss
  ratio or the balance.
- The balance holds: `link_probes_sent_total` = `link_rtt_seconds_count` +
  `link_probes_timed_out_total` + `link_probes_inflight`, plus
  `link_probes_corrupted_total` with `-payload`.
- `link_up` also reads 0 in the dial-retry loop and after 3 consecutive send
  failures; one lost probe never flaps it.
- `link_server_probes_received_total` includes MTU-sweep probes: subtract
  `rate(link_mtu_probes_sent_total)` before reading a mismatch as wire loss.
- `link_server_probes_dropped_total` reasons: `allowlist`, `rate_ip`,
  `rate_global`, `size`, `magic`, `hmac`, `replay`, `dup`, `invalid_addr`,
  `client_overflow`. Server caps: 2000 probes/s per client IP, 10000/s globally.
- CIDR-matched client series are TTL-evicted when idle and restart at 0, so
  `rate()` across the return sees a counter reset. `client_overflow` means
  more CIDR-allowlisted IPs than the 1024-series cap.
- `link_server_unauth_hmac_frames_total` counts only the bare 32-byte frame:
  a secret-less 24-byte header plus exactly 8 payload bytes has the same
  shape, while anything longer is byte-for-byte a legitimate `-payload` probe
  and is deliberately not counted.

## Prometheus and Grafana

Scrape each node's `/metrics`, locally or remotely with `-metrics-user` /
`-metrics-pass` plus TLS:

- [PromQL examples](docs/promql.md) — loss, latency, jitter, baseline shift, outages
- [Alert rules](docs/alerting.md) — `rules/link-monitor.yml`
- [Scraping](docs/scraping.md) — scrape config, Grafana Alloy, [dashboard](grafana-dashboard.json)

## Building

```sh
go build ./...          # Linux
./dev_build.sh          # Linux + Windows binaries into build/
go test -count=1 ./...  # integration tests run real UDP on 127.0.0.1
```

See [development](docs/development.md) for the test layout, CI checks and code
structure.

## License

[GPL-3.0](LICENSE)
