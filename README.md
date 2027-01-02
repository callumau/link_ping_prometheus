# Link Monitor (`link_ping_prometheus`)

Continuous UDP and ICMP link monitor for Prometheus, written in Go. Measures true packet loss (no retransmissions), round-trip latency, jitter, and path MTU with an adaptive RFC 6298 timeout.

## Quick Start

> **Recommended strategy:** Use **Point-to-Point UDP Echo** between hosts you control for maximum accuracy (true packet loss, HMAC-SHA256 authentication, payload corruption checks, and DF-bit Path MTU discovery). Fall back to **continuous ICMP** for routers, ISP gateways, and public endpoints where you cannot install an echo server. Both run simultaneously from the same binary.

### Option 1: Point-to-Point UDP Echo (recommended — full accuracy)

Run the echo server on Node A and the prober on Node B. Set `LINK_PING_ECHO_SECRET` on both ends via environment variables (never CLI flags) and keep NTP synchronised (±30 s replay window).

```sh
# Generate one 32-byte shared secret (use the exact same value on both hosts)
openssl rand -hex 32

# Node A — echo server (fail-closed: -allow is required)
export LINK_PING_ECHO_SECRET="<paste-secret>"
./link_ping_prometheus -check-config -mode=server -listen=":4000" -allow=198.51.100.11 -source="node-a"
./link_ping_prometheus -mode=server -listen=":4000" -allow=198.51.100.11 -source="node-a" -metrics="127.0.0.1:2112"

# Node B — client probing Node A (+ 128 B payload integrity check)
export LINK_PING_ECHO_SECRET="<paste-secret>"
./link_ping_prometheus -check-config -mode=client -target="198.51.100.10:4000" -source="node-b" -payload=128
./link_ping_prometheus -mode=client -target="198.51.100.10:4000" -source="node-b" -payload=128 -metrics="127.0.0.1:2112"
```

You can also add `-probe-endpoint` to `-mode=client` or `-mode=both` (on `127.0.0.1:2112`) to run static authenticated UDP links and on-demand ICMP `/probe` side by side.

### Option 2: Agentless ICMP Fallback (single host — routers, gateways & ISPs)

Use this where you cannot install an echo server. Unlike `blackbox_exporter`, every target runs a **continuous** background probe loop (default 500 ms) so short brownouts between scrapes are never missed.

- **Windows:** Download and run the `.msi` from [Releases](https://github.com/callumau/link_ping_prometheus/releases/latest) (installs a hardened service in localhost-only `/probe` mode on `127.0.0.1:2112`).
- **Linux / macOS (on-demand `/probe` for Grafana Alloy):**
  ```sh
  ./link_ping_prometheus -mode=probe -metrics=127.0.0.1:2112
  curl 'http://127.0.0.1:2112/probe?target=1.1.1.1&protocol=icmp&name=cloudflare-dns'
  ```
- **Quick single-target ICMP one-liner (no JSON file or `/probe` needed):**
  ```sh
  ./link_ping_prometheus -mode=client -target=1.1.1.1 -target-protocol=icmp -interval=1s
  ```

See the **[Interactive Setup Guide](https://callumau.github.io/link_ping_prometheus/getting-started.html)** for copy-paste Windows, Linux, and macOS commands with explanations of what each command does, or [Grafana Alloy & Scraping](docs/scraping.md) for Alloy config.

## Choosing a Probe Mode (UDP vs ICMP vs TCP)

| Mode | Best for | Pros | Caveats |
| --- | --- | --- | --- |
| **UDP Echo (P2P)** *(this tool)* | Links between hosts you control | **Most accurate** — no retransmission, true packet loss, jitter, HMAC auth, payload integrity, and path MTU sweep | Requires running the echo server on the remote host |
| **ICMP Ping** *(this tool)* | Internet / ISP / gateway / router health | Agentless (no remote server needed), true packet loss (no retransmission) | Some hosts drop ICMP completely (e.g. `amazon.com.au`) or rate-limit/deprioritise ICMP under load; prefer reliable anycast targets (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) and your local gateway |
| **TCP / HTTP** *(external, e.g. Synthetic Monitoring / `blackbox_exporter`)* | Checking whether a specific website or port (`:443`) is reachable | Never blocked by ICMP filters, treated as normal production traffic | **Hides packet loss** as latency spikes because the OS retransmits dropped SYNs — not suitable for measuring true packet loss |

## Compared to `blackbox_exporter` ICMP

| Capability | `blackbox_exporter` (ICMP) | `link_ping_prometheus` (`/probe` & static) |
| --- | --- | --- |
| **Probing model** | Single echo per scrape (misses micro-outages between scrapes) | **Continuous** background loop (default 500ms) per target, even in `/probe` mode |
| **Packet loss** | Binary `probe_success` (0 or 1 at scrape time) | True loss ratio (`timed_out / sent`) across every probe in the scrape window |
| **Latency & jitter** | Single point-in-time `probe_duration_seconds` | Full `link_rtt_seconds` histogram + RFC 3550 smoothed jitter (`link_rtt_jitter_seconds`) |
| **Timeout handling** | Fixed timeout per scrape | Adaptive RFC 6298 RTO that tracks each link's RTT |
| **Windows deployment** | Manual binary / NSSM setup | Native `.msi` installer (hardened Windows service, `IcmpSendEcho2` API — no raw sockets) |
| **Two-ended extras** | N/A | Optional UDP echo mode with HMAC-SHA256 auth, payload integrity, and path MTU sweep |

## Installation

| Platform | How to install | Guide |
| --- | --- | --- |
| Windows | `.msi` installer (recommended) or standalone `.exe` | [Windows service](docs/windows-service.md) · [Web Setup Guide](https://callumau.github.io/link_ping_prometheus/getting-started.html) |
| Linux | Hardened `systemd` unit | [Linux systemd](docs/linux-systemd.md) · [Web Setup Guide](https://callumau.github.io/link_ping_prometheus/getting-started.html) |
| macOS | Native `arm64`/`x86_64` binary + `launchd` (unprivileged ICMP) | [Web Setup Guide](https://callumau.github.io/link_ping_prometheus/getting-started.html#macos-launchd) |
| Docker | `ghcr.io/callumau/link_ping_prometheus` (`FROM scratch`) | [Docker](docs/docker.md) |
| Fleet / Mesh | Ansible playbooks | [Ansible](docs/ansible.md) / [Mesh](docs/mesh-deployment.md) |

## Dashboard & Guides

Full interactive documentation (Windows, Linux & macOS copy-paste setup, Grafana Alloy, updating, and security hardening): **[Link Monitor Docs](https://callumau.github.io/link_ping_prometheus/)** (`site/`).

[![Link Monitor dashboard](.docs/screenshot01.png)](.docs/screenshot01.png)

Import [`grafana-dashboard.json`](grafana-dashboard.json) (Fleet Overview) and [`grafana-dashboard-detail.json`](grafana-dashboard-detail.json) (Link Detail drilldown) into Grafana (no datasource edits needed).

- **Setup & Scraping:** [Grafana Alloy & Dashboard](docs/scraping.md) · [Targets file](docs/targets-file.md) · [Operations & tuning](docs/operations.md)
- **Monitoring:** [PromQL examples](docs/promql.md) · [Alert rules](docs/alerting.md) (`rules/link-monitor.yml`)
- **Security & Internals:** [Threat Model](THREAT-MODEL.md) · [Security Policy](SECURITY.md) · [Security Guide](docs/security.md) · [Cyber Review Report](docs/cyber-review-report.md) · [Wire protocol](docs/wire-protocol.md) · [Release signing](docs/release-signing.md) · [Development](docs/development.md)

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org). See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) and [release signing](docs/release-signing.md).

## Reference

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-version` | `false` | Print version, OS/arch, and Go runtime version, then exit |
| `-check-config` | `false` | Validate flags, targets file, TLS pair, and allowlist, print summary (no secrets), and exit |
| `-mode` | `server` | Operation mode: `server`, `client`, `both` or `probe` |
| `-listen` | `:4000` | Server: UDP listen address |
| `-allow` | `""` | Server: fail-closed client IP/CIDR allowlist (max 256) |
| `-allow-from-targets` | `false` | Server: derive allowlist from `-targets` (IP literals only) and skip `-source` |
| `-target` | `""` | Client: single target address (`host:port` for UDP, or `host`/IP with `-target-protocol=icmp`) |
| `-target-protocol` | `udp` | Client: probe protocol for single `-target` (`udp` or `icmp`) |
| `-targets` | `""` | Client: path to JSON targets file (supports `"protocol": "udp"` or `"icmp"`) |
| `-metrics` | `127.0.0.1:2112` | HTTP listener for `/metrics`, `/probe`, `/status`, `/readyz` |
| `-interval` | `500ms` | Client: probe interval |
| `-timeout` | `1s` | Client: base/initial probe timeout |
| `-reconnect-interval` | `5m` | Client: socket lifetime before re-dialling for DNS re-resolution |
| `-dscp` | `0` | Client: DSCP mark `0–63` (e.g. `46` for EF; best effort, Linux) |
| `-payload` | `0` | Client: extra pattern payload bytes (`0–1400`) validated on echo |
| `-targets-reload-interval` | `0` | Client: poll `-targets` file at this interval (`0` disables; Unix also reloads on `SIGHUP`) |
| `-mtu-sweep` | `5m` | Client: periodic DF-bit MTU sweep (`0` disables; UDP targets) |
| `-adaptive` | `true` | Use adaptive RFC 6298 RTO |
| `-source` | `""` | `source` label on all metrics (defaults to hostname) |
| `-metrics-user` | `""` | Basic auth username (prefer env `LINK_PING_METRICS_USER`) |
| `-metrics-pass` | `""` | Basic auth password (prefer env `LINK_PING_METRICS_PASS`) |
| `-metrics-tls-cert` | `""` | TLS certificate file (requires `-metrics-tls-key`) |
| `-metrics-tls-key` | `""` | TLS private key file (requires `-metrics-tls-cert`) |
| `-metrics-allow-insecure` | `false` | Allow Basic auth over plaintext HTTP |
| `-metrics-gzip` | `false` | Gzip-compress `/metrics` responses |
| `-mem-scavenge` | `0` | Periodic heap scavenge interval (`0` disables; minimum `100ms`) |
| `-json-logs` | `false` | Emit JSON logs |
| `-log-file` | `""` | Append logs to file (required under Windows SCM) |
| `-log-file-max-mb` | `10` | Max log file size in MB before rotation (`0` disables) |
| `-log-file-max-backups` | `5` | Max rotated log files to keep (`0` keeps all) |
| `-log-file-max-age` | `28` | Max days to keep rotated log files |
| `-svc` | `""` | Windows service action: `install`, `uninstall`, `start`, `stop`, `run` |
| `-echo-secret` | `""` | HMAC probe secret (prefer env `LINK_PING_ECHO_SECRET`) |
| `-echo-secret-old` | `""` | Server: previous HMAC secret during rotation (env `LINK_PING_ECHO_SECRET_OLD`) |
| `-hmac-coverage` | `full-frame` | Client: HMAC tag coverage — `full-frame` (header + payload) or `header` (v0.7) |
| `-probe-endpoint` | `false` | Enable on-demand `/probe` endpoint (auto-enabled in `-mode=probe`; loopback `-metrics` required by default) |
| `-probe-idle-ttl` | `5m` | Stop an on-demand `/probe` target after this long without scrapes |
| `-probe-max-targets` | `256` | Maximum concurrent on-demand `/probe` targets |
| `-probe-allow` | `""` | Optional comma-separated IP/CIDR allowlist for `/probe` destinations |
| `-probe-allow-remote` | `false` | Allow `/probe` on non-loopback `-metrics` (requires Basic auth, TLS, and `-probe-allow`) |
| `-probe-warmup` | `1s` | Max wait for initial echo on first `/probe` scrape (`0` disables) |

### Metrics

Client series carry `{source, target, address}`; server series carry `{source, client}`. `link_rtt_seconds` uses explicit buckets `{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 3.0}` seconds.

| Metric | Type | Description |
| --- | --- | --- |
| `link_up` | Gauge | `1` while probes get echoes; `0` after 3 consecutive timeouts |
| `link_probes_sent_total` | Counter | Total probes sent |
| `link_probes_timed_out_total` | Counter | Probes with no echo within RTO (true network loss) |
| `link_probes_corrupted_total` | Counter | Echoes with altered payload bytes (`-payload` mode) |
| `link_probes_inflight` | Gauge | Probes currently awaiting an echo or timeout |
| `link_probes_send_errors_total` | Counter | Local socket write errors (never reached the wire) |
| `link_probes_throttled_total` | Counter | Sends skipped while the pending window was full |
| `link_rtt_seconds` | Histogram | Round-trip time in seconds (`_bucket`, `_sum`, `_count`) |
| `link_rtt_jitter_seconds` | Gauge | Smoothed RTT jitter (RFC 3550) |
| `link_rtt_srtt_seconds` | Gauge | Smoothed RTT estimate (RFC 6298) |
| `link_rto_seconds` | Gauge | Current adaptive RTO |
| `link_path_mtu_bytes` | Gauge | Largest DF-set frame that round-trips (`-mtu-sweep`) |
| `link_mtu_probes_sent_total` | Counter | DF-set MTU probes sent (separate from main loss ratio) |
| `link_mtu_probes_lost_total` | Counter | DF-set MTU probes lost |
| `link_prober_internal_errors_total` | Counter | Internal prober errors by `reason` |
| `link_target_info` | Gauge | Target metadata (`1`), labelled with `protocol` (`udp` or `icmp`) |
| `link_server_probes_received_total` | Counter | Valid probes received by echo server |
| `link_server_echo_errors_total` | Counter | Valid probes the server failed to echo |
| `link_server_probes_dropped_total` | Counter | Probes dropped by server, by `reason` |
| `link_server_clock_skew_seconds` | Gauge | Server minus client timestamp for HMAC probes |
| `link_server_unauth_hmac_frames_total` | Counter | 32-byte HMAC-shaped frames received with no `-echo-secret` |
| `link_metrics_auth_failures_total` | Counter | Rejected Basic auth attempts on `/metrics` and `/status` |
| `link_ping_build_info` | Gauge | Build version (`1`) |

## Building & Testing

```sh
go build ./...          # Linux
./dev_build.sh          # Linux + Windows binaries into build/
go test -count=1 ./...  # Full test suite
```

## Licence

[GPL-3.0](LICENSE)
