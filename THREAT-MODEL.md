# Threat model: link_ping_prometheus
<!-- threat-model-format: 1 -->

## System
`link_ping_prometheus` is a single-binary Go point-to-point network link monitor
operating in `server` (UDP echo reflector), `client` (UDP/ICMP prober), `both`,
or `probe` (on-demand `/probe` HTTP endpoint) mode. It exposes Prometheus metrics
and operational status over an HTTP/HTTPS listener (default `127.0.0.1:2112`) and
runs as a systemd service on Linux, an SCM service on Windows, a launchd daemon on
macOS, or a scratch container. Operators are network/systems engineers monitoring
WAN/LAN links. Tests (`*_test.go`), examples (`deploy/alloy/`), and documentation
(`docs/`, `site/`) do not ship inside the compiled binary.

## Principals
- P1 Internet / off-path network attacker: any host able to send UDP packets to the
  echo port (`-listen`, default `:4000`) or TCP connections to `-metrics` if bound
  off-loopback. Controls: source IP (potentially spoofed for UDP), UDP payload,
  TCP/TLS/HTTP requests. Trusted for: nothing.
- P2 On-path network attacker: router or middlebox between prober and target.
  Controls: packet drops, delays, replays, bit flips, spoofed ICMP replies.
  Trusted for: nothing.
- P3 Local unprivileged user: non-admin user on a monitored Linux/macOS/Windows host.
  Controls: local connections to `127.0.0.1:2112`, files/symlinks/junctions in
  shared directories, process list inspection (`ps`). Trusted for: nothing.
- P4 Authenticated metrics scraper: Prometheus or Grafana Alloy holding Basic Auth
  credentials (when enabled) or reaching loopback `/metrics`, `/status`, `/probe`.
  Controls: HTTP query parameters (`target`, `protocol`, `name`), scrape frequency.
  Trusted for: reading link telemetry and triggering `/probe` within `-probe-allow`.
- P5 Operator / fleet automation: root/Administrator running Ansible, systemd, MSI,
  or editing `targets.json` and env secrets. Controls: CLI flags, env vars, config
  files, release tags. Trusted for: host and fleet configuration.

## Assets
- A1 Measurement integrity: true packet loss, RTT, jitter, and path MTU telemetry.
  Attacker goal: fabricate 100% loss, hide outages, or poison RTT histograms.
- A2 Host & network availability: preventing UDP reflection/amplification, SSRF/port
  scanning via `/probe`, memory/goroutine/handle exhaustion, and log-flooding.
- A3 Credentials & private keys: `LINK_PING_ECHO_SECRET`, `LINK_PING_METRICS_PASS`,
  TLS private keys, and mesh Git deploy keys.
- A4 Topology confidentiality: peer IP addresses, site names, and link health in
  `/metrics`, `/status`, `targets.json`, and log files.
- A5 Host privilege boundary: preventing SYSTEM/root code execution via installers,
  log rotation, config-pull git hooks, or Ansible tasks.
- A6 Supply chain & release integrity: ensuring released binaries, container images,
  and Windows MSI installers match reviewed source and verified signatures.

## Wanted
- W1 Unauthenticated UDP reflection, amplification, or per-IP budget exhaustion
  (fabricated 100% loss). Where: S1. Why: corrupts link telemetry and abuses reflectors.
- W2 Bypass of `/probe` loopback restriction, Basic Auth, TLS, or `-probe-allow`
  (including DNS rebinding or capacity/memory exhaustion). Where: S2, S3. Why: turns
  the agent into an internal network scanner or OOMs the host.
- W3 Local privilege escalation or arbitrary file overwrite/disclosure via symlink,
  FIFO, junction/reparse point, weak DACL/mode, or git hook execution. Where: S4, S5.
  Why: agent and installers run with elevated service/root privileges.
- W4 Secret leakage via CLI arguments, unencrypted transport, world-readable registry
  keys/files, or console transcripts. Where: S3, S4, S5. Why: compromises A3.
- W5 Unbounded goroutine, socket, OS handle, or memory leaks under hostile or
  degraded network inputs. Where: S1, S2. Why: silently breaks critical link monitoring.
- W6 Release pipeline tampering or unverified artifact promotion. Where: S6.
  Why: compromises A6 for all downstream operators.

## Not wanted
- N1 Denial of service requiring P5 (root/Administrator) to misconfigure flags or edit
  root-owned files. Reason: trusted principal. Source: `docs/security.md`.
- N2 Unauthenticated `/healthz` or `/readyz` readiness disclosure. Reason: deliberate
  orchestrator contract (exposes no topology or secrets). Source: `docs/operations.md`.
- N3 Unauthenticated ICMP echo spoofing on-path (P2). Reason: ICMP has no MAC; P2P
  UDP with `-echo-secret` is the authenticated mode. Source: `README.md`, `docs/security.md`.
- N4 Spoofed-source budget exhaustion on a secret-less wide-CIDR UDP server.
  Reason: documented accepted risk when `-echo-secret` is omitted. Source: `docs/security.md`.
- N5 Plaintext UDP wire confidentiality (no payload encryption). Reason: probe frames
  carry only sequence numbers, timestamps, and deterministic patterns. Source: `docs/security.md`.

## Validation
- V1 Every finding must name the principal (P1–P5), exact input/sequence, crossed
  trust boundary, file/symbol path, and concrete security outcome against A1–A6.
- V2 Verify Go fixes with `go vet ./... && go test -count=1 -race ./...` and add a
  regression test covering the exact boundary condition.
- V3 Verify deployment/installer/workflow invariants in `deployment_hardening_test.go`,
  `rules_test.go`, and CI checks.

## Surfaces
### S1 UDP Echo Server & Wire Prober
- paths: `internal/prober/server*.go`, `internal/prober/wire.go`, `internal/prober/client*.go`, `internal/prober/icmp*.go`, `internal/prober/mtu*.go`, `internal/prober/adaptive.go`, `internal/prober/validate.go`
- reached by: P1, P2
- input: UDP datagrams (24–1432 bytes), ICMP echo replies, DNS answers
- invariants:
  - I1 Server allowlist is fail-closed; empty allowlist refuses to start. Enforced: `internal/prober/server.go` `RunServer`, `ServePacketConn`; `internal/config/config.go` `ResolveAllowlist`.
  - I2 Server check order stays allowlist → global rate → size → magic → HMAC → ±30s replay → dup guard → per-IP rate → handle lookup. Enforced: `internal/prober/server.go` `udpServer.handlePacket`.
  - I3 Zero-length `-echo-secret-old` is never installed as a verifier. Enforced: `internal/prober/server.go` `newUDPServer`; `internal/config/config.go` `CheckStartupFlags`.
  - I4 Client RTT uses monotonic subtraction (`time.Time.Sub` / QPC), never wall-clock `UnixNano` differences. Enforced: `internal/prober/client.go` `rttSeconds`.
  - I5 Windows/Linux/macOS ICMP probes bound in-flight concurrency, buffer sizes, and async wait deadlines. Enforced: `internal/prober/icmp_windows.go` `windowsICMPConn.send`, `internal/prober/icmp_linux.go`, `internal/prober/icmp_darwin.go`.
- sinks: UDP echo writes (`pc.WriteTo`), Prometheus metric series allocation (`dynClientCache`), OS sockets/handles.

### S2 On-Demand `/probe` Manager
- paths: `internal/prober/probe_manager.go`, `internal/prober/targets.go`, `internal/prober/supervisor.go`, `internal/prober/status.go`
- reached by: P3, P4
- input: HTTP query parameters `target`, `protocol`, `name`; `targets.json`
- invariants:
  - I6 `/probe` refuses non-loopback `-metrics` binds unless `-probe-allow-remote`, Basic Auth, TLS, and `-probe-allow` are all configured. Enforced: `internal/config/config.go` `CheckStartupFlags`.
  - I7 When `-probe-allow` is set, hostnames are resolved once on entry creation, every returned IP is checked against the allowlist, and the verified IP is pinned in `Target.dialAddress`. Enforced: `internal/prober/probe_manager.go` `ProbeManager.checkAllow`, `Handler`.
  - I8 Concurrent targets, per-address name aliases, and idle TTL eviction are bounded using monotonic elapsed time. Enforced: `internal/prober/probe_manager.go` `ProbeManager.Handler`, `sweepOnce`.
- sinks: outbound UDP/ICMP sockets, DNS resolution, per-target goroutines and registries.

### S3 HTTP Metrics, Status & TLS Server
- paths: `internal/httpserver/**`, `internal/config/**`, `main.go`
- reached by: P1, P3, P4
- input: TCP/TLS connections, HTTP headers/Basic Auth, CLI flags, env vars
- invariants:
  - I9 Basic Auth requires TLS unless `-metrics-allow-insecure` is explicitly set; comparisons hash both username and password and run constant-time without short-circuiting. Enforced: `internal/config/config.go` `CheckStartupFlags`; `internal/httpserver/auth.go` `MetricsAuth`.
  - I10 Accepted connections (256), headers (16 KiB, 10s), `/metrics` & `/status` concurrency (2), and `/probe` concurrency (32) are bounded; auth executes outside concurrency caps. Enforced: `internal/httpserver/server.go` `Start`.
  - I11 TLS 1.2 minimum; hot-reloaded certs re-run full `filetrust` provenance checks. Enforced: `internal/httpserver/cert_reloader.go` `LoadPair`.
- sinks: HTTP responses exposing topology/process stats, error logging, TLS file reads.

### S4 Trusted Files, Logging & Service Lifecycle
- paths: `internal/filetrust/**`, `internal/logging/**`, `internal/service/**`
- reached by: P3, P5
- input: file paths (`-targets`, `-log-file`, `-metrics-tls-cert`/`-key`), SCM/systemd/launchd actions
- invariants:
  - I12 Config, TLS, and log files refuse symlinks, non-regular files, foreign owners, group/world write bits (and foreign read bits for TLS keys), and foreign Windows DACL ACEs. Enforced: `internal/filetrust/filetrust.go` `VerifyExistingRegular`, `ReadFileWith`; `internal/logging/rotator.go` `OpenFile`.
  - I13 `-svc=install` never persists credential flags into the Windows SCM command line. Enforced: `internal/service/service.go` `installServiceArgs`.
- sinks: filesystem writes/renames/chmod/DACL updates, SCM registration, `exec.Command` (`systemctl`/`launchctl` with constant args).

### S5 Installers, Ansible Playbooks & Mesh Config Pull
- paths: `deploy/**`, `installer/**`, `Dockerfile`
- reached by: P3, P5
- input: Ansible inventory/vars, interactive wizard input, Git config repositories
- invariants:
  - I14 Windows credentials are stored only in the ACL-protected SCM `Environment` `REG_MULTI_SZ` value, never a subkey or machine-wide env var. Enforced: `deploy/ansible/tasks/windows_service.yml`, `installer/windows/install-service.bat`, `deployment_hardening_test.go`.
  - I15 Mesh git pull disables `core.fsmonitor`, isolates `core.hooksPath` in an owner-only empty directory, pins SSH host keys, verifies checkout ownership, and installs atomically. Enforced: `deploy/mesh/pull-config.sh`, `deploy/mesh/pull-config.ps1`.
- sinks: elevated PowerShell/cmd/shell commands, git execution as root/SYSTEM, ACL/registry writes.

### S6 Build, CI & Release Supply Chain
- paths: `.github/workflows/**`, `.goreleaser.yaml`, `go.mod`, `.signpath/**`
- reached by: P5 (and untrusted PR authors on `ci.yml`)
- input: Git commits/PRs, release tags `v*`, third-party actions and tools
- invariants:
  - I16 GitHub Actions are full-SHA pinned; `ci.yml` has read-only permissions and no cache; `release.yml` runs tests in a separate read-only job before signing/publishing. Enforced: `.github/workflows/ci.yml`, `.github/workflows/release.yml`.
  - I17 Windows MSI packaging verifies the released zip's SHA-256 and Cosign signature before extracting and attesting. Enforced: `.github/workflows/release.yml` `windows-msi`.
- sinks: Cosign keyless signing, SLSA provenance attestations, GHCR image pushes, GitHub Releases.

## Global invariants
- G1 Metrics balance holds across every non-shutdown probe exit path: `sent = rtt_count + timed_out + corrupted + inflight`. Enforced: `internal/prober/client.go` `echoLoop`.
- G2 No secrets, private keys, or live `targets.json` are tracked in Git. Enforced: `.gitignore`, `.github/workflows/ci.yml` `Reject live configuration and key material`.
