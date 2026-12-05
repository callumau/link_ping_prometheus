# Development

## Build

```sh
go build -o ./build/link_ping_prometheus .
```

Cross-compile for Windows:

```sh
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o build/link_ping_prometheus.exe .
```

## Test

```sh
go test -count=1 ./...          # full suite (~2 min; CI also runs it under -race)
go vet ./...
SOAK_SECONDS=600 go test -count=1 -timeout 15m -run TestSoakMemory -v ./internal/prober/
```

The soak test is opt-in; `-timeout` is mandatory because the default 10m expires
mid-run. The heap must stay flat (+8MB ceiling). This is a single-process
diagnostic; for a deployment left running for days see the
[long-term test](long-term-test.md) runbook (Linux + Windows pair).

The test layout follows Go ecosystem convention, as in prometheus/client_golang
and windows_exporter:

- Unit tests live beside the code they exercise, package by package under
  `internal/`. The root `*_test.go` files pin the deployment contract
  (`deployment_hardening_test.go`) and the README flags table, alert rules and
  Grafana dashboard (`rules_test.go`).
- The behavioral suite also lives in `internal/prober/` (`package prober_test`,
  real UDP on `127.0.0.1`, one file per behavior — accuracy, jitter, reload,
  payload, HMAC coverage, MTU, server — with shared fixtures in
  `helpers_test.go`/`blackbox_helpers_test.go` and the opt-in `soak_test.go`).
  End-to-end service/installer tests live in `test/e2e/`.

Both suites run in CI. The Windows-only behavioral tests (winsock errno
classification, DF socket options, log-DACL hardening) execute natively in the
`test-windows` job.

The Windows service e2e also runs there, both halves: install/config/uninstall
(`LPP_E2E_WINDOWS_INSTALL=1`) and the full SCM **start/stop** lifecycle plus the
credential env-delivery test (`LPP_E2E_WINDOWS=1`, both set by the workflow).

That second half was gated for a long time on a "1053 pre-dispatch" theory —
that the SCM cannot start a service of this kind on a hosted runner. When it was
finally exercised there it passed; the failures that had kept it gated were
bugs in the test (metrics auth over plaintext without
`-metrics-allow-insecure`, and a drop-series assertion that could never match a
line). If it ever fails again, read the runner log before re-gating: the test
prints a three-way diagnostic (`sc.exe start`, recovery/binary state, and a
console `-svc=run` probe) that isolates a genuine dispatch failure from a
configuration mistake.

Release binaries for Linux, macOS, and Windows are on the
[Latest Release](https://github.com/callumau/link_ping_prometheus/releases/latest)
page.

## Code Structure

```text
main.go                     — CLI entry: flags, log sink setup, service/foreground dispatch
deployment_hardening_test.go — installer/deploy artifacts pinned to the service hardening
rules_test.go               — README flags table, alert rules, dashboard lint
internal/config/
  flags.go                  — flag registration and validation
  config.go                 — startup checks, prober config, source/allowlist/metrics-auth resolution
internal/filetrust/
  filetrust.go              — trusted file reads (Lstat, O_NOFOLLOW, owner/mode, size bound)
  dacl.go                   — Windows DACL trust options and verification
  windows.go / other.go     — per-OS open and DACL hooks
internal/httpserver/
  server.go                 — /metrics, /readyz, scrape concurrency cap
  auth.go                   — Basic auth
  cert_reloader.go          — TLS certificate hot reload
internal/logging/
  sink.go                   — log sink open (OpenSink) and write-failure watcher
  rotator.go                — in-process rotating writer plus the verified open chain (OpenFile)
  open_*.go / acl_*.go      — per-OS open and DACL hooks
internal/service/
  service.go                — service install/run dispatch, install-time validation
  manager_windows.go        — Windows SCM lifecycle, install args, service runner
  manager_linux.go / manager_darwin.go / manager_other.go — systemd / launchd / portable fallback
  scavenger.go              — heap scavenger
internal/prober/
  prober.go                 — Config, protocol constants, pending-window validation
  adaptive.go               — RFC 6298 RTO estimation (AdaptiveStats)
  supervisor.go             — RunClient supervisor, hot reload, stragglers
  client.go                 — per-target UDP probe loop (echo loop, state, flush paths)
  client_reader.go          — reader goroutine, echo validation, ICMP classification
  client_metrics.go         — per-target metric handles, emission, series deletion
  targets.go                — Target, JSON decoding, LoadTargets, self-filter
  wire.go                   — frame encode/parse and HMAC-SHA256 helpers
  server.go                 — UDP echo responder: handlePacket order, client series
  server_guard.go           — allowlist, per-IP/global rate limiter, echo dup guard
  metrics.go                — Prometheus metric vars, InitMetrics, SeedMetrics
  status.go                 — /status registry (target snapshots + process memory)
  validate.go               — Target address validation (ValidateTarget)
  mtu.go                    — DF path-MTU sweep (shared search + state)
  mtu_linux.go              — IP_MTU_DISCOVER/IPV6_MTU_DISCOVER socket option
  mtu_windows.go            — Windows PMTUD with an IP_DONTFRAGMENT fallback ladder
  mtu_other.go              — sweep disabled on platforms without a DF option
  dscp_linux.go             — DSCP marking (IP_TOS/IPV6_TCLASS)
  dscp_other.go             — no-op elsewhere
  unreachable_other.go      — ICMP-derived read errnos (Unix)
  unreachable_windows.go    — ICMP-derived read errnos (winsock codes)
  adaptive_test.go          — RTO estimation, dynamic floor, backoff clamp
  client_recovery_test.go   — reader death, panic restart, write failure, dial retry
  client_retry_test.go      — dial failure retry, send-error accounting
  client_straggler_test.go  — reload stragglers: restart when wanted, purge when removed
  client_hmac_test.go       — client-side HMAC frames and the HMAC+payload offset
  hmac_coverage_test.go     — HMAC tag coverage: zero-payload equivalence, full-frame tag rules, flag parsing
  validation_test.go        — Config/target validation incl. the pending-window cap
  allowlist_test.go         — allowlist parser accepts and rejects
  unreachable_test.go       — peer-unreachable classification (Unix)
  unreachable_windows_test.go — same for winsock codes
  mtu_linux_test.go         — DF socket option applied to a v4 socket
  dscp_test.go              — DSCP socket option
  validate_dscp_test.go     — DSCP range validation
  bench_test.go             — resolve-once vs per-event label lookup, payload fill, allowlist, handlePacket / frame build+parse / rate-limiter hot paths
test/e2e/
  e2e_main_test.go          — Opt-in end-to-end harness (LPP_E2E_* gates)
  service_windows_test.go   — SCM install/start/stop lifecycle, credential env delivery
  credential_windows_test.go — Service-environment credential delivery
  service_linux_test.go     — systemd install/start/stop lifecycle
  console_test.go           — Foreground console smoke run
  deploy_windows_test.go / deploy_linux_test.go — Installer script and unit checks
```

## Contributing

Bug reports and pull requests are welcome. Before opening a PR:

```sh
go build ./... && go vet ./... && go test -count=1 -race ./...
```

The integration tests run real UDP traffic on `127.0.0.1` and take a few
minutes. Keep changes one logical commit each (Conventional Commits style:
`feat:`, `fix:`, `docs:`).

If a change touches metrics, flags, or constants, update the README table in the
same PR — docs and code drift together.
