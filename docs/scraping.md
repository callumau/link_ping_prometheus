# Grafana Alloy & Dashboard

A complete ready-to-use demo config (both `/metrics` and `/probe` ICMP targets) is available at [`deploy/alloy/config.alloy.example`](../deploy/alloy/config.alloy.example).

## Scraping `/metrics` (UDP Echo Targets)

This scrapes `/metrics` on `localhost:2112`, keeps only `link_*` series (dropping `go_*` and `process_*`), and forwards to your `prometheus.remote_write "default"` block.

```river
prometheus.scrape "link_ping" {
  targets = [{
    "__address__" = "127.0.0.1:2112",
  }]
  metrics_path    = "/metrics"
  scrape_interval = "1m"
  scrape_timeout  = "10s"
  forward_to      = [prometheus.relabel.link_ping_keep.receiver]
}

prometheus.relabel "link_ping_keep" {
  rule {
    source_labels = ["__name__"]
    regex         = "link_.*"
    action        = "keep"
  }
  forward_to = [prometheus.remote_write.default.receiver]
}
```

If scraping a remote host with Basic auth + TLS enabled, supply credentials via environment variables (never hardcode passwords inside `config.alloy`):

```river
  scheme = "https"
  basic_auth {
    username = sys.env("LINK_PING_METRICS_USER")
    password = sys.env("LINK_PING_METRICS_PASS")
  }
```

## Scraping `/probe` (Continuous ICMP Ping Mode)

When running `-mode=probe` (or `-probe-endpoint` on `127.0.0.1:2112`), use `discovery.relabel` to pass each target to `/probe`. Each target runs a continuous background ICMP probe loop and stops automatically after 5 minutes with no scrapes.

```river
discovery.relabel "link_ping_icmp_targets" {
  targets = [
    { "__address__" = "1.1.1.1",   "name" = "cloudflare-dns" },
    { "__address__" = "192.0.2.1", "name" = "isp-gateway" },
  ]

  rule {
    source_labels = ["__address__"]
    target_label  = "__param_target"
  }
  rule {
    source_labels = ["name"]
    target_label  = "__param_name"
  }
  rule {
    target_label = "__param_protocol"
    replacement  = "icmp"
  }
  rule {
    target_label = "__address__"
    replacement  = "127.0.0.1:2112"
  }
}

prometheus.scrape "link_ping_icmp" {
  targets         = discovery.relabel.link_ping_icmp_targets.output
  metrics_path    = "/probe"
  scrape_interval = "30s"
  scrape_timeout  = "10s"
  forward_to      = [prometheus.relabel.link_ping_keep.receiver]
}
```

To probe a UDP echo server via `/probe` instead, include the port in `"__address__"` (e.g. `"198.51.100.10:4000"`) and set `"__param_protocol"` to `"udp"`.

> **Why `/probe` beats Alloy's built-in `prometheus.exporter.blackbox` ICMP:** Alloy's embedded blackbox ICMP module sends only one ping per scrape (every 30–60 s), so it misses short brownouts and cannot report true packet-loss ratios or jitter. Driving `link_ping_prometheus /probe` from Alloy keeps the exact same centralised `config.alloy` workflow while upgrading every ICMP target to continuous 500 ms probing.

### Validate & Reload Alloy

- **Linux:** `alloy validate /etc/alloy/config.alloy && sudo systemctl reload-or-restart alloy`
- **Windows:** `& "C:\Program Files\GrafanaLabs\Alloy\alloy-windows-amd64.exe" validate "C:\Program Files\GrafanaLabs\Alloy\config.alloy"; Restart-Service Alloy`
- **macOS:** `alloy validate /opt/homebrew/etc/alloy/config.alloy && brew services restart grafana/grafana/alloy`

## Grafana Dashboards

Import **both** bundled Grafana v2 dashboards (no datasource UID edits required — panels use your default Prometheus datasource):

- [`grafana-dashboard.json`](../grafana-dashboard.json) — **Fleet Overview**: summary stat tiles, agent version table, separated P2P UDP and ICMP target tables, Path MTU, and one-click **Inspect →** drilldowns.
- [`grafana-dashboard-detail.json`](../grafana-dashboard-detail.json) — **Link Detail**: 3-state timeline (`UP`/`DEGRADED`/`DOWN`), p50/p90/p99/SRTT latency, true packet loss %, RFC 6298 adaptive RTO, jitter, Path MTU, payload corruption, server drop reasons, and clock skew.

[![Grafana dashboard screenshot](../.docs/screenshot01.png)](../.docs/screenshot01.png)
