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

If scraping a remote host with Basic auth enabled, add a `basic_auth` block inside `prometheus.scrape`:

```river
  basic_auth {
    username = "monitoring"
    password = "secret"
  }
```

## Scraping `/probe` (Continuous ICMP Ping Mode)

When running `-mode=probe` (or `-probe-endpoint` on `127.0.0.1:2112`), use `discovery.relabel` to pass each target to `/probe`. Each target runs a continuous background ICMP probe loop and stops automatically after 5 minutes with no scrapes.

```river
discovery.relabel "link_ping_icmp_targets" {
  targets = [
    { "__address__" = "1.1.1.1",     "name" = "cloudflare-dns" },
    { "__address__" = "192.168.1.1", "name" = "gateway" },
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

To probe a UDP echo server via `/probe` instead, include the port in `"__address__"` (e.g. `"192.0.2.10:4000"`) and set `"__param_protocol"` to `"udp"`.

## Grafana Dashboard

Import [`grafana-dashboard.json`](../grafana-dashboard.json) (Grafana v2 dashboard format). Panels use Grafana's default Prometheus datasource and filter by `source` and `target`.

- Covers link status (`link_up`), packet loss, RTT percentiles/average, adaptive RTO, jitter, SRTT, path MTU, payload corruption, server drops, and clock skew.
- `link_up` transitions are annotated and itemised in the Link State Changes table.

[![Grafana dashboard screenshot](../.docs/screenshot01.png)](../.docs/screenshot01.png)
