# Linux (systemd)

## Step 1 — Copy the binary and unit

```sh
sudo install -m 0755 link_ping_prometheus /usr/local/bin/link_ping_prometheus
sudo install -m 0644 installer/linux/link_ping_prometheus.service /etc/systemd/system/link_ping_prometheus.service
sudo systemctl daemon-reload
```

The hardened unit runs as `User=nobody` with an empty capability set,
`ProtectSystem=strict`, `PrivateDevices`, and `time-sync.target` ordering. Edit
`User=`/`Group=` only if your distro spells the unprivileged account
differently.

## Step 2 — Configure `/etc/link_ping_prometheus.env`

Put flags in `OPTIONS` and secrets in environment variables — never on the
command line (it is visible through `/proc`):

```sh
sudo tee /etc/link_ping_prometheus.env >/dev/null <<'EOF'
OPTIONS="-mode=probe -metrics=127.0.0.1:2112"
EOF
sudo chmod 600 /etc/link_ping_prometheus.env
```

Agentless localhost ICMP `/probe` (above). For point-to-point UDP echo instead:

```sh
# UDP server (fail-closed: -allow is required)
OPTIONS="-mode=server -listen=:4000 -allow=203.0.113.5 -metrics=127.0.0.1:2112"
LINK_PING_ECHO_SECRET=<at-least-16-chars>

# UDP client
OPTIONS="-mode=client -target=192.0.2.10:4000 -source=site-b -metrics=127.0.0.1:2112"
LINK_PING_ECHO_SECRET=<at-least-16-chars>
```

Keep every flag value **space-free**: systemd word-splits the unquoted
`$OPTIONS` expansion.

## Step 3 — Enable, start and verify

```sh
sudo systemctl enable --now link_ping_prometheus
sudo systemctl status link_ping_prometheus
curl 'http://127.0.0.1:2112/probe?target=1.1.1.1&protocol=icmp'   # probe mode
curl 'http://127.0.0.1:2112/metrics'                              # UDP server/client
```

## Notes

- **NTP sync:** `-echo-secret` enforces a ±30s replay window; clocks must be
  roughly NTP-synchronized (`time-sync.target` ordering handles boot order).
- **Unprivileged ICMP:** `/probe` ICMP uses unprivileged ping sockets; ensure
  `net.ipv4.ping_group_range` covers the service group (`nobody`) if the distro
  restricts it (`sysctl net.ipv4.ping_group_range`).
- **Targets reload:** in client/both mode use an absolute `-targets` path
  (e.g. `/etc/link_ping_prometheus/targets.json`); `systemctl reload
  link_ping_prometheus` sends SIGHUP and reloads the file without a restart.
- **Metrics exposure:** `-metrics=127.0.0.1:2112` is deliberate. A wildcard bind
  (`:2112`) exposes probe topology and needs Basic auth plus TLS (or
  `-metrics-allow-insecure`) or a firewall rule.

The full hardened unit lives at
[`installer/linux/link_ping_prometheus.service`](../installer/linux/link_ping_prometheus.service).
