# Linux (`systemd`)

## 1. Install the Binary and Unit

```sh
sudo install -m 0755 link_ping_prometheus /usr/local/bin/link_ping_prometheus
sudo install -m 0644 installer/linux/link_ping_prometheus.service /etc/systemd/system/link_ping_prometheus.service
sudo systemctl daemon-reload
```

The unit runs as `nobody` with strict sandboxing and `time-sync.target` ordering. If your distro uses `nobody:nobody` instead of `nobody:nogroup`, update `Group=` in the unit file.

## 2. Configure `/etc/link_ping_prometheus.env`

Put flags in `OPTIONS` and secrets in environment variables (`chmod 600` so secrets stay private):

```sh
# Localhost-only ICMP /probe mode (simplest)
sudo tee /etc/link_ping_prometheus.env >/dev/null <<'EOF'
OPTIONS="-mode=probe -metrics=127.0.0.1:2112"
EOF
sudo chmod 600 /etc/link_ping_prometheus.env
```

Or for point-to-point UDP echo:

```sh
# UDP server (fail-closed: -allow is required)
OPTIONS="-mode=server -listen=:4000 -allow=203.0.113.5 -metrics=127.0.0.1:2112"
LINK_PING_ECHO_SECRET=<at-least-16-chars>

# UDP client
OPTIONS="-mode=client -target=192.0.2.10:4000 -source=site-b -metrics=127.0.0.1:2112"
LINK_PING_ECHO_SECRET=<at-least-16-chars>
```

Keep flag values space-free because `systemd` word-splits `$OPTIONS`.

## 3. Start and Verify

```sh
sudo systemctl enable --now link_ping_prometheus
sudo systemctl status link_ping_prometheus

curl 'http://127.0.0.1:2112/probe?target=1.1.1.1&protocol=icmp'   # probe mode
curl 'http://127.0.0.1:2112/metrics'                              # UDP server/client
```

## Notes

- **Unprivileged ICMP:** Linux ICMP probing uses unprivileged ping sockets (`net.ipv4.ping_group_range`). If ICMP returns permission errors, ensure `ping_group_range` includes `id -g nobody` (e.g. `sudo sysctl -w net.ipv4.ping_group_range="$(id -g nobody) $(id -g nobody)"`).
- **NTP sync:** `-echo-secret` enforces a ±30s replay window, so clocks should be NTP-synchronised.
- **Hot reload:** When using `-targets=/etc/link_ping_prometheus/targets.json`, run `sudo systemctl reload link_ping_prometheus` to reload without a restart.
