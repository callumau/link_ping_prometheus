# Windows Service

## 1. Quick Install (MSI — Recommended)

Download the `.msi` from [Releases](https://github.com/callumau/link_ping_prometheus/releases/latest) and double-click it.

It installs cleanly as a standard Windows service (no batch or PowerShell scripts), appears in **Settings → Apps**, and starts immediately in localhost-only `/probe` mode (`127.0.0.1:2112`) with logs at `C:\ProgramData\link_ping_prometheus\logs\service.log`.

Verify it works:

```powershell
Invoke-WebRequest 'http://127.0.0.1:2112/probe?target=1.1.1.1&protocol=icmp' -UseBasicParsing
```

### Silent / Customised MSI Install

Override `SERVICE_ARGS` during silent installs (GPO, Intune, Ansible, or PowerShell):

```powershell
msiexec /i link_ping_prometheus_windows_amd64.msi /qn SERVICE_ARGS="-mode=client -target=192.0.2.10:4000 -probe-endpoint -metrics=127.0.0.1:2112 -log-file=C:\ProgramData\link_ping_prometheus\logs\service.log -svc=run"
```

## 2. Standalone `.exe` Install (Manual / Portable)

Run from an elevated PowerShell prompt:

```powershell
New-Item -ItemType Directory -Force 'C:\ProgramData\link_ping_prometheus\logs' | Out-Null
link_ping_prometheus.exe -mode=probe -metrics=127.0.0.1:2112 -log-file="C:\ProgramData\link_ping_prometheus\logs\service.log" -svc=install
sc.exe start link_ping_prometheus
Invoke-WebRequest 'http://127.0.0.1:2112/readyz' -UseBasicParsing
```

`-svc=install` validates your flags before writing the service entry (delayed auto-start, `Tcpip` + `W32Time` dependencies, and 5s restart-on-failure). Always pass `-log-file` because stdout is discarded under Windows services.

## 3. Common Customisations

### Probe a Remote UDP Echo Server (plus local `/probe`)

```powershell
link_ping_prometheus.exe -mode=client -target="192.0.2.10:4000" -probe-endpoint -metrics=127.0.0.1:2112 -log-file="C:\ProgramData\link_ping_prometheus\logs\service.log" -svc=install
```

### Add Secrets Safely (HMAC or Metrics Auth)

Never pass secrets as CLI flags. Do **not** use machine-wide environment variables (they are readable by every local user and the uninstaller does not remove them). Instead, lock the service registry key to `SYSTEM` + `Administrators` and store them in the service's `Environment` `MultiString` value:

```powershell
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\link_ping_prometheus'
$a = Get-Acl -Path $k
$a.SetSecurityDescriptorSddlForm('D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;;KA;;;SY)(A;;KA;;;BA)')
Set-Acl -Path $k -AclObject $a
Set-ItemProperty -Path $k -Name Environment -Type MultiString -Value @(
    'LINK_PING_ECHO_SECRET=<at-least-16-chars>'
)
Restart-Service link_ping_prometheus
```

*(Note: `Environment` must be a `MultiString` **value** on the service key, not a subkey. If you also set `LINK_PING_METRICS_USER`/`LINK_PING_METRICS_PASS`, include `-metrics-tls-cert`/`-metrics-tls-key` or `-metrics-allow-insecure`.)*

### Upgrade or Uninstall

- **MSI:** Run the newer `.msi` to upgrade in place (pass `SERVICE_ARGS=...` again if you customised it), or remove via **Settings → Apps**.
- **`.exe`:** Stop the service, replace `link_ping_prometheus.exe`, and start it again. To remove: `link_ping_prometheus.exe -svc=uninstall`.

## 4. Further Reading

- [Grafana Alloy & Dashboard](scraping.md) — scraping `/metrics` and `/probe`
- [Ansible deployment](ansible.md) — automated fleet rollout
- [Security & secret rotation](security.md)
- [Release signing & verification](release-signing.md)
- Legacy batch wizard: [`installer/windows/install-service.bat`](../installer/windows/install-service.bat)
