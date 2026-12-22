# Windows Service

## 1. Quick Install (MSI — Recommended)

Download the `.msi` from
[Releases](https://github.com/callumau/link_ping_prometheus/releases/latest)
and double-click it. It installs a hardened Windows service in localhost-only
`/probe` mode on `127.0.0.1:2112`, logs to
`C:\ProgramData\link_ping_prometheus\logs\service.log`, and appears in
**Settings → Apps** (Add/Remove Programs).

Verify it is running:

```powershell
Invoke-WebRequest 'http://127.0.0.1:2112/probe?target=1.1.1.1&protocol=icmp' -UseBasicParsing
```

Silent install with custom arguments (`SERVICE_ARGS` is the only property you
normally need to override):

```powershell
msiexec /i link_ping_prometheus_0.0.1_windows_amd64.msi /qn SERVICE_ARGS="-mode=probe -metrics=127.0.0.1:2112 -log-file=C:\ProgramData\link_ping_prometheus\logs\service.log -svc=run"
```

The MSI uses native Windows Installer tables (no `sc.exe`/`icacls.exe`
shellouts): delayed auto-start, dependencies on `Tcpip` and `W32Time`,
restart-on-failure after 5s, and ACL-hardened `C:\ProgramData\link_ping_prometheus`
and `logs` directories granting full access only to `LocalSystem` and
`Administrators`.

## 2. Standalone `.exe` Install (Manual / Portable)

```powershell
link_ping_prometheus.exe -mode=probe -metrics=127.0.0.1:2112 -log-file="C:\ProgramData\link_ping_prometheus\logs\service.log" -svc=install
sc.exe start link_ping_prometheus
Invoke-WebRequest 'http://127.0.0.1:2112/readyz' -UseBasicParsing
Invoke-WebRequest 'http://127.0.0.1:2112/metrics' -UseBasicParsing
```

`-svc=install` validates the same configuration a foreground run checks and
refuses to install a broken command line. Under the service stdout is
discarded, so always pass `-log-file`.

## 3. Common Customizations

### Probe a remote UDP echo server

```powershell
link_ping_prometheus.exe -mode=client -target="192.0.2.10:4000" -probe-endpoint -metrics=127.0.0.1:2112 -log-file="C:\ProgramData\link_ping_prometheus\logs\service.log" -svc=install
```

### Set secrets (never in service arguments)

The SCM reads a `REG_MULTI_SZ` **value** named `Environment` on the service
key. Protect the key to SYSTEM + Administrators first, then write the value:

```powershell
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\link_ping_prometheus'
$a = Get-Acl $k
$a.SetSecurityDescriptorSddlForm('D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;;KA;;;SY)(A;;KA;;;BA)')
Set-Acl -Path $k -AclObject $a
Set-ItemProperty -Path $k -Name Environment -Type MultiString -Value @(
    'LINK_PING_ECHO_SECRET=<at-least-16-chars>',
    'LINK_PING_METRICS_USER=<user>',
    'LINK_PING_METRICS_PASS=<pass>'
)
Restart-Service link_ping_prometheus
```

It is a **value**, not a subkey: an `Environment` *key* full of `REG_SZ`
values is ignored by the SCM, so the service starts with no credentials and
looks healthy. Do **not** use machine-wide variables (System Properties →
Environment Variables): every local user can read them, and the uninstaller
does not remove them. Basic-auth metrics credentials also require TLS
(`-metrics-tls-cert`/`-metrics-tls-key`) unless you pass
`-metrics-allow-insecure`.

### Upgrading and uninstalling

- **MSI:** run the newer `.msi` to upgrade in place (keep `SERVICE_ARGS` if
  customizing), or uninstall via **Settings → Apps**.
- **`.exe`:** stop the service, replace the binary, start the service; remove
  with `link_ping_prometheus.exe -svc=uninstall`.

## 4. Advanced / Enterprise Notes

- Batch wizard (ACL checks, credential prompts, escalating restart ladder):
  [`installer/windows/install-service.bat`](../installer/windows/install-service.bat)
- Fleet deployment: [Ansible](ansible.md)
- Security model and rotation runbook: [Security](security.md)
- Signing and verification: [Release signing](release-signing.md)
