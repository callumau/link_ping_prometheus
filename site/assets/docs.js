(() => {
  const root = document.documentElement
  const stored = localStorage.getItem('link-monitor-docs-theme')
  if (stored === 'light' || stored === 'dark') {
    root.setAttribute('data-theme', stored)
  }

  const themeBtn = document.getElementById('theme-toggle')
  const syncThemeLabel = () => {
    if (!themeBtn) return
    const isLight = root.getAttribute('data-theme') === 'light'
    themeBtn.textContent = isLight ? 'Dark' : 'Light'
    themeBtn.setAttribute('aria-label', `Switch to ${isLight ? 'dark' : 'light'} theme`)
  }
  syncThemeLabel()
  themeBtn?.addEventListener('click', () => {
    const next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light'
    root.setAttribute('data-theme', next)
    localStorage.setItem('link-monitor-docs-theme', next)
    syncThemeLabel()
  })

  // Mobile sidebar drawer
  const menuBtn = document.getElementById('menu-toggle')
  const sidebar = document.getElementById('sidebar')
  menuBtn?.addEventListener('click', () => sidebar?.classList.toggle('open'))
  sidebar?.addEventListener('click', e => {
    if (e.target.closest('a')) sidebar.classList.remove('open')
  })

  // Synchronised OS / mode tabs (remembers user's preferred OS across tab groups)
  const OS_KEY = 'link-monitor-docs-os'
  const osListeners = []
  const activateTab = (group, tabId) => {
    group.querySelectorAll(':scope > .tab-bar > .tab-btn').forEach(btn => {
      const active = btn.dataset.tab === tabId
      btn.classList.toggle('active', active)
      btn.setAttribute('aria-selected', String(active))
    })
    group.querySelectorAll(':scope > .tab-panel').forEach(panel => {
      panel.classList.toggle('active', panel.dataset.tab === tabId)
    })
  }
  const setPreferredOS = id => {
    localStorage.setItem(OS_KEY, id)
    document.querySelectorAll('.tabs[data-sync="os"]').forEach(g => {
      if (g.querySelector(`:scope > .tab-bar > .tab-btn[data-tab="${id}"]`)) {
        activateTab(g, id)
      }
    })
    osListeners.forEach(fn => fn(id))
  }

  const savedOS = localStorage.getItem(OS_KEY)
  document.querySelectorAll('.tabs').forEach(group => {
    const btns = Array.from(group.querySelectorAll(':scope > .tab-bar > .tab-btn'))
    if (!btns.length) return
    const isOS = group.dataset.sync === 'os'
    const initial = (isOS && savedOS && btns.some(b => b.dataset.tab === savedOS))
      ? savedOS
      : btns[0].dataset.tab
    activateTab(group, initial)

    btns.forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.tab
        if (isOS) {
          setPreferredOS(id)
        } else {
          activateTab(group, id)
        }
      })
    })
  })

  // Copy buttons for every code block
  document.querySelectorAll('pre').forEach(pre => {
    const code = pre.querySelector('code')
    if (!code) return
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'copy-btn'
    btn.textContent = 'Copy'
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(code.textContent || '')
        btn.textContent = 'Copied ✓'
        btn.classList.add('copied')
        setTimeout(() => {
          btn.textContent = 'Copy'
          btn.classList.remove('copied')
        }, 1400)
      } catch {
        btn.textContent = 'Failed'
      }
    })
    pre.appendChild(btn)
  })

  // Scroll-spy for right-hand "On this page" TOC
  const tocLinks = Array.from(document.querySelectorAll('.toc a[href^="#"]'))
  if (tocLinks.length && 'IntersectionObserver' in window) {
    const headingMap = new Map()
    tocLinks.forEach(link => {
      const target = document.querySelector(link.getAttribute('href'))
      if (target) headingMap.set(target, link)
    })
    const setActiveToc = link => {
      tocLinks.forEach(l => l.classList.toggle('active', l === link))
    }
    const observer = new IntersectionObserver(entries => {
      const visible = entries
        .filter(e => e.isIntersecting)
        .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)
      if (visible.length) {
        const link = headingMap.get(visible[0].target)
        if (link) setActiveToc(link)
      }
    }, { rootMargin: '-72px 0px -65% 0px', threshold: 0 })
    headingMap.forEach((_, el) => observer.observe(el))
  }

  // Screenshot zoom lightbox
  const lightbox = document.createElement('div')
  lightbox.className = 'modal-backdrop'
  lightbox.setAttribute('role', 'dialog')
  lightbox.setAttribute('aria-label', 'Enlarged screenshot')
  const lbImg = document.createElement('img')
  lbImg.className = 'lightbox-img'
  lightbox.appendChild(lbImg)
  document.body.appendChild(lightbox)
  lightbox.addEventListener('click', () => lightbox.classList.remove('open'))
  document.querySelectorAll('.figure img').forEach(img => {
    img.addEventListener('click', () => {
      lbImg.src = img.src
      lbImg.alt = img.alt
      lightbox.classList.add('open')
    })
  })

  // Interactive Setup Command & Config Builder (getting-started.html)
  const builder = document.getElementById('setup-builder')
  if (builder) {
    const elPattern = builder.querySelector('#b-pattern')
    const elOS = builder.querySelector('#b-os')
    const elSource = builder.querySelector('#b-source')
    const elPeerName = builder.querySelector('#b-peer-name')
    const elPeerIP = builder.querySelector('#b-peer-ip')
    const elLocalIP = builder.querySelector('#b-local-ip')
    const elPayload = builder.querySelector('#b-payload')
    const elProbe = builder.querySelector('#b-probe')
    const elCheck = builder.querySelector('#b-check')
    const elWarn = builder.querySelector('#b-warn')
    const outCmds = builder.querySelector('#b-out-cmds')
    const outTargets = builder.querySelector('#b-out-targets')
    const outAlloy = builder.querySelector('#b-out-alloy')
    const outWhy = builder.querySelector('#b-out-why')

    if (savedOS && ['windows', 'linux', 'macos'].includes(savedOS)) {
      elOS.value = savedOS
    }
    osListeners.push(os => {
      if (['windows', 'linux', 'macos'].includes(os) && elOS.value !== os) {
        elOS.value = os
        renderBuilder()
      }
    })
    elOS.addEventListener('change', () => setPreferredOS(elOS.value))

    const outBtns = Array.from(builder.querySelectorAll('.builder-out-btn'))
    const outPanels = Array.from(builder.querySelectorAll('.builder-panel'))
    outBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.panel
        outBtns.forEach(b => b.classList.toggle('active', b === btn))
        outPanels.forEach(p => p.classList.toggle('active', p.dataset.panel === id))
      })
    })

    const cleanName = (v, fallback) => {
      const s = (v || '').trim().replace(/[^A-Za-z0-9_-]/g, '').replace(/^-+/, '')
      return s.slice(0, 48) || fallback
    }
    const cleanHost = (v, fallback) => {
      const s = (v || '').trim()
        .replace(/^\[(.*)\]$/, '$1')
        .replace(/[^A-Za-z0-9.:-]/g, '')
        .replace(/^-+/, '')
      return s || fallback
    }
    const isIPLiteral = s => {
      // IPv4 dotted quad or IPv6 hex/colon literal (basic client-side check)
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) {
        return s.split('.').every(o => Number(o) >= 0 && Number(o) <= 255)
      }
      return s.includes(':') && /^[0-9a-fA-F:]+$/.test(s)
    }
    const hostPort = (host, port) => {
      if (host.includes(':') && !host.startsWith('[')) return `[${host}]:${port}`
      return `${host}:${port}`
    }
    const winSecretBlock = () =>
      `$k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\link_ping_prometheus'\n` +
      `$acl = Get-Acl -LiteralPath $k\n` +
      `$acl.SetSecurityDescriptorSddlForm('D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;;KA;;;SY)(A;;KA;;;BA)')\n` +
      `Set-Acl -LiteralPath $k -AclObject $acl\n` +
      `Set-ItemProperty -Path $k -Name Environment -Type MultiString -Value @('LINK_PING_ECHO_SECRET=<PASTE_SECRET>')`

    function renderBuilder() {
      const rawInputs = [elSource.value, elPeerName.value, elPeerIP.value, elLocalIP.value].join(' ')
      const hadUnsafe = /[`$;|&<>'"\\\s\[\]]/.test(rawInputs.trim()) || /(^|\s)-/.test(rawInputs.trim())

      const pattern = elPattern.value
      const os = elOS.value
      const source = cleanName(elSource.value, 'syd-dc-01')
      const peerName = cleanName(elPeerName.value, 'mel-dc-01')
      const peerIP = cleanHost(elPeerIP.value, pattern === 'icmp-single' || pattern === 'icmp-probe' ? '1.1.1.1' : '198.51.100.11')
      const localIP = cleanHost(elLocalIP.value, '198.51.100.10')
      const needsAllowIP = pattern === 'p2p' || pattern === 'hybrid'
      const nonIPPeer = needsAllowIP && !isIPLiteral(peerIP)

      if (hadUnsafe || nonIPPeer) {
        elWarn.textContent = nonIPPeer
          ? 'Note: -allow requires an IP literal (not a hostname). Replace Remote Peer IP with the peer\'s IPv4/IPv6 address before running.'
          : 'Shell/PowerShell metacharacters, brackets, leading dashes, or spaces were stripped automatically to keep generated commands safe.'
        elWarn.classList.add('show')
      } else {
        elWarn.classList.remove('show')
      }

      const usePayload = elPayload.checked
      const useProbe = elProbe.checked || pattern === 'icmp-probe'
      const useCheck = elCheck.checked

      const payloadFlag = usePayload ? ' -payload=128' : ''
      const probeFlag = (elProbe.checked && pattern !== 'icmp-probe') ? ' -probe-endpoint' : ''
      const peerAddr = hostPort(peerIP, 4000)

      let cmds = ''
      let targetsJSON = ''
      let why = ''

      if (pattern === 'p2p') {
        targetsJSON = `// Not required for a single P2P UDP link — -target=${peerAddr} is passed directly.\n// Switch pattern to "Hybrid (P2P UDP + ICMP)" if you want a multi-target targets.json file.`
        why = `Configures authenticated Point-to-Point UDP echo between ${source} (${localIP}) and ${peerName} (${peerIP}) with a fail-closed -allow list, full-frame HMAC-SHA256 via environment variable, and localhost-only /metrics.`
        if (os === 'linux') {
          const checkLine = useCheck
            ? `\n# Dry-run validate before starting the service\nLINK_PING_ECHO_SECRET="<PASTE_SECRET>" /usr/local/bin/link_ping_prometheus -check-config \\\n  -mode=both -listen=:4000 -allow="${peerIP}" -target="${peerAddr}" -source="${source}"${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112\n`
            : ''
          cmds = `# 1. Generate one shared 32-byte HMAC secret (use the exact same value on both hosts)\nopenssl rand -hex 32\n\n# 2. On ${source} (${localIP}): open UDP/4000 strictly from ${peerIP}\nsudo ufw allow from '${peerIP}' to any port 4000 proto udp\n${checkLine}\n# 3. Write protected (0600) systemd environment file\nsudo tee /etc/link_ping_prometheus.env >/dev/null <<'EOF'\nOPTIONS="-mode=both -listen=:4000 -allow=${peerIP} -target=${peerAddr} -source=${source}${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112"\nLINK_PING_ECHO_SECRET=<PASTE_SECRET>\nEOF\nsudo chmod 600 /etc/link_ping_prometheus.env\nsudo systemctl enable --now link_ping_prometheus\n\n# 4. On ${peerName} (${peerIP}): mirror with -allow=${localIP} -target=${hostPort(localIP, 4000)} -source=${peerName}\n# 5. Verify live version & link_up\ncurl -s http://127.0.0.1:2112/status`
        } else if (os === 'windows') {
          const checkLine = useCheck
            ? `\n# Dry-run validate before installing into Windows SCM\n$env:LINK_PING_ECHO_SECRET = '<PASTE_SECRET>'\n& $exe -check-config -mode=both -listen=:4000 -allow='${peerIP}' -target='${peerAddr}' -source='${source}'${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112\nRemove-Item Env:LINK_PING_ECHO_SECRET\n`
            : ''
          cmds = `# 1. Generate one shared 32-byte HMAC secret (elevated PowerShell)\n$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Fill($b)\n($b | ForEach-Object { $_.ToString('x2') }) -join ''\n\n# 2. Open UDP/4000 strictly from ${peerIP}\nNew-NetFirewallRule -DisplayName "Link Monitor UDP Echo" -Direction Inbound -Protocol UDP -LocalPort 4000 -RemoteAddress '${peerIP}' -Action Allow\n\n$exe = "C:\\Program Files\\link_ping_prometheus\\link_ping_prometheus.exe"\n$log = "C:\\ProgramData\\link_ping_prometheus\\logs\\service.log"\n${checkLine}\n# 3. Install hardened service (credentials live only in protected SCM Environment)\n& $exe -mode=both -listen=:4000 -allow='${peerIP}' -target='${peerAddr}' -source='${source}'${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112 -log-file="$log" -svc=install\n\n${winSecretBlock()}\n\nStart-Service link_ping_prometheus\nInvoke-RestMethod http://127.0.0.1:2112/status`
        } else {
          const checkLine = useCheck
            ? `/usr/local/bin/link_ping_prometheus -check-config -mode=both -listen=:4000 -allow="${peerIP}" -target="${peerAddr}" -source="${source}"${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112\n`
            : ''
          cmds = `# 1. Generate a shared 32-byte HMAC secret (use same secret on both hosts)\nopenssl rand -hex 32\n\n# 2. Validate and start on ${source}\nexport LINK_PING_ECHO_SECRET="<PASTE_SECRET>"\n${checkLine}/usr/local/bin/link_ping_prometheus -mode=both -listen=:4000 -allow="${peerIP}" -target="${peerAddr}" -source="${source}"${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112`
        }
      } else if (pattern === 'hybrid') {
        targetsJSON = JSON.stringify([
          { name: peerName, address: peerAddr, protocol: 'udp' },
          { name: 'isp-gateway', address: '192.0.2.1', protocol: 'icmp', interval: '1s', timeout: '2s' },
          { name: 'cloudflare-dns', address: '1.1.1.1', protocol: 'icmp', interval: '1s', timeout: '2s' },
        ], null, 2)
        why = `Runs one service on ${source} combining authenticated P2P UDP probing to ${peerName} with continuous agentless ICMP fallback to upstream gateways/DNS, with zero-downtime targets.json hot reload.`
        if (os === 'linux') {
          const checkLine = useCheck
            ? `LINK_PING_ECHO_SECRET="<PASTE_SECRET>" /usr/local/bin/link_ping_prometheus -check-config \\\n  -mode=both -listen=:4000 -allow="${peerIP}" -targets=/etc/link_ping/targets.json -targets-reload-interval=30s -source="${source}"${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112\n`
            : ''
          cmds = `# 1. Generate a shared 32-byte HMAC secret (use same secret on ${peerName})\nopenssl rand -hex 32\n\n# 2. Enable unprivileged ICMP sockets for nobody and open UDP/4000 from ${peerIP}\necho "net.ipv4.ping_group_range = 0 2147483647" | sudo tee /etc/sysctl.d/99-link-ping-icmp.conf\nsudo sysctl --system\nsudo ufw allow from '${peerIP}' to any port 4000 proto udp\n\n# 3. Save the targets.json tab into /etc/link_ping/targets.json (chmod 644, owned by root)\nsudo install -d -m 0755 /etc/link_ping\n${checkLine}\n# 4. Configure systemd environment file\nsudo tee /etc/link_ping_prometheus.env >/dev/null <<'EOF'\nOPTIONS="-mode=both -listen=:4000 -allow=${peerIP} -targets=/etc/link_ping/targets.json -targets-reload-interval=30s -source=${source}${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112"\nLINK_PING_ECHO_SECRET=<PASTE_SECRET>\nEOF\nsudo chmod 600 /etc/link_ping_prometheus.env\nsudo systemctl enable --now link_ping_prometheus`
        } else if (os === 'windows') {
          const checkLine = useCheck
            ? `\n# Dry-run validate before installing into Windows SCM\n$env:LINK_PING_ECHO_SECRET = '<PASTE_SECRET>'\n& $exe -check-config -mode=both -listen=:4000 -allow='${peerIP}' -targets="$cfg" -targets-reload-interval=30s -source='${source}'${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112\nRemove-Item Env:LINK_PING_ECHO_SECRET\n`
            : ''
          cmds = `# 1. Generate one shared 32-byte HMAC secret (use same secret on ${peerName})\n$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Fill($b)\n($b | ForEach-Object { $_.ToString('x2') }) -join ''\n\n# 2. Open UDP/4000 strictly from ${peerIP}\nNew-NetFirewallRule -DisplayName "Link Monitor UDP Echo" -Direction Inbound -Protocol UDP -LocalPort 4000 -RemoteAddress '${peerIP}' -Action Allow\n\n# 3. Save targets.json tab to C:\\ProgramData\\link_ping_prometheus\\targets.json (SYSTEM/Admins owned)\n$exe = "C:\\Program Files\\link_ping_prometheus\\link_ping_prometheus.exe"\n$cfg = "C:\\ProgramData\\link_ping_prometheus\\targets.json"\n$log = "C:\\ProgramData\\link_ping_prometheus\\logs\\service.log"\n${checkLine}\n# 4. Install hardened service and store HMAC secret in protected SCM Environment\n& $exe -mode=both -listen=:4000 -allow='${peerIP}' -targets="$cfg" -targets-reload-interval=30s -source='${source}'${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112 -log-file="$log" -svc=install\n\n${winSecretBlock()}\n\nStart-Service link_ping_prometheus\nInvoke-RestMethod http://127.0.0.1:2112/status`
        } else {
          const checkLine = useCheck
            ? `/usr/local/bin/link_ping_prometheus -check-config -mode=both -listen=:4000 -allow="${peerIP}" -targets=./targets.json -targets-reload-interval=30s -source="${source}"${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112\n`
            : ''
          cmds = `# 1. Generate a shared 32-byte HMAC secret (use same secret on ${peerName})\nopenssl rand -hex 32\n\n# 2. Validate and start on ${source}\nexport LINK_PING_ECHO_SECRET="<PASTE_SECRET>"\n${checkLine}/usr/local/bin/link_ping_prometheus -mode=both -listen=:4000 -allow="${peerIP}" -targets=./targets.json -targets-reload-interval=30s -source="${source}"${payloadFlag}${probeFlag} -metrics=127.0.0.1:2112`
        }
      } else if (pattern === 'icmp-probe') {
        targetsJSON = `// No targets.json needed in -mode=probe — Grafana Alloy supplies targets dynamically via /probe?target=...&protocol=icmp.`
        why = `Runs localhost-only /probe mode on ${source}. Grafana Alloy drives continuous 500ms ICMP loops for any target in config.alloy and automatically evicts idle loops after 5 minutes.`
        if (os === 'linux') {
          const checkLine = useCheck ? `/usr/local/bin/link_ping_prometheus -check-config -mode=probe -source="${source}" -metrics=127.0.0.1:2112\n` : ''
          cmds = `echo "net.ipv4.ping_group_range = 0 2147483647" | sudo tee /etc/sysctl.d/99-link-ping-icmp.conf\nsudo sysctl --system\n${checkLine}sudo tee /etc/link_ping_prometheus.env >/dev/null <<'EOF'\nOPTIONS="-mode=probe -source=${source} -metrics=127.0.0.1:2112"\nEOF\nsudo chmod 600 /etc/link_ping_prometheus.env\nsudo systemctl enable --now link_ping_prometheus\n\n# Smoke-test continuous ICMP probing\ncurl -s 'http://127.0.0.1:2112/probe?target=${peerIP}&protocol=icmp&name=${peerName}' | grep -E '^link_(up|rtt_srtt)'`
        } else if (os === 'windows') {
          const checkLine = useCheck
            ? `& $exe -check-config -mode=probe -source='${source}' -metrics=127.0.0.1:2112\n`
            : ''
          cmds = `# Configure Windows service in -mode=probe on 127.0.0.1:2112 with -source=${source}\n$exe = "C:\\Program Files\\link_ping_prometheus\\link_ping_prometheus.exe"\n$log = "C:\\ProgramData\\link_ping_prometheus\\logs\\service.log"\n${checkLine}& $exe -mode=probe -source='${source}' -metrics=127.0.0.1:2112 -log-file="$log" -svc=install\nStart-Service link_ping_prometheus\n\n# Smoke-test continuous ICMP probing:\n(Invoke-WebRequest 'http://127.0.0.1:2112/probe?target=${peerIP}&protocol=icmp&name=${peerName}' -UseBasicParsing).Content`
        } else {
          const checkLine = useCheck ? `/usr/local/bin/link_ping_prometheus -check-config -mode=probe -source="${source}" -metrics=127.0.0.1:2112\n` : ''
          cmds = `${checkLine}/usr/local/bin/link_ping_prometheus -mode=probe -source="${source}" -metrics=127.0.0.1:2112 &\nsleep 1\ncurl -s 'http://127.0.0.1:2112/probe?target=${peerIP}&protocol=icmp&name=${peerName}' | grep -E '^link_(up|rtt_srtt)'`
        }
      } else {
        targetsJSON = `// Single-target ICMP one-liner uses -target=${peerIP} -target-protocol=icmp (no JSON file required).`
        why = `Starts an immediate, unprivileged continuous ICMP probe loop to ${peerIP} using -target-protocol=icmp — ideal for quick link diagnostics without editing JSON or setting up /probe.`
        const bin = os === 'windows' ? '.\\link_ping_prometheus.exe' : '/usr/local/bin/link_ping_prometheus'
        const q = os === 'windows' ? "'" : '"'
        const checkLine = useCheck ? `${bin} -check-config -mode=client -target=${q}${peerIP}${q} -target-protocol=icmp -source=${q}${source}${q} -interval=1s${probeFlag} -metrics=127.0.0.1:2112\n` : ''
        cmds = `${checkLine}${bin} -mode=client -target=${q}${peerIP}${q} -target-protocol=icmp -source=${q}${source}${q} -interval=1s${probeFlag} -metrics=127.0.0.1:2112`
      }

      const alloyBlocks = []
      if (pattern !== 'icmp-probe') {
        alloyBlocks.push(`prometheus.scrape "link_ping" {\n  targets         = [{ "__address__" = "127.0.0.1:2112" }]\n  metrics_path    = "/metrics"\n  scrape_interval = "30s"\n  forward_to      = [prometheus.relabel.link_ping_keep.receiver]\n}`)
      }
      if (useProbe) {
        alloyBlocks.push(`discovery.relabel "link_ping_icmp_targets" {\n  targets = [\n    { "__address__" = "${pattern === 'icmp-probe' ? peerIP : '1.1.1.1'}", "name" = "${pattern === 'icmp-probe' ? peerName : 'cloudflare-dns'}" },\n    { "__address__" = "8.8.8.8", "name" = "google-dns" },\n  ]\n  rule { source_labels = ["__address__"]; target_label = "__param_target" }\n  rule { source_labels = ["name"];        target_label = "__param_name" }\n  rule { target_label = "__param_protocol"; replacement = "icmp" }\n  rule { target_label = "__address__";      replacement = "127.0.0.1:2112" }\n}\n\nprometheus.scrape "link_ping_icmp" {\n  targets         = discovery.relabel.link_ping_icmp_targets.output\n  metrics_path    = "/probe"\n  scrape_interval = "30s"\n  forward_to      = [prometheus.relabel.link_ping_keep.receiver]\n}`)
      }
      alloyBlocks.push(`prometheus.relabel "link_ping_keep" {\n  rule { source_labels = ["__name__"]; regex = "link_.*"; action = "keep" }\n  rule { target_label = "instance"; replacement = "${source}" }\n  forward_to = [prometheus.remote_write.default.receiver]\n}`)

      outCmds.textContent = cmds
      outTargets.textContent = targetsJSON
      outAlloy.textContent = alloyBlocks.join('\n\n')
      outWhy.textContent = why
    }

    ;[elPattern, elOS, elSource, elPeerName, elPeerIP, elLocalIP, elPayload, elProbe, elCheck].forEach(el => {
      el.addEventListener('input', renderBuilder)
      el.addEventListener('change', renderBuilder)
    })
    renderBuilder()
  }

  // Instant search index across every docs page
  const INDEX = [
    { title: 'Overview & Why UDP Echo', page: 'index.html', desc: 'True packet loss without TCP retransmissions, UDP-first with ICMP fallback, Fleet Overview screenshot.' },
    { title: 'Interactive Setup Command & Config Builder', page: 'getting-started.html#builder', desc: 'Generate custom Windows, Linux, and macOS commands, targets.json, and config.alloy for your exact site and peer IPs.' },
    { title: 'Quick Start: Windows, Linux & macOS', page: 'getting-started.html#install', desc: 'Copy-paste install and Cosign/SLSA verification commands for Windows (MSI & .exe), Linux (systemd), and macOS (launchd).' },
    { title: 'Point-to-Point UDP Link Setup', page: 'getting-started.html#p2p-udp', desc: 'Most accurate mode: echo server + client with HMAC-SHA256 secret, fail-closed -allow, and firewall commands.' },
    { title: 'Agentless ICMP Fallback & One-Liner Setup', page: 'getting-started.html#icmp-fallback', desc: 'Monitor routers, gateways, and ISPs with /probe, targets.json, or -target-protocol=icmp.' },
    { title: 'Combined Hybrid (UDP + ICMP) Setup', page: 'getting-started.html#hybrid-setup', desc: 'Run authenticated P2P UDP links and continuous ICMP fallback side by side on one lightweight binary.' },
    { title: 'Verify Everything Works (Healthy Output Checklist)', page: 'getting-started.html#verify-checklist', desc: 'Check /healthz, /readyz, /status, /metrics, and /probe outputs to confirm link_up, Path MTU, and zero HMAC drops.' },
    { title: 'Grafana Alloy Setup (Scrape & ICMP)', page: 'alloy-and-grafana.html', desc: 'Install and configure Grafana Alloy on Windows, Linux, and macOS to scrape /metrics, drive /probe ICMP, or compare blackbox ICMP.' },
    { title: 'Grafana Dashboards Tour & Screenshots', page: 'alloy-and-grafana.html#dashboards', desc: 'Annotated Fleet Overview and Link Detail (UDP + ICMP) dashboards, import steps, and alert rules.' },
    { title: 'Prometheus Alert Rules', page: 'alloy-and-grafana.html#alerts', desc: 'Load rules/link-monitor.yml for LinkDown, HighPacketLoss, PathMtuDropped, clock skew, and dead-source alerts.' },
    { title: 'Updating & Rollback (Windows, Linux, macOS)', page: 'operations.html#updating', desc: 'Safe upgrade commands with Cosign and SLSA verification, -version checks, and instant rollback.' },
    { title: 'Dry-Run Config Validation (-check-config) & Triage', page: 'operations.html#triage', desc: 'Validate flags, targets.json, TLS certs, and allowlists offline with -check-config and inspect /status.' },
    { title: 'Zero-Downtime HMAC Secret Rotation', page: 'operations.html#secret-rotation', desc: 'Rotate LINK_PING_ECHO_SECRET across servers and clients using -echo-secret-old without dropping probes.' },
    { title: 'Hot Reload, Health Endpoints & MTU Sweeps', page: 'operations.html#day-two', desc: 'SIGHUP and -targets-reload-interval, /healthz, /readyz, /status (with version), DF-bit Path MTU discovery, and memory tuning.' },
    { title: 'Troubleshooting Guide', page: 'operations.html#troubleshooting', desc: 'Fixes for Linux ping_group_range, Windows Firewall, NTP clock skew, NAT timeouts, CoPP, and PMTUD blackholes.' },
    { title: 'Architecture, Wire Protocol, Benchmarks & PromQL', page: 'architecture.html', desc: '24/32-byte UDP frame layout, 0 allocs/op server & HMAC benchmarks, RFC 6298 adaptive RTO, RFC 3550 jitter, and PromQL recipes.' },
    { title: 'Security & Hardening Checklist', page: 'security.html', desc: 'Fail-closed allowlists, full-frame HMAC-SHA256, sequence window filter, atomic RENAME_NOREPLACE logs, /probe SSRF controls, and operator checklist.' },
    { title: 'CLI Flags, Environment & Metrics Reference', page: 'reference.html', desc: 'Complete CLI flag reference (-version, -check-config, -target-protocol, etc.), environment variables, and Prometheus metrics.' },
  ]

  const searchModal = document.createElement('div')
  searchModal.className = 'modal-backdrop'
  searchModal.setAttribute('role', 'dialog')
  searchModal.setAttribute('aria-label', 'Search documentation')
  searchModal.innerHTML = `
    <div class="search-box">
      <input class="search-input" type="search" placeholder="Search Link Monitor docs (e.g. builder, Alloy, ICMP, check-config, HMAC)..." aria-label="Search documentation">
      <div class="search-results"></div>
    </div>
  `
  document.body.appendChild(searchModal)
  const searchInput = searchModal.querySelector('.search-input')
  const searchResults = searchModal.querySelector('.search-results')
  let selectedIdx = 0

  const syncSelection = () => {
    const items = Array.from(searchResults.querySelectorAll('.search-item'))
    if (!items.length) return
    selectedIdx = Math.max(0, Math.min(selectedIdx, items.length - 1))
    items.forEach((el, i) => el.classList.toggle('selected', i === selectedIdx))
    items[selectedIdx].scrollIntoView({ block: 'nearest' })
  }

  const renderResults = q => {
    const query = q.trim().toLowerCase()
    const hits = query
      ? INDEX.filter(i => `${i.title} ${i.desc}`.toLowerCase().includes(query))
      : INDEX
    selectedIdx = 0
    searchResults.innerHTML = hits.length
      ? hits.map((i, idx) => `<a class="search-item${idx === 0 ? ' selected' : ''}" href="${i.page}"><strong>${i.title}</strong><small>${i.desc}</small></a>`).join('')
      : '<p style="padding:12px;color:var(--text-muted);margin:0;">No matching guides found.</p>'
  }

  const openSearch = () => {
    renderResults('')
    searchModal.classList.add('open')
    searchInput.value = ''
    setTimeout(() => searchInput.focus(), 20)
  }

  document.getElementById('search-trigger')?.addEventListener('click', openSearch)
  searchModal.addEventListener('click', e => {
    if (e.target === searchModal) searchModal.classList.remove('open')
  })
  searchInput.addEventListener('input', e => renderResults(e.target.value))
  searchInput.addEventListener('keydown', e => {
    const items = searchResults.querySelectorAll('.search-item')
    if (!items.length) return
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      selectedIdx = (selectedIdx + 1) % items.length
      syncSelection()
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      selectedIdx = (selectedIdx - 1 + items.length) % items.length
      syncSelection()
    } else if (e.key === 'Enter' && items[selectedIdx]) {
      e.preventDefault()
      window.location.href = items[selectedIdx].getAttribute('href')
    }
  })
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault()
      openSearch()
    } else if (e.key === 'Escape') {
      searchModal.classList.remove('open')
      lightbox.classList.remove('open')
    }
  })
})()
