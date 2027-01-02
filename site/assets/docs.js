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
          localStorage.setItem(OS_KEY, id)
          document.querySelectorAll('.tabs[data-sync="os"]').forEach(g => {
            if (g.querySelector(`:scope > .tab-bar > .tab-btn[data-tab="${id}"]`)) {
              activateTab(g, id)
            }
          })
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
        btn.textContent = 'Copied'
        setTimeout(() => { btn.textContent = 'Copy' }, 1400)
      } catch {
        btn.textContent = 'Failed'
      }
    })
    pre.appendChild(btn)
  })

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

  // Instant search index across every docs page
  const INDEX = [
    { title: 'Overview & Why UDP Echo', page: 'index.html', desc: 'True packet loss without TCP retransmissions, UDP-first with ICMP fallback, Fleet Overview screenshot.' },
    { title: 'Quick Start: Windows, Linux & macOS', page: 'getting-started.html', desc: 'Copy-paste install and verification commands for Windows (MSI & .exe), Linux (systemd), and macOS (launchd).' },
    { title: 'Point-to-Point UDP Link Setup', page: 'getting-started.html#p2p-udp', desc: 'Most accurate mode: echo server + client with HMAC-SHA256 secret, fail-closed -allow, and firewall commands.' },
    { title: 'Agentless ICMP Fallback Setup', page: 'getting-started.html#icmp-fallback', desc: 'Monitor routers, gateways, and ISPs where you cannot install an echo server using /probe or targets.json.' },
    { title: 'Combined Hybrid (UDP + ICMP) Setup', page: 'getting-started.html#hybrid-setup', desc: 'Run authenticated P2P UDP links and on-demand ICMP /probe side by side on one lightweight binary.' },
    { title: 'Grafana Alloy Setup (Scrape & ICMP)', page: 'alloy-and-grafana.html', desc: 'Install and configure Grafana Alloy on Windows, Linux, and macOS to scrape /metrics, drive /probe ICMP, or run blackbox ICMP.' },
    { title: 'Grafana Dashboards Tour & Screenshots', page: 'alloy-and-grafana.html#dashboards', desc: 'Annotated Fleet Overview and Link Detail (UDP + ICMP) dashboards, import steps, and alert rules.' },
    { title: 'Prometheus Alert Rules', page: 'alloy-and-grafana.html#alerts', desc: 'Load rules/link-monitor.yml for LinkDown, HighPacketLoss, PathMtuDropped, clock skew, and dead-source alerts.' },
    { title: 'Updating & Rollback (Windows, Linux, macOS)', page: 'operations.html#updating', desc: 'Safe upgrade commands with Cosign and SLSA provenance verification across MSI, systemd, launchd, Docker, and Ansible.' },
    { title: 'Zero-Downtime HMAC Secret Rotation', page: 'operations.html#secret-rotation', desc: 'Rotate LINK_PING_ECHO_SECRET across servers and clients using -echo-secret-old without dropping probes.' },
    { title: 'Hot Reload, Health Endpoints & MTU Sweeps', page: 'operations.html#day-two', desc: 'SIGHUP and -targets-reload-interval, /healthz, /readyz, /status, DF-bit Path MTU discovery, and memory tuning.' },
    { title: 'Troubleshooting Guide', page: 'operations.html#troubleshooting', desc: 'Fixes for Linux ping_group_range, Windows Firewall, NTP clock skew, NAT timeouts, and asymmetric paths.' },
    { title: 'Architecture, Wire Protocol & PromQL', page: 'architecture.html', desc: '24/32-byte UDP frame layout, RFC 6298 adaptive RTO, RFC 3550 jitter, metrics balance invariant, and PromQL recipes.' },
    { title: 'Security & Hardening Checklist', page: 'security.html', desc: 'Fail-closed allowlists, full-frame HMAC-SHA256, ±30s replay guard, /probe SSRF controls, file provenance, and Windows/Linux hardening.' },
    { title: 'CLI Flags, Environment & Metrics Reference', page: 'reference.html', desc: 'Complete CLI flag reference, environment variables, Prometheus metric definitions, and targets.json schema.' },
  ]

  const searchModal = document.createElement('div')
  searchModal.className = 'modal-backdrop'
  searchModal.setAttribute('role', 'dialog')
  searchModal.setAttribute('aria-label', 'Search documentation')
  searchModal.innerHTML = `
    <div class="search-box">
      <input class="search-input" type="search" placeholder="Search Link Monitor docs (e.g. Alloy, ICMP, Windows, HMAC, updating)..." aria-label="Search documentation">
      <div class="search-results"></div>
    </div>
  `
  document.body.appendChild(searchModal)
  const searchInput = searchModal.querySelector('.search-input')
  const searchResults = searchModal.querySelector('.search-results')

  const renderResults = q => {
    const query = q.trim().toLowerCase()
    const hits = query
      ? INDEX.filter(i => `${i.title} ${i.desc}`.toLowerCase().includes(query))
      : INDEX
    searchResults.innerHTML = hits.length
      ? hits.map(i => `<a class="search-item" href="${i.page}"><strong>${i.title}</strong><small>${i.desc}</small></a>`).join('')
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
