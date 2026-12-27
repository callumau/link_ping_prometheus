package prober

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// ProbeManagerConfig configures the on-demand /probe probe manager.
type ProbeManagerConfig struct {
	BaseConfig Config        // Source, Adaptive, BaseInterval, BaseTimeout, EchoSecret, ReconnectInterval, DSCP, Payload, HmacCoverage, MTUSweep, Status
	IdleTTL    time.Duration // default 5*time.Minute
	MaxTargets int           // default 256
	Warmup     time.Duration // default 1*time.Second (0 disables)
	Allow      *Allowlist    // optional CIDR/IP allowlist; nil or empty allows any valid target
}

type probeKey struct {
	protocol Protocol
	address  string
	name     string
}

type probeEntry struct {
	key         probeKey
	statusName  string
	reg         *prometheus.Registry
	firstEcho   chan struct{}
	lastScraped atomic.Int64
	inFlight    atomic.Int32
	cancel      context.CancelFunc
	done        chan struct{}
}

// ProbeManager runs on-demand probe loops with idle-TTL eviction.
type ProbeManager struct {
	mgrCtx     context.Context
	mgrCancel  context.CancelFunc
	baseCfg    Config
	idleTTL    time.Duration
	maxTargets int
	warmup     time.Duration
	allow      *Allowlist

	mu           sync.Mutex
	entries      map[probeKey]*probeEntry
	sweepDone    chan struct{}
	nextStatusID atomic.Uint64
}

// NewProbeManager constructs a manager and starts its idle-eviction sweeper.
func NewProbeManager(ctx context.Context, cfg ProbeManagerConfig) *ProbeManager {
	idleTTL := cfg.IdleTTL
	if idleTTL == 0 {
		idleTTL = 5 * time.Minute
	}
	maxTargets := cfg.MaxTargets
	if maxTargets <= 0 {
		maxTargets = 256
	}
	mgrCtx, mgrCancel := context.WithCancel(ctx)
	m := &ProbeManager{
		mgrCtx:     mgrCtx,
		mgrCancel:  mgrCancel,
		baseCfg:    cfg.BaseConfig,
		idleTTL:    idleTTL,
		maxTargets: maxTargets,
		warmup:     cfg.Warmup,
		allow:      cfg.Allow,
		entries:    make(map[probeKey]*probeEntry),
		sweepDone:  make(chan struct{}),
	}
	go m.sweepLoop()
	return m
}

func (m *ProbeManager) sweepLoop() {
	defer close(m.sweepDone)
	period := m.idleTTL / 4
	if period > 30*time.Second {
		period = 30 * time.Second
	}
	if period < 100*time.Millisecond {
		period = 100 * time.Millisecond
	}
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-m.mgrCtx.Done():
			return
		case now := <-ticker.C:
			m.sweepOnce(now)
		}
	}
}

// ActiveCount returns the number of currently tracked probe targets.
func (m *ProbeManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// waitForDone waits for ch to close or the deadline to pass, returning whether
// ch closed in time.
func waitForDone(ch <-chan struct{}, deadline time.Time) bool {
	select {
	case <-ch:
		return true
	default:
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return false
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	}
}

// Close stops the sweeper and every active probe loop, then clears their status
// entries.
func (m *ProbeManager) Close() {
	m.mgrCancel()
	deadline := time.Now().Add(stragglerStopTimeout)
	waitForDone(m.sweepDone, deadline)

	m.mu.Lock()
	entries := make([]*probeEntry, 0, len(m.entries))
	for _, e := range m.entries {
		entries = append(entries, e)
	}
	clear(m.entries)
	m.mu.Unlock()

	for _, e := range entries {
		waitForDone(e.done, deadline)
	}
	for _, e := range entries {
		m.baseCfg.Status.Remove(e.statusName)
	}
}

// sweepOnce removes entries idle for at least IdleTTL, cancels their probe loops,
// joins them under a bounded budget, and removes their status entries.
func (m *ProbeManager) sweepOnce(now time.Time) {
	m.mu.Lock()
	var swept []*probeEntry
	for k, e := range m.entries {
		if e.inFlight.Load() > 0 {
			continue
		}
		if now.Sub(time.Unix(0, e.lastScraped.Load())) >= m.idleTTL {
			delete(m.entries, k)
			e.cancel()
			swept = append(swept, e)
		}
	}
	m.mu.Unlock()
	if len(swept) == 0 {
		return
	}
	deadline := time.Now().Add(stragglerStopTimeout)
	for _, e := range swept {
		waitForDone(e.done, deadline)
	}
	for _, e := range swept {
		m.mu.Lock()
		_, replaced := m.entries[e.key]
		if !replaced {
			m.baseCfg.Status.Remove(e.statusName)
		}
		m.mu.Unlock()
	}
}

func (m *ProbeManager) checkAllow(parent context.Context, target string, proto Protocol) (string, int, error) {
	host := target
	var port string
	if proto == ProtocolUDP {
		h, p, err := net.SplitHostPort(target)
		if err != nil {
			return "", http.StatusBadRequest, fmt.Errorf("invalid target address: %w", err)
		}
		host = h
		port = p
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !m.allow.Contains(ip) {
			return "", http.StatusForbidden, fmt.Errorf("target %q is not permitted by the probe allowlist", target)
		}
		return target, 0, nil
	}
	resolveCtx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", http.StatusBadGateway, fmt.Errorf("failed to resolve target host %q", host)
	}
	for _, ip := range ips {
		if !m.allow.Contains(ip) {
			return "", http.StatusForbidden, fmt.Errorf("target %q resolves to %s, which is not permitted by the probe allowlist", target, ip)
		}
	}
	if proto == ProtocolUDP {
		return net.JoinHostPort(ips[0].String(), port), 0, nil
	}
	return ips[0].String(), 0, nil
}

// Handler serves /probe?target=...&protocol=icmp|udp as a Prometheus scrape
// target, spawning a probe loop per target and evicting it after IdleTTL.
func (m *ProbeManager) Handler(gzip bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		target := q.Get("target")
		if target == "" {
			http.Error(w, "missing target parameter", http.StatusBadRequest)
			return
		}
		protoStr := q.Get("protocol")
		if protoStr == "" {
			protoStr = string(ProtocolICMP)
		}
		proto, err := ParseProtocol(protoStr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		name := q.Get("name")
		if name != "" {
			if err := ValidateTargetName(name); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		} else {
			name = target
		}
		if err := ValidateTargetForProtocol(target, proto); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var pinnedDialAddr string
		if m.allow != nil {
			var code int
			var err error
			pinnedDialAddr, code, err = m.checkAllow(r.Context(), target, proto)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
		}

		key := probeKey{protocol: proto, address: target, name: name}
		m.mu.Lock()
		if m.mgrCtx.Err() != nil {
			m.mu.Unlock()
			http.Error(w, "probe manager is shutting down", http.StatusServiceUnavailable)
			return
		}
		entry, ok := m.entries[key]
		isNew := false
		if ok {
			entry.lastScraped.Store(time.Now().UnixNano())
		} else {
			if len(m.entries) >= m.maxTargets {
				m.mu.Unlock()
				http.Error(w, "maximum concurrent probe targets reached", http.StatusTooManyRequests)
				return
			}
			statusName := fmt.Sprintf("probe:%s:%s#%d", proto, name, m.nextStatusID.Add(1))
			reg := prometheus.NewRegistry()
			tg := Target{Name: name, Address: target, Protocol: proto}
			if m.allow != nil {
				tg.dialAddress = pinnedDialAddr
			}
			entryMetrics := newIsolatedTargetMetrics(reg, m.baseCfg.Source, tg)
			entryMetrics.status = m.baseCfg.Status
			entryMetrics.name = statusName
			// Never-closed marker: the loop always treats entry exit as restart, so
			// cleanup drains responses and flushes pending probes into timed_out
			// before decrementing inflight (keeping the sent/rtt/timed_out balance).
			entryCtx, entryCancel := context.WithCancel(context.WithValue(m.mgrCtx, runClientDoneKey{}, (<-chan struct{})(make(chan struct{}))))
			entry = &probeEntry{
				key:        key,
				statusName: statusName,
				reg:        reg,
				firstEcho:  make(chan struct{}),
				cancel:     entryCancel,
				done:       make(chan struct{}),
			}
			entry.lastScraped.Store(time.Now().UnixNano())
			var once sync.Once
			onFirstEcho := func() { once.Do(func() { close(entry.firstEcho) }) }
			m.entries[key] = entry
			go func() {
				defer close(entry.done)
				probeTargetWithMetrics(entryCtx, tg, m.baseCfg, entryMetrics, onFirstEcho)
			}()
			isNew = true
		}
		entry.inFlight.Add(1)
		m.mu.Unlock()
		defer entry.inFlight.Add(-1)

		if isNew && m.warmup > 0 {
			timer := time.NewTimer(m.warmup)
			select {
			case <-entry.firstEcho:
			case <-timer.C:
			case <-r.Context().Done():
			case <-entry.done:
			}
			timer.Stop()
			entry.lastScraped.Store(time.Now().UnixNano())
		}

		if m.mgrCtx.Err() != nil {
			http.Error(w, "probe manager is shutting down", http.StatusServiceUnavailable)
			return
		}
		promhttp.HandlerFor(entry.reg, promhttp.HandlerOpts{DisableCompression: !gzip}).ServeHTTP(w, r)
	})
}
