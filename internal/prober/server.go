package prober

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// MaxDatagramSize bounds each read so oversized datagrams are dropped whole.
	MaxDatagramSize = 1500
	// maxReplayWindow bounds timestamp drift from the server clock before a frame
	// counts as a replay (the HMAC alone cannot tell). Needs NTP sync.
	maxReplayWindow  = 30 * time.Second
	dynSweepInterval = time.Second
	// maxConsecutiveServerReadFails bounds UNEXPECTED read errors before backing off.
	maxConsecutiveServerReadFails = 10
	serverReadErrorBackoff        = 100 * time.Millisecond
)

var (
	// DynClientTTL ages out prefix-matched clients and their series; it must exceed
	// any scrape interval, or rate() reads eviction as a restart. A var for tests.
	DynClientTTL = 10 * time.Minute
)

var (
	// MaxPktsPerIP caps echoed probes per remote IP per second, and must cover the
	// largest supported client. A var so tests can lower it.
	MaxPktsPerIP  = 2000
	MaxPktsGlobal = 10000
)

// MaxClientSeries bounds prefix-matched client series; beyond it new sources are
// dropped (client_overflow).
var MaxClientSeries = 1024

// skewReplayed reports whether a frame's skew exceeds ±maxReplayWindow; a frame at
// the edge is a live probe.
func skewReplayed(skew time.Duration) bool {
	return skew > maxReplayWindow || skew < -maxReplayWindow
}

// RunServer starts a UDP echo responder on addr. allowed is the fail-closed
// client allowlist and must be non-empty. Blocks until ctx is cancelled.
//
// When echoSecret is non-empty probes must carry the HMAC tag; echoSecretOld is
// accepted too, so clients can rotate secrets one endpoint at a time.
func RunServer(ctx context.Context, addr string, source string, allowed *Allowlist, echoSecret string, echoSecretOld ...string) error {
	if allowed.Len() == 0 {
		return errors.New("server requires a non-empty client allowlist (-allow); fail-closed")
	}
	if echoSecret == "" {
		// Without a secret an HMAC frame looks like a 24+8 payload probe and gets
		// echoed: a half-configured fleet reads healthy.
		slog.Warn("-echo-secret is unset: HMAC-authenticated frames are indistinguishable from payload probes and will be echoed; set -echo-secret on BOTH ends, otherwise the allowlist is the only reflector protection")
		// Without HMAC a spoofable wide prefix makes the server a 1:1 reflector.
		for _, p := range allowed.prefix {
			if p.Addr().Is4() {
				if p.Bits() >= 24 {
					continue
				}
			} else if p.Bits() > 64 {
				continue
			}
			slog.Warn("wide client allowlist prefix without -echo-secret: anyone able to spoof a source inside it can reflect probes off this server; set -echo-secret", "prefix", p.String())
		}
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	slog.Info("Echo server listening (UDP)", "addr", addr)

	// Close the socket on cancellation; the close is idempotent.
	serveDone := make(chan struct{})
	defer close(serveDone)
	go func() {
		select {
		case <-ctx.Done():
			pc.Close()
		case <-serveDone:
		}
	}()

	if err := ServePacketConn(ctx, pc, source, allowed, echoSecret, echoSecretOld...); err != nil {
		return err
	}
	return nil
}

type clientHandles struct {
	recv prometheus.Counter
	skew prometheus.Gauge
	key  string
	// lastSeen ages dynamic entries out; exact IPs are never evicted.
	lastSeen time.Time
}

type serverDropCounters struct {
	invalidAddr    prometheus.Counter
	allowlist      prometheus.Counter
	rateIP         prometheus.Counter
	rateGlobal     prometheus.Counter
	size           prometheus.Counter
	magic          prometheus.Counter
	clientOverflow prometheus.Counter
	hmac           prometheus.Counter
	replay         prometheus.Counter
	dup            prometheus.Counter
}

func newServerDropCounters(source string) serverDropCounters {
	// Pre-resolved so a dropped datagram costs no label-map hashing. A new reason
	// needs a field here and in metrics.go's Help.
	return serverDropCounters{
		invalidAddr:    ServerProbesDropped.WithLabelValues(source, "invalid_addr"),
		allowlist:      ServerProbesDropped.WithLabelValues(source, "allowlist"),
		rateIP:         ServerProbesDropped.WithLabelValues(source, "rate_ip"),
		rateGlobal:     ServerProbesDropped.WithLabelValues(source, "rate_global"),
		size:           ServerProbesDropped.WithLabelValues(source, "size"),
		magic:          ServerProbesDropped.WithLabelValues(source, "magic"),
		clientOverflow: ServerProbesDropped.WithLabelValues(source, "client_overflow"),
		hmac:           ServerProbesDropped.WithLabelValues(source, "hmac"),
		replay:         ServerProbesDropped.WithLabelValues(source, "replay"),
		dup:            ServerProbesDropped.WithLabelValues(source, "dup"),
	}
}

type dynClientCache struct {
	source    string
	mu        sync.Mutex
	entries   map[netip.Addr]clientHandles
	lastSweep time.Time
}

func newDynClientCache(source string) *dynClientCache {
	return &dynClientCache{
		source:  source,
		entries: make(map[netip.Addr]clientHandles),
	}
}

// sweepExpired drops clients idle for DynClientTTL (caller holds c.mu) and their
// series, which the vec would otherwise retain forever.
func (c *dynClientCache) sweepExpired(now time.Time) {
	for ip, eh := range c.entries {
		if now.Sub(eh.lastSeen) >= DynClientTTL {
			ServerProbesReceived.DeleteLabelValues(c.source, eh.key)
			ServerClockSkew.DeleteLabelValues(c.source, eh.key)
			delete(c.entries, ip)
		}
	}
}

// resolve returns the metric handles for ip, creating them on first sight.
func (c *dynClientCache) resolve(now time.Time, ip netip.Addr) (clientHandles, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Sweep on resolve too, not only at the cap: an expired client's series would
	// otherwise export its last value forever. Time-gated: the walk is O(entries).
	if now.Sub(c.lastSweep) >= dynSweepInterval {
		c.lastSweep = now
		c.sweepExpired(now)
	}
	if h, ok := c.entries[ip]; ok {
		h.lastSeen = now
		c.entries[ip] = h
		return h, true
	}
	// No walk here: O(MaxClientSeries) under a spoofed flood.
	if len(c.entries) >= MaxClientSeries {
		return clientHandles{}, false
	}
	key := ip.String()
	h := clientHandles{
		recv:     ServerProbesReceived.WithLabelValues(c.source, key),
		skew:     ServerClockSkew.WithLabelValues(c.source, key),
		key:      key,
		lastSeen: now,
	}
	c.entries[ip] = h
	return h, true
}

// startSweeper evicts idle clients without traffic; the returned stop joins it.
func (c *dynClientCache) startSweeper(ctx context.Context) func() {
	dynStop := make(chan struct{})
	dynDone := make(chan struct{})
	go func() {
		defer close(dynDone)
		ticker := time.NewTicker(dynSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-dynStop:
				return
			case now := <-ticker.C:
				c.mu.Lock()
				c.lastSweep = now
				c.sweepExpired(now)
				c.mu.Unlock()
			}
		}
	}()
	return func() {
		close(dynStop)
		<-dynDone
	}
}

type udpServer struct {
	ctx              context.Context
	pc               net.PacketConn
	udpConn          *net.UDPConn
	allowed          *Allowlist
	echoSecret       string
	expectedSize     int
	rl               *rateLimiter
	guard            *echoDupGuard
	curMAC           *probeMACer
	oldMAC           *probeMACer
	handles          map[netip.Addr]clientHandles
	dyn              *dynClientCache
	drops            serverDropCounters
	echoErrors       prometheus.Counter
	unauthHMACFrames prometheus.Counter

	lastWriteLog         logThrottle
	lastReplayLog        logThrottle
	consecutiveReadFails int
	warnedReadErrors     bool
}

func newUDPServer(ctx context.Context, pc net.PacketConn, source string, allowed *Allowlist, echoSecret string, echoSecretOld ...string) *udpServer {
	// Exact allowlist IPs are bounded (max 256), so pre-resolve their handles.
	handles := make(map[netip.Addr]clientHandles, len(allowed.exact))
	for ip := range allowed.exact {
		key := ip.String()
		handles[ip] = clientHandles{
			recv: ServerProbesReceived.WithLabelValues(source, key),
			skew: ServerClockSkew.WithLabelValues(source, key),
			key:  key,
		}
	}

	// One reusable HMAC state per secret: single goroutine, hmac is not thread-safe.
	var curMAC, oldMAC *probeMACer
	expectedSize := PayloadSize
	if echoSecret != "" {
		expectedSize = PayloadSizeWithHMAC
		curMAC = newProbeMACer(echoSecret)
		// A zero-length key is valid HMAC, so an empty -echo-secret-old is rejected.
		if len(echoSecretOld) > 0 && echoSecretOld[0] != "" {
			oldMAC = newProbeMACer(echoSecretOld[0])
		}
	}

	uc, _ := pc.(*net.UDPConn)
	return &udpServer{
		ctx:              ctx,
		pc:               pc,
		udpConn:          uc,
		allowed:          allowed,
		echoSecret:       echoSecret,
		expectedSize:     expectedSize,
		rl:               newRateLimiter(MaxPktsPerIP, MaxPktsGlobal),
		guard:            newEchoDupGuard(),
		curMAC:           curMAC,
		oldMAC:           oldMAC,
		handles:          handles,
		dyn:              newDynClientCache(source),
		drops:            newServerDropCounters(source),
		echoErrors:       ServerEchoErrors.WithLabelValues(source),
		unauthHMACFrames: ServerUnauthHMACFrames.WithLabelValues(source),
		// Both repeat per packet: log the first, then per minute.
		lastReplayLog: logThrottle{interval: time.Minute},
		lastWriteLog:  logThrottle{interval: time.Minute},
	}
}

func (s *udpServer) handleReadError(err error) bool {
	if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	if isPeerUnreachable(err) {
		// Normal, not a failure.
		s.consecutiveReadFails = 0
		slog.Debug("UDP read error (peer unreachable)", "err", err)
		return true
	}
	// Bounded so a failing socket cannot peg a core at Debug level.
	s.consecutiveReadFails++
	if s.consecutiveReadFails >= maxConsecutiveServerReadFails {
		if !s.warnedReadErrors {
			s.warnedReadErrors = true
			slog.Error("Persistent UDP read errors; backing off (echo service degraded)",
				"consecutive_failures", s.consecutiveReadFails, "err", err)
		}
		select {
		case <-s.ctx.Done():
			return false
		case <-time.After(serverReadErrorBackoff):
		}
		return true
	}
	slog.Debug("UDP read error", "err", err)
	return true
}

func (s *udpServer) handlePacket(buf []byte, n int, raddr net.Addr) {
	// Cheap untrusted-source rejection stays ahead of crypto.
	ua, ok := raddr.(*net.UDPAddr)
	if !ok {
		s.drops.invalidAddr.Inc()
		return
	}
	na, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		s.drops.invalidAddr.Inc()
		return
	}
	s.handleDatagram(buf, n, na, netip.AddrPort{}, raddr)
}

func (s *udpServer) handleDatagram(buf []byte, n int, na netip.Addr, ap netip.AddrPort, raddr net.Addr) {
	// Cheap untrusted-source rejection stays ahead of crypto.
	if !na.IsValid() {
		s.drops.invalidAddr.Inc()
		return
	}
	na = na.Unmap()
	if !s.allowed.Contains(na) {
		s.drops.allowlist.Inc()
		return
	}
	// One clock read per datagram: rate limits, replay and the client cache.
	now := time.Now()
	// Global budget pre-validation (bounds total work), per-IP budget
	// post-validation (spoofed junk cannot spend a legit client's allowance).
	if !s.rl.chargeGlobal(now) {
		s.drops.rateGlobal.Inc()
		return
	}

	if n < s.expectedSize || n > s.expectedSize+MaxPayloadBytes {
		s.drops.size.Inc()
		return
	}
	if string(buf[0:8]) != MagicBytes {
		s.drops.magic.Inc()
		return
	}
	// Bare 32B frames without -echo-secret are half-configured HMAC.
	if s.echoSecret == "" && n == PayloadSizeWithHMAC {
		s.unauthHMACFrames.Inc()
	}
	// Authenticate before handle resolution: no MaxClientSeries slot for
	// unauthenticated sources.
	var skew time.Duration
	if s.echoSecret != "" {
		seq := binary.LittleEndian.Uint64(buf[8:16])
		ts := binary.LittleEndian.Uint64(buf[16:24])
		// Dual-accept full-frame (v0.8+) and header-only (v0.7) tags, full-frame
		// first so the common case costs one HMAC. A bare header-sized frame skips
		// the fallback: both coverages coincide there.
		ok := n > s.expectedSize && fullFrameAny(s.curMAC, s.oldMAC, buf[:n])
		if !ok && !macAny(s.curMAC, s.oldMAC, seq, ts, buf[24:32]) {
			s.drops.hmac.Inc()
			return
		}
		skew = now.Sub(time.Unix(0, int64(ts)))
		if skewReplayed(skew) {
			s.drops.replay.Inc()
			if s.lastReplayLog.allow(now) {
				slog.Warn("replayed or stale probe timestamp rejected (check NTP/clock sync)", "addr", na.String(), "skew", skew, "window", maxReplayWindow)
			}
			return
		}
	}
	// A frame identical to one recently echoed is a bounce, not a live probe.
	// Before the per-IP charge and handle resolution.
	key := echoFrameKey(na, buf)
	if _, dup := s.guard.seen[key]; dup {
		s.drops.dup.Inc()
		return
	}
	if !s.rl.chargeIP(now, na) {
		s.drops.rateIP.Inc()
		return
	}
	h, pre := s.handles[na]
	if !pre {
		res, resOK := s.dyn.resolve(now, na)
		if !resOK {
			s.drops.clientOverflow.Inc()
			return
		}
		h = res
	}
	if s.echoSecret != "" {
		// Only in-window frames: one replay would peg the skew gauge.
		h.skew.Set(skew.Seconds())
	}

	h.recv.Inc()
	// Record BEFORE the echo write: the window excludes it.
	s.guard.record(key)
	var (
		nw  int
		err error
	)
	if s.udpConn != nil && raddr == nil {
		nw, err = s.udpConn.WriteToUDPAddrPort(buf[:n], ap)
	} else {
		nw, err = s.pc.WriteTo(buf[:n], raddr)
	}
	if err != nil {
		if s.ctx.Err() == nil {
			s.echoErrors.Inc()
			if s.lastWriteLog.allow(now) {
				var addr any = raddr
				if raddr == nil {
					addr = ap
				}
				slog.Warn("UDP echo write failed (further failures logged at most once per minute)", "addr", addr, "bytes", nw, "err", err)
			}
		}
	}
}

func (s *udpServer) serve() error {
	buf := make([]byte, MaxDatagramSize)
	for {
		var (
			n     int
			raddr net.Addr
			ap    netip.AddrPort
			err   error
		)
		if s.udpConn != nil {
			n, ap, err = s.udpConn.ReadFromUDPAddrPort(buf)
		} else {
			n, raddr, err = s.pc.ReadFrom(buf)
		}
		if err != nil {
			if !s.handleReadError(err) {
				return nil
			}
			continue
		}
		s.consecutiveReadFails = 0
		s.warnedReadErrors = false
		if s.udpConn != nil {
			s.handleDatagram(buf, n, ap.Addr(), ap, nil)
		} else {
			s.handlePacket(buf, n, raddr)
		}
	}
}

// ServePacketConn runs the UDP echo loop, echoing valid datagrams from an
// allowlisted source and dropping everything else. Blocks until ctx is cancelled
// or pc is closed.
//
// The allowlist is fail-closed: empty admits nobody. The handling order
// (allowlist → global charge → size → magic → HMAC → replay → dup → per-IP
// charge → handle) is deliberate: spoofed junk costs no crypto, spends no legit
// client's budget and allocates no series. A recovered panic returns an error.
func ServePacketConn(ctx context.Context, pc net.PacketConn, source string, allowed *Allowlist, echoSecret string, echoSecretOld ...string) (retErr error) {
	if allowed.Len() == 0 {
		return errors.New("server requires a non-empty client allowlist (-allow); fail-closed")
	}
	defer func() {
		if r := recover(); r != nil {
			retErr = fmt.Errorf("echo server panic: %v", r)
			slog.Error("panic in echo server", "panic", r)
		}
	}()
	s := newUDPServer(ctx, pc, source, allowed, echoSecret, echoSecretOld...)
	stopSweeper := s.dyn.startSweeper(ctx)
	defer stopSweeper()
	return s.serve()
}
