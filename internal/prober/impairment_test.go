package prober

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// udpImpairmentProxy is a deterministic in-process UDP network impairment proxy
// sitting between one probe client and a real ServePacketConn echo server.
type udpImpairmentProxy struct {
	clientConn *net.UDPConn
	serverConn *net.UDPConn
	serverAddr *net.UDPAddr

	dropEveryN       atomic.Int64
	blackout         atomic.Bool
	baseDelayNs      atomic.Int64
	altJitterNs      atomic.Int64
	flipOutboundByte atomic.Int32
	flipInboundByte  atomic.Int32
	dupOutbound      atomic.Bool
	dupInbound       atomic.Bool

	txCount     atomic.Int64
	outboundAlt atomic.Bool
	clientAddr  atomic.Pointer[net.UDPAddr]

	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
	timers    map[*time.Timer]struct{}
	wg        sync.WaitGroup
}

func newUDPImpairmentProxy(t *testing.T, serverAddr string) *udpImpairmentProxy {
	t.Helper()
	dst, err := net.ResolveUDPAddr("udp4", serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = clientConn.Close()
		t.Fatal(err)
	}
	p := &udpImpairmentProxy{
		clientConn: clientConn,
		serverConn: serverConn,
		serverAddr: dst,
		timers:     make(map[*time.Timer]struct{}),
	}
	p.flipOutboundByte.Store(-1)
	p.flipInboundByte.Store(-1)
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		p.loopClientToServer()
	}()
	go func() {
		defer p.wg.Done()
		p.loopServerToClient()
	}()
	return p
}

func (p *udpImpairmentProxy) Addr() string {
	return p.clientConn.LocalAddr().String()
}

func (p *udpImpairmentProxy) loopClientToServer() {
	buf := make([]byte, MaxDatagramSize)
	for {
		n, addr, err := p.clientConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		ca := *addr
		p.clientAddr.Store(&ca)
		pkt := append([]byte(nil), buf[:n]...)
		p.forwardOutbound(pkt)
	}
}

func (p *udpImpairmentProxy) loopServerToClient() {
	buf := make([]byte, MaxDatagramSize)
	for {
		n, _, err := p.serverConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		p.forwardInbound(pkt)
	}
}

func (p *udpImpairmentProxy) outboundDelay() time.Duration {
	base := time.Duration(p.baseDelayNs.Load())
	alt := time.Duration(p.altJitterNs.Load())
	if alt != 0 {
		if p.outboundAlt.CompareAndSwap(false, true) {
			base += alt
		} else {
			p.outboundAlt.Store(false)
			base -= alt
		}
	}
	if base < 0 {
		return 0
	}
	return base
}

func (p *udpImpairmentProxy) inboundDelay() time.Duration {
	base := time.Duration(p.baseDelayNs.Load())
	if base < 0 {
		return 0
	}
	return base
}

func (p *udpImpairmentProxy) forwardOutbound(pkt []byte) {
	if p.blackout.Load() {
		return
	}
	if n := p.dropEveryN.Load(); n > 0 {
		if p.txCount.Add(1)%n == 0 {
			return
		}
	}
	if idx := p.flipOutboundByte.Load(); idx >= 0 && int(idx) < len(pkt) {
		pkt[idx] ^= 0x01
	}
	dup := p.dupOutbound.Load()
	p.deliver(p.outboundDelay(), func() {
		if p.blackout.Load() {
			return
		}
		_, _ = p.serverConn.WriteToUDP(pkt, p.serverAddr)
		if dup {
			_, _ = p.serverConn.WriteToUDP(pkt, p.serverAddr)
		}
	})
}

func (p *udpImpairmentProxy) forwardInbound(pkt []byte) {
	if p.blackout.Load() {
		return
	}
	if idx := p.flipInboundByte.Load(); idx >= 0 && int(idx) < len(pkt) {
		pkt[idx] ^= 0x01
	}
	dup := p.dupInbound.Load()
	p.deliver(p.inboundDelay(), func() {
		if p.blackout.Load() {
			return
		}
		addr := p.clientAddr.Load()
		if addr == nil {
			return
		}
		_, _ = p.clientConn.WriteToUDP(pkt, addr)
		if dup {
			_, _ = p.clientConn.WriteToUDP(pkt, addr)
		}
	})
}

func (p *udpImpairmentProxy) deliver(delay time.Duration, fn func()) {
	if delay <= 0 {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return
		}
		fn()
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.wg.Add(1)
	var timer *time.Timer
	timer = time.AfterFunc(delay, func() {
		defer p.wg.Done()
		p.mu.Lock()
		delete(p.timers, timer)
		closed := p.closed
		p.mu.Unlock()
		if !closed {
			fn()
		}
	})
	p.timers[timer] = struct{}{}
	p.mu.Unlock()
}

func (p *udpImpairmentProxy) Close() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		for timer := range p.timers {
			if timer.Stop() {
				delete(p.timers, timer)
				p.wg.Done()
			}
		}
		p.mu.Unlock()
		_ = p.clientConn.Close()
		_ = p.serverConn.Close()
		p.wg.Wait()
	})
}

func startImpairmentProbe(t *testing.T, name, addr string, cfg Config) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	// A non-closed marker makes teardown take the flush path, keeping the
	// sent == rtt + timed_out + corrupted + inflight balance exact.
	loopCtx := context.WithValue(ctx, runClientDoneKey{}, (<-chan struct{})(make(chan struct{})))
	done := make(chan struct{})
	go func() {
		defer close(done)
		probeTarget(loopCtx, Target{Name: name, Address: addr}, cfg)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("probe loop did not stop after cancel")
		}
	})
	return cancel, done
}

func stopImpairmentProbe(t *testing.T, cancel context.CancelFunc, done <-chan struct{}) {
	t.Helper()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("probe loop did not stop after cancel")
	}
}

func waitImpairment(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestImpairment_ControlledPacketLoss(t *testing.T) {
	InitMetrics()

	serverCtx, serverCancel := context.WithCancel(context.Background())
	defer serverCancel()
	const secret = "impairment-test-secret-0123456789"
	serverAddr := wbRealEchoServer(t, serverCtx, secret)
	proxy := newUDPImpairmentProxy(t, serverAddr)
	t.Cleanup(proxy.Close)
	proxy.dropEveryN.Store(5)

	const name = "impair_controlled_loss"
	addr := proxy.Addr()
	cfg := Config{
		Source:       "test",
		Adaptive:     false,
		BaseInterval: 25 * time.Millisecond,
		BaseTimeout:  200 * time.Millisecond,
		EchoSecret:   secret,
		Payload:      128,
		HmacCoverage: HMACFullFrameCoverage,
	}
	cancel, done := startImpairmentProbe(t, name, addr, cfg)
	waitImpairment(t, 5*time.Second, "sent >= 35", func() bool {
		return wbCounter(ProbesSent, "test", name, addr) >= 35
	})
	stopImpairmentProbe(t, cancel, done)

	sent := wbCounter(ProbesSent, "test", name, addr)
	rtt := wbHistCount("test", name, addr)
	tout := wbCounter(ProbesTimedOut, "test", name, addr)
	corr := wbCounter(CorruptedProbes, "test", name, addr)
	infl := wbGauge(ProbesInflight, "test", name, addr)
	if got := wbGauge(LinkUp, "test", name, addr); got != 1 {
		t.Errorf("link_up = %v, want 1", got)
	}
	if corr != 0 {
		t.Errorf("corrupted = %v, want 0", corr)
	}
	if infl != 0 {
		t.Errorf("inflight = %v, want 0", infl)
	}
	if sent != rtt+tout {
		t.Errorf("balance violated: sent=%v rtt_count=%v timed_out=%v", sent, rtt, tout)
	}
	lossPct := 100 * tout / sent
	if lossPct < 8.0 || lossPct > 38.0 {
		t.Errorf("loss = %.2f%% (timed_out=%v sent=%v), want [8, 38]", lossPct, tout, sent)
	}
}

func TestImpairment_LatencyJitterAndAdaptiveRTO(t *testing.T) {
	InitMetrics()

	serverCtx, serverCancel := context.WithCancel(context.Background())
	defer serverCancel()
	serverAddr := wbRealEchoServer(t, serverCtx, "")
	proxy := newUDPImpairmentProxy(t, serverAddr)
	t.Cleanup(proxy.Close)
	proxy.baseDelayNs.Store(int64(35 * time.Millisecond))
	proxy.altJitterNs.Store(int64(10 * time.Millisecond))

	const name = "impair_latency_jitter"
	addr := proxy.Addr()
	cfg := Config{
		Source:       "test",
		Adaptive:     true,
		BaseInterval: 30 * time.Millisecond,
		BaseTimeout:  250 * time.Millisecond,
	}
	cancel, done := startImpairmentProbe(t, name, addr, cfg)
	waitImpairment(t, 5*time.Second, "rtt_count >= 20", func() bool {
		return wbHistCount("test", name, addr) >= 20
	})
	stopImpairmentProbe(t, cancel, done)

	sent := wbCounter(ProbesSent, "test", name, addr)
	rtt := wbHistCount("test", name, addr)
	tout := wbCounter(ProbesTimedOut, "test", name, addr)
	infl := wbGauge(ProbesInflight, "test", name, addr)
	if got := wbGauge(LinkUp, "test", name, addr); got != 1 {
		t.Errorf("link_up = %v, want 1", got)
	}
	srtt := wbGauge(SRTTSeconds, "test", name, addr)
	if srtt < 0.018 || srtt > 0.200 {
		t.Errorf("SRTT = %v, want [0.018, 0.200]", srtt)
	}
	if jitter := wbGauge(JitterSeconds, "test", name, addr); jitter <= 0 {
		t.Errorf("jitter = %v, want > 0", jitter)
	}
	if rto := wbGauge(RTOEstimate, "test", name, addr); rto < 0.200 {
		t.Errorf("RTO = %v, want >= 0.200", rto)
	}
	if infl != 0 {
		t.Errorf("inflight = %v, want 0", infl)
	}
	if sent != rtt+tout {
		t.Errorf("balance violated: sent=%v rtt_count=%v timed_out=%v", sent, rtt, tout)
	}
}

func TestImpairment_BlackoutAndRecovery(t *testing.T) {
	InitMetrics()

	serverCtx, serverCancel := context.WithCancel(context.Background())
	defer serverCancel()
	serverAddr := wbRealEchoServer(t, serverCtx, "")
	proxy := newUDPImpairmentProxy(t, serverAddr)
	t.Cleanup(proxy.Close)

	const name = "impair_blackout"
	addr := proxy.Addr()
	cfg := Config{
		Source:       "test",
		Adaptive:     false,
		BaseInterval: 25 * time.Millisecond,
		BaseTimeout:  100 * time.Millisecond,
	}
	cancel, done := startImpairmentProbe(t, name, addr, cfg)
	waitImpairment(t, 5*time.Second, "initial link_up == 1", func() bool {
		return wbGauge(LinkUp, "test", name, addr) == 1
	})
	proxy.blackout.Store(true)
	waitImpairment(t, 3*time.Second, "link_up == 0 during blackout", func() bool {
		return wbGauge(LinkUp, "test", name, addr) == 0
	})
	proxy.blackout.Store(false)
	waitImpairment(t, 3*time.Second, "link_up == 1 after recovery", func() bool {
		return wbGauge(LinkUp, "test", name, addr) == 1
	})
	stopImpairmentProbe(t, cancel, done)

	sent := wbCounter(ProbesSent, "test", name, addr)
	rtt := wbHistCount("test", name, addr)
	tout := wbCounter(ProbesTimedOut, "test", name, addr)
	infl := wbGauge(ProbesInflight, "test", name, addr)
	if infl != 0 {
		t.Errorf("inflight = %v, want 0", infl)
	}
	if sent != rtt+tout {
		t.Errorf("balance violated: sent=%v rtt_count=%v timed_out=%v", sent, rtt, tout)
	}
	if tout < 3 {
		t.Errorf("timed_out = %v, want >= 3", tout)
	}
}

func TestImpairment_PayloadCorruptionAndHMACTamper(t *testing.T) {
	InitMetrics()

	t.Run("unauthenticated_corruption", func(t *testing.T) {
		serverCtx, serverCancel := context.WithCancel(context.Background())
		defer serverCancel()
		serverAddr := wbRealEchoServer(t, serverCtx, "")
		proxy := newUDPImpairmentProxy(t, serverAddr)
		t.Cleanup(proxy.Close)
		proxy.flipInboundByte.Store(30)

		const name = "impair_corrupt_unauth"
		addr := proxy.Addr()
		cfg := Config{
			Source:       "test",
			Adaptive:     false,
			BaseInterval: 25 * time.Millisecond,
			BaseTimeout:  200 * time.Millisecond,
			Payload:      64,
		}
		cancel, done := startImpairmentProbe(t, name, addr, cfg)
		waitImpairment(t, 5*time.Second, "corrupted >= 5", func() bool {
			return wbCounter(CorruptedProbes, "test", name, addr) >= 5
		})
		stopImpairmentProbe(t, cancel, done)

		sent := wbCounter(ProbesSent, "test", name, addr)
		rtt := wbHistCount("test", name, addr)
		tout := wbCounter(ProbesTimedOut, "test", name, addr)
		corr := wbCounter(CorruptedProbes, "test", name, addr)
		infl := wbGauge(ProbesInflight, "test", name, addr)
		if got := wbGauge(LinkUp, "test", name, addr); got != 1 {
			t.Errorf("link_up = %v, want 1", got)
		}
		if corr < 5 {
			t.Errorf("corrupted = %v, want >= 5", corr)
		}
		if rtt != 0 {
			t.Errorf("rtt_count = %v, want 0", rtt)
		}
		if infl != 0 {
			t.Errorf("inflight = %v, want 0", infl)
		}
		if sent != rtt+tout+corr+infl {
			t.Errorf("balance violated: sent=%v rtt_count=%v timed_out=%v corrupted=%v inflight=%v",
				sent, rtt, tout, corr, infl)
		}
	})

	t.Run("full_frame_hmac_tamper", func(t *testing.T) {
		serverCtx, serverCancel := context.WithCancel(context.Background())
		defer serverCancel()
		const (
			serverSource = "impair_tamper_srv"
			secret       = "impairment-hmac-tamper-0123456789"
		)
		serverAddr := hmacEchoServer(t, serverCtx, serverSource, secret)
		proxy := newUDPImpairmentProxy(t, serverAddr)
		t.Cleanup(proxy.Close)
		proxy.flipOutboundByte.Store(40)

		const name = "impair_tamper"
		addr := proxy.Addr()
		cfg := Config{
			Source:       "test",
			Adaptive:     false,
			BaseInterval: 25 * time.Millisecond,
			BaseTimeout:  100 * time.Millisecond,
			EchoSecret:   secret,
			Payload:      64,
			HmacCoverage: HMACFullFrameCoverage,
		}
		cancel, done := startImpairmentProbe(t, name, addr, cfg)
		waitImpairment(t, 5*time.Second, "hmac drops >= 3 and timed_out >= 3", func() bool {
			return hmacCounter(ServerProbesDropped, serverSource, "hmac") >= 3 &&
				wbCounter(ProbesTimedOut, "test", name, addr) >= 3
		})
		stopImpairmentProbe(t, cancel, done)

		sent := wbCounter(ProbesSent, "test", name, addr)
		rtt := wbHistCount("test", name, addr)
		tout := wbCounter(ProbesTimedOut, "test", name, addr)
		corr := wbCounter(CorruptedProbes, "test", name, addr)
		infl := wbGauge(ProbesInflight, "test", name, addr)
		if rtt != 0 {
			t.Errorf("rtt_count = %v, want 0", rtt)
		}
		if corr != 0 {
			t.Errorf("corrupted = %v, want 0", corr)
		}
		if drops := hmacCounter(ServerProbesDropped, serverSource, "hmac"); drops < 3 {
			t.Errorf("hmac drops = %v, want >= 3", drops)
		}
		if infl != 0 {
			t.Errorf("inflight = %v, want 0", infl)
		}
		if sent != rtt+tout+corr+infl {
			t.Errorf("balance violated: sent=%v rtt_count=%v timed_out=%v corrupted=%v inflight=%v",
				sent, rtt, tout, corr, infl)
		}
	})
}

func TestImpairment_DuplicateEchoReplay(t *testing.T) {
	InitMetrics()

	serverCtx, serverCancel := context.WithCancel(context.Background())
	defer serverCancel()
	const (
		serverSource = "impair_dup_srv"
		secret       = "impairment-dup-secret-0123456789"
	)
	serverAddr := hmacEchoServer(t, serverCtx, serverSource, secret)
	proxy := newUDPImpairmentProxy(t, serverAddr)
	t.Cleanup(proxy.Close)
	proxy.dupOutbound.Store(true)
	proxy.dupInbound.Store(true)

	const name = "impair_dup"
	addr := proxy.Addr()
	cfg := Config{
		Source:       "test",
		Adaptive:     false,
		BaseInterval: 25 * time.Millisecond,
		BaseTimeout:  200 * time.Millisecond,
		EchoSecret:   secret,
	}
	cancel, done := startImpairmentProbe(t, name, addr, cfg)
	waitImpairment(t, 5*time.Second, "rtt_count >= 15", func() bool {
		return wbHistCount("test", name, addr) >= 15
	})
	stopImpairmentProbe(t, cancel, done)

	sent := wbCounter(ProbesSent, "test", name, addr)
	rtt := wbHistCount("test", name, addr)
	tout := wbCounter(ProbesTimedOut, "test", name, addr)
	infl := wbGauge(ProbesInflight, "test", name, addr)
	if got := wbGauge(LinkUp, "test", name, addr); got != 1 {
		t.Errorf("link_up = %v, want 1", got)
	}
	if drops := hmacCounter(ServerProbesDropped, serverSource, "dup"); drops < 10 {
		t.Errorf("dup drops = %v, want >= 10", drops)
	}
	if infl != 0 {
		t.Errorf("inflight = %v, want 0", infl)
	}
	if sent != rtt+tout+infl {
		t.Errorf("balance violated: sent=%v rtt_count=%v timed_out=%v inflight=%v",
			sent, rtt, tout, infl)
	}
}
