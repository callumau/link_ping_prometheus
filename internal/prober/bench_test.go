package prober

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// benchSink absorbs a value derived from a benchmarked buffer so the
// compiler cannot discard the work under test as dead stores.
var benchSink uint64

const (
	// benchSource labels every metric series a udpServer benchmark creates.
	// It is deleted again on cleanup, so a -bench run leaves the shared
	// DefaultGatherer as it found it.
	benchSource = "bench"
	// benchSecret is the -echo-secret the hmac_* sub-benchmarks run with.
	benchSecret = "bench-secret"
	// benchHighCap is a rate cap no benchmark can reach in a benchtime
	// window: a dropped packet would measure the reject path instead.
	benchHighCap = 1 << 30
	// benchFrameRing is how many valid frames a handlePacket sub-benchmark
	// pre-builds. It only has to stay below echoDupGuard's dupRingSize
	// window, which the guard is cleared against when the ring wraps.
	benchFrameRing = 512
)

// benchClientAddr is the allowlisted source a handlePacket benchmark
// pretends to read from; benchClientIP is the same address in net form, the
// shape ReadFrom hands the echo loop.
var (
	benchClientAddr = netip.MustParseAddr("203.0.113.9")
	benchClientIP   = net.IPv4(203, 0, 113, 9)
)

// discardPacketConn is a net.PacketConn whose WriteTo discards the datagram
// and reports a full write, so udpServer.handlePacket — the entire
// per-datagram path: allowlist, rate charge, size/magic/HMAC, replay window,
// dup guard, client metric handles, echo write — can be benchmarked with no
// syscall in the loop and no allocs/op of its own. It never delivers a
// datagram; it is not a usable echo socket.
type discardPacketConn struct{}

func (discardPacketConn) ReadFrom([]byte) (int, net.Addr, error)    { return 0, nil, net.ErrClosed }
func (discardPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (discardPacketConn) Close() error                              { return nil }
func (discardPacketConn) LocalAddr() net.Addr                       { return &net.UDPAddr{IP: benchClientIP} }
func (discardPacketConn) SetDeadline(time.Time) error               { return nil }
func (discardPacketConn) SetReadDeadline(time.Time) error           { return nil }
func (discardPacketConn) SetWriteDeadline(time.Time) error          { return nil }

// newBenchUDPServer builds a udpServer wired to discardPacketConn, with the
// rate caps raised out of the way (restored, with every series it created,
// on cleanup) and the benchmark source pre-resolved through the exact
// allowlist — the same handle-once wiring a real deployment gets.
func newBenchUDPServer(b *testing.B, secret string) *udpServer {
	b.Helper()
	return newBenchUDPServerWithConn(b, discardPacketConn{}, secret, benchClientAddr.String())
}

// newBenchUDPServerWithConn is newBenchUDPServer for a caller-supplied
// net.PacketConn, e.g. a real loopback *net.UDPConn.
func newBenchUDPServerWithConn(b *testing.B, pc net.PacketConn, secret, clientAddr string) *udpServer {
	b.Helper()
	InitMetrics()
	oldGlobal, oldIP := MaxPktsGlobal, MaxPktsPerIP
	// The limiter reads the caps at construction, so raise them first.
	MaxPktsGlobal, MaxPktsPerIP = benchHighCap, benchHighCap
	allowed, err := ParseAllowlist(clientAddr)
	if err != nil {
		b.Fatal(err)
	}
	s := newUDPServer(context.Background(), pc, benchSource, allowed, secret)
	b.Cleanup(func() {
		MaxPktsGlobal, MaxPktsPerIP = oldGlobal, oldIP
		ServerProbesReceived.DeletePartialMatch(prometheus.Labels{"source": benchSource})
		ServerProbesDropped.DeletePartialMatch(prometheus.Labels{"source": benchSource})
		ServerClockSkew.DeletePartialMatch(prometheus.Labels{"source": benchSource})
		ServerEchoErrors.DeletePartialMatch(prometheus.Labels{"source": benchSource})
		ServerUnauthHMACFrames.DeletePartialMatch(prometheus.Labels{"source": benchSource})
	})
	return s
}

// benchFrames streams valid probe frames to a handlePacket benchmark.
//
// Building a frame costs about as much as verifying it (one HMAC-SHA256 over
// header+payload), so building inside the measured loop would roughly double
// every hmac_* number. The frames are therefore pre-built into a fixed ring,
// each with its own seq and a timestamp taken at build time, so the replay
// window admits them and no two share an echo-guard identity. Two details
// keep that honest: the dup guard would treat a re-used frame as a bounce, so
// it is emptied in place when the ring wraps, and the ring is rebuilt once
// its timestamp nears the ±maxReplayWindow edge, so a long -benchtime cannot
// start measuring replay drops instead of the verify path.
type benchFrames struct {
	srv      *udpServer
	mac      *probeMACer
	coverage HmacCoverage
	payload  int
	frames   [][]byte
	cursor   int
	built    time.Time
}

func newBenchFrames(srv *udpServer, secret string, coverage HmacCoverage, payload int) *benchFrames {
	f := &benchFrames{srv: srv, coverage: coverage, payload: payload, frames: make([][]byte, benchFrameRing)}
	if secret != "" {
		f.mac = newProbeMACer(secret)
	}
	f.build()
	return f
}

// build fills the ring for the configured frame shape.
func (f *benchFrames) build() {
	header := PayloadSize
	if f.mac != nil {
		header = PayloadSizeWithHMAC
	}
	f.built = time.Now()
	ts := uint64(f.built.UnixNano())
	for i := range f.frames {
		buf := make([]byte, header+f.payload)
		buildProbeFrame(buf, uint64(i), ts, f.payload, f.mac, f.coverage)
		f.frames[i] = buf
	}
	f.cursor = 0
}

// next returns the next pre-built frame.
func (f *benchFrames) next() []byte {
	if f.cursor == len(f.frames) {
		// The guard remembers the last dupRingSize identities; a ring shorter
		// than that would be dropped as dup on re-use. Clear in place: a fresh
		// guard would allocate its 512KB ring array per wrap.
		clear(f.srv.guard.seen)
		f.srv.guard.count, f.srv.guard.next = 0, 0
		f.cursor = 0
		if time.Since(f.built) > maxReplayWindow/2 {
			f.build()
		}
	}
	buf := f.frames[f.cursor]
	f.cursor++
	return buf
}

// benchParseEcho mirrors the client reader's validation gates — size, magic,
// seq/ts, HMAC under the coverage that was SENT (no fallback: the server
// echoes the frame unmodified), and the echoed-payload compare — without the
// socket, so a build+parse benchmark covers both halves of the per-probe CPU
// cost. Keep it in step with runReader in client_reader.go.
func benchParseEcho(frame []byte, size int, mac *probeMACer, coverage HmacCoverage, payload int, scratch []byte) (response, bool) {
	if len(frame) != size || string(frame[0:8]) != MagicBytes {
		return response{}, false
	}
	seq := binary.LittleEndian.Uint64(frame[8:16])
	ts := binary.LittleEndian.Uint64(frame[16:24])
	if mac != nil {
		if tagsPayload(coverage, payload) {
			if !mac.verifyFullFrame(frame) {
				return response{}, false
			}
		} else if !mac.verifyHeader(seq, ts, frame[24:32]) {
			return response{}, false
		}
	}
	resp := response{seq: seq, ts: ts}
	if payload > 0 {
		off := PayloadSize
		if mac != nil {
			off = PayloadSizeWithHMAC
		}
		fillPayload(scratch, seq, ts)
		resp.corrupted = !bytes.Equal(scratch, frame[off:off+payload])
	}
	return resp, true
}

// BenchmarkTargetMetricsResolution documents the "resolve metric handles
// once per target" design choice: client.go's targetMetrics struct grabs
// every CounterVec/GaugeVec handle when a target's loop starts and calls
// methods on those handles on the hot path, instead of calling
// WithLabelValues(...) per probe event.
//
// Both sub-benchmarks do identical work (increment one counter) through
// the two coding styles, so their ns/op ratio is the per-probe
// label-map lookup cost the design avoids. The CounterVec is constructed
// locally and never registered, so the benchmark cannot perturb the
// package's global metric vecs or the DefaultGatherer shared with every
// other test in this binary.
func BenchmarkTargetMetricsResolution(b *testing.B) {
	vec := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "bench_target_metric_resolution_total",
		Help: "benchmark-local counter; intentionally never registered",
	}, []string{"source", "target", "address"})
	const source, target, address = "bench", "bench-target", "127.0.0.1:9"

	b.Run("resolve_once", func(b *testing.B) {
		c := vec.WithLabelValues(source, target, address)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			c.Inc()
		}
	})

	b.Run("per_event_lookup", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			vec.WithLabelValues(source, target, address).Inc()
		}
	})
}

// BenchmarkFillPayload measures the -payload hot path: one 1400-byte
// deterministic pattern fill per probe, before the datagram is written.
//
// It protects the deliberate choice of a pure in-place xorshift64* fill:
// regenerating the pattern must never allocate and must stay a single
// linear pass, because it runs once per sent probe on every target. A
// regression to a per-byte allocation or an external entropy source would
// surface here as ns/op and allocs/op, not as a correctness failure.
func BenchmarkFillPayload(b *testing.B) {
	buf := make([]byte, MaxPayloadBytes)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		fillPayload(buf, uint64(i), uint64(i))
	}
	benchSink = uint64(buf[0]) ^ uint64(buf[len(buf)-1])
}

// BenchmarkAllowlistContains measures the first check every datagram pays,
// from an untrusted source and before any crypto: the allowlist decision. It
// documents the netip.Addr keying — taking the source as a value plus Unmap
// costs ~9ns with zero allocations, where the earlier
// IP.String()-then-ParseAddr form measured ~89ns and one 16-byte allocation
// per packet (same containment test). At the MaxPktsGlobal cap that is ~10k
// allocations/sec removed from the pre-auth path, i.e. less work an attacker
// can force on a latency-measuring box. A regression back to string keying
// shows up here as allocs/op > 0.
func BenchmarkAllowlistContains(b *testing.B) {
	al, err := ParseAllowlist("203.0.113.5,10.0.0.0/8,2001:db8::/32")
	if err != nil {
		b.Fatal(err)
	}
	exact := netip.MustParseAddr("203.0.113.5")
	prefix := netip.MustParseAddr("10.4.5.6")
	v6 := netip.MustParseAddr("2001:db8::1")
	src := netip.MustParseAddr("203.0.113.7")
	b.ReportAllocs()
	for b.Loop() {
		ok := al.Contains(exact) && al.Contains(prefix) && al.Contains(v6) && !al.Contains(src)
		if !ok {
			b.Fatal("allowlist lookup regressed: a configured entry stopped matching")
		}
	}
}

// BenchmarkHandlePacket measures the whole server-side cost of one datagram —
// the per-packet path the 10k/s MaxPktsGlobal budget buys — through
// udpServer.handlePacket with the echo write discarded, so no syscall noise is
// mixed in:
//
//   - plain: a 24-byte unauthenticated probe header.
//   - hmac_bare: a 32-byte HMAC probe with no payload (the full-frame and
//     header tags are byte-identical there).
//   - hmac_full_frame_payload1400: a secret + -payload deployment, the common
//     shape since v0.8; the server tries the full-frame tag first.
//   - hmac_header_payload1400: the same frame under the v0.7 header-only
//     coverage, i.e. the fallback path: one failed full-frame verify before the
//     header verify succeeds, so this sub-benchmark IS the price of
//     -hmac-coverage=header.
//
// The difference between the plain and hmac_bare numbers is what turning on
// -echo-secret costs the reflector per packet; the payload cases show what
// covering (and re-hashing) 1400 bytes adds on top.
//
// All sub-benchmarks measure 0 allocs/op: probeMACer carries its own header
// buffer, so digestHeader writes it in place, and digestFrame slices straight
// from the frame. A regression that reintroduced a per-packet allocation on
// either tag path would show up here — a per-packet cost at the MaxPktsGlobal cap.
func BenchmarkHandlePacket(b *testing.B) {
	raddr := &net.UDPAddr{IP: benchClientIP, Port: 45000}
	cases := []struct {
		name     string
		secret   string
		coverage HmacCoverage
		payload  int
	}{
		{"plain", "", HMACHeaderCoverage, 0},
		{"hmac_bare", benchSecret, HMACFullFrameCoverage, 0},
		{"hmac_full_frame_payload1400", benchSecret, HMACFullFrameCoverage, MaxPayloadBytes},
		{"hmac_header_payload1400", benchSecret, HMACHeaderCoverage, MaxPayloadBytes},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			s := newBenchUDPServer(b, tc.secret)
			frames := newBenchFrames(s, tc.secret, tc.coverage, tc.payload)
			// Warm-up: handlePacket records a frame's identity in the echo dup
			// guard only on the ACCEPT path, after authentication, both rate
			// charges and handle resolution. Without this a frame-shape change
			// that started failing a gate would silently turn the benchmark
			// into a measurement of a reject path.
			frame := frames.next()
			s.handlePacket(frame, len(frame), raddr)
			if _, echoed := s.guard.seen[echoFrameKey(benchClientAddr, frame)]; !echoed {
				b.Fatal("benchmark frame was dropped instead of echoed")
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(frame)))
			for b.Loop() {
				frame := frames.next()
				s.handlePacket(frame, len(frame), raddr)
			}
		})
	}
}

// BenchmarkBuildAndParseProbeFrame measures the client-side per-probe CPU:
// buildProbeFrame (magic/seq/ts, the 1400-byte pattern fill, the HMAC tag)
// followed by the reader's validation gates. Sub-benchmark names:
//
//   - plain: 24-byte header, no secret, no payload.
//   - hmac_full_frame: 32-byte header; with no payload the two coverages
//     produce a byte-identical header tag, so this is also the header case.
//   - hmac_full_frame_payload1400: 1432-byte frame, the v0.8 default shape.
//
// Split from BenchmarkHandlePacket so a regression can be attributed to the
// sending or the receiving side. The frame and the payload scratch are reused
// and probeMACer digests through its own header and scratch buffers, so every
// case measures 0 allocs/op.
func BenchmarkBuildAndParseProbeFrame(b *testing.B) {
	cases := []struct {
		name     string
		secret   string
		coverage HmacCoverage
		payload  int
	}{
		{"plain", "", HMACHeaderCoverage, 0},
		{"hmac_full_frame", benchSecret, HMACFullFrameCoverage, 0},
		{"hmac_full_frame_payload1400", benchSecret, HMACFullFrameCoverage, MaxPayloadBytes},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			size := probeHeaderSize(tc.secret) + tc.payload
			// Two states, like production: the send loop's and the reader's.
			var buildMAC, parseMAC *probeMACer
			if tc.secret != "" {
				buildMAC, parseMAC = newProbeMACer(tc.secret), newProbeMACer(tc.secret)
			}
			frame := make([]byte, size)
			scratch := make([]byte, tc.payload)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for i := 0; b.Loop(); i++ {
				seq, ts := uint64(i), uint64(i)*1_000_000
				buildProbeFrame(frame, seq, ts, tc.payload, buildMAC, tc.coverage)
				resp, ok := benchParseEcho(frame, size, parseMAC, tc.coverage, tc.payload, scratch)
				if !ok || resp.corrupted || resp.seq != seq || resp.ts != ts {
					b.Fatal("round-trip regressed: a freshly built frame failed validation")
				}
			}
		})
	}
}

// BenchmarkRateLimiter measures the two limiter operations every datagram
// pays — chargeGlobal before validation, chargeIP after authentication — in
// steady state: a map update each on a live window. now is held fixed so the
// one-second window never rolls (the reset is the once-per-second outlier, not
// the per-packet cost) and the caps are raised so neither call takes its reject
// branch.
func BenchmarkRateLimiter(b *testing.B) {
	oldGlobal, oldIP := MaxPktsGlobal, MaxPktsPerIP
	MaxPktsGlobal, MaxPktsPerIP = benchHighCap, benchHighCap
	b.Cleanup(func() { MaxPktsGlobal, MaxPktsPerIP = oldGlobal, oldIP })
	rl := newRateLimiter(MaxPktsPerIP, MaxPktsGlobal)
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		if !rl.chargeGlobal(now) || !rl.chargeIP(now, benchClientAddr) {
			b.Fatal("rate limiter rejected a packet below its cap")
		}
	}
}

// BenchmarkProbeMACerDigestHeader measures the bare-header HMAC tag path: the
// header buffer is a field of probeMACer, so the digest is allocation-free.
func BenchmarkProbeMACerDigestHeader(b *testing.B) {
	m := newProbeMACer(benchSecret)
	var out [8]byte
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		out = m.digestHeader(uint64(i), uint64(i)*1_000_000)
	}
	benchSink = uint64(out[0])
}

// BenchmarkProbeMACerDigestFrame measures the v0.8 default full-frame digest:
// header plus a 128-byte payload, skipping the tag slot.
func BenchmarkProbeMACerDigestFrame(b *testing.B) {
	m := newProbeMACer(benchSecret)
	frame := make([]byte, PayloadSizeWithHMAC+128)
	copy(frame[0:8], MagicBytes)
	var out [8]byte
	b.SetBytes(int64(len(frame)))
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		out = m.digestFrame(frame)
	}
	benchSink = uint64(out[0])
}

// BenchmarkBuildProbeFrame_NoPayload measures a 32-byte HMAC probe frame with
// no payload (the header-tag path).
func BenchmarkBuildProbeFrame_NoPayload(b *testing.B) {
	m := newProbeMACer(benchSecret)
	buf := make([]byte, PayloadSizeWithHMAC)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		buildProbeFrame(buf, uint64(i), uint64(i)*1_000_000, 0, m, HMACFullFrameCoverage)
	}
	benchSink = uint64(buf[0])
}

// BenchmarkBuildProbeFrame_128B measures a 160-byte HMAC probe frame with a
// 128-byte payload under the full-frame coverage.
func BenchmarkBuildProbeFrame_128B(b *testing.B) {
	const payload = 128
	m := newProbeMACer(benchSecret)
	buf := make([]byte, PayloadSizeWithHMAC+payload)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		buildProbeFrame(buf, uint64(i), uint64(i)*1_000_000, payload, m, HMACFullFrameCoverage)
	}
	benchSink = uint64(buf[0])
}

// BenchmarkEchoFrameKey measures the server's dup-guard identity derivation.
func BenchmarkEchoFrameKey(b *testing.B) {
	frame := make([]byte, PayloadSize)
	copy(frame[0:8], MagicBytes)
	binary.LittleEndian.PutUint64(frame[8:16], 1)
	binary.LittleEndian.PutUint64(frame[16:24], 2)
	b.ReportAllocs()
	for b.Loop() {
		benchSink = echoFrameKey(benchClientAddr, frame)
	}
}

// BenchmarkServerHandleDatagram_NoHMAC measures the server datagram path with
// a real netip.AddrPort (the *net.UDPConn read path), no HMAC and a discarded
// echo write.
func BenchmarkServerHandleDatagram_NoHMAC(b *testing.B) {
	s := newBenchUDPServer(b, "")
	frames := newBenchFrames(s, "", HMACHeaderCoverage, 0)
	ap := netip.MustParseAddrPort("203.0.113.9:45000")
	frame := frames.next()
	s.handleDatagram(frame, len(frame), benchClientAddr, ap, nil)
	if _, echoed := s.guard.seen[echoFrameKey(benchClientAddr, frame)]; !echoed {
		b.Fatal("benchmark frame was dropped instead of echoed")
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(frame)))
	for b.Loop() {
		frame := frames.next()
		s.handleDatagram(frame, len(frame), benchClientAddr, ap, nil)
	}
}

// BenchmarkServerHandleDatagram_WithHMAC measures the server datagram path
// with a bare 32-byte HMAC frame (the header-tag verify path), a real
// netip.AddrPort and a discarded echo write.
func BenchmarkServerHandleDatagram_WithHMAC(b *testing.B) {
	s := newBenchUDPServer(b, benchSecret)
	frames := newBenchFrames(s, benchSecret, HMACFullFrameCoverage, 0)
	ap := netip.MustParseAddrPort("203.0.113.9:45000")
	frame := frames.next()
	s.handleDatagram(frame, len(frame), benchClientAddr, ap, nil)
	if _, echoed := s.guard.seen[echoFrameKey(benchClientAddr, frame)]; !echoed {
		b.Fatal("benchmark frame was dropped instead of echoed")
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(frame)))
	for b.Loop() {
		frame := frames.next()
		s.handleDatagram(frame, len(frame), benchClientAddr, ap, nil)
	}
}

// BenchmarkServerUDPLoopbackEcho exercises the real *net.UDPConn server loop
// and a real UDP client echoing each probe over 127.0.0.1.
func BenchmarkServerUDPLoopbackEcho(b *testing.B) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	s := newBenchUDPServerWithConn(b, srvConn, "", "127.0.0.1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.serve()
	}()
	b.Cleanup(func() {
		_ = srvConn.Close()
		<-done
	})
	client, err := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = client.Close() })

	buf := make([]byte, PayloadSize)
	recv := make([]byte, MaxDatagramSize)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		buildProbeFrame(buf, uint64(i+1), uint64(time.Now().UnixNano()), 0, nil, HMACHeaderCoverage)
		if _, err := client.Write(buf); err != nil {
			b.Fatal(err)
		}
		n, err := client.Read(recv)
		if err != nil {
			b.Fatal(err)
		}
		if n != len(buf) {
			b.Fatalf("echo size = %d, want %d", n, len(buf))
		}
	}
}

// BenchmarkResponseQueue_PushDrain measures the steady-state reader-to-loop
// handoff: one pointer-free response pushed and drained per iteration. It must
// stay at 0 allocs/op (the queue reuses its ring buffer).
func BenchmarkResponseQueue_PushDrain(b *testing.B) {
	q := newResponseQueue(maxPendingWindow)
	never := make(chan struct{})
	b.ReportAllocs()
	var sum uint64
	var dst []response
	for i := 0; b.Loop(); i++ {
		if !q.push(response{seq: uint64(i)}, never, never) {
			b.Fatal("push rejected on a non-full queue")
		}
		dst = q.drain(dst)
		if len(dst) != 1 {
			b.Fatalf("drained %d responses, want 1", len(dst))
		}
		sum += dst[0].seq
	}
	benchSink = sum
}

// BenchmarkStatusRegistrySlotUpdate measures a probe loop's per-interval
// /status publish through its cached slot: one per-slot mutex, no registry lock
// and no label-map lookups, so 0 allocs/op.
func BenchmarkStatusRegistrySlotUpdate(b *testing.B) {
	reg := NewStatusRegistry()
	sl := reg.Slot("bench-target")
	ts := TargetStatus{Name: "bench-target", Address: "127.0.0.1:4000", SocketAgeSeconds: 1}
	b.ReportAllocs()
	for b.Loop() {
		sl.Update(ts)
	}
	benchSink = uint64(reg.readyCount.Load())
}

// BenchmarkStatusRegistryAnyReady_250Targets measures /readyz's check over a
// 250-target registry: lock-free O(1) via readyCount, 0 allocs/op, independent
// of target count.
func BenchmarkStatusRegistryAnyReady_250Targets(b *testing.B) {
	reg := NewStatusRegistry()
	for i := range 250 {
		name := fmt.Sprintf("t%03d", i)
		reg.Slot(name).Update(TargetStatus{Name: name, SocketAgeSeconds: 1})
	}
	b.ReportAllocs()
	var ready bool
	for b.Loop() {
		ready = reg.AnyReady()
	}
	if !ready {
		b.Fatal("AnyReady reported false with a ready target")
	}
	benchSink = 1
}

// TestLargeTargetListFootprint pins the per-target memory and goroutine scale
// of a 250-target fleet with the common production shape (adaptive RTO, MTU
// sweep, HMAC). The old design cost a 56KB eager response channel plus idle
// cancel-watcher goroutines per target; goroutines must stay <= 3.4/target and
// heap_alloc_kb must remain lean (far below the old 14MB channel floor alone).
func TestLargeTargetListFootprint(t *testing.T) {
	InitMetrics()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := wbRealEchoServer(t, ctx, benchSecret)
	const count = 250
	targets := make([]Target, 0, count)
	for i := range count {
		targets = append(targets, Target{
			Name:    fmt.Sprintf("scale_%03d", i),
			Address: addr,
		})
	}
	t.Cleanup(func() {
		for _, tg := range targets {
			deleteTargetSeries("scale", tg)
		}
	})

	reg := NewStatusRegistry()
	cfg := Config{
		Source:       "scale",
		Targets:      targets,
		Adaptive:     true,
		BaseInterval: 200 * time.Millisecond,
		BaseTimeout:  1 * time.Second,
		EchoSecret:   benchSecret,
		HmacCoverage: HMACFullFrameCoverage,
		MTUSweep:     5 * time.Minute,
		Status:       reg,
	}

	// Let any test-runtime goroutines settle before the baseline sample.
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	done := make(chan error, 1)
	go func() { done <- RunClient(ctx, cfg) }()
	time.Sleep(500 * time.Millisecond)

	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	goroutinesDelta := runtime.NumGoroutine() - baseGoroutines
	heapAllocKB := ms.HeapAlloc / 1024
	heapInuseKB := ms.HeapInuse / 1024
	t.Logf("goroutines_delta=%d heap_alloc_kb=%d heap_inuse_kb=%d heap_objects=%d",
		goroutinesDelta, heapAllocKB, heapInuseKB, ms.HeapObjects)

	if goroutinesDelta > 850 {
		t.Errorf("goroutines_delta = %d, want <= 850 (<= 3.4/target; old design was ~5.0/target)", goroutinesDelta)
	}
	// The old eager 1000-slot response channel alone was ~56KB/target, ~14MB for
	// this fleet; the lean shape must stay well under that with full metrics.
	if heapAllocKB > 12*1024 {
		t.Errorf("heap_alloc_kb = %d, want <= %d (old eager channels alone were ~%d)", heapAllocKB, 12*1024, 250*56)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunClient returned error: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("RunClient did not stop within 15s")
	}
}
