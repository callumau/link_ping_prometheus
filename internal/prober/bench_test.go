package prober

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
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
	InitMetrics()
	oldGlobal, oldIP := MaxPktsGlobal, MaxPktsPerIP
	// The limiter reads the caps at construction, so raise them first.
	MaxPktsGlobal, MaxPktsPerIP = benchHighCap, benchHighCap
	allowed, err := ParseAllowlist(benchClientAddr.String())
	if err != nil {
		b.Fatal(err)
	}
	s := newUDPServer(context.Background(), discardPacketConn{}, benchSource, allowed, secret)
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
// allocs/op is not 0 on the header-tag paths, and that is a real finding, not
// benchmark noise: a digestHeader verify allocates 2 objects / 24B (its
// `[]byte(MagicBytes)` conversion plus its local seq/ts array escaping through
// the `hash.Hash.Write` interface), while a digestFrame verify — a slice
// straight from the frame — allocates none. So hmac_bare and
// hmac_header_payload1400 (digestFrame misses, then digestHeader) show
// 24 B/op 2 allocs/op, and hmac_full_frame_payload1400 — the v0.8 default —
// shows 0. A change to that profile is a per-packet change at the
// MaxPktsGlobal cap.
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
// and probeMACer digests through its own scratch, so any allocation here
// belongs to the frame/HMAC code under test: plain and the 1432-byte
// full-frame case measure 0 allocs/op, while hmac_full_frame (whose zero
// payload takes the digestHeader path on both the build and the verify side)
// measures 4 allocs/op / 48B — 2 per digestHeader, as documented on
// BenchmarkHandlePacket.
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
// steady state: one mutex acquisition each plus a map update on a live
// window. now is held fixed so the one-second window never rolls (the reset
// is the once-per-second outlier, not the per-packet cost) and the caps are
// raised so neither call takes its reject branch.
func BenchmarkRateLimiter(b *testing.B) {
	oldGlobal, oldIP := MaxPktsGlobal, MaxPktsPerIP
	MaxPktsGlobal, MaxPktsPerIP = benchHighCap, benchHighCap
	b.Cleanup(func() { MaxPktsGlobal, MaxPktsPerIP = oldGlobal, oldIP })
	rl := newRateLimiter(MaxPktsPerIP, MaxPktsGlobal)
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		if rl.chargeGlobal(now) != "" || rl.chargeIP(now, benchClientAddr) != "" {
			b.Fatal("rate limiter rejected a packet below its cap")
		}
	}
}
