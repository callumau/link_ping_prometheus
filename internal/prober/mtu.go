package prober

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

// runMTUSweep discovers the largest frame the path carries with DF set ("largest
// survives", no ICMP), feeding link_path_mtu_bytes. Its counters are a separate
// namespace, deliberately OUTSIDE the main loss balance. It uses its own DF-set
// socket, kept across sweeps and retired when a sweep fails.
func runMTUSweep(ctx context.Context, t Target, cfg Config, m targetMetrics, state *probeLoopState, logger *slog.Logger) {
	defer func() {
		if r := recover(); r != nil {
			logger.Error("Panic in MTU sweep; stopping sweep", "panic", r)
			m.internalPanic.Inc()
		}
	}()
	// The first sweep fires immediately so path_mtu_bytes is populated at startup.
	timer := time.NewTimer(0)
	defer timer.Stop()
	headerSize := probeHeaderSize(cfg.EchoSecret)
	var warnedDF bool
	var warnedDSCP bool
	// One reusable HMAC state across every sweep of this target.
	var mac *probeMACer
	if cfg.EchoSecret != "" {
		mac = newProbeMACer(cfg.EchoSecret)
	}
	// connMu lets the cancellation watcher close the socket from its goroutine.
	var (
		connMu sync.Mutex
		swConn net.Conn
	)
	// retire closes and forgets the socket; idempotent (watcher and loop both call).
	retire := func() {
		connMu.Lock()
		c := swConn
		swConn = nil
		connMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}
	// Closing the socket unblocks a DF send or read, keeping probeTarget's join
	// inside stragglerStopTimeout; AfterFunc avoids an idle watcher goroutine.
	stopWatch := context.AfterFunc(ctx, retire)
	defer func() {
		stopWatch()
		retire()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		connMu.Lock()
		conn := swConn
		connMu.Unlock()
		if conn == nil {
			c, err := dialUDP(ctx, "udp", t.effectiveDialAddress())
			if err != nil {
				// Transient dial failure: the main loop governs link_up.
				timer.Reset(cfg.MTUSweep)
				continue
			}
			if ctx.Err() != nil {
				c.Close()
				return
			}
			if err := setDontFragment(c); err != nil {
				c.Close()
				if !warnedDF {
					warnedDF = true
					logger.Warn("MTU sweep disabled: cannot set DF on this platform", "err", err)
				}
				return
			}
			// Mark it like the main probes: an unmarked DF probe can be shaped
			// differently and report a smaller MTU. Best effort, warned once.
			if cfg.DSCP > 0 {
				if err := setDSCP(c, cfg.DSCP, c.RemoteAddr()); err != nil {
					if !warnedDSCP {
						warnedDSCP = true
						logger.Warn("MTU sweep probes cannot be DSCP-marked; sweep continues unmarked", "dscp", cfg.DSCP, "err", err)
					}
				}
			}
			connMu.Lock()
			// Re-check under the watcher's lock: a cancel that already ran retired
			// nothing, so publishing now would strand the join.
			if ctx.Err() != nil {
				connMu.Unlock()
				_ = c.Close()
				return
			}
			swConn = c
			connMu.Unlock()
			conn = c
		}
		largest, ok := func() (int, bool) {
			bufPtr := mtuBufPool.Get().(*[]byte)
			defer mtuBufPool.Put(bufPtr)
			return sweepOnceWithMAC(ctx, conn, cfg, m, state, *bufPtr, mac)
		}()
		if ok {
			// Header + payload; add IP/UDP overhead elsewhere for interface MTUs.
			frame := int64(headerSize + largest)
			m.pathMTU.Set(float64(frame))
			state.pathMTU.Store(frame)
		}
		// Retire unless healthy and full-size: an EMSGSIZE leaves the kernel's
		// PMTU/ICMP error latched on the 5-tuple, which the next sweep would hit.
		if !ok || largest < MaxPayloadBytes {
			retire()
		}
		if ctx.Err() != nil {
			return
		}
		timer.Reset(cfg.MTUSweep)
	}
}

// mtuDeadline returns the DF probe timeout: max of BaseTimeout and the applied RTO.
func mtuDeadline(cfg Config, state *probeLoopState) time.Duration {
	deadline := cfg.BaseTimeout
	if ns := state.rtoNs.Load(); ns > 0 {
		if rto := time.Duration(ns); rto > deadline {
			deadline = rto
		}
	}
	return deadline
}

// readEcho waits until deadline for an echo of size bytes matching one of seqs and
// its sent timestamp/HMAC tag; foreign datagrams are skipped. mac is one reusable
// verifier, safe because send and read are sequential here.
func readEcho(ctx context.Context, conn net.Conn, buf []byte, size int, seqs []uint64, sent map[uint64]uint64, mac *probeMACer, coverage HmacCoverage, deadline time.Time) error {
	readErrs := 0
	for {
		// Sliced into mtuReadArm increments so cancellation interrupts a long RTO
		// wait without extending the deadline.
		arm := deadline
		if d := time.Until(deadline); d > mtuReadArm {
			arm = time.Now().Add(mtuReadArm)
		}
		if err := conn.SetReadDeadline(arm); err != nil {
			return err
		}
		n, err := conn.Read(buf)
		if err != nil {
			if os.IsTimeout(err) && !time.Now().After(deadline) {
				if cerr := ctx.Err(); cerr != nil {
					return cerr
				}
				readErrs = 0
				continue
			}
			// Usually ICMP-derived (EMSGSIZE from a larger DF probe). ICMP carries no
			// sequence identity, so charging it to the awaited probe would step the
			// search below the real MTU; the absolute deadline decides loss. Bounded.
			if !time.Now().After(deadline) && readErrs < mtuMaxReadErrors {
				readErrs++
				if cerr := ctx.Err(); cerr != nil {
					return cerr
				}
				continue
			}
			return err
		}
		readErrs = 0
		// Checked on EVERY datagram, not only on arm expiry: steady traffic would
		// otherwise defer cancellation to the whole RTO and outlive the join bound.
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if n != size || string(buf[0:8]) != MagicBytes {
			continue // a foreign or other-size datagram: keep waiting for ours
		}
		got := binary.LittleEndian.Uint64(buf[8:16])
		if !slices.Contains(seqs, got) {
			continue // a foreign sequence: keep waiting for ours
		}
		wantSent, ok := sent[got]
		if !ok {
			// No recorded timestamp for it: cannot authenticate, treat as foreign.
			continue
		}
		if binary.LittleEndian.Uint64(buf[16:24]) != wantSent {
			// Timestamp mismatch: corruption, replay or spoofing.
			continue
		}
		if mac != nil && !mac.verify(buf[:n], got, wantSent, coverage) {
			continue // wrong tag: not an echo the prober sent
		}
		return nil
	}
}

// mtuMaxReadErrors bounds non-timeout read errors per deadline.
const mtuMaxReadErrors = 3

// mtuReadArm bounds one read arm so cancellation is honored.
const mtuReadArm = 500 * time.Millisecond

// mtuBufPool pools idle MTU sweep buffers: a 1500-byte slice is only needed
// during a sweep, not across the (typically 5-minute) sleep between them.
var mtuBufPool = sync.Pool{New: func() any {
	b := make([]byte, MaxDatagramSize)
	return &b
}}

// sweepOnce binary-searches [0, MaxPayloadBytes] for the largest echoing payload.
// A failed size is retried once, or one drop on a lossy path would converge below
// the real MTU and flap the gauge. Tests call this form; production reuses one
// probeMACer via sweepOnceWithMAC.
func sweepOnce(ctx context.Context, conn net.Conn, cfg Config, m targetMetrics, state *probeLoopState, buf []byte) (int, bool) {
	var mac *probeMACer
	if cfg.EchoSecret != "" {
		mac = newProbeMACer(cfg.EchoSecret)
	}
	return sweepOnceWithMAC(ctx, conn, cfg, m, state, buf, mac)
}

func sweepOnceWithMAC(ctx context.Context, conn net.Conn, cfg Config, m targetMetrics, state *probeLoopState, buf []byte, mac *probeMACer) (int, bool) {
	deadline := mtuDeadline(cfg, state)
	headerSize := probeHeaderSize(cfg.EchoSecret)
	// Upper half of uint64: sweep sequences never collide with the main loop's.
	const mtuSeqBase uint64 = 1 << 63
	seq := mtuSeqBase
	// sent maps each sequence this sweep wrote to its timestamp.
	sent := make(map[uint64]uint64)

	// send writes one DF probe and returns its sequence; 0 means the write failed.
	send := func(payload int) uint64 {
		if ctx.Err() != nil {
			return 0
		}
		seq++
		now := time.Now()
		ts := uint64(now.UnixNano())
		buildProbeFrame(buf, seq, ts, payload, mac, cfg.HmacCoverage)
		// Bounded write: a saturated send buffer would block, and the join waits here.
		_ = conn.SetWriteDeadline(clampDeadline(ctx, now, deadline))
		if _, err := conn.Write(buf[:headerSize+payload]); err != nil {
			// A cancelled probe is neither sent nor lost: teardown must not
			// fabricate loss.
			if ctx.Err() == nil {
				m.mtuSent.Inc()
				m.mtuLost.Inc()
			}
			return 0
		}
		m.mtuSent.Inc()
		sent[seq] = ts
		return seq
	}

	// waitEcho accepts any sequence sent for this payload, so an echo of the first
	// attempt arriving during the retry still proves survival.
	waitEcho := func(payload int, seqs ...uint64) bool {
		if err := readEcho(ctx, conn, buf, headerSize+payload, seqs, sent, mac, cfg.HmacCoverage, time.Now().Add(deadline)); err != nil {
			// A cancelled read is not a lost probe: only a probe that genuinely got
			// no echo inside its deadline counts.
			if ctx.Err() == nil {
				m.mtuLost.Inc()
			}
			return false
		}
		return true
	}
	probeOnce := func(payload int) bool {
		s := send(payload)
		return s != 0 && waitEcho(payload, s)
	}
	// probeSurvives retries one loss before believing it: a single drop on a lossy
	// path would step the search below a size that fits.
	probeSurvives := func(payload int) bool {
		s1 := send(payload)
		if s1 == 0 {
			return false
		}
		if waitEcho(payload, s1) {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		s2 := send(payload)
		if s2 == 0 {
			return false
		}
		return waitEcho(payload, s1, s2)
	}

	// Fast path: a healthy full-size path answers on the first probe.
	if probeSurvives(MaxPayloadBytes) {
		return MaxPayloadBytes, true
	}
	if !probeOnce(0) {
		// Even the header-only DF probe dies: link down or DF-blocked.
		return -1, false
	}
	lo, hi := 1, MaxPayloadBytes-1
	best := 0
	for lo <= hi {
		if ctx.Err() != nil {
			return -1, false
		}
		mid := int(uint(lo+hi) >> 1)
		if probeSurvives(mid) {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if ctx.Err() != nil {
		return -1, false
	}
	return best, true
}
