package prober

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
)

// runMTUSweep periodically discovers the largest probe frame the path
// carries with the DF bit set ("largest survives", no ICMP involved):
// a no-echo at size N (after the one retry sweepOnce applies) means the
// path does not survive N. Results feed link_path_mtu_bytes and /status.
// DF probes that vanish are counted in link_mtu_probes_lost_total —
// deliberately OUTSIDE the main sent/rtt/timed_out/corrupted balance so
// MTU probing never pollutes the loss ratio. The sweep uses its OWN DF-set
// socket so the main probe socket's fragmentation behavior is untouched; it
// is kept alive across sweeps (dialed lazily, retired only when a sweep
// fails) so an idle 5m-sweep does not pay an fd + watcher goroutine per
// tick. Echoes are held to the same identity checks as the main reader's
// responses (see readEcho): echoed sequence, echoed timestamp byte-equality,
// and the echoed HMAC tag when -echo-secret is set — the sweep socket is a
// connected socket on the same public frame layout, so an echo that the
// prober did not send must not steer the search.
func runMTUSweep(ctx context.Context, t Target, cfg Config, m targetMetrics, state *probeLoopState, logger *slog.Logger) {
	defer func() {
		if r := recover(); r != nil {
			logger.Error("Panic in MTU sweep; stopping sweep", "panic", r)
			m.internalPanic.Inc()
		}
	}()
	// NewTimer(0): the first sweep fires immediately so path_mtu_bytes
	// is populated on startup instead of after the first full interval.
	timer := time.NewTimer(0)
	defer timer.Stop()
	headerSize := probeHeaderSize(cfg.EchoSecret)
	var warnedDF bool
	var warnedDSCP bool
	// swConn is the sweep's persistent DF socket. connMu exists only so the
	// cancellation watcher below can close it from its own goroutine.
	var (
		connMu sync.Mutex
		swConn net.Conn
	)
	// retire closes and forgets the current socket, so the next sweep dials
	// afresh. Idempotent: the watcher and the loop can both call it.
	retire := func() {
		connMu.Lock()
		c := swConn
		swConn = nil
		connMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}
	// ONE cancellation watcher for the whole sweep lifetime (instead of one
	// per sweep): closing the current socket is what unblocks an in-flight
	// DF send or read immediately, so probeTarget's tracked join stays
	// inside stragglerStopTimeout.
	watchDone := make(chan struct{})
	defer func() {
		close(watchDone)
		retire()
	}()
	go func() {
		select {
		case <-ctx.Done():
			retire()
		case <-watchDone:
		}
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
			c, err := dialUDP(ctx, "udp", t.Address)
			if err != nil {
				// Transient dial failure: the main loop governs link_up; just wait for next tick.
				stopDrain(timer)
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
			// Mark the sweep socket like the main probes: -dscp exists so QoS-managed
			// networks treat probes as the traffic class they emulate, and on a policed
			// path an unmarked DF probe can be shaped or dropped differently from the
			// marked main probes — the sweep would then report a smaller MTU than the
			// path actually provides. Best effort, warned once.
			if cfg.DSCP > 0 {
				if err := setDSCP(c, cfg.DSCP, c.RemoteAddr()); err != nil {
					if !warnedDSCP {
						warnedDSCP = true
						logger.Warn("MTU sweep probes cannot be DSCP-marked; sweep continues unmarked", "dscp", cfg.DSCP, "err", err)
					}
				}
			}
			connMu.Lock()
			// Re-check cancellation under the lock the watcher retires
			// through: a cancel that ALREADY ran (or is running now) retired
			// nothing, because this socket was not yet published — storing it
			// now would hand the loop a socket the watcher can never close,
			// stranding probeTarget's tracked join past stragglerStopTimeout.
			if ctx.Err() != nil {
				connMu.Unlock()
				_ = c.Close()
				return
			}
			swConn = c
			connMu.Unlock()
			conn = c
		}
		largest, ok := sweepOnce(ctx, conn, cfg, m, state)
		if ok {
			// Report the full probe frame size (header + payload);
			// add 28 elsewhere for IP/UDP overhead when comparing to
			// interface MTUs.
			frame := int64(headerSize + largest)
			m.pathMTU.Set(float64(frame))
			state.pathMTU.Store(frame)
		}
		// A failed sweep (link down, DF-blocked, or a socket that errored
		// mid-sweep) retires the socket so the next tick re-dials. So does a
		// sweep that converged BELOW the full probe size: a DF send that hit
		// EMSGSIZE leaves the kernel's error state (PMTU/ICMP) latched on
		// this 5-tuple, and a persistent socket would replay it onto the next
		// sweep's probes. Only a healthy full-size sweep keeps the socket. A
		// cancelled sweep is retired by the watcher.
		if !ok || largest < MaxPayloadBytes {
			retire()
		}
		if ctx.Err() != nil {
			return
		}
		stopDrain(timer)
		timer.Reset(cfg.MTUSweep)
	}
}

// mtuDeadline returns the applied timeout for a DF probe (max of BaseTimeout
// and the main loop's current adaptive RTO).
func mtuDeadline(cfg Config, state *probeLoopState) time.Duration {
	deadline := cfg.BaseTimeout
	if ns := state.rtoNs.Load(); ns > 0 {
		if rto := time.Duration(ns); rto > deadline {
			deadline = rto
		}
	}
	return deadline
}

// readEcho waits until deadline for an echo of size bytes matching one of seqs
// and its sent timestamp/HMAC tag. Foreign or other-size datagrams are skipped.
// mac is the sweep's ONE reusable verifier (nil when -echo-secret is unset):
// building an hmac state per DF probe attempt allocated on every step of the
// binary search. The state is safe here because send and read are sequential
// on the sweep's single goroutine, and every digest/verify resets it.
func readEcho(ctx context.Context, conn net.Conn, buf []byte, size int, seqs []uint64, sent map[uint64]uint64, mac *probeMACer, coverage HmacCoverage, deadline time.Time) error {
	readErrs := 0
	for {
		// Slice the read deadline into mtuReadArm increments so cancellation
		// interrupts a long adaptive RTO wait promptly without extending deadline.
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
				// Bounded arm expired before the real deadline: re-arm.
				// This is also the between-arms cancellation checkpoint.
				if cerr := ctx.Err(); cerr != nil {
					return cerr
				}
				readErrs = 0
				continue
			}
			// A non-timeout error on a connected UDP socket is usually an
			// ICMP-derived condition (frag-needed/EMSGSIZE from an earlier,
			// larger DF probe, or port/host unreachable). ICMP messages carry
			// no sequence identity, so charging one to the probe currently
			// awaited would step the search below the real MTU. The probes
			// were already sent; only the absolute deadline decides loss.
			// Bounded so a genuinely broken socket cannot spin here.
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
		// Cancellation checkpoint on EVERY received datagram, not only
		// on arm expiry: the skip paths below re-arm immediately, so a
		// socket that receives at least one datagram per arm (late echoes
		// of earlier sweep sizes, or any other traffic from the target
		// address) would otherwise never let an arm expire and defer
		// cancellation to the whole applied RTO — the adaptive 2*SRTT
		// floor is unbounded above, which can outlive the target loop's
		// join bound (spurious straggler marking on reload).
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if n != size || string(buf[0:8]) != MagicBytes {
			continue // a foreign or other-size datagram: keep waiting for ours
		}
		got := binary.LittleEndian.Uint64(buf[8:16])
		var awaited uint64
		awaitedOK := false
		for _, s := range seqs {
			if got == s {
				awaited, awaitedOK = s, true
				break
			}
		}
		if !awaitedOK {
			continue // a foreign sequence: keep waiting for ours
		}
		wantSent, ok := sent[awaited]
		if !ok {
			// The caller awaited this sequence but never recorded its
			// timestamp: the frame layout is known but the echo cannot be
			// authenticated against what we sent — treat as foreign.
			continue
		}
		if binary.LittleEndian.Uint64(buf[16:24]) != wantSent {
			// Echoed payload does not match what we sent: corruption,
			// replay, or spoofing. Skip it exactly like the main reader;
			// the probe stays lost at the absolute deadline.
			continue
		}
		if mac != nil {
			// Verify under the coverage the sweep SENT with — exactly one,
			// never either. Accepting the other coverage would let a frame
			// tagged for a different deployment satisfy this probe, and it
			// contradicts the main reader, which has no fallback. buf[24:32]
			// is in bounds here: a MACer means size >= PayloadSizeWithHMAC
			// and the size gate above matched n == size.
			payload := size - PayloadSizeWithHMAC
			var ok bool
			if tagsPayload(coverage, payload) {
				ok = mac.verifyFullFrame(buf[:n])
			} else {
				ok = mac.verifyHeader(got, wantSent, buf[24:32])
			}
			if !ok {
				continue // wrong tag: not an echo the prober sent
			}
		}
		return nil
	}
}

const mtuMaxReadErrors = 3

// mtuReadArm bounds a single MTU-sweep read arm so cancellation is honored promptly.
const mtuReadArm = 500 * time.Millisecond

// sweepOnce binary-searches [0, MaxPayloadBytes] for the largest payload
// that echoes back on the DF socket. A failed size is retried once
// before it counts as "does not survive": a single dropped probe on a
// lossy path would otherwise converge far below the real MTU and make
// path_mtu_bytes flap (e.g. 1424 → 1248 at 1% loss). A success
// short-circuits its retry, so a healthy path still costs one probe per
// size. ~2*log2(MaxPayloadBytes) probes when the path is smaller; 3 when
// the link is down (the full-size probe and its retry fail, then the
// header-only probe aborts, leaving the gauge at its last known value).
// Each failed probe costs one probe deadline of wait, so a sweep is
// milliseconds on healthy links.
func sweepOnce(ctx context.Context, conn net.Conn, cfg Config, m targetMetrics, state *probeLoopState) (int, bool) {
	deadline := mtuDeadline(cfg, state)
	headerSize := probeHeaderSize(cfg.EchoSecret)
	buf := make([]byte, MaxDatagramSize)
	// Start in the upper half of uint64 so MTU sweep sequences never collide
	// with the main loop's 1..N sequences in echoDupGuard when both fire within
	// the same Windows clock-quantization tick.
	const mtuSeqBase uint64 = 1 << 63
	seq := mtuSeqBase
	// One reusable HMAC state for the sweep's own goroutine.
	var mac *probeMACer
	if cfg.EchoSecret != "" {
		mac = newProbeMACer(cfg.EchoSecret)
	}
	// sent maps each sequence this sweep actually wrote to the timestamp it
	// carried: readEcho needs both to authenticate an echoed frame (echoed
	// ts must byte-equal what we sent, and the echoed tag must match the
	// HMAC over that pair when -echo-secret is set). Bounded by one sweep's
	// probe count (~2*log2(MaxPayloadBytes)+2).
	sent := make(map[uint64]uint64)

	// send writes one DF probe carrying payload bytes and returns the
	// sequence it used; 0 means the write failed (already counted lost).
	send := func(payload int) uint64 {
		if ctx.Err() != nil {
			return 0
		}
		seq++
		ts := uint64(time.Now().UnixNano())
		// One spelling of the wire layout, shared with the main prober:
		// see buildProbeFrame.
		buildProbeFrame(buf, seq, ts, payload, mac, cfg.HmacCoverage)
		// Bounded write, like every other socket-op in the sweep: a UDP
		// send can block when the local send buffer is saturated (peer
		// stopped reading), and the probe join at client.go's probeTarget
		// waits on the sweep goroutine — a wedged send would otherwise keep
		// the target unprobed past every bound. Clamp the deadline to the
		// caller's cancellation so a reload/shutdown does not wait out the
		// full probe deadline in a blocked send.
		writeDeadline := time.Now().Add(deadline)
		if cd, ok := ctx.Deadline(); ok && cd.Before(writeDeadline) {
			writeDeadline = cd
		}
		_ = conn.SetWriteDeadline(writeDeadline)
		if _, err := conn.Write(buf[:headerSize+payload]); err != nil {
			// A cancelled probe is not a sent or lost probe. This is the
			// send-side twin of waitEcho's guard: counting a teardown here
			// fabricated loss in link_mtu_probes_lost_total, the ratio
			// operators alert on, on every mid-sweep reload.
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

	// waitEcho waits for an echo of THIS payload size whose sequence is one we
	// actually sent for it and whose echoed timestamp and (when configured)
	// HMAC tag match what we sent (see readEcho). Accepting every sequence
	// sent for this payload keeps the retry semantics: an echo of the first
	// attempt arriving during the retry still proves survival.
	waitEcho := func(payload int, seqs ...uint64) bool {
		if err := readEcho(ctx, conn, buf, headerSize+payload, seqs, sent, mac, cfg.HmacCoverage, time.Now().Add(deadline)); err != nil {
			// A cancelled read is not a lost probe: readEcho deliberately
			// returns ctx.Err() so the sweep winds down promptly on
			// reload/shutdown, and counting it here would fabricate a loss
			// in link_mtu_probes_lost_total on every mid-sweep teardown — the
			// ratio operators are told to alert on (lost/sent). Only a probe
			// that genuinely got no echo inside its deadline counts.
			if ctx.Err() == nil {
				m.mtuLost.Inc()
			}
			return false
		}
		return true
	}
	// probeOnce is a single attempt with no retry: used for the header-only
	// abort probe, where paying the loser's timeout twice would be pointless.
	probeOnce := func(payload int) bool {
		s := send(payload)
		return s != 0 && waitEcho(payload, s)
	}
	// probeSurvives retries one loss before believing it: on a lossy path
	// (1% is enough) a single dropped probe would otherwise step the search
	// down from a size that actually fits, and path_mtu_bytes would flap
	// between sweeps.
	probeSurvives := func(payload int) bool {
		s1 := send(payload)
		if s1 == 0 {
			return false
		}
		if waitEcho(payload, s1) {
			return true
		}
		// Cancelled mid-sweep: do not pay the retry timeout after the
		// caller asked us to stop.
		if ctx.Err() != nil {
			return false
		}
		s2 := send(payload)
		if s2 == 0 {
			return false
		}
		return waitEcho(payload, s1, s2)
	}

	// Fast path: a healthy full-size path answers on the first probe — the
	// retry only fires after a loss, so the healthy case still costs one.
	if probeSurvives(MaxPayloadBytes) {
		return MaxPayloadBytes, true
	}
	if !probeOnce(0) {
		// Even the header-only DF probe dies: link down or DF-blocked
		// path. Leave the last known gauge value untouched. No retry here:
		// this is the abort path, and a dead link must not pay the loser's
		// timeout twice.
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
