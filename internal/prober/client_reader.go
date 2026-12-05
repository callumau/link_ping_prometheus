package prober

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"time"
)

// maxConsecutiveReadFails bounds successive UNEXPECTED socket Read errors in
// the reader goroutine. ICMP-derived errors are classified out (see
// isPeerUnreachable) because a down peer is a normal monitoring condition;
// what remains is a genuinely misbehaving socket, which must not spin the
// reader at Debug level forever — the reader exits and the main loop re-dials.
const maxConsecutiveReadFails = 10

// isPeerUnreachable reports whether err is an ICMP-derived peer/path failure
// rather than a local socket failure. On a connected UDP socket these arrive
// as ECONNREFUSED (Linux port-unreachable), ECONNRESET (Windows reports the
// same condition this way) or EHOSTUNREACH/ENETUNREACH (a router replied with
// unreachable). The probe times out naturally and must keep its reader.
//
// The errno set is per-platform (peerUnreachableErrnos, in the
// unreachable_*.go files): Windows reports raw winsock codes, so a single
// cross-platform list built from the portable syscall constants would compile
// everywhere and never match there.
func isPeerUnreachable(err error) bool {
	for _, target := range peerUnreachableErrnos {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

type response struct {
	seq uint64
	ts  uint64
	// recvAt is the receive instant as a time.Time, NOT UnixNano: the
	// monotonic reading it carries is what makes the RTT subtraction
	// immune to a wall-clock step (a `date`/NTP jump or a VM snapshot
	// restore while a probe is in flight produced a NEGATIVE sample —
	// link_rtt_seconds_sum went backwards and AdaptiveStats went
	// negative, collapsing the RTO floor).
	recvAt time.Time
	// recvQPC is the same instant on the high-resolution Windows counter
	// (0 when unavailable); the wall clock alone is interrupt-time
	// quantized there, which computed sub-quantum RTTs as exactly 0.
	recvQPC   uint64
	corrupted bool
}

// sentStamp carries the send-time markers for one in-flight probe:
// sentAt is the instant the RTT and the timeout sweep use (it carries the
// monotonic reading, so a wall-clock step cannot move it), sentNS is the
// wire timestamp the echo must byte-equal, and qpc is the same instant on
// the Windows high-resolution counter.
type sentStamp struct {
	sentAt time.Time
	sentNS int64
	qpc    uint64
}

func (l *echoLoop) runReader() {
	defer close(l.readerDone)
	// Same panic contract as the echo loop: a reader panic is
	// per-event corruption, not a link condition. close(readerDone)
	// still fires (deferred above), so the main loop re-dials via the
	// errReaderDead path instead of probing into a void, and the
	// failure is counted and logged at Error rather than vanishing.
	defer func() {
		if r := recover(); r != nil {
			l.logger.Error("Panic in UDP reader; stopping reader", "panic", r)
			l.m.internalPanic.Inc()
		}
	}()
	// Read into a buffer larger than the payload so an oversized
	// datagram is not silently truncated to PayloadSize by the kernel
	// and mistaken for a valid probe (Read truncates to the buffer).
	// Frame shape: constant for this socket's lifetime (depends only
	// on configuration fixed at loop start).
	buf := make([]byte, MaxDatagramSize)
	// Scratch for regenerating the expected payload pattern; reused
	// across packets (single reader goroutine).
	var payloadScratch []byte
	if l.cfg.Payload > 0 {
		payloadScratch = make([]byte, l.cfg.Payload)
	}
	// One reusable HMAC state for the reader goroutine (the send loop
	// has its own; crypto/hmac state is not safe for concurrent use).
	var rMac *probeMACer
	if l.cfg.EchoSecret != "" {
		rMac = newProbeMACer(l.cfg.EchoSecret)
	}
	deadlineFails := 0
	// readFails bounds consecutive non-timeout Read errors: they can be
	// persistent (a dead interface surfaces each poll as an error) and a
	// bare `continue` would busy-spin at Debug level. Reset on any
	// successful read or timeout.
	readFails := 0
	for {
		if l.ctx.Err() != nil {
			return
		}
		if err := l.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			// A deadline that cannot be set means the socket is unusable;
			// bail out instead of hot-spinning on a guaranteed error. The
			// periodic reconnect re-creates the reader.
			deadlineFails++
			if deadlineFails >= 3 {
				l.logger.Error("SetReadDeadline persistently failing; stopping reader", "err", err)
				return
			}
			continue
		}
		deadlineFails = 0

		n, err := l.conn.Read(buf)
		if err != nil {
			if os.IsTimeout(err) {
				readFails = 0
				continue
			}
			if errors.Is(err, net.ErrClosed) || l.ctx.Err() != nil {
				return
			}
			// ICMP-derived errors (port unreachable / host or net
			// unreachable — Windows reports the port case as a reset) are the
			// NORMAL signal that the far end or a hop is down: the probe
			// simply times out. They must not count as reader failures, or a
			// legitimately DOWN target would kill its reader once a second,
			// bump link_prober_internal_errors_total and flood the log with
			// Errors — for a state the monitor is supposed to report calmly.
			if isPeerUnreachable(err) {
				readFails = 0
				l.logger.Debug("UDP read error (peer unreachable); probe will time out", "err", err)
				continue
			}
			// Anything else persistent is unexpected: bound it so the reader
			// cannot spin at Debug level forever.
			readFails++
			if readFails >= maxConsecutiveReadFails {
				l.logger.Error("Persistent UDP read errors; stopping reader",
					"consecutive_failures", readFails, "err", err)
				return
			}
			l.logger.Debug("UDP read error", "err", err)
			continue
		}
		readFails = 0
		// Stamp the receive instant BEFORE any validation: the size,
		// magic and (with -echo-secret) full-frame HMAC gates cost 1-3us
		// of SHA-256, which is material on LAN RTTs and would bias every
		// sample by that amount. Everything after this line is our own
		// filtering, not time on the wire.
		recvAt := time.Now()
		recvQPC, _ := qpcNow()
		if n != l.expectedSize {
			continue
		}
		if string(buf[0:8]) != MagicBytes {
			continue
		}

		seq := binary.LittleEndian.Uint64(buf[8:16])
		ts := binary.LittleEndian.Uint64(buf[16:24])
		if l.cfg.EchoSecret != "" {
			// Verify under the coverage this client SENT with; no
			// fallback is needed or safe: the server echoes buf[:n]
			// unmodified (server.go WriteTo), so an echo can only carry
			// the tag we wrote. A full-frame frame is either echoed
			// intact (the dual-accept server) or never echoes at all —
			// a v0.7 header-only server rejects it before echoing,
			// which is why -hmac-coverage=header remains the documented
			// escape hatch for a v0.7 peer. Zero-payload frames are
			// excluded from the full-frame check because the two
			// coverages coincide byte-for-byte there (pinned by
			// TestHMACCoverageZeroPayloadEquivalence), so the header
			// check is the same check.
			if tagsPayload(l.cfg.HmacCoverage, l.cfg.Payload) {
				if !rMac.verifyFullFrame(buf[:n]) {
					continue
				}
			} else if !rMac.verifyHeader(seq, ts, buf[24:32]) {
				continue
			}
		}
		resp := response{seq: seq, ts: ts, recvAt: recvAt, recvQPC: recvQPC}
		if l.cfg.Payload > 0 {
			// Validate the echoed payload byte-for-byte against the
			// pattern regenerated from the frame's own seq/ts.
			plOff := PayloadSize
			if l.cfg.EchoSecret != "" {
				plOff = PayloadSizeWithHMAC
			}
			fillPayload(payloadScratch, seq, ts)
			resp.corrupted = !bytes.Equal(payloadScratch, buf[plOff:plOff+l.cfg.Payload])
		}

		// Push with PRIORITY over cancellation: this select must not
		// gamble on the random case pick when both the channel and
		// ctx.Done are ready - an echo already parsed (read from the
		// wire) and then dropped here would be swept as a timeout at
		// loop exit (fabricated loss on a probe the link answered).
		// respCh is sized to the pending-window cap, so a non-blocking
		// send has room on every realistic path; the blocking fallback
		// exists only for the pathological full-channel case, where the
		// done/ctx branches still bound the reader.
		select {
		case l.respCh <- resp:
		default:
			select {
			case l.respCh <- resp:
			case <-l.ctx.Done():
				return
			case <-l.done:
				return
			}
		}
	}
}
