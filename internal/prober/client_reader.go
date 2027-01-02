package prober

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"time"
)

// maxConsecutiveReadFails bounds UNEXPECTED read errors: the reader then exits and
// the main loop re-dials.
const maxConsecutiveReadFails = 10

// readerReadArm bounds one read deadline so a parked reader notices cancellation.
const readerReadArm = 500 * time.Millisecond

// isPeerUnreachable reports whether err is an ICMP-derived peer/path failure
// rather than a local socket failure. The errno set is per-platform (see
// unreachable_*.go): Windows reports raw winsock codes the portable constants
// never match.
func isPeerUnreachable(err error) bool {
	for _, target := range peerUnreachableErrnos {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// response is pointer-free (noscan for the GC): the receive instant is carried
// as a monotonic nanosecond offset from echoLoop.epoch, immune to wall-clock
// steps without retaining a time.Time pointer.
type response struct {
	seq       uint64
	ts        uint64
	recvMono  int64 // monotonic ns since echoLoop.epoch
	recvQPC   uint64
	corrupted bool
}

// sentStamp carries one in-flight probe's send markers: sentMono (monotonic ns
// since echoLoop.epoch, used by RTT and the timeout sweep), sentNS (the wire
// nonce), and qpc.
type sentStamp struct {
	sentMono int64
	sentNS   int64
	qpc      uint64
}

func (l *echoLoop) runReader() {
	defer close(l.readerDone)
	// A reader panic is per-event corruption: close(readerDone) still fires, so the
	// main loop re-dials via errReaderDead.
	defer func() {
		if r := recover(); r != nil {
			l.logger.Error("Panic in UDP reader; stopping reader", "panic", r)
			l.m.internalPanic.Inc()
		}
	}()
	// Larger than the payload, so an oversized datagram is not truncated into a
	// valid probe.
	buf := make([]byte, MaxDatagramSize)
	// Scratch for the expected payload pattern, reused across packets.
	var payloadScratch []byte
	if l.cfg.Payload > 0 {
		payloadScratch = make([]byte, l.cfg.Payload)
	}
	// The reader's own HMAC state: hmac is not safe for concurrent use.
	var rMac *probeMACer
	if l.cfg.EchoSecret != "" {
		rMac = newProbeMACer(l.cfg.EchoSecret)
	}
	deadlineFails := 0
	// Bounds consecutive non-timeout read errors.
	readFails := 0
	// Cached read deadline: re-armed only when within readerReadArm/2 of expiry,
	// on timeout, or on error, so a steady packet stream does not churn the
	// netpoll timer heap on every datagram.
	var deadlineAt time.Time
	var lastNow time.Time
	for {
		if l.ctx.Err() != nil {
			return
		}
		now := lastNow
		if now.IsZero() || deadlineAt.IsZero() {
			now = time.Now()
		}
		if deadlineAt.IsZero() || now.Add(readerReadArm/2).After(deadlineAt) {
			nextDL := now.Add(readerReadArm)
			if err := l.conn.SetReadDeadline(nextDL); err != nil {
				// An unusable socket: bail out instead of hot-spinning.
				deadlineAt = time.Time{}
				lastNow = time.Time{}
				deadlineFails++
				if deadlineFails >= 3 {
					l.logger.Error("SetReadDeadline persistently failing; stopping reader", "err", err)
					return
				}
				continue
			}
			deadlineAt = nextDL
			deadlineFails = 0
		}
		lastNow = time.Time{}

		n, err := l.conn.Read(buf)
		if err != nil {
			if os.IsTimeout(err) {
				deadlineAt = time.Time{}
				readFails = 0
				continue
			}
			if errors.Is(err, net.ErrClosed) || l.ctx.Err() != nil {
				return
			}
			// ICMP-derived: the far end is down and the probe times out. Not a reader
			// failure, or a down target would flood the log.
			if isPeerUnreachable(err) {
				lastNow = time.Time{}
				readFails = 0
				l.logger.Debug("UDP read error (peer unreachable); probe will time out", "err", err)
				continue
			}
			// Anything else persistent is unexpected: bound it.
			lastNow = time.Time{}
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
		// Stamp BEFORE validation: the SHA-256 checks cost microseconds, material on
		// LAN RTTs.
		recvAt := time.Now()
		lastNow = recvAt
		recvMono := l.monoNow(recvAt)
		recvQPC, _ := qpcNow()
		if n != l.expectedSize {
			continue
		}
		if string(buf[0:8]) != MagicBytes {
			continue
		}

		seq := binary.LittleEndian.Uint64(buf[8:16])
		if seq == 0 || seq > l.maxSentSeq.Load() || seq < l.minPendingSeq.Load() {
			continue
		}
		ts := binary.LittleEndian.Uint64(buf[16:24])
		// Verify under the coverage this client SENT with, never a fallback.
		if rMac != nil && !rMac.verify(buf[:n], seq, ts, l.cfg.HmacCoverage) {
			continue
		}
		resp := response{seq: seq, ts: ts, recvMono: recvMono, recvQPC: recvQPC}
		if l.cfg.Payload > 0 {
			// Validate the echoed payload against the regenerated pattern.
			plOff := probeHeaderSize(l.cfg.EchoSecret)
			fillPayload(payloadScratch, seq, ts)
			resp.corrupted = !bytes.Equal(payloadScratch, buf[plOff:plOff+l.cfg.Payload])
		}

		// Push with priority over cancellation: a random case pick could drop an
		// already-parsed echo, which exit accounting would sweep as fabricated loss.
		if !l.respQ.push(resp, l.ctx.Done(), l.done) {
			return
		}
	}
}
