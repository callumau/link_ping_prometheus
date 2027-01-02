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

type response struct {
	seq uint64
	ts  uint64
	// recvAt is a time.Time, not UnixNano: its monotonic reading keeps the RTT
	// subtraction immune to a wall-clock step.
	recvAt time.Time
	// recvQPC is the same instant on the Windows counter (0 when unavailable): the
	// wall clock there is interrupt-time quantized.
	recvQPC   uint64
	corrupted bool
}

// sentStamp carries one in-flight probe's send markers: sentAt (monotonic, used
// by RTT and the timeout sweep), sentNS (the wire nonce), and qpc.
type sentStamp struct {
	sentAt time.Time
	sentNS int64
	qpc    uint64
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
	for {
		if l.ctx.Err() != nil {
			return
		}
		if err := l.conn.SetReadDeadline(time.Now().Add(readerReadArm)); err != nil {
			// An unusable socket: bail out instead of hot-spinning.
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
			// ICMP-derived: the far end is down and the probe times out. Not a reader
			// failure, or a down target would flood the log.
			if isPeerUnreachable(err) {
				readFails = 0
				l.logger.Debug("UDP read error (peer unreachable); probe will time out", "err", err)
				continue
			}
			// Anything else persistent is unexpected: bound it.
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
		resp := response{seq: seq, ts: ts, recvAt: recvAt, recvQPC: recvQPC}
		if l.cfg.Payload > 0 {
			// Validate the echoed payload against the regenerated pattern.
			plOff := probeHeaderSize(l.cfg.EchoSecret)
			fillPayload(payloadScratch, seq, ts)
			resp.corrupted = !bytes.Equal(payloadScratch, buf[plOff:plOff+l.cfg.Payload])
		}

		// Push with priority over cancellation: a random case pick could drop an
		// already-parsed echo, which exit accounting would sweep as fabricated loss.
		// respCh is sized to the pending-window cap.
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
