package prober

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"sync/atomic"
	"time"
)

// sleepCtx sleeps d, returning false when ctx is cancelled first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// clampDeadline returns now+d, clamped to ctx's deadline when sooner.
func clampDeadline(ctx context.Context, now time.Time, d time.Duration) time.Time {
	dl := now.Add(d)
	if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
		return cd
	}
	return dl
}

// maxConsecutiveWriteFails bounds transient send errors before link_up=0.
const maxConsecutiveWriteFails = 3

// probeRetryPause is the bounded pause before probeTarget re-dials.
const probeRetryPause = time.Second

// retryProbeLoop is the shared failure tail of the dial-retry, reader-death and
// panic-restart paths. resetProbeState clears link_up and re-emits /status with a
// zero socket age so /readyz is not-ready (the reader-death path already did).
// Returns false when ctx was cancelled.
func retryProbeLoop(ctx context.Context, m targetMetrics, state *probeLoopState, stats *AdaptiveStats, resetProbeState bool, logf func()) bool {
	if resetProbeState {
		m.linkUp.Set(0)
		state.linkUp = false
		state.socketStart = time.Time{}
		emitTargetStatus(m, state, stats, time.Now(), stats.CurrentRTO(), 0, 0)
	}
	// A cancelled ctx is a shutdown, not a failure.
	if logf != nil && ctx.Err() == nil {
		logf()
	}
	return sleepCtx(ctx, probeRetryPause)
}

// errReconnect requests a socket re-dial (DNS re-resolution).
var errReconnect = errors.New("periodic reconnect")

// errReaderDead reports a dead reader: every further probe would time out.
var errReaderDead = errors.New("UDP reader stopped")

// dialUDP is a variable so tests can substitute a failing dialer.
var dialUDP = func(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

// probeLoopState survives re-dials: seq stays monotonic so the RFC 3550 gap check
// does not spuriously reset jitter.
type probeLoopState struct {
	seq               uint64
	consecutiveMisses int
	jitter            float64
	prevRTT           float64
	prevSeq           uint64
	havePrev          bool
	// linkUp mirrors the link_up gauge, socketStart is the socket's dial time,
	// lastEcho the last matched echo.
	linkUp      bool
	socketStart time.Time
	lastEcho    time.Time
	// pathMTU is written by the sweep goroutine, hence atomic.
	pathMTU atomic.Int64
	// rtoNs is the applied timeout, published for the MTU sweep (see mtuDeadline).
	rtoNs atomic.Int64
}

// probeTarget runs the probe loop for one target until ctx is cancelled.
// Datagrams into a dead link time out naturally, so loss reads ~100% in an outage.
func probeTarget(ctx context.Context, t Target, cfg Config) {
	m := newTargetMetrics(cfg.Source, t)
	m.status = cfg.Status
	probeTargetWithMetrics(ctx, t, cfg, m, nil)
}

// probeTargetWithMetrics runs the probe loop using caller-supplied metric
// handles. onFirstEcho, when non-nil, is invoked once when the first echo (or
// corrupted echo) arrives.
func probeTargetWithMetrics(ctx context.Context, t Target, cfg Config, m targetMetrics, onFirstEcho func()) {
	if m.status != nil && m.statusSlot == nil {
		m.statusSlot = m.status.Slot(m.name)
	}
	cfg.BaseInterval, cfg.BaseTimeout = t.EffectiveTiming(cfg)
	logger := slog.With("target", t.Name, "address", t.Address)
	stats := NewAdaptiveStats(cfg.BaseTimeout)
	state := &probeLoopState{}
	isICMP := t.EffectiveProtocol() == ProtocolICMP
	if isICMP {
		// ICMP echo has no HMAC tag and the MTU sweep is UDP-only for now.
		cfg.EchoSecret = ""
		cfg.MTUSweep = 0
	}
	if cfg.MTUSweep > 0 {
		// Own socket and counters, so MTU probing stays outside the loss balance. The
		// deferred join waits for the sweep; mtuReadArm bounds it.
		sweepDone := make(chan struct{})
		go func() {
			defer close(sweepDone)
			runMTUSweep(ctx, t, cfg, m, state, logger)
		}()
		defer func() {
			<-sweepDone
		}()
	}
	// Throttle dial-failure logging after the first.
	dialLog := logThrottle{interval: time.Minute}

	m.linkUp.Set(0)
	for {
		var (
			conn net.Conn
			err  error
		)
		dialAddr := t.effectiveDialAddress()
		if isICMP {
			conn, err = dialICMP(ctx, dialAddr)
		} else {
			conn, err = dialUDP(ctx, "udp", dialAddr)
		}
		if err != nil {
			// Dial covers DNS resolution, so retry rather than strand the target.
			// Probing is impossible here, so link_up must read 0.
			m.internalDialRetry.Inc()
			if !retryProbeLoop(ctx, m, state, stats, true, func() {
				if dialLog.allow(time.Now()) {
					logger.Error("Failed to open probe socket; retrying", "protocol", string(t.EffectiveProtocol()), "err", err)
				}
			}) {
				return
			}
			continue
		}

		state.socketStart = time.Now()

		// Per socket, so a re-dial re-marks it.
		if cfg.DSCP > 0 {
			if err := setDSCP(conn, cfg.DSCP, conn.RemoteAddr()); err != nil {
				logger.Warn("Failed to mark probes with DSCP; probes continue unmarked", "dscp", cfg.DSCP, "err", err)
			} else {
				logger.Info("Probe DSCP marking enabled", "dscp", cfg.DSCP)
			}
		}

		// The echo loop recovers panics: per-event corruption, not a link condition,
		// so the target keeps probing. RTO state and jitter survive.
		err = newEchoLoop(ctx, conn, cfg, stats, m, state, logger, onFirstEcho).run()
		if err == nil || ctx.Err() != nil {
			return // clean context cancellation
		}
		if errors.Is(err, errReconnect) {
			continue
		}
		if errors.Is(err, errReaderDead) {
			// Re-dial at once, but pause first: a socket whose reader dies immediately
			// must not spin dial -> reader-death. resetProbeState=false because
			// handleReaderDead already dropped link_up if warranted.
			if !retryProbeLoop(ctx, m, state, stats, false, func() {
				if dialLog.allow(time.Now()) {
					logger.Error("Probe reader stopped; re-dialing socket", "protocol", string(t.EffectiveProtocol()))
				}
			}) {
				return
			}
			continue
		}
		m.internalPanic.Inc()
		// Nothing is probed during the pause: clear link_up and re-emit /status.
		if !retryProbeLoop(ctx, m, state, stats, true, func() {
			logger.Error("Echo loop panicked; restarting probe loop", "err", err)
		}) {
			return
		}
	}
}

// rttSeconds computes one RTT sample, preferring the Windows QPC pair.
func rttSeconds(sentAt, recvAt time.Time, sentQPC, recvQPC uint64) (float64, bool) {
	return rttSecondsMono(0, int64(recvAt.Sub(sentAt)), sentQPC, recvQPC)
}

// probeExpired reports whether a probe exceeded its timeout; a future sentAt
// counts as expired so entries never stick.
func probeExpired(now, sentAt time.Time, timeout time.Duration) bool {
	return probeExpiredMono(int64(now.Sub(sentAt)), 0, timeout)
}

// rttSecondsMono is the pointer-free twin of rttSeconds, operating on monotonic
// nanosecond offsets from echoLoop.epoch.
func rttSecondsMono(sentMono, recvMono int64, sentQPC, recvQPC uint64) (float64, bool) {
	if sentQPC != 0 && recvQPC != 0 && recvQPC >= sentQPC {
		return qpcSeconds(recvQPC - sentQPC), true
	}
	delta := recvMono - sentMono
	if delta < 0 {
		return 0, false
	}
	return time.Duration(delta).Seconds(), true
}

// probeExpiredMono is the pointer-free twin of probeExpired; a future send
// instant counts as expired so entries never stick.
func probeExpiredMono(nowMono, sentMono int64, timeout time.Duration) bool {
	if nowMono < sentMono {
		return true
	}
	return time.Duration(nowMono-sentMono) > timeout
}

type echoLoop struct {
	ctx    context.Context
	conn   net.Conn
	cfg    Config
	stats  *AdaptiveStats
	m      targetMetrics
	state  *probeLoopState
	logger *slog.Logger

	respQ    *responseQueue
	done     chan struct{}
	drainBuf []response

	readerDone chan struct{}

	pending          map[uint64]sentStamp
	pendingHighWater int
	writeFails       int
	warnedWriteDown  bool
	warnedThrottle   bool
	warnedSlowRTT    bool
	mac              *probeMACer
	buf              []byte
	started          time.Time
	epoch            time.Time
	expectedSize     int
	onFirstEcho      func()
	firstEchoSeen    bool

	maxSentSeq    atomic.Uint64
	minPendingSeq atomic.Uint64
}

func newEchoLoop(
	ctx context.Context,
	conn net.Conn,
	cfg Config,
	stats *AdaptiveStats,
	m targetMetrics,
	state *probeLoopState,
	logger *slog.Logger,
	onFirstEcho ...func(),
) *echoLoop {
	expectedSize := probeHeaderSize(cfg.EchoSecret) + cfg.Payload
	var mac *probeMACer
	if cfg.EchoSecret != "" {
		mac = newProbeMACer(cfg.EchoSecret)
	}
	var firstEcho func()
	if len(onFirstEcho) > 0 {
		firstEcho = onFirstEcho[0]
	}
	now := time.Now()
	l := &echoLoop{
		ctx:          ctx,
		conn:         conn,
		cfg:          cfg,
		stats:        stats,
		m:            m,
		state:        state,
		logger:       logger,
		respQ:        newResponseQueue(responseBufferCapacity(cfg)),
		done:         make(chan struct{}),
		readerDone:   make(chan struct{}),
		pending:      make(map[uint64]sentStamp),
		mac:          mac,
		buf:          make([]byte, expectedSize),
		started:      now,
		epoch:        now,
		expectedSize: expectedSize,
		onFirstEcho:  firstEcho,
	}
	l.maxSentSeq.Store(state.seq)
	l.minPendingSeq.Store(state.seq + 1)
	return l
}

// monoNow converts t into nanoseconds since the loop epoch (monotonic basis).
func (l *echoLoop) monoNow(t time.Time) int64 {
	return int64(t.Sub(l.epoch))
}

// run runs the probe loop: per interval it drains responses, sweeps timed-out
// probes and sends the next one. A nil return means clean cancellation and the
// in-flight probes are not counted as timeouts. Panics are recovered.
func (l *echoLoop) run() (retErr error) {
	// Closing conn on ctx.Done() unblocks a stalled Write. AfterFunc avoids an
	// idle watcher goroutine per target.
	stopClose := context.AfterFunc(l.ctx, func() { _ = l.conn.Close() })
	defer stopClose()

	go l.runReader()
	defer l.cleanup(&retErr)

	// Monotonic schedule: the tick period is the interval, not interval plus loop
	// work, which matters at 1-10ms intervals.
	intervalTimer := time.NewTimer(0)
	defer intervalTimer.Stop()
	next := time.Now()
	interval := l.cfg.BaseInterval

	for {
		timeout := l.cfg.BaseTimeout
		if l.cfg.Adaptive {
			timeout = l.stats.CurrentRTO()
		}

		l.m.rto.Set(timeout.Seconds())
		// Published for mtuDeadline: with -adaptive it can exceed cfg.BaseTimeout.
		l.state.rtoNs.Store(int64(timeout))

		delay := time.Until(next)
		if delay < 0 {
			// Fell behind: skip missed slots rather than bursting catch-up probes.
			next = time.Now()
			delay = 0
		}
		intervalTimer.Reset(delay)

		select {
		case <-l.ctx.Done():
			return nil
		case <-l.readerDone:
			return l.handleReaderDead(timeout)
		case <-intervalTimer.C:
		}
		next = next.Add(interval)

		l.drainResponses()
		now := time.Now()
		l.sweepTimeouts(now, timeout)

		emitTargetStatus(l.m, l.state, l.stats, now, timeout, l.writeFails, len(l.pending))

		// Re-dial to re-resolve DNS once the socket is old enough. With interval < RTO
		// pending never drains, so an empty-set gate would starve re-resolution;
		// flushed probes count as timed out but NOT as link_up misses.
		reconnectInterval := l.cfg.effectiveReconnect()
		if reconnectInterval != 0 && now.Sub(l.started) >= reconnectInterval {
			// Drain first, like every other exit: an echo in respCh answered.
			l.drainResponses()
			l.flushPending()
			return errReconnect
		}

		l.sendProbe(timeout)
	}
}

// drainResponses matches buffered responses against pending. Every failure exit
// must drain BEFORE flushing the rest as loss.
func (l *echoLoop) drainResponses() {
	l.drainBuf = l.respQ.drain(l.drainBuf)
	for i := range l.drainBuf {
		resp := l.drainBuf[i]
		st, ok := l.pending[resp.seq]
		if !ok {
			continue
		}
		if resp.ts != uint64(st.sentNS) {
			// Nonce mismatch: corruption, replay or spoofing. The probe stays
			// pending and counts as loss.
			l.logger.Debug("Rejected response with mismatched timestamp", "seq", resp.seq)
			continue
		}
		delete(l.pending, resp.seq)
		l.m.inflight.Dec()

		recvAt := l.epoch.Add(time.Duration(resp.recvMono))
		if resp.corrupted {
			// Payload altered in flight while the header survived: corruption, not
			// loss. Its own balance bucket, out of RTT/jitter.
			l.m.corrupted.Inc()
			l.markEchoReceived(recvAt)
			continue
		}

		// RTT basis: the monotonic delta, never bare UnixNano subtraction.
		rttSec, measurable := rttSecondsMono(st.sentMono, resp.recvMono, st.qpc, resp.recvQPC)
		if !measurable {
			// The echo claims to predate its send: publish 0, not a negative delta.
			// It WAS answered, so loss would be fabricated.
			rttSec = 0
		}

		// A fixed timeout below the real RTT reads as loss; warn once.
		if !l.cfg.Adaptive && !l.warnedSlowRTT && rttSec > l.cfg.BaseTimeout.Seconds() {
			l.warnedSlowRTT = true
			l.logger.Warn("Observed RTT exceeds fixed timeout; such probes all read as loss",
				"rtt_seconds", rttSec, "timeout", l.cfg.BaseTimeout.String(),
				"fix", "enable adaptive RTO or raise -timeout")
		}

		l.m.rtt.Observe(rttSec)

		// Jitter over consecutive RTT samples (RFC 3550 §6.4.1), keyed on the
		// response's own seq: the loop's seq is last-sent, so with several in flight
		// every response would look like a gap.
		if l.state.havePrev && resp.seq == l.state.prevSeq+1 {
			l.state.jitter += (math.Abs(rttSec-l.state.prevRTT) - l.state.jitter) / 16
		} else {
			l.state.jitter = 0
		}
		l.state.prevRTT, l.state.prevSeq, l.state.havePrev = rttSec, resp.seq, true
		l.m.jitter.Set(l.state.jitter)

		if l.cfg.Adaptive {
			l.stats.Update(rttSec)
			l.m.srtt.Set(l.stats.SRTT().Seconds())
		}
		l.markEchoReceived(recvAt)
	}
	if cap(l.drainBuf) > responseQueueShrinkThreshold {
		l.drainBuf = nil
	}
	if len(l.pending) == 0 {
		l.minPendingSeq.Store(l.state.seq + 1)
	}
}

// markEchoReceived resets the miss streak and re-arms link_up only while local
// sends are healthy: an echo proves the far end reachable, not that we can send.
func (l *echoLoop) markEchoReceived(recvAt time.Time) {
	l.state.consecutiveMisses = 0
	if l.writeFails < maxConsecutiveWriteFails {
		l.m.linkUp.Set(1)
		l.state.linkUp = true
	}
	l.state.lastEcho = recvAt
	if l.onFirstEcho != nil && !l.firstEchoSeen {
		l.firstEchoSeen = true
		l.onFirstEcho()
	}
}

func (l *echoLoop) sweepTimeouts(now time.Time, timeout time.Duration) {
	nowMono := l.monoNow(now)
	var timeoutOccurred bool
	var minPending uint64
	if len(l.pending) > 0 {
		for s, st := range l.pending {
			if probeExpiredMono(nowMono, st.sentMono, timeout) {
				l.m.timedOut.Inc()
				l.m.inflight.Dec()
				delete(l.pending, s)
				timeoutOccurred = true
				l.state.consecutiveMisses++
			} else if minPending == 0 || s < minPending {
				minPending = s
			}
		}
	}
	if len(l.pending) == 0 {
		l.minPendingSeq.Store(l.state.seq + 1)
	} else {
		l.minPendingSeq.Store(minPending)
	}

	if timeoutOccurred && l.cfg.Adaptive {
		l.stats.Backoff()
	}

	if len(l.pending) > l.pendingHighWater {
		l.pendingHighWater = len(l.pending)
	} else if len(l.pending) == 0 && l.pendingHighWater > 512 {
		l.pending = make(map[uint64]sentStamp)
		l.pendingHighWater = 0
	}

	// Down after LinkUpMissThreshold consecutive misses; a single probe must not
	// flap the gauge.
	if l.state.consecutiveMisses >= LinkUpMissThreshold {
		l.m.linkUp.Set(0)
		l.state.linkUp = false
	}
}

func (l *echoLoop) sendProbe(timeout time.Duration) {
	// Enforce maxPendingWindow at the send site too: under -adaptive the 2*SRTT
	// floor is unbounded above. Skipped sends count in link_probes_throttled_total.
	if len(l.pending) >= maxPendingWindow {
		l.m.throttled.Inc()
		if !l.warnedThrottle {
			// Once per streak, at Warn. Reset on a successful send.
			l.warnedThrottle = true
			l.logger.Warn("Pending window is full; skipping probe sends until probes resolve",
				"pending", len(l.pending), "window", maxPendingWindow)
		}
		return
	}

	// Reserve the sequence number but consume it only after a successful write: a
	// failed write never reached the wire, so burning its seq would look like loss.
	//
	// Capture the send time here, not the sweep's `now`: that predates the response
	// drain and would inflate every RTT by the tick's cost.
	sentAt := time.Now()
	sendNS := sentAt.UnixNano()
	sendQPC, _ := qpcNow()
	seq := l.state.seq + 1
	ts := uint64(sendNS)
	buildProbeFrame(l.buf, seq, ts, l.cfg.Payload, l.mac, l.cfg.HmacCoverage)

	// Send first, then register: a failed write can never orphan an inflight
	// increment. The deadline bounds a write a saturated send buffer would block.
	l.maxSentSeq.Store(seq)
	_ = l.conn.SetWriteDeadline(clampDeadline(l.ctx, sentAt, timeout))
	if _, err := l.conn.Write(l.buf); err != nil {
		l.writeFails++
		l.m.sendErr.Inc()
		if l.writeFails >= maxConsecutiveWriteFails {
			if !l.warnedWriteDown {
				// Nothing is probed while consecutiveMisses freezes: escalate once at
				// Error and reflect it in the gauge.
				l.warnedWriteDown = true
				l.logger.Error("Persistent UDP write failures; marking link down",
					"consecutive_failures", l.writeFails, "err", err)
			}
			// Re-asserted every failing tick so an echo drained earlier cannot leave
			// the gauge green.
			wasUp := l.state.linkUp
			l.m.linkUp.Set(0)
			l.state.linkUp = false
			if wasUp {
				// Re-emit /status so the dropped link_up shows immediately.
				emitTargetStatus(l.m, l.state, l.stats, sentAt, timeout, l.writeFails, len(l.pending))
			}
		}
		return
	}
	l.writeFails = 0
	l.warnedWriteDown = false
	l.warnedThrottle = false
	l.state.seq = seq

	l.pending[l.state.seq] = sentStamp{sentMono: l.monoNow(sentAt), sentNS: sendNS, qpc: sendQPC}
	l.m.inflight.Inc()
	l.m.sent.Inc()
}

// flushPending abandons every in-flight probe as a loss: it can never match on
// this socket, so counting it timed out keeps the balance across a re-dial.
func (l *echoLoop) flushPending() {
	if n := len(l.pending); n > 0 {
		l.m.timedOut.Add(float64(n))
		l.m.inflight.Sub(float64(n))
		l.pending = make(map[uint64]sentStamp)
	}
	l.minPendingSeq.Store(l.state.seq + 1)
}

func (l *echoLoop) handleReaderDead(timeout time.Duration) error {
	// With the reader gone every in-flight probe is a guaranteed loss.
	if l.ctx.Err() != nil {
		return nil // reader torn down by shutdown
	}
	l.m.internalReaderDead.Inc()
	// Drain first: echoes the reader delivered WERE received.
	l.drainResponses()
	// A reader death is a real failure, so its probes count toward the miss
	// threshold (at least one, even with nothing in flight), unlike the reconnect
	// flush.
	if n := len(l.pending); n > 0 {
		l.state.consecutiveMisses += n
	} else {
		l.state.consecutiveMisses++
	}
	if l.state.consecutiveMisses >= LinkUpMissThreshold {
		l.m.linkUp.Set(0)
		l.state.linkUp = false
	}
	l.flushPending()
	// Zero socketStart so /status reports a zero socket age.
	l.state.socketStart = time.Time{}
	emitTargetStatus(l.m, l.state, l.stats, time.Now(), timeout, l.writeFails, len(l.pending))
	return errReaderDead
}

func (l *echoLoop) cleanup(retErr *error) {
	// Stop the reader FIRST: closing `done` here unblocks a parked or mid-parse
	// reader before <-readerDone and drainResponses().
	close(l.done)
	_ = l.conn.Close()
	select {
	case <-l.readerDone:
	case <-time.After(readerReadArm):
	}
	// On panic: drain buffered echoes, then flush the rest.
	if r := recover(); r != nil {
		l.logger.Error("Panic in echo loop; continuing", "panic", r)
		*retErr = fmt.Errorf("panic in echo loop: %v", r)
		l.drainResponses()
		l.flushPending()
	}
	if !runClientShuttingDown(l.ctx) {
		// Restart/reload: keep the balance intact.
		l.drainResponses()
		l.flushPending()
		return
	}
	// Shutdown: only decrement inflight, since every series stops exporting.
	if n := len(l.pending); n > 0 {
		l.m.inflight.Sub(float64(n))
	}
}
