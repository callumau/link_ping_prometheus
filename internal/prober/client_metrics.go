package prober

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// targetMetrics holds pre-resolved Prometheus handles for one target: resolving
// once avoids a label lookup and vec mutex on every probe event.
type targetMetrics struct {
	sent      prometheus.Counter
	sendErr   prometheus.Counter
	throttled prometheus.Counter
	corrupted prometheus.Counter
	timedOut  prometheus.Counter
	inflight  prometheus.Gauge
	rtt       prometheus.Observer
	jitter    prometheus.Gauge
	linkUp    prometheus.Gauge
	rto       prometheus.Gauge
	srtt      prometheus.Gauge
	// MTU sweep handles (separate counter namespace; see mtu.go).
	mtuSent prometheus.Counter
	mtuLost prometheus.Counter
	pathMTU prometheus.Gauge
	// Internal-error handles, pre-resolved with their reason.
	internalPanic      prometheus.Counter
	internalReaderDead prometheus.Counter
	internalDialRetry  prometheus.Counter
	// name/addr label the /status snapshot; status receives it (nil-safe).
	name   string
	addr   string
	status *StatusRegistry
}

// newTargetMetrics resolves (creating) the series for one target.
func newTargetMetrics(source string, t Target) targetMetrics {
	return targetMetrics{
		sent:               ProbesSent.WithLabelValues(source, t.Name, t.Address),
		sendErr:            SendErrors.WithLabelValues(source, t.Name, t.Address),
		throttled:          ProbesThrottled.WithLabelValues(source, t.Name, t.Address),
		corrupted:          CorruptedProbes.WithLabelValues(source, t.Name, t.Address),
		timedOut:           ProbesTimedOut.WithLabelValues(source, t.Name, t.Address),
		inflight:           ProbesInflight.WithLabelValues(source, t.Name, t.Address),
		rtt:                RTTSeconds.WithLabelValues(source, t.Name, t.Address),
		jitter:             JitterSeconds.WithLabelValues(source, t.Name, t.Address),
		linkUp:             LinkUp.WithLabelValues(source, t.Name, t.Address),
		rto:                RTOEstimate.WithLabelValues(source, t.Name, t.Address),
		srtt:               SRTTSeconds.WithLabelValues(source, t.Name, t.Address),
		mtuSent:            MTUProbesSent.WithLabelValues(source, t.Name, t.Address),
		mtuLost:            MTUProbesLost.WithLabelValues(source, t.Name, t.Address),
		pathMTU:            PathMTUBytes.WithLabelValues(source, t.Name, t.Address),
		internalPanic:      ProberInternalErrors.WithLabelValues(source, t.Name, t.Address, "panic"),
		internalReaderDead: ProberInternalErrors.WithLabelValues(source, t.Name, t.Address, "reader_dead"),
		internalDialRetry:  ProberInternalErrors.WithLabelValues(source, t.Name, t.Address, "dial_retry"),
		name:               t.Name,
		addr:               t.Address,
	}
}

// emitTargetStatus writes the /status snapshot. Shared by the per-interval refresh
// and the out-of-band link_up transitions (write failures, reader death, panic),
// which would otherwise leave /status stale for up to a full interval.
func emitTargetStatus(m targetMetrics, state *probeLoopState, stats *AdaptiveStats, rto time.Duration, sendFailures, pending int) {
	// Both are meaningless before the first dial/echo.
	socketAge := 0.0
	if !state.socketStart.IsZero() {
		socketAge = time.Since(state.socketStart).Seconds()
	}
	lastEchoAge := -1.0
	if !state.lastEcho.IsZero() {
		lastEchoAge = time.Since(state.lastEcho).Seconds()
	}
	m.status.Update(TargetStatus{
		Name:               m.name,
		Address:            m.addr,
		LinkUp:             state.linkUp,
		SendFailures:       sendFailures,
		Pending:            pending,
		ConsecutiveMisses:  state.consecutiveMisses,
		RTOSeconds:         rto.Seconds(),
		JitterSeconds:      state.jitter,
		SRTTSeconds:        stats.SRTT().Seconds(),
		LastSeq:            state.seq,
		SocketAgeSeconds:   socketAge,
		PathMTUBytes:       int(state.pathMTU.Load()),
		LastEchoAgeSeconds: lastEchoAge,
	})
}

// deleteTargetSeries withdraws every client-side series for a target REMOVED from
// the targets file: a registered series keeps exporting its last value forever, so
// deletion is the only way to withdraw it. A changed target keeps its series.
func deleteTargetSeries(source string, t Target) {
	labels := prometheus.Labels{"source": source, "target": t.Name, "address": t.Address}
	ProbesSent.DeletePartialMatch(labels)
	SendErrors.DeletePartialMatch(labels)
	ProbesThrottled.DeletePartialMatch(labels)
	CorruptedProbes.DeletePartialMatch(labels)
	ProberInternalErrors.DeletePartialMatch(labels)
	ProbesTimedOut.DeletePartialMatch(labels)
	ProbesInflight.DeletePartialMatch(labels)
	RTTSeconds.DeletePartialMatch(labels)
	JitterSeconds.DeletePartialMatch(labels)
	LinkUp.DeletePartialMatch(labels)
	RTOEstimate.DeletePartialMatch(labels)
	SRTTSeconds.DeletePartialMatch(labels)
	MTUProbesSent.DeletePartialMatch(labels)
	MTUProbesLost.DeletePartialMatch(labels)
	PathMTUBytes.DeletePartialMatch(labels)
}

// responseBufferCapacity sizes respCh: the static interval/timeout pair clamped to
// 100..maxPendingWindow, or maxPendingWindow under -adaptive, whose RTO floor can
// hold the whole window in flight.
func responseBufferCapacity(cfg Config) int {
	if cfg.Adaptive {
		return maxPendingWindow
	}
	bufSize := 100
	if cfg.BaseInterval > 0 {
		n := int(cfg.BaseTimeout/cfg.BaseInterval) + 20
		if n > bufSize {
			bufSize = n
		}
		if bufSize > maxPendingWindow {
			bufSize = maxPendingWindow
		}
	}
	return bufSize
}
