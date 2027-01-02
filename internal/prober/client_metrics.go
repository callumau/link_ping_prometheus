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
	// name/addr/protocol label the /status snapshot; status receives it (nil-safe).
	name       string
	addr       string
	protocol   string
	status     *StatusRegistry
	statusSlot *statusSlot
}

// newTargetMetrics resolves (creating) the series for one target.
func newTargetMetrics(source string, t Target) targetMetrics {
	proto := string(t.EffectiveProtocol())
	TargetInfo.WithLabelValues(source, t.Name, t.Address, proto).Set(1)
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
		protocol:           proto,
	}
}

// emitTargetStatus writes the /status snapshot. Shared by the per-interval refresh
// and the out-of-band link_up transitions (write failures, reader death, panic),
// which would otherwise leave /status stale for up to a full interval.
func emitTargetStatus(m targetMetrics, state *probeLoopState, stats *AdaptiveStats, now time.Time, rto time.Duration, sendFailures, pending int) {
	// Both are meaningless before the first dial/echo.
	socketAge := 0.0
	if !state.socketStart.IsZero() {
		socketAge = now.Sub(state.socketStart).Seconds()
		if socketAge < 0 {
			socketAge = 0
		}
	}
	lastEchoAge := -1.0
	if !state.lastEcho.IsZero() {
		lastEchoAge = now.Sub(state.lastEcho).Seconds()
		if lastEchoAge < 0 {
			lastEchoAge = 0
		}
	}
	ts := TargetStatus{
		Name:               m.name,
		Address:            m.addr,
		Protocol:           m.protocol,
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
	}
	if m.statusSlot != nil {
		m.statusSlot.Update(ts)
	} else {
		m.status.Update(ts)
	}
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
	TargetInfo.DeletePartialMatch(labels)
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

// newIsolatedTargetMetrics builds the same per-target metric set on a standalone
// registry instead of prometheus.DefaultRegisterer. It lets a probe loop run
// against an isolated handle set (e.g. a second loop or a test) without touching
// or colliding with the global collectors.
func newIsolatedTargetMetrics(reg *prometheus.Registry, source string, t Target) targetMetrics {
	proto := string(t.EffectiveProtocol())
	baseLabels := func() prometheus.Labels {
		return prometheus.Labels{"source": source, "target": t.Name, "address": t.Address}
	}
	withReason := func(reason string) prometheus.Labels {
		l := baseLabels()
		l["reason"] = reason
		return l
	}
	counter := func(name, help string, constLabels prometheus.Labels) prometheus.Counter {
		c := prometheus.NewCounter(prometheus.CounterOpts{Name: name, Help: help, ConstLabels: constLabels})
		reg.MustRegister(c)
		return c
	}
	gauge := func(name, help string, constLabels prometheus.Labels) prometheus.Gauge {
		g := prometheus.NewGauge(prometheus.GaugeOpts{Name: name, Help: help, ConstLabels: constLabels})
		reg.MustRegister(g)
		return g
	}

	targetInfoLabels := baseLabels()
	targetInfoLabels["protocol"] = proto
	targetInfo := prometheus.NewGauge(prometheus.GaugeOpts{
		Name:        "link_target_info",
		Help:        helpTargetInfo,
		ConstLabels: targetInfoLabels,
	})
	reg.MustRegister(targetInfo)
	targetInfo.Set(1)

	rttHist := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:        "link_rtt_seconds",
		Help:        helpRTTSeconds,
		Buckets:     RTTBuckets,
		ConstLabels: baseLabels(),
	})
	reg.MustRegister(rttHist)

	return targetMetrics{
		sent: counter("link_probes_sent_total",
			helpProbesSent,
			baseLabels()),
		sendErr: counter("link_probes_send_errors_total",
			helpSendErrors,
			baseLabels()),
		throttled: counter("link_probes_throttled_total",
			helpProbesThrottled,
			baseLabels()),
		corrupted: counter("link_probes_corrupted_total",
			helpCorruptedProbes,
			baseLabels()),
		timedOut: counter("link_probes_timed_out_total",
			helpProbesTimedOut,
			baseLabels()),
		inflight: gauge("link_probes_inflight",
			helpProbesInflight,
			baseLabels()),
		rtt: rttHist,
		jitter: gauge("link_rtt_jitter_seconds",
			helpJitterSeconds,
			baseLabels()),
		linkUp: gauge("link_up",
			helpLinkUp,
			baseLabels()),
		rto: gauge("link_rto_seconds",
			helpRTOEstimate,
			baseLabels()),
		srtt: gauge("link_rtt_srtt_seconds",
			helpSRTTSeconds,
			baseLabels()),
		mtuSent: counter("link_mtu_probes_sent_total",
			helpMTUProbesSent,
			baseLabels()),
		mtuLost: counter("link_mtu_probes_lost_total",
			helpMTUProbesLost,
			baseLabels()),
		pathMTU: gauge("link_path_mtu_bytes",
			helpPathMTUBytes,
			baseLabels()),
		internalPanic: counter("link_prober_internal_errors_total",
			helpProberInternalErrors,
			withReason("panic")),
		internalReaderDead: counter("link_prober_internal_errors_total",
			helpProberInternalErrors,
			withReason("reader_dead")),
		internalDialRetry: counter("link_prober_internal_errors_total",
			helpProberInternalErrors,
			withReason("dial_retry")),
		name:     t.Name,
		addr:     t.Address,
		protocol: proto,
	}
}
