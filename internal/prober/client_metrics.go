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
	name     string
	addr     string
	protocol string
	status   *StatusRegistry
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
		Help:        "Target metadata (value is always 1); labels identify the probe protocol (udp or icmp).",
		ConstLabels: targetInfoLabels,
	})
	reg.MustRegister(targetInfo)
	targetInfo.Set(1)

	rttHist := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:        "link_rtt_seconds",
		Help:        "Round-trip time in seconds. Samples beyond the largest finite bucket (3s) are those that outlived the 3s RTO cap: a link whose applied RTO exceeds 3s (SRTT above 1.5s), a fixed -timeout above 3s, or simply an echo that missed its RTO by up to one probe interval (the deadline is the first tick after it expires).",
		Buckets:     RTTBuckets,
		ConstLabels: baseLabels(),
	})
	reg.MustRegister(rttHist)

	return targetMetrics{
		sent: counter("link_probes_sent_total",
			"Total UDP probes sent. Probes into a down link still count as sent and time out naturally, so loss reads ~100% during an outage.",
			baseLabels()),
		sendErr: counter("link_probes_send_errors_total",
			"Total probes that failed to send locally (UDP write errors). They never reach the wire, so they are not counted in link_probes_sent_total; a sustained rate means a local NIC/socket problem, not network loss.",
			baseLabels()),
		throttled: counter("link_probes_throttled_total",
			"Probes skipped because the pending window (the timeout/interval ratio) is full: the adaptive RTO floor (2*SRTT) can exceed the configured timeout and grow the in-flight set past its cap, so sends are skipped until probes resolve. A probe-rate reduction, NOT network loss — a throttled probe is never built or sent and is not counted in link_probes_sent_total.",
			baseLabels()),
		corrupted: counter("link_probes_corrupted_total",
			"Probes whose echo came back with corrupted payload bytes (-payload mode only): magic, sequence and timestamp intact, data altered in flight. Data-path corruption, not loss — the round trip completed.",
			baseLabels()),
		timedOut: counter("link_probes_timed_out_total",
			"Total probes whose echo did not arrive within their RTO (a probe is retired at the first probe tick after its deadline, so an echo up to one -interval late still counts as latency). Loss = rate(timed_out) / rate(sent). No TCP retransmission: this is true network loss.",
			baseLabels()),
		inflight: gauge("link_probes_inflight",
			"Current number of probes sent but waiting for a response or timeout. Grows during stalls.",
			baseLabels()),
		rtt: rttHist,
		jitter: gauge("link_rtt_jitter_seconds",
			"Smoothed RTT jitter in seconds (RFC 3550, consecutive RTT deltas). Resets to 0 on the first echo after a sequence gap (a timed-out probe), so recovery never feeds an artificial spike into the estimate; during a full outage the gauge holds its last value until that echo arrives.",
			baseLabels()),
		linkUp: gauge("link_up",
			"1 while probes are getting echoes, 0 after 3 consecutive probes time out (LinkUpMissThreshold). A single lost probe or brief stall does not flap the state.",
			baseLabels()),
		rto: gauge("link_rto_seconds",
			"Current adaptive RTO (RFC 6298: SRTT + 4*RTTVAR, doubled on consecutive timeouts). Floor is max(200ms, 2*SRTT), so a link whose SRTT exceeds 1.5s applies a timeout above the 3s cap — the cap bounds the backoff value, not the floor, or those links would be falsely read as loss.",
			baseLabels()),
		srtt: gauge("link_rtt_srtt_seconds",
			"Smoothed RTT estimate in seconds (RFC 6298 SRTT). A stable latency signal for dashboards and baseline-shift alerts, without window-dependent histogram math. Non-adaptive mode leaves this at 0.",
			baseLabels()),
		mtuSent: counter("link_mtu_probes_sent_total",
			"DF-set probes sent by the periodic MTU sweep (-mtu-sweep), counted per ATTEMPT: a size with no echo is retried once before the search steps down, so this is a probe rate, not a rate of distinct sizes tested. Deliberately separate from the main probe counters: they never enter the loss ratio or the sent/rtt/timed_out balance.",
			baseLabels()),
		mtuLost: counter("link_mtu_probes_lost_total",
			"DF-set MTU probes with no echo, per attempt like link_mtu_probes_sent_total (a size that fails twice counts twice), so lost/sent stays a per-probe ratio. A probe that never left the host (local UDP write error) is counted here too, unlike the main probes' send_errors counter — interpret rising lost alongside the main ratios before blaming the wire. Rising lost with healthy main probes means fragmentation-requiring traffic is being blackholed (PMTUD failure) — the classic works-small-fails-big signature. Alert on the ratio, not on > 0: a single retried loss on a 1%-loss path moves this counter.",
			baseLabels()),
		pathMTU: gauge("link_path_mtu_bytes",
			"Largest probe frame (LNKPING header + payload, excluding IP/UDP overhead) that round-trips with DF set; 0 until the first successful sweep. A full-size Ethernet path reads 1424, or 1432 with -echo-secret (the header grows from 24 to 32 bytes). Stays 0 on paths that block DF-set packets.",
			baseLabels()),
		internalPanic: counter("link_prober_internal_errors_total",
			"Prober-internal failures (reason: panic, reader_dead, dial_retry, stop_timeout) — not link conditions. A rising rate means this target's probe numbers are unreliable; check the agent's own logs and socket state.",
			withReason("panic")),
		internalReaderDead: counter("link_prober_internal_errors_total",
			"Prober-internal failures (reason: panic, reader_dead, dial_retry, stop_timeout) — not link conditions. A rising rate means this target's probe numbers are unreliable; check the agent's own logs and socket state.",
			withReason("reader_dead")),
		internalDialRetry: counter("link_prober_internal_errors_total",
			"Prober-internal failures (reason: panic, reader_dead, dial_retry, stop_timeout) — not link conditions. A rising rate means this target's probe numbers are unreliable; check the agent's own logs and socket state.",
			withReason("dial_retry")),
		name:     t.Name,
		addr:     t.Address,
		protocol: proto,
	}
}
