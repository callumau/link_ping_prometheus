package prober

import (
	"math"
	"time"
)

// AdaptiveStats implements RFC 6298-style RTO estimation for probe RTTs.
// Single-goroutine ownership: callers serialise access (no internal locking).
type AdaptiveStats struct {
	srtt                float64
	rttvar              float64
	rto                 float64
	consecutiveTimeouts int
	// seed is the configured -timeout; DefaultMaxRTO caps backoff, never the seed.
	seed time.Duration
	// haveSample distinguishes "no RTT yet" from a legitimate 0s loopback RTT.
	haveSample bool
}

// NewAdaptiveStats returns an estimator seeded with baseTimeout.
func NewAdaptiveStats(baseTimeout time.Duration) *AdaptiveStats {
	return &AdaptiveStats{
		srtt:   0.0,
		rttvar: 0.0,
		rto:    baseTimeout.Seconds(),
		seed:   baseTimeout,
	}
}

// Update incorporates a new RTT measurement with RFC 6298 smoothing: SRTT with
// gain DefaultAlpha, RTTVAR with DefaultBeta, RTO = SRTT + max(G, 4*RTTVAR).
func (a *AdaptiveStats) Update(rttSeconds float64) {
	if math.IsNaN(rttSeconds) || math.IsInf(rttSeconds, 0) || rttSeconds < 0 {
		return
	}
	a.consecutiveTimeouts = 0
	if !a.haveSample {
		a.srtt = rttSeconds
		a.rttvar = rttSeconds / 2
		a.haveSample = true
	} else {
		a.rttvar = (1-DefaultBeta)*a.rttvar + DefaultBeta*math.Abs(a.srtt-rttSeconds)
		a.srtt = (1-DefaultAlpha)*a.srtt + DefaultAlpha*rttSeconds
	}
	a.rto = a.srtt + math.Max(DefaultClockGranularity.Seconds(), 4*a.rttvar)
}

// Backoff doubles the effective RTO from the second consecutive timeout, clamped
// to maxRTO().
func (a *AdaptiveStats) Backoff() {
	a.consecutiveTimeouts++
	if a.consecutiveTimeouts > 1 {
		// Includes the 2*SRTT floor, so a step increase in link RTT is caught in
		// minimal steps.
		floor := math.Max(DefaultMinRTO.Seconds(), 2*a.srtt)
		a.rto = math.Min(math.Max(a.rto, floor)*2, a.maxRTO())
	}
}

// maxRTO returns the backoff ceiling: max(DefaultMaxRTO, configured -timeout).
func (a *AdaptiveStats) maxRTO() float64 {
	if seed := a.seed.Seconds(); seed > DefaultMaxRTO.Seconds() {
		return seed
	}
	return DefaultMaxRTO.Seconds()
}

// maxAppliedRTOSec caps the applied RTO at 24h to keep Duration conversion within int64.
const maxAppliedRTOSec = 24 * 60 * 60

// CurrentRTO returns max(DefaultMinRTO, 2*SRTT, min(rto, maxRTO)). The 2*SRTT
// floor is uncapped so high-RTT links are not falsely timed out.
func (a *AdaptiveStats) CurrentRTO() time.Duration {
	floor := math.Max(DefaultMinRTO.Seconds(), 2*a.srtt)
	val := math.Max(math.Min(a.rto, a.maxRTO()), floor)
	if val > maxAppliedRTOSec {
		val = maxAppliedRTOSec
	}
	return time.Duration(val * float64(time.Second))
}

// SRTT returns the smoothed RTT estimate; zero before the first measurement.
func (a *AdaptiveStats) SRTT() time.Duration {
	return time.Duration(a.srtt * float64(time.Second))
}
