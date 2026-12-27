// Package prober implements a UDP echo probing engine: an echo server, an active
// prober and adaptive RTO.
//
// UDP is deliberate: without retransmission a probe that gets no echo within the
// RTO is genuinely lost, so the loss ratio is exact.
package prober

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// syscallConn is implemented by *net.UDPConn, giving the platform socket-option
// helpers the raw descriptor.
type syscallConn interface {
	SyscallConn() (syscall.RawConn, error)
}

const (
	DefaultAlpha            = 0.125
	DefaultBeta             = 0.25
	DefaultClockGranularity = time.Millisecond
	// DefaultMinRTO floors the adaptive RTO against latency jitter.
	DefaultMinRTO = 200 * time.Millisecond
	DefaultMaxRTO = 3 * time.Second
	// LinkUpMissThreshold is the consecutive-miss count before link_up drops to 0.
	LinkUpMissThreshold = 3
	MaxTargetsFileSize  = 1 << 20
	MaxTargetsCount     = 1000
)

// ReconnectInterval bounds how long a client keeps one UDP socket before
// re-dialing for DNS re-resolution. A variable so tests can lower it.
var ReconnectInterval = 5 * time.Minute

// logThrottle emits the first occurrence then at most one per interval, so a
// repeating outage cannot flood the log. Not concurrency-safe.
type logThrottle struct {
	interval time.Duration
	last     time.Time
}

// allow reports whether a line is due now; the zero value allows the first call.
func (t *logThrottle) allow(now time.Time) bool {
	if !t.last.IsZero() && now.Sub(t.last) < t.interval {
		return false
	}
	t.last = now
	return true
}

// Config holds the client probing configuration.
type Config struct {
	// Source is the topology label on every series (site name).
	Source  string
	Targets []Target
	// AllowEmptyTargets permits an empty target set (used when a caller probes
	// targets through another mechanism); timing and other fields are still
	// validated.
	AllowEmptyTargets bool
	// SkipSelf makes the reload path drop the target named Source, as load did.
	SkipSelf     bool
	Adaptive     bool
	BaseInterval time.Duration
	BaseTimeout  time.Duration
	// EchoSecret enables HMAC-SHA256 authentication; frames grow 24 -> 32 bytes.
	EchoSecret string
	// ReconnectInterval bounds how long a socket is kept; zero uses the global var.
	ReconnectInterval time.Duration
	// Payload sends header+Payload bytes with a pattern validated on echo.
	Payload int
	// HmacCoverage is what the tag covers: the header only (zero value, v0.7) or
	// header plus payload (the flag default).
	HmacCoverage HmacCoverage
	// MTUSweep, when > 0, runs a periodic DF-bit sweep for link_path_mtu_bytes.
	MTUSweep time.Duration
	// DSCP, when 1-63, marks probes with that traffic class (46 = EF). Best effort.
	DSCP int
	// Status, when non-nil, receives a /status snapshot each interval.
	Status      *StatusRegistry
	TargetsPath string
	// ReloadSignal triggers a targets reload on receive (SIGHUP); nil never fires.
	ReloadSignal   <-chan os.Signal
	ReloadInterval time.Duration
}

// minProbeInterval is the smallest accepted probe interval and timeout.
const minProbeInterval = time.Millisecond

// effectiveReconnect resolves the per-config override or the global var.
func (c Config) effectiveReconnect() time.Duration {
	if c.ReconnectInterval != 0 {
		return c.ReconnectInterval
	}
	return ReconnectInterval
}

// maxPendingWindow caps timeout/interval to bound the in-flight map and the
// reader's response channel.
const maxPendingWindow = 1000

// maxProbeTimeout bounds configured timeouts within safe Duration math.
const maxProbeTimeout = 24 * time.Hour

// checkPendingWindow rejects an interval/timeout pair whose in-flight window
// exceeds maxPendingWindow.
func checkPendingWindow(interval, timeout time.Duration) error {
	if interval <= 0 || timeout <= 0 {
		return nil
	}
	// Divide to avoid int64 overflow in maxPendingWindow*interval.
	quotient, remainder := timeout/interval, timeout%interval
	if quotient < maxPendingWindow || (quotient == maxPendingWindow && remainder == 0) {
		return nil
	}
	return fmt.Errorf("probe timeout %v is more than %d probe intervals (%v): the in-flight window would hold ~%d probes per target, and every probe tick scans all of them; lower -timeout or raise -interval",
		timeout, maxPendingWindow, interval, int(timeout/interval))
}

// validatePendingWindow checks the global interval/timeout pair and every
// per-target override; call it at startup and on every reload.
func validatePendingWindow(baseInterval, baseTimeout time.Duration, targets []Target) error {
	if err := checkPendingWindow(baseInterval, baseTimeout); err != nil {
		return err
	}
	base := Config{BaseInterval: baseInterval, BaseTimeout: baseTimeout}
	for _, t := range targets {
		interval, timeout := t.EffectiveTiming(base)
		if err := checkPendingWindow(interval, timeout); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
	}
	return nil
}

// validateDurationBounds validates an interval or timeout value.
func validateDurationBounds(label string, d time.Duration, allowZero bool) error {
	if allowZero && d == 0 {
		return nil
	}
	if d <= 0 {
		return fmt.Errorf("%s must be positive, got %v", label, d)
	}
	if d < minProbeInterval {
		return fmt.Errorf("%s must be at least %v, got %v", label, minProbeInterval, d)
	}
	if d > maxProbeTimeout {
		return fmt.Errorf("%s must be at most %v, got %v", label, maxProbeTimeout, d)
	}
	return nil
}

// Validate checks the config: targets, durations, DSCP, payload, coverage.
func (c Config) Validate() error {
	if len(c.Targets) == 0 && !c.AllowEmptyTargets {
		return errors.New("no targets specified")
	}
	if err := validateDurationBounds("probe interval (-interval)", c.BaseInterval, false); err != nil {
		return err
	}
	if err := validateDurationBounds("probe timeout (-timeout)", c.BaseTimeout, false); err != nil {
		return err
	}
	if c.ReconnectInterval < 0 {
		return fmt.Errorf("reconnect interval must be >= 0, got %v", c.ReconnectInterval)
	}
	if c.ReloadInterval < 0 {
		return fmt.Errorf("targets reload interval must be >= 0, got %v", c.ReloadInterval)
	}
	if c.DSCP < 0 || c.DSCP > 63 {
		return fmt.Errorf("dscp must be 0-63, got %d", c.DSCP)
	}
	if c.Payload < 0 || c.Payload > MaxPayloadBytes {
		return fmt.Errorf("payload must be 0-%d bytes, got %d", MaxPayloadBytes, c.Payload)
	}
	if c.MTUSweep < 0 {
		return fmt.Errorf("mtu sweep interval must be >= 0, got %v", c.MTUSweep)
	}
	if c.HmacCoverage != HMACHeaderCoverage && c.HmacCoverage != HMACFullFrameCoverage {
		return fmt.Errorf("hmac coverage must be header or full-frame, got %d", c.HmacCoverage)
	}
	if c.ReconnectInterval != 0 && c.ReconnectInterval < c.BaseInterval {
		return fmt.Errorf("reconnect interval %v must be >= probe interval %v", c.ReconnectInterval, c.BaseInterval)
	}
	if err := validateTargets(c.Targets); err != nil {
		return err
	}
	return validatePendingWindow(c.BaseInterval, c.BaseTimeout, c.Targets)
}

// validateTargets checks addresses, names, durations and duplicate names.
func validateTargets(targets []Target) error {
	seen := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		if _, err := ParseProtocol(string(t.Protocol)); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
		if err := ValidateTargetForProtocol(t.Address, t.EffectiveProtocol()); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
		if err := ValidateTargetName(t.Name); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
		if err := validateDurationBounds("interval", t.Interval, true); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
		if err := validateDurationBounds("timeout", t.Timeout, true); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
		if _, dup := seen[t.Name]; dup {
			return fmt.Errorf("duplicate target name %q: metric labels would be ambiguous", t.Name)
		}
		seen[t.Name] = struct{}{}
	}
	return nil
}
