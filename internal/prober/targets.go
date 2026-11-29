package prober

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime"
	"time"

	"link_ping_prometheus/internal/filetrust"
)

// Target identifies a single probe destination.
type Target struct {
	Name     string        `json:"name"`
	Address  string        `json:"address"`
	Interval time.Duration `json:"interval,omitempty"`
	Timeout  time.Duration `json:"timeout,omitempty"`
}

// EffectiveTiming resolves a target's effective probe interval and timeout:
// a per-target override wins, and 0 means "use the global -interval/-timeout".
// Every consumer of the pair (the probe loop, the pending-window validation
// and the startup warnings) goes through here, so the precedence rule exists
// in exactly one place.
func (t Target) EffectiveTiming(cfg Config) (interval, timeout time.Duration) {
	interval, timeout = cfg.BaseInterval, cfg.BaseTimeout
	if t.Interval != 0 {
		interval = t.Interval
	}
	if t.Timeout != 0 {
		timeout = t.Timeout
	}
	return interval, timeout
}

// UnmarshalJSON decodes Interval/Timeout from duration strings (e.g. "500ms")
// when present; absent or empty means use global (0). Numbers are rejected
// to avoid ambiguity (use string "500ms").
func (t *Target) UnmarshalJSON(data []byte) error {
	type raw struct {
		Name     string          `json:"name"`
		Address  string          `json:"address"`
		Interval json.RawMessage `json:"interval"`
		Timeout  json.RawMessage `json:"timeout"`
	}
	var r raw
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return err
	}
	t.Name = r.Name
	t.Address = r.Address
	t.Interval = 0
	t.Timeout = 0
	if len(r.Interval) != 0 && string(r.Interval) != "null" {
		var s string
		if err := json.Unmarshal(r.Interval, &s); err != nil {
			return fmt.Errorf("interval must be a duration string like \"500ms\": %w", err)
		}
		if s != "" {
			d, err := time.ParseDuration(s)
			if err != nil {
				return fmt.Errorf("invalid interval %q: %w", s, err)
			}
			t.Interval = d
		}
	}
	if len(r.Timeout) != 0 && string(r.Timeout) != "null" {
		var s string
		if err := json.Unmarshal(r.Timeout, &s); err != nil {
			return fmt.Errorf("timeout must be a duration string like \"1s\": %w", err)
		}
		if s != "" {
			d, err := time.ParseDuration(s)
			if err != nil {
				return fmt.Errorf("invalid timeout %q: %w", s, err)
			}
			t.Timeout = d
		}
	}
	return nil
}

// targetByName returns the named target from targets, if present. Used by the
// straggler release path to decide a name's fate against the desired set that
// is current at exit time, not the one that was current when it timed out.
func targetByName(targets []Target, name string) (Target, bool) {
	for _, t := range targets {
		if t.Name == name {
			return t, true
		}
	}
	return Target{}, false
}

// FilterSelfTargets drops the target whose Name equals source, so one targets
// file listing every site (including the local one) can be deployed unchanged
// on every site of a mesh. The match is exact: target names are Prometheus
// label values and are case-sensitive, so a case variant is a different series
// and must not be dropped. The input slice is not modified.
func FilterSelfTargets(targets []Target, source string) []Target {
	kept := make([]Target, 0, len(targets))
	for _, t := range targets {
		if t.Name == source {
			slog.Info("Skipping self target (mesh mode: one targets file for every site)", "name", t.Name)
			continue
		}
		kept = append(kept, t)
	}
	return kept
}

// LoadTargets reads and validates a JSON file containing an array of
// Target objects. Each target address is verified via ValidateTarget.
// The file must be ≤ MaxTargetsFileSize (1 MB) and contain ≤ MaxTargetsCount
// (1000) entries. Target names must be unique: they are Prometheus label
// values, and duplicates would produce ambiguous metric series.
//
// The same trust checks logging.OpenFile applies to the log sink apply here: the
// targets file steers where probes go (a redirected address turns the monitor
// into an oracle for another host) and can blank the set outright (the empty
// array stops all probing). A symlink or a group/world-writable file therefore
// lets any local user make that decision. Lstat, not Stat: following a symlink
// is exactly what a local attacker would rely on.
func LoadTargets(path string) ([]Target, error) {
	data, info, err := filetrust.ReadFileWith(path, MaxTargetsFileSize, filetrust.TrustOptions{DenyForeignWrite: true})
	if err != nil {
		return nil, fmt.Errorf("read targets file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		// 0644/0604/0620 stay accepted (readable is not the risk — writing
		// is); group- or world-WRITABLE is not. os.Stat always reports 0666
		// on Windows, so the perm-bit check is meaningless there (the log
		// sink's logging.OpenFile makes the same exemption and relies on the
		// file's DACL instead).
		return nil, fmt.Errorf("targets file %q is group/world-writable (mode %04o): another local user could redirect or blank the probe set; fix with: chmod o-w,g-w %s (0600 is recommended)",
			path, info.Mode().Perm(), path)
	}
	var targets []Target
	if err := json.Unmarshal(data, &targets); err != nil {
		return nil, fmt.Errorf("parse targets json: %w", err)
	}
	// A document that is not an array must not silently mean "probe nothing":
	// `null` used to unmarshal into a nil slice with no error, blanking the
	// probe set and purging every series exactly like [] (which at least warns).
	if targets == nil {
		return nil, fmt.Errorf("parse targets json: expected an array of targets, got null")
	}
	if len(targets) > MaxTargetsCount {
		return nil, fmt.Errorf("too many targets: %d (max %d)", len(targets), MaxTargetsCount)
	}
	if err := validateTargets(targets); err != nil {
		return nil, fmt.Errorf("invalid targets: %w", err)
	}
	return targets, nil
}

func (s *supervisor) logConfigWarnings() {
	cfg := s.cfg
	slog.Info("Starting probing", "targets_count", len(cfg.Targets), "adaptive", cfg.Adaptive)

	if !cfg.Adaptive && cfg.BaseTimeout < 200*time.Millisecond {
		slog.Warn("Fixed timeout below 200ms with adaptive disabled; short timeouts cause spurious loss on moderate-RTT links",
			"timeout", cfg.BaseTimeout, "adaptive", cfg.Adaptive, "fix", "enable -adaptive or increase -timeout to >=200ms")
	}
	if cfg.BaseInterval >= cfg.BaseTimeout {
		slog.Warn("Probe interval >= timeout; probes will queue and loss will read artificially high",
			"interval", cfg.BaseInterval, "timeout", cfg.BaseTimeout, "fix", "set -interval < -timeout (e.g. interval 500ms, timeout 1s)")
	}
	effectiveReconnect := ReconnectInterval
	if cfg.ReconnectInterval != 0 {
		effectiveReconnect = cfg.ReconnectInterval
	}
	if effectiveReconnect != 0 && effectiveReconnect < cfg.BaseInterval {
		slog.Warn("Reconnect interval < probe interval; reconnect will be delayed until next probe",
			"reconnect_interval", effectiveReconnect, "interval", cfg.BaseInterval)
	}
	// Sub-second cadences are warned about, never rejected: -mtu-sweep below 1s
	// means continuous DF sweeping (a restricted path costs
	// ~2*log2(MaxPayloadBytes) probes per sweep), and
	// -targets-reload-interval below 1s re-parses the whole JSON file and logs
	// an unconditional Info line on every tick. Warn-only on purpose — tests
	// and embedders set these through Config directly, so rejecting would
	// break them, and neither is a correctness hazard.
	if cfg.MTUSweep > 0 && cfg.MTUSweep < time.Second {
		slog.Warn("MTU sweep interval below 1s; DF sweeping will run continuously",
			"mtu_sweep", cfg.MTUSweep, "fix", "raise -mtu-sweep (e.g. 5m) unless you are testing")
	}
	if cfg.TargetsPath != "" && cfg.ReloadInterval > 0 && cfg.ReloadInterval < time.Second {
		slog.Warn("Targets reload interval below 1s; the targets file will be re-read and logged every tick",
			"targets_reload_interval", cfg.ReloadInterval, "path", cfg.TargetsPath,
			"fix", "raise -targets-reload-interval (e.g. 30s)")
	}
	// Per-target interval/timeout warnings (0 means use global, already validated >0 when set).
	for _, tg := range cfg.Targets {
		effInterval, effTimeout := tg.EffectiveTiming(cfg)
		if effInterval >= effTimeout {
			slog.Warn("Per-target interval >= timeout; probes will queue",
				"target", tg.Name, "interval", effInterval, "timeout", effTimeout)
		}
	}

	// Warn when this client's probe rate would exceed the echo server's
	// per-IP or global cap: the server silently drops over-cap probes,
	// which the client would read as artificial packet loss. The rate sums
	// each target's EFFECTIVE interval (per-target override, else the
	// global) so a target with a short interval is not undercounted.
	var pps float64
	for _, tg := range cfg.Targets {
		interval, _ := tg.EffectiveTiming(cfg)
		if interval > 0 {
			pps += 1 / interval.Seconds()
		}
	}
	if pps > float64(MaxPktsPerIP) {
		slog.Warn("Probe rate exceeds the server per-IP echo cap; probes will be dropped and loss will read artificially high",
			"expected_pkts_per_sec", pps, "server_cap_per_ip", MaxPktsPerIP,
			"fix", "raise MaxPktsPerIP on the server or reduce targets/interval")
	}
	if pps > float64(MaxPktsGlobal) {
		slog.Warn("Probe rate exceeds the server global echo cap; probes will be dropped and loss will read artificially high",
			"expected_pkts_per_sec", pps, "server_cap_global", MaxPktsGlobal,
			"fix", "raise MaxPktsGlobal on the server or reduce targets/interval")
	}
}
