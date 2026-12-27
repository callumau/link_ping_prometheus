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

// Protocol selects the probe transport for a target: UDP echo (the default) or
// ICMP echo.
type Protocol string

const (
	ProtocolUDP  Protocol = "udp"
	ProtocolICMP Protocol = "icmp"
)

// ParseProtocol parses a target protocol string; empty means the default UDP.
func ParseProtocol(s string) (Protocol, error) {
	switch s {
	case "", string(ProtocolUDP):
		return ProtocolUDP, nil
	case string(ProtocolICMP):
		return ProtocolICMP, nil
	default:
		return "", fmt.Errorf("unsupported protocol %q (allowed: udp, icmp)", s)
	}
}

// EffectiveProtocol resolves the target's protocol: empty means UDP.
func (t Target) EffectiveProtocol() Protocol {
	if t.Protocol == "" {
		return ProtocolUDP
	}
	return t.Protocol
}

// Target identifies a single probe destination.
type Target struct {
	Name     string        `json:"name"`
	Address  string        `json:"address"`
	Protocol Protocol      `json:"protocol,omitempty"`
	Interval time.Duration `json:"interval,omitempty"`
	Timeout  time.Duration `json:"timeout,omitempty"`

	// dialAddress is an internal pinned IP literal used by /probe after the
	// hostname has been resolved and validated against the allowlist, so a
	// later dial cannot DNS-rebind. Address stays the exported label.
	dialAddress string
}

// effectiveDialAddress returns the pinned dial address when set, else Address.
func (t Target) effectiveDialAddress() string {
	if t.dialAddress != "" {
		return t.dialAddress
	}
	return t.Address
}

// EffectiveTiming resolves the interval and timeout: a per-target override wins,
// 0 means the global value.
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

// UnmarshalJSON decodes Interval/Timeout from duration strings; numbers are
// rejected.
func (t *Target) UnmarshalJSON(data []byte) error {
	type raw struct {
		Name     string          `json:"name"`
		Address  string          `json:"address"`
		Protocol string          `json:"protocol"`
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
	// Keep "" as "" so the zero value stays the default UDP; validateTargets
	// rejects unknown protocol strings.
	t.Protocol = Protocol(r.Protocol)
	var err error
	if t.Interval, err = parseDurationField(r.Interval, "interval", "500ms"); err != nil {
		return err
	}
	t.Timeout, err = parseDurationField(r.Timeout, "timeout", "1s")
	return err
}

// parseDurationField decodes an optional duration-string field: absent, null or
// "" means use the global (0).
func parseDurationField(raw json.RawMessage, name, example string) (time.Duration, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, fmt.Errorf("%s must be a duration string like %q: %w", name, example, err)
	}
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", name, s, err)
	}
	return d, nil
}

func targetByName(targets []Target, name string) (Target, bool) {
	for _, t := range targets {
		if t.Name == name {
			return t, true
		}
	}
	return Target{}, false
}

// FilterSelfTargets drops the target whose Name equals source, so one targets file
// serves every mesh site. The match is exact; the input slice is not modified.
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

// LoadTargets reads and validates a JSON array of Target objects, bounded by size
// and count, with unique names and validated addresses.
//
// The file is trusted config: a symlink or group/world-writable file would let any
// local user repoint the probes or blank the set.
func LoadTargets(path string) ([]Target, error) {
	data, info, err := filetrust.ReadFileWith(path, MaxTargetsFileSize, filetrust.TrustOptions{DenyForeignWrite: true})
	if err != nil {
		return nil, fmt.Errorf("read targets file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		// 0644 is fine, group/world-WRITABLE is not. Windows always reports 0666, so
		// ReadFileWith's DACL check is the real gate there.
		return nil, fmt.Errorf("targets file %q is group/world-writable (mode %04o): another local user could redirect or blank the probe set; fix with: chmod o-w,g-w %s (0600 is recommended)",
			path, info.Mode().Perm(), path)
	}
	var targets []Target
	if err := json.Unmarshal(data, &targets); err != nil {
		return nil, fmt.Errorf("parse targets json: %w", err)
	}
	// `null` must not silently mean "probe nothing".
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
	effectiveReconnect := cfg.effectiveReconnect()
	if effectiveReconnect != 0 && effectiveReconnect < cfg.BaseInterval {
		slog.Warn("Reconnect interval < probe interval; reconnect will be delayed until next probe",
			"reconnect_interval", effectiveReconnect, "interval", cfg.BaseInterval)
	}
	// Sub-second cadences warn, never reject: neither is a correctness hazard.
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
	icmpWithSecret := false
	for _, tg := range cfg.Targets {
		effInterval, effTimeout := tg.EffectiveTiming(cfg)
		if effInterval >= effTimeout {
			slog.Warn("Per-target interval >= timeout; probes will queue",
				"target", tg.Name, "interval", effInterval, "timeout", effTimeout)
		}
		if tg.EffectiveProtocol() == ProtocolICMP {
			if effInterval < 500*time.Millisecond {
				slog.Warn("ICMP target interval below 500ms; routers often rate-limit ICMP echo or apply control-plane policing (CoPP), which causes spurious loss",
					"target", tg.Name, "interval", effInterval,
					"fix", "raise -interval or the per-target interval to >=500ms")
			}
			if cfg.EchoSecret != "" {
				icmpWithSecret = true
			}
		}
	}
	if icmpWithSecret {
		slog.Info("-echo-secret only applies to UDP targets; ICMP targets probe without HMAC")
	}

	// Warn when the probe rate would exceed the server's caps: dropped probes read
	// as artificial loss. Uses the EFFECTIVE interval. Only UDP targets hit the
	// UDP echo server, so ICMP targets are excluded.
	var pps float64
	for _, tg := range cfg.Targets {
		if tg.EffectiveProtocol() != ProtocolUDP {
			continue
		}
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
