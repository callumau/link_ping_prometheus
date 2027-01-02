package config

import (
	"errors"
	"fmt"
	"link_ping_prometheus/internal/httpserver"
	"link_ping_prometheus/internal/prober"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

func MeshAllowFromTargets() bool {
	return *Default.AllowFromTargets && *Default.Mode != "client" && *Default.Mode != "probe"
}

// ProbeEndpointEnabled reports whether the on-demand /probe endpoint is active:
// either -mode=probe or -probe-endpoint set explicitly.
func ProbeEndpointEnabled() bool {
	return *Default.Mode == "probe" || *Default.ProbeEndpoint
}

// IsLoopbackBind reports whether addr binds only a loopback host (127.0.0.1,
// ::1, or localhost). Empty hosts, wildcards, and non-loopback addresses are
// false.
func IsLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return false
		}
		for _, ip := range ips {
			if !ip.IsLoopback() {
				return false
			}
		}
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ResolveEchoSecret returns the echo HMAC secret from flag or env.
func ResolveEchoSecret() string {
	if *Default.EchoSecret != "" {
		return *Default.EchoSecret
	}
	return os.Getenv("LINK_PING_ECHO_SECRET")
}

// ResolveEchoSecretOld returns the rotation-previous echo secret from flag or
// env; empty when no rotation is in progress.
func ResolveEchoSecretOld() string {
	if *Default.EchoSecretOld != "" {
		return *Default.EchoSecretOld
	}
	return os.Getenv("LINK_PING_ECHO_SECRET_OLD")
}

// WarnIgnoredFlags warns about flags set but unused in the selected mode (warnings,
// not errors: all are backward compatible). Server-only mode, the DEFAULT, ignores
// every client-probing flag and exports no link_up series.
func WarnIgnoredFlags(mode string) {
	switch mode {
	case "client":
		if ResolveEchoSecretOld() != "" {
			slog.Warn("-echo-secret-old set but ignored: the old secret is only accepted by the echo server (server/both mode), not by the client")
		}
		// FlagWasSet, not a value check: -listen's default is non-empty.
		if *Default.Allow != "" {
			slog.Warn("-allow set but ignored: the client allowlist only applies to the echo server (server/both mode)")
		}
		if *Default.AllowFromTargets {
			slog.Warn("-allow-from-targets set but ignored: the derived allowlist and self-skip only apply to the echo server (server/both mode)")
		}
		if FlagWasSet("listen") {
			slog.Warn("-listen set but ignored: the listen address only applies to the echo server (server/both mode)")
		}
		if *Default.Targets != "" && *Default.Target != "" {
			slog.Warn("-targets and -target are both set: -targets wins, -target is ignored")
		}
		if FlagWasSet("target-protocol") && (*Default.Targets != "" || *Default.Target == "") {
			slog.Warn("-target-protocol set but ignored: it only applies to single -target (when -targets is used, set protocol per entry in JSON)")
		}
	case "probe":
		if ResolveEchoSecretOld() != "" {
			slog.Warn("-echo-secret-old set but ignored in probe mode: the old secret is only accepted by the echo server (server/both mode)")
		}
		if *Default.Allow != "" {
			slog.Warn("-allow set but ignored in probe mode: the allowlist only applies to the echo server (server/both mode)")
		}
		if *Default.AllowFromTargets {
			slog.Warn("-allow-from-targets set but ignored in probe mode: the derived allowlist only applies to the echo server")
		}
		if FlagWasSet("listen") {
			slog.Warn("-listen set but ignored in probe mode: the listen address only applies to the echo server (server/both mode)")
		}
		if *Default.Target != "" {
			slog.Warn("-target set but ignored in probe mode: targets are supplied per request to /probe")
		}
		if *Default.Targets != "" {
			slog.Warn("-targets set but ignored in probe mode: targets are supplied per request to /probe")
		}
		if FlagWasSet("target-protocol") {
			slog.Warn("-target-protocol set but ignored in probe mode: protocol is supplied per request to /probe")
		}
		if FlagWasSet("targets-reload-interval") || *Default.TargetsReload != 0 {
			slog.Warn("-targets-reload-interval set but ignored in probe mode: targets are supplied per request to /probe")
		}
	case "both":
		if *Default.Targets != "" && *Default.Target != "" {
			slog.Warn("-targets and -target are both set: -targets wins, -target is ignored")
		}
		if FlagWasSet("target-protocol") && (*Default.Targets != "" || *Default.Target == "") {
			slog.Warn("-target-protocol set but ignored: it only applies to single -target (when -targets is used, set protocol per entry in JSON)")
		}
	case "server":
		// Tag coverage is a client-side choice; the server accepts both.
		if FlagWasSet("hmac-coverage") {
			slog.Warn("-hmac-coverage set but ignored: tag coverage is a client-side choice; the echo server accepts both coverages whenever -echo-secret is set")
		}
		// Mirrored direction: -mode defaults to server, so an agent started with
		// client-probing flags measures nothing while /readyz reports 200.
		var set []string
		for _, name := range setFlagNames() {
			if slices.Contains(clientProbeFlags, name) {
				set = append(set, "-"+name)
			}
		}
		if len(set) > 0 {
			slog.Warn(fmt.Sprintf("client-probing flags set but ignored (%s): -mode defaults to server, which probes no target, so no link_up series is exported and /readyz always reports ready; use -mode=client or -mode=both", strings.Join(set, ",")))
		}
	}
}

// clientProbeFlags have no effect outside client/both mode; -hmac-coverage has
// its own warning.
var clientProbeFlags = []string{
	"target",
	"targets",
	"adaptive",
	"interval",
	"timeout",
	"reconnect-interval",
	"payload",
	"targets-reload-interval",
	"mtu-sweep",
	"dscp",
	"target-protocol",
}

func sanitizeHostname(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	out := b.String()
	if out == "" {
		return "unknown"
	}
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
		if out == "" {
			return "unknown"
		}
	}
	return out
}

// defaultHostnameSource derives the source label from the hostname.
func defaultHostnameSource() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		slog.Info("source defaulted to hostname", "source", "unknown", "hostname", h)
		return "unknown"
	}
	sanitized := sanitizeHostname(h)
	if err := prober.ValidateTargetName(sanitized); err != nil {
		slog.Info("source defaulted to hostname", "source", "unknown", "hostname", h, "sanitized", sanitized, "validate_err", err)
		return "unknown"
	}
	if sanitized != h {
		slog.Info("source defaulted to hostname", "source", sanitized, "hostname", h)
	} else {
		slog.Info("source defaulted to hostname", "source", sanitized)
	}
	return sanitized
}

// ResolveSource returns the validated source label (-source or the sanitized
// hostname).
func ResolveSource() (string, error) {
	if *Default.Source != "" {
		if err := prober.ValidateTargetName(*Default.Source); err != nil {
			return "", fmt.Errorf("invalid -source: %w", err)
		}
		return *Default.Source, nil
	}
	// defaultHostnameSource already validates and falls back to "unknown".
	return defaultHostnameSource(), nil
}

// warnShadowedAndWeakenedConfig surfaces a flag shadowing an env credential, and
// -hmac-coverage=header with -payload (header-only tags).
func warnShadowedAndWeakenedConfig(sf StartupFlags) {
	type shadow struct {
		flagName string
		flagVal  string
		envName  string
	}
	for _, sh := range []shadow{
		{"echo-secret", *Default.EchoSecret, "LINK_PING_ECHO_SECRET"},
		{"echo-secret-old", *Default.EchoSecretOld, "LINK_PING_ECHO_SECRET_OLD"},
		{"metrics-user", *Default.MetricsBasicAuthUser, "LINK_PING_METRICS_USER"},
		{"metrics-pass", *Default.MetricsBasicAuthPass, "LINK_PING_METRICS_PASS"},
	} {
		env := os.Getenv(sh.envName)
		if sh.flagVal == "" || env == "" || sh.flagVal == env {
			continue
		}
		slog.Warn("flag shadows the environment value: the environment one is ignored",
			"flag", "-"+sh.flagName, "env", sh.envName,
			"fix", "set only one of them, or make them identical")
	}

	if *Default.HMACCoverage == "header" && *Default.Payload > 0 && sf.EchoSecret != "" {
		slog.Warn("-hmac-coverage=header with -payload authenticates only the 24-byte header: a payload tampered in flight or substituted under a captured header tag still verifies; use full-frame unless the reflector is still v0.7")
	}
}

// BuildProberConfig resolves CLI flags into a prober.Config for -target or
// -targets; failures abort before any server starts.
func BuildProberConfig() (prober.Config, error) {
	var targets []prober.Target
	if *Default.Mode != "probe" {
		if *Default.Targets != "" {
			var err error
			targets, err = prober.LoadTargets(*Default.Targets)
			if err != nil {
				return prober.Config{}, fmt.Errorf("load targets: %w", err)
			}
		} else if *Default.Target != "" {
			proto, err := prober.ParseProtocol(*Default.TargetProtocol)
			if err != nil {
				return prober.Config{}, fmt.Errorf("invalid -target-protocol: %w", err)
			}
			if err := prober.ValidateTargetForProtocol(*Default.Target, proto); err != nil {
				return prober.Config{}, fmt.Errorf("invalid target: %w", err)
			}
			targets = []prober.Target{{Name: "default", Address: *Default.Target, Protocol: proto}}
		}
	}
	source, err := ResolveSource()
	if err != nil {
		return prober.Config{}, err
	}
	// Mesh mode deploys ONE targets file everywhere, so drop the self entry; the
	// reload path applies the same filter.
	skipSelf := MeshAllowFromTargets()
	if skipSelf {
		targets = prober.FilterSelfTargets(targets, source)
	}
	cfg := prober.Config{
		Source:            source,
		Targets:           targets,
		AllowEmptyTargets: *Default.Mode == "probe" || (*Default.Mode == "server" && ProbeEndpointEnabled()),
		SkipSelf:          skipSelf,
		Adaptive:          *Default.Adaptive,
		BaseInterval:      *Default.BaseInterval,
		BaseTimeout:       *Default.BaseTimeout,
		EchoSecret:        ResolveEchoSecret(),
		ReconnectInterval: *Default.ReconnectInterval,
		DSCP:              *Default.DSCP,
		Payload:           *Default.Payload,
		MTUSweep:          *Default.MTUSweep,
		TargetsPath:       *Default.Targets,
		ReloadInterval:    *Default.TargetsReload,
	}
	coverage, err := prober.ParseHMACCoverage(*Default.HMACCoverage)
	if err != nil {
		return prober.Config{}, err
	}
	cfg.HmacCoverage = coverage
	// Validate here so -svc=install and run cannot differ; a self-only mesh file is
	// diagnosed by ResolveAllowlist.
	if !(skipSelf && len(targets) == 0) {
		if err := cfg.Validate(); err != nil {
			return prober.Config{}, err
		}
	}
	return cfg, nil
}

// ResolveMetricsAuth combines the flags with the env vars (flags win); user and
// password must be set as a pair.
func ResolveMetricsAuth() (string, string, error) {
	userFlag, passFlag := *Default.MetricsBasicAuthUser, *Default.MetricsBasicAuthPass
	hasFlag := userFlag != "" || passFlag != ""
	var user, pass string
	if hasFlag {
		user, pass = userFlag, passFlag
	} else {
		user = os.Getenv("LINK_PING_METRICS_USER")
		pass = os.Getenv("LINK_PING_METRICS_PASS")
	}
	if (user == "") != (pass == "") {
		return "", "", errors.New("metrics basic auth requires both username and password (-metrics-user/-metrics-pass or LINK_PING_METRICS_USER/LINK_PING_METRICS_PASS)")
	}
	// r.BasicAuth() splits at the FIRST colon, so a username containing ':' would
	// 401 forever.
	if strings.Contains(user, ":") {
		return "", "", errors.New("metrics basic auth username must not contain ':' (HTTP Basic Auth splits user:pass at the first colon, so this user is unreachable and every request 401s)")
	}
	return user, pass, nil
}

// StartupFlags are validated before anything is bound or registered.
type StartupFlags struct {
	EchoSecret, EchoSecretOld string
	MetricsUser, MetricsPass  string
	MetricsCert, MetricsKey   string
	ProbeAllow                *prober.Allowlist
}

// CheckStartupFlags validates mode, auth and TLS before binding or registering.
func CheckStartupFlags() (StartupFlags, error) {
	// A bad -mode should never open ports or start servers.
	switch mode := *Default.Mode; mode {
	case "server", "client", "both", "probe":
	default:
		return StartupFlags{}, fmt.Errorf("unknown mode: %s", mode)
	}

	// ServePacketConn consults echoSecretOld only when the primary secret is set, so
	// an old secret alone authenticates NOTHING: fail fast.
	sf := StartupFlags{EchoSecret: ResolveEchoSecret(), EchoSecretOld: ResolveEchoSecretOld()}
	if sf.EchoSecret == "" && sf.EchoSecretOld != "" {
		return StartupFlags{}, errors.New("-echo-secret-old is set without -echo-secret: the old secret alone provides no authentication (it is only accepted alongside a primary secret), so the agent would run unauthenticated; set -echo-secret or clear -echo-secret-old")
	}
	// Also here, so install time sees the warnings while flags are editable.
	WarnIgnoredFlags(*Default.Mode)
	warnShadowedAndWeakenedConfig(sf)

	user, pass, err := ResolveMetricsAuth()
	if err != nil {
		return StartupFlags{}, err
	}
	sf.MetricsUser, sf.MetricsPass = user, pass
	sf.MetricsCert, sf.MetricsKey = *Default.MetricsTLSCert, *Default.MetricsTLSKey
	if (sf.MetricsCert == "") != (sf.MetricsKey == "") {
		return StartupFlags{}, errors.New("-metrics-tls-cert and -metrics-tls-key must be set together")
	}
	if sf.MetricsCert != "" {
		// Validation only, with the listener's provenance rules, before anything
		// binds.
		if _, err := httpserver.LoadPair(sf.MetricsCert, sf.MetricsKey); err != nil {
			return StartupFlags{}, fmt.Errorf("metrics TLS: %w", err)
		}
	}
	if user != "" && sf.MetricsCert == "" && !*Default.MetricsAllowInsecure {
		return StartupFlags{}, errors.New("metrics basic auth requires TLS (-metrics-tls-cert/-key) or -metrics-allow-insecure to allow plaintext")
	}
	if ProbeEndpointEnabled() {
		if *Default.ProbeIdleTTL < 100*time.Millisecond {
			return StartupFlags{}, fmt.Errorf("-probe-idle-ttl must be at least 100ms, got %v", *Default.ProbeIdleTTL)
		}
		if *Default.ProbeMaxTargets < 1 || *Default.ProbeMaxTargets > prober.MaxTargetsCount {
			return StartupFlags{}, fmt.Errorf("-probe-max-targets must be between 1 and %d, got %d", prober.MaxTargetsCount, *Default.ProbeMaxTargets)
		}
		if *Default.ProbeWarmup < 0 || *Default.ProbeWarmup > 10*time.Second {
			return StartupFlags{}, fmt.Errorf("-probe-warmup must be between 0 and 10s, got %v", *Default.ProbeWarmup)
		}
		if *Default.ProbeWarmup > 0 && *Default.ProbeWarmup >= *Default.ProbeIdleTTL {
			return StartupFlags{}, fmt.Errorf("-probe-warmup (%v) must be less than -probe-idle-ttl (%v)", *Default.ProbeWarmup, *Default.ProbeIdleTTL)
		}
		if *Default.ProbeAllow != "" {
			allow, err := prober.ParseAllowlist(*Default.ProbeAllow)
			if err != nil {
				return StartupFlags{}, fmt.Errorf("invalid -probe-allow: %w", err)
			}
			if allow.Len() == 0 {
				return StartupFlags{}, errors.New("-probe-allow is set but contains no valid IP or CIDR entries")
			}
			sf.ProbeAllow = allow
		}
		if !IsLoopbackBind(*Default.Metrics) {
			if !*Default.ProbeAllowRemote {
				return StartupFlags{}, fmt.Errorf("/probe endpoint is restricted to loopback -metrics addresses by default (got %q); bind -metrics to 127.0.0.1:<port> or [::1]:<port>, or pass -probe-allow-remote with -metrics-user/-metrics-pass and TLS", *Default.Metrics)
			}
			if sf.MetricsUser == "" || sf.MetricsCert == "" {
				return StartupFlags{}, errors.New("-probe-allow-remote requires metrics Basic auth (-metrics-user/-metrics-pass) and TLS (-metrics-tls-cert/-metrics-tls-key)")
			}
			if sf.ProbeAllow == nil {
				return StartupFlags{}, errors.New("-probe-allow-remote requires -probe-allow (destination IP/CIDR allowlist) to prevent arbitrary network probing from remote callers")
			}
		} else if sf.ProbeAllow == nil {
			slog.Info("/probe endpoint has no -probe-allow destination filter; consider setting -probe-allow on shared or multi-user hosts")
		}
	}
	return sf, nil
}

// ResolveAllowlist resolves the fail-closed allowlist: -allow plus, in mesh mode,
// the peers derived from the targets file.
func ResolveAllowlist(mode string, cfg prober.Config) (*prober.Allowlist, error) {
	if mode == "client" || mode == "probe" {
		// No echo responder here: -allow is never parsed.
		return prober.ParseAllowlist("")
	}
	// Fail-closed without -allow. Mesh mode derives the peers it probes; -allow
	// still contributes extra CIDRs.
	allowSpec := *Default.Allow
	if MeshAllowFromTargets() {
		if len(cfg.Targets) == 0 {
			// Server mode loads no targets, and a self-only file has no peers left.
			return nil, errors.New("-allow-from-targets: no peers to derive an allowlist from (the targets file is empty or lists only this -source); run client/both with a mesh targets file, or pass -allow")
		}
		derived, err := prober.AllowEntriesFromTargets(cfg.Targets)
		if err != nil {
			return nil, err
		}
		if allowSpec == "" {
			allowSpec = derived
		} else {
			allowSpec = derived + "," + allowSpec
		}
	}
	allow, err := prober.ParseAllowlist(allowSpec)
	if err != nil {
		return nil, err
	}
	if (mode == "server" || mode == "both") && allow.Len() == 0 {
		return nil, errors.New("server mode requires -allow (comma-separated client IP allowlist); fail-closed")
	}
	return allow, nil
}
