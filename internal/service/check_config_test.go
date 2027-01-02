package service

import (
	"bytes"
	"flag"
	"strings"
	"testing"
	"time"

	"link_ping_prometheus/internal/config"
)

func resetCheckConfigFlags(t *testing.T) {
	t.Helper()
	t.Setenv("LINK_PING_ECHO_SECRET", "")
	t.Setenv("LINK_PING_ECHO_SECRET_OLD", "")
	t.Setenv("LINK_PING_METRICS_USER", "")
	t.Setenv("LINK_PING_METRICS_PASS", "")
	*config.Default.Mode = "server"
	*config.Default.Listen = "127.0.0.1:4000"
	*config.Default.Allow = ""
	*config.Default.AllowFromTargets = false
	*config.Default.Target = ""
	*config.Default.Targets = ""
	*config.Default.TargetProtocol = "udp"
	*config.Default.Source = "test-source"
	*config.Default.Metrics = "127.0.0.1:2112"
	*config.Default.MetricsBasicAuthUser = ""
	*config.Default.MetricsBasicAuthPass = ""
	*config.Default.MetricsTLSCert = ""
	*config.Default.MetricsTLSKey = ""
	*config.Default.MetricsAllowInsecure = false
	*config.Default.MetricsGzip = false
	*config.Default.EchoSecret = ""
	*config.Default.EchoSecretOld = ""
	*config.Default.HMACCoverage = "full-frame"
	*config.Default.ProbeEndpoint = false
	*config.Default.ProbeIdleTTL = 5 * time.Minute
	*config.Default.ProbeMaxTargets = 256
	*config.Default.ProbeAllow = ""
	*config.Default.ProbeAllowRemote = false
	*config.Default.ProbeWarmup = time.Second
	*config.Default.Adaptive = true
	*config.Default.BaseInterval = 500 * time.Millisecond
	*config.Default.BaseTimeout = time.Second
	*config.Default.ReconnectInterval = 5 * time.Minute
	*config.Default.DSCP = 0
	*config.Default.Payload = 0
	*config.Default.MTUSweep = 5 * time.Minute
	*config.Default.TargetsReload = 0
}

func TestCheckConfigSucceeds(t *testing.T) {
	cases := []struct {
		name  string
		setup func()
	}{
		{
			name: "valid server",
			setup: func() {
				*config.Default.Mode = "server"
				*config.Default.Allow = "192.0.2.1"
			},
		},
		{
			name: "valid client ICMP",
			setup: func() {
				*config.Default.Mode = "client"
				*config.Default.Target = "1.1.1.1"
				*config.Default.TargetProtocol = "icmp"
			},
		},
		{
			name: "valid probe mode",
			setup: func() {
				*config.Default.Mode = "probe"
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saveFlags(t)
			t.Cleanup(config.SetFlagNamesForTest(func() []string { return nil }))
			resetCheckConfigFlags(t)
			tc.setup()
			var out bytes.Buffer
			if err := CheckConfig(&out, "v0.10.0-test"); err != nil {
				t.Fatalf("CheckConfig: %v", err)
			}
			if !strings.Contains(out.String(), "Configuration OK") {
				t.Errorf("output missing Configuration OK: %s", out.String())
			}
		})
	}
}

func TestCheckConfigFails(t *testing.T) {
	cases := []struct {
		name  string
		setup func()
	}{
		{
			name: "missing allow in server mode",
			setup: func() {
				*config.Default.Mode = "server"
				*config.Default.Allow = ""
			},
		},
		{
			name: "invalid metrics address",
			setup: func() {
				*config.Default.Mode = "server"
				*config.Default.Allow = "192.0.2.1"
				*config.Default.Metrics = "not-an-address"
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saveFlags(t)
			t.Cleanup(config.SetFlagNamesForTest(func() []string { return nil }))
			resetCheckConfigFlags(t)
			tc.setup()
			var out bytes.Buffer
			if err := CheckConfig(&out, "v0.10.0-test"); err == nil {
				t.Fatalf("CheckConfig succeeded, want failure")
			}
		})
	}
}

func TestCheckConfigNeverPrintsSecrets(t *testing.T) {
	saveFlags(t)
	t.Cleanup(config.SetFlagNamesForTest(func() []string { return nil }))
	resetCheckConfigFlags(t)
	const (
		echoSentinel = "ECHO_SECRET_SENTINEL_7d1c9a"
		userSentinel = "METRICS_USER_SENTINEL_2b4e8f"
		passSentinel = "METRICS_PASS_SENTINEL_5c3a6d"
	)
	t.Setenv("LINK_PING_ECHO_SECRET", echoSentinel)
	t.Setenv("LINK_PING_METRICS_USER", userSentinel)
	t.Setenv("LINK_PING_METRICS_PASS", passSentinel)
	*config.Default.Mode = "server"
	*config.Default.Allow = "192.0.2.1"
	*config.Default.MetricsAllowInsecure = true

	var out bytes.Buffer
	if err := CheckConfig(&out, "v0.10.0-test"); err != nil {
		t.Fatalf("CheckConfig: %v", err)
	}
	got := out.String()
	for _, secret := range []string{echoSentinel, userSentinel, passSentinel} {
		if strings.Contains(got, secret) {
			t.Errorf("CheckConfig output leaked secret %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, "hmac=enabled") {
		t.Errorf("CheckConfig output should report hmac=enabled: %s", got)
	}
	if !strings.Contains(got, "auth=true") {
		t.Errorf("CheckConfig output should report auth=true: %s", got)
	}
}

func TestInstallServiceArgsExcludesVersionAndCheckConfig(t *testing.T) {
	saveFlags(t)
	t.Cleanup(config.SetFlagNamesForTest(func() []string { return nil }))
	resetCheckConfigFlags(t)
	*config.Default.Mode = "server"
	*config.Default.Allow = "192.0.2.1"

	if err := flag.CommandLine.Set("version", "true"); err != nil {
		t.Fatalf("set version: %v", err)
	}
	if err := flag.CommandLine.Set("check-config", "true"); err != nil {
		t.Fatalf("set check-config: %v", err)
	}

	args, err := installServiceArgs()
	if err != nil {
		t.Fatalf("installServiceArgs: %v", err)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-version=") || strings.HasPrefix(a, "-check-config=") {
			t.Errorf("installServiceArgs persisted %q, must exclude -version/-check-config: %v", a, args)
		}
	}
}
