package config

import (
	"strings"
	"testing"
	"time"

	"link_ping_prometheus/internal/prober"
)

func resetTargetProtocolFlags() {
	*Default.Mode = "client"
	*Default.Target = ""
	*Default.Targets = ""
	*Default.TargetProtocol = "udp"
	*Default.Source = "test-source"
	*Default.Metrics = "127.0.0.1:2112"
	*Default.Listen = ":4000"
	*Default.Allow = ""
	*Default.AllowFromTargets = false
	*Default.Adaptive = true
	*Default.BaseInterval = 500 * time.Millisecond
	*Default.BaseTimeout = time.Second
	*Default.ReconnectInterval = 5 * time.Minute
	*Default.DSCP = 0
	*Default.Payload = 0
	*Default.MTUSweep = 5 * time.Minute
	*Default.TargetsReload = 0
	*Default.HMACCoverage = "full-frame"
	*Default.EchoSecret = ""
	*Default.EchoSecretOld = ""
}

func TestBuildProberConfigTargetProtocolICMP(t *testing.T) {
	saveFlags(t)
	restoreNames := SetFlagNamesForTest(func() []string { return nil })
	t.Cleanup(restoreNames)
	t.Setenv("LINK_PING_ECHO_SECRET", "")
	t.Setenv("LINK_PING_ECHO_SECRET_OLD", "")
	resetTargetProtocolFlags()
	*Default.Target = "1.1.1.1"
	*Default.TargetProtocol = "icmp"

	cfg, err := BuildProberConfig()
	if err != nil {
		t.Fatalf("BuildProberConfig: %v", err)
	}
	if len(cfg.Targets) != 1 {
		t.Fatalf("Targets = %v, want 1", cfg.Targets)
	}
	if cfg.Targets[0].EffectiveProtocol() != prober.ProtocolICMP {
		t.Fatalf("protocol = %q, want icmp", cfg.Targets[0].EffectiveProtocol())
	}
}

func TestBuildProberConfigTargetProtocolRejectsICMPWithPort(t *testing.T) {
	saveFlags(t)
	restoreNames := SetFlagNamesForTest(func() []string { return nil })
	t.Cleanup(restoreNames)
	t.Setenv("LINK_PING_ECHO_SECRET", "")
	t.Setenv("LINK_PING_ECHO_SECRET_OLD", "")
	resetTargetProtocolFlags()
	*Default.Target = "1.1.1.1:4000"
	*Default.TargetProtocol = "icmp"

	if _, err := BuildProberConfig(); err == nil {
		t.Fatal("expected error for ICMP target with port, got nil")
	} else if !strings.Contains(err.Error(), "invalid target") {
		t.Fatalf("error = %q, want it to mention invalid target", err)
	}
}

func TestBuildProberConfigTargetProtocolRejectsTCP(t *testing.T) {
	saveFlags(t)
	restoreNames := SetFlagNamesForTest(func() []string { return nil })
	t.Cleanup(restoreNames)
	t.Setenv("LINK_PING_ECHO_SECRET", "")
	t.Setenv("LINK_PING_ECHO_SECRET_OLD", "")
	resetTargetProtocolFlags()
	*Default.Target = "1.1.1.1"
	*Default.TargetProtocol = "tcp"

	if _, err := BuildProberConfig(); err == nil {
		t.Fatal("expected error for unsupported protocol, got nil")
	} else if !strings.Contains(err.Error(), "invalid -target-protocol") {
		t.Fatalf("error = %q, want it to mention invalid -target-protocol", err)
	}
}
