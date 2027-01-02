package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resetProbeFlags() {
	*Default.Mode = "probe"
	*Default.Metrics = "127.0.0.1:2112"
	*Default.MetricsBasicAuthUser = ""
	*Default.MetricsBasicAuthPass = ""
	*Default.MetricsTLSCert = ""
	*Default.MetricsTLSKey = ""
	*Default.MetricsAllowInsecure = false
	*Default.MetricsGzip = false
	*Default.EchoSecret = ""
	*Default.EchoSecretOld = ""
	*Default.HMACCoverage = "full-frame"
	*Default.ProbeEndpoint = false
	*Default.ProbeIdleTTL = 5 * time.Minute
	*Default.ProbeMaxTargets = 256
	*Default.ProbeAllow = ""
	*Default.ProbeAllowRemote = false
	*Default.ProbeWarmup = time.Second
	*Default.Target = ""
	*Default.Targets = ""
	*Default.Source = "test-source"
	*Default.Adaptive = true
	*Default.BaseInterval = 500 * time.Millisecond
	*Default.BaseTimeout = time.Second
	*Default.TargetsReload = 0
	*Default.Allow = ""
	*Default.AllowFromTargets = false
	*Default.Listen = ":4000"
}

func TestIsLoopbackBind(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:2112", true},
		{"[::1]:2112", true},
		{"localhost:2112", true},
		{":2112", false},
		{"0.0.0.0:2112", false},
		{"[::]:2112", false},
		{"192.168.1.10:2112", false},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			if got := IsLoopbackBind(tc.addr); got != tc.want {
				t.Fatalf("IsLoopbackBind(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

func TestCheckStartupFlagsProbeMode(t *testing.T) {
	saveFlags(t)
	restoreNames := SetFlagNamesForTest(func() []string { return nil })
	t.Cleanup(restoreNames)
	t.Setenv("LINK_PING_ECHO_SECRET", "")
	t.Setenv("LINK_PING_ECHO_SECRET_OLD", "")
	t.Setenv("LINK_PING_METRICS_USER", "")
	t.Setenv("LINK_PING_METRICS_PASS", "")

	cases := []struct {
		name    string
		setup   func()
		wantErr string
	}{
		{
			name: "probe mode allowed on loopback",
			setup: func() {
				*Default.Mode = "probe"
				*Default.Metrics = "127.0.0.1:2112"
			},
		},
		{
			name: "probe endpoint allowed on loopback",
			setup: func() {
				*Default.Mode = "server"
				*Default.ProbeEndpoint = true
				*Default.Metrics = "127.0.0.1:2112"
			},
		},
		{
			name: "probe mode refused on wildcard without allow-remote",
			setup: func() {
				*Default.Mode = "probe"
				*Default.Metrics = ":2112"
			},
			wantErr: "restricted to loopback",
		},
		{
			name: "probe endpoint refused on wildcard without allow-remote",
			setup: func() {
				*Default.Mode = "server"
				*Default.ProbeEndpoint = true
				*Default.Metrics = ":2112"
			},
			wantErr: "restricted to loopback",
		},
		{
			name: "allow-remote without auth and TLS refused",
			setup: func() {
				*Default.Mode = "probe"
				*Default.Metrics = ":2112"
				*Default.ProbeAllowRemote = true
			},
			wantErr: "requires metrics Basic auth",
		},
		{
			name: "whitespace-only probe allow rejected",
			setup: func() {
				*Default.Mode = "probe"
				*Default.Metrics = "127.0.0.1:2112"
				*Default.ProbeAllow = " , "
			},
			wantErr: "contains no valid IP or CIDR entries",
		},
		{
			name: "probe warmup >= idle ttl rejected",
			setup: func() {
				*Default.Mode = "probe"
				*Default.Metrics = "127.0.0.1:2112"
				*Default.ProbeIdleTTL = time.Second
				*Default.ProbeWarmup = time.Second
			},
			wantErr: "must be less than -probe-idle-ttl",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetProbeFlags()
			tc.setup()
			_, err := CheckStartupFlags()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestBuildProberConfigProbeModeEmptyTargets(t *testing.T) {
	saveFlags(t)
	restoreNames := SetFlagNamesForTest(func() []string { return nil })
	t.Cleanup(restoreNames)
	resetProbeFlags()
	*Default.Mode = "probe"
	*Default.Target = ""
	*Default.Targets = ""

	cfg, err := BuildProberConfig()
	if err != nil {
		t.Fatalf("BuildProberConfig in probe mode: %v", err)
	}
	if len(cfg.Targets) != 0 {
		t.Fatalf("Targets = %v, want empty", cfg.Targets)
	}
	if !cfg.AllowEmptyTargets {
		t.Fatal("AllowEmptyTargets must be true in probe mode")
	}
}

func TestCheckStartupFlagsProbeAllowRemoteRequiresProbeAllow(t *testing.T) {
	saveFlags(t)
	restoreNames := SetFlagNamesForTest(func() []string { return nil })
	t.Cleanup(restoreNames)
	t.Setenv("LINK_PING_ECHO_SECRET", "")
	t.Setenv("LINK_PING_ECHO_SECRET_OLD", "")
	t.Setenv("LINK_PING_METRICS_USER", "")
	t.Setenv("LINK_PING_METRICS_PASS", "")
	resetProbeFlags()

	cert, key := writeProbeTestCert(t)
	*Default.Mode = "probe"
	*Default.Metrics = ":2112"
	*Default.ProbeAllowRemote = true
	*Default.MetricsBasicAuthUser = "alice"
	*Default.MetricsBasicAuthPass = "s3cret"
	*Default.MetricsTLSCert = cert
	*Default.MetricsTLSKey = key

	if _, err := CheckStartupFlags(); err == nil {
		t.Fatal("-probe-allow-remote without -probe-allow must fail")
	} else if !strings.Contains(err.Error(), "requires -probe-allow") {
		t.Fatalf("error = %q, want it to mention requires -probe-allow", err)
	}

	*Default.ProbeAllow = "192.0.2.0/24"
	sf, err := CheckStartupFlags()
	if err != nil {
		t.Fatalf("-probe-allow-remote with -probe-allow: unexpected error %v", err)
	}
	if sf.ProbeAllow == nil || sf.ProbeAllow.Len() != 1 {
		t.Fatalf("resolved ProbeAllow = %v, want the parsed 192.0.2.0/24 allowlist", sf.ProbeAllow)
	}
}

func writeProbeTestCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "probe-config-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "metrics.crt")
	keyPath := filepath.Join(dir, "metrics.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}
