package prober

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestICMPChecksum(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []byte
		want uint16
	}{
		{"echo header", []byte{0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02}, 0xf7fc},
		{"single byte", []byte{0x01}, 0xfeff},
		{"odd bytes", []byte{0x12, 0x34, 0x56}, 0x97cb},
		{"empty", nil, 0xffff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := icmpChecksum(tc.in); got != tc.want {
				t.Fatalf("icmpChecksum(%x) = 0x%04x, want 0x%04x", tc.in, got, tc.want)
			}
		})
	}
}

func TestICMPMarshalEchoRequest(t *testing.T) {
	payload := []byte("payload-123")
	t.Run("ipv4", func(t *testing.T) {
		req := marshalICMPEchoRequest(nil, false, 0x1234, 0xabcd, payload)
		if len(req) != 8+len(payload) {
			t.Fatalf("len = %d, want %d", len(req), 8+len(payload))
		}
		if req[0] != icmpv4EchoRequest || req[1] != 0 {
			t.Fatalf("type/code = %d/%d, want %d/0", req[0], req[1], icmpv4EchoRequest)
		}
		if binary.BigEndian.Uint16(req[4:6]) != 0x1234 || binary.BigEndian.Uint16(req[6:8]) != 0xabcd {
			t.Fatalf("id/seq = %x/%x, want 1234/abcd", req[4:6], req[6:8])
		}
		if string(req[8:]) != string(payload) {
			t.Fatalf("payload = %q, want %q", req[8:], payload)
		}
		if icmpChecksum(req) != 0 {
			t.Fatalf("checksum does not verify: 0x%04x", icmpChecksum(req))
		}
	})
	t.Run("ipv6", func(t *testing.T) {
		req := marshalICMPEchoRequest(nil, true, 0x1234, 0xabcd, payload)
		if req[0] != icmpv6EchoRequest || req[1] != 0 {
			t.Fatalf("type/code = %d/%d, want %d/0", req[0], req[1], icmpv6EchoRequest)
		}
		if binary.BigEndian.Uint16(req[2:4]) != 0 {
			t.Fatalf("ipv6 checksum field = %x, want 0 (kernel-computed)", req[2:4])
		}
		if binary.BigEndian.Uint16(req[4:6]) != 0x1234 || binary.BigEndian.Uint16(req[6:8]) != 0xabcd {
			t.Fatalf("id/seq = %x/%x, want 1234/abcd", req[4:6], req[6:8])
		}
		if string(req[8:]) != string(payload) {
			t.Fatalf("payload = %q, want %q", req[8:], payload)
		}
	})
}

func makeEchoReply(isV6 bool, id, seq uint16, payload []byte) []byte {
	pkt := marshalICMPEchoRequest(nil, isV6, id, seq, payload)
	if isV6 {
		pkt[0] = icmpv6EchoReply
		return pkt
	}
	pkt[0] = icmpv4EchoReply
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt))
	return pkt
}

func wrapIPv4ICMP(icmpPayload []byte, proto byte, totalLen int) []byte {
	hdr := make([]byte, 20)
	hdr[0] = 0x45
	binary.BigEndian.PutUint16(hdr[2:4], uint16(totalLen))
	hdr[9] = proto
	return append(hdr, icmpPayload...)
}

func TestICMPParseEchoReply(t *testing.T) {
	payload := []byte("abc")
	id, seq := uint16(0x1234), uint16(7)
	v4 := makeEchoReply(false, id, seq, payload)
	v6 := makeEchoReply(true, id, seq, payload)

	t.Run("ipv4 dgram", func(t *testing.T) {
		got, ok := parseICMPEchoReply(v4, false, false, false, 0)
		if !ok || string(got) != string(payload) {
			t.Fatalf("got %q ok=%v, want %q true", got, ok, payload)
		}
	})
	t.Run("ipv4 raw with header", func(t *testing.T) {
		raw := wrapIPv4ICMP(v4, 1, 20+len(v4))
		got, ok := parseICMPEchoReply(raw, false, true, true, id)
		if !ok || string(got) != string(payload) {
			t.Fatalf("got %q ok=%v, want %q true", got, ok, payload)
		}
	})
	t.Run("ipv4 raw id mismatch", func(t *testing.T) {
		raw := wrapIPv4ICMP(v4, 1, 20+len(v4))
		if _, ok := parseICMPEchoReply(raw, false, true, true, id+1); ok {
			t.Fatal("raw ID mismatch must be rejected")
		}
		if _, ok := parseICMPEchoReply(raw, false, true, false, id+1); !ok {
			t.Fatal("checkID=false must accept a mismatched ID")
		}
	})
	t.Run("ipv4 bad checksum", func(t *testing.T) {
		bad := append([]byte(nil), v4...)
		bad[len(bad)-1] ^= 0xff
		if _, ok := parseICMPEchoReply(bad, false, false, false, 0); ok {
			t.Fatal("bad IPv4 checksum must be rejected")
		}
	})
	t.Run("ipv4 wrong protocol", func(t *testing.T) {
		raw := wrapIPv4ICMP(v4, 17, 20+len(v4))
		if _, ok := parseICMPEchoReply(raw, false, true, false, 0); ok {
			t.Fatal("wrong IPv4 protocol must be rejected")
		}
	})
	t.Run("ipv4 truncated info", func(t *testing.T) {
		raw := wrapIPv4ICMP(v4, 1, 20+len(v4))
		if _, ok := parseICMPEchoReply(raw[:20+4], false, true, false, 0); ok {
			t.Fatal("truncated IPv4 packet must be rejected")
		}
	})
	t.Run("ipv4 bad total length", func(t *testing.T) {
		tooLong := wrapIPv4ICMP(v4, 1, 20+len(v4)+10)
		if _, ok := parseICMPEchoReply(tooLong, false, true, false, 0); ok {
			t.Fatal("total length beyond packet must be rejected")
		}
		tooShort := wrapIPv4ICMP(v4, 1, 20+7)
		if _, ok := parseICMPEchoReply(tooShort, false, true, false, 0); ok {
			t.Fatal("total length below ihl+8 must be rejected")
		}
	})
	t.Run("ipv6 reply", func(t *testing.T) {
		got, ok := parseICMPEchoReply(v6, true, false, false, 0)
		if !ok || string(got) != string(payload) {
			t.Fatalf("got %q ok=%v, want %q true", got, ok, payload)
		}
	})
	t.Run("wrong type/code", func(t *testing.T) {
		wrongType := append([]byte(nil), v4...)
		wrongType[0] = icmpv4EchoRequest
		if _, ok := parseICMPEchoReply(wrongType, false, false, false, 0); ok {
			t.Fatal("wrong type must be rejected")
		}
		wrongCode := append([]byte(nil), v4...)
		wrongCode[1] = 1
		binary.BigEndian.PutUint16(wrongCode[2:4], 0)
		binary.BigEndian.PutUint16(wrongCode[2:4], icmpChecksum(wrongCode))
		if _, ok := parseICMPEchoReply(wrongCode, false, false, false, 0); ok {
			t.Fatal("wrong code must be rejected")
		}
	})
}

func TestValidateTargetForProtocol(t *testing.T) {
	for _, tc := range []struct {
		name    string
		address string
		proto   Protocol
		wantErr bool
	}{
		{"udp ipv4", "127.0.0.1:4000", ProtocolUDP, false},
		{"udp empty protocol defaults udp", "example.com:4000", "", false},
		{"udp missing port", "127.0.0.1", ProtocolUDP, true},
		{"icmp ipv4", "127.0.0.1", ProtocolICMP, false},
		{"icmp ipv6", "::1", ProtocolICMP, false},
		{"icmp hostname", "example.com", ProtocolICMP, false},
		{"icmp rejects host:port", "127.0.0.1:4000", ProtocolICMP, true},
		{"icmp empty", "", ProtocolICMP, true},
		{"invalid protocol", "127.0.0.1", Protocol("tcp"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTargetForProtocol(tc.address, tc.proto)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q/%s", tc.address, tc.proto)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %q/%s: %v", tc.address, tc.proto, err)
			}
		})
	}
}

func TestTargetProtocolJSONUnmarshal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		want    Protocol
		wantEff Protocol
		wantErr bool
	}{
		{"icmp", `{"name":"a","address":"127.0.0.1","protocol":"icmp"}`, ProtocolICMP, ProtocolICMP, false},
		{"udp", `{"name":"a","address":"127.0.0.1:4000","protocol":"udp"}`, ProtocolUDP, ProtocolUDP, false},
		{"omitted", `{"name":"a","address":"127.0.0.1:4000"}`, "", ProtocolUDP, false},
		{"invalid", `{"name":"a","address":"127.0.0.1","protocol":"sctp"}`, Protocol("sctp"), Protocol("sctp"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tg Target
			if err := json.Unmarshal([]byte(tc.body), &tg); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tg.Protocol != tc.want {
				t.Fatalf("Protocol = %q, want %q", tg.Protocol, tc.want)
			}
			if tg.EffectiveProtocol() != tc.wantEff {
				t.Fatalf("EffectiveProtocol = %q, want %q", tg.EffectiveProtocol(), tc.wantEff)
			}
			err := validateTargets([]Target{tg})
			if tc.wantErr && err == nil {
				t.Fatal("invalid protocol must fail validation")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}

	tg := Target{Address: "example.com:4000"}
	if got := tg.effectiveDialAddress(); got != "example.com:4000" {
		t.Fatalf("effectiveDialAddress without pin = %q", got)
	}
	tg.dialAddress = "192.0.2.10:4000"
	if got := tg.effectiveDialAddress(); got != "192.0.2.10:4000" {
		t.Fatalf("effectiveDialAddress with pin = %q", got)
	}
}

func TestAllowEntriesFromTargetsICMPSkip(t *testing.T) {
	targets := []Target{
		{Name: "udp-a", Address: "192.0.2.10:4000", Protocol: ProtocolUDP},
		{Name: "icmp-b", Address: "192.0.2.20", Protocol: ProtocolICMP},
		{Name: "udp-default", Address: "192.0.2.30:4000"},
	}
	got, err := AllowEntriesFromTargets(targets)
	if err != nil {
		t.Fatalf("AllowEntriesFromTargets: %v", err)
	}
	if got != "192.0.2.10,192.0.2.30" {
		t.Fatalf("entries = %q, want %q", got, "192.0.2.10,192.0.2.30")
	}
	onlyICMP, err := AllowEntriesFromTargets([]Target{{Name: "icmp", Address: "192.0.2.20", Protocol: ProtocolICMP}})
	if err != nil || onlyICMP != "" {
		t.Fatalf("ICMP-only entries = %q, err=%v, want empty", onlyICMP, err)
	}
}

func hasTargetInfo(t *testing.T, target, address, protocol string) bool {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "link_target_info" {
			continue
		}
		for _, m := range mf.Metric {
			labels := make(map[string]string)
			for _, lp := range m.Label {
				labels[lp.GetName()] = lp.GetValue()
			}
			if labels["target"] == target && labels["address"] == address &&
				labels["protocol"] == protocol && m.GetGauge().GetValue() == 1 {
				return true
			}
		}
	}
	return false
}

func TestICMPLoopbackProbing(t *testing.T) {
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dialCancel()
	conn, err := dialICMP(dialCtx, "127.0.0.1")
	if err != nil {
		t.Skipf("ICMP sockets unavailable in this environment: %v", err)
	}
	_ = conn.Close()

	InitMetrics()

	cfg := Config{
		Source:       "test",
		Adaptive:     false,
		BaseInterval: 25 * time.Millisecond,
		BaseTimeout:  250 * time.Millisecond,
	}
	name := "icmp_loopback_probe_test"
	tg := Target{Name: name, Address: "127.0.0.1", Protocol: ProtocolICMP}

	loopCtx, loopCancel := context.WithCancel(context.Background())
	// Never-closed marker: cancellation flushes pending probes into timed_out
	// rather than dropping them, keeping the balance exact after shutdown.
	loopCtx = context.WithValue(loopCtx, runClientDoneKey{}, (<-chan struct{})(make(chan struct{})))
	done := make(chan struct{})
	go func() {
		defer close(done)
		probeTarget(loopCtx, tg, cfg)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for wbGauge(LinkUp, "test", name, "127.0.0.1") != 1 || wbHistCount("test", name, "127.0.0.1") == 0 {
		if time.Now().After(deadline) {
			loopCancel()
			<-done
			t.Fatal("ICMP loopback never produced an echo")
		}
		time.Sleep(10 * time.Millisecond)
	}
	loopCancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ICMP loop did not stop after cancel")
	}

	sent := wbCounter(ProbesSent, "test", name, "127.0.0.1")
	rttCount := wbHistCount("test", name, "127.0.0.1")
	timedOut := wbCounter(ProbesTimedOut, "test", name, "127.0.0.1")
	inflight := wbGauge(ProbesInflight, "test", name, "127.0.0.1")
	if sent <= 0 || rttCount <= 0 {
		t.Fatalf("expected real loopback probes: sent=%v rtt_count=%v", sent, rttCount)
	}
	if got := wbGauge(LinkUp, "test", name, "127.0.0.1"); got != 1 {
		t.Fatalf("link_up = %v, want 1", got)
	}
	if sent != rttCount+timedOut+inflight {
		t.Fatalf("balance violated: sent=%v rtt_count=%v timed_out=%v inflight=%v", sent, rttCount, timedOut, inflight)
	}
	if !hasTargetInfo(t, name, "127.0.0.1", "icmp") {
		t.Fatal("link_target_info{protocol=\"icmp\"} == 1 series missing")
	}
}
