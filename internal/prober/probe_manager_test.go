package prober

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

func pmNewManager(t *testing.T, cfg ProbeManagerConfig) (*ProbeManager, *StatusRegistry) {
	t.Helper()
	if cfg.BaseConfig.Source == "" {
		cfg.BaseConfig.Source = "test"
	}
	if cfg.BaseConfig.BaseInterval == 0 {
		cfg.BaseConfig.BaseInterval = 20 * time.Millisecond
	}
	if cfg.BaseConfig.BaseTimeout == 0 {
		cfg.BaseConfig.BaseTimeout = 200 * time.Millisecond
	}
	if cfg.BaseConfig.Status == nil {
		cfg.BaseConfig.Status = NewStatusRegistry()
	}
	status := cfg.BaseConfig.Status
	m := NewProbeManager(context.Background(), cfg)
	t.Cleanup(m.Close)
	return m, status
}

func pmGet(t *testing.T, h http.Handler, method, rawURL string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, rawURL, nil))
	return rec
}

func pmQuery(target, protocol, name string) string {
	q := url.Values{}
	q.Set("target", target)
	q.Set("protocol", protocol)
	if name != "" {
		q.Set("name", name)
	}
	return "/probe?" + q.Encode()
}

func pmParseScrape(t *testing.T, body string) map[string]*dto.MetricFamily {
	t.Helper()
	p := expfmt.NewTextParser(model.UTF8Validation)
	mfs, err := p.TextToMetricFamilies(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse scrape: %v\n%s", err, body)
	}
	return mfs
}

func pmMetricLabels(m *dto.Metric) map[string]string {
	labels := make(map[string]string, len(m.Label))
	for _, lp := range m.Label {
		labels[lp.GetName()] = lp.GetValue()
	}
	return labels
}

func pmMetricValue(mf *dto.MetricFamily, m *dto.Metric) float64 {
	switch mf.GetType() {
	case dto.MetricType_GAUGE:
		return m.GetGauge().GetValue()
	case dto.MetricType_COUNTER:
		return m.GetCounter().GetValue()
	case dto.MetricType_HISTOGRAM:
		return float64(m.GetHistogram().GetSampleCount())
	default:
		return 0
	}
}

func pmScrapeValue(t *testing.T, mfs map[string]*dto.MetricFamily, name string, want map[string]string) (float64, bool) {
	t.Helper()
	mf, ok := mfs[name]
	if !ok {
		return 0, false
	}
	for _, m := range mf.Metric {
		labels := pmMetricLabels(m)
		match := true
		for k, v := range want {
			if labels[k] != v {
				match = false
				break
			}
		}
		if match {
			return pmMetricValue(mf, m), true
		}
	}
	return 0, false
}

func pmRequireValue(t *testing.T, body string, name string, wantLabels map[string]string) float64 {
	t.Helper()
	mfs := pmParseScrape(t, body)
	v, ok := pmScrapeValue(t, mfs, name, wantLabels)
	if !ok {
		t.Fatalf("metric %s with labels %v missing from scrape:\n%s", name, wantLabels, body)
	}
	return v
}

func pmAssertOnlyTarget(t *testing.T, body, source, targetName, address string) {
	t.Helper()
	mfs := pmParseScrape(t, body)
	series := 0
	for name, mf := range mfs {
		for _, m := range mf.Metric {
			labels := pmMetricLabels(m)
			if _, ok := labels["target"]; !ok {
				t.Errorf("%s series lacks target label: %v", name, labels)
				continue
			}
			series++
			if labels["source"] != source || labels["target"] != targetName || labels["address"] != address {
				t.Errorf("%s series has foreign labels %v (want source=%s target=%s address=%s)", name, labels, source, targetName, address)
			}
		}
	}
	if series == 0 {
		t.Errorf("scrape contains no target series:\n%s", body)
	}
}

func TestProbeManagerWarmupUDPAndICMP(t *testing.T) {
	t.Run("udp", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := wbRealEchoServer(t, ctx, "")

		m, status := pmNewManager(t, ProbeManagerConfig{Warmup: time.Second})
		h := m.Handler(false)

		rec := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", "pmwarm_udp"))
		if rec.Code != http.StatusOK {
			t.Fatalf("first scrape status = %d, body=%s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if got := pmRequireValue(t, body, "link_up", map[string]string{"target": "pmwarm_udp"}); got != 1 {
			t.Fatalf("first-scrape link_up = %v, want 1 (warmup did not wait for an echo)", got)
		}
		if got := pmRequireValue(t, body, "link_probes_sent_total", map[string]string{"target": "pmwarm_udp"}); got <= 0 {
			t.Fatalf("first-scrape sent = %v, want > 0", got)
		}
		if got := pmRequireValue(t, body, "link_target_info", map[string]string{
			"target": "pmwarm_udp", "address": addr, "protocol": "udp",
		}); got != 1 {
			t.Fatalf("link_target_info{protocol=udp} = %v, want 1", got)
		}
		pmAssertOnlyTarget(t, body, "test", "pmwarm_udp", addr)

		// Same address, second name: distinct entry and no label bleed.
		rec2 := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", "pmwarm_udp_two"))
		if rec2.Code != http.StatusOK {
			t.Fatalf("second name scrape status = %d, body=%s", rec2.Code, rec2.Body.String())
		}
		body2 := rec2.Body.String()
		if got := pmRequireValue(t, body2, "link_up", map[string]string{"target": "pmwarm_udp_two"}); got != 1 {
			t.Fatalf("second name link_up = %v, want 1", got)
		}
		pmAssertOnlyTarget(t, body2, "test", "pmwarm_udp_two", addr)

		// Second target: also isolated.
		addr2 := wbRealEchoServer(t, ctx, "")
		rec3 := pmGet(t, h, http.MethodGet, pmQuery(addr2, "udp", "pmwarm_udp_other"))
		if rec3.Code != http.StatusOK {
			t.Fatalf("second target scrape status = %d, body=%s", rec3.Code, rec3.Body.String())
		}
		body3 := rec3.Body.String()
		if got := pmRequireValue(t, body3, "link_up", map[string]string{"target": "pmwarm_udp_other"}); got != 1 {
			t.Fatalf("second target link_up = %v, want 1", got)
		}
		pmAssertOnlyTarget(t, body3, "test", "pmwarm_udp_other", addr2)

		if got := m.ActiveCount(); got != 3 {
			t.Fatalf("ActiveCount = %d, want 3 (distinct targets/names must not collide)", got)
		}
		deadline := time.Now().Add(2 * time.Second)
		for len(status.Snapshot()) != 3 {
			if time.Now().After(deadline) {
				t.Fatalf("status snapshot has %d entries, want 3 (status names must not collide): %+v", len(status.Snapshot()), status.Snapshot())
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	t.Run("icmp", func(t *testing.T) {
		checkCtx, checkCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer checkCancel()
		conn, err := dialICMP(checkCtx, "127.0.0.1")
		if err != nil {
			t.Skipf("ICMP sockets unavailable in this environment: %v", err)
		}
		_ = conn.Close()

		m, _ := pmNewManager(t, ProbeManagerConfig{Warmup: time.Second})
		h := m.Handler(false)
		rec := pmGet(t, h, http.MethodGet, pmQuery("127.0.0.1", "icmp", "pmwarm_icmp"))
		if rec.Code != http.StatusOK {
			t.Fatalf("first ICMP scrape status = %d, body=%s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if got := pmRequireValue(t, body, "link_up", map[string]string{"target": "pmwarm_icmp"}); got != 1 {
			t.Fatalf("first-scrape ICMP link_up = %v, want 1", got)
		}
		if got := pmRequireValue(t, body, "link_probes_sent_total", map[string]string{"target": "pmwarm_icmp"}); got <= 0 {
			t.Fatalf("first-scrape ICMP sent = %v, want > 0", got)
		}
		if got := pmRequireValue(t, body, "link_target_info", map[string]string{
			"target": "pmwarm_icmp", "address": "127.0.0.1", "protocol": "icmp",
		}); got != 1 {
			t.Fatalf("link_target_info{protocol=icmp} = %v, want 1", got)
		}
		pmAssertOnlyTarget(t, body, "test", "pmwarm_icmp", "127.0.0.1")
	})
}

func TestProbeManagerIdleTTLEviction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := wbRealEchoServer(t, ctx, "")

	m, status := pmNewManager(t, ProbeManagerConfig{IdleTTL: 250 * time.Millisecond})
	h := m.Handler(false)

	rec := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", "pmidle"))
	if rec.Code != http.StatusOK {
		t.Fatalf("initial scrape status = %d", rec.Code)
	}
	if got := m.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount after scrape = %d, want 1", got)
	}

	deadline := time.Now().Add(3 * time.Second)
	for m.ActiveCount() != 0 || len(status.Snapshot()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("idle entry not evicted after TTL: active=%d status=%d", m.ActiveCount(), len(status.Snapshot()))
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Re-scraping starts a fresh loop.
	rec2 := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", "pmidle"))
	if rec2.Code != http.StatusOK {
		t.Fatalf("re-scrape after eviction status = %d, body=%s", rec2.Code, rec2.Body.String())
	}
	if got := m.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount after re-scrape = %d, want 1", got)
	}
}

func TestProbeManagerMaxTargets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := wbRealEchoServer(t, ctx, "")

	m, _ := pmNewManager(t, ProbeManagerConfig{MaxTargets: 1})
	h := m.Handler(false)

	rec := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", "pmmax_one"))
	if rec.Code != http.StatusOK {
		t.Fatalf("first target status = %d, body=%s", rec.Code, rec.Body.String())
	}
	rec2 := pmGet(t, h, http.MethodGet, pmQuery("127.0.0.1:2", "udp", "pmmax_two"))
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second target status = %d, want 429", rec2.Code)
	}
}

func TestProbeManagerAllowlist(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := wbRealEchoServer(t, ctx, "")

	allow, err := ParseAllowlist("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := pmNewManager(t, ProbeManagerConfig{Allow: allow})
	h := m.Handler(false)

	rec := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", "pmallow_ok"))
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed target status = %d, body=%s", rec.Code, rec.Body.String())
	}
	cnt := pmGet(t, h, http.MethodGet, pmQuery("192.0.2.1:4000", "udp", "pmallow_bad"))
	if cnt.Code != http.StatusForbidden {
		t.Fatalf("denied target status = %d, want 403", cnt.Code)
	}
	if got := m.ActiveCount(); got != 1 {
		t.Fatalf("denied target must not create an entry: active=%d", got)
	}

	// Non-nil empty allowlist fails closed.
	empty, err := ParseAllowlist("")
	if err != nil {
		t.Fatal(err)
	}
	if empty == nil {
		t.Fatal("ParseAllowlist must return a non-nil empty allowlist")
	}
	m2, _ := pmNewManager(t, ProbeManagerConfig{Allow: empty})
	h2 := m2.Handler(false)
	rec2 := pmGet(t, h2, http.MethodGet, pmQuery(addr, "udp", "pmallow_empty"))
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("empty non-nil allowlist status = %d, want 403 (fail closed)", rec2.Code)
	}
	if got := m2.ActiveCount(); got != 0 {
		t.Fatalf("denied empty-allowlist target must not create an entry: active=%d", got)
	}
}

func TestProbeManagerInvalidRequests(t *testing.T) {
	m, _ := pmNewManager(t, ProbeManagerConfig{})
	h := m.Handler(false)

	cases := []struct {
		name   string
		method string
		url    string
		want   int
	}{
		{"method not allowed", http.MethodPost, "/probe?target=127.0.0.1&protocol=icmp", http.StatusMethodNotAllowed},
		{"missing target", http.MethodGet, "/probe?protocol=udp", http.StatusBadRequest},
		{"invalid protocol", http.MethodGet, "/probe?target=127.0.0.1&protocol=tcp", http.StatusBadRequest},
		{"icmp rejects port", http.MethodGet, "/probe?target=127.0.0.1%3A4000&protocol=icmp", http.StatusBadRequest},
		{"udp rejects bare host", http.MethodGet, "/probe?target=127.0.0.1&protocol=udp", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := pmGet(t, h, tc.method, tc.url)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
	if got := m.ActiveCount(); got != 0 {
		t.Fatalf("invalid requests must not create entries: active=%d", got)
	}
}

func pmRegistryValue(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather %s: %v", name, err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.Metric {
			return pmMetricValue(mf, m)
		}
	}
	t.Fatalf("metric %s missing from registry", name)
	return 0
}

func TestProbeManagerShutdownBalance(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := wbRealEchoServer(t, ctx, "")

	m, status := pmNewManager(t, ProbeManagerConfig{})
	h := m.Handler(false)
	const name = "pmshutdown"
	rec := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", name))
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape status = %d, body=%s", rec.Code, rec.Body.String())
	}

	key := probeKey{protocol: ProtocolUDP, address: addr, name: name}
	m.mu.Lock()
	entry := m.entries[key]
	m.mu.Unlock()
	if entry == nil {
		t.Fatal("probe entry missing after scrape")
	}

	deadline := time.Now().Add(2 * time.Second)
	for pmRegistryValue(t, entry.reg, "link_probes_sent_total") < 1 {
		if time.Now().After(deadline) {
			t.Fatal("stopped loop sent no probes")
		}
		time.Sleep(10 * time.Millisecond)
	}

	m.Close()

	recAfter := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", name))
	if recAfter.Code != http.StatusServiceUnavailable {
		t.Fatalf("scrape after Close status = %d, want 503", recAfter.Code)
	}

	sent := pmRegistryValue(t, entry.reg, "link_probes_sent_total")
	rttCount := pmRegistryValue(t, entry.reg, "link_rtt_seconds")
	timedOut := pmRegistryValue(t, entry.reg, "link_probes_timed_out_total")
	inflight := pmRegistryValue(t, entry.reg, "link_probes_inflight")
	if sent <= 0 {
		t.Fatalf("sent = %v, want > 0", sent)
	}
	if inflight != 0 {
		t.Fatalf("inflight after Close = %v, want 0", inflight)
	}
	if sent != rttCount+timedOut+inflight {
		t.Fatalf("shutdown balance violated: sent=%v rtt_count=%v timed_out=%v inflight=%v", sent, rttCount, timedOut, inflight)
	}
	if len(status.Snapshot()) != 0 {
		t.Fatalf("Close left %d /status entries", len(status.Snapshot()))
	}
}

func TestProbeManagerAliasCap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := wbRealEchoServer(t, ctx, "")

	m, _ := pmNewManager(t, ProbeManagerConfig{})
	h := m.Handler(false)

	names := []string{"pmalias_0", "pmalias_1", "pmalias_2", "pmalias_3"}
	for _, name := range names {
		rec := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", name))
		if rec.Code != http.StatusOK {
			t.Fatalf("alias %q status = %d, want 200 (body=%s)", name, rec.Code, rec.Body.String())
		}
	}

	rec := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", "pmalias_4"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("fifth alias status = %d, want 429 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "too many target name aliases for this address") {
		t.Fatalf("fifth alias body = %q, want alias-cap message", rec.Body.String())
	}
	if got := m.ActiveCount(); got != 4 {
		t.Fatalf("ActiveCount = %d, want 4", got)
	}
	// Re-scraping an admitted alias still works.
	if rec := pmGet(t, h, http.MethodGet, pmQuery(addr, "udp", names[0])); rec.Code != http.StatusOK {
		t.Fatalf("re-scrape existing alias status = %d, want 200", rec.Code)
	}
}

func TestProbeManagerSweepRemovesOrphanedStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := wbRealEchoServer(t, ctx, "")

	m, status := pmNewManager(t, ProbeManagerConfig{IdleTTL: time.Hour})
	h := m.Handler(false)
	query := pmQuery(addr, "udp", "pmorphan_status")

	rec := pmGet(t, h, http.MethodGet, query)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial scrape status = %d, body=%s", rec.Code, rec.Body.String())
	}
	waitForStatusName := func(oldName string) string {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			snap := status.Snapshot()
			if len(snap) == 1 && snap[0].Name != oldName {
				return snap[0].Name
			}
			if time.Now().After(deadline) {
				t.Fatalf("status entries = %+v, want exactly 1 entry with a name other than %q", snap, oldName)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	oldName := waitForStatusName("")

	for i := 0; i < 10; i++ {
		sweepDone := make(chan struct{})
		go func() {
			defer close(sweepDone)
			m.sweepOnce(time.Now().Add(2 * time.Hour))
		}()
		time.Sleep(5 * time.Millisecond)
		rec := pmGet(t, h, http.MethodGet, query)
		if rec.Code != http.StatusOK {
			t.Fatalf("iteration %d re-scrape status = %d, body=%s", i, rec.Code, rec.Body.String())
		}
		<-sweepDone
		oldName = waitForStatusName(oldName)
	}
}
