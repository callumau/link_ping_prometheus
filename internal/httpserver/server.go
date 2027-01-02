package httpserver

import (
	"crypto/tls"
	"errors"
	"fmt"
	"link_ping_prometheus/internal/prober"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// maxConcurrentScrapes bounds simultaneous /metrics gathers; excess gets a 503.
const maxConcurrentScrapes = 2

// maxConcurrentProbes bounds simultaneous /probe requests; excess gets a 503.
const maxConcurrentProbes = 32

// maxHeaderBytes bounds the pre-auth header block: only Authorization matters
// before the 401.
const maxHeaderBytes = 16 << 10

// maxConcurrentConnections bounds accepted-but-unserved connections: nothing
// authenticates before the accept. Accept blocks past the limit.
var maxConcurrentConnections = 256

// handshakeLogInterval throttles the http.Server ErrorLog: net/http reports every
// failed TLS handshake, so a client could rotate evidence out of the log.
var handshakeLogInterval = time.Minute

// rateLimitedLogWriter forwards one message per interval, reporting suppressions.
type rateLimitedLogWriter struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
	forward    func(string)
}

func (w *rateLimitedLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if !strings.Contains(msg, "TLS handshake error") {
		w.forward(msg)
		return len(p), nil
	}
	w.mu.Lock()
	now := time.Now()
	if !w.last.IsZero() && now.Sub(w.last) < handshakeLogInterval {
		w.suppressed++
		w.mu.Unlock()
		return len(p), nil
	}
	n := w.suppressed
	w.suppressed = 0
	w.last = now
	w.mu.Unlock()

	if n > 0 {
		msg = fmt.Sprintf("%s (%d similar messages suppressed)", msg, n)
	}
	w.forward(msg)
	return len(p), nil
}

// withSecurityHeaders adds defensive response headers to a handler.
func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path == "/status" {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// limitListener caps concurrent connections; release is tied to Close.
type limitListener struct {
	net.Listener
	sem       chan struct{}
	closeOnce sync.Once
	done      chan struct{}
}

func limitListenerFor(l net.Listener, n int) net.Listener {
	return &limitListener{
		Listener: l,
		sem:      make(chan struct{}, n),
		done:     make(chan struct{}),
	}
}

func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case l.sem <- struct{}{}:
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// ShutdownJoinGrace bounds the join of the serve goroutine: an in-flight scrape
// holds Serve up to the 30s WriteTimeout, past the Stop deadline.
const ShutdownJoinGrace = 2 * time.Second

// metricsHandler builds the /metrics handler for the default gatherer.
func metricsHandler(gzip bool) http.Handler {
	return metricsHandlerFor(prometheus.DefaultGatherer, gzip)
}

// metricsHandlerFor builds the /metrics handler. gzip stays off by default:
// promhttp pools one ~0.7MB flate compressor per P. The gatherer is a parameter
// so tests can exercise the concurrency cap.
func metricsHandlerFor(g prometheus.Gatherer, gzip bool) http.Handler {
	h := promhttp.HandlerFor(g, promhttp.HandlerOpts{
		DisableCompression:  !gzip,
		MaxRequestsInFlight: maxConcurrentScrapes,
	})
	// Restore the scrape instrumentation HandlerFor omits, or a scrape rejected by
	// the cap is invisible. Safe to call repeatedly.
	return promhttp.InstrumentMetricHandler(prometheus.DefaultRegisterer, h)
}

// readinessHandler answers /readyz: 200 when probing is possible, else 503.
func readinessHandler(mode string, statusReg *prober.StatusRegistry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Server-only and probe modes have no static targets: ready.
		if mode != "server" && mode != "probe" && !statusReg.AnyReady() {
			writePlainText(w, http.StatusServiceUnavailable, "not ready: no target has ever had a working socket\n")
			return
		}
		writePlainText(w, http.StatusOK, "ok\n")
	})
}

func writePlainText(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(body))
}

// limitConcurrent serves the first limit concurrent requests and answers further
// ones with a 503; release is deferred, so a panic cannot leak a slot.
func limitConcurrent(limit int, handler http.Handler) http.Handler {
	sem := make(chan struct{}, limit)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
			handler.ServeHTTP(w, r)
		default:
			// Interpolated so the body cannot drift from the cap.
			http.Error(w, fmt.Sprintf("Limit of concurrent requests reached (%d), try again later.", limit), http.StatusServiceUnavailable)
		}
	})
}

// warnUnauthenticatedMetricsBind warns when the listener is reachable off-host
// with no Basic auth: the payload is the probe topology and per-link RTT/loss.
func warnUnauthenticatedMetricsBind(addr net.Addr, user string) {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok || user != "" || tcpAddr.IP.IsLoopback() {
		return
	}
	slog.Warn("Metrics endpoint is bound to a non-loopback address WITHOUT authentication: anyone who can reach it sees the probe topology, peer IPs and per-link RTT/loss",
		"addr", tcpAddr.String(),
		"fix", "bind 127.0.0.1, or set -metrics-user/-metrics-pass with -metrics-tls-cert/-metrics-tls-key (or -metrics-allow-insecure to accept plaintext auth)")
}

// Config holds everything Start needs; values are captured, not read from flags.
type Config struct {
	Addr string
	// User/Pass are the Basic-auth credentials; empty User disables auth.
	User string
	Pass string
	// Cert/Key are the TLS pair served on the metrics listener. An empty
	// Cert serves plaintext.
	Cert string
	Key  string
	// Status backs /status and /readyz.
	Status *prober.StatusRegistry
	// Gzip enables /metrics compression (see metricsHandlerFor).
	Gzip bool
	// Mode is the run mode: server-only mode is ready by definition.
	Mode string
	// ProbeHandler serves the optional on-demand /probe endpoint.
	ProbeHandler http.Handler
}

// Start binds cfg.Addr, wires the handlers and serves in a goroutine, returning
// the server plus a channel closed when serving stops. The listener is bound here
// so a bind failure aborts startup.
func Start(cfg Config) (*http.Server, <-chan struct{}, error) {
	// A nil registry would panic on the first request; refuse it at startup.
	if cfg.Status == nil {
		return nil, nil, errors.New("metrics server: nil status registry")
	}
	// Resolve TLS BEFORE binding so an unloadable cert leaves no port behind.
	var tlsCfg *tls.Config
	if cfg.Cert != "" {
		reloader, err := newMetricsCertReloader(cfg.Cert, cfg.Key)
		if err != nil {
			return nil, nil, fmt.Errorf("metrics TLS: %w", err)
		}
		// GetCertificate, not the Certificates slice, so a renewed pair is picked up
		// per handshake. Constructing the reloader validates it at startup.
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: reloader.GetCertificate}
	}
	metricsLn, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, nil, fmt.Errorf("metrics server: %w", err)
	}
	warnUnauthenticatedMetricsBind(metricsLn.Addr(), cfg.User)
	mx := http.NewServeMux()
	mx.Handle("/metrics", withSecurityHeaders(MetricsAuth(cfg.User, cfg.Pass, metricsHandler(cfg.Gzip))))
	healthzHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writePlainText(w, http.StatusOK, "ok\n")
	})
	// /healthz and /readyz are deliberately unauthenticated (probes must reach them
	// without credentials, and they expose no data). Liveness is running;
	// readiness means actually probing.
	mx.Handle("/healthz", withSecurityHeaders(healthzHandler))
	mx.Handle("/readyz", withSecurityHeaders(readinessHandler(cfg.Mode, cfg.Status)))
	// /status is gated and capped like /metrics: the snapshot copies and sorts the
	// registry, and the process snapshot does a STW ReadMemStats.
	mx.Handle("/status", withSecurityHeaders(MetricsAuth(cfg.User, cfg.Pass, limitConcurrent(maxConcurrentScrapes, cfg.Status.Handler()))))
	if cfg.ProbeHandler != nil {
		mx.Handle("/probe", withSecurityHeaders(MetricsAuth(cfg.User, cfg.Pass, limitConcurrent(maxConcurrentProbes, cfg.ProbeHandler))))
	}
	metricsSrv := &http.Server{
		Handler: mx,
		// net/http reports handshakes, accept errors and recovered panics to stderr,
		// discarded under the SCM. Route them to slog.
		ErrorLog: log.New(&rateLimitedLogWriter{forward: func(msg string) {
			// Keep the message shape: log-scraping rules look for it.
			slog.Warn(msg)
		}}, "", 0),
		// Addr is informational: Serve uses the already-bound listener.
		Addr:        metricsLn.Addr().String(),
		ReadTimeout: 10 * time.Second,
		// 30s: a large fleet on a slow link needs longer than 10s for a
		// multi-megabyte body, and a truncated response reads as the monitor down.
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
		// Bounded header read: ReadTimeout starts only after the headers land.
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	if tlsCfg != nil {
		metricsSrv.TLSConfig = tlsCfg
	}
	// Bound accepted connections before any request work.
	metricsLn = limitListenerFor(metricsLn, maxConcurrentConnections)
	metricsDone := make(chan struct{})
	go func() {
		defer close(metricsDone)
		slog.Info("Starting metrics server", "addr", cfg.Addr, "tls", cfg.Cert != "", "auth", cfg.User != "")
		var serveErr error
		if tlsCfg == nil {
			serveErr = metricsSrv.Serve(metricsLn)
		} else {
			// Empty cert/key paths keep Certificates nil so GetCertificate is
			// consulted on every handshake, including IP-literal scrapes without SNI.
			serveErr = metricsSrv.ServeTLS(metricsLn, "", "")
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			slog.Error("Metrics server error", "err", serveErr)
		}
	}()
	return metricsSrv, metricsDone, nil
}
