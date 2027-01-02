package httpserver

import (
	"crypto/sha256"
	"crypto/subtle"
	"link_ping_prometheus/internal/prober"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// MetricsAuth returns an HTTP handler that wraps next with HTTP Basic
// Authentication. If user is empty, authentication is disabled.
func MetricsAuth(user, pass string, next http.Handler) http.Handler {
	if user == "" {
		return next
	}
	// Hash the reference credentials once, not per request.
	uhRef, phRef := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))
	// lastAuthLog throttles the warning to once per minute; the counter still
	// records every failure. Stores elapsed nanoseconds since epoch (monotonic),
	// never a wall-clock reading, which a clock step could skew either way.
	var lastAuthLog atomic.Int64
	epoch := time.Now()
	// Seeded one window back so the FIRST failure logs immediately.
	lastAuthLog.Store(-int64(time.Minute))
	const (
		authFailWindow   = time.Minute
		authFailBurstMax = 60
		authFailTableCap = 1024
	)
	type failBucket struct {
		windowStart time.Time
		count       int
	}
	var failMu sync.Mutex
	failMap := make(map[string]failBucket)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		// Hash before comparing: ConstantTimeCompare returns early on a length
		// mismatch, which would leak credential length.
		uh, ph := sha256.Sum256([]byte(u)), sha256.Sum256([]byte(p))
		userOK := subtle.ConstantTimeCompare(uh[:], uhRef[:])
		passOK := subtle.ConstantTimeCompare(ph[:], phRef[:])
		if !ok || (userOK&passOK) != 1 {
			prober.MetricsAuthFailures.Inc()
			now := time.Now()
			elapsed := int64(now.Sub(epoch))
			if last := lastAuthLog.Load(); elapsed-last >= int64(time.Minute) && lastAuthLog.CompareAndSwap(last, elapsed) {
				slog.Warn("metrics auth failed (further failures logged at most once per minute)", "remote", r.RemoteAddr)
			}
			host := r.RemoteAddr
			if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				host = h
			}
			throttled := false
			failMu.Lock()
			b, exists := failMap[host]
			if !exists && len(failMap) >= authFailTableCap {
				for ip, fb := range failMap {
					if now.Sub(fb.windowStart) >= authFailWindow {
						delete(failMap, ip)
					}
				}
			}
			if !exists && len(failMap) >= authFailTableCap {
				var (
					victim      string
					victimStart time.Time
					found       bool
				)
				for ip, fb := range failMap {
					if fb.count > authFailBurstMax {
						continue
					}
					if !found || fb.windowStart.Before(victimStart) {
						victim, victimStart, found = ip, fb.windowStart, true
					}
				}
				if !found {
					for ip, fb := range failMap {
						if !found || fb.windowStart.Before(victimStart) {
							victim, victimStart, found = ip, fb.windowStart, true
						}
					}
				}
				if found {
					delete(failMap, victim)
				}
			}
			if !exists || now.Sub(b.windowStart) >= authFailWindow {
				b = failBucket{windowStart: now, count: 1}
			} else {
				b.count++
				if b.count > authFailBurstMax {
					throttled = true
				}
			}
			failMap[host] = b
			failMu.Unlock()
			if throttled {
				w.Header().Set("Retry-After", "60")
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="metrics"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
