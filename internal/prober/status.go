package prober

import (
	"cmp"
	"encoding/json"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"time"
)

// TargetStatus is a live snapshot of one target's probe-loop state.
type TargetStatus struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Protocol string `json:"protocol,omitempty"`
	LinkUp   bool   `json:"link_up"`
	// SendFailures is the current consecutive write-failure streak.
	SendFailures      int     `json:"send_failures"`
	Pending           int     `json:"probes_inflight"`
	ConsecutiveMisses int     `json:"consecutive_misses"`
	RTOSeconds        float64 `json:"rto_seconds"`
	JitterSeconds     float64 `json:"jitter_seconds"`
	SRTTSeconds       float64 `json:"srtt_seconds"`
	LastSeq           uint64  `json:"last_seq"`
	SocketAgeSeconds  float64 `json:"socket_age_seconds"`
	// PathMTUBytes is the largest DF frame proved round-trips (0 = none yet);
	// LastEchoAgeSeconds is -1 until the first echo.
	PathMTUBytes       int     `json:"path_mtu_bytes"`
	LastEchoAgeSeconds float64 `json:"last_echo_age_seconds"`
	// Straggler means a replaced loop still fails to join: the target is NOT being
	// probed.
	Straggler bool `json:"straggler"`
}

// StatusRegistry collects per-target live state; updates are per interval, so one
// mutex is plenty.
type StatusRegistry struct {
	mu      sync.Mutex
	targets map[string]TargetStatus
	version string
}

func NewStatusRegistry() *StatusRegistry {
	return &StatusRegistry{targets: make(map[string]TargetStatus)}
}

// SetVersion stores the build version reported by /status; nil-receiver safe.
func (r *StatusRegistry) SetVersion(v string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.version = v
}

// Version returns the build version reported by /status; nil-receiver safe.
func (r *StatusRegistry) Version() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.version
}

// Update stores a snapshot keyed by target name; nil-receiver safe.
func (r *StatusRegistry) Update(s TargetStatus) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Preserve the straggler flag against a racing snapshot: a wedged loop never
	// emits again, so /status would read it as healthy.
	if prev, ok := r.targets[s.Name]; ok && prev.Straggler {
		s.Straggler = true
	}
	r.targets[s.Name] = s
}

// MarkStraggler flips the Straggler flag; nil-receiver safe.
func (r *StatusRegistry) MarkStraggler(name string, straggler bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.targets[name]; ok {
		s.Straggler = straggler
		r.targets[name] = s
	}
}

// Remove drops a target's snapshot; nil-receiver safe.
func (r *StatusRegistry) Remove(name string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.targets, name)
}

// AnyReady reports whether any target holds a working socket (what /readyz
// answers). Iterates in place: /readyz is uncapped, so per-request copies would
// be real garbage.
func (r *StatusRegistry) AnyReady() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.targets {
		// Nothing probes a straggler, so it must not hold readiness up.
		if s.Straggler {
			continue
		}
		if s.SocketAgeSeconds > 0 {
			return true
		}
	}
	return false
}

func (r *StatusRegistry) Snapshot() []TargetStatus {
	if r == nil {
		return []TargetStatus{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]TargetStatus, 0, len(r.targets))
	for _, s := range r.targets {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b TargetStatus) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// ProcessStatus is a snapshot of the agent's runtime memory and goroutines, making
// the scrape-driven heap high-water mark observable.
type ProcessStatus struct {
	HeapAllocBytes    uint64 `json:"heap_alloc_bytes"`
	HeapSysBytes      uint64 `json:"heap_sys_bytes"`
	HeapIdleBytes     uint64 `json:"heap_idle_bytes"`
	HeapReleasedBytes uint64 `json:"heap_released_bytes"`
	StackInuseBytes   uint64 `json:"stack_inuse_bytes"`
	GCSysBytes        uint64 `json:"gc_sys_bytes"`
	SysBytes          uint64 `json:"sys_bytes"`
	GCCount           uint32 `json:"gc_count"`
	Goroutines        int    `json:"goroutines"`
}

// processStatusTTL bounds how often /status pays for runtime.ReadMemStats, which
// STOPS THE WORLD: a burst would inject pauses into the probe loop.
const processStatusTTL = time.Second

var (
	procStatusMu sync.Mutex
	procStatus   ProcessStatus
	procStatusAt time.Time
)

func ReadProcessStatus() ProcessStatus {
	procStatusMu.Lock()
	defer procStatusMu.Unlock()
	if time.Since(procStatusAt) < processStatusTTL {
		return procStatus
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	procStatus = ProcessStatus{
		HeapAllocBytes:    m.HeapAlloc,
		HeapSysBytes:      m.HeapSys,
		HeapIdleBytes:     m.HeapIdle,
		HeapReleasedBytes: m.HeapReleased,
		StackInuseBytes:   m.StackInuse,
		GCSysBytes:        m.GCSys,
		SysBytes:          m.Sys,
		GCCount:           m.NumGC,
		Goroutines:        runtime.NumGoroutine(),
	}
	procStatusAt = time.Now()
	return procStatus
}

type statusResponse struct {
	Version string         `json:"version,omitempty"`
	Targets []TargetStatus `json:"targets"`
	Process ProcessStatus  `json:"process"`
}

// Handler serves the snapshot plus process state as JSON; a nil receiver answers
// with an empty target list.
func (r *StatusRegistry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Encode errors are not actionable and would spam per-scrape.
		_ = json.NewEncoder(w).Encode(statusResponse{
			Version: r.Version(),
			Targets: r.Snapshot(),
			Process: ReadProcessStatus(),
		})
	})
}
