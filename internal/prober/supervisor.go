package prober

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// runClientDoneKey carries RunClient's Done channel into every loop context, so an
// exiting loop can tell shutdown from restart.
type runClientDoneKey struct{}

func runClientShuttingDown(ctx context.Context) bool {
	d, ok := ctx.Value(runClientDoneKey{}).(<-chan struct{})
	if !ok || d == nil {
		// No marker means no root to consult: treat as shutdown (conservative).
		return true
	}
	select {
	case <-d:
		return true
	default:
		return false
	}
}

// stragglerStopTimeout bounds how long RunClient waits for a stopped loop to
// join. A var so tests can lower it.
var stragglerStopTimeout = 5 * time.Second

// stragglerReLogInterval re-asserts the stranded-target state at Warn level; a var
// so tests can shorten it.
var stragglerReLogInterval = time.Minute

type runningTarget struct {
	tg     Target
	cancel context.CancelFunc
	done   chan struct{}
}

type joinTarget struct {
	name string
	done chan struct{}
}

// supervisor manages per-target probe goroutines across hot reloads.
type supervisor struct {
	ctx  context.Context
	cfg  Config
	live map[string]runningTarget

	// stragglers maps a name whose old loop missed stragglerStopTimeout to that OLD
	// loop: it may still write the series, so no second loop may start for the name
	// (two loops double-count sent). Supervisor-goroutine only.
	stragglers map[string]runningTarget
	// desired mirrors the set in force; freed reports an exited straggler.
	desired []Target
	freed   chan string
}

func newSupervisor(ctx context.Context, cfg Config) *supervisor {
	return &supervisor{
		ctx:        ctx,
		cfg:        cfg,
		live:       make(map[string]runningTarget),
		stragglers: make(map[string]runningTarget),
		freed:      make(chan string, 1),
	}
}

// markStraggler records name until its timed-out loop exits, then wakes the
// supervisor, which decides the purge and any replacement.
func (s *supervisor) markStraggler(name string, r runningTarget) {
	s.cfg.Status.MarkStraggler(name, true)
	s.stragglers[name] = r
	go func() {
		<-r.done
		// A BLOCKING send: a dropped wake-up could leave the name unprobed. The
		// channel buffers one value.
		select {
		case s.freed <- name:
		case <-s.ctx.Done():
			// RunClient is tearing down; nobody consumes the wake-up.
		}
	}()
}

// releaseStraggler clears one exited straggler, purging series as the clean stop
// path does: removed loses its series, an address change retires the old one's,
// an interval/timeout change keeps them.
func (s *supervisor) releaseStraggler(name string) {
	r, ok := s.stragglers[name]
	delete(s.stragglers, name)
	if !ok {
		s.cfg.Status.MarkStraggler(name, false)
		return
	}
	w, wanted := targetByName(s.desired, name)
	switch {
	case !wanted:
		deleteTargetSeries(s.cfg.Source, r.tg)
		s.cfg.Status.Remove(name)
	case w.Address != r.tg.Address || w.EffectiveProtocol() != r.tg.EffectiveProtocol():
		deleteTargetSeries(s.cfg.Source, r.tg)
		s.cfg.Status.Remove(name)
	default:
		s.cfg.Status.MarkStraggler(name, false)
	}
}

// start spawns one probe loop carrying RunClient's Done channel. Metric handles
// and status slots are resolved synchronously so series and status handles exist
// before start returns.
func (s *supervisor) start(tg Target) {
	m := newTargetMetrics(s.cfg.Source, tg)
	m.status = s.cfg.Status
	m.statusSlot = s.cfg.Status.Slot(tg.Name)
	tctx, cancel := context.WithCancel(context.WithValue(s.ctx, runClientDoneKey{}, s.ctx.Done()))
	r := runningTarget{tg: tg, cancel: cancel, done: make(chan struct{})}
	s.live[tg.Name] = r
	go func() {
		defer close(r.done)
		probeTargetWithMetrics(tctx, tg, s.cfg, m, nil)
	}()
}

// stopping is one target apply() is taking down: removed (keep=false) or changed.
type stopping struct {
	name string
	r    runningTarget
	keep bool
	want Target
}

// apply swaps the running set to targets (already validated): removed targets
// stop and lose their series, changed ones restart (an address change retires the
// old series), new ones start. Every departing target is cancelled UP FRONT and
// joined under a single stragglerStopTimeout budget.
func (s *supervisor) apply(targets []Target) {
	if s.ctx.Err() != nil {
		return
	}
	s.desired = targets
	want := make(map[string]Target, len(targets))
	for _, tg := range targets {
		want[tg.Name] = tg
	}

	// Phase 1: decide and cancel.
	var stops []stopping
	for name, r := range s.live {
		w, ok := want[name]
		if ok && w.Address == r.tg.Address && w.Interval == r.tg.Interval && w.Timeout == r.tg.Timeout &&
			w.EffectiveProtocol() == r.tg.EffectiveProtocol() {
			continue
		}
		delete(s.live, name)
		r.cancel()
		stops = append(stops, stopping{name: name, r: r, keep: ok, want: w})
	}

	// Phase 2: join them all under one shared budget.
	s.joinStopped(stops)

	// Phase 3: withdraw the old series for a still-wanted target whose address
	// changed — a retired IP would otherwise export its last link_up=1 forever.
	for _, st := range stops {
		if !st.keep {
			continue
		}
		if _, straggler := s.stragglers[st.name]; straggler {
			continue // releaseStraggler owns the purge
		}
		if st.r.tg.Address != st.want.Address || st.r.tg.EffectiveProtocol() != st.want.EffectiveProtocol() {
			deleteTargetSeries(s.cfg.Source, st.r.tg)
			s.cfg.Status.Remove(st.name)
		}
	}
	if s.ctx.Err() != nil {
		return
	}
	// Everything still missing is a changed or new target to (re)start.
	for _, tg := range targets {
		if _, straggler := s.stragglers[tg.Name]; straggler {
			continue
		}
		if _, ok := s.live[tg.Name]; !ok {
			s.start(tg)
		}
	}
}

// joinStopped waits for every target apply cancelled under ONE shared budget. A
// loop that misses it becomes a straggler (no replacement) and its purge is
// handed to the goroutine waiting for its exit.
func (s *supervisor) joinStopped(stops []stopping) {
	if len(stops) == 0 {
		return
	}
	budget := time.NewTimer(stragglerStopTimeout)
	defer budget.Stop()
	expired := false
	for _, st := range stops {
		joined := false
		if !expired {
			select {
			case <-st.r.done:
				joined = true
			case <-s.ctx.Done():
				return
			case <-budget.C:
				expired = true
			}
		}
		if !joined {
			// Prefer a real exit: a loop that finished as the timer fired is not a
			// straggler.
			select {
			case <-st.r.done:
				joined = true
			default:
			}
		}
		if joined {
			if !st.keep {
				deleteTargetSeries(s.cfg.Source, st.r.tg)
				s.cfg.Status.Remove(st.name)
			}
			continue
		}
		slog.Error("Probe loop did not stop in time; leaving target stopped", "target", st.name)
		ProberInternalErrors.WithLabelValues(s.cfg.Source, st.r.tg.Name, st.r.tg.Address, "stop_timeout").Inc()
		s.markStraggler(st.name, st.r)
	}
}

func (s *supervisor) reload() {
	if s.cfg.TargetsPath == "" {
		slog.Info("Targets reload requested but no -targets file is configured; ignoring")
		return
	}
	targets, err := LoadTargets(s.cfg.TargetsPath)
	if err != nil {
		// A broken file mid-edit must not take the monitor down.
		slog.Error("Targets reload failed; keeping previous targets", "path", s.cfg.TargetsPath, "err", err)
		return
	}
	if s.cfg.SkipSelf {
		// The shared mesh file lists every site: drop self as the initial load did.
		targets = FilterSelfTargets(targets, s.cfg.Source)
	}
	// The effective-window check needs the GLOBAL interval/timeout.
	if err := validatePendingWindow(s.cfg.BaseInterval, s.cfg.BaseTimeout, targets); err != nil {
		slog.Error("Targets reload rejected (in-flight window too large); keeping previous targets", "path", s.cfg.TargetsPath, "err", err)
		return
	}
	if len(targets) == 0 {
		// An empty array means "probe nothing", but say so loudly.
		slog.Warn("Targets file is empty; ALL probing stopped and every target's series will be purged",
			"path", s.cfg.TargetsPath)
	}
	slog.Info("Targets reloaded", "targets_count", len(targets))
	s.apply(targets)
}

func joinBounded(ctx context.Context, kind string, targets []joinTarget) {
	for i, jt := range targets {
		// Prefer a real exit over the budget; never block here.
		select {
		case <-jt.done:
			continue
		default:
		}
		select {
		case <-jt.done:
		case <-ctx.Done():
			// Collect only the loops still running.
			stuck := make([]string, 0, len(targets)-i)
			for _, rest := range targets[i:] {
				select {
				case <-rest.done:
				default:
					stuck = append(stuck, rest.name)
				}
			}
			if len(stuck) > 0 {
				slog.Warn("Probe loop did not stop within the bound; abandoning it",
					"loops", kind, "targets", strings.Join(stuck, ","), "timeout", stragglerStopTimeout)
			}
			return
		}
	}
}

// drainLive waits for every live loop and straggler up to stragglerStopTimeout, so
// a wedged socket op cannot hang SIGTERM/Stop.
func (s *supervisor) drainLive() {
	// ONE deadline shared by both joins.
	ctx, cancel := context.WithTimeout(context.Background(), stragglerStopTimeout)
	defer cancel()

	liveJoins := make([]joinTarget, 0, len(s.live))
	for name, r := range s.live {
		liveJoins = append(liveJoins, joinTarget{name: name, done: r.done})
	}
	joinBounded(ctx, "live", liveJoins)

	stragglerJoins := make([]joinTarget, 0, len(s.stragglers))
	for name, r := range s.stragglers {
		stragglerJoins = append(stragglerJoins, joinTarget{name: name, done: r.done})
	}
	joinBounded(ctx, "straggler", stragglerJoins)
}

// warnStragglers re-states the stranded-target set at Warn level.
func (s *supervisor) warnStragglers() {
	names := make([]string, 0, len(s.stragglers))
	for name := range s.stragglers {
		names = append(names, name)
	}
	if len(names) == 0 {
		return
	}
	// Sorted so a re-log of the same set is diffable.
	slices.Sort(names)
	slog.Warn("Probe targets stranded: loop did not exit in time; target is not being probed",
		"targets", strings.Join(names, ","), "count", len(names))
}

// RunClient starts a probe loop per target and handles hot reloads.
func RunClient(ctx context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}

	s := newSupervisor(ctx, cfg)
	s.logConfigWarnings()
	s.apply(cfg.Targets)

	if cfg.ReloadSignal == nil && (cfg.ReloadInterval <= 0 || cfg.TargetsPath == "") {
		// No reload path: wait for shutdown.
		<-ctx.Done()
		s.drainLive()
		return nil
	}

	// Only on the reload path, so a plain run carries no idle ticker.
	stragglerReLog := time.NewTicker(stragglerReLogInterval)
	defer stragglerReLog.Stop()

	var reloadTick <-chan time.Time
	if cfg.ReloadInterval > 0 && cfg.TargetsPath != "" {
		t := time.NewTicker(cfg.ReloadInterval)
		defer t.Stop()
		reloadTick = t.C
	}
	for {
		if ctx.Err() != nil {
			s.drainLive()
			return nil
		}
		select {
		case <-ctx.Done():
			s.drainLive()
			return nil
		case <-cfg.ReloadSignal:
			s.reload()
		case <-reloadTick:
			s.reload()
		case <-stragglerReLog.C:
			s.warnStragglers()
		case name := <-s.freed:
			// A timed-out loop exited: resolve it against the desired set, then
			// re-apply so a still-wanted target gets its replacement.
			s.releaseStraggler(name)
			s.apply(s.desired)
		}
	}
}
