package prober

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// runClientDoneKey carries the RunClient root context's Done channel into every
// probe-loop context, so an exiting loop can distinguish "the process is
// shutting down" from "this loop was cancelled for a restart" — the
// distinction the echo loop's exit accounting depends on.
type runClientDoneKey struct{}

func runClientShuttingDown(ctx context.Context) bool {
	d, ok := ctx.Value(runClientDoneKey{}).(<-chan struct{})
	if !ok || d == nil {
		// Defensive: no marker means no root to consult. Treat as shutdown
		// (inflight-only accounting) — the conservative choice.
		return true
	}
	select {
	case <-d:
		return true
	default:
		return false
	}
}

// stragglerStopTimeout bounds how long RunClient waits for a removed or
// changed target's probe loop to join before leaving it stopped. A var so
// tests can lower it.
var stragglerStopTimeout = 5 * time.Second

// stragglerReLogInterval re-asserts the stranded-target state at Warn level: a
// permanently wedged probe loop leaves its target silently unprobed, and one
// Error line at mark time is invisible to log-frequency alerting. A var so
// tests can shorten it.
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

// supervisor manages per-target probe goroutines across hot reloads. Keyed by
// target name so the targets file can be reloaded (SIGHUP, poll interval, or
// injected ReloadSignal) without restarting the process.
type supervisor struct {
	ctx  context.Context
	cfg  Config
	live map[string]runningTarget

	// stragglers maps a name whose old probe loop did NOT join within
	// stragglerStopTimeout to that OLD loop (whose Target carries the labels a
	// purge needs). Such a loop may still be writing that target's series, so
	// a later reload must NOT start a second loop for the name — two loops on
	// one target double-count link_probes_sent_total and break the loss ratio.
	// The entry is removed here once the loop has actually exited (freed), and
	// only then is the name's fate decided.
	//
	// Supervisor-goroutine only, like live and desired: markStraggler's helper
	// goroutine merely waits on r.done and signals freed.
	stragglers map[string]runningTarget
	// desired mirrors the target set currently in force, and freed reports a
	// straggler whose loop has exited.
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
// supervisor. Everything else — purging, /status removal, restarting the
// replacement — is decided THERE, because both the desired set and the target's
// absence can change while the old loop is still winding down.
func (s *supervisor) markStraggler(name string, r runningTarget) {
	s.cfg.Status.MarkStraggler(name, true)
	s.stragglers[name] = r
	go func() {
		<-r.done
		// Deliberately a BLOCKING send: a dropped wake-up could leave this name
		// permanently unprobed if its exit raced the supervisor's apply. The
		// channel buffers one value, and the supervisor always returns to its
		// select (apply joins every cancelled loop under ONE shared
		// stragglerStopTimeout budget — see joinStopped).
		select {
		case s.freed <- name:
		case <-s.ctx.Done():
			// RunClient is tearing down; nobody consumes the wake-up.
		}
	}()
}

// releaseStraggler clears one exited straggler and reproduces exactly what the
// clean stop path does for it: a removed target loses its series and its
// /status entry, an address change retires the old endpoint's series (the
// replacement is seeded by the following apply), and an interval/timeout change
// keeps them — still one endpoint, counters must stay continuous.
func (s *supervisor) releaseStraggler(name string) {
	r, ok := s.stragglers[name]
	delete(s.stragglers, name)
	// Clear the flag even for a name whose snapshot was already removed (the
	// purge path deletes the whole entry): the keep-case replacement needs an
	// honest /status row.
	s.cfg.Status.MarkStraggler(name, false)
	if !ok {
		return
	}
	w, wanted := targetByName(s.desired, name)
	switch {
	case !wanted:
		deleteTargetSeries(s.cfg.Source, r.tg)
		s.cfg.Status.Remove(name)
	case w.Address != r.tg.Address:
		deleteTargetSeries(s.cfg.Source, r.tg)
	}
}

// start spawns one probe loop. Every loop context carries the RunClient
// root context's Done channel so its exit can distinguish "the process
// is shutting down" from "this loop was cancelled for a restart" — the
// distinction the echo loop exit defer needs for its accounting.
func (s *supervisor) start(tg Target) {
	tctx, cancel := context.WithCancel(context.WithValue(s.ctx, runClientDoneKey{}, s.ctx.Done()))
	r := runningTarget{tg: tg, cancel: cancel, done: make(chan struct{})}
	s.live[tg.Name] = r
	go func() {
		defer close(r.done)
		probeTarget(tctx, tg, s.cfg)
	}()
}

// stopping is one target this apply() is taking down: a removed target
// (keep=false) or a changed one (keep=true, want carries the new spec).
type stopping struct {
	name string
	r    runningTarget
	keep bool
	want Target
}

// apply swaps the running set to match targets: removed targets stop and have
// their series deleted, changed targets restart with the new values (an address
// change also withdraws the old address's series — a retired IP must not keep
// exporting a frozen link_up; an interval/timeout change keeps them, still the
// same endpoint), new targets start fresh. targets must already be validated
// (LoadTargets and Config.Validate both do).
//
// Every target that has to go is cancelled UP FRONT and then joined under a
// SINGLE stragglerStopTimeout budget (the drainLive shape), so a reload that
// replaces N targets pays one timeout instead of N sequential ones.
func (s *supervisor) apply(targets []Target) {
	if s.ctx.Err() != nil {
		return
	}
	s.desired = targets
	want := make(map[string]Target, len(targets))
	for _, tg := range targets {
		want[tg.Name] = tg
	}

	// Phase 1: decide and cancel, so every loop winds down at the same instant.
	var stops []stopping
	for name, r := range s.live {
		w, ok := want[name]
		if ok && w.Address == r.tg.Address && w.Interval == r.tg.Interval && w.Timeout == r.tg.Timeout {
			continue
		}
		delete(s.live, name)
		r.cancel()
		stops = append(stops, stopping{name: name, r: r, keep: ok, want: w})
	}

	// Phase 2: join them all under one shared budget. Removed targets have
	// already had their series purged by joinStopped.
	s.joinStopped(stops)

	// Phase 3: withdraw the old endpoint's series for joined, still-wanted
	// targets whose address changed. A different address is a DIFFERENT
	// endpoint, so a retired IP would otherwise keep exporting its last
	// link_up=1 for the life of the process. An interval/timeout change keeps
	// the series: still one endpoint, so its counters must stay continuous.
	for _, st := range stops {
		if !st.keep {
			continue
		}
		if _, straggler := s.stragglers[st.name]; straggler {
			continue // releaseStraggler owns the purge
		}
		if st.r.tg.Address != st.want.Address {
			deleteTargetSeries(s.cfg.Source, st.r.tg)
			s.cfg.Status.Remove(st.name)
		}
	}
	if s.ctx.Err() != nil {
		return
	}
	// Phase 1 already removed every stopped target from live, so anything
	// still missing is a changed or new target to (re)start. A straggler is
	// skipped until releaseStraggler clears it: two loops on one target would
	// double-count sent and break the loss ratio.
	for _, tg := range targets {
		if _, straggler := s.stragglers[tg.Name]; straggler {
			continue
		}
		if _, ok := s.live[tg.Name]; !ok {
			SeedMetrics(s.cfg.Source, []Target{tg})
			s.start(tg)
		}
	}
}

// joinStopped waits for every target apply() cancelled, all under ONE shared
// stragglerStopTimeout budget rather than one timeout per target. A loop that
// misses it may still be writing that target's series, so a replacement must
// NOT be started for its name: it is recorded as a straggler, and the purge is
// handed to a goroutine that waits for the loop to exit — the timeout path
// itself must not block a reload forever. The purge mirrors the clean path:
// withdraw the old series on a removal or an address change, keep it for an
// interval/timeout change (still one endpoint, counters must stay continuous).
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
			// Prefer a real exit over the budget: a loop that finished at the
			// instant the timer fired (or while an earlier target was joined) is
			// not a straggler and must not be logged or counted as one.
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
		// A broken file mid-edit must never take the monitor down:
		// keep probing the previous set.
		slog.Error("Targets reload failed; keeping previous targets", "path", s.cfg.TargetsPath, "err", err)
		return
	}
	if s.cfg.SkipSelf {
		// Mesh mode: the shared file lists every site including this one, and
		// a reload must drop self exactly as the initial load did.
		targets = FilterSelfTargets(targets, s.cfg.Source)
	}
	// The effective-window check needs the GLOBAL interval/timeout, so it cannot
	// live in LoadTargets.
	if err := validatePendingWindow(s.cfg.BaseInterval, s.cfg.BaseTimeout, targets); err != nil {
		slog.Error("Targets reload rejected (in-flight window too large); keeping previous targets", "path", s.cfg.TargetsPath, "err", err)
		return
	}
	if len(targets) == 0 {
		// Respect the operator's intent (an empty array means "probe nothing"),
		// but name the consequence so a half-written file that parses as [] is
		// loud rather than silent.
		slog.Warn("Targets file is empty; ALL probing stopped and every target's series will be purged",
			"path", s.cfg.TargetsPath)
	}
	slog.Info("Targets reloaded", "targets_count", len(targets))
	s.apply(targets)
}

func joinBounded(ctx context.Context, kind string, targets []joinTarget) {
	for i, jt := range targets {
		// Prefer a real exit over the budget: a loop that finished at the
		// instant the bound expired is not stuck and must not be reported as
		// one. Never block here — the budget may already be spent.
		select {
		case <-jt.done:
			continue
		default:
		}
		select {
		case <-jt.done:
		case <-ctx.Done():
			// Collect only the loops that are STILL running: the earlier ones
			// joined, and a loop that exited while we were deciding is not
			// abandoned either.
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

// drainLive waits for every live loop and any straggler up to
// stragglerStopTimeout so a wedged socket op cannot hang SIGTERM/Stop
// indefinitely. Each loop joins its own MTU sweep before returning.
func (s *supervisor) drainLive() {
	// Created here, not at RunClient scope: a deadline started at startup would
	// already have expired by drain time. ONE deadline shared by both joins, so
	// the drain costs the bound in total rather than per pass.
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

// warnStragglers re-states the stranded-target set at Warn level so a
// permanently wedged loop is visible to log alerting for as long as the target
// stays unprobed, not just at mark time.
func (s *supervisor) warnStragglers() {
	names := make([]string, 0, len(s.stragglers))
	for name := range s.stragglers {
		names = append(names, name)
	}
	if len(names) == 0 {
		return
	}
	// Map iteration order is random: sorting makes a re-log of the same set
	// diffable instead of looking like a different target set each time.
	slices.Sort(names)
	slog.Warn("Probe targets stranded: loop did not exit in time; target is not being probed",
		"targets", strings.Join(names, ","), "count", len(names))
}

// RunClient starts probe loops for every target in cfg.Targets. Each
// target is probed in its own goroutine. Blocks until ctx is cancelled.
func RunClient(ctx context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}

	s := newSupervisor(ctx, cfg)
	s.logConfigWarnings()
	SeedMetrics(cfg.Source, cfg.Targets)
	s.apply(cfg.Targets)

	if cfg.ReloadSignal == nil && (cfg.ReloadInterval <= 0 || cfg.TargetsPath == "") {
		// Wait on ctx explicitly; drainLive applies its own bounded deadline and belongs only to shutdown.
		<-ctx.Done()
		s.drainLive()
		return nil
	}

	// Started only on the reload path that consumes it, so a plain run does
	// not carry an active ticker nothing selects on.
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
			// A timed-out loop finally exited. Resolve it against the CURRENT
			// desired set, then re-apply so a still-wanted target gets its
			// replacement loop now that the straggler flag is cleared.
			s.releaseStraggler(name)
			s.apply(s.desired)
		}
	}
}
