package service

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"link_ping_prometheus/internal/config"
	"link_ping_prometheus/internal/httpserver"
	"link_ping_prometheus/internal/logging"
	"link_ping_prometheus/internal/prober"
)

// serviceInstallSpec is the OS-neutral shape of the service hardening
// (portable so TestServiceConfigHardening pins it directly): nothing else
// declares SCM behavior anywhere in the binary.
type serviceInstallSpec struct {
	Name                string
	DisplayName         string
	Description         string
	Dependencies        []string
	DelayedAutoStart    bool
	RecoveryDelay       time.Duration
	RecoveryResetPeriod uint32
}

func serviceSpec() serviceInstallSpec {
	return serviceInstallSpec{
		Name:        serviceName,
		DisplayName: "Link Ping Prometheus",
		Description: "UDP echo link monitor: Prometheus latency, packet loss, and jitter metrics",
		Dependencies: []string{
			"Tcpip",
			"W32Time",
		},
		DelayedAutoStart:    true,
		RecoveryDelay:       5 * time.Second,
		RecoveryResetPeriod: 86400,
	}
}

// absolutizeFlagValue returns the value to persist for a flag at service
// install time. Only the path flags are rewritten to absolute paths: the SCM
// starts the service with an unrelated working directory, so a relative path
// would resolve somewhere else at run time. Every other flag — notably the
// integer log-rotation flags log-file-max-mb/-backups/-age — is returned
// verbatim: absolutizing a bare number produced "C:\cwd\50", which made the
// service exit 2 at flag.Parse with stderr discarded under the SCM, i.e. an
// invisible crash loop.
func absolutizeFlagValue(name, value string) string {
	switch name {
	case "targets", "metrics-tls-cert", "metrics-tls-key", "log-file":
	default:
		return value
	}
	if value == "" || filepath.IsAbs(value) {
		return value
	}
	abs, err := filepath.Abs(value)
	if err != nil {
		// Unresolvable working directory: keep the value as given rather
		// than dropping the flag entirely.
		return value
	}
	return abs
}

// resolvedConfig is the validated configuration shared by -svc=install and
// Run(). Both reach the same helpers here, so a configuration the runtime
// refuses can never be frozen into an SCM command line (that mismatch used to
// install "successfully" and then exit 1 on every SCM start, i.e. an invisible
// restart loop with no log at all when -log-file was unset).
type resolvedConfig struct {
	Startup config.StartupFlags
	Mode    string
	Prober  prober.Config
	// Source is the effective source label. BuildProberConfig sets it in
	// client/both mode; server mode never calls it, so it is resolved and
	// validated here for every mode.
	Source string
	Allow  *prober.Allowlist
}

// resolveRuntimeConfig runs the startup validation every entry point needs and
// returns the values the run path consumes.
func resolveRuntimeConfig() (resolvedConfig, error) {
	var rc resolvedConfig
	sf, err := config.CheckStartupFlags()
	if err != nil {
		return resolvedConfig{}, err
	}
	rc.Startup = sf
	rc.Mode = *config.Default.Mode
	if rc.Mode != "server" {
		cfg, err := config.BuildProberConfig()
		if err != nil {
			return resolvedConfig{}, err
		}
		rc.Prober = cfg
	}
	rc.Source = rc.Prober.Source
	if rc.Source == "" {
		if rc.Source, err = config.ResolveSource(); err != nil {
			return resolvedConfig{}, err
		}
	}
	if rc.Allow, err = config.ResolveAllowlist(rc.Mode, rc.Prober); err != nil {
		return resolvedConfig{}, err
	}
	return rc, nil
}

// installServiceArgs validates the configuration -svc=install is about to
// freeze into the SCM command line, then returns that command line. Validation
// is not optional here: the flags are persisted and replayed on every service
// start, so a config Run() refuses — the DEFAULT -mode=server with no -allow,
// say — installs "successfully" and then exits 1 on every start, which the SCM
// OnFailure ladder turns into a restart every 5 seconds forever, with no log at
// all when -log-file is unset. The checks are Run()'s own, through the same
// helpers, so install and run cannot drift.
func installServiceArgs() ([]string, error) {
	rc, err := resolveRuntimeConfig()
	if err != nil {
		return nil, err
	}
	// The bind addresses are the same crash loop when malformed (the persisted
	// flag can never bind), so resolve them here too. Resolution only — a bind
	// failure is the runtime's business.
	if _, err := net.ResolveTCPAddr("tcp", *config.Default.Metrics); err != nil {
		return nil, fmt.Errorf("invalid -metrics address: %w", err)
	}
	if rc.Mode == "server" || rc.Mode == "both" {
		if _, err := net.ResolveUDPAddr("udp", *config.Default.Listen); err != nil {
			return nil, fmt.Errorf("invalid -listen address: %w", err)
		}
	}
	if *config.Default.Targets != "" && *config.Default.TargetsReload == 0 {
		// A Windows service has no SIGHUP, and -targets-reload-interval is the
		// only other reload trigger: without it the targets file is read once at
		// start and never again for the life of the process, so a peer edit
		// stays invisible until someone restarts the service.
		fmt.Println("WARNING: -targets is set but -targets-reload-interval is 0; a Windows service has no SIGHUP, so the targets file is read once at start and never re-read for the life of the process. Pass -targets-reload-interval (e.g. 1m) to pick up changes.")
	}
	// Build the SCM command line from the live flags at install time,
	// excluding -svc itself and the credential flags (so credentials are never
	// persisted; they are delivered via env vars).
	var args []string
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "svc", "metrics-user", "metrics-pass", "echo-secret", "echo-secret-old":
			return
		}
		v := absolutizeFlagValue(f.Name, f.Value.String())
		args = append(args, fmt.Sprintf("-%s=%s", f.Name, v))
	})
	args = append(args, "-svc=run")
	return args, nil
}

// runServiceInstall validates the persisted configuration and hands the
// validated argument array to install. Kept as one function so the array
// installServiceArgs validated and the array the platform installs cannot
// diverge, and so the flow is testable without Windows.
func runServiceInstall(install func([]string) error) error {
	args, err := installServiceArgs()
	if err != nil {
		return fmt.Errorf("service install refused: the persisted configuration would fail at startup: %w", err)
	}
	if err := install(args); err != nil {
		return fmt.Errorf("service install failed: %w", err)
	}
	return nil
}

// installServiceHook is the platform install seam. Production installs go
// through platformInstallService; tests substitute a stub to assert that the
// array installServiceArgs validated is the array handed to the platform.
// This exists because the two once drifted: platformInstallService received
// argv and silently dropped it, so every Windows service was registered with
// a bare ImagePath and could never start.
var installServiceHook = platformInstallService

// Handle manages the service lifecycle. Install/uninstall are
// Windows-only (gated by svcActionSupported: Linux deploys use the static
// systemd unit via the Ansible play, and the Linux renderers flagged by
// supply-chain scanners are thereby unreachable). start/stop are
// cross-platform conveniences around native service control. The service
// run mode follows the windows_exporter pattern: x/sys/windows/svc under
// the SCM, plain signal-driven foreground everywhere else.
func Handle(action, version string, logSink *logging.CountedWriter) {
	if !svcActionSupported(action) {
		slog.Error("unsupported -svc action on this OS: install/uninstall are Windows-only (Linux deploys use the systemd unit in installer/linux)", "action", action, "os", runtime.GOOS)
		os.Exit(1)
	}

	prg := NewProgram(version, logSink)

	switch action {
	case "install":
		// Validate first: nothing below may reach the SCM for a config the
		// runtime will refuse on every start (see installServiceArgs).
		// runServiceInstall passes the SAME array it validated to the
		// platform hook; the two once diverged (the hook received argv and
		// dropped it), which registered every Windows service with a bare
		// ImagePath.
		if err := runServiceInstall(installServiceHook); err != nil {
			slog.Error("Service install failed", "err", err)
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		// Credentials are never persisted into the service configuration; they
		// are delivered through the SCM's per-service environment. One table so
		// a credential flag cannot ship without its install-time warning.
		for _, w := range []struct {
			set   bool
			lines [2]string
		}{
			{
				*config.Default.MetricsBasicAuthUser != "" || *config.Default.MetricsBasicAuthPass != "",
				[2]string{
					"WARNING: -metrics-user/-metrics-pass are NOT persisted into the service configuration.",
					"Configure LINK_PING_METRICS_USER/LINK_PING_METRICS_PASS in the service environment instead.",
				},
			},
			{
				*config.Default.EchoSecret != "",
				[2]string{
					"WARNING: -echo-secret is NOT persisted into the service configuration.",
					"Configure LINK_PING_ECHO_SECRET in the service environment instead.",
				},
			},
			{
				*config.Default.EchoSecretOld != "",
				[2]string{
					"WARNING: -echo-secret-old is NOT persisted into the service config.",
					"Configure LINK_PING_ECHO_SECRET_OLD in the service environment instead.",
				},
			},
		} {
			if !w.set {
				continue
			}
			fmt.Println(w.lines[0])
			fmt.Println(w.lines[1])
		}
		if *config.Default.LogFile == "" {
			// stdout is discarded under the service: without -log-file every
			// slog line vanishes and a crash can be completely invisible.
			fmt.Println("WARNING: -log-file is not set; under the service stdout is discarded so NO logs will be captured anywhere.")
			fmt.Println("Pass -log-file=<path> at install time (lifecycle events still reach the Windows event log).")
		}
		fmt.Println("Service installed.")
	case "uninstall":
		runServiceAction("uninstall", "uninstalled", platformUninstallService)
	case "start":
		runServiceAction("start", "started", platformStartService)
	case "stop":
		runServiceAction("stop", "stopped", platformStopService)
	case "run":
		// The exit contract matters more than the return value: a run
		// error must leave the process unclean (non-zero) so the SCM
		// restart ladder fires - never a clean "handled" exit.
		if err := platformRunService(prg); err != nil {
			slog.Error("Service run error", "err", err)
			os.Exit(1)
		}
	default:
		// A typo like -svc=instal must not exit 0: the operator would
		// read that as "installed" and get no service and no error.
		slog.Error("Unknown action", "action", action)
		os.Exit(1)
	}
}

// runServiceAction runs one native service-control action: a failure is
// logged with the exact verb and exits non-zero, a success prints the past
// tense confirmation. One helper so the three actions cannot drift in wording
// or in exit status.
func runServiceAction(verb, past string, fn func() error) {
	if err := fn(); err != nil {
		slog.Error("Service "+verb+" failed", "err", err)
		os.Exit(1)
	}
	fmt.Println("Service " + past + ".")
}

// Program implements the service lifecycle for Windows SCM and foreground runs.
type Program struct {
	version string
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	// svc is the lifecycle-event logger Start() received (nil for
	// anonymous foreground runs); the sink watcher writes log-sink
	// failures there so they reach the Windows event log even when the
	// log file itself is dead.
	svc logging.EventlogSink
	// logSink wraps the -log-file writer (nil without -log-file) so
	// runtime write failures become visible; see internal/logging/sink.go.
	logSink *logging.CountedWriter
	// testServeMetrics, when set (tests only), replaces httpserver.Start
	// in Run(): the test owns the *http.Server handle so it can kill the
	// listener mid-run and observe the fatal path deterministically.
	// Production leaves it nil; nil selects the real binder.
	testServeMetrics func() (*http.Server, <-chan struct{}, error)
}

// NewProgram constructs a Program for the given build version and optional
// counted log sink.
func NewProgram(version string, logSink *logging.CountedWriter) *Program {
	return &Program{
		version: version,
		logSink: logSink,
	}
}

// RunForeground drives the plain signal-handling foreground run shared by
// main() and the non-SCM -svc=run paths (Windows console debugging and
// systemd/launchd on unix, which manage the process themselves).
func (p *Program) RunForeground() error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	p.ctx, p.cancel = ctx, cancel
	return p.Run()
}

// Run initializes metrics, starts the HTTP server, and dispatches to the selected mode.
func (p *Program) Run() error {
	ctx := p.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	prober.InitMetrics()
	prober.BuildInfo.WithLabelValues(p.version).Set(1)
	slog.Info("starting", "version", p.version)

	// Fail fast on unknown mode and bad startup flags BEFORE binding anything:
	// a bad -mode should never open ports or start servers. This is the same
	// resolution -svc=install validates, so install and run cannot drift.
	rc, err := resolveRuntimeConfig()
	if err != nil {
		return err
	}
	echoSecret, echoSecretOld := rc.Startup.EchoSecret, rc.Startup.EchoSecretOld
	user, pass, cert, key := rc.Startup.MetricsUser, rc.Startup.MetricsPass, rc.Startup.MetricsCert, rc.Startup.MetricsKey
	mode := rc.Mode
	cfg := rc.Prober
	if user != "" && cert == "" {
		slog.Warn("Metrics basic auth over plaintext HTTP: credentials are base64-only on the wire; consider -metrics-tls-cert/-metrics-tls-key")
	}

	// Periodic scavenger: shares ctx so it stops with the mode loops.
	startHeapScavenger(ctx, *config.Default.MemScavenge, minScavengeUnreleased, slog.Default())

	// Log-durability watchers: sink write failures surfaced outside the dead
	// sink, and — Windows only — a periodic idempotent re-apply of the
	// restricted DACL, which a rotation would otherwise regress when the fresh
	// live file inherits a wide directory DACL (the rotator applies it too; the
	// recheck covers a file created by another process). Both stop with ctx in
	// every mode.
	logging.WatchSink(ctx, p.svc, p.logSink, logging.SinkCheckInterval)
	logging.StartDACLRecheck(ctx, *config.Default.LogFile)

	// Live per-target state for the /status debug endpoint. Always
	// registered so server-only mode still serves an empty list.
	statusReg := prober.NewStatusRegistry()
	cfg.Status = statusReg
	// SIGHUP hot-reload of the targets file (Unix; Windows services use
	// -targets-reload-interval). Signals coalesce: every delivery just
	// re-reads and re-validates the file, which is idempotent. Gated on
	// client-ish modes: the default -mode=server loads no target file, so a
	// ReloadSignal here would only register a handler for a file nothing reads.
	if mode != "server" && *config.Default.Targets != "" {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGHUP)
		defer signal.Stop(sigCh)
		cfg.ReloadSignal = sigCh
	}

	// Bind the metrics listener before any probing starts so a bind
	// failure (port taken, permission denied) aborts startup instead of
	// leaving the agent running with no /metrics endpoint — a silent
	// partial failure for a monitoring agent.
	startMetrics := p.testServeMetrics
	if startMetrics == nil {
		startMetrics = func() (*http.Server, <-chan struct{}, error) {
			return httpserver.Start(httpserver.Config{
				Addr:   *config.Default.Metrics,
				User:   user,
				Pass:   pass,
				Cert:   cert,
				Key:    key,
				Status: statusReg,
				Gzip:   *config.Default.MetricsGzip,
				Mode:   mode,
			})
		}
	}
	metricsSrv, metricsDone, err := startMetrics()
	if err != nil {
		return err
	}

	// echoSecret/echoSecretOld resolved at the top of Run(): the rotation
	// guard must fire before any bind, not after the metrics server is up.
	// runCtx: a mid-run metrics-serve failure must cancel the mode loops.
	// A monitor without a live /metrics endpoint is dead weight that looks
	// healthy — probes continue, the SCM/OS-level process is "running", and
	// nothing restarts until manual intervention. The serve goroutine runs
	// until Serve returns; any return other than deliberate Shutdown closes
	// metricsDone, which is fatal below.
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	modeDone := make(chan error, 1)
	go func() { modeDone <- runModes(runCtx, mode, cfg, rc.Source, rc.Allow, echoSecret, echoSecretOld) }()
	var modeErr error
	select {
	case modeErr = <-modeDone:
	case <-metricsDone:
		// The serve goroutine returned before Shutdown: the listener or an
		// accept failed mid-run. Cancel the mode loops and fail the run so
		// the agent exits non-zero and service recovery can fire, instead of
		// probing without an endpoint for the remaining uptime.
		runCancel()
		<-modeDone
		modeErr = errors.New("metrics server terminated unexpectedly; monitor cannot serve metrics, status, or health endpoints")
	}
	// Drain the metrics server on the way out so an in-flight scrape
	// finishes instead of being cut off by process exit. On the
	// metricsDone path the server is already gone and Shutdown is a no-op;
	// on a normal mode exit it stops the listener and unblocks the select's
	// second case only if it had not fired yet.
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = metricsSrv.Shutdown(shutCtx)
	// Bounded join: a scrape mid-write holds Serve open up to the 30s
	// WriteTimeout, which exceeds the service Stop deadline (20s) - waiting
	// unconditionally would make Stop report "timed out" while the process
	// was still draining a clean shutdown. The drain is best-effort (the
	// agent's own metrics die with the process), so after the Shutdown
	// deadline a short grace is all an in-flight scrape gets.
	select {
	case <-metricsDone:
	case <-time.After(httpserver.ShutdownJoinGrace):
		slog.Warn("metrics server drain grace exceeded; continuing exit", "grace", httpserver.ShutdownJoinGrace)
	}
	return modeErr
}

// runModes executes the selected probe/server mode until ctx is cancelled,
// returning its terminal error. Extracted from Run() so the metrics-server
// death at the select above is comparable to (and can preempt) a mode exit.
func runModes(
	ctx context.Context,
	mode string,
	cfg prober.Config,
	sourceForServer string,
	allow *prober.Allowlist,
	echoSecret string,
	echoSecretOld string,
) error {
	switch mode {
	case "server":
		return prober.RunServer(ctx, *config.Default.Listen, sourceForServer, allow, echoSecret, echoSecretOld)
	case "client":
		return prober.RunClient(ctx, cfg)
	case "both":
		// Local WaitGroup: Add is sequenced before the goroutine starts
		// and Wait runs in the same goroutine, so no Add/Wait race.
		modeCtx, modeCancel := context.WithCancel(ctx)
		var wg sync.WaitGroup
		var serverErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := prober.RunServer(modeCtx, *config.Default.Listen, sourceForServer, allow, echoSecret, echoSecretOld); err != nil {
				// A server that fails to start (e.g. port already in
				// use) is fatal in both mode: cancelling the client too
				// fails fast instead of probing silently without an
				// echo responder.
				serverErr = err
				modeCancel()
			}
		}()
		clientErr := prober.RunClient(modeCtx, cfg)
		modeCancel()
		wg.Wait()
		if serverErr != nil {
			return serverErr
		}
		return clientErr
	default:
		return fmt.Errorf("unknown mode: %s", mode)
	}
}

// Start is called by the service framework to begin execution.
// The WaitGroup Add happens here — before the goroutine starts — so
// Stop can never race it (the framework calls Stop only after Start
// has returned).
func (p *Program) Start(sysLog logging.EventlogSink) error {
	p.svc = sysLog
	// Lifecycle events go to the system logger (Windows event log under
	// the SCM): the only channel a fleet operator sees without access to
	// -log-file. Best-effort — file logging stays the primary sink.
	if sysLog != nil {
		sysLog.Info(fmt.Sprintf("link_ping_prometheus service starting (version %s)", p.version))
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		if err := p.Run(); err != nil {
			slog.Error("Service run error", "err", err)
			if sysLog := p.svc; sysLog != nil {
				sysLog.Error(fmt.Sprintf("service run failed: %v", err))
			}
			// Die UNCLEANLY: exiting non-zero classifies this as a failure
			// to the SCM so the OnFailure restart action fires. Calling
			// s.Stop() here would report a clean SERVICE_STOPPED and the
			// monitor would stay down until manual intervention.
			os.Exit(1)
		}
	}()
	return nil
}

// svcStopDeadline bounds Program.Stop's drain wait. A var so the
// timeout-arm test does not need a real 20s stall.
var svcStopDeadline = 20 * time.Second

// serviceName is the service identity across platforms (SCM name, the
// event-log source, and the unit/labelctl label the unix adapters call).
const serviceName = "link_ping_prometheus"

// svcActionSupported reports whether the -svc lifecycle action is
// supported on the current OS. install/uninstall are Windows-only: the
// Linux install path would run the binary's own service renderers
// (systemd/openrc/... unit and init-script generation), which no
// supported deployment exercises - Linux installs use the static systemd
// unit shipped via the Ansible play - and embedding configuration values
// into generated shell/unit scripts is exactly the surface
// supply-chain scanners flag on the OpenRC renderer (reachable only via
// this action). Every other action (run via the framework, start/stop
// helpers) stays cross-platform.
func svcActionSupported(action string) bool {
	switch action {
	case "install", "uninstall":
		return runtime.GOOS == "windows"
	default:
		return true
	}
}

// Stop is called by the service framework to shut down gracefully. It
// cancels the context and waits for the run goroutine (plus a bounded
// straggler drain), returning nil even when the drain deadline is
// exceeded so the SCM classifies an operator stop as clean.
func (p *Program) Stop(_ logging.EventlogSink) error {
	if p.cancel != nil {
		p.cancel()
	}
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-time.After(svcStopDeadline):
		// Returning an error makes the SCM treat the stop as a failure and fire
		// the OnFailure restart ladder mid-maintenance. Classify operator stop as clean.
		slog.Error("Service stop deadline exceeded")
		return nil
	}
}
