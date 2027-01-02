package service

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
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

// serviceInstallSpec is the OS-neutral shape of the service hardening, pinned by
// TestServiceConfigHardening.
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

// absolutizeFlagValue rewrites only the PATH flags: the SCM starts in an unrelated
// working directory. Everything else is verbatim — absolutizing a bare number
// yields "C:\cwd\50", an invisible crash loop.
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
		// Keep the value as given rather than dropping the flag.
		return value
	}
	return abs
}

// resolvedConfig is shared by -svc=install and Run(), so a configuration the
// runtime refuses is never frozen into an SCM command line.
type resolvedConfig struct {
	Startup config.StartupFlags
	Mode    string
	Prober  prober.Config
	// Resolved for every mode: server mode never calls BuildProberConfig.
	Source string
	Allow  *prober.Allowlist
}

// resolveRuntimeConfig runs the startup validation every entry point needs.
func resolveRuntimeConfig() (resolvedConfig, error) {
	var rc resolvedConfig
	sf, err := config.CheckStartupFlags()
	if err != nil {
		return resolvedConfig{}, err
	}
	rc.Startup = sf
	rc.Mode = *config.Default.Mode
	if rc.Mode != "server" || config.ProbeEndpointEnabled() {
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

// installServiceArgs validates the configuration -svc=install will persist and
// returns the SCM command line. Installing a config Run() would refuse means an
// SCM restart loop every 5s with no log, so the checks are Run()'s own.
func installServiceArgs() ([]string, error) {
	rc, err := resolveRuntimeConfig()
	if err != nil {
		return nil, err
	}
	// Malformed bind addresses are the same crash loop; resolution only.
	if _, err := net.ResolveTCPAddr("tcp", *config.Default.Metrics); err != nil {
		return nil, fmt.Errorf("invalid -metrics address: %w", err)
	}
	if rc.Mode == "server" || rc.Mode == "both" {
		if _, err := net.ResolveUDPAddr("udp", *config.Default.Listen); err != nil {
			return nil, fmt.Errorf("invalid -listen address: %w", err)
		}
	}
	if *config.Default.Targets != "" && *config.Default.TargetsReload == 0 {
		// No SIGHUP under the SCM and the reload interval is the only other trigger.
		fmt.Println("WARNING: -targets is set but -targets-reload-interval is 0; a Windows service has no SIGHUP, so the targets file is read once at start and never re-read for the life of the process. Pass -targets-reload-interval (e.g. 1m) to pick up changes.")
	}
	// Exclude -svc and the credential flags: credentials come from env, never
	// persisted.
	var args []string
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "svc", "version", "check-config", "metrics-user", "metrics-pass", "echo-secret", "echo-secret-old":
			return
		}
		v := absolutizeFlagValue(f.Name, f.Value.String())
		args = append(args, fmt.Sprintf("-%s=%s", f.Name, v))
	})
	args = append(args, "-svc=run")
	return args, nil
}

// CheckConfig validates the full runtime configuration and writes a resolved
// summary to w without binding any ports. Secret values are never printed.
func CheckConfig(w io.Writer, version string) error {
	rc, err := resolveRuntimeConfig()
	if err != nil {
		return err
	}
	if _, err := net.ResolveTCPAddr("tcp", *config.Default.Metrics); err != nil {
		return fmt.Errorf("invalid -metrics address: %w", err)
	}
	if rc.Mode == "server" || rc.Mode == "both" {
		if _, err := net.ResolveUDPAddr("udp", *config.Default.Listen); err != nil {
			return fmt.Errorf("invalid -listen address: %w", err)
		}
	}
	udpCount, icmpCount := 0, 0
	for _, t := range rc.Prober.Targets {
		if t.EffectiveProtocol() == prober.ProtocolICMP {
			icmpCount++
		} else {
			udpCount++
		}
	}
	fmt.Fprintf(w, "Configuration OK (link_ping_prometheus %s)\n", version)
	fmt.Fprintf(w, "  mode:     %s\n", rc.Mode)
	fmt.Fprintf(w, "  source:   %s\n", rc.Source)
	fmt.Fprintf(w, "  metrics:  %s (tls=%t, auth=%t, probe=%t)\n",
		*config.Default.Metrics, rc.Startup.MetricsCert != "", rc.Startup.MetricsUser != "", config.ProbeEndpointEnabled())
	if rc.Mode == "server" || rc.Mode == "both" {
		hmacState := "disabled"
		if rc.Startup.EchoSecret != "" {
			hmacState = "enabled"
		}
		fmt.Fprintf(w, "  server:   %s (allowlist=%d entries, hmac=%s)\n",
			*config.Default.Listen, rc.Allow.Len(), hmacState)
	}
	if rc.Mode == "client" || rc.Mode == "both" {
		fmt.Fprintf(w, "  targets:  %d (%d udp, %d icmp)\n", len(rc.Prober.Targets), udpCount, icmpCount)
	}
	if config.ProbeEndpointEnabled() {
		allowDesc := "any (loopback only)"
		if rc.Startup.ProbeAllow != nil {
			allowDesc = fmt.Sprintf("%d entries", rc.Startup.ProbeAllow.Len())
		}
		fmt.Fprintf(w, "  probe:    idle_ttl=%s max_targets=%d allowlist=%s\n",
			*config.Default.ProbeIdleTTL, *config.Default.ProbeMaxTargets, allowDesc)
	}
	return nil
}

// runServiceInstall hands the validated argument array to install, so the array
// validated and the array installed cannot diverge.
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

// installServiceHook is the platform install seam, stubbed in tests.
var installServiceHook = platformInstallService

// Handle manages the service lifecycle: install/uninstall are Windows-only,
// start/stop wrap native control, run is the SCM or foreground.
func Handle(action, version string, logSink *logging.CountedWriter) {
	if !svcActionSupported(action) {
		slog.Error("unsupported -svc action on this OS: install/uninstall are Windows-only (Linux deploys use the systemd unit in installer/linux)", "action", action, "os", runtime.GOOS)
		os.Exit(1)
	}

	prg := NewProgram(version, logSink)

	switch action {
	case "install":
		// Validate first: nothing reaches the SCM for a config Run() would refuse.
		if err := runServiceInstall(installServiceHook); err != nil {
			slog.Error("Service install failed", "err", err)
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		// Credentials arrive through the SCM's per-service environment, never the
		// command line. One table, so no flag ships without its warning.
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
			// stdout is discarded under the service: without -log-file a crash is
			// invisible.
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
		// A run error must exit non-zero so the SCM restart ladder fires.
		if err := platformRunService(prg); err != nil {
			slog.Error("Service run error", "err", err)
			os.Exit(1)
		}
	default:
		// A typo like -svc=instal must not exit 0 and read as success.
		slog.Error("Unknown action", "action", action)
		os.Exit(1)
	}
}

// runServiceAction runs one service-control action: failure exits non-zero.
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
	// svc is the lifecycle-event logger (nil in foreground); log-sink failures go
	// there even when the log file is dead.
	svc logging.EventlogSink
	// logSink wraps the -log-file writer so write failures become visible.
	logSink *logging.CountedWriter
	// testServeMetrics (tests only) replaces httpserver.Start so a test can kill
	// the listener mid-run; nil selects the real binder.
	testServeMetrics func() (*http.Server, <-chan struct{}, error)
}

// NewProgram constructs a Program for the build version and optional log sink.
func NewProgram(version string, logSink *logging.CountedWriter) *Program {
	return &Program{
		version: version,
		logSink: logSink,
	}
}

// RunForeground drives the signal-handling foreground run.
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

	// Fail fast on a bad mode or flags before binding anything; this is the same
	// resolution -svc=install validates.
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

	startHeapScavenger(ctx, *config.Default.MemScavenge, minScavengeUnreleased, slog.Default())

	// Log durability: sink write failures, and a periodic DACL re-apply (a fresh
	// live file can inherit a wide directory DACL).
	logging.WatchSink(ctx, p.svc, p.logSink, logging.SinkCheckInterval)
	logging.StartDACLRecheck(ctx, *config.Default.LogFile)

	// Live per-target state for /status; always registered.
	statusReg := prober.NewStatusRegistry()
	statusReg.SetVersion(p.version)
	cfg.Status = statusReg
	// SIGHUP hot-reload (services poll instead); server mode loads no targets.
	if mode != "server" && *config.Default.Targets != "" {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGHUP)
		defer signal.Stop(sigCh)
		cfg.ReloadSignal = sigCh
	}

	// Bind the metrics listener before probing starts, so a bind failure aborts
	// startup instead of leaving an agent with no /metrics endpoint.
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	var probeMgr *prober.ProbeManager
	if config.ProbeEndpointEnabled() {
		probeMgr = prober.NewProbeManager(runCtx, prober.ProbeManagerConfig{
			BaseConfig: cfg,
			IdleTTL:    *config.Default.ProbeIdleTTL,
			MaxTargets: *config.Default.ProbeMaxTargets,
			Warmup:     *config.Default.ProbeWarmup,
			Allow:      rc.Startup.ProbeAllow,
		})
	}
	startMetrics := p.testServeMetrics
	if startMetrics == nil {
		var probeHandler http.Handler
		if probeMgr != nil {
			probeHandler = probeMgr.Handler(*config.Default.MetricsGzip)
		}
		startMetrics = func() (*http.Server, <-chan struct{}, error) {
			return httpserver.Start(httpserver.Config{
				Addr:         *config.Default.Metrics,
				User:         user,
				Pass:         pass,
				Cert:         cert,
				Key:          key,
				Status:       statusReg,
				Gzip:         *config.Default.MetricsGzip,
				Mode:         mode,
				ProbeHandler: probeHandler,
			})
		}
	}
	metricsSrv, metricsDone, err := startMetrics()
	if err != nil {
		if probeMgr != nil {
			probeMgr.Close()
		}
		return err
	}

	// A mid-run metrics-serve failure cancels the mode loops: a monitor without
	// /metrics looks healthy and nothing restarts it.
	modeDone := make(chan error, 1)
	go func() { modeDone <- runModes(runCtx, mode, cfg, rc.Source, rc.Allow, echoSecret, echoSecretOld) }()
	var modeErr error
	select {
	case modeErr = <-modeDone:
	case <-metricsDone:
		// Serve returned before Shutdown: fail the run so recovery fires.
		runCancel()
		<-modeDone
		modeErr = errors.New("metrics server terminated unexpectedly; monitor cannot serve metrics, status, or health endpoints")
	}
	// Drain the metrics server so an in-flight scrape finishes.
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = metricsSrv.Shutdown(shutCtx)
	// Bounded join: a scrape mid-write holds Serve up to 30s, past the Stop
	// deadline. The drain is best-effort.
	select {
	case <-metricsDone:
	case <-time.After(httpserver.ShutdownJoinGrace):
		slog.Warn("metrics server drain grace exceeded; continuing exit", "grace", httpserver.ShutdownJoinGrace)
	}
	if probeMgr != nil {
		probeMgr.Close()
	}
	return modeErr
}

// runModes executes the selected mode until ctx is cancelled.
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
	case "probe":
		<-ctx.Done()
		return nil
	case "both":
		// Local WaitGroup: Add precedes the goroutine and Wait runs here, so no race.
		modeCtx, modeCancel := context.WithCancel(ctx)
		var wg sync.WaitGroup
		var serverErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := prober.RunServer(modeCtx, *config.Default.Listen, sourceForServer, allow, echoSecret, echoSecretOld); err != nil {
				// A server that fails to start is fatal in both mode: fail fast
				// rather than probe without an echo responder.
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

// Start begins execution; the WaitGroup Add precedes the goroutine so Stop cannot
// race it.
func (p *Program) Start(sysLog logging.EventlogSink) error {
	p.svc = sysLog
	// Lifecycle events go to the system logger (the event log under the SCM).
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
			// Die UNCLEANLY: a non-zero exit fires the SCM OnFailure restart; s.Stop()
			// would report a clean stop.
			os.Exit(1)
		}
	}()
	return nil
}

// svcStopDeadline bounds Program.Stop's drain wait; a var so tests can shorten it.
var svcStopDeadline = 20 * time.Second

// serviceName is the service identity across platforms (SCM name, event-log
// source, unit label).
const serviceName = "link_ping_prometheus"

// svcActionSupported reports whether the -svc action works on this OS.
// install/uninstall are Windows-only: Linux deploys use the static systemd unit.
func svcActionSupported(action string) bool {
	switch action {
	case "install", "uninstall":
		return runtime.GOOS == "windows"
	default:
		return true
	}
}

// Stop cancels the context and waits, returning nil past the deadline so an
// operator stop stays clean.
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
		// An error would make the SCM fire OnFailure mid-maintenance.
		slog.Error("Service stop deadline exceeded")
		return nil
	}
}
