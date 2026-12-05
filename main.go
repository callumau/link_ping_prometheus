// Command link_ping_prometheus is a UDP echo probing agent exposing Prometheus
// metrics for latency, packet loss and jitter: -mode=server runs the echo
// responder, -mode=client probes targets, -mode=both does both. UDP has no
// retransmission, so the loss ratio is true network loss.
package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime/debug"

	"link_ping_prometheus/internal/config"
	"link_ping_prometheus/internal/logging"
	"link_ping_prometheus/internal/service"
)

// version is injected at link time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	flag.Parse()
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(128 << 20)
	}
	f := config.Default
	if *f.LogMaxSize < 0 || *f.LogMaxBackups < 0 || *f.LogMaxAge < 0 {
		fmt.Fprintln(os.Stderr, "log rotation flags must be >= 0")
		os.Exit(1)
	}
	if err := config.ValidateScavengeInterval(*f.MemScavenge); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := config.ValidateLogRotationFlags(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	logW := io.Writer(os.Stdout)
	var logRepaired bool
	var logSink *logging.CountedWriter
	if *f.LogFile != "" && (*f.Svc == "" || *f.Svc == "run") {
		sink, repaired, err := logging.OpenSink(*f.LogFile, *f.LogMaxSize, *f.LogMaxBackups, *f.LogMaxAge)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open log file %q: %v\n", *f.LogFile, err)
			os.Exit(1)
		}
		defer sink.Close()
		logRepaired = repaired
		// Wrap only the file sink: stdout may be invalid under the SCM.
		logSink = logging.NewCountedWriter(sink)
		logW = io.MultiWriter(logSink, os.Stdout)
	}

	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if *f.JSONLogs {
		slog.SetDefault(slog.New(slog.NewJSONHandler(logW, opts)))
	} else {
		slog.SetDefault(slog.New(slog.NewTextHandler(logW, opts)))
	}
	if logRepaired {
		slog.Warn("Log file had wider permissions; permissions repaired", "path", *f.LogFile)
	}

	if *f.Svc != "" {
		service.Handle(*f.Svc, version, logSink)
		return
	}

	if err := service.NewProgram(version, logSink).RunForeground(); err != nil {
		slog.Error("Program exited with error", "err", err)
		os.Exit(1)
	}
}
