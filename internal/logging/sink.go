package logging

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// EventlogSink is the OS lifecycle-event logger the program and the
// sink watcher write to: the Windows event log under the service
// (svc/eventlog), nil elsewhere, where the fallthrough is stderr.
type EventlogSink interface {
	Info(msg string)
	Error(msg string)
}

// CountedWriter wraps the log sink and records whether any write has
// failed since the last check. Runtime log-sink failures (disk full, log
// directory removed or ACL'd away) are otherwise completely invisible:
// slog's handler discards write errors, the file stops growing, and —
// under the service, where stdout is dead — nothing anywhere records why.
type CountedWriter struct {
	mu    sync.Mutex
	w     io.Writer
	fails int
}

// NewCountedWriter returns a CountedWriter wrapping w.
func NewCountedWriter(w io.Writer) *CountedWriter {
	return &CountedWriter{w: w}
}

// Write forwards p to the underlying writer and tracks consecutive write failures.
func (c *CountedWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.mu.Lock()
	if err != nil {
		c.fails++
	} else {
		c.fails = 0
	}
	c.mu.Unlock()
	return n, err
}

// DrainFailures returns the number of write failures since the previous
// call and clears the streak, so each alert covers exactly one window.
func (c *CountedWriter) DrainFailures() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.fails
	c.fails = 0
	return n
}

// SinkCheckInterval is how often the sink watcher looks for log write
// failures. Long enough to stay noise-free; short enough that a fleet
// operator loses at most this window of context when the sink dies.
const SinkCheckInterval = 30 * time.Second

// WatchSink reports accumulated sink write failures on every tick,
// best-effort: to the service event log when one is available (the only
// channel that survives a dead log file under the SCM), to stderr
// otherwise (live console). slog itself cannot be the channel — it writes
// to the very sink that just failed.
func WatchSink(ctx context.Context, sysLog EventlogSink, sink *CountedWriter, every time.Duration) {
	if sink == nil || every <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if n := sink.DrainFailures(); n > 0 {
				msg := fmt.Sprintf("log sink write failures: %d writes failed since the last check; the log file may be full, missing, or access-denied", n)
				if sysLog != nil {
					sysLog.Error(msg)
					continue
				}
				fmt.Fprintln(os.Stderr, msg)
			}
		}
	}()
}

// OpenSink opens the configured log file with the verified provenance chain,
// rotating it once it exceeds maxMB. With maxMB == 0 rotation is off and the
// file is opened plainly. The returned writer must be closed by the caller;
// repaired reports whether an existing file's permissions were tightened.
func OpenSink(path string, maxMB, maxBackups, maxAgeDays int) (io.WriteCloser, bool, error) {
	if maxMB > 0 {
		r, repaired, err := NewRotatorChecked(path, maxMB, maxBackups, maxAgeDays)
		if err != nil {
			return nil, repaired, err
		}
		return r, repaired, nil
	}
	f, _, repaired, err := OpenFile(path)
	if err != nil {
		return nil, repaired, err
	}
	return f, repaired, nil
}
