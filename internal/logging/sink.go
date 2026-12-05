package logging

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// EventlogSink is the OS lifecycle-event logger: the Windows event log under the
// service, nil elsewhere (stderr is the fallthrough).
type EventlogSink interface {
	Info(msg string)
	Error(msg string)
}

// CountedWriter wraps the log sink and records write failures since the last
// check: slog discards write errors, so a dead sink is otherwise invisible.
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

// SinkCheckInterval is how often the sink watcher checks for write failures.
const SinkCheckInterval = 30 * time.Second

// WatchSink reports accumulated sink write failures every tick: to the event log
// when available (the only channel that survives a dead log file), else stderr.
// slog cannot report it — it writes to the failed sink.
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

// OpenSink opens the log file with the verified provenance chain, rotating past
// maxMB (0 disables). repaired reports tightened permissions.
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
