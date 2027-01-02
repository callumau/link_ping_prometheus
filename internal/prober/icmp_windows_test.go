//go:build windows

package prober

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func newTestWindowsICMPConn(t *testing.T, host string) *windowsICMPConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := platformDialICMP(ctx, host)
	if err != nil {
		t.Fatalf("platformDialICMP(%s): %v", host, err)
	}
	c, ok := conn.(*windowsICMPConn)
	if !ok {
		_ = conn.Close()
		t.Fatalf("platformDialICMP returned %T, want *windowsICMPConn", conn)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestICMPWindowsReadDeadlineClear(t *testing.T) {
	c := newTestWindowsICMPConn(t, "127.0.0.1")

	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if c.readDeadline.Load() == nil {
		t.Fatal("non-zero read deadline was not stored")
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("SetReadDeadline(zero): %v", err)
	}
	if got := c.readDeadline.Load(); got != nil {
		t.Fatalf("SetReadDeadline(zero) left readDeadline=%v, want nil", got)
	}

	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("SetDeadline(zero): %v", err)
	}
	if c.readDeadline.Load() != nil || c.writeDeadline.Load() != nil {
		t.Fatalf("SetDeadline(zero) left deadlines read=%v write=%v, want nil/nil", c.readDeadline.Load(), c.writeDeadline.Load())
	}
}

func TestICMPWindowsWriteTimeoutMs(t *testing.T) {
	var c windowsICMPConn
	if got := c.writeTimeoutMs(); got != 1000 {
		t.Fatalf("unset deadline timeout = %dms, want 1000ms", got)
	}

	c.writeDeadline.Store(deadlinePtr(time.Now().Add(-time.Second)))
	if got := c.writeTimeoutMs(); got != 100 {
		t.Fatalf("past deadline timeout = %dms, want 100ms floor", got)
	}

	c.writeDeadline.Store(deadlinePtr(time.Now().Add(5 * time.Minute)))
	got := c.writeTimeoutMs()
	if got <= 60000 {
		t.Fatalf("5m deadline timeout = %dms, want > 60000ms (must not clamp to 60s)", got)
	}
	if got < 299000 || got > 300000 {
		t.Fatalf("5m deadline timeout = %dms, want ~300000ms", got)
	}
}

func TestICMPWindowsReadDeadlineWakeup(t *testing.T) {
	c := newTestWindowsICMPConn(t, "127.0.0.1")
	if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, err := c.Read(buf)
		readErr <- err
	}()

	// Give Read time to park on the far-future deadline.
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if err := c.SetReadDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline past: %v", err)
	}
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Read succeeded unexpectedly")
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read err = %v, want os.ErrDeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Read woke %v after deadline update, want immediate", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked Read did not wake on concurrent SetReadDeadline")
	}
}

func TestICMPWindowsConcurrentInFlight(t *testing.T) {
	c := newTestWindowsICMPConn(t, "127.0.0.1")
	if err := c.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}

	const probes = 24 // > the old 8-slot cap
	var wg sync.WaitGroup
	errs := make(chan error, probes)
	for i := 0; i < probes; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			payload := []byte(fmt.Sprintf("probe-%02d", i))
			n, err := c.Write(payload)
			if err != nil {
				errs <- fmt.Errorf("Write %d: %w", i, err)
				return
			}
			if n != len(payload) {
				errs <- fmt.Errorf("Write %d returned %d, want %d", i, n, len(payload))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestICMPWindowsCloseCancellation(t *testing.T) {
	// TEST-NET-1: no echo reply expected, so an async send stays pending until
	// the write deadline unless Close cancels the handle.
	c := newTestWindowsICMPConn(t, "192.0.2.1")
	if err := c.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if n, err := c.Write([]byte("cancel-me")); err != nil || n != len("cancel-me") {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len("cancel-me"))
	}
	time.Sleep(20 * time.Millisecond)

	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Close blocked %v with a pending 10s probe", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not cancel the pending ICMP call")
	}

	if _, err := c.Write([]byte("after-close")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close error = %v, want net.ErrClosed", err)
	}
}
