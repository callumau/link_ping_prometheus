package prober

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"
)

type filterTestConn struct {
	ch        chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newFilterTestConn() *filterTestConn {
	return &filterTestConn{ch: make(chan []byte, 256), closed: make(chan struct{})}
}

func (c *filterTestConn) Read(b []byte) (int, error) {
	select {
	case p := <-c.ch:
		return copy(b, p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *filterTestConn) Write(b []byte) (int, error) { return len(b), nil }
func (c *filterTestConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *filterTestConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *filterTestConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *filterTestConn) SetDeadline(time.Time) error      { return nil }
func (c *filterTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *filterTestConn) SetWriteDeadline(time.Time) error { return nil }

func filterTestFrame(seq, ts uint64) []byte {
	b := make([]byte, probeHeaderSize(""))
	copy(b[0:8], MagicBytes)
	binary.LittleEndian.PutUint64(b[8:16], seq)
	binary.LittleEndian.PutUint64(b[16:24], ts)
	return b
}

func TestReaderDiscardsOutOfWindowSequences(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	conn := newFilterTestConn()
	l := &echoLoop{
		ctx:          ctx,
		conn:         conn,
		cfg:          Config{},
		respQ:        newResponseQueue(4),
		done:         make(chan struct{}),
		readerDone:   make(chan struct{}),
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		epoch:        time.Now(),
		expectedSize: probeHeaderSize(""),
	}
	l.maxSentSeq.Store(5)
	l.minPendingSeq.Store(3)

	go l.runReader()
	defer func() {
		_ = conn.Close()
		<-l.readerDone
	}()

	// Flood bogus out-of-window frames: zero seq, future seq, stale seq.
	for i := 0; i < 100; i++ {
		conn.ch <- filterTestFrame(0, uint64(i+1))
		conn.ch <- filterTestFrame(6+uint64(i), uint64(i+1))
		conn.ch <- filterTestFrame(2, uint64(i+1))
	}
	time.Sleep(100 * time.Millisecond)
	if got := l.respQ.drain(nil); len(got) != 0 {
		t.Fatalf("out-of-window frame reached respQ: %+v", got)
	}

	// A legitimate in-window echo must still arrive cleanly.
	conn.ch <- filterTestFrame(4, 12345)
	deadline := time.Now().Add(2 * time.Second)
	var got []response
	for time.Now().Before(deadline) {
		got = l.respQ.drain(got)
		if len(got) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(got) != 1 {
		t.Fatalf("legitimate in-window echo produced %d responses, want 1", len(got))
	}
	resp := got[0]
	if resp.seq != 4 || resp.ts != 12345 {
		t.Fatalf("legitimate echo = seq %d ts %d, want seq 4 ts 12345", resp.seq, resp.ts)
	}
	if resp.corrupted {
		t.Fatal("legitimate echo marked corrupted")
	}
	if extra := l.respQ.drain(nil); len(extra) != 0 {
		t.Fatalf("unexpected extra responses: %+v", extra)
	}
}
