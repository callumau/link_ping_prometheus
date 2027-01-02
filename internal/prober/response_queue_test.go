package prober

import (
	"testing"
	"time"
)

// TestResponseQueue_FIFOAndGrowth pins in-order delivery and dynamic growth up
// to maxCap.
func TestResponseQueue_FIFOAndGrowth(t *testing.T) {
	q := newResponseQueue(64)
	if cap(q.buf) != responseQueueInitCap {
		t.Fatalf("initial buf cap = %d, want %d", cap(q.buf), responseQueueInitCap)
	}
	if q.waitCh != nil {
		t.Fatal("waitCh should be nil until back-pressure occurs")
	}
	never := make(chan struct{})

	// Small batch fits inside the initial capacity without growing.
	for i := range 10 {
		if !q.push(response{seq: uint64(i)}, never, never) {
			t.Fatalf("push %d rejected on a non-full queue", i)
		}
	}
	if cap(q.buf) != responseQueueInitCap {
		t.Fatalf("buf grew unnecessarily: cap=%d", cap(q.buf))
	}
	got := q.drain(nil)
	if len(got) != 10 {
		t.Fatalf("drained %d, want 10", len(got))
	}
	for i, r := range got {
		if r.seq != uint64(i) {
			t.Fatalf("item %d = seq %d, want %d", i, r.seq, i)
		}
	}

	// Burst larger than the initial capacity: grows while keeping FIFO order.
	for i := range 40 {
		if !q.push(response{seq: uint64(100 + i)}, never, never) {
			t.Fatalf("push %d rejected below maxCap", i)
		}
	}
	if cap(q.buf) <= responseQueueInitCap {
		t.Fatalf("buf did not grow on burst: cap=%d", cap(q.buf))
	}
	got = q.drain(got)
	if len(got) != 40 {
		t.Fatalf("drained %d, want 40", len(got))
	}
	for i, r := range got {
		if r.seq != uint64(100+i) {
			t.Fatalf("item %d = seq %d, want %d", i, r.seq, 100+i)
		}
	}

	// Fill right up to maxCap and verify FIFO order.
	for i := range 64 {
		if !q.push(response{seq: uint64(1000 + i)}, never, never) {
			t.Fatalf("push %d rejected below maxCap", i)
		}
	}
	if cap(q.buf) != 64 {
		t.Fatalf("buf cap at maxCap = %d, want 64", cap(q.buf))
	}
	got = q.drain(nil)
	if len(got) != 64 {
		t.Fatalf("drained %d, want 64", len(got))
	}
	for i, r := range got {
		if r.seq != uint64(1000+i) {
			t.Fatalf("item %d = seq %d, want %d", i, r.seq, 1000+i)
		}
	}
}

// TestResponseQueue_ShrinksAfterBurst pins that a drained burst-sized buffer
// returns to the initial capacity.
func TestResponseQueue_ShrinksAfterBurst(t *testing.T) {
	q := newResponseQueue(200)
	never := make(chan struct{})
	const burst = 150
	for i := range burst {
		if !q.push(response{seq: uint64(i)}, never, never) {
			t.Fatalf("push %d rejected", i)
		}
	}
	if cap(q.buf) <= responseQueueShrinkThreshold {
		t.Fatalf("expected burst to grow buf past %d, cap=%d", responseQueueShrinkThreshold, cap(q.buf))
	}
	got := q.drain(nil)
	if len(got) != burst {
		t.Fatalf("drained %d, want %d", len(got), burst)
	}
	if cap(q.buf) != responseQueueInitCap || len(q.buf) != 0 {
		t.Fatalf("buf did not shrink after burst: len=%d cap=%d, want 0/%d", len(q.buf), cap(q.buf), responseQueueInitCap)
	}
}

// TestResponseQueue_BackpressureUnblocksAllProducers pins blocking at maxCap
// and broadcast resumption when drain frees space (zero lost wake-ups even
// with multiple concurrent producers).
func TestResponseQueue_BackpressureUnblocksAllProducers(t *testing.T) {
	q := newResponseQueue(4)
	never := make(chan struct{})
	for i := range 4 {
		if !q.push(response{seq: uint64(i)}, never, never) {
			t.Fatalf("push %d rejected below maxCap", i)
		}
	}
	done := make(chan uint64, 2)
	for _, seq := range []uint64{4, 5} {
		go func(s uint64) {
			if q.push(response{seq: s}, never, never) {
				done <- s
			}
		}(seq)
	}
	select {
	case seq := <-done:
		t.Fatalf("push %d returned while queue was full, want blocked", seq)
	case <-time.After(50 * time.Millisecond):
	}

	got := q.drain(nil)
	if len(got) != 4 {
		t.Fatalf("drained %d, want 4", len(got))
	}
	for range 2 {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("blocked producer did not unblock after drain")
		}
	}
	got = q.drain(nil)
	if len(got) != 2 {
		t.Fatalf("after unblock drained %d items, want 2", len(got))
	}
}

// TestResponseQueue_CancelUnblocksPush pins ctxDone/loopDone cancellation when
// the queue is full.
func TestResponseQueue_CancelUnblocksPush(t *testing.T) {
	for _, tc := range []struct {
		name string
		pick func(ctxDone, loopDone chan struct{}) (chan struct{}, chan struct{})
	}{
		{"ctxDone", func(ctxDone, loopDone chan struct{}) (chan struct{}, chan struct{}) {
			close(ctxDone)
			return ctxDone, loopDone
		}},
		{"loopDone", func(ctxDone, loopDone chan struct{}) (chan struct{}, chan struct{}) {
			close(loopDone)
			return ctxDone, loopDone
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := newResponseQueue(2)
			never := make(chan struct{})
			if !q.push(response{seq: 1}, never, never) || !q.push(response{seq: 2}, never, never) {
				t.Fatal("prefill rejected below maxCap")
			}
			ctxDone, loopDone := make(chan struct{}), make(chan struct{})
			ctxDone, loopDone = tc.pick(ctxDone, loopDone)
			if q.push(response{seq: 3}, ctxDone, loopDone) {
				t.Fatal("full queue accepted push despite closed cancellation channel")
			}
		})
	}
}

// TestResponseQueue_MaxCapClamped pins the maxCap < 1 clamp.
func TestResponseQueue_MaxCapClamped(t *testing.T) {
	q := newResponseQueue(0)
	if q.maxCap != 1 || cap(q.buf) != 1 {
		t.Fatalf("newResponseQueue(0) = maxCap %d cap %d, want 1/1", q.maxCap, cap(q.buf))
	}
	never := make(chan struct{})
	if !q.push(response{seq: 7}, never, never) {
		t.Fatal("push rejected on a 1-slot queue")
	}
	if got := q.drain(nil); len(got) != 1 || got[0].seq != 7 {
		t.Fatalf("drained %+v, want seq 7", got)
	}
}
