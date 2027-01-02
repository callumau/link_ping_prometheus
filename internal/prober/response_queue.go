package prober

import "sync"

// responseQueue is a bounded, dynamically growing FIFO between the reader
// goroutine and the probe loop. Because drain always empties the whole queue,
// a linear slice avoids dead wrap-around bookkeeping while keeping an idle
// target at a 16-element pointer-free buffer (shrinking back after bursts).
const (
	responseQueueInitCap         = 16
	responseQueueShrinkThreshold = 128
)

type responseQueue struct {
	mu     sync.Mutex
	buf    []response
	maxCap int
	// waitCh is lazily created when a producer blocks at maxCap and closed on
	// drain (broadcast wake-up, avoiding both steady-state channel allocation
	// and lost wake-ups if multiple producers ever block).
	waitCh chan struct{}
}

func newResponseQueue(maxCap int) *responseQueue {
	if maxCap < 1 {
		maxCap = 1
	}
	initCap := min(responseQueueInitCap, maxCap)
	return &responseQueue{
		buf:    make([]response, 0, initCap),
		maxCap: maxCap,
	}
}

// push appends r, blocking while the queue is at maxCap until a drain frees
// space or one of the done channels closes. Reports false when cancelled.
func (q *responseQueue) push(r response, ctxDone, loopDone <-chan struct{}) bool {
	for {
		q.mu.Lock()
		if len(q.buf) < q.maxCap {
			if len(q.buf) == cap(q.buf) {
				newCap := min(max(cap(q.buf)*2, 1), q.maxCap)
				grown := make([]response, len(q.buf), newCap)
				copy(grown, q.buf)
				q.buf = grown
			}
			q.buf = append(q.buf, r)
			q.mu.Unlock()
			return true
		}
		if q.waitCh == nil {
			q.waitCh = make(chan struct{})
		}
		waitCh := q.waitCh
		q.mu.Unlock()

		select {
		case <-waitCh:
		case <-ctxDone:
			return false
		case <-loopDone:
			return false
		}
	}
}

// drain removes every queued response in FIFO order into dst (reusing its
// backing array) and returns it. A burst-sized buffer shrinks back to the
// initial capacity.
func (q *responseQueue) drain(dst []response) []response {
	q.mu.Lock()
	defer q.mu.Unlock()
	dst = dst[:0]
	if len(q.buf) == 0 {
		return dst
	}
	dst = append(dst, q.buf...)
	if cap(q.buf) > responseQueueShrinkThreshold {
		q.buf = make([]response, 0, min(responseQueueInitCap, q.maxCap))
	} else {
		q.buf = q.buf[:0]
	}
	if q.waitCh != nil {
		close(q.waitCh)
		q.waitCh = nil
	}
	return dst
}
