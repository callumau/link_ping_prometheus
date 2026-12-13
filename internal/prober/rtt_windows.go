//go:build windows

package prober

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// rttClock provides the high-resolution RTT source on Windows: time.Now() there
// derives from interrupt time, so two calls in one scheduler tick are identical
// and a sub-quantum RTT measures as exactly 0. QueryPerformanceCounter has ~100ns
// granularity and is bound lazily here because x/sys/windows omits these calls.
type rttClock struct {
	once sync.Once
	freq float64
}

var (
	modqpc                        = windows.NewLazySystemDLL("kernel32.dll")
	procQueryPerformanceCounter   = modqpc.NewProc("QueryPerformanceCounter")
	procQueryPerformanceFrequency = modqpc.NewProc("QueryPerformanceFrequency")
)

var qpc rttClock

// qpcNow returns (counter, true) when available; callers fall back to the wall
// clock.
func qpcNow() (uint64, bool) {
	qpc.once.Do(func() {
		var f int64
		r1, _, _ := procQueryPerformanceFrequency.Call(uintptr(unsafe.Pointer(&f)))
		if r1 == 0 || f <= 0 {
			return
		}
		qpc.freq = float64(f)
	})
	if qpc.freq == 0 {
		return 0, false
	}
	var v int64
	r1, _, _ := procQueryPerformanceCounter.Call(uintptr(unsafe.Pointer(&v)))
	if r1 == 0 {
		return 0, false
	}
	return uint64(v), true
}

// qpcSeconds converts a counter delta to seconds; freq is cached by qpcNow.
func qpcSeconds(delta uint64) float64 {
	return float64(delta) / qpc.freq
}
