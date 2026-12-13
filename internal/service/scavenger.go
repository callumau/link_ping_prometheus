package service

import (
	"context"
	"log/slog"
	"runtime"
	"runtime/debug"
	"time"
)

// minScavengeUnreleased is the idle heap still held beyond what was already
// returned to the OS before a scavenge is worth its cost.
const minScavengeUnreleased = 4 << 20

// releasableHeap returns HeapIdle minus what was already released, clamped at 0
// (HeapReleased can transiently exceed HeapIdle and would wrap unsigned).
// Deliberately not Sys-HeapReleased, which stays high for any live process.
func releasableHeap(m runtime.MemStats) uint64 {
	if m.HeapIdle <= m.HeapReleased {
		return 0
	}
	return m.HeapIdle - m.HeapReleased
}

func shouldScavenge(m runtime.MemStats, minUnreleased uint64) bool {
	return releasableHeap(m) >= minUnreleased
}

// startHeapScavenger returns the unused heap high-water mark to the OS on a fixed
// interval: the runtime scavenges in proportion to allocation rate, so it
// survives indefinitely while the agent is idle. every <= 0 disables it.
func startHeapScavenger(ctx context.Context, every time.Duration, minUnreleased uint64, logger *slog.Logger) {
	if every <= 0 {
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
			var before runtime.MemStats
			runtime.ReadMemStats(&before)
			if !shouldScavenge(before, minUnreleased) {
				continue
			}
			debug.FreeOSMemory()
			if logger.Enabled(ctx, slog.LevelDebug) {
				var after runtime.MemStats
				runtime.ReadMemStats(&after)
				logger.Debug("heap scavenge",
					"releasable_before_mb", releasableHeap(before)>>20,
					"idle_before_mb", before.HeapIdle>>20, "released_before_mb", before.HeapReleased>>20,
					"idle_after_mb", after.HeapIdle>>20, "released_after_mb", after.HeapReleased>>20)
			}
		}
	}()
}
