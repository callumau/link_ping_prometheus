package prober

import "testing"

func TestStatusSlot_UnpublishedStragglerAndRemoveTombstone(t *testing.T) {
	reg := NewStatusRegistry()

	// 1. MarkStraggler before first publish must stick on the subsequent Update.
	sl := reg.Slot("pre")
	reg.MarkStraggler("pre", true)
	sl.Update(TargetStatus{Name: "pre", SocketAgeSeconds: 5})
	if reg.AnyReady() {
		t.Fatal("unpublished straggler became ready after Update")
	}
	snap := reg.Snapshot()
	if len(snap) != 1 || !snap[0].Straggler {
		t.Fatalf("expected straggler=true in snapshot, got %+v", snap)
	}

	// 2. Remove tombstones the old slot so a late Update cannot resurrect it
	// or corrupt readyCount, and a re-added target gets an independent slot.
	reg.Remove("pre")
	sl.Update(TargetStatus{Name: "pre", SocketAgeSeconds: 10})
	if reg.AnyReady() {
		t.Fatal("tombstoned slot incremented readyCount")
	}
	if got := reg.Snapshot(); len(got) != 0 {
		t.Fatalf("tombstoned slot resurrected snapshot: %+v", got)
	}

	fresh := reg.Slot("pre")
	fresh.Update(TargetStatus{Name: "pre", SocketAgeSeconds: 2})
	if !reg.AnyReady() {
		t.Fatal("re-added target must be ready")
	}
	// Late write on the tombstoned slot must not touch the fresh slot.
	sl.Update(TargetStatus{Name: "pre", SocketAgeSeconds: 0})
	if !reg.AnyReady() {
		t.Fatal("tombstoned slot cleared fresh target readiness")
	}

	// 3. Marking a ready slot as straggler drops readiness; removing keeps count exact.
	reg.MarkStraggler("pre", true)
	if reg.AnyReady() {
		t.Fatal("ready slot marked straggler must not report AnyReady")
	}
	reg.Remove("pre")
	if got := reg.readyCount.Load(); got != 0 {
		t.Fatalf("readyCount after removing straggler = %d, want 0", got)
	}
}
