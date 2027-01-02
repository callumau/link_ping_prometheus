package logging

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// newTestRotator builds a rotator with a small size bound and a monotonic
// clock so rotations in the same millisecond still get distinct backup names.
func newTestRotator(t *testing.T, dir string, maxBytes int64, maxBackups int) (*Rotator, string) {
	t.Helper()
	path := filepath.Join(dir, "agent.log")
	r, _, err := NewRotatorChecked(path, 1, maxBackups, 0)
	if err != nil {
		t.Fatalf("NewRotatorChecked: %v", err)
	}
	r.maxBytes = maxBytes
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var n int
	r.now = func() time.Time {
		n++
		return base.Add(time.Duration(n) * time.Second)
	}
	t.Cleanup(func() { r.Close() })
	return r, path
}

func backupsFor(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(path) + "."
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), base) {
			out = append(out, e.Name())
		}
	}
	return out
}

// TestRotatorRotatesHardensAndPrunes pins the rotation contract:
// rotation must not become a by-name reopen, the fresh file must
// be 0600, and backups must respect maxBackups.
func TestRotatorRotatesHardensAndPrunes(t *testing.T) {
	dir := t.TempDir()
	r, path := newTestRotator(t, dir, 64, 2)

	for i := 0; i < 6; i++ {
		if _, err := r.Write([]byte(strings.Repeat("x", 40) + "\n")); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if got := backupsFor(t, path); len(got) > 2 {
		t.Fatalf("maxBackups=2 kept %d backups: %v", len(got), got)
	}
	if got := backupsFor(t, path); len(got) == 0 {
		t.Fatal("expected at least one rotated backup")
	}
	verifyLogFileHardened(t, path)
	for _, name := range backupsFor(t, path) {
		verifyLogFileHardened(t, filepath.Join(dir, name))
	}
}

// TestNewRotatorRepairsExistingMode keeps the startup invariant: an
// operator-placed 0644 log file is repaired before anything is written.
func TestNewRotatorRepairsExistingMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, _, err := NewRotatorChecked(path, 10, 5, 28)
	if err != nil {
		t.Fatalf("NewRotatorChecked: %v", err)
	}
	defer r.Close()
	verifyLogFileHardened(t, path)
}

// TestRotatorCloseIsIdempotent covers deferred Close after an
// explicit Close on a shutdown path.
func TestRotatorCloseIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	r, _ := newTestRotator(t, dir, 1<<20, 0)
	if err := r.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := r.Write([]byte("x")); err == nil {
		t.Fatal("write after close must fail")
	}
}

// TestRotatorRecoversAfterTransientRotationFailure pins that a transient
// rename failure (such as Windows ERROR_SHARING_VIOLATION from an AV scanner
// or log shipper) does not permanently close the log sink.
func TestRotatorRecoversAfterTransientRotationFailure(t *testing.T) {
	dir := t.TempDir()
	r, path := newTestRotator(t, dir, 16, 2)
	var failRename bool
	r.renameFn = func(oldpath, newpath string) error {
		if failRename {
			return errors.New("simulated sharing violation")
		}
		return os.Rename(oldpath, newpath)
	}

	if _, err := r.Write([]byte("0123456789abcdef\n")); err != nil {
		t.Fatalf("initial write: %v", err)
	}
	failRename = true
	if _, err := r.Write([]byte("trigger-fail\n")); err == nil {
		t.Fatal("expected rotation error when rename fails")
	}
	failRename = false
	if _, err := r.Write([]byte("recovered-line\n")); err != nil {
		t.Fatalf("write after transient rename failure failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read live log: %v", err)
	}
	if !strings.Contains(string(data), "recovered-line") {
		t.Fatalf("live log missing recovered line: %q", data)
	}
}

// TestRotatorSameMillisecondBackupsDoNotCollide pins that bursty rotations
// within the same millisecond get distinct backup names instead of overwriting.
func TestRotatorSameMillisecondBackupsDoNotCollide(t *testing.T) {
	dir := t.TempDir()
	r, path := newTestRotator(t, dir, 8, 10)
	fixed := time.Date(2026, 2, 3, 4, 5, 6, 789_000_000, time.UTC)
	r.now = func() time.Time { return fixed }

	for i := 0; i < 4; i++ {
		if _, err := r.Write([]byte("0123456789\n")); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if got := backupsFor(t, path); len(got) != 3 {
		t.Fatalf("expected 3 distinct same-millisecond backups, got %d (%v)", len(got), got)
	}
}

// TestRotatorPrunesByMaxAge pins age-based backup pruning (including
// same-millisecond deduplicated backups).
func TestRotatorPrunesByMaxAge(t *testing.T) {
	dir := t.TempDir()
	r, path := newTestRotator(t, dir, 8, 10)
	r.maxAge = 24 * time.Hour

	cur := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return cur }
	if _, err := r.Write([]byte("first-line\n")); err != nil {
		t.Fatal(err)
	}
	// Rotate at day 1 -> backup 1 (at cur=day 1).
	if _, err := r.Write([]byte("second-line\n")); err != nil {
		t.Fatal(err)
	}
	// Advance 3 days and rotate again -> backup 1 is now 3 days old (>24h) and must be pruned.
	cur = cur.Add(72 * time.Hour)
	if _, err := r.Write([]byte("third-line\n")); err != nil {
		t.Fatal(err)
	}
	got := backupsFor(t, path)
	if len(got) != 1 {
		t.Fatalf("expected 1 fresh backup after age prune, got %d (%v)", len(got), got)
	}
	if !strings.Contains(got[0], "2026-02-04") {
		t.Fatalf("wrong backup survived age prune: %v", got)
	}
}

// TestRotatorDoesNotClobberExistingBackupPath pins the atomic no-replace
// rotation: a file or symlink pre-planted at the exact timestamped backup path
// (where a root-owned service would otherwise overwrite it with os.Rename) must
// survive untouched; rotation falls through to the .1 suffix.
func TestRotatorDoesNotClobberExistingBackupPath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("renameat2 RENAME_NOREPLACE is Linux-only")
	}
	dir := t.TempDir()
	r, _ := newTestRotator(t, dir, 8, 10)
	fixed := time.Date(2026, 3, 4, 5, 6, 7, 890_000_000, time.UTC)
	r.now = func() time.Time { return fixed }

	base := r.backupPath(fixed)
	victimTarget := filepath.Join(dir, "victim-target")
	if err := os.WriteFile(victimTarget, []byte("keep-target"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimTarget, base); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Write([]byte("0123456789\n")); err != nil {
		t.Fatalf("initial write: %v", err)
	}
	if _, err := r.Write([]byte("trigger-rotate\n")); err != nil {
		t.Fatalf("rotating write: %v", err)
	}

	if fi, err := os.Lstat(base); err != nil {
		t.Fatalf("pre-created backup path disappeared: %v", err)
	} else if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("pre-created symlink at backup path was replaced by a regular file")
	}
	if data, err := os.ReadFile(victimTarget); err != nil || string(data) != "keep-target" {
		t.Fatalf("symlink target was modified: %q err=%v", data, err)
	}
	rotated := base + ".1"
	data, err := os.ReadFile(rotated)
	if err != nil {
		t.Fatalf("rotated backup missing at %s: %v", rotated, err)
	}
	if !strings.Contains(string(data), "0123456789") {
		t.Fatalf("rotated backup %s has unexpected content %q", rotated, data)
	}
}

// TestRenameNoReplaceRefusesExisting directly pins renameNoReplace's atomic
// no-replace contract: pre-existing regular files and symlinks at newpath must
// return os.ErrExist and leave both source and destination untouched.
func TestRenameNoReplaceRefusesExisting(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.log")
	dst := filepath.Join(dir, "dst.log")
	if err := os.WriteFile(src, []byte("new-log"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := renameNoReplace(src, dst)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("renameNoReplace onto existing file: err=%v, want os.ErrExist", err)
	}
	if data, err := os.ReadFile(src); err != nil || string(data) != "new-log" {
		t.Fatalf("source altered after refused rename: %q err=%v", data, err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "existing" {
		t.Fatalf("destination clobbered after refused rename: %q err=%v", data, err)
	}
	if runtime.GOOS != "windows" {
		linkDst := filepath.Join(dir, "link.log")
		if err := os.Symlink(dst, linkDst); err != nil {
			t.Fatal(err)
		}
		err = renameNoReplace(src, linkDst)
		if !errors.Is(err, os.ErrExist) {
			t.Fatalf("renameNoReplace onto existing symlink: err=%v, want os.ErrExist", err)
		}
		if fi, err := os.Lstat(linkDst); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink was clobbered: fi=%v err=%v", fi, err)
		}
	}
}
