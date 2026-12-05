//go:build !windows

package filetrust

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func testFIFO(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
}

func TestReadFileWithRefusesFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.json")
	testFIFO(t, path)

	done := make(chan error, 1)
	go func() {
		_, _, err := ReadFileWith(path, 1<<20, TrustOptions{})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ReadFileWith adopted a FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFileWith blocked on a reader-less FIFO instead of refusing it")
	}
}

func TestReadFileWithRefusesSymlinkAndDirectory(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.json")
	if err := os.WriteFile(real, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	if _, _, err := ReadFileWith(link, 1<<20, TrustOptions{}); err == nil {
		t.Fatal("ReadFileWith followed a symlink")
	}
	if _, _, err := ReadFileWith(dir, 1<<20, TrustOptions{}); err == nil {
		t.Fatal("ReadFileWith accepted a directory")
	}
}

// TestReadFileWithUnboundedLimitReadsWholeFile pins the maxBytes <= 0 contract
// that VerifyExistingRegular documents ("If maxBytes > 0, files larger than
// maxBytes are refused"). ReadFileWith applied the limit unconditionally, and
// io.LimitReader with n = 0+1 caps the read at ONE byte, so an unbounded caller
// got a single byte back and then tripped the grown-past-its-limit check —
// every such read failed.
func TestReadFileWithUnboundedLimitReadsWholeFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.json")
	content := []byte(`[{"name":"edge","address":"10.0.0.1:9999"}]`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	data, _, err := ReadFileWith(path, 0, TrustOptions{})
	if err != nil {
		t.Fatalf("ReadFileWith(path, 0, ...) must read the whole file, got %v", err)
	}
	if string(data) != string(content) {
		t.Fatalf("ReadFileWith(path, 0, ...) returned %d of %d bytes: %q", len(data), len(content), data)
	}
}

func TestReadFileWithBoundsSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.json")
	if err := os.WriteFile(path, make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFileWith(path, 16, TrustOptions{}); err == nil {
		t.Fatal("ReadFileWith accepted a file above its byte limit")
	}
}
