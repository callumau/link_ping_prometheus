//go:build !windows

package httpserver

import (
	"os"
	"syscall"
)

// fileIdentity returns the filesystem device and inode numbers so a replaced
// file is distinguishable even when its mtime and size are unchanged.
func fileIdentity(fi os.FileInfo) (dev, ino uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}
