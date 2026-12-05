//go:build !windows

package logging

import (
	"os"
	"syscall"
)

// openLogFileForRepair opens without following a symlink or blocking on a FIFO.
func openLogFileForRepair(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
}

// createLogFile creates exclusive-or-fails, so a raced-in symlink/FIFO is never
// adopted.
func createLogFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
}
