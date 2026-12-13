//go:build !windows

package logging

import (
	"context"
	"os"
)

// restrictLogDACL is the Windows-only part of OpenFile; on unix the POSIX perm
// bits OpenFile repairs are the enforcement. Defined here so logging compiles
// everywhere.
func restrictLogDACL(_ *os.File) (changed bool, err error) {
	return false, nil
}

// StartDACLRecheck is the Windows-only periodic DACL re-apply; a no-op on unix.
func StartDACLRecheck(_ context.Context, _ string) {}
