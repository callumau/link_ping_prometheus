//go:build windows

package logging

import (
	"context"
	"fmt"
	"link_ping_prometheus/internal/filetrust"
	"log/slog"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// logDACLRecheckInterval is how often the live log DACL is re-compared. A var so
// tests can shorten it.
var logDACLRecheckInterval = 5 * time.Minute

// logACE summarizes one allow ACE of the log DACL for comparison.
type logACE struct {
	// sid is the RAW SID string: the SDDL renderer name-resolves well-known
	// accounts (a RID-500 Administrator renders as "LA"), so its output is
	// environment-dependent and must never be compared for equality.
	sid string
	// mask and flags are stored as-is.
	mask  windows.ACCESS_MASK
	flags byte
}

// logDACLTable extracts the protected bit and every allow ACE.
func logDACLTable(sd *windows.SECURITY_DESCRIPTOR) (protected bool, aces []logACE, err error) {
	control, _, err := sd.Control()
	if err != nil {
		return false, nil, fmt.Errorf("log DACL: read control bits: %w", err)
	}
	protected = control&windows.SE_DACL_PROTECTED != 0
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, nil, fmt.Errorf("log DACL: read ACL: %w", err)
	}
	if dacl == nil {
		return false, nil, fmt.Errorf("log DACL: no DACL present")
	}
	// windows.GetAce bounds-checks the walk; a malformed ACL fails instead of
	// reading past the descriptor.
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, nil, fmt.Errorf("log DACL: read ACE %d: %w", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false, nil, fmt.Errorf("log DACL: unexpected ACE type %d", ace.Header.AceType)
		}
		// SidStart marks where the trustee SID begins.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		aces = append(aces, logACE{sid: sid.String(), mask: ace.Mask, flags: ace.Header.AceFlags})
	}
	return protected, aces, nil
}

// sameLogDACL reports whether the ACE tables hold the same multiset of trustee
// and mask. Inheritance flags are excluded: Windows strips OI|CI on read-back.
func sameLogDACL(want, cur []logACE) bool {
	if len(want) != len(cur) {
		return false
	}
	counts := make(map[logACEKey]int, len(want))
	for _, a := range want {
		counts[logACEKey{sid: a.sid, mask: a.mask}]++
	}
	for _, a := range cur {
		k := logACEKey{sid: a.sid, mask: a.mask}
		counts[k]--
		if counts[k] < 0 {
			return false
		}
	}
	return true
}

// logACEKey is the ACE identity the restricted set compares on.
type logACEKey struct {
	sid  string
	mask windows.ACCESS_MASK
}

func openLogFileForWriteDAC(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// reapplyLogDACL re-restricts the live log file's DACL if it drifted.
func reapplyLogDACL(path string) error {
	if path == "" {
		return nil
	}
	f, _, err := filetrust.VerifyExistingRegular(path, 0, openLogFileForWriteDAC)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("log DACL recheck: %w", err)
	}
	defer f.Close()
	changed, err := restrictLogDACLOnHandle(f, true)
	if err != nil {
		return fmt.Errorf("log DACL recheck %q: %w", path, err)
	}
	if changed {
		slog.Warn("Log file had wider permissions; re-applied restricted DACL", "path", path)
	}
	return nil
}

// StartDACLRecheck re-applies the restricted DACL on a fixed ticker until ctx is
// cancelled.
func StartDACLRecheck(ctx context.Context, path string) {
	if path == "" {
		return
	}
	go func() {
		ticker := time.NewTicker(logDACLRecheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if err := reapplyLogDACL(path); err != nil {
				slog.Error("Log DACL recheck failed", "path", path, "err", err)
			}
		}
	}()
}

const logACLStaticACEs = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// logACLSDDL builds the restricted DACL (SYSTEM + Administrators + the process
// SID); deduplication keeps sameLogDACL converging.
func logACLSDDL(userSID string) string {
	sddl := "D:P" + logACLStaticACEs
	if userSID != filetrust.SystemSID && userSID != filetrust.AdministratorsSID {
		sddl += "(A;OICI;FA;;;" + userSID + ")"
	}
	return sddl
}

// cachedLogDACL holds the process-constant DACL template. sd is retained on
// purpose: the ACL points INTO the descriptor's memory, which the GC must not
// finalize.
type cachedLogDACL struct {
	mu        sync.Mutex
	ready     bool
	sd        *windows.SECURITY_DESCRIPTOR
	dacl      *windows.ACL
	protected bool
	aces      []logACE
}

var logDACLTemplate cachedLogDACL

// logDACLTemplateFor returns the cached template; a failure is NOT cached.
func logDACLTemplateFor() (dacl *windows.ACL, protected bool, aces []logACE, err error) {
	c := &logDACLTemplate
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return c.dacl, c.protected, c.aces, nil
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, false, nil, fmt.Errorf("log DACL: read token user: %w", err)
	}
	want, err := windows.SecurityDescriptorFromString(logACLSDDL(user.User.Sid.String()))
	if err != nil {
		return nil, false, nil, fmt.Errorf("log DACL: build restricted descriptor: %w", err)
	}
	wantProtected, wantAces, err := logDACLTable(want)
	if err != nil {
		return nil, false, nil, fmt.Errorf("log DACL: summarize restricted set: %w", err)
	}
	dacl, _, err = want.DACL()
	if err != nil {
		return nil, false, nil, fmt.Errorf("log DACL: extract restricted ACL: %w", err)
	}
	c.sd, c.dacl, c.protected, c.aces = want, dacl, wantProtected, wantAces
	c.ready = true
	return c.dacl, c.protected, c.aces, nil
}

// restrictLogDACL restricts the open log file's DACL to SYSTEM, Administrators
// and the process account (idempotent).
func restrictLogDACL(f *os.File) (changed bool, err error) {
	return restrictLogDACLOnHandle(f, false)
}

func restrictLogDACLOnHandle(f *os.File, hasWriteDAC bool) (changed bool, err error) {
	// The template is process-constant, so the recheck costs one GetSecurityInfo.
	dacl, wantProtected, wantAces, err := logDACLTemplateFor()
	if err != nil {
		return false, err
	}
	cur, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("log DACL: read current descriptor: %w", err)
	}
	// Compare SEMANTICALLY, never by rendered SDDL: the renderer resolves account
	// names and canonicalizes flags, so strings would never converge.
	if cur == nil {
		// No descriptor at all: fall through to replace.
	} else if curProtected, curAces, cerr := logDACLTable(cur); cerr == nil && wantProtected && curProtected && sameLogDACL(wantAces, curAces) {
		return false, nil
	}
	targetHandle := windows.Handle(f.Fd())
	if !hasWriteDAC {
		// f lacks WRITE_DAC: open a WRITE_DAC handle with
		// FILE_FLAG_OPEN_REPARSE_POINT and verify os.SameFile, avoiding a by-name
		// SetNamedSecurityInfo race.
		fi, serr := f.Stat()
		if serr != nil {
			return false, fmt.Errorf("log DACL: stat open file: %w", serr)
		}
		wf, werr := openLogFileForWriteDAC(f.Name())
		if werr != nil {
			return false, fmt.Errorf("log DACL: open %q for WRITE_DAC: %w", f.Name(), werr)
		}
		defer wf.Close()
		wfi, wserr := wf.Stat()
		if wserr != nil {
			return false, fmt.Errorf("log DACL: fstat %q: %w", f.Name(), wserr)
		}
		if !os.SameFile(fi, wfi) {
			return false, fmt.Errorf("log DACL: %q changed before DACL write; refusing", f.Name())
		}
		targetHandle = windows.Handle(wf.Fd())
	}
	if err := windows.SetSecurityInfo(targetHandle, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return false, fmt.Errorf("log DACL: apply restricted ACL to %q: %w", f.Name(), err)
	}
	return true, nil
}
