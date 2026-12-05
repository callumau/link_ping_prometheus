//go:build windows

package prober

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// ws2ipdef.h constants x/sys/windows does not expose. Both being 14 is CORRECT:
// unlike Linux/BSD (v6 = 62), the Windows SDK defines IPV6_DONTFRAG = 14 too.
const (
	ipDontFragment = 14
	ipv6DontFrag   = 14
)

// setDontFragment sets the DF bit, so an oversized datagram is dropped instead of
// fragmented and a no-echo at size N means the path does not survive N.
//
// Fallback ladder: IP_MTU_DISCOVER (Windows 10 1703+/Server 2019+), else
// IP_DONTFRAGMENT (14) on older servers. Always use the x/sys/windows constants:
// Windows IP_PMTUDISC_DO is 1, Linux uses 2.
func setDontFragment(conn net.Conn) error {
	sc, ok := conn.(syscallConn)
	if !ok {
		// Comma-ok, not a bare assertion: the sweep disables itself, never panics.
		return fmt.Errorf("setDontFragment: %T does not implement SyscallConn", conn)
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	udp, ok := conn.RemoteAddr().(*net.UDPAddr)
	if !ok || udp.IP == nil {
		return errors.New("remote is not a UDP address")
	}
	var serr error
	if ctlErr := rc.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if udp.IP.To4() != nil {
			// Modern path first, then the classic DF flag for older servers.
			serr = windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_MTU_DISCOVER, windows.IP_PMTUDISC_DO)
			if serr != nil {
				serr = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipDontFragment, 1)
			}
		} else {
			// Older systems may still honor IPV6_DONTFRAG; a failure disables the
			// sweep.
			serr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_MTU_DISCOVER, windows.IP_PMTUDISC_DO)
			if serr != nil {
				serr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6DontFrag, 1)
			}
		}
	}); ctlErr != nil {
		return ctlErr
	}
	return serr
}
