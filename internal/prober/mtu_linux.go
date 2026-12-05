//go:build linux

package prober

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// setDontFragment sets the DF bit (PMTUDISC_DO), so an oversized datagram is
// dropped instead of fragmented and a no-echo at size N means the path does not
// survive N. Survival is inferred from echo/no-echo, not ICMP.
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
		if udp.IP.To4() != nil {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
		}
	}); ctlErr != nil {
		return ctlErr
	}
	return serr
}
