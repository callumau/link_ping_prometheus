//go:build linux

package prober

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// setDSCP marks the probe socket with the DSCP value (46 = EF) so QoS-managed
// networks treat probes like the traffic they emulate: IP_TOS for IPv4,
// IPV6_TCLASS for IPv6. Best effort.
func setDSCP(conn net.Conn, dscp int, remote net.Addr) error {
	if dscp <= 0 || dscp > 63 {
		return errors.New("dscp out of range 0-63")
	}
	sc, ok := conn.(syscallConn)
	if !ok {
		// Comma-ok, not a bare assertion: best effort must warn, never panic.
		return fmt.Errorf("setDSCP: %T does not implement SyscallConn", conn)
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var ip net.IP
	switch a := remote.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.IPAddr:
		ip = a.IP
	}
	if ip == nil {
		return errors.New("remote is not an IP address")
	}
	var serr error
	if ctlErr := rc.Control(func(fd uintptr) {
		if ip.To4() != nil {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, dscp<<2)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, dscp<<2)
		}
	}); ctlErr != nil {
		return ctlErr
	}
	return serr
}
