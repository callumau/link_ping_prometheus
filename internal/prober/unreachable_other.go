//go:build !windows

package prober

import "syscall"

// peerUnreachableErrnos are the ICMP-derived errors meaning the far end is
// unreachable, not that the local socket is broken: the probe times out and the
// reader must survive. Windows needs its own list (see unreachable_windows.go).
var peerUnreachableErrnos = []error{
	syscall.ECONNREFUSED, // ICMP port unreachable
	syscall.ECONNRESET,   // some stacks report the port case as a reset
	syscall.EHOSTUNREACH, // a router replied host unreachable
	syscall.ENETUNREACH,  // a router replied net unreachable
}
