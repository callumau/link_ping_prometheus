//go:build !windows

package prober

import "syscall"

// peerUnreachableErrnos are the ICMP-derived socket errors that mean "the far end,
// or a hop on the way to it, is unreachable" rather than "this host's socket is
// broken". A connected UDP socket reports one of these on Read after the network
// answers with ICMP port/host/net-unreachable: the probe simply times out, and the
// reader MUST survive (see isPeerUnreachable) or a legitimately DOWN peer would
// kill its reader and re-dial once a second.
//
// Windows needs its own list (raw winsock codes never match these constants).
// See unreachable_windows.go.
var peerUnreachableErrnos = []error{
	syscall.ECONNREFUSED, // ICMP port unreachable
	syscall.ECONNRESET,   // some stacks report the port case as a reset
	syscall.EHOSTUNREACH, // a router replied host unreachable
	syscall.ENETUNREACH,  // a router replied net unreachable
}
