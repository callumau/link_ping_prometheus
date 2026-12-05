//go:build windows

package prober

import "golang.org/x/sys/windows"

// peerUnreachableErrnos are the ICMP-derived socket errors that mean "the far end,
// or a hop on the way to it, is unreachable" rather than "this host's socket is
// broken". A connected UDP socket reports one of these on Read after the network
// answers with ICMP port/host/net-unreachable: the probe simply times out, and the
// reader MUST survive (see isPeerUnreachable) or a legitimately DOWN peer would
// kill its reader and re-dial once a second.
//
// Windows returns the RAW winsock codes, which are not the portable
// `syscall.ECONNRESET` value (that constant is a synthetic errno used by the fake
// network implementation), while a UDP read after ICMP port-unreachable yields
// WSAECONNRESET = 10054. Classifying with the portable constants compiles on every
// platform and silently never matches here.
var peerUnreachableErrnos = []error{
	windows.WSAECONNREFUSED, // 10061 ICMP port unreachable
	windows.WSAECONNRESET,   // 10054 ICMP port unreachable / hard reset
	windows.WSAEHOSTUNREACH, // 10065 a router replied host unreachable
	windows.WSAENETUNREACH,  // 10051 a router replied net unreachable
	// WSAENETRESET (10052) also surfaces on connected-UDP reads when the network
	// answers an in-flight datagram with an ICMP time-exceeded / frag-needed
	// error — a path condition, not a broken local socket. Without it a sustained
	// ICMP time-expired condition exhausts the reader's bounded read-failure
	// budget and forces needless re-dials instead of a plain probe timeout.
	windows.WSAENETRESET,
}
