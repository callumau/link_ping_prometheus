//go:build windows

package prober

import "golang.org/x/sys/windows"

// peerUnreachableErrnos are the ICMP-derived errors meaning the far end is
// unreachable: the probe times out and the reader must survive.
//
// Windows returns RAW winsock codes, which never match the portable syscall
// constants: a UDP read after ICMP port-unreachable yields WSAECONNRESET (10054).
var peerUnreachableErrnos = []error{
	windows.WSAECONNREFUSED, // 10061 ICMP port unreachable
	windows.WSAECONNRESET,   // 10054 ICMP port unreachable / hard reset
	windows.WSAEHOSTUNREACH, // 10065 a router replied host unreachable
	windows.WSAENETUNREACH,  // 10051 a router replied net unreachable
	// Also a path condition (ICMP time-exceeded/frag-needed), not a broken socket;
	// without it a sustained condition forces needless re-dials.
	windows.WSAENETRESET,
}
