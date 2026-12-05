package prober

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Allowlist is the fail-closed set of permitted prober source IPs: exact IPs
// plus optional CIDR prefixes (e.g. 203.0.113.0/24). Exact IPs keep O(1)
// matching and pre-resolved metric handles; prefix matches resolve handles on
// demand under MaxClientSeries so cardinality stays bounded.
//
// Entries are netip.Addr values, so the per-datagram path needs no IP.String()
// allocation and no re-parse; the label string is built only when a series is
// created.
type Allowlist struct {
	exact  map[netip.Addr]struct{}
	prefix []netip.Prefix
}

// ParseAllowlist parses a comma-separated list of client IPs or CIDR prefixes
// (e.g. "203.0.113.5,10.0.0.0/24") into the echo responder's fail-closed
// allowlist. Empty input admits nothing: server mode will not run without at
// least one allowed prober.
func ParseAllowlist(s string) (*Allowlist, error) {
	a := &Allowlist{exact: make(map[netip.Addr]struct{})}
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("invalid allowlist CIDR %q: %w", part, err)
			}
			// Unmap to the IPv4 form: an IPv4 datagram source is never 4-in-6
			// and netip does not unmap prefixes on its own, so a 4-in-6 entry
			// would silently never match.
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					// Covers more than the IPv4 space and can never match an
					// unmapped source: fail loudly rather than admit nothing.
					return nil, fmt.Errorf("invalid allowlist CIDR %q: an IPv4-mapped prefix shorter than /96 can never match an IPv4 source; write it as an IPv4 CIDR", part)
				}
				// Note: ::ffff:0:0/96 becomes 0.0.0.0/0 — every IPv4 source.
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			a.prefix = append(a.prefix, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(part)
		if err != nil {
			return nil, fmt.Errorf("invalid allowlist IP %q", part)
		}
		if addr.Zone() != "" {
			// A datagram source never carries a scope zone, so the entry could
			// never match and would silently drop that client's probes.
			return nil, fmt.Errorf("invalid allowlist IP %q: a scope zone can never match a datagram source", part)
		}
		a.exact[addr.Unmap()] = struct{}{}
	}
	if n := len(a.exact) + len(a.prefix); n > 256 {
		return nil, fmt.Errorf("allowlist too large: %d (max 256)", n)
	}
	return a, nil
}

// AllowEntriesFromTargets returns a comma-separated allowlist spec derived
// from the target addresses (for -allow-from-targets). Every address must be
// an IP literal: config load never resolves DNS. The result is combined with
// any explicit -allow entries and passed to ParseAllowlist once, so the CIDR,
// IPv4-mapped and size rules exist in one place.
func AllowEntriesFromTargets(targets []Target) (string, error) {
	entries := make([]string, 0, len(targets))
	for _, t := range targets {
		host, _, err := net.SplitHostPort(t.Address)
		if err != nil {
			return "", fmt.Errorf("target %q: %w", t.Name, err)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return "", fmt.Errorf("target %q address %q is not an IP literal (%w): -allow-from-targets cannot allowlist a DNS name (config load never resolves); use IP addresses in the mesh targets file, or list the host in -allow", t.Name, t.Address, err)
		}
		if addr.Zone() != "" {
			// ParseAllowlist rejects this too, but naming the target makes the
			// fix obvious.
			return "", fmt.Errorf("target %q address %q has an IPv6 scope zone: a datagram source never carries one, so it cannot be allowlisted; use a global address", t.Name, t.Address)
		}
		entries = append(entries, addr.String())
	}
	return strings.Join(entries, ","), nil
}

// Len reports the number of allowlist entries (exact IPs + prefixes).
// Nil-safe: an absent allowlist is empty.
func (a *Allowlist) Len() int {
	if a == nil {
		return 0
	}
	return len(a.exact) + len(a.prefix)
}

// Contains reports whether a source is permitted. A nil, empty or invalid
// address (or an empty allowlist) admits nothing. Both sides are unmapped, so
// a 4-in-6 datagram source matches a plain IPv4 entry.
func (a *Allowlist) Contains(ip netip.Addr) bool {
	if a.Len() == 0 || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if _, ok := a.exact[ip]; ok {
		return true
	}
	for _, p := range a.prefix {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// rateLimiter is a fixed-window per-IP + global packet rate limiter for the
// UDP echo loop, keyed by netip.Addr so the hot path never builds a string.
//
// Single-goroutine by design: owned by the echo loop in udpServer.serve (like
// echoDupGuard), so it carries no lock.
type rateLimiter struct {
	window    time.Time
	perIP     map[netip.Addr]int
	global    int
	perIPCap  int
	globalCap int
}

func newRateLimiter(perIPCap, globalCap int) *rateLimiter {
	return &rateLimiter{perIP: make(map[netip.Addr]int), perIPCap: perIPCap, globalCap: globalCap}
}

// rateMapReallocHint is the per-IP map size at which a window reset
// reallocates instead of clearing in place: clear() keeps the bucket array
// sized to the high-water mark forever, so one flood of rotating fake IPs
// inside an allowed CIDR would pin its buckets for the server's lifetime.
const rateMapReallocHint = 1024

// reset rolls the fixed window forward when a second has elapsed.
func (r *rateLimiter) reset(now time.Time) {
	if now.Sub(r.window) >= time.Second {
		r.window = now
		if len(r.perIP) > rateMapReallocHint {
			r.perIP = make(map[netip.Addr]int, 64)
		} else {
			clear(r.perIP)
		}
		r.global = 0
	}
}

// chargeGlobal consumes one unit of the global per-second budget and reports
// whether the packet is allowed. It runs before size/magic/HMAC validation so
// total loop work — crypto included — is bounded by MaxPktsGlobal: an
// allowlisted-but-spoofed flood must not buy HMAC-SHA256 CPU on a
// latency-measuring box.
//
// now is the caller's single time.Now() for the packet.
func (r *rateLimiter) chargeGlobal(now time.Time) bool {
	r.reset(now)
	if r.global >= r.globalCap {
		return false
	}
	r.global++
	return true
}

// chargeIP consumes one unit of ip's per-second budget and reports whether the
// packet is allowed. It runs only after a frame has authenticated (or, with no
// secret, passed the size/magic checks): junk from a spoofed source inside an
// allowed CIDR must not spend a real client's budget and read as 100% loss.
func (r *rateLimiter) chargeIP(now time.Time, ip netip.Addr) bool {
	r.reset(now)
	if r.perIP[ip] >= r.perIPCap {
		return false
	}
	r.perIP[ip]++
	return true
}

// FNV-1a 64-bit constants for the echo-loop guard's frame identity hash.
const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

// dupRingSize bounds the echo-loop guard's memory: a 65536-entry FIFO ring of
// 64-bit frame identities plus a membership map (~2MB), outlasting
// multi-second bursts even near MaxPktsGlobal.
const dupRingSize = 65536

// echoDupGuard remembers recently echoed frame identities so the responder
// refuses to echo the same frame twice. Without it, one spoofed datagram
// sourced from another link-ping server's listen socket seeds an infinite
// echo bounce, and a source equal to this server's own address self-loops at
// line rate; with -echo-secret the 30s replay window bounds that, without one
// nothing does.
//
// Used only from the single echo-loop goroutine in ServePacketConn; no locking.
type echoDupGuard struct {
	seen  map[uint64]struct{}
	ring  [dupRingSize]uint64
	next  int
	count int
}

func newEchoDupGuard() *echoDupGuard {
	return &echoDupGuard{seen: make(map[uint64]struct{}, dupRingSize)}
}

// record adds a key, FIFO-evicting the oldest entry once the ring is full, so
// the guard tracks a bounded recent window and an old identity becomes
// echoable again.
func (g *echoDupGuard) record(key uint64) {
	if g.count == dupRingSize {
		delete(g.seen, g.ring[g.next])
	} else {
		g.count++
	}
	g.ring[g.next] = key
	g.next = (g.next + 1) % dupRingSize
	g.seen[key] = struct{}{}
}

// fnv1a64 continues the FNV-1a hash h over b.
func fnv1a64(h uint64, b []byte) uint64 {
	for _, c := range b {
		h = (h ^ uint64(c)) * fnvPrime64
	}
	return h
}

// echoFrameKey derives the loop-guard identity of a frame: FNV-1a over the
// source IP bytes and the header's seq+ts (frame[8:24]). The source address is
// part of the identity (two clients sending the same seq+ts are independent
// probes); the source PORT is deliberately excluded, or one captured
// authenticated frame replayed at a victim's IP from rotating source ports
// would present a fresh identity per replay and drain the victim's per-IP
// budget. Inline FNV keeps the per-datagram path allocation-free.
func echoFrameKey(ip netip.Addr, frame []byte) uint64 {
	ipb := ip.As16() // deterministic for both v4 (4-in-6) and v6
	return fnv1a64(fnv1a64(fnvOffset64, ipb[:]), frame[8:24])
}
