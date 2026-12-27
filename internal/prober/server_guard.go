package prober

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Allowlist is the fail-closed set of permitted prober source IPs: exact IPs plus
// optional CIDR prefixes. Exact IPs keep O(1) matching and pre-resolved handles.
type Allowlist struct {
	exact  map[netip.Addr]struct{}
	prefix []netip.Prefix
}

// ParseAllowlist parses comma-separated client IPs or CIDR prefixes; empty admits
// nothing.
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
			// netip does not unmap prefixes, so a 4-in-6 entry would never match.
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					// Can never match an unmapped source: fail loudly.
					return nil, fmt.Errorf("invalid allowlist CIDR %q: an IPv4-mapped prefix shorter than /96 can never match an IPv4 source; write it as an IPv4 CIDR", part)
				}
				// ::ffff:0:0/96 becomes 0.0.0.0/0 — every IPv4 source.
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
			// A datagram source never carries a scope zone, so this never matches.
			return nil, fmt.Errorf("invalid allowlist IP %q: a scope zone can never match a datagram source", part)
		}
		a.exact[addr.Unmap()] = struct{}{}
	}
	if n := len(a.exact) + len(a.prefix); n > 256 {
		return nil, fmt.Errorf("allowlist too large: %d (max 256)", n)
	}
	return a, nil
}

// AllowEntriesFromTargets derives an allowlist from the target addresses, which
// must be IP literals: config load never resolves DNS.
func AllowEntriesFromTargets(targets []Target) (string, error) {
	entries := make([]string, 0, len(targets))
	for _, t := range targets {
		if t.EffectiveProtocol() == ProtocolICMP {
			// ICMP targets are agentless hosts, not UDP echo clients.
			continue
		}
		host, _, err := net.SplitHostPort(t.Address)
		if err != nil {
			return "", fmt.Errorf("target %q: %w", t.Name, err)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return "", fmt.Errorf("target %q address %q is not an IP literal (%w): -allow-from-targets cannot allowlist a DNS name (config load never resolves); use IP addresses in the mesh targets file, or list the host in -allow", t.Name, t.Address, err)
		}
		if addr.Zone() != "" {
			// ParseAllowlist rejects this too, but naming the target helps.
			return "", fmt.Errorf("target %q address %q has an IPv6 scope zone: a datagram source never carries one, so it cannot be allowlisted; use a global address", t.Name, t.Address)
		}
		entries = append(entries, addr.String())
	}
	return strings.Join(entries, ","), nil
}

// Len reports the number of allowlist entries; nil-safe.
func (a *Allowlist) Len() int {
	if a == nil {
		return 0
	}
	return len(a.exact) + len(a.prefix)
}

// Contains reports whether a source is permitted; invalid or empty admits
// nothing. Both sides are unmapped, so a 4-in-6 source matches.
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

// rateLimiter is a fixed-window per-IP plus global limiter keyed by netip.Addr, so
// the hot path never builds a string. Single-goroutine: no lock.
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

// rateMapReallocHint is the map size at which a window reset reallocates instead
// of clearing: clear() keeps buckets at the high-water mark forever.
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

// chargeGlobal consumes one unit of the global budget, before validation, so total
// loop work including crypto is bounded by MaxPktsGlobal.
func (r *rateLimiter) chargeGlobal(now time.Time) bool {
	r.reset(now)
	if r.global >= r.globalCap {
		return false
	}
	r.global++
	return true
}

// chargeIP consumes one unit of ip's budget, only after authentication.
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

// dupRingSize bounds the guard's memory (~2MB), outlasting multi-second bursts.
const dupRingSize = 65536

// echoDupGuard remembers recently echoed frame identities so a frame is never
// echoed twice: without it one spoofed datagram seeds an infinite echo bounce.
// Single-goroutine: no locking.
type echoDupGuard struct {
	seen  map[uint64]struct{}
	ring  [dupRingSize]uint64
	next  int
	count int
}

func newEchoDupGuard() *echoDupGuard {
	return &echoDupGuard{seen: make(map[uint64]struct{}, dupRingSize)}
}

// record adds a key, FIFO-evicting the oldest once full.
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

// echoFrameKey derives the guard identity from the source IP and the header's
// seq+ts. The source PORT is deliberately excluded, or a replayed frame from
// rotating ports would look fresh each time and drain the victim's budget.
func echoFrameKey(ip netip.Addr, frame []byte) uint64 {
	ipb := ip.As16() // deterministic for both v4 (4-in-6) and v6
	return fnv1a64(fnv1a64(fnvOffset64, ipb[:]), frame[8:24])
}
