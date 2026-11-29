package prober

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Allowlist is the fail-closed set of permitted prober source IPs:
// exact IPs plus optional CIDR prefixes (e.g. 203.0.113.0/24). Exact
// IPs keep O(1) matching and pre-resolved metric handles; prefix
// matches resolve metric handles on demand under MaxClientSeries so
// metric cardinality stays bounded.
//
// Entries are keyed by netip.Addr (a comparable value), not by string: the
// datagram hot path then needs no per-packet IP.String() allocation and no
// re-parse of the canonical form, and the label string is produced once, when
// a series is actually created.
type Allowlist struct {
	exact  map[netip.Addr]struct{}
	prefix []netip.Prefix
}

// ParseAllowlist parses a comma-separated list of client IP addresses
// or CIDR prefixes (e.g. "203.0.113.5,10.0.0.0/24") into the echo
// responder's fail-closed allowlist. An empty input yields an empty
// (admit-nothing) allowlist: server mode will not run without at least
// one allowed prober.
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
			// Normalise to the unmapped (IPv4) form: a datagram from an IPv4
			// source reports as "10.0.0.1", never "::ffff:10.0.0.1", and
			// netip does not unmap either address or prefix on its own, so a
			// 4-in-6 allowlist entry would silently never match.
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					// A 4-in-6 prefix shorter than /96 covers more than the IPv4
					// space and can never match an unmapped IPv4 source (netip
					// requires equal address bit-lengths), so it would silently
					// admit nothing. Fail loudly instead: write it as IPv4.
					return nil, fmt.Errorf("invalid allowlist CIDR %q: an IPv4-mapped prefix shorter than /96 can never match an IPv4 source; write it as an IPv4 CIDR", part)
				}
				// Note: ::ffff:0:0/96 becomes 0.0.0.0/0, i.e. every IPv4 source —
				// semantically correct, but a whole-IPv4 allowlist.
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
			// netip parses "fe80::1%eth0" happily, but a datagram source
			// never carries a scope zone (net.IP.String() has none), so the
			// entry can never match: the server would start normally and
			// drop 100% of that client's probes as allowlist drops. Fails
			// closed, but silently — reject it loudly instead.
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
// an IP literal: allowlisting a DNS name would need a resolution at
// config-load time, and load-time validation deliberately never touches the
// network (a reload must not depend on DNS). The result is meant to be
// combined with any explicit -allow entries and passed to ParseAllowlist
// once, so the CIDR, IPv4-mapped and size rules are applied in one place.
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
			// ParseAllowlist would reject this too, but its message speaks of
			// allowlist entries, not of the target that produced one; name the
			// target so the fix is obvious.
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
// address (or an empty allowlist) admits nothing.
// Entries are stored unmapped and ip is unmapped here too, so a 4-in-6
// datagram source matches a plain IPv4 entry and vice versa. Taking the
// netip.Addr directly (rather than its string form) keeps the per-datagram
// path free of an allocation and a re-parse.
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

// rateLimiter is a fixed-window per-IP + global packet rate limiter for
// the UDP echo loop. The per-IP budget is keyed by netip.Addr so the hot
// path never builds a string for it.
type rateLimiter struct {
	mu        sync.Mutex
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
// reallocates instead of clearing in place: clear() keeps the bucket
// array sized to the high-water mark forever, so one flood of rotating
// fake IPs inside an allowed CIDR (secret-less mode; per-IP charge is
// post-authentication) would pin its buckets for the server's lifetime.
// Below the hint, in-place clear wins on per-second GC churn.
const rateMapReallocHint = 1024

// resetLocked rolls the fixed window forward when a second has elapsed.
// Caller must hold r.mu.
func (r *rateLimiter) resetLocked(now time.Time) {
	if now.Sub(r.window) >= time.Second {
		r.window = now
		if len(r.perIP) > rateMapReallocHint {
			r.perIP = make(map[netip.Addr]int, 64)
		} else {
			// clear in place (Go 1.21+) instead of reallocating: the
			// window resets every second for the lifetime of the
			// server, so reusing the map avoids per-second GC churn.
			clear(r.perIP)
		}
		r.global = 0
	}
}

// chargeGlobal consumes one unit of the global per-second budget and
// returns "rate_global" when exhausted. It runs before size/magic/HMAC
// validation: bounding total loop work — crypto included — by
// MaxPktsGlobal is what stops an allowlisted-but-spoofed flood from
// buying HMAC-SHA256 CPU on a latency-measuring box.
// now is the caller's single time.Now() for the packet, so one datagram
// reads the clock once instead of once per limiter/validation step.
func (r *rateLimiter) chargeGlobal(now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resetLocked(now)
	if r.global >= r.globalCap {
		return "rate_global"
	}
	r.global++
	return ""
}

// chargeIP consumes one unit of ip's per-second budget and returns
// "rate_ip" when exhausted. It runs only after a frame has authenticated
// (or, with no secret, passed the size/magic checks): junk from a
// spoofed source inside an allowed CIDR must not spend a real client's
// budget and read as 100% loss for that client.
func (r *rateLimiter) chargeIP(now time.Time, ip netip.Addr) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resetLocked(now)
	if r.perIP[ip] >= r.perIPCap {
		return "rate_ip"
	}
	r.perIP[ip]++
	return ""
}

// FNV-1a 64-bit constants for the echo-loop guard's frame identity hash.
const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

// dupRingSize bounds the echo-loop guard's memory: a fixed 65536-entry
// FIFO ring of 64-bit frame identities plus a membership map, so the
// guard stays bounded (~2MB) while outlasting multi-second bursts even near
// MaxPktsGlobal.
const dupRingSize = 65536

// echoDupGuard remembers the identities of recently echoed frames so the
// responder can refuse to echo the same frame twice. Without it, one
// spoofed datagram whose source is another link-ping server's listen
// socket seeds an infinite echo bounce (each leg spending rate-limit
// budget), and a source equal to this server's own address self-loops at
// line rate; with -echo-secret the 30s replay window bounds that, without
// one nothing does.
//
// Used only from the single echo-loop goroutine in ServePacketConn; no
// locking.
type echoDupGuard struct {
	seen  map[uint64]struct{}
	ring  [dupRingSize]uint64
	next  int
	count int
}

func newEchoDupGuard() *echoDupGuard {
	return &echoDupGuard{seen: make(map[uint64]struct{}, dupRingSize)}
}

// record adds a key, FIFO-evicting the oldest entry once the ring is
// full, so the guard tracks a bounded recent window and an old identity
// becomes echoable again.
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

// echoFrameKey derives the loop-guard identity of a frame: FNV-1a over
// the source IP bytes and the header's seq+ts fields (frame[8:24]). The
// source address is part of the identity: two clients that happen to send
// the same seq+ts are independent probes, and only a repeat from the SAME
// source can be a bounce. The source PORT is deliberately excluded: one
// captured authenticated frame replayed at a victim's source IP from a
// rotating source port would otherwise present a fresh identity per
// replay, and each replay would spend the victim's per-IP budget until it
// reads 100% loss (the manufactured-loss path this guard exists to
// close). Inline FNV keeps the per-datagram path allocation-free.
func echoFrameKey(ip netip.Addr, frame []byte) uint64 {
	ipb := ip.As16() // deterministic for both v4 (4-in-6) and v6
	return fnv1a64(fnv1a64(fnvOffset64, ipb[:]), frame[8:24])
}
