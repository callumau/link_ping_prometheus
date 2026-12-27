package prober

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ValidateTarget checks that address is a host:port with a plausible port and a
// syntactically valid host. Syntax only: no DNS resolution.
func ValidateTarget(address string) error {
	if address == "" {
		return errors.New("target address is empty")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid target address %q: %w", address, err)
	}
	if host == "" {
		return fmt.Errorf("target address %q has no host", address)
	}
	// Atoi accepts a leading '+' (which net dials), while the range check rejects
	// '-80' and out-of-range values.
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("target address %q has invalid port %q (must be 1-65535)", address, port)
	}
	if !isValidHost(host) {
		return fmt.Errorf("target address %q has invalid host", address)
	}
	return nil
}

// ValidateTargetForProtocol validates an address for a specific probe protocol.
// UDP uses ValidateTarget's host:port syntax; ICMP targets are hosts or IP
// literals without a port.
func ValidateTargetForProtocol(address string, proto Protocol) error {
	switch proto {
	case "", ProtocolUDP:
		return ValidateTarget(address)
	case ProtocolICMP:
		if address == "" {
			return errors.New("target address is empty")
		}
		if !isValidHost(address) {
			return fmt.Errorf("invalid ICMP target address %q: ICMP targets must be a host or IP without a port", address)
		}
		return nil
	default:
		return fmt.Errorf("unsupported protocol %q", proto)
	}
}

// ValidateTargetName checks that name is a usable {target} label value: 1-63
// chars of [a-zA-Z0-9_-].
func ValidateTargetName(name string) error {
	if name == "" {
		return errors.New("target name is empty")
	}
	if len(name) > 63 {
		return fmt.Errorf("target name too long: %d chars (max 63)", len(name))
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return fmt.Errorf("target name %q contains invalid character %q (allowed: a-zA-Z0-9_-)", name, c)
		}
	}
	return nil
}

// isValidHost checks for a valid IP address or RFC 1123 DNS name (labels of 1-63
// ASCII alphanumerics and hyphens). Two dialable extras: an IPv6 literal may carry
// a '%zone' suffix, and a DNS name may carry one trailing dot.
func isValidHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	// net.ParseIP rejects a '%zone' suffix though it is dialable: accept it only on
	// a valid IPv6 literal with a non-empty zone.
	if i := strings.LastIndexByte(host, '%'); i > 0 {
		if z := host[i+1:]; validZone(z) {
			if a := net.ParseIP(host[:i]); a != nil && a.To4() == nil {
				return true
			}
		}
	}
	// Strip one trailing dot for DNS names only: "1.2.3.4." is not a dialable IP.
	trimmed := strings.TrimSuffix(host, ".")
	if net.ParseIP(trimmed) != nil {
		return false
	}
	if isIPishToken(host) {
		return false
	}
	host = trimmed
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !isASCIILetterDigit(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

// isIPishToken reports whether host looks like a malformed IP literal: every
// dot-separated component is digits-only or a 0x hex literal.
func isIPishToken(host string) bool {
	if host == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" {
			continue
		}
		if len(label) > 2 && (label[:2] == "0x" || label[:2] == "0X") {
			for i := 2; i < len(label); i++ {
				c := label[i]
				if !('0' <= c && c <= '9') && !('a' <= c && c <= 'f') && !('A' <= c && c <= 'F') {
					return false
				}
			}
			continue
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !('0' <= c && c <= '9') {
				return false
			}
		}
	}
	return true
}

// maxZoneLen is a generous syntax bound for an IPv6 scope zone (real ones are
// interface names).
const maxZoneLen = 255

// validZone reports whether zone is a plausible IPv6 scope identifier: ASCII
// alphanumerics plus '_', '-' and '.' (VLAN sub-interfaces like eth0.100).
func validZone(zone string) bool {
	if zone == "" || len(zone) > maxZoneLen {
		return false
	}
	if zone[len(zone)-1] == '.' {
		return false
	}
	for i := 0; i < len(zone); i++ {
		c := zone[i]
		if !isASCIILetterDigit(c) && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// isASCIILetterDigit reports whether c is in [a-zA-Z0-9], rejecting bytes >= 0x80.
func isASCIILetterDigit(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}
