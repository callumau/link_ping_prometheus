package prober

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
)

const (
	MagicBytes          = "LNKPING\x00"
	PayloadSize         = 24
	PayloadSizeWithHMAC = 32
	MaxPayloadBytes     = 1400
)

// HmacCoverage selects which frame bytes the client's HMAC tag covers.
type HmacCoverage int

const (
	// HMACHeaderCoverage tags the 24-byte header only: v0.7-identical bytes, the
	// zero value, the escape hatch.
	HMACHeaderCoverage HmacCoverage = iota
	// HMACFullFrameCoverage tags header plus payload, so a tampered payload cannot
	// ride a captured tag.
	HMACFullFrameCoverage
)

// ParseHMACCoverage maps the -hmac-coverage flag value onto the enum.
func ParseHMACCoverage(s string) (HmacCoverage, error) {
	switch s {
	case "header":
		return HMACHeaderCoverage, nil
	case "full-frame":
		return HMACFullFrameCoverage, nil
	default:
		return 0, fmt.Errorf("invalid -hmac-coverage %q: must be \"header\" or \"full-frame\"", s)
	}
}

// probeHeaderSize is 32 with an HMAC tag, 24 otherwise.
func probeHeaderSize(echoSecret string) int {
	if echoSecret != "" {
		return PayloadSizeWithHMAC
	}
	return PayloadSize
}

// fillPayload writes a deterministic pattern from the frame's seq/ts, so in-flight
// corruption is detectable separately from loss.
func fillPayload(dst []byte, seq, ts uint64) {
	// xorshift64* keyed by seq/ts: one advance and one 64-bit store per block.
	x := seq*0x9E3779B97F4A7C15 ^ ts
	for i := 0; i < len(dst); i += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		if i+8 <= len(dst) {
			binary.LittleEndian.PutUint64(dst[i:], x)
			continue
		}
		for k := 0; i+k < len(dst); k++ {
			dst[i+k] = byte(x >> (8 * k))
		}
	}
}

// tagsPayload reports whether the tag covers the payload: full-frame coverage with
// at least one payload byte.
func tagsPayload(coverage HmacCoverage, payload int) bool {
	return coverage == HMACFullFrameCoverage && payload > 0
}

// buildProbeFrame writes one probe frame: magic, seq, timestamp, optional payload
// and the tag when mac is non-nil. The single spelling of the wire layout.
func buildProbeFrame(buf []byte, seq, ts uint64, payload int, mac *probeMACer, coverage HmacCoverage) {
	headerSize := PayloadSize
	if mac != nil {
		headerSize = PayloadSizeWithHMAC
	}
	copy(buf[0:8], MagicBytes)
	binary.LittleEndian.PutUint64(buf[8:16], seq)
	binary.LittleEndian.PutUint64(buf[16:24], ts)
	if payload > 0 {
		fillPayload(buf[headerSize:headerSize+payload], seq, ts)
	}
	if mac == nil {
		return
	}
	var tag [8]byte
	if tagsPayload(coverage, payload) {
		tag = mac.digestFrame(buf[:headerSize+payload])
	} else {
		tag = mac.digestHeader(seq, ts)
	}
	copy(buf[24:32], tag[:])
}

// probeMACer wraps one reusable crypto/hmac state: single-goroutine sites, so
// Reset-per-frame avoids allocation; scratch holds Sum's output.
type probeMACer struct {
	h       hash.Hash
	hdr     [PayloadSize]byte
	scratch [32]byte
}

// newProbeMACer builds a reusable HMAC-SHA256 state.
func newProbeMACer(secret string) *probeMACer {
	m := &probeMACer{h: hmac.New(sha256.New, []byte(secret))}
	copy(m.hdr[0:8], MagicBytes)
	return m
}

// digestHeader truncates the header HMAC (magic+seq+ts) to the v0.7 8-byte tag.
func (m *probeMACer) digestHeader(seq, ts uint64) [8]byte {
	m.h.Reset()
	binary.LittleEndian.PutUint64(m.hdr[8:16], seq)
	binary.LittleEndian.PutUint64(m.hdr[16:24], ts)
	m.h.Write(m.hdr[:])
	var out [8]byte
	copy(out[:], m.h.Sum(m.scratch[:0])[:8])
	return out
}

// digestFrame truncates the full-frame HMAC (tag slot skipped); for a zero-payload
// frame it is byte-identical to digestHeader.
func (m *probeMACer) digestFrame(frame []byte) [8]byte {
	m.h.Reset()
	m.h.Write(frame[0:PayloadSize])
	if len(frame) > PayloadSizeWithHMAC {
		m.h.Write(frame[PayloadSizeWithHMAC:])
	}
	var out [8]byte
	copy(out[:], m.h.Sum(m.scratch[:0])[:8])
	return out
}

func (m *probeMACer) verifyHeader(seq, ts uint64, tag []byte) bool {
	want := m.digestHeader(seq, ts)
	return hmac.Equal(want[:], tag)
}

func (m *probeMACer) verifyFullFrame(frame []byte) bool {
	want := m.digestFrame(frame)
	return hmac.Equal(want[:], frame[24:32])
}

func (m *probeMACer) verify(frame []byte, seq, ts uint64, coverage HmacCoverage) bool {
	if tagsPayload(coverage, len(frame)-PayloadSizeWithHMAC) {
		return m.verifyFullFrame(frame)
	}
	return m.verifyHeader(seq, ts, frame[24:32])
}

// macAny matches the primary secret or, during a rotation, the previous one.
func macAny(cur, old *probeMACer, seq, ts uint64, tag []byte) bool {
	if cur != nil && cur.verifyHeader(seq, ts, tag) {
		return true
	}
	return old != nil && old.verifyHeader(seq, ts, tag)
}

// fullFrameAny mirrors macAny for the full-frame coverage fallback.
func fullFrameAny(cur, old *probeMACer, frame []byte) bool {
	if cur != nil && cur.verifyFullFrame(frame) {
		return true
	}
	return old != nil && old.verifyFullFrame(frame)
}
