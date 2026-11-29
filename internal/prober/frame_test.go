package prober

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
)

// TestBuildProbeFrame_WireLayout pins the one frame builder shared by the
// main prober and the MTU sweep: magic, seq, ts, the payload at the header
// boundary implied by the presence of a tag, and the tag computed over the
// coverage the caller selected. The tag is recomputed here from the wire
// layout, not through probeMACer, so a change to the digest or the offsets
// has to be made in two independent places.
func TestBuildProbeFrame_WireLayout(t *testing.T) {
	seq := uint64(7)
	ts := uint64(1727000000123456789)

	for _, tc := range []struct {
		name     string
		secret   string
		coverage HmacCoverage
		payload  int
	}{
		{"no secret, no payload", "", HMACHeaderCoverage, 0},
		{"no secret, payload", "", HMACHeaderCoverage, 64},
		{"secret, header, no payload", "s3cret", HMACHeaderCoverage, 0},
		{"secret, header, payload", "s3cret", HMACHeaderCoverage, 64},
		{"secret, full-frame, no payload", "s3cret", HMACFullFrameCoverage, 0},
		{"secret, full-frame, payload", "s3cret", HMACFullFrameCoverage, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headerSize := PayloadSize
			var mac *probeMACer
			if tc.secret != "" {
				headerSize = PayloadSizeWithHMAC
				mac = newProbeMACer(tc.secret)
			}
			buf := make([]byte, headerSize+tc.payload)
			buildProbeFrame(buf, seq, ts, tc.payload, mac, tc.coverage)

			if got := string(buf[0:8]); got != MagicBytes {
				t.Fatalf("magic = %q, want %q", got, MagicBytes)
			}
			if got := binary.LittleEndian.Uint64(buf[8:16]); got != seq {
				t.Fatalf("seq = %d, want %d", got, seq)
			}
			if got := binary.LittleEndian.Uint64(buf[16:24]); got != ts {
				t.Fatalf("ts = %d, want %d", got, ts)
			}
			if tc.payload > 0 {
				want := make([]byte, tc.payload)
				// Mirrors fillPayload's 8-byte block loop (one xorshift
				// advance per block, little-endian store, trailing bytes
				// from the final x) so the pattern spec is checked against
				// an independent implementation.
				x := seq*0x9E3779B97F4A7C15 ^ ts
				for i := 0; i < len(want); i += 8 {
					x ^= x << 13
					x ^= x >> 7
					x ^= x << 17
					if i+8 <= len(want) {
						binary.LittleEndian.PutUint64(want[i:], x)
						continue
					}
					for k := 0; i+k < len(want); k++ {
						want[i+k] = byte(x >> (8 * k))
					}
				}
				if !bytes.Equal(buf[headerSize:], want) {
					t.Fatalf("payload must start at offset %d (the header boundary): got %x, want %x",
						headerSize, buf[headerSize:], want)
				}
			}
			if tc.secret == "" {
				return
			}
			m := hmac.New(sha256.New, []byte(tc.secret))
			m.Write(buf[0:PayloadSize])
			if tc.coverage == HMACFullFrameCoverage && tc.payload > 0 {
				m.Write(buf[PayloadSizeWithHMAC:])
			}
			var want [8]byte
			copy(want[:], m.Sum(nil)[:8])
			if !hmac.Equal(want[:], buf[24:32]) {
				t.Fatalf("tag = %x, want %x (coverage %v, payload %d)", buf[24:32], want, tc.coverage, tc.payload)
			}
		})
	}
}

// TestFillPayload_NonMultipleOf8Lengths pins the trailing-block path of
// fillPayload. The fast path stores whole 8-byte blocks, so a length that is
// not a multiple of 8 falls through to the low-bytes tail — the branch a
// refactor of the block loop can silently break while every 64/1400-byte
// test still passes. 1 and 7 are shorter than one block (the tail takes every
// byte), 9 is one block plus one, 1399 is the maximum payload minus one.
// Each case must be deterministic, a prefix of the longer stream for the same
// (seq, ts), and survive the frame layout unchanged.
func TestFillPayload_NonMultipleOf8Lengths(t *testing.T) {
	seq := uint64(0x0123456789abcdef)
	ts := uint64(1727000000123456789)
	full := make([]byte, MaxPayloadBytes)
	fillPayload(full, seq, ts)

	for _, n := range []int{1, 7, 9, 1399} {
		t.Run(fmt.Sprintf("len_%d", n), func(t *testing.T) {
			got := make([]byte, n)
			fillPayload(got, seq, ts)

			again := make([]byte, n)
			fillPayload(again, seq, ts)
			if !bytes.Equal(got, again) {
				t.Fatalf("fillPayload must be deterministic at %d bytes: %x vs %x", n, got, again)
			}
			if !slices.ContainsFunc(got, func(b byte) bool { return b != 0 }) {
				t.Fatal("fillPayload left the buffer zeroed")
			}
			// Generation must not depend on how many bytes were asked for:
			// the stream is a prefix of the full payload for the same key.
			if !bytes.Equal(got, full[:n]) {
				t.Fatalf("%d-byte payload is not a prefix of the %d-byte stream: got %x, want %x",
					n, len(full), got, full[:n])
			}

			// Round trip through the wire layout: build a frame, read the
			// payload back at the header boundary, and check the header the
			// parser reads carries what was built.
			buf := make([]byte, PayloadSize+n)
			buildProbeFrame(buf, seq, ts, n, nil, HMACHeaderCoverage)
			if gotSeq := binary.LittleEndian.Uint64(buf[8:16]); gotSeq != seq {
				t.Fatalf("seq round trip = %d, want %d", gotSeq, seq)
			}
			if gotTS := binary.LittleEndian.Uint64(buf[16:24]); gotTS != ts {
				t.Fatalf("ts round trip = %d, want %d", gotTS, ts)
			}
			if !bytes.Equal(buf[PayloadSize:], got) {
				t.Fatalf("payload round trip at offset %d: got %x, want %x",
					PayloadSize, buf[PayloadSize:], got)
			}
		})
	}
}
