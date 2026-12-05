package prober

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// scriptedReadConn hands out a fixed queue of datagrams, then reports a read
// deadline. It makes readEcho's matching rules testable without a socket or a
// sleeping peer: the whole point is which queued datagrams are accepted and
// which are skipped.
type scriptedReadConn struct {
	stubConn
	frames [][]byte
	calls  atomic.Int64
}

func (c *scriptedReadConn) Read(p []byte) (int, error) {
	i := int(c.calls.Add(1)) - 1
	if i >= len(c.frames) {
		return 0, os.ErrDeadlineExceeded
	}
	return copy(p, c.frames[i]), nil
}

// dfFrameFull builds a well-formed echo frame of the given total size with the
// given seq and ts, appending tag when non-nil (HMAC frames are 8 bytes
// longer; callers pass size accordingly).
func dfFrameFull(seq, ts uint64, size int, tag []byte) []byte {
	return buildFrame(PayloadSize, seq, ts, size-PayloadSize, tag)
}

// macFor is the verifier readEcho expects for a given -echo-secret: nil for a
// secret-less sweep, exactly what sweepOnce builds and reuses per probe.
func macFor(secret string) *probeMACer {
	if secret == "" {
		return nil
	}
	return newProbeMACer(secret)
}

// TestReadEcho_SkipsForeignAndOtherSizedDatagrams pins the matching rule that
// the DF sweep relies on: one socket serves the whole sweep, and a late echo of
// a LARGER size must not be consumed as this probe's answer (the old
// length-only check scored it as "this smaller size does not survive" and
// stepped the binary search below the real MTU). Only an echo of exactly the
// expected size carrying a sequence this size actually sent counts; everything
// else is skipped, and skipping is bounded by the absolute deadline.
func TestReadEcho_SkipsForeignAndOtherSizedDatagrams(t *testing.T) {
	const wantSize, wantSeq = 124, uint64(7)
	wantTS := uint64(1727000000123456789)
	deadline := time.Now().Add(time.Second)
	// sent is what the sweep recorded for the sequences it actually wrote:
	// readEcho authenticates an echo against it.
	sent := map[uint64]uint64{wantSeq: wantTS, 41: wantTS, 42: wantTS}
	const secret = "" // no-secret sweep: size is header-only, frames carry no tag

	cases := []struct {
		name    string
		frames  [][]byte
		wantErr bool
	}{
		{
			"matching echo is accepted",
			[][]byte{dfFrameFull(wantSeq, wantTS, wantSize, nil)},
			false,
		},
		{
			"a late echo of a LARGER size is skipped, ours is accepted",
			[][]byte{dfFrameFull(99, wantTS, 1024, nil), dfFrameFull(wantSeq, wantTS, wantSize, nil)},
			false,
		},
		{
			"a late echo of a SMALLER size is skipped too",
			[][]byte{dfFrameFull(99, wantTS, 24, nil), dfFrameFull(wantSeq, wantTS, wantSize, nil)},
			false,
		},
		{
			"a foreign sequence is skipped",
			[][]byte{dfFrameFull(98, wantTS, wantSize, nil), dfFrameFull(wantSeq, wantTS, wantSize, nil)},
			false,
		},
		{
			"a foreign magic header is skipped",
			func() [][]byte {
				junk := dfFrameFull(wantSeq, wantTS, wantSize, nil)
				junk[0] ^= 0xFF
				return [][]byte{junk, dfFrameFull(wantSeq, wantTS, wantSize, nil)}
			}(),
			false,
		},
		{
			"an echoed timestamp that does not match what we sent is skipped (spoof/replay)",
			[][]byte{dfFrameFull(wantSeq, wantTS+1, wantSize, nil), dfFrameFull(wantSeq, wantTS, wantSize, nil)},
			false,
		},
		{
			"only mismatched-timestamp datagrams: the probe is lost at the deadline",
			[][]byte{dfFrameFull(wantSeq, wantTS+1, wantSize, nil), dfFrameFull(99, wantTS, wantSize, nil)},
			true,
		},
		{
			"only stale datagrams: the probe is lost at the deadline",
			[][]byte{dfFrameFull(99, wantTS, 1024, nil), dfFrameFull(98, wantTS, wantSize, nil)},
			true,
		},
		{
			"nothing at all: lost",
			nil,
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &scriptedReadConn{frames: tc.frames}
			buf := make([]byte, MaxDatagramSize)
			err := readEcho(context.Background(), conn, buf, wantSize, []uint64{wantSeq}, sent, macFor(secret), HMACHeaderCoverage, deadline)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected the probe to be lost, readEcho accepted a datagram that was not ours")
				}
				return
			}
			if err != nil {
				t.Fatalf("readEcho must accept the matching echo after skipping foreign datagrams, got %v", err)
			}
		})
	}

	// Any sequence sent for this size is accepted, so an echo of attempt 1
	// arriving during attempt 2 still proves survival (the retry contract).
	conn := &scriptedReadConn{frames: [][]byte{dfFrameFull(41, wantTS, wantSize, nil)}}
	if err := readEcho(context.Background(), conn, make([]byte, MaxDatagramSize), wantSize, []uint64{41, 42}, sent, macFor(secret), HMACHeaderCoverage, deadline); err != nil {
		t.Errorf("an echo of either attempt's sequence must be accepted, got %v", err)
	}
}

// TestReadEcho_RejectsOversizedFrame pins that a datagram LONGER than the
// awaited frame is skipped rather than accepted as a truncated match. The
// sweep's read buffer used to be exactly headerSize+MaxPayloadBytes, so a full
// size probe echo with even one trailing byte was cut to the expected size on
// read (UDP discards what does not fit), passing the n == size gate: a
// truncated datagram authenticated as a healthy full-size path, steering
// path_mtu_bytes to a frame the path does not actually carry. The buffer must
// be MaxDatagramSize so the length check sees the real length.
func TestReadEcho_RejectsOversizedFrame(t *testing.T) {
	const wantSeq = uint64(11)
	wantSize := PayloadSize + MaxPayloadBytes
	wantTS := uint64(1727000000112233445)
	deadline := time.Now().Add(time.Second)

	// A valid frame of exactly wantSize bytes with one extra trailing byte:
	// every identity check (magic, sequence, echoed timestamp) matches.
	oversized := append(dfFrameFull(wantSeq, wantTS, wantSize, nil), 0xAA)
	if len(oversized) != wantSize+1 {
		t.Fatalf("fixture must be one byte over the awaited size: %d vs %d", len(oversized), wantSize+1)
	}

	conn := &scriptedReadConn{frames: [][]byte{oversized}}
	err := readEcho(context.Background(), conn, make([]byte, MaxDatagramSize), wantSize,
		[]uint64{wantSeq}, map[uint64]uint64{wantSeq: wantTS}, nil, HMACHeaderCoverage, deadline)
	if err == nil {
		t.Fatal("readEcho accepted an oversized datagram as a truncated match for the awaited size")
	}
}

// TestReadEcho_VerifiesHMACTag pins the sweep-side echo authentication when
// -echo-secret is set: the echoed tag must match digestHeader over the
// (sequence, echoed-timestamp) pair the sweep actually sent, compared
// constant-time, and a frame without the tag is skipped by the size gate.
// Mirrors the main reader's acceptance (client.go verifyHeader) so an
// off-path injector cannot steer the binary search.
func TestReadEcho_VerifiesHMACTag(t *testing.T) {
	const secret = "audit-secret"
	const wantSeq = uint64(9)
	const wantSize = PayloadSizeWithHMAC // 32: header + tag
	wantTS := uint64(1727000000987654321)
	deadline := time.Now().Add(time.Second)
	goodTag := headerTag(secret, wantSeq, wantTS)
	sent := map[uint64]uint64{wantSeq: wantTS}

	cases := []struct {
		name    string
		frames  [][]byte
		wantErr bool
	}{
		{
			"good echo with valid tag is accepted",
			[][]byte{dfFrameFull(wantSeq, wantTS, wantSize, goodTag[:])},
			false,
		},
		{
			"correct seq/ts with a garbage tag is skipped",
			func() [][]byte {
				bad := dfFrameFull(wantSeq, wantTS, wantSize, goodTag[:])
				bad[24] ^= 0xFF
				return [][]byte{bad, dfFrameFull(wantSeq, wantTS, wantSize, goodTag[:])}
			}(),
			false,
		},
		{
			"only wrong-tag frames: the probe is lost at the deadline",
			func() [][]byte {
				bad := dfFrameFull(wantSeq, wantTS, wantSize, goodTag[:])
				bad[31] ^= 0xFF
				return [][]byte{bad}
			}(),
			true,
		},
		{
			"a header-only frame without a tag is skipped by the size gate",
			[][]byte{dfFrameFull(wantSeq, wantTS, PayloadSize, nil)},
			true,
		},
		{
			"a tag forged for a different timestamp is skipped",
			func() [][]byte {
				forged := headerTag(secret, wantSeq, wantTS+1)
				return [][]byte{dfFrameFull(wantSeq, wantTS, wantSize, forged[:])}
			}(),
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &scriptedReadConn{frames: tc.frames}
			buf := make([]byte, MaxDatagramSize)
			err := readEcho(context.Background(), conn, buf, wantSize, []uint64{wantSeq}, sent, macFor(secret), HMACHeaderCoverage, deadline)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected the probe to be lost, readEcho accepted a frame that was not ours")
				}
				return
			}
			if err != nil {
				t.Fatalf("readEcho must accept the valid echo, got %v", err)
			}
		})
	}

	// Retry contract still holds with a secret: an echo of attempt 1 with
	// ITS OWN timestamp/tag arriving during attempt 2 proves survival.
	s1TS, s2TS := wantTS, wantTS+5
	both := map[uint64]uint64{41: s1TS, 42: s2TS}
	tag1 := headerTag(secret, 41, s1TS)
	conn2 := &scriptedReadConn{frames: [][]byte{dfFrameFull(41, s1TS, wantSize, tag1[:])}}
	if err := readEcho(context.Background(), conn2, make([]byte, MaxDatagramSize), wantSize, []uint64{41, 42}, both, macFor(secret), HMACHeaderCoverage, deadline); err != nil {
		t.Errorf("an echo of either attempt's (seq, ts) pair must be accepted, got %v", err)
	}
}

// TestReadEcho_VerifiesHMACFullFrameTag pins the sweep-side echo
// authentication under HmacCoverage == HMACFullFrameCoverage: a
// payload-bearing echo must verify against the full-frame tag over
// header+payload (tag slot skipped) that the sweep actually sent, and a
// frame whose payload was tampered with AFTER tagging must be skipped —
// that is the substitution the coverage exists to close.
func TestReadEcho_VerifiesHMACFullFrameTag(t *testing.T) {
	const secret = "audit-secret"
	const wantSeq = uint64(9)
	const payload = 64
	wantSize := PayloadSizeWithHMAC + payload
	wantTS := uint64(1727000000987654321)
	deadline := time.Now().Add(time.Second)
	sent := map[uint64]uint64{wantSeq: wantTS}

	// build assembles a payload-bearing frame and tags it with the
	// full-frame HMAC; tamper flips one payload byte after tagging.
	build := func(tamper bool) []byte {
		b := dfFrameFull(wantSeq, wantTS, wantSize, nil)
		fillPayload(b[PayloadSizeWithHMAC:], wantSeq, wantTS)
		h := frameTag(secret, b)
		copy(b[24:32], h[:])
		if tamper {
			b[PayloadSizeWithHMAC] ^= 0xFF
		}
		return b
	}

	cases := []struct {
		name    string
		frames  [][]byte
		wantErr bool
	}{
		{
			"good echo with a full-frame tag is accepted",
			[][]byte{build(false)},
			false,
		},
		{
			"tampered payload is skipped, our intact echo is accepted",
			[][]byte{build(true), build(false)},
			false,
		},
		{
			"only tampered payloads: the probe is lost at the deadline",
			[][]byte{build(true)},
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &scriptedReadConn{frames: tc.frames}
			buf := make([]byte, MaxDatagramSize)
			err := readEcho(context.Background(), conn, buf, wantSize, []uint64{wantSeq}, sent, macFor(secret), HMACFullFrameCoverage, deadline)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected the probe to be lost, readEcho accepted a tampered frame")
				}
				return
			}
			if err != nil {
				t.Fatalf("readEcho must accept the intact full-frame echo, got %v", err)
			}
		})
	}
}

// fakeDatagramConn delivers a foreign datagram on every Read (never the
// awaited one), so readEcho must keep skipping — the exact condition that
// previously deferred MTU-sweep cancellation past every read arm: skips
// re-arm without ever letting an arm expire, so the only exit was the
// absolute RTO deadline.
type fakeDatagramConn struct {
	stubConn
	calls atomic.Int64
}

func (c *fakeDatagramConn) Read(p []byte) (int, error) {
	n := c.calls.Add(1)
	// A valid-looking header frame of the WRONG size (size gate fails):
	// foreign by the cheapest possible rule.
	if n%2 == 0 {
		return 24, nil
	}
	return 25, nil
}

// TestReadEchoCancellationBoundedByDatagramStream pins that a
// foreign-datagram stream that never lets a read arm expire must not
// defer cancellation to the whole applied RTO — the ctx checkpoint on
// every received datagram bounds the exit:border one arm plus a read.
func TestReadEchoCancellationBoundedByDatagramStream(t *testing.T) {
	conn := &fakeDatagramConn{}
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		// Artificially far-future deadline: pre-fix, the foreign stream
		// kept re-arming forever and cancellation was unbounded.
		deadline := time.Now().Add(time.Hour)
		done <- readEcho(ctx, conn, make([]byte, MaxDatagramSize), 1400, []uint64{7, 8, 9}, map[uint64]uint64{7: 1, 8: 2, 9: 3}, nil, HMACHeaderCoverage, deadline)
	}()

	// Let the skipping loop enter, then cancel while foreign datagrams
	// keep arriving.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("readEcho must return the ctx error under a foreign-datagram stream, got %v", err)
		}
	case <-time.After(2 * time.Second):
		buf := make([]byte, 0)
		_ = buf
		t.Fatal("readEcho did not honor cancellation within 2s of cancel under a foreign-datagram stream (bounded-exit regression)")
	}
}
