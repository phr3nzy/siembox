package wal

import (
	"hash/crc32"
	"os"
	"testing"

	"github.com/phr3nzy/siembox/internal/model"
)

func TestCRC32Combine(t *testing.T) {
	a := []byte{0, 0, 0, 0, 0, 0, 0, 1}
	for _, n := range []int{0, 1, 2, 7, 8, 15, 16, 63, 64, 255, 1024, 8192} {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i*31 + 7)
		}
		ab := append(append([]byte(nil), a...), b...)
		want := crc32.Checksum(ab, crcTable)
		got := crc32Combine(crc32.Checksum(a, crcTable), crc32.Checksum(b, crcTable), len(b))
		if got != want {
			t.Fatalf("len=%d crc32Combine=%#x want=%#x", n, got, want)
		}
	}
}

func TestWALActiveNilSafetyOnAppendAndTruncateError(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, 0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = w.Close() }()
	w.SetMaxSegmentBytes(200)

	for i := 0; i < 10; i++ {
		if _, err := w.Append("ten-a", model.SignalLogs, []byte("wal-safety-payload-0123456789"), false); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}

	// 1. If w.active is somehow nil while w.segments is non-empty, Append must reopen active and succeed.
	w.mu.Lock()
	if w.active != nil {
		_ = w.active.Close()
		w.active = nil
	}
	w.mu.Unlock()

	if seq, err := w.Append("ten-a", model.SignalLogs, []byte("after-nil-active"), false); err != nil || seq != 11 {
		t.Fatalf("Append with nil active failed: seq=%d err=%v", seq, err)
	}

	// 2. If TruncateBefore encounters an error mid-way (e.g. straddling segment missing on disk),
	// w.active must be restored for remaining segments rather than left nil.
	w.mu.Lock()
	if len(w.segments) < 2 {
		w.mu.Unlock()
		t.Fatalf("expected >= 2 segments")
	}
	straddle := w.segments[len(w.segments)-1]
	targetSeq := straddle.minSeq + 1
	_ = os.Remove(straddle.path)
	w.mu.Unlock()

	if err := w.TruncateBefore(targetSeq); err == nil {
		t.Fatalf("expected TruncateBefore error when straddling segment file is missing")
	}

	w.mu.Lock()
	activeNonNil := w.active != nil
	hasSegs := len(w.segments) > 0
	w.mu.Unlock()
	if hasSegs && !activeNonNil {
		t.Fatalf("expected w.active to be restored after TruncateBefore error with non-empty segments")
	}
}
