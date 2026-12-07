package wal

import (
	"hash/crc32"
	"os"
	"sync"
	"testing"
	"time"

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

func TestWALSyncLoopConcurrentAndFsyncFailureDoesNotAdvanceState(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = w.Close() }()
	w.SetMaxSegmentBytes(512)

	// Hammer concurrent appends and segment rotations while syncLoop runs every 5ms under -race.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if _, err := w.Append("ten-sync", model.SignalLogs, []byte("concurrent-wal-sync-payload-1234567890"), false); err != nil {
					t.Errorf("Append: %v", err)
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wg.Wait()

	// Verify Replay recovers all 160 frames cleanly.
	var count int
	if err := w.Replay(func(uint64, string, model.SignalType, []byte) error {
		count++
		return nil
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if count != 160 {
		t.Fatalf("expected 160 replayed frames, got %d", count)
	}

	// Verify commitBatchLocked does not advance lastSeq or cur.size when Write succeeds and Sync fails (e.g. pipe fd).
	lastBefore := w.LastSeq()
	w.mu.Lock()
	curBefore := w.segments[len(w.segments)-1].size
	pr, pw, pErr := os.Pipe()
	if pErr != nil {
		w.mu.Unlock()
		t.Fatalf("os.Pipe: %v", pErr)
	}
	defer func() { _ = pr.Close() }()
	_ = w.closeActiveLocked()
	w.active = pw
	w.activeGate = &walFileGate{}
	w.mu.Unlock()

	if _, err := w.Append("ten-sync", model.SignalLogs, []byte("should-fail-sync"), true); err == nil {
		t.Fatalf("expected Append error when Sync fails on pipe fd")
	}
	if w.LastSeq() != lastBefore {
		t.Fatalf("lastSeq mutated on failed Sync: got %d, want %d", w.LastSeq(), lastBefore)
	}
	w.mu.Lock()
	curAfter := w.segments[len(w.segments)-1].size
	_ = w.closeActiveLocked()
	w.mu.Unlock()
	if curAfter != curBefore {
		t.Fatalf("cur.size mutated on failed Sync: got %d, want %d", curAfter, curBefore)
	}
}
