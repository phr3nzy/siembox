package wal_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/wal"
)

func listWALFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".wal" {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

func TestWALFrameLayoutAndMultiSegmentReplay(t *testing.T) {
	dir := t.TempDir()
	w, err := wal.Open(dir, 0)
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	w.SetMaxSegmentBytes(256)

	signals := []model.SignalType{
		model.SignalLogs,
		model.SignalSpans,
		model.SignalMetrics,
		model.SignalSecurity,
	}

	type expectedRec struct {
		seq      uint64
		tenantID string
		signal   model.SignalType
		payload  []byte
	}
	var expected []expectedRec

	for i := 0; i < 25; i++ {
		tenantID := fmt.Sprintf("tenant-%d", i%3)
		sig := signals[i%len(signals)]
		payload := []byte(fmt.Sprintf("batch-payload-%03d-data", i))
		seq, err := w.Append(tenantID, sig, payload, i%2 == 0)
		if err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
		if seq != uint64(i+1) {
			t.Fatalf("expected seq %d, got %d", i+1, seq)
		}
		expected = append(expected, expectedRec{
			seq:      seq,
			tenantID: tenantID,
			signal:   sig,
			payload:  payload,
		})
	}

	if got := w.LastSeq(); got != 25 {
		t.Fatalf("expected LastSeq=25, got %d", got)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("wal.Close: %v", err)
	}

	files := listWALFiles(t, dir)
	if len(files) < 3 {
		t.Fatalf("expected multiple rotated .wal segments, got %d", len(files))
	}

	// Verify exact binary frame format on first frame:
	// [magic:4 "SBWL"][crc32c:4][seq:8][ts:8][signal:1][tenant_len:2][payload_len:4][tenant][payload]
	rawFirst, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", files[0], err)
	}
	if len(rawFirst) < 31 {
		t.Fatalf("first segment too short: %d", len(rawFirst))
	}
	if string(rawFirst[0:4]) != "SBWL" {
		t.Fatalf("expected magic SBWL, got %q", string(rawFirst[0:4]))
	}
	storedCRC := binary.BigEndian.Uint32(rawFirst[4:8])
	seq1 := binary.BigEndian.Uint64(rawFirst[8:16])
	ts1 := binary.BigEndian.Uint64(rawFirst[16:24])
	sigByte := rawFirst[24]
	tLen := int(binary.BigEndian.Uint16(rawFirst[25:27]))
	pLen := int(binary.BigEndian.Uint32(rawFirst[27:31]))

	if seq1 != 1 || ts1 == 0 || sigByte != model.SignalLogs.Byte() {
		t.Fatalf("unexpected header fields: seq=%d ts=%d sig=%d", seq1, ts1, sigByte)
	}
	frameEnd := 31 + tLen + pLen
	wantCRC := crc32.Checksum(rawFirst[8:frameEnd], crc32.MakeTable(crc32.Castagnoli))
	if storedCRC != wantCRC {
		t.Fatalf("CRC32C mismatch: stored=%#x want=%#x", storedCRC, wantCRC)
	}

	// Reopen and replay across all rotated segments.
	w2, err := wal.Open(dir, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("reopen wal: %v", err)
	}
	defer w2.Close()

	if got := w2.LastSeq(); got != 25 {
		t.Fatalf("reopened LastSeq=%d, want 25", got)
	}

	var replayed []expectedRec
	if err := w2.Replay(func(seq uint64, tenantID string, signal model.SignalType, payload []byte) error {
		replayed = append(replayed, expectedRec{
			seq:      seq,
			tenantID: tenantID,
			signal:   signal,
			payload:  append([]byte(nil), payload...),
		})
		return nil
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}

	if len(replayed) != len(expected) {
		t.Fatalf("replayed %d frames, want %d", len(replayed), len(expected))
	}
	for i := range expected {
		if replayed[i].seq != expected[i].seq ||
			replayed[i].tenantID != expected[i].tenantID ||
			replayed[i].signal != expected[i].signal ||
			!bytes.Equal(replayed[i].payload, expected[i].payload) {
			t.Fatalf("mismatch at %d: got %+v, want %+v", i, replayed[i], expected[i])
		}
	}
}

func TestWALTornFrameAndBitFlipCRC32CRecovery(t *testing.T) {
	t.Run("torn_trailing_frame", func(t *testing.T) {
		dir := t.TempDir()
		w, err := wal.Open(dir, 0)
		if err != nil {
			t.Fatalf("wal.Open: %v", err)
		}
		for i := 0; i < 10; i++ {
			if _, err := w.Append("tenant-crash", model.SignalLogs, []byte(fmt.Sprintf("msg-%d", i)), true); err != nil {
				t.Fatalf("Append: %v", err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		files := listWALFiles(t, dir)
		lastFile := files[len(files)-1]
		goodStat, err := os.Stat(lastFile)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}

		// Simulate power loss mid-frame: valid magic + partial header/body bytes.
		f, err := os.OpenFile(lastFile, os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			t.Fatalf("OpenFile: %v", err)
		}
		torn := []byte("SBWL\x01\x02\x03\x04\x00\x00\x00\x00\x00\x00\x00\x0b")
		if _, err := f.Write(torn); err != nil {
			t.Fatalf("Write torn: %v", err)
		}
		_ = f.Close()

		w2, err := wal.Open(dir, 0)
		if err != nil {
			t.Fatalf("reopen after torn frame: %v", err)
		}
		defer w2.Close()

		var seqs []uint64
		if err := w2.Replay(func(seq uint64, tenantID string, signal model.SignalType, payload []byte) error {
			seqs = append(seqs, seq)
			return nil
		}); err != nil {
			t.Fatalf("Replay after torn frame should truncate cleanly, got err: %v", err)
		}
		if len(seqs) != 10 || seqs[9] != 10 {
			t.Fatalf("expected 10 intact frames, got %v", seqs)
		}
		if w2.LastSeq() != 10 {
			t.Fatalf("expected LastSeq=10 after truncation, got %d", w2.LastSeq())
		}

		afterStat, err := os.Stat(lastFile)
		if err != nil {
			t.Fatalf("Stat after replay: %v", err)
		}
		if afterStat.Size() != goodStat.Size() {
			t.Fatalf("expected file truncated back to %d bytes, got %d", goodStat.Size(), afterStat.Size())
		}

		nextSeq, err := w2.Append("tenant-crash", model.SignalLogs, []byte("after-recovery"), true)
		if err != nil || nextSeq != 11 {
			t.Fatalf("Append after recovery got seq=%d err=%v, want seq=11", nextSeq, err)
		}
	})

	t.Run("bit_flipped_crc32c_payload", func(t *testing.T) {
		dir := t.TempDir()
		w, err := wal.Open(dir, 0)
		if err != nil {
			t.Fatalf("wal.Open: %v", err)
		}
		for i := 0; i < 8; i++ {
			if _, err := w.Append("tenant-crc", model.SignalSpans, []byte(fmt.Sprintf("span-payload-%02d", i)), true); err != nil {
				t.Fatalf("Append: %v", err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		files := listWALFiles(t, dir)
		lastFile := files[len(files)-1]
		raw, err := os.ReadFile(lastFile)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		// Flip 1 bit in the final byte (inside frame #8's payload).
		raw[len(raw)-1] ^= 0x01
		if err := os.WriteFile(lastFile, raw, 0o640); err != nil {
			t.Fatalf("WriteFile corrupted: %v", err)
		}

		w2, err := wal.Open(dir, 0)
		if err != nil {
			t.Fatalf("reopen after bit flip: %v", err)
		}
		defer w2.Close()

		var count int
		var maxSeq uint64
		if err := w2.Replay(func(seq uint64, tenantID string, signal model.SignalType, payload []byte) error {
			count++
			maxSeq = seq
			return nil
		}); err != nil {
			t.Fatalf("Replay should truncate CRC-corrupted trailing frame cleanly, got: %v", err)
		}
		if count != 7 || maxSeq != 7 {
			t.Fatalf("expected frames 1..7 intact after corrupting frame 8, got count=%d maxSeq=%d", count, maxSeq)
		}
		if w2.LastSeq() != 7 {
			t.Fatalf("expected LastSeq=7, got %d", w2.LastSeq())
		}

		seq8, err := w2.Append("tenant-crc", model.SignalSpans, []byte("rewritten-8"), true)
		if err != nil || seq8 != 8 {
			t.Fatalf("expected clean Append seq=8, got seq=%d err=%v", seq8, err)
		}
	})
}

func TestWALTruncateBeforeAndSequenceContinuity(t *testing.T) {
	dir := t.TempDir()
	w, err := wal.Open(dir, 0)
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	w.SetMaxSegmentBytes(220)

	for i := 0; i < 30; i++ {
		if _, err := w.Append("tenant-trunc", model.SignalMetrics, []byte(fmt.Sprintf("metric-%02d", i+1)), false); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}

	if err := w.TruncateBefore(18); err != nil {
		t.Fatalf("TruncateBefore(18): %v", err)
	}

	var seqs []uint64
	if err := w.Replay(func(seq uint64, tenantID string, signal model.SignalType, payload []byte) error {
		seqs = append(seqs, seq)
		return nil
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if len(seqs) != 13 || seqs[0] != 18 || seqs[len(seqs)-1] != 30 {
		t.Fatalf("expected replayed seqs 18..30, got %v", seqs)
	}

	// Truncate all existing frames and verify LastSeq survives restart.
	if err := w.TruncateBefore(31); err != nil {
		t.Fatalf("TruncateBefore(31): %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	w2, err := wal.Open(dir, 0)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer w2.Close()

	if got := w2.LastSeq(); got != 30 {
		t.Fatalf("expected LastSeq=30 preserved across full truncation, got %d", got)
	}
	seq31, err := w2.Append("tenant-trunc", model.SignalMetrics, []byte("metric-31"), true)
	if err != nil || seq31 != 31 {
		t.Fatalf("expected seq=31 after restart, got seq=%d err=%v", seq31, err)
	}
}

func TestWALConcurrentAppend(t *testing.T) {
	dir := t.TempDir()
	w, err := wal.Open(dir, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	w.SetMaxSegmentBytes(1024)

	const workers = 8
	const perWorker = 25
	var wg sync.WaitGroup
	wg.Add(workers)
	for g := 0; g < workers; g++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				if _, err := w.Append(fmt.Sprintf("ten-%d", id%2), model.SignalLogs, []byte("concurrent-log"), j%7 == 0); err != nil {
					t.Errorf("concurrent Append: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	w2, err := wal.Open(dir, 0)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer w2.Close()

	var count int
	var prev uint64
	if err := w2.Replay(func(seq uint64, tenantID string, signal model.SignalType, payload []byte) error {
		if seq != prev+1 {
			t.Fatalf("non-contiguous seq: prev=%d got=%d", prev, seq)
		}
		prev = seq
		count++
		return nil
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if count != workers*perWorker {
		t.Fatalf("expected %d replayed records, got %d", workers*perWorker, count)
	}
}
