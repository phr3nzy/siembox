package wal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	frameMagic           = "SBWL"
	frameHeaderSize      = 31 // [magic:4][crc32c:4][seq:8][ts:8][signal:1][tenant_len:2][payload_len:4]
	DefaultMaxSegmentCap = 64 << 20
	maxFramePayloadBytes = 64 << 20
)

var (
	crcTable  = crc32.MakeTable(crc32.Castagnoli)
	ErrClosed = errors.New("wal: closed")
)

type segmentInfo struct {
	path    string
	name    string
	baseSeq uint64
	minSeq  uint64
	maxSeq  uint64
	size    int64
}

// WAL implements a segmented, CRC32C-framed write-ahead log with torn-frame recovery.
type WAL struct {
	mu              sync.Mutex
	dir             string
	syncInterval    time.Duration
	maxSegmentBytes int64
	segments        []*segmentInfo
	active          *os.File
	lastSeq         uint64
	dirty           bool
	closed          bool
	stopCh          chan struct{}
	doneCh          chan struct{}
	frameScratch    []byte
}

// Open opens or initializes a segmented CRC32C WAL in dir.
// When syncInterval > 0, fsync runs periodically on a background ticker unless forceSync is set on Append.
// When syncInterval <= 0, every Append fsyncs synchronously.
func Open(dir string, syncInterval time.Duration) (*WAL, error) {
	return OpenWithMaxSegmentBytes(dir, syncInterval, DefaultMaxSegmentCap)
}

// OpenWithMaxSegmentBytes opens a WAL with a custom segment rotation threshold in bytes.
func OpenWithMaxSegmentBytes(dir string, syncInterval time.Duration, maxSegmentBytes int64) (*WAL, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("wal: dir must not be empty")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("wal: mkdir %s: %w", dir, err)
	}
	if maxSegmentBytes <= 0 {
		maxSegmentBytes = DefaultMaxSegmentCap
	}

	w := &WAL{
		dir:             dir,
		syncInterval:    syncInterval,
		maxSegmentBytes: maxSegmentBytes,
		stopCh:          make(chan struct{}),
		doneCh:          make(chan struct{}),
	}

	if err := w.loadAndRepairSegments(); err != nil {
		return nil, err
	}

	if syncInterval > 0 {
		go w.syncLoop()
	} else {
		close(w.doneCh)
	}

	return w, nil
}

// SetMaxSegmentBytes updates the rotation threshold for subsequent appends.
func (w *WAL) SetMaxSegmentBytes(maxBytes int64) {
	if maxBytes <= 0 {
		return
	}
	w.mu.Lock()
	w.maxSegmentBytes = maxBytes
	w.mu.Unlock()
}

// LastSeq returns the highest committed sequence number assigned by this WAL.
func (w *WAL) LastSeq() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastSeq
}

// Append writes a CRC32C-protected telemetry batch frame and returns its assigned monotonic sequence number.
func (w *WAL) Append(tenantID string, signal model.SignalType, payload []byte, forceSync bool) (uint64, error) {
	if tenantID == "" {
		return 0, errors.New("wal: tenant_id must not be empty")
	}
	if len(tenantID) > math.MaxUint16 {
		return 0, errors.New("wal: tenant_id exceeds max length")
	}
	if !signal.Valid() {
		return 0, fmt.Errorf("wal: invalid signal %q", signal)
	}
	if len(payload) > maxFramePayloadBytes {
		return 0, fmt.Errorf("wal: payload size %d exceeds max %d", len(payload), maxFramePayloadBytes)
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return 0, ErrClosed
	}

	seq := w.lastSeq + 1
	ts := time.Now().UnixNano()
	frame := encodeFrameInto(w.frameScratch, seq, ts, signal, tenantID, payload)
	w.frameScratch = frame

	if len(w.segments) == 0 {
		if err := w.openNewSegmentLocked(seq); err != nil {
			return 0, err
		}
	} else {
		cur := w.segments[len(w.segments)-1]
		if cur.size > 0 && cur.size+int64(len(frame)) > w.maxSegmentBytes {
			if err := w.rotateLocked(seq); err != nil {
				return 0, err
			}
		} else if w.active == nil {
			if err := w.reopenActiveLocked(cur); err != nil {
				return 0, err
			}
		}
	}

	cur := w.segments[len(w.segments)-1]
	if w.active == nil {
		if err := w.reopenActiveLocked(cur); err != nil {
			return 0, err
		}
	}
	prevSize := cur.size
	n, err := w.active.Write(frame)
	if err != nil || n != len(frame) {
		_ = w.active.Truncate(prevSize)
		if err == nil {
			err = io.ErrShortWrite
		}
		return 0, fmt.Errorf("wal: write frame: %w", err)
	}

	cur.size += int64(n)
	if cur.minSeq == 0 {
		cur.minSeq = seq
	}
	cur.maxSeq = seq
	w.lastSeq = seq
	w.dirty = true

	if forceSync || w.syncInterval <= 0 {
		if err := w.active.Sync(); err != nil {
			return 0, fmt.Errorf("wal: fsync: %w", err)
		}
		w.dirty = false
	}

	return seq, nil
}

// Replay streams all valid committed frames across WAL segments in monotonic order.
// Any torn or CRC32C-corrupted trailing frame in a segment is truncated cleanly without losing prior frames.
func (w *WAL) Replay(fn func(seq uint64, tenantID string, signal model.SignalType, payload []byte) error) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return ErrClosed
	}
	if w.active != nil && w.dirty {
		if err := w.active.Sync(); err != nil {
			return fmt.Errorf("wal: sync before replay: %w", err)
		}
		w.dirty = false
	}

	var recomputedLast uint64
	for i, seg := range w.segments {
		isLast := i == len(w.segments)-1
		if isLast && w.active != nil {
			_ = w.active.Close()
			w.active = nil
		}

		minSeq, maxSeq, validSize, _, err := scanSegment(seg.path, true, func(_ []byte, seq uint64, tenantID string, sig model.SignalType, payload []byte) error {
			if fn == nil {
				return nil
			}
			cp := make([]byte, len(payload))
			copy(cp, payload)
			return fn(seq, tenantID, sig, cp)
		})
		if err != nil {
			if isLast {
				_ = w.reopenActiveLocked(seg)
			}
			return err
		}

		seg.minSeq = minSeq
		seg.maxSeq = maxSeq
		seg.size = validSize
		if seg.baseSeq > 0 && seg.baseSeq-1 > recomputedLast {
			recomputedLast = seg.baseSeq - 1
		}
		if seg.maxSeq > recomputedLast {
			recomputedLast = seg.maxSeq
		}

		if isLast {
			if err := w.reopenActiveLocked(seg); err != nil {
				return err
			}
		}
	}
	w.lastSeq = recomputedLast
	return nil
}

// TruncateBefore removes all WAL frames with sequence numbers strictly less than seq,
// unlinking older segment files and compacting any straddling boundary segment.
func (w *WAL) TruncateBefore(seq uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return ErrClosed
	}
	if seq <= 1 || len(w.segments) == 0 {
		return nil
	}

	if w.active != nil {
		if w.dirty {
			_ = w.active.Sync()
			w.dirty = false
		}
		_ = w.active.Close()
		w.active = nil
	}

	var kept []*segmentInfo
	restoreActiveOnErr := func(idx int) {
		remaining := append(kept, w.segments[idx:]...)
		w.segments = remaining
		if len(w.segments) > 0 && w.active == nil {
			_ = w.reopenActiveLocked(w.segments[len(w.segments)-1])
		}
	}
	for idx, seg := range w.segments {
		// Entirely empty segment or all frames strictly below seq: delete file.
		if (seg.maxSeq > 0 && seg.maxSeq < seq) || (seg.maxSeq == 0 && seg.baseSeq < seq) {
			if err := os.Remove(seg.path); err != nil && !os.IsNotExist(err) {
				restoreActiveOnErr(idx)
				return fmt.Errorf("wal: remove truncated segment %s: %w", seg.path, err)
			}
			continue
		}

		// Segment straddles seq: rewrite keeping only frames with frame.Seq >= seq.
		if seg.minSeq > 0 && seg.minSeq < seq && seg.maxSeq >= seq {
			rewritten, err := w.rewriteSegmentFromLocked(seg, seq)
			if err != nil {
				restoreActiveOnErr(idx)
				return err
			}
			kept = append(kept, rewritten)
			continue
		}

		kept = append(kept, seg)
	}

	w.segments = kept
	if len(w.segments) == 0 {
		if err := w.openNewSegmentLocked(w.lastSeq + 1); err != nil {
			return err
		}
		return nil
	}

	return w.reopenActiveLocked(w.segments[len(w.segments)-1])
}

// Close stops background syncing, flushes pending writes, and closes active file descriptors.
func (w *WAL) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	stopCh := w.stopCh
	doneCh := w.doneCh
	w.mu.Unlock()

	close(stopCh)
	<-doneCh

	w.mu.Lock()
	defer w.mu.Unlock()

	var firstErr error
	if w.active != nil {
		if err := w.active.Sync(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := w.active.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		w.active = nil
		w.dirty = false
	}
	return firstErr
}

func (w *WAL) syncLoop() {
	defer close(w.doneCh)
	ticker := time.NewTicker(w.syncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.mu.Lock()
			if !w.closed && w.dirty && w.active != nil {
				if err := w.active.Sync(); err == nil {
					w.dirty = false
				}
			}
			w.mu.Unlock()
		}
	}
}

func (w *WAL) loadAndRepairSegments() error {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return fmt.Errorf("wal: readdir %s: %w", w.dir, err)
	}

	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".tmp-wal-") {
			_ = os.Remove(filepath.Join(w.dir, name))
			continue
		}
		if _, ok := parseSegmentBaseSeq(name); ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var lastSeq uint64
	for _, name := range names {
		baseSeq, _ := parseSegmentBaseSeq(name)
		fullPath := filepath.Join(w.dir, name)
		minSeq, maxSeq, validSize, _, err := scanSegment(fullPath, true, nil)
		if err != nil {
			return err
		}
		seg := &segmentInfo{
			path:    fullPath,
			name:    name,
			baseSeq: baseSeq,
			minSeq:  minSeq,
			maxSeq:  maxSeq,
			size:    validSize,
		}
		w.segments = append(w.segments, seg)
		if baseSeq > 0 && baseSeq-1 > lastSeq {
			lastSeq = baseSeq - 1
		}
		if maxSeq > lastSeq {
			lastSeq = maxSeq
		}
	}
	w.lastSeq = lastSeq

	if len(w.segments) == 0 {
		return w.openNewSegmentLocked(1)
	}
	return w.reopenActiveLocked(w.segments[len(w.segments)-1])
}

func (w *WAL) rotateLocked(nextSeq uint64) error {
	if w.active != nil {
		if err := w.active.Sync(); err != nil {
			return fmt.Errorf("wal: sync before rotate: %w", err)
		}
		if err := w.active.Close(); err != nil {
			return fmt.Errorf("wal: close before rotate: %w", err)
		}
		w.active = nil
		w.dirty = false
	}
	return w.openNewSegmentLocked(nextSeq)
}

func (w *WAL) openNewSegmentLocked(baseSeq uint64) error {
	if baseSeq == 0 {
		baseSeq = 1
	}
	name := formatSegmentName(baseSeq)
	fullPath := filepath.Join(w.dir, name)
	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("wal: create segment %s: %w", fullPath, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	seg := &segmentInfo{
		path:    fullPath,
		name:    name,
		baseSeq: baseSeq,
		size:    st.Size(),
	}
	w.segments = append(w.segments, seg)
	w.active = f
	return nil
}

func (w *WAL) reopenActiveLocked(seg *segmentInfo) error {
	f, err := os.OpenFile(seg.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("wal: open active segment %s: %w", seg.path, err)
	}
	w.active = f
	return nil
}

func (w *WAL) rewriteSegmentFromLocked(seg *segmentInfo, minKeepSeq uint64) (*segmentInfo, error) {
	tmpFile, err := os.CreateTemp(w.dir, ".tmp-wal-*")
	if err != nil {
		return nil, fmt.Errorf("wal: create temp segment: %w", err)
	}
	tmpPath := tmpFile.Name()

	var (
		newMin  uint64
		newMax  uint64
		newSize int64
	)

	_, _, _, _, scanErr := scanSegment(seg.path, true, func(rawFrame []byte, fSeq uint64, _ string, _ model.SignalType, _ []byte) error {
		if fSeq < minKeepSeq {
			return nil
		}
		n, wErr := tmpFile.Write(rawFrame)
		if wErr != nil {
			return wErr
		}
		if newMin == 0 {
			newMin = fSeq
		}
		newMax = fSeq
		newSize += int64(n)
		return nil
	})
	if scanErr != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, scanErr
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}

	newBase := newMin
	if newBase == 0 {
		newBase = minKeepSeq
	}
	newName := formatSegmentName(newBase)
	newPath := filepath.Join(w.dir, newName)

	if err := os.Rename(tmpPath, newPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("wal: rename compacted segment: %w", err)
	}
	if newPath != seg.path {
		_ = os.Remove(seg.path)
	}

	return &segmentInfo{
		path:    newPath,
		name:    newName,
		baseSeq: newBase,
		minSeq:  newMin,
		maxSeq:  newMax,
		size:    newSize,
	}, nil
}

func encodeFrameInto(dst []byte, seq uint64, ts int64, signal model.SignalType, tenantID string, payload []byte) []byte {
	tLen := len(tenantID)
	pLen := len(payload)
	need := frameHeaderSize + tLen + pLen
	var buf []byte
	if cap(dst) >= need {
		buf = dst[:need]
	} else {
		buf = make([]byte, need)
	}
	copy(buf[0:4], frameMagic)
	binary.BigEndian.PutUint64(buf[8:16], seq)
	binary.BigEndian.PutUint64(buf[16:24], uint64(ts))
	buf[24] = signal.Byte()
	binary.BigEndian.PutUint16(buf[25:27], uint16(tLen))
	binary.BigEndian.PutUint32(buf[27:31], uint32(pLen))
	copy(buf[31:31+tLen], tenantID)
	copy(buf[31+tLen:], payload)

	crc := crc32.Checksum(buf[8:], crcTable)
	binary.BigEndian.PutUint32(buf[4:8], crc)
	return buf
}

func scanSegment(
	path string,
	repair bool,
	visit func(rawFrame []byte, seq uint64, tenantID string, sig model.SignalType, payload []byte) error,
) (minSeq, maxSeq uint64, validSize int64, truncated bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, false, fmt.Errorf("wal: open segment %s: %w", path, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return 0, 0, 0, false, err
	}
	fileSize := st.Size()

	var (
		off          int64
		hdr          [frameHeaderSize]byte
		needTruncate bool
	)

	for off < fileSize {
		n, rErr := io.ReadFull(f, hdr[:])
		if rErr == io.EOF && n == 0 {
			break
		}
		if rErr != nil {
			needTruncate = true
			break
		}

		if string(hdr[0:4]) != frameMagic {
			needTruncate = true
			break
		}

		storedCRC := binary.BigEndian.Uint32(hdr[4:8])
		seq := binary.BigEndian.Uint64(hdr[8:16])
		sigByte := hdr[24]
		tLen := uint64(binary.BigEndian.Uint16(hdr[25:27]))
		pLen := uint64(binary.BigEndian.Uint32(hdr[27:31]))

		sig, sigErr := model.SignalFromByte(sigByte)
		if sigErr != nil || seq == 0 || tLen == 0 || pLen > maxFramePayloadBytes {
			needTruncate = true
			break
		}

		bodyLen := int64(tLen + pLen)
		if bodyLen > fileSize-off-frameHeaderSize {
			needTruncate = true
			break
		}

		rawFrame := make([]byte, frameHeaderSize+int(bodyLen))
		copy(rawFrame[:frameHeaderSize], hdr[:])
		if _, bErr := io.ReadFull(f, rawFrame[frameHeaderSize:]); bErr != nil {
			needTruncate = true
			break
		}

		actualCRC := crc32.Checksum(rawFrame[8:], crcTable)
		if actualCRC != storedCRC {
			needTruncate = true
			break
		}

		if minSeq == 0 {
			minSeq = seq
		}
		if seq > maxSeq {
			maxSeq = seq
		}

		if visit != nil {
			tenantID := string(rawFrame[frameHeaderSize : frameHeaderSize+int(tLen)])
			payload := rawFrame[frameHeaderSize+int(tLen):]
			if vErr := visit(rawFrame, seq, tenantID, sig, payload); vErr != nil {
				_ = f.Close()
				return minSeq, maxSeq, off, false, vErr
			}
		}

		off += frameHeaderSize + bodyLen
	}

	_ = f.Close()

	if needTruncate && repair {
		if tErr := os.Truncate(path, off); tErr != nil {
			return minSeq, maxSeq, off, true, fmt.Errorf("wal: truncate corrupt tail of %s: %w", path, tErr)
		}
	}

	return minSeq, maxSeq, off, needTruncate, nil
}

func formatSegmentName(baseSeq uint64) string {
	return fmt.Sprintf("wal-%020d.wal", baseSeq)
}

func parseSegmentBaseSeq(name string) (uint64, bool) {
	if !strings.HasPrefix(name, "wal-") || !strings.HasSuffix(name, ".wal") {
		return 0, false
	}
	numStr := strings.TrimSuffix(strings.TrimPrefix(name, "wal-"), ".wal")
	v, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil || v == 0 {
		return 0, false
	}
	return v, true
}
