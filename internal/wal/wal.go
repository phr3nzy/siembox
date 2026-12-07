package wal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	frameMagic              = "SBWL"
	frameHeaderSize         = 31 // [magic:4][crc32c:4][seq:8][ts:8][signal:1][tenant_len:2][payload_len:4]
	DefaultMaxSegmentCap    = 64 << 20
	maxFramePayloadBytes    = 64 << 20
	maxPooledWALFrameCap    = 1 << 20
	maxPooledWALCoalesceCap = 4 << 20
)

var (
	crcTable      = crc32.MakeTable(crc32.Castagnoli)
	crcCombineMat [32][32]uint32
	ErrClosed     = errors.New("wal: closed")
)

func init() {
	// Precompute GF(2) squaring matrices for Castagnoli CRC32C combine (poly 0x82f63b78).
	var odd, even [32]uint32
	odd[0] = 0x82f63b78
	row := uint32(1)
	for n := 1; n < 32; n++ {
		odd[n] = row
		row <<= 1
	}
	gf2MatrixSquare(&even, &odd) // 2 bits
	gf2MatrixSquare(&odd, &even) // 4 bits
	gf2MatrixSquare(&even, &odd) // 8 bits = 1 byte
	crcCombineMat[0] = even
	for k := 1; k < 32; k++ {
		gf2MatrixSquare(&crcCombineMat[k], &crcCombineMat[k-1])
	}
}

func gf2MatrixTimes(mat *[32]uint32, vec uint32) uint32 {
	var sum uint32
	idx := 0
	for vec != 0 {
		if vec&1 != 0 {
			sum ^= mat[idx]
		}
		vec >>= 1
		idx++
	}
	return sum
}

func gf2MatrixSquare(square, mat *[32]uint32) {
	for n := 0; n < 32; n++ {
		square[n] = gf2MatrixTimes(mat, mat[n])
	}
}

func crc32Combine(crc1, crc2 uint32, len2 int) uint32 {
	if len2 <= 0 {
		return crc1
	}
	u := uint32(len2)
	k := 0
	for u != 0 {
		if u&1 != 0 {
			crc1 = gf2MatrixTimes(&crcCombineMat[k], crc1)
		}
		u >>= 1
		k++
	}
	return crc1 ^ crc2
}

type walAppendReq struct {
	buf       []byte
	tailCRC   uint32
	forceSync bool
	seq       uint64
	err       error
	done      chan struct{}
}

var (
	walFramePool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, 16384)
			return &b
		},
	}
	walReqPool = sync.Pool{
		New: func() any {
			return &walAppendReq{
				done: make(chan struct{}, 1),
			}
		},
	}
)

type segmentInfo struct {
	path    string
	name    string
	baseSeq uint64
	minSeq  uint64
	maxSeq  uint64
	size    int64
}

type walFileGate struct {
	mu     sync.Mutex
	closed bool
}

// WAL implements a segmented, CRC32C-framed write-ahead log with torn-frame recovery.
type WAL struct {
	mu              sync.Mutex
	queueMu         sync.Mutex
	pending         []*walAppendReq
	batchScratch    []*walAppendReq
	flushing        bool
	coalesceBuf     []byte
	dir             string
	syncInterval    time.Duration
	maxSegmentBytes int64
	segments        []*segmentInfo
	active          *os.File
	activeGate      *walFileGate
	lastSeq         uint64
	dirty           bool
	closed          bool
	stopCh          chan struct{}
	doneCh          chan struct{}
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
// Frame encoding and tail CRC32C are computed in caller-owned pooled buffers before acquiring w.mu,
// and concurrent callers are coalesced into grouped OS writes.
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

	// Pre-encode frame and payload CRC32C in caller-owned pooled buffer before taking any lock.
	tLen := len(tenantID)
	pLen := len(payload)
	need := frameHeaderSize + tLen + pLen
	var (
		bp  *[]byte
		buf []byte
	)
	if need <= maxPooledWALFrameCap {
		bp = walFramePool.Get().(*[]byte)
		if cap(*bp) >= need {
			buf = (*bp)[:need]
		} else {
			buf = make([]byte, need)
			*bp = buf
		}
	} else {
		buf = make([]byte, need)
	}

	ts := time.Now().UnixNano()
	copy(buf[0:4], frameMagic)
	binary.BigEndian.PutUint64(buf[16:24], uint64(ts))
	buf[24] = signal.Byte()
	binary.BigEndian.PutUint16(buf[25:27], uint16(tLen))
	binary.BigEndian.PutUint32(buf[27:31], uint32(pLen))
	copy(buf[31:31+tLen], tenantID)
	copy(buf[31+tLen:], payload)
	tailCRC := crc32.Checksum(buf[16:need], crcTable)

	req := walReqPool.Get().(*walAppendReq)
	req.buf = buf
	req.tailCRC = tailCRC
	req.forceSync = forceSync
	req.seq = 0
	req.err = nil

	w.queueMu.Lock()
	w.pending = append(w.pending, req)
	becameLeader := !w.flushing
	if becameLeader {
		w.flushing = true
	}
	w.queueMu.Unlock()

	if becameLeader {
		w.flushPendingLoop(req)
	} else {
		<-req.done
	}

	seq := req.seq
	err := req.err

	req.buf = nil
	req.err = nil
	walReqPool.Put(req)
	if bp != nil {
		*bp = (*bp)[:0]
		walFramePool.Put(bp)
	}
	return seq, err
}

func (w *WAL) flushPendingLoop(leaderReq *walAppendReq) {
	w.mu.Lock()
	defer w.mu.Unlock()

	for {
		w.queueMu.Lock()
		if len(w.pending) == 0 {
			w.flushing = false
			w.queueMu.Unlock()
			return
		}
		batch := w.pending
		w.pending = w.batchScratch[:0]
		w.batchScratch = batch[:0]
		w.queueMu.Unlock()

		if w.closed {
			for _, r := range batch {
				r.seq = 0
				r.err = ErrClosed
				if r != leaderReq {
					r.done <- struct{}{}
				}
			}
			continue
		}

		w.commitBatchLocked(batch, leaderReq)
	}
}

func (w *WAL) commitBatchLocked(batch []*walAppendReq, leaderReq *walAppendReq) {
	failRest := func(from int, err error) {
		for i := from; i < len(batch); i++ {
			r := batch[i]
			r.seq = 0
			r.err = err
			if r != leaderReq {
				r.done <- struct{}{}
			}
		}
	}

	subStart := 0
	for subStart < len(batch) {
		if len(w.segments) == 0 {
			if err := w.openNewSegmentLocked(w.lastSeq + 1); err != nil {
				failRest(subStart, err)
				return
			}
		}
		cur := w.segments[len(w.segments)-1]
		if cur.size > 0 && cur.size+int64(len(batch[subStart].buf)) > w.maxSegmentBytes {
			if err := w.rotateLocked(w.lastSeq + 1); err != nil {
				failRest(subStart, err)
				return
			}
			cur = w.segments[len(w.segments)-1]
		} else if w.active == nil {
			if err := w.reopenActiveLocked(cur); err != nil {
				failRest(subStart, err)
				return
			}
		}
		if w.active == nil {
			if err := w.reopenActiveLocked(cur); err != nil {
				failRest(subStart, err)
				return
			}
		}

		// Accumulate as many consecutive frames from batch as fit in cur before rotation.
		projectedSize := cur.size
		subEnd := subStart
		needSync := w.syncInterval <= 0
		totalBytes := 0
		for subEnd < len(batch) {
			fLen := int64(len(batch[subEnd].buf))
			if subEnd > subStart && projectedSize > 0 && projectedSize+fLen > w.maxSegmentBytes {
				break
			}
			projectedSize += fLen
			totalBytes += int(fLen)
			if batch[subEnd].forceSync {
				needSync = true
			}
			subEnd++
		}

		// Stamp contiguous seq + combined CRC32C into each frame in [subStart:subEnd].
		seq := w.lastSeq
		for i := subStart; i < subEnd; i++ {
			seq++
			r := batch[i]
			r.seq = seq
			binary.BigEndian.PutUint64(r.buf[8:16], seq)
			seqCRC := crc32.Checksum(r.buf[8:16], crcTable)
			crc := crc32Combine(seqCRC, r.tailCRC, len(r.buf)-16)
			binary.BigEndian.PutUint32(r.buf[4:8], crc)
		}

		var writePayload []byte
		if subEnd-subStart == 1 {
			writePayload = batch[subStart].buf
		} else {
			if cap(w.coalesceBuf) < totalBytes {
				w.coalesceBuf = make([]byte, 0, totalBytes)
			}
			cb := w.coalesceBuf[:0]
			for i := subStart; i < subEnd; i++ {
				cb = append(cb, batch[i].buf...)
			}
			w.coalesceBuf = cb
			writePayload = cb
		}

		prevSize := cur.size
		n, err := w.active.Write(writePayload)
		if cap(w.coalesceBuf) > maxPooledWALCoalesceCap {
			w.coalesceBuf = nil
		}
		if err != nil || n != len(writePayload) {
			_ = w.active.Truncate(prevSize)
			if err == nil {
				err = io.ErrShortWrite
			}
			failRest(subStart, fmt.Errorf("wal: write frame: %w", err))
			return
		}

		if needSync {
			if err := w.active.Sync(); err != nil {
				_ = w.active.Truncate(prevSize)
				failRest(subStart, fmt.Errorf("wal: fsync: %w", err))
				return
			}
		}

		cur.size += int64(n)
		if cur.minSeq == 0 {
			cur.minSeq = w.lastSeq + 1
		}
		cur.maxSeq = seq
		w.lastSeq = seq
		w.dirty = !needSync

		for i := subStart; i < subEnd; i++ {
			r := batch[i]
			r.err = nil
			if r != leaderReq {
				r.done <- struct{}{}
			}
		}
		subStart = subEnd
	}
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
			_ = w.closeActiveLocked()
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
		_ = w.closeActiveLocked()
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
		if err := w.closeActiveLocked(); err != nil && firstErr == nil {
			firstErr = err
		}
		w.dirty = false
	}
	return firstErr
}

func (w *WAL) syncLoop() {
	defer close(w.doneCh)
	defer func() {
		if r := recover(); r != nil {
			log.Printf("wal: syncLoop panic recovered: %v\n%s", r, debug.Stack())
		}
	}()

	ticker := time.NewTicker(w.syncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.mu.Lock()
			if w.closed || !w.dirty || w.active == nil {
				w.mu.Unlock()
				continue
			}
			f := w.active
			gate := w.activeGate
			seq := w.lastSeq
			w.mu.Unlock()

			var syncErr error
			if gate != nil {
				gate.mu.Lock()
				if !gate.closed {
					syncErr = f.Sync()
				}
				gate.mu.Unlock()
			} else {
				syncErr = f.Sync()
			}

			if syncErr != nil {
				if !errors.Is(syncErr, os.ErrClosed) {
					log.Printf("wal: background fsync error: %v", syncErr)
				}
				continue
			}

			w.mu.Lock()
			if !w.closed && w.active == f && w.lastSeq == seq {
				w.dirty = false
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

func (w *WAL) closeActiveLocked() error {
	if w.active == nil {
		return nil
	}
	if w.activeGate != nil {
		w.activeGate.mu.Lock()
		w.activeGate.closed = true
		w.activeGate.mu.Unlock()
	}
	err := w.active.Close()
	w.active = nil
	w.activeGate = nil
	return err
}

func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (w *WAL) rotateLocked(nextSeq uint64) error {
	if w.active != nil {
		if err := w.active.Sync(); err != nil {
			return fmt.Errorf("wal: sync before rotate: %w", err)
		}
		if err := w.closeActiveLocked(); err != nil {
			return fmt.Errorf("wal: close before rotate: %w", err)
		}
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
	if err := fsyncDir(w.dir); err != nil {
		_ = f.Close()
		return fmt.Errorf("wal: sync dir %s: %w", w.dir, err)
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
	w.activeGate = &walFileGate{}
	return nil
}

func (w *WAL) reopenActiveLocked(seg *segmentInfo) error {
	f, err := os.OpenFile(seg.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("wal: open active segment %s: %w", seg.path, err)
	}
	w.active = f
	w.activeGate = &walFileGate{}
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
	if err := fsyncDir(w.dir); err != nil {
		return nil, fmt.Errorf("wal: sync dir after rewrite: %w", err)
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
