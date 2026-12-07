package storage

import (
	"container/list"
	"context"
	"encoding/binary"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"github.com/parquet-go/parquet-go"
	"github.com/phr3nzy/siembox/internal/model"
)

const (
	defaultParquetCacheBytes int64 = 64 << 20 // 64 MiB
	maxCachedFooterBytes     int64 = 4 << 20  // 4 MiB max single footer cached
	maxCachedOpenFiles       int   = 64       // bounded read-only *os.File handles
)

type parquetCacheEntry struct {
	key        string
	fileSize   int64
	tailOffset int64
	tailBytes  []byte // immutable [footer || 8-byte trailer]
	localPath  string
	modTimeNS  int64

	pf      *parquet.File
	mu      sync.RWMutex
	f       *os.File
	refs    atomic.Int64
	retired atomic.Bool
}

func (e *parquetCacheEntry) ReadAt(p []byte, off int64) (int, error) {
	if off >= e.tailOffset {
		rel := off - e.tailOffset
		if rel >= 0 && rel < int64(len(e.tailBytes)) {
			n := copy(p, e.tailBytes[rel:])
			if n == len(p) {
				return n, nil
			}
			// Partial overlap past end of file.
			return n, io.EOF
		}
	}
	e.mu.RLock()
	f := e.f
	if f != nil {
		n, err := f.ReadAt(p, off)
		e.mu.RUnlock()
		return n, err
	}
	e.mu.RUnlock()
	if e.localPath != "" {
		tf, err := os.Open(e.localPath)
		if err != nil {
			return 0, err
		}
		defer func() { _ = tf.Close() }()
		return tf.ReadAt(p, off)
	}
	return 0, io.ErrClosedPipe
}

func (e *parquetCacheEntry) release() {
	if e.refs.Add(-1) == 0 && e.retired.Load() {
		e.closeFile()
	}
}

func (e *parquetCacheEntry) retire() {
	e.retired.Store(true)
	if e.refs.Load() == 0 {
		e.closeFile()
	}
}

func (e *parquetCacheEntry) closeFile() {
	e.mu.Lock()
	if e.f != nil {
		_ = e.f.Close()
		e.f = nil
	}
	e.mu.Unlock()
}

// parquetMetaLRU is a thread-safe byte-bounded and FD-bounded LRU cache of immutable Parquet files
// and footer bytes. Open *os.File handles are capped at 64 and closed safely on eviction or deletion.
type parquetMetaLRU struct {
	mu        sync.Mutex
	maxBytes  int64
	curBytes  int64
	openFiles int
	ll        *list.List
	items     map[string]*list.Element
}

func newParquetMetaLRU(maxBytes int64) *parquetMetaLRU {
	if maxBytes <= 0 {
		maxBytes = defaultParquetCacheBytes
	}
	return &parquetMetaLRU{
		maxBytes: maxBytes,
		ll:       list.New(),
		items:    make(map[string]*list.Element, 128),
	}
}

func (c *parquetMetaLRU) Get(key string, expectedSize int64) (*parquetCacheEntry, bool) {
	if c == nil || key == "" {
		return nil, false
	}
	c.mu.Lock()
	el, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	ent := el.Value.(*parquetCacheEntry)
	if expectedSize > 0 && ent.fileSize != expectedSize {
		c.mu.Unlock()
		c.Delete(key)
		return nil, false
	}
	localPath := ent.localPath
	fileSize := ent.fileSize
	modTimeNS := ent.modTimeNS
	c.ll.MoveToFront(el)
	c.mu.Unlock()

	if localPath != "" {
		fi, err := os.Stat(localPath)
		if err != nil || fi.Size() != fileSize || fi.ModTime().UnixNano() != modTimeNS {
			c.Delete(key)
			return nil, false
		}
	}
	return ent, true
}

func (c *parquetMetaLRU) acquireFile(key string, expectedSize int64) (*parquetCacheEntry, bool) {
	if c == nil || key == "" {
		return nil, false
	}
	c.mu.Lock()
	el, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	ent := el.Value.(*parquetCacheEntry)
	if ent.pf == nil || ent.retired.Load() {
		c.mu.Unlock()
		return nil, false
	}
	if expectedSize > 0 && ent.fileSize != expectedSize {
		c.mu.Unlock()
		c.Delete(key)
		return nil, false
	}
	ent.refs.Add(1)
	localPath := ent.localPath
	fileSize := ent.fileSize
	modTimeNS := ent.modTimeNS
	c.ll.MoveToFront(el)
	c.mu.Unlock()

	if localPath != "" {
		fi, err := os.Stat(localPath)
		if err != nil || fi.Size() != fileSize || fi.ModTime().UnixNano() != modTimeNS {
			ent.release()
			c.Delete(key)
			return nil, false
		}
	}
	return ent, true
}

func (c *parquetMetaLRU) Put(ent *parquetCacheEntry) bool {
	if c == nil || ent == nil || ent.key == "" || len(ent.tailBytes) == 0 {
		if ent != nil {
			ent.retired.Store(true)
		}
		return false
	}
	approxB := int64(len(ent.tailBytes) + len(ent.key) + 256)
	if approxB > c.maxBytes || int64(len(ent.tailBytes)) > maxCachedFooterBytes {
		ent.retired.Store(true)
		return false
	}

	c.mu.Lock()
	if el, ok := c.items[ent.key]; ok {
		old := el.Value.(*parquetCacheEntry)
		c.curBytes -= int64(len(old.tailBytes) + len(old.key) + 256)
		if old.localPath != "" {
			c.openFiles--
		}
		old.retire()
		el.Value = ent
		c.curBytes += approxB
		if ent.localPath != "" {
			c.openFiles++
		}
		c.ll.MoveToFront(el)
	} else {
		el := c.ll.PushFront(ent)
		c.items[ent.key] = el
		c.curBytes += approxB
		if ent.localPath != "" {
			c.openFiles++
		}
	}
	for (c.curBytes > c.maxBytes || c.openFiles > maxCachedOpenFiles) && c.ll.Len() > 0 {
		back := c.ll.Back()
		if back == nil {
			break
		}
		ev := back.Value.(*parquetCacheEntry)
		c.ll.Remove(back)
		delete(c.items, ev.key)
		c.curBytes -= int64(len(ev.tailBytes) + len(ev.key) + 256)
		if ev.localPath != "" {
			c.openFiles--
		}
		ev.retire()
	}
	c.mu.Unlock()
	return true
}

func (c *parquetMetaLRU) Delete(key string) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		ev := el.Value.(*parquetCacheEntry)
		c.ll.Remove(el)
		delete(c.items, ev.key)
		c.curBytes -= int64(len(ev.tailBytes) + len(ev.key) + 256)
		if ev.localPath != "" {
			c.openFiles--
		}
		ev.retire()
	}
	c.mu.Unlock()
}

// cachedTailReaderAt serves Parquet footer reads from cached immutable memory
// while delegating all column page reads to the freshly opened io.ReaderAt.
type cachedTailReaderAt struct {
	inner      io.ReaderAt
	tailOffset int64
	tailBytes  []byte
}

func (r *cachedTailReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.tailOffset {
		rel := off - r.tailOffset
		if rel >= 0 && rel < int64(len(r.tailBytes)) {
			n := copy(p, r.tailBytes[rel:])
			if n == len(p) {
				return n, nil
			}
			// Partial overlap past end of file.
			return n, io.EOF
		}
	}
	return r.inner.ReadAt(p, off)
}

func (e *Engine) openSegmentParquet(ctx context.Context, seg model.SegmentMeta) (*parquet.File, func(), error) {
	primary, _ := e.storeForBackend(seg.StorageBackend)
	_, isDirectLocal := primary.(*LocalFSStore)
	if isDirectLocal && e.parquetCache != nil && seg.ObjectKey != "" {
		if ent, ok := e.parquetCache.acquireFile(seg.ObjectKey, 0); ok {
			return ent.pf, ent.release, nil
		}
	}

	ra, raSize, closeFn, err := e.openSegmentReaderAt(ctx, seg)
	if err != nil {
		return nil, nil, err
	}

	if e.parquetCache != nil && seg.ObjectKey != "" && raSize >= 12 {
		if !isDirectLocal {
			if ent, ok := e.parquetCache.acquireFile(seg.ObjectKey, raSize); ok {
				closeFn()
				return ent.pf, ent.release, nil
			}
		}
		if ent, ok := e.parquetCache.Get(seg.ObjectKey, raSize); ok {
			tailRA := &cachedTailReaderAt{
				inner:      ra,
				tailOffset: ent.tailOffset,
				tailBytes:  ent.tailBytes,
			}
			pf, openErr := parquet.OpenFile(
				tailRA,
				raSize,
				parquet.SkipMagicBytes(true),
				parquet.SkipPageIndex(true),
				parquet.OptimisticRead(true),
				parquet.ReadBufferSize(len(ent.tailBytes)),
			)
			if openErr == nil {
				return pf, closeFn, nil
			}
			e.parquetCache.Delete(seg.ObjectKey)
		}

		// Cache miss: read trailer + footer bytes once and cache immutably.
		var trailer [8]byte
		if _, rErr := ra.ReadAt(trailer[:], raSize-8); rErr == nil && string(trailer[4:8]) == "PAR1" {
			footerLen := int64(binary.LittleEndian.Uint32(trailer[0:4]))
			tailLen := footerLen + 8
			if footerLen > 0 && tailLen <= raSize && tailLen <= maxCachedFooterBytes {
				tailOffset := raSize - tailLen
				tailBytes := make([]byte, tailLen)
				if _, fErr := ra.ReadAt(tailBytes[:footerLen], tailOffset); fErr == nil {
					copy(tailBytes[footerLen:], trailer[:])
					ent := &parquetCacheEntry{
						key:        seg.ObjectKey,
						fileSize:   raSize,
						tailOffset: tailOffset,
						tailBytes:  tailBytes,
					}
					var canCachePF bool
					if f, ok := ra.(*os.File); ok {
						if fi, sErr := f.Stat(); sErr == nil {
							ent.localPath = f.Name()
							ent.modTimeNS = fi.ModTime().UnixNano()
							ent.f = f
							canCachePF = true
						}
					}

					if canCachePF {
						pf, openErr := parquet.OpenFile(
							ent,
							raSize,
							parquet.SkipPageIndex(true),
							parquet.OptimisticRead(true),
							parquet.ReadBufferSize(len(tailBytes)),
						)
						if openErr == nil {
							ent.pf = pf
							ent.refs.Store(1)
							if !e.parquetCache.Put(ent) {
								// Too large for LRU; close file on release.
								ent.retired.Store(true)
							}
							return pf, ent.release, nil
						}
						ent.f = nil // caller closeFn still owns ra on OpenFile failure
					} else {
						tailRA := &cachedTailReaderAt{
							inner:      ra,
							tailOffset: tailOffset,
							tailBytes:  tailBytes,
						}
						pf, openErr := parquet.OpenFile(
							tailRA,
							raSize,
							parquet.SkipPageIndex(true),
							parquet.OptimisticRead(true),
							parquet.ReadBufferSize(len(tailBytes)),
						)
						if openErr == nil {
							e.parquetCache.Put(ent)
							return pf, closeFn, nil
						}
					}
				}
			}
		}
	}

	pf, err := parquet.OpenFile(ra, raSize, parquet.SkipPageIndex(true))
	if err != nil {
		closeFn()
		return nil, nil, err
	}
	return pf, closeFn, nil
}
