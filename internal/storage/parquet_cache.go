package storage

import (
	"container/list"
	"context"
	"encoding/binary"
	"io"
	"os"
	"sync"

	"github.com/parquet-go/parquet-go"
	"github.com/phr3nzy/siembox/internal/model"
)

const (
	defaultParquetCacheBytes int64 = 64 << 20 // 64 MiB
	maxCachedFooterBytes     int64 = 4 << 20  // 4 MiB max single footer cached
)

type parquetCacheEntry struct {
	key        string
	fileSize   int64
	tailOffset int64
	tailBytes  []byte // immutable [footer || 8-byte trailer]
	localPath  string
	modTimeNS  int64
}

// parquetMetaLRU is a thread-safe byte-bounded LRU cache of immutable Parquet footer bytes.
// It never holds open *os.File handles and validates local files via os.Stat.
type parquetMetaLRU struct {
	mu       sync.Mutex
	maxBytes int64
	curBytes int64
	ll       *list.List
	items    map[string]*list.Element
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

func (c *parquetMetaLRU) Put(ent *parquetCacheEntry) {
	if c == nil || ent == nil || ent.key == "" || len(ent.tailBytes) == 0 {
		return
	}
	approxB := int64(len(ent.tailBytes) + len(ent.key) + 128)
	if approxB > c.maxBytes || int64(len(ent.tailBytes)) > maxCachedFooterBytes {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[ent.key]; ok {
		old := el.Value.(*parquetCacheEntry)
		c.curBytes -= int64(len(old.tailBytes) + len(old.key) + 128)
		el.Value = ent
		c.curBytes += approxB
		c.ll.MoveToFront(el)
	} else {
		el := c.ll.PushFront(ent)
		c.items[ent.key] = el
		c.curBytes += approxB
	}
	for c.curBytes > c.maxBytes && c.ll.Len() > 0 {
		back := c.ll.Back()
		if back == nil {
			break
		}
		ev := back.Value.(*parquetCacheEntry)
		c.ll.Remove(back)
		delete(c.items, ev.key)
		c.curBytes -= int64(len(ev.tailBytes) + len(ev.key) + 128)
	}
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
		c.curBytes -= int64(len(ev.tailBytes) + len(ev.key) + 128)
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
	ra, raSize, closeFn, err := e.openSegmentReaderAt(ctx, seg)
	if err != nil {
		return nil, nil, err
	}

	if e.parquetCache != nil && seg.ObjectKey != "" && raSize >= 12 {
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
					var localPath string
					var modTimeNS int64
					if f, ok := ra.(*os.File); ok {
						if fi, sErr := f.Stat(); sErr == nil {
							localPath = f.Name()
							modTimeNS = fi.ModTime().UnixNano()
						}
					}
					ent := &parquetCacheEntry{
						key:        seg.ObjectKey,
						fileSize:   raSize,
						tailOffset: tailOffset,
						tailBytes:  tailBytes,
						localPath:  localPath,
						modTimeNS:  modTimeNS,
					}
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

	pf, err := parquet.OpenFile(ra, raSize, parquet.SkipPageIndex(true))
	if err != nil {
		closeFn()
		return nil, nil, err
	}
	return pf, closeFn, nil
}
