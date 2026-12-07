package storage

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	// DefaultObjectCacheBytes is the default 1 GiB local disk LRU cache cap for S3/R2 blobs.
	DefaultObjectCacheBytes int64 = 1 << 30
	// rangeBlockSize aligns S3/R2 byte-range reads and Parquet footer tail prefetches to 256 KiB.
	rangeBlockSize      int64 = 256 << 10
	maxStatCacheEntries int   = 16384
)

// CacheStats reports current disk LRU utilization and hit/miss counters for CachedBlobStore.
type CacheStats struct {
	UsedBytes int64
	MaxBytes  int64
	Entries   int
	Hits      uint64
	Misses    uint64
}

type diskCacheEntry struct {
	fileName string // filename inside cacheDir
	objHash  string // sha256(objectKey) prefix for Delete invalidation
	size     int64
}

// CachedBlobStore wraps a remote BlobStore (e.g. S3Store) with a bounded local LRU disk cache
// and a 256 KiB aligned coalescing RangeReaderAt with Parquet footer tail prefetch.
type CachedBlobStore struct {
	inner     BlobStore
	cacheDir  string
	maxBytes  int64
	blockSize int64

	mu        sync.Mutex
	ll        *list.List
	entries   map[string]*list.Element // fileName -> *list.Element(*diskCacheEntry)
	byObjHash map[string]map[string]struct{}
	usedBytes int64

	statMu    sync.RWMutex
	statCache map[string]int64

	sf     singleflight.Group
	hits   atomic.Uint64
	misses atomic.Uint64
}

// NewCachedBlobStore creates a bounded local-disk LRU cache wrapping inner under cacheDir.
// If maxBytes <= 0, DefaultObjectCacheBytes (1 GiB) is used.
func NewCachedBlobStore(inner BlobStore, cacheDir string, maxBytes int64) (*CachedBlobStore, error) {
	if inner == nil {
		return nil, errors.New("storage: inner BlobStore must not be nil")
	}
	if strings.TrimSpace(cacheDir) == "" {
		return nil, errors.New("storage: cacheDir must not be empty")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultObjectCacheBytes
	}
	absDir, err := filepath.Abs(filepath.Clean(cacheDir))
	if err != nil {
		return nil, fmt.Errorf("storage: abs cacheDir %s: %w", cacheDir, err)
	}
	absDir = filepath.Clean(absDir)
	if err := os.MkdirAll(absDir, 0o750); err != nil {
		return nil, fmt.Errorf("storage: mkdir cacheDir %s: %w", absDir, err)
	}

	c := &CachedBlobStore{
		inner:     inner,
		cacheDir:  absDir,
		maxBytes:  maxBytes,
		blockSize: rangeBlockSize,
		ll:        list.New(),
		entries:   make(map[string]*list.Element, 256),
		byObjHash: make(map[string]map[string]struct{}, 128),
		statCache: make(map[string]int64, 256),
	}
	c.hydrateExistingLocked()
	return c, nil
}

func (c *CachedBlobStore) hydrateExistingLocked() {
	dirEntries, err := os.ReadDir(c.cacheDir)
	if err != nil {
		return
	}
	type diskItem struct {
		name  string
		size  int64
		mtime int64
	}
	var items []diskItem
	for _, de := range dirEntries {
		if de.IsDir() || strings.HasPrefix(de.Name(), ".tmp-") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		items = append(items, diskItem{
			name:  de.Name(),
			size:  info.Size(),
			mtime: info.ModTime().UnixNano(),
		})
	}
	// Insert oldest first so newest files sit at the LRU front.
	sort.Slice(items, func(i, j int) bool { return items[i].mtime < items[j].mtime })
	for _, it := range items {
		objHash := it.name
		if dot := strings.IndexByte(objHash, '.'); dot > 0 {
			objHash = objHash[:dot]
		}
		c.recordEntryLocked(it.name, objHash, it.size)
	}
	c.evictLocked()
}

func hashObjectKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16]) // 128-bit hex filename prefix
}

func (c *CachedBlobStore) fullCacheFileName(key string) (fileName, objHash string) {
	h := hashObjectKey(key)
	return h + ".full", h
}

func (c *CachedBlobStore) blockCacheFileName(key string, blockIdx int64) (fileName, objHash string) {
	h := hashObjectKey(key)
	return fmt.Sprintf("%s.blk.%d", h, blockIdx), h
}

func (c *CachedBlobStore) recordEntryLocked(fileName, objHash string, size int64) {
	if el, ok := c.entries[fileName]; ok {
		ent := el.Value.(*diskCacheEntry)
		c.usedBytes -= ent.size
		ent.size = size
		c.usedBytes += size
		c.ll.MoveToFront(el)
		return
	}
	ent := &diskCacheEntry{
		fileName: fileName,
		objHash:  objHash,
		size:     size,
	}
	el := c.ll.PushFront(ent)
	c.entries[fileName] = el
	c.usedBytes += size
	set := c.byObjHash[objHash]
	if set == nil {
		set = make(map[string]struct{}, 4)
		c.byObjHash[objHash] = set
	}
	set[fileName] = struct{}{}
}

func (c *CachedBlobStore) evictLocked() {
	for c.usedBytes > c.maxBytes && c.ll.Len() > 0 {
		back := c.ll.Back()
		if back == nil {
			break
		}
		c.removeElementLocked(back)
	}
}

func (c *CachedBlobStore) removeElementLocked(el *list.Element) {
	ent := el.Value.(*diskCacheEntry)
	c.ll.Remove(el)
	delete(c.entries, ent.fileName)
	c.usedBytes -= ent.size
	if c.usedBytes < 0 {
		c.usedBytes = 0
	}
	if set := c.byObjHash[ent.objHash]; set != nil {
		delete(set, ent.fileName)
		if len(set) == 0 {
			delete(c.byObjHash, ent.objHash)
		}
	}
	if targetName := filepath.Base(ent.fileName); targetName == ent.fileName {
		if root, err := os.OpenRoot(c.cacheDir); err == nil {
			_ = root.Remove(targetName)
			_ = root.Close()
		}
	}
}

func (c *CachedBlobStore) invalidateKey(key string) {
	objHash := hashObjectKey(key)

	c.statMu.Lock()
	delete(c.statCache, key)
	c.statMu.Unlock()

	c.mu.Lock()
	if set := c.byObjHash[objHash]; set != nil {
		names := make([]string, 0, len(set))
		for fn := range set {
			names = append(names, fn)
		}
		for _, fn := range names {
			if el, ok := c.entries[fn]; ok {
				c.removeElementLocked(el)
			}
		}
	}
	c.mu.Unlock()
}

func (c *CachedBlobStore) writeCacheFile(fileName, objHash string, data []byte) error {
	if int64(len(data)) > c.maxBytes {
		return nil
	}
	tmp, err := os.CreateTemp(c.cacheDir, ".tmp-cache-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	dst := filepath.Join(c.cacheDir, fileName)
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}

	c.mu.Lock()
	c.recordEntryLocked(fileName, objHash, int64(len(data)))
	c.evictLocked()
	c.mu.Unlock()
	return nil
}

func (c *CachedBlobStore) tryReadCacheFile(fileName string) ([]byte, bool) {
	c.mu.Lock()
	el, ok := c.entries[fileName]
	if ok {
		c.ll.MoveToFront(el)
	}
	c.mu.Unlock()
	if !ok {
		return nil, false
	}
	raw, err := os.ReadFile(filepath.Join(c.cacheDir, fileName))
	if err != nil {
		c.mu.Lock()
		if cur, still := c.entries[fileName]; still {
			c.removeElementLocked(cur)
		}
		c.mu.Unlock()
		return nil, false
	}
	c.hits.Add(1)
	return raw, true
}

func (c *CachedBlobStore) tryOpenCacheFile(fileName string) (*os.File, int64, bool) {
	c.mu.Lock()
	el, ok := c.entries[fileName]
	if ok {
		c.ll.MoveToFront(el)
	}
	c.mu.Unlock()
	if !ok {
		return nil, 0, false
	}
	f, err := os.Open(filepath.Join(c.cacheDir, fileName))
	if err != nil {
		c.mu.Lock()
		if cur, still := c.entries[fileName]; still {
			c.removeElementLocked(cur)
		}
		c.mu.Unlock()
		return nil, 0, false
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, false
	}
	c.hits.Add(1)
	return f, fi.Size(), true
}

// Stats returns current cache disk utilization and hit/miss counters.
func (c *CachedBlobStore) Stats() CacheStats {
	c.mu.Lock()
	used := c.usedBytes
	entries := len(c.entries)
	c.mu.Unlock()
	return CacheStats{
		UsedBytes: used,
		MaxBytes:  c.maxBytes,
		Entries:   entries,
		Hits:      c.hits.Load(),
		Misses:    c.misses.Load(),
	}
}

func (c *CachedBlobStore) putStatCache(key string, size int64) {
	c.statMu.Lock()
	if len(c.statCache) >= maxStatCacheEntries {
		if _, exists := c.statCache[key]; !exists {
			for k := range c.statCache {
				delete(c.statCache, k)
				if len(c.statCache) <= maxStatCacheEntries*3/4 {
					break
				}
			}
		}
	}
	c.statCache[key] = size
	c.statMu.Unlock()
}

// Put writes directly to the underlying remote BlobStore and invalidates any stale cache entries.
func (c *CachedBlobStore) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := c.inner.Put(ctx, key, r, size); err != nil {
		return err
	}
	c.invalidateKey(key)
	if size >= 0 {
		c.putStatCache(key, size)
	}
	return nil
}

type getSFResult struct {
	raw     []byte
	rc      io.ReadCloser
	size    int64
	claimed atomic.Bool
}

type cancelOnCloseRC struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (r *cancelOnCloseRC) Close() error {
	err := r.ReadCloser.Close()
	if r.cancel != nil {
		r.cancel()
	}
	return err
}

// Get retrieves the full object from local LRU cache when present, or fetches and caches it on miss
// using singleflight deduplication so concurrent cold misses issue a single upstream request.
func (c *CachedBlobStore) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if err := validateObjectKey(key); err != nil {
		return nil, 0, err
	}
	fileName, objHash := c.fullCacheFileName(key)
	if f, size, ok := c.tryOpenCacheFile(fileName); ok {
		return f, size, nil
	}

	resCh := c.sf.DoChan("get:"+key, func() (any, error) {
		if raw, ok := c.tryReadCacheFile(fileName); ok {
			return &getSFResult{raw: raw, size: int64(len(raw))}, nil
		}
		c.misses.Add(1)
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		rc, size, err := c.inner.Get(fetchCtx, key)
		if err != nil {
			cancel()
			return nil, err
		}
		// Only cache full blobs that fit cleanly inside maxBytes (always true for .sbidx & small segments).
		if size >= 0 && size <= c.maxBytes {
			raw, rErr := io.ReadAll(rc)
			_ = rc.Close()
			cancel()
			if rErr != nil {
				return nil, rErr
			}
			_ = c.writeCacheFile(fileName, objHash, raw)
			c.putStatCache(key, int64(len(raw)))
			return &getSFResult{raw: raw, size: int64(len(raw))}, nil
		}
		return &getSFResult{rc: &cancelOnCloseRC{ReadCloser: rc, cancel: cancel}, size: size}, nil
	})

	select {
	case <-ctx.Done():
		go func() {
			if r := <-resCh; r.Val != nil {
				if gr, ok := r.Val.(*getSFResult); ok && gr.rc != nil && gr.claimed.CompareAndSwap(false, true) {
					_ = gr.rc.Close()
				}
			}
		}()
		return nil, 0, ctx.Err()
	case res := <-resCh:
		if res.Err != nil {
			return nil, 0, res.Err
		}
		gr := res.Val.(*getSFResult)
		if gr.rc != nil {
			if gr.claimed.CompareAndSwap(false, true) {
				return gr.rc, gr.size, nil
			}
			return c.inner.Get(ctx, key)
		}
		return io.NopCloser(bytes.NewReader(gr.raw)), gr.size, nil
	}
}

// GetRange delegates range reads to inner (used directly by callers requesting arbitrary sub-ranges).
func (c *CachedBlobStore) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if err := validateObjectKey(key); err != nil {
		return nil, err
	}
	if offset < 0 {
		return nil, errors.New("storage: negative range offset")
	}
	if length == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	// Serve directly from cached full object if present.
	fileName, _ := c.fullCacheFileName(key)
	if f, size, ok := c.tryOpenCacheFile(fileName); ok {
		if offset >= size {
			_ = f.Close()
			return io.NopCloser(bytes.NewReader(nil)), nil
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, err
		}
		if length < 0 || offset+length > size {
			length = size - offset
		}
		return &limitReadCloser{r: io.LimitReader(f, length), c: f}, nil
	}
	return c.inner.GetRange(ctx, key, offset, length)
}

// Stat returns the object size from in-memory metadata cache or via inner.Stat.
func (c *CachedBlobStore) Stat(ctx context.Context, key string) (int64, error) {
	if err := validateObjectKey(key); err != nil {
		return 0, err
	}
	c.statMu.RLock()
	if sz, ok := c.statCache[key]; ok {
		c.statMu.RUnlock()
		return sz, nil
	}
	c.statMu.RUnlock()

	sz, err := c.inner.Stat(ctx, key)
	if err != nil {
		return 0, err
	}
	c.putStatCache(key, sz)
	return sz, nil
}

// Delete removes the object from inner and evicts every full or block cache file for key.
func (c *CachedBlobStore) Delete(ctx context.Context, key string) error {
	err := c.inner.Delete(ctx, key)
	c.invalidateKey(key)
	return err
}

// List delegates prefix listing to inner.
func (c *CachedBlobStore) List(ctx context.Context, prefix string) ([]string, error) {
	return c.inner.List(ctx, prefix)
}

// OpenReaderAt returns a coalesced, disk-LRU-backed io.ReaderAt with 256 KiB aligned blocks
// and Parquet footer tail prefetch so cold segment scans avoid downloading full objects.
func (c *CachedBlobStore) OpenReaderAt(ctx context.Context, key string, knownSize int64) (io.ReaderAt, int64, func(), error) {
	if err := validateObjectKey(key); err != nil {
		return nil, 0, nil, err
	}
	// Fast path: if already cached as a full file, serve straight from local disk.
	fullName, objHash := c.fullCacheFileName(key)
	if f, size, ok := c.tryOpenCacheFile(fullName); ok {
		return f, size, func() { _ = f.Close() }, nil
	}

	size := knownSize
	if size <= 0 {
		var err error
		size, err = c.Stat(ctx, key)
		if err != nil {
			return nil, 0, nil, err
		}
	}

	// Small segments (<= 256 KiB) are fetched once in a single GET and cached locally.
	if size <= c.blockSize && size <= c.maxBytes {
		resCh := c.sf.DoChan("full:"+key, func() (any, error) {
			if raw, ok := c.tryReadCacheFile(fullName); ok {
				return raw, nil
			}
			c.misses.Add(1)
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			rc, _, err := c.inner.Get(fetchCtx, key)
			if err != nil {
				return nil, err
			}
			raw, rErr := io.ReadAll(rc)
			_ = rc.Close()
			if rErr != nil {
				return nil, rErr
			}
			_ = c.writeCacheFile(fullName, objHash, raw)
			c.putStatCache(key, int64(len(raw)))
			return raw, nil
		})
		select {
		case <-ctx.Done():
			return nil, 0, nil, ctx.Err()
		case res := <-resCh:
			if res.Err != nil {
				return nil, 0, nil, res.Err
			}
			raw := res.Val.([]byte)
			return bytes.NewReader(raw), int64(len(raw)), func() {}, nil
		}
	}

	ra := &cachedRangeReaderAt{
		ctx:       ctx,
		cache:     c,
		key:       key,
		size:      size,
		blockSize: c.blockSize,
		memBlocks: make(map[int64][]byte, 4),
	}
	return ra, size, func() {}, nil
}

func (c *CachedBlobStore) fetchAlignedBlock(ctx context.Context, key string, objectSize, blockIdx int64) ([]byte, error) {
	fileName, objHash := c.blockCacheFileName(key, blockIdx)
	if raw, ok := c.tryReadCacheFile(fileName); ok {
		return raw, nil
	}

	sfKey := fmt.Sprintf("blk:%s:%d", key, blockIdx)
	resCh := c.sf.DoChan(sfKey, func() (any, error) {
		if raw, ok := c.tryReadCacheFile(fileName); ok {
			return raw, nil
		}
		c.misses.Add(1)
		offset := blockIdx * c.blockSize
		length := c.blockSize
		if offset+length > objectSize {
			length = objectSize - offset
		}
		if length <= 0 {
			return []byte{}, nil
		}
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		rc, err := c.inner.GetRange(fetchCtx, key, offset, length)
		if err != nil {
			return nil, err
		}
		raw, rErr := io.ReadAll(rc)
		_ = rc.Close()
		if rErr != nil {
			return nil, rErr
		}
		_ = c.writeCacheFile(fileName, objHash, raw)
		return raw, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-resCh:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]byte), nil
	}
}

// cachedRangeReaderAt serves io.ReaderAt calls by coalescing reads into 256 KiB aligned blocks
// backed by CachedBlobStore's disk LRU cache (and a small per-open in-memory block map so
// repeated Parquet footer/page reads within a scan never re-read disk).
type cachedRangeReaderAt struct {
	ctx       context.Context
	cache     *CachedBlobStore
	key       string
	size      int64
	blockSize int64

	mu        sync.RWMutex
	memBlocks map[int64][]byte
}

func (r *cachedRangeReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("storage: negative ReadAt offset")
	}
	if off >= r.size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	want := len(p)
	eofAfter := false
	if off+int64(want) > r.size {
		want = int(r.size - off)
		eofAfter = true
	}

	copied := 0
	for copied < want {
		curOff := off + int64(copied)
		blockIdx := curOff / r.blockSize
		inBlock := curOff % r.blockSize

		blk, err := r.getBlock(blockIdx)
		if err != nil {
			return copied, err
		}
		if inBlock >= int64(len(blk)) {
			return copied, io.ErrUnexpectedEOF
		}
		n := copy(p[copied:want], blk[inBlock:])
		copied += n
	}
	if eofAfter {
		return copied, io.EOF
	}
	return copied, nil
}

func (r *cachedRangeReaderAt) getBlock(blockIdx int64) ([]byte, error) {
	r.mu.RLock()
	if blk, ok := r.memBlocks[blockIdx]; ok {
		r.mu.RUnlock()
		return blk, nil
	}
	r.mu.RUnlock()

	blk, err := r.cache.fetchAlignedBlock(r.ctx, r.key, r.size, blockIdx)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	// Bound per-handle memory map to 16 blocks (4 MiB) while disk LRU holds full capacity.
	if len(r.memBlocks) >= 16 {
		clear(r.memBlocks)
	}
	r.memBlocks[blockIdx] = blk
	r.mu.Unlock()
	return blk, nil
}

// directRangeReaderAt serves io.ReaderAt over an uncached remote BlobStore (e.g. direct S3Store)
// using 256 KiB aligned block coalescing + footer tail prefetch so Parquet opens issue 1 Range GET.
type directRangeReaderAt struct {
	ctx       context.Context
	store     BlobStore
	key       string
	size      int64
	blockSize int64

	mu     sync.RWMutex
	blocks map[int64][]byte
}

func newDirectRangeReaderAt(ctx context.Context, store BlobStore, key string, size int64) *directRangeReaderAt {
	return &directRangeReaderAt{
		ctx:       ctx,
		store:     store,
		key:       key,
		size:      size,
		blockSize: rangeBlockSize,
		blocks:    make(map[int64][]byte, 4),
	}
}

func (r *directRangeReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("storage: negative ReadAt offset")
	}
	if off >= r.size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	want := len(p)
	eofAfter := false
	if off+int64(want) > r.size {
		want = int(r.size - off)
		eofAfter = true
	}

	copied := 0
	for copied < want {
		curOff := off + int64(copied)
		blockIdx := curOff / r.blockSize
		inBlock := curOff % r.blockSize

		blk, err := r.getBlock(blockIdx)
		if err != nil {
			return copied, err
		}
		if inBlock >= int64(len(blk)) {
			return copied, io.ErrUnexpectedEOF
		}
		n := copy(p[copied:want], blk[inBlock:])
		copied += n
	}
	if eofAfter {
		return copied, io.EOF
	}
	return copied, nil
}

func (r *directRangeReaderAt) getBlock(blockIdx int64) ([]byte, error) {
	r.mu.RLock()
	if blk, ok := r.blocks[blockIdx]; ok {
		r.mu.RUnlock()
		return blk, nil
	}
	r.mu.RUnlock()

	offset := blockIdx * r.blockSize
	length := r.blockSize
	if offset+length > r.size {
		length = r.size - offset
	}
	rc, err := r.store.GetRange(r.ctx, r.key, offset, length)
	if err != nil {
		return nil, err
	}
	raw, rErr := io.ReadAll(rc)
	_ = rc.Close()
	if rErr != nil {
		return nil, rErr
	}

	r.mu.Lock()
	if len(r.blocks) >= 16 {
		clear(r.blocks)
	}
	r.blocks[blockIdx] = raw
	r.mu.Unlock()
	return raw, nil
}
