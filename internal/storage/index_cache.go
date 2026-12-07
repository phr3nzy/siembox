package storage

import (
	"container/list"
	"os"
	"sync"
)

const defaultSBIDXCacheBytes = 64 << 20 // 64 MiB

type sbidxCacheEntry struct {
	key       string
	idx       *SegmentIndex
	approxB   int64
	localPath string
	fileSize  int64
	modTimeNS int64
}

// sbidxLRU is a thread-safe byte-bounded LRU cache for decoded .sbidx SegmentIndex files.
type sbidxLRU struct {
	mu       sync.Mutex
	maxBytes int64
	curBytes int64
	ll       *list.List
	items    map[string]*list.Element
}

func newSBIDXLRU(maxBytes int64) *sbidxLRU {
	if maxBytes <= 0 {
		maxBytes = defaultSBIDXCacheBytes
	}
	return &sbidxLRU{
		maxBytes: maxBytes,
		ll:       list.New(),
		items:    make(map[string]*list.Element),
	}
}

func (c *sbidxLRU) Get(key string) (*SegmentIndex, bool) {
	if c == nil || key == "" {
		return nil, false
	}
	c.mu.Lock()
	el, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	entry := el.Value.(*sbidxCacheEntry)
	localPath := entry.localPath
	fileSize := entry.fileSize
	modTimeNS := entry.modTimeNS
	idx := entry.idx
	c.ll.MoveToFront(el)
	c.mu.Unlock()

	// For local filesystem blobs, validate size & mtime via cheap stat so out-of-band
	// corruption or deletion falls back cleanly without serving stale entries.
	if localPath != "" {
		fi, err := os.Stat(localPath)
		if err != nil || fi.Size() != fileSize || fi.ModTime().UnixNano() != modTimeNS {
			c.Delete(key)
			return nil, false
		}
	}
	return idx, true
}

func (c *sbidxLRU) Put(key string, idx *SegmentIndex, approxB int64, localPath string, fileSize, modTimeNS int64) {
	if c == nil || key == "" || idx == nil {
		return
	}
	if approxB <= 0 {
		approxB = 4096
	}
	if approxB > c.maxBytes {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		old := el.Value.(*sbidxCacheEntry)
		c.curBytes -= old.approxB
		old.idx = idx
		old.approxB = approxB
		old.localPath = localPath
		old.fileSize = fileSize
		old.modTimeNS = modTimeNS
		c.curBytes += approxB
		c.ll.MoveToFront(el)
	} else {
		el = c.ll.PushFront(&sbidxCacheEntry{
			key:       key,
			idx:       idx,
			approxB:   approxB,
			localPath: localPath,
			fileSize:  fileSize,
			modTimeNS: modTimeNS,
		})
		c.items[key] = el
		c.curBytes += approxB
	}
	for c.curBytes > c.maxBytes && c.ll.Len() > 0 {
		back := c.ll.Back()
		if back == nil {
			break
		}
		ev := back.Value.(*sbidxCacheEntry)
		c.ll.Remove(back)
		delete(c.items, ev.key)
		c.curBytes -= ev.approxB
	}
}

func (c *sbidxLRU) Delete(key string) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		ev := el.Value.(*sbidxCacheEntry)
		c.ll.Remove(el)
		delete(c.items, key)
		c.curBytes -= ev.approxB
	}
	c.mu.Unlock()
}

func estimateSegmentIndexBytes(idx *SegmentIndex) int64 {
	if idx == nil {
		return 0
	}
	var total int64 = 256
	if idx.isV3 {
		total += int64(len(idx.rgMinTS)+len(idx.rgMaxTS)) * 8
		for k := range idx.fieldFilters {
			cf := idx.fieldFilters[k]
			total += int64(len(k)+32) + cf.approxBytes()
		}
		for i := range idx.rgTokens {
			rt := &idx.rgTokens[i]
			total += 32 + rt.word.approxBytes() + rt.numHex.approxBytes()
		}
		return total
	}
	for k, bf := range idx.blooms {
		total += int64(len(k)+48) + int64(len(bf.words))*8
	}
	wordsPerRG := int64((idx.numRowGroups + 63) / 64)
	for k := range idx.postings {
		total += int64(len(k)+32) + wordsPerRG*8
	}
	return total
}
