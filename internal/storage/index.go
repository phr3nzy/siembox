package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/zeebo/xxh3"
)

const (
	sbidxMagic                = "SBIX"
	sbidxVersion              = uint16(1)
	sbidxVersionZstd          = uint16(2)
	sbidxHeaderSize           = 38 // v1: [magic:4][crc32c:4][version:2][numRG:4][minTS:8][maxTS:8][rowCount:8]
	sbidxZstdHeaderSize       = 14 // v2: [magic:4][crc32c:4][version:2][uncompLen:4]
	sbidxBodyHeaderSize       = 28 // [numRG:4][minTS:8][maxTS:8][rowCount:8]
	maxSBIDXUncompressedBytes = 256 << 20
	bloomBitsPerItem          = 14
	bloomNumProbes            = uint8(10)
	bloomMinBits              = 1024
	bloomSeed1                = uint64(0x9e3779b97f4a7c15)
	bloomSeed2                = uint64(0xc2b2ae3d27d4eb4f)
	maxIndexedTokenLen        = 128
)

var (
	sbidxCRCTable    = crc32.MakeTable(crc32.Castagnoli)
	sbidxZstdEncPool = sync.Pool{
		New: func() any {
			enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
			if err != nil {
				panic(fmt.Sprintf("storage: init sbidx zstd encoder: %v", err))
			}
			return enc
		},
	}
	sbidxZstdDecPool = sync.Pool{
		New: func() any {
			dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
			if err != nil {
				panic(fmt.Sprintf("storage: init sbidx zstd decoder: %v", err))
			}
			return dec
		},
	}

	indexedBloomFields = []string{
		"trace_id",
		"span_id",
		"service",
		"host",
		"user",
		"src_ip",
	}
)

type bloomFilter struct {
	k     uint8
	words []uint64
}

func newBloomFilter(expectedItems int) *bloomFilter {
	bits := expectedItems * bloomBitsPerItem
	if bits < bloomMinBits {
		bits = bloomMinBits
	}
	numWords := (bits + 63) / 64
	return &bloomFilter{
		k:     bloomNumProbes,
		words: make([]uint64, numWords),
	}
}

func (b *bloomFilter) add(val string) {
	if len(b.words) == 0 {
		return
	}
	numBits := uint64(len(b.words)) * 64
	h1 := xxh3.HashStringSeed(val, bloomSeed1)
	h2 := xxh3.HashStringSeed(val, bloomSeed2)
	if h2 == 0 {
		h2 = 1
	}
	for i := uint8(0); i < b.k; i++ {
		idx := uint64(i)
		bit := (h1 + idx*h2 + idx*idx) % numBits
		b.words[bit/64] |= 1 << (bit % 64)
	}
}

func (b *bloomFilter) mayContain(val string) bool {
	if len(b.words) == 0 {
		return false
	}
	numBits := uint64(len(b.words)) * 64
	h1 := xxh3.HashStringSeed(val, bloomSeed1)
	h2 := xxh3.HashStringSeed(val, bloomSeed2)
	if h2 == 0 {
		h2 = 1
	}
	for i := uint8(0); i < b.k; i++ {
		idx := uint64(i)
		bit := (h1 + idx*h2 + idx*idx) % numBits
		if (b.words[bit/64] & (1 << (bit % 64))) == 0 {
			return false
		}
	}
	return true
}

// SegmentIndex represents a decoded .sbidx companion file containing XXH3 Bloom filters
// and lowercase token-to-row-group posting bitsets protected by a CRC32C checksum.
type SegmentIndex struct {
	isV3         bool
	numRowGroups int
	minTS        int64
	maxTS        int64
	rowCount     int64
	blooms       map[string]*bloomFilter
	postings     map[string][]uint64
	rgMinTS      []int64
	rgMaxTS      []int64
	fieldFilters map[string]compactFilter
	rgTokens     []rgTokenFilterV3
}

func (idx *SegmentIndex) MinTS() int64      { return idx.minTS }
func (idx *SegmentIndex) MaxTS() int64      { return idx.maxTS }
func (idx *SegmentIndex) RowCount() int64   { return idx.rowCount }
func (idx *SegmentIndex) NumRowGroups() int { return idx.numRowGroups }

// MayContain checks whether val may appear in field for this segment.
// Unindexed fields return true conservatively so queries never suffer false negatives.
func (idx *SegmentIndex) MayContain(field, val string) bool {
	if idx == nil {
		return true
	}
	norm := normalizeBloomField(field)
	if idx.isV3 {
		cf, ok := idx.fieldFilters[norm]
		if !ok {
			return true
		}
		return cf.mayContainField(val)
	}
	bf, ok := idx.blooms[norm]
	if !ok {
		return true
	}
	return bf.mayContain(val)
}

// MatchingRowGroups intersects posting bitsets for all normalized lowercase alphanumeric tokens,
// returning the sorted row-group indices that may satisfy every token.
func (idx *SegmentIndex) MatchingRowGroups(tokens []string) []int {
	if idx == nil || idx.numRowGroups <= 0 {
		return nil
	}
	if idx.isV3 {
		rgs, skip := idx.MatchingRowGroupsWithTS(0, 0, tokens)
		if skip {
			return nil
		}
		return rgs
	}

	wordsPerRG := (idx.numRowGroups + 63) / 64
	combined := make([]uint64, wordsPerRG)
	for i := range combined {
		combined[i] = ^uint64(0)
	}

	tokCount := 0
	empty := false
	var tokBuf [maxIndexedTokenLen]byte
	for _, raw := range tokens {
		forEachTokenBytes(raw, &tokBuf, func(tLen int) bool {
			tokCount++
			bs, ok := idx.postings[string(tokBuf[:tLen])]
			if !ok {
				empty = true
				return false
			}
			for w := 0; w < wordsPerRG; w++ {
				var word uint64
				if w < len(bs) {
					word = bs[w]
				}
				combined[w] &= word
			}
			return true
		})
		if empty {
			return nil
		}
	}
	if tokCount == 0 {
		all := make([]int, idx.numRowGroups)
		for i := 0; i < idx.numRowGroups; i++ {
			all[i] = i
		}
		return all
	}

	var out []int
	for rg := 0; rg < idx.numRowGroups; rg++ {
		if (combined[rg/64] & (1 << (uint(rg) % 64))) != 0 {
			out = append(out, rg)
		}
	}
	return out
}

// MarshalBinary encodes SegmentIndex into the Zstd-compressed "SBIX" v2 + CRC32C binary wire format
// (falling back to uncompressed v1 if compression does not reduce size).
func (idx *SegmentIndex) MarshalBinary() ([]byte, error) {
	if idx.isV3 {
		return idx.marshalBinaryV3()
	}
	wordsPerRG := (idx.numRowGroups + 63) / 64

	fieldNames := make([]string, 0, len(idx.blooms))
	for k := range idx.blooms {
		fieldNames = append(fieldNames, k)
	}
	sort.Strings(fieldNames)

	tokNames := make([]string, 0, len(idx.postings))
	for k := range idx.postings {
		tokNames = append(tokNames, k)
	}
	sort.Strings(tokNames)

	bodySize := sbidxBodyHeaderSize + 2
	for _, f := range fieldNames {
		bf := idx.blooms[f]
		bodySize += 2 + len(f) + 1 + 4 + len(bf.words)*8
	}
	bodySize += 4 + 4
	for _, t := range tokNames {
		bodySize += 2 + len(t) + wordsPerRG*8
	}

	const prefixV1 = 10 // [magic:4][crc32c:4][version:2]
	v1Buf := make([]byte, prefixV1+sbidxBodyHeaderSize, prefixV1+bodySize)
	body := v1Buf[prefixV1:]
	binary.BigEndian.PutUint32(body[0:4], uint32(idx.numRowGroups))
	binary.BigEndian.PutUint64(body[4:12], uint64(idx.minTS))
	binary.BigEndian.PutUint64(body[12:20], uint64(idx.maxTS))
	binary.BigEndian.PutUint64(body[20:28], uint64(idx.rowCount))

	var u16 [2]byte
	var u32 [4]byte
	var u64 [8]byte

	binary.BigEndian.PutUint16(u16[:], uint16(len(fieldNames)))
	v1Buf = append(v1Buf, u16[:]...)

	for _, f := range fieldNames {
		bf := idx.blooms[f]
		binary.BigEndian.PutUint16(u16[:], uint16(len(f)))
		v1Buf = append(v1Buf, u16[:]...)
		v1Buf = append(v1Buf, f...)
		v1Buf = append(v1Buf, bf.k)
		binary.BigEndian.PutUint32(u32[:], uint32(len(bf.words)))
		v1Buf = append(v1Buf, u32[:]...)
		for _, w := range bf.words {
			binary.BigEndian.PutUint64(u64[:], w)
			v1Buf = append(v1Buf, u64[:]...)
		}
	}

	binary.BigEndian.PutUint32(u32[:], uint32(wordsPerRG))
	v1Buf = append(v1Buf, u32[:]...)
	binary.BigEndian.PutUint32(u32[:], uint32(len(tokNames)))
	v1Buf = append(v1Buf, u32[:]...)

	for _, t := range tokNames {
		bs := idx.postings[t]
		binary.BigEndian.PutUint16(u16[:], uint16(len(t)))
		v1Buf = append(v1Buf, u16[:]...)
		v1Buf = append(v1Buf, t...)
		for w := 0; w < wordsPerRG; w++ {
			var word uint64
			if w < len(bs) {
				word = bs[w]
			}
			binary.BigEndian.PutUint64(u64[:], word)
			v1Buf = append(v1Buf, u64[:]...)
		}
	}

	rawBody := v1Buf[prefixV1:]
	zstdOut := make([]byte, sbidxZstdHeaderSize, sbidxZstdHeaderSize+len(rawBody)/2+64)
	enc := sbidxZstdEncPool.Get().(*zstd.Encoder)
	zstdOut = enc.EncodeAll(rawBody, zstdOut)
	sbidxZstdEncPool.Put(enc)
	if len(zstdOut) < len(v1Buf) {
		copy(zstdOut[0:4], sbidxMagic)
		binary.BigEndian.PutUint16(zstdOut[8:10], sbidxVersionZstd)
		binary.BigEndian.PutUint32(zstdOut[10:14], uint32(len(rawBody)))
		crc := crc32.Checksum(zstdOut[8:], sbidxCRCTable)
		binary.BigEndian.PutUint32(zstdOut[4:8], crc)
		return zstdOut, nil
	}

	copy(v1Buf[0:4], sbidxMagic)
	binary.BigEndian.PutUint16(v1Buf[8:10], sbidxVersion)
	crc := crc32.Checksum(v1Buf[8:], sbidxCRCTable)
	binary.BigEndian.PutUint32(v1Buf[4:8], crc)
	return v1Buf, nil
}

// UnmarshalSegmentIndex validates magic + CRC32C and decodes a v1 (uncompressed) or v2 (Zstd) .sbidx payload.
func UnmarshalSegmentIndex(data []byte) (*SegmentIndex, error) {
	if len(data) < sbidxZstdHeaderSize+4 {
		return nil, errors.New("storage: sbidx payload too short")
	}
	if string(data[0:4]) != sbidxMagic {
		return nil, errors.New("storage: invalid sbidx magic")
	}
	wantCRC := binary.BigEndian.Uint32(data[4:8])
	gotCRC := crc32.Checksum(data[8:], sbidxCRCTable)
	if gotCRC != wantCRC {
		return nil, fmt.Errorf("storage: sbidx crc32c mismatch: got %#x, want %#x", gotCRC, wantCRC)
	}
	ver := binary.BigEndian.Uint16(data[8:10])
	switch ver {
	case sbidxVersion:
		if len(data) < sbidxHeaderSize+10 {
			return nil, errors.New("storage: sbidx payload too short")
		}
		return unmarshalSegmentIndexBody(data[10:])
	case sbidxVersionZstd:
		uncompLen := binary.BigEndian.Uint32(data[10:14])
		if uncompLen < sbidxBodyHeaderSize+10 || uncompLen > maxSBIDXUncompressedBytes {
			return nil, fmt.Errorf("storage: invalid sbidx uncompressed length %d", uncompLen)
		}
		dec := sbidxZstdDecPool.Get().(*zstd.Decoder)
		body, err := dec.DecodeAll(data[14:], make([]byte, 0, uncompLen))
		sbidxZstdDecPool.Put(dec)
		if err != nil {
			return nil, fmt.Errorf("storage: decompress sbidx: %w", err)
		}
		if len(body) != int(uncompLen) {
			return nil, fmt.Errorf("storage: sbidx uncompressed length mismatch: got %d, want %d", len(body), uncompLen)
		}
		return unmarshalSegmentIndexBody(body)
	case sbidxVersionV3:
		return unmarshalSegmentIndexV3(data)
	default:
		return nil, fmt.Errorf("storage: unsupported sbidx version %d", ver)
	}
}

func unmarshalSegmentIndexBody(body []byte) (*SegmentIndex, error) {
	if len(body) < sbidxBodyHeaderSize+10 {
		return nil, errors.New("storage: sbidx body too short")
	}
	numRG := int(binary.BigEndian.Uint32(body[0:4]))
	minTS := int64(binary.BigEndian.Uint64(body[4:12]))
	maxTS := int64(binary.BigEndian.Uint64(body[12:20]))
	rowCount := int64(binary.BigEndian.Uint64(body[20:28]))

	off := sbidxBodyHeaderSize
	if off+2 > len(body) {
		return nil, errors.New("storage: truncated sbidx bloom count")
	}
	numBlooms := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2

	blooms := make(map[string]*bloomFilter, numBlooms)
	for i := 0; i < numBlooms; i++ {
		if off+2 > len(body) {
			return nil, errors.New("storage: truncated sbidx bloom field len")
		}
		fLen := int(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		if off+fLen+5 > len(body) {
			return nil, errors.New("storage: truncated sbidx bloom header")
		}
		field := string(body[off : off+fLen])
		off += fLen
		k := body[off]
		off++
		numWords := int(binary.BigEndian.Uint32(body[off : off+4]))
		off += 4
		if numWords < 0 || off+numWords*8 > len(body) {
			return nil, errors.New("storage: truncated sbidx bloom words")
		}
		words := make([]uint64, numWords)
		for w := 0; w < numWords; w++ {
			words[w] = binary.BigEndian.Uint64(body[off : off+8])
			off += 8
		}
		blooms[field] = &bloomFilter{k: k, words: words}
	}

	if off+8 > len(body) {
		return nil, errors.New("storage: truncated sbidx postings header")
	}
	wordsPerRG := int(binary.BigEndian.Uint32(body[off : off+4]))
	off += 4
	numTokens := int(binary.BigEndian.Uint32(body[off : off+4]))
	off += 4

	var postingSlab []uint64
	if numTokens > 0 && wordsPerRG > 0 && numTokens <= (len(body)-off)/(2+wordsPerRG*8)+1 {
		postingSlab = make([]uint64, numTokens*wordsPerRG)
	}
	postings := make(map[string][]uint64, numTokens)
	for i := 0; i < numTokens; i++ {
		if off+2 > len(body) {
			return nil, errors.New("storage: truncated sbidx token len")
		}
		tLen := int(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		if off+tLen+wordsPerRG*8 > len(body) {
			return nil, errors.New("storage: truncated sbidx token bitset")
		}
		tok := string(body[off : off+tLen])
		off += tLen
		var bs []uint64
		if wordsPerRG > 0 {
			if (i+1)*wordsPerRG <= len(postingSlab) {
				bs = postingSlab[i*wordsPerRG : (i+1)*wordsPerRG]
			} else {
				bs = make([]uint64, wordsPerRG)
			}
			for w := 0; w < wordsPerRG; w++ {
				bs[w] = binary.BigEndian.Uint64(body[off : off+8])
				off += 8
			}
		}
		postings[tok] = bs
	}

	return &SegmentIndex{
		numRowGroups: numRG,
		minTS:        minTS,
		maxTS:        maxTS,
		rowCount:     rowCount,
		blooms:       blooms,
		postings:     postings,
	}, nil
}

// asciiLowerAlnum maps each ASCII byte to its lowercase alphanumeric value, or 0 for delimiters.
var asciiLowerAlnum = func() [128]byte {
	var t [128]byte
	for c := byte('a'); c <= 'z'; c++ {
		t[c] = c
	}
	for c := byte('A'); c <= 'Z'; c++ {
		t[c] = c + ('a' - 'A')
	}
	for c := byte('0'); c <= '9'; c++ {
		t[c] = c
	}
	return t
}()

// Tokenize splits text into lowercase alphanumeric tokens using a single contiguous backing slab.
func Tokenize(s string) []string {
	n := len(s)
	if n == 0 {
		return nil
	}
	type span struct{ start, end int }
	var stackSpans [32]span
	spans := stackSpans[:0]
	var stackPacked [256]byte
	var packed []byte
	if n <= len(stackPacked) {
		packed = stackPacked[:n]
	} else {
		packed = make([]byte, n)
	}

	pLen := 0
	pos := 0
	for pos < n {
		// Skip ASCII delimiters.
		for pos < n {
			c := s[pos]
			if c >= 0x80 {
				packed = packed[:pLen]
				goto unicodeFallback
			}
			if asciiLowerAlnum[c] != 0 {
				break
			}
			pos++
		}
		if pos >= n {
			break
		}
		tokStart := pos
		st := pLen
		tLen := 0
		for pos < n {
			c := s[pos]
			if c >= 0x80 {
				packed = packed[:st]
				pos = tokStart
				goto unicodeFallback
			}
			lc := asciiLowerAlnum[c]
			if lc == 0 {
				break
			}
			if tLen < maxIndexedTokenLen {
				packed[pLen] = lc
				pLen++
			}
			tLen++
			pos++
		}
		if tLen > 0 && tLen <= maxIndexedTokenLen {
			spans = append(spans, span{st, pLen})
		} else {
			pLen = st
		}
	}
	packed = packed[:pLen]
	goto buildOut

unicodeFallback:
	{
		var buf [maxIndexedTokenLen]byte
		for pos < n {
			utLen, uNext := nextTokenUnicode(s, pos, &buf)
			pos = uNext
			if utLen == 0 {
				break
			}
			st := len(packed)
			packed = append(packed, buf[:utLen]...)
			spans = append(spans, span{st, len(packed)})
		}
	}

buildOut:
	if len(spans) == 0 {
		return nil
	}
	packedStr := string(packed)
	out := make([]string, len(spans))
	for i, sp := range spans {
		out[i] = packedStr[sp.start:sp.end]
	}
	return out
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// nextTokenASCII extracts the next lowercase ASCII alphanumeric token (len <= maxIndexedTokenLen)
// from s[pos:] into caller-owned buf without heap escapes. If any non-ASCII byte is encountered,
// unicodeStart >= 0 points to the start of the current token so the caller can fall back to Unicode.
func nextTokenASCII(s string, pos int, buf *[maxIndexedTokenLen]byte) (tokLen int, nextPos int, unicodeStart int) {
	n := len(s)
	for pos < n {
		// Skip ASCII delimiters.
		for pos < n {
			c := s[pos]
			if c >= 0x80 {
				return 0, pos, pos
			}
			if isASCIIAlnum(c) {
				break
			}
			pos++
		}
		if pos >= n {
			return 0, n, -1
		}
		tokStart := pos
		tLen := 0
		for pos < n {
			c := s[pos]
			if c >= 0x80 {
				return 0, pos, tokStart
			}
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				if tLen < maxIndexedTokenLen {
					buf[tLen] = c
				}
				tLen++
				pos++
			} else if c >= 'A' && c <= 'Z' {
				if tLen < maxIndexedTokenLen {
					buf[tLen] = c + ('a' - 'A')
				}
				tLen++
				pos++
			} else {
				break
			}
		}
		if tLen > 0 && tLen <= maxIndexedTokenLen {
			return tLen, pos, -1
		}
		// Oversized token: skip and look for next token.
	}
	return 0, n, -1
}

// nextTokenASCIIZeroCopy returns a substring of s directly when the token is already lowercase ASCII,
// avoiding copying or allocating a fresh string in buf.
func nextTokenASCIIZeroCopy(s string, pos int, buf *[maxIndexedTokenLen]byte) (tok string, tLen int, nextPos int, uniStart int) {
	n := len(s)
	for pos < n {
		for pos < n {
			c := s[pos]
			if c >= 0x80 {
				return "", 0, pos, pos
			}
			if isASCIIAlnum(c) {
				break
			}
			pos++
		}
		if pos >= n {
			return "", 0, n, -1
		}
		tokStart := pos
		hasUpper := false
		l := 0
		for pos < n {
			c := s[pos]
			if c >= 0x80 {
				return "", 0, pos, tokStart
			}
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				if l < maxIndexedTokenLen {
					buf[l] = c
				}
				l++
				pos++
			} else if c >= 'A' && c <= 'Z' {
				hasUpper = true
				if l < maxIndexedTokenLen {
					buf[l] = c + ('a' - 'A')
				}
				l++
				pos++
			} else {
				break
			}
		}
		if l > 0 && l <= maxIndexedTokenLen {
			if !hasUpper {
				return s[tokStart:pos], l, pos, -1
			}
			return "", l, pos, -1
		}
	}
	return "", 0, n, -1
}

// forEachTokenString iterates lowercase alphanumeric tokens from s. When the token is already
// lowercase ASCII, tok is a zero-alloc substring of s; otherwise buf[:tLen] holds the lowercased bytes.
func forEachTokenString(s string, buf *[maxIndexedTokenLen]byte, fn func(tok string, tLen int) bool) {
	if s == "" {
		return
	}
	pos := 0
	for pos < len(s) {
		tok, tLen, nextPos, uniStart := nextTokenASCIIZeroCopy(s, pos, buf)
		if uniStart >= 0 {
			uPos := uniStart
			for uPos < len(s) {
				utLen, uNext := nextTokenUnicode(s, uPos, buf)
				uPos = uNext
				if utLen == 0 {
					return
				}
				if !fn("", utLen) {
					return
				}
			}
			return
		}
		pos = nextPos
		if tLen == 0 {
			return
		}
		if !fn(tok, tLen) {
			return
		}
	}
}

// forEachTokenBytes iterates lowercase alphanumeric tokens into caller-owned buf with zero heap escapes.
// Callback receives the token length in buf[:tokLen] and returns false to stop early.
func forEachTokenBytes(s string, buf *[maxIndexedTokenLen]byte, fn func(tokLen int) bool) {
	if s == "" {
		return
	}
	pos := 0
	for pos < len(s) {
		tLen, nextPos, uniStart := nextTokenASCII(s, pos, buf)
		if uniStart >= 0 {
			uPos := uniStart
			for uPos < len(s) {
				utLen, uNext := nextTokenUnicode(s, uPos, buf)
				uPos = uNext
				if utLen == 0 {
					return
				}
				if !fn(utLen) {
					return
				}
			}
			return
		}
		pos = nextPos
		if tLen == 0 {
			return
		}
		if !fn(tLen) {
			return
		}
	}
}

// textHasToken reports whether s contains the normalized lowercase token tok with exact token boundaries.
// On ASCII inputs it executes in O(len(s)) with zero allocations and zero scratch buffers.
func textHasToken(s, lowerTok string, tokASCII bool) bool {
	if s == "" || lowerTok == "" {
		return false
	}
	if tokASCII && isASCIIString(s) {
		n := len(lowerTok)
		if len(s) < n {
			return false
		}
		c0 := lowerTok[0]
		limit := len(s) - n
		for i := 0; i <= limit; i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != c0 {
				continue
			}
			// Must start on a non-alphanumeric boundary.
			if i > 0 && isASCIIAlnum(s[i-1]) {
				continue
			}
			// Must end on a non-alphanumeric boundary.
			if i+n < len(s) && isASCIIAlnum(s[i+n]) {
				continue
			}
			matched := true
			for j := 1; j < n; j++ {
				cj := s[i+j]
				if cj >= 'A' && cj <= 'Z' {
					cj += 'a' - 'A'
				}
				if cj != lowerTok[j] {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
		return false
	}
	var buf [maxIndexedTokenLen]byte
	pos := 0
	for pos < len(s) {
		tLen, nextPos := nextTokenUnicode(s, pos, &buf)
		pos = nextPos
		if tLen == 0 {
			break
		}
		if string(buf[:tLen]) == lowerTok {
			return true
		}
	}
	return false
}

// nextTokenUnicode extracts the next lowercase Unicode letter/digit token (len <= maxIndexedTokenLen)
// from s[pos:] into caller-owned buf without heap escapes.
func nextTokenUnicode(s string, pos int, buf *[maxIndexedTokenLen]byte) (tokLen int, nextPos int) {
	var tmp [4]byte
	n := len(s)
	for pos < n {
		for pos < n {
			r, sz := utf8.DecodeRuneInString(s[pos:])
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				break
			}
			pos += sz
		}
		if pos >= n {
			return 0, n
		}
		tLen := 0
		overflow := false
		for pos < n {
			r, sz := utf8.DecodeRuneInString(s[pos:])
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				break
			}
			pos += sz
			lr := unicode.ToLower(r)
			if lr < 0x80 {
				if !overflow && tLen < maxIndexedTokenLen {
					buf[tLen] = byte(lr)
					tLen++
				} else {
					overflow = true
				}
			} else {
				rl := utf8EncodeRune(tmp[:], lr)
				if !overflow && tLen+rl <= maxIndexedTokenLen {
					copy(buf[tLen:], tmp[:rl])
					tLen += rl
				} else {
					overflow = true
				}
			}
		}
		if tLen > 0 && !overflow {
			return tLen, pos
		}
	}
	return 0, n
}

func utf8EncodeRune(p []byte, r rune) int {
	switch {
	case r <= 0x7F:
		p[0] = byte(r)
		return 1
	case r <= 0x7FF:
		p[0] = 0xC0 | byte(r>>6)
		p[1] = 0x80 | byte(r&0x3F)
		return 2
	case r <= 0xFFFF:
		p[0] = 0xE0 | byte(r>>12)
		p[1] = 0x80 | byte((r>>6)&0x3F)
		p[2] = 0x80 | byte(r&0x3F)
		return 3
	default:
		p[0] = 0xF0 | byte(r>>18)
		p[1] = 0x80 | byte((r>>12)&0x3F)
		p[2] = 0x80 | byte((r>>6)&0x3F)
		p[3] = 0x80 | byte(r&0x3F)
		return 4
	}
}

func normalizeBloomField(field string) string {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "trace_id", "traceid":
		return "trace_id"
	case "span_id", "spanid":
		return "span_id"
	case "service", "service.name":
		return "service"
	case "host", "host.name":
		return "host"
	case "user", "user.name", "suser", "duser", "username":
		return "user"
	case "src_ip", "src", "source.ip", "client.address":
		return "src_ip"
	default:
		return strings.ToLower(strings.TrimSpace(field))
	}
}

var userAttrKeys = []string{"user", "user.name", "suser", "duser", "username"}
var srcIPAttrKeys = []string{"src_ip", "src", "source.ip", "client.address"}

type indexBuilder struct {
	numRowGroups int
	wordsPerRG   int
	minTS        int64
	maxTS        int64
	rowCount     int64
	bloomValues  map[string]map[string]struct{}
	postings     map[string][]uint64
	tokBuf       [maxIndexedTokenLen]byte
	bitSlab      []uint64
}

func newIndexBuilder(numRowGroups int) *indexBuilder {
	if numRowGroups <= 0 {
		numRowGroups = 1
	}
	wordsPerRG := (numRowGroups + 63) / 64
	bv := make(map[string]map[string]struct{}, len(indexedBloomFields))
	for _, f := range indexedBloomFields {
		bv[f] = make(map[string]struct{}, 64)
	}
	return &indexBuilder{
		numRowGroups: numRowGroups,
		wordsPerRG:   wordsPerRG,
		bloomValues:  bv,
		postings:     make(map[string][]uint64, 512),
	}
}

func (b *indexBuilder) allocBitset() []uint64 {
	if len(b.bitSlab) < b.wordsPerRG {
		chunk := max(b.wordsPerRG*256, 256)
		b.bitSlab = make([]uint64, chunk)
	}
	bs := b.bitSlab[:b.wordsPerRG:b.wordsPerRG]
	b.bitSlab = b.bitSlab[b.wordsPerRG:]
	return bs
}

func (b *indexBuilder) observeTS(ts int64) {
	if b.rowCount == 0 || ts < b.minTS {
		b.minTS = ts
	}
	if b.rowCount == 0 || ts > b.maxTS {
		b.maxTS = ts
	}
	b.rowCount++
}

func (b *indexBuilder) addBloom(field, val string) {
	b.bloomValues[field][val] = struct{}{}
}

func (b *indexBuilder) addTokenBytes(wordIdx int, bitMask uint64, tok []byte) {
	bs := b.postings[string(tok)]
	if bs == nil {
		bs = b.allocBitset()
		b.postings[string(tok)] = bs
	}
	bs[wordIdx] |= bitMask
}

func (b *indexBuilder) addTokensFromText(rgIdx int, text string) {
	if text == "" {
		return
	}
	wordIdx := rgIdx / 64
	bitMask := uint64(1) << (uint(rgIdx) % 64)
	forEachTokenBytes(text, &b.tokBuf, func(tLen int) bool {
		b.addTokenBytes(wordIdx, bitMask, b.tokBuf[:tLen])
		return true
	})
}

func (b *indexBuilder) addAttrs(rgIdx int, attrs map[string]string) {
	var addedUser, addedIP bool
	for _, k := range userAttrKeys {
		if v, ok := attrs[k]; ok {
			b.addBloom("user", v)
			addedUser = true
		}
	}
	if !addedUser {
		b.addBloom("user", "")
	}
	for _, k := range srcIPAttrKeys {
		if v, ok := attrs[k]; ok {
			b.addBloom("src_ip", v)
			addedIP = true
		}
	}
	if !addedIP {
		b.addBloom("src_ip", "")
	}
	if v, ok := attrs["service.name"]; ok && v != "" {
		b.addBloom("service", v)
	}
	if v, ok := attrs["service"]; ok && v != "" {
		b.addBloom("service", v)
	}
	if v, ok := attrs["host.name"]; ok && v != "" {
		b.addBloom("host", v)
	}
	if v, ok := attrs["host"]; ok && v != "" {
		b.addBloom("host", v)
	}
	for k, v := range attrs {
		b.addTokensFromText(rgIdx, k)
		b.addTokensFromText(rgIdx, v)
	}
}

func (b *indexBuilder) addLog(rgIdx int, r *model.LogRecord) {
	b.observeTS(r.Timestamp)
	b.addBloom("trace_id", r.TraceID)
	b.addBloom("span_id", r.SpanID)
	b.addBloom("service", r.Service)
	b.addBloom("host", r.Host)
	b.addAttrs(rgIdx, r.Attrs)

	b.addTokensFromText(rgIdx, r.Severity)
	b.addTokensFromText(rgIdx, r.Service)
	b.addTokensFromText(rgIdx, r.Host)
	b.addTokensFromText(rgIdx, r.Body)
}

func (b *indexBuilder) addSpan(rgIdx int, r *model.SpanRecord) {
	b.observeTS(r.Timestamp)
	b.addBloom("trace_id", r.TraceID)
	b.addBloom("span_id", r.SpanID)
	b.addBloom("service", r.Service)
	b.addBloom("host", r.Host)
	b.addAttrs(rgIdx, r.Attrs)

	b.addTokensFromText(rgIdx, r.Service)
	b.addTokensFromText(rgIdx, r.Operation)
	b.addTokensFromText(rgIdx, r.Kind)
	b.addTokensFromText(rgIdx, r.StatusCode)
	b.addTokensFromText(rgIdx, r.StatusMsg)
	b.addTokensFromText(rgIdx, r.Host)
	for i := range r.Events {
		b.addTokensFromText(rgIdx, r.Events[i].Name)
		for k, v := range r.Events[i].Attrs {
			b.addTokensFromText(rgIdx, k)
			b.addTokensFromText(rgIdx, v)
		}
	}
}

func (b *indexBuilder) addMetric(rgIdx int, r *model.MetricPoint) {
	b.observeTS(r.Timestamp)
	b.addBloom("trace_id", r.ExemplarTraceID)
	b.addBloom("span_id", r.ExemplarSpanID)
	b.addBloom("service", r.Service)
	b.addBloom("host", r.Host)
	b.addAttrs(rgIdx, r.Attrs)

	b.addTokensFromText(rgIdx, r.Name)
	b.addTokensFromText(rgIdx, r.Kind)
	b.addTokensFromText(rgIdx, r.Service)
	b.addTokensFromText(rgIdx, r.Host)
}

func (b *indexBuilder) build() *SegmentIndex {
	blooms := make(map[string]*bloomFilter, len(b.bloomValues))
	for field, set := range b.bloomValues {
		bf := newBloomFilter(len(set))
		for val := range set {
			bf.add(val)
		}
		blooms[field] = bf
	}
	return &SegmentIndex{
		numRowGroups: b.numRowGroups,
		minTS:        b.minTS,
		maxTS:        b.maxTS,
		rowCount:     b.rowCount,
		blooms:       blooms,
		postings:     b.postings,
	}
}
