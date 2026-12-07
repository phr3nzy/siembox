package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"slices"
	"sort"
	"strconv"
	"sync"

	"github.com/klauspost/compress/zstd"
	"github.com/zeebo/xxh3"
)

const (
	sbidxVersionV3      = uint16(3)
	sbidxV3HeaderSize   = 15 // [magic:4][crc32c:4][version:2][flags:1][uncompLen:4]
	sbidxV3ExactMax     = 64
	sbidxV3WordCap      = 16384
	sbidxV3NumHexCap    = 4096
	filterModeEmpty     = uint8(0)
	filterModeExact     = uint8(1)
	filterModeSBF       = uint8(2)
	filterModeFuse8     = uint8(3)
	sbidxV3FlagZstd     = byte(1 << 0)
	sbidxV3RGWordOver   = byte(1 << 0)
	sbidxV3RGNumHexOver = byte(1 << 1)
)

type compactFilter struct {
	hasEmpty bool
	mode     uint8
	exact    []string
	sbf      *splitBlockBloom
	fuse     *binaryFuse8
}

func (f *compactFilter) approxBytes() int64 {
	total := int64(64)
	for _, s := range f.exact {
		total += int64(len(s) + 16)
	}
	if f.sbf != nil {
		total += int64(len(f.sbf.words)) * 4
	}
	if f.fuse != nil {
		total += int64(len(f.fuse.fingerprints)) + 32
	}
	return total
}

func (f *compactFilter) mayContainField(val string) bool {
	if val == "" {
		return f.hasEmpty
	}
	return f.mayContainToken(val)
}

func (f *compactFilter) mayContainToken(val string) bool {
	switch f.mode {
	case filterModeEmpty:
		return false
	case filterModeExact:
		idx := sort.SearchStrings(f.exact, val)
		return idx < len(f.exact) && f.exact[idx] == val
	case filterModeSBF:
		return f.sbf.mayContainString(val)
	case filterModeFuse8:
		return f.fuse.mayContainString(val)
	default:
		return true
	}
}

func buildCompactFilterFromSet(set map[string]struct{}, hasEmpty, preferFuse bool, hashScratch *[]uint64) compactFilter {
	n := len(set)
	if n == 0 {
		return compactFilter{hasEmpty: hasEmpty, mode: filterModeEmpty}
	}
	if n <= sbidxV3ExactMax {
		exact := make([]string, 0, n)
		for k := range set {
			exact = append(exact, k)
		}
		sort.Strings(exact)
		return compactFilter{hasEmpty: hasEmpty, mode: filterModeExact, exact: exact}
	}
	if preferFuse {
		hashes := (*hashScratch)[:0]
		if cap(hashes) < n {
			hashes = make([]uint64, 0, n)
		}
		for k := range set {
			hashes = append(hashes, xxh3.HashStringSeed(k, sbfSeed1))
		}
		slices.Sort(hashes)
		// Deduplicate in case of 64-bit hash collision (Binary Fuse requires unique hashes).
		w := 0
		for i := range hashes {
			if i == 0 || hashes[i] != hashes[w-1] {
				hashes[w] = hashes[i]
				w++
			}
		}
		hashes = hashes[:w]
		*hashScratch = hashes
		if fuse := buildBinaryFuse8(hashes); fuse != nil {
			return compactFilter{hasEmpty: hasEmpty, mode: filterModeFuse8, fuse: fuse}
		}
	}
	sbf := newSplitBlockBloom(n)
	for k := range set {
		sbf.addString(k)
	}
	return compactFilter{hasEmpty: hasEmpty, mode: filterModeSBF, sbf: sbf}
}

func appendCompactFilterPayload(dst []byte, f *compactFilter) []byte {
	switch f.mode {
	case filterModeEmpty:
		return dst
	case filterModeExact:
		dst = binary.AppendUvarint(dst, uint64(len(f.exact)))
		for _, s := range f.exact {
			dst = binary.AppendUvarint(dst, uint64(len(s)))
			dst = append(dst, s...)
		}
		return dst
	case filterModeSBF:
		return f.sbf.appendBinary(dst)
	case filterModeFuse8:
		return f.fuse.appendBinary(dst)
	default:
		return dst
	}
}

func decodeCompactFilterPayload(b []byte, mode uint8, hasEmpty bool) (compactFilter, int, error) {
	cf := compactFilter{hasEmpty: hasEmpty, mode: mode}
	switch mode {
	case filterModeEmpty:
		return cf, 0, nil
	case filterModeExact:
		cnt, n := binary.Uvarint(b)
		if n <= 0 || cnt > sbidxV3ExactMax*2 {
			return cf, 0, errors.New("storage: corrupt sbidx v3 exact filter count")
		}
		off := n
		exact := make([]string, int(cnt))
		for i := range exact {
			slen, sn := binary.Uvarint(b[off:])
			if sn <= 0 || slen > uint64(len(b)-off-sn) {
				return cf, 0, errors.New("storage: corrupt sbidx v3 exact string")
			}
			off += sn
			exact[i] = string(b[off : off+int(slen)])
			off += int(slen)
		}
		cf.exact = exact
		return cf, off, nil
	case filterModeSBF:
		sbf, n, ok := decodeSplitBlockBloom(b)
		if !ok {
			return cf, 0, errors.New("storage: corrupt sbidx v3 sbf filter")
		}
		cf.sbf = sbf
		return cf, n, nil
	case filterModeFuse8:
		fuse, n, ok := decodeBinaryFuse8(b)
		if !ok {
			return cf, 0, errors.New("storage: corrupt sbidx v3 fuse8 filter")
		}
		cf.fuse = fuse
		return cf, n, nil
	default:
		return cf, 0, fmt.Errorf("storage: unsupported sbidx v3 filter mode %d", mode)
	}
}

type rgTokenFilterV3 struct {
	wordOverflow   bool
	numHexOverflow bool
	word           compactFilter
	numHex         compactFilter
}

func isNumHexToken(tok []byte) bool {
	if len(tok) == 0 {
		return false
	}
	for _, c := range tok {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isNumHexTokenString(tok string) bool {
	if len(tok) == 0 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

type indexBuilderV3 struct {
	numRowGroups int
	preferFuse   bool
	minTS        int64
	maxTS        int64
	rowCount     int64

	rgMinTS []int64
	rgMaxTS []int64
	rgRows  []int64

	fieldHasEmpty map[string]bool
	fieldSets     map[string]map[string]struct{}

	rgTokens       []rgTokenFilterV3
	curRG          int
	curWordSet     map[string]struct{}
	curNumHexSet   map[string]struct{}
	curWordOver    bool
	curNumHexOver  bool
	tokBuf         [maxIndexedTokenLen]byte
	numBuf         [32]byte
	hashScratch    []uint64
}

var indexBuilderV3Pool = sync.Pool{
	New: func() any {
		return newIndexBuilderV3(1, false)
	},
}

func acquireIndexBuilderV3(numRowGroups int, preferFuse bool) *indexBuilderV3 {
	b := indexBuilderV3Pool.Get().(*indexBuilderV3)
	b.reset(numRowGroups, preferFuse)
	return b
}

func releaseIndexBuilderV3(b *indexBuilderV3) {
	if b == nil {
		return
	}
	// Clear fieldSets & rgTokens slice references so SegmentIndex slices can be GC'd independently.
	for f, set := range b.fieldSets {
		if len(set) > 32768 {
			// Cap retained map size so giant outlier segments don't bloat pool.
			b.fieldSets[f] = make(map[string]struct{}, 64)
		} else {
			clear(set)
		}
	}
	clear(b.fieldHasEmpty)
	clear(b.curWordSet)
	clear(b.curNumHexSet)
	for i := range b.rgTokens {
		b.rgTokens[i] = rgTokenFilterV3{}
	}
	indexBuilderV3Pool.Put(b)
}

func (b *indexBuilderV3) reset(numRowGroups int, preferFuse bool) {
	if numRowGroups <= 0 {
		numRowGroups = 1
	}
	b.numRowGroups = numRowGroups
	b.preferFuse = preferFuse
	b.minTS = 0
	b.maxTS = 0
	b.rowCount = 0
	if cap(b.rgMinTS) < numRowGroups {
		b.rgMinTS = make([]int64, numRowGroups)
	} else {
		b.rgMinTS = b.rgMinTS[:numRowGroups]
		clear(b.rgMinTS)
	}
	if cap(b.rgMaxTS) < numRowGroups {
		b.rgMaxTS = make([]int64, numRowGroups)
	} else {
		b.rgMaxTS = b.rgMaxTS[:numRowGroups]
		clear(b.rgMaxTS)
	}
	if cap(b.rgRows) < numRowGroups {
		b.rgRows = make([]int64, numRowGroups)
	} else {
		b.rgRows = b.rgRows[:numRowGroups]
		clear(b.rgRows)
	}
	if cap(b.rgTokens) < numRowGroups {
		b.rgTokens = make([]rgTokenFilterV3, numRowGroups)
	} else {
		b.rgTokens = b.rgTokens[:numRowGroups]
	}
	clear(b.fieldHasEmpty)
	for _, f := range indexedBloomFields {
		if set, ok := b.fieldSets[f]; ok && set != nil {
			clear(set)
		} else {
			b.fieldSets[f] = make(map[string]struct{}, 64)
		}
	}
	b.curRG = -1
	clear(b.curWordSet)
	clear(b.curNumHexSet)
	b.curWordOver = false
	b.curNumHexOver = false
}

func newIndexBuilderV3(numRowGroups int, preferFuse bool) *indexBuilderV3 {
	if numRowGroups <= 0 {
		numRowGroups = 1
	}
	fs := make(map[string]map[string]struct{}, len(indexedBloomFields))
	fEmpty := make(map[string]bool, len(indexedBloomFields))
	for _, f := range indexedBloomFields {
		fs[f] = make(map[string]struct{}, 64)
	}
	return &indexBuilderV3{
		numRowGroups:  numRowGroups,
		preferFuse:    preferFuse,
		rgMinTS:       make([]int64, numRowGroups),
		rgMaxTS:       make([]int64, numRowGroups),
		rgRows:        make([]int64, numRowGroups),
		fieldHasEmpty: fEmpty,
		fieldSets:     fs,
		rgTokens:      make([]rgTokenFilterV3, numRowGroups),
		curRG:         -1,
		curWordSet:    make(map[string]struct{}, 128),
		curNumHexSet:  make(map[string]struct{}, 128),
	}
}

func (b *indexBuilderV3) beginRowGroup(rgIdx int) {
	if b.curRG >= 0 && b.curRG != rgIdx {
		b.finishRowGroup()
	}
	if b.curRG != rgIdx {
		b.curRG = rgIdx
		clear(b.curWordSet)
		clear(b.curNumHexSet)
		b.curWordOver = false
		b.curNumHexOver = false
	}
}

func (b *indexBuilderV3) finishRowGroup() {
	if b.curRG < 0 || b.curRG >= b.numRowGroups {
		return
	}
	rg := b.curRG
	var wf, nf compactFilter
	if !b.curWordOver {
		wf = buildCompactFilterFromSet(b.curWordSet, false, b.preferFuse, &b.hashScratch)
	}
	if !b.curNumHexOver {
		nf = buildCompactFilterFromSet(b.curNumHexSet, false, b.preferFuse, &b.hashScratch)
	}
	b.rgTokens[rg] = rgTokenFilterV3{
		wordOverflow:   b.curWordOver,
		numHexOverflow: b.curNumHexOver,
		word:           wf,
		numHex:         nf,
	}
	b.curRG = -1
}

func (b *indexBuilderV3) observeTS(rgIdx int, ts int64) {
	if b.rowCount == 0 || ts < b.minTS {
		b.minTS = ts
	}
	if b.rowCount == 0 || ts > b.maxTS {
		b.maxTS = ts
	}
	b.rowCount++

	if rgIdx >= 0 && rgIdx < b.numRowGroups {
		if b.rgRows[rgIdx] == 0 {
			b.rgMinTS[rgIdx] = ts
			b.rgMaxTS[rgIdx] = ts
		} else {
			if ts < b.rgMinTS[rgIdx] {
				b.rgMinTS[rgIdx] = ts
			}
			if ts > b.rgMaxTS[rgIdx] {
				b.rgMaxTS[rgIdx] = ts
			}
		}
		b.rgRows[rgIdx]++
	}
}

func (b *indexBuilderV3) addFieldValue(field, val string) {
	if val == "" {
		b.fieldHasEmpty[field] = true
		return
	}
	set := b.fieldSets[field]
	if set != nil {
		set[val] = struct{}{}
	}
}

func (b *indexBuilderV3) addTokenBytes(tok []byte) {
	if len(tok) == 0 {
		return
	}
	if isNumHexToken(tok) {
		if b.curNumHexOver {
			return
		}
		if _, ok := b.curNumHexSet[string(tok)]; ok {
			return
		}
		if len(b.curNumHexSet) >= sbidxV3NumHexCap {
			b.curNumHexOver = true
			clear(b.curNumHexSet)
			return
		}
		b.curNumHexSet[string(tok)] = struct{}{}
		return
	}
	if b.curWordOver {
		return
	}
	if _, ok := b.curWordSet[string(tok)]; ok {
		return
	}
	if len(b.curWordSet) >= sbidxV3WordCap {
		b.curWordOver = true
		clear(b.curWordSet)
		return
	}
	b.curWordSet[string(tok)] = struct{}{}
}

func (b *indexBuilderV3) addTokenString(tok string) {
	if len(tok) == 0 {
		return
	}
	if isNumHexTokenString(tok) {
		if b.curNumHexOver {
			return
		}
		if _, ok := b.curNumHexSet[tok]; ok {
			return
		}
		if len(b.curNumHexSet) >= sbidxV3NumHexCap {
			b.curNumHexOver = true
			clear(b.curNumHexSet)
			return
		}
		b.curNumHexSet[tok] = struct{}{}
		return
	}
	if b.curWordOver {
		return
	}
	if _, ok := b.curWordSet[tok]; ok {
		return
	}
	if len(b.curWordSet) >= sbidxV3WordCap {
		b.curWordOver = true
		clear(b.curWordSet)
		return
	}
	b.curWordSet[tok] = struct{}{}
}

func (b *indexBuilderV3) addTokensFromText(text string) {
	if text == "" || (b.curWordOver && b.curNumHexOver) {
		return
	}
	forEachTokenString(text, &b.tokBuf, func(tok string, tLen int) bool {
		if tok != "" {
			b.addTokenString(tok)
		} else {
			b.addTokenBytes(b.tokBuf[:tLen])
		}
		return !(b.curWordOver && b.curNumHexOver)
	})
}

func (b *indexBuilderV3) addInt64Token(v int64) {
	if b.curNumHexOver {
		return
	}
	if v < 0 {
		// '-' is delimiter in Tokenize, so Tokenize("-123") == ["123"]!
		if v == -9223372036854775808 {
			b.addTokenBytes([]byte("9223372036854775808"))
			return
		}
		v = -v
	}
	num := strconv.AppendInt(b.numBuf[:0], v, 10)
	b.addTokenBytes(num)
}

func (b *indexBuilderV3) addIPv4Tokens(ip uint32) {
	if b.curNumHexOver {
		return
	}
	for shift := 24; shift >= 0; shift -= 8 {
		oct := strconv.AppendUint(b.numBuf[:0], uint64(byte(ip>>uint(shift))), 10)
		b.addTokenBytes(oct)
		if b.curNumHexOver {
			return
		}
	}
}

func (b *indexBuilderV3) build() *SegmentIndex {
	if b.curRG >= 0 {
		b.finishRowGroup()
	}
	fieldFilters := make(map[string]compactFilter, len(b.fieldSets))
	for field, set := range b.fieldSets {
		fieldFilters[field] = buildCompactFilterFromSet(set, b.fieldHasEmpty[field], b.preferFuse, &b.hashScratch)
	}
	rgMin := make([]int64, len(b.rgMinTS))
	copy(rgMin, b.rgMinTS)
	rgMax := make([]int64, len(b.rgMaxTS))
	copy(rgMax, b.rgMaxTS)
	rgToks := make([]rgTokenFilterV3, len(b.rgTokens))
	copy(rgToks, b.rgTokens)
	return &SegmentIndex{
		isV3:         true,
		numRowGroups: b.numRowGroups,
		minTS:        b.minTS,
		maxTS:        b.maxTS,
		rowCount:     b.rowCount,
		rgMinTS:      rgMin,
		rgMaxTS:      rgMax,
		fieldFilters: fieldFilters,
		rgTokens:     rgToks,
	}
}

func (idx *SegmentIndex) marshalBinaryV3() ([]byte, error) {
	fieldNames := make([]string, 0, len(idx.fieldFilters))
	for k := range idx.fieldFilters {
		fieldNames = append(fieldNames, k)
	}
	sort.Strings(fieldNames)

	body := make([]byte, sbidxBodyHeaderSize, 512+idx.numRowGroups*64)
	binary.BigEndian.PutUint32(body[0:4], uint32(idx.numRowGroups))
	binary.BigEndian.PutUint64(body[4:12], uint64(idx.minTS))
	binary.BigEndian.PutUint64(body[12:20], uint64(idx.maxTS))
	binary.BigEndian.PutUint64(body[20:28], uint64(idx.rowCount))

	for g := 0; g < idx.numRowGroups; g++ {
		minDelta := idx.rgMinTS[g] - idx.minTS
		span := uint64(0)
		if idx.rgMaxTS[g] > idx.rgMinTS[g] {
			span = uint64(idx.rgMaxTS[g] - idx.rgMinTS[g])
		}
		body = binary.AppendVarint(body, minDelta)
		body = binary.AppendUvarint(body, span)
	}

	body = binary.AppendUvarint(body, uint64(len(fieldNames)))
	for _, f := range fieldNames {
		cf := idx.fieldFilters[f]
		body = binary.AppendUvarint(body, uint64(len(f)))
		body = append(body, f...)
		meta := (cf.mode & 0x07) << 1
		if cf.hasEmpty {
			meta |= 1
		}
		body = append(body, meta)
		body = appendCompactFilterPayload(body, &cf)
	}

	for g := 0; g < idx.numRowGroups; g++ {
		rt := &idx.rgTokens[g]
		var rgFlags byte
		if rt.wordOverflow {
			rgFlags |= sbidxV3RGWordOver
		}
		if rt.numHexOverflow {
			rgFlags |= sbidxV3RGNumHexOver
		}
		body = append(body, rgFlags)
		if !rt.wordOverflow {
			body = append(body, rt.word.mode)
			body = appendCompactFilterPayload(body, &rt.word)
		}
		if !rt.numHexOverflow {
			body = append(body, rt.numHex.mode)
			body = appendCompactFilterPayload(body, &rt.numHex)
		}
	}

	out := make([]byte, sbidxV3HeaderSize, sbidxV3HeaderSize+len(body))
	enc := sbidxZstdEncPool.Get().(*zstd.Encoder)
	compressed := enc.EncodeAll(body, out)
	sbidxZstdEncPool.Put(enc)

	var flags byte
	if len(compressed) < sbidxV3HeaderSize+len(body) {
		out = compressed
		flags = sbidxV3FlagZstd
	} else {
		out = append(out[:sbidxV3HeaderSize], body...)
		flags = 0
	}
	copy(out[0:4], sbidxMagic)
	binary.BigEndian.PutUint16(out[8:10], sbidxVersionV3)
	out[10] = flags
	binary.BigEndian.PutUint32(out[11:15], uint32(len(body)))
	crc := crc32.Checksum(out[8:], sbidxCRCTable)
	binary.BigEndian.PutUint32(out[4:8], crc)
	return out, nil
}

func unmarshalSegmentIndexV3(data []byte) (*SegmentIndex, error) {
	if len(data) < sbidxV3HeaderSize {
		return nil, errors.New("storage: sbidx v3 payload too short")
	}
	flags := data[10]
	uncompLen := binary.BigEndian.Uint32(data[11:15])
	if uncompLen < sbidxBodyHeaderSize || uncompLen > maxSBIDXUncompressedBytes {
		return nil, fmt.Errorf("storage: invalid sbidx v3 uncompressed length %d", uncompLen)
	}
	var body []byte
	if (flags & sbidxV3FlagZstd) != 0 {
		dec := sbidxZstdDecPool.Get().(*zstd.Decoder)
		var err error
		body, err = dec.DecodeAll(data[sbidxV3HeaderSize:], make([]byte, 0, uncompLen))
		sbidxZstdDecPool.Put(dec)
		if err != nil {
			return nil, fmt.Errorf("storage: decompress sbidx v3: %w", err)
		}
		if len(body) != int(uncompLen) {
			return nil, fmt.Errorf("storage: sbidx v3 length mismatch: got %d, want %d", len(body), uncompLen)
		}
	} else {
		body = data[sbidxV3HeaderSize:]
		if len(body) != int(uncompLen) {
			return nil, fmt.Errorf("storage: sbidx v3 raw length mismatch: got %d, want %d", len(body), uncompLen)
		}
	}

	if len(body) < sbidxBodyHeaderSize {
		return nil, errors.New("storage: sbidx v3 body too short")
	}
	numRG := int(binary.BigEndian.Uint32(body[0:4]))
	if numRG < 0 || numRG > 1<<20 {
		return nil, fmt.Errorf("storage: invalid sbidx v3 numRG %d", numRG)
	}
	minTS := int64(binary.BigEndian.Uint64(body[4:12]))
	maxTS := int64(binary.BigEndian.Uint64(body[12:20]))
	rowCount := int64(binary.BigEndian.Uint64(body[20:28]))
	off := sbidxBodyHeaderSize

	rgMinTS := make([]int64, numRG)
	rgMaxTS := make([]int64, numRG)
	for g := 0; g < numRG; g++ {
		minDelta, n := binary.Varint(body[off:])
		if n <= 0 {
			return nil, errors.New("storage: corrupt sbidx v3 zone min")
		}
		off += n
		span, n := binary.Uvarint(body[off:])
		if n <= 0 {
			return nil, errors.New("storage: corrupt sbidx v3 zone span")
		}
		off += n
		rgMinTS[g] = minTS + minDelta
		rgMaxTS[g] = rgMinTS[g] + int64(span)
	}

	numFields, n := binary.Uvarint(body[off:])
	if n <= 0 || numFields > 1024 {
		return nil, errors.New("storage: corrupt sbidx v3 field count")
	}
	off += n
	fieldFilters := make(map[string]compactFilter, int(numFields))
	for i := 0; i < int(numFields); i++ {
		fnLen, fn := binary.Uvarint(body[off:])
		if fn <= 0 || fnLen > uint64(len(body)-off-fn) {
			return nil, errors.New("storage: corrupt sbidx v3 field name")
		}
		off += fn
		name := string(body[off : off+int(fnLen)])
		off += int(fnLen)
		if off >= len(body) {
			return nil, errors.New("storage: truncated sbidx v3 field meta")
		}
		meta := body[off]
		off++
		hasEmpty := (meta & 1) != 0
		mode := (meta >> 1) & 0x07
		cf, consumed, err := decodeCompactFilterPayload(body[off:], mode, hasEmpty)
		if err != nil {
			return nil, err
		}
		off += consumed
		fieldFilters[name] = cf
	}

	rgTokens := make([]rgTokenFilterV3, numRG)
	for g := 0; g < numRG; g++ {
		if off >= len(body) {
			return nil, errors.New("storage: truncated sbidx v3 rg flags")
		}
		rgFlags := body[off]
		off++
		wordOver := (rgFlags & sbidxV3RGWordOver) != 0
		numHexOver := (rgFlags & sbidxV3RGNumHexOver) != 0
		var wf, nf compactFilter
		if !wordOver {
			if off >= len(body) {
				return nil, errors.New("storage: truncated sbidx v3 word mode")
			}
			wMode := body[off]
			off++
			var consumed int
			var err error
			wf, consumed, err = decodeCompactFilterPayload(body[off:], wMode, false)
			if err != nil {
				return nil, err
			}
			off += consumed
		}
		if !numHexOver {
			if off >= len(body) {
				return nil, errors.New("storage: truncated sbidx v3 numhex mode")
			}
			nMode := body[off]
			off++
			var consumed int
			var err error
			nf, consumed, err = decodeCompactFilterPayload(body[off:], nMode, false)
			if err != nil {
				return nil, err
			}
			off += consumed
		}
		rgTokens[g] = rgTokenFilterV3{
			wordOverflow:   wordOver,
			numHexOverflow: numHexOver,
			word:           wf,
			numHex:         nf,
		}
	}

	return &SegmentIndex{
		isV3:         true,
		numRowGroups: numRG,
		minTS:        minTS,
		maxTS:        maxTS,
		rowCount:     rowCount,
		rgMinTS:      rgMinTS,
		rgMaxTS:      rgMaxTS,
		fieldFilters: fieldFilters,
		rgTokens:     rgTokens,
	}, nil
}

// MatchingRowGroupsWithTS evaluates per-RG zone maps (if v3) and token filters,
// returning matching row groups and skipSeg=true when zero row groups match.
func (idx *SegmentIndex) MatchingRowGroupsWithTS(minTS, maxTS int64, tokens []string) ([]int, bool) {
	if idx == nil || idx.numRowGroups <= 0 {
		return nil, false
	}
	if minTS > 0 && idx.maxTS < minTS {
		return nil, true
	}
	if maxTS > 0 && idx.minTS > maxTS {
		return nil, true
	}
	if !idx.isV3 {
		if len(tokens) == 0 {
			return nil, false
		}
		rgs := idx.MatchingRowGroups(tokens)
		return rgs, len(rgs) == 0
	}

	var wordQueries, numHexQueries []string
	if len(tokens) > 0 {
		var tokBuf [maxIndexedTokenLen]byte
		for _, raw := range tokens {
			forEachTokenBytes(raw, &tokBuf, func(tLen int) bool {
				tb := tokBuf[:tLen]
				if isNumHexToken(tb) {
					numHexQueries = append(numHexQueries, string(tb))
				} else {
					wordQueries = append(wordQueries, string(tb))
				}
				return true
			})
		}
	}

	var out []int
	for g := 0; g < idx.numRowGroups; g++ {
		if minTS > 0 && g < len(idx.rgMaxTS) && idx.rgMaxTS[g] < minTS {
			continue
		}
		if maxTS > 0 && g < len(idx.rgMinTS) && idx.rgMinTS[g] > maxTS {
			continue
		}
		rt := &idx.rgTokens[g]
		matched := true
		if len(wordQueries) > 0 && !rt.wordOverflow {
			for _, wt := range wordQueries {
				if !rt.word.mayContainToken(wt) {
					matched = false
					break
				}
			}
		}
		if matched && len(numHexQueries) > 0 && !rt.numHexOverflow {
			for _, nt := range numHexQueries {
				if !rt.numHex.mayContainToken(nt) {
					matched = false
					break
				}
			}
		}
		if matched {
			out = append(out, g)
		}
	}
	if len(out) == 0 {
		return nil, true
	}
	return out, false
}
