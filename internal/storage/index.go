package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"sort"
	"strings"
	"unicode"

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
	sbidxCRCTable = crc32.MakeTable(crc32.Castagnoli)
	sbidxZstdEnc  *zstd.Encoder
	sbidxZstdDec  *zstd.Decoder

	indexedBloomFields = []string{
		"trace_id",
		"span_id",
		"service",
		"host",
		"user",
		"src_ip",
	}
)

func init() {
	var err error
	sbidxZstdEnc, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	if err != nil {
		panic(fmt.Sprintf("storage: init sbidx zstd encoder: %v", err))
	}
	sbidxZstdDec, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
	if err != nil {
		panic(fmt.Sprintf("storage: init sbidx zstd decoder: %v", err))
	}
}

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
	numRowGroups int
	minTS        int64
	maxTS        int64
	rowCount     int64
	blooms       map[string]*bloomFilter
	postings     map[string][]uint64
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

	wordsPerRG := (idx.numRowGroups + 63) / 64
	combined := make([]uint64, wordsPerRG)
	for i := range combined {
		combined[i] = ^uint64(0)
	}

	tokCount := 0
	empty := false
	for _, raw := range tokens {
		forEachTokenBytes(raw, func(tok []byte) {
			if empty {
				return
			}
			tokCount++
			bs, ok := idx.postings[string(tok)]
			if !ok {
				empty = true
				return
			}
			for w := 0; w < wordsPerRG; w++ {
				var word uint64
				if w < len(bs) {
					word = bs[w]
				}
				combined[w] &= word
			}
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
	zstdOut = sbidxZstdEnc.EncodeAll(rawBody, zstdOut)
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
		body, err := sbidxZstdDec.DecodeAll(data[14:], make([]byte, 0, uncompLen))
		if err != nil {
			return nil, fmt.Errorf("storage: decompress sbidx: %w", err)
		}
		if len(body) != int(uncompLen) {
			return nil, fmt.Errorf("storage: sbidx uncompressed length mismatch: got %d, want %d", len(body), uncompLen)
		}
		return unmarshalSegmentIndexBody(body)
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

// Tokenize splits text into lowercase alphanumeric tokens.
func Tokenize(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	if len(s) >= 16 {
		out = make([]string, 0, min(len(s)/6+2, 32))
	}
	forEachTokenBytes(s, func(tok []byte) {
		out = append(out, string(tok))
	})
	return out
}

func forEachTokenBytes(s string, fn func(tok []byte)) {
	if s == "" {
		return
	}
	var buf [maxIndexedTokenLen]byte
	tokLen := 0
	tokStart := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			forEachTokenUnicode(s[tokStart:], fn)
			return
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			if tokLen == 0 {
				tokStart = i
			}
			if tokLen < maxIndexedTokenLen {
				buf[tokLen] = c
			}
			tokLen++
		} else if c >= 'A' && c <= 'Z' {
			if tokLen == 0 {
				tokStart = i
			}
			if tokLen < maxIndexedTokenLen {
				buf[tokLen] = c + ('a' - 'A')
			}
			tokLen++
		} else {
			if tokLen > 0 && tokLen <= maxIndexedTokenLen {
				fn(buf[:tokLen])
			}
			tokLen = 0
			tokStart = i + 1
		}
	}
	if tokLen > 0 && tokLen <= maxIndexedTokenLen {
		fn(buf[:tokLen])
	}
}

func forEachTokenUnicode(s string, fn func(tok []byte)) {
	var buf [maxIndexedTokenLen]byte
	var tmp [4]byte
	n := 0
	overflow := false
	flush := func() {
		if n > 0 && !overflow {
			fn(buf[:n])
		}
		n = 0
		overflow = false
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			lr := unicode.ToLower(r)
			if lr < 0x80 {
				if n < maxIndexedTokenLen {
					buf[n] = byte(lr)
					n++
				} else {
					overflow = true
				}
			} else {
				rl := utf8EncodeRune(tmp[:], lr)
				if n+rl <= maxIndexedTokenLen {
					copy(buf[n:], tmp[:rl])
					n += rl
				} else {
					overflow = true
				}
			}
		} else {
			flush()
		}
	}
	flush()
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
}

func newIndexBuilder(numRowGroups int) *indexBuilder {
	if numRowGroups <= 0 {
		numRowGroups = 1
	}
	wordsPerRG := (numRowGroups + 63) / 64
	bv := make(map[string]map[string]struct{}, len(indexedBloomFields))
	for _, f := range indexedBloomFields {
		bv[f] = make(map[string]struct{})
	}
	return &indexBuilder{
		numRowGroups: numRowGroups,
		wordsPerRG:   wordsPerRG,
		bloomValues:  bv,
		postings:     make(map[string][]uint64),
	}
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

func (b *indexBuilder) addTokensFromText(rgIdx int, text string) {
	if text == "" {
		return
	}
	wordIdx := rgIdx / 64
	bitMask := uint64(1) << (uint(rgIdx) % 64)
	forEachTokenBytes(text, func(tok []byte) {
		bs := b.postings[string(tok)]
		if bs == nil {
			bs = make([]uint64, b.wordsPerRG)
			b.postings[string(tok)] = bs
		}
		bs[wordIdx] |= bitMask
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
	if v, ok := attrs["host.name"]; ok && v != "" {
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
