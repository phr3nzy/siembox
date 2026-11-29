package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"sort"
	"strings"
	"unicode"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/zeebo/xxh3"
)

const (
	sbidxMagic         = "SBIX"
	sbidxVersion       = uint16(1)
	sbidxHeaderSize    = 38 // [magic:4][crc32c:4][version:2][numRG:4][minTS:8][maxTS:8][rowCount:8]
	bloomBitsPerItem   = 14
	bloomNumProbes     = uint8(10)
	bloomMinBits       = 1024
	bloomSeed1         = uint64(0x9e3779b97f4a7c15)
	bloomSeed2         = uint64(0xc2b2ae3d27d4eb4f)
	maxIndexedTokenLen = 128
)

var (
	sbidxCRCTable = crc32.MakeTable(crc32.Castagnoli)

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

	var normTokens []string
	for _, raw := range tokens {
		normTokens = append(normTokens, Tokenize(raw)...)
	}
	if len(normTokens) == 0 {
		all := make([]int, idx.numRowGroups)
		for i := 0; i < idx.numRowGroups; i++ {
			all[i] = i
		}
		return all
	}

	wordsPerRG := (idx.numRowGroups + 63) / 64
	combined := make([]uint64, wordsPerRG)
	for i := range combined {
		combined[i] = ^uint64(0)
	}

	for _, tok := range normTokens {
		bs, ok := idx.postings[tok]
		if !ok {
			return nil
		}
		for w := 0; w < wordsPerRG; w++ {
			var word uint64
			if w < len(bs) {
				word = bs[w]
			}
			combined[w] &= word
		}
	}

	var out []int
	for rg := 0; rg < idx.numRowGroups; rg++ {
		if (combined[rg/64] & (1 << (uint(rg) % 64))) != 0 {
			out = append(out, rg)
		}
	}
	return out
}

// MarshalBinary encodes SegmentIndex into the "SBIX" + CRC32C binary wire format.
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

	size := sbidxHeaderSize + 2
	for _, f := range fieldNames {
		bf := idx.blooms[f]
		size += 2 + len(f) + 1 + 4 + len(bf.words)*8
	}
	size += 4 + 4
	for _, t := range tokNames {
		size += 2 + len(t) + wordsPerRG*8
	}

	buf := make([]byte, sbidxHeaderSize, size)
	copy(buf[0:4], sbidxMagic)
	binary.BigEndian.PutUint16(buf[8:10], sbidxVersion)
	binary.BigEndian.PutUint32(buf[10:14], uint32(idx.numRowGroups))
	binary.BigEndian.PutUint64(buf[14:22], uint64(idx.minTS))
	binary.BigEndian.PutUint64(buf[22:30], uint64(idx.maxTS))
	binary.BigEndian.PutUint64(buf[30:38], uint64(idx.rowCount))

	var u16 [2]byte
	var u32 [4]byte
	var u64 [8]byte

	binary.BigEndian.PutUint16(u16[:], uint16(len(fieldNames)))
	buf = append(buf, u16[:]...)

	for _, f := range fieldNames {
		bf := idx.blooms[f]
		binary.BigEndian.PutUint16(u16[:], uint16(len(f)))
		buf = append(buf, u16[:]...)
		buf = append(buf, f...)
		buf = append(buf, bf.k)
		binary.BigEndian.PutUint32(u32[:], uint32(len(bf.words)))
		buf = append(buf, u32[:]...)
		for _, w := range bf.words {
			binary.BigEndian.PutUint64(u64[:], w)
			buf = append(buf, u64[:]...)
		}
	}

	binary.BigEndian.PutUint32(u32[:], uint32(wordsPerRG))
	buf = append(buf, u32[:]...)
	binary.BigEndian.PutUint32(u32[:], uint32(len(tokNames)))
	buf = append(buf, u32[:]...)

	for _, t := range tokNames {
		bs := idx.postings[t]
		binary.BigEndian.PutUint16(u16[:], uint16(len(t)))
		buf = append(buf, u16[:]...)
		buf = append(buf, t...)
		for w := 0; w < wordsPerRG; w++ {
			var word uint64
			if w < len(bs) {
				word = bs[w]
			}
			binary.BigEndian.PutUint64(u64[:], word)
			buf = append(buf, u64[:]...)
		}
	}

	crc := crc32.Checksum(buf[8:], sbidxCRCTable)
	binary.BigEndian.PutUint32(buf[4:8], crc)
	return buf, nil
}

// UnmarshalSegmentIndex validates magic + CRC32C and decodes a binary .sbidx payload.
func UnmarshalSegmentIndex(data []byte) (*SegmentIndex, error) {
	if len(data) < sbidxHeaderSize+10 {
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
	if ver != sbidxVersion {
		return nil, fmt.Errorf("storage: unsupported sbidx version %d", ver)
	}

	numRG := int(binary.BigEndian.Uint32(data[10:14]))
	minTS := int64(binary.BigEndian.Uint64(data[14:22]))
	maxTS := int64(binary.BigEndian.Uint64(data[22:30]))
	rowCount := int64(binary.BigEndian.Uint64(data[30:38]))

	off := sbidxHeaderSize
	if off+2 > len(data) {
		return nil, errors.New("storage: truncated sbidx bloom count")
	}
	numBlooms := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2

	blooms := make(map[string]*bloomFilter, numBlooms)
	for i := 0; i < numBlooms; i++ {
		if off+2 > len(data) {
			return nil, errors.New("storage: truncated sbidx bloom field len")
		}
		fLen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if off+fLen+5 > len(data) {
			return nil, errors.New("storage: truncated sbidx bloom header")
		}
		field := string(data[off : off+fLen])
		off += fLen
		k := data[off]
		off++
		numWords := int(binary.BigEndian.Uint32(data[off : off+4]))
		off += 4
		if numWords < 0 || off+numWords*8 > len(data) {
			return nil, errors.New("storage: truncated sbidx bloom words")
		}
		words := make([]uint64, numWords)
		for w := 0; w < numWords; w++ {
			words[w] = binary.BigEndian.Uint64(data[off : off+8])
			off += 8
		}
		blooms[field] = &bloomFilter{k: k, words: words}
	}

	if off+8 > len(data) {
		return nil, errors.New("storage: truncated sbidx postings header")
	}
	wordsPerRG := int(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	numTokens := int(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4

	postings := make(map[string][]uint64, numTokens)
	for i := 0; i < numTokens; i++ {
		if off+2 > len(data) {
			return nil, errors.New("storage: truncated sbidx token len")
		}
		tLen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if off+tLen+wordsPerRG*8 > len(data) {
			return nil, errors.New("storage: truncated sbidx token bitset")
		}
		tok := string(data[off : off+tLen])
		off += tLen
		bs := make([]uint64, wordsPerRG)
		for w := 0; w < wordsPerRG; w++ {
			bs[w] = binary.BigEndian.Uint64(data[off : off+8])
			off += 8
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
	var buf strings.Builder
	flush := func() {
		if buf.Len() > 0 {
			if buf.Len() <= maxIndexedTokenLen {
				out = append(out, buf.String())
			}
			buf.Reset()
		}
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			buf.WriteRune(unicode.ToLower(r))
		} else {
			flush()
		}
	}
	flush()
	return out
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
	for _, tok := range Tokenize(text) {
		bs := b.postings[tok]
		if bs == nil {
			bs = make([]uint64, b.wordsPerRG)
			b.postings[tok] = bs
		}
		bs[rgIdx/64] |= 1 << (uint(rgIdx) % 64)
	}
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

	b.addTokensFromText(rgIdx, r.TraceID)
	b.addTokensFromText(rgIdx, r.SpanID)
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

	b.addTokensFromText(rgIdx, r.TraceID)
	b.addTokensFromText(rgIdx, r.SpanID)
	b.addTokensFromText(rgIdx, r.ParentSpanID)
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
	b.addTokensFromText(rgIdx, r.ExemplarTraceID)
	b.addTokensFromText(rgIdx, r.ExemplarSpanID)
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
