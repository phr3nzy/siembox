package storage

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"unsafe"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress"
	pzstd "github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/parquet-go/parquet-go/encoding"
	"github.com/phr3nzy/siembox/internal/model"
)

const (
	v2TinyRowThreshold = 16
	v2MaxPromotedAttrs = 64
	v2MaxCLPSVars      = 32
	v2MaxCLPIVars      = 16
	v2MaxCLPIPVars     = 8
	v2WriteBatchSize   = 512

	v2L0RowsPerRG  = 8192
	v2L1RowsPerRG  = 32768
	v2L2RowsPerRG  = 65536
	v2L0PageBytes  = 512 * 1024
	v2L1PageBytes  = 1024 * 1024
	v2L2PageBytes  = 2 * 1024 * 1024
	v2FormatKey    = "siembox.format"
	v2FormatVal    = "v2"
	v2TinyBinMagic = byte(0x01)
)

var (
	parquetZstdL0Fast    = &pzstd.Codec{Level: pzstd.SpeedDefault}
	parquetZstdL1Better  = &pzstd.Codec{Level: pzstd.SpeedBetterCompression}
	parquetZstdL2Best    = &pzstd.Codec{Level: pzstd.SpeedBestCompression}
)

func tieredParquetConfig(explicitRowsPerRG, level int) (rowsPerRG, pageBuf int, codec compress.Codec) {
	switch {
	case level <= 0:
		rowsPerRG = v2L0RowsPerRG
		pageBuf = v2L0PageBytes
		codec = parquetZstdL0Fast
	case level == 1:
		rowsPerRG = v2L1RowsPerRG
		pageBuf = v2L1PageBytes
		codec = parquetZstdL1Better
	default:
		rowsPerRG = v2L2RowsPerRG
		pageBuf = v2L2PageBytes
		codec = parquetZstdL2Best
	}
	if explicitRowsPerRG > 0 {
		rowsPerRG = explicitRowsPerRG
	}
	return rowsPerRG, pageBuf, codec
}

func stringToReadOnlyBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func isLowerHexLen(s string, hexLen int) bool {
	if len(s) != hexLen {
		return false
	}
	for i := 0; i < hexLen; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func decodeLowerHexInto(s string, dst []byte) bool {
	if !isLowerHexLen(s, len(dst)*2) {
		return false
	}
	_, err := hex.Decode(dst, stringToReadOnlyBytes(s))
	return err == nil
}

func timeBucket1h(ts int64) int64 {
	const hourNS = int64(3_600_000_000_000)
	b := ts / hourNS
	if ts < 0 && ts%hourNS != 0 {
		b--
	}
	return b
}

func selectPromotedAttrs(n int, getAttrs func(i int) map[string]string) ([]string, map[string]int) {
	if n < v2TinyRowThreshold {
		return nil, nil
	}
	freq := make(map[string]int, 32)
	for i := 0; i < n; i++ {
		for k := range getAttrs(i) {
			freq[k]++
		}
	}
	if len(freq) == 0 {
		return nil, nil
	}
	minCount := (n*5 + 99) / 100
	if minCount < 1 {
		minCount = 1
	}
	type kv struct {
		k string
		c int
	}
	var cands []kv
	for k, c := range freq {
		if c >= minCount {
			cands = append(cands, kv{k: k, c: c})
		}
	}
	if len(cands) == 0 {
		return nil, nil
	}
	if len(cands) > v2MaxPromotedAttrs {
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].c != cands[j].c {
				return cands[i].c > cands[j].c
			}
			return cands[i].k < cands[j].k
		})
		cands = cands[:v2MaxPromotedAttrs]
	}
	keys := make([]string, len(cands))
	for i, c := range cands {
		keys[i] = c.k
	}
	sort.Strings(keys)
	idxMap := make(map[string]int, len(keys))
	for i, k := range keys {
		idxMap[k] = i
	}
	return keys, idxMap
}

func appendOverflowAttrsBinary(m map[string]string, promo map[string]int, keys *[]string, arena *[]byte) ([]byte, bool) {
	if len(m) == 0 {
		return nil, false
	}
	ks := (*keys)[:0]
	for k := range m {
		if promo != nil {
			if _, ok := promo[k]; ok {
				continue
			}
		}
		ks = append(ks, k)
	}
	*keys = ks
	if len(ks) == 0 {
		return nil, false
	}
	if len(ks) > 1 {
		sort.Strings(ks)
	}
	start := len(*arena)
	buf := append(*arena, attrsBinMagic)
	buf = binary.AppendUvarint(buf, uint64(len(ks)))
	for _, k := range ks {
		v := m[k]
		buf = binary.AppendUvarint(buf, uint64(len(k)))
		buf = append(buf, k...)
		buf = binary.AppendUvarint(buf, uint64(len(v)))
		buf = append(buf, v...)
	}
	*arena = buf
	return buf[start:], true
}

func appendCLPOverflowArena(sVars []string, iVars []int64, ipVars []uint32, arena *[]byte) ([]byte, bool) {
	extraS := max(0, len(sVars)-v2MaxCLPSVars)
	extraI := max(0, len(iVars)-v2MaxCLPIVars)
	extraIP := max(0, len(ipVars)-v2MaxCLPIPVars)
	if extraS == 0 && extraI == 0 && extraIP == 0 {
		return nil, false
	}
	start := len(*arena)
	buf := append(*arena, v2TinyBinMagic)
	buf = binary.AppendUvarint(buf, uint64(extraS))
	for _, s := range sVars[v2MaxCLPSVars:] {
		buf = binary.AppendUvarint(buf, uint64(len(s)))
		buf = append(buf, s...)
	}
	buf = binary.AppendUvarint(buf, uint64(extraI))
	for _, iv := range iVars[v2MaxCLPIVars:] {
		buf = binary.AppendVarint(buf, iv)
	}
	buf = binary.AppendUvarint(buf, uint64(extraIP))
	for _, ip := range ipVars[v2MaxCLPIPVars:] {
		buf = binary.BigEndian.AppendUint32(buf, ip)
	}
	*arena = buf
	return buf[start:], true
}

func decodeCLPOverflow(raw []byte, sVars *[]string, iVars *[]int64, ipVars *[]uint32) error {
	if len(raw) == 0 {
		return nil
	}
	if raw[0] != v2TinyBinMagic {
		return errors.New("storage: invalid clp overflow magic")
	}
	off := 1
	sc, n := binary.Uvarint(raw[off:])
	if n <= 0 {
		return errors.New("storage: corrupt clp overflow s_count")
	}
	off += n
	for i := uint64(0); i < sc; i++ {
		slen, sn := binary.Uvarint(raw[off:])
		if sn <= 0 || slen > uint64(len(raw)-off-sn) {
			return errors.New("storage: corrupt clp overflow s_var")
		}
		off += sn
		*sVars = append(*sVars, string(raw[off:off+int(slen)]))
		off += int(slen)
	}
	ic, n := binary.Uvarint(raw[off:])
	if n <= 0 {
		return errors.New("storage: corrupt clp overflow i_count")
	}
	off += n
	for i := uint64(0); i < ic; i++ {
		iv, vn := binary.Varint(raw[off:])
		if vn <= 0 {
			return errors.New("storage: corrupt clp overflow i_var")
		}
		off += vn
		*iVars = append(*iVars, iv)
	}
	ipc, n := binary.Uvarint(raw[off:])
	if n <= 0 || ipc*4 > uint64(len(raw)-off-n) {
		return errors.New("storage: corrupt clp overflow ip_count")
	}
	off += n
	for i := uint64(0); i < ipc; i++ {
		*ipVars = append(*ipVars, binary.BigEndian.Uint32(raw[off:off+4]))
		off += 4
	}
	return nil
}

func appendSpanEventsBinary(baseTS int64, events []model.SpanEvent, keys *[]string, attrScratch, outArena *[]byte) ([]byte, bool) {
	if len(events) == 0 {
		return nil, false
	}
	start := len(*outArena)
	buf := append(*outArena, v2TinyBinMagic)
	buf = binary.AppendUvarint(buf, uint64(len(events)))
	for i := range events {
		ev := &events[i]
		buf = binary.AppendVarint(buf, ev.Timestamp-baseTS)
		buf = binary.AppendUvarint(buf, uint64(len(ev.Name)))
		buf = append(buf, ev.Name...)
		*attrScratch = (*attrScratch)[:0]
		ab, has := appendOverflowAttrsBinary(ev.Attrs, nil, keys, attrScratch)
		if has {
			buf = binary.AppendUvarint(buf, uint64(len(ab)))
			buf = append(buf, ab...)
		} else {
			buf = binary.AppendUvarint(buf, 0)
		}
	}
	*outArena = buf
	return buf[start:], true
}

func decodeSpanEventsBinary(baseTS int64, raw []byte) ([]model.SpanEvent, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[0] != v2TinyBinMagic {
		return nil, errors.New("storage: invalid events_bin magic")
	}
	off := 1
	cnt, n := binary.Uvarint(raw[off:])
	if n <= 0 || cnt > uint64(len(raw)) {
		return nil, errors.New("storage: corrupt events_bin count")
	}
	off += n
	if cnt == 0 {
		return nil, nil
	}
	out := make([]model.SpanEvent, int(cnt))
	for i := range out {
		deltaTS, dn := binary.Varint(raw[off:])
		if dn <= 0 {
			return nil, errors.New("storage: corrupt events_bin ts")
		}
		off += dn
		nameLen, nn := binary.Uvarint(raw[off:])
		if nn <= 0 || nameLen > uint64(len(raw)-off-nn) {
			return nil, errors.New("storage: corrupt events_bin name")
		}
		off += nn
		name := string(raw[off : off+int(nameLen)])
		off += int(nameLen)
		attrLen, an := binary.Uvarint(raw[off:])
		if an <= 0 || attrLen > uint64(len(raw)-off-an) {
			return nil, errors.New("storage: corrupt events_bin attrs")
		}
		off += an
		var attrs map[string]string
		if attrLen > 0 {
			var err error
			attrs, err = decodeAttrs(string(raw[off : off+int(attrLen)]))
			if err != nil {
				return nil, err
			}
			off += int(attrLen)
		}
		out[i] = model.SpanEvent{
			Timestamp: baseTS + deltaTS,
			Name:      name,
			Attrs:     attrs,
		}
	}
	return out, nil
}

func appendBucketsBinary(buckets []float64, arena *[]byte) ([]byte, bool) {
	if len(buckets) == 0 {
		return nil, false
	}
	start := len(*arena)
	buf := append(*arena, v2TinyBinMagic)
	buf = binary.AppendUvarint(buf, uint64(len(buckets)))
	for _, b := range buckets {
		buf = binary.LittleEndian.AppendUint64(buf, math.Float64bits(b))
	}
	*arena = buf
	return buf[start:], true
}

func decodeBucketsBinary(raw []byte) ([]float64, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[0] != v2TinyBinMagic {
		return nil, errors.New("storage: invalid buckets_bin magic")
	}
	off := 1
	cnt, n := binary.Uvarint(raw[off:])
	if n <= 0 || cnt*8 > uint64(len(raw)-off-n) {
		return nil, errors.New("storage: corrupt buckets_bin count")
	}
	off += n
	out := make([]float64, int(cnt))
	for i := range out {
		out[i] = math.Float64frombits(binary.LittleEndian.Uint64(raw[off : off+8]))
		off += 8
	}
	return out, nil
}

func appendBucketCountsBinary(counts []uint64, arena *[]byte) ([]byte, bool) {
	if len(counts) == 0 {
		return nil, false
	}
	start := len(*arena)
	buf := append(*arena, v2TinyBinMagic)
	buf = binary.AppendUvarint(buf, uint64(len(counts)))
	for _, c := range counts {
		buf = binary.AppendUvarint(buf, c)
	}
	*arena = buf
	return buf[start:], true
}

func decodeBucketCountsBinary(raw []byte) ([]uint64, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[0] != v2TinyBinMagic {
		return nil, errors.New("storage: invalid bucket_counts_bin magic")
	}
	off := 1
	cnt, n := binary.Uvarint(raw[off:])
	if n <= 0 || cnt > uint64(len(raw)) {
		return nil, errors.New("storage: corrupt bucket_counts_bin count")
	}
	off += n
	out := make([]uint64, int(cnt))
	for i := range out {
		c, cn := binary.Uvarint(raw[off:])
		if cn <= 0 {
			return nil, errors.New("storage: corrupt bucket_counts_bin val")
		}
		off += cn
		out[i] = c
	}
	return out, nil
}

func buildSchemaColMap(schema *parquet.Schema) map[string]int {
	cols := schema.Columns()
	m := make(map[string]int, len(cols))
	for i, path := range cols {
		if len(path) == 1 {
			m[path[0]] = i
		}
	}
	return m
}

func writeColumnChunked(cw *parquet.ColumnWriter, n int, batch []parquet.Value, fill func(i int) parquet.Value) error {
	for start := 0; start < n; start += v2WriteBatchSize {
		end := min(start+v2WriteBatchSize, n)
		batch = batch[:0]
		for i := start; i < end; i++ {
			batch = append(batch, fill(i))
		}
		if _, err := cw.WriteRowValues(batch); err != nil {
			return err
		}
	}
	return nil
}

// writeColumnChunkedArena resets arena after each batch is flushed to cw so fill can safely
// append multiple variable-length payloads into arena without overwriting earlier items in the batch.
func writeColumnChunkedArena(cw *parquet.ColumnWriter, n int, batch []parquet.Value, arena *[]byte, fill func(i int, arena *[]byte) parquet.Value) error {
	for start := 0; start < n; start += v2WriteBatchSize {
		end := min(start+v2WriteBatchSize, n)
		batch = batch[:0]
		*arena = (*arena)[:0]
		for i := start; i < end; i++ {
			batch = append(batch, fill(i, arena))
		}
		if _, err := cw.WriteRowValues(batch); err != nil {
			return err
		}
	}
	return nil
}

func sampleStringEncoding(n int, get func(i int) (string, bool)) encoding.Encoding {
	if n < 64 {
		return &parquet.RLEDictionary
	}
	step := max(1, n/128)
	seen := make(map[string]struct{}, 128)
	samples := make([]string, 0, 128)
	total := 0
	for i := 0; i < n; i += step {
		if v, ok := get(i); ok {
			total++
			seen[v] = struct{}{}
			samples = append(samples, v)
		}
	}
	if total < 32 || len(seen)*100 <= total*75 {
		return &parquet.RLEDictionary
	}
	sort.Strings(samples)
	var lcpSum int
	for i := 1; i < len(samples); i++ {
		a, b := samples[i-1], samples[i]
		m := min(len(a), len(b))
		k := 0
		for k < m && a[k] == b[k] {
			k++
		}
		lcpSum += k
	}
	if lcpSum >= (len(samples)-1)*4 {
		return &parquet.DeltaByteArray
	}
	if n > 8192 {
		return &parquet.Plain
	}
	return &parquet.RLEDictionary
}

func sampleUint32HighCard(n int, get func(i int) (uint32, bool)) bool {
	if n < 64 {
		return false
	}
	step := max(1, n/128)
	seen := make(map[uint32]struct{}, 128)
	total := 0
	for i := 0; i < n; i += step {
		if v, ok := get(i); ok {
			total++
			seen[v] = struct{}{}
		}
	}
	return total >= 32 && len(seen)*100 > total*60
}

func encodeLogSegmentV2(rows []model.LogRecord, arena *clpArena, order []int, explicitRowsPerRG, level int) ([]byte, []byte, error) {
	n := len(rows)
	rowsPerRG, pageBufBytes, codec := tieredParquetConfig(explicitRowsPerRG, level)
	useCLP := n >= v2TinyRowThreshold

	var localArena clpArena
	if useCLP && arena == nil {
		localArena.reset(n)
		sc := clpScratch{tmplIntern: make(map[string]string, 64)}
		for i := 0; i < n; i++ {
			localArena.encodeRow(rows[i].Body, true, &sc)
		}
		arena = &localArena
	}

	clpRowAt := func(i int) *clpArenaRow {
		if order != nil {
			return &arena.rows[order[i]]
		}
		return &arena.rows[i]
	}

	var (
		hasIngestDelta bool
		hasTraceBin    bool
		hasTraceRaw    bool
		hasSpanBin     bool
		hasSpanRaw     bool
		maxS           int
		maxI           int
		maxIP          int
		hasOverflow    bool
	)
	for i := 0; i < n; i++ {
		r := &rows[i]
		if r.IngestTS != 0 {
			hasIngestDelta = true
		}
		if r.TraceID != "" {
			if isLowerHexLen(r.TraceID, 32) {
				hasTraceBin = true
			} else {
				hasTraceRaw = true
			}
		}
		if r.SpanID != "" {
			if isLowerHexLen(r.SpanID, 16) {
				hasSpanBin = true
			} else {
				hasSpanRaw = true
			}
		}
		if useCLP {
			c := clpRowAt(i)
			if int(c.SLen) > maxS {
				maxS = int(c.SLen)
			}
			if int(c.ILen) > maxI {
				maxI = int(c.ILen)
			}
			if int(c.IPLen) > maxIP {
				maxIP = int(c.IPLen)
			}
			if int(c.SLen) > v2MaxCLPSVars || int(c.ILen) > v2MaxCLPIVars || int(c.IPLen) > v2MaxCLPIPVars {
				hasOverflow = true
			}
		}
	}
	if maxS > v2MaxCLPSVars {
		maxS = v2MaxCLPSVars
	}
	if maxI > v2MaxCLPIVars {
		maxI = v2MaxCLPIVars
	}
	if maxIP > v2MaxCLPIPVars {
		maxIP = v2MaxCLPIPVars
	}

	promotedKeys, promoMap := selectPromotedAttrs(n, func(i int) map[string]string { return rows[i].Attrs })
	hasAttrsBin := false
	for i := 0; i < n; i++ {
		for k := range rows[i].Attrs {
			if promoMap == nil {
				hasAttrsBin = true
				break
			}
			if _, ok := promoMap[k]; !ok {
				hasAttrsBin = true
				break
			}
		}
		if hasAttrsBin {
			break
		}
	}

	group := parquet.Group{
		"tenant_id":    parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"seq":          parquet.Encoded(parquet.Uint(64), &parquet.DeltaBinaryPacked),
		"timestamp":    parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked),
		"severity":     parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"severity_num": parquet.Encoded(parquet.Int(32), &parquet.RLEDictionary),
		"service":      parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"host":         parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
	}
	if hasIngestDelta {
		group["ingest_delta"] = parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked)
	}
	if hasTraceBin {
		group["trace_id_bin"] = parquet.Optional(parquet.Leaf(parquet.FixedLenByteArrayType(16)))
	}
	if hasTraceRaw {
		group["trace_id_raw"] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	if hasSpanBin {
		group["span_id_bin"] = parquet.Optional(parquet.Leaf(parquet.FixedLenByteArrayType(8)))
	}
	if hasSpanRaw {
		group["span_id_raw"] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}

	sVarCols := make([]string, maxS)
	iVarCols := make([]string, maxI)
	ipVarCols := make([]string, maxIP)
	if useCLP {
		group["body_tmpl"] = parquet.Encoded(parquet.String(), &parquet.RLEDictionary)
		for k := 0; k < maxS; k++ {
			name := fmt.Sprintf("bv_s%d", k)
			sVarCols[k] = name
			enc := sampleStringEncoding(n, func(i int) (string, bool) {
				c := clpRowAt(i)
				if k < int(c.SLen) {
					return arena.sVars[int(c.SOff)+k], true
				}
				return "", false
			})
			group[name] = parquet.Optional(parquet.Encoded(parquet.String(), enc))
		}
		for k := 0; k < maxI; k++ {
			name := fmt.Sprintf("bv_i%d", k)
			iVarCols[k] = name
			group[name] = parquet.Optional(parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked))
		}
		for k := 0; k < maxIP; k++ {
			name := fmt.Sprintf("bv_ip%d", k)
			ipVarCols[k] = name
			if sampleUint32HighCard(n, func(i int) (uint32, bool) {
				c := clpRowAt(i)
				if k < int(c.IPLen) {
					return arena.ipVars[int(c.IPOff)+k], true
				}
				return 0, false
			}) {
				group[name] = parquet.Optional(parquet.Uint(32))
			} else {
				group[name] = parquet.Optional(parquet.Encoded(parquet.Uint(32), &parquet.RLEDictionary))
			}
		}
		if hasOverflow {
			group["bv_overflow"] = parquet.Optional(parquet.Encoded(parquet.Leaf(parquet.ByteArrayType), &parquet.DeltaLengthByteArray))
		}
	} else {
		group["body"] = parquet.Encoded(parquet.String(), &parquet.RLEDictionary)
	}

	promoColNames := make([]string, len(promotedKeys))
	for i, pk := range promotedKeys {
		colName := "attr." + pk
		promoColNames[i] = colName
		enc := sampleStringEncoding(n, func(ri int) (string, bool) {
			v, ok := rows[ri].Attrs[pk]
			return v, ok
		})
		group[colName] = parquet.Optional(parquet.Encoded(parquet.String(), enc))
	}
	if hasAttrsBin {
		group["attrs_bin"] = parquet.Optional(parquet.Encoded(parquet.Leaf(parquet.ByteArrayType), &parquet.DeltaLengthByteArray))
	}

	schema := parquet.NewSchema("log_v2", group)
	colMap := buildSchemaColMap(schema)

	numRG := (n + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilderV3(numRG, level >= 1)

	var buf bytes.Buffer
	buf.Grow(max(4096, n*32))
	pw := parquet.NewGenericWriter[any](
		&buf,
		schema,
		parquet.DataPageVersion(2),
		parquet.Compression(codec),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
		parquet.PageBufferSize(pageBufBytes),
		parquet.KeyValueMetadata(v2FormatKey, v2FormatVal),
	)

	valBuf := make([]parquet.Value, 0, v2WriteBatchSize)
	seenStr := make(map[string]struct{}, 128)
	seenInt := make(map[int64]struct{}, 128)
	seenIP := make(map[uint32]struct{}, 64)
	var keysScratch []string
	var attrsScratch []byte
	var overflowScratch []byte
	var hexArena []byte

	for start := 0; start < n; start += rowsPerRG {
		end := min(start+rowsPerRG, n)
		rgIdx := start / rowsPerRG
		rgLen := end - start
		rgRows := rows[start:end]

		ib.beginRowGroup(rgIdx)
		for i := 0; i < rgLen; i++ {
			r := &rgRows[i]
			ib.observeTS(rgIdx, r.Timestamp)
			ib.addFieldValue("trace_id", r.TraceID)
			ib.addFieldValue("span_id", r.SpanID)
			ib.addFieldValue("service", r.Service)
			ib.addFieldValue("host", r.Host)
			if r.TraceID != "" {
				ib.addTokensFromText(r.TraceID)
			}
			if r.SpanID != "" {
				ib.addTokensFromText(r.SpanID)
			}
			if len(r.Attrs) == 0 {
				ib.addFieldValue("user", "")
				ib.addFieldValue("src_ip", "")
			} else {
				var addedUser, addedIP bool
				for _, uk := range userAttrKeys {
					if v, ok := r.Attrs[uk]; ok {
						ib.addFieldValue("user", v)
						addedUser = true
					}
				}
				if !addedUser {
					ib.addFieldValue("user", "")
				}
				for _, sk := range srcIPAttrKeys {
					if v, ok := r.Attrs[sk]; ok {
						ib.addFieldValue("src_ip", v)
						addedIP = true
					}
				}
				if !addedIP {
					ib.addFieldValue("src_ip", "")
				}
				if v, ok := r.Attrs["service.name"]; ok && v != "" {
					ib.addFieldValue("service", v)
				}
				if v, ok := r.Attrs["service"]; ok && v != "" {
					ib.addFieldValue("service", v)
				}
				if v, ok := r.Attrs["host.name"]; ok && v != "" {
					ib.addFieldValue("host", v)
				}
				if v, ok := r.Attrs["host"]; ok && v != "" {
					ib.addFieldValue("host", v)
				}
			}
		}

		rgWriter := pw.BeginRowGroup()
		cw := rgWriter.ColumnWriters()

		if err := writeColumnChunked(cw[colMap["tenant_id"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.ByteArrayValue(stringToReadOnlyBytes(rgRows[i].TenantID))
		}); err != nil {
			return nil, nil, err
		}
		if err := writeColumnChunked(cw[colMap["seq"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.Int64Value(int64(rgRows[i].Seq))
		}); err != nil {
			return nil, nil, err
		}
		if err := writeColumnChunked(cw[colMap["timestamp"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.Int64Value(rgRows[i].Timestamp)
		}); err != nil {
			return nil, nil, err
		}
		if hasIngestDelta {
			if err := writeColumnChunked(cw[colMap["ingest_delta"]], rgLen, valBuf, func(i int) parquet.Value {
				return parquet.Int64Value(rgRows[i].IngestTS - rgRows[i].Timestamp)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasTraceBin {
			ci := colMap["trace_id_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &hexArena, func(i int, arena *[]byte) parquet.Value {
				off := len(*arena)
				*arena = append(*arena, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
				if decodeLowerHexInto(rgRows[i].TraceID, (*arena)[off:off+16]) {
					return parquet.FixedLenByteArrayValue((*arena)[off : off+16]).Level(0, 1, ci)
				}
				*arena = (*arena)[:off]
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasTraceRaw {
			ci := colMap["trace_id_raw"]
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				tid := rgRows[i].TraceID
				if tid != "" && !isLowerHexLen(tid, 32) {
					return parquet.ByteArrayValue(stringToReadOnlyBytes(tid)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasSpanBin {
			ci := colMap["span_id_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &hexArena, func(i int, arena *[]byte) parquet.Value {
				off := len(*arena)
				*arena = append(*arena, 0, 0, 0, 0, 0, 0, 0, 0)
				if decodeLowerHexInto(rgRows[i].SpanID, (*arena)[off:off+8]) {
					return parquet.FixedLenByteArrayValue((*arena)[off : off+8]).Level(0, 1, ci)
				}
				*arena = (*arena)[:off]
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasSpanRaw {
			ci := colMap["span_id_raw"]
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				sid := rgRows[i].SpanID
				if sid != "" && !isLowerHexLen(sid, 16) {
					return parquet.ByteArrayValue(stringToReadOnlyBytes(sid)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		// Severity, Service, Host (tokenize unique values once per RG).
		clear(seenStr)
		if err := writeColumnChunked(cw[colMap["severity"]], rgLen, valBuf, func(i int) parquet.Value {
			s := rgRows[i].Severity
			if s != "" {
				if _, ok := seenStr[s]; !ok {
					seenStr[s] = struct{}{}
					ib.addTokensFromText(s)
				}
			}
			return parquet.ByteArrayValue(stringToReadOnlyBytes(s))
		}); err != nil {
			return nil, nil, err
		}
		if err := writeColumnChunked(cw[colMap["severity_num"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.Int32Value(rgRows[i].SeverityNum)
		}); err != nil {
			return nil, nil, err
		}
		clear(seenStr)
		if err := writeColumnChunked(cw[colMap["service"]], rgLen, valBuf, func(i int) parquet.Value {
			s := rgRows[i].Service
			if s != "" {
				if _, ok := seenStr[s]; !ok {
					seenStr[s] = struct{}{}
					ib.addTokensFromText(s)
				}
			}
			return parquet.ByteArrayValue(stringToReadOnlyBytes(s))
		}); err != nil {
			return nil, nil, err
		}
		clear(seenStr)
		if err := writeColumnChunked(cw[colMap["host"]], rgLen, valBuf, func(i int) parquet.Value {
			s := rgRows[i].Host
			if s != "" {
				if _, ok := seenStr[s]; !ok {
					seenStr[s] = struct{}{}
					ib.addTokensFromText(s)
				}
			}
			return parquet.ByteArrayValue(stringToReadOnlyBytes(s))
		}); err != nil {
			return nil, nil, err
		}

		if useCLP {
			clear(seenStr)
			prevT := ""
			if err := writeColumnChunked(cw[colMap["body_tmpl"]], rgLen, valBuf, func(i int) parquet.Value {
				t := clpRowAt(start + i).Template
				if t != "" && t != prevT {
					prevT = t
					if _, ok := seenStr[t]; !ok {
						seenStr[t] = struct{}{}
						ib.addTokensFromText(t)
					}
				}
				return parquet.ByteArrayValue(stringToReadOnlyBytes(t))
			}); err != nil {
				return nil, nil, err
			}

			for k, colName := range sVarCols {
				ci := colMap[colName]
				clear(seenStr)
				prevS := ""
				if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
					c := clpRowAt(start + i)
					if k < int(c.SLen) {
						v := arena.sVars[int(c.SOff)+k]
						if v != "" && v != prevS && !(ib.curWordOver && ib.curNumHexOver) {
							prevS = v
							if _, ok := seenStr[v]; !ok {
								seenStr[v] = struct{}{}
								ib.addTokensFromText(v)
							}
						}
						return parquet.ByteArrayValue(stringToReadOnlyBytes(v)).Level(0, 1, ci)
					}
					return parquet.NullValue().Level(0, 0, ci)
				}); err != nil {
					return nil, nil, err
				}
			}

			for k, colName := range iVarCols {
				ci := colMap[colName]
				clear(seenInt)
				if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
					c := clpRowAt(start + i)
					if k < int(c.ILen) {
						v := arena.iVars[int(c.IOff)+k]
						if !ib.curNumHexOver {
							if _, ok := seenInt[v]; !ok {
								seenInt[v] = struct{}{}
								ib.addInt64Token(v)
							}
						}
						return parquet.Int64Value(v).Level(0, 1, ci)
					}
					return parquet.NullValue().Level(0, 0, ci)
				}); err != nil {
					return nil, nil, err
				}
			}

			for k, colName := range ipVarCols {
				ci := colMap[colName]
				clear(seenIP)
				if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
					c := clpRowAt(start + i)
					if k < int(c.IPLen) {
						v := arena.ipVars[int(c.IPOff)+k]
						if !ib.curNumHexOver {
							if _, ok := seenIP[v]; !ok {
								seenIP[v] = struct{}{}
								ib.addIPv4Tokens(v)
							}
						}
						return parquet.Int32Value(int32(v)).Level(0, 1, ci)
					}
					return parquet.NullValue().Level(0, 0, ci)
				}); err != nil {
					return nil, nil, err
				}
			}

			if hasOverflow {
				ci := colMap["bv_overflow"]
				if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &overflowScratch, func(i int, bArena *[]byte) parquet.Value {
					c := clpRowAt(start + i)
					sSlice := arena.sVars[c.SOff : int(c.SOff)+int(c.SLen)]
					iSlice := arena.iVars[c.IOff : int(c.IOff)+int(c.ILen)]
					ipSlice := arena.ipVars[c.IPOff : int(c.IPOff)+int(c.IPLen)]
					if ob, has := appendCLPOverflowArena(sSlice, iSlice, ipSlice, bArena); has {
						for _, s := range sSlice[v2MaxCLPSVars:] {
							ib.addTokensFromText(s)
						}
						for _, iv := range iSlice[v2MaxCLPIVars:] {
							ib.addInt64Token(iv)
						}
						for _, ip := range ipSlice[v2MaxCLPIPVars:] {
							ib.addIPv4Tokens(ip)
						}
						return parquet.ByteArrayValue(ob).Level(0, 1, ci)
					}
					return parquet.NullValue().Level(0, 0, ci)
				}); err != nil {
					return nil, nil, err
				}
			}
		} else {
			clear(seenStr)
			if err := writeColumnChunked(cw[colMap["body"]], rgLen, valBuf, func(i int) parquet.Value {
				b := rgRows[i].Body
				if b != "" {
					if _, ok := seenStr[b]; !ok {
						seenStr[b] = struct{}{}
						ib.addTokensFromText(b)
					}
				}
				return parquet.ByteArrayValue(stringToReadOnlyBytes(b))
			}); err != nil {
				return nil, nil, err
			}
		}

		// Promoted attrs columns.
		for pi, pk := range promotedKeys {
			ci := colMap[promoColNames[pi]]
			ib.addTokensFromText(pk)
			clear(seenStr)
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				if v, ok := rgRows[i].Attrs[pk]; ok {
					if v != "" {
						if _, seen := seenStr[v]; !seen {
							seenStr[v] = struct{}{}
							ib.addTokensFromText(v)
						}
					}
					return parquet.ByteArrayValue(stringToReadOnlyBytes(v)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		if hasAttrsBin {
			ci := colMap["attrs_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &attrsScratch, func(i int, arena *[]byte) parquet.Value {
				attrs := rgRows[i].Attrs
				if ab, has := appendOverflowAttrsBinary(attrs, promoMap, &keysScratch, arena); has {
					for k, v := range attrs {
						if promoMap != nil {
							if _, ok := promoMap[k]; ok {
								continue
							}
						}
						ib.addTokensFromText(k)
						ib.addTokensFromText(v)
					}
					return parquet.ByteArrayValue(ab).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		if _, err := rgWriter.Commit(); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: commit log v2 rowgroup: %w", err)
		}
		ib.finishRowGroup()
	}

	if err := pw.Close(); err != nil {
		return nil, nil, fmt.Errorf("storage: close log v2 parquet writer: %w", err)
	}
	idxBytes, err := ib.build().MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), idxBytes, nil
}

func encodeSpanSegmentV2(rows []model.SpanRecord, explicitRowsPerRG, level int) ([]byte, []byte, error) {
	n := len(rows)
	rowsPerRG, pageBufBytes, codec := tieredParquetConfig(explicitRowsPerRG, level)

	var (
		hasEndTSDelta bool
		hasTraceBin   bool
		hasTraceRaw   bool
		hasSpanBin    bool
		hasSpanRaw    bool
		hasParentBin  bool
		hasParentRaw  bool
		hasStatusMsg  bool
		hasEvents     bool
	)
	for i := 0; i < n; i++ {
		r := &rows[i]
		if r.EndTimestamp != r.Timestamp+r.DurationNS {
			hasEndTSDelta = true
		}
		if r.TraceID != "" {
			if isLowerHexLen(r.TraceID, 32) {
				hasTraceBin = true
			} else {
				hasTraceRaw = true
			}
		}
		if r.SpanID != "" {
			if isLowerHexLen(r.SpanID, 16) {
				hasSpanBin = true
			} else {
				hasSpanRaw = true
			}
		}
		if r.ParentSpanID != "" {
			if isLowerHexLen(r.ParentSpanID, 16) {
				hasParentBin = true
			} else {
				hasParentRaw = true
			}
		}
		if r.StatusMsg != "" {
			hasStatusMsg = true
		}
		if len(r.Events) > 0 {
			hasEvents = true
		}
	}

	promotedKeys, promoMap := selectPromotedAttrs(n, func(i int) map[string]string { return rows[i].Attrs })
	hasAttrsBin := false
	for i := 0; i < n; i++ {
		for k := range rows[i].Attrs {
			if promoMap == nil {
				hasAttrsBin = true
				break
			}
			if _, ok := promoMap[k]; !ok {
				hasAttrsBin = true
				break
			}
		}
		if hasAttrsBin {
			break
		}
	}

	group := parquet.Group{
		"tenant_id":   parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"seq":         parquet.Encoded(parquet.Uint(64), &parquet.DeltaBinaryPacked),
		"timestamp":   parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked),
		"duration_ns": parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked),
		"service":     parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"operation":   parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"kind":        parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"status_code": parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"host":        parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
	}
	if hasEndTSDelta {
		group["end_ts_delta"] = parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked)
	}
	if hasTraceBin {
		group["trace_id_bin"] = parquet.Optional(parquet.Leaf(parquet.FixedLenByteArrayType(16)))
	}
	if hasTraceRaw {
		group["trace_id_raw"] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	if hasSpanBin {
		group["span_id_bin"] = parquet.Optional(parquet.Leaf(parquet.FixedLenByteArrayType(8)))
	}
	if hasSpanRaw {
		group["span_id_raw"] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	if hasParentBin {
		group["parent_span_id_bin"] = parquet.Optional(parquet.Leaf(parquet.FixedLenByteArrayType(8)))
	}
	if hasParentRaw {
		group["parent_span_id_raw"] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	if hasStatusMsg {
		group["status_msg"] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	if hasEvents {
		group["events_bin"] = parquet.Optional(parquet.Encoded(parquet.Leaf(parquet.ByteArrayType), &parquet.DeltaLengthByteArray))
	}
	promoColNames := make([]string, len(promotedKeys))
	for i, pk := range promotedKeys {
		colName := "attr." + pk
		promoColNames[i] = colName
		group[colName] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	if hasAttrsBin {
		group["attrs_bin"] = parquet.Optional(parquet.Encoded(parquet.Leaf(parquet.ByteArrayType), &parquet.DeltaLengthByteArray))
	}

	schema := parquet.NewSchema("span_v2", group)
	colMap := buildSchemaColMap(schema)

	numRG := (n + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilderV3(numRG, level >= 1)

	var buf bytes.Buffer
	buf.Grow(max(4096, n*48))
	pw := parquet.NewGenericWriter[any](
		&buf,
		schema,
		parquet.DataPageVersion(2),
		parquet.Compression(codec),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
		parquet.PageBufferSize(pageBufBytes),
		parquet.KeyValueMetadata(v2FormatKey, v2FormatVal),
	)

	valBuf := make([]parquet.Value, 0, v2WriteBatchSize)
	seenStr := make(map[string]struct{}, 128)
	var keysScratch, evKeysScratch []string
	var attrsScratch, evAttrScratch, eventsScratch []byte
	var hexArena []byte

	for start := 0; start < n; start += rowsPerRG {
		end := min(start+rowsPerRG, n)
		rgIdx := start / rowsPerRG
		rgLen := end - start
		rgRows := rows[start:end]

		ib.beginRowGroup(rgIdx)
		for i := 0; i < rgLen; i++ {
			r := &rgRows[i]
			ib.observeTS(rgIdx, r.Timestamp)
			ib.addFieldValue("trace_id", r.TraceID)
			ib.addFieldValue("span_id", r.SpanID)
			ib.addFieldValue("service", r.Service)
			ib.addFieldValue("host", r.Host)
			if r.TraceID != "" {
				ib.addTokensFromText(r.TraceID)
			}
			if r.SpanID != "" {
				ib.addTokensFromText(r.SpanID)
			}
			if r.ParentSpanID != "" {
				ib.addTokensFromText(r.ParentSpanID)
			}
			if len(r.Attrs) == 0 {
				ib.addFieldValue("user", "")
				ib.addFieldValue("src_ip", "")
			} else {
				var addedUser, addedIP bool
				for _, uk := range userAttrKeys {
					if v, ok := r.Attrs[uk]; ok {
						ib.addFieldValue("user", v)
						addedUser = true
					}
				}
				if !addedUser {
					ib.addFieldValue("user", "")
				}
				for _, sk := range srcIPAttrKeys {
					if v, ok := r.Attrs[sk]; ok {
						ib.addFieldValue("src_ip", v)
						addedIP = true
					}
				}
				if !addedIP {
					ib.addFieldValue("src_ip", "")
				}
				if v, ok := r.Attrs["service.name"]; ok && v != "" {
					ib.addFieldValue("service", v)
				}
				if v, ok := r.Attrs["service"]; ok && v != "" {
					ib.addFieldValue("service", v)
				}
				if v, ok := r.Attrs["host.name"]; ok && v != "" {
					ib.addFieldValue("host", v)
				}
				if v, ok := r.Attrs["host"]; ok && v != "" {
					ib.addFieldValue("host", v)
				}
			}
		}

		rgWriter := pw.BeginRowGroup()
		cw := rgWriter.ColumnWriters()

		if err := writeColumnChunked(cw[colMap["tenant_id"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.ByteArrayValue(stringToReadOnlyBytes(rgRows[i].TenantID))
		}); err != nil {
			return nil, nil, err
		}
		if err := writeColumnChunked(cw[colMap["seq"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.Int64Value(int64(rgRows[i].Seq))
		}); err != nil {
			return nil, nil, err
		}
		if err := writeColumnChunked(cw[colMap["timestamp"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.Int64Value(rgRows[i].Timestamp)
		}); err != nil {
			return nil, nil, err
		}
		if err := writeColumnChunked(cw[colMap["duration_ns"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.Int64Value(rgRows[i].DurationNS)
		}); err != nil {
			return nil, nil, err
		}
		if hasEndTSDelta {
			if err := writeColumnChunked(cw[colMap["end_ts_delta"]], rgLen, valBuf, func(i int) parquet.Value {
				r := &rgRows[i]
				return parquet.Int64Value(r.EndTimestamp - (r.Timestamp + r.DurationNS))
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasTraceBin {
			ci := colMap["trace_id_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &hexArena, func(i int, arena *[]byte) parquet.Value {
				off := len(*arena)
				*arena = append(*arena, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
				if decodeLowerHexInto(rgRows[i].TraceID, (*arena)[off:off+16]) {
					return parquet.FixedLenByteArrayValue((*arena)[off : off+16]).Level(0, 1, ci)
				}
				*arena = (*arena)[:off]
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasTraceRaw {
			ci := colMap["trace_id_raw"]
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				s := rgRows[i].TraceID
				if s != "" && !isLowerHexLen(s, 32) {
					return parquet.ByteArrayValue(stringToReadOnlyBytes(s)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasSpanBin {
			ci := colMap["span_id_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &hexArena, func(i int, arena *[]byte) parquet.Value {
				off := len(*arena)
				*arena = append(*arena, 0, 0, 0, 0, 0, 0, 0, 0)
				if decodeLowerHexInto(rgRows[i].SpanID, (*arena)[off:off+8]) {
					return parquet.FixedLenByteArrayValue((*arena)[off : off+8]).Level(0, 1, ci)
				}
				*arena = (*arena)[:off]
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasSpanRaw {
			ci := colMap["span_id_raw"]
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				s := rgRows[i].SpanID
				if s != "" && !isLowerHexLen(s, 16) {
					return parquet.ByteArrayValue(stringToReadOnlyBytes(s)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasParentBin {
			ci := colMap["parent_span_id_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &hexArena, func(i int, arena *[]byte) parquet.Value {
				off := len(*arena)
				*arena = append(*arena, 0, 0, 0, 0, 0, 0, 0, 0)
				if decodeLowerHexInto(rgRows[i].ParentSpanID, (*arena)[off:off+8]) {
					return parquet.FixedLenByteArrayValue((*arena)[off : off+8]).Level(0, 1, ci)
				}
				*arena = (*arena)[:off]
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasParentRaw {
			ci := colMap["parent_span_id_raw"]
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				s := rgRows[i].ParentSpanID
				if s != "" && !isLowerHexLen(s, 16) {
					return parquet.ByteArrayValue(stringToReadOnlyBytes(s)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		for _, spec := range []struct {
			name string
			get  func(i int) string
		}{
			{"service", func(i int) string { return rgRows[i].Service }},
			{"operation", func(i int) string { return rgRows[i].Operation }},
			{"kind", func(i int) string { return rgRows[i].Kind }},
			{"status_code", func(i int) string { return rgRows[i].StatusCode }},
			{"host", func(i int) string { return rgRows[i].Host }},
		} {
			clear(seenStr)
			if err := writeColumnChunked(cw[colMap[spec.name]], rgLen, valBuf, func(i int) parquet.Value {
				s := spec.get(i)
				if s != "" {
					if _, ok := seenStr[s]; !ok {
						seenStr[s] = struct{}{}
						ib.addTokensFromText(s)
					}
				}
				return parquet.ByteArrayValue(stringToReadOnlyBytes(s))
			}); err != nil {
				return nil, nil, err
			}
		}

		if hasStatusMsg {
			ci := colMap["status_msg"]
			clear(seenStr)
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				s := rgRows[i].StatusMsg
				if s != "" {
					if _, ok := seenStr[s]; !ok {
						seenStr[s] = struct{}{}
						ib.addTokensFromText(s)
					}
					return parquet.ByteArrayValue(stringToReadOnlyBytes(s)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		if hasEvents {
			ci := colMap["events_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &eventsScratch, func(i int, arena *[]byte) parquet.Value {
				r := &rgRows[i]
				if eb, has := appendSpanEventsBinary(r.Timestamp, r.Events, &evKeysScratch, &evAttrScratch, arena); has {
					for ei := range r.Events {
						ib.addTokensFromText(r.Events[ei].Name)
						for k, v := range r.Events[ei].Attrs {
							ib.addTokensFromText(k)
							ib.addTokensFromText(v)
						}
					}
					return parquet.ByteArrayValue(eb).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		for pi, pk := range promotedKeys {
			ci := colMap[promoColNames[pi]]
			ib.addTokensFromText(pk)
			clear(seenStr)
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				if v, ok := rgRows[i].Attrs[pk]; ok {
					if v != "" {
						if _, seen := seenStr[v]; !seen {
							seenStr[v] = struct{}{}
							ib.addTokensFromText(v)
						}
					}
					return parquet.ByteArrayValue(stringToReadOnlyBytes(v)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		if hasAttrsBin {
			ci := colMap["attrs_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &attrsScratch, func(i int, arena *[]byte) parquet.Value {
				attrs := rgRows[i].Attrs
				if ab, has := appendOverflowAttrsBinary(attrs, promoMap, &keysScratch, arena); has {
					for k, v := range attrs {
						if promoMap != nil {
							if _, ok := promoMap[k]; ok {
								continue
							}
						}
						ib.addTokensFromText(k)
						ib.addTokensFromText(v)
					}
					return parquet.ByteArrayValue(ab).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		if _, err := rgWriter.Commit(); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: commit span v2 rowgroup: %w", err)
		}
		ib.finishRowGroup()
	}

	if err := pw.Close(); err != nil {
		return nil, nil, fmt.Errorf("storage: close span v2 parquet writer: %w", err)
	}
	idxBytes, err := ib.build().MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), idxBytes, nil
}

func encodeMetricSegmentV2(rows []model.MetricPoint, explicitRowsPerRG, level int) ([]byte, []byte, error) {
	n := len(rows)
	rowsPerRG, pageBufBytes, codec := tieredParquetConfig(explicitRowsPerRG, level)

	var (
		hasCount      bool
		hasSum        bool
		hasBuckets    bool
		hasCounts     bool
		hasExTraceBin bool
		hasExTraceRaw bool
		hasExSpanBin  bool
		hasExSpanRaw  bool
	)
	for i := 0; i < n; i++ {
		r := &rows[i]
		if r.Count != 0 {
			hasCount = true
		}
		if r.Sum != 0 {
			hasSum = true
		}
		if len(r.Buckets) > 0 {
			hasBuckets = true
		}
		if len(r.BucketCounts) > 0 {
			hasCounts = true
		}
		if r.ExemplarTraceID != "" {
			if isLowerHexLen(r.ExemplarTraceID, 32) {
				hasExTraceBin = true
			} else {
				hasExTraceRaw = true
			}
		}
		if r.ExemplarSpanID != "" {
			if isLowerHexLen(r.ExemplarSpanID, 16) {
				hasExSpanBin = true
			} else {
				hasExSpanRaw = true
			}
		}
	}

	promotedKeys, promoMap := selectPromotedAttrs(n, func(i int) map[string]string { return rows[i].Attrs })
	hasAttrsBin := false
	for i := 0; i < n; i++ {
		for k := range rows[i].Attrs {
			if promoMap == nil {
				hasAttrsBin = true
				break
			}
			if _, ok := promoMap[k]; !ok {
				hasAttrsBin = true
				break
			}
		}
		if hasAttrsBin {
			break
		}
	}

	group := parquet.Group{
		"tenant_id": parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"seq":       parquet.Encoded(parquet.Uint(64), &parquet.DeltaBinaryPacked),
		"timestamp": parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked),
		"name":      parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"kind":      parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"value":     parquet.Encoded(parquet.Leaf(parquet.DoubleType), &parquet.ByteStreamSplit),
		"service":   parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
		"host":      parquet.Encoded(parquet.String(), &parquet.RLEDictionary),
	}
	if hasCount {
		group["count"] = parquet.Encoded(parquet.Uint(64), &parquet.DeltaBinaryPacked)
	}
	if hasSum {
		group["sum"] = parquet.Encoded(parquet.Leaf(parquet.DoubleType), &parquet.ByteStreamSplit)
	}
	if hasBuckets {
		group["buckets_bin"] = parquet.Optional(parquet.Encoded(parquet.Leaf(parquet.ByteArrayType), &parquet.RLEDictionary))
	}
	if hasCounts {
		group["bucket_counts_bin"] = parquet.Optional(parquet.Encoded(parquet.Leaf(parquet.ByteArrayType), &parquet.DeltaLengthByteArray))
	}
	if hasExTraceBin {
		group["exemplar_trace_id_bin"] = parquet.Optional(parquet.Leaf(parquet.FixedLenByteArrayType(16)))
	}
	if hasExTraceRaw {
		group["exemplar_trace_id_raw"] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	if hasExSpanBin {
		group["exemplar_span_id_bin"] = parquet.Optional(parquet.Leaf(parquet.FixedLenByteArrayType(8)))
	}
	if hasExSpanRaw {
		group["exemplar_span_id_raw"] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	promoColNames := make([]string, len(promotedKeys))
	for i, pk := range promotedKeys {
		colName := "attr." + pk
		promoColNames[i] = colName
		group[colName] = parquet.Optional(parquet.Encoded(parquet.String(), &parquet.RLEDictionary))
	}
	if hasAttrsBin {
		group["attrs_bin"] = parquet.Optional(parquet.Encoded(parquet.Leaf(parquet.ByteArrayType), &parquet.DeltaLengthByteArray))
	}

	schema := parquet.NewSchema("metric_v2", group)
	colMap := buildSchemaColMap(schema)

	numRG := (n + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilderV3(numRG, level >= 1)

	var buf bytes.Buffer
	buf.Grow(max(4096, n*32))
	pw := parquet.NewGenericWriter[any](
		&buf,
		schema,
		parquet.DataPageVersion(2),
		parquet.Compression(codec),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
		parquet.PageBufferSize(pageBufBytes),
		parquet.KeyValueMetadata(v2FormatKey, v2FormatVal),
	)

	valBuf := make([]parquet.Value, 0, v2WriteBatchSize)
	seenStr := make(map[string]struct{}, 128)
	var keysScratch []string
	var attrsScratch, bScratch, bcScratch []byte
	var hexArena []byte

	for start := 0; start < n; start += rowsPerRG {
		end := min(start+rowsPerRG, n)
		rgIdx := start / rowsPerRG
		rgLen := end - start
		rgRows := rows[start:end]

		ib.beginRowGroup(rgIdx)
		for i := 0; i < rgLen; i++ {
			r := &rgRows[i]
			ib.observeTS(rgIdx, r.Timestamp)
			ib.addFieldValue("trace_id", r.ExemplarTraceID)
			ib.addFieldValue("span_id", r.ExemplarSpanID)
			ib.addFieldValue("service", r.Service)
			ib.addFieldValue("host", r.Host)
			if r.ExemplarTraceID != "" {
				ib.addTokensFromText(r.ExemplarTraceID)
			}
			if r.ExemplarSpanID != "" {
				ib.addTokensFromText(r.ExemplarSpanID)
			}
			if len(r.Attrs) == 0 {
				ib.addFieldValue("user", "")
				ib.addFieldValue("src_ip", "")
			} else {
				var addedUser, addedIP bool
				for _, uk := range userAttrKeys {
					if v, ok := r.Attrs[uk]; ok {
						ib.addFieldValue("user", v)
						addedUser = true
					}
				}
				if !addedUser {
					ib.addFieldValue("user", "")
				}
				for _, sk := range srcIPAttrKeys {
					if v, ok := r.Attrs[sk]; ok {
						ib.addFieldValue("src_ip", v)
						addedIP = true
					}
				}
				if !addedIP {
					ib.addFieldValue("src_ip", "")
				}
				if v, ok := r.Attrs["service.name"]; ok && v != "" {
					ib.addFieldValue("service", v)
				}
				if v, ok := r.Attrs["service"]; ok && v != "" {
					ib.addFieldValue("service", v)
				}
				if v, ok := r.Attrs["host.name"]; ok && v != "" {
					ib.addFieldValue("host", v)
				}
				if v, ok := r.Attrs["host"]; ok && v != "" {
					ib.addFieldValue("host", v)
				}
			}
		}

		rgWriter := pw.BeginRowGroup()
		cw := rgWriter.ColumnWriters()

		if err := writeColumnChunked(cw[colMap["tenant_id"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.ByteArrayValue(stringToReadOnlyBytes(rgRows[i].TenantID))
		}); err != nil {
			return nil, nil, err
		}
		if err := writeColumnChunked(cw[colMap["seq"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.Int64Value(int64(rgRows[i].Seq))
		}); err != nil {
			return nil, nil, err
		}
		if err := writeColumnChunked(cw[colMap["timestamp"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.Int64Value(rgRows[i].Timestamp)
		}); err != nil {
			return nil, nil, err
		}

		for _, spec := range []struct {
			name string
			get  func(i int) string
		}{
			{"name", func(i int) string { return rgRows[i].Name }},
			{"kind", func(i int) string { return rgRows[i].Kind }},
			{"service", func(i int) string { return rgRows[i].Service }},
			{"host", func(i int) string { return rgRows[i].Host }},
		} {
			clear(seenStr)
			if err := writeColumnChunked(cw[colMap[spec.name]], rgLen, valBuf, func(i int) parquet.Value {
				s := spec.get(i)
				if s != "" {
					if _, ok := seenStr[s]; !ok {
						seenStr[s] = struct{}{}
						ib.addTokensFromText(s)
					}
				}
				return parquet.ByteArrayValue(stringToReadOnlyBytes(s))
			}); err != nil {
				return nil, nil, err
			}
		}

		if err := writeColumnChunked(cw[colMap["value"]], rgLen, valBuf, func(i int) parquet.Value {
			return parquet.DoubleValue(rgRows[i].Value)
		}); err != nil {
			return nil, nil, err
		}
		if hasCount {
			if err := writeColumnChunked(cw[colMap["count"]], rgLen, valBuf, func(i int) parquet.Value {
				return parquet.Int64Value(int64(rgRows[i].Count))
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasSum {
			if err := writeColumnChunked(cw[colMap["sum"]], rgLen, valBuf, func(i int) parquet.Value {
				return parquet.DoubleValue(rgRows[i].Sum)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasBuckets {
			ci := colMap["buckets_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &bScratch, func(i int, arena *[]byte) parquet.Value {
				if bb, has := appendBucketsBinary(rgRows[i].Buckets, arena); has {
					return parquet.ByteArrayValue(bb).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasCounts {
			ci := colMap["bucket_counts_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &bcScratch, func(i int, arena *[]byte) parquet.Value {
				if cb, has := appendBucketCountsBinary(rgRows[i].BucketCounts, arena); has {
					return parquet.ByteArrayValue(cb).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasExTraceBin {
			ci := colMap["exemplar_trace_id_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &hexArena, func(i int, arena *[]byte) parquet.Value {
				off := len(*arena)
				*arena = append(*arena, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
				if decodeLowerHexInto(rgRows[i].ExemplarTraceID, (*arena)[off:off+16]) {
					return parquet.FixedLenByteArrayValue((*arena)[off : off+16]).Level(0, 1, ci)
				}
				*arena = (*arena)[:off]
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasExTraceRaw {
			ci := colMap["exemplar_trace_id_raw"]
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				s := rgRows[i].ExemplarTraceID
				if s != "" && !isLowerHexLen(s, 32) {
					return parquet.ByteArrayValue(stringToReadOnlyBytes(s)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasExSpanBin {
			ci := colMap["exemplar_span_id_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &hexArena, func(i int, arena *[]byte) parquet.Value {
				off := len(*arena)
				*arena = append(*arena, 0, 0, 0, 0, 0, 0, 0, 0)
				if decodeLowerHexInto(rgRows[i].ExemplarSpanID, (*arena)[off:off+8]) {
					return parquet.FixedLenByteArrayValue((*arena)[off : off+8]).Level(0, 1, ci)
				}
				*arena = (*arena)[:off]
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}
		if hasExSpanRaw {
			ci := colMap["exemplar_span_id_raw"]
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				s := rgRows[i].ExemplarSpanID
				if s != "" && !isLowerHexLen(s, 16) {
					return parquet.ByteArrayValue(stringToReadOnlyBytes(s)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		for pi, pk := range promotedKeys {
			ci := colMap[promoColNames[pi]]
			ib.addTokensFromText(pk)
			clear(seenStr)
			if err := writeColumnChunked(cw[ci], rgLen, valBuf, func(i int) parquet.Value {
				if v, ok := rgRows[i].Attrs[pk]; ok {
					if v != "" {
						if _, seen := seenStr[v]; !seen {
							seenStr[v] = struct{}{}
							ib.addTokensFromText(v)
						}
					}
					return parquet.ByteArrayValue(stringToReadOnlyBytes(v)).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		if hasAttrsBin {
			ci := colMap["attrs_bin"]
			if err := writeColumnChunkedArena(cw[ci], rgLen, valBuf, &attrsScratch, func(i int, arena *[]byte) parquet.Value {
				attrs := rgRows[i].Attrs
				if ab, has := appendOverflowAttrsBinary(attrs, promoMap, &keysScratch, arena); has {
					for k, v := range attrs {
						if promoMap != nil {
							if _, ok := promoMap[k]; ok {
								continue
							}
						}
						ib.addTokensFromText(k)
						ib.addTokensFromText(v)
					}
					return parquet.ByteArrayValue(ab).Level(0, 1, ci)
				}
				return parquet.NullValue().Level(0, 0, ci)
			}); err != nil {
				return nil, nil, err
			}
		}

		if _, err := rgWriter.Commit(); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: commit metric v2 rowgroup: %w", err)
		}
		ib.finishRowGroup()
	}

	if err := pw.Close(); err != nil {
		return nil, nil, fmt.Errorf("storage: close metric v2 parquet writer: %w", err)
	}
	idxBytes, err := ib.build().MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), idxBytes, nil
}
