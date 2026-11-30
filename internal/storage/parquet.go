package storage

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress"
	pzstd "github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/phr3nzy/siembox/internal/model"
)

const (
	DefaultRowsPerRowGroup = 1024
	attrsBinMagic          = byte(0x01)
	parquetPageBufBytes    = 256 * 1024
)

var (
	parquetZstdL0 = &pzstd.Codec{Level: pzstd.SpeedDefault}
	parquetZstdL1 = &parquet.Zstd

	logWriterPoolL0    = newGenericWriterPool[parquetLogRow](0)
	logWriterPoolL1    = newGenericWriterPool[parquetLogRow](1)
	spanWriterPoolL0   = newGenericWriterPool[parquetSpanRow](0)
	spanWriterPoolL1   = newGenericWriterPool[parquetSpanRow](1)
	metricWriterPoolL0 = newGenericWriterPool[parquetMetricRow](0)
	metricWriterPoolL1 = newGenericWriterPool[parquetMetricRow](1)

	logReadBatchPool     = sync.Pool{New: func() any { s := make([]parquetLogRow, 256); return &s }}
	logCoreReadBatchPool = sync.Pool{New: func() any { s := make([]parquetLogCoreRow, 512); return &s }}
	logNoAttrBatchPool   = sync.Pool{New: func() any { s := make([]parquetLogNoAttrsRow, 256); return &s }}
	spanReadBatchPool    = sync.Pool{New: func() any { s := make([]parquetSpanRow, 256); return &s }}
	spanCoreBatchPool    = sync.Pool{New: func() any { s := make([]parquetSpanCoreRow, 512); return &s }}
	metricReadBatchPool  = sync.Pool{New: func() any { s := make([]parquetMetricRow, 256); return &s }}
)

func newGenericWriterPool[T any](level int) *sync.Pool {
	return &sync.Pool{
		New: func() any {
			return parquet.NewGenericWriter[T](
				io.Discard,
				parquet.Compression(parquetCodecForLevel(level)),
				parquet.MaxRowsPerRowGroup(int64(DefaultRowsPerRowGroup)),
				parquet.PageBufferSize(parquetPageBufBytes),
			)
		},
	}
}

func parquetCodecForLevel(level int) compress.Codec {
	if level == 0 {
		return parquetZstdL0
	}
	return parquetZstdL1
}

// Projected Parquet row schemas allow parquet-go to skip reading and decompressing
// unneeded heavy columns (body, attrs_json, trace_id, span_id, events_json).
type parquetLogCoreRow struct {
	TenantID    string `parquet:"tenant_id"`
	Seq         uint64 `parquet:"seq"`
	Timestamp   int64  `parquet:"timestamp"`
	Severity    string `parquet:"severity"`
	SeverityNum int32  `parquet:"severity_num"`
	Service     string `parquet:"service"`
	Host        string `parquet:"host"`
}

type parquetLogNoAttrsRow struct {
	TenantID    string `parquet:"tenant_id"`
	Seq         uint64 `parquet:"seq"`
	Timestamp   int64  `parquet:"timestamp"`
	IngestTS    int64  `parquet:"ingest_ts"`
	TraceID     string `parquet:"trace_id"`
	SpanID      string `parquet:"span_id"`
	Severity    string `parquet:"severity"`
	SeverityNum int32  `parquet:"severity_num"`
	Service     string `parquet:"service"`
	Host        string `parquet:"host"`
	Body        string `parquet:"body"`
	User        string `parquet:"user"`
	SrcIP       string `parquet:"src_ip"`
}

type parquetSpanCoreRow struct {
	TenantID     string `parquet:"tenant_id"`
	Seq          uint64 `parquet:"seq"`
	Timestamp    int64  `parquet:"timestamp"`
	EndTimestamp int64  `parquet:"end_timestamp"`
	DurationNS   int64  `parquet:"duration_ns"`
	TraceID      string `parquet:"trace_id"`
	SpanID       string `parquet:"span_id"`
	ParentSpanID string `parquet:"parent_span_id"`
	Service      string `parquet:"service"`
	Operation    string `parquet:"operation"`
	Kind         string `parquet:"kind"`
	StatusCode   string `parquet:"status_code"`
	Host         string `parquet:"host"`
}

type parquetLogRow struct {
	TenantID    string `parquet:"tenant_id"`
	Seq         uint64 `parquet:"seq"`
	Timestamp   int64  `parquet:"timestamp"`
	IngestTS    int64  `parquet:"ingest_ts"`
	TraceID     string `parquet:"trace_id"`
	SpanID      string `parquet:"span_id"`
	Severity    string `parquet:"severity"`
	SeverityNum int32  `parquet:"severity_num"`
	Service     string `parquet:"service"`
	Host        string `parquet:"host"`
	Body        string `parquet:"body"`
	User        string `parquet:"user"`
	SrcIP       string `parquet:"src_ip"`
	AttrsJSON   string `parquet:"attrs_json"`
}

type parquetSpanRow struct {
	TenantID     string `parquet:"tenant_id"`
	Seq          uint64 `parquet:"seq"`
	Timestamp    int64  `parquet:"timestamp"`
	EndTimestamp int64  `parquet:"end_timestamp"`
	DurationNS   int64  `parquet:"duration_ns"`
	TraceID      string `parquet:"trace_id"`
	SpanID       string `parquet:"span_id"`
	ParentSpanID string `parquet:"parent_span_id"`
	Service      string `parquet:"service"`
	Operation    string `parquet:"operation"`
	Kind         string `parquet:"kind"`
	StatusCode   string `parquet:"status_code"`
	StatusMsg    string `parquet:"status_msg"`
	Host         string `parquet:"host"`
	AttrsJSON    string `parquet:"attrs_json"`
	EventsJSON   string `parquet:"events_json"`
}

type parquetMetricRow struct {
	TenantID         string  `parquet:"tenant_id"`
	Seq              uint64  `parquet:"seq"`
	Timestamp        int64   `parquet:"timestamp"`
	Name             string  `parquet:"name"`
	Kind             string  `parquet:"kind"`
	Value            float64 `parquet:"value"`
	Count            uint64  `parquet:"count"`
	Sum              float64 `parquet:"sum"`
	BucketsJSON      string  `parquet:"buckets_json"`
	BucketCountsJSON string  `parquet:"bucket_counts_json"`
	Service          string  `parquet:"service"`
	Host             string  `parquet:"host"`
	AttrsJSON        string  `parquet:"attrs_json"`
	ExemplarTraceID  string  `parquet:"exemplar_trace_id"`
	ExemplarSpanID   string  `parquet:"exemplar_span_id"`
}

func firstAttr(attrs map[string]string, keys []string) string {
	for _, k := range keys {
		if v, ok := attrs[k]; ok && v != "" {
			return v
		}
	}
	return ""
}

func encodeAttrsBinary(m map[string]string, keys *[]string, scratch *[]byte) string {
	if len(m) == 0 {
		return ""
	}
	ks := (*keys)[:0]
	for k := range m {
		ks = append(ks, k)
	}
	if len(ks) > 1 {
		sort.Strings(ks)
	}
	*keys = ks

	buf := (*scratch)[:0]
	buf = append(buf, attrsBinMagic)
	buf = binary.AppendUvarint(buf, uint64(len(ks)))
	for _, k := range ks {
		v := m[k]
		buf = binary.AppendUvarint(buf, uint64(len(k)))
		buf = append(buf, k...)
		buf = binary.AppendUvarint(buf, uint64(len(v)))
		buf = append(buf, v...)
	}
	*scratch = buf
	return string(buf)
}

func readUvarintString(s string, off int) (uint64, int, bool) {
	var x uint64
	var shift uint
	for i := 0; i < binary.MaxVarintLen64 && off+i < len(s); i++ {
		b := s[off+i]
		if b < 0x80 {
			if i == binary.MaxVarintLen64-1 && b > 1 {
				return 0, 0, false
			}
			return x | uint64(b)<<shift, off + i + 1, true
		}
		x |= uint64(b&0x7f) << shift
		shift += 7
	}
	return 0, 0, false
}

func decodeAttrs(raw string) (map[string]string, error) {
	if raw == "" {
		return nil, nil
	}
	if raw[0] == attrsBinMagic {
		count, off, ok := readUvarintString(raw, 1)
		if !ok {
			return nil, errors.New("storage: corrupt binary attrs count")
		}
		if count == 0 {
			return nil, nil
		}
		if count > uint64(len(raw)) {
			return nil, errors.New("storage: invalid binary attrs count")
		}
		m := make(map[string]string, int(count))
		for i := uint64(0); i < count; i++ {
			kLen, nextOff, ok := readUvarintString(raw, off)
			if !ok || kLen > uint64(len(raw)-nextOff) {
				return nil, errors.New("storage: corrupt binary attrs key")
			}
			off = nextOff
			k := raw[off : off+int(kLen)]
			off += int(kLen)

			vLen, nextOff, ok := readUvarintString(raw, off)
			if !ok || vLen > uint64(len(raw)-nextOff) {
				return nil, errors.New("storage: corrupt binary attrs value")
			}
			off = nextOff
			v := raw[off : off+int(vLen)]
			off += int(vLen)

			m[k] = v
		}
		return m, nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, nil
	}
	return m, nil
}

// attrsRawLookupKey searches binary-encoded attrs without allocating a map.
// Falls back to decodeAttrs for legacy JSON-encoded attrs.
func attrsRawLookupKey(raw, key string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if raw[0] == attrsBinMagic {
		count, off, ok := readUvarintString(raw, 1)
		if !ok || count == 0 {
			return "", false
		}
		for i := uint64(0); i < count; i++ {
			kLen, nextOff, ok := readUvarintString(raw, off)
			if !ok || kLen > uint64(len(raw)-nextOff) {
				return "", false
			}
			off = nextOff
			k := raw[off : off+int(kLen)]
			off += int(kLen)

			vLen, nextOff, ok := readUvarintString(raw, off)
			if !ok || vLen > uint64(len(raw)-nextOff) {
				return "", false
			}
			off = nextOff
			v := raw[off : off+int(vLen)]
			off += int(vLen)

			if k == key {
				return v, true
			}
		}
		return "", false
	}
	m, err := decodeAttrs(raw)
	if err != nil {
		return "", false
	}
	v, ok := m[key]
	return v, ok
}

func attrsRawMatchValues(raw string, keys []string, target string) bool {
	if raw == "" {
		return target == ""
	}
	if raw[0] == attrsBinMagic {
		count, off, ok := readUvarintString(raw, 1)
		if !ok {
			return false
		}
		anyNonEmpty := false
		for i := uint64(0); i < count; i++ {
			kLen, nextOff, ok := readUvarintString(raw, off)
			if !ok || kLen > uint64(len(raw)-nextOff) {
				return false
			}
			off = nextOff
			k := raw[off : off+int(kLen)]
			off += int(kLen)

			vLen, nextOff, ok := readUvarintString(raw, off)
			if !ok || vLen > uint64(len(raw)-nextOff) {
				return false
			}
			off = nextOff
			v := raw[off : off+int(vLen)]
			off += int(vLen)

			for _, wantKey := range keys {
				if k == wantKey {
					if v == target {
						return true
					}
					if v != "" {
						anyNonEmpty = true
					}
				}
			}
		}
		return target == "" && !anyNonEmpty
	}
	m, err := decodeAttrs(raw)
	if err != nil {
		return false
	}
	return matchAttrValues(m, keys, target)
}

func attrsRawHasToken(raw, lowerTok string, tokASCII bool) bool {
	if raw == "" {
		return false
	}
	if raw[0] == attrsBinMagic {
		count, off, ok := readUvarintString(raw, 1)
		if !ok || count == 0 {
			return false
		}
		for i := uint64(0); i < count; i++ {
			kLen, nextOff, ok := readUvarintString(raw, off)
			if !ok || kLen > uint64(len(raw)-nextOff) {
				return false
			}
			off = nextOff
			k := raw[off : off+int(kLen)]
			off += int(kLen)

			vLen, nextOff, ok := readUvarintString(raw, off)
			if !ok || vLen > uint64(len(raw)-nextOff) {
				return false
			}
			off = nextOff
			v := raw[off : off+int(vLen)]
			off += int(vLen)

			if textHasToken(k, lowerTok, tokASCII) || textHasToken(v, lowerTok, tokASCII) {
				return true
			}
		}
		return false
	}
	m, err := decodeAttrs(raw)
	if err != nil {
		return false
	}
	for k, v := range m {
		if textHasToken(k, lowerTok, tokASCII) || textHasToken(v, lowerTok, tokASCII) {
			return true
		}
	}
	return false
}

func acquireLogWriter(dst io.Writer, rowsPerRG, level int) (*parquet.GenericWriter[parquetLogRow], func()) {
	if rowsPerRG == DefaultRowsPerRowGroup {
		pool := logWriterPoolL1
		if level == 0 {
			pool = logWriterPoolL0
		}
		pw := pool.Get().(*parquet.GenericWriter[parquetLogRow])
		pw.Reset(dst)
		return pw, func() {
			pw.Reset(io.Discard)
			pool.Put(pw)
		}
	}
	pw := parquet.NewGenericWriter[parquetLogRow](
		dst,
		parquet.Compression(parquetCodecForLevel(level)),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
		parquet.PageBufferSize(parquetPageBufBytes),
	)
	return pw, func() {}
}

func acquireSpanWriter(dst io.Writer, rowsPerRG, level int) (*parquet.GenericWriter[parquetSpanRow], func()) {
	if rowsPerRG == DefaultRowsPerRowGroup {
		pool := spanWriterPoolL1
		if level == 0 {
			pool = spanWriterPoolL0
		}
		pw := pool.Get().(*parquet.GenericWriter[parquetSpanRow])
		pw.Reset(dst)
		return pw, func() {
			pw.Reset(io.Discard)
			pool.Put(pw)
		}
	}
	pw := parquet.NewGenericWriter[parquetSpanRow](
		dst,
		parquet.Compression(parquetCodecForLevel(level)),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
		parquet.PageBufferSize(parquetPageBufBytes),
	)
	return pw, func() {}
}

func acquireMetricWriter(dst io.Writer, rowsPerRG, level int) (*parquet.GenericWriter[parquetMetricRow], func()) {
	if rowsPerRG == DefaultRowsPerRowGroup {
		pool := metricWriterPoolL1
		if level == 0 {
			pool = metricWriterPoolL0
		}
		pw := pool.Get().(*parquet.GenericWriter[parquetMetricRow])
		pw.Reset(dst)
		return pw, func() {
			pw.Reset(io.Discard)
			pool.Put(pw)
		}
	}
	pw := parquet.NewGenericWriter[parquetMetricRow](
		dst,
		parquet.Compression(parquetCodecForLevel(level)),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
		parquet.PageBufferSize(parquetPageBufBytes),
	)
	return pw, func() {}
}

func encodeLogSegmentData(rows []model.LogRecord, rowsPerRG, level int) ([]byte, []byte, error) {
	if rowsPerRG <= 0 {
		rowsPerRG = DefaultRowsPerRowGroup
	}
	numRG := (len(rows) + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilder(numRG)

	var buf bytes.Buffer
	buf.Grow(max(4096, len(rows)*48))
	pw, release := acquireLogWriter(&buf, rowsPerRG, level)
	defer release()

	chunkCap := min(len(rows), rowsPerRG)
	chunk := make([]parquetLogRow, 0, chunkCap)
	var keysScratch []string
	var attrsScratch []byte
	for start := 0; start < len(rows); start += rowsPerRG {
		end := start + rowsPerRG
		if end > len(rows) {
			end = len(rows)
		}
		rgIdx := start / rowsPerRG
		chunk = chunk[:0]
		for i := start; i < end; i++ {
			r := &rows[i]
			ib.addLog(rgIdx, r)
			attrsStr := encodeAttrsBinary(r.Attrs, &keysScratch, &attrsScratch)
			chunk = append(chunk, parquetLogRow{
				TenantID:    r.TenantID,
				Seq:         r.Seq,
				Timestamp:   r.Timestamp,
				IngestTS:    r.IngestTS,
				TraceID:     r.TraceID,
				SpanID:      r.SpanID,
				Severity:    r.Severity,
				SeverityNum: r.SeverityNum,
				Service:     r.Service,
				Host:        r.Host,
				Body:        r.Body,
				User:        firstAttr(r.Attrs, userAttrKeys),
				SrcIP:       firstAttr(r.Attrs, srcIPAttrKeys),
				AttrsJSON:   attrsStr,
			})
		}
		if _, err := pw.Write(chunk); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: write log parquet chunk: %w", err)
		}
		if err := pw.Flush(); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: flush log parquet rowgroup: %w", err)
		}
	}

	if err := pw.Close(); err != nil {
		return nil, nil, fmt.Errorf("storage: close log parquet writer: %w", err)
	}
	idxBytes, err := ib.build().MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), idxBytes, nil
}

func fromParquetLogRow(pr *parquetLogRow) (model.LogRecord, error) {
	attrs, err := decodeAttrs(pr.AttrsJSON)
	if err != nil {
		return model.LogRecord{}, err
	}
	return model.LogRecord{
		TenantID:    pr.TenantID,
		Seq:         pr.Seq,
		Timestamp:   pr.Timestamp,
		IngestTS:    pr.IngestTS,
		TraceID:     pr.TraceID,
		SpanID:      pr.SpanID,
		Severity:    pr.Severity,
		SeverityNum: pr.SeverityNum,
		Service:     pr.Service,
		Host:        pr.Host,
		Body:        pr.Body,
		Attrs:       attrs,
	}, nil
}

func encodeSpanSegmentData(rows []model.SpanRecord, rowsPerRG, level int) ([]byte, []byte, error) {
	if rowsPerRG <= 0 {
		rowsPerRG = DefaultRowsPerRowGroup
	}
	numRG := (len(rows) + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilder(numRG)

	var buf bytes.Buffer
	buf.Grow(max(4096, len(rows)*48))
	pw, release := acquireSpanWriter(&buf, rowsPerRG, level)
	defer release()

	chunkCap := min(len(rows), rowsPerRG)
	chunk := make([]parquetSpanRow, 0, chunkCap)
	var keysScratch []string
	var attrsScratch []byte
	for start := 0; start < len(rows); start += rowsPerRG {
		end := start + rowsPerRG
		if end > len(rows) {
			end = len(rows)
		}
		rgIdx := start / rowsPerRG
		chunk = chunk[:0]
		for i := start; i < end; i++ {
			r := &rows[i]
			ib.addSpan(rgIdx, r)
			attrsStr := encodeAttrsBinary(r.Attrs, &keysScratch, &attrsScratch)
			var eventsStr string
			if len(r.Events) > 0 {
				eb, err := json.Marshal(r.Events)
				if err != nil {
					_ = pw.Close()
					return nil, nil, err
				}
				eventsStr = string(eb)
			}
			chunk = append(chunk, parquetSpanRow{
				TenantID:     r.TenantID,
				Seq:          r.Seq,
				Timestamp:    r.Timestamp,
				EndTimestamp: r.EndTimestamp,
				DurationNS:   r.DurationNS,
				TraceID:      r.TraceID,
				SpanID:       r.SpanID,
				ParentSpanID: r.ParentSpanID,
				Service:      r.Service,
				Operation:    r.Operation,
				Kind:         r.Kind,
				StatusCode:   r.StatusCode,
				StatusMsg:    r.StatusMsg,
				Host:         r.Host,
				AttrsJSON:    attrsStr,
				EventsJSON:   eventsStr,
			})
		}
		if _, err := pw.Write(chunk); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: write span parquet chunk: %w", err)
		}
		if err := pw.Flush(); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: flush span parquet rowgroup: %w", err)
		}
	}

	if err := pw.Close(); err != nil {
		return nil, nil, fmt.Errorf("storage: close span parquet writer: %w", err)
	}
	idxBytes, err := ib.build().MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), idxBytes, nil
}

func fromParquetSpanRow(pr *parquetSpanRow) (model.SpanRecord, error) {
	attrs, err := decodeAttrs(pr.AttrsJSON)
	if err != nil {
		return model.SpanRecord{}, err
	}
	var events []model.SpanEvent
	if pr.EventsJSON != "" {
		if err := json.Unmarshal([]byte(pr.EventsJSON), &events); err != nil {
			return model.SpanRecord{}, err
		}
	}
	return model.SpanRecord{
		TenantID:     pr.TenantID,
		Seq:          pr.Seq,
		Timestamp:    pr.Timestamp,
		EndTimestamp: pr.EndTimestamp,
		DurationNS:   pr.DurationNS,
		TraceID:      pr.TraceID,
		SpanID:       pr.SpanID,
		ParentSpanID: pr.ParentSpanID,
		Service:      pr.Service,
		Operation:    pr.Operation,
		Kind:         pr.Kind,
		StatusCode:   pr.StatusCode,
		StatusMsg:    pr.StatusMsg,
		Host:         pr.Host,
		Attrs:        attrs,
		Events:       events,
	}, nil
}

func encodeMetricSegmentData(rows []model.MetricPoint, rowsPerRG, level int) ([]byte, []byte, error) {
	if rowsPerRG <= 0 {
		rowsPerRG = DefaultRowsPerRowGroup
	}
	numRG := (len(rows) + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilder(numRG)

	var buf bytes.Buffer
	buf.Grow(max(4096, len(rows)*48))
	pw, release := acquireMetricWriter(&buf, rowsPerRG, level)
	defer release()

	chunkCap := min(len(rows), rowsPerRG)
	chunk := make([]parquetMetricRow, 0, chunkCap)
	var keysScratch []string
	var attrsScratch []byte
	for start := 0; start < len(rows); start += rowsPerRG {
		end := start + rowsPerRG
		if end > len(rows) {
			end = len(rows)
		}
		rgIdx := start / rowsPerRG
		chunk = chunk[:0]
		for i := start; i < end; i++ {
			r := &rows[i]
			ib.addMetric(rgIdx, r)
			attrsStr := encodeAttrsBinary(r.Attrs, &keysScratch, &attrsScratch)
			var bucketsStr, countsStr string
			if len(r.Buckets) > 0 {
				bb, err := json.Marshal(r.Buckets)
				if err != nil {
					_ = pw.Close()
					return nil, nil, err
				}
				bucketsStr = string(bb)
			}
			if len(r.BucketCounts) > 0 {
				cb, err := json.Marshal(r.BucketCounts)
				if err != nil {
					_ = pw.Close()
					return nil, nil, err
				}
				countsStr = string(cb)
			}
			chunk = append(chunk, parquetMetricRow{
				TenantID:         r.TenantID,
				Seq:              r.Seq,
				Timestamp:        r.Timestamp,
				Name:             r.Name,
				Kind:             r.Kind,
				Value:            r.Value,
				Count:            r.Count,
				Sum:              r.Sum,
				BucketsJSON:      bucketsStr,
				BucketCountsJSON: countsStr,
				Service:          r.Service,
				Host:             r.Host,
				AttrsJSON:        attrsStr,
				ExemplarTraceID:  r.ExemplarTraceID,
				ExemplarSpanID:   r.ExemplarSpanID,
			})
		}
		if _, err := pw.Write(chunk); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: write metric parquet chunk: %w", err)
		}
		if err := pw.Flush(); err != nil {
			_ = pw.Close()
			return nil, nil, fmt.Errorf("storage: flush metric parquet rowgroup: %w", err)
		}
	}

	if err := pw.Close(); err != nil {
		return nil, nil, fmt.Errorf("storage: close metric parquet writer: %w", err)
	}
	idxBytes, err := ib.build().MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), idxBytes, nil
}

func fromParquetMetricRow(pr *parquetMetricRow) (model.MetricPoint, error) {
	attrs, err := decodeAttrs(pr.AttrsJSON)
	if err != nil {
		return model.MetricPoint{}, err
	}
	var buckets []float64
	if pr.BucketsJSON != "" {
		if err := json.Unmarshal([]byte(pr.BucketsJSON), &buckets); err != nil {
			return model.MetricPoint{}, err
		}
	}
	var bucketCounts []uint64
	if pr.BucketCountsJSON != "" {
		if err := json.Unmarshal([]byte(pr.BucketCountsJSON), &bucketCounts); err != nil {
			return model.MetricPoint{}, err
		}
	}
	return model.MetricPoint{
		TenantID:        pr.TenantID,
		Seq:             pr.Seq,
		Timestamp:       pr.Timestamp,
		Name:            pr.Name,
		Kind:            pr.Kind,
		Value:           pr.Value,
		Count:           pr.Count,
		Sum:             pr.Sum,
		Buckets:         buckets,
		BucketCounts:    bucketCounts,
		Service:         pr.Service,
		Host:            pr.Host,
		Attrs:           attrs,
		ExemplarTraceID: pr.ExemplarTraceID,
		ExemplarSpanID:  pr.ExemplarSpanID,
	}, nil
}

func toReaderAt(rc io.ReadCloser, size int64) (io.ReaderAt, int64, func(), error) {
	if ra, ok := rc.(io.ReaderAt); ok && size >= 0 {
		return ra, size, func() { _ = rc.Close() }, nil
	}
	raw, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		return nil, 0, func() {}, err
	}
	return bytes.NewReader(raw), int64(len(raw)), func() {}, nil
}

func digitsUint64(v uint64) int64 {
	var n int64 = 1
	for v >= 10 {
		v /= 10
		n++
	}
	return n
}

func digitsInt64(v int64) int64 {
	if v < 0 {
		if v == -9223372036854775808 {
			return 20
		}
		return 1 + digitsUint64(uint64(-v))
	}
	return digitsUint64(uint64(v))
}

func rawMapJSONBytes(m map[string]string, fieldKeyLen int64) int64 {
	if len(m) == 0 {
		return 0
	}
	// ,"attrs":{...}
	n := fieldKeyLen + 5
	first := true
	for k, v := range m {
		if !first {
			n++
		}
		first = false
		n += int64(len(k)+len(v)) + 5 // "k":"v"
	}
	return n
}

// EstimateRawLogBytes computes the uncompressed NDJSON byte footprint of a LogRecord without heap allocations.
func EstimateRawLogBytes(r *model.LogRecord) int64 {
	if r == nil {
		return 0
	}
	// {"tenant_id":"","seq":0,"timestamp":0,"ingest_ts":0,"severity":"","severity_num":0,"service":"","body":""}\n
	n := int64(99) +
		int64(len(r.TenantID)+len(r.Severity)+len(r.Service)+len(r.Body)) +
		digitsUint64(r.Seq) +
		digitsInt64(r.Timestamp) +
		digitsInt64(r.IngestTS) +
		digitsInt64(int64(r.SeverityNum))
	if r.TraceID != "" {
		n += int64(14 + len(r.TraceID))
	}
	if r.SpanID != "" {
		n += int64(13 + len(r.SpanID))
	}
	if r.Host != "" {
		n += int64(10 + len(r.Host))
	}
	n += rawMapJSONBytes(r.Attrs, 8)
	return n
}

// EstimateRawSpanBytes computes the uncompressed NDJSON byte footprint of a SpanRecord without heap allocations.
func EstimateRawSpanBytes(r *model.SpanRecord) int64 {
	if r == nil {
		return 0
	}
	// {"tenant_id":"","seq":0,"timestamp":0,"end_timestamp":0,"duration_ns":0,"trace_id":"","span_id":"","service":"","operation":"","kind":"","status_code":""}\n
	n := int64(148) +
		int64(len(r.TenantID)+len(r.TraceID)+len(r.SpanID)+len(r.Service)+len(r.Operation)+len(r.Kind)+len(r.StatusCode)) +
		digitsUint64(r.Seq) +
		digitsInt64(r.Timestamp) +
		digitsInt64(r.EndTimestamp) +
		digitsInt64(r.DurationNS)
	if r.ParentSpanID != "" {
		n += int64(20 + len(r.ParentSpanID))
	}
	if r.StatusMsg != "" {
		n += int64(16 + len(r.StatusMsg))
	}
	if r.Host != "" {
		n += int64(10 + len(r.Host))
	}
	n += rawMapJSONBytes(r.Attrs, 8)
	if len(r.Events) > 0 {
		n += 12 // ,"events":[]
		for i := range r.Events {
			ev := &r.Events[i]
			if i > 0 {
				n++
			}
			n += int64(26+len(ev.Name)) + digitsInt64(ev.Timestamp) + rawMapJSONBytes(ev.Attrs, 8)
		}
	}
	return n
}

// EstimateRawMetricBytes computes the uncompressed NDJSON byte footprint of a MetricPoint without heap allocations.
func EstimateRawMetricBytes(r *model.MetricPoint) int64 {
	if r == nil {
		return 0
	}
	// {"tenant_id":"","seq":0,"timestamp":0,"name":"","kind":"","value":0.00,"service":""}\n
	n := int64(82) +
		int64(len(r.TenantID)+len(r.Name)+len(r.Kind)+len(r.Service)) +
		digitsUint64(r.Seq) +
		digitsInt64(r.Timestamp) + 6
	if r.Count > 0 {
		n += 9 + digitsUint64(r.Count)
	}
	if r.Sum != 0 {
		n += 13
	}
	if len(r.Buckets) > 0 {
		n += 13 + int64(len(r.Buckets)*6)
	}
	if len(r.BucketCounts) > 0 {
		n += 19
		for i, c := range r.BucketCounts {
			if i > 0 {
				n++
			}
			n += digitsUint64(c)
		}
	}
	if r.Host != "" {
		n += int64(10 + len(r.Host))
	}
	if r.ExemplarTraceID != "" {
		n += int64(23 + len(r.ExemplarTraceID))
	}
	if r.ExemplarSpanID != "" {
		n += int64(22 + len(r.ExemplarSpanID))
	}
	n += rawMapJSONBytes(r.Attrs, 8)
	return n
}
