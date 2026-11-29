package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/parquet-go/parquet-go"
	"github.com/phr3nzy/siembox/internal/model"
)

const DefaultRowsPerRowGroup = 4096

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

func encodeAttrsJSON(m map[string]string) (string, error) {
	if len(m) == 0 {
		return "", nil
	}
	// encoding/json sorts map keys deterministically in lexicographical order.
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeAttrsJSON(raw string) (map[string]string, error) {
	if raw == "" {
		return nil, nil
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

func encodeLogSegmentData(rows []model.LogRecord, rowsPerRG int) ([]byte, []byte, error) {
	if rowsPerRG <= 0 {
		rowsPerRG = DefaultRowsPerRowGroup
	}
	numRG := (len(rows) + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilder(numRG)

	var buf bytes.Buffer
	pw := parquet.NewGenericWriter[parquetLogRow](
		&buf,
		parquet.Compression(&parquet.Zstd),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
	)

	chunk := make([]parquetLogRow, 0, rowsPerRG)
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
			attrsStr, err := encodeAttrsJSON(r.Attrs)
			if err != nil {
				_ = pw.Close()
				return nil, nil, err
			}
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
	attrs, err := decodeAttrsJSON(pr.AttrsJSON)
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

func encodeSpanSegmentData(rows []model.SpanRecord, rowsPerRG int) ([]byte, []byte, error) {
	if rowsPerRG <= 0 {
		rowsPerRG = DefaultRowsPerRowGroup
	}
	numRG := (len(rows) + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilder(numRG)

	var buf bytes.Buffer
	pw := parquet.NewGenericWriter[parquetSpanRow](
		&buf,
		parquet.Compression(&parquet.Zstd),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
	)

	chunk := make([]parquetSpanRow, 0, rowsPerRG)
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
			attrsStr, err := encodeAttrsJSON(r.Attrs)
			if err != nil {
				_ = pw.Close()
				return nil, nil, err
			}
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
	attrs, err := decodeAttrsJSON(pr.AttrsJSON)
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

func encodeMetricSegmentData(rows []model.MetricPoint, rowsPerRG int) ([]byte, []byte, error) {
	if rowsPerRG <= 0 {
		rowsPerRG = DefaultRowsPerRowGroup
	}
	numRG := (len(rows) + rowsPerRG - 1) / rowsPerRG
	ib := newIndexBuilder(numRG)

	var buf bytes.Buffer
	pw := parquet.NewGenericWriter[parquetMetricRow](
		&buf,
		parquet.Compression(&parquet.Zstd),
		parquet.MaxRowsPerRowGroup(int64(rowsPerRG)),
	)

	chunk := make([]parquetMetricRow, 0, rowsPerRG)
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
			attrsStr, err := encodeAttrsJSON(r.Attrs)
			if err != nil {
				_ = pw.Close()
				return nil, nil, err
			}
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
	attrs, err := decodeAttrsJSON(pr.AttrsJSON)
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
