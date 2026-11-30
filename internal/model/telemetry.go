package model

import (
	"fmt"
	"strings"
)

// SignalType identifies a canonical telemetry or detection stream.
type SignalType string

const (
	SignalLogs     SignalType = "logs"
	SignalSpans    SignalType = "spans"
	SignalMetrics  SignalType = "metrics"
	SignalSecurity SignalType = "signals"
	SignalFindings SignalType = "findings"
	SignalStories  SignalType = "stories"
	SignalAudit    SignalType = "audit"
)

// Valid reports whether s is a known SignalType.
func (s SignalType) Valid() bool {
	switch s {
	case SignalLogs, SignalSpans, SignalMetrics, SignalSecurity, SignalFindings, SignalStories, SignalAudit:
		return true
	default:
		return false
	}
}

// Byte encodes SignalType as a compact 1-byte code for binary WAL framing.
func (s SignalType) Byte() byte {
	switch s {
	case SignalLogs:
		return 1
	case SignalSpans:
		return 2
	case SignalMetrics:
		return 3
	case SignalSecurity:
		return 4
	case SignalFindings:
		return 5
	case SignalStories:
		return 6
	case SignalAudit:
		return 7
	default:
		return 0
	}
}

// SignalFromByte decodes a 1-byte WAL signal tag into a SignalType.
func SignalFromByte(b byte) (SignalType, error) {
	switch b {
	case 1:
		return SignalLogs, nil
	case 2:
		return SignalSpans, nil
	case 3:
		return SignalMetrics, nil
	case 4:
		return SignalSecurity, nil
	case 5:
		return SignalFindings, nil
	case 6:
		return SignalStories, nil
	case 7:
		return SignalAudit, nil
	default:
		return "", fmt.Errorf("model: unknown signal byte %d", b)
	}
}

// ParseSignalType parses a string into a canonical SignalType.
func ParseSignalType(raw string) (SignalType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "logs", "log":
		return SignalLogs, nil
	case "spans", "span", "traces", "trace":
		return SignalSpans, nil
	case "metrics", "metric":
		return SignalMetrics, nil
	case "signals", "signal", "security":
		return SignalSecurity, nil
	case "findings", "finding", "scans", "scan":
		return SignalFindings, nil
	case "stories", "story", "attack_stories":
		return SignalStories, nil
	case "audit", "audit_log", "audit_logs":
		return SignalAudit, nil
	default:
		return "", fmt.Errorf("model: unknown signal type %q", raw)
	}
}

// LogRecord is a normalized, tenant-scoped log event.
type LogRecord struct {
	TenantID    string            `json:"tenant_id"`
	Seq         uint64            `json:"seq"`
	Timestamp   int64             `json:"timestamp"`
	IngestTS    int64             `json:"ingest_ts"`
	TraceID     string            `json:"trace_id,omitempty"`
	SpanID      string            `json:"span_id,omitempty"`
	Severity    string            `json:"severity"`
	SeverityNum int32             `json:"severity_num"`
	Service     string            `json:"service"`
	Host        string            `json:"host,omitempty"`
	Body        string            `json:"body"`
	Attrs       map[string]string `json:"attrs,omitempty"`
}

// SpanEvent represents a timestamped annotation inside a trace span.
type SpanEvent struct {
	Timestamp int64             `json:"timestamp"`
	Name      string            `json:"name"`
	Attrs     map[string]string `json:"attrs,omitempty"`
}

// SpanRecord is a normalized, tenant-scoped distributed trace span.
type SpanRecord struct {
	TenantID     string            `json:"tenant_id"`
	Seq          uint64            `json:"seq"`
	Timestamp    int64             `json:"timestamp"`
	EndTimestamp int64             `json:"end_timestamp"`
	DurationNS   int64             `json:"duration_ns"`
	TraceID      string            `json:"trace_id"`
	SpanID       string            `json:"span_id"`
	ParentSpanID string            `json:"parent_span_id,omitempty"`
	Service      string            `json:"service"`
	Operation    string            `json:"operation"`
	Kind         string            `json:"kind"`
	StatusCode   string            `json:"status_code"`
	StatusMsg    string            `json:"status_msg,omitempty"`
	Host         string            `json:"host,omitempty"`
	Attrs        map[string]string `json:"attrs,omitempty"`
	Events       []SpanEvent       `json:"events,omitempty"`
}

const (
	MetricKindGauge     = "gauge"
	MetricKindCounter   = "counter"
	MetricKindHistogram = "histogram"
)

// MetricPoint is a normalized, tenant-scoped metric sample or histogram snapshot.
type MetricPoint struct {
	TenantID        string            `json:"tenant_id"`
	Seq             uint64            `json:"seq"`
	Timestamp       int64             `json:"timestamp"`
	Name            string            `json:"name"`
	Kind            string            `json:"kind"`
	Value           float64           `json:"value"`
	Count           uint64            `json:"count,omitempty"`
	Sum             float64           `json:"sum,omitempty"`
	Buckets         []float64         `json:"buckets,omitempty"`
	BucketCounts    []uint64          `json:"bucket_counts,omitempty"`
	Service         string            `json:"service"`
	Host            string            `json:"host,omitempty"`
	Attrs           map[string]string `json:"attrs,omitempty"`
	ExemplarTraceID string            `json:"exemplar_trace_id,omitempty"`
	ExemplarSpanID  string            `json:"exemplar_span_id,omitempty"`
}

// SegmentMeta describes an immutable Parquet segment and its companion .sbidx sidecar.
type SegmentMeta struct {
	ID        string     `json:"id"`
	TenantID  string     `json:"tenant_id"`
	Signal    SignalType `json:"signal"`
	Level     int        `json:"level"`
	MinTS     int64      `json:"min_ts"`
	MaxTS     int64      `json:"max_ts"`
	MinSeq    uint64     `json:"min_seq"`
	MaxSeq    uint64     `json:"max_seq"`
	RowCount  int64      `json:"row_count"`
	SizeBytes int64      `json:"size_bytes"`
	RawBytes  int64      `json:"raw_bytes"`
	ObjectKey      string     `json:"object_key"`
	IndexKey       string     `json:"index_key"`
	StorageBackend string     `json:"storage_backend,omitempty"`
}
