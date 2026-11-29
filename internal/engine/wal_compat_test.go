package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/wal"
)

func TestWALReplayLegacyJSONAndBinaryCompat(t *testing.T) {
	dir := t.TempDir()
	walDir := filepath.Join(dir, "wal")

	w, err := wal.Open(walDir, 0)
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}

	nowNS := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC).UnixNano()

	// 1. Write a legacy JSON log batch directly to WAL.
	legacyLogs := []model.LogRecord{{
		TenantID:    "default",
		Seq:         101,
		Timestamp:   nowNS,
		IngestTS:    nowNS + 1,
		TraceID:     "tr-legacy",
		SpanID:      "sp-legacy",
		Severity:    "WARN",
		SeverityNum: 13,
		Service:     "legacy-svc",
		Host:        "h1",
		Body:        "legacy json frame",
		Attrs:       map[string]string{"src_ip": "10.0.0.1"},
	}}
	legacyPayload, err := json.Marshal(walBatch{Logs: legacyLogs})
	if err != nil {
		t.Fatalf("json.Marshal legacy: %v", err)
	}
	if _, err := w.Append("default", model.SignalLogs, legacyPayload, true); err != nil {
		t.Fatalf("w.Append legacy: %v", err)
	}

	// 2. Write new binary SBWB batches for logs, spans (with events), and metrics (with buckets).
	binLogs := []model.LogRecord{{
		TenantID:    "default",
		Seq:         102,
		Timestamp:   nowNS + 1000,
		IngestTS:    nowNS + 1001,
		TraceID:     "tr-bin",
		SpanID:      "sp-bin",
		Severity:    "ERROR",
		SeverityNum: 17,
		Service:     "bin-svc",
		Host:        "h2",
		Body:        "binary frame log",
		Attrs:       map[string]string{"k": "v"},
	}}
	if _, err := w.Append("default", model.SignalLogs, encodeWALLogs(nil, binLogs), true); err != nil {
		t.Fatalf("w.Append bin logs: %v", err)
	}

	binSpans := []model.SpanRecord{{
		TenantID:     "default",
		Seq:          103,
		Timestamp:    nowNS,
		EndTimestamp: nowNS + 5000,
		DurationNS:   5000,
		TraceID:      "tr-bin-span",
		SpanID:       "sp-1",
		ParentSpanID: "sp-0",
		Service:      "api",
		Operation:    "GET /x",
		Kind:         "SERVER",
		StatusCode:   "OK",
		Host:         "h2",
		Attrs:        map[string]string{"http.status_code": "200"},
		Events: []model.SpanEvent{{
			Timestamp: nowNS + 100,
			Name:      "evt",
			Attrs:     map[string]string{"detail": "ok"},
		}},
	}}
	if _, err := w.Append("default", model.SignalSpans, encodeWALSpans(nil, binSpans), true); err != nil {
		t.Fatalf("w.Append bin spans: %v", err)
	}

	binMetrics := []model.MetricPoint{{
		TenantID:        "default",
		Seq:             104,
		Timestamp:       nowNS,
		Name:            "lat",
		Kind:            model.MetricKindHistogram,
		Value:           12.5,
		Count:           3,
		Sum:             37.5,
		Buckets:         []float64{10, 50},
		BucketCounts:    []uint64{1, 2},
		Service:         "api",
		Host:            "h2",
		Attrs:           map[string]string{"route": "/x"},
		ExemplarTraceID: "tr-bin-span",
		ExemplarSpanID:  "sp-1",
	}}
	if _, err := w.Append("default", model.SignalMetrics, encodeWALMetrics(nil, binMetrics), true); err != nil {
		t.Fatalf("w.Append bin metrics: %v", err)
	}
	_ = w.Close()

	// 3. Start Coordinator against dir and verify replayWAL restores all 4 records!
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.SingleOrg = true
	cfg.FlushInterval = time.Hour

	coord, err := NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = coord.Close() }()

	gotLogs := coord.Ring().SnapshotLogs("default", 0, nowNS+10_000, 0)
	if len(gotLogs) != 2 || !reflect.DeepEqual(gotLogs[0], legacyLogs[0]) || !reflect.DeepEqual(gotLogs[1], binLogs[0]) {
		t.Fatalf("replayed logs mismatch:\ngot:  %+v\nwant: %+v / %+v", gotLogs, legacyLogs[0], binLogs[0])
	}
	gotSpans := coord.Ring().SnapshotSpans("default", 0, nowNS+10_000, 0)
	if len(gotSpans) != 1 || !reflect.DeepEqual(gotSpans[0], binSpans[0]) {
		t.Fatalf("replayed spans mismatch:\ngot:  %+v\nwant: %+v", gotSpans, binSpans[0])
	}
	gotMetrics := coord.Ring().SnapshotMetrics("default", 0, nowNS+10_000, 0)
	if len(gotMetrics) != 1 || !reflect.DeepEqual(gotMetrics[0], binMetrics[0]) {
		t.Fatalf("replayed metrics mismatch:\ngot:  %+v\nwant: %+v", gotMetrics, binMetrics[0])
	}
}
