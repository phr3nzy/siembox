package engine_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
)

func makeCoordBenchLogs(n int) []model.LogRecord {
	ts := int64(1_700_000_000_000_000_000)
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		rows[i] = model.LogRecord{
			Timestamp: ts + int64(i)*1000,
			TraceID:   "4bf92f3577b34da6a3ce929d0e0e4736",
			SpanID:    "00f067aa0ba902b7",
			Severity:  "INFO",
			Service:   "api-gateway",
			Host:      "node-01",
			Body:      fmt.Sprintf("GET /api/v1/items/%d 200 OK", i),
			Attrs: map[string]string{
				"http.status_code": "200",
				"src_ip":           "198.51.100.10",
			},
		}
	}
	return rows
}

func BenchmarkCoordinatorIngestLogs(b *testing.B) {
	cfg := config.Default()
	cfg.DataDir = b.TempDir()
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 512 << 20
	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		b.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		b.Fatalf("Start: %v", err)
	}
	defer func() { _ = coord.Close() }()

	rows := makeCoordBenchLogs(100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := coord.IngestLogs(ctx, "bench-tenant", rows); err != nil {
			b.Fatalf("IngestLogs: %v", err)
		}
	}
}

func BenchmarkCoordinatorIngestLogsParallel(b *testing.B) {
	cfg := config.Default()
	cfg.DataDir = b.TempDir()
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 512 << 20
	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		b.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		b.Fatalf("Start: %v", err)
	}
	defer func() { _ = coord.Close() }()

	rows := makeCoordBenchLogs(50)
	tenants := []string{"t-0", "t-1", "t-2", "t-3"}
	for _, tid := range tenants {
		if err := coord.IngestLogs(ctx, tid, rows[:1]); err != nil {
			b.Fatalf("warmup: %v", err)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			tid := tenants[i%len(tenants)]
			i++
			if err := coord.IngestLogs(ctx, tid, rows); err != nil {
				b.Fatalf("IngestLogs: %v", err)
			}
		}
	})
}

func BenchmarkLookupTraceHotRing(b *testing.B) {
	cfg := config.Default()
	cfg.DataDir = b.TempDir()
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 512 << 20
	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		b.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		b.Fatalf("Start: %v", err)
	}
	defer func() { _ = coord.Close() }()

	baseTS := time.Now().UTC().UnixNano()
	const numTraces = 1000
	spans := make([]model.SpanRecord, 0, numTraces*4)
	logs := make([]model.LogRecord, 0, numTraces*2)
	for t := 0; t < numTraces; t++ {
		tid := fmt.Sprintf("4bf92f3577b34da6%016x", t)
		rootSpan := fmt.Sprintf("%016x", t*10+1)
		for s := 0; s < 4; s++ {
			sid := fmt.Sprintf("%016x", t*10+s+1)
			parent := ""
			if s > 0 {
				parent = rootSpan
			}
			spans = append(spans, model.SpanRecord{
				Timestamp:    baseTS + int64(t*10+s)*int64(time.Millisecond),
				EndTimestamp: baseTS + int64(t*10+s+5)*int64(time.Millisecond),
				DurationNS:   5 * int64(time.Millisecond),
				TraceID:      tid,
				SpanID:       sid,
				ParentSpanID: parent,
				Service:      fmt.Sprintf("svc-%d", s),
				Operation:    "GET /work",
				Kind:         "SERVER",
				StatusCode:   "OK",
				Host:         "node-01",
				Attrs:        map[string]string{"http.status_code": "200"},
			})
		}
		for l := 0; l < 2; l++ {
			logs = append(logs, model.LogRecord{
				Timestamp: baseTS + int64(t*10+l)*int64(time.Millisecond),
				IngestTS:  baseTS + int64(t*10+l)*int64(time.Millisecond),
				TraceID:   tid,
				SpanID:    rootSpan,
				Severity:  "INFO",
				Service:   "svc-0",
				Host:      "node-01",
				Body:      "trace correlated log",
				Attrs:     map[string]string{"http.status_code": "200"},
			})
		}
	}
	if err := coord.IngestSpans(ctx, "bench-tenant", spans); err != nil {
		b.Fatalf("IngestSpans: %v", err)
	}
	if err := coord.IngestLogs(ctx, "bench-tenant", logs); err != nil {
		b.Fatalf("IngestLogs: %v", err)
	}

	targetTraceID := fmt.Sprintf("4bf92f3577b34da6%016x", numTraces/2)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		gotSpans, gotLogs, err := coord.LookupTrace(ctx, "bench-tenant", targetTraceID)
		if err != nil || len(gotSpans) != 4 || len(gotLogs) != 2 {
			b.Fatalf("LookupTrace got spans=%d logs=%d err=%v", len(gotSpans), len(gotLogs), err)
		}
	}
}
