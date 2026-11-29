package storage_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

type memBlobStore struct {
	data map[string][]byte
}

func newBenchEngine(b *testing.B) (*storage.Engine, *meta.Store, string) {
	b.Helper()
	tmp := b.TempDir()
	blobDir := filepath.Join(tmp, "blobs")
	local, err := storage.NewLocalFSStore(blobDir)
	if err != nil {
		b.Fatalf("NewLocalFSStore: %v", err)
	}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		b.Fatalf("meta.Open: %v", err)
	}
	b.Cleanup(func() { _ = ms.Close() })
	eng := storage.NewEngine(local, ms, config.Default())
	return eng, ms, blobDir
}

func makeBenchLogs(n int) []model.LogRecord {
	baseTS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		rows[i] = model.LogRecord{
			TenantID:    "bench-tenant",
			Seq:         uint64(i + 1),
			Timestamp:   baseTS + int64(i)*1000,
			IngestTS:    baseTS + int64(i)*1000 + 50,
			TraceID:     fmt.Sprintf("4bf92f3577b34da6a3ce929d%08x", i),
			SpanID:      fmt.Sprintf("00f067aa%08x", i),
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     fmt.Sprintf("svc-%d", i%6),
			Host:        fmt.Sprintf("prod-node-%02d", i%12),
			Body:        fmt.Sprintf("GET /api/v1/orders/%d completed status=200 duration_ms=%d", i, 5+(i%40)),
			Attrs: map[string]string{
				"http.method":      "GET",
				"http.status_code": "200",
				"src_ip":           fmt.Sprintf("10.0.%d.%d", (i/250)%255, (i%250)+1),
				"user.name":        fmt.Sprintf("user-%d", i%25),
				"env":              "prod",
			},
		}
	}
	return rows
}

func makeBenchSpans(n int) []model.SpanRecord {
	baseTS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()
	rows := make([]model.SpanRecord, n)
	for i := 0; i < n; i++ {
		rows[i] = model.SpanRecord{
			TenantID:     "bench-tenant",
			Seq:          uint64(i + 1),
			Timestamp:    baseTS + int64(i)*1000,
			EndTimestamp: baseTS + int64(i)*1000 + 2_000_000,
			DurationNS:   2_000_000,
			TraceID:      fmt.Sprintf("4bf92f3577b34da6a3ce929d%08x", i),
			SpanID:       fmt.Sprintf("00f067aa%08x", i),
			ParentSpanID: fmt.Sprintf("11112222%08x", i),
			Service:      fmt.Sprintf("svc-%d", i%6),
			Operation:    "GET /api/v1/orders",
			Kind:         "SERVER",
			StatusCode:   "OK",
			Host:         fmt.Sprintf("prod-node-%02d", i%12),
			Attrs: map[string]string{
				"http.method":      "GET",
				"http.status_code": "200",
				"src_ip":           fmt.Sprintf("10.0.%d.%d", (i/250)%255, (i%250)+1),
				"env":              "prod",
			},
		}
	}
	return rows
}

func BenchmarkWriteLogSegment4096(b *testing.B) {
	ctx := context.Background()
	tmp := b.TempDir()
	local, err := storage.NewLocalFSStore(filepath.Join(tmp, "blobs"))
	if err != nil {
		b.Fatalf("NewLocalFSStore: %v", err)
	}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		b.Fatalf("meta.Open: %v", err)
	}
	defer func() { _ = ms.Close() }()
	eng := storage.NewEngine(local, ms, config.Default())

	rows := makeBenchLogs(4096)
	var lastParquetBytes, lastIdxBytes int64

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		seg, err := eng.WriteLogSegment(ctx, "bench-tenant", 0, rows)
		if err != nil {
			b.Fatalf("WriteLogSegment: %v", err)
		}
		if i == b.N-1 {
			_, szIdx, _ := local.Get(ctx, seg.IndexKey)
			_, szPq, _ := local.Get(ctx, seg.ObjectKey)
			lastIdxBytes = szIdx
			lastParquetBytes = szPq
		}
	}
	b.ReportMetric(float64(lastParquetBytes), "parquet_B")
	b.ReportMetric(float64(lastIdxBytes), "sbidx_B")
}

func BenchmarkWriteSpanSegment4096(b *testing.B) {
	ctx := context.Background()
	tmp := b.TempDir()
	local, err := storage.NewLocalFSStore(filepath.Join(tmp, "blobs"))
	if err != nil {
		b.Fatalf("NewLocalFSStore: %v", err)
	}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		b.Fatalf("meta.Open: %v", err)
	}
	defer func() { _ = ms.Close() }()
	eng := storage.NewEngine(local, ms, config.Default())

	rows := makeBenchSpans(4096)
	var lastParquetBytes, lastIdxBytes int64

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		seg, err := eng.WriteSpanSegment(ctx, "bench-tenant", 0, rows)
		if err != nil {
			b.Fatalf("WriteSpanSegment: %v", err)
		}
		if i == b.N-1 {
			_, szIdx, _ := local.Get(ctx, seg.IndexKey)
			_, szPq, _ := local.Get(ctx, seg.ObjectKey)
			lastIdxBytes = szIdx
			lastParquetBytes = szPq
		}
	}
	b.ReportMetric(float64(lastParquetBytes), "parquet_B")
	b.ReportMetric(float64(lastIdxBytes), "sbidx_B")
}

func BenchmarkScanLogsFull4096(b *testing.B) {
	ctx := context.Background()
	eng, _, _ := newBenchEngine(b)
	rows := makeBenchLogs(4096)
	seg, err := eng.WriteLogSegment(ctx, "bench-tenant", 0, rows)
	if err != nil {
		b.Fatalf("WriteLogSegment: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var count int
		_, _, err := eng.ScanLogs(ctx, *seg, storage.ScanOptions{}, func(r model.LogRecord) bool {
			count++
			return true
		})
		if err != nil || count != 4096 {
			b.Fatalf("ScanLogs got count=%d err=%v", count, err)
		}
	}
}

func BenchmarkScanLogsTokenPruned4096(b *testing.B) {
	ctx := context.Background()
	eng, _, _ := newBenchEngine(b)
	rows := makeBenchLogs(4096)
	rows[2500].Body = "CRITICAL kernel segfault_canary_token_xyz at 0xdeadbeef"
	seg, err := eng.WriteLogSegment(ctx, "bench-tenant", 0, rows)
	if err != nil {
		b.Fatalf("WriteLogSegment: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var count int
		_, _, err := eng.ScanLogs(ctx, *seg, storage.ScanOptions{
			SearchTokens: []string{"segfault_canary_token_xyz"},
		}, func(r model.LogRecord) bool {
			count++
			return true
		})
		if err != nil || count != 1 {
			b.Fatalf("ScanLogs token got count=%d err=%v", count, err)
		}
	}
}

func BenchmarkTokenize(b *testing.B) {
	sample := "GET /api/v1/orders/12345 completed status=200 duration_ms=17 trace_id=4bf92f3577b34da6a3ce929d0e0e4736"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = storage.Tokenize(sample)
	}
}
