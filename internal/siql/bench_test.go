package siql_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siql"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

func BenchmarkSIQLStats50k(b *testing.B) {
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
	b.Cleanup(func() { _ = ms.Close() })

	cfg := config.Default()
	eng := storage.NewEngine(local, ms, cfg)
	ring := hotring.New(64<<20, 32<<20)
	qe := siql.New(ms, ring, eng)

	const totalRows = 50000
	const segRows = 6000
	sevs := []string{"DEBUG", "INFO", "WARN", "ERROR"}
	baseTS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()

	rows := make([]model.LogRecord, totalRows)
	for i := 0; i < totalRows; i++ {
		rows[i] = model.LogRecord{
			TenantID:    "bench-tenant",
			Seq:         uint64(i + 1),
			Timestamp:   baseTS + int64(i)*int64(time.Millisecond),
			IngestTS:    baseTS + int64(i)*int64(time.Millisecond),
			Severity:    sevs[i%len(sevs)],
			SeverityNum: 9,
			Service:     fmt.Sprintf("svc-%d", i%8),
			Host:        fmt.Sprintf("node-%02d", i%16),
			Body:        fmt.Sprintf("handled request #%d status=%d", i, 200+(i%5)*100),
			Attrs: map[string]string{
				"http.method":      "GET",
				"http.status_code": "200",
				"env":              "prod",
			},
		}
	}
	// Write 8 cold segments (48k rows) + keep latest 2k rows hot in HotRing.
	for off := 0; off < 48000; off += segRows {
		if _, err := eng.WriteLogSegment(ctx, "bench-tenant", 0, rows[off:off+segRows]); err != nil {
			b.Fatalf("WriteLogSegment: %v", err)
		}
	}
	ring.PushLogs("bench-tenant", rows[48000:])

	query := `logs | where severity != "DEBUG" | stats count() as hits, dc(host) as hosts by service, severity | sort by hits desc | limit 20`
	now := time.Unix(0, baseTS+int64(totalRows+1000)*int64(time.Millisecond)).UTC()
	req := model.QueryRequest{
		Query:   query,
		StartNS: baseTS - int64(time.Second),
		EndNS:   now.UnixNano(),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := qe.Execute(ctx, "bench-tenant", req)
		if err != nil {
			b.Fatalf("Execute: %v", err)
		}
		if len(res.Rows) == 0 {
			b.Fatalf("expected non-empty stats rows")
		}
	}
}
