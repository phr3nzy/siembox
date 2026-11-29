package siem_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siem"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

func openBenchEngine(b *testing.B) *siem.Engine {
	b.Helper()
	dbPath := filepath.Join(b.TempDir(), "meta.db")
	st, err := meta.Open(dbPath)
	if err != nil {
		b.Fatalf("meta.Open: %v", err)
	}
	b.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	eng, err := siem.NewEngine(st, cfg, siem.NewSafeWebhookClient(false, time.Second))
	if err != nil {
		b.Fatalf("siem.NewEngine: %v", err)
	}
	if err := eng.LoadBuiltinRules(); err != nil {
		b.Fatalf("LoadBuiltinRules: %v", err)
	}
	return eng
}

func makeBenignLogBatch(n int) []model.LogRecord {
	baseTS := int64(1_700_000_000_000_000_000)
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		rows[i] = model.LogRecord{
			TenantID:  "bench-tenant",
			Seq:       uint64(i + 1),
			Timestamp: baseTS + int64(i)*1_000_000,
			IngestTS:  baseTS + int64(i)*1_000_000,
			TraceID:   "4bf92f3577b34da6a3ce929d0e0e4736",
			SpanID:    "00f067aa0ba902b7",
			Severity:  "INFO",
			Service:   "api-gateway",
			Host:      fmt.Sprintf("web-%02d", i%8),
			Body:      fmt.Sprintf("GET /api/v1/items?page=%d 200 OK latency=12ms user=alice", i%50),
			Attrs: map[string]string{
				"http.method":      "GET",
				"http.target":      "/api/v1/items",
				"http.status_code": "200",
				"src_ip":           "198.51.100.10",
				"user.name":        "alice",
				"bytes_out":        "1024",
				"direction":        "inbound",
			},
		}
	}
	return rows
}

func BenchmarkSIEMProcessLogsBenign(b *testing.B) {
	eng := openBenchEngine(b)
	ctx := context.Background()
	rows := makeBenignLogBatch(200)

	// Warmup tenant rules cache
	if _, err := eng.ProcessLogs(ctx, "bench-tenant", rows[:1]); err != nil {
		b.Fatalf("warmup: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sigs, err := eng.ProcessLogs(ctx, "bench-tenant", rows)
		if err != nil {
			b.Fatalf("ProcessLogs: %v", err)
		}
		if len(sigs) != 0 {
			b.Fatalf("unexpected signal on benign batch: %d", len(sigs))
		}
	}
}

func BenchmarkSIEMProcessLogsParallel(b *testing.B) {
	eng := openBenchEngine(b)
	ctx := context.Background()
	rows := makeBenignLogBatch(100)
	tenants := []string{"t-0", "t-1", "t-2", "t-3"}
	for _, tid := range tenants {
		if _, err := eng.ProcessLogs(ctx, tid, rows[:1]); err != nil {
			b.Fatalf("warmup %s: %v", tid, err)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			tid := tenants[i%len(tenants)]
			i++
			if _, err := eng.ProcessLogs(ctx, tid, rows); err != nil {
				b.Fatalf("ProcessLogs: %v", err)
			}
		}
	})
}

func BenchmarkSigmaMatchLog(b *testing.B) {
	ruleYAML := []byte(`
title: Sigma Match Bench
id: bench-sigma-001
level: high
detection:
  sel:
    service|startswith: api
    body|contains:
      - failed password
      - invalid user
      - unauthorized
    attrs.http.status_code: "200"
    src_ip|endswith: ".10"
  condition: sel
`)
	rule, err := siem.CompileRule(ruleYAML)
	if err != nil {
		b.Fatalf("CompileRule: %v", err)
	}
	rec := model.LogRecord{
		TenantID: "t1",
		Seq:      1,
		Service:  "api-gateway",
		Host:     "web-01",
		Severity: "INFO",
		Body:     "GET /api/v1/items 200 OK request completed normally without any errors",
		Attrs: map[string]string{
			"http.status_code": "200",
			"src_ip":           "198.51.100.10",
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rule.MatchLog(rec)
	}
}
