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

func setupBenchEngine(b *testing.B) (*siql.Engine, *storage.Engine, *hotring.Ring) {
	b.Helper()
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
	return siql.New(ms, ring, eng), eng, ring
}

func makeIncreoWAFLogs(n int, baseTS int64) []model.LogRecord {
	countries := []string{"US", "DE", "GB", "JP", "BR", "FR", "SG", "CA", "IN", "AU"}
	actions := []string{"ALLOW", "ALLOW", "ALLOW", "ALLOW", "BLOCK"}
	rules := []string{"Default_Action", "AWS-AWSManagedRulesCommonRuleSet", "RateLimitRule", "SQLiRule"}
	methods := []string{"GET", "POST", "PUT", "DELETE"}
	uris := []string{"/api/v1/orders", "/api/v1/auth/login", "/api/v1/search", "/graphql", "/checkout"}

	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		country := countries[i%len(countries)]
		action := actions[i%len(actions)]
		rule := rules[i%len(rules)]
		method := methods[i%len(methods)]
		uri := uris[i%len(uris)]
		ip := fmt.Sprintf("198.51.%d.%d", (i/250)%255, (i%250)+1)
		ts := baseTS + int64(i)*int64(time.Millisecond)
		sev := "INFO"
		sevNum := int32(9)
		if action == "BLOCK" {
			sev = "WARN"
			sevNum = 13
		}
		rows[i] = model.LogRecord{
			TenantID:    "bench-tenant",
			Seq:         uint64(i + 1),
			Timestamp:   ts,
			IngestTS:    ts,
			Severity:    sev,
			SeverityNum: sevNum,
			Service:     "aws-waf-logs-increo-prod-api",
			Host:        "increo-siem-node",
			Body: fmt.Sprintf(
				`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:123456789012:regional/webacl/increo-prod/abc","terminatingRuleId":%q,"action":%q,"httpSourceName":"ALB","httpRequest":{"clientIp":%q,"country":%q,"uri":%q,"httpVersion":"HTTP/1.1","httpMethod":%q,"requestId":"req-%08x"}}`,
				ts/int64(time.Millisecond), rule, action, ip, country, uri, method, i,
			),
			Attrs: map[string]string{
				"cloudwatch.log.group.name": "aws-waf-logs-increo-prod-api",
				"action":                    action,
				"country":                   country,
				"client_ip":                 ip,
				"http.method":               method,
			},
		}
	}
	return rows
}

func makeIncreoVPCFlowLogs(n int, baseTS int64) []model.LogRecord {
	actions := []string{"ACCEPT", "ACCEPT", "ACCEPT", "REJECT"}
	protos := []string{"6", "17", "1"}
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		action := actions[i%len(actions)]
		proto := protos[i%len(protos)]
		src := fmt.Sprintf("10.0.%d.%d", (i/250)%16, (i%250)+1)
		dst := fmt.Sprintf("172.16.%d.%d", (i/100)%8, (i%100)+1)
		bytesStr := fmt.Sprintf("%d", 128+(i%64)*64)
		ts := baseTS + int64(i)*int64(time.Millisecond)
		tsSec := ts / int64(time.Second)
		sev := "INFO"
		if action == "REJECT" {
			sev = "WARN"
		}
		rows[i] = model.LogRecord{
			TenantID:    "bench-tenant",
			Seq:         uint64(i + 1),
			Timestamp:   ts,
			IngestTS:    ts,
			Severity:    sev,
			SeverityNum: 9,
			Service:     "vpcflow",
			Host:        "increo-siem-node",
			Body:        fmt.Sprintf("2 123456789012 eni-0a1b2c3d%02x %s %s %d 443 %s 12 %s %d %d %s OK", i%16, src, dst, 30000+(i%20000), proto, bytesStr, tsSec, tsSec+60, action),
			Attrs: map[string]string{
				"cloudwatch.log.group.name": "/aws/vpc/increo-prod-flow-logs",
				"action":                    action,
				"protocol":                  proto,
				"bytes":                     bytesStr,
				"srcaddr":                   src,
			},
		}
	}
	return rows
}

func seedColdAndHotLogs(b *testing.B, ctx context.Context, eng *storage.Engine, ring *hotring.Ring, rows []model.LogRecord, coldCount, segRows int) {
	b.Helper()
	for off := 0; off < coldCount; off += segRows {
		end := off + segRows
		if end > coldCount {
			end = coldCount
		}
		if _, err := eng.WriteLogSegment(ctx, "bench-tenant", 0, rows[off:end]); err != nil {
			b.Fatalf("WriteLogSegment: %v", err)
		}
	}
	if coldCount < len(rows) {
		ring.PushLogs("bench-tenant", rows[coldCount:])
	}
}

func BenchmarkSIQLIncreoWAFStats(b *testing.B) {
	ctx := context.Background()
	qe, eng, ring := setupBenchEngine(b)
	baseTS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()
	rows := makeIncreoWAFLogs(50000, baseTS)
	seedColdAndHotLogs(b, ctx, eng, ring, rows, 48000, 6000)

	req := model.QueryRequest{
		Query:   `logs | where service == "aws-waf-logs-increo-prod-api" | stats count() as hits, dc(client_ip) as uniq_ips by country, action | sort by hits desc | limit 20`,
		StartNS: baseTS - int64(time.Second),
		EndNS:   baseTS + int64(51000)*int64(time.Millisecond),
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

func BenchmarkSIQLIncreoVPCFlowStats(b *testing.B) {
	ctx := context.Background()
	qe, eng, ring := setupBenchEngine(b)
	baseTS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()
	rows := makeIncreoVPCFlowLogs(50000, baseTS)
	seedColdAndHotLogs(b, ctx, eng, ring, rows, 48000, 6000)

	req := model.QueryRequest{
		Query:   `logs | where service == "vpcflow" | stats count() as flows, sum(bytes) as total_bytes, dc(srcaddr) as uniq_src by action, protocol | sort by flows desc | limit 20`,
		StartNS: baseTS - int64(time.Second),
		EndNS:   baseTS + int64(51000)*int64(time.Millisecond),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := qe.Execute(ctx, "bench-tenant", req)
		if err != nil {
			b.Fatalf("Execute: %v", err)
		}
		if len(res.Rows) == 0 {
			b.Fatalf("expected non-empty vpcflow stats rows")
		}
	}
}

func BenchmarkSIQLIncreoSearchLimit(b *testing.B) {
	ctx := context.Background()
	qe, eng, ring := setupBenchEngine(b)
	baseTS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()
	rows := makeIncreoWAFLogs(50000, baseTS)
	seedColdAndHotLogs(b, ctx, eng, ring, rows, 48000, 6000)

	req := model.QueryRequest{
		Query:   `logs | search "BLOCK" and "US" | limit 50`,
		StartNS: baseTS - int64(time.Second),
		EndNS:   baseTS + int64(51000)*int64(time.Millisecond),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := qe.Execute(ctx, "bench-tenant", req)
		if err != nil {
			b.Fatalf("Execute: %v", err)
		}
		if len(res.Rows) != 50 {
			b.Fatalf("expected 50 rows, got %d", len(res.Rows))
		}
	}
}

func BenchmarkSIQLIncreoTopKDesc(b *testing.B) {
	ctx := context.Background()
	qe, eng, ring := setupBenchEngine(b)
	baseTS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()
	rows := makeIncreoWAFLogs(50000, baseTS)
	seedColdAndHotLogs(b, ctx, eng, ring, rows, 48000, 6000)

	req := model.QueryRequest{
		Query:   `logs | where severity != "DEBUG" | sort by timestamp desc | limit 100`,
		StartNS: baseTS - int64(time.Second),
		EndNS:   baseTS + int64(51000)*int64(time.Millisecond),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := qe.Execute(ctx, "bench-tenant", req)
		if err != nil {
			b.Fatalf("Execute: %v", err)
		}
		if len(res.Rows) != 100 {
			b.Fatalf("expected 100 rows, got %d", len(res.Rows))
		}
	}
}

func BenchmarkSIQLHotRingStats10k(b *testing.B) {
	ctx := context.Background()
	qe, _, ring := setupBenchEngine(b)
	baseTS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()
	sevs := []string{"DEBUG", "INFO", "WARN", "ERROR"}
	rows := make([]model.LogRecord, 10000)
	for i := range rows {
		rows[i] = model.LogRecord{
			TenantID:    "bench-tenant",
			Seq:         uint64(i + 1),
			Timestamp:   baseTS + int64(i)*int64(time.Millisecond),
			IngestTS:    baseTS + int64(i)*int64(time.Millisecond),
			Severity:    sevs[i%len(sevs)],
			SeverityNum: int32(5 + (i%4)*4),
			Service:     fmt.Sprintf("svc-%d", i%8),
			Host:        fmt.Sprintf("node-%02d", i%16),
			Body:        "ok",
			Attrs:       map[string]string{"env": "prod"},
		}
	}
	ring.PushLogs("bench-tenant", rows)

	req := model.QueryRequest{
		Query:   `logs | where severity != "DEBUG" and service != "heartbeat" | stats count() as hits, sum(severity_num) as sev_sum, dc(host) as hosts by service, severity | sort by hits desc | limit 20`,
		StartNS: baseTS - int64(time.Second),
		EndNS:   baseTS + int64(11000)*int64(time.Millisecond),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := qe.Execute(ctx, "bench-tenant", req)
		if err != nil {
			b.Fatalf("Execute: %v", err)
		}
		if len(res.Rows) == 0 {
			b.Fatalf("expected non-empty hotring stats rows")
		}
	}
}
