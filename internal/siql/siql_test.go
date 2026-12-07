package siql_test

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siql"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

type countingBlobStore struct {
	inner       storage.BlobStore
	mu          sync.Mutex
	parquetGets int
	indexGets   int
	openedKeys  []string
}

func (c *countingBlobStore) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return c.inner.Put(ctx, key, r, size)
}

func (c *countingBlobStore) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	c.mu.Lock()
	if strings.HasSuffix(key, ".parquet") {
		c.parquetGets++
		c.openedKeys = append(c.openedKeys, key)
	} else if strings.HasSuffix(key, ".sbidx") {
		c.indexGets++
	}
	c.mu.Unlock()
	return c.inner.Get(ctx, key)
}

func (c *countingBlobStore) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	return c.inner.GetRange(ctx, key, offset, length)
}

func (c *countingBlobStore) Stat(ctx context.Context, key string) (int64, error) {
	return c.inner.Stat(ctx, key)
}

func (c *countingBlobStore) Delete(ctx context.Context, key string) error {
	return c.inner.Delete(ctx, key)
}

func (c *countingBlobStore) List(ctx context.Context, prefix string) ([]string, error) {
	return c.inner.List(ctx, prefix)
}

func (c *countingBlobStore) counts() (parquetGets, indexGets int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.parquetGets, c.indexGets
}

func (c *countingBlobStore) resetCounts() {
	c.mu.Lock()
	c.parquetGets = 0
	c.indexGets = 0
	c.openedKeys = nil
	c.mu.Unlock()
}

type testHarness struct {
	meta    *meta.Store
	ring    *hotring.Ring
	storage *storage.Engine
	blob    *countingBlobStore
	engine  *siql.Engine
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	tmp := t.TempDir()
	local, err := storage.NewLocalFSStore(filepath.Join(tmp, "blobs"))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	spy := &countingBlobStore{inner: local}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() { _ = ms.Close() })

	cfg := config.Default()
	eng := storage.NewEngine(spy, ms, cfg)
	ring := hotring.New(16<<20, 4<<20)
	qe := siql.New(ms, ring, eng)

	return &testHarness{
		meta:    ms,
		ring:    ring,
		storage: eng,
		blob:    spy,
		engine:  qe,
	}
}

func TestParseGrammarAndSyntaxErrors(t *testing.T) {
	validQueries := []string{
		`logs`,
		`spans | where duration_ns >= 100ms and status_code == "ERROR"`,
		`traces | where service in ("auth", "api") and not (host == "dev-1")`,
		`metrics | where name == "cpu.usage" and value > 80.5`,
		`signals | where severity in ("high", "critical") | limit 50`,
		`logs | where ts >= now() - 15m and timestamp <= now() + 5m`,
		`logs | where cidr(src_ip, "10.0.0.0/8") and attrs.http.method == "POST" and http.status >= 500`,
		`logs | where body contains "timeout" and body startswith "ERR" and body endswith "ms"`,
		`logs | where body matches "^ERR\\s+\\d{3}:\\s+.*"`,
		`logs | where (service == "auth" or service == "gw") and 1 == 1`,
		`logs | search "timeout" or "connection refused"`,
		`logs | search "db" and "deadlock"`,
		`logs | parse body "host=* peer=*" | where peer == "10.0.0.2"`,
		`logs | parse body "<host> <peer>" | fields host, peer`,
		`logs | json body | where user == "alice"`,
		`logs | stats count() as total, sum(bytes) as total_bytes, avg(bytes), min(bytes), max(bytes), dc(user), p50(lat), p95(lat), p99(lat), rate(bytes) by host, bin(ts, 1m)`,
		`logs | stats count() by timestamp | sort by timestamp desc | limit 100`,
		`logs | sort by severity asc, timestamp desc | fields timestamp, severity, service, body`,
	}

	for _, q := range validQueries {
		ast, err := siql.Parse(q)
		if err != nil {
			t.Fatalf("Parse(%q) unexpected error: %v", q, err)
		}
		if ast == nil {
			t.Fatalf("Parse(%q) returned nil AST", q)
		}
	}

	invalidQueries := []struct {
		name  string
		query string
	}{
		{"empty", ``},
		{"unknown_source", `events | limit 10`},
		{"unterminated_string", `logs | where service == "auth`},
		{"missing_rhs", `logs | where service ==`},
		{"bare_assign", `logs | where service = "auth"`},
		{"invalid_duration", `logs | where ts >= now() - 15q`},
		{"invalid_cidr", `logs | where cidr(src_ip, "999.999.0.0/8")`},
		{"invalid_regex", `logs | where body matches "[unclosed"`},
		{"regex_too_long", fmt.Sprintf(`logs | where body matches "%s"`, strings.Repeat("a", 513))},
		{"regex_too_complex", fmt.Sprintf(`logs | where body matches "%s"`, strings.Repeat("(", 20)+"a"+strings.Repeat(")", 20))},
		{"bad_limit_zero", `logs | limit 0`},
		{"bad_limit_neg", `logs | limit -1`},
		{"unknown_stage", `logs | bogus x`},
		{"empty_pipe_stage", `logs | `},
		{"unknown_agg", `logs | stats median(x)`},
	}

	for _, tc := range invalidQueries {
		t.Run(tc.name, func(t *testing.T) {
			_, err := siql.Parse(tc.query)
			if err == nil {
				t.Fatalf("expected error for %s (%q), got nil", tc.name, tc.query)
			}
			// Syntax errors should report location (line:col) or clear validation error.
			if !strings.Contains(err.Error(), ":") {
				t.Fatalf("expected error with line:col or context for %s, got: %v", tc.name, err)
			}
		})
	}
}

func TestCompileFilter(t *testing.T) {
	now := time.Now().UnixNano()

	// Empty expression matches everything.
	matchAll, err := siql.CompileFilter(model.SignalLogs, "")
	if err != nil {
		t.Fatalf("CompileFilter empty: %v", err)
	}
	if !matchAll(model.LogRecord{Service: "anything"}) {
		t.Fatalf("empty filter should match LogRecord")
	}

	// Complex log filter with value & pointer records.
	fn, err := siql.CompileFilter(model.SignalLogs,
		`severity == "ERROR" and service == "auth" and cidr(src_ip, "10.0.0.0/8") and attrs.http.method == "POST" and http.method == "POST" and body matches "^login\\s+failed" and ts >= now() - 15m`)
	if err != nil {
		t.Fatalf("CompileFilter logs: %v", err)
	}

	goodLog := model.LogRecord{
		TenantID:  "t1",
		Seq:       1,
		Timestamp: now - int64(time.Minute),
		Severity:  "ERROR",
		Service:   "auth",
		Body:      "login failed for alice",
		Attrs: map[string]string{
			"src_ip":      "10.24.1.9",
			"http.method": "POST",
		},
	}
	if !fn(goodLog) {
		t.Fatalf("expected goodLog (value) to match")
	}
	if !fn(&goodLog) {
		t.Fatalf("expected goodLog (pointer) to match")
	}

	badIP := goodLog
	badIP.Attrs = map[string]string{"src_ip": "192.168.1.10", "http.method": "POST"}
	if fn(badIP) {
		t.Fatalf("expected non-matching CIDR to fail")
	}

	// Span filter.
	spanFn, err := siql.CompileFilter(model.SignalSpans, `operation contains "checkout" and duration_ns > 50ms and status_code == "ERROR"`)
	if err != nil {
		t.Fatalf("CompileFilter spans: %v", err)
	}
	if !spanFn(model.SpanRecord{Operation: "POST /checkout/pay", DurationNS: int64(120 * time.Millisecond), StatusCode: "ERROR"}) {
		t.Fatalf("expected span to match")
	}
	if spanFn(model.SpanRecord{Operation: "POST /checkout/pay", DurationNS: int64(10 * time.Millisecond), StatusCode: "ERROR"}) {
		t.Fatalf("expected fast span not to match")
	}

	// Metric filter.
	metricFn, err := siql.CompileFilter(model.SignalMetrics, `name == "cpu" and value >= 90`)
	if err != nil {
		t.Fatalf("CompileFilter metrics: %v", err)
	}
	if !metricFn(model.MetricPoint{Name: "cpu", Value: 95.5}) {
		t.Fatalf("expected metric to match")
	}

	// Security signal filter.
	sigFn, err := siql.CompileFilter(model.SignalSecurity, `severity in ("high", "critical") and status == "open"`)
	if err != nil {
		t.Fatalf("CompileFilter signals: %v", err)
	}
	if !sigFn(model.SecuritySignal{Severity: "critical", Status: "open"}) {
		t.Fatalf("expected signal to match")
	}

	// Invalid signal type or syntax fails.
	if _, err := siql.CompileFilter(model.SignalType("invalid"), `a == 1`); err == nil {
		t.Fatalf("expected error for invalid signal type")
	}
	if _, err := siql.CompileFilter(model.SignalLogs, `service ==`); err == nil {
		t.Fatalf("expected error for invalid filter syntax")
	}
}

func TestPlannerAndSegmentPruning(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	h.storage.SetRowsPerRowGroup(2)

	now := time.Now().UTC()
	oldTS := now.Add(-2 * time.Hour).UnixNano()
	recentTS := now.Add(-5 * time.Minute).UnixNano()

	// Segment 1: old, no target trace_id.
	if _, err := h.storage.WriteLogSegment(ctx, "tenant-a", 0, []model.LogRecord{
		{TenantID: "tenant-a", Seq: 1, Timestamp: oldTS, TraceID: "trace-old", Service: "billing", Host: "h1", Severity: "INFO", Body: "old invoice"},
		{TenantID: "tenant-a", Seq: 2, Timestamp: oldTS + 1000, TraceID: "trace-old", Service: "billing", Host: "h1", Severity: "INFO", Body: "old done"},
	}); err != nil {
		t.Fatalf("WriteLogSegment 1: %v", err)
	}

	// Segment 2: recent, wrong trace_id.
	if _, err := h.storage.WriteLogSegment(ctx, "tenant-a", 0, []model.LogRecord{
		{TenantID: "tenant-a", Seq: 3, Timestamp: recentTS, TraceID: "trace-other", Service: "auth", Host: "h2", Severity: "INFO", Body: "healthy ping"},
		{TenantID: "tenant-a", Seq: 4, Timestamp: recentTS + 1000, TraceID: "trace-other", Service: "auth", Host: "h2", Severity: "INFO", Body: "healthy pong"},
	}); err != nil {
		t.Fatalf("WriteLogSegment 2: %v", err)
	}

	// Segment 3: recent, has target trace_id and multiple row groups for token pruning.
	if _, err := h.storage.WriteLogSegment(ctx, "tenant-a", 0, []model.LogRecord{
		{TenantID: "tenant-a", Seq: 5, Timestamp: recentTS + 2000, TraceID: "trace-other", Service: "auth", Host: "h3", Severity: "INFO", Body: "cache warm"},
		{TenantID: "tenant-a", Seq: 6, Timestamp: recentTS + 3000, TraceID: "trace-other", Service: "auth", Host: "h3", Severity: "INFO", Body: "cache ready"},
		{TenantID: "tenant-a", Seq: 7, Timestamp: recentTS + 4000, TraceID: "trace-hit", Service: "auth", Host: "h3", Severity: "ERROR", Body: "upstream timeout on db"},
		{TenantID: "tenant-a", Seq: 8, Timestamp: recentTS + 5000, TraceID: "trace-other", Service: "auth", Host: "h3", Severity: "INFO", Body: "request finished"},
	}); err != nil {
		t.Fatalf("WriteLogSegment 3: %v", err)
	}

	// Verify planner extraction directly.
	ast, err := siql.Parse(`logs | where ts >= now() - 15m and trace_id == "trace-hit" and service == "auth" | search "timeout" and "db"`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	plan, err := siql.BuildPlan(ast, model.QueryRequest{}, now)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if plan.MinTS <= oldTS {
		t.Fatalf("expected MinTS > oldTS, got %d <= %d", plan.MinTS, oldTS)
	}
	if got := plan.ScanOpts.BloomEquals["trace_id"]; len(got) != 1 || got[0] != "trace-hit" {
		t.Fatalf("expected trace_id bloom pushdown, got %v", got)
	}
	if got := plan.ScanOpts.BloomEquals["service"]; len(got) != 1 || got[0] != "auth" {
		t.Fatalf("expected service bloom pushdown, got %v", got)
	}
	if len(plan.ScanOpts.SearchTokens) < 2 {
		t.Fatalf("expected search tokens pushed down, got %v", plan.ScanOpts.SearchTokens)
	}

	// Verify OR search is NOT AND-pushed.
	orAST, err := siql.Parse(`logs | search "timeout" or "refused"`)
	if err != nil {
		t.Fatalf("Parse OR: %v", err)
	}
	orPlan, err := siql.BuildPlan(orAST, model.QueryRequest{}, now)
	if err != nil {
		t.Fatalf("BuildPlan OR: %v", err)
	}
	if len(orPlan.ScanOpts.SearchTokens) != 0 {
		t.Fatalf("OR search must not push AND tokens, got %v", orPlan.ScanOpts.SearchTokens)
	}

	// Verify parse-extracted field does NOT falsely push to BloomEquals.
	parseAST, err := siql.Parse(`logs | parse body "host=* peer=*" | where host == "web-1"`)
	if err != nil {
		t.Fatalf("Parse parse-before-where: %v", err)
	}
	parsePlan, err := siql.BuildPlan(parseAST, model.QueryRequest{}, now)
	if err != nil {
		t.Fatalf("BuildPlan parse: %v", err)
	}
	if len(parsePlan.ScanOpts.BloomEquals["host"]) != 0 {
		t.Fatalf("parse-extracted host must not push to BloomEquals, got %v", parsePlan.ScanOpts.BloomEquals)
	}

	// End-to-end execution proves only 1 Parquet file is opened.
	h.blob.resetCounts()
	res, err := h.engine.Execute(ctx, "tenant-a", model.QueryRequest{
		Query: `logs | where ts >= now() - 15m and trace_id == "trace-hit"`,
	})
	if err != nil {
		t.Fatalf("Execute trace query: %v", err)
	}
	pGets, _ := h.blob.counts()
	if pGets != 1 {
		t.Fatalf("expected exactly 1 parquet file opened, got %d (keys=%v)", pGets, h.blob.openedKeys)
	}
	if res.Stats.SegmentsEvaluated != 3 || res.Stats.SegmentsPruned != 2 {
		t.Fatalf("expected evaluated=3 pruned=2, got %+v", res.Stats)
	}
	if len(res.Rows) != 1 || res.Rows[0]["seq"] != uint64(7) {
		t.Fatalf("unexpected rows: %+v", res.Rows)
	}

	// Search token row-group pruning: only RG 1 (rows 7,8) scanned inside Segment 3.
	h.blob.resetCounts()
	res2, err := h.engine.Execute(ctx, "tenant-a", model.QueryRequest{
		Query: `logs | search "upstream timeout"`,
	})
	if err != nil {
		t.Fatalf("Execute search query: %v", err)
	}
	pGets2, _ := h.blob.counts()
	if pGets2 != 1 {
		t.Fatalf("expected 1 parquet file opened for search, got %d", pGets2)
	}
	if res2.Stats.RowsScanned > 2 {
		t.Fatalf("expected <=2 rows scanned via row-group posting pruning, got %d", res2.Stats.RowsScanned)
	}
	if len(res2.Rows) != 1 || res2.Rows[0]["seq"] != uint64(7) {
		t.Fatalf("unexpected search rows: %+v", res2.Rows)
	}
}

func TestUnifiedHotColdDeduplicationAndAllStages(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	base := time.Now().Add(-10 * time.Minute).Truncate(time.Minute).UnixNano()

	// Cold segment has seqs 1..4.
	coldLogs := []model.LogRecord{
		{TenantID: "t1", Seq: 1, Timestamp: base + int64(5*time.Second), Severity: "INFO", Service: "edge", Host: "h1", Body: `host=web-1 peer=10.0.0.1`},
		{TenantID: "t1", Seq: 2, Timestamp: base + int64(10*time.Second), Severity: "ERROR", Service: "edge", Host: "h1", Body: `{"http":{"status":502,"method":"GET"},"user":"alice","bytes":120,"lat":40}`},
		{TenantID: "t1", Seq: 3, Timestamp: base + int64(20*time.Second), Severity: "ERROR", Service: "edge", Host: "h2", Body: `{"http":{"status":500,"method":"POST"},"user":"bob","bytes":240,"lat":80}`},
		{TenantID: "t1", Seq: 4, Timestamp: base + int64(30*time.Second), Severity: "ERROR", Service: "edge", Host: "h1", Body: `{"http":{"status":503,"method":"GET"},"user":"alice","bytes":360,"lat":100}`},
	}
	if _, err := h.storage.WriteLogSegment(ctx, "t1", 0, coldLogs); err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}

	// HotRing has overlapping seqs 3..4 AND newer unflushed seqs 5..6.
	hotLogs := []model.LogRecord{
		coldLogs[2],
		coldLogs[3],
		{TenantID: "t1", Seq: 5, Timestamp: base + int64(70*time.Second), Severity: "ERROR", Service: "edge", Host: "h1", Body: `{"http":{"status":504,"method":"GET"},"user":"carol","bytes":480,"lat":200}`},
		{TenantID: "t1", Seq: 6, Timestamp: base + int64(80*time.Second), Severity: "INFO", Service: "edge", Host: "h2", Body: `web-9 10.0.0.9`},
	}
	h.ring.PushLogs("t1", hotLogs)

	// 1. Hot+cold dedup + default raw order (timestamp desc).
	res, err := h.engine.Execute(ctx, "t1", model.QueryRequest{
		Query: `logs`,
	})
	if err != nil {
		t.Fatalf("Execute logs: %v", err)
	}
	if len(res.Rows) != 6 {
		t.Fatalf("expected 6 deduplicated rows across cold(4)+hot(2), got %d", len(res.Rows))
	}
	if res.Rows[0]["seq"] != uint64(6) || res.Rows[5]["seq"] != uint64(1) {
		t.Fatalf("expected default timestamp desc order (seq 6 first, seq 1 last), got first=%v last=%v",
			res.Rows[0]["seq"], res.Rows[5]["seq"])
	}

	// 2. Parse key=value AND <named> placeholders.
	resParseKV, err := h.engine.Execute(ctx, "t1", model.QueryRequest{
		Query: `logs | parse body "host=* peer=*" | where peer == "10.0.0.1" | fields seq, peer`,
	})
	if err != nil {
		t.Fatalf("Execute parse kv: %v", err)
	}
	if len(resParseKV.Rows) != 1 || resParseKV.Rows[0]["seq"] != uint64(1) || resParseKV.Rows[0]["peer"] != "10.0.0.1" {
		t.Fatalf("unexpected parse kv rows: %+v", resParseKV.Rows)
	}

	resParseNamed, err := h.engine.Execute(ctx, "t1", model.QueryRequest{
		Query: `logs | parse body "<p_host> <p_peer>" | where p_host == "web-9" | fields seq, p_host, p_peer`,
	})
	if err != nil {
		t.Fatalf("Execute parse named: %v", err)
	}
	if len(resParseNamed.Rows) != 1 || resParseNamed.Rows[0]["seq"] != uint64(6) || resParseNamed.Rows[0]["p_peer"] != "10.0.0.9" {
		t.Fatalf("unexpected parse named rows: %+v", resParseNamed.Rows)
	}

	// 3. JSON extraction + stats aggregations by host, bin(ts, 1m).
	resStats, err := h.engine.Execute(ctx, "t1", model.QueryRequest{
		Query: `logs | where severity == "ERROR" | json body | where http.status >= 500 | stats count() as cnt, sum(bytes) as sum_b, avg(bytes) as avg_b, min(lat) as min_l, max(lat) as max_l, dc(user) as uniq_u, p50(lat) as p50_l, p95(lat) as p95_l, p99(lat) as p99_l, rate(bytes) as bps by host, bin(ts, 1m) | sort by ts asc, host asc`,
	})
	if err != nil {
		t.Fatalf("Execute stats: %v", err)
	}
	// Minute 0: h1 has seq 2,4 (cnt=2, bytes=480, avg=240, min=40, max=100, dc=1); h2 has seq 3 (cnt=1, bytes=240).
	// Minute 1: h1 has seq 5 (cnt=1, bytes=480).
	if len(resStats.Rows) != 3 {
		t.Fatalf("expected 3 stat groups, got %d: %+v", len(resStats.Rows), resStats.Rows)
	}
	g0 := resStats.Rows[0]
	if g0["host"] != "h1" || g0["cnt"] != int64(2) || g0["sum_b"] != float64(480) || g0["avg_b"] != float64(240) || g0["uniq_u"] != int64(1) {
		t.Fatalf("unexpected first group: %+v", g0)
	}
	if g0["bps"] != float64(480)/60.0 {
		t.Fatalf("expected rate(bytes)=480/60=8.0, got %v", g0["bps"])
	}

	// 4. Signals hot+cold dedup by ID.
	sig1 := model.SecuritySignal{ID: "sig-1", TenantID: "t1", Timestamp: base + 1000, RuleID: "r1", RuleTitle: "Brute Force", Severity: "high", DedupKey: "k1", Status: "open", Summary: "5 failed ssh logins"}
	sig2 := model.SecuritySignal{ID: "sig-2", TenantID: "t1", Timestamp: base + 2000, RuleID: "r2", RuleTitle: "Port Scan", Severity: "medium", DedupKey: "k2", Status: "open", Summary: "syn flood"}
	if err := h.meta.InsertSignal(ctx, sig1); err != nil {
		t.Fatalf("InsertSignal: %v", err)
	}
	h.ring.PushSignals("t1", []model.SecuritySignal{sig1, sig2})

	sigRes, err := h.engine.Execute(ctx, "t1", model.QueryRequest{
		Query: `signals | search "failed" or "syn" | sort by timestamp asc`,
	})
	if err != nil {
		t.Fatalf("Execute signals: %v", err)
	}
	if len(sigRes.Rows) != 2 || sigRes.Rows[0]["id"] != "sig-1" || sigRes.Rows[1]["id"] != "sig-2" {
		t.Fatalf("expected 2 deduplicated signals, got %+v", sigRes.Rows)
	}

	// 5. Spans (traces alias) & Metrics hot+cold dedup + post-stats where + json on attrs.
	if _, err := h.storage.WriteSpanSegment(ctx, "t1", 0, []model.SpanRecord{
		{TenantID: "t1", Seq: 1, Timestamp: base + 1000, DurationNS: int64(25 * time.Millisecond), TraceID: "tr1", SpanID: "sp1", Service: "checkout", Operation: "POST /pay", StatusCode: "ERROR"},
	}); err != nil {
		t.Fatalf("WriteSpanSegment: %v", err)
	}
	h.ring.PushSpans("t1", []model.SpanRecord{
		{TenantID: "t1", Seq: 1, Timestamp: base + 1000, DurationNS: int64(25 * time.Millisecond), TraceID: "tr1", SpanID: "sp1", Service: "checkout", Operation: "POST /pay", StatusCode: "ERROR"},
		{TenantID: "t1", Seq: 2, Timestamp: base + 2000, DurationNS: int64(75 * time.Millisecond), TraceID: "tr1", SpanID: "sp2", Service: "checkout", Operation: "POST /pay", StatusCode: "ERROR"},
	})
	spanRes, err := h.engine.Execute(ctx, "t1", model.QueryRequest{
		Query: `traces | where status_code == "ERROR" | stats count() as cnt, p50(duration_ns) as p50_ns, p95(duration_ns) as p95_ns by service | where cnt >= 2`,
	})
	if err != nil {
		t.Fatalf("Execute traces stats: %v", err)
	}
	if len(spanRes.Rows) != 1 || spanRes.Rows[0]["cnt"] != int64(2) || spanRes.Rows[0]["p50_ns"] != float64(50*time.Millisecond) {
		t.Fatalf("unexpected trace stats: %+v", spanRes.Rows)
	}

	if _, err := h.storage.WriteMetricSegment(ctx, "t1", 0, []model.MetricPoint{
		{TenantID: "t1", Seq: 1, Timestamp: base + int64(10*time.Second), Name: "net.bytes", Kind: "counter", Value: 600, Service: "edge", Host: "h1"},
	}); err != nil {
		t.Fatalf("WriteMetricSegment: %v", err)
	}
	h.ring.PushMetrics("t1", []model.MetricPoint{
		{TenantID: "t1", Seq: 1, Timestamp: base + int64(10*time.Second), Name: "net.bytes", Kind: "counter", Value: 600, Service: "edge", Host: "h1"},
		{TenantID: "t1", Seq: 2, Timestamp: base + int64(20*time.Second), Name: "net.bytes", Kind: "counter", Value: 1200, Service: "edge", Host: "h1"},
	})
	metRes, err := h.engine.Execute(ctx, "t1", model.QueryRequest{
		Query: `metrics | where name == "net.bytes" | stats sum(value) as total, rate(value) as bps by host, bin(ts, 1m)`,
	})
	if err != nil {
		t.Fatalf("Execute metrics stats: %v", err)
	}
	if len(metRes.Rows) != 1 || metRes.Rows[0]["total"] != float64(1800) || metRes.Rows[0]["bps"] != float64(30) {
		t.Fatalf("unexpected metric stats: %+v", metRes.Rows)
	}

	// 6. Cold parse shadowing canonical host field does not falsely prune via BloomEquals.
	if _, err := h.storage.WriteLogSegment(ctx, "t1", 0, []model.LogRecord{
		{TenantID: "t1", Seq: 10, Timestamp: base + int64(90*time.Second), Host: "orig-host", Service: "edge", Severity: "INFO", Body: "host=parsed-host peer=10.9.9.9", Attrs: map[string]string{"payload": `{"action":"login"}`}},
	}); err != nil {
		t.Fatalf("WriteLogSegment parse shadow: %v", err)
	}
	shadowRes, err := h.engine.Execute(ctx, "t1", model.QueryRequest{
		Query: `logs | parse body "host=* peer=*" | json attrs.payload | where host == "parsed-host" and action == "login" | fields seq, host, action`,
	})
	if err != nil {
		t.Fatalf("Execute parse shadow: %v", err)
	}
	if len(shadowRes.Rows) != 1 || shadowRes.Rows[0]["seq"] != uint64(10) || shadowRes.Rows[0]["host"] != "parsed-host" || shadowRes.Rows[0]["action"] != "login" {
		t.Fatalf("unexpected parse shadow rows: %+v", shadowRes.Rows)
	}
}

func TestLimitsAndMaxGroups(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	now := time.Now().UnixNano()

	// Push 600 logs into hotring for DefaultLimit test.
	batch := make([]model.LogRecord, 600)
	for i := 0; i < 600; i++ {
		batch[i] = model.LogRecord{
			TenantID:  "t-lim",
			Seq:       uint64(i + 1),
			Timestamp: now + int64(i),
			Severity:  "INFO",
			Service:   "svc",
			Host:      fmt.Sprintf("host-%d", i),
			Body:      "ok",
		}
	}
	h.ring.PushLogs("t-lim", batch)

	resDefault, err := h.engine.Execute(ctx, "t-lim", model.QueryRequest{Query: `logs`})
	if err != nil {
		t.Fatalf("Execute default limit: %v", err)
	}
	if len(resDefault.Rows) != siql.DefaultLimit {
		t.Fatalf("expected DefaultLimit=%d rows, got %d", siql.DefaultLimit, len(resDefault.Rows))
	}

	// Exceeding MaxLimit clamps to MaxLimit.
	resCap, err := h.engine.Execute(ctx, "t-lim", model.QueryRequest{Query: `logs | limit 50000`})
	if err != nil {
		t.Fatalf("Execute clamped limit: %v", err)
	}
	if len(resCap.Rows) != 600 {
		t.Fatalf("expected all 600 rows (<= MaxLimit), got %d", len(resCap.Rows))
	}

	// Exceeding MaxGroups fails cleanly rather than exhausting RAM.
	many := make([]model.LogRecord, siql.MaxGroups+5)
	for i := range many {
		many[i] = model.LogRecord{
			TenantID:  "t-grp",
			Seq:       uint64(i + 1),
			Timestamp: now + int64(i),
			Service:   "svc",
			Host:      fmt.Sprintf("h-%d", i),
			Body:      "ok",
		}
	}
	if _, err := h.storage.WriteLogSegment(ctx, "t-grp", 0, many); err != nil {
		t.Fatalf("WriteLogSegment many groups: %v", err)
	}
	if _, err := h.engine.Execute(ctx, "t-grp", model.QueryRequest{Query: `logs | stats count() by host`}); err == nil {
		t.Fatalf("expected MaxGroups error when groups > %d", siql.MaxGroups)
	}
}

func TestStrictTenantIsolationAdversarial(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	now := time.Now().UnixNano()

	// Seed Tenant A and Tenant B in cold Parquet, HotRing, and SQLite signals.
	if _, err := h.storage.WriteLogSegment(ctx, "tenant-a", 0, []model.LogRecord{
		{TenantID: "tenant-a", Seq: 1, Timestamp: now, Service: "a-svc", Severity: "INFO", Body: "tenant-a cold"},
	}); err != nil {
		t.Fatalf("WriteLogSegment A: %v", err)
	}
	if _, err := h.storage.WriteLogSegment(ctx, "tenant-b", 0, []model.LogRecord{
		{TenantID: "tenant-b", Seq: 1, Timestamp: now, Service: "b-svc", Severity: "ERROR", Body: "tenant-b secret cold"},
	}); err != nil {
		t.Fatalf("WriteLogSegment B: %v", err)
	}

	h.ring.PushLogs("tenant-a", []model.LogRecord{
		{TenantID: "tenant-a", Seq: 2, Timestamp: now + 1000, Service: "a-svc", Severity: "INFO", Body: "tenant-a hot"},
	})
	h.ring.PushLogs("tenant-b", []model.LogRecord{
		{TenantID: "tenant-b", Seq: 2, Timestamp: now + 1000, Service: "b-svc", Severity: "ERROR", Body: "tenant-b secret hot"},
	})

	if _, err := h.storage.WriteSpanSegment(ctx, "tenant-b", 0, []model.SpanRecord{
		{TenantID: "tenant-b", Seq: 1, Timestamp: now, TraceID: "tb1", SpanID: "sb1", Service: "b-svc", Operation: "secret-op"},
	}); err != nil {
		t.Fatalf("WriteSpanSegment B: %v", err)
	}
	if _, err := h.storage.WriteMetricSegment(ctx, "tenant-b", 0, []model.MetricPoint{
		{TenantID: "tenant-b", Seq: 1, Timestamp: now, Name: "secret_metric", Kind: "gauge", Value: 42, Service: "b-svc"},
	}); err != nil {
		t.Fatalf("WriteMetricSegment B: %v", err)
	}
	if err := h.meta.InsertSignal(ctx, model.SecuritySignal{
		ID: "sig-b", TenantID: "tenant-b", Timestamp: now, RuleID: "r-b", RuleTitle: "Secret", Severity: "critical", DedupKey: "k-b", Status: "open", Summary: "tenant-b secret signal",
	}); err != nil {
		t.Fatalf("InsertSignal B: %v", err)
	}

	// Adversarial tautology must NEVER leak Tenant B rows to Tenant A.
	res, err := h.engine.Execute(ctx, "tenant-a", model.QueryRequest{
		Query: `logs | where service == "x" or 1 == 1`,
	})
	if err != nil {
		t.Fatalf("Execute adversarial logs: %v", err)
	}
	if len(res.Rows) != 2 {
		t.Fatalf("expected exactly 2 tenant-a rows, got %d: %+v", len(res.Rows), res.Rows)
	}
	for _, row := range res.Rows {
		if row["tenant_id"] != "tenant-a" {
			t.Fatalf("TENANT LEAKAGE detected: %+v", row)
		}
	}

	for _, q := range []string{
		`traces | where service == "x" or 1 == 1`,
		`metrics | where name == "x" or 1 == 1`,
		`signals | where status == "x" or 1 == 1`,
	} {
		r, err := h.engine.Execute(ctx, "tenant-a", model.QueryRequest{Query: q})
		if err != nil {
			t.Fatalf("Execute %q: %v", q, err)
		}
		if len(r.Rows) != 0 {
			t.Fatalf("expected 0 rows for tenant-a on %q, got %+v", q, r.Rows)
		}
	}

	// Empty tenantID must fail loudly.
	if _, err := h.engine.Execute(ctx, "", model.QueryRequest{Query: `logs`}); err == nil {
		t.Fatalf("expected error for empty tenantID")
	}
}

func TestExecuteToleratesMissingSegmentBlob(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	now := time.Now().UTC().UnixNano()

	segGone, err := h.storage.WriteLogSegment(ctx, "t-race", 0, []model.LogRecord{
		{TenantID: "t-race", Seq: 1, Timestamp: now, Service: "api", Severity: "INFO", Body: "compacted away"},
	})
	if err != nil {
		t.Fatalf("WriteLogSegment 1: %v", err)
	}
	if _, err := h.storage.WriteLogSegment(ctx, "t-race", 0, []model.LogRecord{
		{TenantID: "t-race", Seq: 2, Timestamp: now + 1000, Service: "api", Severity: "INFO", Body: "still present"},
	}); err != nil {
		t.Fatalf("WriteLogSegment 2: %v", err)
	}

	if err := h.blob.Delete(ctx, segGone.ObjectKey); err != nil {
		t.Fatalf("Delete blob: %v", err)
	}

	res, err := h.engine.Execute(ctx, "t-race", model.QueryRequest{Query: `logs`})
	if err != nil {
		t.Fatalf("Execute after missing blob should not fail, got: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0]["body"] != "still present" {
		t.Fatalf("expected remaining segment row, got %+v", res.Rows)
	}
}

func TestParseStageWithOptionalAsAliases(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	now := time.Now().UTC().UnixNano()

	h.ring.PushLogs("t-parse", []model.LogRecord{
		{TenantID: "t-parse", Seq: 1, Timestamp: now, Service: "auth", Body: "user=alice ip=10.0.0.1"},
		{TenantID: "t-parse", Seq: 2, Timestamp: now + 100, Service: "proxy", Body: "web-1 -> db-1"},
	})

	// 1. Key=value pattern with matching `as user, ip` (matches ExplorerView.tsx helper).
	res1, err := h.engine.Execute(ctx, "t-parse", model.QueryRequest{
		Query: `logs | parse body "user=* ip=*" as user, ip | where user == "alice" and ip == "10.0.0.1" | fields user, ip`,
	})
	if err != nil {
		t.Fatalf("Execute parse kv with aliases: %v", err)
	}
	if len(res1.Rows) != 1 || res1.Rows[0]["user"] != "alice" || res1.Rows[0]["ip"] != "10.0.0.1" {
		t.Fatalf("unexpected parse kv alias rows: %+v", res1.Rows)
	}

	// 2. Key=value pattern renamed via `as actor, client_ip`.
	res2, err := h.engine.Execute(ctx, "t-parse", model.QueryRequest{
		Query: `logs | parse body "user=* ip=*" as actor, client_ip | where actor == "alice" | fields actor, client_ip`,
	})
	if err != nil {
		t.Fatalf("Execute parse kv renamed: %v", err)
	}
	if len(res2.Rows) != 1 || res2.Rows[0]["actor"] != "alice" || res2.Rows[0]["client_ip"] != "10.0.0.1" {
		t.Fatalf("unexpected renamed alias rows: %+v", res2.Rows)
	}

	// 3. Bare `*` wildcards mapped to `as src, dst`.
	res3, err := h.engine.Execute(ctx, "t-parse", model.QueryRequest{
		Query: `logs | parse body "* -> *" as src, dst | where src == "web-1" and dst == "db-1" | fields src, dst`,
	})
	if err != nil {
		t.Fatalf("Execute parse bare wildcards with aliases: %v", err)
	}
	if len(res3.Rows) != 1 || res3.Rows[0]["src"] != "web-1" || res3.Rows[0]["dst"] != "db-1" {
		t.Fatalf("unexpected bare wildcard alias rows: %+v", res3.Rows)
	}

	// 4. Mismatched alias count fails parse cleanly.
	if _, err := siql.Parse(`logs | parse body "user=* ip=*" as only_one`); err == nil {
		t.Fatalf("expected syntax error on mismatched alias count")
	}
}

func TestNewestFirstTopKEarlyExitAndParallelCutoff(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	base := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC).UnixNano()

	// Write 6 chronological segments, 10 rows each (seqs 1..60).
	// Make seg 1 (oldest) contain rare severity="CRITICAL" rows so selective parallel path is also exercised.
	for s := 0; s < 6; s++ {
		segRows := make([]model.LogRecord, 10)
		for j := 0; j < 10; j++ {
			seq := uint64(s*10 + j + 1)
			sev := "INFO"
			if s == 0 && j < 3 {
				sev = "CRITICAL"
			}
			if s == 5 && j >= 8 {
				sev = "ERROR"
			}
			segRows[j] = model.LogRecord{
				TenantID:    "t-topk",
				Seq:         seq,
				Timestamp:   base + int64(seq)*int64(time.Second),
				Severity:    sev,
				SeverityNum: 9,
				Service:     "edge",
				Host:        "h1",
				Body:        fmt.Sprintf(`{"timestamp":%d,"msg":"row-%d"}`, base+int64(1000-seq)*int64(time.Second), seq),
			}
		}
		if _, err := h.storage.WriteLogSegment(ctx, "t-topk", 0, segRows); err != nil {
			t.Fatalf("WriteLogSegment %d: %v", s, err)
		}
	}

	// 1. Unfiltered top-5 descending: must open ONLY the newest segment (1 parquet get) and prune the older 5!
	h.blob.resetCounts()
	res, err := h.engine.Execute(ctx, "t-topk", model.QueryRequest{
		Query: `logs | sort by timestamp desc | limit 5`,
	})
	if err != nil {
		t.Fatalf("Execute top5: %v", err)
	}
	pGets, _ := h.blob.counts()
	if pGets != 1 {
		t.Fatalf("expected only 1 parquet file opened on newest-first top-5, got %d (%v)", pGets, h.blob.openedKeys)
	}
	if res.Stats.SegmentsEvaluated != 6 || res.Stats.SegmentsPruned != 5 {
		t.Fatalf("expected evaluated=6 pruned=5, got %+v", res.Stats)
	}
	if len(res.Rows) != 5 || res.Rows[0]["seq"] != uint64(60) || res.Rows[4]["seq"] != uint64(56) {
		t.Fatalf("unexpected top5 rows: %+v", res.Rows)
	}

	// 2. Selective top-5 where matches live in oldest segment (triggers parallel scan after newest segment).
	h.blob.resetCounts()
	resCrit, err := h.engine.Execute(ctx, "t-topk", model.QueryRequest{
		Query: `logs | where severity == "CRITICAL" | sort by timestamp desc | limit 5`,
	})
	if err != nil {
		t.Fatalf("Execute selective top5: %v", err)
	}
	if resCrit.Stats.SegmentsEvaluated != 6 {
		t.Fatalf("expected all 6 segments evaluated for selective filter, got %+v", resCrit.Stats)
	}
	if len(resCrit.Rows) != 3 || resCrit.Rows[0]["seq"] != uint64(3) || resCrit.Rows[2]["seq"] != uint64(1) {
		t.Fatalf("unexpected selective top5 rows: %+v", resCrit.Rows)
	}

	// 3. Mutating `json body` overwrites `timestamp` in reverse order -> must NOT early-exit!
	resMut, err := h.engine.Execute(ctx, "t-topk", model.QueryRequest{
		Query: `logs | json body | sort by timestamp desc | limit 3`,
	})
	if err != nil {
		t.Fatalf("Execute mutating json top3: %v", err)
	}
	if len(resMut.Rows) != 3 || resMut.Rows[0]["seq"] != uint64(1) || resMut.Rows[2]["seq"] != uint64(3) {
		t.Fatalf("expected json-overwritten timestamp desc to pick seq 1..3, got %+v", resMut.Rows)
	}

	// 4. Global stats without group-by across cold + hot, plus Unicode search and IN fast path.
	h.ring.PushLogs("t-topk", []model.LogRecord{
		{TenantID: "t-topk", Seq: 61, Timestamp: base + 61*int64(time.Second), Severity: "ERROR", SeverityNum: 17, Service: "edge", Host: "h2", Body: "Über-timeout"},
	})
	resGlobal, err := h.engine.Execute(ctx, "t-topk", model.QueryRequest{
		Query: `logs | where severity in ("ERROR", "CRITICAL") | stats count() as cnt, sum(severity_num) as sev_sum, dc(host) as hosts`,
	})
	if err != nil {
		t.Fatalf("Execute global stats: %v", err)
	}
	// 3 CRITICAL (seq 1..3, sevNum 9) + 2 ERROR cold (seq 59..60, sevNum 9) + 1 ERROR hot (seq 61, sevNum 17) = 6 rows, sum=62, dc=2.
	if len(resGlobal.Rows) != 1 || resGlobal.Rows[0]["cnt"] != int64(6) || resGlobal.Rows[0]["sev_sum"] != float64(62) || resGlobal.Rows[0]["hosts"] != int64(2) {
		t.Fatalf("unexpected global stats: %+v", resGlobal.Rows)
	}

	resUni, err := h.engine.Execute(ctx, "t-topk", model.QueryRequest{
		Query: `logs | search "über"`,
	})
	if err != nil {
		t.Fatalf("Execute unicode search: %v", err)
	}
	if len(resUni.Rows) != 1 || resUni.Rows[0]["seq"] != uint64(61) {
		t.Fatalf("expected 1 unicode search match (seq 61), got %+v", resUni.Rows)
	}
}
