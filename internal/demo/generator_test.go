package demo_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/demo"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/traces"
)

type captureSink struct {
	mu      sync.Mutex
	logs    []model.LogRecord
	spans   []model.SpanRecord
	metrics []model.MetricPoint
}

func (c *captureSink) IngestLogs(_ context.Context, tenantID string, rows []model.LogRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		c.logs = append(c.logs, r)
	}
	return nil
}

func (c *captureSink) IngestSpans(_ context.Context, tenantID string, rows []model.SpanRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		c.spans = append(c.spans, r)
	}
	return nil
}

func (c *captureSink) IngestMetrics(_ context.Context, tenantID string, rows []model.MetricPoint) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		c.metrics = append(c.metrics, r)
	}
	return nil
}

func TestGeneratorEmitCycleAttackChainsAndRun(t *testing.T) {
	sink := &captureSink{}
	gen := demo.NewGenerator(sink, "demo")
	now := time.Date(2026, 11, 28, 16, 0, 0, 0, time.UTC)

	if err := gen.EmitCycle(context.Background(), now); err != nil {
		t.Fatalf("EmitCycle: %v", err)
	}

	sink.mu.Lock()
	logs := append([]model.LogRecord(nil), sink.logs...)
	spans := append([]model.SpanRecord(nil), sink.spans...)
	metrics := append([]model.MetricPoint(nil), sink.metrics...)
	sink.mu.Unlock()

	if len(logs) == 0 || len(spans) == 0 || len(metrics) == 0 {
		t.Fatalf("expected logs, spans, and metrics > 0; got logs=%d spans=%d metrics=%d", len(logs), len(spans), len(metrics))
	}

	// Verify multi-service topology (api-gateway, auth-service, payments-db, worker)
	graph := traces.BuildServiceTopology(spans)
	if len(graph.Nodes) < 4 || len(graph.Edges) < 3 {
		t.Fatalf("expected connected microservice topology (>=4 nodes, >=3 edges), got nodes=%+v edges=%+v", graph.Nodes, graph.Edges)
	}

	// 1. Verify SSH brute force -> valid login chain
	var sshFailures int
	var sshSuccessAfterFail bool
	for _, l := range logs {
		if l.Service == "sshd" {
			if strings.Contains(strings.ToLower(l.Body), "failed password") {
				sshFailures++
			}
			if sshFailures >= 5 && strings.Contains(strings.ToLower(l.Body), "accepted password") {
				sshSuccessAfterFail = true
			}
		}
	}
	if !sshSuccessAfterFail {
		t.Fatalf("expected SSH brute-force (>=5 failures) -> valid login sequence in demo logs (failures=%d)", sshFailures)
	}

	// 2. Verify HTTP 500 SQL error span -> child shell/egress log sharing trace_id & host
	sqlErrSpans := map[string]string{} // trace_id -> host
	for _, sp := range spans {
		if sp.StatusCode == "ERROR" && sp.Attrs["http.status_code"] == "500" && sp.Host != "" && sp.TraceID != "" {
			sqlErrSpans[sp.TraceID] = sp.Host
		}
	}
	var correlatedShellEgress bool
	for _, l := range logs {
		if host, ok := sqlErrSpans[l.TraceID]; ok && l.Host == host {
			if l.Attrs["process.command_line"] != "" || l.Attrs["dst_ip"] != "" {
				correlatedShellEgress = true
				break
			}
		}
	}
	if !correlatedShellEgress {
		t.Fatalf("expected HTTP 500 SQL error span correlated with shell/egress log sharing trace_id and host")
	}

	// 3. Verify Cloudflare WAF credential-stuffing burst
	var cfBurstCount int
	for _, l := range logs {
		if l.Attrs["cf.ray_id"] != "" && l.Attrs["cf.waf_action"] != "" && l.Attrs["src_ip"] != "" && l.Attrs["http.host"] != "" {
			cfBurstCount++
		}
	}
	if cfBurstCount < 5 {
		t.Fatalf("expected Cloudflare WAF credential-stuffing burst (>=5 events), got %d", cfBurstCount)
	}

	// 4. Verify Run loop emits and terminates cleanly on context cancel
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := gen.Run(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("Run returned unexpected error on context cancellation: %v", err)
	}
}

func TestDemoUpgradePurgesLegacyWorkReferences(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	legacySvc := "legacy-v1-api"
	legacyARN := "arn:aws:rds:eu-west-1:123456789012:db:legacy-v1-db"

	// Phase 1: Seed a pre-v2.0.0 demo DB lacking the v2.0.0 marker mapping.
	cfg1 := config.Default()
	cfg1.DataDir = dataDir
	cfg1.SingleOrg = false
	cfg1.DemoWorkspace = false
	c1, err := engine.NewCoordinator(cfg1)
	if err != nil {
		t.Fatalf("NewCoordinator phase 1: %v", err)
	}
	if err := c1.Start(ctx); err != nil {
		t.Fatalf("Start phase 1: %v", err)
	}
	if _, err := c1.Tenants().BootstrapDemoWorkspace(ctx); err != nil {
		t.Fatalf("BootstrapDemoWorkspace: %v", err)
	}
	nowNS := time.Now().UTC().UnixNano()
	if _, err := c1.Meta().UpsertAssetMapping(ctx, model.AssetMapping{
		TenantID:        "demo",
		MatchKind:       model.MappingKindCloudARNPrefix,
		Pattern:         legacyARN,
		TargetAssetType: model.AssetTypeDatastore,
		TargetAssetID:   "legacy-db",
		CreatedAt:       nowNS,
	}); err != nil {
		t.Fatalf("seed legacy mapping: %v", err)
	}
	if _, err := c1.IngestScan(ctx, "demo", model.ScanIngestMetadata{
		Format:  "gitleaks",
		Repo:    "legacy/repo",
		Service: legacySvc,
		Target:  "legacy-secrets",
	}, []byte(`[{"RuleID":"legacy-key","Description":"Legacy secret","StartLine":1,"EndLine":1,"Match":"REDACTED","Secret":"REDACTED","File":"apps/legacy/a.env","Commit":"abc","Fingerprint":"legacy-fp-1"}]`)); err != nil {
		t.Fatalf("seed legacy scan: %v", err)
	}
	if err := c1.Meta().UpsertAttackStory(ctx, model.AttackStory{
		ID:               "story-legacy-1",
		TenantID:         "demo",
		Title:            "Legacy Incident on " + legacySvc,
		Severity:         "high",
		Status:           model.StoryStatusOpen,
		PrimaryActor:     "198.51.100.1",
		AffectedServices: []string{legacySvc},
		AffectedAssets:   []string{"service:" + legacySvc},
		FirstSeenTS:      nowNS,
		LastSeenTS:       nowNS,
	}); err != nil {
		t.Fatalf("seed legacy story: %v", err)
	}
	if err := c1.IngestLogs(ctx, "demo", []model.LogRecord{{
		Timestamp: nowNS,
		IngestTS:  nowNS,
		Severity:  "INFO",
		Service:   legacySvc,
		Host:      "legacy-host",
		Body:      "legacy log line",
	}}); err != nil {
		t.Fatalf("seed legacy log: %v", err)
	}
	if err := c1.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll phase 1: %v", err)
	}
	if err := c1.Close(); err != nil {
		t.Fatalf("Close phase 1: %v", err)
	}

	// Phase 2: Restart with --demo-workspace enabled (v2.0.0 upgrade path).
	cfg2 := config.Default()
	cfg2.DataDir = dataDir
	cfg2.SingleOrg = false
	cfg2.DemoWorkspace = true
	c2, err := engine.NewCoordinator(cfg2)
	if err != nil {
		t.Fatalf("NewCoordinator phase 2: %v", err)
	}
	if err := c2.Start(ctx); err != nil {
		t.Fatalf("Start phase 2: %v", err)
	}

	// Verify all legacy pre-v2.0.0 rows were purged.
	maps, err := c2.Meta().ListAssetMappings(ctx, "demo")
	if err != nil {
		t.Fatalf("ListAssetMappings: %v", err)
	}
	hasOrdersMarker := false
	for _, m := range maps {
		if m.Pattern == legacyARN || m.TargetAssetID == "legacy-db" {
			t.Fatalf("legacy asset mapping survived v2.0.0 upgrade: %+v", m)
		}
		if m.Pattern == "arn:aws:rds:eu-west-1:123456789012:db:orders-prod" && m.TargetAssetID == "orders-db" {
			hasOrdersMarker = true
		}
	}
	if !hasOrdersMarker {
		t.Fatalf("expected v2.0.0 orders-prod -> orders-db marker mapping, got %+v", maps)
	}

	runs, err := c2.Meta().ListScanRuns(ctx, "demo", "", "", 50)
	if err != nil {
		t.Fatalf("ListScanRuns: %v", err)
	}
	seenServices := map[string]bool{}
	for _, r := range runs {
		if r.Service == legacySvc {
			t.Fatalf("legacy scan run survived v2.0.0 upgrade: %+v", r)
		}
		seenServices[r.Service] = true
	}
	if !seenServices["checkout-api"] || !seenServices["storefront-web"] {
		t.Fatalf("expected v2.0.0 commerce services seeded in scan runs, got %v", seenServices)
	}

	stories, err := c2.Meta().ListAttackStories(ctx, "demo", model.StoryFilter{Limit: 50})
	if err != nil {
		t.Fatalf("ListAttackStories: %v", err)
	}
	for _, st := range stories {
		if st.ID == "story-legacy-1" || strings.Contains(st.Title, legacySvc) {
			t.Fatalf("legacy attack story survived v2.0.0 upgrade: %+v", st)
		}
	}
	runCountAfterUpgrade := len(runs)
	if err := c2.Close(); err != nil {
		t.Fatalf("Close phase 2: %v", err)
	}

	// Phase 3: Restart again and verify v2.0.0 bootstrap is idempotent (no duplicate scan runs).
	cfg3 := config.Default()
	cfg3.DataDir = dataDir
	cfg3.SingleOrg = false
	cfg3.DemoWorkspace = true
	c3, err := engine.NewCoordinator(cfg3)
	if err != nil {
		t.Fatalf("NewCoordinator phase 3: %v", err)
	}
	if err := c3.Start(ctx); err != nil {
		t.Fatalf("Start phase 3: %v", err)
	}
	defer c3.Close()

	runsAfterRestart, err := c3.Meta().ListScanRuns(ctx, "demo", "", "", 50)
	if err != nil {
		t.Fatalf("ListScanRuns phase 3: %v", err)
	}
	if len(runsAfterRestart) != runCountAfterUpgrade {
		t.Fatalf("expected idempotent demo scan run count %d after restart, got %d", runCountAfterUpgrade, len(runsAfterRestart))
	}
}
