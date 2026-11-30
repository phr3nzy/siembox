package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func TestCommandSitrepGraphDossierToxicCombinationsAndWildcardARN(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.DemoWorkspace = true
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	ten, err := coord.Tenants().CreateTenant(ctx, "twig-prod", "Twig Prod")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	adminKey, _, err := coord.Tenants().CreateAPIKey(ctx, ten.ID, "admin", tenant.ScopeAdmin)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	now := time.Now().UTC()
	nowNS := now.UnixNano()

	// 1. Create explicit asset_mappings binding ARN -> datastore:rds-postgres and host -> service:b2b-platform-web.
	resp, body := doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/mappings", adminKey, map[string]any{
		"match_kind":        model.MappingKindCloudARNPrefix,
		"pattern":           "arn:aws:rds:eu-west-1:123456789012:db:twig-prod",
		"target_asset_type": model.AssetTypeDatastore,
		"target_asset_id":   "rds-postgres",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /command/mappings ARN status=%d body=%s", resp.StatusCode, string(body))
	}
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/mappings", adminKey, map[string]any{
		"match_kind":        model.MappingKindWAFHost,
		"pattern":           "app.twig.internal",
		"target_asset_type": model.AssetTypeService,
		"target_asset_id":   "b2b-platform-web",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /command/mappings WAF status=%d body=%s", resp.StatusCode, string(body))
	}

	// 2. Seed 3-tier topology: aws-waf -> b2b-platform-web -> b2b-platform-api -> rds-postgres
	if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{{
		Timestamp: nowNS,
		Severity:  "WARN",
		Service:   "aws-waf",
		Body:      "AWS WAF BLOCK POST /v1/orders",
		Attrs: map[string]string{
			"src_ip":         "198.51.100.88",
			"waf.action":     "BLOCK",
			"aws.waf.action": "BLOCK",
			"http.host":      "app.twig.internal",
		},
	}}); err != nil {
		t.Fatalf("IngestLogs waf: %v", err)
	}
	if err := coord.IngestSpans(ctx, ten.ID, []model.SpanRecord{
		{
			Timestamp:    nowNS,
			EndTimestamp: nowNS + int64(25*time.Millisecond),
			DurationNS:   int64(25 * time.Millisecond),
			TraceID:      "11112222333344445555666677778888",
			SpanID:       "1111111111111111",
			Service:      "b2b-platform-web",
			Operation:    "POST /api/v1/orders",
			Kind:         "SERVER",
			StatusCode:   "OK",
			Attrs: map[string]string{
				"deployment.environment": "prod",
				"client.address":         "198.51.100.88",
				"http.host":              "app.twig.internal",
			},
		},
		{
			Timestamp:    nowNS + int64(5*time.Millisecond),
			EndTimestamp: nowNS + int64(20*time.Millisecond),
			DurationNS:   int64(15 * time.Millisecond),
			TraceID:      "11112222333344445555666677778888",
			SpanID:       "2222222222222222",
			ParentSpanID: "1111111111111111",
			Service:      "b2b-platform-api",
			Operation:    "CreateOrder",
			Kind:         "SERVER",
			StatusCode:   "ERROR",
			Attrs: map[string]string{
				"deployment.environment": "prod",
				"container.id":           "ecs-task-9f2a4c",
				"container.image.digest": "sha256:unscanneddeadbeef",
				"src_ip":                 "198.51.100.88",
				"http.status_code":       "500",
			},
		},
		{
			Timestamp:    nowNS + int64(8*time.Millisecond),
			EndTimestamp: nowNS + int64(18*time.Millisecond),
			DurationNS:   int64(10 * time.Millisecond),
			TraceID:      "11112222333344445555666677778888",
			SpanID:       "3333333333333333",
			ParentSpanID: "2222222222222222",
			Service:      "rds-postgres",
			Operation:    "SELECT orders",
			Kind:         "CLIENT",
			StatusCode:   "OK",
			Attrs: map[string]string{
				"db.system": "postgresql",
				"db.name":   "rds-postgres",
			},
		},
	}); err != nil {
		t.Fatalf("IngestSpans: %v", err)
	}
	if err := coord.FlushCommandBuffers(ctx); err != nil {
		t.Fatalf("FlushCommandBuffers: %v", err)
	}

	// 3. Seed Prowler cloud misconfig on the RDS ARN + Semgrep SAST finding with snippet on b2b-platform-api.
	if _, err := coord.IngestScan(ctx, ten.ID, model.ScanIngestMetadata{
		Format:      "prowler",
		Environment: "prod",
	}, []byte(`[{
		"CheckID": "rds_public_snapshot",
		"CheckTitle": "RDS DB publicly accessible",
		"Severity": "critical",
		"Status": "FAIL",
		"Region": "eu-west-1",
		"AccountId": "123456789012",
		"ResourceArn": "arn:aws:rds:eu-west-1:123456789012:db:twig-prod",
		"Remediation": {"Recommendation": {"Text": "Disable public accessibility"}}
	}]`)); err != nil {
		t.Fatalf("IngestScan prowler: %v", err)
	}
	if _, err := coord.IngestScan(ctx, ten.ID, model.ScanIngestMetadata{
		Format:  "semgrep",
		Repo:    "twig/mono",
		Branch:  "main",
		Service: "b2b-platform-api",
	}, []byte(`{
		"version": "1.104.0",
		"results": [{
			"check_id": "ts.raw-sql",
			"path": "apps/b2b-platform-api/src/orders/orders.controller.ts",
			"start": {"line": 142},
			"end": {"line": 144},
			"extra": {
				"message": "Raw SQL interpolation",
				"severity": "ERROR",
				"lines": "const q = 'SELECT * FROM orders WHERE id=' + req.params.id;",
				"fingerprint": "requires login",
				"metadata": {"impact": "HIGH", "likelihood": "HIGH"}
			}
		}]
	}`)); err != nil {
		t.Fatalf("IngestScan semgrep: %v", err)
	}

	// 4. GET /api/v1/command/sitrep must return 7-pillar posture, active stories, and >=1 Toxic Combination (>=55) with explicit factors[]!
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/sitrep?range=24h", adminKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /command/sitrep status=%d body=%s", resp.StatusCode, string(body))
	}
	var sitrep struct {
		Summary struct {
			ActiveStories int            `json:"active_stories"`
			ToxicCount    int            `json:"toxic_count"`
			Posture       map[string]int `json:"posture"`
		} `json:"summary"`
		Stories           []model.AttackStory      `json:"stories"`
		ToxicCombinations []model.ToxicCombination `json:"toxic_combinations"`
	}
	if err := json.Unmarshal(body, &sitrep); err != nil {
		t.Fatalf("decode sitrep: %v", err)
	}
	if sitrep.Summary.Posture["sast"] < 1 || sitrep.Summary.Posture["misconfig"] < 1 || sitrep.Summary.Posture["waf_blocks"] < 1 {
		t.Fatalf("expected sast, misconfig, and waf_blocks in sitrep posture, got %+v", sitrep.Summary.Posture)
	}
	if len(sitrep.ToxicCombinations) == 0 {
		t.Fatalf("expected >=1 Toxic Combination, got none (sitrep=%s)", string(body))
	}
	var apiToxic *model.ToxicCombination
	for i := range sitrep.ToxicCombinations {
		if sitrep.ToxicCombinations[i].Service == "b2b-platform-api" {
			apiToxic = &sitrep.ToxicCombinations[i]
			break
		}
	}
	if apiToxic == nil || apiToxic.Score < 55 || len(apiToxic.Factors) < 3 {
		t.Fatalf("expected b2b-platform-api Toxic Combination score>=55 with explicit factors, got %+v", apiToxic)
	}

	// 5. GET /api/v1/command/graph returns layered nodes & edges.
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/graph?range=24h", adminKey, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "b2b-platform-api") {
		t.Fatalf("GET /command/graph status=%d body=%s", resp.StatusCode, string(body))
	}

	// 6. Wildcard ARN asset dossier route MUST handle slash/colon-bearing AWS ARNs cleanly and return linked Prowler misconfig!
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/assets/datastore/arn:aws:rds:eu-west-1:123456789012:db:twig-prod", adminKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET wildcard ARN dossier status=%d body=%s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "rds_public_snapshot") || !strings.Contains(string(body), "rds-postgres") {
		t.Fatalf("expected linked Prowler misconfig & resolved rds-postgres datastore in ARN dossier, got %s", string(body))
	}

	// 7. SiQL `stories | where status == "open"` + `findings` new fields (`has_snippet`, `resource_id`).
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", adminKey, map[string]any{
		"query": `stories | where status == "open"`,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SiQL stories query status=%d body=%s", resp.StatusCode, string(body))
	}
	var qRes model.QueryResult
	if err := json.Unmarshal(body, &qRes); err != nil || len(qRes.Rows) == 0 {
		t.Fatalf("expected >=1 open story row from SiQL, got %+v (err=%v)", qRes, err)
	}

	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", adminKey, map[string]any{
		"query": `findings | where has_snippet == true`,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "ts.raw-sql") {
		t.Fatalf("SiQL findings has_snippet query failed: status=%d body=%s", resp.StatusCode, string(body))
	}

	// 8. Demo workspace read-only token receives 403 on ALL mutating Command routes!
	if len(sitrep.Stories) > 0 {
		sid := sitrep.Stories[0].ID
		resp, _ = doJSON(t, http.MethodPatch, ts.URL+"/api/v1/command/stories/"+sid, "", map[string]any{"status": "contained"})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for demo on PATCH /command/stories/{id}, got %d", resp.StatusCode)
		}
		resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/stories/"+sid+"/promote", "", map[string]any{})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for demo on POST /command/stories/{id}/promote, got %d", resp.StatusCode)
		}
	}
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/baselines/trust", "", map[string]any{
		"scope_key": "b2b-platform-api", "kind": "egress_dest", "value": "45.155.205.42",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for demo on POST /command/baselines/trust, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/mappings", "", map[string]any{
		"match_kind": "waf_host", "pattern": "x.test", "target_asset_type": "service", "target_asset_id": "x",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for demo on POST /command/mappings, got %d", resp.StatusCode)
	}

	// 9. Slash-bearing ARN, db_host mapping, graph WAF/Egress/Datastore calls & DAST posture,
	// and egress:* dossier + Trust-in-Baseline clearing Anomalies24h!
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/mappings", adminKey, map[string]any{
		"match_kind":        model.MappingKindCloudARNPrefix,
		"pattern":           "arn:aws:ecs:eu-west-1:123456789012:service/twig-prod/b2b-platform-api",
		"target_asset_type": model.AssetTypeService,
		"target_asset_id":   "b2b-platform-api",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST slash-bearing ARN mapping status=%d body=%s", resp.StatusCode, string(body))
	}
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/mappings", adminKey, map[string]any{
		"match_kind":        model.MappingKindDBHost,
		"pattern":           "twig-prod.eu-west-1.rds.amazonaws.com",
		"target_asset_type": model.AssetTypeDatastore,
		"target_asset_id":   "rds-postgres",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST db_host mapping status=%d body=%s", resp.StatusCode, string(body))
	}
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/mappings", adminKey, map[string]any{
		"match_kind":        model.MappingKindDASTHost,
		"pattern":           "app.twig.internal",
		"target_asset_type": model.AssetTypeService,
		"target_asset_id":   "b2b-platform-web",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST dast_host mapping status=%d body=%s", resp.StatusCode, string(body))
	}
	if _, err := coord.IngestScan(ctx, ten.ID, model.ScanIngestMetadata{
		Format:      "nuclei",
		Environment: "prod",
	}, []byte(`{"template-id":"dast-sqli-1","info":{"name":"Live SQLi","severity":"critical"},"host":"https://app.twig.internal","matched-at":"POST https://app.twig.internal/api/v1/orders"}`)); err != nil {
		t.Fatalf("IngestScan nuclei: %v", err)
	}

	// Pre-warm egress baseline and trigger a novel egress anomaly on b2b-platform-api.
	_, _ = coord.Meta().UpsertBaseline(ctx, model.TenantBaseline{
		TenantID: ten.ID, ScopeKey: "b2b-platform-api", Kind: model.BaselineKindEgressDest, Value: "api.stripe.com",
		State: model.BaselineStateBaseline, FirstSeenTS: now.Add(-2 * time.Hour).UnixNano(), LastSeenTS: nowNS, HitCount: 60,
	})
	if err := coord.IngestSpans(ctx, ten.ID, []model.SpanRecord{{
		Timestamp:    nowNS + int64(30*time.Millisecond),
		EndTimestamp: nowNS + int64(40*time.Millisecond),
		DurationNS:   int64(10 * time.Millisecond),
		TraceID:      "99998888777766665555444433332222",
		SpanID:       "9999999999999999",
		Service:      "b2b-platform-api",
		Operation:    "POST https://45.155.205.42/c2",
		Kind:         "CLIENT",
		StatusCode:   "OK",
		Attrs: map[string]string{
			"net.peer.name": "45.155.205.42",
			"dst_ip":        "45.155.205.42",
		},
	}}); err != nil {
		t.Fatalf("IngestSpans novel egress: %v", err)
	}
	if err := coord.FlushCommandBuffers(ctx); err != nil {
		t.Fatalf("FlushCommandBuffers egress: %v", err)
	}

	// Slash-bearing ARN dossier MUST decode cleanly through Chi wildcard routing!
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/assets/service/arn:aws:ecs:eu-west-1:123456789012:service/twig-prod/b2b-platform-api", adminKey, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"resolved_target":"service:b2b-platform-api"`) {
		t.Fatalf("expected 200 resolving slash-bearing ECS ARN, got status=%d body=%s", resp.StatusCode, string(body))
	}

	// Graph MUST populate WAF calls > 0, Egress calls > 0, Datastore calls > 0, and DAST posture_counts on b2b-platform-web!
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/graph?range=24h", adminKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /command/graph status=%d body=%s", resp.StatusCode, string(body))
	}
	var graphResp struct {
		Nodes []struct {
			ID            string         `json:"id"`
			Calls         int64          `json:"calls"`
			WAFBlocks     int64          `json:"waf_blocks"`
			PostureCounts map[string]int `json:"posture_counts"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(body, &graphResp); err != nil {
		t.Fatalf("decode graph: %v", err)
	}
	byID := map[string]struct {
		Calls         int64
		WAFBlocks     int64
		PostureCounts map[string]int
	}{}
	for _, n := range graphResp.Nodes {
		byID[n.ID] = struct {
			Calls         int64
			WAFBlocks     int64
			PostureCounts map[string]int
		}{n.Calls, n.WAFBlocks, n.PostureCounts}
	}
	if byID["waf:aws-waf"].Calls < 1 {
		t.Fatalf("expected waf:aws-waf calls >= 1, got %+v", byID["waf:aws-waf"])
	}
	if byID["egress:45.155.205.42"].Calls < 1 {
		t.Fatalf("expected egress:45.155.205.42 calls >= 1, got %+v", byID["egress:45.155.205.42"])
	}
	if byID["datastore:rds-postgres"].Calls < 1 {
		t.Fatalf("expected datastore:rds-postgres calls >= 1, got %+v", byID["datastore:rds-postgres"])
	}
	if byID["service:b2b-platform-web"].PostureCounts["dast"] < 1 {
		t.Fatalf("expected mapped dast finding in b2b-platform-web posture_counts, got %+v", byID["service:b2b-platform-web"])
	}

	// Egress dossier MUST hydrate observed_egress (with scope_key), recent_signals, and linked stories!
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/assets/egress/45.155.205.42", adminKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET egress dossier status=%d body=%s", resp.StatusCode, string(body))
	}
	var egDossier struct {
		ObservedEgress []model.ObservedDestination `json:"observed_egress"`
		RecentSignals  []model.SecuritySignal      `json:"recent_signals"`
		Stories        []model.AttackStory         `json:"stories"`
	}
	if err := json.Unmarshal(body, &egDossier); err != nil {
		t.Fatalf("decode egress dossier: %v", err)
	}
	if len(egDossier.ObservedEgress) == 0 || egDossier.ObservedEgress[0].ScopeKey != "b2b-platform-api" || egDossier.ObservedEgress[0].State != model.BaselineStateAnomalous {
		t.Fatalf("expected hydrated anomalous egress entry with scope_key=b2b-platform-api, got %+v", egDossier.ObservedEgress)
	}
	if len(egDossier.RecentSignals) == 0 {
		t.Fatalf("expected behavioral anomaly signal in egress dossier, got none")
	}

	// Trusting baseline via POST /command/baselines/trust MUST resolve matching anomaly signal to benign and decrement anomalies_24h!
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/sitrep?range=24h", adminKey, nil)
	var beforeTrust struct {
		Summary struct{ Anomalies24h int `json:"anomalies_24h"` } `json:"summary"`
	}
	_ = json.Unmarshal(body, &beforeTrust)
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/baselines/trust", adminKey, map[string]any{
		"scope_key": "b2b-platform-api", "kind": model.BaselineKindEgressDest, "value": "45.155.205.42",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /command/baselines/trust status=%d body=%s", resp.StatusCode, string(body))
	}
	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/sitrep?range=24h", adminKey, nil)
	var afterTrust struct {
		Summary struct{ Anomalies24h int `json:"anomalies_24h"` } `json:"summary"`
	}
	_ = json.Unmarshal(body, &afterTrust)
	if afterTrust.Summary.Anomalies24h >= beforeTrust.Summary.Anomalies24h {
		t.Fatalf("expected TrustBaseline to resolve open anomaly signal and reduce anomalies_24h (before=%d after=%d)", beforeTrust.Summary.Anomalies24h, afterTrust.Summary.Anomalies24h)
	}
}

func TestDemoWorkspaceV160VirtualCommanderIdempotent(t *testing.T) {
	dir := t.TempDir()

	// Boot #1: fresh demo workspace starts and seeds full v1.6.0 Virtual Commander scenario.
	cfg1 := newTestConfig(dir)
	cfg1.DemoWorkspace = true
	coord1, _, ts1 := startTestServer(t, cfg1)

	resp, body := doJSON(t, http.MethodGet, ts1.URL+"/api/v1/command/sitrep?range=24h", "", nil)
	if resp.StatusCode != http.StatusOK {
		ts1.Close()
		_ = coord1.Close()
		t.Fatalf("boot #1 GET /command/sitrep status=%d body=%s", resp.StatusCode, string(body))
	}
	var sit1 struct {
		Summary struct {
			ActiveStories     int            `json:"active_stories"`
			ToxicCount        int            `json:"toxic_count"`
			DriftedServices   int            `json:"drifted_services"`
			UnscannedServices int            `json:"unscanned_services"`
			Anomalies24h      int            `json:"anomalies_24h"`
			Posture           map[string]int `json:"posture"`
		} `json:"summary"`
		Stories           []model.AttackStory      `json:"stories"`
		ToxicCombinations []model.ToxicCombination `json:"toxic_combinations"`
	}
	if err := json.Unmarshal(body, &sit1); err != nil {
		ts1.Close()
		_ = coord1.Close()
		t.Fatalf("decode sitrep #1: %v", err)
	}
	for _, cat := range []string{"sast", "dast", "sca", "secret", "iac", "misconfig", "container"} {
		if sit1.Summary.Posture[cat] < 1 {
			ts1.Close()
			_ = coord1.Close()
			t.Fatalf("expected demo posture[%s] >= 1, got %+v", cat, sit1.Summary.Posture)
		}
	}
	if sit1.Summary.ActiveStories < 2 {
		ts1.Close()
		_ = coord1.Close()
		t.Fatalf("expected >= 2 active Attack Stories in v1.6.0 demo, got %d", sit1.Summary.ActiveStories)
	}
	if len(sit1.ToxicCombinations) < 3 {
		ts1.Close()
		_ = coord1.Close()
		t.Fatalf("expected >= 3 Toxic Combinations in v1.6.0 demo, got %d (%+v)", len(sit1.ToxicCombinations), sit1.ToxicCombinations)
	}
	if sit1.Summary.DriftedServices < 1 || sit1.Summary.Anomalies24h < 1 {
		ts1.Close()
		_ = coord1.Close()
		t.Fatalf("expected image drift and behavioral anomalies in demo, got %+v", sit1.Summary)
	}

	runsBefore, _ := coord1.Meta().ListScanRuns(context.Background(), "demo", "", "", 100)
	mappingsBefore, _ := coord1.Meta().ListAssetMappings(context.Background(), "demo")
	if len(mappingsBefore) < 3 {
		ts1.Close()
		_ = coord1.Close()
		t.Fatalf("expected >= 3 demo asset_mappings, got %d", len(mappingsBefore))
	}

	// Shut down daemon #1 cleanly and restart daemon #2 on the exact same DataDir!
	ts1.Close()
	_ = coord1.Close()

	cfg2 := newTestConfig(dir)
	cfg2.DemoWorkspace = true
	coord2, _, ts2 := startTestServer(t, cfg2)
	defer func() {
		ts2.Close()
		_ = coord2.Close()
	}()

	runsAfter, _ := coord2.Meta().ListScanRuns(context.Background(), "demo", "", "", 100)
	mappingsAfter, _ := coord2.Meta().ListAssetMappings(context.Background(), "demo")
	if len(runsAfter) != len(runsBefore) {
		t.Fatalf("demo scan runs duplicated across restart: before=%d after=%d", len(runsBefore), len(runsAfter))
	}
	if len(mappingsAfter) != len(mappingsBefore) {
		t.Fatalf("demo asset_mappings duplicated across restart: before=%d after=%d", len(mappingsBefore), len(mappingsAfter))
	}
}
