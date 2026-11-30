package engine_test

import (
	"context"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/model"
)

func TestAssetMappingsPrecedenceAndAWSWAFHostExtraction(t *testing.T) {
	now := time.Now().UTC()

	// 1. Verify AWS WAFv2 JSON httpRequest.headers array extracts Host into attrs["http.host"] and unifies waf.action/waf.webacl.
	wafLine := []byte(`{
		"timestamp": 1796025600000,
		"action": "BLOCK",
		"terminatingRuleId": "AWSManagedRulesSQLiRuleSet",
		"terminatingRuleType": "MANAGED_RULE_GROUP",
		"webaclId": "arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/acme-prod/abc",
		"httpRequest": {
			"clientIp": "198.51.100.88",
			"country": "DE",
			"uri": "/api/v1/orders",
			"httpMethod": "POST",
			"headers": [
				{"name": "User-Agent", "value": "sqlmap/1.8"},
				{"name": "Host", "value": "api.acme-shop.app"}
			]
		}
	}`)
	rec, err := ingest.ParseNDJSONLine("t1", wafLine, now)
	if err != nil {
		t.Fatalf("ParseNDJSONLine aws waf: %v", err)
	}
	if rec.Attrs["http.host"] != "api.acme-shop.app" {
		t.Fatalf("expected http.host=api.acme-shop.app extracted from AWS WAFv2 headers array, got %q (attrs=%+v)", rec.Attrs["http.host"], rec.Attrs)
	}
	if rec.Attrs["waf.action"] != "BLOCK" || rec.Attrs["waf.webacl"] == "" {
		t.Fatalf("expected unified waf.action and waf.webacl, got %+v", rec.Attrs)
	}

	// 2. Verify Coordinator extracts runtime_assets & waf_hourly_stats with explicit asset_mappings precedence.
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	defer coord.Close()

	ctx := context.Background()
	if _, err := coord.Meta().UpsertAssetMapping(ctx, model.AssetMapping{
		TenantID:        "t1",
		MatchKind:       model.MappingKindWAFHost,
		Pattern:         "api.acme-shop.app",
		TargetAssetType: model.AssetTypeService,
		TargetAssetID:   "checkout-api",
	}); err != nil {
		t.Fatalf("UpsertAssetMapping: %v", err)
	}

	rec.Timestamp = now.UnixNano()
	if err := coord.IngestLogs(ctx, "t1", []model.LogRecord{rec}); err != nil {
		t.Fatalf("IngestLogs waf: %v", err)
	}
	if err := coord.IngestSpans(ctx, "t1", []model.SpanRecord{
		{
			Timestamp: now.UnixNano(),
			TraceID:   "0102030405060708090a0b0c0d0e0f10",
			SpanID:    "0102030405060708",
			Service:   "checkout-api",
			Operation: "POST /api/v1/orders",
			Kind:      "SERVER",
			Host:      "ip-10-0-1-12",
			Attrs: map[string]string{
				"deployment.environment": "prod",
				"container.id":           "ecs-task-9f2a4c",
				"container.image.name":   "123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api",
				"container.image.digest": "sha256:deadbeef0001",
				"client.address":         "198.51.100.88",
				"http.host":              "api.acme-shop.app",
			},
		},
		{
			Timestamp: now.UnixNano(),
			TraceID:   "0102030405060708090a0b0c0d0e0f10",
			SpanID:    "1112131415161718",
			Service:   "checkout-api",
			Operation: "SELECT orders",
			Kind:      "CLIENT",
			Attrs: map[string]string{
				"db.system":     "postgresql",
				"db.name":       "rds-postgres",
				"net.peer.name": "45.155.205.42",
				"tls.issuer":    "CN=Rogue-Intermediate-CA",
			},
		},
	}); err != nil {
		t.Fatalf("IngestSpans: %v", err)
	}

	if err := coord.FlushCommandBuffers(ctx); err != nil {
		t.Fatalf("FlushCommandBuffers: %v", err)
	}

	assets, err := coord.Meta().ListActiveRuntimeAssets(ctx, "t1", now.Add(time.Second).UnixNano())
	if err != nil {
		t.Fatalf("ListActiveRuntimeAssets: %v", err)
	}
	foundTypes := map[string]bool{}
	var apiSvc *model.RuntimeAsset
	for i := range assets {
		foundTypes[assets[i].AssetType+":"+assets[i].AssetID] = true
		if assets[i].AssetType == model.AssetTypeService && assets[i].AssetID == "checkout-api" {
			apiSvc = &assets[i]
		}
	}
	for _, want := range []string{"service:checkout-api", "container:ecs-task-9f2a4c", "datastore:rds-postgres", "waf:aws-waf"} {
		if !foundTypes[want] {
			t.Fatalf("expected discovered runtime asset %s, got %+v", want, foundTypes)
		}
	}
	if apiSvc == nil || !apiSvc.InternetFacing || len(apiSvc.ObservedEgress) == 0 || len(apiSvc.ObservedTLSIssuers) == 0 {
		t.Fatalf("expected service asset with internet_facing, egress, and tls_issuers, got %+v", apiSvc)
	}

	wafStats, err := coord.Meta().QueryWAFStatsWindow(ctx, "t1", now.Add(-2*time.Hour).UnixNano())
	if err != nil || len(wafStats) == 0 {
		t.Fatalf("expected WAF hourly stats, got %+v (err=%v)", wafStats, err)
	}
	if wafStats[0].Service != "checkout-api" || wafStats[0].BlockedCount != 1 {
		t.Fatalf("expected WAF hourly stat mapped to checkout-api with blocked=1, got %+v", wafStats[0])
	}
}
