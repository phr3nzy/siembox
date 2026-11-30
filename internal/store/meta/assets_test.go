package meta_test

import (
	"context"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

func TestAssetMappingsPrecedenceAndLookup(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Add broad prefix mapping and exact mapping; exact must win over prefix.
	if _, err := st.UpsertAssetMapping(ctx, model.AssetMapping{
		TenantID:        "t1",
		MatchKind:       model.MappingKindCloudARNPrefix,
		Pattern:         "arn:aws:rds:eu-west-1:123456789012:db:orders-*",
		TargetAssetType: model.AssetTypeDatastore,
		TargetAssetID:   "rds-fallback",
	}); err != nil {
		t.Fatalf("UpsertAssetMapping prefix: %v", err)
	}
	exactMap, err := st.UpsertAssetMapping(ctx, model.AssetMapping{
		TenantID:        "t1",
		MatchKind:       model.MappingKindCloudARNPrefix,
		Pattern:         "arn:aws:rds:eu-west-1:123456789012:db:orders-prod",
		TargetAssetType: model.AssetTypeDatastore,
		TargetAssetID:   "rds-postgres",
	})
	if err != nil {
		t.Fatalf("UpsertAssetMapping exact: %v", err)
	}
	if _, err := st.UpsertAssetMapping(ctx, model.AssetMapping{
		TenantID:        "t1",
		MatchKind:       model.MappingKindWAFHost,
		Pattern:         "api.acme-shop.app",
		TargetAssetType: model.AssetTypeService,
		TargetAssetID:   "checkout-api",
	}); err != nil {
		t.Fatalf("UpsertAssetMapping waf_host: %v", err)
	}
	if _, err := st.UpsertAssetMapping(ctx, model.AssetMapping{
		TenantID:        "t1",
		MatchKind:       model.MappingKindDASTHost,
		Pattern:         "*.acme.app",
		TargetAssetType: model.AssetTypeService,
		TargetAssetID:   "storefront-web",
	}); err != nil {
		t.Fatalf("UpsertAssetMapping dast_host: %v", err)
	}

	at, aid, ok := st.ResolveMappedAsset(ctx, "t1", model.MappingKindCloudARNPrefix, "arn:aws:rds:eu-west-1:123456789012:db:orders-prod")
	if !ok || at != model.AssetTypeDatastore || aid != "rds-postgres" {
		t.Fatalf("expected exact ARN mapping rds-postgres, got (%q, %q, %v)", at, aid, ok)
	}
	at, aid, ok = st.ResolveMappedAsset(ctx, "t1", model.MappingKindCloudARNPrefix, "arn:aws:rds:eu-west-1:123456789012:db:orders-analytics")
	if !ok || at != model.AssetTypeDatastore || aid != "rds-fallback" {
		t.Fatalf("expected prefix ARN mapping rds-fallback, got (%q, %q, %v)", at, aid, ok)
	}
	at, aid, ok = st.ResolveMappedAsset(ctx, "t1", model.MappingKindWAFHost, "API.ACME-SHOP.APP")
	if !ok || at != model.AssetTypeService || aid != "checkout-api" {
		t.Fatalf("expected waf_host mapping checkout-api, got (%q, %q, %v)", at, aid, ok)
	}
	at, aid, ok = st.ResolveMappedAsset(ctx, "t1", model.MappingKindDASTHost, "portal.acme.app")
	if !ok || at != model.AssetTypeService || aid != "storefront-web" {
		t.Fatalf("expected glob dast_host mapping storefront-web, got (%q, %q, %v)", at, aid, ok)
	}
	// Tenant isolation: t2 must see nothing.
	if _, _, ok := st.ResolveMappedAsset(ctx, "t2", model.MappingKindWAFHost, "api.acme-shop.app"); ok {
		t.Fatalf("tenant isolation breach on asset_mappings")
	}
	if err := st.DeleteAssetMapping(ctx, "t1", exactMap.ID); err != nil {
		t.Fatalf("DeleteAssetMapping: %v", err)
	}
	list, err := st.ListAssetMappings(ctx, "t1")
	if err != nil || len(list) != 3 {
		t.Fatalf("expected 3 remaining mappings, got %d (err=%v)", len(list), err)
	}
}

func TestStrictImageDriftIgnoresDrainedContainersAndPRScans(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	nowNS := now.UnixNano()
	gatePass := false
	gateFail := true

	// 1. Seed older passing scan (superseded), then latest authoritative main/prod passing scan,
	// plus a newer feature-branch PR scan that MUST be ignored.
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Timestamp:    now.Add(-2 * time.Hour).UnixNano(),
		Scanner:      "trivy",
		Format:       "trivy",
		ArtifactType: "container",
		Service:      "checkout-api",
		Environment:  "prod",
		Branch:       "main",
		ImageDigest:  "sha256:oldpassed0001",
	}, nil, false, &gatePass); err != nil {
		t.Fatalf("seed old scan: %v", err)
	}
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Timestamp:    now.Add(-1 * time.Hour).UnixNano(),
		Scanner:      "trivy",
		Format:       "trivy",
		ArtifactType: "container",
		Service:      "checkout-api",
		Environment:  "prod",
		Branch:       "main",
		ImageDigest:  "sha256:latestpassed0002",
	}, nil, false, &gatePass); err != nil {
		t.Fatalf("seed latest authoritative scan: %v", err)
	}
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Timestamp:    now.Add(-10 * time.Minute).UnixNano(),
		Scanner:      "trivy",
		Format:       "trivy",
		ArtifactType: "container",
		Service:      "checkout-api",
		Environment:  "prod",
		Branch:       "feat/wip-experiment",
		ImageDigest:  "sha256:featurebranch9999",
	}, nil, false, &gatePass); err != nil {
		t.Fatalf("seed PR branch scan: %v", err)
	}
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Timestamp:    now.Add(-90 * time.Minute).UnixNano(),
		Scanner:      "trivy",
		Format:       "trivy",
		ArtifactType: "container",
		Service:      "checkout-api",
		Environment:  "prod",
		Branch:       "main",
		ImageDigest:  "sha256:gatefailed0003",
	}, nil, false, &gateFail); err != nil {
		t.Fatalf("seed gate_failed scan: %v", err)
	}

	// Active container running latest authoritative passing digest + drained container (>15m ago) with unscanned digest.
	if err := st.UpsertRuntimeAssetsBatch(ctx, []model.RuntimeAsset{
		{
			TenantID:    "t1",
			AssetType:   model.AssetTypeContainer,
			AssetID:     "ecs-task-active",
			Service:     "checkout-api",
			Environment: "prod",
			ImageDigest: "sha256:latestpassed0002",
			FirstSeenTS: now.Add(-10 * time.Minute).UnixNano(),
			LastSeenTS:  now.Add(-2 * time.Minute).UnixNano(),
		},
		{
			TenantID:    "t1",
			AssetType:   model.AssetTypeContainer,
			AssetID:     "ecs-task-drained",
			Service:     "checkout-api",
			Environment: "prod",
			ImageDigest: "sha256:drainedunscanned777",
			FirstSeenTS: now.Add(-40 * time.Minute).UnixNano(),
			LastSeenTS:  now.Add(-20 * time.Minute).UnixNano(),
		},
	}); err != nil {
		t.Fatalf("UpsertRuntimeAssetsBatch (1): %v", err)
	}

	verdict, err := st.ComputeServiceDrift(ctx, "t1", "checkout-api", nowNS)
	if err != nil {
		t.Fatalf("ComputeServiceDrift verified: %v", err)
	}
	if verdict.Status != model.DriftStatusVerified || verdict.ActiveContainers != 1 {
		t.Fatalf("expected verified with 1 active container (ignoring drained task & feat/wip PR scan), got %+v", verdict)
	}

	// Switch active container to gate_failed digest -> drifted.
	if err := st.UpsertRuntimeAssetsBatch(ctx, []model.RuntimeAsset{{
		TenantID:    "t1",
		AssetType:   model.AssetTypeContainer,
		AssetID:     "ecs-task-active",
		Service:     "checkout-api",
		Environment: "prod",
		ImageDigest: "sha256:gatefailed0003",
		LastSeenTS:  now.Add(-1 * time.Minute).UnixNano(),
	}}); err != nil {
		t.Fatalf("UpsertRuntimeAssetsBatch gate_failed: %v", err)
	}
	verdict, err = st.ComputeServiceDrift(ctx, "t1", "checkout-api", nowNS)
	if err != nil || verdict.Status != model.DriftStatusDrifted {
		t.Fatalf("expected drifted for gate_failed digest, got %+v (err=%v)", verdict, err)
	}

	// Switch active container to older superseded passing digest (rollback) -> drifted.
	if err := st.UpsertRuntimeAssetsBatch(ctx, []model.RuntimeAsset{{
		TenantID:    "t1",
		AssetType:   model.AssetTypeContainer,
		AssetID:     "ecs-task-active",
		Service:     "checkout-api",
		Environment: "prod",
		ImageDigest: "sha256:oldpassed0001",
		LastSeenTS:  now.Add(-30 * time.Second).UnixNano(),
	}}); err != nil {
		t.Fatalf("UpsertRuntimeAssetsBatch rollback: %v", err)
	}
	verdict, err = st.ComputeServiceDrift(ctx, "t1", "checkout-api", nowNS)
	if err != nil || verdict.Status != model.DriftStatusDrifted {
		t.Fatalf("expected drifted for superseded rollback digest, got %+v (err=%v)", verdict, err)
	}

	// Switch active container to completely unknown digest -> unscanned.
	if err := st.UpsertRuntimeAssetsBatch(ctx, []model.RuntimeAsset{{
		TenantID:    "t1",
		AssetType:   model.AssetTypeContainer,
		AssetID:     "ecs-task-active",
		Service:     "checkout-api",
		Environment: "prod",
		ImageDigest: "sha256:neverscanneddeadbeef",
		LastSeenTS:  nowNS,
	}}); err != nil {
		t.Fatalf("UpsertRuntimeAssetsBatch unscanned: %v", err)
	}
	verdict, err = st.ComputeServiceDrift(ctx, "t1", "checkout-api", nowNS)
	if err != nil || verdict.Status != model.DriftStatusUnscanned {
		t.Fatalf("expected unscanned for unknown digest, got %+v (err=%v)", verdict, err)
	}
}

func TestMaintenanceLoopPrunesExpiredCommandState(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	old8d := now.Add(-8 * 24 * time.Hour).UnixNano()
	old35d := now.Add(-35 * 24 * time.Hour).UnixNano()
	fresh := now.Add(-2 * time.Minute).UnixNano()

	if err := st.UpsertRuntimeAssetsBatch(ctx, []model.RuntimeAsset{
		{TenantID: "t1", AssetType: model.AssetTypeContainer, AssetID: "ctr-old", Service: "api", FirstSeenTS: old8d, LastSeenTS: old8d},
		{TenantID: "t1", AssetType: model.AssetTypeContainer, AssetID: "ctr-fresh", Service: "api", FirstSeenTS: fresh, LastSeenTS: fresh},
		{TenantID: "t1", AssetType: model.AssetTypeService, AssetID: "api", Service: "api", FirstSeenTS: old8d, LastSeenTS: fresh},
	}); err != nil {
		t.Fatalf("seed assets: %v", err)
	}
	if err := st.RecordWAFHourlyDeltas(ctx, []model.WAFHourlyStat{
		{TenantID: "t1", HourTS: old35d, WAFID: "aws-waf", Service: "api", BlockedCount: 10},
		{TenantID: "t1", HourTS: now.Truncate(time.Hour).UnixNano(), WAFID: "aws-waf", Service: "api", BlockedCount: 4},
	}); err != nil {
		t.Fatalf("seed waf stats: %v", err)
	}

	if err := st.PruneCommandState(ctx, now.UnixNano()); err != nil {
		t.Fatalf("PruneCommandState: %v", err)
	}

	// Old container >7d must be gone; fresh container & service remain.
	if _, err := st.GetRuntimeAsset(ctx, "t1", model.AssetTypeContainer, "ctr-old"); err == nil {
		t.Fatalf("expected ctr-old (>7d) to be pruned")
	}
	if _, err := st.GetRuntimeAsset(ctx, "t1", model.AssetTypeContainer, "ctr-fresh"); err != nil {
		t.Fatalf("expected ctr-fresh to remain: %v", err)
	}

	wafRows, err := st.QueryWAFStatsWindow(ctx, "t1", 0)
	if err != nil || len(wafRows) != 1 || wafRows[0].BlockedCount != 4 {
		t.Fatalf("expected only fresh WAF stat row after prune, got %+v (err=%v)", wafRows, err)
	}
}

func TestQueryWAFStatsWindowIncludesContainingHourFor1hRange(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Event happened at 09:55 UTC (bucketed to 09:00 UTC); query ?range=1h at 10:05 UTC (since = 09:05 UTC).
	eventHour := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC).UnixNano()
	since1h := time.Date(2026, 11, 30, 9, 5, 0, 0, time.UTC).UnixNano()

	if err := st.RecordWAFHourlyDeltas(ctx, []model.WAFHourlyStat{{
		TenantID:     "t1",
		HourTS:       eventHour,
		WAFID:        "aws-waf",
		Service:      "checkout-api",
		BlockedCount: 17,
		AllowedCount: 40,
	}}); err != nil {
		t.Fatalf("RecordWAFHourlyDeltas: %v", err)
	}

	got, err := st.QueryWAFStatsWindow(ctx, "t1", since1h)
	if err != nil || len(got) != 1 || got[0].BlockedCount != 17 {
		t.Fatalf("expected 09:00 hour bucket to be included in 1h window starting 09:05, got %+v (err=%v)", got, err)
	}
}

func TestComputeAllServiceDriftsParityAndCacheInvalidation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	nowNS := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC).UnixNano()
	digOK := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digOld := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	digUnscanned := "sha256:3333333333333333333333333333333333333333333333333333333333333333"

	if err := st.UpsertRuntimeAssetsBatch(ctx, []model.RuntimeAsset{
		{TenantID: "t1", AssetType: model.AssetTypeContainer, AssetID: "c-ver", Service: "checkout-api", Environment: "prod", ImageDigest: digOK, LastSeenTS: nowNS},
		{TenantID: "t1", AssetType: model.AssetTypeContainer, AssetID: "c-drf", Service: "billing-worker", Environment: "prod", ImageDigest: digOld, LastSeenTS: nowNS},
		{TenantID: "t1", AssetType: model.AssetTypeService, AssetID: "storefront-web", Service: "storefront-web", Environment: "prod", ImageDigest: digUnscanned, LastSeenTS: nowNS},
	}); err != nil {
		t.Fatalf("UpsertRuntimeAssetsBatch: %v", err)
	}

	gatePass := false
	for _, r := range []model.ScanRun{
		{ID: "r1", Scanner: "trivy", Branch: "main", Service: "checkout-api", Environment: "prod", ImageDigest: digOK, ArtifactType: "container", Timestamp: nowNS - 1000},
		{ID: "r2", Scanner: "trivy", Branch: "main", Service: "billing-worker", Environment: "prod", ImageDigest: digOld, ArtifactType: "container", Timestamp: nowNS - 2000},
		{ID: "r3", Scanner: "trivy", Branch: "main", Service: "billing-worker", Environment: "prod", ImageDigest: digOK, ArtifactType: "container", Timestamp: nowNS - 1000},
	} {
		if _, err := st.RecordScanRunWithGate(ctx, "t1", r, nil, false, &gatePass); err != nil {
			t.Fatalf("RecordScanRun %s: %v", r.ID, err)
		}
	}

	svcs := []string{"checkout-api", "billing-worker", "storefront-web", "unknown-svc"}
	batched, err := st.ComputeAllServiceDrifts(ctx, "t1", svcs, nowNS)
	if err != nil {
		t.Fatalf("ComputeAllServiceDrifts: %v", err)
	}
	for _, svc := range svcs {
		single, err := st.ComputeServiceDrift(ctx, "t1", svc, nowNS)
		if err != nil {
			t.Fatalf("ComputeServiceDrift(%s): %v", svc, err)
		}
		if batched[svc] != single {
			t.Fatalf("parity mismatch for %s: batched=%+v single=%+v", svc, batched[svc], single)
		}
	}
	if batched["checkout-api"].Status != model.DriftStatusVerified ||
		batched["billing-worker"].Status != model.DriftStatusDrifted ||
		batched["storefront-web"].Status != model.DriftStatusUnscanned ||
		batched["unknown-svc"].Status != model.DriftStatusUnknown {
		t.Fatalf("unexpected drift statuses: %+v", batched)
	}

	// Verify synchronous cache invalidation after new scan run fixes unscanned service.
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		ID: "r4", Scanner: "trivy", Branch: "main", Service: "storefront-web", Environment: "prod", ImageDigest: digUnscanned, ArtifactType: "container", Timestamp: nowNS,
	}, nil, false, &gatePass); err != nil {
		t.Fatalf("RecordScanRun r4: %v", err)
	}
	after, err := st.ComputeServiceDrift(ctx, "t1", "storefront-web", nowNS)
	if err != nil || after.Status != model.DriftStatusVerified {
		t.Fatalf("expected cache invalidation to yield verified, got %+v (err=%v)", after, err)
	}
}
