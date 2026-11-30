package engine_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
)

func TestFetchTenantSpansDefaultWindowAndCap(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 128 << 20
	cfg.GlobalHotRingBytes = 128 << 20
	cfg.TenantHotRingBytes = 64 << 20

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = coord.Close() }()

	ten, err := coord.Tenants().CreateTenant(ctx, "span-cap", "Span Cap Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	now := time.Now().UTC()
	oldTS := now.Add(-3 * time.Hour).UnixNano()
	recentTS := now.Add(-5 * time.Minute).UnixNano()

	// Insert 50 old spans (outside default 1h window) and flush to cold storage.
	oldSpans := make([]model.SpanRecord, 50)
	for i := range oldSpans {
		oldSpans[i] = model.SpanRecord{
			Timestamp:    oldTS + int64(i),
			EndTimestamp: oldTS + int64(i) + 1000,
			DurationNS:   1000,
			TraceID:      fmt.Sprintf("old-trace-%04d", i),
			SpanID:       fmt.Sprintf("old-span-%04d", i),
			Service:      "old-svc",
			Operation:    "GET /old",
		}
	}
	if err := coord.IngestSpans(ctx, ten.ID, oldSpans); err != nil {
		t.Fatalf("IngestSpans old: %v", err)
	}
	if err := coord.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll old: %v", err)
	}

	// Default window (0, 0) must exclude the 3h-old spans.
	defaultSpans, err := coord.FetchTenantSpans(ctx, ten.ID, 0, 0)
	if err != nil {
		t.Fatalf("FetchTenantSpans default empty: %v", err)
	}
	if len(defaultSpans) != 0 {
		t.Fatalf("expected 0 spans in default 1h window when only 3h-old spans exist, got %d", len(defaultSpans))
	}

	// Explicit window must still find the 3h-old spans.
	explicitSpans, err := coord.FetchTenantSpans(ctx, ten.ID, oldTS-1000, oldTS+10000)
	if err != nil {
		t.Fatalf("FetchTenantSpans explicit: %v", err)
	}
	if len(explicitSpans) != 50 {
		t.Fatalf("expected 50 spans with explicit window, got %d", len(explicitSpans))
	}

	// Insert 10,050 recent spans across cold + hot and verify hard maxSpans=10000 cap.
	coldRecent := make([]model.SpanRecord, 5100)
	for i := range coldRecent {
		coldRecent[i] = model.SpanRecord{
			Timestamp:    recentTS + int64(i),
			EndTimestamp: recentTS + int64(i) + 1000,
			DurationNS:   1000,
			TraceID:      fmt.Sprintf("recent-cold-%05d", i),
			SpanID:       fmt.Sprintf("rc-span-%05d", i),
			Service:      "api",
			Operation:    "GET /recent",
		}
	}
	if err := coord.IngestSpans(ctx, ten.ID, coldRecent); err != nil {
		t.Fatalf("IngestSpans coldRecent: %v", err)
	}
	if err := coord.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll coldRecent: %v", err)
	}

	hotRecent := make([]model.SpanRecord, 5050)
	for i := range hotRecent {
		hotRecent[i] = model.SpanRecord{
			Timestamp:    recentTS + 1_000_000 + int64(i),
			EndTimestamp: recentTS + 1_000_000 + int64(i) + 1000,
			DurationNS:   1000,
			TraceID:      fmt.Sprintf("recent-hot-%05d", i),
			SpanID:       fmt.Sprintf("rh-span-%05d", i),
			Service:      "api",
			Operation:    "GET /recent",
		}
	}
	if err := coord.IngestSpans(ctx, ten.ID, hotRecent); err != nil {
		t.Fatalf("IngestSpans hotRecent: %v", err)
	}

	capped, err := coord.FetchTenantSpans(ctx, ten.ID, 0, 0)
	if err != nil {
		t.Fatalf("FetchTenantSpans capped: %v", err)
	}
	if len(capped) != 10000 {
		t.Fatalf("expected FetchTenantSpans capped at 10000, got %d", len(capped))
	}
	// Verify newest-first ordering: latest hot span must be present (not silently dropped past cap).
	foundNewestHot := false
	for _, sp := range capped {
		if sp.TraceID == "recent-hot-05049" {
			foundNewestHot = true
			break
		}
	}
	if !foundNewestHot {
		t.Fatalf("expected newest hot span recent-hot-05049 to be retained when capped at 10000")
	}
}

func TestStreamingTopologyOutOfOrderAndColdHydration(t *testing.T) {
	dataDir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dataDir
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 128 << 20

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	ten, err := coord.Tenants().CreateTenant(ctx, "topo-org", "Topo Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	nowNS := time.Now().UTC().UnixNano()
	ms := int64(time.Millisecond)
	// Ingest child span BEFORE parent span in separate batches to test orphan resolution.
	if err := coord.IngestSpans(ctx, ten.ID, []model.SpanRecord{{
		Timestamp:    nowNS + 2*ms,
		EndTimestamp: nowNS + 12*ms,
		DurationNS:   10 * ms,
		TraceID:      "tr-topo-1",
		SpanID:       "child-1",
		ParentSpanID: "parent-1",
		Service:      "checkout-api",
		Operation:    "POST /charge",
		StatusCode:   "OK",
		Attrs:        map[string]string{"db.name": "orders-db"},
	}}); err != nil {
		t.Fatalf("IngestSpans child: %v", err)
	}
	if err := coord.IngestSpans(ctx, ten.ID, []model.SpanRecord{{
		Timestamp:    nowNS,
		EndTimestamp: nowNS + 20*ms,
		DurationNS:   20 * ms,
		TraceID:      "tr-topo-1",
		SpanID:       "parent-1",
		Service:      "storefront-web",
		Operation:    "POST /checkout",
		StatusCode:   "OK",
	}}); err != nil {
		t.Fatalf("IngestSpans parent: %v", err)
	}

	graph, hints, err := coord.ServiceTopologyWithHints(ctx, ten.ID, 0, 0)
	if err != nil {
		t.Fatalf("ServiceTopologyWithHints: %v", err)
	}
	if len(graph.Nodes) != 2 || len(graph.Edges) != 1 || graph.Edges[0].Source != "storefront-web" || graph.Edges[0].Target != "checkout-api" {
		t.Fatalf("unexpected streaming topology: %+v", graph)
	}
	if len(hints) != 1 || hints[0].Service != "checkout-api" || hints[0].DBName != "orders-db" {
		t.Fatalf("unexpected datastore hints: %+v", hints)
	}

	// Flush to Parquet, close coordinator, and restart to prove cold hydration restores topology.
	if err := coord.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll: %v", err)
	}
	if err := coord.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	coord2, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator restart: %v", err)
	}
	if err := coord2.Start(ctx); err != nil {
		t.Fatalf("Start restart: %v", err)
	}
	defer func() { _ = coord2.Close() }()

	graph2, hints2, err := coord2.ServiceTopologyWithHints(ctx, ten.ID, 0, 0)
	if err != nil {
		t.Fatalf("ServiceTopologyWithHints after restart: %v", err)
	}
	if len(graph2.Nodes) != 2 || len(graph2.Edges) != 1 || graph2.Edges[0].Source != "storefront-web" || graph2.Edges[0].Target != "checkout-api" {
		t.Fatalf("unexpected hydrated topology after restart: %+v", graph2)
	}
	if len(hints2) != 1 || hints2[0].DBName != "orders-db" {
		t.Fatalf("unexpected hydrated datastore hints after restart: %+v", hints2)
	}
}
