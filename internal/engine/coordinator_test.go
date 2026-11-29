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
}
