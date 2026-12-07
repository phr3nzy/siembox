package metrics_test

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/metrics"
	"github.com/phr3nzy/siembox/internal/model"
)

func TestAggregatorRollupBucketsExemplarsAndTenantIsolation(t *testing.T) {
	agg := metrics.NewAggregator(100)
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	agg.Record("tenant-a", []model.MetricPoint{
		{
			Timestamp:       base.Add(2 * time.Second).UnixNano(),
			Name:            "http.server.duration_ms",
			Kind:            model.MetricKindHistogram,
			Value:           18.0,
			Count:           1,
			Sum:             18.0,
			Service:         "api-gateway",
			Attrs:           map[string]string{"route": "/login"},
			ExemplarTraceID: "trace-fast-0001",
			ExemplarSpanID:  "span-fast-0001",
		},
		{
			Timestamp:       base.Add(5 * time.Second).UnixNano(),
			Name:            "http.server.duration_ms",
			Kind:            model.MetricKindHistogram,
			Value:           940.0,
			Count:           1,
			Sum:             940.0,
			Service:         "api-gateway",
			Attrs:           map[string]string{"route": "/login"},
			ExemplarTraceID: "trace-spike-9999",
			ExemplarSpanID:  "span-spike-9999",
		},
		// Subsequent point without exemplar in the same 10s/1m/1h bucket must NOT wipe the spike exemplar!
		{
			Timestamp: base.Add(8 * time.Second).UnixNano(),
			Name:      "http.server.duration_ms",
			Kind:      model.MetricKindHistogram,
			Value:     12.0,
			Count:     1,
			Sum:       12.0,
			Service:   "api-gateway",
			Attrs:     map[string]string{"route": "/login"},
		},
		{
			Timestamp: base.Add(65 * time.Second).UnixNano(),
			Name:      "http.server.duration_ms",
			Kind:      model.MetricKindHistogram,
			Value:     25.0,
			Count:     1,
			Sum:       25.0,
			Service:   "api-gateway",
			Attrs:     map[string]string{"route": "/login"},
		},
	})

	agg.Record("tenant-b", []model.MetricPoint{
		{
			Timestamp: base.Add(3 * time.Second).UnixNano(),
			Name:      "secret.tenant.b.metric",
			Kind:      model.MetricKindGauge,
			Value:     42,
			Service:   "billing",
		},
	})

	namesA := agg.ListNames("tenant-a")
	if !slices.Equal(namesA, []string{"http.server.duration_ms"}) {
		t.Fatalf("tenant-a ListNames = %v, want [http.server.duration_ms]", namesA)
	}
	if len(agg.QuerySeries("tenant-a", "secret.tenant.b.metric", 0, base.Add(2*time.Hour).UnixNano(), time.Minute)) != 0 {
		t.Fatalf("cross-tenant metric bleed detected")
	}

	// Verify exemplar preservation across 10s, 1m, and 1h rollup queries.
	for _, step := range []time.Duration{10 * time.Second, time.Minute, time.Hour} {
		series := agg.QuerySeries("tenant-a", "http.server.duration_ms", base.UnixNano(), base.Add(2*time.Hour).UnixNano(), step)
		if len(series) != 1 || len(series[0].Points) == 0 {
			t.Fatalf("step=%s: expected 1 series with points, got %+v", step, series)
		}
		firstBucket := series[0].Points[0]
		if firstBucket.ExemplarTraceID != "trace-spike-9999" || firstBucket.ExemplarSpanID != "span-spike-9999" {
			t.Fatalf("step=%s: expected spike exemplar preserved on bucket, got %+v", step, firstBucket)
		}
	}
}

func TestAggregatorCardinalityCapAndConcurrency(t *testing.T) {
	const maxSeries = 25
	agg := metrics.NewAggregator(maxSeries)
	nowNS := time.Now().UnixNano()

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 20 {
				agg.Record("tenant-cap", []model.MetricPoint{{
					Timestamp: nowNS + int64(i),
					Name:      fmt.Sprintf("metric.%d.%d", worker, i),
					Kind:      model.MetricKindCounter,
					Value:     1,
					Service:   "loadgen",
				}})
				_ = agg.ListNames("tenant-cap")
				_ = agg.QuerySeries("tenant-cap", fmt.Sprintf("metric.%d.%d", worker, i), nowNS-1000, nowNS+1000, 10*time.Second)
			}
		}(g)
	}
	wg.Wait()

	names := agg.ListNames("tenant-cap")
	if len(names) > maxSeries {
		t.Fatalf("cardinality cap violated: got %d series, maxSeries=%d", len(names), maxSeries)
	}

	// Noisy-neighbor isolation: tenant-noisy spraying series must not evict tenant-protected's series.
	agg.Record("tenant-protected", []model.MetricPoint{{
		Timestamp: nowNS,
		Name:      "critical.sla.latency",
		Kind:      model.MetricKindGauge,
		Value:     9.5,
		Service:   "auth-service",
	}})
	for i := range maxSeries * 4 {
		agg.Record("tenant-noisy", []model.MetricPoint{{
			Timestamp: nowNS + int64(i),
			Name:      fmt.Sprintf("noisy.%d", i),
			Kind:      model.MetricKindCounter,
			Value:     1,
			Service:   "spammer",
		}})
	}
	if !slices.Equal(agg.ListNames("tenant-protected"), []string{"critical.sla.latency"}) {
		t.Fatalf("noisy tenant evicted protected tenant's series")
	}
}

func TestAggregatorWideWindowNonMultipleStepFallback(t *testing.T) {
	agg := metrics.NewAggregator(100)
	base := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)

	// Record hourly points over 48 hours (> 24h tier1m and > 2h tier10s).
	var pts []model.MetricPoint
	for h := 0; h < 48; h++ {
		pts = append(pts, model.MetricPoint{
			Timestamp: base.Add(time.Duration(h) * time.Hour).UnixNano(),
			Name:      "req.rate",
			Kind:      model.MetricKindGauge,
			Value:     float64(h + 1),
			Service:   "edge",
		})
	}
	agg.Record("ten-wide", pts)

	// Non-multiple step (90s) over a 48h window must fall back to tier1h, not truncate to 2h tier10s.
	res90s := agg.QuerySeries("ten-wide", "req.rate", base.UnixNano(), base.Add(48*time.Hour).UnixNano(), 90*time.Second)
	if len(res90s) != 1 || len(res90s[0].Points) != 48 {
		t.Fatalf("expected 48 points across 48h window with 90s step, got %+v", res90s)
	}

	// Non-multiple step (90s) over a 6h window must fall back to tier1m instead of 2h tier10s.
	res6h := agg.QuerySeries("ten-wide", "req.rate", base.UnixNano(), base.Add(6*time.Hour).UnixNano(), 90*time.Second)
	if len(res6h) != 1 || len(res6h[0].Points) < 6 {
		t.Fatalf("expected >=6 points across 6h window with 90s step, got %+v", res6h)
	}
}
