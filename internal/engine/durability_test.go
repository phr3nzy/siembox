package engine_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/integrations"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
)

func TestCoordinatorC1WALTuncationBarrierConcurrentIngestAndFlush(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dataDir
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 128 << 20

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	ten, err := coord.Tenants().CreateTenant(ctx, "c1-org", "C1 Org")
	if err != nil {
		_ = coord.Close()
		t.Fatalf("CreateTenant: %v", err)
	}

	const workers = 6
	const iters = 30
	nowNS := time.Now().UTC().UnixNano()
	var totalLogs atomic.Int64
	var totalSpans atomic.Int64
	var totalMetrics atomic.Int64

	stopFlush := make(chan struct{})
	var flushWG sync.WaitGroup
	flushWG.Add(1)
	go func() {
		defer flushWG.Done()
		for {
			select {
			case <-stopFlush:
				return
			default:
				if fErr := coord.FlushAll(ctx); fErr != nil {
					t.Errorf("concurrent FlushAll: %v", fErr)
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				ts := nowNS + int64(id*1000+i)
				if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{{
					Timestamp: ts,
					Severity:  "INFO",
					Service:   "c1-svc",
					Body:      fmt.Sprintf("c1-log-%d-%d", id, i),
				}}); err != nil {
					t.Errorf("IngestLogs: %v", err)
					return
				}
				totalLogs.Add(1)

				if err := coord.IngestSpans(ctx, ten.ID, []model.SpanRecord{{
					Timestamp:    ts,
					EndTimestamp: ts + 1000,
					DurationNS:   1000,
					TraceID:      fmt.Sprintf("tr-%02d-%04d", id, i),
					SpanID:       fmt.Sprintf("sp-%02d-%04d", id, i),
					Service:      "c1-svc",
					Operation:    "GET /c1",
				}}); err != nil {
					t.Errorf("IngestSpans: %v", err)
					return
				}
				totalSpans.Add(1)

				if err := coord.IngestMetrics(ctx, ten.ID, []model.MetricPoint{{
					Timestamp: ts,
					Name:      "c1.counter",
					Kind:      model.MetricKindCounter,
					Value:     1,
					Service:   "c1-svc",
				}}); err != nil {
					t.Errorf("IngestMetrics: %v", err)
					return
				}
				totalMetrics.Add(1)
			}
		}(w)
	}
	wg.Wait()
	close(stopFlush)
	flushWG.Wait()

	// Final close + reopen verifies WAL + cold Parquet combined have 0 lost records.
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

	if err := coord2.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll after restart: %v", err)
	}

	var gotLogs, gotSpans, gotMetrics int64
	logSegs, err := coord2.Meta().ListSegments(ctx, ten.ID, model.SignalLogs, 0, math.MaxInt64)
	if err != nil {
		t.Fatalf("ListSegments logs: %v", err)
	}
	for _, s := range logSegs {
		_, _, err := coord2.Storage().ScanLogs(ctx, s, storage.ScanOptions{}, func(model.LogRecord) bool {
			gotLogs++
			return true
		})
		if err != nil {
			t.Fatalf("ScanLogs: %v", err)
		}
	}

	spanSegs, err := coord2.Meta().ListSegments(ctx, ten.ID, model.SignalSpans, 0, math.MaxInt64)
	if err != nil {
		t.Fatalf("ListSegments spans: %v", err)
	}
	for _, s := range spanSegs {
		_, _, err := coord2.Storage().ScanSpans(ctx, s, storage.ScanOptions{}, func(model.SpanRecord) bool {
			gotSpans++
			return true
		})
		if err != nil {
			t.Fatalf("ScanSpans: %v", err)
		}
	}

	metSegs, err := coord2.Meta().ListSegments(ctx, ten.ID, model.SignalMetrics, 0, math.MaxInt64)
	if err != nil {
		t.Fatalf("ListSegments metrics: %v", err)
	}
	for _, s := range metSegs {
		_, _, err := coord2.Storage().ScanMetrics(ctx, s, storage.ScanOptions{}, func(model.MetricPoint) bool {
			gotMetrics++
			return true
		})
		if err != nil {
			t.Fatalf("ScanMetrics: %v", err)
		}
	}

	if gotLogs != totalLogs.Load() || gotSpans != totalSpans.Load() || gotMetrics != totalMetrics.Load() {
		t.Fatalf("data loss across concurrent ingest/flush: got (%d, %d, %d), want (%d, %d, %d)",
			gotLogs, gotSpans, gotMetrics, totalLogs.Load(), totalSpans.Load(), totalMetrics.Load())
	}
}

func TestCoordinatorC5L0BackpressureAndCloseRejection(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 128 << 20

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		t.Fatalf("Start: %v", err)
	}

	ten, err := coord.Tenants().CreateTenant(ctx, "c5-org", "C5 Org")
	if err != nil {
		_ = coord.Close()
		t.Fatalf("CreateTenant: %v", err)
	}

	var bp interface{ Backpressure() bool }
	if !errors.As(engine.ErrBackpressure, &bp) || !bp.Backpressure() {
		_ = coord.Close()
		t.Fatalf("expected ErrBackpressure to implement Backpressure() bool == true")
	}

	// Cap L0 bytes tightly and verify ErrBackpressure across all 3 ingest paths.
	coord.SetMaxPendingL0BytesForTest(1024)
	bigBody := string(make([]byte, 800))
	if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{{
		Timestamp: time.Now().UnixNano(),
		Severity:  "INFO",
		Service:   "bp-svc",
		Body:      bigBody,
	}}); err != nil {
		_ = coord.Close()
		t.Fatalf("first IngestLogs under cap failed: %v", err)
	}

	if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{{
		Timestamp: time.Now().UnixNano(),
		Severity:  "INFO",
		Service:   "bp-svc",
		Body:      bigBody,
	}}); !errors.Is(err, engine.ErrBackpressure) {
		_ = coord.Close()
		t.Fatalf("expected ErrBackpressure on cumulative IngestLogs, got %v", err)
	}

	// Tighten the cap below a single bigBody payload so subsequent paths cannot race
	// with the asynchronous flushLoop woken by the preceding ErrBackpressure.
	coord.SetMaxPendingL0BytesForTest(512)
	if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{{
		Timestamp: time.Now().UnixNano(),
		Severity:  "INFO",
		Service:   "bp-svc",
		Body:      bigBody,
	}}); !errors.Is(err, engine.ErrBackpressure) {
		_ = coord.Close()
		t.Fatalf("expected ErrBackpressure on IngestLogs, got %v", err)
	}

	if err := coord.IngestSpans(ctx, ten.ID, []model.SpanRecord{{
		Timestamp: time.Now().UnixNano(),
		TraceID:   "tr-bp",
		SpanID:    "sp-bp",
		Service:   "bp-svc",
		Operation: bigBody,
	}}); !errors.Is(err, engine.ErrBackpressure) {
		_ = coord.Close()
		t.Fatalf("expected ErrBackpressure on IngestSpans, got %v", err)
	}

	if err := coord.IngestMetrics(ctx, ten.ID, []model.MetricPoint{{
		Timestamp: time.Now().UnixNano(),
		Name:      bigBody,
		Kind:      model.MetricKindGauge,
		Value:     1.0,
		Service:   "bp-svc",
	}}); !errors.Is(err, engine.ErrBackpressure) {
		_ = coord.Close()
		t.Fatalf("expected ErrBackpressure on IngestMetrics, got %v", err)
	}

	// Flushing drains L0 and lifts backpressure for payloads within the cap.
	if err := coord.FlushAll(ctx); err != nil {
		_ = coord.Close()
		t.Fatalf("FlushAll: %v", err)
	}
	if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{{
		Timestamp: time.Now().UnixNano(),
		Severity:  "INFO",
		Service:   "bp-svc",
		Body:      "recovered",
	}}); err != nil {
		_ = coord.Close()
		t.Fatalf("IngestLogs after FlushAll failed: %v", err)
	}

	if err := coord.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{{Service: "s", Body: "x"}}); !errors.Is(err, engine.ErrClosed) {
		t.Fatalf("expected ErrClosed on IngestLogs after Close, got %v", err)
	}
	if err := coord.IngestSpans(ctx, ten.ID, []model.SpanRecord{{TraceID: "t", SpanID: "s", Service: "s"}}); !errors.Is(err, engine.ErrClosed) {
		t.Fatalf("expected ErrClosed on IngestSpans after Close, got %v", err)
	}
	if err := coord.IngestMetrics(ctx, ten.ID, []model.MetricPoint{{Name: "m", Service: "s"}}); !errors.Is(err, engine.ErrClosed) {
		t.Fatalf("expected ErrClosed on IngestMetrics after Close, got %v", err)
	}
}

func TestCoordinatorEnsureTopologyHydratedRetriesOnScanErrorAndWALReplaySurfacesErrors(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dataDir
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 128 << 20

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		t.Fatalf("Start: %v", err)
	}

	ten, err := coord.Tenants().CreateTenant(ctx, "topo-retry", "Topo Retry")
	if err != nil {
		_ = coord.Close()
		t.Fatalf("CreateTenant: %v", err)
	}
	nowNS := time.Now().UTC().UnixNano()
	if err := coord.IngestSpans(ctx, ten.ID, []model.SpanRecord{{
		Timestamp:    nowNS,
		EndTimestamp: nowNS + 5_000_000,
		DurationNS:   5_000_000,
		TraceID:      "tr-retry-1",
		SpanID:       "sp-retry-1",
		Service:      "edge-gw",
		Operation:    "GET /health",
		StatusCode:   "OK",
	}}); err != nil {
		_ = coord.Close()
		t.Fatalf("IngestSpans: %v", err)
	}
	if err := coord.FlushAll(ctx); err != nil {
		_ = coord.Close()
		t.Fatalf("FlushAll: %v", err)
	}
	// Inject one corrupt WAL frame so restart exercises replayWAL decode error accounting.
	if _, err := coord.WAL().Append(ten.ID, model.SignalLogs, []byte("corrupt-non-sbwb-frame"), true); err != nil {
		_ = coord.Close()
		t.Fatalf("WAL.Append corrupt: %v", err)
	}
	if err := coord.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	coord2, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator 2: %v", err)
	}
	if err := coord2.Start(ctx); err != nil {
		t.Fatalf("Start 2: %v", err)
	}
	defer func() { _ = coord2.Close() }()

	if coord2.WALReplayErrors() != 1 {
		t.Fatalf("expected WALReplayErrors=1, got %d", coord2.WALReplayErrors())
	}

	// First topology query with a cancelled context fails ScanSpans and must NOT poison hydrated=true.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	g1, err := coord2.ServiceTopology(cancelledCtx, ten.ID, 0, 0)
	if err != nil {
		t.Fatalf("ServiceTopology cancelled: %v", err)
	}
	if len(g1.Nodes) != 0 {
		t.Fatalf("expected 0 nodes when hydration scan was cancelled, got %+v", g1.Nodes)
	}

	// Retry with valid context must hydrate from cold storage cleanly.
	g2, err := coord2.ServiceTopology(ctx, ten.ID, 0, 0)
	if err != nil {
		t.Fatalf("ServiceTopology retry: %v", err)
	}
	if len(g2.Nodes) != 1 || g2.Nodes[0].Service != "edge-gw" {
		t.Fatalf("expected hydrated node edge-gw on retry, got %+v", g2.Nodes)
	}
}

func TestCoordinatorStartupPersistedS3UsesSafeHTTPClient(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dataDir
	cfg.FlushInterval = time.Hour
	cfg.AllowPrivateWebhooks = false

	coord1, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator 1: %v", err)
	}
	ten, err := coord1.Tenants().CreateTenant(ctx, "s3-ssrf", "S3 SSRF")
	if err != nil {
		_ = coord1.Close()
		t.Fatalf("CreateTenant: %v", err)
	}
	usePath := true
	if _, err := coord1.Meta().UpsertInstanceSettings(ctx, model.InstanceSettings{
		StorageBackend: "r2",
		S3Endpoint:     "http://127.0.0.1:19999",
		S3Region:       "auto",
		S3Bucket:       "test-r2-bucket",
		S3AccessKey:    "ak",
		S3SecretKey:    "sk",
		S3PathStyle:    &usePath,
	}); err != nil {
		_ = coord1.Close()
		t.Fatalf("UpsertInstanceSettings: %v", err)
	}
	if err := coord1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	coord2, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator 2: %v", err)
	}
	defer func() { _ = coord2.Close() }()
	if got := coord2.ActiveStorageBackend(); got != "r2" {
		t.Fatalf("ActiveStorageBackend = %q, want r2", got)
	}
	if err := coord2.Start(ctx); err != nil {
		t.Fatalf("Start 2: %v", err)
	}
	if err := coord2.IngestLogs(ctx, ten.ID, []model.LogRecord{{
		Timestamp: time.Now().UTC().UnixNano(),
		Severity:  "INFO",
		Service:   "ssrf-check",
		Body:      "must fail SSRF dial",
	}}); err != nil {
		t.Fatalf("IngestLogs: %v", err)
	}
	err = coord2.FlushAll(ctx)
	if !errors.Is(err, integrations.ErrBlockedURL) {
		t.Fatalf("expected integrations.ErrBlockedURL on startup-wired S3 flush to loopback, got %v", err)
	}
}
