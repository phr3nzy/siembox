package engine_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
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

func TestCoordinatorVaultAndK2SupervisorLifecycle(t *testing.T) {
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
	defer func() { _ = coord.Close() }()

	// 1. Verify Vault auto-keyfile (0600) + encrypt/decrypt + legacy plaintext passthrough.
	v := coord.Vault()
	if v == nil {
		t.Fatal("expected non-nil Vault on Coordinator")
	}
	keyPath := filepath.Join(dataDir, "master.key")
	st, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat master.key: %v", err)
	}
	if mode := st.Mode().Perm(); mode != 0o600 {
		t.Fatalf("master.key mode = %o, want 0600", mode)
	}
	enc, err := v.Encrypt("whsec_super_secret")
	if err != nil || !strings.HasPrefix(enc, "enc:v1:") {
		t.Fatalf("Vault.Encrypt = (%q, %v), want enc:v1:...", enc, err)
	}
	dec, err := v.Decrypt(enc)
	if err != nil || dec != "whsec_super_secret" {
		t.Fatalf("Vault.Decrypt = (%q, %v), want whsec_super_secret", dec, err)
	}
	legacy, err := v.Decrypt("legacy-plaintext-webhook-secret")
	if err != nil || legacy != "legacy-plaintext-webhook-secret" {
		t.Fatalf("Vault.Decrypt legacy = (%q, %v), want passthrough", legacy, err)
	}

	// 2. Verify live K2 consumer + hot-reload + producer mirroring through Coordinator supervisor.
	ten, err := coord.Tenants().CreateTenant(ctx, "k2-org", "K2 Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	nowMS := time.Now().UTC().UnixMilli()

	var (
		mu             sync.Mutex
		servedBatch    bool
		ackedCount     int
		producedHeader string
		producedCount  int
	)
	k2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/subscriptions":
			_, _ = w.Write([]byte(`{"result":{"id":"sub-coord-1"},"success":true,"errors":[],"messages":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/subscriptions/sub-coord-1/consume":
			mu.Lock()
			if servedBatch {
				mu.Unlock()
				_, _ = w.Write([]byte(`{"result":{"batch_id":null,"leased_until_ms":null,"records":[]},"success":true,"errors":[],"messages":[]}`))
				return
			}
			servedBatch = true
			mu.Unlock()
			resp := map[string]any{
				"result": map[string]any{
					"batch_id":        "coord-batch-1",
					"leased_until_ms": time.Now().Add(5 * time.Minute).UnixMilli(),
					"records": []ingest.K2Record{
						{
							TimestampMS: nowMS,
							Content:     b64(`{"service":"checkout-api","severity":"ERROR","message":"k2 supervisor delivered event"}`),
						},
					},
				},
				"success":  true,
				"errors":   []any{},
				"messages": []any{},
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			mu.Lock()
			ackedCount++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"result":{},"success":true,"errors":[],"messages":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/produce":
			var body struct {
				Records []struct {
					Headers map[string]string `json:"headers"`
				} `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			for _, rec := range body.Records {
				producedCount++
				if h := rec.Headers[ingest.K2OriginHeader]; h != "" {
					producedHeader = h
				}
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer k2Srv.Close()

	k2Cfg := ingest.K2Config{
		Endpoint:         k2Srv.URL,
		StreamID:         "siembox-events",
		Token:            "test-token",
		TenantID:         ten.ID,
		SubscriptionName: "coord-sub",
		PollMinBackoff:   10 * time.Millisecond,
		PollMaxBackoff:   25 * time.Millisecond,
		MirrorSignals:    []string{"logs"},
	}

	if err := coord.StartK2Consumer("k2-primary", k2Cfg); err != nil {
		t.Fatalf("StartK2Consumer: %v", err)
	}
	// Hot-reload under the same key must cancel the prior consumer cleanly under -race.
	if err := coord.StartK2Consumer("k2-primary", k2Cfg); err != nil {
		t.Fatalf("StartK2Consumer hot-reload: %v", err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		acks := ackedCount
		mu.Unlock()
		if acks >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	if ackedCount < 1 {
		mu.Unlock()
		t.Fatalf("expected K2 supervisor consumer to ack batch, got %d", ackedCount)
	}
	mu.Unlock()

	stats, ok := coord.K2ConsumerStats("k2-primary")
	if !ok {
		t.Fatal("expected K2ConsumerStats ok=true for active k2-primary consumer")
	}
	logs := coord.Ring().SnapshotLogs(ten.ID, 0, time.Now().UTC().Add(time.Hour).UnixNano(), 0)
	found := false
	for _, l := range logs {
		if strings.Contains(l.Body, "k2 supervisor delivered event") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected K2 log in HotRing (stats=%+v, logs=%d)", stats, len(logs))
	}
	coord.StopK2Consumer("k2-primary")
	if _, ok := coord.K2ConsumerStats("k2-primary"); ok {
		t.Fatal("expected K2 consumer to be removed after StopK2Consumer")
	}

	// Start async mirror producer, ingest a log, and confirm X-Siembox-Origin: k2-mirror reaches /produce.
	if err := coord.ConfigureK2Producer(k2Cfg); err != nil {
		t.Fatalf("ConfigureK2Producer: %v", err)
	}
	if err := coord.IngestLogs(ctx, ten.ID, []model.LogRecord{{
		Timestamp: time.Now().UTC().UnixNano(),
		Service:   "checkout-api",
		Severity:  "WARN",
		Body:      "mirrored to k2",
	}}); err != nil {
		t.Fatalf("IngestLogs mirror: %v", err)
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		pc := producedCount
		mu.Unlock()
		if pc >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	if producedCount < 1 || producedHeader != ingest.K2OriginMirrorValue {
		mu.Unlock()
		t.Fatalf("expected K2 mirror produce with %s=%s, got count=%d header=%q",
			ingest.K2OriginHeader, ingest.K2OriginMirrorValue, producedCount, producedHeader)
	}
	mu.Unlock()
	if err := coord.ConfigureK2Producer(ingest.K2Config{}); err != nil {
		t.Fatalf("ConfigureK2Producer disable: %v", err)
	}

	// 3. Verify SwitchStorageBackend switches cleanly to S3/R2 and back to local.
	usePath := true
	if err := coord.SwitchStorageBackend("r2", storage.S3Config{
		Endpoint:     k2Srv.URL,
		Bucket:       "test-r2-bucket",
		Region:       "auto",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: &usePath,
	}); err != nil {
		t.Fatalf("SwitchStorageBackend r2: %v", err)
	}
	if got := coord.Storage().ActiveBackend(); got != "r2" {
		t.Fatalf("ActiveBackend = %q, want r2", got)
	}
	if err := coord.SwitchStorageBackend("local", storage.S3Config{}); err != nil {
		t.Fatalf("SwitchStorageBackend local: %v", err)
	}
	if got := coord.Storage().ActiveBackend(); got != "local" {
		t.Fatalf("ActiveBackend = %q, want local", got)
	}
}

func TestConcurrentColdTopologyHydrationNeverReturnsEmptyGraph(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	cfg1 := config.Default()
	cfg1.DataDir = dataDir
	cfg1.FlushInterval = time.Hour
	cfg1.FlushMaxBytes = 128 << 20
	c1, err := engine.NewCoordinator(cfg1)
	if err != nil {
		t.Fatalf("NewCoordinator 1: %v", err)
	}
	if err := c1.Start(ctx); err != nil {
		t.Fatalf("Start 1: %v", err)
	}
	ten, err := c1.Tenants().CreateTenant(ctx, "topo-race", "Topo Race")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	nowNS := time.Now().UTC().UnixNano()
	ms := int64(time.Millisecond)
	spans := make([]model.SpanRecord, 0, 1000)
	for i := 0; i < 500; i++ {
		tid := fmt.Sprintf("tr-%04d", i)
		pID := fmt.Sprintf("p-%04d", i)
		cID := fmt.Sprintf("c-%04d", i)
		ts := nowNS - int64(i)*ms
		spans = append(spans,
			model.SpanRecord{
				Timestamp: ts, EndTimestamp: ts + 20*ms, DurationNS: 20 * ms,
				TraceID: tid, SpanID: pID, Service: "storefront-web", Operation: "GET /", Kind: "SERVER", StatusCode: "OK",
			},
			model.SpanRecord{
				Timestamp: ts + 2*ms, EndTimestamp: ts + 10*ms, DurationNS: 8 * ms,
				TraceID: tid, SpanID: cID, ParentSpanID: pID, Service: "checkout-api", Operation: "POST /cart", Kind: "SERVER", StatusCode: "OK",
			},
		)
	}
	if err := c1.IngestSpans(ctx, ten.ID, spans); err != nil {
		t.Fatalf("IngestSpans: %v", err)
	}
	if err := c1.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll: %v", err)
	}
	if err := c1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Restart into cold state and hammer ServiceTopologyWithHints concurrently from 16 goroutines across 5 restarts.
	for round := 0; round < 5; round++ {
		cfg2 := config.Default()
		cfg2.DataDir = dataDir
		cfg2.FlushInterval = time.Hour
		c2, err := engine.NewCoordinator(cfg2)
		if err != nil {
			t.Fatalf("NewCoordinator round %d: %v", round, err)
		}
		if err := c2.Start(ctx); err != nil {
			t.Fatalf("Start round %d: %v", round, err)
		}

		startCh := make(chan struct{})
		errCh := make(chan error, 16)
		for g := 0; g < 16; g++ {
			go func(gid int) {
				<-startCh
				graph, _, gErr := c2.ServiceTopologyWithHints(ctx, ten.ID, 0, 0)
				if gErr != nil {
					errCh <- gErr
					return
				}
				if len(graph.Nodes) < 2 || len(graph.Edges) < 1 {
					errCh <- fmt.Errorf("round %d goroutine %d got empty/partial hydrated graph: nodes=%d edges=%d",
						round, gid, len(graph.Nodes), len(graph.Edges))
					return
				}
				errCh <- nil
			}(g)
		}
		close(startCh)
		for g := 0; g < 16; g++ {
			if e := <-errCh; e != nil {
				_ = c2.Close()
				t.Fatal(e)
			}
		}
		_ = c2.Close()
	}
}

func TestSwitchStorageBackendIsolatesBlobCacheDirectories(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.FlushInterval = time.Hour

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = coord.Close() }()

	usePath := true
	if err := coord.SwitchStorageBackend("s3", storage.S3Config{
		Endpoint:     "http://127.0.0.1:9000",
		Bucket:       "bucket-alpha",
		Region:       "us-east-1",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: &usePath,
	}); err != nil {
		t.Fatalf("SwitchStorageBackend s3: %v", err)
	}
	if err := coord.SwitchStorageBackend("r2", storage.S3Config{
		Endpoint:     "http://127.0.0.1:9000",
		Bucket:       "bucket-beta",
		Region:       "auto",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: &usePath,
	}); err != nil {
		t.Fatalf("SwitchStorageBackend r2: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(cfg.DataDir, "cache", "blobs"))
	if err != nil {
		t.Fatalf("ReadDir cache/blobs: %v", err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	if len(dirs) != 2 {
		t.Fatalf("expected 2 isolated backend cache subdirectories, got %d: %v", len(dirs), dirs)
	}
}
