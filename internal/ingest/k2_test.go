package ingest_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

type mockK2Sink struct {
	mu      sync.Mutex
	logs    []model.LogRecord
	spans   []model.SpanRecord
	metrics []model.MetricPoint
	failN   atomic.Int32
	delay   time.Duration
}

func (s *mockK2Sink) IngestLogs(ctx context.Context, _ string, rows []model.LogRecord) error {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.failN.Add(-1) >= 0 {
		return errors.New("transient sink failure")
	}
	s.mu.Lock()
	s.logs = append(s.logs, rows...)
	s.mu.Unlock()
	return nil
}

func (s *mockK2Sink) IngestSpans(_ context.Context, _ string, rows []model.SpanRecord) error {
	s.mu.Lock()
	s.spans = append(s.spans, rows...)
	s.mu.Unlock()
	return nil
}

func (s *mockK2Sink) IngestMetrics(_ context.Context, _ string, rows []model.MetricPoint) error {
	s.mu.Lock()
	s.metrics = append(s.metrics, rows...)
	s.mu.Unlock()
	return nil
}

func TestK2ConsumerAckExtendNackQuotaBackoffAndEchoGuard(t *testing.T) {
	ctx := context.Background()

	type queuedBatch struct {
		id      string
		records []ingest.K2Record
	}

	var (
		mu             sync.Mutex
		subCreated     bool
		batches        []queuedBatch
		acked          []string
		nacked         []string
		extended       []string
		produced       []map[string]any
		consumeCalls   atomic.Int64
		produce503Left atomic.Int32
	)
	produce503Left.Store(1)

	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	nowMS := time.Now().UTC().UnixMilli()

	// Batch 1: mixes a real NDJSON log, a real Syslog line, an OTLP JSON span, AND an echoed k2-mirror record.
	// First attempt fails sink -> NACK -> redelivered -> slow sink triggers EXTEND -> succeeds -> ACK!
	batch1 := queuedBatch{
		id: "batch-001",
		records: []ingest.K2Record{
			{
				TimestampMS: nowMS,
				Content:     b64(`{"service":"checkout-api","severity":"ERROR","message":"payment gateway timeout"}`),
			},
			{
				TimestampMS: nowMS + 10,
				Content:     b64(`<131>Nov 30 10:00:00 edge-01 nginx[42]: upstream connection reset`),
			},
			{
				TimestampMS: nowMS + 20,
				Content:     b64(`{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"storefront-web"}}]},"scopeSpans":[{"spans":[{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7","name":"GET /checkout","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000015000000"}]}]}]}`),
			},
			{
				// Echoed mirror record MUST be skipped by echo guard!
				TimestampMS: nowMS + 30,
				Content:     b64(`{"service":"checkout-api","severity":"INFO","message":"echoed mirror must never re-ingest"}`),
				Headers:     map[string]string{"x-siembox-origin": ingest.K2OriginMirrorValue},
			},
		},
	}
	batches = append(batches, batch1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-k2-test-token" {
			http.Error(w, `{"success":false,"errors":[{"code":10209,"message":"bad token"}]}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/produce":
			if produce503Left.Add(-1) >= 0 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"success":false,"error":{"code":10211,"message":"temp unavailable","retryable":true}}`))
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			produced = append(produced, body)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"success":true}`))

		case r.Method == http.MethodPost && r.URL.Path == "/subscriptions":
			mu.Lock()
			subCreated = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"result":{"id":"sub-abc123"},"success":true,"errors":[],"messages":[]}`))

		case r.Method == http.MethodPost && r.URL.Path == "/subscriptions/sub-abc123/consume":
			consumeCalls.Add(1)
			mu.Lock()
			if len(batches) == 0 {
				mu.Unlock()
				_, _ = w.Write([]byte(`{"result":{"batch_id":null,"leased_until_ms":null,"records":[]},"success":true,"errors":[],"messages":[]}`))
				return
			}
			b := batches[0]
			batches = batches[1:]
			mu.Unlock()
			resp := map[string]any{
				"result": map[string]any{
					"batch_id":        b.id,
					"leased_until_ms": time.Now().Add(5 * time.Minute).UnixMilli(),
					"records":         b.records,
				},
				"success":  true,
				"errors":   []any{},
				"messages": []any{},
			}
			_ = json.NewEncoder(w).Encode(resp)

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			parts := strings.Split(r.URL.Path, "/")
			bid := parts[len(parts)-2]
			mu.Lock()
			acked = append(acked, bid)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"result":{},"success":true,"errors":[],"messages":[]}`))

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/extend"):
			parts := strings.Split(r.URL.Path, "/")
			bid := parts[len(parts)-2]
			mu.Lock()
			extended = append(extended, bid)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"result":{"leased_until_ms":1790165400000},"success":true,"errors":[],"messages":[]}`))

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/nack"):
			parts := strings.Split(r.URL.Path, "/")
			bid := parts[len(parts)-2]
			mu.Lock()
			nacked = append(nacked, bid)
			// Requeue batch with new ID to mirror K2 redelivery semantics.
			batches = append([]queuedBatch{{id: bid + "-redeliv", records: batch1.records}}, batches...)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"result":{},"success":true,"errors":[],"messages":[]}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Part A: Test K2Consumer NACK -> Redelivery -> EXTEND -> ACK + Echo-Loop Guard.
	sink := &mockK2Sink{delay: 45 * time.Millisecond}
	sink.failN.Store(1) // first delivery fails -> NACK; second delivery sleeps 45ms -> triggers EXTEND -> ACK

	consumer, err := ingest.NewK2Consumer(ingest.K2Config{
		StreamID:         "0123456789abcdef0123456789abcdef",
		Endpoint:         srv.URL,
		AllowPrivate:     true,
		Token:            "cf-k2-test-token",
		TenantID:         "tenant-k2",
		StartAt:          "earliest",
		PollMinBackoff:   10 * time.Millisecond,
		PollMaxBackoff:   40 * time.Millisecond,
		QuotaBackoff:     80 * time.Millisecond,
		LeaseExtendAfter: 15 * time.Millisecond,
	}, sink, nil, nil)
	if err != nil {
		t.Fatalf("NewK2Consumer: %v", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- consumer.Run(runCtx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if consumer.Stats().AckedBatches >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	st := consumer.Stats()
	mu.Lock()
	gotSub := subCreated
	gotNacked := append([]string(nil), nacked...)
	gotExtended := append([]string(nil), extended...)
	gotAcked := append([]string(nil), acked...)
	mu.Unlock()

	if !gotSub {
		t.Fatalf("expected subscription creation call")
	}
	if len(gotNacked) != 1 || gotNacked[0] != "batch-001" {
		t.Fatalf("expected 1 NACK for batch-001, got %v", gotNacked)
	}
	if len(gotExtended) == 0 {
		t.Fatalf("expected at least 1 lease EXTEND during slow processing, got 0")
	}
	if len(gotAcked) != 1 || gotAcked[0] != "batch-001-redeliv" {
		t.Fatalf("expected 1 ACK for batch-001-redeliv, got %v", gotAcked)
	}
	if st.SkippedEcho < 2 { // 1 echo skipped on failed attempt + 1 on redelivered attempt
		t.Fatalf("expected echo-loop records skipped, got SkippedEcho=%d", st.SkippedEcho)
	}

	sink.mu.Lock()
	gotLogs := len(sink.logs)
	gotSpans := len(sink.spans)
	for _, lg := range sink.logs {
		if strings.Contains(lg.Body, "echoed mirror") {
			t.Fatalf("echoed k2-mirror record was NOT skipped: %+v", lg)
		}
	}
	sink.mu.Unlock()
	if gotLogs != 2 || gotSpans != 1 {
		t.Fatalf("expected 2 logs (NDJSON + Syslog) and 1 OTLP span, got logs=%d spans=%d", gotLogs, gotSpans)
	}

	// Part B: Verify Quota-Aware Backoff (ErrQuotaExceeded -> NACK once + sleep QuotaBackoff, no tight loop).
	metaStore, err := meta.Open(filepath.Join(t.TempDir(), "quota.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	defer func() { _ = metaStore.Close() }()

	qCfg := config.Default()
	qCfg.TenantDiskQuotaBytes = 100 // tiny quota already exceeded
	tenSvc := tenant.NewService(metaStore, qCfg)
	if err := metaStore.RegisterSegment(ctx, model.SegmentMeta{
		ID: "seg-full", TenantID: "tenant-quota", Signal: model.SignalLogs, SizeBytes: 200,
	}); err != nil {
		t.Fatalf("RegisterSegment: %v", err)
	}

	mu.Lock()
	batches = []queuedBatch{{
		id: "batch-quota",
		records: []ingest.K2Record{{
			TimestampMS: nowMS,
			Content:     b64(`{"service":"checkout-api","message":"over quota event"}`),
		}},
	}}
	nacked = nil
	mu.Unlock()

	qSink := &mockK2Sink{}
	qConsumer, err := ingest.NewK2Consumer(ingest.K2Config{
		StreamID:       "0123456789abcdef0123456789abcdef",
		Endpoint:       srv.URL,
		AllowPrivate:   true,
		Token:          "cf-k2-test-token",
		TenantID:       "tenant-quota",
		PollMinBackoff: 5 * time.Millisecond,
		PollMaxBackoff: 10 * time.Millisecond,
		QuotaBackoff:   250 * time.Millisecond,
	}, qSink, tenSvc, metaStore)
	if err != nil {
		t.Fatalf("NewK2Consumer quota: %v", err)
	}
	qCtx, qCancel := context.WithTimeout(ctx, 180*time.Millisecond)
	defer qCancel()
	_ = qConsumer.Run(qCtx)

	qStats := qConsumer.Stats()
	if qStats.QuotaBackoffs != 1 || qStats.NackedBatches != 1 || qStats.AckedBatches != 0 {
		t.Fatalf("expected exactly 1 quota backoff + 1 nack (no tight loop), got %+v", qStats)
	}

	// Part C: Verify K2Producer stamps X-Siembox-Origin: k2-mirror and retries retryable 10211.
	prod, err := ingest.NewK2Producer(ingest.K2Config{
		StreamID:      "0123456789abcdef0123456789abcdef",
		Endpoint:      srv.URL,
		AllowPrivate:  true,
		Token:         "cf-k2-test-token",
		MirrorSignals: []string{"signals"},
	})
	if err != nil {
		t.Fatalf("NewK2Producer: %v", err)
	}
	pCtx, pCancel := context.WithCancel(ctx)
	var pWG sync.WaitGroup
	pWG.Add(1)
	go func() {
		defer pWG.Done()
		prod.Run(pCtx)
	}()
	prod.Enqueue("tenant-k2", "logs", map[string]string{"msg": "filtered out"})
	prod.Enqueue("tenant-k2", "signals", map[string]string{"rule_id": "sigma-test"})
	time.Sleep(450 * time.Millisecond)
	pCancel()
	pWG.Wait()

	if prod.Sent() != 1 {
		t.Fatalf("expected 1 mirrored signal sent after 10211 retry, got %d", prod.Sent())
	}
	mu.Lock()
	gotProduced := append([]map[string]any(nil), produced...)
	mu.Unlock()
	if len(gotProduced) != 1 {
		t.Fatalf("expected 1 produced batch, got %d", len(gotProduced))
	}
	recs, _ := gotProduced[0]["records"].([]any)
	if len(recs) != 1 {
		t.Fatalf("expected 1 record in produced batch, got %v", gotProduced[0])
	}
	recMap, _ := recs[0].(map[string]any)
	hdrs, _ := recMap["headers"].(map[string]any)
	if hdrs[ingest.K2OriginHeader] != ingest.K2OriginMirrorValue {
		t.Fatalf("expected %s=%s header on produced record, got %v", ingest.K2OriginHeader, ingest.K2OriginMirrorValue, hdrs)
	}
}

func TestK2ProducerBase64BatchCapSuccessFalseAndSubscription10215Recovery(t *testing.T) {
	ctx := context.Background()

	var (
		mu              sync.Mutex
		maxRequestBytes int
		totalProduced   int
		subCreates      int
		consumeCalls    int
		acked           int
		failSuccess200  bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/produce":
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			if len(raw) > maxRequestBytes {
				maxRequestBytes = len(raw)
			}
			f200 := failSuccess200
			mu.Unlock()
			if f200 {
				_, _ = w.Write([]byte(`{"success":false}`))
				return
			}
			if len(raw) > 5*1024*1024 {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write([]byte(`{"success":false,"error":{"code":10206,"message":"The request exceeds 5 MB.","retryable":false}}`))
				return
			}
			var req struct {
				Records []json.RawMessage `json:"records"`
			}
			_ = json.Unmarshal(raw, &req)
			mu.Lock()
			totalProduced += len(req.Records)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/subscriptions":
			mu.Lock()
			subCreates++
			id := fmt.Sprintf("sub-%d", subCreates)
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"result":{"id":%q},"success":true,"errors":[],"messages":[]}`, id)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/consume"):
			mu.Lock()
			consumeCalls++
			c := consumeCalls
			mu.Unlock()
			if c == 1 {
				// Simulate deleted subscription (code 10215) -> consumer must re-create subscription.
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"result":null,"success":false,"errors":[{"code":10215,"message":"The subscription does not exist."}],"messages":[]}`))
				return
			}
			if strings.Contains(r.URL.Path, "/sub-2/consume") && c == 2 {
				b64 := base64.StdEncoding.EncodeToString([]byte(`{"service":"checkout-api","message":"recovered after 10215"}`))
				_, _ = fmt.Fprintf(w, `{"result":{"batch_id":"b-rec","leased_until_ms":%d,"records":[{"timestamp_ms":%d,"content":%q}]},"success":true,"errors":[],"messages":[]}`,
					time.Now().Add(5*time.Minute).UnixMilli(), time.Now().UnixMilli(), b64)
				return
			}
			_, _ = w.Write([]byte(`{"result":{"batch_id":null,"leased_until_ms":null,"records":[]},"success":true,"errors":[],"messages":[]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			mu.Lock()
			acked++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"result":{},"success":true,"errors":[],"messages":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Produce HTTP 200 with {"success":false} MUST return an error.
	mu.Lock()
	failSuccess200 = true
	mu.Unlock()
	cli, err := ingest.NewK2Client(ingest.K2Config{Endpoint: srv.URL, AllowPrivate: true, Token: "tok"})
	if err != nil {
		t.Fatalf("NewK2Client: %v", err)
	}
	if err := cli.Produce(ctx, []ingest.K2ProduceRecord{{Content: []byte("hi")}}); err == nil {
		t.Fatal("expected Produce to return error on HTTP 200 {\"success\":false}")
	}
	mu.Lock()
	failSuccess200 = false
	mu.Unlock()

	// 2. K2Producer with four ~950 KiB records (~3.8 MiB raw -> >5.06 MiB base64 JSON!) must split batches <= 5 MB.
	prod, err := ingest.NewK2Producer(ingest.K2Config{
		Endpoint:      srv.URL,
		AllowPrivate:  true,
		Token:         "tok",
		MirrorSignals: []string{"logs"},
	})
	if err != nil {
		t.Fatalf("NewK2Producer: %v", err)
	}
	pCtx, pCancel := context.WithCancel(ctx)
	var pWG sync.WaitGroup
	pWG.Add(1)
	go func() {
		defer pWG.Done()
		prod.Run(pCtx)
	}()
	bigVal := strings.Repeat("x", 950*1024)
	for i := 0; i < 4; i++ {
		prod.Enqueue("tenant-big", "logs", map[string]string{"payload": bigVal})
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if prod.Sent() >= 4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	pCancel()
	pWG.Wait()

	mu.Lock()
	gotMaxBytes := maxRequestBytes
	gotProduced := totalProduced
	mu.Unlock()
	if gotMaxBytes > 5*1024*1024 {
		t.Fatalf("K2Producer exceeded 5 MB K2 HTTP limit: maxRequestBytes=%d", gotMaxBytes)
	}
	if prod.Sent() != 4 || gotProduced != 4 {
		t.Fatalf("expected all 4 large records produced across split batches, sent=%d serverGot=%d", prod.Sent(), gotProduced)
	}

	// 3. K2Consumer receiving 10215 (subscription missing) must re-create subscription and consume.
	sink := &mockK2Sink{}
	cons, err := ingest.NewK2Consumer(ingest.K2Config{
		Endpoint:       srv.URL,
		AllowPrivate:   true,
		StreamID:       "stream-10215",
		Token:          "tok",
		TenantID:       "tenant-10215",
		PollMinBackoff: 5 * time.Millisecond,
		PollMaxBackoff: 15 * time.Millisecond,
	}, sink, nil, nil)
	if err != nil {
		t.Fatalf("NewK2Consumer: %v", err)
	}
	cCtx, cCancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cCancel()
	_ = cons.Run(cCtx)

	mu.Lock()
	gotCreates := subCreates
	gotAcked := acked
	mu.Unlock()
	if gotCreates < 2 || gotAcked < 1 {
		t.Fatalf("expected consumer to re-create subscription on 10215 and ack batch, creates=%d acked=%d", gotCreates, gotAcked)
	}
}
