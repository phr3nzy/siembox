package ingest_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type memSink struct {
	mu      sync.Mutex
	logs    []model.LogRecord
	spans   []model.SpanRecord
	metrics []model.MetricPoint
}

func (s *memSink) IngestLogs(_ context.Context, tenantID string, rows []model.LogRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		s.logs = append(s.logs, r)
	}
	return nil
}

func (s *memSink) IngestSpans(_ context.Context, tenantID string, rows []model.SpanRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		s.spans = append(s.spans, r)
	}
	return nil
}

func (s *memSink) IngestMetrics(_ context.Context, tenantID string, rows []model.MetricPoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		s.metrics = append(s.metrics, r)
	}
	return nil
}

func (s *memSink) snapshot() ([]model.LogRecord, []model.SpanRecord, []model.MetricPoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	logs := append([]model.LogRecord(nil), s.logs...)
	spans := append([]model.SpanRecord(nil), s.spans...)
	metrics := append([]model.MetricPoint(nil), s.metrics...)
	return logs, spans, metrics
}

type testAuthFixture struct {
	tenants   *tenant.Service
	meta      *meta.Store
	tenantID  string
	ingestKey string
	queryKey  string
	demoKey   string
}

func setupIngestAuth(t *testing.T, modifyCfg func(*config.Config)) testAuthFixture {
	t.Helper()
	ctx := context.Background()
	st, err := meta.Open(filepath.Join(t.TempDir(), "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	if modifyCfg != nil {
		modifyCfg(cfg)
	}
	svc := tenant.NewService(st, cfg)
	ten, err := svc.CreateTenant(ctx, "acme", "Acme Corp")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	ingKey, _, err := svc.CreateAPIKey(ctx, ten.ID, "ingest", tenant.ScopeIngest)
	if err != nil {
		t.Fatalf("CreateAPIKey(ingest): %v", err)
	}
	qryKey, _, err := svc.CreateAPIKey(ctx, ten.ID, "query", tenant.ScopeQuery)
	if err != nil {
		t.Fatalf("CreateAPIKey(query): %v", err)
	}
	if _, err := svc.BootstrapDemoWorkspace(ctx); err != nil {
		t.Fatalf("BootstrapDemoWorkspace: %v", err)
	}
	return testAuthFixture{
		tenants:   svc,
		meta:      st,
		tenantID:  ten.ID,
		ingestKey: ingKey,
		queryKey:  qryKey,
		demoKey:   tenant.DemoPublicAPIKey,
	}
}

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func kvStr(k, v string) *commonpb.KeyValue {
	return &commonpb.KeyValue{
		Key:   k,
		Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}},
	}
}

func kvInt(k string, v int64) *commonpb.KeyValue {
	return &commonpb.KeyValue{
		Key:   k,
		Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: v}},
	}
}

func TestOTLPHTTPProtobufAndJSONRoundtrip(t *testing.T) {
	fix := setupIngestAuth(t, nil)
	sink := &memSink{}
	h := ingest.NewOTLPHTTPHandler(sink, fix.tenants, fix.meta)

	traceHex := "4bf92f3577b34da6a3ce929d0e0e4736"
	spanHex := "00f067aa0ba902b7"
	parentHex := "1111222233334444"
	nowNS := uint64(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC).UnixNano())

	// 1. Logs via Protobuf + gzip compression
	logsReq := &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource: &resourcepb.Resource{
				Attributes: []*commonpb.KeyValue{
					kvStr("service.name", "auth-service"),
					kvStr("host.name", "prod-auth-01"),
					kvStr("deployment.environment", "prod"),
				},
			},
			ScopeLogs: []*logspb.ScopeLogs{{
				Scope: &commonpb.InstrumentationScope{Name: "auth.logger", Version: "1.2.0"},
				LogRecords: []*logspb.LogRecord{{
					TimeUnixNano:   nowNS,
					SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_ERROR,
					SeverityText:   "ERROR",
					TraceId:        mustHexBytes(t, traceHex),
					SpanId:         mustHexBytes(t, spanHex),
					Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "token signature invalid"}},
					Attributes:     []*commonpb.KeyValue{kvStr("src_ip", "198.51.100.25"), kvInt("retry_count", 2)},
				}},
			}},
		}},
	}
	rawLogsPB, err := proto.Marshal(logsReq)
	if err != nil {
		t.Fatalf("proto.Marshal logs: %v", err)
	}
	var gzBuf bytes.Buffer
	gzW := gzip.NewWriter(&gzBuf)
	if _, err := gzW.Write(rawLogsPB); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	_ = gzW.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/logs", &gzBuf)
	req.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.HandleLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HandleLogs protobuf+gzip status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Traces via OTLP/JSON (both protojson and standard OTLP hex traceId/spanId) + zstd compression
	otlpTraceJSON := fmt.Sprintf(`{
		"resourceSpans": [{
			"resource": {
				"attributes": [
					{"key": "service.name", "value": {"stringValue": "api-gateway"}},
					{"key": "host.name", "value": {"stringValue": "edge-gw-01"}}
				]
			},
			"scopeSpans": [{
				"spans": [{
					"traceId": %q,
					"spanId": %q,
					"parentSpanId": %q,
					"name": "POST /api/v1/checkout",
					"kind": 2,
					"startTimeUnixNano": "%d",
					"endTimeUnixNano": "%d",
					"attributes": [
						{"key": "http.status_code", "value": {"intValue": "500"}}
					],
					"events": [{
						"timeUnixNano": "%d",
						"name": "exception",
						"attributes": [{"key": "exception.type", "value": {"stringValue": "SQLException"}}]
					}],
					"status": {"code": 2, "message": "pq: syntax error"}
				}]
			}]
		}]
	}`, traceHex, spanHex, parentHex, nowNS, nowNS+45_000_000, nowNS+20_000_000)

	var zstdBuf bytes.Buffer
	zw, err := zstd.NewWriter(&zstdBuf)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	if _, err := zw.Write([]byte(otlpTraceJSON)); err != nil {
		t.Fatalf("zstd write: %v", err)
	}
	_ = zw.Close()

	reqTrace := httptest.NewRequest(http.MethodPost, "/v1/traces", &zstdBuf)
	reqTrace.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	reqTrace.Header.Set("Content-Type", "application/json")
	reqTrace.Header.Set("Content-Encoding", "zstd")
	recTrace := httptest.NewRecorder()
	h.HandleTraces(recTrace, reqTrace)
	if recTrace.Code != http.StatusOK {
		t.Fatalf("HandleTraces json+zstd status=%d body=%s", recTrace.Code, recTrace.Body.String())
	}

	// 3. Metrics via protojson with histogram + exemplar
	sumVal := 240.5
	metricsReq := &colmetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricspb.ResourceMetrics{{
			Resource: &resourcepb.Resource{
				Attributes: []*commonpb.KeyValue{
					kvStr("service.name", "payments-db"),
					kvStr("host.name", "db-01"),
				},
			},
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Metrics: []*metricspb.Metric{{
					Name: "http.server.duration_ms",
					Data: &metricspb.Metric_Histogram{
						Histogram: &metricspb.Histogram{
							DataPoints: []*metricspb.HistogramDataPoint{{
								TimeUnixNano:   nowNS,
								Count:          3,
								Sum:            &sumVal,
								ExplicitBounds: []float64{10, 50, 100, 500},
								BucketCounts:   []uint64{1, 1, 0, 1, 0},
								Attributes:     []*commonpb.KeyValue{kvStr("route", "/charge")},
								Exemplars: []*metricspb.Exemplar{{
									TimeUnixNano: nowNS,
									TraceId:      mustHexBytes(t, traceHex),
									SpanId:       mustHexBytes(t, spanHex),
									Value:        &metricspb.Exemplar_AsDouble{AsDouble: 215.0},
								}},
							}},
						},
					},
				}},
			}},
		}},
	}
	rawMetricsJSON, err := protojson.Marshal(metricsReq)
	if err != nil {
		t.Fatalf("protojson.Marshal metrics: %v", err)
	}
	reqMetrics := httptest.NewRequest(http.MethodPost, "/v1/metrics", bytes.NewReader(rawMetricsJSON))
	reqMetrics.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	reqMetrics.Header.Set("Content-Type", "application/json")
	recMetrics := httptest.NewRecorder()
	h.HandleMetrics(recMetrics, reqMetrics)
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("HandleMetrics json status=%d body=%s", recMetrics.Code, recMetrics.Body.String())
	}

	logs, spans, metrics := sink.snapshot()
	if len(logs) != 1 {
		t.Fatalf("got %d logs, want 1", len(logs))
	}
	if logs[0].TenantID != fix.tenantID || logs[0].Service != "auth-service" || logs[0].Host != "prod-auth-01" {
		t.Fatalf("unexpected log metadata: %+v", logs[0])
	}
	if logs[0].TraceID != traceHex || logs[0].SpanID != spanHex || logs[0].Attrs["src_ip"] != "198.51.100.25" || logs[0].Attrs["deployment.environment"] != "prod" {
		t.Fatalf("unexpected log trace/attrs: %+v", logs[0])
	}

	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	if spans[0].TraceID != traceHex || spans[0].SpanID != spanHex || spans[0].ParentSpanID != parentHex {
		t.Fatalf("unexpected span IDs: %+v", spans[0])
	}
	if spans[0].Service != "api-gateway" || spans[0].Host != "edge-gw-01" || spans[0].DurationNS != 45_000_000 || spans[0].StatusCode != "ERROR" {
		t.Fatalf("unexpected span fields: %+v", spans[0])
	}
	if len(spans[0].Events) != 1 || spans[0].Events[0].Name != "exception" {
		t.Fatalf("unexpected span events: %+v", spans[0].Events)
	}

	if len(metrics) != 1 {
		t.Fatalf("got %d metrics, want 1", len(metrics))
	}
	if metrics[0].Kind != model.MetricKindHistogram || metrics[0].ExemplarTraceID != traceHex || metrics[0].ExemplarSpanID != spanHex {
		t.Fatalf("unexpected metric point: %+v", metrics[0])
	}
}

func TestOTLPHTTPAuthScopeQuotaAndDecompressionBomb(t *testing.T) {
	if ingest.MaxIngestBodyBytes != 16<<20 {
		t.Fatalf("MaxIngestBodyBytes = %d, want %d", ingest.MaxIngestBodyBytes, 16<<20)
	}

	fix := setupIngestAuth(t, nil)
	sink := &memSink{}
	h := ingest.NewOTLPHTTPHandler(sink, fix.tenants, fix.meta)

	// 1. Missing or invalid token -> 401
	for _, hdr := range []string{"", "Bearer invalid_token_1234567890"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/logs", strings.NewReader(`{}`))
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.HandleLogs(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth=%q: got status %d, want 401", hdr, rec.Code)
		}
	}

	// 2. Query-only and ReadOnlyDemo keys -> 403 Forbidden
	for _, key := range []string{fix.queryKey, fix.demoKey} {
		req := httptest.NewRequest(http.MethodPost, "/v1/logs", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.HandleLogs(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("non-ingest key: got status %d, want 403", rec.Code)
		}
	}

	// 3. Raw uncompressed body > 16 MiB -> 413 Request Entity Too Large
	oversizedRaw := bytes.Repeat([]byte("a"), ingest.MaxIngestBodyBytes+1024)
	reqRaw := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(oversizedRaw))
	reqRaw.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	reqRaw.Header.Set("Content-Type", "application/x-protobuf")
	recRaw := httptest.NewRecorder()
	h.HandleLogs(recRaw, reqRaw)
	if recRaw.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized raw body: got status %d, want 413", recRaw.Code)
	}

	// 4. Review Focus #2: Gzip decompression bomb (< 30 KB wire size -> 20 MiB decompressed > 16 MiB) -> 413
	var bombGzip bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&bombGzip, gzip.BestCompression)
	if err != nil {
		t.Fatalf("gzip.NewWriterLevel: %v", err)
	}
	chunk := make([]byte, 1<<20) // 1 MiB of zeroes
	for range 20 {
		if _, err := gzw.Write(chunk); err != nil {
			t.Fatalf("gzip bomb write: %v", err)
		}
	}
	_ = gzw.Close()
	if bombGzip.Len() >= 1<<20 {
		t.Fatalf("expected tiny compressed gzip bomb, got %d bytes", bombGzip.Len())
	}

	reqBomb := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(bombGzip.Bytes()))
	reqBomb.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	reqBomb.Header.Set("Content-Type", "application/x-protobuf")
	reqBomb.Header.Set("Content-Encoding", "gzip")
	recBomb := httptest.NewRecorder()
	h.HandleLogs(recBomb, reqBomb)
	if recBomb.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("gzip decompression bomb: got status %d, want 413", recBomb.Code)
	}

	// 5. Zstd decompression bomb -> 413
	var bombZstd bytes.Buffer
	zsw, err := zstd.NewWriter(&bombZstd)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	for range 20 {
		if _, err := zsw.Write(chunk); err != nil {
			t.Fatalf("zstd bomb write: %v", err)
		}
	}
	_ = zsw.Close()

	reqZBomb := httptest.NewRequest(http.MethodPost, "/v1/traces", bytes.NewReader(bombZstd.Bytes()))
	reqZBomb.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	reqZBomb.Header.Set("Content-Type", "application/x-protobuf")
	reqZBomb.Header.Set("Content-Encoding", "zstd")
	recZBomb := httptest.NewRecorder()
	h.HandleTraces(recZBomb, reqZBomb)
	if recZBomb.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("zstd decompression bomb: got status %d, want 413", recZBomb.Code)
	}

	// 6. Quota enforcement via meta.Store segments
	quotaFix := setupIngestAuth(t, func(cfg *config.Config) {
		cfg.TenantDiskQuotaBytes = 500
	})
	if err := quotaFix.meta.RegisterSegment(context.Background(), model.SegmentMeta{
		ID:        "seg-full",
		TenantID:  quotaFix.tenantID,
		Signal:    model.SignalLogs,
		SizeBytes: 495,
		ObjectKey: "k",
		IndexKey:  "i",
	}); err != nil {
		t.Fatalf("RegisterSegment: %v", err)
	}
	qh := ingest.NewOTLPHTTPHandler(sink, quotaFix.tenants, quotaFix.meta)
	reqQuota := httptest.NewRequest(http.MethodPost, "/v1/logs", strings.NewReader(`{"resourceLogs":[]}`))
	reqQuota.Header.Set("Authorization", "Bearer "+quotaFix.ingestKey)
	reqQuota.Header.Set("Content-Type", "application/json")
	recQuota := httptest.NewRecorder()
	qh.HandleLogs(recQuota, reqQuota)
	if recQuota.Code != http.StatusInsufficientStorage && recQuota.Code != http.StatusTooManyRequests {
		t.Fatalf("quota exceeded: got status %d, want 507 or 429", recQuota.Code)
	}
}

func TestOTLPGRPCExportAndAuth(t *testing.T) {
	fix := setupIngestAuth(t, nil)
	sink := &memSink{}
	srv := ingest.NewOTLPGRPCServer(sink, fix.tenants, fix.meta)
	t.Cleanup(srv.Stop)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	go func() { _ = srv.Serve(lis) }()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	logsClient := collogspb.NewLogsServiceClient(conn)
	traceClient := coltracepb.NewTraceServiceClient(conn)
	metricsClient := colmetricspb.NewMetricsServiceClient(conn)

	// Unauthenticated -> Unauthenticated
	_, err = logsClient.Export(context.Background(), &collogspb.ExportLogsServiceRequest{})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}

	// Query key -> PermissionDenied
	qCtx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+fix.queryKey)
	_, err = logsClient.Export(qCtx, &collogspb.ExportLogsServiceRequest{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}

	// Valid ingest key -> exports logs, spans, and metrics
	ingCtx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+fix.ingestKey)
	traceHex := "0102030405060708090a0b0c0d0e0f10"
	spanHex := "0102030405060708"

	_, err = logsClient.Export(ingCtx, &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kvStr("service.name", "grpc-svc")}},
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: []*logspb.LogRecord{{
					TimeUnixNano: uint64(time.Now().UnixNano()),
					Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "hello grpc"}},
				}},
			}},
		}},
	})
	if err != nil {
		t.Fatalf("gRPC Logs Export: %v", err)
	}

	_, err = traceClient.Export(ingCtx, &coltracepb.ExportTraceServiceRequest{
		ResourceSpans: []*tracepb.ResourceSpans{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kvStr("service.name", "grpc-svc")}},
			ScopeSpans: []*tracepb.ScopeSpans{{
				Spans: []*tracepb.Span{{
					TraceId:           mustHexBytes(t, traceHex),
					SpanId:            mustHexBytes(t, spanHex),
					Name:              "CheckToken",
					StartTimeUnixNano: 1000,
					EndTimeUnixNano:   2500,
				}},
			}},
		}},
	})
	if err != nil {
		t.Fatalf("gRPC Trace Export: %v", err)
	}

	_, err = metricsClient.Export(ingCtx, &colmetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricspb.ResourceMetrics{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kvStr("service.name", "grpc-svc")}},
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Metrics: []*metricspb.Metric{{
					Name: "cpu.utilization",
					Data: &metricspb.Metric_Gauge{
						Gauge: &metricspb.Gauge{
							DataPoints: []*metricspb.NumberDataPoint{{
								TimeUnixNano: 3000,
								Value:        &metricspb.NumberDataPoint_AsDouble{AsDouble: 0.73},
							}},
						},
					},
				}},
			}},
		}},
	})
	if err != nil {
		t.Fatalf("gRPC Metrics Export: %v", err)
	}

	// Oversized >16MB gRPC request (raw and gzip-compressed bomb) -> ResourceExhausted
	bigBody := strings.Repeat("x", ingest.MaxIngestBodyBytes+4096)
	for _, opts := range [][]grpc.CallOption{
		{grpc.MaxCallSendMsgSize(ingest.MaxIngestBodyBytes * 2)},
		{grpc.MaxCallSendMsgSize(ingest.MaxIngestBodyBytes * 2), grpc.UseCompressor("gzip")},
	} {
		_, err = logsClient.Export(ingCtx, &collogspb.ExportLogsServiceRequest{
			ResourceLogs: []*logspb.ResourceLogs{{
				ScopeLogs: []*logspb.ScopeLogs{{
					LogRecords: []*logspb.LogRecord{{
						Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: bigBody}},
					}},
				}},
			}},
		}, opts...)
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("expected ResourceExhausted for >16MB gRPC message, got %v", err)
		}
	}

	logs, spans, metrics := sink.snapshot()
	if len(logs) != 1 || len(spans) != 1 || len(metrics) != 1 {
		t.Fatalf("expected 1 log, 1 span, 1 metric; got %d, %d, %d", len(logs), len(spans), len(metrics))
	}
}

func TestParseSyslogRFC5424RFC3164AndCEF(t *testing.T) {
	now := time.Date(2026, 11, 28, 15, 4, 5, 0, time.UTC)

	// RFC5424
	r5424 := ingest.ParseSyslog("ten-1", `<34>1 2026-11-28T14:30:00Z bastion-01 sshd 4122 ID99 [auth@32473 user="root" method="password"] Failed password for root from 198.51.100.7 port 52114 ssh2`, now)
	if r5424.TenantID != "ten-1" || r5424.Host != "bastion-01" || r5424.Service != "sshd" {
		t.Fatalf("RFC5424 unexpected header fields: %+v", r5424)
	}
	if r5424.Severity != "FATAL" || r5424.Attrs["user"] != "root" || !strings.Contains(r5424.Body, "Failed password for root") {
		t.Fatalf("RFC5424 unexpected severity/attrs/body: %+v", r5424)
	}

	// RFC3164
	r3164 := ingest.ParseSyslog("ten-1", `<131>Nov 28 14:31:10 web-02 nginx[889]: upstream timed out`, now)
	if r3164.Host != "web-02" || r3164.Service != "nginx" || r3164.Severity != "ERROR" || r3164.Body != "upstream timed out" {
		t.Fatalf("RFC3164 unexpected record: %+v", r3164)
	}

	// ArcSight CEF (with spaces inside multi-word value and key-value extraction)
	cefLine := `<134>Nov 28 14:32:00 fw-edge-01 CEF:0|ArcSight|ThreatManager|2.1|100|SSH Brute Force Blocked|8|src=198.51.100.7 suser=root act=blocked msg=Blocked repeated SSH attempts`
	rCEF := ingest.ParseSyslog("ten-1", cefLine, now)
	if rCEF.Host != "fw-edge-01" {
		t.Fatalf("CEF host = %q, want fw-edge-01", rCEF.Host)
	}
	if rCEF.Attrs["src"] != "198.51.100.7" || rCEF.Attrs["suser"] != "root" || rCEF.Attrs["act"] != "blocked" {
		t.Fatalf("CEF extension attrs mismatch: %+v", rCEF.Attrs)
	}
	if rCEF.Attrs["msg"] != "Blocked repeated SSH attempts" || rCEF.Severity != "ERROR" {
		t.Fatalf("CEF msg/severity mismatch: severity=%s attrs=%+v", rCEF.Severity, rCEF.Attrs)
	}
}

func TestSyslogAndNDJSONHTTPIncludingCloudflareLogpush(t *testing.T) {
	fix := setupIngestAuth(t, nil)
	sink := &memSink{}
	h := ingest.NewOTLPHTTPHandler(sink, fix.tenants, fix.meta)

	syslogBatch := strings.Join([]string{
		`<38>1 2026-11-28T12:00:01Z host-a sshd 100 - - Accepted publickey for deploy`,
		`CEF:0|Cloudflare|WAF|1.0|942100|SQL Injection Attack|9|src=203.0.113.9 suser=admin act=blocked`,
	}, "\n")
	reqSys := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/syslog", strings.NewReader(syslogBatch))
	reqSys.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	recSys := httptest.NewRecorder()
	h.HandleSyslogHTTP(recSys, reqSys)
	if recSys.Code != http.StatusOK {
		t.Fatalf("HandleSyslogHTTP status=%d body=%s", recSys.Code, recSys.Body.String())
	}

	ndjsonBatch := strings.Join([]string{
		`{"timestamp":"2026-11-28T12:01:00Z","service":"worker","host":"wrk-01","severity":"WARN","message":"queue lag high","queue":"emails"}`,
		`{"EdgeStartTimestamp":"2026-11-28T12:01:02Z","ClientIP":"203.0.113.44","ClientRequestHost":"app.siembox.com","ClientRequestMethod":"POST","ClientRequestURI":"/api/v1/auth/login","EdgeResponseStatus":403,"RayID":"8e99aa11bb22cc33","WAFAction":"block"}`,
	}, "\n")
	reqND := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/ndjson", strings.NewReader(ndjsonBatch))
	reqND.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	recND := httptest.NewRecorder()
	h.HandleNDJSONHTTP(recND, reqND)
	if recND.Code != http.StatusOK {
		t.Fatalf("HandleNDJSONHTTP status=%d body=%s", recND.Code, recND.Body.String())
	}

	logs, _, _ := sink.snapshot()
	if len(logs) != 4 {
		t.Fatalf("expected 4 total ingested logs, got %d", len(logs))
	}
	cfLog := logs[3]
	if cfLog.Attrs["src_ip"] != "203.0.113.44" ||
		cfLog.Attrs["http.host"] != "app.siembox.com" ||
		cfLog.Attrs["http.status_code"] != "403" ||
		cfLog.Attrs["cf.ray_id"] != "8e99aa11bb22cc33" ||
		cfLog.Attrs["cf.waf_action"] != "block" {
		t.Fatalf("Cloudflare Logpush semantic mapping mismatch: %+v", cfLog.Attrs)
	}
}

func TestOTLPJSONHexIDEdgeCases(t *testing.T) {
	fix := setupIngestAuth(t, nil)
	sink := &memSink{}
	h := ingest.NewOTLPHTTPHandler(sink, fix.tenants, fix.meta)

	// Trace with whitespace around colon, escaped inner "traceId" inside attribute string, and hex spanId/parentSpanId.
	traceHex := "4bf92f3577b34da6a3ce929d0e0e4736"
	spanHex := "00f067aa0ba902b7"
	parentHex := "1111222233334444"
	payload := fmt.Sprintf(`{
		"resourceSpans": [{
			"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "edge-gw"}}]},
			"scopeSpans": [{
				"spans": [{
					"traceId" : %q,
					"spanId": %q,
					"parentSpanId" : %q,
					"name": "GET /edge",
					"kind": 2,
					"startTimeUnixNano": "1700000000000000000",
					"endTimeUnixNano": "1700000000010000000",
					"attributes": [
						{"key": "raw_snippet", "value": {"stringValue": "{\"traceId\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"}}
					]
				}]
			}]
		}]
	}`, traceHex, spanHex, parentHex)

	req := httptest.NewRequest(http.MethodPost, "/v1/traces", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.HandleTraces(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HandleTraces status=%d body=%s", rec.Code, rec.Body.String())
	}

	_, spans, _ := sink.snapshot()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].TraceID != traceHex || spans[0].SpanID != spanHex || spans[0].ParentSpanID != parentHex {
		t.Fatalf("ID mismatch: got (%q, %q, %q)", spans[0].TraceID, spans[0].SpanID, spans[0].ParentSpanID)
	}
	if spans[0].Attrs["raw_snippet"] != `{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}` {
		t.Fatalf("escaped inner string mutated: %q", spans[0].Attrs["raw_snippet"])
	}
}

func TestStructuredNormalizationMultiCloudAndGenericJSON(t *testing.T) {
	fix := setupIngestAuth(t, nil)
	sink := &memSink{}
	h := ingest.NewOTLPHTTPHandler(sink, fix.tenants, fix.meta)

	ndjsonLines := strings.Join([]string{
		// 1. Numeric-level structured JSON audit event (level=50 -> ERROR)
		`{"level":50,"time":1764350000123,"pid":1,"hostname":"api-node-1","traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7","context":"AuthAudit","eventCategory":"identity","activityName":"org_role_updated","actorId":"usr_42","org_id":"org_7","role":"ADMIN","msg":"Admin role granted"}`,
		// 2. AWS WAFv2 Regional JSON
		`{"timestamp":1764350001000,"action":"BLOCK","terminatingRuleId":"RateLimitAuthBurst","terminatingRuleType":"RATE_BASED","webaclId":"arn:aws:wafv2:eu-west-1:123:regional/webacl/prod-api-waf/1","httpRequest":{"clientIp":"198.51.100.77","country":"DE","uri":"/v1/auth/otp/request","httpMethod":"POST"}}`,
		// 3. AWS EventBridge ECS Task State Change
		`{"source":"aws.ecs","detail-type":"ECS Task State Change","detail":{"clusterArn":"arn:aws:ecs:eu-west-1:123:cluster/acme-prod","group":"service:checkout-api","lastStatus":"STOPPED","stopCode":"EssentialContainerExited","stoppedReason":"Essential container in task exited"}}`,
		// 4. Falco CloudTrail JSON
		`{"rule":"AWS KMS Key Disable Or Delete","priority":"CRITICAL","source":"aws_cloudtrail","output":"KMS key disabled (event=DisableKey user=ops source_ip=203.0.113.5)","output_fields":{"ct.name":"DisableKey","ct.srcip":"203.0.113.5","ct.user":"ops"}}`,
	}, "\n")

	reqND := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/ndjson", strings.NewReader(ndjsonLines))
	reqND.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	recND := httptest.NewRecorder()
	h.HandleNDJSONHTTP(recND, reqND)
	if recND.Code != http.StatusOK {
		t.Fatalf("HandleNDJSONHTTP status=%d body=%s", recND.Code, recND.Body.String())
	}

	// 5. OTLP CloudWatch JSON body (no resource service.name, derived from cloudwatch.log.group.name)
	otlpCW := `{
		"resourceLogs": [{
			"resource": {"attributes": [{"key": "cloudwatch.log.group.name", "value": {"stringValue": "/aws/ecs/checkout-api"}}]},
			"scopeLogs": [{
				"logRecords": [{
					"timeUnixNano": "1764350005000000000",
					"body": {"stringValue": "{\"level\":40,\"activityName\":\"payment_failed\",\"org_id\":\"org_99\",\"traceId\":\"0102030405060708090a0b0c0d0e0f10\",\"msg\":\"Card declined\"}"}
				}]
			}]
		}]
	}`
	reqOTLP := httptest.NewRequest(http.MethodPost, "/v1/logs", strings.NewReader(otlpCW))
	reqOTLP.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	reqOTLP.Header.Set("Content-Type", "application/json")
	recOTLP := httptest.NewRecorder()
	h.HandleLogs(recOTLP, reqOTLP)
	if recOTLP.Code != http.StatusOK {
		t.Fatalf("HandleLogs status=%d body=%s", recOTLP.Code, recOTLP.Body.String())
	}

	logs, _, _ := sink.snapshot()
	if len(logs) != 5 {
		t.Fatalf("expected 5 normalized logs, got %d", len(logs))
	}

	// Verify numeric level 50 -> ERROR and generic structured audit promotions
	if logs[0].Severity != "ERROR" || logs[0].TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" ||
		logs[0].Attrs["activity_name"] != "org_role_updated" || logs[0].Attrs["user.name"] != "usr_42" {
		t.Fatalf("structured JSON audit normalization mismatch: %+v", logs[0])
	}
	// Verify AWS WAFv2 promotions
	if logs[1].Service != "aws-waf" || logs[1].Severity != "WARN" ||
		logs[1].Attrs["src_ip"] != "198.51.100.77" || logs[1].Attrs["aws.waf.action"] != "BLOCK" ||
		logs[1].Attrs["aws.waf.rule_id"] != "RateLimitAuthBurst" || logs[1].Attrs["http.target"] != "/v1/auth/otp/request" {
		t.Fatalf("AWS WAF normalization mismatch: %+v", logs[1])
	}
	// Verify ECS EventBridge promotions
	if logs[2].Service != "checkout-api" || logs[2].Severity != "ERROR" ||
		logs[2].Attrs["ecs.stop_code"] != "EssentialContainerExited" {
		t.Fatalf("ECS normalization mismatch: %+v", logs[2])
	}
	// Verify Falco CloudTrail promotions
	if logs[3].Service != "falco-cloudtrail" || logs[3].Severity != "FATAL" ||
		logs[3].Attrs["cloud.event_name"] != "DisableKey" || logs[3].Attrs["src_ip"] != "203.0.113.5" ||
		logs[3].Attrs["falco.rule"] != "AWS KMS Key Disable Or Delete" {
		t.Fatalf("Falco CloudTrail normalization mismatch: %+v", logs[3])
	}
	// Verify OTLP CloudWatch JSON body promotions + log group service derivation
	if logs[4].Service != "checkout-api" || logs[4].Severity != "WARN" ||
		logs[4].TraceID != "0102030405060708090a0b0c0d0e0f10" || logs[4].Attrs["activity_name"] != "payment_failed" {
		t.Fatalf("OTLP CloudWatch JSON body normalization mismatch: %+v", logs[4])
	}

	// 6. Verify generic HTTP structured req / res / err objects (including ::ffff: IPv4-mapped remoteAddress)
	httpJSON := `{"level":50,"time":1764350010000,"hostname":"api-node-2","req":{"id":"req-99","method":"POST","url":"/v1/auth/login","remoteAddress":"::ffff:198.51.100.44","headers":{"host":"api.acme-shop.example","user-agent":"sqlmap/1.8","x-forwarded-for":"203.0.113.88, 10.0.1.5"}},"res":{"statusCode":401},"err":{"type":"UnauthorizedException","message":"JsonWebTokenError: invalid signature"},"msg":"request errored"}`
	reqHTTP := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/ndjson", strings.NewReader(httpJSON))
	reqHTTP.Header.Set("Authorization", "Bearer "+fix.ingestKey)
	recHTTP := httptest.NewRecorder()
	h.HandleNDJSONHTTP(recHTTP, reqHTTP)
	if recHTTP.Code != http.StatusOK {
		t.Fatalf("HandleNDJSONHTTP structured HTTP status=%d body=%s", recHTTP.Code, recHTTP.Body.String())
	}
	logsAfter, _, _ := sink.snapshot()
	if len(logsAfter) != 6 {
		t.Fatalf("expected 6 logs after structured HTTP ingest, got %d", len(logsAfter))
	}
	pl := logsAfter[5]
	if pl.Attrs["http.method"] != "POST" ||
		pl.Attrs["http.target"] != "/v1/auth/login" ||
		pl.Attrs["http.status_code"] != "401" ||
		pl.Attrs["http.user_agent"] != "sqlmap/1.8" ||
		pl.Attrs["src_ip"] != "203.0.113.88" ||
		pl.Attrs["correlation_id"] != "req-99" ||
		pl.Attrs["error.type"] != "UnauthorizedException" ||
		!strings.Contains(pl.Body, "JsonWebTokenError: invalid signature") {
		t.Fatalf("structured HTTP req/res/err normalization mismatch: %+v", pl)
	}
}

type panicOnceSink struct {
	memSink
	panicNext atomic.Bool
}

func (p *panicOnceSink) IngestLogs(ctx context.Context, tenantID string, rows []model.LogRecord) error {
	if p.panicNext.CompareAndSwap(true, false) {
		panic("injected sink panic")
	}
	return p.memSink.IngestLogs(ctx, tenantID, rows)
}

func TestOTLPGRPCPanicRecoveryInterceptor(t *testing.T) {
	fix := setupIngestAuth(t, nil)
	sink := &panicOnceSink{}
	sink.panicNext.Store(true)

	srv := ingest.NewOTLPGRPCServer(sink, fix.tenants, fix.meta)
	t.Cleanup(srv.Stop)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	go func() { _ = srv.Serve(lis) }()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	logsClient := collogspb.NewLogsServiceClient(conn)
	ingCtx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+fix.ingestKey)
	req := &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kvStr("service.name", "grpc-panic-svc")}},
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: []*logspb.LogRecord{{
					TimeUnixNano: uint64(time.Now().UnixNano()),
					Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "test log"}},
				}},
			}},
		}},
	}

	_, err = logsClient.Export(ingCtx, req)
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal after recovered panic, got %v", err)
	}

	// Subsequent RPC on the same server/connection must succeed cleanly.
	if _, err := logsClient.Export(ingCtx, req); err != nil {
		t.Fatalf("expected Export to succeed after panic recovery, got %v", err)
	}
	logs, _, _ := sink.snapshot()
	if len(logs) != 1 {
		t.Fatalf("expected 1 log ingested after recovery, got %d", len(logs))
	}
}

type failingGRPCSink struct {
	memSink
	errMu   sync.Mutex
	failErr error
}

func (f *failingGRPCSink) setErr(err error) {
	f.errMu.Lock()
	f.failErr = err
	f.errMu.Unlock()
}

func (f *failingGRPCSink) currentErr() error {
	f.errMu.Lock()
	defer f.errMu.Unlock()
	return f.failErr
}

func (f *failingGRPCSink) IngestLogs(ctx context.Context, tenantID string, rows []model.LogRecord) error {
	if err := f.currentErr(); err != nil {
		return err
	}
	return f.memSink.IngestLogs(ctx, tenantID, rows)
}

func (f *failingGRPCSink) IngestSpans(ctx context.Context, tenantID string, rows []model.SpanRecord) error {
	if err := f.currentErr(); err != nil {
		return err
	}
	return f.memSink.IngestSpans(ctx, tenantID, rows)
}

func (f *failingGRPCSink) IngestMetrics(ctx context.Context, tenantID string, rows []model.MetricPoint) error {
	if err := f.currentErr(); err != nil {
		return err
	}
	return f.memSink.IngestMetrics(ctx, tenantID, rows)
}

type grpcBackpressureErr string

func (e grpcBackpressureErr) Error() string      { return string(e) }
func (e grpcBackpressureErr) Backpressure() bool { return true }

func TestOTLPGRPCBackpressureReturnsResourceExhausted(t *testing.T) {
	fix := setupIngestAuth(t, nil)
	sink := &failingGRPCSink{}

	srv := ingest.NewOTLPGRPCServer(sink, fix.tenants, fix.meta)
	t.Cleanup(srv.Stop)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	go func() { _ = srv.Serve(lis) }()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	logsClient := collogspb.NewLogsServiceClient(conn)
	traceClient := coltracepb.NewTraceServiceClient(conn)
	metricsClient := colmetricspb.NewMetricsServiceClient(conn)
	ingCtx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+fix.ingestKey)
	nowNS := uint64(time.Now().UnixNano())

	logsReq := &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kvStr("service.name", "grpc-bp-svc")}},
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: []*logspb.LogRecord{{
					TimeUnixNano: nowNS,
					Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "bp log"}},
				}},
			}},
		}},
	}
	traceReq := &coltracepb.ExportTraceServiceRequest{
		ResourceSpans: []*tracepb.ResourceSpans{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kvStr("service.name", "grpc-bp-svc")}},
			ScopeSpans: []*tracepb.ScopeSpans{{
				Spans: []*tracepb.Span{{
					TraceId:           mustHexBytes(t, "4bf92f3577b34da6a3ce929d0e0e4736"),
					SpanId:            mustHexBytes(t, "00f067aa0ba902b7"),
					Name:              "GET /bp",
					StartTimeUnixNano: nowNS,
					EndTimeUnixNano:   nowNS + 1_000_000,
				}},
			}},
		}},
	}
	metricsReq := &colmetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricspb.ResourceMetrics{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kvStr("service.name", "grpc-bp-svc")}},
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Metrics: []*metricspb.Metric{{
					Name: "bp_counter",
					Data: &metricspb.Metric_Gauge{
						Gauge: &metricspb.Gauge{
							DataPoints: []*metricspb.NumberDataPoint{{
								TimeUnixNano: nowNS,
								Value:        &metricspb.NumberDataPoint_AsDouble{AsDouble: 1},
							}},
						},
					},
				}},
			}},
		}},
	}

	// 1. Interface-based Backpressure() bool (without "backpressure" in message) -> ResourceExhausted
	sink.setErr(fmt.Errorf("wrapped: %w", grpcBackpressureErr("l0 queue saturated")))
	if _, err := logsClient.Export(ingCtx, logsReq); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("logs Export expected ResourceExhausted, got %v (%v)", status.Code(err), err)
	}
	if _, err := traceClient.Export(ingCtx, traceReq); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("trace Export expected ResourceExhausted, got %v (%v)", status.Code(err), err)
	}
	if _, err := metricsClient.Export(ingCtx, metricsReq); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("metrics Export expected ResourceExhausted, got %v (%v)", status.Code(err), err)
	}

	// 2. Substring "backpressure" -> ResourceExhausted
	sink.setErr(errors.New("engine: l0 buffer backpressure limit exceeded"))
	if _, err := logsClient.Export(ingCtx, logsReq); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("logs Export substring expected ResourceExhausted, got %v (%v)", status.Code(err), err)
	}

	// 3. Non-backpressure error -> Internal
	sink.setErr(errors.New("disk i/o failure"))
	if _, err := logsClient.Export(ingCtx, logsReq); status.Code(err) != codes.Internal {
		t.Fatalf("logs Export generic error expected Internal, got %v (%v)", status.Code(err), err)
	}
}
