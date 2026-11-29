package ingest_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

type noopSink struct{}

func (noopSink) IngestLogs(context.Context, string, []model.LogRecord) error     { return nil }
func (noopSink) IngestSpans(context.Context, string, []model.SpanRecord) error   { return nil }
func (noopSink) IngestMetrics(context.Context, string, []model.MetricPoint) error { return nil }

func setupBenchAuth(b *testing.B, numSegments int) (*tenant.Service, *meta.Store, string, string) {
	b.Helper()
	ctx := context.Background()
	st, err := meta.Open(filepath.Join(b.TempDir(), "meta.db"))
	if err != nil {
		b.Fatalf("meta.Open: %v", err)
	}
	b.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	cfg.TenantIngestBytesPerSec = 1 << 40
	cfg.TenantIngestBurstBytes = 1 << 40
	svc := tenant.NewService(st, cfg)
	ten, err := svc.CreateTenant(ctx, "bench-org", "Bench Org")
	if err != nil {
		b.Fatalf("CreateTenant: %v", err)
	}
	ingKey, _, err := svc.CreateAPIKey(ctx, ten.ID, "ingest", tenant.ScopeIngest)
	if err != nil {
		b.Fatalf("CreateAPIKey: %v", err)
	}

	// Register N segments so SQLite TenantStorageBytes scan cost is realistic
	baseTS := int64(1_700_000_000_000_000_000)
	for i := 0; i < numSegments; i++ {
		if err := st.RegisterSegment(ctx, model.SegmentMeta{
			ID:        fmt.Sprintf("seg-%04d", i),
			TenantID:  ten.ID,
			Signal:    model.SignalLogs,
			Level:     0,
			MinTS:     baseTS + int64(i*1000),
			MaxTS:     baseTS + int64(i*1000+500),
			MinSeq:    uint64(i*100 + 1),
			MaxSeq:    uint64((i + 1) * 100),
			RowCount:  100,
			SizeBytes: 65536,
			ObjectKey: fmt.Sprintf("seg/%d.parquet", i),
			IndexKey:  fmt.Sprintf("seg/%d.sbidx", i),
		}); err != nil {
			b.Fatalf("RegisterSegment: %v", err)
		}
	}

	return svc, st, ten.ID, ingKey
}

func makeOTLPLogsPayload(b *testing.B, count int) []byte {
	b.Helper()
	nowNS := uint64(1_700_000_000_000_000_000)
	recs := make([]*logspb.LogRecord, count)
	for i := 0; i < count; i++ {
		recs[i] = &logspb.LogRecord{
			TimeUnixNano:   nowNS + uint64(i)*1000,
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			SeverityText:   "INFO",
			TraceId:        []byte{0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36},
			SpanId:         []byte{0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7},
			Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "GET /api/v1/health 200 OK"}},
			Attributes: []*commonpb.KeyValue{
				{Key: "src_ip", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "198.51.100.10"}}},
				{Key: "http.status_code", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: 200}}},
			},
		}
	}
	req := &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource: &resourcepb.Resource{
				Attributes: []*commonpb.KeyValue{
					{Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "api-gateway"}}},
					{Key: "host.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "node-01"}}},
				},
			},
			ScopeLogs: []*logspb.ScopeLogs{{
				Scope:      &commonpb.InstrumentationScope{Name: "otel", Version: "1.0"},
				LogRecords: recs,
			}},
		}},
	}
	raw, err := proto.Marshal(req)
	if err != nil {
		b.Fatalf("proto.Marshal: %v", err)
	}
	return raw
}

func BenchmarkOTLPHTTPLogsProtobufZstd(b *testing.B) {
	svc, st, _, key := setupBenchAuth(b, 50)
	h := ingest.NewOTLPHTTPHandler(noopSink{}, svc, st)
	rawPB := makeOTLPLogsPayload(b, 50)

	var zbuf bytes.Buffer
	zw, _ := zstd.NewWriter(&zbuf)
	_, _ = zw.Write(rawPB)
	_ = zw.Close()
	compressed := zbuf.Bytes()
	authHdr := "Bearer " + key

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(compressed))
		req.ContentLength = int64(len(compressed))
		req.Header.Set("Authorization", authHdr)
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.Header.Set("Content-Encoding", "zstd")
		rec := httptest.NewRecorder()
		h.HandleLogs(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkOTLPHTTPLogsProtobufGzip(b *testing.B) {
	svc, st, _, key := setupBenchAuth(b, 50)
	h := ingest.NewOTLPHTTPHandler(noopSink{}, svc, st)
	rawPB := makeOTLPLogsPayload(b, 50)

	var gbuf bytes.Buffer
	gw := gzip.NewWriter(&gbuf)
	_, _ = gw.Write(rawPB)
	_ = gw.Close()
	compressed := gbuf.Bytes()
	authHdr := "Bearer " + key

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(compressed))
		req.ContentLength = int64(len(compressed))
		req.Header.Set("Authorization", authHdr)
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.HandleLogs(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkOTLPHTTPTracesJSON(b *testing.B) {
	svc, st, _, key := setupBenchAuth(b, 50)
	h := ingest.NewOTLPHTTPHandler(noopSink{}, svc, st)
	body := []byte(`{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"api-gw"}}]},"scopeSpans":[{"spans":[{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7","parentSpanId":"1111222233334444","name":"GET /health","kind":2,"startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000010000000","status":{"code":1}}]}]}]}`)
	authHdr := "Bearer " + key

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/traces", bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Set("Authorization", authHdr)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.HandleTraces(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkOTLPGRPCLogs(b *testing.B) {
	svc, st, _, key := setupBenchAuth(b, 50)
	srv := ingest.NewOTLPGRPCServer(noopSink{}, svc, st)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("net.Listen: %v", err)
	}
	go func() { _ = srv.Serve(lis) }()
	b.Cleanup(func() { srv.Stop() })

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		b.Fatalf("grpc.NewClient: %v", err)
	}
	b.Cleanup(func() { _ = conn.Close() })

	client := collogspb.NewLogsServiceClient(conn)
	var req collogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(makeOTLPLogsPayload(b, 50), &req); err != nil {
		b.Fatalf("proto.Unmarshal: %v", err)
	}
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+key))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := client.Export(ctx, &req); err != nil {
			b.Fatalf("Export: %v", err)
		}
	}
}

func BenchmarkParseSyslogBatch(b *testing.B) {
	lines := []string{
		`<34>1 2026-11-29T12:00:00Z host-01 sshd 1234 ID47 - Failed password for invalid user admin from 198.51.100.10 port 51234 ssh2`,
		`<134>Nov 29 12:00:01 web-01 nginx: 198.51.100.10 - - "GET /index.html HTTP/1.1" 200 1024`,
		`Nov 29 12:00:02 app-01 worker: job completed`,
	}
	now := time.Now().UTC()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, l := range lines {
			_ = ingest.ParseSyslog("t1", l, now)
		}
	}
}
