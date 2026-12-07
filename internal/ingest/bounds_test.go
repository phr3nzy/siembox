package ingest_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/model"
)

type backpressureSink struct{}

func (backpressureSink) IngestLogs(context.Context, string, []model.LogRecord) error {
	return errors.New("engine: l0 buffer backpressure exceeded")
}
func (backpressureSink) IngestSpans(context.Context, string, []model.SpanRecord) error {
	return errors.New("engine: l0 buffer backpressure exceeded")
}
func (backpressureSink) IngestMetrics(context.Context, string, []model.MetricPoint) error {
	return errors.New("engine: l0 buffer backpressure exceeded")
}

func TestSyslogBatchCapNDJSONDepthCapAndBackpressure429(t *testing.T) {
	// 1. HandleSyslogHTTP enforces maxBatchEvents = 50,000.
	syslogH := ingest.NewSyslogHandler(nil, nil, nil)
	var sb strings.Builder
	for i := 0; i < 50_005; i++ {
		sb.WriteString("<14>1 2026-12-07T00:00:00Z h s - - - m\n")
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/syslog", strings.NewReader(sb.String()))
	rec := httptest.NewRecorder()
	syslogH.HandleSyslogHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on >50000 syslog batch, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. ParseNDJSONLine caps flattenJSONMap nesting depth at 32 without panicking or recursing unboundedly.
	var deep bytes.Buffer
	for i := 0; i < 60; i++ {
		deep.WriteString(`{"k":`)
	}
	deep.WriteString(`"leaf"`)
	for i := 0; i < 60; i++ {
		deep.WriteByte('}')
	}
	row, err := ingest.ParseNDJSONLine("t1", deep.Bytes(), time.Now())
	if err != nil {
		t.Fatalf("ParseNDJSONLine deep nested: %v", err)
	}
	for k := range row.Attrs {
		if strings.Count(k, ".") >= 33 {
			t.Fatalf("expected flattenJSONMap depth capped at 32, found key %q", k)
		}
	}

	// 3. OTLP HTTP handlers map backpressure errors to HTTP 429 with Retry-After: 1.
	otlpH := ingest.NewOTLPHTTPHandler(backpressureSink{}, nil, nil)
	for _, ep := range []struct {
		fn   func(http.ResponseWriter, *http.Request)
		path string
		body string
	}{
		{otlpH.HandleLogs, "/v1/logs", `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"hi"}}]}]}]}`},
		{otlpH.HandleTraces, "/v1/traces", `{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"op"}]}]}]}`},
		{otlpH.HandleMetrics, "/v1/metrics", `{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"m","gauge":{"dataPoints":[{"asDouble":1}]}}]}]}]}`},
	} {
		r := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(ep.body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ep.fn(w, r)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
			t.Fatalf("%s backpressure expected 429 Retry-After=1, got %d retry=%q body=%s", ep.path, w.Code, w.Header().Get("Retry-After"), w.Body.String())
		}
	}
}
