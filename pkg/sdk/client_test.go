package sdk_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/api"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
	"github.com/phr3nzy/siembox/pkg/sdk"
)

func TestSDKRoundtripLogsSpansMetricsAndQuery(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.FlushInterval = time.Hour

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = coord.Close() }()

	ten, err := coord.Tenants().CreateTenant(ctx, "sdk-org", "SDK Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	adminKey, _, err := coord.Tenants().CreateAPIKey(ctx, ten.ID, "sdk-admin", tenant.ScopeAdmin)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	srv := api.NewServer(coord, cfg)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := sdk.New(ts.URL, adminKey)
	now := time.Now().UTC().UnixNano()

	if err := client.SendLogs(ctx, []model.LogRecord{{
		Timestamp: now,
		Severity:  "INFO",
		Service:   "billing",
		Host:      "bill-01",
		Body:      "invoice generated",
		Attrs:     map[string]string{"invoice_id": "inv-42"},
	}}); err != nil {
		t.Fatalf("SendLogs: %v", err)
	}

	if err := client.SendSpans(ctx, []model.SpanRecord{{
		Timestamp:    now,
		EndTimestamp: now + int64(25*time.Millisecond),
		DurationNS:   int64(25 * time.Millisecond),
		TraceID:      "0123456789abcdef0123456789abcdef",
		SpanID:       "0123456789abcdef",
		Service:      "billing",
		Operation:    "CreateInvoice",
		Kind:         "SERVER",
		StatusCode:   "OK",
		Host:         "bill-01",
	}}); err != nil {
		t.Fatalf("SendSpans: %v", err)
	}

	if err := client.SendMetrics(ctx, []model.MetricPoint{{
		Timestamp:       now,
		Name:            "billing.invoice.latency_ms",
		Kind:            model.MetricKindHistogram,
		Value:           25.0,
		Count:           1,
		Sum:             25.0,
		Buckets:         []float64{10, 50, 100},
		BucketCounts:    []uint64{0, 1, 0, 0},
		Service:         "billing",
		Host:            "bill-01",
		ExemplarTraceID: "0123456789abcdef0123456789abcdef",
		ExemplarSpanID:  "0123456789abcdef",
	}}); err != nil {
		t.Fatalf("SendMetrics: %v", err)
	}

	res, err := client.Query(ctx, `logs | where service == "billing"`, sdk.WithLimit(10))
	if err != nil {
		t.Fatalf("Query logs: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0]["body"] != "invoice generated" {
		t.Fatalf("unexpected log query result: %+v", res.Rows)
	}

	// Verify metric point recorded and exposed via /api/v1/metrics/series with exemplar
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/metrics/series?name=billing.invoice.latency_ms", nil)
	req.Header.Set("Authorization", "Bearer "+adminKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET metrics series: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics series status=%d", resp.StatusCode)
	}
	var ms struct {
		Name   string `json:"name"`
		Series []struct {
			Service string `json:"service"`
			Points  []struct {
				Value           float64 `json:"value"`
				ExemplarTraceID string  `json:"exemplar_trace_id"`
			} `json:"points"`
		} `json:"series"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ms); err != nil {
		t.Fatalf("decode metric series: %v", err)
	}
	if len(ms.Series) == 0 || len(ms.Series[0].Points) == 0 {
		t.Fatalf("expected metric series points, got %+v", ms)
	}
	if ms.Series[0].Points[0].ExemplarTraceID != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("expected exemplar trace ID preserved, got %+v", ms.Series[0].Points[0])
	}
}
