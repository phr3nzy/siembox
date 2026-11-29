package demo_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/demo"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/traces"
)

type captureSink struct {
	mu      sync.Mutex
	logs    []model.LogRecord
	spans   []model.SpanRecord
	metrics []model.MetricPoint
}

func (c *captureSink) IngestLogs(_ context.Context, tenantID string, rows []model.LogRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		c.logs = append(c.logs, r)
	}
	return nil
}

func (c *captureSink) IngestSpans(_ context.Context, tenantID string, rows []model.SpanRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		c.spans = append(c.spans, r)
	}
	return nil
}

func (c *captureSink) IngestMetrics(_ context.Context, tenantID string, rows []model.MetricPoint) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rows {
		r.TenantID = tenantID
		c.metrics = append(c.metrics, r)
	}
	return nil
}

func TestGeneratorEmitCycleAttackChainsAndRun(t *testing.T) {
	sink := &captureSink{}
	gen := demo.NewGenerator(sink, "demo")
	now := time.Date(2026, 11, 28, 16, 0, 0, 0, time.UTC)

	if err := gen.EmitCycle(context.Background(), now); err != nil {
		t.Fatalf("EmitCycle: %v", err)
	}

	sink.mu.Lock()
	logs := append([]model.LogRecord(nil), sink.logs...)
	spans := append([]model.SpanRecord(nil), sink.spans...)
	metrics := append([]model.MetricPoint(nil), sink.metrics...)
	sink.mu.Unlock()

	if len(logs) == 0 || len(spans) == 0 || len(metrics) == 0 {
		t.Fatalf("expected logs, spans, and metrics > 0; got logs=%d spans=%d metrics=%d", len(logs), len(spans), len(metrics))
	}

	// Verify multi-service topology (api-gateway, auth-service, payments-db, worker)
	graph := traces.BuildServiceTopology(spans)
	if len(graph.Nodes) < 4 || len(graph.Edges) < 3 {
		t.Fatalf("expected connected microservice topology (>=4 nodes, >=3 edges), got nodes=%+v edges=%+v", graph.Nodes, graph.Edges)
	}

	// 1. Verify SSH brute force -> valid login chain
	var sshFailures int
	var sshSuccessAfterFail bool
	for _, l := range logs {
		if l.Service == "sshd" {
			if strings.Contains(strings.ToLower(l.Body), "failed password") {
				sshFailures++
			}
			if sshFailures >= 5 && strings.Contains(strings.ToLower(l.Body), "accepted password") {
				sshSuccessAfterFail = true
			}
		}
	}
	if !sshSuccessAfterFail {
		t.Fatalf("expected SSH brute-force (>=5 failures) -> valid login sequence in demo logs (failures=%d)", sshFailures)
	}

	// 2. Verify HTTP 500 SQL error span -> child shell/egress log sharing trace_id & host
	sqlErrSpans := map[string]string{} // trace_id -> host
	for _, sp := range spans {
		if sp.StatusCode == "ERROR" && sp.Attrs["http.status_code"] == "500" && sp.Host != "" && sp.TraceID != "" {
			sqlErrSpans[sp.TraceID] = sp.Host
		}
	}
	var correlatedShellEgress bool
	for _, l := range logs {
		if host, ok := sqlErrSpans[l.TraceID]; ok && l.Host == host {
			if l.Attrs["process.command_line"] != "" || l.Attrs["dst_ip"] != "" {
				correlatedShellEgress = true
				break
			}
		}
	}
	if !correlatedShellEgress {
		t.Fatalf("expected HTTP 500 SQL error span correlated with shell/egress log sharing trace_id and host")
	}

	// 3. Verify Cloudflare WAF credential-stuffing burst
	var cfBurstCount int
	for _, l := range logs {
		if l.Attrs["cf.ray_id"] != "" && l.Attrs["cf.waf_action"] != "" && l.Attrs["src_ip"] != "" && l.Attrs["http.host"] != "" {
			cfBurstCount++
		}
	}
	if cfBurstCount < 5 {
		t.Fatalf("expected Cloudflare WAF credential-stuffing burst (>=5 events), got %d", cfBurstCount)
	}

	// 4. Verify Run loop emits and terminates cleanly on context cancel
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := gen.Run(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("Run returned unexpected error on context cancellation: %v", err)
	}
}
