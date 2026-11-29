package traces_test

import (
	"slices"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/traces"
)

func TestBuildWaterfallCriticalPathOrphansAndClockSkew(t *testing.T) {
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC).UnixNano()
	ms := int64(time.Millisecond)

	spans := []model.SpanRecord{
		{
			TenantID:     "t1",
			TraceID:      "trace-1",
			SpanID:       "span-root",
			Service:      "api-gateway",
			Operation:    "POST /checkout",
			Timestamp:    base,
			EndTimestamp: base + 100*ms,
			DurationNS:   100 * ms,
			StatusCode:   "OK",
		},
		{
			TenantID:     "t1",
			TraceID:      "trace-1",
			SpanID:       "span-fast",
			ParentSpanID: "span-root",
			Service:      "auth-service",
			Operation:    "VerifyJWT",
			Timestamp:    base + 5*ms,
			EndTimestamp: base + 20*ms,
			DurationNS:   15 * ms,
			StatusCode:   "OK",
		},
		{
			TenantID:     "t1",
			TraceID:      "trace-1",
			SpanID:       "span-slow",
			ParentSpanID: "span-root",
			Service:      "payments",
			Operation:    "ChargeCard",
			Timestamp:    base + 5*ms,
			EndTimestamp: base + 92*ms,
			DurationNS:   87 * ms,
			StatusCode:   "ERROR",
		},
		{
			TenantID:     "t1",
			TraceID:      "trace-1",
			SpanID:       "span-db",
			ParentSpanID: "span-slow",
			Service:      "payments-db",
			Operation:    "INSERT ledger",
			Timestamp:    base + 12*ms,
			EndTimestamp: base + 88*ms,
			DurationNS:   76 * ms,
			StatusCode:   "ERROR",
		},
		// Orphan parent + negative clock-skew end timestamp must not panic or produce negative durations.
		{
			TenantID:     "t1",
			TraceID:      "trace-1",
			SpanID:       "span-orphan",
			ParentSpanID: "missing-parent-id",
			Service:      "worker",
			Operation:    "AsyncAudit",
			Timestamp:    base + 10*ms,
			EndTimestamp: base + 5*ms, // skewed backward
			DurationNS:   -5 * ms,
			StatusCode:   "OK",
		},
	}

	logs := []model.LogRecord{
		{TenantID: "t1", Seq: 2, Timestamp: base + 50*ms, TraceID: "trace-1", SpanID: "span-db", Severity: "ERROR", Body: "deadlock detected"},
		{TenantID: "t1", Seq: 1, Timestamp: base + 8*ms, TraceID: "trace-1", SpanID: "span-fast", Severity: "INFO", Body: "jwt verified"},
		{TenantID: "t1", Seq: 3, Timestamp: base + 15*ms, TraceID: "other-trace", SpanID: "x", Severity: "INFO", Body: "unrelated"},
	}

	wf := traces.BuildWaterfall(spans, logs)
	if wf == nil {
		t.Fatalf("BuildWaterfall returned nil")
	}
	if wf.TraceID != "trace-1" || wf.StartTS != base || wf.DurationNS != 100*ms {
		t.Fatalf("unexpected waterfall bounds: %+v", wf)
	}
	if len(wf.Spans) != 5 {
		t.Fatalf("expected all 5 spans (including orphan), got %d", len(wf.Spans))
	}
	for _, sp := range wf.Spans {
		if sp.DurationNS < 0 || sp.EndTimestamp < sp.Timestamp {
			t.Fatalf("clock-skew guard failed on span %+v", sp)
		}
	}

	// Critical path must include root -> slow -> db and exclude the shadowed parallel fast span.
	for _, wantID := range []string{"span-root", "span-slow", "span-db"} {
		if !slices.Contains(wf.CriticalPathSpanIDs, wantID) {
			t.Fatalf("CriticalPathSpanIDs %v missing %q", wf.CriticalPathSpanIDs, wantID)
		}
	}
	if slices.Contains(wf.CriticalPathSpanIDs, "span-fast") {
		t.Fatalf("CriticalPathSpanIDs %v should not include shadowed parallel span-fast", wf.CriticalPathSpanIDs)
	}

	if len(wf.Logs) != 2 || wf.Logs[0].Body != "jwt verified" || wf.Logs[1].Body != "deadlock detected" {
		t.Fatalf("unexpected correlated waterfall logs: %+v", wf.Logs)
	}

	// Cycle guard: A -> B -> A must terminate cleanly.
	cyclic := []model.SpanRecord{
		{TraceID: "cyc", SpanID: "a", ParentSpanID: "b", Service: "s1", Timestamp: 100, EndTimestamp: 200, DurationNS: 100},
		{TraceID: "cyc", SpanID: "b", ParentSpanID: "a", Service: "s2", Timestamp: 110, EndTimestamp: 190, DurationNS: 80},
	}
	wfCyc := traces.BuildWaterfall(cyclic, nil)
	if len(wfCyc.Spans) != 2 {
		t.Fatalf("expected cyclic trace to retain 2 spans without infinite recursion, got %d", len(wfCyc.Spans))
	}
}

func TestSummarizeTracesTopologyAndREDMetrics(t *testing.T) {
	base := time.Date(2026, 11, 28, 13, 0, 0, 0, time.UTC).UnixNano()
	ms := int64(time.Millisecond)

	var spans []model.SpanRecord
	latenciesMS := []int64{10, 20, 30, 50, 250}
	for i, lat := range latenciesMS {
		tid := "trace-" + string(rune('a'+i))
		errStatus := "OK"
		if lat >= 250 {
			errStatus = "ERROR"
		}
		spans = append(spans,
			model.SpanRecord{
				TenantID:     "t1",
				TraceID:      tid,
				SpanID:       "root-" + tid,
				Service:      "api-gateway",
				Operation:    "GET /orders",
				Kind:         "SERVER",
				Timestamp:    base + int64(i)*1000*ms,
				EndTimestamp: base + int64(i)*1000*ms + (lat+5)*ms,
				DurationNS:   (lat + 5) * ms,
				StatusCode:   errStatus,
			},
			model.SpanRecord{
				TenantID:     "t1",
				TraceID:      tid,
				SpanID:       "db-" + tid,
				ParentSpanID: "root-" + tid,
				Service:      "payments-db",
				Operation:    "SELECT orders",
				Kind:         "CLIENT",
				Timestamp:    base + int64(i)*1000*ms + 2*ms,
				EndTimestamp: base + int64(i)*1000*ms + (2+lat)*ms,
				DurationNS:   lat * ms,
				StatusCode:   errStatus,
			},
		)
	}

	summaries := traces.SummarizeTraces(spans, 3)
	if len(summaries) != 3 {
		t.Fatalf("SummarizeTraces limit=3 returned %d items", len(summaries))
	}
	// Newest trace first (trace-e, 250ms error)
	if summaries[0].TraceID != "trace-e" || summaries[0].RootService != "api-gateway" || summaries[0].RootOperation != "GET /orders" {
		t.Fatalf("unexpected top summary: %+v", summaries[0])
	}
	if summaries[0].SpanCount != 2 || summaries[0].ErrorCount != 2 || len(summaries[0].Services) != 2 {
		t.Fatalf("unexpected summary counts: %+v", summaries[0])
	}

	graph := traces.BuildServiceTopology(spans)
	if len(graph.Nodes) != 2 || len(graph.Edges) != 1 {
		t.Fatalf("unexpected service graph: nodes=%+v edges=%+v", graph.Nodes, graph.Edges)
	}
	edge := graph.Edges[0]
	if edge.Calls != 5 || edge.Errors != 1 {
		t.Fatalf("edge calls=%d errors=%d, want 5 and 1", edge.Calls, edge.Errors)
	}
	if !(edge.P50MS >= 20 && edge.P50MS <= 50 && edge.P95MS >= edge.P50MS && edge.P99MS >= edge.P95MS && edge.P99MS >= 200) {
		t.Fatalf("unexpected edge latency percentiles: p50=%v p95=%v p99=%v", edge.P50MS, edge.P95MS, edge.P99MS)
	}

	red := traces.DeriveREDMetrics(spans)
	if len(red) == 0 {
		t.Fatalf("expected DeriveREDMetrics to emit RED metric points")
	}
	var foundHistSpike bool
	for _, pt := range red {
		if pt.Kind == model.MetricKindHistogram && pt.Service == "payments-db" {
			if pt.ExemplarTraceID == "trace-e" && pt.ExemplarSpanID == "db-trace-e" {
				foundHistSpike = true
			}
		}
	}
	if !foundHistSpike {
		t.Fatalf("expected histogram RED metric for payments-db to carry spike exemplar trace-e/db-trace-e, got %+v", red)
	}
}
