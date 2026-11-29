package hotring_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/model"
)

func TestRingTenantIsolationAndAfterSeq(t *testing.T) {
	ring := hotring.New(16<<20, 4<<20)

	// Compile-time check for hotring.Predicate signature required by brief.
	var _ hotring.Predicate = func(tenantID string, signal model.SignalType, ts int64, record any) bool {
		return tenantID != ""
	}

	ring.PushLogs("tenant-a", []model.LogRecord{
		{Seq: 1, Timestamp: 100, Service: "auth", Severity: "INFO", Body: "a-1", Attrs: map[string]string{"env": "prod"}},
		{Seq: 2, Timestamp: 200, Service: "auth", Severity: "ERROR", Body: "a-2"},
		{Seq: 3, Timestamp: 300, Service: "payments", Severity: "ERROR", Body: "a-3"},
	})
	ring.PushLogs("tenant-b", []model.LogRecord{
		{TenantID: "tenant-a", Seq: 4, Timestamp: 200, Service: "auth", Severity: "ERROR", Body: "spoof-attempt"},
		{Seq: 5, Timestamp: 250, Service: "billing", Severity: "INFO", Body: "b-5"},
	})

	ring.PushSpans("tenant-a", []model.SpanRecord{
		{Seq: 10, Timestamp: 150, EndTimestamp: 180, TraceID: "tr-a", SpanID: "sp-1", Service: "auth", Operation: "POST /login"},
	})
	ring.PushSpans("tenant-b", []model.SpanRecord{
		{Seq: 11, Timestamp: 150, EndTimestamp: 190, TraceID: "tr-b", SpanID: "sp-2", Service: "auth", Operation: "POST /login"},
	})

	ring.PushMetrics("tenant-a", []model.MetricPoint{
		{Seq: 20, Timestamp: 160, Name: "cpu.util", Kind: model.MetricKindGauge, Value: 0.75, Service: "auth"},
	})
	ring.PushMetrics("tenant-b", []model.MetricPoint{
		{Seq: 21, Timestamp: 160, Name: "cpu.util", Kind: model.MetricKindGauge, Value: 0.99, Service: "auth"},
	})

	ring.PushSignals("tenant-a", []model.SecuritySignal{
		{ID: "sig-1", Timestamp: 170, RuleID: "r1", Severity: "high", Summary: "brute force"},
	})

	// Strict tenant_id + afterSeq + [minTS, maxTS] check.
	logsA := ring.SnapshotLogs("tenant-a", 100, 300, 1)
	if len(logsA) != 2 {
		t.Fatalf("expected 2 logs for tenant-a with seq>1, got %d: %+v", len(logsA), logsA)
	}
	for _, row := range logsA {
		if row.TenantID != "tenant-a" {
			t.Fatalf("cross-tenant leak in SnapshotLogs: %+v", row)
		}
		if row.Seq <= 1 || row.Body == "spoof-attempt" {
			t.Fatalf("unexpected row in SnapshotLogs: %+v", row)
		}
	}

	// Verify tenant-b spoofed TenantID field was overwritten with tenant-b.
	logsB := ring.SnapshotLogs("tenant-b", 0, 1000, 0)
	if len(logsB) != 2 {
		t.Fatalf("expected 2 logs for tenant-b, got %d", len(logsB))
	}
	for _, row := range logsB {
		if row.TenantID != "tenant-b" {
			t.Fatalf("expected TenantID stamped to tenant-b, got %q", row.TenantID)
		}
	}

	spansA := ring.SnapshotSpans("tenant-a", 100, 200, 0)
	if len(spansA) != 1 || spansA[0].TraceID != "tr-a" || spansA[0].TenantID != "tenant-a" {
		t.Fatalf("unexpected spansA: %+v", spansA)
	}

	metricsA := ring.SnapshotMetrics("tenant-a", 100, 200, 0)
	if len(metricsA) != 1 || metricsA[0].Value != 0.75 || metricsA[0].TenantID != "tenant-a" {
		t.Fatalf("unexpected metricsA: %+v", metricsA)
	}

	// Mutating returned snapshot must not mutate internal ring state.
	allA := ring.SnapshotLogs("tenant-a", 0, 1000, 0)
	allA[0].Attrs["env"] = "corrupted"
	freshA := ring.SnapshotLogs("tenant-a", 0, 1000, 0)
	if freshA[0].Attrs["env"] != "prod" {
		t.Fatalf("expected deep copy of Attrs, got %q", freshA[0].Attrs["env"])
	}
}

func TestRingTenantAndGlobalByteCapEviction(t *testing.T) {
	const globalCap = 3200
	const tenantCap = 1200
	ring := hotring.New(globalCap, tenantCap)

	// Push 3 small logs for tenant-b.
	for i := 1; i <= 3; i++ {
		ring.PushLogs("tenant-b", []model.LogRecord{
			{Seq: uint64(i), Timestamp: int64(i * 10), Service: "svc-b", Body: "keep-b"},
		})
	}
	bBefore := len(ring.SnapshotLogs("tenant-b", 0, 1000, 0))
	if bBefore != 3 {
		t.Fatalf("expected 3 logs for tenant-b, got %d", bBefore)
	}

	// Flood tenant-a past its per-tenant cap (1200 bytes) while staying under globalCap for tenant-b.
	for i := 1; i <= 40; i++ {
		ring.PushLogs("tenant-a", []model.LogRecord{
			{Seq: uint64(i), Timestamp: int64(i * 10), Service: "svc-a", Body: strings.Repeat("x", 120)},
		})
	}

	st := ring.Stats()
	if st.TenantBytes["tenant-a"] > tenantCap {
		t.Fatalf("tenant-a exceeded tenantCap: %d > %d", st.TenantBytes["tenant-a"], tenantCap)
	}
	if st.GlobalBytes > globalCap {
		t.Fatalf("global bytes exceeded globalCap: %d > %d", st.GlobalBytes, globalCap)
	}

	// Tenant B must be completely unaffected by Tenant A hitting its per-tenant cap!
	bAfter := ring.SnapshotLogs("tenant-b", 0, 1000, 0)
	if len(bAfter) != 3 {
		t.Fatalf("tenant-b logs evicted by noisy neighbor tenant-a: got %d, want 3", len(bAfter))
	}

	// Oldest tenant-a logs must have been evicted, newest retained.
	aAfter := ring.SnapshotLogs("tenant-a", 0, 10000, 0)
	if len(aAfter) == 0 || len(aAfter) >= 40 {
		t.Fatalf("expected partial FIFO retention for tenant-a, got %d rows", len(aAfter))
	}
	if aAfter[len(aAfter)-1].Seq != 40 {
		t.Fatalf("expected newest seq=40 retained, got %d", aAfter[len(aAfter)-1].Seq)
	}

	// Now push across multiple additional tenants to exceed globalCap and verify global cap holds.
	for tenIdx := 0; tenIdx < 6; tenIdx++ {
		ten := fmt.Sprintf("extra-tenant-%d", tenIdx)
		for j := 1; j <= 10; j++ {
			ring.PushLogs(ten, []model.LogRecord{
				{Seq: uint64(j), Timestamp: int64(j), Body: strings.Repeat("y", 100)},
			})
		}
	}
	stGlobal := ring.Stats()
	if stGlobal.GlobalBytes > globalCap {
		t.Fatalf("GlobalBytes %d exceeded globalCap %d", stGlobal.GlobalBytes, globalCap)
	}
}

func TestRingSubscribeIsolationAndSlowSubscriberBackpressure(t *testing.T) {
	ring := hotring.New(8<<20, 4<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Adversarial filter returning true unconditionally (`1 == 1` equivalent) MUST still isolate tenant-a!
	chA, unsubA := ring.Subscribe(ctx, "tenant-a", model.SignalLogs, func(rec any) bool {
		return true
	})
	defer unsubA()

	// Filtered subscriber on tenant-a only accepting ERROR severity.
	chErr, unsubErr := ring.Subscribe(ctx, "tenant-a", model.SignalLogs, func(rec any) bool {
		lr, ok := rec.(model.LogRecord)
		return ok && lr.Severity == "ERROR"
	})
	defer unsubErr()

	// Slow subscriber that never drains its channel.
	_, unsubSlow := ring.Subscribe(ctx, "tenant-a", model.SignalLogs, nil)
	defer unsubSlow()

	if got := ring.Stats().Subscribers; got != 3 {
		t.Fatalf("expected 3 active subscribers, got %d", got)
	}

	// Push 1,000 tenant-b events and 1,000 tenant-a events; slow subscriber must never stall ingest.
	start := time.Now()
	for i := 0; i < 1000; i++ {
		ring.PushLogs("tenant-b", []model.LogRecord{
			{Seq: uint64(i + 1), Timestamp: int64(i), Severity: "ERROR", Body: "secret-tenant-b"},
		})
	}
	ring.PushLogs("tenant-a", []model.LogRecord{
		{Seq: 1, Timestamp: 10, Severity: "INFO", Body: "info-a"},
		{Seq: 2, Timestamp: 20, Severity: "ERROR", Body: "error-a"},
	})
	for i := 0; i < 1000; i++ {
		ring.PushSpans("tenant-a", []model.SpanRecord{
			{Seq: uint64(i + 100), Timestamp: int64(i), TraceID: "t", SpanID: "s"},
		})
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ingest stalled on slow subscriber: took %v", elapsed)
	}

	// Drain chA and assert ZERO tenant-b logs or non-log signals leaked into chA.
	var gotA []model.LogRecord
	drainLoop := true
	for drainLoop {
		select {
		case item, ok := <-chA:
			if !ok {
				drainLoop = false
				break
			}
			lr, ok := item.(model.LogRecord)
			if !ok {
				t.Fatalf("expected model.LogRecord on SignalLogs subscription, got %T", item)
			}
			if lr.TenantID != "tenant-a" || lr.Body == "secret-tenant-b" {
				t.Fatalf("CRITICAL cross-tenant leak on live tail: %+v", lr)
			}
			gotA = append(gotA, lr)
		default:
			drainLoop = false
		}
	}
	if len(gotA) != 2 {
		t.Fatalf("expected 2 tenant-a logs on chA, got %d", len(gotA))
	}

	select {
	case item := <-chErr:
		lr := item.(model.LogRecord)
		if lr.Severity != "ERROR" || lr.Body != "error-a" {
			t.Fatalf("unexpected filtered log: %+v", lr)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for filtered ERROR log")
	}

	// Concurrent push + unsubscribe race test.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(2)
		_, u := ring.Subscribe(ctx, "tenant-race", model.SignalLogs, nil)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				ring.PushLogs("tenant-race", []model.LogRecord{{Seq: uint64(j + 1), Timestamp: int64(j), Body: "r"}})
			}
		}()
		go func(unsub func()) {
			defer wg.Done()
			time.Sleep(time.Millisecond)
			unsub()
		}(u)
	}
	wg.Wait()
}
