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

func TestTenantStatsEvictionInvariantsAndIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Tight caps so both per-tenant and global eviction paths fire repeatedly.
	ring := hotring.New(6000, 3600)
	_, unsubA := ring.Subscribe(ctx, "tenant-a", model.SignalLogs, nil)
	defer unsubA()

	for i := 0; i < 60; i++ {
		ring.PushLogs("tenant-a", []model.LogRecord{{
			Seq:       uint64(i + 1),
			Timestamp: int64(i + 1),
			Service:   "api-gateway",
			Host:      "gw-01",
			Body:      "log payload padding 0123456789abcdef",
		}})
		ring.PushSpans("tenant-a", []model.SpanRecord{{
			Seq:          uint64(1000 + i),
			Timestamp:    int64(i + 1),
			EndTimestamp: int64(i + 10),
			TraceID:      "tr-1",
			SpanID:       "sp-1",
			Service:      "payments-db",
			Host:         "db-01",
			Operation:    "SELECT",
		}})
		ring.PushLogs("tenant-b", []model.LogRecord{{
			Seq:       uint64(2000 + i),
			Timestamp: int64(i + 1),
			Service:   "secret-b-svc",
			Host:      "secret-b-host",
			Body:      "tenant b confidential payload 0123456789abcdef",
		}})
	}
	// Synthetic CI scan log must NOT pollute active runtime services.
	ring.PushLogs("tenant-a", []model.LogRecord{{
		Seq:       9999,
		Timestamp: 9999,
		Service:   "ci-scanner",
		Body:      "ci scan",
		Attrs:     map[string]string{"activity_name": "ci_security_scan"},
	}})

	stA := ring.TenantStats("tenant-a")
	stB := ring.TenantStats("tenant-b")

	if stA.Subscribers != 1 || stB.Subscribers != 0 {
		t.Fatalf("expected subscriber isolation (A=1, B=0), got A=%d B=%d", stA.Subscribers, stB.Subscribers)
	}
	if _, leaked := stA.Services["secret-b-svc"]; leaked {
		t.Fatalf("tenant-b service leaked into tenant-a stats: %+v", stA.Services)
	}
	if _, polluted := stA.Services["ci-scanner"]; polluted {
		t.Fatalf("ci-scanner synthetic log should be excluded from runtime services: %+v", stA.Services)
	}

	snapLogsA := ring.SnapshotLogs("tenant-a", 0, 1_000_000, 0)
	snapSpansA := ring.SnapshotSpans("tenant-a", 0, 1_000_000, 0)
	if stA.SignalCounts[model.SignalLogs] != int64(len(snapLogsA)) {
		t.Fatalf("SignalLogs count mismatch after eviction: stats=%d snapshot=%d", stA.SignalCounts[model.SignalLogs], len(snapLogsA))
	}
	if stA.SignalCounts[model.SignalSpans] != int64(len(snapSpansA)) {
		t.Fatalf("SignalSpans count mismatch after eviction: stats=%d snapshot=%d", stA.SignalCounts[model.SignalSpans], len(snapSpansA))
	}

	var sumBytesA int64
	for _, b := range stA.SignalBytes {
		sumBytesA += b
	}
	if sumBytesA != stA.Bytes {
		t.Fatalf("expected SignalBytes sum (%d) == TenantStats.Bytes (%d)", sumBytesA, stA.Bytes)
	}
}

func TestSnapshotTraceIsolationEvictionAndPurge(t *testing.T) {
	ring := hotring.New(4096, 2048)

	ring.PushSpans("tenant-a", []model.SpanRecord{
		{Seq: 1, Timestamp: 100, TraceID: "trace-shared", SpanID: "sp-1", Service: "checkout-api"},
		{Seq: 2, Timestamp: 101, TraceID: "trace-other", SpanID: "sp-2", Service: "billing-worker"},
	})
	ring.PushLogs("tenant-a", []model.LogRecord{
		{Seq: 3, Timestamp: 102, TraceID: "trace-shared", SpanID: "sp-1", Body: "log for shared trace"},
	})
	ring.PushSpans("tenant-b", []model.SpanRecord{
		{Seq: 4, Timestamp: 103, TraceID: "trace-shared", SpanID: "sp-b", Service: "secret-b"},
	})

	spans, logs := ring.SnapshotTrace("tenant-a", "trace-shared")
	if len(spans) != 1 || spans[0].SpanID != "sp-1" || len(logs) != 1 || logs[0].Body != "log for shared trace" {
		t.Fatalf("unexpected SnapshotTrace for tenant-a: spans=%+v logs=%+v", spans, logs)
	}

	// Evict trace-shared from tenant-a by pushing newer entries exceeding 2048B cap.
	for i := 0; i < 40; i++ {
		ring.PushLogs("tenant-a", []model.LogRecord{{
			Seq:       uint64(100 + i),
			Timestamp: int64(200 + i),
			TraceID:   "trace-new",
			Body:      "padding-payload-0123456789abcdefghijklmnopqrstuvwxyz-0123456789",
		}})
	}
	evSpans, evLogs := ring.SnapshotTrace("tenant-a", "trace-shared")
	if len(evSpans) != 0 || len(evLogs) != 0 {
		t.Fatalf("expected trace-shared evicted from trace index, got spans=%d logs=%d", len(evSpans), len(evLogs))
	}

	// Tenant-b must remain isolated and intact until purged.
	bSpans, _ := ring.SnapshotTrace("tenant-b", "trace-shared")
	if len(bSpans) != 1 || bSpans[0].SpanID != "sp-b" {
		t.Fatalf("expected tenant-b trace intact, got %+v", bSpans)
	}
	ring.PurgeTenant("tenant-b")
	bSpans, _ = ring.SnapshotTrace("tenant-b", "trace-shared")
	if len(bSpans) != 0 {
		t.Fatalf("expected tenant-b trace purged, got %d", len(bSpans))
	}
}

func TestRingEvictionToEmptyRetainsNewEntryAndSubscriberSafety(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Cap fits exactly 1 entry (~130B) so pushing a 2nd entry evicts the tenant bucket to empty first.
	ring := hotring.New(240, 240)
	subCh, unsub := ring.Subscribe(ctx, "tenant-evict", model.SignalLogs, nil)
	defer unsub()

	ring.PushLogs("tenant-evict", []model.LogRecord{{
		Seq: 1, Timestamp: 100, Service: "checkout-api", Body: "first-entry-0123456789012345678901234567890123456789",
	}})
	ring.PushLogs("tenant-evict", []model.LogRecord{{
		Seq: 2, Timestamp: 200, Service: "checkout-api", Body: "second-entry-0123456789012345678901234567890123456789",
	}})

	snap := ring.SnapshotLogs("tenant-evict", 0, 1000, 0)
	if len(snap) != 1 || snap[0].Seq != 2 {
		t.Fatalf("expected second entry retained after emptying tenant bucket, got %+v", snap)
	}
	st := ring.Stats()
	if st.TenantBytes["tenant-evict"] <= 0 || st.TenantBytes["tenant-evict"] != st.GlobalBytes {
		t.Fatalf("byte accounting diverged after full tenant eviction: tenant=%d global=%d",
			st.TenantBytes["tenant-evict"], st.GlobalBytes)
	}

	// Single batch larger than tenant cap must still deliver intact (non-zeroed) records to live subscribers.
	batch := make([]model.LogRecord, 6)
	for i := range batch {
		batch[i] = model.LogRecord{
			Seq:       uint64(10 + i),
			Timestamp: int64(300 + i),
			Service:   "checkout-api",
			Body:      "batch-evict-payload-012345678901234567890123456789",
		}
	}
	ring.PushLogs("tenant-evict", batch)

	// Drain all 8 delivered events and verify none were zeroed by removeNodeLocked.
	for i := 0; i < 8; i++ {
		select {
		case raw := <-subCh:
			rec, ok := raw.(model.LogRecord)
			if !ok || rec.Body == "" || rec.Service == "" {
				t.Fatalf("subscriber received corrupted/zeroed record #%d: %+v", i, raw)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for subscriber event #%d", i)
		}
	}

	// Concurrent push + eviction with active subscriber must be 100% race-free under -race.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				ring.PushLogs("tenant-evict", []model.LogRecord{{
					Seq:       uint64(1000 + id*100 + j),
					Timestamp: int64(1000 + j),
					Service:   "checkout-api",
					Body:      "concurrent-evict-race-test-payload-0123456789abcdef",
				}})
			}
		}(g)
	}
	wg.Wait()
}

func TestPushOwnedAndConcurrentGlobalFIFOEviction(t *testing.T) {
	ring := hotring.New(2048, 1200)

	ring.PushLogsOwned("ten-owned", []model.LogRecord{{
		Seq: 1, Timestamp: 10, TraceID: "tr-owned", Service: "svc", Body: "owned-log",
		Attrs: map[string]string{"k": "v"},
	}})
	ring.PushSpansOwned("ten-owned", []model.SpanRecord{{
		Seq: 2, Timestamp: 20, TraceID: "tr-owned", SpanID: "sp-1", Service: "svc", Operation: "GET",
		Attrs:  map[string]string{"k": "v"},
		Events: []model.SpanEvent{{Timestamp: 21, Name: "ev", Attrs: map[string]string{"ek": "ev"}}},
	}})
	ring.PushMetricsOwned("ten-owned", []model.MetricPoint{{
		Seq: 3, Timestamp: 30, Name: "m", Kind: model.MetricKindGauge, Value: 1.5, Service: "svc",
		Attrs: map[string]string{"k": "v"}, Buckets: []float64{1, 2}, BucketCounts: []uint64{1, 1},
	}})

	sp, lg := ring.SnapshotTrace("ten-owned", "tr-owned")
	if len(sp) != 1 || len(lg) != 1 {
		t.Fatalf("unexpected SnapshotTrace counts: spans=%d logs=%d", len(sp), len(lg))
	}
	if len(ring.SnapshotMetrics("ten-owned", 0, 100, 0)) != 1 {
		t.Fatalf("expected 1 metric in SnapshotMetrics")
	}

	// Concurrent multi-tenant pushes triggering global eviction under -race
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ten := fmt.Sprintf("ten-%d", id)
			for j := 0; j < 40; j++ {
				ring.PushLogsOwned(ten, []model.LogRecord{{
					Seq:       uint64(j + 1),
					Timestamp: int64(j + 1),
					Service:   "svc",
					Body:      strings.Repeat("x", 80),
				}})
			}
		}(g)
	}
	wg.Wait()

	st := ring.Stats()
	if st.GlobalBytes > 2048 {
		t.Fatalf("GlobalBytes %d exceeded cap 2048", st.GlobalBytes)
	}
}

func TestVisitLogsSpansMetrics(t *testing.T) {
	ring := hotring.New(1<<20, 1<<20)

	ring.PushLogsOwned("ten-a", []model.LogRecord{
		{Seq: 1, Timestamp: 100, Service: "svc-a", Body: "l1", Attrs: map[string]string{"env": "prod"}},
		{Seq: 2, Timestamp: 200, Service: "svc-a", Body: "l2"},
		{Seq: 3, Timestamp: 300, Service: "svc-a", Body: "l3"},
	})
	ring.PushLogsOwned("ten-b", []model.LogRecord{
		{Seq: 4, Timestamp: 200, Service: "svc-b", Body: "secret"},
	})
	ring.PushSpansOwned("ten-a", []model.SpanRecord{
		{Seq: 10, Timestamp: 150, TraceID: "tr1", SpanID: "sp1", Service: "svc-a", Operation: "op1"},
		{Seq: 11, Timestamp: 250, TraceID: "tr1", SpanID: "sp2", Service: "svc-a", Operation: "op2"},
	})
	ring.PushMetricsOwned("ten-a", []model.MetricPoint{
		{Seq: 20, Timestamp: 160, Name: "m1", Kind: model.MetricKindGauge, Value: 1, Service: "svc-a"},
		{Seq: 21, Timestamp: 260, Name: "m2", Kind: model.MetricKindGauge, Value: 2, Service: "svc-a"},
	})

	var gotLogs []uint64
	ring.VisitLogs("ten-a", 100, 300, 1, func(r *model.LogRecord) bool {
		gotLogs = append(gotLogs, r.Seq)
		return r.Seq < 2 // early stop after seq 2
	})
	if len(gotLogs) != 1 || gotLogs[0] != 2 {
		t.Fatalf("VisitLogs got %v, want [2]", gotLogs)
	}

	var gotSpans []uint64
	ring.VisitSpans("ten-a", 100, 300, 0, func(s *model.SpanRecord) bool {
		gotSpans = append(gotSpans, s.Seq)
		return true
	})
	if len(gotSpans) != 2 || gotSpans[0] != 10 || gotSpans[1] != 11 {
		t.Fatalf("VisitSpans got %v, want [10 11]", gotSpans)
	}

	var gotMetrics []uint64
	ring.VisitMetrics("ten-a", 200, 300, 0, func(m *model.MetricPoint) bool {
		gotMetrics = append(gotMetrics, m.Seq)
		return true
	})
	if len(gotMetrics) != 1 || gotMetrics[0] != 21 {
		t.Fatalf("VisitMetrics got %v, want [21]", gotMetrics)
	}

	// Verify VisitLogs allocates 0 bytes/op on hot read path.
	allocs := testing.AllocsPerRun(20, func() {
		ring.VisitLogs("ten-a", 0, 1000, 0, func(r *model.LogRecord) bool {
			return r.Body != ""
		})
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs in VisitLogs, got %.1f", allocs)
	}
}
