package storage

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

func newInternalTestEngine(t *testing.T) (*Engine, *LocalFSStore, *meta.Store) {
	t.Helper()
	tmp := t.TempDir()
	local, err := NewLocalFSStore(filepath.Join(tmp, "blobs"))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() { _ = ms.Close() })
	return NewEngine(local, ms, config.Default()), local, ms
}

func TestV2PromotedAttrsEmptyVsAbsentAndCLPOverflow(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newInternalTestEngine(t)
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	// Build 32 rows (>= v2TinyRowThreshold=16):
	// - promoted key "empty_or_absent": present with "" on even rows, absent on odd rows.
	// - row 10 has >40 string vars, >20 int64 vars, >12 IPv4 vars -> exercises bv_overflow.
	var bigParts []string
	for k := 0; k < 42; k++ {
		bigParts = append(bigParts, fmt.Sprintf("s%d=val_%d_canary", k, k))
	}
	for k := 0; k < 20; k++ {
		bigParts = append(bigParts, fmt.Sprintf("%d", 1000+k))
	}
	for k := 0; k < 12; k++ {
		bigParts = append(bigParts, fmt.Sprintf("10.1.%d.%d", k, k+1))
	}
	bigBody := strings.Join(bigParts, " ")

	rows := make([]model.LogRecord, 32)
	for i := range rows {
		attrs := map[string]string{
			"always": "yes",
			"rare_" + fmt.Sprintf("%d", i): "overflow", // <5% -> attrs_bin
		}
		if i%2 == 0 {
			attrs["empty_or_absent"] = ""
		}
		body := fmt.Sprintf("GET /api/v1/item/%d status=200", i)
		if i == 10 {
			body = bigBody
		}
		rows[i] = model.LogRecord{
			TenantID:    "t1",
			Seq:         uint64(i + 1),
			Timestamp:   baseTS + int64(i*1000),
			IngestTS:    baseTS + int64(i*1000+10),
			TraceID:     fmt.Sprintf("4bf92f3577b34da6a3ce929d%08x", i),
			SpanID:      fmt.Sprintf("00f067aa%08x", i),
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     "api",
			Host:        "node-1",
			Body:        body,
			Attrs:       attrs,
		}
	}

	seg, err := eng.WriteLogSegment(ctx, "t1", 0, rows)
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}

	var got []model.LogRecord
	if _, _, err := eng.ScanLogs(ctx, *seg, ScanOptions{}, func(r model.LogRecord) bool {
		got = append(got, r)
		return true
	}); err != nil {
		t.Fatalf("ScanLogs full: %v", err)
	}
	if len(got) != len(rows) {
		t.Fatalf("got %d rows want %d", len(got), len(rows))
	}
	for i := range rows {
		if !reflect.DeepEqual(got[i], rows[i]) {
			t.Fatalf("row %d mismatch:\ngot:  %+v\nwant: %+v", i, got[i], rows[i])
		}
		_, hasEmptyKey := got[i].Attrs["empty_or_absent"]
		if (i%2 == 0) != hasEmptyKey {
			t.Fatalf("row %d empty_or_absent presence=%v want=%v", i, hasEmptyKey, i%2 == 0)
		}
	}

	// Token search matching a token inside bv_overflow (s40=val_40_canary).
	var tokMatched []model.LogRecord
	if _, _, err := eng.ScanLogs(ctx, *seg, ScanOptions{
		SearchTokens: []string{"val_40_canary"},
	}, func(r model.LogRecord) bool {
		tokMatched = append(tokMatched, r)
		return true
	}); err != nil {
		t.Fatalf("ScanLogs overflow token: %v", err)
	}
	if len(tokMatched) != 1 || tokMatched[0].Seq != 11 || tokMatched[0].Body != bigBody {
		t.Fatalf("unexpected overflow token match: %+v", tokMatched)
	}
}

func TestV2RandomIDsAndNonCanonicalHexRoundTrip(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newInternalTestEngine(t)
	rng := rand.New(rand.NewPCG(123, 456))
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	logs := make([]model.LogRecord, 64)
	for i := range logs {
		tid := fmt.Sprintf("%016x%016x", rng.Uint64(), rng.Uint64())
		sid := fmt.Sprintf("%016x", rng.Uint64())
		if i == 5 {
			tid = "NON-CANONICAL-TRACE"
			sid = "SHORT"
		} else if i == 6 {
			tid = ""
			sid = ""
		}
		logs[i] = model.LogRecord{
			TenantID:  "t1",
			Seq:       uint64(i + 1),
			Timestamp: baseTS + int64(i*1000),
			TraceID:   tid,
			SpanID:    sid,
			Severity:  "INFO",
			Service:   "svc",
			Host:      "h1",
			Body:      fmt.Sprintf("msg %d", i),
		}
	}

	seg, err := eng.WriteLogSegment(ctx, "t1", 0, logs)
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}
	var got []model.LogRecord
	if _, _, err := eng.ScanLogs(ctx, *seg, ScanOptions{}, func(r model.LogRecord) bool {
		got = append(got, r)
		return true
	}); err != nil {
		t.Fatalf("ScanLogs: %v", err)
	}
	if !reflect.DeepEqual(got, logs) {
		t.Fatalf("logs roundtrip mismatch")
	}
}

func TestCompactionL1ToL2AndCompactLevel2(t *testing.T) {
	ctx := context.Background()
	eng, _, ms := newInternalTestEngine(t)
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	// Write 4 L1 segments (20 rows each = 80 rows total).
	var totalOrig int64
	for s := 0; s < 4; s++ {
		rows := make([]model.LogRecord, 20)
		for i := range rows {
			seq := uint64(s*20 + i + 1)
			rows[i] = model.LogRecord{
				Seq:       seq,
				Timestamp: baseTS + int64(seq)*1000,
				Severity:  "INFO",
				Service:   fmt.Sprintf("svc-%d", i%3),
				Host:      "h1",
				Body:      fmt.Sprintf("request %d completed", seq),
			}
		}
		seg, err := eng.WriteLogSegment(ctx, "t-l2", 1, rows)
		if err != nil {
			t.Fatalf("WriteLogSegment L1 %d: %v", s, err)
		}
		totalOrig += seg.RawBytes
	}

	// CompactOnce automatically consolidates >=4 L1 segments into 1 L2 segment.
	n, err := eng.CompactOnce(ctx, "t-l2")
	if err != nil || n != 4 {
		t.Fatalf("CompactOnce expected 4 L1->L2, got n=%d err=%v", n, err)
	}
	segs, err := ms.ListSegments(ctx, "t-l2", model.SignalLogs, 0, math.MaxInt64)
	if err != nil || len(segs) != 1 || segs[0].Level != 2 || segs[0].RowCount != 80 || segs[0].RawBytes != totalOrig {
		t.Fatalf("expected 1 L2 segment with 80 rows, got %+v (err=%v)", segs, err)
	}

	// Also verify CompactLevel2 directly on 2 L1 segments.
	for s := 0; s < 2; s++ {
		if _, err := eng.WriteLogSegment(ctx, "t-l2b", 1, []model.LogRecord{
			{Seq: uint64(s + 1), Timestamp: baseTS + int64(s)*1000, Service: "api", Host: "h1", Body: "hi"},
		}); err != nil {
			t.Fatalf("WriteLogSegment L1: %v", err)
		}
	}
	n2, err := eng.CompactLevel2(ctx, "t-l2b")
	if err != nil || n2 != 2 {
		t.Fatalf("CompactLevel2 expected 2, got %d (err=%v)", n2, err)
	}
	segs2, _ := ms.ListSegments(ctx, "t-l2b", model.SignalLogs, 0, math.MaxInt64)
	if len(segs2) != 1 || segs2[0].Level != 2 {
		t.Fatalf("expected 1 L2 segment, got %+v", segs2)
	}
}

func TestSBIDXV3ZoneMapAndNumHexOverflowNoFalseNegatives(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newInternalTestEngine(t)
	eng.SetRowsPerRowGroup(100)
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	// Create 5000 rows (50 RGs of 100) where RG #45 has > 4096 unique numHex tokens? Wait: 100 rows per RG
	// can hit >4096 numHex tokens if each row has 50 distinct numbers!
	// Even simpler: use default RG size (or 4500 rows in 1 RG) so numHexOverflow triggers at 4096!
	eng.SetRowsPerRowGroup(5000)
	rows := make([]model.LogRecord, 4500)
	for i := range rows {
		rows[i] = model.LogRecord{
			Seq:       uint64(i + 1),
			Timestamp: baseTS + int64(i)*1000,
			Severity:  "INFO",
			Service:   "svc",
			Host:      "h1",
			Body:      fmt.Sprintf("item_num_%06x", 0xabcdef+i),
		}
	}
	// Make rows[4499] contain a unique hex token AFTER 4096 numHexCap is exceeded.
	rows[4499].Body = "deadbeefcafe9999"

	seg, err := eng.WriteLogSegment(ctx, "t-ov", 0, rows)
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}
	idx, ok := eng.loadSegmentIndex(ctx, *seg)
	if !ok || !idx.isV3 || !idx.rgTokens[0].numHexOverflow {
		t.Fatalf("expected sbidx v3 with numHexOverflow=true, got ok=%v isV3=%v", ok, idx.isV3)
	}
	var got []model.LogRecord
	if _, pruned, err := eng.ScanLogs(ctx, *seg, ScanOptions{SearchTokens: []string{"deadbeefcafe9999"}}, func(r model.LogRecord) bool {
		got = append(got, r)
		return true
	}); err != nil || pruned || len(got) != 1 || got[0].Seq != 4500 {
		t.Fatalf("overflow query failed: pruned=%v got=%+v err=%v", pruned, got, err)
	}

	// Zone map test: 5 RGs of 10 rows each with disjoint timestamps.
	eng.SetRowsPerRowGroup(10)
	zRows := make([]model.LogRecord, 50)
	for i := range zRows {
		zRows[i] = model.LogRecord{
			Seq:       uint64(i + 1),
			Timestamp: baseTS + int64(i)*1000,
			Severity:  "INFO",
			Service:   "svc",
			Host:      "h1",
			Body:      "msg",
		}
	}
	zSeg, err := eng.WriteLogSegment(ctx, "t-zm", 0, zRows)
	if err != nil {
		t.Fatalf("WriteLogSegment zone: %v", err)
	}
	var zGot []model.LogRecord
	scanned, _, err := eng.ScanLogs(ctx, *zSeg, ScanOptions{
		MinTS: baseTS + 20*1000,
		MaxTS: baseTS + 29*1000,
	}, func(r model.LogRecord) bool {
		zGot = append(zGot, r)
		return true
	})
	if err != nil || scanned != 10 || len(zGot) != 10 {
		t.Fatalf("expected zone map to scan 10 rows, got scanned=%d len=%d err=%v", scanned, len(zGot), err)
	}
}

func TestParquetCacheEvictionAndLegacyV1ReadCompat(t *testing.T) {
	ctx := context.Background()
	eng, local, _ := newInternalTestEngine(t)
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	// Write a legacy V1 segment directly using encodeLogSegmentData + putSegmentBlobs.
	v1Rows := []model.LogRecord{
		{TenantID: "t-v1", Seq: 1, Timestamp: baseTS, IngestTS: baseTS + 5, Severity: "WARN", SeverityNum: 13, Service: "legacy-svc", Host: "old-host", Body: "legacy body", Attrs: map[string]string{"k": "v"}},
	}
	pBytes, iBytes, err := encodeLogSegmentData(v1Rows, 1024, 0)
	if err != nil {
		t.Fatalf("encodeLogSegmentData: %v", err)
	}
	v1Seg, err := eng.putSegmentBlobs(ctx, "t-v1", model.SignalLogs, 0, baseTS, baseTS, 1, 1, 1, 100, pBytes, iBytes)
	if err != nil {
		t.Fatalf("putSegmentBlobs: %v", err)
	}
	var gotV1 []model.LogRecord
	if _, _, err := eng.ScanLogs(ctx, *v1Seg, ScanOptions{}, func(r model.LogRecord) bool {
		gotV1 = append(gotV1, r)
		return true
	}); err != nil || !reflect.DeepEqual(gotV1, v1Rows) {
		t.Fatalf("legacy v1 scan mismatch: got=%+v want=%+v err=%v", gotV1, v1Rows, err)
	}

	// Verify parquetCache populated and DeleteSegmentBlobs evicts both caches + files.
	if _, ok := eng.parquetCache.Get(v1Seg.ObjectKey, 0); !ok {
		t.Fatalf("expected parquetCache hit after ScanLogs")
	}
	eng.DeleteSegmentBlobs(ctx, *v1Seg)
	if _, ok := eng.parquetCache.Get(v1Seg.ObjectKey, 0); ok {
		t.Fatalf("expected parquetCache eviction on DeleteSegmentBlobs")
	}
	if _, _, err := local.Get(ctx, v1Seg.ObjectKey); err == nil {
		t.Fatalf("expected blob deleted")
	}
}

func TestTryAggregateLogSegmentEquivalence(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newInternalTestEngine(t)
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	rows := make([]model.LogRecord, 120)
	sevs := []string{"DEBUG", "INFO", "WARN", "ERROR"}
	svcs := []string{"aws-waf", "ecs-api", "vpc-flow"}
	for i := range rows {
		attrs := map[string]string{"env": "prod"}
		if i%3 != 0 {
			attrs["action"] = "ALLOW"
		} else if i%6 == 0 {
			attrs["action"] = ""
		}
		rows[i] = model.LogRecord{
			TenantID:    "t-agg",
			Seq:         uint64(i + 1),
			Timestamp:   baseTS + int64(i)*int64(20*time.Second),
			Severity:    sevs[i%len(sevs)],
			SeverityNum: int32(5 + (i%len(sevs))*4),
			Service:     svcs[i%len(svcs)],
			Host:        fmt.Sprintf("node-%d", i%5),
			Body:        fmt.Sprintf("req %d", i),
			Attrs:       attrs,
		}
	}
	seg, err := eng.WriteLogSegment(ctx, "t-agg", 0, rows)
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}

	type aggOut struct {
		count  int64
		hosts  map[string]struct{}
		sevSum float64
	}
	got := make(map[string]*aggOut)
	scanned, pruned, handled, err := eng.TryAggregateLogSegment(
		ctx,
		*seg,
		ScanOptions{},
		[][3]string{{"severity", "!=", "DEBUG"}},
		[]string{"@bin", "service", "action"},
		int64(time.Minute),
		[][2]string{{"count", ""}, {"dc", "host"}, {"sum", "severity_num"}},
		func(groupKeys []string, groupPresent []bool, binTS int64, count int64, fieldCounts []int64, sums []float64, mins []any, maxs []any, distincts [][]string) error {
			actStr := "<NIL>"
			if groupPresent[2] {
				actStr = groupKeys[2]
			}
			k := fmt.Sprintf("%d|%s|%s", binTS, groupKeys[1], actStr)
			b := &aggOut{count: count, hosts: make(map[string]struct{}), sevSum: sums[2]}
			for _, h := range distincts[1] {
				b.hosts[h] = struct{}{}
			}
			got[k] = b
			return nil
		},
	)
	if err != nil || pruned || !handled || scanned != 120 {
		t.Fatalf("TryAggregateLogSegment failed: scanned=%d pruned=%v handled=%v err=%v", scanned, pruned, handled, err)
	}

	// Compute expected from raw rows.
	want := make(map[string]*aggOut)
	for _, r := range rows {
		if r.Severity == "DEBUG" {
			continue
		}
		binTS := (r.Timestamp / int64(time.Minute)) * int64(time.Minute)
		actStr := "<NIL>"
		if v, ok := r.Attrs["action"]; ok {
			actStr = v
		}
		k := fmt.Sprintf("%d|%s|%s", binTS, r.Service, actStr)
		b := want[k]
		if b == nil {
			b = &aggOut{hosts: make(map[string]struct{})}
			want[k] = b
		}
		b.count++
		b.hosts[r.Host] = struct{}{}
		b.sevSum += float64(r.SeverityNum)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("TryAggregateLogSegment mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	// Unsupported agg (p95) returns handled=false cleanly.
	_, _, handledP95, err := eng.TryAggregateLogSegment(ctx, *seg, ScanOptions{}, nil, nil, 0, [][2]string{{"p95", "severity_num"}}, nil)
	if err != nil || handledP95 {
		t.Fatalf("expected handled=false for p95, got handled=%v err=%v", handledP95, err)
	}
}

func TestTryAggregateLogSegmentDeltaByteArrayAndMultiRG(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newInternalTestEngine(t)
	eng.SetRowsPerRowGroup(250)
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	// Build 600 rows across 3 RGs with high-cardinality LCP>=4 attrs so Parquet V2 uses DeltaByteArray (dict == nil).
	rows := make([]model.LogRecord, 600)
	for i := range rows {
		act := "ALLOW"
		if i%5 == 0 {
			act = "BLOCK"
		}
		attrs := map[string]string{
			"waf.action":     act,
			"http.client_ip": fmt.Sprintf("10.200.%03d.%03d", (i/200)+10, (i%200)+1),
		}
		if i%4 == 0 {
			attrs["srcaddr"] = ""
		} else if i%4 != 3 {
			attrs["srcaddr"] = fmt.Sprintf("198.51.100.%03d", (i%250)+1)
		}
		rows[i] = model.LogRecord{
			TenantID:    "t-dba",
			Seq:         uint64(i + 1),
			Timestamp:   baseTS + int64(i)*int64(time.Millisecond),
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     "aws-waf",
			Host:        "h1",
			Body:        "waf event",
			Attrs:       attrs,
		}
	}
	seg, err := eng.WriteLogSegment(ctx, "t-dba", 0, rows)
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}

	// Verify at least one attr.http.client_ip page truly has Dictionary() == nil (DeltaByteArray).
	pf, closeFn, err := eng.openSegmentParquet(ctx, *seg)
	if err != nil {
		t.Fatalf("openSegmentParquet: %v", err)
	}
	rgs := pf.RowGroups()
	if len(rgs) < 2 {
		closeFn()
		t.Fatalf("expected >=2 RGs, got %d", len(rgs))
	}
	cm, ok := resolveLogV2ColMap(rgs[0])
	if !ok {
		closeFn()
		t.Fatalf("resolveLogV2ColMap failed")
	}
	ci, ok := cm.promoMap["http.client_ip"]
	if !ok {
		closeFn()
		t.Fatalf("expected http.client_ip promoted")
	}
	pages := rgs[0].ColumnChunks()[cm.promoCols[ci]].Pages()
	pg, pErr := pages.ReadPage()
	if pErr != nil {
		_ = pages.Close()
		closeFn()
		t.Fatalf("ReadPage: %v", pErr)
	}
	hasDict := pg.Dictionary() != nil
	parquet.Release(pg)
	_ = pages.Close()
	closeFn()
	if hasDict {
		t.Fatalf("expected http.client_ip to use non-dict DeltaByteArray encoding, got Dictionary() != nil")
	}

	// 1. Aggregation with dc on DeltaByteArray required + optional-with-nulls/empty columns.
	got := make(map[string]int64)
	gotDCClient := make(map[string]int)
	gotDCSrc := make(map[string]int)
	scanned, pruned, handled, err := eng.TryAggregateLogSegment(
		ctx, *seg, ScanOptions{},
		nil,
		[]string{"waf.action"},
		0,
		[][2]string{{"count", ""}, {"dc", "http.client_ip"}, {"dc", "srcaddr"}},
		func(groupKeys []string, groupPresent []bool, binTS int64, count int64, fieldCounts []int64, sums []float64, mins []any, maxs []any, distincts [][]string) error {
			got[groupKeys[0]] += count
			gotDCClient[groupKeys[0]] += len(distincts[1])
			gotDCSrc[groupKeys[0]] += len(distincts[2])
			return nil
		},
	)
	if err != nil || pruned || !handled || scanned != 600 {
		t.Fatalf("TryAggregateLogSegment DeltaByteArray failed: scanned=%d pruned=%v handled=%v err=%v", scanned, pruned, handled, err)
	}
	wantCnt := map[string]int64{}
	wantClient := map[string]map[string]struct{}{}
	wantSrc := map[string]map[string]struct{}{}
	for _, r := range rows {
		a := r.Attrs["waf.action"]
		wantCnt[a]++
		if wantClient[a] == nil {
			wantClient[a] = map[string]struct{}{}
			wantSrc[a] = map[string]struct{}{}
		}
		wantClient[a][r.Attrs["http.client_ip"]] = struct{}{}
		if v, ok := r.Attrs["srcaddr"]; ok {
			wantSrc[a][v] = struct{}{}
		}
	}
	if !reflect.DeepEqual(got, wantCnt) {
		t.Fatalf("counts mismatch: got=%v want=%v", got, wantCnt)
	}
	for a, set := range wantClient {
		if gotDCClient[a] != len(set) {
			t.Fatalf("dc(http.client_ip) mismatch for %s: got=%d want=%d", a, gotDCClient[a], len(set))
		}
		if gotDCSrc[a] != len(wantSrc[a]) {
			t.Fatalf("dc(srcaddr) mismatch for %s: got=%d want=%d", a, gotDCSrc[a], len(wantSrc[a]))
		}
	}

	// 2. groupBy + filter directly on a DeltaByteArray column.
	gotByIP := make(map[string]int64)
	_, _, handled2, err := eng.TryAggregateLogSegment(
		ctx, *seg, ScanOptions{},
		[][3]string{{"http.client_ip", "startswith", "10.200.011."}},
		[]string{"http.client_ip"},
		0,
		[][2]string{{"count", ""}},
		func(groupKeys []string, groupPresent []bool, binTS int64, count int64, fieldCounts []int64, sums []float64, mins []any, maxs []any, distincts [][]string) error {
			gotByIP[groupKeys[0]] += count
			return nil
		},
	)
	if err != nil || !handled2 {
		t.Fatalf("TryAggregateLogSegment filter+groupBy DeltaByteArray failed: handled=%v err=%v", handled2, err)
	}
	wantByIP := map[string]int64{}
	for _, r := range rows {
		ip := r.Attrs["http.client_ip"]
		if strings.HasPrefix(ip, "10.200.011.") {
			wantByIP[ip]++
		}
	}
	if !reflect.DeepEqual(gotByIP, wantByIP) {
		t.Fatalf("groupBy DeltaByteArray mismatch: got=%v want=%v", gotByIP, wantByIP)
	}
}

func TestAttrIPv4PromotionAndParquetCacheConcurrency(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newInternalTestEngine(t)
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	// Canonical IPv4 attr -> attr_ip.http.client_ip.
	rows := make([]model.LogRecord, 128)
	for i := range rows {
		rows[i] = model.LogRecord{
			TenantID:    "t-ip",
			Seq:         uint64(i + 1),
			Timestamp:   baseTS + int64(i)*1000,
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     "aws-waf",
			Host:        "h1",
			Body:        fmt.Sprintf("req %d", i),
			Attrs: map[string]string{
				"http.client_ip": fmt.Sprintf("18.%d.%d.%d", i%10, (i*7)%250, 1+(i%200)),
				"waf.action":     []string{"ALLOW", "BLOCK"}[i%2],
			},
		}
	}
	seg, err := eng.WriteLogSegment(ctx, "t-ip", 0, rows)
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}

	pf, closeFn, err := eng.openSegmentParquet(ctx, *seg)
	if err != nil {
		t.Fatalf("openSegmentParquet: %v", err)
	}
	cm, ok := resolveLogV2ColMap(pf.RowGroups()[0])
	closeFn()
	if !ok {
		t.Fatalf("resolveLogV2ColMap failed")
	}
	pi, ok := cm.promoMap["http.client_ip"]
	if !ok || !cm.promoIsIPv4[pi] {
		t.Fatalf("expected attr_ip.http.client_ip promoted as IPv4")
	}

	// Verify SearchTokens by octet + key + BloomEquals + ScanLogs full + TryAggregateLogSegment.
	var tokRows []model.LogRecord
	if _, _, err := eng.ScanLogs(ctx, *seg, ScanOptions{SearchTokens: []string{"18"}}, func(r model.LogRecord) bool {
		tokRows = append(tokRows, r)
		return true
	}); err != nil || len(tokRows) != len(rows) {
		t.Fatalf("SearchTokens octet mismatch: len=%d err=%v", len(tokRows), err)
	}

	targetIP := rows[5].Attrs["http.client_ip"]
	var bloomRows []model.LogRecord
	if _, _, err := eng.ScanLogs(ctx, *seg, ScanOptions{BloomEquals: map[string][]string{"http.client_ip": {targetIP}}}, func(r model.LogRecord) bool {
		bloomRows = append(bloomRows, r)
		return true
	}); err != nil || len(bloomRows) != 1 || bloomRows[0].Seq != rows[5].Seq {
		t.Fatalf("BloomEquals attr_ip mismatch: got=%+v err=%v", bloomRows, err)
	}

	gotDC := map[string]int{}
	_, _, handled, err := eng.TryAggregateLogSegment(
		ctx, *seg, ScanOptions{},
		[][3]string{{"http.client_ip", "startswith", "18.5."}},
		[]string{"waf.action"},
		0,
		[][2]string{{"dc", "http.client_ip"}},
		func(groupKeys []string, groupPresent []bool, binTS int64, count int64, fieldCounts []int64, sums []float64, mins []any, maxs []any, distincts [][]string) error {
			gotDC[groupKeys[0]] = len(distincts[0])
			return nil
		},
	)
	if err != nil || !handled {
		t.Fatalf("TryAggregateLogSegment attr_ip failed: handled=%v err=%v", handled, err)
	}
	wantDC := map[string]map[string]struct{}{}
	for _, r := range rows {
		if strings.HasPrefix(r.Attrs["http.client_ip"], "18.5.") {
			a := r.Attrs["waf.action"]
			if wantDC[a] == nil {
				wantDC[a] = map[string]struct{}{}
			}
			wantDC[a][r.Attrs["http.client_ip"]] = struct{}{}
		}
	}
	for a, set := range wantDC {
		if gotDC[a] != len(set) {
			t.Fatalf("attr_ip dc mismatch for %s: got=%d want=%d", a, gotDC[a], len(set))
		}
	}

	// Concurrent reads + >64 segment LRU FD eviction + concurrent DeleteSegmentBlobs under -race.
	segs := make([]*model.SegmentMeta, 72)
	for i := range segs {
		segs[i], err = eng.WriteLogSegment(ctx, "t-lru", 0, rows[:16])
		if err != nil {
			t.Fatalf("WriteLogSegment %d: %v", i, err)
		}
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < len(segs); i++ {
				s := segs[(i+id*7)%len(segs)]
				_, _, _ = eng.ScanLogs(ctx, *s, ScanOptions{}, func(model.LogRecord) bool { return true })
			}
		}(g)
	}
	// Delete half the segments concurrently while readers run.
	for i := 0; i < len(segs); i += 2 {
		eng.DeleteSegmentBlobs(ctx, *segs[i])
	}
	wg.Wait()
	eng.parquetCache.mu.Lock()
	openFiles := eng.parquetCache.openFiles
	eng.parquetCache.mu.Unlock()
	if openFiles > maxCachedOpenFiles {
		t.Fatalf("openFiles exceeded cap: %d > %d", openFiles, maxCachedOpenFiles)
	}
}

func BenchmarkTryAggregateLogSegmentWAF(b *testing.B) {
	ctx := context.Background()
	tmp := b.TempDir()
	local, err := NewLocalFSStore(filepath.Join(tmp, "blobs"))
	if err != nil {
		b.Fatal(err)
	}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = ms.Close() })
	eng := NewEngine(local, ms, config.Default())
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	rng := rand.New(rand.NewPCG(1, 2))
	rows := make([]model.LogRecord, 4096)
	for i := range rows {
		act := "ALLOW"
		if i%5 == 0 {
			act = "BLOCK"
		}
		rows[i] = model.LogRecord{
			TenantID:    "acme-prod",
			Seq:         uint64(i + 1),
			Timestamp:   baseTS + int64(i)*int64(time.Millisecond)*5,
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     "aws-waf",
			Host:        "acme-siem-node",
			Body:        "waf",
			Attrs: map[string]string{
				"waf.action":     act,
				"http.client_ip": fmt.Sprintf("18.%d.%d.%d", rng.IntN(180), rng.IntN(255), 1+rng.IntN(254)),
			},
		}
	}
	seg, err := eng.WriteLogSegment(ctx, "acme-prod", 0, rows)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, handled, err := eng.TryAggregateLogSegment(
			ctx, *seg, ScanOptions{},
			nil,
			[]string{"waf.action"},
			0,
			[][2]string{{"count", ""}, {"dc", "http.client_ip"}},
			func([]string, []bool, int64, int64, []int64, []float64, []any, []any, [][]string) error {
				return nil
			},
		)
		if err != nil || !handled {
			b.Fatalf("TryAggregateLogSegment handled=%v err=%v", handled, err)
		}
	}
}

func TestCompactL1ToL2EnforcesCapsBeforeMinBatch(t *testing.T) {
	ctx := context.Background()
	eng, _, ms := newInternalTestEngine(t)
	baseTS := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC).UnixNano()

	// Create 4 real small L1 segments, then artificially bump their recorded SizeBytes to 60 MiB each
	// (4 * 60 MiB = 240 MiB > maxCompactedL2Bytes=128 MiB). compactL1ToL2 must split into a 2-segment
	// batch (120 MiB <= 128 MiB) instead of forcing minBatch=4 (240 MiB).
	var l1 []model.SegmentMeta
	for s := 0; s < 4; s++ {
		seg, err := eng.WriteLogSegment(ctx, "t-cap", 1, []model.LogRecord{{
			Seq:       uint64(s + 1),
			Timestamp: baseTS + int64(s)*1000,
			Severity:  "INFO",
			Service:   "api",
			Host:      "h1",
			Body:      fmt.Sprintf("l1-%d", s),
		}})
		if err != nil {
			t.Fatalf("WriteLogSegment L1 %d: %v", s, err)
		}
		seg.SizeBytes = 60 << 20
		l1 = append(l1, *seg)
	}

	compacted, err := eng.compactL1ToL2(ctx, "t-cap", model.SignalLogs, l1, 4)
	if err != nil {
		t.Fatalf("compactL1ToL2: %v", err)
	}
	if compacted != 2 {
		t.Fatalf("expected 2 segments compacted within 128 MiB cap before minBatch=4, got %d", compacted)
	}
	segs, err := ms.ListSegments(ctx, "t-cap", model.SignalLogs, 0, math.MaxInt64)
	if err != nil {
		t.Fatalf("ListSegments: %v", err)
	}
	var l2Count, l1Count int
	for _, s := range segs {
		switch s.Level {
		case 1:
			l1Count++
		case 2:
			l2Count++
		}
	}
	if l2Count != 1 || l1Count != 2 {
		t.Fatalf("expected 1 L2 and 2 remaining L1 segments, got l2=%d l1=%d", l2Count, l1Count)
	}

	// If head segments individually exceed cap with their neighbor (e.g. 90 MiB each),
	// compactL1ToL2 must skip oversized heads and compact the 4 trailing small segments.
	var mixed []model.SegmentMeta
	for i := 0; i < 6; i++ {
		seg, err := eng.WriteLogSegment(ctx, "t-skip", 1, []model.LogRecord{{
			Seq:       uint64(i + 1),
			Timestamp: baseTS + int64(i)*1000,
			Severity:  "INFO",
			Service:   "api",
			Host:      "h1",
			Body:      fmt.Sprintf("mixed-%d", i),
		}})
		if err != nil {
			t.Fatalf("WriteLogSegment mixed %d: %v", i, err)
		}
		if i < 2 {
			seg.RowCount = maxCompactedL2Rows // saturates L2 row cap with any neighbor
		}
		mixed = append(mixed, *seg)
	}
	compactedMixed, err := eng.compactL1ToL2(ctx, "t-skip", model.SignalLogs, mixed, 4)
	if err != nil {
		t.Fatalf("compactL1ToL2 mixed: %v", err)
	}
	if compactedMixed != 4 {
		t.Fatalf("expected 4 trailing small L1 segments compacted after skipping 2 oversized heads, got %d", compactedMixed)
	}
}
