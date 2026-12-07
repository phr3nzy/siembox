package storage_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

type countingBlobStore struct {
	inner       storage.BlobStore
	mu          sync.Mutex
	parquetGets int
	indexGets   int
}

func (c *countingBlobStore) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return c.inner.Put(ctx, key, r, size)
}

func (c *countingBlobStore) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	c.mu.Lock()
	if strings.HasSuffix(key, ".parquet") {
		c.parquetGets++
	} else if strings.HasSuffix(key, ".sbidx") {
		c.indexGets++
	}
	c.mu.Unlock()
	return c.inner.Get(ctx, key)
}

func (c *countingBlobStore) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	return c.inner.GetRange(ctx, key, offset, length)
}

func (c *countingBlobStore) Stat(ctx context.Context, key string) (int64, error) {
	return c.inner.Stat(ctx, key)
}

func (c *countingBlobStore) Delete(ctx context.Context, key string) error {
	return c.inner.Delete(ctx, key)
}

func (c *countingBlobStore) List(ctx context.Context, prefix string) ([]string, error) {
	return c.inner.List(ctx, prefix)
}

func (c *countingBlobStore) counts() (parquetGets, indexGets int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.parquetGets, c.indexGets
}

func (c *countingBlobStore) resetCounts() {
	c.mu.Lock()
	c.parquetGets = 0
	c.indexGets = 0
	c.mu.Unlock()
}

func newTestEngine(t *testing.T) (*storage.Engine, *countingBlobStore, *meta.Store, string) {
	t.Helper()
	tmp := t.TempDir()
	blobDir := filepath.Join(tmp, "blobs")
	local, err := storage.NewLocalFSStore(blobDir)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	spy := &countingBlobStore{inner: local}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() { _ = ms.Close() })

	cfg := config.Default()
	cfg.RetentionLogsDays = 30
	cfg.RetentionMetricsDays = 90
	eng := storage.NewEngine(spy, ms, cfg)
	return eng, spy, ms, blobDir
}

func TestLocalFSStoreAtomicAndTraversalGuard(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "store")
	fs, err := storage.NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}

	payload := []byte("columnar-segment-bytes")
	if err := fs.Put(ctx, "segments/t1/logs/2026-11-29/seg1.parquet", bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("Put: %v", err)
	}

	rc, sz, err := fs.Get(ctx, "segments/t1/logs/2026-11-29/seg1.parquet")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || sz != int64(len(payload)) || !bytes.Equal(got, payload) {
		t.Fatalf("Get mismatch: sz=%d got=%q err=%v", sz, got, err)
	}

	keys, err := fs.List(ctx, "segments/t1/")
	if err != nil || len(keys) != 1 || keys[0] != "segments/t1/logs/2026-11-29/seg1.parquet" {
		t.Fatalf("List unexpected: keys=%v err=%v", keys, err)
	}

	if err := fs.Delete(ctx, "segments/t1/logs/2026-11-29/seg1.parquet"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, _, err := fs.Get(ctx, "segments/t1/logs/2026-11-29/seg1.parquet"); err == nil {
		t.Fatal("expected error getting deleted blob")
	}

	badKeys := []string{
		"../outside.txt",
		"segments/../../escape.txt",
		"/etc/passwd",
		`segments\windows\backslash`,
		"",
	}
	for _, bad := range badKeys {
		if err := fs.Put(ctx, bad, bytes.NewReader([]byte("x")), 1); err == nil {
			t.Fatalf("expected path traversal rejection on Put(%q)", bad)
		}
		if _, _, err := fs.Get(ctx, bad); err == nil {
			t.Fatalf("expected path traversal rejection on Get(%q)", bad)
		}
		if err := fs.Delete(ctx, bad); err == nil {
			t.Fatalf("expected path traversal rejection on Delete(%q)", bad)
		}
	}
}

func TestS3StoreSigV4Roundtrip(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=test-access/") ||
			!strings.Contains(auth, "SignedHeaders=host;x-amz-content-sha256;x-amz-date") ||
			r.Header.Get("X-Amz-Date") == "" ||
			r.Header.Get("X-Amz-Content-Sha256") == "" {
			http.Error(w, "missing or invalid SigV4 headers", http.StatusForbidden)
			return
		}

		trimmed := strings.TrimPrefix(r.URL.Path, "/siembox-bucket")
		trimmed = strings.TrimPrefix(trimmed, "/")

		mu.Lock()
		defer mu.Unlock()

		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			prefix := r.URL.Query().Get("prefix")
			var keys []string
			for k := range objects {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>`)
			for _, k := range keys {
				_, _ = io.WriteString(w, fmt.Sprintf("<Contents><Key>%s</Key></Contents>", k))
			}
			_, _ = io.WriteString(w, `</ListBucketResult>`)
			return
		}

		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objects[trimmed] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := objects[trimmed]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b)))
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(objects, trimmed)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	s3, err := storage.NewS3Store(srv.URL, "auto", "siembox-bucket", "test-access", "test-secret")
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}

	ctx := context.Background()
	data := []byte("r2-compatible-parquet-object")
	key := "segments/ten-1/logs/2026-11-29/obj.parquet"
	if err := s3.Put(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("s3.Put: %v", err)
	}

	rc, sz, err := s3.Get(ctx, key)
	if err != nil {
		t.Fatalf("s3.Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if sz != int64(len(data)) || !bytes.Equal(got, data) {
		t.Fatalf("s3.Get mismatch: sz=%d got=%q", sz, got)
	}

	listed, err := s3.List(ctx, "segments/ten-1/")
	if err != nil || len(listed) != 1 || listed[0] != key {
		t.Fatalf("s3.List mismatch: %v, err=%v", listed, err)
	}

	if err := s3.Delete(ctx, key); err != nil {
		t.Fatalf("s3.Delete: %v", err)
	}
	if _, _, err := s3.Get(ctx, key); err == nil {
		t.Fatal("expected error after s3.Delete")
	}
}

func TestParquetZstdRoundtripLogsSpansMetrics(t *testing.T) {
	ctx := context.Background()
	eng, _, _, _ := newTestEngine(t)

	nowNS := time.Date(2026, 11, 29, 6, 0, 0, 0, time.UTC).UnixNano()

	logsIn := []model.LogRecord{
		{
			TenantID:    "tenant-1",
			Seq:         1,
			Timestamp:   nowNS,
			IngestTS:    nowNS + 50,
			TraceID:     "4bf92f3577b34da6a3ce929d0e0e4736",
			SpanID:      "00f067aa0ba902b7",
			Severity:    "ERROR",
			SeverityNum: 17,
			Service:     "payments-api",
			Host:        "prod-node-01",
			Body:        "database connection refused from 10.20.30.40",
			Attrs:       map[string]string{"src_ip": "10.20.30.40", "user.name": "alice", "db.system": "postgres"},
		},
		{
			TenantID:    "tenant-1",
			Seq:         2,
			Timestamp:   nowNS + 1000,
			IngestTS:    nowNS + 1050,
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     "auth-api",
			Host:        "prod-node-02",
			Body:        "token refreshed successfully",
		},
	}

	logSeg, err := eng.WriteLogSegment(ctx, "tenant-1", 0, logsIn)
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}
	var logsOut []model.LogRecord
	scanned, pruned, err := eng.ScanLogs(ctx, *logSeg, storage.ScanOptions{}, func(r model.LogRecord) bool {
		logsOut = append(logsOut, r)
		return true
	})
	if err != nil || pruned || scanned != 2 || len(logsOut) != 2 {
		t.Fatalf("ScanLogs got scanned=%d pruned=%v len=%d err=%v", scanned, pruned, len(logsOut), err)
	}
	if !reflect.DeepEqual(logsOut[0], logsIn[0]) {
		t.Fatalf("log[0] roundtrip mismatch:\ngot:  %+v\nwant: %+v", logsOut[0], logsIn[0])
	}
	if logsOut[1].Body != logsIn[1].Body || logsOut[1].Seq != 2 {
		t.Fatalf("log[1] roundtrip mismatch: %+v", logsOut[1])
	}

	spansIn := []model.SpanRecord{
		{
			TenantID:     "tenant-1",
			Seq:          10,
			Timestamp:    nowNS,
			EndTimestamp: nowNS + 5_000_000,
			DurationNS:   5_000_000,
			TraceID:      "4bf92f3577b34da6a3ce929d0e0e4736",
			SpanID:       "00f067aa0ba902b7",
			ParentSpanID: "1111222233334444",
			Service:      "payments-api",
			Operation:    "POST /v1/charge",
			Kind:         "SERVER",
			StatusCode:   "ERROR",
			StatusMsg:    "pq: deadlock detected",
			Host:         "prod-node-01",
			Attrs:        map[string]string{"http.status_code": "500", "src_ip": "198.51.100.9"},
			Events: []model.SpanEvent{
				{Timestamp: nowNS + 1_000_000, Name: "exception", Attrs: map[string]string{"exception.type": "DBError"}},
			},
		},
	}
	spanSeg, err := eng.WriteSpanSegment(ctx, "tenant-1", 0, spansIn)
	if err != nil {
		t.Fatalf("WriteSpanSegment: %v", err)
	}
	var spansOut []model.SpanRecord
	scannedSpans, prunedSpans, err := eng.ScanSpans(ctx, *spanSeg, storage.ScanOptions{}, func(r model.SpanRecord) bool {
		spansOut = append(spansOut, r)
		return true
	})
	if err != nil || prunedSpans || scannedSpans != 1 || !reflect.DeepEqual(spansOut, spansIn) {
		t.Fatalf("ScanSpans mismatch: scanned=%d pruned=%v got=%+v want=%+v err=%v", scannedSpans, prunedSpans, spansOut, spansIn, err)
	}

	metricsIn := []model.MetricPoint{
		{
			TenantID:        "tenant-1",
			Seq:             100,
			Timestamp:       nowNS,
			Name:            "http.server.duration_ms",
			Kind:            model.MetricKindHistogram,
			Value:           42.5,
			Count:           12,
			Sum:             510.0,
			Buckets:         []float64{5, 10, 25, 50, 100},
			BucketCounts:    []uint64{1, 2, 4, 4, 1},
			Service:         "payments-api",
			Host:            "prod-node-01",
			Attrs:           map[string]string{"http.route": "/v1/charge"},
			ExemplarTraceID: "4bf92f3577b34da6a3ce929d0e0e4736",
			ExemplarSpanID:  "00f067aa0ba902b7",
		},
	}
	metricSeg, err := eng.WriteMetricSegment(ctx, "tenant-1", 0, metricsIn)
	if err != nil {
		t.Fatalf("WriteMetricSegment: %v", err)
	}
	var metricsOut []model.MetricPoint
	scannedMetrics, prunedMetrics, err := eng.ScanMetrics(ctx, *metricSeg, storage.ScanOptions{}, func(r model.MetricPoint) bool {
		metricsOut = append(metricsOut, r)
		return true
	})
	if err != nil || prunedMetrics || scannedMetrics != 1 || !reflect.DeepEqual(metricsOut, metricsIn) {
		t.Fatalf("ScanMetrics mismatch: scanned=%d pruned=%v got=%+v want=%+v err=%v", scannedMetrics, prunedMetrics, metricsOut, metricsIn, err)
	}
}

func TestSBIDXBloomPruningAndLookupTrace(t *testing.T) {
	ctx := context.Background()
	eng, spy, _, _ := newTestEngine(t)
	baseTS := time.Date(2026, 11, 29, 7, 0, 0, 0, time.UTC).UnixNano()

	targetTrace := "deadbeef000011112222333344445555"

	// Write 5 span segments + 5 log segments for tenant-a; ONLY segment #2 contains targetTrace.
	for segIdx := 0; segIdx < 5; segIdx++ {
		trID := fmt.Sprintf("other-trace-%04d", segIdx)
		if segIdx == 2 {
			trID = targetTrace
		}
		_, err := eng.WriteSpanSegment(ctx, "tenant-a", 0, []model.SpanRecord{
			{
				Seq:          uint64(segIdx + 1),
				Timestamp:    baseTS + int64(segIdx*1000),
				EndTimestamp: baseTS + int64(segIdx*1000+500),
				TraceID:      trID,
				SpanID:       fmt.Sprintf("sp-%d", segIdx),
				Service:      fmt.Sprintf("svc-%d", segIdx),
				Operation:    "GET /test",
				Host:         fmt.Sprintf("host-%d", segIdx),
			},
		})
		if err != nil {
			t.Fatalf("WriteSpanSegment(%d): %v", segIdx, err)
		}
		_, err = eng.WriteLogSegment(ctx, "tenant-a", 0, []model.LogRecord{
			{
				Seq:       uint64(segIdx + 100),
				Timestamp: baseTS + int64(segIdx*1000),
				TraceID:   trID,
				SpanID:    fmt.Sprintf("sp-%d", segIdx),
				Service:   fmt.Sprintf("svc-%d", segIdx),
				Host:      fmt.Sprintf("host-%d", segIdx),
				Severity:  "ERROR",
				Body:      fmt.Sprintf("log in seg %d", segIdx),
				Attrs:     map[string]string{"user": fmt.Sprintf("user-%d", segIdx), "src_ip": fmt.Sprintf("10.0.0.%d", segIdx+1)},
			},
		})
		if err != nil {
			t.Fatalf("WriteLogSegment(%d): %v", segIdx, err)
		}
	}

	// Write another tenant's segment WITH the same traceID to verify strict tenant isolation.
	_, err := eng.WriteSpanSegment(ctx, "tenant-b", 0, []model.SpanRecord{
		{Seq: 999, Timestamp: baseTS, EndTimestamp: baseTS + 100, TraceID: targetTrace, SpanID: "sp-evil", Service: "evil"},
	})
	if err != nil {
		t.Fatalf("WriteSpanSegment tenant-b: %v", err)
	}

	spy.resetCounts()

	spans, logs, err := eng.LookupTrace(ctx, "tenant-a", targetTrace)
	if err != nil {
		t.Fatalf("LookupTrace: %v", err)
	}
	if len(spans) != 1 || spans[0].SpanID != "sp-2" || spans[0].TenantID != "tenant-a" {
		t.Fatalf("unexpected LookupTrace spans: %+v", spans)
	}
	if len(logs) != 1 || logs[0].Body != "log in seg 2" || logs[0].TenantID != "tenant-a" {
		t.Fatalf("unexpected LookupTrace logs: %+v", logs)
	}

	// 4 out of 5 span segments and 4 out of 5 log segments MUST have been skipped without opening .parquet!
	parquetGets, indexGets := spy.counts()
	if indexGets != 10 {
		t.Fatalf("expected 10 .sbidx reads for tenant-a (5 spans + 5 logs), got %d", indexGets)
	}
	if parquetGets != 2 {
		t.Fatalf("expected Bloom filter to skip 100%% of non-matching .parquet segments (2 reads total), got %d", parquetGets)
	}
}

func TestSBIDXTokenRowGroupPruningAndCorruptFallback(t *testing.T) {
	ctx := context.Background()
	eng, spy, _, _ := newTestEngine(t)
	eng.SetRowsPerRowGroup(10)

	baseTS := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC).UnixNano()
	var rows []model.LogRecord
	for i := 0; i < 50; i++ {
		body := fmt.Sprintf("routine heartbeat message number %d", i)
		if i == 34 {
			body = "CRITICAL kernel segfault_canary_token_xyz at address 0xdead"
		}
		rows = append(rows, model.LogRecord{
			Seq:       uint64(i + 1),
			Timestamp: baseTS + int64(i*100),
			Severity:  "INFO",
			Service:   "kernel-mon",
			Host:      "node-7",
			Body:      body,
		})
	}

	seg, err := eng.WriteLogSegment(ctx, "tenant-rg", 0, rows)
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}

	// 1. Token present ONLY in rowGroup #3 (rows 30..39): must scan ONLY 10 rows instead of 50!
	var matched []model.LogRecord
	scanned, pruned, err := eng.ScanLogs(ctx, *seg, storage.ScanOptions{
		SearchTokens: []string{"segfault_canary_token_xyz"},
	}, func(r model.LogRecord) bool {
		matched = append(matched, r)
		return true
	})
	if err != nil {
		t.Fatalf("ScanLogs token match: %v", err)
	}
	if pruned || scanned != 10 || len(matched) != 1 || matched[0].Seq != 35 {
		t.Fatalf("expected row-group pruning to scan 10 rows and match seq=35; got scanned=%d pruned=%v matched=%+v", scanned, pruned, matched)
	}

	// 2. Non-existent token: must prune entire segment without opening .parquet!
	spy.resetCounts()
	scannedNone, prunedNone, err := eng.ScanLogs(ctx, *seg, storage.ScanOptions{
		SearchTokens: []string{"never_seen_token_999"},
	}, func(r model.LogRecord) bool {
		t.Fatalf("unexpected row emitted: %+v", r)
		return true
	})
	if err != nil || !prunedNone || scannedNone != 0 {
		t.Fatalf("expected pruned=true scanned=0, got scanned=%d pruned=%v err=%v", scannedNone, prunedNone, err)
	}
	if pGets, _ := spy.counts(); pGets != 0 {
		t.Fatalf("expected 0 .parquet opens when token postings prune whole segment, got %d", pGets)
	}

	// 3. Corrupt .sbidx CRC32C: must fall back gracefully to full Parquet scan and STILL return exact match!
	corruptBytes := []byte("SBIX\xff\xff\xff\xffcorrupted-index-payload")
	if err := spy.Put(ctx, seg.IndexKey, bytes.NewReader(corruptBytes), int64(len(corruptBytes))); err != nil {
		t.Fatalf("Put corrupt index: %v", err)
	}
	matched = nil
	scannedCorrupt, prunedCorrupt, err := eng.ScanLogs(ctx, *seg, storage.ScanOptions{
		SearchTokens: []string{"segfault_canary_token_xyz"},
	}, func(r model.LogRecord) bool {
		matched = append(matched, r)
		return true
	})
	if err != nil {
		t.Fatalf("expected graceful fallback on corrupt .sbidx, got err: %v", err)
	}
	if prunedCorrupt || scannedCorrupt != 50 || len(matched) != 1 || matched[0].Seq != 35 {
		t.Fatalf("corrupt .sbidx fallback mismatch: scanned=%d pruned=%v matched=%+v", scannedCorrupt, prunedCorrupt, matched)
	}

	// 4. Missing .sbidx: delete sidecar completely and verify graceful fallback!
	if err := spy.Delete(ctx, seg.IndexKey); err != nil {
		t.Fatalf("Delete index: %v", err)
	}
	matched = nil
	scannedMissing, _, err := eng.ScanLogs(ctx, *seg, storage.ScanOptions{
		SearchTokens: []string{"segfault_canary_token_xyz"},
	}, func(r model.LogRecord) bool {
		matched = append(matched, r)
		return true
	})
	if err != nil || scannedMissing != 50 || len(matched) != 1 || matched[0].Seq != 35 {
		t.Fatalf("missing .sbidx fallback mismatch: scanned=%d matched=%+v err=%v", scannedMissing, matched, err)
	}
}

func TestCompactionL0ToL1AndEnforceRetention(t *testing.T) {
	ctx := context.Background()
	eng, spy, ms, blobDir := newTestEngine(t)
	now := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)

	var oldKeys []string
	seq := uint64(1)
	for s := 0; s < 3; s++ {
		var batch []model.LogRecord
		for j := 0; j < 15; j++ {
			batch = append(batch, model.LogRecord{
				Seq:       seq,
				Timestamp: now.Add(-time.Hour).UnixNano() + int64(s*1000+j),
				Severity:  "WARN",
				Service:   fmt.Sprintf("svc-%d", j%2),
				Host:      "host-compact",
				Body:      fmt.Sprintf("event-%d", seq),
			})
			seq++
		}
		seg, err := eng.WriteLogSegment(ctx, "tenant-compact", 0, batch)
		if err != nil {
			t.Fatalf("WriteLogSegment(%d): %v", s, err)
		}
		oldKeys = append(oldKeys, seg.ObjectKey, seg.IndexKey)
	}

	compacted, err := eng.CompactOnce(ctx, "tenant-compact")
	if err != nil {
		t.Fatalf("CompactOnce: %v", err)
	}
	if compacted == 0 {
		t.Fatal("expected CompactOnce > 0")
	}

	segs, err := ms.ListSegments(ctx, "tenant-compact", model.SignalLogs, 0, math.MaxInt64)
	if err != nil {
		t.Fatalf("ListSegments: %v", err)
	}
	if len(segs) != 1 || segs[0].Level != 1 || segs[0].RowCount != 45 {
		t.Fatalf("expected 1 L1 segment with RowCount=45, got %+v", segs)
	}

	// Old L0 blobs must remain present during the >=2m grace period until drained or closed.
	for _, k := range oldKeys {
		rc, _, err := spy.Get(ctx, k)
		if err != nil {
			t.Fatalf("expected old L0 blob %q to remain during compaction grace period: %v", k, err)
		}
		_ = rc.Close()
	}

	// Clean Close drains pending compaction tombstones immediately.
	if err := eng.Close(); err != nil {
		t.Fatalf("eng.Close: %v", err)
	}
	for _, k := range oldKeys {
		if _, _, err := spy.Get(ctx, k); err == nil {
			t.Fatalf("expected old L0 blob %q to be deleted after eng.Close", k)
		}
	}

	// Scan compacted L1 segment and verify exact 45 rows preserved.
	var compactedRows []model.LogRecord
	_, _, err = eng.ScanLogs(ctx, segs[0], storage.ScanOptions{}, func(r model.LogRecord) bool {
		compactedRows = append(compactedRows, r)
		return true
	})
	if err != nil || len(compactedRows) != 45 {
		t.Fatalf("expected 45 rows in L1 segment, got %d (err=%v)", len(compactedRows), err)
	}

	// Retention test: write an expired segment (45 days old, > 30 day RetentionLogsDays).
	expiredTS := now.Add(-45 * 24 * time.Hour).UnixNano()
	expiredSeg, err := eng.WriteLogSegment(ctx, "tenant-compact", 1, []model.LogRecord{
		{Seq: 500, Timestamp: expiredTS, Service: "legacy", Severity: "INFO", Body: "old log"},
	})
	if err != nil {
		t.Fatalf("WriteLogSegment expired: %v", err)
	}

	deleted, err := eng.EnforceRetention(ctx, "tenant-compact", now)
	if err != nil || deleted != 1 {
		t.Fatalf("expected EnforceRetention deleted=1, got deleted=%d err=%v", deleted, err)
	}

	remaining, err := ms.ListSegments(ctx, "tenant-compact", model.SignalLogs, 0, math.MaxInt64)
	if err != nil || len(remaining) != 1 || remaining[0].ID == expiredSeg.ID {
		t.Fatalf("expected only fresh L1 segment to remain, got %+v (err=%v)", remaining, err)
	}
	if _, _, err := spy.Get(ctx, expiredSeg.ObjectKey); err == nil {
		t.Fatal("expected expired .parquet blob to be deleted")
	}

	// Ensure no leftover .tmp-blob-* files exist anywhere under blobDir.
	_ = filepath.WalkDir(blobDir, func(path string, d os.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), ".tmp-blob-") {
			t.Errorf("leftover temp file found: %s", path)
		}
		return nil
	})
}

func TestScanAndLookupTolerateMissingBlob(t *testing.T) {
	ctx := context.Background()
	eng, spy, _, _ := newTestEngine(t)
	nowNS := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC).UnixNano()

	logSeg, err := eng.WriteLogSegment(ctx, "tenant-race", 0, []model.LogRecord{
		{Seq: 1, Timestamp: nowNS, TraceID: "tr-missing", Service: "api", Body: "vanishing log"},
	})
	if err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}
	spanSeg, err := eng.WriteSpanSegment(ctx, "tenant-race", 0, []model.SpanRecord{
		{Seq: 2, Timestamp: nowNS, EndTimestamp: nowNS + 100, TraceID: "tr-missing", SpanID: "sp1", Service: "api", Operation: "GET"},
	})
	if err != nil {
		t.Fatalf("WriteSpanSegment: %v", err)
	}
	metSeg, err := eng.WriteMetricSegment(ctx, "tenant-race", 0, []model.MetricPoint{
		{Seq: 3, Timestamp: nowNS, Name: "cpu", Kind: "gauge", Value: 1.0, Service: "api"},
	})
	if err != nil {
		t.Fatalf("WriteMetricSegment: %v", err)
	}

	// Simulate concurrent compaction/retention deleting blobs before scan reads them.
	for _, k := range []string{logSeg.ObjectKey, spanSeg.ObjectKey, metSeg.ObjectKey} {
		if err := spy.Delete(ctx, k); err != nil {
			t.Fatalf("Delete(%s): %v", k, err)
		}
	}

	scanned, pruned, err := eng.ScanLogs(ctx, *logSeg, storage.ScanOptions{}, nil)
	if err != nil || !pruned || scanned != 0 {
		t.Fatalf("ScanLogs missing blob expected (0, true, nil), got (%d, %v, %v)", scanned, pruned, err)
	}
	scanned, pruned, err = eng.ScanSpans(ctx, *spanSeg, storage.ScanOptions{}, nil)
	if err != nil || !pruned || scanned != 0 {
		t.Fatalf("ScanSpans missing blob expected (0, true, nil), got (%d, %v, %v)", scanned, pruned, err)
	}
	scanned, pruned, err = eng.ScanMetrics(ctx, *metSeg, storage.ScanOptions{}, nil)
	if err != nil || !pruned || scanned != 0 {
		t.Fatalf("ScanMetrics missing blob expected (0, true, nil), got (%d, %v, %v)", scanned, pruned, err)
	}
	if _, _, err := eng.LookupTrace(ctx, "tenant-race", "tr-missing"); err != nil {
		t.Fatalf("LookupTrace missing blob expected nil error, got %v", err)
	}
}

func TestRawBytesCompressionMigrationAndLegacyBackfill(t *testing.T) {
	ctx := context.Background()

	// 1. Verify schema upgrade on a pre-v1.5.0 SQLite database lacking segments.raw_bytes.
	legacyDBPath := filepath.Join(t.TempDir(), "legacy-meta.db")
	rawDB, err := sql.Open("sqlite", legacyDBPath)
	if err != nil {
		t.Fatalf("sql.Open legacy: %v", err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE segments (
			id         TEXT PRIMARY KEY,
			tenant_id  TEXT NOT NULL,
			signal     TEXT NOT NULL,
			level      INTEGER NOT NULL,
			min_ts     INTEGER NOT NULL,
			max_ts     INTEGER NOT NULL,
			min_seq    INTEGER NOT NULL,
			max_seq    INTEGER NOT NULL,
			row_count  INTEGER NOT NULL,
			size_bytes INTEGER NOT NULL,
			object_key TEXT NOT NULL,
			index_key  TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
	`)
	_ = rawDB.Close()
	if err != nil {
		t.Fatalf("create legacy segments table: %v", err)
	}

	ms, err := meta.Open(legacyDBPath)
	if err != nil {
		t.Fatalf("meta.Open on legacy schema: %v", err)
	}
	defer ms.Close()

	blobStore, err := storage.NewLocalFSStore(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	eng := storage.NewEngine(blobStore, ms, config.Default())

	nowNS := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC).UnixNano()
	var logs []model.LogRecord
	for i := 0; i < 150; i++ {
		logs = append(logs, model.LogRecord{
			Seq:       uint64(i + 1),
			Timestamp: nowNS + int64(i)*1000,
			IngestTS:  nowNS + int64(i)*1000,
			Severity:  "WARN",
			Service:   "api-gateway",
			Host:      "prod-gw-01",
			Body:      fmt.Sprintf("Failed password for deploy from 198.51.100.42 port %d ssh2", 49000+i),
			Attrs: map[string]string{
				"src_ip":         "198.51.100.42",
				"event.category": "authentication",
				"event.outcome":  "failure",
			},
		})
	}
	seg1, err := eng.WriteLogSegment(ctx, "tenant-comp", 0, logs[:75])
	if err != nil {
		t.Fatalf("WriteLogSegment 1: %v", err)
	}
	seg2, err := eng.WriteLogSegment(ctx, "tenant-comp", 0, logs[75:])
	if err != nil {
		t.Fatalf("WriteLogSegment 2: %v", err)
	}
	if seg1.RawBytes <= seg1.SizeBytes || seg2.RawBytes <= seg2.SizeBytes {
		t.Fatalf("expected RawBytes > SizeBytes on 75-row Zstd Parquet segment, got seg1=(%d vs %d), seg2=(%d vs %d)",
			seg1.RawBytes, seg1.SizeBytes, seg2.RawBytes, seg2.SizeBytes)
	}
	origRawTotal := seg1.RawBytes + seg2.RawBytes

	// Compact L0 -> L1 and verify total RawBytes is preserved identically!
	if _, err := eng.CompactOnce(ctx, "tenant-comp"); err != nil {
		t.Fatalf("CompactOnce: %v", err)
	}
	sumAfterCompact, err := ms.GetTenantStorageSummary(ctx, "tenant-comp")
	if err != nil {
		t.Fatalf("GetTenantStorageSummary: %v", err)
	}
	if sumAfterCompact.L1Segments != 1 || sumAfterCompact.L0Segments != 0 || sumAfterCompact.RowCount != 150 {
		t.Fatalf("unexpected L1 summary: %+v", sumAfterCompact)
	}
	if sumAfterCompact.RawBytes != origRawTotal {
		t.Fatalf("expected RawBytes=%d preserved across compaction, got %d", origRawTotal, sumAfterCompact.RawBytes)
	}

	// 2. Simulate pre-existing legacy segments with raw_bytes = 0 (including one missing blob) and run BackfillLegacySegmentRawBytes.
	segs, _ := ms.ListSegments(ctx, "tenant-comp", model.SignalLogs, 0, math.MaxInt64)
	reopenSQL, err := sql.Open("sqlite", legacyDBPath)
	if err != nil {
		t.Fatalf("reopen raw sql: %v", err)
	}
	_, err = reopenSQL.Exec(`UPDATE segments SET raw_bytes = 0`)
	_ = reopenSQL.Close()
	if err != nil {
		t.Fatalf("zero raw_bytes: %v", err)
	}

	// Register a synthetic legacy segment whose blob does not exist to verify missing-blob fallback terminates cleanly.
	_ = ms.RegisterSegment(ctx, model.SegmentMeta{
		ID:        "missing-legacy-seg",
		TenantID:  "tenant-comp",
		Signal:    model.SignalSpans,
		Level:     1,
		MinTS:     nowNS,
		MaxTS:     nowNS + 100,
		RowCount:  20,
		SizeBytes: 2048,
		RawBytes:  0,
		ObjectKey: "segments/tenant-comp/spans/missing.parquet",
		IndexKey:  "segments/tenant-comp/spans/missing.sbidx",
	})

	// Verify mid-backfill summary never divides 0 raw_bytes by positive size_bytes (neutral >= size_bytes fallback).
	sumBeforeBackfill, err := ms.GetTenantStorageSummary(ctx, "tenant-comp")
	if err != nil {
		t.Fatalf("GetTenantStorageSummary pre-backfill: %v", err)
	}
	if sumBeforeBackfill.RawBytes < sumBeforeBackfill.StorageBytes {
		t.Fatalf("expected pre-backfill RawBytes >= StorageBytes fallback, got raw=%d disk=%d",
			sumBeforeBackfill.RawBytes, sumBeforeBackfill.StorageBytes)
	}

	// Bounded batch backfill (limit=1) leaves remaining=true, then full backfill finishes remaining=false.
	more, err := eng.BackfillLegacySegmentRawBytesLimit(ctx, 1)
	if err != nil || !more {
		t.Fatalf("expected BackfillLegacySegmentRawBytesLimit(1) more=true, got more=%v err=%v", more, err)
	}
	if err := eng.BackfillLegacySegmentRawBytes(ctx); err != nil {
		t.Fatalf("BackfillLegacySegmentRawBytes: %v", err)
	}
	sumBackfilled, err := ms.GetTenantStorageSummary(ctx, "tenant-comp")
	if err != nil {
		t.Fatalf("GetTenantStorageSummary after backfill: %v", err)
	}
	if sumBackfilled.BySignal[model.SignalLogs].RawBytes != origRawTotal || len(segs) != 1 {
		t.Fatalf("expected backfilled log RawBytes=%d, got %+v", origRawTotal, sumBackfilled.BySignal[model.SignalLogs])
	}
	if sumBackfilled.BySignal[model.SignalSpans].RawBytes < 2048 {
		t.Fatalf("expected fallback RawBytes >= SizeBytes on missing blob segment, got %+v", sumBackfilled.BySignal[model.SignalSpans])
	}
}

func TestScanSpansSkipAttrsPreservesStatusMsgAndEventsUnlessNarrowlyProjected(t *testing.T) {
	ctx := context.Background()
	eng, _, _, _ := newTestEngine(t)
	nowNS := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC).UnixNano()

	seg, err := eng.WriteSpanSegment(ctx, "tenant-proj", 0, []model.SpanRecord{{
		Seq:          1,
		Timestamp:    nowNS,
		EndTimestamp: nowNS + int64(5*time.Millisecond),
		DurationNS:   int64(5 * time.Millisecond),
		TraceID:      "tr-proj-1",
		SpanID:       "sp-proj-1",
		Service:      "checkout-api",
		Operation:    "POST /checkout",
		Kind:         "SERVER",
		StatusCode:   "ERROR",
		StatusMsg:    "upstream connection refused",
		Host:         "prod-1",
		Attrs:        map[string]string{"env": "prod"},
		Events:       []model.SpanEvent{{Timestamp: nowNS + 100, Name: "exception", Attrs: map[string]string{"exception.type": "DialError"}}},
	}})
	if err != nil {
		t.Fatalf("WriteSpanSegment: %v", err)
	}

	// SkipAttrs without narrow core-only ProjectedFields must NOT silently strip StatusMsg or Events.
	var got []model.SpanRecord
	if _, _, err := eng.ScanSpans(ctx, *seg, storage.ScanOptions{SkipAttrs: true}, func(r model.SpanRecord) bool {
		got = append(got, r)
		return true
	}); err != nil {
		t.Fatalf("ScanSpans(SkipAttrs): %v", err)
	}
	if len(got) != 1 || got[0].StatusMsg != "upstream connection refused" || len(got[0].Events) != 1 {
		t.Fatalf("ScanSpans(SkipAttrs: true) silently dropped StatusMsg/Events: %+v", got)
	}

	// Explicit ProjectedFields mentioning status_msg must also preserve StatusMsg.
	got = got[:0]
	if _, _, err := eng.ScanSpans(ctx, *seg, storage.ScanOptions{
		SkipAttrs:       true,
		ProjectedFields: []string{"service", "status_msg"},
	}, func(r model.SpanRecord) bool {
		got = append(got, r)
		return true
	}); err != nil {
		t.Fatalf("ScanSpans(ProjectedFields status_msg): %v", err)
	}
	if len(got) != 1 || got[0].StatusMsg != "upstream connection refused" {
		t.Fatalf("ScanSpans(ProjectedFields=[service,status_msg]) dropped StatusMsg: %+v", got)
	}
}

func TestCompactionGracePeriodAndStrictMissingBlobAbort(t *testing.T) {
	ctx := context.Background()
	eng, spy, ms, _ := newTestEngine(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// 1. Grace period deferred deletion: DrainTombstones(false) must keep blobs until grace elapses.
	eng.SetCompactionTombstoneGraceForTest(50 * time.Millisecond)
	var oldKeys []string
	for s := 0; s < 2; s++ {
		seg, err := eng.WriteLogSegment(ctx, "tenant-grace", 0, []model.LogRecord{{
			Seq:       uint64(s + 1),
			Timestamp: now.UnixNano() + int64(s),
			Severity:  "INFO",
			Service:   "api",
			Body:      fmt.Sprintf("grace-%d", s),
		}})
		if err != nil {
			t.Fatalf("WriteLogSegment(%d): %v", s, err)
		}
		oldKeys = append(oldKeys, seg.ObjectKey, seg.IndexKey)
	}
	if n, err := eng.CompactOnce(ctx, "tenant-grace"); err != nil || n != 2 {
		t.Fatalf("CompactOnce grace: n=%d err=%v", n, err)
	}
	if drained := eng.DrainTombstones(ctx, false); drained != 0 {
		t.Fatalf("expected 0 tombstones drained before grace elapsed, got %d", drained)
	}
	for _, k := range oldKeys {
		rc, _, err := spy.Get(ctx, k)
		if err != nil {
			t.Fatalf("expected blob %q preserved before grace period expires: %v", k, err)
		}
		_ = rc.Close()
	}
	time.Sleep(70 * time.Millisecond)
	if drained := eng.DrainTombstones(ctx, false); drained != 2 {
		t.Fatalf("expected 2 tombstones drained after grace elapsed, got %d", drained)
	}
	for _, k := range oldKeys {
		if _, _, err := spy.Get(ctx, k); !errors.Is(err, storage.ErrBlobNotFound) {
			t.Fatalf("expected ErrBlobNotFound for %q after grace drain, got %v", k, err)
		}
	}

	// 2. Strict missing-blob abort: missing source blob aborts compaction and preserves metadata.
	segA, err := eng.WriteLogSegment(ctx, "tenant-strict", 0, []model.LogRecord{{
		Seq: 1, Timestamp: now.UnixNano(), Severity: "INFO", Service: "api", Body: "keep-a",
	}})
	if err != nil {
		t.Fatalf("WriteLogSegment A: %v", err)
	}
	segB, err := eng.WriteLogSegment(ctx, "tenant-strict", 0, []model.LogRecord{{
		Seq: 2, Timestamp: now.UnixNano() + 1, Severity: "INFO", Service: "api", Body: "missing-b",
	}})
	if err != nil {
		t.Fatalf("WriteLogSegment B: %v", err)
	}
	if err := spy.Delete(ctx, segB.ObjectKey); err != nil {
		t.Fatalf("Delete segB: %v", err)
	}

	if _, err := eng.CompactOnce(ctx, "tenant-strict"); !errors.Is(err, storage.ErrBlobNotFound) {
		t.Fatalf("expected compaction error wrapping ErrBlobNotFound when source blob is missing, got %v", err)
	}
	segsAfter, err := ms.ListSegments(ctx, "tenant-strict", model.SignalLogs, 0, math.MaxInt64)
	if err != nil {
		t.Fatalf("ListSegments after aborted compaction: %v", err)
	}
	if len(segsAfter) != 2 || segsAfter[0].ID != segA.ID || segsAfter[1].ID != segB.ID {
		t.Fatalf("expected original L0 metadata preserved on aborted compaction, got %+v", segsAfter)
	}
}
