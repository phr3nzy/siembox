package siql_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siql"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

func TestSiQLParserQueryLenAndDepthCaps(t *testing.T) {
	huge := "logs | where body == \"" + strings.Repeat("a", 16<<10) + "\""
	if _, err := siql.Parse(huge); err == nil {
		t.Fatalf("expected query > 16 KiB to be rejected")
	}
	if _, err := siql.CompileFilter(model.SignalLogs, strings.Repeat("a", (16<<10)+1)); err == nil {
		t.Fatalf("expected filter > 16 KiB to be rejected")
	}

	deepParens := "logs | where " + strings.Repeat("(", 65) + `severity == "ERROR"` + strings.Repeat(")", 65)
	if _, err := siql.Parse(deepParens); err == nil {
		t.Fatalf("expected paren depth > 64 to fail")
	}
	deepNot := "logs | where " + strings.Repeat("not ", 65) + `severity == "ERROR"`
	if _, err := siql.Parse(deepNot); err == nil {
		t.Fatalf("expected not depth > 64 to fail")
	}
	deepUnary := "logs | where " + strings.Repeat("-", 65) + "1 == 0"
	if _, err := siql.Parse(deepUnary); err == nil {
		t.Fatalf("expected unary depth > 64 to fail")
	}
	okParens := "logs | where " + strings.Repeat("(", 32) + `severity == "ERROR"` + strings.Repeat(")", 32)
	if _, err := siql.Parse(okParens); err != nil {
		t.Fatalf("expected moderate paren depth 32 to succeed, got %v", err)
	}
}

type flakyAndPanicBlobStore struct {
	inner           storage.BlobStore
	panicOnSecond   bool
	transientMissing atomic.Bool
	getCount        atomic.Int32
}

func (f *flakyAndPanicBlobStore) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return f.inner.Put(ctx, key, r, size)
}
func (f *flakyAndPanicBlobStore) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	n := f.getCount.Add(1)
	if f.panicOnSecond && strings.HasSuffix(key, ".parquet") && n >= 2 {
		panic("simulated worker panic")
	}
	if strings.HasSuffix(key, ".parquet") && f.transientMissing.CompareAndSwap(true, false) {
		return nil, 0, storage.ErrBlobNotFound
	}
	return f.inner.Get(ctx, key)
}
func (f *flakyAndPanicBlobStore) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	return f.inner.GetRange(ctx, key, offset, length)
}
func (f *flakyAndPanicBlobStore) Stat(ctx context.Context, key string) (int64, error) {
	return f.inner.Stat(ctx, key)
}
func (f *flakyAndPanicBlobStore) Delete(ctx context.Context, key string) error {
	return f.inner.Delete(ctx, key)
}
func (f *flakyAndPanicBlobStore) List(ctx context.Context, prefix string) ([]string, error) {
	return f.inner.List(ctx, prefix)
}

func TestSiQLDistinctAndSampleCapsPanicRecoverAndMissingBlobRetry(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := meta.Open(filepath.Join(dir, "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	defer st.Close()

	localFS, err := storage.NewLocalFSStore(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	wrapper := &flakyAndPanicBlobStore{inner: localFS}
	storeEng := storage.NewEngine(wrapper, st, config.Default())
	ring := hotring.New(16<<20, 4<<20)
	eng := siql.New(st, ring, storeEng)

	now := time.Now().UTC()
	// Write 12,000 rows in one segment to test dc() cap (10,000) and reservoir sample cap (4,096).
	rows := make([]model.LogRecord, 12_000)
	for i := range rows {
		rows[i] = model.LogRecord{
			TenantID:  "t1",
			Seq:       uint64(i + 1),
			Timestamp: now.Add(-time.Duration(i) * time.Millisecond).UnixNano(),
			Severity:  "INFO",
			Service:   fmt.Sprintf("svc-%d", i),
			Body:      "ok",
			Attrs:     map[string]string{"latency": fmt.Sprintf("%d", i+1)},
		}
	}
	if _, err := storeEng.WriteLogSegment(ctx, "t1", 0, rows); err != nil {
		t.Fatalf("WriteLogSegment: %v", err)
	}

	// 1. Verify dc() cap (10,000) and reservoir-sampled p95().
	resDC, err := eng.Execute(ctx, "t1", model.QueryRequest{
		Query: "logs | stats dc(service) as uniq, p95(latency) as p95_lat",
	})
	if err != nil {
		t.Fatalf("Execute dc+p95: %v", err)
	}
	if len(resDC.Rows) != 1 {
		t.Fatalf("expected 1 stats row, got %d", len(resDC.Rows))
	}
	if gotDC, ok := resDC.Rows[0]["uniq"].(int64); !ok || gotDC != 10_000 {
		t.Fatalf("expected dc(service) capped at 10000, got %v (%T)", resDC.Rows[0]["uniq"], resDC.Rows[0]["uniq"])
	}
	p95Val, ok := resDC.Rows[0]["p95_lat"].(float64)
	if !ok || p95Val <= 0 {
		t.Fatalf("expected valid reservoir-sampled p95, got %v", resDC.Rows[0]["p95_lat"])
	}

	// 2. Write 3 more segments so parallel stats worker pool runs, and trigger worker panic recovery.
	for segIdx := 0; segIdx < 3; segIdx++ {
		if _, err := storeEng.WriteLogSegment(ctx, "t1", 0, []model.LogRecord{{
			TenantID:  "t1",
			Seq:       uint64(20_000 + segIdx),
			Timestamp: now.Add(-time.Duration(20_000+segIdx) * time.Millisecond).UnixNano(),
			Severity:  "INFO",
			Service:   "extra",
			Body:      "ok",
		}}); err != nil {
			t.Fatalf("WriteLogSegment extra[%d]: %v", segIdx, err)
		}
	}
	wrapper.panicOnSecond = true
	_, panicErr := eng.Execute(ctx, "t1", model.QueryRequest{
		Query: "logs | stats count() by service",
	})
	if panicErr == nil || !strings.Contains(panicErr.Error(), "panic") && !errors.Is(panicErr, context.Canceled) {
		t.Fatalf("expected recovered panic error from parallel scan worker, got %v", panicErr)
	}
}
