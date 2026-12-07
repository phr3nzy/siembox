package siql

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
)

type mockVecAgg struct {
	attempts atomic.Int32
}

func (m *mockVecAgg) TryAggregateLogSegment(
	ctx context.Context,
	seg model.SegmentMeta,
	opts storage.ScanOptions,
	extraFilters [][3]string,
	groupBy []string,
	binDurNS int64,
	aggs [][2]string,
	onGroup func([]string, []bool, int64, int64, []int64, []float64, []any, []any, [][]string) error,
) (int64, bool, bool, error) {
	if m.attempts.Add(1) == 1 {
		return 0, false, false, fmt.Errorf("wrapped: %w", storage.ErrBlobNotFound)
	}
	return 42, false, true, nil
}

func TestReservoirSampleCapAndTransientBlobRetry(t *testing.T) {
	// 1. Exact reservoir sample cap at 4,096 and distinct cap at 10,000.
	sa := newStatsAggregator(StatsStage{
		Aggs: []AggSpec{
			{Func: "p95", Field: "latency", Alias: "p95_lat"},
			{Func: "dc", Field: "service", Alias: "uniq_svc"},
		},
	}, &Plan{})
	defer sa.release()

	for i := 0; i < 15_000; i++ {
		var row evalRow
		rec := model.LogRecord{
			TenantID: "t1",
			Service:  fmt.Sprintf("svc-%d", i),
			Attrs:    map[string]string{"latency": fmt.Sprintf("%d", i+1)},
		}
		resetLogEvalRow(&row, &rec, false)
		if err := sa.add(&row); err != nil {
			t.Fatalf("sa.add[%d]: %v", i, err)
		}
	}
	if len(sa.globalGroup.samples[0]) != maxSamplesPerGroup {
		t.Fatalf("expected reservoir samples capped at %d, got %d", maxSamplesPerGroup, len(sa.globalGroup.samples[0]))
	}
	if sa.globalGroup.sampleSeen[0] != 15_000 {
		t.Fatalf("expected sampleSeen=15000, got %d", sa.globalGroup.sampleSeen[0])
	}
	if len(sa.globalGroup.distincts[1]) != maxDistinctPerGroup {
		t.Fatalf("expected distincts capped at %d, got %d", maxDistinctPerGroup, len(sa.globalGroup.distincts[1]))
	}

	// 2. Transient missing-blob error is retried once.
	if !isTransientBlobNotFound(fmt.Errorf("wrap: %w", os.ErrNotExist)) || !isTransientBlobNotFound(storage.ErrBlobNotFound) {
		t.Fatalf("isTransientBlobNotFound failed to match ErrBlobNotFound / ErrNotExist")
	}
	mock := &mockVecAgg{}
	scanned, _, handled, err := tryVecAggWithRetry(context.Background(), mock, model.SegmentMeta{}, storage.ScanOptions{}, nil, nil, 0, nil, func([]string, []bool, int64, int64, []int64, []float64, []any, []any, [][]string) error {
		return nil
	})
	if err != nil || !handled || scanned != 42 || mock.attempts.Load() != 2 {
		t.Fatalf("expected 1 retry on transient ErrBlobNotFound, got scanned=%d handled=%v err=%v attempts=%d", scanned, handled, err, mock.attempts.Load())
	}
}
