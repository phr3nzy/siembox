package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/parquet-go/parquet-go"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

// ErrSegmentNotFound indicates a segment's underlying blob disappeared concurrently (e.g. via compaction or retention).
var ErrSegmentNotFound = ErrBlobNotFound

func isMissingBlobErr(err error) bool {
	return errors.Is(err, ErrBlobNotFound) || errors.Is(err, ErrSegmentNotFound) || errors.Is(err, os.ErrNotExist)
}

// ScanOptions specifies pushdown predicates for pruning segments, row groups, and rows.
type ScanOptions struct {
	MinTS        int64
	MaxTS        int64
	BloomEquals  map[string][]string // OR within values slice, AND across keys
	SearchTokens []string            // lowercase tokens
	Limit        int
}

// Engine manages Zstandard Parquet segments, .sbidx Bloom/posting sidecars, compaction, and retention.
type Engine struct {
	blob            BlobStore
	meta            *meta.Store
	cfg             *config.Config
	rowsPerRowGroup atomic.Int64
	compactMu       sync.Mutex
}

// NewEngine constructs a columnar storage Engine backed by blob and meta.
func NewEngine(blob BlobStore, metaStore *meta.Store, cfg *config.Config) *Engine {
	if cfg == nil {
		cfg = config.Default()
	}
	e := &Engine{
		blob: blob,
		meta: metaStore,
		cfg:  cfg,
	}
	e.rowsPerRowGroup.Store(DefaultRowsPerRowGroup)
	return e
}

// SetRowsPerRowGroup configures the target Parquet row-group cardinality for subsequent segment writes.
func (e *Engine) SetRowsPerRowGroup(n int) {
	if n > 0 {
		e.rowsPerRowGroup.Store(int64(n))
	}
}

// WriteLogSegment writes a Zstd Parquet log segment + .sbidx sidecar and registers it in SQLite.
func (e *Engine) WriteLogSegment(ctx context.Context, tenantID string, level int, rows []model.LogRecord) (*model.SegmentMeta, error) {
	seg, err := e.writeLogSegmentBlobs(ctx, tenantID, level, rows)
	if err != nil {
		return nil, err
	}
	if err := e.meta.RegisterSegment(ctx, *seg); err != nil {
		_ = e.blob.Delete(ctx, seg.ObjectKey)
		_ = e.blob.Delete(ctx, seg.IndexKey)
		return nil, err
	}
	return seg, nil
}

// WriteSpanSegment writes a Zstd Parquet span segment + .sbidx sidecar and registers it in SQLite.
func (e *Engine) WriteSpanSegment(ctx context.Context, tenantID string, level int, rows []model.SpanRecord) (*model.SegmentMeta, error) {
	seg, err := e.writeSpanSegmentBlobs(ctx, tenantID, level, rows)
	if err != nil {
		return nil, err
	}
	if err := e.meta.RegisterSegment(ctx, *seg); err != nil {
		_ = e.blob.Delete(ctx, seg.ObjectKey)
		_ = e.blob.Delete(ctx, seg.IndexKey)
		return nil, err
	}
	return seg, nil
}

// WriteMetricSegment writes a Zstd Parquet metric segment + .sbidx sidecar and registers it in SQLite.
func (e *Engine) WriteMetricSegment(ctx context.Context, tenantID string, level int, rows []model.MetricPoint) (*model.SegmentMeta, error) {
	seg, err := e.writeMetricSegmentBlobs(ctx, tenantID, level, rows)
	if err != nil {
		return nil, err
	}
	if err := e.meta.RegisterSegment(ctx, *seg); err != nil {
		_ = e.blob.Delete(ctx, seg.ObjectKey)
		_ = e.blob.Delete(ctx, seg.IndexKey)
		return nil, err
	}
	return seg, nil
}

func (e *Engine) writeLogSegmentBlobs(ctx context.Context, tenantID string, level int, rows []model.LogRecord) (*model.SegmentMeta, error) {
	if err := validateTenantSegmentWrite(tenantID, len(rows)); err != nil {
		return nil, err
	}

	sorted := make([]model.LogRecord, len(rows))
	copy(sorted, rows)
	for i := range sorted {
		sorted[i].TenantID = tenantID
	}
	if level >= 1 {
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Service != sorted[j].Service {
				return sorted[i].Service < sorted[j].Service
			}
			if sorted[i].Timestamp != sorted[j].Timestamp {
				return sorted[i].Timestamp < sorted[j].Timestamp
			}
			return sorted[i].Seq < sorted[j].Seq
		})
	} else {
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Timestamp != sorted[j].Timestamp {
				return sorted[i].Timestamp < sorted[j].Timestamp
			}
			return sorted[i].Seq < sorted[j].Seq
		})
	}

	minTS, maxTS := sorted[0].Timestamp, sorted[0].Timestamp
	minSeq, maxSeq := sorted[0].Seq, sorted[0].Seq
	rawBytes := EstimateRawLogBytes(&sorted[0])
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Timestamp < minTS {
			minTS = sorted[i].Timestamp
		}
		if sorted[i].Timestamp > maxTS {
			maxTS = sorted[i].Timestamp
		}
		if sorted[i].Seq < minSeq {
			minSeq = sorted[i].Seq
		}
		if sorted[i].Seq > maxSeq {
			maxSeq = sorted[i].Seq
		}
		rawBytes += EstimateRawLogBytes(&sorted[i])
	}

	pBytes, iBytes, err := encodeLogSegmentData(sorted, int(e.rowsPerRowGroup.Load()), level)
	if err != nil {
		return nil, err
	}
	return e.putSegmentBlobs(ctx, tenantID, model.SignalLogs, level, minTS, maxTS, minSeq, maxSeq, int64(len(sorted)), rawBytes, pBytes, iBytes)
}

func (e *Engine) writeSpanSegmentBlobs(ctx context.Context, tenantID string, level int, rows []model.SpanRecord) (*model.SegmentMeta, error) {
	if err := validateTenantSegmentWrite(tenantID, len(rows)); err != nil {
		return nil, err
	}

	sorted := make([]model.SpanRecord, len(rows))
	copy(sorted, rows)
	for i := range sorted {
		sorted[i].TenantID = tenantID
	}
	if level >= 1 {
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Service != sorted[j].Service {
				return sorted[i].Service < sorted[j].Service
			}
			if sorted[i].Timestamp != sorted[j].Timestamp {
				return sorted[i].Timestamp < sorted[j].Timestamp
			}
			return sorted[i].Seq < sorted[j].Seq
		})
	} else {
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Timestamp != sorted[j].Timestamp {
				return sorted[i].Timestamp < sorted[j].Timestamp
			}
			return sorted[i].Seq < sorted[j].Seq
		})
	}

	minTS, maxTS := sorted[0].Timestamp, sorted[0].Timestamp
	minSeq, maxSeq := sorted[0].Seq, sorted[0].Seq
	rawBytes := EstimateRawSpanBytes(&sorted[0])
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Timestamp < minTS {
			minTS = sorted[i].Timestamp
		}
		if sorted[i].Timestamp > maxTS {
			maxTS = sorted[i].Timestamp
		}
		if sorted[i].Seq < minSeq {
			minSeq = sorted[i].Seq
		}
		if sorted[i].Seq > maxSeq {
			maxSeq = sorted[i].Seq
		}
		rawBytes += EstimateRawSpanBytes(&sorted[i])
	}

	pBytes, iBytes, err := encodeSpanSegmentData(sorted, int(e.rowsPerRowGroup.Load()), level)
	if err != nil {
		return nil, err
	}
	return e.putSegmentBlobs(ctx, tenantID, model.SignalSpans, level, minTS, maxTS, minSeq, maxSeq, int64(len(sorted)), rawBytes, pBytes, iBytes)
}

func (e *Engine) writeMetricSegmentBlobs(ctx context.Context, tenantID string, level int, rows []model.MetricPoint) (*model.SegmentMeta, error) {
	if err := validateTenantSegmentWrite(tenantID, len(rows)); err != nil {
		return nil, err
	}

	sorted := make([]model.MetricPoint, len(rows))
	copy(sorted, rows)
	for i := range sorted {
		sorted[i].TenantID = tenantID
	}
	if level >= 1 {
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Service != sorted[j].Service {
				return sorted[i].Service < sorted[j].Service
			}
			if sorted[i].Name != sorted[j].Name {
				return sorted[i].Name < sorted[j].Name
			}
			if sorted[i].Timestamp != sorted[j].Timestamp {
				return sorted[i].Timestamp < sorted[j].Timestamp
			}
			return sorted[i].Seq < sorted[j].Seq
		})
	} else {
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Timestamp != sorted[j].Timestamp {
				return sorted[i].Timestamp < sorted[j].Timestamp
			}
			return sorted[i].Seq < sorted[j].Seq
		})
	}

	minTS, maxTS := sorted[0].Timestamp, sorted[0].Timestamp
	minSeq, maxSeq := sorted[0].Seq, sorted[0].Seq
	rawBytes := EstimateRawMetricBytes(&sorted[0])
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Timestamp < minTS {
			minTS = sorted[i].Timestamp
		}
		if sorted[i].Timestamp > maxTS {
			maxTS = sorted[i].Timestamp
		}
		if sorted[i].Seq < minSeq {
			minSeq = sorted[i].Seq
		}
		if sorted[i].Seq > maxSeq {
			maxSeq = sorted[i].Seq
		}
		rawBytes += EstimateRawMetricBytes(&sorted[i])
	}

	pBytes, iBytes, err := encodeMetricSegmentData(sorted, int(e.rowsPerRowGroup.Load()), level)
	if err != nil {
		return nil, err
	}
	return e.putSegmentBlobs(ctx, tenantID, model.SignalMetrics, level, minTS, maxTS, minSeq, maxSeq, int64(len(sorted)), rawBytes, pBytes, iBytes)
}

func (e *Engine) putSegmentBlobs(
	ctx context.Context,
	tenantID string,
	signal model.SignalType,
	level int,
	minTS, maxTS int64,
	minSeq, maxSeq uint64,
	rowCount int64,
	rawBytes int64,
	pBytes, iBytes []byte,
) (*model.SegmentMeta, error) {
	id := uuid.NewString()
	dateDir := time.Unix(0, minTS).UTC().Format("2006-01-02")
	baseKey := fmt.Sprintf("segments/%s/%s/%s/%d_%d_%s", tenantID, signal, dateDir, minTS, maxTS, id)
	objectKey := baseKey + ".parquet"
	indexKey := baseKey + ".sbidx"

	if err := e.blob.Put(ctx, objectKey, bytes.NewReader(pBytes), int64(len(pBytes))); err != nil {
		return nil, err
	}
	if err := e.blob.Put(ctx, indexKey, bytes.NewReader(iBytes), int64(len(iBytes))); err != nil {
		_ = e.blob.Delete(ctx, objectKey)
		return nil, err
	}

	return &model.SegmentMeta{
		ID:        id,
		TenantID:  tenantID,
		Signal:    signal,
		Level:     level,
		MinTS:     minTS,
		MaxTS:     maxTS,
		MinSeq:    minSeq,
		MaxSeq:    maxSeq,
		RowCount:  rowCount,
		SizeBytes: int64(len(pBytes) + len(iBytes)),
		RawBytes:  rawBytes,
		ObjectKey: objectKey,
		IndexKey:  indexKey,
	}, nil
}

// BackfillLegacySegmentRawBytes scans any legacy segments whose raw_bytes column is <= 0
// and persists their exact uncompressed telemetry byte footprint in SQLite.
func (e *Engine) BackfillLegacySegmentRawBytes(ctx context.Context) error {
	_, err := e.BackfillLegacySegmentRawBytesLimit(ctx, 0)
	return err
}

// BackfillLegacySegmentRawBytesLimit scans up to maxSegments legacy segments (or all when maxSegments <= 0)
// whose raw_bytes column is <= 0 without holding compactMu across Parquet reads, returning remaining=true
// if additional legacy segments still need background backfill.
func (e *Engine) BackfillLegacySegmentRawBytesLimit(ctx context.Context, maxSegments int) (bool, error) {
	if e == nil || e.meta == nil {
		return false, nil
	}

	seen := make(map[string]bool)
	var processed int
	for {
		batchSize := 250
		if maxSegments > 0 && maxSegments-processed < batchSize {
			batchSize = maxSegments - processed
		}
		if batchSize <= 0 {
			more, err := e.meta.ListSegmentsMissingRawBytes(ctx, 1)
			return len(more) > 0, err
		}

		missing, err := e.meta.ListSegmentsMissingRawBytes(ctx, batchSize+1)
		if err != nil {
			return false, err
		}
		if len(missing) == 0 {
			return false, nil
		}
		hasMore := maxSegments > 0 && len(missing) > batchSize
		if hasMore {
			missing = missing[:batchSize]
		}

		var progressed bool
		for _, seg := range missing {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if seen[seg.ID] {
				continue
			}
			seen[seg.ID] = true
			processed++

			var raw int64
			switch seg.Signal {
			case model.SignalLogs:
				_, _, _ = e.ScanLogs(ctx, seg, ScanOptions{}, func(r model.LogRecord) bool {
					raw += EstimateRawLogBytes(&r)
					return true
				})
			case model.SignalSpans:
				_, _, _ = e.ScanSpans(ctx, seg, ScanOptions{}, func(r model.SpanRecord) bool {
					raw += EstimateRawSpanBytes(&r)
					return true
				})
			case model.SignalMetrics:
				_, _, _ = e.ScanMetrics(ctx, seg, ScanOptions{}, func(r model.MetricPoint) bool {
					raw += EstimateRawMetricBytes(&r)
					return true
				})
			}
			if raw <= 0 {
				raw = max(seg.SizeBytes, seg.RowCount*256, int64(1))
			}
			updated, err := e.meta.UpdateSegmentRawBytes(ctx, seg.ID, raw)
			if err != nil {
				return false, err
			}
			if updated {
				progressed = true
			}
		}
		if hasMore {
			return true, nil
		}
		if !progressed {
			return false, nil
		}
	}
}

// ScanLogs evaluates .sbidx first to prune the segment or non-matching row groups,
// falling back cleanly to a full Parquet scan if the sidecar is missing or corrupted.
func (e *Engine) ScanLogs(ctx context.Context, seg model.SegmentMeta, opts ScanOptions, emit func(model.LogRecord) bool) (scanned int64, pruned bool, err error) {
	targetRGs, skipSeg := e.evaluateIndexPruning(ctx, seg, opts)
	if skipSeg {
		return 0, true, nil
	}

	rc, size, err := e.blob.Get(ctx, seg.ObjectKey)
	if err != nil {
		if isMissingBlobErr(err) {
			return 0, true, nil
		}
		return 0, false, err
	}
	ra, raSize, closeFn, err := toReaderAt(rc, size)
	if err != nil {
		return 0, false, err
	}
	defer closeFn()

	pf, err := parquet.OpenFile(ra, raSize)
	if err != nil {
		return 0, false, fmt.Errorf("storage: open log parquet %s: %w", seg.ObjectKey, err)
	}

	rgs := pf.RowGroups()
	rgIndices := selectRowGroupIndices(len(rgs), targetRGs)
	reqTokens := normalizeSearchTokens(opts.SearchTokens)

	const batchSize = 256
	batch := make([]parquetLogRow, batchSize)
	var emitted int

	for _, rgIdx := range rgIndices {
		if err := ctx.Err(); err != nil {
			return scanned, false, err
		}
		reader := parquet.NewGenericRowGroupReader[parquetLogRow](rgs[rgIdx])
		for {
			n, rErr := reader.Read(batch)
			for i := 0; i < n; i++ {
				scanned++
				rec, convErr := fromParquetLogRow(&batch[i])
				if convErr != nil {
					_ = reader.Close()
					return scanned, false, convErr
				}
				if rec.TenantID != seg.TenantID {
					continue
				}
				if !matchesLogPredicates(&rec, opts, reqTokens) {
					continue
				}
				if emit != nil && !emit(rec) {
					_ = reader.Close()
					return scanned, false, nil
				}
				emitted++
				if opts.Limit > 0 && emitted >= opts.Limit {
					_ = reader.Close()
					return scanned, false, nil
				}
			}
			if errors.Is(rErr, io.EOF) {
				break
			}
			if rErr != nil {
				_ = reader.Close()
				return scanned, false, rErr
			}
		}
		_ = reader.Close()
	}

	return scanned, false, nil
}

// ScanSpans evaluates .sbidx first to prune the segment or non-matching row groups,
// falling back cleanly to a full Parquet scan if the sidecar is missing or corrupted.
func (e *Engine) ScanSpans(ctx context.Context, seg model.SegmentMeta, opts ScanOptions, emit func(model.SpanRecord) bool) (scanned int64, pruned bool, err error) {
	targetRGs, skipSeg := e.evaluateIndexPruning(ctx, seg, opts)
	if skipSeg {
		return 0, true, nil
	}

	rc, size, err := e.blob.Get(ctx, seg.ObjectKey)
	if err != nil {
		if isMissingBlobErr(err) {
			return 0, true, nil
		}
		return 0, false, err
	}
	ra, raSize, closeFn, err := toReaderAt(rc, size)
	if err != nil {
		return 0, false, err
	}
	defer closeFn()

	pf, err := parquet.OpenFile(ra, raSize)
	if err != nil {
		return 0, false, fmt.Errorf("storage: open span parquet %s: %w", seg.ObjectKey, err)
	}

	rgs := pf.RowGroups()
	rgIndices := selectRowGroupIndices(len(rgs), targetRGs)
	reqTokens := normalizeSearchTokens(opts.SearchTokens)

	const batchSize = 256
	batch := make([]parquetSpanRow, batchSize)
	var emitted int

	for _, rgIdx := range rgIndices {
		if err := ctx.Err(); err != nil {
			return scanned, false, err
		}
		reader := parquet.NewGenericRowGroupReader[parquetSpanRow](rgs[rgIdx])
		for {
			n, rErr := reader.Read(batch)
			for i := 0; i < n; i++ {
				scanned++
				rec, convErr := fromParquetSpanRow(&batch[i])
				if convErr != nil {
					_ = reader.Close()
					return scanned, false, convErr
				}
				if rec.TenantID != seg.TenantID {
					continue
				}
				if !matchesSpanPredicates(&rec, opts, reqTokens) {
					continue
				}
				if emit != nil && !emit(rec) {
					_ = reader.Close()
					return scanned, false, nil
				}
				emitted++
				if opts.Limit > 0 && emitted >= opts.Limit {
					_ = reader.Close()
					return scanned, false, nil
				}
			}
			if errors.Is(rErr, io.EOF) {
				break
			}
			if rErr != nil {
				_ = reader.Close()
				return scanned, false, rErr
			}
		}
		_ = reader.Close()
	}

	return scanned, false, nil
}

// ScanMetrics evaluates .sbidx first to prune the segment or non-matching row groups,
// falling back cleanly to a full Parquet scan if the sidecar is missing or corrupted.
func (e *Engine) ScanMetrics(ctx context.Context, seg model.SegmentMeta, opts ScanOptions, emit func(model.MetricPoint) bool) (scanned int64, pruned bool, err error) {
	targetRGs, skipSeg := e.evaluateIndexPruning(ctx, seg, opts)
	if skipSeg {
		return 0, true, nil
	}

	rc, size, err := e.blob.Get(ctx, seg.ObjectKey)
	if err != nil {
		if isMissingBlobErr(err) {
			return 0, true, nil
		}
		return 0, false, err
	}
	ra, raSize, closeFn, err := toReaderAt(rc, size)
	if err != nil {
		return 0, false, err
	}
	defer closeFn()

	pf, err := parquet.OpenFile(ra, raSize)
	if err != nil {
		return 0, false, fmt.Errorf("storage: open metric parquet %s: %w", seg.ObjectKey, err)
	}

	rgs := pf.RowGroups()
	rgIndices := selectRowGroupIndices(len(rgs), targetRGs)
	reqTokens := normalizeSearchTokens(opts.SearchTokens)

	const batchSize = 256
	batch := make([]parquetMetricRow, batchSize)
	var emitted int

	for _, rgIdx := range rgIndices {
		if err := ctx.Err(); err != nil {
			return scanned, false, err
		}
		reader := parquet.NewGenericRowGroupReader[parquetMetricRow](rgs[rgIdx])
		for {
			n, rErr := reader.Read(batch)
			for i := 0; i < n; i++ {
				scanned++
				rec, convErr := fromParquetMetricRow(&batch[i])
				if convErr != nil {
					_ = reader.Close()
					return scanned, false, convErr
				}
				if rec.TenantID != seg.TenantID {
					continue
				}
				if !matchesMetricPredicates(&rec, opts, reqTokens) {
					continue
				}
				if emit != nil && !emit(rec) {
					_ = reader.Close()
					return scanned, false, nil
				}
				emitted++
				if opts.Limit > 0 && emitted >= opts.Limit {
					_ = reader.Close()
					return scanned, false, nil
				}
			}
			if errors.Is(rErr, io.EOF) {
				break
			}
			if rErr != nil {
				_ = reader.Close()
				return scanned, false, rErr
			}
		}
		_ = reader.Close()
	}

	return scanned, false, nil
}

// LookupTrace retrieves all spans and correlated logs for (tenantID, traceID),
// leveraging .sbidx trace_id Bloom filters to skip non-matching segments without opening Parquet files.
func (e *Engine) LookupTrace(ctx context.Context, tenantID, traceID string) ([]model.SpanRecord, []model.LogRecord, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, nil, errors.New("storage: tenant_id is required")
	}
	if strings.TrimSpace(traceID) == "" {
		return nil, nil, errors.New("storage: trace_id is required")
	}

	opts := ScanOptions{
		BloomEquals: map[string][]string{
			"trace_id": {traceID},
		},
	}

	spanSegs, err := e.meta.ListSegments(ctx, tenantID, model.SignalSpans, 0, math.MaxInt64)
	if err != nil {
		return nil, nil, err
	}
	var spans []model.SpanRecord
	for _, seg := range spanSegs {
		if seg.TenantID != tenantID {
			continue
		}
		if _, _, err := e.ScanSpans(ctx, seg, opts, func(r model.SpanRecord) bool {
			if r.TenantID == tenantID && r.TraceID == traceID {
				spans = append(spans, r)
			}
			return true
		}); err != nil {
			return nil, nil, err
		}
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].Timestamp != spans[j].Timestamp {
			return spans[i].Timestamp < spans[j].Timestamp
		}
		return spans[i].Seq < spans[j].Seq
	})

	logSegs, err := e.meta.ListSegments(ctx, tenantID, model.SignalLogs, 0, math.MaxInt64)
	if err != nil {
		return nil, nil, err
	}
	var logs []model.LogRecord
	for _, seg := range logSegs {
		if seg.TenantID != tenantID {
			continue
		}
		if _, _, err := e.ScanLogs(ctx, seg, opts, func(r model.LogRecord) bool {
			if r.TenantID == tenantID && r.TraceID == traceID {
				logs = append(logs, r)
			}
			return true
		}); err != nil {
			return nil, nil, err
		}
	}
	sort.Slice(logs, func(i, j int) bool {
		if logs[i].Timestamp != logs[j].Timestamp {
			return logs[i].Timestamp < logs[j].Timestamp
		}
		return logs[i].Seq < logs[j].Seq
	})

	return spans, logs, nil
}

func (e *Engine) evaluateIndexPruning(ctx context.Context, seg model.SegmentMeta, opts ScanOptions) (targetRGs []int, pruneSegment bool) {
	if opts.MinTS > 0 && opts.MaxTS > 0 && opts.MaxTS < opts.MinTS {
		return nil, true
	}
	if opts.MinTS > 0 && seg.MaxTS < opts.MinTS {
		return nil, true
	}
	if opts.MaxTS > 0 && seg.MinTS > opts.MaxTS {
		return nil, true
	}
	for _, vals := range opts.BloomEquals {
		if len(vals) == 0 {
			return nil, true
		}
	}
	if len(opts.BloomEquals) == 0 && len(opts.SearchTokens) == 0 {
		return nil, false
	}

	idx, ok := e.loadSegmentIndex(ctx, seg.IndexKey)
	if !ok {
		// Graceful fallback: .sbidx missing or CRC32C-corrupted -> scan all Parquet row groups.
		return nil, false
	}

	if opts.MinTS > 0 && idx.MaxTS() < opts.MinTS {
		return nil, true
	}
	if opts.MaxTS > 0 && idx.MinTS() > opts.MaxTS {
		return nil, true
	}

	// BloomEquals: OR within values slice, AND across keys.
	for field, vals := range opts.BloomEquals {
		anyMatch := false
		for _, v := range vals {
			if idx.MayContain(field, v) {
				anyMatch = true
				break
			}
		}
		if !anyMatch {
			return nil, true
		}
	}

	if len(opts.SearchTokens) > 0 {
		matching := idx.MatchingRowGroups(opts.SearchTokens)
		if len(matching) == 0 {
			return nil, true
		}
		return matching, false
	}

	return nil, false
}

func (e *Engine) loadSegmentIndex(ctx context.Context, indexKey string) (*SegmentIndex, bool) {
	if indexKey == "" {
		return nil, false
	}
	rc, _, err := e.blob.Get(ctx, indexKey)
	if err != nil {
		return nil, false
	}
	raw, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		return nil, false
	}
	idx, err := UnmarshalSegmentIndex(raw)
	if err != nil {
		return nil, false
	}
	return idx, true
}

func selectRowGroupIndices(totalRGs int, subset []int) []int {
	if subset == nil {
		all := make([]int, totalRGs)
		for i := 0; i < totalRGs; i++ {
			all[i] = i
		}
		return all
	}
	out := make([]int, 0, len(subset))
	for _, idx := range subset {
		if idx >= 0 && idx < totalRGs {
			out = append(out, idx)
		}
	}
	return out
}

func normalizeSearchTokens(tokens []string) []string {
	var out []string
	for _, t := range tokens {
		out = append(out, Tokenize(t)...)
	}
	return out
}

func validateTenantSegmentWrite(tenantID string, rowCount int) error {
	if strings.TrimSpace(tenantID) == "" {
		return errors.New("storage: tenant_id must not be empty")
	}
	if strings.ContainsAny(tenantID, `/\`) || strings.Contains(tenantID, "..") {
		return fmt.Errorf("storage: unsafe tenant_id %q", tenantID)
	}
	if rowCount <= 0 {
		return errors.New("storage: segment rows must not be empty")
	}
	return nil
}

func matchesTS(ts int64, opts ScanOptions) bool {
	if opts.MinTS > 0 && ts < opts.MinTS {
		return false
	}
	if opts.MaxTS > 0 && ts > opts.MaxTS {
		return false
	}
	return true
}

func matchAttrValues(attrs map[string]string, keys []string, target string) bool {
	for _, k := range keys {
		if v, ok := attrs[k]; ok && v == target {
			return true
		}
	}
	if target == "" {
		for _, k := range keys {
			if v, ok := attrs[k]; ok && v != "" {
				return false
			}
		}
		return true
	}
	return false
}

func matchesLogPredicates(r *model.LogRecord, opts ScanOptions, reqTokens []string) bool {
	if !matchesTS(r.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "trace_id":
				matched = r.TraceID == v
			case "span_id":
				matched = r.SpanID == v
			case "service":
				matched = r.Service == v || r.Attrs["service.name"] == v || r.Attrs["service"] == v
			case "host":
				matched = r.Host == v || r.Attrs["host.name"] == v || r.Attrs["host"] == v
			case "user":
				matched = matchAttrValues(r.Attrs, userAttrKeys, v)
			case "src_ip":
				matched = matchAttrValues(r.Attrs, srcIPAttrKeys, v)
			default:
				matched = r.Attrs[field] == v
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(reqTokens) > 0 {
		if !logHasAllTokens(r, reqTokens) {
			return false
		}
	}
	return true
}

func matchesSpanPredicates(r *model.SpanRecord, opts ScanOptions, reqTokens []string) bool {
	if !matchesTS(r.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "trace_id":
				matched = r.TraceID == v
			case "span_id":
				matched = r.SpanID == v
			case "service":
				matched = r.Service == v || r.Attrs["service.name"] == v || r.Attrs["service"] == v
			case "host":
				matched = r.Host == v || r.Attrs["host.name"] == v || r.Attrs["host"] == v
			case "user":
				matched = matchAttrValues(r.Attrs, userAttrKeys, v)
			case "src_ip":
				matched = matchAttrValues(r.Attrs, srcIPAttrKeys, v)
			default:
				matched = r.Attrs[field] == v
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(reqTokens) > 0 {
		if !spanHasAllTokens(r, reqTokens) {
			return false
		}
	}
	return true
}

func matchesMetricPredicates(r *model.MetricPoint, opts ScanOptions, reqTokens []string) bool {
	if !matchesTS(r.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "trace_id":
				matched = r.ExemplarTraceID == v
			case "span_id":
				matched = r.ExemplarSpanID == v
			case "service":
				matched = r.Service == v || r.Attrs["service.name"] == v || r.Attrs["service"] == v
			case "host":
				matched = r.Host == v || r.Attrs["host.name"] == v || r.Attrs["host"] == v
			case "user":
				matched = matchAttrValues(r.Attrs, userAttrKeys, v)
			case "src_ip":
				matched = matchAttrValues(r.Attrs, srcIPAttrKeys, v)
			default:
				matched = r.Attrs[field] == v
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(reqTokens) > 0 {
		if !metricHasAllTokens(r, reqTokens) {
			return false
		}
	}
	return true
}

func logHasAllTokens(r *model.LogRecord, reqTokens []string) bool {
	if len(reqTokens) <= 64 {
		var mask uint64
		want := ^uint64(0)
		if len(reqTokens) < 64 {
			want = (uint64(1) << len(reqTokens)) - 1
		}
		check := func(s string) bool {
			if s == "" {
				return mask == want
			}
			forEachTokenBytes(s, func(tok []byte) {
				if mask == want {
					return
				}
				for i, rt := range reqTokens {
					if (mask&(uint64(1)<<i)) == 0 && string(tok) == rt {
						mask |= uint64(1) << i
					}
				}
			})
			return mask == want
		}
		if check(r.Body) || check(r.Service) || check(r.Host) || check(r.Severity) || check(r.TraceID) || check(r.SpanID) {
			return true
		}
		for k, v := range r.Attrs {
			if check(k) || check(v) {
				return true
			}
		}
		return mask == want
	}
	tokSet := collectTokens(r.TraceID, r.SpanID, r.Severity, r.Service, r.Host, r.Body)
	addMapTokens(tokSet, r.Attrs)
	for _, t := range reqTokens {
		if _, ok := tokSet[t]; !ok {
			return false
		}
	}
	return true
}

func spanHasAllTokens(r *model.SpanRecord, reqTokens []string) bool {
	if len(reqTokens) <= 64 {
		var mask uint64
		want := ^uint64(0)
		if len(reqTokens) < 64 {
			want = (uint64(1) << len(reqTokens)) - 1
		}
		check := func(s string) bool {
			if s == "" {
				return mask == want
			}
			forEachTokenBytes(s, func(tok []byte) {
				if mask == want {
					return
				}
				for i, rt := range reqTokens {
					if (mask&(uint64(1)<<i)) == 0 && string(tok) == rt {
						mask |= uint64(1) << i
					}
				}
			})
			return mask == want
		}
		if check(r.Operation) || check(r.Service) || check(r.StatusMsg) || check(r.StatusCode) ||
			check(r.Kind) || check(r.Host) || check(r.TraceID) || check(r.SpanID) || check(r.ParentSpanID) {
			return true
		}
		for k, v := range r.Attrs {
			if check(k) || check(v) {
				return true
			}
		}
		for i := range r.Events {
			if check(r.Events[i].Name) {
				return true
			}
			for k, v := range r.Events[i].Attrs {
				if check(k) || check(v) {
					return true
				}
			}
		}
		return mask == want
	}
	tokSet := collectTokens(r.TraceID, r.SpanID, r.ParentSpanID, r.Service, r.Operation, r.Kind, r.StatusCode, r.StatusMsg, r.Host)
	addMapTokens(tokSet, r.Attrs)
	for i := range r.Events {
		for _, t := range Tokenize(r.Events[i].Name) {
			tokSet[t] = struct{}{}
		}
		addMapTokens(tokSet, r.Events[i].Attrs)
	}
	for _, t := range reqTokens {
		if _, ok := tokSet[t]; !ok {
			return false
		}
	}
	return true
}

func metricHasAllTokens(r *model.MetricPoint, reqTokens []string) bool {
	if len(reqTokens) <= 64 {
		var mask uint64
		want := ^uint64(0)
		if len(reqTokens) < 64 {
			want = (uint64(1) << len(reqTokens)) - 1
		}
		check := func(s string) bool {
			if s == "" {
				return mask == want
			}
			forEachTokenBytes(s, func(tok []byte) {
				if mask == want {
					return
				}
				for i, rt := range reqTokens {
					if (mask&(uint64(1)<<i)) == 0 && string(tok) == rt {
						mask |= uint64(1) << i
					}
				}
			})
			return mask == want
		}
		if check(r.Name) || check(r.Kind) || check(r.Service) || check(r.Host) || check(r.ExemplarTraceID) || check(r.ExemplarSpanID) {
			return true
		}
		for k, v := range r.Attrs {
			if check(k) || check(v) {
				return true
			}
		}
		return mask == want
	}
	tokSet := collectTokens(r.Name, r.Kind, r.Service, r.Host, r.ExemplarTraceID, r.ExemplarSpanID)
	addMapTokens(tokSet, r.Attrs)
	for _, t := range reqTokens {
		if _, ok := tokSet[t]; !ok {
			return false
		}
	}
	return true
}

func collectTokens(fields ...string) map[string]struct{} {
	set := make(map[string]struct{}, 16)
	for _, f := range fields {
		for _, tok := range Tokenize(f) {
			set[tok] = struct{}{}
		}
	}
	return set
}

func addMapTokens(set map[string]struct{}, m map[string]string) {
	for k, v := range m {
		for _, tok := range Tokenize(k) {
			set[tok] = struct{}{}
		}
		for _, tok := range Tokenize(v) {
			set[tok] = struct{}{}
		}
	}
}
