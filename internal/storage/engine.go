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
	"github.com/zeebo/xxh3"
)

// ErrSegmentNotFound indicates a segment's underlying blob disappeared concurrently (e.g. via compaction or retention).
var ErrSegmentNotFound = ErrBlobNotFound

func isMissingBlobErr(err error) bool {
	return errors.Is(err, ErrBlobNotFound) || errors.Is(err, ErrSegmentNotFound) || errors.Is(err, os.ErrNotExist)
}

// ScanOptions specifies pushdown predicates and column projection hints for pruning segments, row groups, and rows.
type ScanOptions struct {
	MinTS           int64
	MaxTS           int64
	BloomEquals     map[string][]string // OR within values slice, AND across keys
	SearchTokens    []string            // lowercase tokens
	Limit           int
	SkipAttrs       bool     // skip decoding/reading Attrs when query never accesses attrs
	ProjectedFields []string // optional minimal field list enabling Parquet column projection
	Strict          bool     // return ErrSegmentNotFound instead of skipping when a segment blob is missing
}

const defaultCompactionTombstoneGrace = 2 * time.Minute

type segmentTombstone struct {
	seg      model.SegmentMeta
	deleteAt time.Time
}

// Engine manages Zstandard Parquet segments, .sbidx Bloom/posting sidecars, compaction, and retention
// across pluggable storage backends (local, s3, r2) with seamless local read fallback.
type Engine struct {
	backendMu         sync.RWMutex
	activeBackend     string
	blob              BlobStore
	backends          map[string]BlobStore
	meta              *meta.Store
	cfg               *config.Config
	sbidxCache        *sbidxLRU
	parquetCache      *parquetMetaLRU
	rowsPerRowGroup   atomic.Int64
	rowsPerRGExplicit atomic.Bool
	compactMu         sync.Mutex

	tombstoneMu    sync.Mutex
	tombstoneGrace time.Duration
	tombstones     []segmentTombstone
}

// NewEngine constructs a columnar storage Engine backed by blob and meta.
func NewEngine(blob BlobStore, metaStore *meta.Store, cfg *config.Config) *Engine {
	if cfg == nil {
		cfg = config.Default()
	}
	e := &Engine{
		activeBackend:  "local",
		blob:           blob,
		backends:       map[string]BlobStore{"local": blob},
		meta:           metaStore,
		cfg:            cfg,
		sbidxCache:     newSBIDXLRU(defaultSBIDXCacheBytes),
		parquetCache:   newParquetMetaLRU(defaultParquetCacheBytes),
		tombstoneGrace: defaultCompactionTombstoneGrace,
	}
	e.rowsPerRowGroup.Store(DefaultRowsPerRowGroup)
	return e
}

func normalizeBackendName(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "s3":
		return "s3"
	case "r2":
		return "r2"
	default:
		return "local"
	}
}

// RegisterBackend registers a named BlobStore ("local", "s3", or "r2") for reading existing segments
// without changing the active writer backend.
func (e *Engine) RegisterBackend(name string, store BlobStore) {
	if e == nil || store == nil {
		return
	}
	b := normalizeBackendName(name)
	e.backendMu.Lock()
	if e.backends == nil {
		e.backends = make(map[string]BlobStore, 3)
	}
	e.backends[b] = store
	e.backendMu.Unlock()
}

// SwitchBackend atomically switches the active writer backend ("local" | "s3" | "r2") for new
// segment flushes while preserving previously registered backends (including "local") for reads.
func (e *Engine) SwitchBackend(name string, store BlobStore) error {
	if e == nil {
		return errors.New("storage: engine is nil")
	}
	if store == nil {
		return errors.New("storage: backend BlobStore must not be nil")
	}
	b := strings.ToLower(strings.TrimSpace(name))
	if b != "local" && b != "s3" && b != "r2" {
		return fmt.Errorf("storage: unsupported backend %q (expected local, s3, or r2)", name)
	}
	e.backendMu.Lock()
	if e.backends == nil {
		e.backends = make(map[string]BlobStore, 3)
	}
	e.backends[b] = store
	e.activeBackend = b
	e.blob = store
	e.backendMu.Unlock()
	return nil
}

// ActiveBackend returns the name of the currently active writer backend ("local", "s3", or "r2").
func (e *Engine) ActiveBackend() string {
	e.backendMu.RLock()
	b := e.activeBackend
	e.backendMu.RUnlock()
	return normalizeBackendName(b)
}

func (e *Engine) activeWriter() (BlobStore, string) {
	e.backendMu.RLock()
	store := e.blob
	name := e.activeBackend
	e.backendMu.RUnlock()
	return store, normalizeBackendName(name)
}

func (e *Engine) storeForBackend(backend string) (primary BlobStore, localFallback BlobStore) {
	b := normalizeBackendName(backend)
	e.backendMu.RLock()
	primary = e.backends[b]
	if primary == nil {
		primary = e.blob
	}
	localFallback = e.backends["local"]
	e.backendMu.RUnlock()
	if localFallback == primary {
		localFallback = nil
	}
	return primary, localFallback
}

// DeleteSegmentBlobs removes a segment's Parquet and .sbidx blobs from its recorded storage backend
// and evicts its .sbidx entry from the in-memory LRU cache.
func (e *Engine) DeleteSegmentBlobs(ctx context.Context, seg model.SegmentMeta) {
	primary, localFallback := e.storeForBackend(seg.StorageBackend)
	if primary != nil {
		if seg.ObjectKey != "" {
			_ = primary.Delete(ctx, seg.ObjectKey)
		}
		if seg.IndexKey != "" {
			_ = primary.Delete(ctx, seg.IndexKey)
		}
	}
	if localFallback != nil && normalizeBackendName(seg.StorageBackend) == "local" {
		if seg.ObjectKey != "" {
			_ = localFallback.Delete(ctx, seg.ObjectKey)
		}
		if seg.IndexKey != "" {
			_ = localFallback.Delete(ctx, seg.IndexKey)
		}
	}
	if seg.IndexKey != "" {
		e.InvalidateIndexCache(seg.IndexKey)
	}
	if seg.ObjectKey != "" && e.parquetCache != nil {
		e.parquetCache.Delete(seg.ObjectKey)
	}
}

// SetCompactionTombstoneGraceForTest overrides the grace period before compacted blobs are deleted.
func (e *Engine) SetCompactionTombstoneGraceForTest(d time.Duration) {
	if e == nil {
		return
	}
	e.tombstoneMu.Lock()
	e.tombstoneGrace = d
	e.tombstoneMu.Unlock()
}

func (e *Engine) enqueueCompactionTombstones(segs []model.SegmentMeta) {
	if e == nil || len(segs) == 0 {
		return
	}
	now := time.Now()
	e.tombstoneMu.Lock()
	grace := e.tombstoneGrace
	if grace <= 0 {
		grace = defaultCompactionTombstoneGrace
	}
	deleteAt := now.Add(grace)
	for _, seg := range segs {
		e.tombstones = append(e.tombstones, segmentTombstone{
			seg:      seg,
			deleteAt: deleteAt,
		})
	}
	e.tombstoneMu.Unlock()
}

// DrainTombstones deletes compacted segment blobs whose grace period has elapsed (or all when force is true).
func (e *Engine) DrainTombstones(ctx context.Context, force bool) int {
	if e == nil {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()

	e.tombstoneMu.Lock()
	if len(e.tombstones) == 0 {
		e.tombstoneMu.Unlock()
		return 0
	}
	var due []model.SegmentMeta
	if force {
		due = make([]model.SegmentMeta, len(e.tombstones))
		for i, t := range e.tombstones {
			due[i] = t.seg
		}
		e.tombstones = nil
	} else {
		kept := e.tombstones[:0]
		for _, t := range e.tombstones {
			if !now.Before(t.deleteAt) {
				due = append(due, t.seg)
			} else {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			e.tombstones = nil
		} else {
			e.tombstones = kept
		}
	}
	e.tombstoneMu.Unlock()

	for _, seg := range due {
		e.DeleteSegmentBlobs(ctx, seg)
	}
	return len(due)
}

// Close flushes all pending compaction tombstones immediately on clean shutdown.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	e.DrainTombstones(ctx, true)
	return nil
}

func openFromStore(ctx context.Context, store BlobStore, key string) (io.ReaderAt, int64, func(), error) {
	if opener, ok := store.(ReaderAtOpener); ok {
		return opener.OpenReaderAt(ctx, key, 0)
	}
	rc, size, err := store.Get(ctx, key)
	if err != nil {
		return nil, 0, nil, err
	}
	return toReaderAt(rc, size)
}

func (e *Engine) openSegmentReaderAt(ctx context.Context, seg model.SegmentMeta) (io.ReaderAt, int64, func(), error) {
	primary, localFallback := e.storeForBackend(seg.StorageBackend)
	ra, raSize, closeFn, err := openFromStore(ctx, primary, seg.ObjectKey)
	if err != nil && isMissingBlobErr(err) && localFallback != nil {
		return openFromStore(ctx, localFallback, seg.ObjectKey)
	}
	return ra, raSize, closeFn, err
}

// SetRowsPerRowGroup configures the target Parquet row-group cardinality for subsequent segment writes.
func (e *Engine) SetRowsPerRowGroup(n int) {
	if n > 0 {
		e.rowsPerRowGroup.Store(int64(n))
		e.rowsPerRGExplicit.Store(true)
	}
}

func (e *Engine) explicitRowsPerRG() int {
	if e != nil && e.rowsPerRGExplicit.Load() {
		return int(e.rowsPerRowGroup.Load())
	}
	return 0
}

// WriteLogSegment writes a Zstd Parquet log segment + .sbidx sidecar and registers it in SQLite.
func (e *Engine) WriteLogSegment(ctx context.Context, tenantID string, level int, rows []model.LogRecord) (*model.SegmentMeta, error) {
	seg, err := e.writeLogSegmentBlobs(ctx, tenantID, level, rows)
	if err != nil {
		return nil, err
	}
	if err := e.meta.RegisterSegment(ctx, *seg); err != nil {
		e.DeleteSegmentBlobs(ctx, *seg)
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
		e.DeleteSegmentBlobs(ctx, *seg)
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
		e.DeleteSegmentBlobs(ctx, *seg)
		return nil, err
	}
	return seg, nil
}

func (e *Engine) writeLogSegmentBlobs(ctx context.Context, tenantID string, level int, rows []model.LogRecord) (*model.SegmentMeta, error) {
	if err := validateTenantSegmentWrite(tenantID, len(rows)); err != nil {
		return nil, err
	}

	n := len(rows)
	sorted := make([]model.LogRecord, n)
	copy(sorted, rows)
	for i := range sorted {
		sorted[i].TenantID = tenantID
	}

	var (
		arenaPtr *clpArena
		arena    clpArena
		order    []int
	)
	if level >= 1 {
		useCLP := n >= v2TinyRowThreshold
		if useCLP {
			arena.reset(n)
			sc := clpScratch{tmplIntern: make(map[string]string, 64)}
			for i := 0; i < n; i++ {
				arena.encodeRow(sorted[i].Body, true, &sc)
			}
			arenaPtr = &arena
		}
		order = make([]int, n)
		buckets := make([]int64, n)
		for i := 0; i < n; i++ {
			order[i] = i
			buckets[i] = timeBucket1h(sorted[i].Timestamp)
		}
		sort.Slice(order, func(a, b int) bool {
			ia, ib := order[a], order[b]
			if buckets[ia] != buckets[ib] {
				return buckets[ia] < buckets[ib]
			}
			if sorted[ia].Service != sorted[ib].Service {
				return sorted[ia].Service < sorted[ib].Service
			}
			if useCLP && arena.rows[ia].Template != arena.rows[ib].Template {
				return arena.rows[ia].Template < arena.rows[ib].Template
			}
			if sorted[ia].Severity != sorted[ib].Severity {
				return sorted[ia].Severity < sorted[ib].Severity
			}
			if sorted[ia].Host != sorted[ib].Host {
				return sorted[ia].Host < sorted[ib].Host
			}
			if sorted[ia].Timestamp != sorted[ib].Timestamp {
				return sorted[ia].Timestamp < sorted[ib].Timestamp
			}
			return sorted[ia].Seq < sorted[ib].Seq
		})
		reordered := make([]model.LogRecord, n)
		for i, idx := range order {
			reordered[i] = sorted[idx]
		}
		sorted = reordered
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

	pBytes, iBytes, err := encodeLogSegmentV2(sorted, arenaPtr, order, e.explicitRowsPerRG(), level)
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
			bi, bj := timeBucket1h(sorted[i].Timestamp), timeBucket1h(sorted[j].Timestamp)
			if bi != bj {
				return bi < bj
			}
			if sorted[i].Service != sorted[j].Service {
				return sorted[i].Service < sorted[j].Service
			}
			if sorted[i].Operation != sorted[j].Operation {
				return sorted[i].Operation < sorted[j].Operation
			}
			if sorted[i].StatusCode != sorted[j].StatusCode {
				return sorted[i].StatusCode < sorted[j].StatusCode
			}
			if sorted[i].Host != sorted[j].Host {
				return sorted[i].Host < sorted[j].Host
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

	pBytes, iBytes, err := encodeSpanSegmentV2(sorted, e.explicitRowsPerRG(), level)
	if err != nil {
		return nil, err
	}
	return e.putSegmentBlobs(ctx, tenantID, model.SignalSpans, level, minTS, maxTS, minSeq, maxSeq, int64(len(sorted)), rawBytes, pBytes, iBytes)
}

func metricAttrsHash(attrs map[string]string, keys *[]string, scratch *[]byte) uint64 {
	if len(attrs) == 0 {
		return 0
	}
	ks := (*keys)[:0]
	for k := range attrs {
		ks = append(ks, k)
	}
	if len(ks) > 1 {
		sort.Strings(ks)
	}
	*keys = ks
	buf := (*scratch)[:0]
	for _, k := range ks {
		buf = append(buf, k...)
		buf = append(buf, 0)
		buf = append(buf, attrs[k]...)
		buf = append(buf, 0)
	}
	*scratch = buf
	return xxh3.Hash(buf)
}

func (e *Engine) writeMetricSegmentBlobs(ctx context.Context, tenantID string, level int, rows []model.MetricPoint) (*model.SegmentMeta, error) {
	if err := validateTenantSegmentWrite(tenantID, len(rows)); err != nil {
		return nil, err
	}

	n := len(rows)
	sorted := make([]model.MetricPoint, n)
	copy(sorted, rows)
	for i := range sorted {
		sorted[i].TenantID = tenantID
	}
	if level >= 1 {
		hashes := make([]uint64, n)
		var ks []string
		var scratch []byte
		for i := 0; i < n; i++ {
			hashes[i] = metricAttrsHash(sorted[i].Attrs, &ks, &scratch)
		}
		order := make([]int, n)
		for i := 0; i < n; i++ {
			order[i] = i
		}
		sort.Slice(order, func(a, b int) bool {
			ia, ib := order[a], order[b]
			if sorted[ia].Service != sorted[ib].Service {
				return sorted[ia].Service < sorted[ib].Service
			}
			if sorted[ia].Name != sorted[ib].Name {
				return sorted[ia].Name < sorted[ib].Name
			}
			if hashes[ia] != hashes[ib] {
				return hashes[ia] < hashes[ib]
			}
			if sorted[ia].Host != sorted[ib].Host {
				return sorted[ia].Host < sorted[ib].Host
			}
			if sorted[ia].Timestamp != sorted[ib].Timestamp {
				return sorted[ia].Timestamp < sorted[ib].Timestamp
			}
			return sorted[ia].Seq < sorted[ib].Seq
		})
		reordered := make([]model.MetricPoint, n)
		for i, idx := range order {
			reordered[i] = sorted[idx]
		}
		sorted = reordered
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

	pBytes, iBytes, err := encodeMetricSegmentV2(sorted, e.explicitRowsPerRG(), level)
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

	store, backendName := e.activeWriter()
	if err := store.Put(ctx, objectKey, bytes.NewReader(pBytes), int64(len(pBytes))); err != nil {
		return nil, err
	}
	if err := store.Put(ctx, indexKey, bytes.NewReader(iBytes), int64(len(iBytes))); err != nil {
		_ = store.Delete(ctx, objectKey)
		return nil, err
	}

	return &model.SegmentMeta{
		ID:             id,
		TenantID:       tenantID,
		Signal:         signal,
		Level:          level,
		MinTS:          minTS,
		MaxTS:          maxTS,
		MinSeq:         minSeq,
		MaxSeq:         maxSeq,
		RowCount:       rowCount,
		SizeBytes:      int64(len(pBytes) + len(iBytes)),
		RawBytes:       rawBytes,
		ObjectKey:      objectKey,
		IndexKey:       indexKey,
		StorageBackend: backendName,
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

	pf, closeFn, err := e.openSegmentParquet(ctx, seg)
	if err != nil {
		if isMissingBlobErr(err) && !opts.Strict {
			return 0, true, nil
		}
		return 0, false, fmt.Errorf("storage: open log parquet %s: %w", seg.ObjectKey, err)
	}
	defer closeFn()

	rgs := pf.RowGroups()
	rgIndices := selectRowGroupIndices(len(rgs), targetRGs)
	reqTokens := normalizeSearchTokens(opts.SearchTokens)
	reqASCII := tokensASCIIFlags(reqTokens)
	v2 := isParquetV2(pf)

	// Fast zero-reflection columnar path when only core log columns are required.
	if canUseLogCoreProjection(opts, reqTokens) {
		var emitted int
		for _, rgIdx := range rgIndices {
			if err := ctx.Err(); err != nil {
				return scanned, false, err
			}
			remLimit := 0
			if opts.Limit > 0 {
				remLimit = opts.Limit - emitted
			}
			var (
				rgScanned  int64
				rgEmitted  int
				stop       bool
				supported  bool
				rgErr      error
			)
			if v2 {
				rgScanned, rgEmitted, stop, supported, rgErr = scanLogRowGroupV2Core(rgs[rgIdx], seg.TenantID, opts, remLimit, emit)
			} else {
				rgScanned, rgEmitted, stop, supported, rgErr = scanLogRowGroupCoreDirect(rgs[rgIdx], seg.TenantID, opts, remLimit, emit)
			}
			if rgErr != nil {
				return scanned + rgScanned, false, rgErr
			}
			if supported {
				scanned += rgScanned
				emitted += rgEmitted
				if stop || (opts.Limit > 0 && emitted >= opts.Limit) {
					return scanned, false, nil
				}
				continue
			}
			// Fallback to GenericRowGroupReader if row group uses nullable/non-standard pages.
			batchPtr := logCoreReadBatchPool.Get().(*[]parquetLogCoreRow)
			batch := *batchPtr
			reader := parquet.NewGenericRowGroupReader[parquetLogCoreRow](rgs[rgIdx])
			for {
				n, rErr := reader.Read(batch)
				for i := 0; i < n; i++ {
					scanned++
					pr := &batch[i]
					if pr.TenantID != seg.TenantID {
						continue
					}
					if !matchesCoreLogPredicates(pr, opts) {
						continue
					}
					rec := model.LogRecord{
						TenantID:    pr.TenantID,
						Seq:         pr.Seq,
						Timestamp:   pr.Timestamp,
						Severity:    pr.Severity,
						SeverityNum: pr.SeverityNum,
						Service:     pr.Service,
						Host:        pr.Host,
					}
					if emit != nil && !emit(rec) {
						_ = reader.Close()
						logCoreReadBatchPool.Put(batchPtr)
						return scanned, false, nil
					}
					emitted++
					if opts.Limit > 0 && emitted >= opts.Limit {
						_ = reader.Close()
						logCoreReadBatchPool.Put(batchPtr)
						return scanned, false, nil
					}
				}
				if errors.Is(rErr, io.EOF) {
					break
				}
				if rErr != nil {
					_ = reader.Close()
					logCoreReadBatchPool.Put(batchPtr)
					return scanned, false, rErr
				}
			}
			_ = reader.Close()
			logCoreReadBatchPool.Put(batchPtr)
		}
		return scanned, false, nil
	}

	// Selective two-phase columnar late-materialization path for token/bloom-filtered log scans.
	if len(reqTokens) > 0 || len(opts.BloomEquals) > 0 {
		var emitted int
		allSupported := true
		for _, rgIdx := range rgIndices {
			if err := ctx.Err(); err != nil {
				return scanned, false, err
			}
			remLimit := 0
			if opts.Limit > 0 {
				remLimit = opts.Limit - emitted
			}
			var (
				rgScanned int64
				rgEmitted int
				stop      bool
				supported bool
				rgErr     error
			)
			if v2 {
				rgScanned, rgEmitted, stop, supported, rgErr = scanLogRowGroupV2Selective(ctx, rgs[rgIdx], seg.TenantID, opts, reqTokens, reqASCII, remLimit, emit)
			} else {
				rgScanned, rgEmitted, stop, supported, rgErr = scanLogRowGroupSelective(ctx, rgs[rgIdx], seg.TenantID, opts, reqTokens, reqASCII, remLimit, emit)
			}
			if rgErr != nil {
				return scanned + rgScanned, false, rgErr
			}
			if supported {
				scanned += rgScanned
				emitted += rgEmitted
				if stop || (opts.Limit > 0 && emitted >= opts.Limit) {
					return scanned, false, nil
				}
				continue
			}
			allSupported = false
			// Fallback to full row reader for this row group.
			batchPtr := logReadBatchPool.Get().(*[]parquetLogRow)
			batch := *batchPtr
			reader := parquet.NewGenericRowGroupReader[parquetLogRow](rgs[rgIdx])
			for {
				n, rErr := reader.Read(batch)
				for i := 0; i < n; i++ {
					scanned++
					pr := &batch[i]
					if pr.TenantID != seg.TenantID {
						continue
					}
					if !matchesParquetLogPredicates(pr, opts, reqTokens, reqASCII) {
						continue
					}
					rec, convErr := fromParquetLogRow(pr)
					if convErr != nil {
						_ = reader.Close()
						logReadBatchPool.Put(batchPtr)
						return scanned, false, convErr
					}
					if emit != nil && !emit(rec) {
						_ = reader.Close()
						logReadBatchPool.Put(batchPtr)
						return scanned, false, nil
					}
					emitted++
					if opts.Limit > 0 && emitted >= opts.Limit {
						_ = reader.Close()
						logReadBatchPool.Put(batchPtr)
						return scanned, false, nil
					}
				}
				if errors.Is(rErr, io.EOF) {
					break
				}
				if rErr != nil {
					_ = reader.Close()
					logReadBatchPool.Put(batchPtr)
					return scanned, false, rErr
				}
			}
			_ = reader.Close()
			logReadBatchPool.Put(batchPtr)
		}
		_ = allSupported
		return scanned, false, nil
	}

	// Unfiltered / time-filtered direct columnar full-row scan (bypasses parquet-go reflection).
	{
		var emitted int
		for _, rgIdx := range rgIndices {
			if err := ctx.Err(); err != nil {
				return scanned, false, err
			}
			remLimit := 0
			if opts.Limit > 0 {
				remLimit = opts.Limit - emitted
			}
			var (
				rgScanned int64
				rgEmitted int
				stop      bool
				supported bool
				rgErr     error
			)
			if v2 {
				rgScanned, rgEmitted, stop, supported, rgErr = scanLogRowGroupV2Full(rgs[rgIdx], seg.TenantID, opts, remLimit, emit)
			} else {
				rgScanned, rgEmitted, stop, supported, rgErr = scanLogRowGroupFullDirect(rgs[rgIdx], seg.TenantID, opts, remLimit, emit)
			}
			if rgErr != nil {
				return scanned + rgScanned, false, rgErr
			}
			if supported {
				scanned += rgScanned
				emitted += rgEmitted
				if stop || (opts.Limit > 0 && emitted >= opts.Limit) {
					return scanned, false, nil
				}
				continue
			}
			batchPtr := logReadBatchPool.Get().(*[]parquetLogRow)
			batch := *batchPtr
			reader := parquet.NewGenericRowGroupReader[parquetLogRow](rgs[rgIdx])
			for {
				n, rErr := reader.Read(batch)
				for i := 0; i < n; i++ {
					scanned++
					pr := &batch[i]
					if pr.TenantID != seg.TenantID {
						continue
					}
					if !matchesParquetLogPredicates(pr, opts, reqTokens, reqASCII) {
						continue
					}
					rec, convErr := fromParquetLogRow(pr)
					if convErr != nil {
						_ = reader.Close()
						logReadBatchPool.Put(batchPtr)
						return scanned, false, convErr
					}
					if emit != nil && !emit(rec) {
						_ = reader.Close()
						logReadBatchPool.Put(batchPtr)
						return scanned, false, nil
					}
					emitted++
					if opts.Limit > 0 && emitted >= opts.Limit {
						_ = reader.Close()
						logReadBatchPool.Put(batchPtr)
						return scanned, false, nil
					}
				}
				if errors.Is(rErr, io.EOF) {
					break
				}
				if rErr != nil {
					_ = reader.Close()
					logReadBatchPool.Put(batchPtr)
					return scanned, false, rErr
				}
			}
			_ = reader.Close()
			logReadBatchPool.Put(batchPtr)
		}
		return scanned, false, nil
	}
}

// ScanSpans evaluates .sbidx first to prune the segment or non-matching row groups,
// falling back cleanly to a full Parquet scan if the sidecar is missing or corrupted.
func (e *Engine) ScanSpans(ctx context.Context, seg model.SegmentMeta, opts ScanOptions, emit func(model.SpanRecord) bool) (scanned int64, pruned bool, err error) {
	targetRGs, skipSeg := e.evaluateIndexPruning(ctx, seg, opts)
	if skipSeg {
		return 0, true, nil
	}

	pf, closeFn, err := e.openSegmentParquet(ctx, seg)
	if err != nil {
		if isMissingBlobErr(err) && !opts.Strict {
			return 0, true, nil
		}
		return 0, false, fmt.Errorf("storage: open span parquet %s: %w", seg.ObjectKey, err)
	}
	defer closeFn()

	rgs := pf.RowGroups()
	rgIndices := selectRowGroupIndices(len(rgs), targetRGs)
	reqTokens := normalizeSearchTokens(opts.SearchTokens)
	reqASCII := tokensASCIIFlags(reqTokens)

	if isParquetV2(pf) {
		coreOnly := canUseSpanCoreProjection(opts, reqTokens)
		var emitted int
		for _, rgIdx := range rgIndices {
			if err := ctx.Err(); err != nil {
				return scanned, false, err
			}
			remLimit := 0
			if opts.Limit > 0 {
				remLimit = opts.Limit - emitted
			}
			rgScanned, rgEmitted, stop, supported, rgErr := scanSpanRowGroupV2(rgs[rgIdx], seg.TenantID, opts, reqTokens, reqASCII, coreOnly, remLimit, emit)
			if rgErr != nil {
				return scanned + rgScanned, false, rgErr
			}
			if supported {
				scanned += rgScanned
				emitted += rgEmitted
				if stop || (opts.Limit > 0 && emitted >= opts.Limit) {
					return scanned, false, nil
				}
			}
		}
		return scanned, false, nil
	}

	if canUseSpanCoreProjection(opts, reqTokens) {
		batchPtr := spanCoreBatchPool.Get().(*[]parquetSpanCoreRow)
		batch := *batchPtr
		defer spanCoreBatchPool.Put(batchPtr)
		var emitted int
		for _, rgIdx := range rgIndices {
			if err := ctx.Err(); err != nil {
				return scanned, false, err
			}
			reader := parquet.NewGenericRowGroupReader[parquetSpanCoreRow](rgs[rgIdx])
			for {
				n, rErr := reader.Read(batch)
				for i := 0; i < n; i++ {
					scanned++
					pr := &batch[i]
					if pr.TenantID != seg.TenantID {
						continue
					}
					if !matchesCoreSpanPredicates(pr, opts) {
						continue
					}
					rec := model.SpanRecord{
						TenantID:     pr.TenantID,
						Seq:          pr.Seq,
						Timestamp:    pr.Timestamp,
						EndTimestamp: pr.EndTimestamp,
						DurationNS:   pr.DurationNS,
						TraceID:      pr.TraceID,
						SpanID:       pr.SpanID,
						ParentSpanID: pr.ParentSpanID,
						Service:      pr.Service,
						Operation:    pr.Operation,
						Kind:         pr.Kind,
						StatusCode:   pr.StatusCode,
						Host:         pr.Host,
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

	batchPtr := spanReadBatchPool.Get().(*[]parquetSpanRow)
	batch := *batchPtr
	defer spanReadBatchPool.Put(batchPtr)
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
				pr := &batch[i]
				if pr.TenantID != seg.TenantID {
					continue
				}
				if !matchesParquetSpanPredicates(pr, opts, reqTokens, reqASCII) {
					continue
				}
				rec, convErr := fromParquetSpanRow(pr)
				if convErr != nil {
					_ = reader.Close()
					return scanned, false, convErr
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

	pf, closeFn, err := e.openSegmentParquet(ctx, seg)
	if err != nil {
		if isMissingBlobErr(err) && !opts.Strict {
			return 0, true, nil
		}
		return 0, false, fmt.Errorf("storage: open metric parquet %s: %w", seg.ObjectKey, err)
	}
	defer closeFn()

	rgs := pf.RowGroups()
	rgIndices := selectRowGroupIndices(len(rgs), targetRGs)
	reqTokens := normalizeSearchTokens(opts.SearchTokens)
	reqASCII := tokensASCIIFlags(reqTokens)

	if isParquetV2(pf) {
		var emitted int
		for _, rgIdx := range rgIndices {
			if err := ctx.Err(); err != nil {
				return scanned, false, err
			}
			remLimit := 0
			if opts.Limit > 0 {
				remLimit = opts.Limit - emitted
			}
			rgScanned, rgEmitted, stop, supported, rgErr := scanMetricRowGroupV2(rgs[rgIdx], seg.TenantID, opts, reqTokens, remLimit, emit)
			if rgErr != nil {
				return scanned + rgScanned, false, rgErr
			}
			if supported {
				scanned += rgScanned
				emitted += rgEmitted
				if stop || (opts.Limit > 0 && emitted >= opts.Limit) {
					return scanned, false, nil
				}
			}
		}
		return scanned, false, nil
	}

	batchPtr := metricReadBatchPool.Get().(*[]parquetMetricRow)
	batch := *batchPtr
	defer metricReadBatchPool.Put(batchPtr)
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
				pr := &batch[i]
				if pr.TenantID != seg.TenantID {
					continue
				}
				if !matchesParquetMetricPredicates(pr, opts, reqTokens, reqASCII) {
					continue
				}
				rec, convErr := fromParquetMetricRow(pr)
				if convErr != nil {
					_ = reader.Close()
					return scanned, false, convErr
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
		// Fast path: if requested time range covers the entire segment, no need to read .sbidx.
		if opts.MinTS <= seg.MinTS && (opts.MaxTS <= 0 || opts.MaxTS >= seg.MaxTS) {
			return nil, false
		}
		// Partial time window inside segment: check per-RG zone maps in .sbidx v3 if present.
		idx, ok := e.loadSegmentIndex(ctx, seg)
		if !ok || !idx.isV3 {
			return nil, false
		}
		matching, skip := idx.MatchingRowGroupsWithTS(opts.MinTS, opts.MaxTS, nil)
		if skip {
			return nil, true
		}
		if len(matching) == idx.NumRowGroups() {
			return nil, false
		}
		return matching, false
	}

	idx, ok := e.loadSegmentIndex(ctx, seg)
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

	if len(opts.SearchTokens) > 0 || idx.isV3 {
		matching, skip := idx.MatchingRowGroupsWithTS(opts.MinTS, opts.MaxTS, opts.SearchTokens)
		if skip {
			return nil, true
		}
		if idx.isV3 && len(matching) == idx.NumRowGroups() {
			return nil, false
		}
		return matching, false
	}

	return nil, false
}

func (e *Engine) loadSegmentIndex(ctx context.Context, seg model.SegmentMeta) (*SegmentIndex, bool) {
	indexKey := seg.IndexKey
	if indexKey == "" {
		return nil, false
	}
	if e.sbidxCache != nil {
		if idx, ok := e.sbidxCache.Get(indexKey); ok {
			return idx, true
		}
	}
	primary, localFallback := e.storeForBackend(seg.StorageBackend)
	rc, _, err := primary.Get(ctx, indexKey)
	if err != nil && isMissingBlobErr(err) && localFallback != nil {
		rc, _, err = localFallback.Get(ctx, indexKey)
	}
	if err != nil {
		return nil, false
	}
	var localPath string
	var fileSize, modTimeNS int64
	if f, ok := rc.(*os.File); ok {
		if fi, statErr := f.Stat(); statErr == nil {
			localPath = f.Name()
			fileSize = fi.Size()
			modTimeNS = fi.ModTime().UnixNano()
		}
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
	if e.sbidxCache != nil {
		e.sbidxCache.Put(indexKey, idx, estimateSegmentIndexBytes(idx), localPath, fileSize, modTimeNS)
	}
	return idx, true
}

func (e *Engine) InvalidateIndexCache(indexKey string) {
	if e != nil && e.sbidxCache != nil && indexKey != "" {
		e.sbidxCache.Delete(indexKey)
	}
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

func tokensASCIIFlags(tokens []string) []bool {
	if len(tokens) == 0 {
		return nil
	}
	flags := make([]bool, len(tokens))
	for i, t := range tokens {
		flags[i] = isASCIIString(t)
	}
	return flags
}

func canUseLogCoreProjection(opts ScanOptions, reqTokens []string) bool {
	if !opts.SkipAttrs || len(opts.ProjectedFields) == 0 || len(reqTokens) > 0 {
		return false
	}
	for _, f := range opts.ProjectedFields {
		switch strings.ToLower(strings.TrimSpace(f)) {
		case "tenant_id", "seq", "timestamp", "ts", "severity", "severity_num", "service", "host":
			continue
		default:
			return false
		}
	}
	for field := range opts.BloomEquals {
		switch normalizeBloomField(field) {
		case "service", "host":
			continue
		default:
			return false
		}
	}
	return true
}

func canUseLogNoAttrsProjection(opts ScanOptions, reqTokens []string) bool {
	if !opts.SkipAttrs || len(reqTokens) > 0 {
		return false
	}
	for field := range opts.BloomEquals {
		switch normalizeBloomField(field) {
		case "trace_id", "span_id", "service", "host", "user", "src_ip":
			continue
		default:
			return false
		}
	}
	return true
}

func canUseSpanCoreProjection(opts ScanOptions, reqTokens []string) bool {
	if !opts.SkipAttrs || len(opts.ProjectedFields) == 0 || len(reqTokens) > 0 {
		return false
	}
	for _, f := range opts.ProjectedFields {
		switch strings.ToLower(strings.TrimSpace(f)) {
		case "tenant_id", "seq", "timestamp", "ts", "end_timestamp", "duration_ns",
			"trace_id", "span_id", "parent_span_id", "service", "operation", "kind", "status_code", "host":
			continue
		default:
			return false
		}
	}
	for field := range opts.BloomEquals {
		switch normalizeBloomField(field) {
		case "trace_id", "span_id", "service", "host":
			continue
		default:
			return false
		}
	}
	return true
}

func matchesCoreLogPredicates(pr *parquetLogCoreRow, opts ScanOptions) bool {
	if !matchesTS(pr.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "service":
				matched = pr.Service == v
			case "host":
				matched = pr.Host == v
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func matchesNoAttrsLogPredicates(pr *parquetLogNoAttrsRow, opts ScanOptions) bool {
	if !matchesTS(pr.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "trace_id":
				matched = pr.TraceID == v
			case "span_id":
				matched = pr.SpanID == v
			case "service":
				matched = pr.Service == v
			case "host":
				matched = pr.Host == v
			case "user":
				matched = pr.User == v
			case "src_ip":
				matched = pr.SrcIP == v
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func matchesCoreSpanPredicates(pr *parquetSpanCoreRow, opts ScanOptions) bool {
	if !matchesTS(pr.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "trace_id":
				matched = pr.TraceID == v
			case "span_id":
				matched = pr.SpanID == v
			case "service":
				matched = pr.Service == v
			case "host":
				matched = pr.Host == v
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func matchesParquetLogPredicates(pr *parquetLogRow, opts ScanOptions, reqTokens []string, reqASCII []bool) bool {
	if !matchesTS(pr.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "trace_id":
				matched = pr.TraceID == v
			case "span_id":
				matched = pr.SpanID == v
			case "service":
				if pr.Service == v {
					matched = true
				} else if pr.AttrsJSON != "" {
					if av, ok := attrsRawLookupKey(pr.AttrsJSON, "service.name"); ok && av == v {
						matched = true
					} else if av, ok := attrsRawLookupKey(pr.AttrsJSON, "service"); ok && av == v {
						matched = true
					}
				}
			case "host":
				if pr.Host == v {
					matched = true
				} else if pr.AttrsJSON != "" {
					if av, ok := attrsRawLookupKey(pr.AttrsJSON, "host.name"); ok && av == v {
						matched = true
					} else if av, ok := attrsRawLookupKey(pr.AttrsJSON, "host"); ok && av == v {
						matched = true
					}
				}
			case "user":
				if pr.User == v && v != "" {
					matched = true
				} else {
					matched = attrsRawMatchValues(pr.AttrsJSON, userAttrKeys, v)
				}
			case "src_ip":
				if pr.SrcIP == v && v != "" {
					matched = true
				} else {
					matched = attrsRawMatchValues(pr.AttrsJSON, srcIPAttrKeys, v)
				}
			default:
				av, ok := attrsRawLookupKey(pr.AttrsJSON, field)
				matched = (ok && av == v) || (!ok && v == "")
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	for i, rt := range reqTokens {
		ascii := reqASCII[i]
		if textHasToken(pr.Body, rt, ascii) ||
			textHasToken(pr.Service, rt, ascii) ||
			textHasToken(pr.Host, rt, ascii) ||
			textHasToken(pr.Severity, rt, ascii) ||
			textHasToken(pr.TraceID, rt, ascii) ||
			textHasToken(pr.SpanID, rt, ascii) ||
			attrsRawHasToken(pr.AttrsJSON, rt, ascii) {
			continue
		}
		return false
	}
	return true
}

func matchesParquetSpanPredicates(pr *parquetSpanRow, opts ScanOptions, reqTokens []string, reqASCII []bool) bool {
	if !matchesTS(pr.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "trace_id":
				matched = pr.TraceID == v
			case "span_id":
				matched = pr.SpanID == v
			case "service":
				if pr.Service == v {
					matched = true
				} else if pr.AttrsJSON != "" {
					if av, ok := attrsRawLookupKey(pr.AttrsJSON, "service.name"); ok && av == v {
						matched = true
					} else if av, ok := attrsRawLookupKey(pr.AttrsJSON, "service"); ok && av == v {
						matched = true
					}
				}
			case "host":
				if pr.Host == v {
					matched = true
				} else if pr.AttrsJSON != "" {
					if av, ok := attrsRawLookupKey(pr.AttrsJSON, "host.name"); ok && av == v {
						matched = true
					} else if av, ok := attrsRawLookupKey(pr.AttrsJSON, "host"); ok && av == v {
						matched = true
					}
				}
			case "user":
				matched = attrsRawMatchValues(pr.AttrsJSON, userAttrKeys, v)
			case "src_ip":
				matched = attrsRawMatchValues(pr.AttrsJSON, srcIPAttrKeys, v)
			default:
				av, ok := attrsRawLookupKey(pr.AttrsJSON, field)
				matched = (ok && av == v) || (!ok && v == "")
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	for i, rt := range reqTokens {
		ascii := reqASCII[i]
		if textHasToken(pr.Operation, rt, ascii) ||
			textHasToken(pr.Service, rt, ascii) ||
			textHasToken(pr.StatusMsg, rt, ascii) ||
			textHasToken(pr.StatusCode, rt, ascii) ||
			textHasToken(pr.Kind, rt, ascii) ||
			textHasToken(pr.Host, rt, ascii) ||
			textHasToken(pr.TraceID, rt, ascii) ||
			textHasToken(pr.SpanID, rt, ascii) ||
			textHasToken(pr.ParentSpanID, rt, ascii) ||
			attrsRawHasToken(pr.AttrsJSON, rt, ascii) ||
			(pr.EventsJSON != "" && textHasToken(pr.EventsJSON, rt, ascii)) {
			continue
		}
		return false
	}
	return true
}

func matchesParquetMetricPredicates(pr *parquetMetricRow, opts ScanOptions, reqTokens []string, reqASCII []bool) bool {
	if !matchesTS(pr.Timestamp, opts) {
		return false
	}
	for field, vals := range opts.BloomEquals {
		norm := normalizeBloomField(field)
		matched := false
		for _, v := range vals {
			switch norm {
			case "trace_id":
				matched = pr.ExemplarTraceID == v
			case "span_id":
				matched = pr.ExemplarSpanID == v
			case "service":
				if pr.Service == v {
					matched = true
				} else if pr.AttrsJSON != "" {
					if av, ok := attrsRawLookupKey(pr.AttrsJSON, "service.name"); ok && av == v {
						matched = true
					} else if av, ok := attrsRawLookupKey(pr.AttrsJSON, "service"); ok && av == v {
						matched = true
					}
				}
			case "host":
				if pr.Host == v {
					matched = true
				} else if pr.AttrsJSON != "" {
					if av, ok := attrsRawLookupKey(pr.AttrsJSON, "host.name"); ok && av == v {
						matched = true
					} else if av, ok := attrsRawLookupKey(pr.AttrsJSON, "host"); ok && av == v {
						matched = true
					}
				}
			case "user":
				matched = attrsRawMatchValues(pr.AttrsJSON, userAttrKeys, v)
			case "src_ip":
				matched = attrsRawMatchValues(pr.AttrsJSON, srcIPAttrKeys, v)
			default:
				av, ok := attrsRawLookupKey(pr.AttrsJSON, field)
				matched = (ok && av == v) || (!ok && v == "")
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	for i, rt := range reqTokens {
		ascii := reqASCII[i]
		if textHasToken(pr.Name, rt, ascii) ||
			textHasToken(pr.Kind, rt, ascii) ||
			textHasToken(pr.Service, rt, ascii) ||
			textHasToken(pr.Host, rt, ascii) ||
			textHasToken(pr.ExemplarTraceID, rt, ascii) ||
			textHasToken(pr.ExemplarSpanID, rt, ascii) ||
			attrsRawHasToken(pr.AttrsJSON, rt, ascii) {
			continue
		}
		return false
	}
	return true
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
	for _, rt := range reqTokens {
		ascii := isASCIIString(rt)
		if textHasToken(r.Body, rt, ascii) ||
			textHasToken(r.Service, rt, ascii) ||
			textHasToken(r.Host, rt, ascii) ||
			textHasToken(r.Severity, rt, ascii) ||
			textHasToken(r.TraceID, rt, ascii) ||
			textHasToken(r.SpanID, rt, ascii) {
			continue
		}
		found := false
		for k, v := range r.Attrs {
			if textHasToken(k, rt, ascii) || textHasToken(v, rt, ascii) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func spanHasAllTokens(r *model.SpanRecord, reqTokens []string) bool {
	for _, rt := range reqTokens {
		ascii := isASCIIString(rt)
		if textHasToken(r.Operation, rt, ascii) ||
			textHasToken(r.Service, rt, ascii) ||
			textHasToken(r.StatusMsg, rt, ascii) ||
			textHasToken(r.StatusCode, rt, ascii) ||
			textHasToken(r.Kind, rt, ascii) ||
			textHasToken(r.Host, rt, ascii) ||
			textHasToken(r.TraceID, rt, ascii) ||
			textHasToken(r.SpanID, rt, ascii) ||
			textHasToken(r.ParentSpanID, rt, ascii) {
			continue
		}
		found := false
		for k, v := range r.Attrs {
			if textHasToken(k, rt, ascii) || textHasToken(v, rt, ascii) {
				found = true
				break
			}
		}
		if !found {
			for i := range r.Events {
				if textHasToken(r.Events[i].Name, rt, ascii) {
					found = true
					break
				}
				for k, v := range r.Events[i].Attrs {
					if textHasToken(k, rt, ascii) || textHasToken(v, rt, ascii) {
						found = true
						break
					}
				}
				if found {
					break
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func metricHasAllTokens(r *model.MetricPoint, reqTokens []string) bool {
	for _, rt := range reqTokens {
		ascii := isASCIIString(rt)
		if textHasToken(r.Name, rt, ascii) ||
			textHasToken(r.Kind, rt, ascii) ||
			textHasToken(r.Service, rt, ascii) ||
			textHasToken(r.Host, rt, ascii) ||
			textHasToken(r.ExemplarTraceID, rt, ascii) ||
			textHasToken(r.ExemplarSpanID, rt, ascii) {
			continue
		}
		found := false
		for k, v := range r.Attrs {
			if textHasToken(k, rt, ascii) || textHasToken(v, rt, ascii) {
				found = true
				break
			}
		}
		if !found {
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
