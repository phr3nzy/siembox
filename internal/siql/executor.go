package siql

import (
	"container/heap"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

type auditActorScopeKey struct{}

type auditActorScope struct {
	actorID string
}

const (
	maxDistinctPerGroup = 10_000
	maxSamplesPerGroup  = 4_096
)

func isTransientBlobNotFound(err error) bool {
	return err != nil && (errors.Is(err, storage.ErrBlobNotFound) || errors.Is(err, os.ErrNotExist))
}

func (e *Engine) scanLogsWithRetry(ctx context.Context, seg model.SegmentMeta, opts storage.ScanOptions, fn func(model.LogRecord) bool) (int64, bool, error) {
	emitted := false
	wrapped := func(rec model.LogRecord) bool {
		emitted = true
		return fn(rec)
	}
	scanned, pruned, err := e.storage.ScanLogs(ctx, seg, opts, wrapped)
	if !emitted && isTransientBlobNotFound(err) && ctx.Err() == nil {
		return e.storage.ScanLogs(ctx, seg, opts, fn)
	}
	return scanned, pruned, err
}

func (e *Engine) scanSpansWithRetry(ctx context.Context, seg model.SegmentMeta, opts storage.ScanOptions, fn func(model.SpanRecord) bool) (int64, bool, error) {
	emitted := false
	wrapped := func(rec model.SpanRecord) bool {
		emitted = true
		return fn(rec)
	}
	scanned, pruned, err := e.storage.ScanSpans(ctx, seg, opts, wrapped)
	if !emitted && isTransientBlobNotFound(err) && ctx.Err() == nil {
		return e.storage.ScanSpans(ctx, seg, opts, fn)
	}
	return scanned, pruned, err
}

func (e *Engine) scanMetricsWithRetry(ctx context.Context, seg model.SegmentMeta, opts storage.ScanOptions, fn func(model.MetricPoint) bool) (int64, bool, error) {
	emitted := false
	wrapped := func(rec model.MetricPoint) bool {
		emitted = true
		return fn(rec)
	}
	scanned, pruned, err := e.storage.ScanMetrics(ctx, seg, opts, wrapped)
	if !emitted && isTransientBlobNotFound(err) && ctx.Err() == nil {
		return e.storage.ScanMetrics(ctx, seg, opts, fn)
	}
	return scanned, pruned, err
}

func tryVecAggWithRetry(
	ctx context.Context,
	vecAgg logSegmentAggregator,
	seg model.SegmentMeta,
	opts storage.ScanOptions,
	extraFilters [][3]string,
	groupBy []string,
	binDurNS int64,
	aggs [][2]string,
	onGroup func([]string, []bool, int64, int64, []int64, []float64, []any, []any, [][]string) error,
) (int64, bool, bool, error) {
	emitted := false
	wrapped := func(gk []string, gp []bool, bts, cnt int64, fc []int64, sums []float64, mins, maxs []any, dist [][]string) error {
		emitted = true
		return onGroup(gk, gp, bts, cnt, fc, sums, mins, maxs, dist)
	}
	scanned, pruned, handled, err := vecAgg.TryAggregateLogSegment(ctx, seg, opts, extraFilters, groupBy, binDurNS, aggs, wrapped)
	if !emitted && isTransientBlobNotFound(err) && ctx.Err() == nil {
		return vecAgg.TryAggregateLogSegment(ctx, seg, opts, extraFilters, groupBy, binDurNS, aggs, onGroup)
	}
	return scanned, pruned, handled, err
}

// WithAuditActorScope restricts SiQL `audit` source scans on ctx strictly to rows
// matching actorID at the SQLite query layer before any downstream SiQL stage executes.
func WithAuditActorScope(ctx context.Context, actorID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, auditActorScopeKey{}, auditActorScope{actorID: strings.TrimSpace(actorID)})
}

// Engine executes SiQL queries across cold Parquet segments, SQLite signals, and hotring memory.
type Engine struct {
	meta    *meta.Store
	ring    *hotring.Ring
	storage *storage.Engine
}

// New constructs a SiQL query Engine wired to metadata, hot ring, and columnar storage.
func New(metaStore *meta.Store, ring *hotring.Ring, storageEngine *storage.Engine) *Engine {
	return &Engine{
		meta:    metaStore,
		ring:    ring,
		storage: storageEngine,
	}
}

// Execute parses, plans, and runs req strictly scoped to tenantID across hot and cold tiers.
func (e *Engine) Execute(ctx context.Context, tenantID string, req model.QueryRequest) (*model.QueryResult, error) {
	start := time.Now()
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("siql: tenant_id is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	ast, err := Parse(req.Query)
	if err != nil {
		return nil, err
	}

	plan, err := BuildPlan(ast, req, start)
	if err != nil {
		return nil, err
	}

	// Split stages into:
	// 1. streamStages: contiguous leading {where, search, parse, json}
	// 2. tailStages: remaining stages starting at stats/sort/limit/fields
	splitIdx := len(ast.Stages)
	for i, st := range ast.Stages {
		if _, ok := st.(WhereStage); ok {
			continue
		}
		if _, ok := st.(SearchStage); ok {
			continue
		}
		if _, ok := st.(ParseStage); ok {
			continue
		}
		if _, ok := st.(JSONStage); ok {
			continue
		}
		splitIdx = i
		break
	}
	streamStages := ast.Stages[:splitIdx]
	tailStages := ast.Stages[splitIdx:]

	// Determine whether we can stream straight into a stats aggregator or a bounded top-K heap.
	var (
		hasLeadingStats bool
		statsStage      StatsStage
		afterStats      []Stage
	)
	if len(tailStages) > 0 {
		if ss, ok := tailStages[0].(StatsStage); ok {
			hasLeadingStats = true
			statsStage = ss
			afterStats = tailStages[1:]
		}
	}

	// Check if raw tail is purely optional sort/limit/fields.
	pureRawTail := !hasLeadingStats && isSimpleRawTail(tailStages)
	effectiveLimit := computeEffectiveLimit(req.Limit, tailStages)

	var (
		stats    model.QueryStats
		agg      *statsAggregator
		rawHeap  *rowTopKHeap
		rawRows  []*evalRow
		extraCol = make(map[string]struct{})
	)

	if hasLeadingStats {
		agg = newStatsAggregator(statsStage, plan)
		defer agg.release()
	} else if pureRawTail {
		sortKeys := extractTailSortKeys(ast.Source, tailStages)
		rawHeap = newRowTopKHeap(effectiveLimit, sortKeys)
	}

	// Fast parallel segment scan path for leading stats queries over columnar signals.
	if hasLeadingStats && (ast.Source == model.SignalLogs || ast.Source == model.SignalSpans || ast.Source == model.SignalMetrics) {
		if err := e.scanStatsParallel(ctx, tenantID, ast.Source, plan, streamStages, start.UnixNano(), &stats, agg); err != nil {
			return nil, err
		}
	} else if pureRawTail && (ast.Source == model.SignalLogs || ast.Source == model.SignalSpans || ast.Source == model.SignalMetrics) {
		if err := e.scanColumnarRaw(ctx, tenantID, ast.Source, plan, streamStages, start.UnixNano(), rawHeap, extraCol, &stats); err != nil {
			return nil, err
		}
	} else {
		var streamErr error
		consumeRow := func(row *evalRow) bool {
			if err := ctx.Err(); err != nil {
				streamErr = err
				return false
			}
			ok, err := applyStreamStages(row, streamStages, start.UnixNano())
			if err != nil {
				streamErr = err
				return false
			}
			if !ok {
				return true
			}
			for k := range row.extracted {
				extraCol[k] = struct{}{}
			}
			if hasLeadingStats {
				if err := agg.add(row); err != nil {
					streamErr = err
					return false
				}
				return true
			}
			if pureRawTail {
				rawHeap.pushCopy(row, false)
				return true
			}
			// General fallback (e.g., `limit` before `where` before `stats`): cap buffered rows safely.
			if len(rawRows) >= MaxGroups {
				streamErr = fmt.Errorf("siql: query exceeded max buffered rows (%d)", MaxGroups)
				return false
			}
			rawRows = append(rawRows, row.cloneForKeep())
			return true
		}

		if err := e.scanSource(ctx, tenantID, ast.Source, plan, &stats, consumeRow); err != nil {
			return nil, err
		}
		if streamErr != nil {
			return nil, streamErr
		}
	}

	var (
		outRows []*evalRow
		cols    []string
	)

	if hasLeadingStats {
		outRows, cols = agg.finalize()
		outRows, cols, err = applyTailStages(ast.Source, outRows, cols, afterStats, effectiveLimit, start.UnixNano(), plan, true)
		if err != nil {
			return nil, err
		}
	} else if pureRawTail {
		outRows = rawHeap.sorted()
		cols = defaultColumns(ast.Source, extraCol)
		if fieldsSt, ok := findLastFieldsStage(tailStages); ok {
			outRows, cols = projectFields(outRows, fieldsSt.Fields)
		}
	} else {
		cols = defaultColumns(ast.Source, extraCol)
		outRows, cols, err = applyTailStages(ast.Source, rawRows, cols, tailStages, effectiveLimit, start.UnixNano(), plan, false)
		if err != nil {
			return nil, err
		}
	}

	resultRows := make([]map[string]any, 0, len(outRows))
	for _, r := range outRows {
		resultRows = append(resultRows, r.toMap())
	}

	stats.DurationMS = float64(time.Since(start).Microseconds()) / 1000.0
	return &model.QueryResult{
		Signal:  ast.Source,
		Columns: cols,
		Rows:    resultRows,
		Stats:   stats,
	}, nil
}

func (e *Engine) scanSource(
	ctx context.Context,
	tenantID string,
	source model.SignalType,
	plan *Plan,
	stats *model.QueryStats,
	emit func(*evalRow) bool,
) error {
	if source == model.SignalSecurity {
		return e.scanSignals(ctx, tenantID, plan, stats, emit)
	}
	if source == model.SignalFindings {
		return e.scanFindings(ctx, tenantID, plan, stats, emit)
	}
	if source == model.SignalStories {
		return e.scanStories(ctx, tenantID, plan, stats, emit)
	}
	if source == model.SignalAudit {
		return e.scanAuditLogs(ctx, tenantID, plan, stats, emit)
	}

	var (
		maxFlushedSeq uint64
		candidateSegs []model.SegmentMeta
	)

	if e.meta != nil && e.storage != nil {
		allSegs, err := e.meta.ListSegments(ctx, tenantID, source, 0, math.MaxInt64)
		if err != nil {
			return err
		}
		for _, seg := range allSegs {
			if seg.TenantID != tenantID {
				continue
			}
			if seg.MaxSeq > maxFlushedSeq {
				maxFlushedSeq = seg.MaxSeq
			}
			if seg.MaxTS >= plan.ReqMinTS && seg.MinTS <= plan.ReqMaxTS {
				candidateSegs = append(candidateSegs, seg)
			}
		}
	}

	if plan.Impossible {
		stats.SegmentsEvaluated = len(candidateSegs)
		stats.SegmentsPruned = len(candidateSegs)
		return nil
	}

	needSeqDedup := segmentsOverlapSeq(candidateSegs)
	var seenSeq map[uint64]bool
	if needSeqDedup {
		seenSeq = make(map[uint64]bool)
	}

	var scratch evalRow
	for _, seg := range candidateSegs {
		if err := ctx.Err(); err != nil {
			return err
		}
		stats.SegmentsEvaluated++
		var (
			scanned int64
			pruned  bool
			err     error
		)
		switch source {
		case model.SignalLogs:
			scanned, pruned, err = e.scanLogsWithRetry(ctx, seg, plan.ScanOpts, func(rec model.LogRecord) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				resetLogEvalRow(&scratch, &rec, true)
				return emit(&scratch)
			})
		case model.SignalSpans:
			scanned, pruned, err = e.scanSpansWithRetry(ctx, seg, plan.ScanOpts, func(rec model.SpanRecord) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				resetSpanEvalRow(&scratch, &rec, true)
				return emit(&scratch)
			})
		case model.SignalMetrics:
			scanned, pruned, err = e.scanMetricsWithRetry(ctx, seg, plan.ScanOpts, func(rec model.MetricPoint) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				resetMetricEvalRow(&scratch, &rec, true)
				return emit(&scratch)
			})
		}
		if err != nil {
			return err
		}
		if pruned {
			stats.SegmentsPruned++
		}
		stats.RowsScanned += scanned
	}

	if e.ring != nil {
		switch source {
		case model.SignalLogs:
			hot := e.ring.SnapshotLogs(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
			stats.HotRowsScanned += int64(len(hot))
			stats.RowsScanned += int64(len(hot))
			for i := range hot {
				rec := &hot[i]
				if rec.TenantID != tenantID {
					continue
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				resetLogEvalRow(&scratch, rec, true)
				if !emit(&scratch) {
					return nil
				}
			}
		case model.SignalSpans:
			hot := e.ring.SnapshotSpans(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
			stats.HotRowsScanned += int64(len(hot))
			stats.RowsScanned += int64(len(hot))
			for i := range hot {
				rec := &hot[i]
				if rec.TenantID != tenantID {
					continue
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				resetSpanEvalRow(&scratch, rec, true)
				if !emit(&scratch) {
					return nil
				}
			}
		case model.SignalMetrics:
			hot := e.ring.SnapshotMetrics(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
			stats.HotRowsScanned += int64(len(hot))
			stats.RowsScanned += int64(len(hot))
			for i := range hot {
				rec := &hot[i]
				if rec.TenantID != tenantID {
					continue
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				resetMetricEvalRow(&scratch, rec, true)
				if !emit(&scratch) {
					return nil
				}
			}
		}
	}

	return nil
}

func (e *Engine) listColumnarCandidates(
	ctx context.Context,
	tenantID string,
	source model.SignalType,
	plan *Plan,
) (uint64, []model.SegmentMeta, error) {
	var (
		maxFlushedSeq uint64
		candidateSegs []model.SegmentMeta
	)
	if e.meta != nil && e.storage != nil {
		allSegs, err := e.meta.ListSegments(ctx, tenantID, source, 0, math.MaxInt64)
		if err != nil {
			return 0, nil, err
		}
		for _, seg := range allSegs {
			if seg.TenantID != tenantID {
				continue
			}
			if seg.MaxSeq > maxFlushedSeq {
				maxFlushedSeq = seg.MaxSeq
			}
			if seg.MaxTS >= plan.ReqMinTS && seg.MinTS <= plan.ReqMaxTS {
				candidateSegs = append(candidateSegs, seg)
			}
		}
	}
	return maxFlushedSeq, candidateSegs, nil
}

func (e *Engine) scanColumnarRaw(
	ctx context.Context,
	tenantID string,
	source model.SignalType,
	plan *Plan,
	streamStages []Stage,
	nowNS int64,
	rawHeap *rowTopKHeap,
	extraCol map[string]struct{},
	stats *model.QueryStats,
) error {
	maxFlushedSeq, candidateSegs, err := e.listColumnarCandidates(ctx, tenantID, source, plan)
	if err != nil {
		return err
	}
	if plan.Impossible {
		stats.SegmentsEvaluated = len(candidateSegs)
		stats.SegmentsPruned = len(candidateSegs)
		return nil
	}

	hasMutatingStage := false
	for _, st := range streamStages {
		switch st.(type) {
		case ParseStage, JSONStage:
			hasMutatingStage = true
		}
	}

	needSeqDedup := segmentsOverlapSeq(candidateSegs)
	var seenSeq map[uint64]bool
	if needSeqDedup {
		seenSeq = make(map[uint64]bool)
	}

	descTS := !hasMutatingStage && isTimestampDescPrimary(rawHeap.keys)

	var scratch evalRow
	var streamErr error
	evalAndPush := func(row *evalRow, ts int64, targetHeap *rowTopKHeap, cloneAttrs bool) bool {
		if err := ctx.Err(); err != nil {
			streamErr = err
			return false
		}
		if descTS && targetHeap.Len() >= targetHeap.limit {
			if worstTS, ok := targetHeap.worstTS(); ok && ts < worstTS {
				return true
			}
		}
		ok, err := applyStreamStages(row, streamStages, nowNS)
		if err != nil {
			streamErr = err
			return false
		}
		if !ok {
			return true
		}
		if hasMutatingStage && len(row.extracted) > 0 {
			for k := range row.extracted {
				extraCol[k] = struct{}{}
			}
		}
		targetHeap.pushCopy(row, cloneAttrs)
		return true
	}

	scanHot := func(newestFirst bool) error {
		if e.ring == nil {
			return nil
		}
		switch source {
		case model.SignalLogs:
			if lv, ok := any(e.ring).(logRingVisitor); ok {
				lv.VisitLogs(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq, func(rec *model.LogRecord) bool {
					stats.HotRowsScanned++
					stats.RowsScanned++
					if rec.TenantID != tenantID {
						return true
					}
					if needSeqDedup && rec.Seq > 0 {
						if seenSeq[rec.Seq] {
							return true
						}
						seenSeq[rec.Seq] = true
					}
					resetLogEvalRow(&scratch, rec, hasMutatingStage)
					return evalAndPush(&scratch, rec.Timestamp, rawHeap, true)
				})
				return streamErr
			}
			hot := e.ring.SnapshotLogs(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
			stats.HotRowsScanned += int64(len(hot))
			stats.RowsScanned += int64(len(hot))
			for idx := 0; idx < len(hot); idx++ {
				i := idx
				if newestFirst {
					i = len(hot) - 1 - idx
				}
				rec := &hot[i]
				if rec.TenantID != tenantID {
					continue
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				resetLogEvalRow(&scratch, rec, hasMutatingStage)
				if !evalAndPush(&scratch, rec.Timestamp, rawHeap, false) {
					return streamErr
				}
			}
		case model.SignalSpans:
			if sv, ok := any(e.ring).(spanRingVisitor); ok {
				sv.VisitSpans(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq, func(rec *model.SpanRecord) bool {
					stats.HotRowsScanned++
					stats.RowsScanned++
					if rec.TenantID != tenantID {
						return true
					}
					if needSeqDedup && rec.Seq > 0 {
						if seenSeq[rec.Seq] {
							return true
						}
						seenSeq[rec.Seq] = true
					}
					resetSpanEvalRow(&scratch, rec, hasMutatingStage)
					return evalAndPush(&scratch, rec.Timestamp, rawHeap, true)
				})
				return streamErr
			}
			hot := e.ring.SnapshotSpans(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
			stats.HotRowsScanned += int64(len(hot))
			stats.RowsScanned += int64(len(hot))
			for idx := 0; idx < len(hot); idx++ {
				i := idx
				if newestFirst {
					i = len(hot) - 1 - idx
				}
				rec := &hot[i]
				if rec.TenantID != tenantID {
					continue
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				resetSpanEvalRow(&scratch, rec, hasMutatingStage)
				if !evalAndPush(&scratch, rec.Timestamp, rawHeap, false) {
					return streamErr
				}
			}
		case model.SignalMetrics:
			if mv, ok := any(e.ring).(metricRingVisitor); ok {
				mv.VisitMetrics(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq, func(rec *model.MetricPoint) bool {
					stats.HotRowsScanned++
					stats.RowsScanned++
					if rec.TenantID != tenantID {
						return true
					}
					if needSeqDedup && rec.Seq > 0 {
						if seenSeq[rec.Seq] {
							return true
						}
						seenSeq[rec.Seq] = true
					}
					resetMetricEvalRow(&scratch, rec, hasMutatingStage)
					return evalAndPush(&scratch, rec.Timestamp, rawHeap, true)
				})
				return streamErr
			}
			hot := e.ring.SnapshotMetrics(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
			stats.HotRowsScanned += int64(len(hot))
			stats.RowsScanned += int64(len(hot))
			for idx := 0; idx < len(hot); idx++ {
				i := idx
				if newestFirst {
					i = len(hot) - 1 - idx
				}
				rec := &hot[i]
				if rec.TenantID != tenantID {
					continue
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				resetMetricEvalRow(&scratch, rec, hasMutatingStage)
				if !evalAndPush(&scratch, rec.Timestamp, rawHeap, false) {
					return streamErr
				}
			}
		}
		return nil
	}

	if descTS {
		if err := scanHot(true); err != nil {
			return err
		}
		sort.SliceStable(candidateSegs, func(i, j int) bool {
			if candidateSegs[i].MaxTS != candidateSegs[j].MaxTS {
				return candidateSegs[i].MaxTS > candidateSegs[j].MaxTS
			}
			return candidateSegs[i].MaxSeq > candidateSegs[j].MaxSeq
		})
	}

	scanOneSeg := func(scanCtx context.Context, seg model.SegmentMeta, localScratch *evalRow, targetHeap *rowTopKHeap, cutoff *atomic.Int64, localExtra map[string]struct{}, localErr *error) (int64, bool, error) {
		switch source {
		case model.SignalLogs:
			return e.scanLogsWithRetry(scanCtx, seg, plan.ScanOpts, func(rec model.LogRecord) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				if cutoff != nil {
					if c := cutoff.Load(); c > math.MinInt64 && rec.Timestamp < c {
						return true
					}
				}
				if descTS && targetHeap.Len() >= targetHeap.limit {
					if worstTS, ok := targetHeap.worstTS(); ok && rec.Timestamp < worstTS {
						return true
					}
				}
				resetLogEvalRow(localScratch, &rec, hasMutatingStage)
				ok, err := applyStreamStages(localScratch, streamStages, nowNS)
				if err != nil {
					*localErr = err
					return false
				}
				if !ok {
					return true
				}
				if hasMutatingStage && len(localScratch.extracted) > 0 && localExtra != nil {
					for k := range localScratch.extracted {
						localExtra[k] = struct{}{}
					}
				}
				targetHeap.pushCopy(localScratch, false)
				if cutoff != nil && targetHeap.Len() >= targetHeap.limit {
					if lw, ok := targetHeap.worstTS(); ok {
						updateAtomicMaxInt64(cutoff, lw)
					}
				}
				return true
			})
		case model.SignalSpans:
			return e.scanSpansWithRetry(scanCtx, seg, plan.ScanOpts, func(rec model.SpanRecord) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				if cutoff != nil {
					if c := cutoff.Load(); c > math.MinInt64 && rec.Timestamp < c {
						return true
					}
				}
				if descTS && targetHeap.Len() >= targetHeap.limit {
					if worstTS, ok := targetHeap.worstTS(); ok && rec.Timestamp < worstTS {
						return true
					}
				}
				resetSpanEvalRow(localScratch, &rec, hasMutatingStage)
				ok, err := applyStreamStages(localScratch, streamStages, nowNS)
				if err != nil {
					*localErr = err
					return false
				}
				if !ok {
					return true
				}
				if hasMutatingStage && len(localScratch.extracted) > 0 && localExtra != nil {
					for k := range localScratch.extracted {
						localExtra[k] = struct{}{}
					}
				}
				targetHeap.pushCopy(localScratch, false)
				if cutoff != nil && targetHeap.Len() >= targetHeap.limit {
					if lw, ok := targetHeap.worstTS(); ok {
						updateAtomicMaxInt64(cutoff, lw)
					}
				}
				return true
			})
		case model.SignalMetrics:
			return e.scanMetricsWithRetry(scanCtx, seg, plan.ScanOpts, func(rec model.MetricPoint) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if needSeqDedup && rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				if cutoff != nil {
					if c := cutoff.Load(); c > math.MinInt64 && rec.Timestamp < c {
						return true
					}
				}
				if descTS && targetHeap.Len() >= targetHeap.limit {
					if worstTS, ok := targetHeap.worstTS(); ok && rec.Timestamp < worstTS {
						return true
					}
				}
				resetMetricEvalRow(localScratch, &rec, hasMutatingStage)
				ok, err := applyStreamStages(localScratch, streamStages, nowNS)
				if err != nil {
					*localErr = err
					return false
				}
				if !ok {
					return true
				}
				if hasMutatingStage && len(localScratch.extracted) > 0 && localExtra != nil {
					for k := range localScratch.extracted {
						localExtra[k] = struct{}{}
					}
				}
				targetHeap.pushCopy(localScratch, false)
				if cutoff != nil && targetHeap.Len() >= targetHeap.limit {
					if lw, ok := targetHeap.worstTS(); ok {
						updateAtomicMaxInt64(cutoff, lw)
					}
				}
				return true
			})
		}
		return 0, false, nil
	}

	for i := 0; i < len(candidateSegs); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		seg := candidateSegs[i]
		if descTS && rawHeap.Len() >= rawHeap.limit {
			if worstTS, ok := rawHeap.worstTS(); ok && seg.MaxTS < worstTS {
				rem := len(candidateSegs) - i
				stats.SegmentsEvaluated += rem
				stats.SegmentsPruned += rem
				break
			}
		}

		// If the first newest segment didn't fill top-K and >=3 segments remain, scan remaining segments in parallel.
		if descTS && i == 1 && !needSeqDedup && rawHeap.Len() < rawHeap.limit && len(candidateSegs)-i >= 3 {
			remSegs := candidateSegs[i:]
			workers := min(len(remSegs), min(runtime.NumCPU(), 8))
			var cutoffTS atomic.Int64
			cutoffTS.Store(math.MinInt64)

			type workerRawRes struct {
				heap      *rowTopKHeap
				extraCol  map[string]struct{}
				evaluated int
				pruned    int
				scanned   int64
				err       error
			}
			results := make([]workerRawRes, workers)
			segCh := make(chan int, len(remSegs))
			for idx := range remSegs {
				segCh <- idx
			}
			close(segCh)

			scanCtx, cancel := context.WithCancel(ctx)
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func(workerID int) {
					defer wg.Done()
					localHeap := newRowTopKHeap(rawHeap.limit, rawHeap.keys)
					var localExtra map[string]struct{}
					if hasMutatingStage {
						localExtra = make(map[string]struct{})
					}
					var localScratch evalRow
					var wr workerRawRes
					wr.heap = localHeap
					wr.extraCol = localExtra
					defer func() {
						if rec := recover(); rec != nil {
							wr.err = fmt.Errorf("siql: scan worker panic: %v", rec)
							results[workerID] = wr
							cancel()
						}
					}()
					for idx := range segCh {
						if err := scanCtx.Err(); err != nil {
							wr.err = err
							break
						}
						s := remSegs[idx]
						wr.evaluated++
						if c := cutoffTS.Load(); c > math.MinInt64 && s.MaxTS < c {
							wr.pruned++
							continue
						}
						var localErr error
						scanned, pruned, err := scanOneSeg(scanCtx, s, &localScratch, localHeap, &cutoffTS, localExtra, &localErr)
						if err != nil {
							wr.err = err
							cancel()
							break
						}
						if localErr != nil {
							wr.err = localErr
							cancel()
							break
						}
						if pruned {
							wr.pruned++
						}
						wr.scanned += scanned
					}
					results[workerID] = wr
				}(w)
			}
			wg.Wait()
			cancel()

			for _, wr := range results {
				stats.SegmentsEvaluated += wr.evaluated
				stats.SegmentsPruned += wr.pruned
				stats.RowsScanned += wr.scanned
				if wr.err != nil {
					return wr.err
				}
				for k := range wr.extraCol {
					extraCol[k] = struct{}{}
				}
				for _, item := range wr.heap.items {
					rawHeap.push(item)
				}
			}
			break
		}

		stats.SegmentsEvaluated++
		var localErr error
		scanned, pruned, err := scanOneSeg(ctx, seg, &scratch, rawHeap, nil, extraCol, &localErr)
		if err != nil {
			return err
		}
		if localErr != nil {
			return localErr
		}
		if hasMutatingStage && len(scratch.extracted) > 0 {
			for k := range scratch.extracted {
				extraCol[k] = struct{}{}
			}
		}
		if pruned {
			stats.SegmentsPruned++
		}
		stats.RowsScanned += scanned
	}

	if !descTS {
		if err := scanHot(false); err != nil {
			return err
		}
	}
	return nil
}

// segmentsOverlapSeq reports whether any candidate segments have overlapping or zero sequence ranges.
// When false, cold segments are strictly disjoint and HotRing's afterSeq=maxFlushedSeq boundary
// guarantees deduplication without allocating a per-row seenSeq map.
func segmentsOverlapSeq(segs []model.SegmentMeta) bool {
	if len(segs) <= 1 {
		for _, s := range segs {
			if s.MinSeq == 0 || s.MaxSeq == 0 {
				return true
			}
		}
		return false
	}
	sorted := make([]model.SegmentMeta, len(segs))
	copy(sorted, segs)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].MinSeq != sorted[j].MinSeq {
			return sorted[i].MinSeq < sorted[j].MinSeq
		}
		return sorted[i].MaxSeq < sorted[j].MaxSeq
	})
	for i := range sorted {
		if sorted[i].MinSeq == 0 || sorted[i].MaxSeq == 0 {
			return true
		}
		if i > 0 && sorted[i].MinSeq <= sorted[i-1].MaxSeq {
			return true
		}
	}
	return false
}

func (e *Engine) scanStatsParallel(
	ctx context.Context,
	tenantID string,
	source model.SignalType,
	plan *Plan,
	streamStages []Stage,
	nowNS int64,
	stats *model.QueryStats,
	agg *statsAggregator,
) error {
	var (
		maxFlushedSeq uint64
		candidateSegs []model.SegmentMeta
	)
	if e.meta != nil && e.storage != nil {
		allSegs, err := e.meta.ListSegments(ctx, tenantID, source, 0, math.MaxInt64)
		if err != nil {
			return err
		}
		for _, seg := range allSegs {
			if seg.TenantID != tenantID {
				continue
			}
			if seg.MaxSeq > maxFlushedSeq {
				maxFlushedSeq = seg.MaxSeq
			}
			if seg.MaxTS >= plan.ReqMinTS && seg.MinTS <= plan.ReqMaxTS {
				candidateSegs = append(candidateSegs, seg)
			}
		}
	}
	if plan.Impossible {
		stats.SegmentsEvaluated = len(candidateSegs)
		stats.SegmentsPruned = len(candidateSegs)
		return nil
	}

	hasMutatingStage := false
	for _, st := range streamStages {
		switch st.(type) {
		case ParseStage, JSONStage:
			hasMutatingStage = true
		}
	}

	needSeqDedup := segmentsOverlapSeq(candidateSegs)
	var (
		vecAgg    logSegmentAggregator
		vecPlan   vecAggPlan
		canVecAgg bool
	)
	if source == model.SignalLogs && !needSeqDedup && !hasMutatingStage && e.storage != nil {
		if va, ok := any(e.storage).(logSegmentAggregator); ok {
			if vp, ok := buildVecAggPlan(streamStages, agg.spec, nowNS); ok {
				vecAgg = va
				vecPlan = vp
				canVecAgg = true
			}
		}
	}

	workers := min(len(candidateSegs), min(runtime.NumCPU(), 8))
	if needSeqDedup || workers <= 1 {
		var seenSeq map[uint64]bool
		if needSeqDedup {
			seenSeq = make(map[uint64]bool)
		}
		var row evalRow
		var streamErr error
		evalAndAdd := func(r *evalRow) bool {
			if err := ctx.Err(); err != nil {
				streamErr = err
				return false
			}
			ok, err := applyStreamStages(r, streamStages, nowNS)
			if err != nil {
				streamErr = err
				return false
			}
			if !ok {
				return true
			}
			if err := agg.add(r); err != nil {
				streamErr = err
				return false
			}
			return true
		}
		for _, seg := range candidateSegs {
			if err := ctx.Err(); err != nil {
				return err
			}
			stats.SegmentsEvaluated++
			if canVecAgg {
				vecScanned, vecPruned, handled, vecErr := tryVecAggWithRetry(
					ctx, vecAgg, seg, plan.ScanOpts, vecPlan.extraFilters, vecPlan.groupBy, vecPlan.binDurNS, vecPlan.aggs,
					agg.mergeVectorizedGroup,
				)
				if vecErr != nil {
					return vecErr
				}
				if handled {
					if vecPruned {
						stats.SegmentsPruned++
					}
					stats.RowsScanned += vecScanned
					continue
				}
			}
			var (
				scanned int64
				pruned  bool
				err     error
			)
			switch source {
			case model.SignalLogs:
				scanned, pruned, err = e.scanLogsWithRetry(ctx, seg, plan.ScanOpts, func(rec model.LogRecord) bool {
					if rec.TenantID != tenantID {
						return true
					}
					if needSeqDedup && rec.Seq > 0 {
						if seenSeq[rec.Seq] {
							return true
						}
						seenSeq[rec.Seq] = true
					}
					resetLogEvalRow(&row, &rec, hasMutatingStage)
					return evalAndAdd(&row)
				})
			case model.SignalSpans:
				scanned, pruned, err = e.scanSpansWithRetry(ctx, seg, plan.ScanOpts, func(rec model.SpanRecord) bool {
					if rec.TenantID != tenantID {
						return true
					}
					if needSeqDedup && rec.Seq > 0 {
						if seenSeq[rec.Seq] {
							return true
						}
						seenSeq[rec.Seq] = true
					}
					resetSpanEvalRow(&row, &rec, hasMutatingStage)
					return evalAndAdd(&row)
				})
			case model.SignalMetrics:
				scanned, pruned, err = e.scanMetricsWithRetry(ctx, seg, plan.ScanOpts, func(rec model.MetricPoint) bool {
					if rec.TenantID != tenantID {
						return true
					}
					if needSeqDedup && rec.Seq > 0 {
						if seenSeq[rec.Seq] {
							return true
						}
						seenSeq[rec.Seq] = true
					}
					resetMetricEvalRow(&row, &rec, hasMutatingStage)
					return evalAndAdd(&row)
				})
			}
			if err != nil {
				return err
			}
			if streamErr != nil {
				return streamErr
			}
			if pruned {
				stats.SegmentsPruned++
			}
			stats.RowsScanned += scanned
		}
		return e.scanHotIntoStats(ctx, tenantID, source, plan, streamStages, nowNS, maxFlushedSeq, hasMutatingStage, seenSeq, stats, agg)
	}

	// Disjoint segments with >= 2 candidates: execute parallel worker pool with per-worker local aggregators.
	type workerResult struct {
		agg       *statsAggregator
		evaluated int
		pruned    int
		scanned   int64
		err       error
	}
	results := make([]workerResult, workers)
	var wg sync.WaitGroup
	segIdxCh := make(chan int, len(candidateSegs))
	for i := range candidateSegs {
		segIdxCh <- i
	}
	close(segIdxCh)

	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			localAgg := newStatsAggregator(agg.spec, plan)
			var row evalRow
			var wr workerResult
			wr.agg = localAgg
			defer func() {
				if rec := recover(); rec != nil {
					wr.err = fmt.Errorf("siql: stats worker panic: %v", rec)
					results[workerID] = wr
					cancel()
				}
			}()

			for idx := range segIdxCh {
				if err := scanCtx.Err(); err != nil {
					wr.err = err
					break
				}
				seg := candidateSegs[idx]
				wr.evaluated++
				if canVecAgg {
					vecScanned, vecPruned, handled, vecErr := tryVecAggWithRetry(
						scanCtx, vecAgg, seg, plan.ScanOpts, vecPlan.extraFilters, vecPlan.groupBy, vecPlan.binDurNS, vecPlan.aggs,
						localAgg.mergeVectorizedGroup,
					)
					if vecErr != nil {
						wr.err = vecErr
						cancel()
						break
					}
					if handled {
						if vecPruned {
							wr.pruned++
						}
						wr.scanned += vecScanned
						continue
					}
				}
				var streamErr error
				evalAndAdd := func(r *evalRow) bool {
					ok, err := applyStreamStages(r, streamStages, nowNS)
					if err != nil {
						streamErr = err
						return false
					}
					if !ok {
						return true
					}
					if err := localAgg.add(r); err != nil {
						streamErr = err
						return false
					}
					return true
				}
				var (
					scanned int64
					pruned  bool
					err     error
				)
				switch source {
				case model.SignalLogs:
					scanned, pruned, err = e.scanLogsWithRetry(scanCtx, seg, plan.ScanOpts, func(rec model.LogRecord) bool {
						if rec.TenantID != tenantID {
							return true
						}
						resetLogEvalRow(&row, &rec, hasMutatingStage)
						return evalAndAdd(&row)
					})
				case model.SignalSpans:
					scanned, pruned, err = e.scanSpansWithRetry(scanCtx, seg, plan.ScanOpts, func(rec model.SpanRecord) bool {
						if rec.TenantID != tenantID {
							return true
						}
						resetSpanEvalRow(&row, &rec, hasMutatingStage)
						return evalAndAdd(&row)
					})
				case model.SignalMetrics:
					scanned, pruned, err = e.scanMetricsWithRetry(scanCtx, seg, plan.ScanOpts, func(rec model.MetricPoint) bool {
						if rec.TenantID != tenantID {
							return true
						}
						resetMetricEvalRow(&row, &rec, hasMutatingStage)
						return evalAndAdd(&row)
					})
				}
				if err != nil {
					wr.err = err
					cancel()
					break
				}
				if streamErr != nil {
					wr.err = streamErr
					cancel()
					break
				}
				if pruned {
					wr.pruned++
				}
				wr.scanned += scanned
			}
			results[workerID] = wr
		}(w)
	}
	wg.Wait()

	for _, wr := range results {
		stats.SegmentsEvaluated += wr.evaluated
		stats.SegmentsPruned += wr.pruned
		stats.RowsScanned += wr.scanned
		if wr.err != nil {
			if wr.agg != nil {
				wr.agg.release()
			}
			return wr.err
		}
		if wr.agg != nil {
			if err := agg.merge(wr.agg); err != nil {
				wr.agg.release()
				return err
			}
			wr.agg.release()
		}
	}

	return e.scanHotIntoStats(ctx, tenantID, source, plan, streamStages, nowNS, maxFlushedSeq, hasMutatingStage, nil, stats, agg)
}

func (e *Engine) scanHotIntoStats(
	ctx context.Context,
	tenantID string,
	source model.SignalType,
	plan *Plan,
	streamStages []Stage,
	nowNS int64,
	maxFlushedSeq uint64,
	hasMutatingStage bool,
	seenSeq map[uint64]bool,
	stats *model.QueryStats,
	agg *statsAggregator,
) error {
	if e.ring == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var row evalRow
	var visitErr error
	processRow := func(recTenant string, seq uint64) bool {
		if (stats.HotRowsScanned & 63) == 0 {
			if err := ctx.Err(); err != nil {
				visitErr = err
				return false
			}
		}
		if recTenant != tenantID {
			return true
		}
		if seenSeq != nil && seq > 0 {
			if seenSeq[seq] {
				return true
			}
			seenSeq[seq] = true
		}
		ok, err := applyStreamStages(&row, streamStages, nowNS)
		if err != nil {
			visitErr = err
			return false
		}
		if ok {
			if err := agg.add(&row); err != nil {
				visitErr = err
				return false
			}
		}
		return true
	}

	switch source {
	case model.SignalLogs:
		if lv, ok := any(e.ring).(logRingVisitor); ok {
			lv.VisitLogs(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq, func(rec *model.LogRecord) bool {
				stats.HotRowsScanned++
				stats.RowsScanned++
				resetLogEvalRow(&row, rec, hasMutatingStage)
				return processRow(rec.TenantID, rec.Seq)
			})
			return visitErr
		}
		hot := e.ring.SnapshotLogs(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
		stats.HotRowsScanned += int64(len(hot))
		stats.RowsScanned += int64(len(hot))
		for i := range hot {
			rec := &hot[i]
			resetLogEvalRow(&row, rec, hasMutatingStage)
			if !processRow(rec.TenantID, rec.Seq) {
				return visitErr
			}
		}
	case model.SignalSpans:
		if sv, ok := any(e.ring).(spanRingVisitor); ok {
			sv.VisitSpans(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq, func(rec *model.SpanRecord) bool {
				stats.HotRowsScanned++
				stats.RowsScanned++
				resetSpanEvalRow(&row, rec, hasMutatingStage)
				return processRow(rec.TenantID, rec.Seq)
			})
			return visitErr
		}
		hot := e.ring.SnapshotSpans(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
		stats.HotRowsScanned += int64(len(hot))
		stats.RowsScanned += int64(len(hot))
		for i := range hot {
			rec := &hot[i]
			resetSpanEvalRow(&row, rec, hasMutatingStage)
			if !processRow(rec.TenantID, rec.Seq) {
				return visitErr
			}
		}
	case model.SignalMetrics:
		if mv, ok := any(e.ring).(metricRingVisitor); ok {
			mv.VisitMetrics(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq, func(rec *model.MetricPoint) bool {
				stats.HotRowsScanned++
				stats.RowsScanned++
				resetMetricEvalRow(&row, rec, hasMutatingStage)
				return processRow(rec.TenantID, rec.Seq)
			})
			return visitErr
		}
		hot := e.ring.SnapshotMetrics(tenantID, plan.MinTS, plan.MaxTS, maxFlushedSeq)
		stats.HotRowsScanned += int64(len(hot))
		stats.RowsScanned += int64(len(hot))
		for i := range hot {
			rec := &hot[i]
			resetMetricEvalRow(&row, rec, hasMutatingStage)
			if !processRow(rec.TenantID, rec.Seq) {
				return visitErr
			}
		}
	}
	return nil
}

func (e *Engine) scanSignals(
	ctx context.Context,
	tenantID string,
	plan *Plan,
	stats *model.QueryStats,
	emit func(*evalRow) bool,
) error {
	if plan.Impossible {
		return nil
	}
	seenID := make(map[string]bool)

	if e.meta != nil {
		sigs, err := e.meta.ListSignals(ctx, tenantID, model.SignalFilter{
			MinTS: plan.MinTS,
			MaxTS: plan.MaxTS,
			Limit: 50000,
		})
		if err != nil {
			return err
		}
		stats.RowsScanned += int64(len(sigs))
		for i := range sigs {
			sig := &sigs[i]
			if sig.TenantID != tenantID {
				continue
			}
			if sig.ID != "" {
				if seenID[sig.ID] {
					continue
				}
				seenID[sig.ID] = true
			}
			if !emit(signalToEvalRow(sig)) {
				return nil
			}
		}
	}

	if e.ring != nil {
		hot := e.ring.SnapshotSignals(tenantID, plan.MinTS, plan.MaxTS)
		stats.HotRowsScanned += int64(len(hot))
		stats.RowsScanned += int64(len(hot))
		for i := range hot {
			sig := &hot[i]
			if sig.TenantID != tenantID {
				continue
			}
			if sig.ID != "" {
				if seenID[sig.ID] {
					continue
				}
				seenID[sig.ID] = true
			}
			if !emit(signalToEvalRow(sig)) {
				return nil
			}
		}
	}

	return nil
}

func (e *Engine) scanFindings(
	ctx context.Context,
	tenantID string,
	plan *Plan,
	stats *model.QueryStats,
	emit func(*evalRow) bool,
) error {
	if plan.Impossible || e.meta == nil {
		return nil
	}
	rows, err := e.meta.ListScanFindings(ctx, tenantID, model.FindingFilter{
		MinTS:         plan.MinTS,
		MaxTS:         plan.MaxTS,
		ActiveOverlap: true,
		Limit:         50000,
	})
	if err != nil {
		return err
	}
	stats.RowsScanned += int64(len(rows))
	if len(rows) == 0 {
		return nil
	}

	activeServices, signalsBySvc := e.runtimeExposureForTenant(ctx, tenantID)
	for i := range rows {
		f := &rows[i]
		if f.TenantID != tenantID {
			continue
		}
		if svcKey := strings.ToLower(strings.TrimSpace(f.Service)); svcKey != "" && activeServices[svcKey] {
			f.RuntimeExposed = true
			f.RuntimeSignalCount = signalsBySvc[svcKey]
		}
		if !emit(findingToEvalRow(f)) {
			return nil
		}
	}
	return nil
}

func (e *Engine) scanStories(
	ctx context.Context,
	tenantID string,
	plan *Plan,
	stats *model.QueryStats,
	emit func(*evalRow) bool,
) error {
	if plan.Impossible || e.meta == nil {
		return nil
	}
	rows, err := e.meta.ListAttackStories(ctx, tenantID, model.StoryFilter{
		MinTS: plan.MinTS,
		MaxTS: plan.MaxTS,
		Limit: 5000,
	})
	if err != nil {
		return err
	}
	stats.RowsScanned += int64(len(rows))
	for i := range rows {
		st := &rows[i]
		if st.TenantID != tenantID {
			continue
		}
		if !emit(storyToEvalRow(st)) {
			return nil
		}
	}
	return nil
}

func (e *Engine) scanAuditLogs(
	ctx context.Context,
	tenantID string,
	plan *Plan,
	stats *model.QueryStats,
	emit func(*evalRow) bool,
) error {
	if plan.Impossible || e.meta == nil {
		return nil
	}
	filter := model.AuditFilter{
		MinTS: plan.MinTS,
		MaxTS: plan.MaxTS,
		Limit: 10000,
	}
	scopedActor, hasScope := ctx.Value(auditActorScopeKey{}).(auditActorScope)
	if hasScope {
		if scopedActor.actorID == "" {
			return nil
		}
		filter.ActorID = scopedActor.actorID
	}
	rows, err := e.meta.ListAuditLogs(ctx, tenantID, filter)
	if err != nil {
		return err
	}
	stats.RowsScanned += int64(len(rows))
	for i := range rows {
		rec := &rows[i]
		if rec.TenantID != tenantID {
			continue
		}
		if hasScope && rec.ActorID != scopedActor.actorID {
			continue
		}
		if !emit(auditToEvalRow(rec)) {
			return nil
		}
	}
	return nil
}

func (e *Engine) runtimeExposureForTenant(ctx context.Context, tenantID string) (map[string]bool, map[string]int) {
	active := make(map[string]bool)
	sigCount := make(map[string]int)
	now := time.Now().UTC()
	minTS := now.Add(-1 * time.Hour).UnixNano()
	maxTS := now.Add(1 * time.Minute).UnixNano()

	if e.ring != nil {
		for _, sp := range e.ring.SnapshotSpans(tenantID, minTS, maxTS, 0) {
			if svc := strings.ToLower(strings.TrimSpace(sp.Service)); svc != "" {
				active[svc] = true
			}
		}
		for _, lg := range e.ring.SnapshotLogs(tenantID, minTS, maxTS, 0) {
			if lg.Attrs["activity_name"] == "ci_security_scan" {
				continue
			}
			if svc := strings.ToLower(strings.TrimSpace(lg.Service)); svc != "" && svc != "ci-scanner" {
				active[svc] = true
			}
		}
	}

	if e.meta != nil && e.storage != nil {
		if segs, err := e.meta.ListSegments(ctx, tenantID, model.SignalSpans, minTS, maxTS); err == nil {
			scanned := 0
			for _, seg := range segs {
				if scanned >= 2000 {
					break
				}
				_, _, _ = e.storage.ScanSpans(ctx, seg, storage.ScanOptions{MinTS: minTS, MaxTS: maxTS, Limit: 2000 - scanned}, func(sp model.SpanRecord) bool {
					scanned++
					if svc := strings.ToLower(strings.TrimSpace(sp.Service)); svc != "" {
						active[svc] = true
					}
					return scanned < 2000
				})
			}
		}
	}

	if e.meta != nil {
		if sigs, err := e.meta.ListSignals(ctx, tenantID, model.SignalFilter{Limit: 500}); err == nil {
			for _, sig := range sigs {
				if sig.Status == model.SignalStatusBenign || sig.Attrs["activity_name"] == "ci_security_scan" {
					continue
				}
				if svc := strings.ToLower(strings.TrimSpace(sig.Attrs["service"])); svc != "" && svc != "ci-scanner" {
					active[svc] = true
					sigCount[svc]++
				}
				if sig.EntityType == "service" && sig.EntityID != "" {
					key := strings.ToLower(strings.TrimSpace(sig.EntityID))
					if key != "ci-scanner" {
						active[key] = true
						sigCount[key]++
					}
				}
			}
		}
	}
	return active, sigCount
}

// --- Row Representation & Lookup ---

type rowKind uint8

const (
	rowKindMap rowKind = iota
	rowKindLog
	rowKindSpan
	rowKindMetric
)

type evalRow struct {
	kind        rowKind
	log         model.LogRecord
	span        model.SpanRecord
	metric      model.MetricPoint
	fields      map[string]any
	attrs       map[string]string
	primaryText string
	extracted   map[string]struct{}
}

func resetLogEvalRow(dst *evalRow, r *model.LogRecord, clearExtracted bool) {
	dst.kind = rowKindLog
	dst.log = *r
	dst.attrs = r.Attrs
	dst.primaryText = r.Body
	if clearExtracted {
		dst.fields = nil
		dst.extracted = nil
	}
}

func resetSpanEvalRow(dst *evalRow, r *model.SpanRecord, clearExtracted bool) {
	dst.kind = rowKindSpan
	dst.span = *r
	dst.attrs = r.Attrs
	dst.primaryText = r.Operation
	if clearExtracted {
		dst.fields = nil
		dst.extracted = nil
	}
}

func resetMetricEvalRow(dst *evalRow, r *model.MetricPoint, clearExtracted bool) {
	dst.kind = rowKindMetric
	dst.metric = *r
	dst.attrs = r.Attrs
	dst.primaryText = r.Name
	if clearExtracted {
		dst.fields = nil
		dst.extracted = nil
	}
}

func (r *evalRow) copyInto(dst *evalRow) {
	*dst = *r
}

func (r *evalRow) cloneForKeep() *evalRow {
	out := new(evalRow)
	*out = *r
	return out
}

func (r *evalRow) detachHotBorrowed() {
	if r.attrs != nil {
		r.attrs = cloneStringMap(r.attrs)
	}
	switch r.kind {
	case rowKindLog:
		r.log.Attrs = r.attrs
	case rowKindSpan:
		r.span.Attrs = r.attrs
		if len(r.span.Events) > 0 {
			ev := make([]model.SpanEvent, len(r.span.Events))
			for i, e := range r.span.Events {
				e.Attrs = cloneStringMap(e.Attrs)
				ev[i] = e
			}
			r.span.Events = ev
		}
	case rowKindMetric:
		r.metric.Attrs = r.attrs
		if len(r.metric.Buckets) > 0 {
			r.metric.Buckets = append([]float64(nil), r.metric.Buckets...)
		}
		if len(r.metric.BucketCounts) > 0 {
			r.metric.BucketCounts = append([]uint64(nil), r.metric.BucketCounts...)
		}
	}
}

func (r *evalRow) lookupString(path string) (string, bool) {
	if r == nil {
		return "", false
	}
	if r.fields != nil {
		if v, ok := r.fields[path]; ok {
			if s, isStr := v.(string); isStr {
				if s == "" && r.attrs != nil {
					if av, aok := r.attrs[path]; aok && av != "" {
						return av, true
					}
				}
				return s, true
			}
			return "", false
		}
	}
	if strings.HasPrefix(path, "attrs.") {
		if r.attrs != nil {
			if v, ok := r.attrs[path[6:]]; ok {
				return v, true
			}
		}
		return "", false
	}
	switch r.kind {
	case rowKindLog:
		switch path {
		case "tenant_id":
			return r.log.TenantID, true
		case "trace_id":
			if r.log.TraceID != "" {
				return r.log.TraceID, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["trace_id"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "span_id":
			if r.log.SpanID != "" {
				return r.log.SpanID, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["span_id"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "severity":
			if r.log.Severity != "" {
				return r.log.Severity, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["severity"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "service":
			if r.log.Service != "" {
				return r.log.Service, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["service"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "host":
			if r.log.Host != "" {
				return r.log.Host, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["host"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "body":
			if r.log.Body != "" {
				return r.log.Body, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["body"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "seq", "timestamp", "ts", "ingest_ts", "severity_num", "attrs":
			return "", false
		}
	case rowKindSpan:
		switch path {
		case "tenant_id":
			return r.span.TenantID, true
		case "trace_id":
			return r.span.TraceID, true
		case "span_id":
			return r.span.SpanID, true
		case "parent_span_id":
			return r.span.ParentSpanID, true
		case "service":
			if r.span.Service != "" {
				return r.span.Service, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["service"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "operation":
			return r.span.Operation, true
		case "kind":
			return r.span.Kind, true
		case "status_code":
			return r.span.StatusCode, true
		case "status_msg":
			return r.span.StatusMsg, true
		case "host":
			if r.span.Host != "" {
				return r.span.Host, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["host"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "seq", "timestamp", "ts", "end_timestamp", "duration_ns", "attrs":
			return "", false
		}
	case rowKindMetric:
		switch path {
		case "tenant_id":
			return r.metric.TenantID, true
		case "name":
			return r.metric.Name, true
		case "kind":
			return r.metric.Kind, true
		case "service":
			if r.metric.Service != "" {
				return r.metric.Service, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["service"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "host":
			if r.metric.Host != "" {
				return r.metric.Host, true
			}
			if r.attrs != nil {
				if av, ok := r.attrs["host"]; ok && av != "" {
					return av, true
				}
			}
			return "", true
		case "exemplar_trace_id":
			return r.metric.ExemplarTraceID, true
		case "exemplar_span_id":
			return r.metric.ExemplarSpanID, true
		case "seq", "timestamp", "ts", "value", "count", "sum", "attrs":
			return "", false
		}
	}
	if r.attrs != nil {
		if v, ok := r.attrs[path]; ok {
			return v, true
		}
	}
	return "", false
}

func (r *evalRow) lookupInt64(path string) (int64, bool) {
	if r == nil {
		return 0, false
	}
	if r.fields != nil {
		if v, ok := r.fields[path]; ok {
			return toInt64Strict(v)
		}
	}
	switch r.kind {
	case rowKindLog:
		switch path {
		case "timestamp", "ts":
			return r.log.Timestamp, true
		case "ingest_ts":
			return r.log.IngestTS, true
		case "severity_num":
			return int64(r.log.SeverityNum), true
		}
	case rowKindSpan:
		switch path {
		case "timestamp", "ts":
			return r.span.Timestamp, true
		case "end_timestamp":
			return r.span.EndTimestamp, true
		case "duration_ns":
			return r.span.DurationNS, true
		}
	case rowKindMetric:
		switch path {
		case "timestamp", "ts":
			return r.metric.Timestamp, true
		}
	}
	return 0, false
}

func (r *evalRow) lookupUint64(path string) (uint64, bool) {
	if r == nil || path != "seq" {
		return 0, false
	}
	if r.fields != nil {
		if v, ok := r.fields[path]; ok {
			switch x := v.(type) {
			case uint64:
				return x, true
			case int64:
				if x >= 0 {
					return uint64(x), true
				}
			}
			return 0, false
		}
	}
	switch r.kind {
	case rowKindLog:
		return r.log.Seq, true
	case rowKindSpan:
		return r.span.Seq, true
	case rowKindMetric:
		return r.metric.Seq, true
	}
	return 0, false
}

func (r *evalRow) lookupFloat64(path string, coerceString bool) (float64, bool) {
	if r == nil {
		return 0, false
	}
	if strings.HasPrefix(path, "attrs.") {
		key := path[6:]
		if r.fields != nil {
			if v, ok := r.fields[path]; ok {
				if coerceString {
					return toFloat64WithStringCoercion(v)
				}
				return toFloat64(v)
			}
		}
		if coerceString && r.attrs != nil {
			if v, ok := r.attrs[key]; ok {
				return parseFloat64StrictNoSpecial(v)
			}
		}
		return 0, false
	}
	if r.fields != nil {
		if path == "ts" || path == "timestamp" {
			if v, ok := r.fields["timestamp"]; ok {
				if coerceString {
					return toFloat64WithStringCoercion(v)
				}
				return toFloat64(v)
			}
			if v, ok := r.fields["ts"]; ok {
				if coerceString {
					return toFloat64WithStringCoercion(v)
				}
				return toFloat64(v)
			}
		}
		if v, ok := r.fields[path]; ok {
			if s, isStr := v.(string); isStr && s == "" && r.attrs != nil {
				if av, aok := r.attrs[path]; aok && av != "" {
					if coerceString {
						return parseFloat64StrictNoSpecial(av)
					}
					return 0, false
				}
			}
			if coerceString {
				return toFloat64WithStringCoercion(v)
			}
			return toFloat64(v)
		}
	}
	switch r.kind {
	case rowKindLog:
		switch path {
		case "timestamp", "ts":
			return float64(r.log.Timestamp), true
		case "ingest_ts":
			return float64(r.log.IngestTS), true
		case "severity_num":
			return float64(r.log.SeverityNum), true
		case "seq":
			return float64(r.log.Seq), true
		}
	case rowKindSpan:
		switch path {
		case "timestamp", "ts":
			return float64(r.span.Timestamp), true
		case "end_timestamp":
			return float64(r.span.EndTimestamp), true
		case "duration_ns":
			return float64(r.span.DurationNS), true
		case "seq":
			return float64(r.span.Seq), true
		}
	case rowKindMetric:
		switch path {
		case "value":
			return r.metric.Value, true
		case "sum":
			return r.metric.Sum, true
		case "count":
			return float64(r.metric.Count), true
		case "timestamp", "ts":
			return float64(r.metric.Timestamp), true
		case "seq":
			return float64(r.metric.Seq), true
		}
	}
	if coerceString {
		if s, ok := r.lookupString(path); ok {
			return parseFloat64StrictNoSpecial(s)
		}
	}
	return 0, false
}

func (r *evalRow) hasNonNilField(path string) bool {
	if _, ok := r.lookupString(path); ok {
		return true
	}
	if _, ok := r.lookupInt64(path); ok {
		return true
	}
	if _, ok := r.lookupFloat64(path, false); ok {
		return true
	}
	v, ok := r.lookup(path)
	return ok && v != nil
}

func (r *evalRow) lookup(path string) (any, bool) {
	if r == nil {
		return nil, false
	}
	if strings.HasPrefix(path, "attrs.") {
		key := path[6:]
		if r.fields != nil {
			if v, ok := r.fields[path]; ok {
				return v, true
			}
		}
		if r.attrs != nil {
			if v, ok := r.attrs[key]; ok {
				return v, true
			}
		}
		return nil, false
	}
	if r.fields != nil {
		if path == "ts" || path == "timestamp" {
			if v, ok := r.fields["timestamp"]; ok {
				return v, true
			}
			if v, ok := r.fields["ts"]; ok {
				return v, true
			}
		}
		if v, ok := r.fields[path]; ok {
			if s, isStr := v.(string); isStr && s == "" && r.attrs != nil {
				if av, aok := r.attrs[path]; aok && av != "" {
					return av, true
				}
			}
			return v, true
		}
	}
	switch r.kind {
	case rowKindLog:
		switch path {
		case "tenant_id":
			return r.log.TenantID, true
		case "seq":
			return r.log.Seq, true
		case "timestamp", "ts":
			return r.log.Timestamp, true
		case "ingest_ts":
			return r.log.IngestTS, true
		case "trace_id":
			if r.log.TraceID == "" && r.attrs != nil {
				if av, ok := r.attrs["trace_id"]; ok && av != "" {
					return av, true
				}
			}
			return r.log.TraceID, true
		case "span_id":
			if r.log.SpanID == "" && r.attrs != nil {
				if av, ok := r.attrs["span_id"]; ok && av != "" {
					return av, true
				}
			}
			return r.log.SpanID, true
		case "severity":
			if r.log.Severity == "" && r.attrs != nil {
				if av, ok := r.attrs["severity"]; ok && av != "" {
					return av, true
				}
			}
			return r.log.Severity, true
		case "severity_num":
			return r.log.SeverityNum, true
		case "service":
			if r.log.Service == "" && r.attrs != nil {
				if av, ok := r.attrs["service"]; ok && av != "" {
					return av, true
				}
			}
			return r.log.Service, true
		case "host":
			if r.log.Host == "" && r.attrs != nil {
				if av, ok := r.attrs["host"]; ok && av != "" {
					return av, true
				}
			}
			return r.log.Host, true
		case "body":
			if r.log.Body == "" && r.attrs != nil {
				if av, ok := r.attrs["body"]; ok && av != "" {
					return av, true
				}
			}
			return r.log.Body, true
		case "attrs":
			return r.attrs, true
		}
	case rowKindSpan:
		switch path {
		case "tenant_id":
			return r.span.TenantID, true
		case "seq":
			return r.span.Seq, true
		case "timestamp", "ts":
			return r.span.Timestamp, true
		case "end_timestamp":
			return r.span.EndTimestamp, true
		case "duration_ns":
			return r.span.DurationNS, true
		case "trace_id":
			return r.span.TraceID, true
		case "span_id":
			return r.span.SpanID, true
		case "parent_span_id":
			return r.span.ParentSpanID, true
		case "service":
			if r.span.Service == "" && r.attrs != nil {
				if av, ok := r.attrs["service"]; ok && av != "" {
					return av, true
				}
			}
			return r.span.Service, true
		case "operation":
			return r.span.Operation, true
		case "kind":
			return r.span.Kind, true
		case "status_code":
			return r.span.StatusCode, true
		case "status_msg":
			return r.span.StatusMsg, true
		case "host":
			if r.span.Host == "" && r.attrs != nil {
				if av, ok := r.attrs["host"]; ok && av != "" {
					return av, true
				}
			}
			return r.span.Host, true
		case "attrs":
			return r.attrs, true
		}
	case rowKindMetric:
		switch path {
		case "tenant_id":
			return r.metric.TenantID, true
		case "seq":
			return r.metric.Seq, true
		case "timestamp", "ts":
			return r.metric.Timestamp, true
		case "name":
			return r.metric.Name, true
		case "kind":
			return r.metric.Kind, true
		case "value":
			return r.metric.Value, true
		case "count":
			return r.metric.Count, true
		case "sum":
			return r.metric.Sum, true
		case "service":
			if r.metric.Service == "" && r.attrs != nil {
				if av, ok := r.attrs["service"]; ok && av != "" {
					return av, true
				}
			}
			return r.metric.Service, true
		case "host":
			if r.metric.Host == "" && r.attrs != nil {
				if av, ok := r.attrs["host"]; ok && av != "" {
					return av, true
				}
			}
			return r.metric.Host, true
		case "exemplar_trace_id":
			return r.metric.ExemplarTraceID, true
		case "exemplar_span_id":
			return r.metric.ExemplarSpanID, true
		case "attrs":
			return r.attrs, true
		}
	}
	if r.attrs != nil {
		if v, ok := r.attrs[path]; ok {
			return v, true
		}
	}
	return nil, false
}

func (r *evalRow) setExtracted(key string, val any) {
	if r.fields == nil {
		r.fields = make(map[string]any, 4)
	}
	if r.extracted == nil {
		r.extracted = make(map[string]struct{}, 4)
	}
	r.fields[key] = val
	r.extracted[key] = struct{}{}
}

func (r *evalRow) toMap() map[string]any {
	switch r.kind {
	case rowKindLog:
		attrs := cloneStringMap(r.attrs)
		out := map[string]any{
			"tenant_id":    r.log.TenantID,
			"seq":          r.log.Seq,
			"timestamp":    r.log.Timestamp,
			"ingest_ts":    r.log.IngestTS,
			"trace_id":     r.log.TraceID,
			"span_id":      r.log.SpanID,
			"severity":     r.log.Severity,
			"severity_num": r.log.SeverityNum,
			"service":      r.log.Service,
			"host":         r.log.Host,
			"body":         r.log.Body,
			"attrs":        attrs,
		}
		for k, v := range r.fields {
			out[k] = v
		}
		return out
	case rowKindSpan:
		attrs := cloneStringMap(r.attrs)
		out := map[string]any{
			"tenant_id":      r.span.TenantID,
			"seq":            r.span.Seq,
			"timestamp":      r.span.Timestamp,
			"end_timestamp":  r.span.EndTimestamp,
			"duration_ns":    r.span.DurationNS,
			"trace_id":       r.span.TraceID,
			"span_id":        r.span.SpanID,
			"parent_span_id": r.span.ParentSpanID,
			"service":        r.span.Service,
			"operation":      r.span.Operation,
			"kind":           r.span.Kind,
			"status_code":    r.span.StatusCode,
			"status_msg":     r.span.StatusMsg,
			"host":           r.span.Host,
			"attrs":          attrs,
		}
		for k, v := range r.fields {
			out[k] = v
		}
		return out
	case rowKindMetric:
		attrs := cloneStringMap(r.attrs)
		out := map[string]any{
			"tenant_id":         r.metric.TenantID,
			"seq":               r.metric.Seq,
			"timestamp":         r.metric.Timestamp,
			"name":              r.metric.Name,
			"kind":              r.metric.Kind,
			"value":             r.metric.Value,
			"count":             r.metric.Count,
			"sum":               r.metric.Sum,
			"service":           r.metric.Service,
			"host":              r.metric.Host,
			"exemplar_trace_id": r.metric.ExemplarTraceID,
			"exemplar_span_id":  r.metric.ExemplarSpanID,
			"attrs":             attrs,
		}
		for k, v := range r.fields {
			out[k] = v
		}
		return out
	default:
		if r.fields == nil {
			return map[string]any{}
		}
		return r.fields
	}
}

func cloneStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func logToEvalRow(r *model.LogRecord) *evalRow {
	return &evalRow{
		kind:        rowKindLog,
		log:         *r,
		attrs:       r.Attrs,
		primaryText: r.Body,
	}
}

func spanToEvalRow(r *model.SpanRecord) *evalRow {
	return &evalRow{
		kind:        rowKindSpan,
		span:        *r,
		attrs:       r.Attrs,
		primaryText: r.Operation,
	}
}

func metricToEvalRow(r *model.MetricPoint) *evalRow {
	return &evalRow{
		kind:        rowKindMetric,
		metric:      *r,
		attrs:       r.Attrs,
		primaryText: r.Name,
	}
}

func signalToEvalRow(r *model.SecuritySignal) *evalRow {
	attrs := cloneStringMap(r.Attrs)
	return &evalRow{
		primaryText: r.Summary,
		attrs:       attrs,
		fields: map[string]any{
			"id":                r.ID,
			"tenant_id":         r.TenantID,
			"timestamp":         r.Timestamp,
			"rule_id":           r.RuleID,
			"rule_title":        r.RuleTitle,
			"severity":          r.Severity,
			"dedup_key":         r.DedupKey,
			"status":            r.Status,
			"mitre_tactics":     r.MITRETactics,
			"mitre_techniques":  r.MITRETechniques,
			"entity_type":       r.EntityType,
			"entity_id":         r.EntityID,
			"summary":           r.Summary,
			"matched_log_seqs":  r.MatchedLogSeqs,
			"matched_trace_ids": r.MatchedTraceIDs,
			"attrs":             attrs,
		},
	}
}

func findingToEvalRow(r *model.ScanFinding) *evalRow {
	attrs := cloneStringMap(r.Attrs)
	ts := r.LastSeenTS
	if ts <= 0 {
		ts = r.FirstSeenTS
	}
	return &evalRow{
		primaryText: strings.TrimSpace(r.Title + " " + r.RuleID + " " + r.Package + " " + r.FilePath),
		attrs:       attrs,
		fields: map[string]any{
			"id":                   r.ID,
			"tenant_id":            r.TenantID,
			"last_scan_id":         r.LastScanID,
			"timestamp":            ts,
			"first_seen_ts":        r.FirstSeenTS,
			"last_seen_ts":         r.LastSeenTS,
			"resolved_at":          r.ResolvedAt,
			"fingerprint":          r.Fingerprint,
			"scanner":              r.Scanner,
			"category":             r.Category,
			"rule_id":              r.RuleID,
			"title":                r.Title,
			"description":          r.Description,
			"severity":             r.Severity,
			"status":               r.Status,
			"cve":                  r.CVE,
			"cwe":                  r.CWE,
			"owasp":                r.OWASP,
			"cvss_score":           r.CVSSScore,
			"package":              r.Package,
			"installed_version":    r.InstalledVersion,
			"fixed_version":        r.FixedVersion,
			"purl":                 r.PURL,
			"file_path":            r.FilePath,
			"start_line":           r.StartLine,
			"end_line":             r.EndLine,
			"endpoint_url":         r.EndpointURL,
			"resource_id":          r.ResourceID,
			"remediation":          r.Remediation,
			"has_snippet":          strings.TrimSpace(r.CodeSnippet) != "",
			"repo":                 r.Repo,
			"branch":               r.Branch,
			"commit_sha":           r.CommitSHA,
			"service":              r.Service,
			"environment":          r.Environment,
			"target":               r.Target,
			"image_digest":         r.ImageDigest,
			"occurrences":          r.Occurrences,
			"runtime_exposed":      r.RuntimeExposed,
			"runtime_signal_count": r.RuntimeSignalCount,
			"attrs":                attrs,
		},
	}
}

func storyToEvalRow(r *model.AttackStory) *evalRow {
	ts := r.LastSeenTS
	if ts <= 0 {
		ts = r.FirstSeenTS
	}
	return &evalRow{
		primaryText: strings.TrimSpace(r.Title + " " + r.PrimaryActor + " " + strings.Join(r.AffectedServices, " ") + " " + strings.Join(r.MITRETactics, " ")),
		fields: map[string]any{
			"id":                r.ID,
			"tenant_id":         r.TenantID,
			"timestamp":         ts,
			"first_seen_ts":     r.FirstSeenTS,
			"last_seen_ts":      r.LastSeenTS,
			"title":             r.Title,
			"severity":          r.Severity,
			"status":            r.Status,
			"primary_actor":     r.PrimaryActor,
			"affected_services": strings.Join(r.AffectedServices, ", "),
			"affected_assets":   strings.Join(r.AffectedAssets, ", "),
			"mitre_tactics":     strings.Join(r.MITRETactics, ", "),
			"mitre_techniques":  strings.Join(r.MITRETechniques, ", "),
			"signal_count":      r.SignalCount,
			"case_id":           r.CaseID,
			"cluster_key":       r.ClusterKey,
		},
	}
}

func auditToEvalRow(r *model.AuditLog) *evalRow {
	return &evalRow{
		primaryText: strings.TrimSpace(r.ActorType + " " + r.ActorName + " " + r.Action + " " + r.ResourceType + " " + r.ResourceID + " " + r.Status),
		fields: map[string]any{
			"id":            r.ID,
			"tenant_id":     r.TenantID,
			"seq":           r.Seq,
			"timestamp":     r.Timestamp,
			"actor_type":    r.ActorType,
			"actor_id":      r.ActorID,
			"actor_name":    r.ActorName,
			"role":          r.Role,
			"action":        r.Action,
			"resource_type": r.ResourceType,
			"resource_id":   r.ResourceID,
			"status":        r.Status,
			"ip":            r.IP,
			"before_json":   r.BeforeJSON,
			"after_json":    r.AfterJSON,
			"prev_hash":     r.PrevHash,
			"entry_hash":    r.EntryHash,
		},
	}
}

func recordToEvalMap(signal model.SignalType, rec any) (*evalRow, bool) {
	switch signal {
	case model.SignalLogs:
		switch v := rec.(type) {
		case model.LogRecord:
			return logToEvalRow(&v), true
		case *model.LogRecord:
			if v == nil {
				return nil, false
			}
			return logToEvalRow(v), true
		}
	case model.SignalSpans:
		switch v := rec.(type) {
		case model.SpanRecord:
			return spanToEvalRow(&v), true
		case *model.SpanRecord:
			if v == nil {
				return nil, false
			}
			return spanToEvalRow(v), true
		}
	case model.SignalMetrics:
		switch v := rec.(type) {
		case model.MetricPoint:
			return metricToEvalRow(&v), true
		case *model.MetricPoint:
			if v == nil {
				return nil, false
			}
			return metricToEvalRow(v), true
		}
	case model.SignalSecurity:
		switch v := rec.(type) {
		case model.SecuritySignal:
			return signalToEvalRow(&v), true
		case *model.SecuritySignal:
			if v == nil {
				return nil, false
			}
			return signalToEvalRow(v), true
		}
	case model.SignalFindings:
		switch v := rec.(type) {
		case model.ScanFinding:
			return findingToEvalRow(&v), true
		case *model.ScanFinding:
			if v == nil {
				return nil, false
			}
			return findingToEvalRow(v), true
		}
	case model.SignalStories:
		switch v := rec.(type) {
		case model.AttackStory:
			return storyToEvalRow(&v), true
		case *model.AttackStory:
			if v == nil {
				return nil, false
			}
			return storyToEvalRow(v), true
		}
	case model.SignalAudit:
		switch v := rec.(type) {
		case model.AuditLog:
			return auditToEvalRow(&v), true
		case *model.AuditLog:
			if v == nil {
				return nil, false
			}
			return auditToEvalRow(v), true
		}
	}
	return nil, false
}

// --- Per-Row Stage & Expression Evaluation ---

func applyStreamStages(row *evalRow, stages []Stage, nowNS int64) (bool, error) {
	for _, st := range stages {
		switch s := st.(type) {
		case WhereStage:
			if !evalBoolExpr(s.Expr, row, nowNS) {
				return false, nil
			}
		case SearchStage:
			if !evalSearchExpr(s.Expr, row) {
				return false, nil
			}
		case ParseStage:
			applyParseStage(row, s)
		case JSONStage:
			applyJSONStage(row, s)
		}
	}
	return true, nil
}

func applyParseStage(row *evalRow, s ParseStage) {
	val, ok := row.lookup(s.Field)
	if !ok || val == nil {
		return
	}
	str, ok := val.(string)
	if !ok {
		return
	}
	matches := s.Regex.FindStringSubmatch(str)
	if len(matches) == 0 {
		return
	}
	for i, fieldName := range s.Fields {
		if fieldName == "" || i+1 >= len(matches) {
			continue
		}
		row.setExtracted(fieldName, matches[i+1])
	}
}

func applyJSONStage(row *evalRow, s JSONStage) {
	val, ok := row.lookup(s.Field)
	if !ok || val == nil {
		return
	}
	str, ok := val.(string)
	if !ok {
		return
	}
	trimmed := strings.TrimSpace(str)
	if !strings.HasPrefix(trimmed, "{") {
		return
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return
	}
	flattenJSONIntoRow(row, "", parsed, 0)
}

func flattenJSONIntoRow(row *evalRow, prefix string, obj map[string]any, depth int) {
	if depth > 4 {
		return
	}
	for k, v := range obj {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		row.setExtracted(key, v)
		if nested, ok := v.(map[string]any); ok {
			flattenJSONIntoRow(row, key, nested, depth+1)
		}
	}
}

func evalSearchExpr(expr SearchExpr, row *evalRow) bool {
	switch e := expr.(type) {
	case SearchLogicExpr:
		if e.Op == "and" {
			return evalSearchExpr(e.Left, row) && evalSearchExpr(e.Right, row)
		}
		return evalSearchExpr(e.Left, row) || evalSearchExpr(e.Right, row)
	case SearchNotExpr:
		return !evalSearchExpr(e.Expr, row)
	case SearchTermExpr:
		if e.Term == "" {
			return true
		}
		if containsCaseInsensitive(row.primaryText, e.Term) {
			return true
		}
		for _, v := range row.attrs {
			if containsCaseInsensitive(v, e.Term) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func compareInt64WithOp(op string, li, ri int64) (bool, bool) {
	switch op {
	case "==":
		return li == ri, true
	case "!=":
		return li != ri, true
	case "<":
		return li < ri, true
	case "<=":
		return li <= ri, true
	case ">":
		return li > ri, true
	case ">=":
		return li >= ri, true
	default:
		return false, false
	}
}

func compareFloat64WithOp(op string, lf, rf float64) (bool, bool) {
	switch op {
	case "==":
		return lf == rf, true
	case "!=":
		return lf != rf, true
	case "<":
		return lf < rf, true
	case "<=":
		return lf <= rf, true
	case ">":
		return lf > rf, true
	case ">=":
		return lf >= rf, true
	default:
		return false, false
	}
}

func evalBoolExpr(expr Expr, row *evalRow, nowNS int64) bool {
	switch e := expr.(type) {
	case BinaryLogicExpr:
		if e.Op == "and" {
			return evalBoolExpr(e.Left, row, nowNS) && evalBoolExpr(e.Right, row, nowNS)
		}
		return evalBoolExpr(e.Left, row, nowNS) || evalBoolExpr(e.Right, row, nowNS)
	case NotExpr:
		return !evalBoolExpr(e.Expr, row, nowNS)
	case CompareExpr:
		if fe, ok := e.Left.(FieldExpr); ok {
			// Zero-alloc fast path for string field vs string literal comparisons.
			if lit, lok := e.Right.(LiteralExpr); lok {
				if rs, sok := lit.Value.(string); sok {
					if ls, found := row.lookupString(fe.Path); found {
						switch e.Op {
						case "==":
							return ls == rs
						case "!=":
							return ls != rs
						case "contains":
							return strings.Contains(ls, rs)
						case "startswith":
							return strings.HasPrefix(ls, rs)
						case "endswith":
							return strings.HasSuffix(ls, rs)
						case "matches":
							return e.Regex != nil && e.Regex.MatchString(ls)
						}
					}
				} else if _, isInt := toInt64Strict(lit.Value); !isInt {
					if rf, fok := toFloat64(lit.Value); fok {
						if lf, lok := row.lookupFloat64(fe.Path, false); lok {
							if res, ok := compareFloat64WithOp(e.Op, lf, rf); ok {
								return res
							}
						}
					}
				}
			}
			// Zero-alloc fast path for int64 field vs constant int64 / now() +/- dur expressions.
			if ri, rok := evalConstInt64(e.Right, nowNS); rok {
				if li, lok := row.lookupInt64(fe.Path); lok {
					if res, ok := compareInt64WithOp(e.Op, li, ri); ok {
						return res
					}
				}
			}
		} else if fe, ok := e.Right.(FieldExpr); ok {
			if li, lok := evalConstInt64(e.Left, nowNS); lok {
				if ri, rok := row.lookupInt64(fe.Path); rok {
					if res, ok := compareInt64WithOp(e.Op, li, ri); ok {
						return res
					}
				}
			}
		}
		lv, _ := evalScalarExpr(e.Left, row, nowNS)
		rv, _ := evalScalarExpr(e.Right, row, nowNS)
		return evalCompare(e.Op, lv, rv, e.Regex)
	case InExpr:
		if fe, ok := e.Left.(FieldExpr); ok {
			if ls, found := row.lookupString(fe.Path); found {
				allStr := true
				matched := false
				for _, ve := range e.Values {
					lit, lok := ve.(LiteralExpr)
					if !lok {
						allStr = false
						break
					}
					rs, sok := lit.Value.(string)
					if !sok {
						allStr = false
						break
					}
					if ls == rs {
						matched = true
						break
					}
				}
				if allStr {
					if e.Negate {
						return !matched
					}
					return matched
				}
			}
		}
		lv, _ := evalScalarExpr(e.Left, row, nowNS)
		matched := false
		for _, ve := range e.Values {
			rv, _ := evalScalarExpr(ve, row, nowNS)
			if evalEquals(lv, rv) {
				matched = true
				break
			}
		}
		if e.Negate {
			return !matched
		}
		return matched
	case CIDRExpr:
		lv, ok := evalScalarExpr(e.Field, row, nowNS)
		if !ok || lv == nil {
			return false
		}
		s, ok := lv.(string)
		if !ok {
			return false
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return false
		}
		return e.Prefix.Contains(addr.Unmap())
	default:
		v, ok := evalScalarExpr(expr, row, nowNS)
		if !ok || v == nil {
			return false
		}
		b, isBool := v.(bool)
		return isBool && b
	}
}

func evalScalarExpr(expr Expr, row *evalRow, nowNS int64) (any, bool) {
	switch e := expr.(type) {
	case LiteralExpr:
		return e.Value, true
	case NowExpr:
		return nowNS, true
	case FieldExpr:
		return row.lookup(e.Path)
	case UnaryMinusExpr:
		v, ok := evalScalarExpr(e.Expr, row, nowNS)
		if !ok {
			return nil, false
		}
		if iv, ok := toInt64(v); ok {
			return -iv, true
		}
		if fv, ok := toFloat64(v); ok {
			return -fv, true
		}
		return nil, false
	case ArithExpr:
		lv, lok := evalScalarExpr(e.Left, row, nowNS)
		rv, rok := evalScalarExpr(e.Right, row, nowNS)
		if !lok || !rok {
			return nil, false
		}
		if li, lok := toInt64Strict(lv); lok {
			if ri, rok := toInt64Strict(rv); rok {
				if e.Op == "+" {
					return li + ri, true
				}
				return li - ri, true
			}
		}
		lf, lok := toFloat64(lv)
		rf, rok := toFloat64(rv)
		if !lok || !rok {
			return nil, false
		}
		if e.Op == "+" {
			return lf + rf, true
		}
		return lf - rf, true
	default:
		return evalBoolExpr(expr, row, nowNS), true
	}
}

func evalCompare(op string, lv, rv any, re *regexp.Regexp) bool {
	switch op {
	case "==":
		return evalEquals(lv, rv)
	case "!=":
		return !evalEquals(lv, rv)
	case "<", "<=", ">", ">=":
		if lv == nil || rv == nil {
			return false
		}
		cmp, ok := compareScalars(lv, rv)
		if !ok {
			return false
		}
		switch op {
		case "<":
			return cmp < 0
		case "<=":
			return cmp <= 0
		case ">":
			return cmp > 0
		case ">=":
			return cmp >= 0
		}
	case "contains", "startswith", "endswith":
		ls, lok := asStringStrict(lv)
		rs, rok := asStringStrict(rv)
		if !lok || !rok {
			return false
		}
		switch op {
		case "contains":
			return strings.Contains(ls, rs)
		case "startswith":
			return strings.HasPrefix(ls, rs)
		case "endswith":
			return strings.HasSuffix(ls, rs)
		}
	case "matches":
		ls, lok := asStringStrict(lv)
		if !lok || re == nil {
			return false
		}
		return re.MatchString(ls)
	}
	return false
}

func evalEquals(lv, rv any) bool {
	if lv == nil || rv == nil {
		return lv == nil && rv == nil
	}
	if ls, lok := lv.(string); lok {
		if rs, rok := rv.(string); rok {
			return ls == rs
		}
	}
	if lb, lok := lv.(bool); lok {
		if rb, rok := rv.(bool); rok {
			return lb == rb
		}
	}
	if cmp, ok := compareNumericWithCoercion(lv, rv); ok {
		return cmp == 0
	}
	return false
}

func compareScalars(lv, rv any) (int, bool) {
	if cmp, ok := compareNumericWithCoercion(lv, rv); ok {
		return cmp, true
	}
	if ls, lok := lv.(string); lok {
		if rs, rok := rv.(string); rok {
			return strings.Compare(ls, rs), true
		}
	}
	return 0, false
}

func compareNumericWithCoercion(lv, rv any) (int, bool) {
	lIsNum := isNumericValue(lv)
	rIsNum := isNumericValue(rv)
	if !lIsNum && !rIsNum {
		return 0, false
	}

	// Preserve int64 precision for nanosecond timestamps when both are integers.
	if li, lok := toInt64Strict(lv); lok {
		if ri, rok := toInt64Strict(rv); rok {
			switch {
			case li < ri:
				return -1, true
			case li > ri:
				return 1, true
			default:
				return 0, true
			}
		}
	}

	lf, lok := toFloat64WithStringCoercion(lv)
	rf, rok := toFloat64WithStringCoercion(rv)
	if !lok || !rok {
		return 0, false
	}
	switch {
	case lf < rf:
		return -1, true
	case lf > rf:
		return 1, true
	default:
		return 0, true
	}
}

func isNumericValue(v any) bool {
	switch v.(type) {
	case int, int32, int64, uint, uint32, uint64, float32, float64:
		return true
	default:
		return false
	}
}

func toInt64(v any) (int64, bool) {
	if iv, ok := toInt64Strict(v); ok {
		return iv, true
	}
	if fv, ok := toFloat64(v); ok {
		return int64(fv), true
	}
	return 0, false
}

func toInt64Strict(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case uint:
		if uint64(x) <= math.MaxInt64 {
			return int64(x), true
		}
	case uint32:
		return int64(x), true
	case uint64:
		if x <= math.MaxInt64 {
			return int64(x), true
		}
	}
	return 0, false
}

func toFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float32:
		return float64(x), true
	case float64:
		return x, true
	default:
		return 0, false
	}
}

func toFloat64WithStringCoercion(v any) (float64, bool) {
	if fv, ok := toFloat64(v); ok {
		return fv, true
	}
	if s, ok := v.(string); ok {
		fv, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return fv, true
		}
	}
	return 0, false
}

func asStringStrict(v any) (string, bool) {
	if v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// --- Stats Aggregation ---

type statsAggregator struct {
	spec            StatsStage
	plan            *Plan
	groups          map[string]*aggGroup
	order           []string
	globalGroup     *aggGroup
	keyBuf          []byte
	keyBufPtr       *[]byte
	hasBin          bool
	binDurSec       float64
	needFieldCounts bool
	needSums        bool
	needMins        bool
	needMaxs        bool
	needDistincts   bool
	needSamples     bool
	needTS          bool
}

type aggGroup struct {
	groupVals   []any
	count       int64
	fieldCounts []int64
	sums        []float64
	mins        []any
	maxs        []any
	distincts   []map[string]struct{}
	samples     [][]float64
	sampleSeen  []int64
	rng         uint64
	minTS       int64
	maxTS       int64
	hasTS       bool
}

func (g *aggGroup) nextRand(n uint64) uint64 {
	if g.rng == 0 {
		g.rng = 0x9e3779b97f4a7c15
	}
	x := g.rng
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	g.rng = x
	if n == 0 {
		return 0
	}
	return x % n
}

func (g *aggGroup) addReservoirSample(idx int, val float64) {
	seen := g.sampleSeen[idx]
	if seen < maxSamplesPerGroup {
		g.samples[idx] = append(g.samples[idx], val)
		g.sampleSeen[idx] = seen + 1
		return
	}
	seen++
	g.sampleSeen[idx] = seen
	if j := g.nextRand(uint64(seen)); j < maxSamplesPerGroup {
		g.samples[idx][j] = val
	}
}

func newStatsAggregator(spec StatsStage, plan *Plan) *statsAggregator {
	bufPtr := statsKeyBufPool.Get().(*[]byte)
	*bufPtr = (*bufPtr)[:0]
	sa := &statsAggregator{
		spec:      spec,
		plan:      plan,
		groups:    make(map[string]*aggGroup, 32),
		keyBufPtr: bufPtr,
		keyBuf:    *bufPtr,
	}
	for _, gb := range spec.GroupBy {
		if gb.IsBin {
			sa.hasBin = true
			sa.binDurSec = gb.BinDur.Seconds()
			break
		}
	}
	for _, agg := range spec.Aggs {
		switch agg.Func {
		case "count":
			if agg.Field != "" {
				sa.needFieldCounts = true
			}
		case "sum":
			sa.needSums = true
			sa.needFieldCounts = true
		case "avg":
			sa.needSums = true
			sa.needFieldCounts = true
		case "rate":
			sa.needSums = true
			sa.needFieldCounts = true
			sa.needTS = true
		case "min":
			sa.needMins = true
		case "max":
			sa.needMaxs = true
		case "dc":
			sa.needDistincts = true
		case "p50", "p95", "p99":
			sa.needSamples = true
		}
	}
	return sa
}

func (sa *statsAggregator) release() {
	if sa == nil || sa.keyBufPtr == nil {
		return
	}
	if cap(sa.keyBuf) <= 4096 {
		*sa.keyBufPtr = sa.keyBuf[:0]
		statsKeyBufPool.Put(sa.keyBufPtr)
	}
	sa.keyBufPtr = nil
	sa.keyBuf = nil
}

func (sa *statsAggregator) newGroup(vals []any) *aggGroup {
	n := len(sa.spec.Aggs)
	g := &aggGroup{
		groupVals: vals,
	}
	if sa.needFieldCounts {
		g.fieldCounts = make([]int64, n)
	}
	if sa.needSums {
		g.sums = make([]float64, n)
	}
	if sa.needMins {
		g.mins = make([]any, n)
	}
	if sa.needMaxs {
		g.maxs = make([]any, n)
	}
	if sa.needDistincts {
		g.distincts = make([]map[string]struct{}, n)
		for i, agg := range sa.spec.Aggs {
			if agg.Func == "dc" {
				g.distincts[i] = make(map[string]struct{}, 16)
			}
		}
	}
	if sa.needSamples {
		g.samples = make([][]float64, n)
		g.sampleSeen = make([]int64, n)
		g.rng = 0x9e3779b97f4a7c15
	}
	return g
}

func appendGroupKeyString(buf []byte, s string) []byte {
	buf = append(buf, 'S')
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(s)))
	buf = append(buf, s...)
	return buf
}

func appendGroupKeyInt64(buf []byte, v int64) []byte {
	buf = append(buf, 'I')
	return binary.LittleEndian.AppendUint64(buf, uint64(v))
}

func appendGroupKeyAny(buf []byte, v any) []byte {
	if v == nil {
		return append(buf, 'N')
	}
	switch x := v.(type) {
	case string:
		return appendGroupKeyString(buf, x)
	case int64:
		return appendGroupKeyInt64(buf, x)
	case int:
		return appendGroupKeyInt64(buf, int64(x))
	case int32:
		return appendGroupKeyInt64(buf, int64(x))
	case uint64:
		buf = append(buf, 'U')
		return binary.LittleEndian.AppendUint64(buf, x)
	case float64:
		buf = append(buf, 'F')
		return binary.LittleEndian.AppendUint64(buf, math.Float64bits(x))
	case bool:
		if x {
			return append(buf, 'T')
		}
		return append(buf, 'B')
	default:
		s := fmt.Sprintf("%T:%v", v, v)
		buf = append(buf, 'O')
		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(s)))
		return append(buf, s...)
	}
}

func (sa *statsAggregator) add(row *evalRow) error {
	var grp *aggGroup
	if len(sa.spec.GroupBy) == 0 {
		if sa.globalGroup == nil {
			sa.globalGroup = sa.newGroup(nil)
		}
		grp = sa.globalGroup
	} else {
		sa.keyBuf = sa.keyBuf[:0]
		for _, gb := range sa.spec.GroupBy {
			if gb.IsBin {
				if ts, ok := row.lookupInt64("timestamp"); ok {
					durNS := int64(gb.BinDur)
					if durNS > 0 {
						bucket := (ts / durNS) * durNS
						if ts < 0 && ts%durNS != 0 {
							bucket -= durNS
						}
						sa.keyBuf = appendGroupKeyInt64(sa.keyBuf, bucket)
					} else {
						sa.keyBuf = append(sa.keyBuf, 'N')
					}
				} else {
					sa.keyBuf = append(sa.keyBuf, 'N')
				}
			} else if s, ok := row.lookupString(gb.Field); ok {
				sa.keyBuf = appendGroupKeyString(sa.keyBuf, s)
			} else if iv, ok := row.lookupInt64(gb.Field); ok {
				sa.keyBuf = appendGroupKeyInt64(sa.keyBuf, iv)
			} else if v, ok := row.lookup(gb.Field); ok {
				sa.keyBuf = appendGroupKeyAny(sa.keyBuf, v)
			} else {
				sa.keyBuf = append(sa.keyBuf, 'N')
			}
		}

		var exists bool
		grp, exists = sa.groups[string(sa.keyBuf)]
		if !exists {
			if len(sa.groups) >= MaxGroups {
				return fmt.Errorf("siql: aggregation exceeded max groups (%d)", MaxGroups)
			}
			groupVals := make([]any, len(sa.spec.GroupBy))
			for i, gb := range sa.spec.GroupBy {
				if gb.IsBin {
					if ts, ok := row.lookupInt64("timestamp"); ok {
						durNS := int64(gb.BinDur)
						if durNS > 0 {
							bucket := (ts / durNS) * durNS
							if ts < 0 && ts%durNS != 0 {
								bucket -= durNS
							}
							groupVals[i] = bucket
						}
					}
				} else if v, ok := row.lookup(gb.Field); ok {
					groupVals[i] = v
				}
			}
			key := string(sa.keyBuf)
			grp = sa.newGroup(groupVals)
			sa.groups[key] = grp
			sa.order = append(sa.order, key)
		}
	}

	grp.count++
	if sa.needTS {
		if ts, ok := row.lookupInt64("timestamp"); ok {
			if !grp.hasTS {
				grp.minTS, grp.maxTS, grp.hasTS = ts, ts, true
			} else {
				if ts < grp.minTS {
					grp.minTS = ts
				}
				if ts > grp.maxTS {
					grp.maxTS = ts
				}
			}
		}
	}

	for i, agg := range sa.spec.Aggs {
		if agg.Field == "" {
			continue
		}
		switch agg.Func {
		case "dc":
			if s, ok := row.lookupString(agg.Field); ok {
				if _, exists := grp.distincts[i][s]; !exists && len(grp.distincts[i]) < maxDistinctPerGroup {
					grp.distincts[i][s] = struct{}{}
				}
				continue
			}
			v, ok := row.lookup(agg.Field)
			if ok && v != nil {
				sv := fmt.Sprint(v)
				if _, exists := grp.distincts[i][sv]; !exists && len(grp.distincts[i]) < maxDistinctPerGroup {
					grp.distincts[i][sv] = struct{}{}
				}
			}
		case "count":
			if row.hasNonNilField(agg.Field) {
				grp.fieldCounts[i]++
			}
		case "sum", "avg", "rate":
			if fv, ok := row.lookupFloat64(agg.Field, true); ok {
				grp.sums[i] += fv
				grp.fieldCounts[i]++
			}
		case "min":
			v, ok := row.lookup(agg.Field)
			if ok && v != nil {
				if grp.mins[i] == nil {
					grp.mins[i] = v
				} else if cmp, ok := compareScalars(v, grp.mins[i]); ok && cmp < 0 {
					grp.mins[i] = v
				}
			}
		case "max":
			v, ok := row.lookup(agg.Field)
			if ok && v != nil {
				if grp.maxs[i] == nil {
					grp.maxs[i] = v
				} else if cmp, ok := compareScalars(v, grp.maxs[i]); ok && cmp > 0 {
					grp.maxs[i] = v
				}
			}
		case "p50", "p95", "p99":
			if fv, ok := row.lookupFloat64(agg.Field, true); ok {
				grp.addReservoirSample(i, fv)
			}
		}
	}
	return nil
}

func (sa *statsAggregator) mergeGroup(grp, og *aggGroup) {
	grp.count += og.count
	if sa.needTS && og.hasTS {
		if !grp.hasTS {
			grp.minTS, grp.maxTS, grp.hasTS = og.minTS, og.maxTS, true
		} else {
			if og.minTS < grp.minTS {
				grp.minTS = og.minTS
			}
			if og.maxTS > grp.maxTS {
				grp.maxTS = og.maxTS
			}
		}
	}
	for i, agg := range sa.spec.Aggs {
		switch agg.Func {
		case "count":
			if sa.needFieldCounts && agg.Field != "" {
				grp.fieldCounts[i] += og.fieldCounts[i]
			}
		case "sum", "avg", "rate":
			if sa.needSums {
				grp.sums[i] += og.sums[i]
			}
			if sa.needFieldCounts {
				grp.fieldCounts[i] += og.fieldCounts[i]
			}
		case "min":
			if og.mins[i] != nil {
				if grp.mins[i] == nil {
					grp.mins[i] = og.mins[i]
				} else if cmp, ok := compareScalars(og.mins[i], grp.mins[i]); ok && cmp < 0 {
					grp.mins[i] = og.mins[i]
				}
			}
		case "max":
			if og.maxs[i] != nil {
				if grp.maxs[i] == nil {
					grp.maxs[i] = og.maxs[i]
				} else if cmp, ok := compareScalars(og.maxs[i], grp.maxs[i]); ok && cmp > 0 {
					grp.maxs[i] = og.maxs[i]
				}
			}
		case "dc":
			for k := range og.distincts[i] {
				if len(grp.distincts[i]) >= maxDistinctPerGroup {
					break
				}
				grp.distincts[i][k] = struct{}{}
			}
		case "p50", "p95", "p99":
			if len(og.samples[i]) > 0 {
				n1 := grp.sampleSeen[i]
				n2 := og.sampleSeen[i]
				switch {
				case n1+n2 <= maxSamplesPerGroup:
					grp.samples[i] = append(grp.samples[i], og.samples[i]...)
					grp.sampleSeen[i] = n1 + n2
				case n2 <= maxSamplesPerGroup:
					for _, fv := range og.samples[i] {
						grp.addReservoirSample(i, fv)
					}
				case n1 <= maxSamplesPerGroup:
					prev := grp.samples[i]
					grp.samples[i] = append([]float64(nil), og.samples[i]...)
					grp.sampleSeen[i] = n2
					for _, fv := range prev {
						grp.addReservoirSample(i, fv)
					}
				default:
					total := uint64(n1 + n2)
					limit := min(len(grp.samples[i]), len(og.samples[i]))
					for k := 0; k < limit; k++ {
						if grp.nextRand(total) < uint64(n2) {
							grp.samples[i][k] = og.samples[i][k]
						}
					}
					grp.sampleSeen[i] = n1 + n2
				}
			}
		}
	}
}

func (sa *statsAggregator) merge(other *statsAggregator) error {
	if other == nil {
		return nil
	}
	if other.globalGroup != nil {
		if sa.globalGroup == nil {
			sa.globalGroup = other.globalGroup
			other.globalGroup = nil
		} else {
			sa.mergeGroup(sa.globalGroup, other.globalGroup)
		}
	}
	if len(other.groups) == 0 {
		return nil
	}
	if len(sa.groups) == 0 {
		sa.groups = other.groups
		sa.order = other.order
		other.groups = nil
		other.order = nil
		return nil
	}
	for _, key := range other.order {
		og := other.groups[key]
		grp, exists := sa.groups[key]
		if !exists {
			if len(sa.groups) >= MaxGroups {
				return fmt.Errorf("siql: aggregation exceeded max groups (%d)", MaxGroups)
			}
			sa.groups[key] = og
			sa.order = append(sa.order, key)
			continue
		}
		sa.mergeGroup(grp, og)
	}
	return nil
}

func (sa *statsAggregator) finalize() ([]*evalRow, []string) {
	cols := make([]string, 0, len(sa.spec.GroupBy)+len(sa.spec.Aggs))
	for _, gb := range sa.spec.GroupBy {
		cols = append(cols, gb.ColName)
	}
	for _, agg := range sa.spec.Aggs {
		cols = append(cols, agg.ColName)
	}

	if len(sa.spec.GroupBy) == 0 {
		grp := sa.globalGroup
		if grp == nil {
			grp = sa.newGroup(nil)
		}
		fields := make(map[string]any, len(cols))
		for i, agg := range sa.spec.Aggs {
			fields[agg.ColName] = sa.computeAggValue(grp, i, agg)
		}
		return []*evalRow{{fields: fields}}, cols
	}

	out := make([]*evalRow, 0, len(sa.order))
	for _, key := range sa.order {
		grp := sa.groups[key]
		fields := make(map[string]any, len(cols))
		for i, gb := range sa.spec.GroupBy {
			fields[gb.ColName] = grp.groupVals[i]
		}
		for i, agg := range sa.spec.Aggs {
			fields[agg.ColName] = sa.computeAggValue(grp, i, agg)
		}
		out = append(out, &evalRow{fields: fields})
	}

	// Deterministic default order for stats when no subsequent sort overrides it:
	// sort by group-by columns ascending (bin first if present).
	if len(sa.spec.GroupBy) > 0 {
		keys := make([]SortKey, 0, len(sa.spec.GroupBy))
		for _, gb := range sa.spec.GroupBy {
			if gb.IsBin {
				keys = append([]SortKey{{Field: gb.ColName, Desc: false}}, keys...)
			} else {
				keys = append(keys, SortKey{Field: gb.ColName, Desc: false})
			}
		}
		sortRows(out, keys)
	}

	return out, cols
}

func (sa *statsAggregator) computeAggValue(grp *aggGroup, idx int, agg AggSpec) any {
	switch agg.Func {
	case "count":
		if agg.Field == "" {
			return grp.count
		}
		return grp.fieldCounts[idx]
	case "sum":
		return grp.sums[idx]
	case "avg":
		if grp.fieldCounts[idx] == 0 {
			return 0.0
		}
		return grp.sums[idx] / float64(grp.fieldCounts[idx])
	case "min":
		return grp.mins[idx]
	case "max":
		return grp.maxs[idx]
	case "dc":
		return int64(len(grp.distincts[idx]))
	case "p50":
		return percentile(grp.samples[idx], 0.50)
	case "p95":
		return percentile(grp.samples[idx], 0.95)
	case "p99":
		return percentile(grp.samples[idx], 0.99)
	case "rate":
		winSec := sa.rateWindowSeconds(grp)
		if winSec <= 0 {
			return 0.0
		}
		if agg.Field == "" {
			return float64(grp.count) / winSec
		}
		return grp.sums[idx] / winSec
	default:
		return nil
	}
}

func (sa *statsAggregator) rateWindowSeconds(grp *aggGroup) float64 {
	if sa.hasBin && sa.binDurSec > 0 {
		return sa.binDurSec
	}
	if sa.plan != nil && sa.plan.MinTS > 0 && sa.plan.MaxTS < math.MaxInt64 && sa.plan.MaxTS > sa.plan.MinTS {
		return float64(sa.plan.MaxTS-sa.plan.MinTS) / 1e9
	}
	if grp.hasTS && grp.maxTS > grp.minTS {
		return float64(grp.maxTS-grp.minTS) / 1e9
	}
	return 0
}

func percentile(vals []float64, q float64) float64 {
	if len(vals) == 0 {
		return 0.0
	}
	if len(vals) == 1 {
		return vals[0]
	}
	sort.Float64s(vals)
	pos := q * float64(len(vals)-1)
	lo := int(pos)
	hi := lo + 1
	if hi >= len(vals) {
		return vals[len(vals)-1]
	}
	frac := pos - float64(lo)
	return vals[lo]*(1-frac) + vals[hi]*frac
}

func encodeGroupKeyPart(sb *strings.Builder, v any) {
	if v == nil {
		sb.WriteString("N;")
		return
	}
	s := fmt.Sprintf("%T:%v", v, v)
	sb.WriteString(strconv.Itoa(len(s)))
	sb.WriteByte(':')
	sb.WriteString(s)
	sb.WriteByte(';')
}

// --- Tail Stages, Sorting, Bounded Top-K, Projection ---

func isSimpleRawTail(stages []Stage) bool {
	for _, st := range stages {
		switch st.(type) {
		case SortStage, LimitStage, FieldsStage:
			continue
		default:
			return false
		}
	}
	return true
}

func computeEffectiveLimit(reqLimit int, stages []Stage) int {
	limit := DefaultLimit
	hasASTLimit := false
	astLimit := 0
	for _, st := range stages {
		if ls, ok := st.(LimitStage); ok {
			if !hasASTLimit || ls.Limit < astLimit {
				astLimit = ls.Limit
				hasASTLimit = true
			}
		}
	}
	if reqLimit > 0 {
		limit = reqLimit
	}
	if hasASTLimit {
		if reqLimit > 0 && reqLimit < astLimit {
			limit = reqLimit
		} else {
			limit = astLimit
		}
	}
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	return limit
}

func defaultRawSortKeys(source model.SignalType) []SortKey {
	if source == model.SignalSecurity || source == model.SignalFindings {
		return []SortKey{{Field: "timestamp", Desc: true}, {Field: "id", Desc: true}}
	}
	return []SortKey{{Field: "timestamp", Desc: true}, {Field: "seq", Desc: true}}
}

func extractTailSortKeys(source model.SignalType, stages []Stage) []SortKey {
	keys := defaultRawSortKeys(source)
	for _, st := range stages {
		if ss, ok := st.(SortStage); ok {
			keys = ss.Keys
		}
	}
	return keys
}

func findLastFieldsStage(stages []Stage) (FieldsStage, bool) {
	var found FieldsStage
	ok := false
	for _, st := range stages {
		if fs, isF := st.(FieldsStage); isF {
			found = fs
			ok = true
		}
	}
	return found, ok
}

func applyTailStages(
	source model.SignalType,
	rows []*evalRow,
	cols []string,
	stages []Stage,
	effectiveLimit int,
	nowNS int64,
	plan *Plan,
	isStatsOutput bool,
) ([]*evalRow, []string, error) {
	hasExplicitSort := false
	hasExplicitLimit := false

	for _, st := range stages {
		switch s := st.(type) {
		case WhereStage:
			filtered := rows[:0]
			for _, r := range rows {
				if evalBoolExpr(s.Expr, r, nowNS) {
					filtered = append(filtered, r)
				}
			}
			rows = filtered
		case SearchStage:
			filtered := rows[:0]
			for _, r := range rows {
				if evalSearchExpr(s.Expr, r) {
					filtered = append(filtered, r)
				}
			}
			rows = filtered
		case ParseStage:
			for _, r := range rows {
				applyParseStage(r, s)
			}
			for _, f := range s.Fields {
				if f != "" {
					cols = appendUniqueCol(cols, f)
				}
			}
		case JSONStage:
			for _, r := range rows {
				applyJSONStage(r, s)
			}
		case StatsStage:
			agg := newStatsAggregator(s, plan)
			for _, r := range rows {
				if err := agg.add(r); err != nil {
					return nil, nil, err
				}
			}
			rows, cols = agg.finalize()
			isStatsOutput = true
		case SortStage:
			hasExplicitSort = true
			sortRows(rows, s.Keys)
		case LimitStage:
			hasExplicitLimit = true
			lim := s.Limit
			if lim > MaxLimit {
				lim = MaxLimit
			}
			if len(rows) > lim {
				rows = rows[:lim]
			}
		case FieldsStage:
			rows, cols = projectFields(rows, s.Fields)
		}
	}

	if !hasExplicitSort && !isStatsOutput && len(rows) > 1 {
		sortRows(rows, defaultRawSortKeys(source))
	}
	if !hasExplicitLimit || len(rows) > effectiveLimit {
		if len(rows) > effectiveLimit {
			rows = rows[:effectiveLimit]
		}
	}
	return rows, cols, nil
}

func projectFields(rows []*evalRow, fields []string) ([]*evalRow, []string) {
	cols := append([]string(nil), fields...)
	out := make([]*evalRow, 0, len(rows))
	for _, r := range rows {
		projected := make(map[string]any, len(fields))
		for _, f := range fields {
			if v, ok := r.lookup(f); ok {
				projected[f] = v
			} else {
				projected[f] = nil
			}
		}
		out = append(out, &evalRow{fields: projected})
	}
	return out, cols
}

func defaultColumns(source model.SignalType, extra map[string]struct{}) []string {
	var base []string
	switch source {
	case model.SignalLogs:
		base = []string{"timestamp", "seq", "severity", "service", "host", "trace_id", "span_id", "body", "attrs"}
	case model.SignalSpans:
		base = []string{"timestamp", "duration_ns", "seq", "service", "operation", "kind", "status_code", "host", "trace_id", "span_id", "parent_span_id", "attrs"}
	case model.SignalMetrics:
		base = []string{"timestamp", "seq", "name", "kind", "value", "service", "host", "attrs"}
	case model.SignalSecurity:
		base = []string{"timestamp", "id", "rule_id", "rule_title", "severity", "status", "entity_type", "entity_id", "summary", "attrs"}
	case model.SignalFindings:
		base = []string{"timestamp", "severity", "status", "scanner", "category", "rule_id", "title", "package", "fixed_version", "file_path", "endpoint_url", "resource_id", "has_snippet", "repo", "branch", "service", "runtime_exposed", "attrs"}
	case model.SignalStories:
		base = []string{"timestamp", "id", "severity", "status", "title", "primary_actor", "signal_count", "affected_services", "mitre_tactics", "case_id"}
	case model.SignalAudit:
		base = []string{"timestamp", "seq", "actor_type", "actor_id", "actor_name", "role", "action", "resource_type", "resource_id", "status", "ip", "entry_hash"}
	}
	if len(extra) > 0 {
		extras := make([]string, 0, len(extra))
		for k := range extra {
			extras = append(extras, k)
		}
		sort.Strings(extras)
		for _, k := range extras {
			base = appendUniqueCol(base, k)
		}
	}
	return base
}

func appendUniqueCol(cols []string, col string) []string {
	for _, c := range cols {
		if c == col {
			return cols
		}
	}
	return append(cols, col)
}

func sortRows(rows []*evalRow, keys []SortKey) {
	sort.SliceStable(rows, func(i, j int) bool {
		return rowLess(rows[i], rows[j], keys)
	})
}

func rowLess(a, b *evalRow, keys []SortKey) bool {
	for _, k := range keys {
		if ai, aok := a.lookupInt64(k.Field); aok {
			if bi, bok := b.lookupInt64(k.Field); bok {
				if ai == bi {
					continue
				}
				if k.Desc {
					return ai > bi
				}
				return ai < bi
			}
		}
		if au, aok := a.lookupUint64(k.Field); aok {
			if bu, bok := b.lookupUint64(k.Field); bok {
				if au == bu {
					continue
				}
				if k.Desc {
					return au > bu
				}
				return au < bu
			}
		}
		av, aok := a.lookup(k.Field)
		bv, bok := b.lookup(k.Field)
		aNil := !aok || av == nil
		bNil := !bok || bv == nil
		if aNil && bNil {
			continue
		}
		// Nulls sort last in both asc and desc.
		if aNil != bNil {
			return !aNil
		}
		cmp, ok := compareScalars(av, bv)
		if !ok {
			cmp = strings.Compare(fmt.Sprint(av), fmt.Sprint(bv))
		}
		if cmp == 0 {
			continue
		}
		if k.Desc {
			return cmp > 0
		}
		return cmp < 0
	}
	return false
}

// rowTopKHeap keeps the best K rows according to keys using a max-heap whose root is the worst kept row.
type rowTopKHeap struct {
	limit int
	keys  []SortKey
	items []*evalRow
}

func newRowTopKHeap(limit int, keys []SortKey) *rowTopKHeap {
	if limit < 0 {
		limit = 0
	}
	capHint := limit
	if capHint > 64 {
		capHint = 64
	}
	return &rowTopKHeap{
		limit: limit,
		keys:  keys,
		items: make([]*evalRow, 0, capHint),
	}
}

func (h *rowTopKHeap) Len() int { return len(h.items) }

// Less returns true when i is WORSE than j so heap[0] is the worst element to evict.
func (h *rowTopKHeap) Less(i, j int) bool {
	return rowLess(h.items[j], h.items[i], h.keys)
}

func (h *rowTopKHeap) Swap(i, j int) {
	h.items[i], h.items[j] = h.items[j], h.items[i]
}

func (h *rowTopKHeap) Push(x any) {
	h.items = append(h.items, x.(*evalRow))
}

func (h *rowTopKHeap) Pop() any {
	old := h.items
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	h.items = old[:n-1]
	return item
}

func (h *rowTopKHeap) worstTS() (int64, bool) {
	if len(h.items) == 0 {
		return 0, false
	}
	return h.items[0].lookupInt64("timestamp")
}

func (h *rowTopKHeap) push(r *evalRow) {
	if h.limit <= 0 {
		return
	}
	if len(h.items) < h.limit {
		heap.Push(h, r)
		return
	}
	if rowLess(r, h.items[0], h.keys) {
		h.items[0] = r
		heap.Fix(h, 0)
	}
}

func (h *rowTopKHeap) pushCopy(r *evalRow, detachBorrowed bool) {
	if h.limit <= 0 {
		return
	}
	if len(h.items) < h.limit {
		kept := r.cloneForKeep()
		if detachBorrowed {
			kept.detachHotBorrowed()
		}
		heap.Push(h, kept)
		return
	}
	if rowLess(r, h.items[0], h.keys) {
		r.copyInto(h.items[0])
		if detachBorrowed {
			h.items[0].detachHotBorrowed()
		}
		heap.Fix(h, 0)
	}
}

func (h *rowTopKHeap) sorted() []*evalRow {
	out := make([]*evalRow, len(h.items))
	copy(out, h.items)
	sortRows(out, h.keys)
	return out
}
