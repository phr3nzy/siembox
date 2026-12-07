package storage

import (
	"context"
	"math"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	maxCompactedL1Bytes int64 = 128 << 20 // 128 MiB target L1 segment cap
	maxCompactedL2Bytes int64 = 128 << 20 // 128 MiB target L2 segment cap
	maxCompactedL2Rows  int64 = 524288    // 524,288 rows target L2 segment cap
)

// CompactOnce merges groups of >=2 L0 segments of the same signal for tenantID (or all tenants if tenantID is empty)
// into sorted L1 segments, and consolidates >=4 L1 segments into L2 segments, via atomic SQLite metadata replacement.
func (e *Engine) CompactOnce(ctx context.Context, tenantID string) (int, error) {
	e.compactMu.Lock()
	defer e.compactMu.Unlock()

	tenants, err := e.resolveTargetTenants(ctx, tenantID)
	if err != nil {
		return 0, err
	}

	signals := []model.SignalType{
		model.SignalLogs,
		model.SignalSpans,
		model.SignalMetrics,
	}

	var totalCompacted int
	for _, tID := range tenants {
		for _, sig := range signals {
			n, err := e.compactTenantSignal(ctx, tID, sig)
			if err != nil {
				return totalCompacted, err
			}
			totalCompacted += n
		}
	}
	e.DrainTombstones(ctx, false)
	return totalCompacted, nil
}

func (e *Engine) compactTenantSignal(ctx context.Context, tenantID string, sig model.SignalType) (int, error) {
	allSegs, err := e.meta.ListSegments(ctx, tenantID, sig, 0, math.MaxInt64)
	if err != nil {
		return 0, err
	}

	var l0 []model.SegmentMeta
	var l1 []model.SegmentMeta
	for _, s := range allSegs {
		if s.TenantID != tenantID {
			continue
		}
		switch s.Level {
		case 0:
			l0 = append(l0, s)
		case 1:
			l1 = append(l1, s)
		}
	}

	var compactedCount int
	// Group consecutive L0 segments into batches up to 128 MiB (always at least 2 per batch).
	for len(l0) >= 2 {
		var batch []model.SegmentMeta
		var batchBytes int64
		for i := 0; i < len(l0); i++ {
			if len(batch) >= 2 && batchBytes+l0[i].SizeBytes > maxCompactedL1Bytes {
				break
			}
			batch = append(batch, l0[i])
			batchBytes += l0[i].SizeBytes
		}
		if len(batch) < 2 {
			break
		}
		l0 = l0[len(batch):]

		if err := e.mergeSegmentBatch(ctx, tenantID, sig, batch, 1); err != nil {
			return compactedCount, err
		}
		compactedCount += len(batch)
	}

	// Re-list L1 segments if any L0 -> L1 compaction ran so newly created L1s are eligible for L2.
	if compactedCount > 0 {
		allSegs, err = e.meta.ListSegments(ctx, tenantID, sig, 0, math.MaxInt64)
		if err != nil {
			return compactedCount, err
		}
		l1 = l1[:0]
		for _, s := range allSegs {
			if s.TenantID == tenantID && s.Level == 1 {
				l1 = append(l1, s)
			}
		}
	}

	l2Compacted, err := e.compactL1ToL2(ctx, tenantID, sig, l1, 4)
	compactedCount += l2Compacted
	return compactedCount, err
}

func (e *Engine) compactL1ToL2(ctx context.Context, tenantID string, sig model.SignalType, l1 []model.SegmentMeta, minBatch int) (int, error) {
	if minBatch < 2 {
		minBatch = 2
	}
	var compactedCount int
	for len(l1) >= minBatch {
		var batch []model.SegmentMeta
		var batchBytes int64
		var batchRows int64
		for i := 0; i < len(l1); i++ {
			if len(batch) > 0 && (batchBytes+l1[i].SizeBytes > maxCompactedL2Bytes || batchRows+l1[i].RowCount > maxCompactedL2Rows) {
				break
			}
			batch = append(batch, l1[i])
			batchBytes += l1[i].SizeBytes
			batchRows += l1[i].RowCount
		}
		if len(batch) < 2 {
			// Head L1 segment already exceeds/saturates L2 cap with its neighbor; skip it so smaller L1s still compact.
			l1 = l1[1:]
			continue
		}
		l1 = l1[len(batch):]

		if err := e.mergeSegmentBatch(ctx, tenantID, sig, batch, 2); err != nil {
			return compactedCount, err
		}
		compactedCount += len(batch)
	}
	return compactedCount, nil
}

// CompactLevel2 consolidates eligible L1 segments for tenantID (or all tenants if empty) into L2 segments.
func (e *Engine) CompactLevel2(ctx context.Context, tenantID string) (int, error) {
	e.compactMu.Lock()
	defer e.compactMu.Unlock()

	tenants, err := e.resolveTargetTenants(ctx, tenantID)
	if err != nil {
		return 0, err
	}

	signals := []model.SignalType{
		model.SignalLogs,
		model.SignalSpans,
		model.SignalMetrics,
	}

	var totalCompacted int
	for _, tID := range tenants {
		for _, sig := range signals {
			allSegs, err := e.meta.ListSegments(ctx, tID, sig, 0, math.MaxInt64)
			if err != nil {
				return totalCompacted, err
			}
			var l1 []model.SegmentMeta
			for _, s := range allSegs {
				if s.TenantID == tID && s.Level == 1 {
					l1 = append(l1, s)
				}
			}
			n, err := e.compactL1ToL2(ctx, tID, sig, l1, 2)
			if err != nil {
				return totalCompacted, err
			}
			totalCompacted += n
		}
	}
	e.DrainTombstones(ctx, false)
	return totalCompacted, nil
}

func (e *Engine) mergeSegmentBatch(ctx context.Context, tenantID string, sig model.SignalType, batch []model.SegmentMeta, targetLevel int) error {
	oldIDs := make([]string, len(batch))
	for i, seg := range batch {
		oldIDs[i] = seg.ID
	}

	var (
		newSeg *model.SegmentMeta
		err    error
	)

	switch sig {
	case model.SignalLogs:
		var merged []model.LogRecord
		for _, seg := range batch {
			if _, _, err := e.ScanLogs(ctx, seg, ScanOptions{Strict: true}, func(r model.LogRecord) bool {
				merged = append(merged, r)
				return true
			}); err != nil {
				return err
			}
		}
		newSeg, err = e.writeLogSegmentBlobs(ctx, tenantID, targetLevel, merged)
	case model.SignalSpans:
		var merged []model.SpanRecord
		for _, seg := range batch {
			if _, _, err := e.ScanSpans(ctx, seg, ScanOptions{Strict: true}, func(r model.SpanRecord) bool {
				merged = append(merged, r)
				return true
			}); err != nil {
				return err
			}
		}
		newSeg, err = e.writeSpanSegmentBlobs(ctx, tenantID, targetLevel, merged)
	case model.SignalMetrics:
		var merged []model.MetricPoint
		for _, seg := range batch {
			if _, _, err := e.ScanMetrics(ctx, seg, ScanOptions{Strict: true}, func(r model.MetricPoint) bool {
				merged = append(merged, r)
				return true
			}); err != nil {
				return err
			}
		}
		newSeg, err = e.writeMetricSegmentBlobs(ctx, tenantID, targetLevel, merged)
	default:
		return nil
	}

	if err != nil {
		return err
	}

	if err := e.meta.ReplaceCompactedSegments(ctx, tenantID, oldIDs, *newSeg); err != nil {
		e.DeleteSegmentBlobs(ctx, *newSeg)
		return err
	}

	e.enqueueCompactionTombstones(batch)
	return nil
}

// ResolveTenantRetentionDays returns effective (logsDays, spansDays, metricsDays) for tenantID,
// preferring persisted tenant_settings and falling back to instance Config defaults.
func (e *Engine) ResolveTenantRetentionDays(ctx context.Context, tenantID string) (logsDays, spansDays, metricsDays int) {
	logsDays = e.cfg.RetentionLogsDays
	if logsDays <= 0 {
		logsDays = 30
	}
	spansDays = logsDays
	metricsDays = e.cfg.RetentionMetricsDays
	if metricsDays <= 0 {
		metricsDays = 90
	}
	if e.meta != nil && tenantID != "" {
		if ts, err := e.meta.GetTenantSettings(ctx, tenantID); err == nil && ts != nil {
			if ts.RetentionLogsDays > 0 {
				logsDays = ts.RetentionLogsDays
			}
			if ts.RetentionSpansDays > 0 {
				spansDays = ts.RetentionSpansDays
			}
			if ts.RetentionMetricsDays > 0 {
				metricsDays = ts.RetentionMetricsDays
			}
		}
	}
	return logsDays, spansDays, metricsDays
}

// ListExpiredTenantSegments enumerates expired segments for tenantID according to effective per-signal retention
// along with the count of L0 segments eligible for compaction.
func (e *Engine) ListExpiredTenantSegments(ctx context.Context, tenantID string, now time.Time) ([]model.SegmentMeta, int, error) {
	logsDays, spansDays, metricsDays := e.ResolveTenantRetentionDays(ctx, tenantID)
	logsCutoff := now.Add(-time.Duration(logsDays) * 24 * time.Hour).UnixNano()
	spansCutoff := now.Add(-time.Duration(spansDays) * 24 * time.Hour).UnixNano()
	metricsCutoff := now.Add(-time.Duration(metricsDays) * 24 * time.Hour).UnixNano()

	type cutoffRule struct {
		signal model.SignalType
		before int64
	}
	rules := []cutoffRule{
		{signal: model.SignalLogs, before: logsCutoff},
		{signal: model.SignalSpans, before: spansCutoff},
		{signal: model.SignalMetrics, before: metricsCutoff},
		{signal: model.SignalSecurity, before: metricsCutoff},
	}

	var expiredAll []model.SegmentMeta
	for _, rule := range rules {
		expired, err := e.meta.ListExpiredSegments(ctx, tenantID, rule.signal, rule.before)
		if err != nil {
			return nil, 0, err
		}
		for _, seg := range expired {
			if seg.TenantID == tenantID {
				expiredAll = append(expiredAll, seg)
			}
		}
	}

	var l0Compactable int
	for _, sig := range []model.SignalType{model.SignalLogs, model.SignalSpans, model.SignalMetrics} {
		segs, err := e.meta.ListSegments(ctx, tenantID, sig, 0, math.MaxInt64)
		if err != nil {
			return expiredAll, 0, err
		}
		l0Cnt := 0
		for _, s := range segs {
			if s.Level == 0 && s.TenantID == tenantID {
				l0Cnt++
			}
		}
		if l0Cnt >= 2 {
			l0Compactable += l0Cnt
		}
	}
	return expiredAll, l0Compactable, nil
}

// EnforceRetentionWithBytes deletes expired segments for tenantID (or all tenants if empty)
// and returns both deleted segment count and total freed compressed bytes.
func (e *Engine) EnforceRetentionWithBytes(ctx context.Context, tenantID string, now time.Time) (deletedCount int, freedBytes int64, err error) {
	e.compactMu.Lock()
	defer e.compactMu.Unlock()

	tenants, err := e.resolveTargetTenants(ctx, tenantID)
	if err != nil {
		return 0, 0, err
	}

	for _, tID := range tenants {
		expired, _, err := e.ListExpiredTenantSegments(ctx, tID, now)
		if err != nil {
			return deletedCount, freedBytes, err
		}
		if len(expired) == 0 {
			continue
		}
		ids := make([]string, 0, len(expired))
		for _, seg := range expired {
			if seg.TenantID != tID {
				continue
			}
			ids = append(ids, seg.ID)
		}
		if len(ids) == 0 {
			continue
		}
		if err := e.meta.DeleteSegments(ctx, ids); err != nil {
			return deletedCount, freedBytes, err
		}
		for _, seg := range expired {
			if seg.TenantID != tID {
				continue
			}
			e.DeleteSegmentBlobs(ctx, seg)
			freedBytes += seg.SizeBytes
		}
		deletedCount += len(ids)
	}
	return deletedCount, freedBytes, nil
}

// EnforceRetention deletes segments older than configured retention policies for tenantID (or all tenants if empty).
func (e *Engine) EnforceRetention(ctx context.Context, tenantID string, now time.Time) (int, error) {
	deleted, _, err := e.EnforceRetentionWithBytes(ctx, tenantID, now)
	return deleted, err
}

func (e *Engine) resolveTargetTenants(ctx context.Context, tenantID string) ([]string, error) {
	if tenantID != "" {
		return []string{tenantID}, nil
	}
	list, err := e.meta.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(list))
	for _, t := range list {
		out = append(out, t.ID)
	}
	return out, nil
}
