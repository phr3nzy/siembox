package siql

import (
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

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
	} else if pureRawTail {
		sortKeys := extractTailSortKeys(ast.Source, tailStages)
		rawHeap = newRowTopKHeap(effectiveLimit, sortKeys)
	}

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
			rawHeap.push(row)
			return true
		}
		// General fallback (e.g., `limit` before `where` before `stats`): cap buffered rows safely.
		if len(rawRows) >= MaxGroups {
			streamErr = fmt.Errorf("siql: query exceeded max buffered rows (%d)", MaxGroups)
			return false
		}
		rawRows = append(rawRows, row)
		return true
	}

	if err := e.scanSource(ctx, tenantID, ast.Source, plan, &stats, consumeRow); err != nil {
		return nil, err
	}
	if streamErr != nil {
		return nil, streamErr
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

	seenSeq := make(map[uint64]bool)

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
			scanned, pruned, err = e.storage.ScanLogs(ctx, seg, plan.ScanOpts, func(rec model.LogRecord) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				return emit(logToEvalRow(&rec))
			})
		case model.SignalSpans:
			scanned, pruned, err = e.storage.ScanSpans(ctx, seg, plan.ScanOpts, func(rec model.SpanRecord) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				return emit(spanToEvalRow(&rec))
			})
		case model.SignalMetrics:
			scanned, pruned, err = e.storage.ScanMetrics(ctx, seg, plan.ScanOpts, func(rec model.MetricPoint) bool {
				if rec.TenantID != tenantID {
					return true
				}
				if rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						return true
					}
					seenSeq[rec.Seq] = true
				}
				return emit(metricToEvalRow(&rec))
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
				if rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				if !emit(logToEvalRow(rec)) {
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
				if rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				if !emit(spanToEvalRow(rec)) {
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
				if rec.Seq > 0 {
					if seenSeq[rec.Seq] {
						continue
					}
					seenSeq[rec.Seq] = true
				}
				if !emit(metricToEvalRow(rec)) {
					return nil
				}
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

type evalRow struct {
	fields      map[string]any
	attrs       map[string]string
	primaryText string
	extracted   map[string]struct{}
}

func (r *evalRow) lookup(path string) (any, bool) {
	if r == nil {
		return nil, false
	}
	if strings.HasPrefix(path, "attrs.") {
		key := path[6:]
		if v, ok := r.fields[path]; ok {
			return v, true
		}
		if r.attrs != nil {
			if v, ok := r.attrs[key]; ok {
				return v, true
			}
		}
		return nil, false
	}
	if path == "ts" || path == "timestamp" {
		if v, ok := r.fields["timestamp"]; ok {
			return v, true
		}
		if v, ok := r.fields["ts"]; ok {
			return v, true
		}
	}
	if v, ok := r.fields[path]; ok {
		// Fall back to Attrs if canonical string field (like host/service) is empty.
		if s, isStr := v.(string); isStr && s == "" && r.attrs != nil {
			if av, aok := r.attrs[path]; aok && av != "" {
				return av, true
			}
		}
		return v, true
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
		r.fields = make(map[string]any)
	}
	if r.extracted == nil {
		r.extracted = make(map[string]struct{})
	}
	r.fields[key] = val
	r.extracted[key] = struct{}{}
}

func (r *evalRow) toMap() map[string]any {
	out := make(map[string]any, len(r.fields))
	for k, v := range r.fields {
		out[k] = v
	}
	return out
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
	attrs := cloneStringMap(r.Attrs)
	return &evalRow{
		primaryText: r.Body,
		attrs:       attrs,
		fields: map[string]any{
			"tenant_id":    r.TenantID,
			"seq":          r.Seq,
			"timestamp":    r.Timestamp,
			"ingest_ts":    r.IngestTS,
			"trace_id":     r.TraceID,
			"span_id":      r.SpanID,
			"severity":     r.Severity,
			"severity_num": r.SeverityNum,
			"service":      r.Service,
			"host":         r.Host,
			"body":         r.Body,
			"attrs":        attrs,
		},
	}
}

func spanToEvalRow(r *model.SpanRecord) *evalRow {
	attrs := cloneStringMap(r.Attrs)
	return &evalRow{
		primaryText: r.Operation,
		attrs:       attrs,
		fields: map[string]any{
			"tenant_id":      r.TenantID,
			"seq":            r.Seq,
			"timestamp":      r.Timestamp,
			"end_timestamp":  r.EndTimestamp,
			"duration_ns":    r.DurationNS,
			"trace_id":       r.TraceID,
			"span_id":        r.SpanID,
			"parent_span_id": r.ParentSpanID,
			"service":        r.Service,
			"operation":      r.Operation,
			"kind":           r.Kind,
			"status_code":    r.StatusCode,
			"status_msg":     r.StatusMsg,
			"host":           r.Host,
			"attrs":          attrs,
		},
	}
}

func metricToEvalRow(r *model.MetricPoint) *evalRow {
	attrs := cloneStringMap(r.Attrs)
	return &evalRow{
		primaryText: r.Name,
		attrs:       attrs,
		fields: map[string]any{
			"tenant_id":         r.TenantID,
			"seq":               r.Seq,
			"timestamp":         r.Timestamp,
			"name":              r.Name,
			"kind":              r.Kind,
			"value":             r.Value,
			"count":             r.Count,
			"sum":               r.Sum,
			"service":           r.Service,
			"host":              r.Host,
			"exemplar_trace_id": r.ExemplarTraceID,
			"exemplar_span_id":  r.ExemplarSpanID,
			"attrs":             attrs,
		},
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
		needle := strings.ToLower(e.Term)
		if needle == "" {
			return true
		}
		if strings.Contains(strings.ToLower(row.primaryText), needle) {
			return true
		}
		for _, v := range row.attrs {
			if strings.Contains(strings.ToLower(v), needle) {
				return true
			}
		}
		return false
	default:
		return false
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
		lv, _ := evalScalarExpr(e.Left, row, nowNS)
		rv, _ := evalScalarExpr(e.Right, row, nowNS)
		return evalCompare(e.Op, lv, rv, e.Regex)
	case InExpr:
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
	spec      StatsStage
	plan      *Plan
	groups    map[string]*aggGroup
	order     []string
	hasBin    bool
	binDurSec float64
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
	minTS       int64
	maxTS       int64
	hasTS       bool
}

func newStatsAggregator(spec StatsStage, plan *Plan) *statsAggregator {
	sa := &statsAggregator{
		spec:   spec,
		plan:   plan,
		groups: make(map[string]*aggGroup),
	}
	for _, gb := range spec.GroupBy {
		if gb.IsBin {
			sa.hasBin = true
			sa.binDurSec = gb.BinDur.Seconds()
			break
		}
	}
	return sa
}

func (sa *statsAggregator) newGroup(vals []any) *aggGroup {
	n := len(sa.spec.Aggs)
	g := &aggGroup{
		groupVals:   vals,
		fieldCounts: make([]int64, n),
		sums:        make([]float64, n),
		mins:        make([]any, n),
		maxs:        make([]any, n),
		distincts:   make([]map[string]struct{}, n),
		samples:     make([][]float64, n),
	}
	for i, agg := range sa.spec.Aggs {
		if agg.Func == "dc" {
			g.distincts[i] = make(map[string]struct{})
		}
	}
	return g
}

func (sa *statsAggregator) add(row *evalRow) error {
	groupVals := make([]any, len(sa.spec.GroupBy))
	var keyBuf strings.Builder
	for i, gb := range sa.spec.GroupBy {
		var val any
		if gb.IsBin {
			rawTS, ok := row.lookup("timestamp")
			if ok {
				if ts, ok := toInt64Strict(rawTS); ok {
					durNS := int64(gb.BinDur)
					if durNS > 0 {
						bucket := (ts / durNS) * durNS
						if ts < 0 && ts%durNS != 0 {
							bucket -= durNS
						}
						val = bucket
					}
				}
			}
		} else {
			if v, ok := row.lookup(gb.Field); ok {
				val = v
			}
		}
		groupVals[i] = val
		encodeGroupKeyPart(&keyBuf, val)
	}

	key := keyBuf.String()
	grp, exists := sa.groups[key]
	if !exists {
		if len(sa.groups) >= MaxGroups {
			return fmt.Errorf("siql: aggregation exceeded max groups (%d)", MaxGroups)
		}
		grp = sa.newGroup(groupVals)
		sa.groups[key] = grp
		sa.order = append(sa.order, key)
	}

	grp.count++
	if rawTS, ok := row.lookup("timestamp"); ok {
		if ts, ok := toInt64Strict(rawTS); ok {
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
		v, ok := row.lookup(agg.Field)
		if !ok || v == nil {
			continue
		}

		switch agg.Func {
		case "count":
			grp.fieldCounts[i]++
		case "sum", "avg", "rate":
			if fv, ok := toFloat64WithStringCoercion(v); ok {
				grp.sums[i] += fv
				grp.fieldCounts[i]++
			}
		case "min":
			if grp.mins[i] == nil {
				grp.mins[i] = v
			} else if cmp, ok := compareScalars(v, grp.mins[i]); ok && cmp < 0 {
				grp.mins[i] = v
			}
		case "max":
			if grp.maxs[i] == nil {
				grp.maxs[i] = v
			} else if cmp, ok := compareScalars(v, grp.maxs[i]); ok && cmp > 0 {
				grp.maxs[i] = v
			}
		case "dc":
			grp.distincts[i][fmt.Sprint(v)] = struct{}{}
		case "p50", "p95", "p99":
			if fv, ok := toFloat64WithStringCoercion(v); ok {
				grp.samples[i] = append(grp.samples[i], fv)
			}
		}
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

	if len(sa.groups) == 0 && len(sa.spec.GroupBy) == 0 {
		sa.groups[""] = sa.newGroup(nil)
		sa.order = []string{""}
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
	return &rowTopKHeap{
		limit: limit,
		keys:  keys,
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

func (h *rowTopKHeap) sorted() []*evalRow {
	out := make([]*evalRow, len(h.items))
	copy(out, h.items)
	sortRows(out, h.keys)
	return out
}
