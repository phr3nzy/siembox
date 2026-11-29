package traces

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/phr3nzy/siembox/internal/model"
)

var defaultREDBucketsMS = []float64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

// TraceWaterfall represents an assembled distributed trace tree with critical-path markers
// and inline correlated log events.
type TraceWaterfall struct {
	TraceID             string             `json:"trace_id"`
	StartTS             int64              `json:"start_ts"`
	DurationNS          int64              `json:"duration_ns"`
	CriticalPathSpanIDs []string           `json:"critical_path_span_ids"`
	Spans               []model.SpanRecord `json:"spans"`
	Logs                []model.LogRecord  `json:"logs"`
}

// TraceSummary provides a compact index row for trace search views.
type TraceSummary struct {
	TraceID       string   `json:"trace_id"`
	RootService   string   `json:"root_service"`
	RootOperation string   `json:"root_operation"`
	StartTS       int64    `json:"start_ts"`
	DurationMS    float64  `json:"duration_ms"`
	SpanCount     int      `json:"span_count"`
	ErrorCount    int      `json:"error_count"`
	Services      []string `json:"services"`
}

// ServiceNode summarizes span volume, error count, and latency percentiles for a service.
type ServiceNode struct {
	Service   string  `json:"service"`
	SpanCount int64   `json:"span_count"`
	Errors    int64   `json:"errors"`
	P50MS     float64 `json:"p50_ms"`
	P95MS     float64 `json:"p95_ms"`
	P99MS     float64 `json:"p99_ms"`
}

// ServiceEdge represents a directed caller -> callee dependency between two services.
type ServiceEdge struct {
	Source string  `json:"source"`
	Target string  `json:"target"`
	Calls  int64   `json:"calls"`
	Errors int64   `json:"errors"`
	P50MS  float64 `json:"p50_ms"`
	P95MS  float64 `json:"p95_ms"`
	P99MS  float64 `json:"p99_ms"`
}

// ServiceGraph holds the directed service topology derived from trace spans.
type ServiceGraph struct {
	Nodes []ServiceNode `json:"nodes"`
	Edges []ServiceEdge `json:"edges"`
}

// BuildWaterfall assembles spans into a deterministic waterfall tree, guarding against
// negative clock skew, missing/orphan parents, and parent cycles while computing the critical path.
func BuildWaterfall(spans []model.SpanRecord, logs []model.LogRecord) *TraceWaterfall {
	wf := &TraceWaterfall{
		Spans: []model.SpanRecord{},
		Logs:  []model.LogRecord{},
	}
	if len(spans) == 0 {
		if len(logs) > 0 {
			wf.TraceID = logs[0].TraceID
			copiedLogs := append([]model.LogRecord(nil), logs...)
			sortLogs(copiedLogs)
			wf.Logs = copiedLogs
		}
		return wf
	}

	norm := make([]model.SpanRecord, len(spans))
	for i, sp := range spans {
		norm[i] = sanitizeSpanClock(sp)
		if wf.TraceID == "" && norm[i].TraceID != "" {
			wf.TraceID = norm[i].TraceID
		}
	}

	// Sort input spans deterministically before building adjacency maps.
	slices.SortFunc(norm, compareSpans)

	byID := make(map[string]int, len(norm))
	for i, sp := range norm {
		if sp.SpanID != "" {
			if _, exists := byID[sp.SpanID]; !exists {
				byID[sp.SpanID] = i
			}
		}
	}

	children := make([][]int, len(norm))
	var roots []int
	for i, sp := range norm {
		pIdx, hasParent := byID[sp.ParentSpanID]
		if sp.ParentSpanID == "" || sp.ParentSpanID == sp.SpanID || !hasParent || pIdx == i {
			roots = append(roots, i)
			continue
		}
		children[pIdx] = append(children[pIdx], i)
	}

	// Traverse roots in pre-order DFS; any disconnected cycle components are broken
	// deterministically by picking their earliest unvisited span as a synthetic root.
	visited := make([]bool, len(norm))
	treeChildren := make([][]int, len(norm))
	orderedIdx := make([]int, 0, len(norm))

	var dfs func(u int)
	dfs = func(u int) {
		visited[u] = true
		orderedIdx = append(orderedIdx, u)
		for _, v := range children[u] {
			if visited[v] {
				continue
			}
			treeChildren[u] = append(treeChildren[u], v)
			dfs(v)
		}
	}

	finalRoots := make([]int, 0, len(roots)+1)
	for _, r := range roots {
		if !visited[r] {
			finalRoots = append(finalRoots, r)
			dfs(r)
		}
	}
	for i := range norm {
		if !visited[i] {
			finalRoots = append(finalRoots, i)
			dfs(i)
		}
	}

	minStart := norm[0].Timestamp
	maxEnd := norm[0].EndTimestamp
	wf.Spans = make([]model.SpanRecord, 0, len(orderedIdx))
	for _, idx := range orderedIdx {
		sp := norm[idx]
		if sp.Timestamp < minStart {
			minStart = sp.Timestamp
		}
		if sp.EndTimestamp > maxEnd {
			maxEnd = sp.EndTimestamp
		}
		wf.Spans = append(wf.Spans, sp)
	}
	wf.StartTS = minStart
	if maxEnd > minStart {
		wf.DurationNS = maxEnd - minStart
	}

	// Compute critical path over the cycle-free forest.
	subtreeEnd := make([]int64, len(norm))
	var computeSubtreeEnd func(u int) int64
	computeSubtreeEnd = func(u int) int64 {
		end := norm[u].EndTimestamp
		for _, v := range treeChildren[u] {
			if cEnd := computeSubtreeEnd(v); cEnd > end {
				end = cEnd
			}
		}
		subtreeEnd[u] = end
		return end
	}
	for _, r := range finalRoots {
		computeSubtreeEnd(r)
	}

	onCrit := make([]bool, len(norm))
	var markCritical func(u int)
	markCritical = func(u int) {
		onCrit[u] = true
		kids := treeChildren[u]
		if len(kids) == 0 {
			return
		}
		cursor := subtreeEnd[u]
		parentStart := norm[u].Timestamp
		picked := make([]bool, len(kids))

		for cursor > parentStart {
			bestPos := -1
			var bestClampedEnd int64
			var bestSpanDur int64

			for kPos, childIdx := range kids {
				if picked[kPos] {
					continue
				}
				cStart := max(norm[childIdx].Timestamp, parentStart)
				cEnd := min(subtreeEnd[childIdx], cursor)
				if cEnd <= cStart {
					continue
				}
				dur := cEnd - cStart
				if bestPos == -1 || cEnd > bestClampedEnd || (cEnd == bestClampedEnd && dur > bestSpanDur) {
					bestPos = kPos
					bestClampedEnd = cEnd
					bestSpanDur = dur
				}
			}
			if bestPos == -1 {
				break
			}
			picked[bestPos] = true
			chosen := kids[bestPos]
			markCritical(chosen)
			nextCursor := max(norm[chosen].Timestamp, parentStart)
			if nextCursor >= cursor {
				break
			}
			cursor = nextCursor
		}
	}

	// Pick dominant root tree reaching maxEnd (tie-break longest root subtree duration).
	if len(finalRoots) > 0 {
		domRoot := finalRoots[0]
		for _, r := range finalRoots[1:] {
			if subtreeEnd[r] > subtreeEnd[domRoot] ||
				(subtreeEnd[r] == subtreeEnd[domRoot] && (subtreeEnd[r]-norm[r].Timestamp) > (subtreeEnd[domRoot]-norm[domRoot].Timestamp)) {
				domRoot = r
			}
		}
		markCritical(domRoot)
	}

	for _, idx := range orderedIdx {
		if onCrit[idx] && norm[idx].SpanID != "" {
			wf.CriticalPathSpanIDs = append(wf.CriticalPathSpanIDs, norm[idx].SpanID)
		}
	}

	// Attach matching correlated logs in chronological order.
	for _, lg := range logs {
		if wf.TraceID == "" || lg.TraceID == wf.TraceID {
			wf.Logs = append(wf.Logs, lg)
		}
	}
	sortLogs(wf.Logs)
	return wf
}

// SummarizeTraces aggregates raw spans by trace_id into recent-first TraceSummary items.
func SummarizeTraces(spans []model.SpanRecord, limit int) []TraceSummary {
	if len(spans) == 0 {
		return nil
	}
	grouped := make(map[string][]model.SpanRecord)
	for _, sp := range spans {
		if sp.TraceID == "" {
			continue
		}
		grouped[sp.TraceID] = append(grouped[sp.TraceID], sanitizeSpanClock(sp))
	}

	summaries := make([]TraceSummary, 0, len(grouped))
	for traceID, tSpans := range grouped {
		slices.SortFunc(tSpans, compareSpans)

		byID := make(map[string]struct{}, len(tSpans))
		svcSet := make(map[string]struct{}, 4)
		minStart := tSpans[0].Timestamp
		maxEnd := tSpans[0].EndTimestamp
		errCount := 0

		for _, sp := range tSpans {
			if sp.SpanID != "" {
				byID[sp.SpanID] = struct{}{}
			}
			if sp.Service != "" {
				svcSet[sp.Service] = struct{}{}
			}
			if sp.Timestamp < minStart {
				minStart = sp.Timestamp
			}
			if sp.EndTimestamp > maxEnd {
				maxEnd = sp.EndTimestamp
			}
			if isErrorSpan(sp) {
				errCount++
			}
		}

		root := tSpans[0]
		for _, sp := range tSpans {
			if sp.ParentSpanID == "" {
				root = sp
				break
			}
			if _, ok := byID[sp.ParentSpanID]; !ok {
				root = sp
				break
			}
		}

		svcs := make([]string, 0, len(svcSet))
		for s := range svcSet {
			svcs = append(svcs, s)
		}
		slices.Sort(svcs)

		var durMS float64
		if maxEnd > minStart {
			durMS = float64(maxEnd-minStart) / 1e6
		}
		summaries = append(summaries, TraceSummary{
			TraceID:       traceID,
			RootService:   root.Service,
			RootOperation: root.Operation,
			StartTS:       minStart,
			DurationMS:    durMS,
			SpanCount:     len(tSpans),
			ErrorCount:    errCount,
			Services:      svcs,
		})
	}

	slices.SortFunc(summaries, func(a, b TraceSummary) int {
		if c := cmp.Compare(b.StartTS, a.StartTS); c != 0 {
			return c
		}
		return cmp.Compare(a.TraceID, b.TraceID)
	})

	if limit > 0 && len(summaries) > limit {
		summaries = summaries[:limit]
	}
	return summaries
}

type statAccum struct {
	count  int64
	errors int64
	dursMS []float64
}

func (a *statAccum) add(durNS int64, isErr bool) {
	a.count++
	if isErr {
		a.errors++
	}
	a.dursMS = append(a.dursMS, float64(max(int64(0), durNS))/1e6)
}

func (a *statAccum) percentiles() (p50, p95, p99 float64) {
	if len(a.dursMS) == 0 {
		return 0, 0, 0
	}
	sorted := append([]float64(nil), a.dursMS...)
	slices.Sort(sorted)
	return quantileSorted(sorted, 0.50), quantileSorted(sorted, 0.95), quantileSorted(sorted, 0.99)
}

type edgeKey struct {
	src string
	dst string
}

// BuildServiceTopology derives directed caller->callee service dependencies, call/error counts,
// and p50/p95/p99 latencies from distributed trace spans.
func BuildServiceTopology(spans []model.SpanRecord) *ServiceGraph {
	graph := &ServiceGraph{
		Nodes: []ServiceNode{},
		Edges: []ServiceEdge{},
	}
	if len(spans) == 0 {
		return graph
	}

	nodeStats := make(map[string]*statAccum)
	ensureNode := func(svc string) *statAccum {
		st, ok := nodeStats[svc]
		if !ok {
			st = &statAccum{}
			nodeStats[svc] = st
		}
		return st
	}

	byTrace := make(map[string]map[string]model.SpanRecord)
	hasCrossChild := make(map[string]map[string]bool)

	norm := make([]model.SpanRecord, 0, len(spans))
	for _, raw := range spans {
		sp := sanitizeSpanClock(raw)
		if sp.Service == "" {
			continue
		}
		ensureNode(sp.Service).add(sp.DurationNS, isErrorSpan(sp))
		norm = append(norm, sp)
		if sp.TraceID != "" && sp.SpanID != "" {
			m := byTrace[sp.TraceID]
			if m == nil {
				m = make(map[string]model.SpanRecord)
				byTrace[sp.TraceID] = m
			}
			m[sp.SpanID] = sp
		}
	}

	edgeStats := make(map[edgeKey]*statAccum)
	recordEdge := func(src, dst string, durNS int64, isErr bool) {
		k := edgeKey{src: src, dst: dst}
		st := edgeStats[k]
		if st == nil {
			st = &statAccum{}
			edgeStats[k] = st
		}
		st.add(durNS, isErr)
	}

	for _, sp := range norm {
		if sp.TraceID == "" || sp.ParentSpanID == "" {
			continue
		}
		parent, ok := byTrace[sp.TraceID][sp.ParentSpanID]
		if !ok || parent.Service == "" || parent.Service == sp.Service {
			continue
		}
		if hasCrossChild[sp.TraceID] == nil {
			hasCrossChild[sp.TraceID] = make(map[string]bool)
		}
		hasCrossChild[sp.TraceID][parent.SpanID] = true
		recordEdge(parent.Service, sp.Service, sp.DurationNS, isErrorSpan(sp))
	}

	// Support client spans referencing external uninstrumented dependencies via peer.service.
	for _, sp := range norm {
		peer := strings.TrimSpace(sp.Attrs["peer.service"])
		if peer == "" || peer == sp.Service {
			continue
		}
		if sp.TraceID != "" && hasCrossChild[sp.TraceID][sp.SpanID] {
			continue
		}
		ensureNode(peer)
		recordEdge(sp.Service, peer, sp.DurationNS, isErrorSpan(sp))
	}

	graph.Nodes = make([]ServiceNode, 0, len(nodeStats))
	for svc, st := range nodeStats {
		p50, p95, p99 := st.percentiles()
		graph.Nodes = append(graph.Nodes, ServiceNode{
			Service:   svc,
			SpanCount: st.count,
			Errors:    st.errors,
			P50MS:     p50,
			P95MS:     p95,
			P99MS:     p99,
		})
	}
	slices.SortFunc(graph.Nodes, func(a, b ServiceNode) int {
		return cmp.Compare(a.Service, b.Service)
	})

	graph.Edges = make([]ServiceEdge, 0, len(edgeStats))
	for k, st := range edgeStats {
		p50, p95, p99 := st.percentiles()
		graph.Edges = append(graph.Edges, ServiceEdge{
			Source: k.src,
			Target: k.dst,
			Calls:  st.count,
			Errors: st.errors,
			P50MS:  p50,
			P95MS:  p95,
			P99MS:  p99,
		})
	}
	slices.SortFunc(graph.Edges, func(a, b ServiceEdge) int {
		if c := cmp.Compare(a.Source, b.Source); c != 0 {
			return c
		}
		return cmp.Compare(a.Target, b.Target)
	})
	return graph
}

type redGroupKey struct {
	tenantID  string
	service   string
	operation string
}

type redGroupAccum struct {
	maxTS          int64
	host           string
	calls          uint64
	errors         uint64
	sumMS          float64
	bucketCounts   []uint64
	maxDurNS       int64
	spikeTraceID   string
	spikeSpanID    string
	errTraceID     string
	errSpanID      string
}

// DeriveREDMetrics derives Rate (calls), Errors, and Duration histogram MetricPoints from spans,
// attaching the highest-latency span in each group as the duration histogram exemplar.
func DeriveREDMetrics(spans []model.SpanRecord) []model.MetricPoint {
	if len(spans) == 0 {
		return nil
	}

	groups := make(map[redGroupKey]*redGroupAccum)
	var keys []redGroupKey

	for _, raw := range spans {
		sp := sanitizeSpanClock(raw)
		svc := sp.Service
		if svc == "" {
			svc = "unknown"
		}
		op := sp.Operation
		if op == "" {
			op = "unknown"
		}
		gk := redGroupKey{tenantID: sp.TenantID, service: svc, operation: op}
		acc := groups[gk]
		if acc == nil {
			acc = &redGroupAccum{
				bucketCounts: make([]uint64, len(defaultREDBucketsMS)+1),
				maxDurNS:     -1,
			}
			groups[gk] = acc
			keys = append(keys, gk)
		}

		if sp.Timestamp > acc.maxTS {
			acc.maxTS = sp.Timestamp
		}
		if acc.host == "" && sp.Host != "" {
			acc.host = sp.Host
		}
		acc.calls++
		if isErrorSpan(sp) {
			acc.errors++
			if sp.TraceID != "" {
				acc.errTraceID = sp.TraceID
				acc.errSpanID = sp.SpanID
			}
		}

		durMS := float64(sp.DurationNS) / 1e6
		acc.sumMS += durMS
		placed := false
		for i, bound := range defaultREDBucketsMS {
			if durMS <= bound {
				acc.bucketCounts[i]++
				placed = true
				break
			}
		}
		if !placed {
			acc.bucketCounts[len(defaultREDBucketsMS)]++
		}

		if sp.TraceID != "" && sp.DurationNS >= acc.maxDurNS {
			acc.maxDurNS = sp.DurationNS
			acc.spikeTraceID = sp.TraceID
			acc.spikeSpanID = sp.SpanID
		}
	}

	slices.SortFunc(keys, func(a, b redGroupKey) int {
		if c := cmp.Compare(a.tenantID, b.tenantID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.service, b.service); c != 0 {
			return c
		}
		return cmp.Compare(a.operation, b.operation)
	})

	out := make([]model.MetricPoint, 0, len(keys)*3)
	for _, gk := range keys {
		acc := groups[gk]
		meanMS := 0.0
		if acc.calls > 0 {
			meanMS = acc.sumMS / float64(acc.calls)
		}
		out = append(out,
			model.MetricPoint{
				TenantID:  gk.tenantID,
				Timestamp: acc.maxTS,
				Name:      "trace.span.calls",
				Kind:      model.MetricKindCounter,
				Value:     float64(acc.calls),
				Count:     acc.calls,
				Sum:       float64(acc.calls),
				Service:   gk.service,
				Host:      acc.host,
				Attrs:     map[string]string{"operation": gk.operation},
			},
			model.MetricPoint{
				TenantID:        gk.tenantID,
				Timestamp:       acc.maxTS,
				Name:            "trace.span.errors",
				Kind:            model.MetricKindCounter,
				Value:           float64(acc.errors),
				Count:           acc.errors,
				Sum:             float64(acc.errors),
				Service:         gk.service,
				Host:            acc.host,
				Attrs:           map[string]string{"operation": gk.operation},
				ExemplarTraceID: acc.errTraceID,
				ExemplarSpanID:  acc.errSpanID,
			},
			model.MetricPoint{
				TenantID:        gk.tenantID,
				Timestamp:       acc.maxTS,
				Name:            "trace.span.duration_ms",
				Kind:            model.MetricKindHistogram,
				Value:           meanMS,
				Count:           acc.calls,
				Sum:             acc.sumMS,
				Buckets:         append([]float64(nil), defaultREDBucketsMS...),
				BucketCounts:    acc.bucketCounts,
				Service:         gk.service,
				Host:            acc.host,
				Attrs:           map[string]string{"operation": gk.operation},
				ExemplarTraceID: acc.spikeTraceID,
				ExemplarSpanID:  acc.spikeSpanID,
			},
		)
	}
	return out
}

func sanitizeSpanClock(sp model.SpanRecord) model.SpanRecord {
	if sp.EndTimestamp == 0 && sp.DurationNS > 0 {
		sp.EndTimestamp = sp.Timestamp + sp.DurationNS
	}
	if sp.EndTimestamp < sp.Timestamp {
		sp.EndTimestamp = sp.Timestamp
	}
	sp.DurationNS = sp.EndTimestamp - sp.Timestamp
	return sp
}

func isErrorSpan(sp model.SpanRecord) bool {
	if strings.EqualFold(sp.StatusCode, "ERROR") {
		return true
	}
	if sp.Attrs != nil {
		for _, k := range []string{"http.status_code", "http.response.status_code"} {
			if codeStr := sp.Attrs[k]; codeStr != "" {
				if code, err := strconv.Atoi(codeStr); err == nil && code >= 500 {
					return true
				}
			}
		}
	}
	return false
}

func compareSpans(a, b model.SpanRecord) int {
	if c := cmp.Compare(a.Timestamp, b.Timestamp); c != 0 {
		return c
	}
	return cmp.Compare(a.SpanID, b.SpanID)
}

func sortLogs(logs []model.LogRecord) {
	slices.SortFunc(logs, func(a, b model.LogRecord) int {
		if c := cmp.Compare(a.Timestamp, b.Timestamp); c != 0 {
			return c
		}
		return cmp.Compare(a.Seq, b.Seq)
	})
}

func quantileSorted(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	pos := q * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}
