package metrics

import (
	"cmp"
	"container/list"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	defaultMaxSeries = 10_000

	tier10sNS = int64(10 * time.Second)
	tier1mNS  = int64(time.Minute)
	tier1hNS  = int64(time.Hour)

	maxBuckets10s = 720  // 2 hours at 10s resolution
	maxBuckets1m  = 1440 // 24 hours at 1m resolution
	maxBuckets1h  = 2160 // 90 days at 1h resolution
	maxRawSamples = 256
	maxExemplars  = 64

	tier10sWindowNS = int64(maxBuckets10s) * tier10sNS
	tier1mWindowNS  = int64(maxBuckets1m) * tier1mNS
)

// BucketPoint represents an aggregated time-series bucket with an optional latency-spike exemplar.
type BucketPoint struct {
	Timestamp       int64   `json:"timestamp"`
	Value           float64 `json:"value"`
	Min             float64 `json:"min"`
	Max             float64 `json:"max"`
	Sum             float64 `json:"sum"`
	Count           uint64  `json:"count"`
	ExemplarTraceID string  `json:"exemplar_trace_id,omitempty"`
	ExemplarSpanID  string  `json:"exemplar_span_id,omitempty"`
}

// SeriesResult holds a rolled-up metric series scoped to a single label set.
type SeriesResult struct {
	Name    string            `json:"name"`
	Kind    string            `json:"kind"`
	Service string            `json:"service,omitempty"`
	Host    string            `json:"host,omitempty"`
	Attrs   map[string]string `json:"attrs,omitempty"`
	Points  []BucketPoint     `json:"points"`
}

// ExemplarSample records a trace exemplar inside the per-series exemplar ring.
type ExemplarSample struct {
	Timestamp int64   `json:"timestamp"`
	Value     float64 `json:"value"`
	TraceID   string  `json:"trace_id"`
	SpanID    string  `json:"span_id"`
}

type bucketAccum struct {
	ts              int64
	min             float64
	max             float64
	sum             float64
	count           uint64
	lastTS          int64
	lastVal         float64
	exemplarWeight  float64
	exemplarTraceID string
	exemplarSpanID  string
}

func (b *bucketAccum) mergeSample(sampleTS int64, val, sum float64, count uint64, exTrace, exSpan string, exWeight float64) {
	if count == 0 {
		count = 1
	}
	if b.count == 0 {
		b.min = val
		b.max = val
		b.lastTS = sampleTS
		b.lastVal = val
	} else {
		if val < b.min {
			b.min = val
		}
		if val > b.max {
			b.max = val
		}
		if sampleTS >= b.lastTS {
			b.lastTS = sampleTS
			b.lastVal = val
		}
	}
	b.sum += sum
	b.count += count

	if exTrace != "" && (b.exemplarTraceID == "" || exWeight >= b.exemplarWeight) {
		b.exemplarTraceID = exTrace
		b.exemplarSpanID = exSpan
		b.exemplarWeight = exWeight
	}
}

func (b *bucketAccum) mergeBucket(other *bucketAccum) {
	if other == nil || other.count == 0 {
		return
	}
	if b.count == 0 {
		b.min = other.min
		b.max = other.max
		b.lastTS = other.lastTS
		b.lastVal = other.lastVal
	} else {
		if other.min < b.min {
			b.min = other.min
		}
		if other.max > b.max {
			b.max = other.max
		}
		if other.lastTS >= b.lastTS {
			b.lastTS = other.lastTS
			b.lastVal = other.lastVal
		}
	}
	b.sum += other.sum
	b.count += other.count

	if other.exemplarTraceID != "" && (b.exemplarTraceID == "" || other.exemplarWeight >= b.exemplarWeight) {
		b.exemplarTraceID = other.exemplarTraceID
		b.exemplarSpanID = other.exemplarSpanID
		b.exemplarWeight = other.exemplarWeight
	}
}

func (b *bucketAccum) toPoint(kind string) BucketPoint {
	var val float64
	switch kind {
	case model.MetricKindCounter:
		val = b.sum
	case model.MetricKindHistogram:
		if b.count > 0 {
			val = b.sum / float64(b.count)
		}
	default:
		val = b.lastVal
	}
	return BucketPoint{
		Timestamp:       b.ts,
		Value:           val,
		Min:             b.min,
		Max:             b.max,
		Sum:             b.sum,
		Count:           b.count,
		ExemplarTraceID: b.exemplarTraceID,
		ExemplarSpanID:  b.exemplarSpanID,
	}
}

type seriesKey struct {
	tenantID string
	name     string
	kind     string
	service  string
	host     string
	attrsKey string
}

type seriesState struct {
	key        seriesKey
	attrs      map[string]string
	lastTouch  uint64
	tenantElem *list.Element
	globalElem *list.Element
	tier10s    map[int64]*bucketAccum
	tier1m     map[int64]*bucketAccum
	tier1h     map[int64]*bucketAccum
	rawRing    []model.MetricPoint
	rawHead    int
	exemplars  []ExemplarSample
	exHead     int
}

// Aggregator maintains bounded in-memory multi-resolution (10s, 1m, 1h) metric rollups
// and trace exemplars partitioned strictly by tenant_id.
type Aggregator struct {
	mu          sync.RWMutex
	maxSeries   int
	clockSeq    uint64
	totalSeries int
	byTenant    map[string]map[seriesKey]*seriesState
	tenantLRU   map[string]*list.List
	globalLRU   *list.List
}

// NewAggregator constructs a bounded metrics rollup aggregator.
func NewAggregator(maxSeries int) *Aggregator {
	if maxSeries <= 0 {
		maxSeries = defaultMaxSeries
	}
	return &Aggregator{
		maxSeries: maxSeries,
		byTenant:  make(map[string]map[seriesKey]*seriesState),
		tenantLRU: make(map[string]*list.List),
		globalLRU: list.New(),
	}
}

// Record ingests normalized MetricPoints into the tenant's 10s, 1m, and 1h rollup tiers.
func (a *Aggregator) Record(tenantID string, pts []model.MetricPoint) {
	if tenantID == "" || len(pts) == 0 {
		return
	}
	nowNS := time.Now().UnixNano()

	a.mu.Lock()
	defer a.mu.Unlock()

	for _, pt := range pts {
		if pt.Name == "" {
			continue
		}
		ts := pt.Timestamp
		if ts <= 0 {
			ts = nowNS
		}
		kind := pt.Kind
		if kind == "" {
			kind = model.MetricKindGauge
		}

		sk := seriesKey{
			tenantID: tenantID,
			name:     pt.Name,
			kind:     kind,
			service:  pt.Service,
			host:     pt.Host,
			attrsKey: canonicalAttrs(pt.Attrs),
		}

		tenantSeries := a.byTenant[tenantID]
		var st *seriesState
		if tenantSeries != nil {
			st = tenantSeries[sk]
		}
		if st == nil {
			if tenantSeries == nil {
				tenantSeries = make(map[seriesKey]*seriesState)
				a.byTenant[tenantID] = tenantSeries
			}
			tlru := a.tenantLRU[tenantID]
			if tlru == nil {
				tlru = list.New()
				a.tenantLRU[tenantID] = tlru
			}
			for len(tenantSeries) >= a.maxSeries {
				a.evictOldestForTenantLocked(tenantID)
			}
			for a.totalSeries >= a.maxSeries*32 && a.globalLRU.Len() > 0 {
				a.evictOldestForTenantLocked("")
			}
			st = &seriesState{
				key:     sk,
				attrs:   cloneAttrs(pt.Attrs),
				tier10s: make(map[int64]*bucketAccum),
				tier1m:  make(map[int64]*bucketAccum),
				tier1h:  make(map[int64]*bucketAccum),
			}
			st.tenantElem = tlru.PushFront(st)
			st.globalElem = a.globalLRU.PushFront(st)
			tenantSeries[sk] = st
			a.totalSeries++
		} else {
			if tlru := a.tenantLRU[tenantID]; tlru != nil && st.tenantElem != nil {
				tlru.MoveToFront(st.tenantElem)
			}
			if st.globalElem != nil {
				a.globalLRU.MoveToFront(st.globalElem)
			}
		}
		a.clockSeq++
		st.lastTouch = a.clockSeq

		cnt := pt.Count
		sum := pt.Sum
		val := pt.Value
		switch kind {
		case model.MetricKindHistogram:
			if cnt == 0 {
				cnt = 1
			}
			if sum == 0 && val != 0 {
				sum = val * float64(cnt)
			}
			if val == 0 && cnt > 0 {
				val = sum / float64(cnt)
			}
		default:
			cnt = 1
			sum = val
		}

		updateTier(st.tier10s, (ts/tier10sNS)*tier10sNS, maxBuckets10s, ts, val, sum, cnt, pt.ExemplarTraceID, pt.ExemplarSpanID, val)
		updateTier(st.tier1m, (ts/tier1mNS)*tier1mNS, maxBuckets1m, ts, val, sum, cnt, pt.ExemplarTraceID, pt.ExemplarSpanID, val)
		updateTier(st.tier1h, (ts/tier1hNS)*tier1hNS, maxBuckets1h, ts, val, sum, cnt, pt.ExemplarTraceID, pt.ExemplarSpanID, val)

		rawCopy := pt
		rawCopy.TenantID = tenantID
		rawCopy.Timestamp = ts
		rawCopy.Kind = kind
		rawCopy.Value = val
		rawCopy.Count = cnt
		rawCopy.Sum = sum
		if len(st.rawRing) < maxRawSamples {
			st.rawRing = append(st.rawRing, rawCopy)
		} else {
			st.rawRing[st.rawHead] = rawCopy
			st.rawHead = (st.rawHead + 1) % maxRawSamples
		}

		if pt.ExemplarTraceID != "" {
			ex := ExemplarSample{
				Timestamp: ts,
				Value:     val,
				TraceID:   pt.ExemplarTraceID,
				SpanID:    pt.ExemplarSpanID,
			}
			if len(st.exemplars) < maxExemplars {
				st.exemplars = append(st.exemplars, ex)
			} else {
				st.exemplars[st.exHead] = ex
				st.exHead = (st.exHead + 1) % maxExemplars
			}
		}
	}
}

// TenantMetricStats summarizes bounded metric series cardinality and observed services/hosts for a tenant.
type TenantMetricStats struct {
	ActiveSeries int
	MetricNames  int
	Services     map[string]struct{}
	Hosts        map[string]struct{}
}

// ListNames returns all sorted metric names recorded for tenantID.
func (a *Aggregator) ListNames(tenantID string) []string {
	if tenantID == "" {
		return nil
	}
	a.mu.RLock()
	nameSet := make(map[string]struct{})
	for sk := range a.byTenant[tenantID] {
		nameSet[sk.name] = struct{}{}
	}
	a.mu.RUnlock()

	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// TenantStats returns active series count, distinct metric names, and observed services/hosts for tenantID.
func (a *Aggregator) TenantStats(tenantID string) TenantMetricStats {
	out := TenantMetricStats{
		Services: make(map[string]struct{}),
		Hosts:    make(map[string]struct{}),
	}
	if a == nil || tenantID == "" {
		return out
	}
	nameSet := make(map[string]struct{})
	a.mu.RLock()
	for sk := range a.byTenant[tenantID] {
		out.ActiveSeries++
		if sk.name != "" {
			nameSet[sk.name] = struct{}{}
		}
		if svc := strings.ToLower(strings.TrimSpace(sk.service)); svc != "" && svc != "ci-scanner" {
			out.Services[svc] = struct{}{}
		}
		if h := strings.ToLower(strings.TrimSpace(sk.host)); h != "" {
			out.Hosts[h] = struct{}{}
		}
	}
	a.mu.RUnlock()
	out.MetricNames = len(nameSet)
	return out
}

// QuerySeries returns bucketed time-series points for (tenantID, name) in [startNS, endNS],
// preserving latency-spike ExemplarTraceID and ExemplarSpanID across rollups.
func (a *Aggregator) QuerySeries(tenantID, name string, startNS, endNS int64, step time.Duration) []SeriesResult {
	if tenantID == "" || name == "" || endNS < startNS {
		return nil
	}
	stepNS := int64(step)
	if stepNS <= 0 {
		span := endNS - startNS
		switch {
		case span <= int64(time.Hour):
			stepNS = tier10sNS
		case span <= int64(24*time.Hour):
			stepNS = tier1mNS
		default:
			stepNS = tier1hNS
		}
	}

	a.mu.RLock()
	defer a.mu.RUnlock()

	var results []SeriesResult
	for sk, st := range a.byTenant[tenantID] {
		if sk.name != name {
			continue
		}
		pts := querySeriesBuckets(st, startNS, endNS, stepNS)
		if len(pts) == 0 {
			continue
		}
		results = append(results, SeriesResult{
			Name:    sk.name,
			Kind:    sk.kind,
			Service: sk.service,
			Host:    sk.host,
			Attrs:   cloneAttrs(st.attrs),
			Points:  pts,
		})
	}

	slices.SortFunc(results, func(x, y SeriesResult) int {
		if c := cmp.Compare(x.Service, y.Service); c != 0 {
			return c
		}
		if c := cmp.Compare(x.Host, y.Host); c != 0 {
			return c
		}
		return cmp.Compare(canonicalAttrs(x.Attrs), canonicalAttrs(y.Attrs))
	})
	return results
}

func selectRollupTier(st *seriesState, startNS, endNS, stepNS int64) (map[int64]*bucketAccum, int64) {
	span := endNS - startNS
	var srcTier map[int64]*bucketAccum
	var tierWidth int64

	switch {
	case stepNS >= tier1hNS:
		if stepNS%tier1hNS == 0 || span > tier1mWindowNS {
			srcTier, tierWidth = st.tier1h, tier1hNS
		} else if stepNS%tier1mNS == 0 || span > tier10sWindowNS {
			srcTier, tierWidth = st.tier1m, tier1mNS
		} else {
			srcTier, tierWidth = st.tier10s, tier10sNS
		}
	case stepNS >= tier1mNS:
		if span > tier1mWindowNS {
			srcTier, tierWidth = st.tier1h, tier1hNS
		} else if stepNS%tier1mNS == 0 || span > tier10sWindowNS {
			srcTier, tierWidth = st.tier1m, tier1mNS
		} else {
			srcTier, tierWidth = st.tier10s, tier10sNS
		}
	default:
		if span > tier1mWindowNS {
			srcTier, tierWidth = st.tier1h, tier1hNS
		} else if span > tier10sWindowNS {
			srcTier, tierWidth = st.tier1m, tier1mNS
		} else {
			srcTier, tierWidth = st.tier10s, tier10sNS
		}
	}

	// If a finer tier has already rolled over past startNS, promote to a coarser tier that retains older history.
	if tierWidth == tier10sNS && len(st.tier10s) >= maxBuckets10s && startNS < oldestTierTS(st.tier10s) {
		srcTier, tierWidth = st.tier1m, tier1mNS
	}
	if tierWidth == tier1mNS && len(st.tier1m) >= maxBuckets1m && startNS < oldestTierTS(st.tier1m) {
		srcTier, tierWidth = st.tier1h, tier1hNS
	}
	return srcTier, tierWidth
}

func oldestTierTS(tier map[int64]*bucketAccum) int64 {
	var oldest int64
	first := true
	for k := range tier {
		if first || k < oldest {
			oldest = k
			first = false
		}
	}
	return oldest
}

func querySeriesBuckets(st *seriesState, startNS, endNS, stepNS int64) []BucketPoint {
	merged := make(map[int64]*bucketAccum)
	span := endNS - startNS

	if stepNS < tier10sNS && span <= tier10sWindowNS && len(st.rawRing) > 0 {
		for _, pt := range st.rawRing {
			if pt.Timestamp < startNS || pt.Timestamp > endNS {
				continue
			}
			bTS := (pt.Timestamp / stepNS) * stepNS
			dst := merged[bTS]
			if dst == nil {
				dst = &bucketAccum{ts: bTS}
				merged[bTS] = dst
			}
			dst.mergeSample(pt.Timestamp, pt.Value, pt.Sum, pt.Count, pt.ExemplarTraceID, pt.ExemplarSpanID, pt.Value)
		}
	} else {
		srcTier, tierWidth := selectRollupTier(st, startNS, endNS, stepNS)

		alignedStart := (startNS / tierWidth) * tierWidth
		for bTS, b := range srcTier {
			if bTS+tierWidth <= startNS || bTS > endNS || bTS < alignedStart {
				continue
			}
			targetTS := (bTS / stepNS) * stepNS
			dst := merged[targetTS]
			if dst == nil {
				dst = &bucketAccum{ts: targetTS}
				merged[targetTS] = dst
			}
			dst.mergeBucket(b)
		}
	}

	if len(merged) == 0 {
		return nil
	}
	out := make([]BucketPoint, 0, len(merged))
	for _, b := range merged {
		out = append(out, b.toPoint(st.key.kind))
	}
	slices.SortFunc(out, func(a, b BucketPoint) int {
		return cmp.Compare(a.Timestamp, b.Timestamp)
	})
	return out
}

func updateTier(
	tier map[int64]*bucketAccum,
	bucketTS int64,
	maxBuckets int,
	sampleTS int64,
	val, sum float64,
	cnt uint64,
	exTrace, exSpan string,
	exWeight float64,
) {
	b := tier[bucketTS]
	if b == nil {
		if len(tier) >= maxBuckets {
			var oldestTS int64
			first := true
			for k := range tier {
				if first || k < oldestTS {
					oldestTS = k
					first = false
				}
			}
			if !first {
				delete(tier, oldestTS)
			}
		}
		b = &bucketAccum{ts: bucketTS}
		tier[bucketTS] = b
	}
	b.mergeSample(sampleTS, val, sum, cnt, exTrace, exSpan, exWeight)
}

func (a *Aggregator) evictOldestForTenantLocked(tenantID string) {
	var victim *seriesState
	if tenantID != "" {
		if tlru := a.tenantLRU[tenantID]; tlru != nil {
			if back := tlru.Back(); back != nil {
				victim = back.Value.(*seriesState)
			}
		}
	} else if a.globalLRU != nil {
		if back := a.globalLRU.Back(); back != nil {
			victim = back.Value.(*seriesState)
		}
	}
	if victim == nil {
		return
	}
	tID := victim.key.tenantID
	if tenantSeries := a.byTenant[tID]; tenantSeries != nil {
		delete(tenantSeries, victim.key)
		if len(tenantSeries) == 0 {
			delete(a.byTenant, tID)
		}
	}
	if tlru := a.tenantLRU[tID]; tlru != nil && victim.tenantElem != nil {
		tlru.Remove(victim.tenantElem)
		if tlru.Len() == 0 {
			delete(a.tenantLRU, tID)
		}
	}
	if a.globalLRU != nil && victim.globalElem != nil {
		a.globalLRU.Remove(victim.globalElem)
	}
	victim.tenantElem = nil
	victim.globalElem = nil
	if a.totalSeries > 0 {
		a.totalSeries--
	}
}

func canonicalAttrs(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('\x00')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(m[k])
	}
	return b.String()
}

func cloneAttrs(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}
