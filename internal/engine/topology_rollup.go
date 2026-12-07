package engine

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/traces"
)

const (
	topoBucketDurNS         = int64(5 * time.Minute)
	topoMaxBucketsPerTenant = 2048 // >7 days at 5-minute resolution
	topoMaxSpanCache        = 32768
	topoMaxOrphans          = 4096
	topoMaxOrphansPerParent = 256
	topoMaxNodesPerBucket   = 2048
	topoMaxEdgesPerBucket   = 8192
	topoMaxDBHintsPerBucket = 1024
	topoMaxTenants          = 4096
	topoExactSampleCap      = 64
)

var topoHistBoundsMS = [23]float64{
	0.5, 1, 2, 5, 10, 20, 35, 50, 75, 100, 150, 250,
	400, 600, 1000, 1500, 2500, 5000, 10000, 20000, 40000, 60000, 120000,
}

// SpanDatastoreHint captures datastore metadata observed on spans for a service so Command Center
// can resolve explicit db_host mappings and datastore edges without scanning cold Parquet spans.
type SpanDatastoreHint struct {
	Service     string
	DBHost      string
	ServerAddr  string
	NetPeerName string
	DBName      string
	DBSystem    string
}

type topoEdgeKey struct {
	src string
	dst string
}

type traceSpanKey struct {
	traceID string
	spanID  string
}

type topoSpanRef struct {
	service       string
	hasCrossChild bool
}

type topoOrphanChild struct {
	service  string
	durNS    int64
	isErr    bool
	bucketTS int64
}

type topoStat struct {
	count  int64
	errors int64
	hist   [len(topoHistBoundsMS) + 1]int64
	maxMS  float64
	exact  []float64 // populated only while count <= topoExactSampleCap
	capped bool
}

func (s *topoStat) add(durNS int64, isErr bool) {
	s.count++
	if isErr {
		s.errors++
	}
	if durNS < 0 {
		durNS = 0
	}
	ms := float64(durNS) / 1e6
	if ms > s.maxMS {
		s.maxMS = ms
	}
	bIdx := len(topoHistBoundsMS)
	for i, bound := range topoHistBoundsMS {
		if ms <= bound {
			bIdx = i
			break
		}
	}
	s.hist[bIdx]++
	if !s.capped {
		if len(s.exact) < topoExactSampleCap {
			s.exact = append(s.exact, ms)
		} else {
			s.capped = true
			s.exact = nil
		}
	}
}

func (s *topoStat) merge(other *topoStat) {
	s.count += other.count
	s.errors += other.errors
	if other.maxMS > s.maxMS {
		s.maxMS = other.maxMS
	}
	for i := range s.hist {
		s.hist[i] += other.hist[i]
	}
	if s.capped || other.capped || len(s.exact)+len(other.exact) > topoExactSampleCap {
		s.capped = true
		s.exact = nil
	} else {
		s.exact = append(s.exact, other.exact...)
	}
}

func (s *topoStat) percentiles() (p50, p95, p99 float64) {
	if s.count == 0 {
		return 0, 0, 0
	}
	if !s.capped && len(s.exact) > 0 {
		sorted := append([]float64(nil), s.exact...)
		slices.Sort(sorted)
		return topoQuantileSorted(sorted, 0.50), topoQuantileSorted(sorted, 0.95), topoQuantileSorted(sorted, 0.99)
	}
	return s.histQuantile(0.50), s.histQuantile(0.95), s.histQuantile(0.99)
}

func (s *topoStat) histQuantile(q float64) float64 {
	if s.count == 0 {
		return 0
	}
	target := q * float64(s.count)
	var cum int64
	var prevBound float64
	for i, cnt := range s.hist {
		if cnt == 0 {
			if i < len(topoHistBoundsMS) {
				prevBound = topoHistBoundsMS[i]
			}
			continue
		}
		nextCum := cum + cnt
		var upper float64
		if i < len(topoHistBoundsMS) {
			upper = topoHistBoundsMS[i]
		} else {
			upper = max(s.maxMS, prevBound)
		}
		if float64(nextCum) >= target {
			frac := (target - float64(cum)) / float64(cnt)
			if frac < 0 {
				frac = 0
			}
			if frac > 1 {
				frac = 1
			}
			return prevBound + frac*(upper-prevBound)
		}
		cum = nextCum
		prevBound = upper
	}
	return s.maxMS
}

func topoQuantileSorted(sorted []float64, q float64) float64 {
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

type topoBucket struct {
	nodes   map[string]*topoStat
	edges   map[topoEdgeKey]*topoStat
	dbHints map[SpanDatastoreHint]struct{}
}

func newTopoBucket() *topoBucket {
	return &topoBucket{
		nodes: make(map[string]*topoStat, 8),
		edges: make(map[topoEdgeKey]*topoStat, 8),
	}
}

func (b *topoBucket) ensureNode(svc string) *topoStat {
	st := b.nodes[svc]
	if st == nil {
		if len(b.nodes) >= topoMaxNodesPerBucket {
			return nil
		}
		st = &topoStat{}
		b.nodes[svc] = st
	}
	return st
}

func (b *topoBucket) recordEdge(src, dst string, durNS int64, isErr bool) {
	k := topoEdgeKey{src: src, dst: dst}
	st := b.edges[k]
	if st == nil {
		if len(b.edges) >= topoMaxEdgesPerBucket {
			return
		}
		st = &topoStat{}
		b.edges[k] = st
	}
	st.add(durNS, isErr)
}

type tenantTopoState struct {
	hydrateMu    sync.Mutex
	mu           sync.RWMutex
	hydrated     bool
	firstLiveSeq uint64
	buckets      map[int64]*topoBucket
	spanCache    map[traceSpanKey]*topoSpanRef
	spanRing     []traceSpanKey
	spanRingPos  int
	orphans      map[traceSpanKey][]topoOrphanChild
}

func newTenantTopoState() *tenantTopoState {
	return &tenantTopoState{
		buckets:   make(map[int64]*topoBucket, 16),
		spanCache: make(map[traceSpanKey]*topoSpanRef, 256),
		orphans:   make(map[traceSpanKey][]topoOrphanChild, 32),
	}
}

func (ts *tenantTopoState) getOrCreateBucketLocked(bTS int64) *topoBucket {
	b := ts.buckets[bTS]
	if b != nil {
		return b
	}
	if len(ts.buckets) >= topoMaxBucketsPerTenant {
		var oldest int64
		first := true
		for k := range ts.buckets {
			if first || k < oldest {
				oldest = k
				first = false
			}
		}
		if !first {
			delete(ts.buckets, oldest)
		}
	}
	b = newTopoBucket()
	ts.buckets[bTS] = b
	return b
}

func (ts *tenantTopoState) putSpanRefLocked(key traceSpanKey, ref *topoSpanRef) {
	if _, exists := ts.spanCache[key]; !exists {
		if len(ts.spanRing) < topoMaxSpanCache {
			ts.spanRing = append(ts.spanRing, key)
		} else {
			old := ts.spanRing[ts.spanRingPos]
			delete(ts.spanCache, old)
			ts.spanRing[ts.spanRingPos] = key
			ts.spanRingPos = (ts.spanRingPos + 1) % topoMaxSpanCache
		}
	}
	ts.spanCache[key] = ref
}

func (ts *tenantTopoState) observeSpans(spans []model.SpanRecord, isLive bool) {
	if len(spans) == 0 {
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()

	type peerCandidate struct {
		key      traceSpanKey
		service  string
		peer     string
		durNS    int64
		isErr    bool
		bucketTS int64
	}
	var peerCands []peerCandidate

	for i := range spans {
		sp := spans[i]
		if isLive && sp.Seq > 0 && (ts.firstLiveSeq == 0 || sp.Seq < ts.firstLiveSeq) {
			ts.firstLiveSeq = sp.Seq
		}
		if sp.Service == "" {
			continue
		}
		durNS := sp.DurationNS
		if sp.EndTimestamp > sp.Timestamp {
			durNS = sp.EndTimestamp - sp.Timestamp
		} else if durNS < 0 {
			durNS = 0
		}
		isErr := isSpanError(sp)
		bTS := topoBucketStart(sp.Timestamp)
		b := ts.getOrCreateBucketLocked(bTS)

		if nodeSt := b.ensureNode(sp.Service); nodeSt != nil {
			nodeSt.add(durNS, isErr)
		}

		// Capture lightweight datastore hints for Command Center graph/toxic BFS.
		if len(sp.Attrs) > 0 {
			dbHost := strings.TrimSpace(sp.Attrs["db.host"])
			srvAddr := strings.TrimSpace(sp.Attrs["server.address"])
			netPeer := strings.TrimSpace(sp.Attrs["net.peer.name"])
			dbName := strings.TrimSpace(sp.Attrs["db.name"])
			dbSys := strings.TrimSpace(sp.Attrs["db.system"])
			if dbHost != "" || srvAddr != "" || netPeer != "" || dbName != "" || dbSys != "" {
				if b.dbHints == nil {
					b.dbHints = make(map[SpanDatastoreHint]struct{}, 4)
				}
				hint := SpanDatastoreHint{
					Service:     sp.Service,
					DBHost:      dbHost,
					ServerAddr:  srvAddr,
					NetPeerName: netPeer,
					DBName:      dbName,
					DBSystem:    dbSys,
				}
				if _, exists := b.dbHints[hint]; exists || len(b.dbHints) < topoMaxDBHintsPerBucket {
					b.dbHints[hint] = struct{}{}
				}
			}
		}

		var ref *topoSpanRef
		if sp.TraceID != "" && sp.SpanID != "" {
			k := traceSpanKey{traceID: sp.TraceID, spanID: sp.SpanID}
			ref = &topoSpanRef{service: sp.Service}
			ts.putSpanRefLocked(k, ref)

			// Resolve any orphan child spans that arrived before this parent span.
			if waiting, ok := ts.orphans[k]; ok {
				delete(ts.orphans, k)
				for _, ch := range waiting {
					if ch.service != "" && ch.service != sp.Service {
						ref.hasCrossChild = true
						ts.getOrCreateBucketLocked(ch.bucketTS).recordEdge(sp.Service, ch.service, ch.durNS, ch.isErr)
					}
				}
			}
		}

		if sp.TraceID != "" && sp.ParentSpanID != "" && sp.ParentSpanID != sp.SpanID {
			pk := traceSpanKey{traceID: sp.TraceID, spanID: sp.ParentSpanID}
			if parentRef, ok := ts.spanCache[pk]; ok {
				if parentRef.service != "" && parentRef.service != sp.Service {
					parentRef.hasCrossChild = true
					b.recordEdge(parentRef.service, sp.Service, durNS, isErr)
				}
			} else {
				if len(ts.orphans) >= topoMaxOrphans {
					clear(ts.orphans)
				}
				if len(ts.orphans[pk]) < topoMaxOrphansPerParent {
					ts.orphans[pk] = append(ts.orphans[pk], topoOrphanChild{
						service:  sp.Service,
						durNS:    durNS,
						isErr:    isErr,
						bucketTS: bTS,
					})
				}
			}
		}

		if len(sp.Attrs) > 0 {
			if peer := strings.TrimSpace(sp.Attrs["peer.service"]); peer != "" && peer != sp.Service {
				peerCands = append(peerCands, peerCandidate{
					key:      traceSpanKey{traceID: sp.TraceID, spanID: sp.SpanID},
					service:  sp.Service,
					peer:     peer,
					durNS:    durNS,
					isErr:    isErr,
					bucketTS: bTS,
				})
			}
		}
	}

	// Pass 2: emit peer.service edges for client spans without an instrumented cross-service child.
	for _, pc := range peerCands {
		if pc.key.traceID != "" && pc.key.spanID != "" {
			if ref, ok := ts.spanCache[pc.key]; ok && ref.hasCrossChild {
				continue
			}
		}
		b := ts.getOrCreateBucketLocked(pc.bucketTS)
		b.ensureNode(pc.peer)
		b.recordEdge(pc.service, pc.peer, pc.durNS, pc.isErr)
	}
}

func (ts *tenantTopoState) query(sinceNS, untilNS int64) (*traces.ServiceGraph, []SpanDatastoreHint) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()

	graph := &traces.ServiceGraph{
		Nodes: []traces.ServiceNode{},
		Edges: []traces.ServiceEdge{},
	}
	if len(ts.buckets) == 0 {
		return graph, nil
	}

	nodeMerged := make(map[string]*topoStat, 16)
	edgeMerged := make(map[topoEdgeKey]*topoStat, 16)
	var hintSet map[SpanDatastoreHint]struct{}

	for bTS, b := range ts.buckets {
		if bTS+topoBucketDurNS <= sinceNS || bTS > untilNS {
			continue
		}
		for svc, st := range b.nodes {
			acc := nodeMerged[svc]
			if acc == nil {
				acc = &topoStat{}
				nodeMerged[svc] = acc
			}
			acc.merge(st)
		}
		for ek, st := range b.edges {
			acc := edgeMerged[ek]
			if acc == nil {
				acc = &topoStat{}
				edgeMerged[ek] = acc
			}
			acc.merge(st)
		}
		if len(b.dbHints) > 0 {
			if hintSet == nil {
				hintSet = make(map[SpanDatastoreHint]struct{}, len(b.dbHints))
			}
			for h := range b.dbHints {
				hintSet[h] = struct{}{}
			}
		}
	}

	graph.Nodes = make([]traces.ServiceNode, 0, len(nodeMerged))
	for svc, st := range nodeMerged {
		p50, p95, p99 := st.percentiles()
		graph.Nodes = append(graph.Nodes, traces.ServiceNode{
			Service:   svc,
			SpanCount: st.count,
			Errors:    st.errors,
			P50MS:     p50,
			P95MS:     p95,
			P99MS:     p99,
		})
	}
	slices.SortFunc(graph.Nodes, func(a, b traces.ServiceNode) int {
		return cmp.Compare(a.Service, b.Service)
	})

	graph.Edges = make([]traces.ServiceEdge, 0, len(edgeMerged))
	for ek, st := range edgeMerged {
		p50, p95, p99 := st.percentiles()
		graph.Edges = append(graph.Edges, traces.ServiceEdge{
			Source: ek.src,
			Target: ek.dst,
			Calls:  st.count,
			Errors: st.errors,
			P50MS:  p50,
			P95MS:  p95,
			P99MS:  p99,
		})
	}
	slices.SortFunc(graph.Edges, func(a, b traces.ServiceEdge) int {
		if c := cmp.Compare(a.Source, b.Source); c != 0 {
			return c
		}
		return cmp.Compare(a.Target, b.Target)
	})

	var hints []SpanDatastoreHint
	if len(hintSet) > 0 {
		hints = make([]SpanDatastoreHint, 0, len(hintSet))
		for h := range hintSet {
			hints = append(hints, h)
		}
	}
	return graph, hints
}

// topologyRollup maintains per-tenant streaming service topology & RED histograms updated on span ingest.
type topologyRollup struct {
	mu      sync.RWMutex
	tenants map[string]*tenantTopoState
}

func newTopologyRollup() *topologyRollup {
	return &topologyRollup{
		tenants: make(map[string]*tenantTopoState, 8),
	}
}

func (r *topologyRollup) tenantState(tenantID string) *tenantTopoState {
	r.mu.RLock()
	ts := r.tenants[tenantID]
	r.mu.RUnlock()
	if ts != nil {
		return ts
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ts = r.tenants[tenantID]; ts != nil {
		return ts
	}
	if len(r.tenants) >= topoMaxTenants {
		for k := range r.tenants {
			delete(r.tenants, k)
			break
		}
	}
	ts = newTenantTopoState()
	r.tenants[tenantID] = ts
	return ts
}

func (r *topologyRollup) ObserveSpans(tenantID string, spans []model.SpanRecord) {
	if r == nil || tenantID == "" || len(spans) == 0 {
		return
	}
	r.tenantState(tenantID).observeSpans(spans, true)
}

func (r *topologyRollup) PurgeTenant(tenantID string) {
	if r == nil || tenantID == "" {
		return
	}
	r.mu.Lock()
	delete(r.tenants, tenantID)
	r.mu.Unlock()
}

func topoBucketStart(ts int64) int64 {
	if ts >= 0 {
		return (ts / topoBucketDurNS) * topoBucketDurNS
	}
	return ((ts - topoBucketDurNS + 1) / topoBucketDurNS) * topoBucketDurNS
}

func isSpanError(sp model.SpanRecord) bool {
	if strings.EqualFold(sp.StatusCode, "ERROR") {
		return true
	}
	if len(sp.Attrs) > 0 {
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
