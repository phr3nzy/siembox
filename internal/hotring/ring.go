package hotring

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	defaultGlobalCapBytes = 256 << 20
	defaultTenantCapBytes = 64 << 20
	subscriberBufferSize  = 256
	baseRecordOverhead    = 64
)

// Predicate evaluates a telemetry event in live-tail or ring filtering contexts.
type Predicate func(tenantID string, signal model.SignalType, ts int64, record any) bool

// RingStats reports live memory occupancy and active WebSocket/tail subscribers.
type RingStats struct {
	GlobalBytes int64            `json:"global_bytes"`
	TenantBytes map[string]int64 `json:"tenant_bytes"`
	Subscribers int              `json:"subscribers"`
}

// TenantRingStats reports strictly tenant-isolated live memory, per-signal counts, and active facet sets.
type TenantRingStats struct {
	Bytes        int64                      `json:"bytes"`
	CapBytes     int64                      `json:"cap_bytes"`
	Subscribers  int                        `json:"subscribers"`
	SignalCounts map[model.SignalType]int64 `json:"signal_counts"`
	SignalBytes  map[model.SignalType]int64 `json:"signal_bytes"`
	Services     map[string]struct{}        `json:"-"`
	Hosts        map[string]struct{}        `json:"-"`
}

type entryNode struct {
	tenantID string
	signal   model.SignalType
	traceID  string
	seq      uint64
	ts       int64
	size     int64

	log     model.LogRecord
	span    model.SpanRecord
	metric  model.MetricPoint
	secSig  model.SecuritySignal
	finding model.ScanFinding

	globalPrev *entryNode
	globalNext *entryNode
	tenantPrev *entryNode
	tenantNext *entryNode
	tracePrev  *entryNode
	traceNext  *entryNode
}

type traceBucket struct {
	head *entryNode
	tail *entryNode
}

type tenantBucket struct {
	bytes        int64
	signalCounts [6]int64
	signalBytes  [6]int64
	head         *entryNode
	tail         *entryNode
	byTrace      map[string]*traceBucket
}

type subscriber struct {
	id       uint64
	tenantID string
	signal   model.SignalType
	filter   func(any) bool
	ch       chan any
	done     chan struct{}

	mu     sync.Mutex
	closed bool
	once   sync.Once
}

func (s *subscriber) deliver(item any) {
	if s.filter != nil && !s.filter(item) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}

	select {
	case s.ch <- item:
	default:
		// Drop oldest buffered event so a slow subscriber never blocks ingest.
		select {
		case <-s.ch:
		default:
		}
		select {
		case s.ch <- item:
		default:
		}
	}
}

// Ring is a multi-tenant, byte-bounded in-memory ring buffer with non-blocking pub/sub live tail.
type Ring struct {
	globalCapBytes int64
	tenantCapBytes int64

	mu          sync.RWMutex
	globalBytes int64
	globalHead  *entryNode
	globalTail  *entryNode
	tenants     map[string]*tenantBucket
	subs        map[uint64]*subscriber
	nextSubID   atomic.Uint64
}

// New creates a bounded Ring enforcing both per-tenant and global byte limits.
func New(globalCapBytes, tenantCapBytes int64) *Ring {
	if globalCapBytes <= 0 {
		globalCapBytes = defaultGlobalCapBytes
	}
	if tenantCapBytes <= 0 {
		tenantCapBytes = defaultTenantCapBytes
	}
	if tenantCapBytes > globalCapBytes {
		tenantCapBytes = globalCapBytes
	}
	return &Ring{
		globalCapBytes: globalCapBytes,
		tenantCapBytes: tenantCapBytes,
		tenants:        make(map[string]*tenantBucket),
		subs:           make(map[uint64]*subscriber),
	}
}

// PushLogs appends normalized log records for tenantID, enforcing byte caps and fanning out to subscribers.
func (r *Ring) PushLogs(tenantID string, rows []model.LogRecord) {
	if tenantID == "" || len(rows) == 0 {
		return
	}

	slab := make([]entryNode, len(rows))
	for i := range rows {
		cp := cloneLog(tenantID, rows[i])
		slab[i] = entryNode{
			tenantID: tenantID,
			signal:   model.SignalLogs,
			traceID:  cp.TraceID,
			seq:      cp.Seq,
			ts:       cp.Timestamp,
			size:     estimateLogBytes(&cp),
			log:      cp,
		}
	}

	subs := r.insertSlabAndMatchingSubs(tenantID, model.SignalLogs, slab)
	if len(subs) > 0 {
		for i := range rows {
			for _, sub := range subs {
				if sub.tenantID == tenantID {
					sub.deliver(cloneLog(tenantID, rows[i]))
				}
			}
		}
	}
}

// PushSpans appends normalized trace spans for tenantID, enforcing byte caps and fanning out to subscribers.
func (r *Ring) PushSpans(tenantID string, rows []model.SpanRecord) {
	if tenantID == "" || len(rows) == 0 {
		return
	}

	slab := make([]entryNode, len(rows))
	for i := range rows {
		cp := cloneSpan(tenantID, rows[i])
		slab[i] = entryNode{
			tenantID: tenantID,
			signal:   model.SignalSpans,
			traceID:  cp.TraceID,
			seq:      cp.Seq,
			ts:       cp.Timestamp,
			size:     estimateSpanBytes(&cp),
			span:     cp,
		}
	}

	subs := r.insertSlabAndMatchingSubs(tenantID, model.SignalSpans, slab)
	if len(subs) > 0 {
		for i := range rows {
			for _, sub := range subs {
				if sub.tenantID == tenantID {
					sub.deliver(cloneSpan(tenantID, rows[i]))
				}
			}
		}
	}
}

// PushMetrics appends normalized metric points for tenantID, enforcing byte caps and fanning out to subscribers.
func (r *Ring) PushMetrics(tenantID string, rows []model.MetricPoint) {
	if tenantID == "" || len(rows) == 0 {
		return
	}

	slab := make([]entryNode, len(rows))
	for i := range rows {
		cp := cloneMetric(tenantID, rows[i])
		slab[i] = entryNode{
			tenantID: tenantID,
			signal:   model.SignalMetrics,
			seq:      cp.Seq,
			ts:       cp.Timestamp,
			size:     estimateMetricBytes(&cp),
			metric:   cp,
		}
	}

	subs := r.insertSlabAndMatchingSubs(tenantID, model.SignalMetrics, slab)
	if len(subs) > 0 {
		for i := range rows {
			for _, sub := range subs {
				if sub.tenantID == tenantID {
					sub.deliver(cloneMetric(tenantID, rows[i]))
				}
			}
		}
	}
}

// PushSignals appends security signals for tenantID, enforcing byte caps and fanning out to subscribers.
func (r *Ring) PushSignals(tenantID string, rows []model.SecuritySignal) {
	if tenantID == "" || len(rows) == 0 {
		return
	}

	slab := make([]entryNode, len(rows))
	for i := range rows {
		cp := cloneSignal(tenantID, rows[i])
		slab[i] = entryNode{
			tenantID: tenantID,
			signal:   model.SignalSecurity,
			ts:       cp.Timestamp,
			size:     estimateSignalBytes(&cp),
			secSig:   cp,
		}
	}

	subs := r.insertSlabAndMatchingSubs(tenantID, model.SignalSecurity, slab)
	if len(subs) > 0 {
		for i := range rows {
			for _, sub := range subs {
				if sub.tenantID == tenantID {
					sub.deliver(cloneSignal(tenantID, rows[i]))
				}
			}
		}
	}
}

// PushFindings appends CI/security scan findings for tenantID and fans out to live-tail subscribers.
func (r *Ring) PushFindings(tenantID string, rows []model.ScanFinding) {
	if tenantID == "" || len(rows) == 0 {
		return
	}

	slab := make([]entryNode, len(rows))
	for i := range rows {
		cp := cloneFinding(tenantID, rows[i])
		ts := cp.LastSeenTS
		if ts <= 0 {
			ts = cp.FirstSeenTS
		}
		slab[i] = entryNode{
			tenantID: tenantID,
			signal:   model.SignalFindings,
			ts:       ts,
			size:     estimateFindingBytes(&cp),
			finding:  cp,
		}
	}

	subs := r.insertSlabAndMatchingSubs(tenantID, model.SignalFindings, slab)
	if len(subs) > 0 {
		for i := range rows {
			for _, sub := range subs {
				if sub.tenantID == tenantID {
					sub.deliver(cloneFinding(tenantID, rows[i]))
				}
			}
		}
	}
}

// SnapshotLogs returns deep copies of buffered logs strictly matching tenantID,
// row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS.
func (r *Ring) SnapshotLogs(tenantID string, minTS, maxTS int64, afterSeq uint64) []model.LogRecord {
	if tenantID == "" || maxTS < minTS {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	tb := r.tenants[tenantID]
	if tb == nil {
		return nil
	}

	var out []model.LogRecord
	for cur := tb.head; cur != nil; cur = cur.tenantNext {
		if cur.signal != model.SignalLogs || cur.tenantID != tenantID {
			continue
		}
		if cur.seq > afterSeq && cur.ts >= minTS && cur.ts <= maxTS {
			out = append(out, cloneLog(tenantID, cur.log))
		}
	}
	return out
}

// SnapshotSpans returns deep copies of buffered spans strictly matching tenantID,
// row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS.
func (r *Ring) SnapshotSpans(tenantID string, minTS, maxTS int64, afterSeq uint64) []model.SpanRecord {
	if tenantID == "" || maxTS < minTS {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	tb := r.tenants[tenantID]
	if tb == nil {
		return nil
	}

	var out []model.SpanRecord
	for cur := tb.head; cur != nil; cur = cur.tenantNext {
		if cur.signal != model.SignalSpans || cur.tenantID != tenantID {
			continue
		}
		if cur.seq > afterSeq && cur.ts >= minTS && cur.ts <= maxTS {
			out = append(out, cloneSpan(tenantID, cur.span))
		}
	}
	return out
}

// SnapshotSpansNewest returns deep copies of up to limit most recent buffered spans matching
// tenantID, row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS, ordered newest-first.
func (r *Ring) SnapshotSpansNewest(tenantID string, minTS, maxTS int64, afterSeq uint64, limit int) []model.SpanRecord {
	if tenantID == "" || maxTS < minTS {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	tb := r.tenants[tenantID]
	if tb == nil {
		return nil
	}

	var out []model.SpanRecord
	for cur := tb.tail; cur != nil; cur = cur.tenantPrev {
		if cur.signal != model.SignalSpans || cur.tenantID != tenantID {
			continue
		}
		if cur.seq > afterSeq && cur.ts >= minTS && cur.ts <= maxTS {
			out = append(out, cloneSpan(tenantID, cur.span))
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

// SnapshotTrace returns deep copies of buffered spans and logs matching (tenantID, traceID)
// via the O(1) per-tenant trace index without scanning unrelated entries in the ring.
func (r *Ring) SnapshotTrace(tenantID, traceID string) ([]model.SpanRecord, []model.LogRecord) {
	if tenantID == "" || traceID == "" {
		return nil, nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	tb := r.tenants[tenantID]
	if tb == nil || tb.byTrace == nil {
		return nil, nil
	}
	tl := tb.byTrace[traceID]
	if tl == nil {
		return nil, nil
	}

	var (
		spans []model.SpanRecord
		logs  []model.LogRecord
	)
	for cur := tl.head; cur != nil; cur = cur.traceNext {
		if cur.tenantID != tenantID {
			continue
		}
		switch cur.signal {
		case model.SignalSpans:
			spans = append(spans, cloneSpan(tenantID, cur.span))
		case model.SignalLogs:
			logs = append(logs, cloneLog(tenantID, cur.log))
		}
	}
	return spans, logs
}

// SnapshotMetrics returns deep copies of buffered metrics strictly matching tenantID,
// row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS.
func (r *Ring) SnapshotMetrics(tenantID string, minTS, maxTS int64, afterSeq uint64) []model.MetricPoint {
	if tenantID == "" || maxTS < minTS {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	tb := r.tenants[tenantID]
	if tb == nil {
		return nil
	}

	var out []model.MetricPoint
	for cur := tb.head; cur != nil; cur = cur.tenantNext {
		if cur.signal != model.SignalMetrics || cur.tenantID != tenantID {
			continue
		}
		if cur.seq > afterSeq && cur.ts >= minTS && cur.ts <= maxTS {
			out = append(out, cloneMetric(tenantID, cur.metric))
		}
	}
	return out
}

// SnapshotSignals returns deep copies of buffered security signals strictly matching tenantID and [minTS, maxTS].
func (r *Ring) SnapshotSignals(tenantID string, minTS, maxTS int64) []model.SecuritySignal {
	if tenantID == "" || maxTS < minTS {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	tb := r.tenants[tenantID]
	if tb == nil {
		return nil
	}

	var out []model.SecuritySignal
	for cur := tb.head; cur != nil; cur = cur.tenantNext {
		if cur.signal != model.SignalSecurity || cur.tenantID != tenantID {
			continue
		}
		if cur.ts >= minTS && cur.ts <= maxTS {
			out = append(out, cloneSignal(tenantID, cur.secSig))
		}
	}
	return out
}

// Subscribe registers a non-blocking, drop-oldest live-tail subscription strictly isolated to tenantID.
func (r *Ring) Subscribe(ctx context.Context, tenantID string, signal model.SignalType, filter func(any) bool) (<-chan any, func()) {
	if strings.TrimSpace(tenantID) == "" || (ctx != nil && ctx.Err() != nil) {
		closedCh := make(chan any)
		close(closedCh)
		return closedCh, func() {}
	}

	id := r.nextSubID.Add(1)
	sub := &subscriber{
		id:       id,
		tenantID: tenantID,
		signal:   signal,
		filter:   filter,
		ch:       make(chan any, subscriberBufferSize),
		done:     make(chan struct{}),
	}

	r.mu.Lock()
	r.subs[id] = sub
	r.mu.Unlock()

	unsub := func() {
		sub.once.Do(func() {
			close(sub.done)

			r.mu.Lock()
			delete(r.subs, id)
			r.mu.Unlock()

			sub.mu.Lock()
			sub.closed = true
			close(sub.ch)
			sub.mu.Unlock()
		})
	}

	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				unsub()
			case <-sub.done:
			}
		}()
	}

	return sub.ch, unsub
}

// Stats returns a point-in-time snapshot of global and per-tenant byte usage and active subscribers.
func (r *Ring) Stats() RingStats {
	r.mu.RLock()
	defer r.mu.RUnlock()

	tbMap := make(map[string]int64, len(r.tenants))
	for k, tb := range r.tenants {
		if tb.bytes > 0 {
			tbMap[k] = tb.bytes
		}
	}
	return RingStats{
		GlobalBytes: r.globalBytes,
		TenantBytes: tbMap,
		Subscribers: len(r.subs),
	}
}

// TenantStats returns strictly tenant-isolated live memory, per-signal counts/bytes, subscriber count,
// and active service/host facets sampled from up to maxFacetScan most recent buffered events.
func (r *Ring) TenantStats(tenantID string) TenantRingStats {
	const maxFacetScan = 5000
	out := TenantRingStats{
		CapBytes:     r.tenantCapBytes,
		SignalCounts: make(map[model.SignalType]int64, 5),
		SignalBytes:  make(map[model.SignalType]int64, 5),
		Services:     make(map[string]struct{}),
		Hosts:        make(map[string]struct{}),
	}
	if r == nil || tenantID == "" {
		return out
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, sub := range r.subs {
		if sub.tenantID == tenantID {
			out.Subscribers++
		}
	}

	tb := r.tenants[tenantID]
	if tb == nil {
		return out
	}

	out.Bytes = tb.bytes
	for _, sig := range []model.SignalType{
		model.SignalLogs,
		model.SignalSpans,
		model.SignalMetrics,
		model.SignalSecurity,
		model.SignalFindings,
	} {
		idx := sig.Byte()
		if idx < uint8(len(tb.signalCounts)) {
			out.SignalCounts[sig] = tb.signalCounts[idx]
			out.SignalBytes[sig] = tb.signalBytes[idx]
		}
	}

	scanned := 0
	for cur := tb.tail; cur != nil && scanned < maxFacetScan; cur = cur.tenantPrev {
		scanned++
		var svc, host string
		switch cur.signal {
		case model.SignalLogs:
			if cur.log.Attrs["activity_name"] == "ci_security_scan" {
				continue
			}
			svc = cur.log.Service
			host = cur.log.Host
		case model.SignalSpans:
			svc = cur.span.Service
			host = cur.span.Host
		case model.SignalMetrics:
			svc = cur.metric.Service
			host = cur.metric.Host
		}
		if s := strings.ToLower(strings.TrimSpace(svc)); s != "" && s != "ci-scanner" {
			out.Services[s] = struct{}{}
		}
		if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
			out.Hosts[h] = struct{}{}
		}
	}
	return out
}

func (r *Ring) insertSlabAndMatchingSubs(tenantID string, signal model.SignalType, slab []entryNode) []*subscriber {
	r.mu.Lock()
	defer r.mu.Unlock()

	tb := r.tenants[tenantID]
	if tb == nil {
		tb = &tenantBucket{}
		r.tenants[tenantID] = tb
	}

	for i := range slab {
		n := &slab[i]
		// Single oversized entry exceeding the entire cap is not buffered to preserve strict byte invariants.
		if n.size > r.tenantCapBytes || n.size > r.globalCapBytes {
			continue
		}

		for tb.bytes+n.size > r.tenantCapBytes && tb.head != nil {
			r.removeNodeLocked(tb.head)
		}
		for r.globalBytes+n.size > r.globalCapBytes && r.globalHead != nil {
			r.removeNodeLocked(r.globalHead)
		}

		// Eviction loops above may have drained tb and removed tenantID from r.tenants;
		// re-attach tb before appending so it never becomes a detached zombie bucket.
		if r.tenants[tenantID] == nil {
			r.tenants[tenantID] = tb
		}

		// Append to tenant list.
		n.tenantPrev = tb.tail
		n.tenantNext = nil
		if tb.tail != nil {
			tb.tail.tenantNext = n
		} else {
			tb.head = n
		}
		tb.tail = n
		tb.bytes += n.size
		if idx := n.signal.Byte(); idx < uint8(len(tb.signalCounts)) {
			tb.signalCounts[idx]++
			tb.signalBytes[idx] += n.size
		}

		// Append to per-tenant trace index for O(1) trace lookup and eviction.
		if n.traceID != "" {
			if tb.byTrace == nil {
				tb.byTrace = make(map[string]*traceBucket, 64)
			}
			tl := tb.byTrace[n.traceID]
			if tl == nil {
				tl = &traceBucket{}
				tb.byTrace[n.traceID] = tl
			}
			n.tracePrev = tl.tail
			n.traceNext = nil
			if tl.tail != nil {
				tl.tail.traceNext = n
			} else {
				tl.head = n
			}
			tl.tail = n
		}

		// Append to global list.
		n.globalPrev = r.globalTail
		n.globalNext = nil
		if r.globalTail != nil {
			r.globalTail.globalNext = n
		} else {
			r.globalHead = n
		}
		r.globalTail = n
		r.globalBytes += n.size
	}

	if tb.bytes == 0 && tb.head == nil {
		delete(r.tenants, tenantID)
	}

	if len(r.subs) == 0 {
		return nil
	}
	var matched []*subscriber
	for _, sub := range r.subs {
		if sub.tenantID == tenantID && (sub.signal == "" || sub.signal == signal) {
			matched = append(matched, sub)
		}
	}
	return matched
}

// PurgeTenant removes all buffered entries belonging to tenantID from the ring.
func (r *Ring) PurgeTenant(tenantID string) {
	if tenantID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tb := r.tenants[tenantID]
	if tb == nil {
		return
	}
	for tb.head != nil {
		r.removeNodeLocked(tb.head)
	}
	delete(r.tenants, tenantID)
}

func (r *Ring) removeNodeLocked(n *entryNode) {
	tb := r.tenants[n.tenantID]
	if tb != nil {
		if n.tenantPrev != nil {
			n.tenantPrev.tenantNext = n.tenantNext
		} else {
			tb.head = n.tenantNext
		}
		if n.tenantNext != nil {
			n.tenantNext.tenantPrev = n.tenantPrev
		} else {
			tb.tail = n.tenantPrev
		}
		tb.bytes -= n.size
		if idx := n.signal.Byte(); idx < uint8(len(tb.signalCounts)) {
			if tb.signalCounts[idx] > 0 {
				tb.signalCounts[idx]--
			}
			tb.signalBytes[idx] = max(0, tb.signalBytes[idx]-n.size)
		}
		if n.traceID != "" && tb.byTrace != nil {
			if tl := tb.byTrace[n.traceID]; tl != nil {
				if n.tracePrev != nil {
					n.tracePrev.traceNext = n.traceNext
				} else {
					tl.head = n.traceNext
				}
				if n.traceNext != nil {
					n.traceNext.tracePrev = n.tracePrev
				} else {
					tl.tail = n.tracePrev
				}
				if tl.head == nil {
					delete(tb.byTrace, n.traceID)
				}
			}
		}
		if tb.bytes <= 0 || tb.head == nil {
			tb.bytes = 0
			if tb.head == nil {
				delete(r.tenants, n.tenantID)
			}
		}
	}

	if n.globalPrev != nil {
		n.globalPrev.globalNext = n.globalNext
	} else {
		r.globalHead = n.globalNext
	}
	if n.globalNext != nil {
		n.globalNext.globalPrev = n.globalPrev
	} else {
		r.globalTail = n.globalPrev
	}
	r.globalBytes -= n.size
	if r.globalBytes < 0 || r.globalHead == nil {
		r.globalBytes = 0
	}

	n.tenantPrev = nil
	n.tenantNext = nil
	n.globalPrev = nil
	n.globalNext = nil
	n.tracePrev = nil
	n.traceNext = nil
	n.traceID = ""
	n.log = model.LogRecord{}
	n.span = model.SpanRecord{}
	n.metric = model.MetricPoint{}
	n.secSig = model.SecuritySignal{}
	n.finding = model.ScanFinding{}
}

func cloneMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneLog(tenantID string, r model.LogRecord) model.LogRecord {
	r.TenantID = tenantID
	r.Attrs = cloneMap(r.Attrs)
	return r
}

func cloneSpan(tenantID string, r model.SpanRecord) model.SpanRecord {
	r.TenantID = tenantID
	r.Attrs = cloneMap(r.Attrs)
	if len(r.Events) > 0 {
		evs := make([]model.SpanEvent, len(r.Events))
		for i, ev := range r.Events {
			ev.Attrs = cloneMap(ev.Attrs)
			evs[i] = ev
		}
		r.Events = evs
	} else {
		r.Events = nil
	}
	return r
}

func cloneMetric(tenantID string, r model.MetricPoint) model.MetricPoint {
	r.TenantID = tenantID
	r.Attrs = cloneMap(r.Attrs)
	if len(r.Buckets) > 0 {
		r.Buckets = append([]float64(nil), r.Buckets...)
	} else {
		r.Buckets = nil
	}
	if len(r.BucketCounts) > 0 {
		r.BucketCounts = append([]uint64(nil), r.BucketCounts...)
	} else {
		r.BucketCounts = nil
	}
	return r
}

func cloneSignal(tenantID string, r model.SecuritySignal) model.SecuritySignal {
	r.TenantID = tenantID
	r.Attrs = cloneMap(r.Attrs)
	if len(r.MITRETactics) > 0 {
		r.MITRETactics = append([]string(nil), r.MITRETactics...)
	} else {
		r.MITRETactics = nil
	}
	if len(r.MITRETechniques) > 0 {
		r.MITRETechniques = append([]string(nil), r.MITRETechniques...)
	} else {
		r.MITRETechniques = nil
	}
	if len(r.MatchedLogSeqs) > 0 {
		r.MatchedLogSeqs = append([]uint64(nil), r.MatchedLogSeqs...)
	} else {
		r.MatchedLogSeqs = nil
	}
	if len(r.MatchedTraceIDs) > 0 {
		r.MatchedTraceIDs = append([]string(nil), r.MatchedTraceIDs...)
	} else {
		r.MatchedTraceIDs = nil
	}
	return r
}

func mapBytes(m map[string]string) int64 {
	var n int64
	for k, v := range m {
		n += int64(len(k) + len(v) + 16)
	}
	return n
}

func estimateLogBytes(r *model.LogRecord) int64 {
	return baseRecordOverhead +
		int64(len(r.TenantID)+len(r.TraceID)+len(r.SpanID)+len(r.Severity)+len(r.Service)+len(r.Host)+len(r.Body)) +
		mapBytes(r.Attrs)
}

func estimateSpanBytes(r *model.SpanRecord) int64 {
	n := int64(baseRecordOverhead +
		len(r.TenantID) + len(r.TraceID) + len(r.SpanID) + len(r.ParentSpanID) +
		len(r.Service) + len(r.Operation) + len(r.Kind) + len(r.StatusCode) + len(r.StatusMsg) + len(r.Host))
	n += mapBytes(r.Attrs)
	for i := range r.Events {
		n += int64(24+len(r.Events[i].Name)) + mapBytes(r.Events[i].Attrs)
	}
	return n
}

func estimateMetricBytes(r *model.MetricPoint) int64 {
	return int64(baseRecordOverhead+
		len(r.TenantID)+len(r.Name)+len(r.Kind)+len(r.Service)+len(r.Host)+
		len(r.ExemplarTraceID)+len(r.ExemplarSpanID)+
		len(r.Buckets)*8+len(r.BucketCounts)*8) +
		mapBytes(r.Attrs)
}

func estimateSignalBytes(r *model.SecuritySignal) int64 {
	n := int64(baseRecordOverhead +
		len(r.ID) + len(r.TenantID) + len(r.RuleID) + len(r.RuleTitle) +
		len(r.Severity) + len(r.DedupKey) + len(r.Status) +
		len(r.EntityType) + len(r.EntityID) + len(r.Summary) +
		len(r.MatchedLogSeqs)*8)
	for _, s := range r.MITRETactics {
		n += int64(len(s) + 8)
	}
	for _, s := range r.MITRETechniques {
		n += int64(len(s) + 8)
	}
	for _, s := range r.MatchedTraceIDs {
		n += int64(len(s) + 8)
	}
	n += mapBytes(r.Attrs)
	return n
}

func cloneFinding(tenantID string, f model.ScanFinding) model.ScanFinding {
	cp := f
	cp.TenantID = tenantID
	if len(f.Attrs) > 0 {
		cp.Attrs = make(map[string]string, len(f.Attrs))
		for k, v := range f.Attrs {
			cp.Attrs[k] = v
		}
	}
	return cp
}

func estimateFindingBytes(r *model.ScanFinding) int64 {
	return int64(baseRecordOverhead+
		len(r.ID)+len(r.TenantID)+len(r.Fingerprint)+len(r.Scanner)+
		len(r.Category)+len(r.RuleID)+len(r.Title)+len(r.Description)+
		len(r.Severity)+len(r.Status)+len(r.CVE)+len(r.CWE)+
		len(r.Package)+len(r.FilePath)+len(r.Repo)+len(r.Branch)+len(r.Service)) +
		mapBytes(r.Attrs)
}
