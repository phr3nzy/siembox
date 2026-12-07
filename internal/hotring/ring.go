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

type ringNode struct {
	tenantID   string
	signal     model.SignalType
	traceID    string
	seq        uint64
	ts         int64
	size       int64
	globalSeq  uint64
	tenantPrev *ringNode
	tenantNext *ringNode
	tracePrev  *ringNode
	traceNext  *ringNode
	owner      any
}

type logNode struct {
	hdr     ringNode
	sigPrev *logNode
	sigNext *logNode
	rec     model.LogRecord
}

type spanNode struct {
	hdr     ringNode
	sigPrev *spanNode
	sigNext *spanNode
	rec     model.SpanRecord
}

type metricNode struct {
	hdr     ringNode
	sigPrev *metricNode
	sigNext *metricNode
	rec     model.MetricPoint
}

type signalNode struct {
	hdr     ringNode
	sigPrev *signalNode
	sigNext *signalNode
	rec     model.SecuritySignal
}

type findingNode struct {
	hdr ringNode
	rec model.ScanFinding
}

type traceBucket struct {
	head *ringNode
	tail *ringNode
}

type tenantBucket struct {
	mu           sync.RWMutex
	bytes        int64
	signalCounts [6]int64
	signalBytes  [6]int64
	head         *ringNode
	tail         *ringNode
	logHead      *logNode
	logTail      *logNode
	spanHead     *spanNode
	spanTail     *spanNode
	metricHead   *metricNode
	metricTail   *metricNode
	signalHead   *signalNode
	signalTail   *signalNode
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

	globalEvictMu sync.Mutex
	globalBytes   atomic.Int64
	nextGlobalSeq atomic.Uint64

	tenantsMu sync.RWMutex
	tenants   map[string]*tenantBucket

	subsMu    sync.RWMutex
	subs      map[uint64]*subscriber
	subCount  atomic.Int64
	nextSubID atomic.Uint64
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

func (r *Ring) getTenantBucket(tenantID string) *tenantBucket {
	r.tenantsMu.RLock()
	tb := r.tenants[tenantID]
	r.tenantsMu.RUnlock()
	return tb
}

func (r *Ring) getOrCreateTenantBucket(tenantID string) *tenantBucket {
	if tb := r.getTenantBucket(tenantID); tb != nil {
		return tb
	}
	r.tenantsMu.Lock()
	tb := r.tenants[tenantID]
	if tb == nil {
		tb = &tenantBucket{}
		r.tenants[tenantID] = tb
	}
	r.tenantsMu.Unlock()
	return tb
}

func (r *Ring) matchingSubscribers(tenantID string, signal model.SignalType) []*subscriber {
	if r.subCount.Load() == 0 {
		return nil
	}
	r.subsMu.RLock()
	var matched []*subscriber
	for _, sub := range r.subs {
		if sub.tenantID == tenantID && (sub.signal == "" || sub.signal == signal) {
			matched = append(matched, sub)
		}
	}
	r.subsMu.RUnlock()
	return matched
}

// PushLogs appends normalized log records for tenantID, deep-cloning Attrs, enforcing byte caps, and fanning out to subscribers.
func (r *Ring) PushLogs(tenantID string, rows []model.LogRecord) {
	r.pushLogsInternal(tenantID, rows, true)
}

// PushLogsOwned appends normalized log records for tenantID without cloning Attrs maps.
// Callers must transfer exclusive or read-only-immutable ownership of rows[i].Attrs.
func (r *Ring) PushLogsOwned(tenantID string, rows []model.LogRecord) {
	r.pushLogsInternal(tenantID, rows, false)
}

func (r *Ring) pushLogsInternal(tenantID string, rows []model.LogRecord, clone bool) {
	if tenantID == "" || len(rows) == 0 {
		return
	}

	slab := make([]logNode, len(rows))
	tb := r.getOrCreateTenantBucket(tenantID)

	tb.mu.Lock()
	baseSeq := r.nextGlobalSeq.Add(uint64(len(rows))) - uint64(len(rows))
	var deltaGlobal int64
	for i := range rows {
		nd := &slab[i]
		if clone {
			nd.rec = cloneLog(tenantID, rows[i])
		} else {
			nd.rec = rows[i]
			nd.rec.TenantID = tenantID
		}
		sz := estimateLogBytes(&nd.rec)
		if sz > r.tenantCapBytes || sz > r.globalCapBytes {
			nd.rec = model.LogRecord{}
			continue
		}
		for tb.bytes+sz > r.tenantCapBytes && tb.head != nil {
			deltaGlobal -= r.removeNodeLocked(tb, tb.head)
		}

		nd.hdr.tenantID = tenantID
		nd.hdr.signal = model.SignalLogs
		nd.hdr.traceID = nd.rec.TraceID
		nd.hdr.seq = nd.rec.Seq
		nd.hdr.ts = nd.rec.Timestamp
		nd.hdr.size = sz
		nd.hdr.globalSeq = baseSeq + uint64(i) + 1
		nd.hdr.owner = nd
		linkTenantNodeLocked(tb, &nd.hdr)
		nd.sigPrev = tb.logTail
		nd.sigNext = nil
		if tb.logTail != nil {
			tb.logTail.sigNext = nd
		} else {
			tb.logHead = nd
		}
		tb.logTail = nd
		deltaGlobal += sz
	}
	if deltaGlobal != 0 {
		r.globalBytes.Add(deltaGlobal)
	}
	tb.mu.Unlock()

	if r.globalBytes.Load() > r.globalCapBytes {
		r.evictGlobal()
	}

	if subs := r.matchingSubscribers(tenantID, model.SignalLogs); len(subs) > 0 {
		for i := range rows {
			for _, sub := range subs {
				if sub.tenantID == tenantID {
					sub.deliver(cloneLog(tenantID, rows[i]))
				}
			}
		}
	}
}

// PushSpans appends normalized trace spans for tenantID, deep-cloning Attrs/Events, enforcing byte caps, and fanning out to subscribers.
func (r *Ring) PushSpans(tenantID string, rows []model.SpanRecord) {
	r.pushSpansInternal(tenantID, rows, true)
}

// PushSpansOwned appends normalized trace spans for tenantID without deep-cloning Attrs/Events.
// Callers must transfer exclusive or read-only-immutable ownership of rows[i].Attrs and Events.
func (r *Ring) PushSpansOwned(tenantID string, rows []model.SpanRecord) {
	r.pushSpansInternal(tenantID, rows, false)
}

func (r *Ring) pushSpansInternal(tenantID string, rows []model.SpanRecord, clone bool) {
	if tenantID == "" || len(rows) == 0 {
		return
	}

	slab := make([]spanNode, len(rows))
	tb := r.getOrCreateTenantBucket(tenantID)

	tb.mu.Lock()
	baseSeq := r.nextGlobalSeq.Add(uint64(len(rows))) - uint64(len(rows))
	var deltaGlobal int64
	for i := range rows {
		var cp model.SpanRecord
		if clone {
			cp = cloneSpan(tenantID, rows[i])
		} else {
			cp = rows[i]
			cp.TenantID = tenantID
		}
		sz := estimateSpanBytes(&cp)
		if sz > r.tenantCapBytes || sz > r.globalCapBytes {
			continue
		}
		for tb.bytes+sz > r.tenantCapBytes && tb.head != nil {
			deltaGlobal -= r.removeNodeLocked(tb, tb.head)
		}

		nd := &slab[i]
		nd.rec = cp
		nd.hdr = ringNode{
			tenantID:  tenantID,
			signal:    model.SignalSpans,
			traceID:   cp.TraceID,
			seq:       cp.Seq,
			ts:        cp.Timestamp,
			size:      sz,
			globalSeq: baseSeq + uint64(i) + 1,
			owner:     nd,
		}
		linkTenantNodeLocked(tb, &nd.hdr)
		nd.sigPrev = tb.spanTail
		nd.sigNext = nil
		if tb.spanTail != nil {
			tb.spanTail.sigNext = nd
		} else {
			tb.spanHead = nd
		}
		tb.spanTail = nd
		deltaGlobal += sz
	}
	if deltaGlobal != 0 {
		r.globalBytes.Add(deltaGlobal)
	}
	tb.mu.Unlock()

	if r.globalBytes.Load() > r.globalCapBytes {
		r.evictGlobal()
	}

	if subs := r.matchingSubscribers(tenantID, model.SignalSpans); len(subs) > 0 {
		for i := range rows {
			for _, sub := range subs {
				if sub.tenantID == tenantID {
					sub.deliver(cloneSpan(tenantID, rows[i]))
				}
			}
		}
	}
}

// PushMetrics appends normalized metric points for tenantID, deep-cloning Attrs/Buckets, enforcing byte caps, and fanning out to subscribers.
func (r *Ring) PushMetrics(tenantID string, rows []model.MetricPoint) {
	r.pushMetricsInternal(tenantID, rows, true)
}

// PushMetricsOwned appends normalized metric points for tenantID without deep-cloning Attrs/Buckets.
// Callers must transfer exclusive or read-only-immutable ownership of rows[i].
func (r *Ring) PushMetricsOwned(tenantID string, rows []model.MetricPoint) {
	r.pushMetricsInternal(tenantID, rows, false)
}

func (r *Ring) pushMetricsInternal(tenantID string, rows []model.MetricPoint, clone bool) {
	if tenantID == "" || len(rows) == 0 {
		return
	}

	slab := make([]metricNode, len(rows))
	tb := r.getOrCreateTenantBucket(tenantID)

	tb.mu.Lock()
	baseSeq := r.nextGlobalSeq.Add(uint64(len(rows))) - uint64(len(rows))
	var deltaGlobal int64
	for i := range rows {
		var cp model.MetricPoint
		if clone {
			cp = cloneMetric(tenantID, rows[i])
		} else {
			cp = rows[i]
			cp.TenantID = tenantID
		}
		sz := estimateMetricBytes(&cp)
		if sz > r.tenantCapBytes || sz > r.globalCapBytes {
			continue
		}
		for tb.bytes+sz > r.tenantCapBytes && tb.head != nil {
			deltaGlobal -= r.removeNodeLocked(tb, tb.head)
		}

		nd := &slab[i]
		nd.rec = cp
		nd.hdr = ringNode{
			tenantID:  tenantID,
			signal:    model.SignalMetrics,
			seq:       cp.Seq,
			ts:        cp.Timestamp,
			size:      sz,
			globalSeq: baseSeq + uint64(i) + 1,
			owner:     nd,
		}
		linkTenantNodeLocked(tb, &nd.hdr)
		nd.sigPrev = tb.metricTail
		nd.sigNext = nil
		if tb.metricTail != nil {
			tb.metricTail.sigNext = nd
		} else {
			tb.metricHead = nd
		}
		tb.metricTail = nd
		deltaGlobal += sz
	}
	if deltaGlobal != 0 {
		r.globalBytes.Add(deltaGlobal)
	}
	tb.mu.Unlock()

	if r.globalBytes.Load() > r.globalCapBytes {
		r.evictGlobal()
	}

	if subs := r.matchingSubscribers(tenantID, model.SignalMetrics); len(subs) > 0 {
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

	slab := make([]signalNode, len(rows))
	tb := r.getOrCreateTenantBucket(tenantID)

	tb.mu.Lock()
	baseSeq := r.nextGlobalSeq.Add(uint64(len(rows))) - uint64(len(rows))
	var deltaGlobal int64
	for i := range rows {
		cp := cloneSignal(tenantID, rows[i])
		sz := estimateSignalBytes(&cp)
		if sz > r.tenantCapBytes || sz > r.globalCapBytes {
			continue
		}
		for tb.bytes+sz > r.tenantCapBytes && tb.head != nil {
			deltaGlobal -= r.removeNodeLocked(tb, tb.head)
		}

		nd := &slab[i]
		nd.rec = cp
		nd.hdr = ringNode{
			tenantID:  tenantID,
			signal:    model.SignalSecurity,
			ts:        cp.Timestamp,
			size:      sz,
			globalSeq: baseSeq + uint64(i) + 1,
			owner:     nd,
		}
		linkTenantNodeLocked(tb, &nd.hdr)
		nd.sigPrev = tb.signalTail
		nd.sigNext = nil
		if tb.signalTail != nil {
			tb.signalTail.sigNext = nd
		} else {
			tb.signalHead = nd
		}
		tb.signalTail = nd
		deltaGlobal += sz
	}
	if deltaGlobal != 0 {
		r.globalBytes.Add(deltaGlobal)
	}
	tb.mu.Unlock()

	if r.globalBytes.Load() > r.globalCapBytes {
		r.evictGlobal()
	}

	if subs := r.matchingSubscribers(tenantID, model.SignalSecurity); len(subs) > 0 {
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

	slab := make([]findingNode, len(rows))
	tb := r.getOrCreateTenantBucket(tenantID)

	tb.mu.Lock()
	baseSeq := r.nextGlobalSeq.Add(uint64(len(rows))) - uint64(len(rows))
	var deltaGlobal int64
	for i := range rows {
		cp := cloneFinding(tenantID, rows[i])
		ts := cp.LastSeenTS
		if ts <= 0 {
			ts = cp.FirstSeenTS
		}
		sz := estimateFindingBytes(&cp)
		if sz > r.tenantCapBytes || sz > r.globalCapBytes {
			continue
		}
		for tb.bytes+sz > r.tenantCapBytes && tb.head != nil {
			deltaGlobal -= r.removeNodeLocked(tb, tb.head)
		}

		nd := &slab[i]
		nd.rec = cp
		nd.hdr = ringNode{
			tenantID:  tenantID,
			signal:    model.SignalFindings,
			ts:        ts,
			size:      sz,
			globalSeq: baseSeq + uint64(i) + 1,
			owner:     nd,
		}
		linkTenantNodeLocked(tb, &nd.hdr)
		deltaGlobal += sz
	}
	if deltaGlobal != 0 {
		r.globalBytes.Add(deltaGlobal)
	}
	tb.mu.Unlock()

	if r.globalBytes.Load() > r.globalCapBytes {
		r.evictGlobal()
	}

	if subs := r.matchingSubscribers(tenantID, model.SignalFindings); len(subs) > 0 {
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
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return nil
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	var out []model.LogRecord
	for cur := tb.logHead; cur != nil; cur = cur.sigNext {
		if cur.hdr.seq > afterSeq && cur.hdr.ts >= minTS && cur.hdr.ts <= maxTS {
			out = append(out, cloneLog(tenantID, cur.rec))
		}
	}
	return out
}

// VisitLogs invokes fn under the per-tenant read lock for each buffered log strictly matching
// tenantID, row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS, without cloning Attrs maps.
// Callers must not mutate the passed *model.LogRecord (or its Attrs map) or call back into Ring.
func (r *Ring) VisitLogs(tenantID string, minTS, maxTS int64, afterSeq uint64, fn func(*model.LogRecord) bool) {
	if r == nil || fn == nil || tenantID == "" || maxTS < minTS {
		return
	}
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	for cur := tb.logHead; cur != nil; cur = cur.sigNext {
		if cur.hdr.seq > afterSeq && cur.hdr.ts >= minTS && cur.hdr.ts <= maxTS {
			if !fn(&cur.rec) {
				return
			}
		}
	}
}

// SnapshotSpans returns deep copies of buffered spans strictly matching tenantID,
// row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS.
func (r *Ring) SnapshotSpans(tenantID string, minTS, maxTS int64, afterSeq uint64) []model.SpanRecord {
	if tenantID == "" || maxTS < minTS {
		return nil
	}
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return nil
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	var out []model.SpanRecord
	for cur := tb.spanHead; cur != nil; cur = cur.sigNext {
		if cur.hdr.seq > afterSeq && cur.hdr.ts >= minTS && cur.hdr.ts <= maxTS {
			out = append(out, cloneSpan(tenantID, cur.rec))
		}
	}
	return out
}

// VisitSpans invokes fn under the per-tenant read lock for each buffered span strictly matching
// tenantID, row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS, without cloning Attrs or Events.
// Callers must not mutate the passed *model.SpanRecord or call back into Ring.
func (r *Ring) VisitSpans(tenantID string, minTS, maxTS int64, afterSeq uint64, fn func(*model.SpanRecord) bool) {
	if r == nil || fn == nil || tenantID == "" || maxTS < minTS {
		return
	}
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	for cur := tb.spanHead; cur != nil; cur = cur.sigNext {
		if cur.hdr.seq > afterSeq && cur.hdr.ts >= minTS && cur.hdr.ts <= maxTS {
			if !fn(&cur.rec) {
				return
			}
		}
	}
}

// SnapshotSpansNewest returns deep copies of up to limit most recent buffered spans matching
// tenantID, row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS, ordered newest-first.
func (r *Ring) SnapshotSpansNewest(tenantID string, minTS, maxTS int64, afterSeq uint64, limit int) []model.SpanRecord {
	if tenantID == "" || maxTS < minTS {
		return nil
	}
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return nil
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	var out []model.SpanRecord
	for cur := tb.spanTail; cur != nil; cur = cur.sigPrev {
		if cur.hdr.seq > afterSeq && cur.hdr.ts >= minTS && cur.hdr.ts <= maxTS {
			out = append(out, cloneSpan(tenantID, cur.rec))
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
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return nil, nil
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	if tb.byTrace == nil {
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
		switch nd := cur.owner.(type) {
		case *spanNode:
			spans = append(spans, cloneSpan(tenantID, nd.rec))
		case *logNode:
			logs = append(logs, cloneLog(tenantID, nd.rec))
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
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return nil
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	var out []model.MetricPoint
	for cur := tb.metricHead; cur != nil; cur = cur.sigNext {
		if cur.hdr.seq > afterSeq && cur.hdr.ts >= minTS && cur.hdr.ts <= maxTS {
			out = append(out, cloneMetric(tenantID, cur.rec))
		}
	}
	return out
}

// VisitMetrics invokes fn under the per-tenant read lock for each buffered metric strictly matching
// tenantID, row.Seq > afterSeq, and minTS <= row.Timestamp <= maxTS, without cloning Attrs or slices.
// Callers must not mutate the passed *model.MetricPoint or call back into Ring.
func (r *Ring) VisitMetrics(tenantID string, minTS, maxTS int64, afterSeq uint64, fn func(*model.MetricPoint) bool) {
	if r == nil || fn == nil || tenantID == "" || maxTS < minTS {
		return
	}
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	for cur := tb.metricHead; cur != nil; cur = cur.sigNext {
		if cur.hdr.seq > afterSeq && cur.hdr.ts >= minTS && cur.hdr.ts <= maxTS {
			if !fn(&cur.rec) {
				return
			}
		}
	}
}

// SnapshotSignals returns deep copies of buffered security signals strictly matching tenantID and [minTS, maxTS].
func (r *Ring) SnapshotSignals(tenantID string, minTS, maxTS int64) []model.SecuritySignal {
	if tenantID == "" || maxTS < minTS {
		return nil
	}
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return nil
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	var out []model.SecuritySignal
	for cur := tb.signalHead; cur != nil; cur = cur.sigNext {
		if cur.hdr.ts >= minTS && cur.hdr.ts <= maxTS {
			out = append(out, cloneSignal(tenantID, cur.rec))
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

	r.subsMu.Lock()
	r.subs[id] = sub
	r.subCount.Store(int64(len(r.subs)))
	r.subsMu.Unlock()

	unsub := func() {
		sub.once.Do(func() {
			close(sub.done)

			r.subsMu.Lock()
			delete(r.subs, id)
			r.subCount.Store(int64(len(r.subs)))
			r.subsMu.Unlock()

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
	r.tenantsMu.RLock()
	tbs := make([]struct {
		id string
		tb *tenantBucket
	}, 0, len(r.tenants))
	for k, tb := range r.tenants {
		tbs = append(tbs, struct {
			id string
			tb *tenantBucket
		}{id: k, tb: tb})
	}
	r.tenantsMu.RUnlock()

	tbMap := make(map[string]int64, len(tbs))
	for _, entry := range tbs {
		entry.tb.mu.RLock()
		b := entry.tb.bytes
		entry.tb.mu.RUnlock()
		if b > 0 {
			tbMap[entry.id] = b
		}
	}

	subs := int(r.subCount.Load())
	return RingStats{
		GlobalBytes: r.globalBytes.Load(),
		TenantBytes: tbMap,
		Subscribers: subs,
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

	if r.subCount.Load() > 0 {
		r.subsMu.RLock()
		for _, sub := range r.subs {
			if sub.tenantID == tenantID {
				out.Subscribers++
			}
		}
		r.subsMu.RUnlock()
	}

	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return out
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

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
		switch nd := cur.owner.(type) {
		case *logNode:
			if nd.rec.Attrs["activity_name"] == "ci_security_scan" {
				continue
			}
			svc = nd.rec.Service
			host = nd.rec.Host
		case *spanNode:
			svc = nd.rec.Service
			host = nd.rec.Host
		case *metricNode:
			svc = nd.rec.Service
			host = nd.rec.Host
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

func (r *Ring) evictGlobal() {
	r.globalEvictMu.Lock()
	defer r.globalEvictMu.Unlock()

	for r.globalBytes.Load() > r.globalCapBytes {
		r.tenantsMu.RLock()
		var oldestTB *tenantBucket
		var oldestSeq uint64
		for _, tb := range r.tenants {
			tb.mu.RLock()
			head := tb.head
			if head != nil && (oldestTB == nil || head.globalSeq < oldestSeq) {
				oldestTB = tb
				oldestSeq = head.globalSeq
			}
			tb.mu.RUnlock()
		}
		r.tenantsMu.RUnlock()

		if oldestTB == nil {
			break
		}
		oldestTB.mu.Lock()
		if oldestTB.head != nil && r.globalBytes.Load() > r.globalCapBytes {
			evicted := r.removeNodeLocked(oldestTB, oldestTB.head)
			r.globalBytes.Add(-evicted)
		}
		oldestTB.mu.Unlock()
	}
}

// PurgeTenant removes all buffered entries belonging to tenantID from the ring.
func (r *Ring) PurgeTenant(tenantID string) {
	if tenantID == "" {
		return
	}
	tb := r.getTenantBucket(tenantID)
	if tb == nil {
		return
	}
	tb.mu.Lock()
	var deltaGlobal int64
	for tb.head != nil {
		deltaGlobal -= r.removeNodeLocked(tb, tb.head)
	}
	tb.mu.Unlock()
	if deltaGlobal != 0 {
		r.globalBytes.Add(deltaGlobal)
	}
}

func linkTenantNodeLocked(tb *tenantBucket, n *ringNode) {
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
}

func (r *Ring) removeNodeLocked(tb *tenantBucket, n *ringNode) int64 {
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
	if tb.bytes < 0 || tb.head == nil {
		tb.bytes = 0
	}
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

	switch nd := n.owner.(type) {
	case *logNode:
		if nd.sigPrev != nil {
			nd.sigPrev.sigNext = nd.sigNext
		} else {
			tb.logHead = nd.sigNext
		}
		if nd.sigNext != nil {
			nd.sigNext.sigPrev = nd.sigPrev
		} else {
			tb.logTail = nd.sigPrev
		}
		nd.sigPrev = nil
		nd.sigNext = nil
		nd.rec = model.LogRecord{}
	case *spanNode:
		if nd.sigPrev != nil {
			nd.sigPrev.sigNext = nd.sigNext
		} else {
			tb.spanHead = nd.sigNext
		}
		if nd.sigNext != nil {
			nd.sigNext.sigPrev = nd.sigPrev
		} else {
			tb.spanTail = nd.sigPrev
		}
		nd.sigPrev = nil
		nd.sigNext = nil
		nd.rec = model.SpanRecord{}
	case *metricNode:
		if nd.sigPrev != nil {
			nd.sigPrev.sigNext = nd.sigNext
		} else {
			tb.metricHead = nd.sigNext
		}
		if nd.sigNext != nil {
			nd.sigNext.sigPrev = nd.sigPrev
		} else {
			tb.metricTail = nd.sigPrev
		}
		nd.sigPrev = nil
		nd.sigNext = nil
		nd.rec = model.MetricPoint{}
	case *signalNode:
		if nd.sigPrev != nil {
			nd.sigPrev.sigNext = nd.sigNext
		} else {
			tb.signalHead = nd.sigNext
		}
		if nd.sigNext != nil {
			nd.sigNext.sigPrev = nd.sigPrev
		} else {
			tb.signalTail = nd.sigPrev
		}
		nd.sigPrev = nil
		nd.sigNext = nil
		nd.rec = model.SecuritySignal{}
	case *findingNode:
		nd.rec = model.ScanFinding{}
	}

	evicted := n.size
	n.tenantPrev = nil
	n.tenantNext = nil
	n.tracePrev = nil
	n.traceNext = nil
	n.traceID = ""
	n.owner = nil
	return evicted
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
