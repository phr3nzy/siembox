package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/demo"
	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/metrics"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siem"
	"github.com/phr3nzy/siembox/internal/siql"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	"github.com/phr3nzy/siembox/internal/traces"
	"github.com/phr3nzy/siembox/internal/wal"
)

type walBatch struct {
	Logs    []model.LogRecord   `json:"logs,omitempty"`
	Spans   []model.SpanRecord  `json:"spans,omitempty"`
	Metrics []model.MetricPoint `json:"metrics,omitempty"`
}

type tenantSignalKey struct {
	tenantID string
	signal   model.SignalType
}

type l0Buffer struct {
	logs      []model.LogRecord
	spans     []model.SpanRecord
	metrics   []model.MetricPoint
	bytes     int64
	minWalSeq uint64
	maxWalSeq uint64
}

const rateWindowBuckets = 10

type rateBucket struct {
	sec    int64
	events int64
	bytes  int64
}

type tenantRateRing struct {
	buckets [rateWindowBuckets]rateBucket
}

// Coordinator wires WAL, HotRing, Columnar Parquet Storage, SiQL, SIEM, Metrics,
// Multi-tenancy, and optional Demo generation into a single unified engine implementing ingest.Sink.
type Coordinator struct {
	cfg       *config.Config
	meta      *meta.Store
	tenants   *tenant.Service
	wal       *wal.WAL
	ring      *hotring.Ring
	blob      storage.BlobStore
	storage   *storage.Engine
	siql      *siql.Engine
	siem      *siem.Engine
	metrics   *metrics.Aggregator
	demo      *demo.Generator
	bootstrap *tenant.BootstrapResult

	nextSeq atomic.Uint64
	seqMu   sync.Mutex

	l0Mu    sync.Mutex
	l0      map[tenantSignalKey]*l0Buffer
	flushMu sync.Mutex

	rateMu sync.Mutex
	rates  map[string]*tenantRateRing

	flushNotify chan struct{}
	bgCancel    context.CancelFunc
	bgWG        sync.WaitGroup

	mu      sync.Mutex
	started bool
	closed  bool
}

// NewCoordinator constructs and initializes all core Siembox subsystems under cfg.DataDir.
func NewCoordinator(cfg *config.Config) (*Coordinator, error) {
	if cfg == nil {
		cfg = config.Default()
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, fmt.Errorf("engine: mkdir data dir %s: %w", cfg.DataDir, err)
	}

	metaStore, err := meta.Open(filepath.Join(cfg.DataDir, "meta.db"))
	if err != nil {
		return nil, err
	}

	w, err := wal.Open(filepath.Join(cfg.DataDir, "wal"), 500*time.Millisecond)
	if err != nil {
		_ = metaStore.Close()
		return nil, err
	}

	blobStore, err := storage.NewLocalFSStore(filepath.Join(cfg.DataDir, "segments"))
	if err != nil {
		_ = w.Close()
		_ = metaStore.Close()
		return nil, err
	}

	ring := hotring.New(cfg.GlobalHotRingBytes, cfg.TenantHotRingBytes)
	storEngine := storage.NewEngine(blobStore, metaStore, cfg)
	tenantSvc := tenant.NewService(metaStore, cfg)
	siqlEngine := siql.New(metaStore, ring, storEngine)
	siemEngine, err := siem.New(metaStore, cfg)
	if err != nil {
		_ = w.Close()
		_ = metaStore.Close()
		return nil, err
	}
	metricsAgg := metrics.NewAggregator(0)

	return &Coordinator{
		cfg:         cfg,
		meta:        metaStore,
		tenants:     tenantSvc,
		wal:         w,
		ring:        ring,
		blob:        blobStore,
		storage:     storEngine,
		siql:        siqlEngine,
		siem:        siemEngine,
		metrics:     metricsAgg,
		l0:          make(map[tenantSignalKey]*l0Buffer),
		rates:       make(map[string]*tenantRateRing),
		flushNotify: make(chan struct{}, 1),
	}, nil
}

// Start loads built-in SIEM rules, restores checkpoints, provisions optional single-org/demo
// workspaces, replays unflushed WAL frames into HotRing + L0, and launches background workers.
func (c *Coordinator) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return nil
	}
	if c.closed {
		c.mu.Unlock()
		return errors.New("engine: coordinator is closed")
	}
	c.started = true
	c.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	if err := c.siem.LoadBuiltinRules(); err != nil {
		return err
	}
	if err := c.siem.RestoreCheckpoints(ctx, ""); err != nil {
		return err
	}

	if c.cfg.SingleOrg {
		res, err := c.tenants.BootstrapSingleOrg(ctx)
		if err != nil {
			return err
		}
		c.bootstrap = res
	}

	if c.cfg.DemoWorkspace {
		if _, err := c.tenants.BootstrapDemoWorkspace(ctx); err != nil {
			return err
		}
	}

	if err := c.replayWAL(ctx); err != nil {
		return err
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	c.bgCancel = cancel

	if c.cfg.DemoWorkspace {
		c.demo = demo.NewGenerator(c, "demo")
		if err := c.demo.EmitCycle(ctx, time.Now().UTC()); err != nil {
			cancel()
			return err
		}
		c.bgWG.Add(1)
		go func() {
			defer c.bgWG.Done()
			_ = c.demo.Run(bgCtx, 5*time.Second)
		}()
	}

	c.bgWG.Add(1)
	go c.flushLoop(bgCtx)

	c.bgWG.Add(1)
	go c.maintenanceLoop(bgCtx)

	return nil
}

// Close stops background loops, flushes buffered L0 batches to Parquet, checkpoints SIEM state,
// and closes WAL and SQLite metadata stores.
func (c *Coordinator) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cancel := c.bgCancel
	c.mu.Unlock()

	if cancel != nil {
		cancel()
		c.bgWG.Wait()
	}

	ctx, ctxCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer ctxCancel()

	var firstErr error
	if err := c.FlushAll(ctx); err != nil && !errors.Is(err, wal.ErrClosed) {
		firstErr = err
	}
	if c.siem != nil {
		_ = c.siem.CheckpointAll(ctx)
	}
	if c.wal != nil {
		if err := c.wal.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if c.meta != nil {
		if err := c.meta.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Accessors for api, cmd, and tests.
func (c *Coordinator) Config() *config.Config            { return c.cfg }
func (c *Coordinator) Meta() *meta.Store                 { return c.meta }
func (c *Coordinator) Tenants() *tenant.Service          { return c.tenants }
func (c *Coordinator) WAL() *wal.WAL                     { return c.wal }
func (c *Coordinator) Ring() *hotring.Ring               { return c.ring }
func (c *Coordinator) Storage() *storage.Engine          { return c.storage }
func (c *Coordinator) SIQL() *siql.Engine                { return c.siql }
func (c *Coordinator) SIEM() *siem.Engine                { return c.siem }
func (c *Coordinator) Metrics() *metrics.Aggregator      { return c.metrics }
func (c *Coordinator) BootstrapResult() *tenant.BootstrapResult { return c.bootstrap }

// IngestLogs durability-logs, hot-buffers, SIEM-evaluates, and L0-queues normalized logs.
func (c *Coordinator) IngestLogs(ctx context.Context, tenantID string, rows []model.LogRecord) error {
	if tenantID == "" {
		return errors.New("engine: tenant_id is required")
	}
	if len(rows) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nowNS := time.Now().UTC().UnixNano()
	batch := make([]model.LogRecord, len(rows))
	var approxBytes int64

	c.seqMu.Lock()
	for i := range rows {
		r := rows[i]
		r.TenantID = tenantID
		if r.Timestamp <= 0 {
			r.Timestamp = nowNS
		}
		if r.IngestTS <= 0 {
			r.IngestTS = nowNS
		}
		if r.Severity == "" {
			r.Severity = "INFO"
		}
		r.Seq = c.nextSeq.Add(1)
		batch[i] = r
		approxBytes += estimateLogSize(&r)
	}
	payload, err := json.Marshal(walBatch{Logs: batch})
	if err != nil {
		c.seqMu.Unlock()
		return err
	}
	walSeq, err := c.wal.Append(tenantID, model.SignalLogs, payload, false)
	if err != nil {
		c.seqMu.Unlock()
		return err
	}
	c.ring.PushLogs(tenantID, batch)
	shouldFlush := c.appendLogsL0(tenantID, batch, approxBytes, walSeq)
	c.seqMu.Unlock()

	c.observeIngest(tenantID, int64(len(batch)), int64(len(payload)))

	if sigs, err := c.siem.ProcessLogs(ctx, tenantID, batch); err == nil && len(sigs) > 0 {
		c.ring.PushSignals(tenantID, sigs)
	}
	if shouldFlush {
		c.triggerFlush()
	}
	return nil
}

// IngestSpans durability-logs, hot-buffers, RED-derives, SIEM-evaluates, and L0-queues spans.
func (c *Coordinator) IngestSpans(ctx context.Context, tenantID string, rows []model.SpanRecord) error {
	if tenantID == "" {
		return errors.New("engine: tenant_id is required")
	}
	if len(rows) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nowNS := time.Now().UTC().UnixNano()
	batch := make([]model.SpanRecord, len(rows))
	var approxBytes int64

	c.seqMu.Lock()
	for i := range rows {
		r := rows[i]
		r.TenantID = tenantID
		if r.Timestamp <= 0 {
			r.Timestamp = nowNS
		}
		if r.EndTimestamp < r.Timestamp {
			if r.DurationNS > 0 {
				r.EndTimestamp = r.Timestamp + r.DurationNS
			} else {
				r.EndTimestamp = r.Timestamp
			}
		}
		if r.DurationNS == 0 && r.EndTimestamp > r.Timestamp {
			r.DurationNS = r.EndTimestamp - r.Timestamp
		}
		r.Seq = c.nextSeq.Add(1)
		batch[i] = r
		approxBytes += estimateSpanSize(&r)
	}
	payload, err := json.Marshal(walBatch{Spans: batch})
	if err != nil {
		c.seqMu.Unlock()
		return err
	}
	walSeq, err := c.wal.Append(tenantID, model.SignalSpans, payload, false)
	if err != nil {
		c.seqMu.Unlock()
		return err
	}
	c.ring.PushSpans(tenantID, batch)
	shouldFlush := c.appendSpansL0(tenantID, batch, approxBytes, walSeq)
	c.seqMu.Unlock()

	c.observeIngest(tenantID, int64(len(batch)), int64(len(payload)))

	if redPts := traces.DeriveREDMetrics(batch); len(redPts) > 0 {
		c.metrics.Record(tenantID, redPts)
	}
	if sigs, err := c.siem.ProcessSpans(ctx, tenantID, batch); err == nil && len(sigs) > 0 {
		c.ring.PushSignals(tenantID, sigs)
	}
	if shouldFlush {
		c.triggerFlush()
	}
	return nil
}

// IngestMetrics durability-logs, hot-buffers, rolls up, and L0-queues metric points.
func (c *Coordinator) IngestMetrics(ctx context.Context, tenantID string, rows []model.MetricPoint) error {
	if tenantID == "" {
		return errors.New("engine: tenant_id is required")
	}
	if len(rows) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nowNS := time.Now().UTC().UnixNano()
	batch := make([]model.MetricPoint, len(rows))
	var approxBytes int64

	c.seqMu.Lock()
	for i := range rows {
		r := rows[i]
		r.TenantID = tenantID
		if r.Timestamp <= 0 {
			r.Timestamp = nowNS
		}
		if r.Kind == "" {
			r.Kind = model.MetricKindGauge
		}
		r.Seq = c.nextSeq.Add(1)
		batch[i] = r
		approxBytes += estimateMetricSize(&r)
	}
	payload, err := json.Marshal(walBatch{Metrics: batch})
	if err != nil {
		c.seqMu.Unlock()
		return err
	}
	walSeq, err := c.wal.Append(tenantID, model.SignalMetrics, payload, false)
	if err != nil {
		c.seqMu.Unlock()
		return err
	}
	c.ring.PushMetrics(tenantID, batch)
	shouldFlush := c.appendMetricsL0(tenantID, batch, approxBytes, walSeq)
	c.seqMu.Unlock()

	c.observeIngest(tenantID, int64(len(batch)), int64(len(payload)))
	c.metrics.Record(tenantID, batch)

	if shouldFlush {
		c.triggerFlush()
	}
	return nil
}

// FlushAll flushes all buffered L0 telemetry batches to immutable Parquet segments and truncates the WAL.
func (c *Coordinator) FlushAll(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c.flushMu.Lock()
	defer c.flushMu.Unlock()

	c.l0Mu.Lock()
	if len(c.l0) == 0 {
		c.l0Mu.Unlock()
		return nil
	}
	snapshot := make(map[tenantSignalKey]*l0Buffer, len(c.l0))
	for k, b := range c.l0 {
		if len(b.logs) == 0 && len(b.spans) == 0 && len(b.metrics) == 0 {
			continue
		}
		snapshot[k] = b
	}
	c.l0 = make(map[tenantSignalKey]*l0Buffer)
	c.l0Mu.Unlock()

	if len(snapshot) == 0 {
		return nil
	}

	var (
		keys             = make([]tenantSignalKey, 0, len(snapshot))
		maxFlushedWalSeq uint64
	)
	for k := range snapshot {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].tenantID != keys[j].tenantID {
			return keys[i].tenantID < keys[j].tenantID
		}
		return keys[i].signal < keys[j].signal
	})

	for idx, k := range keys {
		b := snapshot[k]
		var err error
		switch k.signal {
		case model.SignalLogs:
			if len(b.logs) > 0 {
				_, err = c.storage.WriteLogSegment(ctx, k.tenantID, 0, b.logs)
			}
		case model.SignalSpans:
			if len(b.spans) > 0 {
				_, err = c.storage.WriteSpanSegment(ctx, k.tenantID, 0, b.spans)
			}
		case model.SignalMetrics:
			if len(b.metrics) > 0 {
				_, err = c.storage.WriteMetricSegment(ctx, k.tenantID, 0, b.metrics)
			}
		}
		if err != nil {
			// Put un-flushed items back so nothing is lost on transient error.
			c.requeueL0(keys[idx:], snapshot)
			return err
		}
		if b.maxWalSeq > maxFlushedWalSeq {
			maxFlushedWalSeq = b.maxWalSeq
		}
	}

	c.l0Mu.Lock()
	var minPendingWalSeq uint64
	for _, b := range c.l0 {
		if b.minWalSeq > 0 && (minPendingWalSeq == 0 || b.minWalSeq < minPendingWalSeq) {
			minPendingWalSeq = b.minWalSeq
		}
	}
	c.l0Mu.Unlock()

	truncateBefore := maxFlushedWalSeq + 1
	if minPendingWalSeq > 0 && minPendingWalSeq < truncateBefore {
		truncateBefore = minPendingWalSeq
	}
	if truncateBefore > 1 {
		if err := c.wal.TruncateBefore(truncateBefore); err != nil && !errors.Is(err, wal.ErrClosed) {
			return err
		}
	}
	return nil
}

// FetchTenantSpans returns deduplicated spans for tenantID in [minTS, maxTS] across cold Parquet and HotRing.
// When both minTS <= 0 and maxTS <= 0, it defaults to [now - 1h, now + 1m] and caps total scanned spans at 10000.
func (c *Coordinator) FetchTenantSpans(ctx context.Context, tenantID string, minTS, maxTS int64) ([]model.SpanRecord, error) {
	const maxSpans = 10000

	if minTS <= 0 && maxTS <= 0 {
		now := time.Now().UTC()
		minTS = now.Add(-1 * time.Hour).UnixNano()
		maxTS = now.Add(1 * time.Minute).UnixNano()
	} else {
		if minTS < 0 {
			minTS = 0
		}
		if maxTS <= 0 {
			maxTS = math.MaxInt64
		}
	}
	if maxTS < minTS {
		return nil, nil
	}

	segs, err := c.meta.ListSegments(ctx, tenantID, model.SignalSpans, minTS, maxTS)
	if err != nil {
		return nil, err
	}

	var maxFlushedSeq uint64
	seenSeq := make(map[uint64]bool)
	var out []model.SpanRecord

	for _, seg := range segs {
		if len(out) >= maxSpans {
			break
		}
		if seg.TenantID != tenantID {
			continue
		}
		if seg.MaxSeq > maxFlushedSeq {
			maxFlushedSeq = seg.MaxSeq
		}
		opts := storage.ScanOptions{MinTS: minTS, MaxTS: maxTS, Limit: maxSpans - len(out)}
		if _, _, err := c.storage.ScanSpans(ctx, seg, opts, func(sp model.SpanRecord) bool {
			if len(out) >= maxSpans {
				return false
			}
			if sp.TenantID != tenantID {
				return true
			}
			if sp.Seq > 0 {
				if seenSeq[sp.Seq] {
					return true
				}
				seenSeq[sp.Seq] = true
			}
			out = append(out, sp)
			return len(out) < maxSpans
		}); err != nil {
			return nil, err
		}
	}

	if len(out) < maxSpans {
		hot := c.ring.SnapshotSpans(tenantID, minTS, maxTS, maxFlushedSeq)
		for _, sp := range hot {
			if sp.TenantID != tenantID {
				continue
			}
			if sp.Seq > 0 {
				if seenSeq[sp.Seq] {
					continue
				}
				seenSeq[sp.Seq] = true
			}
			out = append(out, sp)
			if len(out) >= maxSpans {
				break
			}
		}
	}
	return out, nil
}

// LookupTrace retrieves spans and correlated logs for (tenantID, traceID) across both cold Parquet and HotRing.
func (c *Coordinator) LookupTrace(ctx context.Context, tenantID, traceID string) ([]model.SpanRecord, []model.LogRecord, error) {
	coldSpans, coldLogs, err := c.storage.LookupTrace(ctx, tenantID, traceID)
	if err != nil {
		return nil, nil, err
	}

	seenSpan := make(map[uint64]bool, len(coldSpans))
	for _, sp := range coldSpans {
		if sp.Seq > 0 {
			seenSpan[sp.Seq] = true
		}
	}
	seenLog := make(map[uint64]bool, len(coldLogs))
	for _, lg := range coldLogs {
		if lg.Seq > 0 {
			seenLog[lg.Seq] = true
		}
	}

	spans := append([]model.SpanRecord(nil), coldSpans...)
	for _, sp := range c.ring.SnapshotSpans(tenantID, 0, math.MaxInt64, 0) {
		if sp.TenantID != tenantID || sp.TraceID != traceID {
			continue
		}
		if sp.Seq > 0 && seenSpan[sp.Seq] {
			continue
		}
		spans = append(spans, sp)
	}

	logs := append([]model.LogRecord(nil), coldLogs...)
	for _, lg := range c.ring.SnapshotLogs(tenantID, 0, math.MaxInt64, 0) {
		if lg.TenantID != tenantID || lg.TraceID != traceID {
			continue
		}
		if lg.Seq > 0 && seenLog[lg.Seq] {
			continue
		}
		logs = append(logs, lg)
	}

	return spans, logs, nil
}

// IngestRates returns the trailing 10-second average events/sec and bytes/sec for tenantID.
func (c *Coordinator) IngestRates(tenantID string) (eps float64, bytesPerSec float64) {
	nowSec := time.Now().Unix()
	cutoff := nowSec - rateWindowBuckets + 1

	c.rateMu.Lock()
	ring := c.rates[tenantID]
	if ring == nil {
		c.rateMu.Unlock()
		return 0, 0
	}
	var totalEvents, totalBytes int64
	for _, b := range ring.buckets {
		if b.sec >= cutoff && b.sec <= nowSec {
			totalEvents += b.events
			totalBytes += b.bytes
		}
	}
	c.rateMu.Unlock()

	return float64(totalEvents) / float64(rateWindowBuckets), float64(totalBytes) / float64(rateWindowBuckets)
}

func (c *Coordinator) observeIngest(tenantID string, events, bytes int64) {
	nowSec := time.Now().Unix()
	idx := int(nowSec % rateWindowBuckets)

	c.rateMu.Lock()
	ring := c.rates[tenantID]
	if ring == nil {
		ring = &tenantRateRing{}
		c.rates[tenantID] = ring
	}
	if ring.buckets[idx].sec != nowSec {
		ring.buckets[idx] = rateBucket{sec: nowSec}
	}
	ring.buckets[idx].events += events
	ring.buckets[idx].bytes += bytes
	c.rateMu.Unlock()
}

func (c *Coordinator) replayWAL(ctx context.Context) error {
	tenants, err := c.meta.ListTenants(ctx)
	if err != nil {
		return err
	}
	maxFlushed := make(map[tenantSignalKey]uint64)
	var globalMaxSeq uint64

	for _, t := range tenants {
		segs, err := c.meta.ListSegments(ctx, t.ID, "", 0, math.MaxInt64)
		if err != nil {
			return err
		}
		for _, seg := range segs {
			k := tenantSignalKey{tenantID: t.ID, signal: seg.Signal}
			if seg.MaxSeq > maxFlushed[k] {
				maxFlushed[k] = seg.MaxSeq
			}
			if seg.MaxSeq > globalMaxSeq {
				globalMaxSeq = seg.MaxSeq
			}
		}
	}

	err = c.wal.Replay(func(walSeq uint64, tenantID string, signal model.SignalType, payload []byte) error {
		var b walBatch
		if err := json.Unmarshal(payload, &b); err != nil {
			return nil
		}
		flushedSeq := maxFlushed[tenantSignalKey{tenantID: tenantID, signal: signal}]

		switch signal {
		case model.SignalLogs:
			var kept []model.LogRecord
			var approx int64
			for _, r := range b.Logs {
				r.TenantID = tenantID
				if r.Seq > globalMaxSeq {
					globalMaxSeq = r.Seq
				}
				if r.Seq > flushedSeq {
					kept = append(kept, r)
					approx += estimateLogSize(&r)
				}
			}
			if len(kept) > 0 {
				c.ring.PushLogs(tenantID, kept)
				c.appendLogsL0(tenantID, kept, approx, walSeq)
			}

		case model.SignalSpans:
			var kept []model.SpanRecord
			var approx int64
			for _, r := range b.Spans {
				r.TenantID = tenantID
				if r.Seq > globalMaxSeq {
					globalMaxSeq = r.Seq
				}
				if r.Seq > flushedSeq {
					kept = append(kept, r)
					approx += estimateSpanSize(&r)
				}
			}
			if len(kept) > 0 {
				c.ring.PushSpans(tenantID, kept)
				c.appendSpansL0(tenantID, kept, approx, walSeq)
				if redPts := traces.DeriveREDMetrics(kept); len(redPts) > 0 {
					c.metrics.Record(tenantID, redPts)
				}
			}

		case model.SignalMetrics:
			var kept []model.MetricPoint
			var approx int64
			for _, r := range b.Metrics {
				r.TenantID = tenantID
				if r.Seq > globalMaxSeq {
					globalMaxSeq = r.Seq
				}
				if r.Seq > flushedSeq {
					kept = append(kept, r)
					approx += estimateMetricSize(&r)
				}
			}
			if len(kept) > 0 {
				c.ring.PushMetrics(tenantID, kept)
				c.appendMetricsL0(tenantID, kept, approx, walSeq)
				c.metrics.Record(tenantID, kept)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	c.nextSeq.Store(globalMaxSeq)
	return nil
}

func (c *Coordinator) appendLogsL0(tenantID string, rows []model.LogRecord, approxBytes int64, walSeq uint64) bool {
	c.l0Mu.Lock()
	defer c.l0Mu.Unlock()
	b := c.getOrCreateL0Locked(tenantID, model.SignalLogs, walSeq)
	b.logs = append(b.logs, rows...)
	b.bytes += approxBytes
	return b.bytes >= c.cfg.FlushMaxBytes
}

func (c *Coordinator) appendSpansL0(tenantID string, rows []model.SpanRecord, approxBytes int64, walSeq uint64) bool {
	c.l0Mu.Lock()
	defer c.l0Mu.Unlock()
	b := c.getOrCreateL0Locked(tenantID, model.SignalSpans, walSeq)
	b.spans = append(b.spans, rows...)
	b.bytes += approxBytes
	return b.bytes >= c.cfg.FlushMaxBytes
}

func (c *Coordinator) appendMetricsL0(tenantID string, rows []model.MetricPoint, approxBytes int64, walSeq uint64) bool {
	c.l0Mu.Lock()
	defer c.l0Mu.Unlock()
	b := c.getOrCreateL0Locked(tenantID, model.SignalMetrics, walSeq)
	b.metrics = append(b.metrics, rows...)
	b.bytes += approxBytes
	return b.bytes >= c.cfg.FlushMaxBytes
}

func (c *Coordinator) getOrCreateL0Locked(tenantID string, sig model.SignalType, walSeq uint64) *l0Buffer {
	k := tenantSignalKey{tenantID: tenantID, signal: sig}
	b := c.l0[k]
	if b == nil {
		b = &l0Buffer{minWalSeq: walSeq, maxWalSeq: walSeq}
		c.l0[k] = b
		return b
	}
	if walSeq > 0 {
		if b.minWalSeq == 0 || walSeq < b.minWalSeq {
			b.minWalSeq = walSeq
		}
		if walSeq > b.maxWalSeq {
			b.maxWalSeq = walSeq
		}
	}
	return b
}

func (c *Coordinator) requeueL0(keys []tenantSignalKey, snapshot map[tenantSignalKey]*l0Buffer) {
	c.l0Mu.Lock()
	defer c.l0Mu.Unlock()
	for _, k := range keys {
		old := snapshot[k]
		if old == nil {
			continue
		}
		cur := c.l0[k]
		if cur == nil {
			c.l0[k] = old
			continue
		}
		merged := &l0Buffer{
			logs:      append(old.logs, cur.logs...),
			spans:     append(old.spans, cur.spans...),
			metrics:   append(old.metrics, cur.metrics...),
			bytes:     old.bytes + cur.bytes,
			minWalSeq: minNonZero(old.minWalSeq, cur.minWalSeq),
			maxWalSeq: maxUint64(old.maxWalSeq, cur.maxWalSeq),
		}
		c.l0[k] = merged
	}
}

func (c *Coordinator) triggerFlush() {
	select {
	case c.flushNotify <- struct{}{}:
	default:
	}
}

func (c *Coordinator) flushLoop(ctx context.Context) {
	defer c.bgWG.Done()
	interval := c.cfg.FlushInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.FlushAll(ctx)
		case <-c.flushNotify:
			_ = c.FlushAll(ctx)
		}
	}
}

func (c *Coordinator) maintenanceLoop(ctx context.Context) {
	defer c.bgWG.Done()
	compactTicker := time.NewTicker(1 * time.Minute)
	checkpointTicker := time.NewTicker(30 * time.Second)
	defer compactTicker.Stop()
	defer checkpointTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-compactTicker.C:
			_, _ = c.storage.CompactOnce(ctx, "")
			_, _ = c.storage.EnforceRetention(ctx, "", time.Now().UTC())
		case <-checkpointTicker.C:
			_ = c.siem.CheckpointAll(ctx)
		}
	}
}

func estimateLogSize(r *model.LogRecord) int64 {
	n := int64(64 + len(r.TenantID) + len(r.TraceID) + len(r.SpanID) + len(r.Severity) + len(r.Service) + len(r.Host) + len(r.Body))
	for k, v := range r.Attrs {
		n += int64(len(k) + len(v) + 16)
	}
	return n
}

func estimateSpanSize(r *model.SpanRecord) int64 {
	n := int64(64 + len(r.TenantID) + len(r.TraceID) + len(r.SpanID) + len(r.ParentSpanID) + len(r.Service) + len(r.Operation) + len(r.Kind) + len(r.StatusCode) + len(r.StatusMsg) + len(r.Host))
	for k, v := range r.Attrs {
		n += int64(len(k) + len(v) + 16)
	}
	return n
}

func estimateMetricSize(r *model.MetricPoint) int64 {
	n := int64(64 + len(r.TenantID) + len(r.Name) + len(r.Kind) + len(r.Service) + len(r.Host) + len(r.ExemplarTraceID) + len(r.ExemplarSpanID))
	for k, v := range r.Attrs {
		n += int64(len(k) + len(v) + 16)
	}
	return n
}

func minNonZero(a, b uint64) uint64 {
	if a == 0 {
		return b
	}
	if b == 0 || a < b {
		return a
	}
	return b
}

func maxUint64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}
