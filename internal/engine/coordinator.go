package engine

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/crypto"
	"github.com/phr3nzy/siembox/internal/demo"
	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/integrations"
	"github.com/phr3nzy/siembox/internal/metrics"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/scans"
	"github.com/phr3nzy/siembox/internal/siem"
	"github.com/phr3nzy/siembox/internal/siql"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	"github.com/phr3nzy/siembox/internal/traces"
	"github.com/phr3nzy/siembox/internal/wal"
)

type backpressureError string

func (e backpressureError) Error() string      { return string(e) }
func (e backpressureError) Backpressure() bool { return true }

var (
	// ErrClosed is returned when an ingest operation is attempted after Coordinator.Close begins.
	ErrClosed = errors.New("engine: coordinator is closed")
	// ErrBackpressure is returned when buffered L0 bytes exceed the configured pending cap.
	ErrBackpressure error = backpressureError("engine: l0 buffer backpressure limit exceeded")
)

const (
	maxPooledWALBatchCap = 4 << 20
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
	logChunks    [][]model.LogRecord
	spanChunks   [][]model.SpanRecord
	metricChunks [][]model.MetricPoint
	totalRows    int
	bytes        int64
	rawBytes     int64
	walBytes     int64
	minWalSeq    uint64
	maxWalSeq    uint64
}

// IngestRateStats reports trailing 10-second per-tenant total and per-signal ingestion rates.
type IngestRateStats struct {
	EPS         float64 `json:"eps"`
	BytesPerSec float64 `json:"bytes_per_sec"`
	LogsEPS     float64 `json:"logs_eps"`
	SpansEPS    float64 `json:"spans_eps"`
	MetricsEPS  float64 `json:"metrics_eps"`
}

// L0BufferStats reports strictly tenant-isolated unflushed L0 buffer and WAL frame state.
type L0BufferStats struct {
	BufferedRows    int64 `json:"buffered_rows"`
	BufferedBytes   int64 `json:"buffered_bytes"`
	WALBytes        int64 `json:"wal_bytes"`
	LogsRows        int64 `json:"logs_rows"`
	SpansRows       int64 `json:"spans_rows"`
	MetricsRows     int64 `json:"metrics_rows"`
	LogsRawBytes    int64 `json:"logs_raw_bytes"`
	SpansRawBytes   int64 `json:"spans_raw_bytes"`
	MetricsRawBytes int64 `json:"metrics_raw_bytes"`
}

const rateWindowBuckets = 10

type rateBucket struct {
	sec          int64
	events       int64
	bytes        int64
	logEvents    int64
	spanEvents   int64
	metricEvents int64
}

type tenantRateRing struct {
	buckets [rateWindowBuckets]rateBucket
}

// Coordinator wires WAL, HotRing, Columnar Parquet Storage, SiQL, SIEM, Metrics,
// Multi-tenancy, and optional Demo generation into a single unified engine implementing ingest.Sink.
type Coordinator struct {
	cfg       *config.Config
	vault     *crypto.Vault
	meta      *meta.Store
	tenants   *tenant.Service
	wal       *wal.WAL
	ring      *hotring.Ring
	localBlob *storage.LocalFSStore
	blob      storage.BlobStore
	storage   *storage.Engine
	siql      *siql.Engine
	siem      *siem.Engine
	anomalies *siem.AnomalyDetector
	stories   *siem.StoryCorrelator
	webhooks  *siem.WebhookDispatcher
	metrics   *metrics.Aggregator
	topo      *topologyRollup
	demo      *demo.Generator
	bootstrap *tenant.BootstrapResult

	nextSeq         atomic.Uint64
	webhookDrops    atomic.Uint64
	walReplayErrors atomic.Uint64
	tenantLocks     sync.Map // map[string]*sync.Mutex
	commandEpochs   sync.Map // map[string]*atomic.Uint64

	ingestFlushMu sync.RWMutex
	l0Mu          sync.Mutex
	l0            map[tenantSignalKey]*l0Buffer
	l0Bytes       int64
	maxL0Bytes    int64
	flushMu       sync.Mutex

	rateMu sync.Mutex
	rates  map[string]*tenantRateRing

	cmdBufMu      sync.Mutex
	pendingAssets map[runtimeAssetKey]*model.RuntimeAsset
	pendingWAF    map[pendingWAFKey]*pendingWAFCounts

	cleanupTokMu sync.Mutex
	cleanupToks  map[string]cleanupConfirmRecord

	flushNotify chan struct{}
	webhookCh   chan webhookDispatchJob
	bgCtx       context.Context
	bgCancel    context.CancelFunc
	bgWG        sync.WaitGroup

	mu        sync.Mutex
	started   bool
	closed    bool
	startedAt time.Time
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

	vault, err := crypto.NewVault(cfg.EncryptionKey, cfg.DataDir)
	if err != nil {
		return nil, err
	}

	metaStore, err := meta.Open(filepath.Join(cfg.DataDir, "meta.db"))
	if err != nil {
		return nil, err
	}
	metaStore.SetVault(vault)

	w, err := wal.Open(filepath.Join(cfg.DataDir, "wal"), 500*time.Millisecond)
	if err != nil {
		_ = metaStore.Close()
		return nil, err
	}

	localBlob, err := storage.NewLocalFSStore(filepath.Join(cfg.DataDir, "segments"))
	if err != nil {
		_ = w.Close()
		_ = metaStore.Close()
		return nil, err
	}

	ring := hotring.New(cfg.GlobalHotRingBytes, cfg.TenantHotRingBytes)
	storEngine := storage.NewEngine(localBlob, metaStore, cfg)

	var activeBlob storage.BlobStore = localBlob
	effectiveBackend := cfg.StorageBackend
	effectiveS3Cfg := storage.S3Config{
		Endpoint:     cfg.S3Endpoint,
		Region:       cfg.S3Region,
		Bucket:       cfg.S3Bucket,
		Prefix:       cfg.S3Prefix,
		AccessKey:    cfg.S3AccessKey,
		SecretKey:    cfg.S3SecretKey,
		SessionToken: cfg.S3SessionToken,
		UsePathStyle: cfg.S3PathStyle,
	}
	effectiveCacheBytes := cfg.ObjectCacheBytes
	if effectiveBackend == "local" && strings.TrimSpace(effectiveS3Cfg.Endpoint) == "" && strings.TrimSpace(effectiveS3Cfg.Bucket) == "" {
		if savedIS, sErr := metaStore.GetInstanceSettings(context.Background()); sErr == nil && savedIS != nil {
			if (savedIS.StorageBackend == "s3" || savedIS.StorageBackend == "r2") && strings.TrimSpace(savedIS.S3Bucket) != "" {
				ep := strings.TrimSpace(savedIS.S3Endpoint)
				if ep == "" && savedIS.StorageBackend == "s3" && strings.TrimSpace(savedIS.S3Region) != "" && !strings.EqualFold(strings.TrimSpace(savedIS.S3Region), "auto") {
					ep = "https://s3." + strings.TrimSpace(savedIS.S3Region) + ".amazonaws.com"
				}
				if ep != "" {
					effectiveBackend = savedIS.StorageBackend
					effectiveS3Cfg = storage.S3Config{
						Endpoint:     ep,
						Region:       savedIS.S3Region,
						Bucket:       savedIS.S3Bucket,
						Prefix:       savedIS.S3Prefix,
						AccessKey:    savedIS.S3AccessKey,
						SecretKey:    savedIS.S3SecretKey,
						SessionToken: savedIS.S3SessionToken,
						UsePathStyle: savedIS.S3PathStyle,
						HTTPClient:   integrations.NewSafeHTTPClient(cfg.AllowPrivateWebhooks, 60*time.Second),
					}
					if savedIS.ObjectCacheBytes > 0 {
						effectiveCacheBytes = savedIS.ObjectCacheBytes
					}
				}
			}
		}
	}
	if effectiveBackend == "s3" && strings.TrimSpace(effectiveS3Cfg.Endpoint) == "" && strings.TrimSpace(effectiveS3Cfg.Region) != "" && !strings.EqualFold(strings.TrimSpace(effectiveS3Cfg.Region), "auto") {
		effectiveS3Cfg.Endpoint = "https://s3." + strings.TrimSpace(effectiveS3Cfg.Region) + ".amazonaws.com"
	}
	if (effectiveBackend == "s3" || effectiveBackend == "r2") &&
		strings.TrimSpace(effectiveS3Cfg.Endpoint) != "" && strings.TrimSpace(effectiveS3Cfg.Bucket) != "" {
		s3Store, sErr := storage.NewS3StoreWithConfig(effectiveS3Cfg)
		if sErr != nil {
			_ = w.Close()
			_ = metaStore.Close()
			return nil, sErr
		}
		cacheDir := filepath.Join(cfg.DataDir, "cache", "blobs", blobCacheNamespace(effectiveBackend, effectiveS3Cfg))
		cached, cErr := storage.NewCachedBlobStore(s3Store, cacheDir, effectiveCacheBytes)
		if cErr != nil {
			_ = w.Close()
			_ = metaStore.Close()
			return nil, cErr
		}
		if err := storEngine.SwitchBackend(effectiveBackend, cached); err != nil {
			_ = w.Close()
			_ = metaStore.Close()
			return nil, err
		}
		activeBlob = cached
	}

	tenantSvc := tenant.NewService(metaStore, cfg)
	siqlEngine := siql.New(metaStore, ring, storEngine)
	siemEngine, err := siem.New(metaStore, cfg)
	if err != nil {
		_ = w.Close()
		_ = metaStore.Close()
		return nil, err
	}
	metricsAgg := metrics.NewAggregator(0)
	anomalyDet := siem.NewAnomalyDetector(metaStore, cfg.AnomalyWarmupEvents, cfg.AnomalyWarmupDuration)
	storyCorr := siem.NewStoryCorrelator(metaStore)
	webhookDisp := siem.NewSafeWebhookClient(cfg.AllowPrivateWebhooks, 5*time.Second)
	maxL0 := max(cfg.FlushMaxBytes*8, int64(64<<20))

	return &Coordinator{
		cfg:           cfg,
		vault:         vault,
		meta:          metaStore,
		tenants:       tenantSvc,
		wal:           w,
		ring:          ring,
		localBlob:     localBlob,
		blob:          activeBlob,
		storage:       storEngine,
		siql:          siqlEngine,
		siem:          siemEngine,
		anomalies:     anomalyDet,
		stories:       storyCorr,
		webhooks:      webhookDisp,
		metrics:       metricsAgg,
		topo:          newTopologyRollup(),
		l0:            make(map[tenantSignalKey]*l0Buffer),
		maxL0Bytes:    maxL0,
		rates:         make(map[string]*tenantRateRing),
		pendingAssets: make(map[runtimeAssetKey]*model.RuntimeAsset),
		pendingWAF:    make(map[pendingWAFKey]*pendingWAFCounts),
		cleanupToks:   make(map[string]cleanupConfirmRecord),
		flushNotify:   make(chan struct{}, 1),
		webhookCh:     make(chan webhookDispatchJob, 256),
		startedAt:     time.Now().UTC(),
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

	moreRawBackfill, _ := c.storage.BackfillLegacySegmentRawBytesLimit(ctx, 64)

	if err := c.replayWAL(ctx); err != nil {
		return err
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.bgCtx = bgCtx
	c.bgCancel = cancel
	c.mu.Unlock()

	if moreRawBackfill {
		c.bgWG.Add(1)
		go func() {
			defer c.bgWG.Done()
			_ = c.storage.BackfillLegacySegmentRawBytes(bgCtx)
		}()
	}

	if c.cfg.DemoWorkspace {
		existingRuns, _ := c.meta.ListScanRuns(ctx, "demo", "", "", 1)
		c.demo = demo.NewGeneratorWithScanState(c, "demo", len(existingRuns) > 0)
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

	c.bgWG.Add(1)
	go c.compactionLoop(bgCtx)

	c.bgWG.Add(1)
	go c.webhookWorkerLoop(bgCtx)

	return nil
}

// Close stops background loops, flushes buffered L0 batches to Parquet, checkpoints SIEM state,
// drains pending compaction tombstones, and closes WAL and SQLite metadata stores.
func (c *Coordinator) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cancel := c.bgCancel
	c.mu.Unlock()

	// Wait for any in-flight Ingest* calls holding ingestFlushMu.RLock to finish WAL+L0 insertion.
	c.ingestFlushMu.Lock()
	c.ingestFlushMu.Unlock()

	if cancel != nil {
		cancel()
		c.bgWG.Wait()
	}

	ctx, ctxCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer ctxCancel()

	var firstErr error
	if err := c.FlushCommandBuffers(ctx); err != nil {
		firstErr = err
	}
	if err := c.FlushAll(ctx); err != nil && !errors.Is(err, wal.ErrClosed) {
		if firstErr == nil {
			firstErr = err
		}
	}
	if c.siem != nil {
		_ = c.siem.CheckpointAll(ctx)
	}
	if c.tenants != nil {
		_ = c.tenants.FlushLastUsed(ctx)
	}
	if c.storage != nil {
		c.storage.DrainTombstones(ctx, true)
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
func (c *Coordinator) Config() *config.Config           { return c.cfg }
func (c *Coordinator) Vault() *crypto.Vault             { return c.vault }
func (c *Coordinator) Meta() *meta.Store                { return c.meta }
func (c *Coordinator) Tenants() *tenant.Service         { return c.tenants }
func (c *Coordinator) WAL() *wal.WAL                    { return c.wal }
func (c *Coordinator) Ring() *hotring.Ring              { return c.ring }
func (c *Coordinator) Storage() *storage.Engine         { return c.storage }
func (c *Coordinator) LocalBlob() *storage.LocalFSStore { return c.localBlob }

// SwitchStorageBackend hot-swaps the active cold storage writer ("local", "s3", or "r2")
// while preserving local read fallback for pre-existing local segments.
func (c *Coordinator) SwitchStorageBackend(backend string, s3Cfg storage.S3Config) error {
	b := strings.ToLower(strings.TrimSpace(backend))
	if b == "" || b == "local" {
		if c.localBlob == nil {
			return errors.New("engine: local blob store not initialized")
		}
		if err := c.storage.SwitchBackend("local", c.localBlob); err != nil {
			return err
		}
		c.mu.Lock()
		c.blob = c.localBlob
		c.mu.Unlock()
		return nil
	}
	if b != "s3" && b != "r2" {
		return fmt.Errorf("engine: unsupported storage backend %q", backend)
	}
	s3Store, err := storage.NewS3StoreWithConfig(s3Cfg)
	if err != nil {
		return err
	}
	cacheDir := filepath.Join(c.cfg.DataDir, "cache", "blobs", blobCacheNamespace(b, s3Cfg))
	cached, err := storage.NewCachedBlobStore(s3Store, cacheDir, c.cfg.ObjectCacheBytes)
	if err != nil {
		return err
	}
	if err := c.storage.SwitchBackend(b, cached); err != nil {
		return err
	}
	c.mu.Lock()
	c.blob = cached
	c.mu.Unlock()
	return nil
}

func blobCacheNamespace(backend string, s3Cfg storage.S3Config) string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		strings.ToLower(strings.TrimSpace(backend)),
		strings.TrimRight(strings.TrimSpace(s3Cfg.Endpoint), "/"),
		strings.TrimSpace(s3Cfg.Bucket),
		strings.Trim(strings.TrimSpace(s3Cfg.Prefix), "/"),
	}, "|")))
	return strings.ToLower(strings.TrimSpace(backend)) + "-" + hex.EncodeToString(h[:8])
}
func (c *Coordinator) SIQL() *siql.Engine                         { return c.siql }
func (c *Coordinator) SIEM() *siem.Engine                         { return c.siem }
func (c *Coordinator) Anomalies() *siem.AnomalyDetector           { return c.anomalies }
func (c *Coordinator) Stories() *siem.StoryCorrelator             { return c.stories }
func (c *Coordinator) WebhookDispatcher() *siem.WebhookDispatcher { return c.webhooks }
func (c *Coordinator) Metrics() *metrics.Aggregator               { return c.metrics }
func (c *Coordinator) BootstrapResult() *tenant.BootstrapResult   { return c.bootstrap }
func (c *Coordinator) WebhookDrops() uint64                       { return c.webhookDrops.Load() }
func (c *Coordinator) WALReplayErrors() uint64                    { return c.walReplayErrors.Load() }
func (c *Coordinator) StartedAt() time.Time                       { return c.startedAt }

// SetMaxPendingL0BytesForTest overrides the L0 backpressure byte cap for deterministic testing.
func (c *Coordinator) SetMaxPendingL0BytesForTest(n int64) {
	c.l0Mu.Lock()
	c.maxL0Bytes = n
	c.l0Mu.Unlock()
}

func (c *Coordinator) isClosed() bool {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	return closed
}

func (c *Coordinator) checkL0Backpressure(incomingApproxBytes int64) bool {
	c.l0Mu.Lock()
	limit := c.maxL0Bytes
	if limit <= 0 {
		limit = max(c.cfg.FlushMaxBytes*8, int64(64<<20))
	}
	over := c.l0Bytes >= limit || c.l0Bytes+incomingApproxBytes > limit
	c.l0Mu.Unlock()
	return over
}
func (c *Coordinator) ActiveStorageBackend() string {
	if c == nil || c.storage == nil {
		return "local"
	}
	return c.storage.ActiveBackend()
}

// CommandEpoch returns a monotonic per-tenant invalidation counter for Command Center fleet snapshots.
func (c *Coordinator) CommandEpoch(tenantID string) uint64 {
	if c == nil || tenantID == "" {
		return 0
	}
	if v, ok := c.commandEpochs.Load(tenantID); ok {
		return v.(*atomic.Uint64).Load()
	}
	return 0
}

// BumpCommandEpoch increments the per-tenant invalidation counter for Command Center fleet snapshots.
func (c *Coordinator) BumpCommandEpoch(tenantID string) {
	if c == nil || tenantID == "" {
		return
	}
	if v, ok := c.commandEpochs.Load(tenantID); ok {
		v.(*atomic.Uint64).Add(1)
		return
	}
	ctr := &atomic.Uint64{}
	actual, _ := c.commandEpochs.LoadOrStore(tenantID, ctr)
	actual.(*atomic.Uint64).Add(1)
}

// IngestScan parses a SARIF, Trivy, Semgrep, or Gitleaks report, reconciles open/resolved findings
// in SQLite, fans out findings to HotRing live-tail subscribers, and emits a structured
// ci_security_scan log event so streaming SIEM detections and Entity Risk evaluate the scan run.
func (c *Coordinator) IngestScan(
	ctx context.Context,
	tenantID string,
	ingestMeta model.ScanIngestMetadata,
	rawPayload []byte,
) (*model.ScanIngestResult, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("engine: tenant_id is required")
	}
	if c.isClosed() {
		return nil, ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := time.Now().UTC()
	parsed, err := scans.Parse(ingestMeta, rawPayload, now)
	if err != nil {
		return nil, err
	}

	res, err := c.meta.RecordScanRunWithGate(
		ctx,
		tenantID,
		parsed.Run,
		parsed.Findings,
		parsed.Reconcile,
		parsed.GateFailedOverride,
	)
	if err != nil {
		return nil, err
	}

	if c.ring != nil && len(res.Findings) > 0 {
		c.ring.PushFindings(tenantID, res.Findings)
	}

	// Emit normalized ci_security_scan telemetry event into the unified log + SIEM stream.
	svc := res.Run.Service
	if svc == "" {
		svc = "ci-scanner"
	}
	sev := "INFO"
	sevNum := int32(9)
	if res.Run.CriticalCount > 0 || res.Run.SecretCount > 0 {
		sev = "ERROR"
		sevNum = 17
	} else if res.Run.HighCount > 0 || res.Run.GateFailed {
		sev = "WARN"
		sevNum = 13
	}

	var topIDs []string
	seenTop := make(map[string]bool)
	for _, activeOnly := range []bool{true, false} {
		for _, f := range res.Findings {
			if len(topIDs) >= 8 {
				break
			}
			isActive := f.Status == model.FindingStatusOpen || f.Status == model.FindingStatusTriaging
			if isActive != activeOnly {
				continue
			}
			if f.RuleID != "" && !seenTop[f.RuleID] {
				seenTop[f.RuleID] = true
				topIDs = append(topIDs, f.RuleID)
			}
		}
	}

	scanLog := model.LogRecord{
		TenantID:    tenantID,
		Timestamp:   res.Run.Timestamp,
		IngestTS:    now.UnixNano(),
		Severity:    sev,
		SeverityNum: sevNum,
		Service:     svc,
		Body: fmt.Sprintf(
			"CI security scan (%s) on %s@%s: %d total (%d critical, %d high, %d secrets, %d new, %d resolved)",
			res.Run.Scanner,
			firstNonEmptyStr(res.Run.Repo, res.Run.Target),
			firstNonEmptyStr(res.Run.Branch, "HEAD"),
			res.Run.TotalFindings,
			res.Run.CriticalCount,
			res.Run.HighCount,
			res.Run.SecretCount,
			res.Run.NewFindings,
			res.Run.ResolvedFindings,
		),
		Attrs: map[string]string{
			"activity_name":     "ci_security_scan",
			"scanner":           res.Run.Scanner,
			"scan_id":           res.Run.ID,
			"repo":              res.Run.Repo,
			"git_ref":           res.Run.Branch,
			"commit_sha":        res.Run.CommitSHA,
			"pipeline_id":       res.Run.PipelineID,
			"target":            res.Run.Target,
			"image_digest":      res.Run.ImageDigest,
			"critical_count":    strconv.Itoa(res.Run.CriticalCount),
			"high_count":        strconv.Itoa(res.Run.HighCount),
			"medium_count":      strconv.Itoa(res.Run.MediumCount),
			"low_count":         strconv.Itoa(res.Run.LowCount),
			"secret_count":      strconv.Itoa(res.Run.SecretCount),
			"new_findings":      strconv.Itoa(res.Run.NewFindings),
			"resolved_findings": strconv.Itoa(res.Run.ResolvedFindings),
			"gate_failed":       strconv.FormatBool(res.Run.GateFailed),
			"top_finding_ids":   strings.Join(topIDs, ", "),
		},
	}
	_ = c.IngestLogs(ctx, tenantID, []model.LogRecord{scanLog})
	if res.Run.GateFailed {
		c.enqueueWebhookEvent(tenantID, "ci_gate_failed", "critical", res.Run)
	}

	return res, nil
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func (c *Coordinator) lockTenant(tenantID string) *sync.Mutex {
	if v, ok := c.tenantLocks.Load(tenantID); ok {
		return v.(*sync.Mutex)
	}
	mu := &sync.Mutex{}
	actual, _ := c.tenantLocks.LoadOrStore(tenantID, mu)
	return actual.(*sync.Mutex)
}

// IngestLogs durability-logs, hot-buffers, SIEM-evaluates, and L0-queues normalized logs.
func (c *Coordinator) IngestLogs(ctx context.Context, tenantID string, rows []model.LogRecord) error {
	if tenantID == "" {
		return errors.New("engine: tenant_id is required")
	}
	if len(rows) == 0 {
		return nil
	}
	if c.isClosed() {
		return ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nowNS := time.Now().UTC().UnixNano()
	batch := make([]model.LogRecord, len(rows))
	var approxBytes, rawNoSeq int64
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
		var attrApprox, attrRaw int64
		if len(r.Attrs) > 0 {
			r.Attrs, attrApprox, attrRaw = cloneAndMeasureAttrs(r.Attrs)
		} else {
			r.Attrs = nil
		}
		batch[i] = r
		approxBytes += int64(64+len(r.TenantID)+len(r.TraceID)+len(r.SpanID)+len(r.Severity)+len(r.Service)+len(r.Host)+len(r.Body)) + attrApprox
		rawNoSeq += rawLogBytesNoSeq(&r, attrRaw)
	}

	tmu := c.lockTenant(tenantID)
	tmu.Lock()
	c.ingestFlushMu.RLock()
	if c.isClosed() {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		return ErrClosed
	}
	if c.checkL0Backpressure(approxBytes) {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		c.triggerFlush()
		return ErrBackpressure
	}

	bufPtr := walBatchBufPool.Get().(*[]byte)
	baseSeq := c.nextSeq.Add(uint64(len(batch))) - uint64(len(batch))
	rawBytes := rawNoSeq
	for i := range batch {
		seq := baseSeq + uint64(i) + 1
		batch[i].Seq = seq
		rawBytes += digitsUint64(seq)
	}
	payload := encodeWALLogs((*bufPtr)[:0], batch)
	*bufPtr = payload
	walSeq, err := c.wal.Append(tenantID, model.SignalLogs, payload, false)
	payloadLen := int64(len(payload))
	putWALBatchBuf(bufPtr)
	if err != nil {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		return err
	}
	shouldFlush := c.appendLogsL0(tenantID, batch, approxBytes, rawBytes, payloadLen, walSeq)
	c.ingestFlushMu.RUnlock()

	c.ring.PushLogsOwned(tenantID, batch)
	tmu.Unlock()

	c.observeIngestSignal(tenantID, model.SignalLogs, int64(len(batch)), payloadLen)
	c.observeLogsForCommand(tenantID, batch)
	c.BumpCommandEpoch(tenantID)

	if sigs, err := c.siem.ProcessLogs(ctx, tenantID, batch); err == nil && len(sigs) > 0 {
		c.ring.PushSignals(tenantID, sigs)
		c.correlateSignalsAndDispatch(ctx, tenantID, sigs)
	}
	if c.anomalies != nil {
		if emitted := c.anomalies.ObserveLogs(ctx, tenantID, batch); len(emitted) > 0 {
			var anomSigs []model.SecuritySignal
			for _, asig := range emitted {
				if saved, err := c.siem.RecordExternalSignal(ctx, asig); err == nil {
					anomSigs = append(anomSigs, saved)
				}
			}
			if len(anomSigs) > 0 {
				c.ring.PushSignals(tenantID, anomSigs)
				c.correlateSignalsAndDispatch(ctx, tenantID, anomSigs)
			}
		}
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
	if c.isClosed() {
		return ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nowNS := time.Now().UTC().UnixNano()
	batch := make([]model.SpanRecord, len(rows))
	var approxBytes, rawNoSeq int64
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
		var attrApprox, attrRaw int64
		if len(r.Attrs) > 0 {
			r.Attrs, attrApprox, attrRaw = cloneAndMeasureAttrs(r.Attrs)
		} else {
			r.Attrs = nil
		}
		var evRaw int64
		if len(r.Events) > 0 {
			evs := make([]model.SpanEvent, len(r.Events))
			evRaw = 12
			for j, ev := range r.Events {
				if j > 0 {
					evRaw++
				}
				var eAttrRaw int64
				if len(ev.Attrs) > 0 {
					ev.Attrs, _, eAttrRaw = cloneAndMeasureAttrs(ev.Attrs)
				} else {
					ev.Attrs = nil
				}
				evRaw += int64(26+len(ev.Name)) + digitsInt64(ev.Timestamp) + eAttrRaw
				evs[j] = ev
			}
			r.Events = evs
		} else {
			r.Events = nil
		}
		batch[i] = r
		approxBytes += int64(64+len(r.TenantID)+len(r.TraceID)+len(r.SpanID)+len(r.ParentSpanID)+len(r.Service)+len(r.Operation)+len(r.Kind)+len(r.StatusCode)+len(r.StatusMsg)+len(r.Host)) + attrApprox
		rawNoSeq += rawSpanBytesNoSeq(&r, attrRaw, evRaw)
	}

	tmu := c.lockTenant(tenantID)
	tmu.Lock()
	c.ingestFlushMu.RLock()
	if c.isClosed() {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		return ErrClosed
	}
	if c.checkL0Backpressure(approxBytes) {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		c.triggerFlush()
		return ErrBackpressure
	}

	bufPtr := walBatchBufPool.Get().(*[]byte)
	baseSeq := c.nextSeq.Add(uint64(len(batch))) - uint64(len(batch))
	rawBytes := rawNoSeq
	for i := range batch {
		seq := baseSeq + uint64(i) + 1
		batch[i].Seq = seq
		rawBytes += digitsUint64(seq)
	}
	payload := encodeWALSpans((*bufPtr)[:0], batch)
	*bufPtr = payload
	walSeq, err := c.wal.Append(tenantID, model.SignalSpans, payload, false)
	payloadLen := int64(len(payload))
	putWALBatchBuf(bufPtr)
	if err != nil {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		return err
	}
	shouldFlush := c.appendSpansL0(tenantID, batch, approxBytes, rawBytes, payloadLen, walSeq)
	c.ingestFlushMu.RUnlock()

	c.ring.PushSpansOwned(tenantID, batch)
	tmu.Unlock()

	c.observeIngestSignal(tenantID, model.SignalSpans, int64(len(batch)), payloadLen)
	c.observeSpansForCommand(tenantID, batch)
	c.topo.ObserveSpans(tenantID, batch)
	c.BumpCommandEpoch(tenantID)

	if redPts := traces.DeriveREDMetrics(batch); len(redPts) > 0 {
		c.metrics.Record(tenantID, redPts)
	}
	if sigs, err := c.siem.ProcessSpans(ctx, tenantID, batch); err == nil && len(sigs) > 0 {
		c.ring.PushSignals(tenantID, sigs)
		c.correlateSignalsAndDispatch(ctx, tenantID, sigs)
	}
	if c.anomalies != nil {
		if emitted := c.anomalies.ObserveSpans(ctx, tenantID, batch); len(emitted) > 0 {
			var anomSigs []model.SecuritySignal
			for _, asig := range emitted {
				if saved, err := c.siem.RecordExternalSignal(ctx, asig); err == nil {
					anomSigs = append(anomSigs, saved)
				}
			}
			if len(anomSigs) > 0 {
				c.ring.PushSignals(tenantID, anomSigs)
				c.correlateSignalsAndDispatch(ctx, tenantID, anomSigs)
			}
		}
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
	if c.isClosed() {
		return ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nowNS := time.Now().UTC().UnixNano()
	batch := make([]model.MetricPoint, len(rows))
	var approxBytes, rawNoSeq int64
	for i := range rows {
		r := rows[i]
		r.TenantID = tenantID
		if r.Timestamp <= 0 {
			r.Timestamp = nowNS
		}
		if r.Kind == "" {
			r.Kind = model.MetricKindGauge
		}
		var attrApprox, attrRaw int64
		if len(r.Attrs) > 0 {
			r.Attrs, attrApprox, attrRaw = cloneAndMeasureAttrs(r.Attrs)
		} else {
			r.Attrs = nil
		}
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
		batch[i] = r
		approxBytes += int64(64+len(r.TenantID)+len(r.Name)+len(r.Kind)+len(r.Service)+len(r.Host)+len(r.ExemplarTraceID)+len(r.ExemplarSpanID)) + attrApprox
		rawNoSeq += rawMetricBytesNoSeq(&r, attrRaw)
	}

	tmu := c.lockTenant(tenantID)
	tmu.Lock()
	c.ingestFlushMu.RLock()
	if c.isClosed() {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		return ErrClosed
	}
	if c.checkL0Backpressure(approxBytes) {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		c.triggerFlush()
		return ErrBackpressure
	}

	bufPtr := walBatchBufPool.Get().(*[]byte)
	baseSeq := c.nextSeq.Add(uint64(len(batch))) - uint64(len(batch))
	rawBytes := rawNoSeq
	for i := range batch {
		seq := baseSeq + uint64(i) + 1
		batch[i].Seq = seq
		rawBytes += digitsUint64(seq)
	}
	payload := encodeWALMetrics((*bufPtr)[:0], batch)
	*bufPtr = payload
	walSeq, err := c.wal.Append(tenantID, model.SignalMetrics, payload, false)
	payloadLen := int64(len(payload))
	putWALBatchBuf(bufPtr)
	if err != nil {
		c.ingestFlushMu.RUnlock()
		tmu.Unlock()
		return err
	}
	shouldFlush := c.appendMetricsL0(tenantID, batch, approxBytes, rawBytes, payloadLen, walSeq)
	c.ingestFlushMu.RUnlock()

	c.ring.PushMetricsOwned(tenantID, batch)
	tmu.Unlock()

	c.observeIngestSignal(tenantID, model.SignalMetrics, int64(len(batch)), payloadLen)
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

	c.ingestFlushMu.Lock()
	c.l0Mu.Lock()
	if len(c.l0) == 0 {
		c.l0Mu.Unlock()
		c.ingestFlushMu.Unlock()
		return nil
	}
	snapshot := make(map[tenantSignalKey]*l0Buffer, len(c.l0))
	for k, b := range c.l0 {
		if b.totalRows == 0 {
			continue
		}
		snapshot[k] = b
	}
	c.l0 = make(map[tenantSignalKey]*l0Buffer)
	c.l0Bytes = 0
	c.l0Mu.Unlock()
	c.ingestFlushMu.Unlock()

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
			if b.totalRows > 0 {
				var flat []model.LogRecord
				if len(b.logChunks) == 1 {
					flat = b.logChunks[0]
				} else {
					flat = make([]model.LogRecord, 0, b.totalRows)
					for _, ch := range b.logChunks {
						flat = append(flat, ch...)
					}
				}
				_, err = c.storage.WriteLogSegment(ctx, k.tenantID, 0, flat)
			}
		case model.SignalSpans:
			if b.totalRows > 0 {
				var flat []model.SpanRecord
				if len(b.spanChunks) == 1 {
					flat = b.spanChunks[0]
				} else {
					flat = make([]model.SpanRecord, 0, b.totalRows)
					for _, ch := range b.spanChunks {
						flat = append(flat, ch...)
					}
				}
				_, err = c.storage.WriteSpanSegment(ctx, k.tenantID, 0, flat)
			}
		case model.SignalMetrics:
			if b.totalRows > 0 {
				var flat []model.MetricPoint
				if len(b.metricChunks) == 1 {
					flat = b.metricChunks[0]
				} else {
					flat = make([]model.MetricPoint, 0, b.totalRows)
					for _, ch := range b.metricChunks {
						flat = append(flat, ch...)
					}
				}
				_, err = c.storage.WriteMetricSegment(ctx, k.tenantID, 0, flat)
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

// FetchTenantSpans returns deduplicated spans for tenantID in [minTS, maxTS] across HotRing and cold Parquet,
// scanning newest spans and newest segments first so the maxSpans cap never drops recent traces.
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

	seenSeq := make(map[uint64]bool)
	var out []model.SpanRecord

	// Prioritize newest HotRing spans first so the cap never drops latest traces.
	if c.ring != nil {
		hot := c.ring.SnapshotSpansNewest(tenantID, minTS, maxTS, 0, maxSpans)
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
				return out, nil
			}
		}
	}

	segs, err := c.meta.ListSegmentsDesc(ctx, tenantID, model.SignalSpans, minTS, maxTS)
	if err != nil {
		return nil, err
	}

	for _, seg := range segs {
		if len(out) >= maxSpans {
			break
		}
		if seg.TenantID != tenantID {
			continue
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

	return out, nil
}

// ServiceTopology returns the directed service graph and RED percentiles for tenantID in [sinceNS, untilNS]
// from the incremental streaming topology rollup (with lazy one-time cold hydration on restart).
func (c *Coordinator) ServiceTopology(ctx context.Context, tenantID string, sinceNS, untilNS int64) (*traces.ServiceGraph, error) {
	graph, _, err := c.ServiceTopologyWithHints(ctx, tenantID, sinceNS, untilNS)
	return graph, err
}

// ServiceTopologyWithHints returns both the streaming service graph and observed span datastore hints
// for tenantID in [sinceNS, untilNS] without scanning cold Parquet files on the hot read path.
func (c *Coordinator) ServiceTopologyWithHints(ctx context.Context, tenantID string, sinceNS, untilNS int64) (*traces.ServiceGraph, []SpanDatastoreHint, error) {
	if sinceNS <= 0 && untilNS <= 0 {
		now := time.Now().UTC()
		sinceNS = now.Add(-1 * time.Hour).UnixNano()
		untilNS = now.Add(1 * time.Minute).UnixNano()
	} else {
		if sinceNS < 0 {
			sinceNS = 0
		}
		if untilNS <= 0 {
			untilNS = math.MaxInt64
		}
	}
	if untilNS < sinceNS || tenantID == "" {
		return &traces.ServiceGraph{Nodes: []traces.ServiceNode{}, Edges: []traces.ServiceEdge{}}, nil, nil
	}

	c.ensureTopologyHydrated(ctx, tenantID)
	graph, hints := c.topo.tenantState(tenantID).query(sinceNS, untilNS)
	return graph, hints, nil
}

func (c *Coordinator) ensureTopologyHydrated(ctx context.Context, tenantID string) {
	if c == nil || c.topo == nil || c.meta == nil || tenantID == "" {
		return
	}
	ts := c.topo.tenantState(tenantID)
	ts.mu.RLock()
	hydrated := ts.hydrated
	ts.mu.RUnlock()
	if hydrated {
		return
	}

	ts.hydrateMu.Lock()
	defer ts.hydrateMu.Unlock()

	ts.mu.RLock()
	hydrated = ts.hydrated
	firstLiveSeq := ts.firstLiveSeq
	ts.mu.RUnlock()
	if hydrated {
		return
	}

	segs, err := c.meta.ListSegmentsDesc(ctx, tenantID, model.SignalSpans, 0, math.MaxInt64)
	if err != nil {
		return
	}

	const maxHydrate = 25000
	var coldSpans []model.SpanRecord
	for _, seg := range segs {
		if len(coldSpans) >= maxHydrate {
			break
		}
		if seg.TenantID != tenantID {
			continue
		}
		if firstLiveSeq > 0 && seg.MinSeq >= firstLiveSeq {
			continue
		}
		if _, _, scanErr := c.storage.ScanSpans(ctx, seg, storage.ScanOptions{Limit: maxHydrate - len(coldSpans)}, func(sp model.SpanRecord) bool {
			if sp.TenantID != tenantID {
				return true
			}
			if firstLiveSeq > 0 && sp.Seq >= firstLiveSeq {
				return true
			}
			coldSpans = append(coldSpans, sp)
			return len(coldSpans) < maxHydrate
		}); scanErr != nil {
			log.Printf("engine: topology hydration scan failed for tenant=%s segment=%s: %v", tenantID, seg.ID, scanErr)
			return
		}
	}

	if len(coldSpans) > 0 {
		sort.Slice(coldSpans, func(i, j int) bool {
			if coldSpans[i].Timestamp != coldSpans[j].Timestamp {
				return coldSpans[i].Timestamp < coldSpans[j].Timestamp
			}
			return coldSpans[i].Seq < coldSpans[j].Seq
		})
		ts.observeSpans(coldSpans, false)
	}

	ts.mu.Lock()
	ts.hydrated = true
	ts.mu.Unlock()
}

// LookupTrace retrieves spans and correlated logs for (tenantID, traceID) across both cold Parquet and HotRing.
func (c *Coordinator) LookupTrace(ctx context.Context, tenantID, traceID string) ([]model.SpanRecord, []model.LogRecord, error) {
	coldSpans, coldLogs, err := c.storage.LookupTrace(ctx, tenantID, traceID)
	if err != nil {
		return nil, nil, err
	}

	hotSpans, hotLogs := c.ring.SnapshotTrace(tenantID, traceID)

	if len(coldSpans) == 0 && len(coldLogs) == 0 {
		return hotSpans, hotLogs, nil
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
	for _, sp := range hotSpans {
		if sp.TenantID != tenantID || sp.TraceID != traceID {
			continue
		}
		if sp.Seq > 0 && seenSpan[sp.Seq] {
			continue
		}
		spans = append(spans, sp)
	}

	logs := append([]model.LogRecord(nil), coldLogs...)
	for _, lg := range hotLogs {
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
	st := c.IngestRateBreakdown(tenantID)
	return st.EPS, st.BytesPerSec
}

// IngestRateBreakdown returns the trailing 10-second total and per-signal events/sec and bytes/sec for tenantID.
func (c *Coordinator) IngestRateBreakdown(tenantID string) IngestRateStats {
	nowSec := time.Now().Unix()
	cutoff := nowSec - rateWindowBuckets + 1

	c.rateMu.Lock()
	ring := c.rates[tenantID]
	if ring == nil {
		c.rateMu.Unlock()
		return IngestRateStats{}
	}
	var totalEvents, totalBytes, logEvs, spanEvs, metricEvs int64
	for _, b := range ring.buckets {
		if b.sec >= cutoff && b.sec <= nowSec {
			totalEvents += b.events
			totalBytes += b.bytes
			logEvs += b.logEvents
			spanEvs += b.spanEvents
			metricEvs += b.metricEvents
		}
	}
	c.rateMu.Unlock()

	win := float64(rateWindowBuckets)
	return IngestRateStats{
		EPS:         float64(totalEvents) / win,
		BytesPerSec: float64(totalBytes) / win,
		LogsEPS:     float64(logEvs) / win,
		SpansEPS:    float64(spanEvs) / win,
		MetricsEPS:  float64(metricEvs) / win,
	}
}

// TenantL0Stats returns a strictly tenant-isolated snapshot of unflushed L0 buffer rows, raw bytes, and WAL bytes.
func (c *Coordinator) TenantL0Stats(tenantID string) L0BufferStats {
	if c == nil || tenantID == "" {
		return L0BufferStats{}
	}
	var st L0BufferStats
	c.l0Mu.Lock()
	if b := c.l0[tenantSignalKey{tenantID: tenantID, signal: model.SignalLogs}]; b != nil {
		st.LogsRows = int64(b.totalRows)
		st.LogsRawBytes = b.rawBytes
		st.BufferedBytes += b.bytes
		st.WALBytes += b.walBytes
	}
	if b := c.l0[tenantSignalKey{tenantID: tenantID, signal: model.SignalSpans}]; b != nil {
		st.SpansRows = int64(b.totalRows)
		st.SpansRawBytes = b.rawBytes
		st.BufferedBytes += b.bytes
		st.WALBytes += b.walBytes
	}
	if b := c.l0[tenantSignalKey{tenantID: tenantID, signal: model.SignalMetrics}]; b != nil {
		st.MetricsRows = int64(b.totalRows)
		st.MetricsRawBytes = b.rawBytes
		st.BufferedBytes += b.bytes
		st.WALBytes += b.walBytes
	}
	c.l0Mu.Unlock()
	st.BufferedRows = st.LogsRows + st.SpansRows + st.MetricsRows
	return st
}

// TenantActiveInventory returns distinct active services and hosts unioned across HotRing and Metrics rollups for tenantID.
func (c *Coordinator) TenantActiveInventory(tenantID string) (services int, hosts int, metricSeries int, metricNames int, ringStats hotring.TenantRingStats) {
	if c == nil || tenantID == "" {
		return 0, 0, 0, 0, hotring.TenantRingStats{}
	}
	if c.ring != nil {
		ringStats = c.ring.TenantStats(tenantID)
	}
	svcSet := make(map[string]struct{}, len(ringStats.Services))
	for s := range ringStats.Services {
		svcSet[s] = struct{}{}
	}
	hostSet := make(map[string]struct{}, len(ringStats.Hosts))
	for h := range ringStats.Hosts {
		hostSet[h] = struct{}{}
	}
	if c.metrics != nil {
		ms := c.metrics.TenantStats(tenantID)
		metricSeries = ms.ActiveSeries
		metricNames = ms.MetricNames
		for s := range ms.Services {
			svcSet[s] = struct{}{}
		}
		for h := range ms.Hosts {
			hostSet[h] = struct{}{}
		}
	}
	return len(svcSet), len(hostSet), metricSeries, metricNames, ringStats
}

func (c *Coordinator) observeIngestSignal(tenantID string, sig model.SignalType, events, bytes int64) {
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
	switch sig {
	case model.SignalLogs:
		ring.buckets[idx].logEvents += events
	case model.SignalSpans:
		ring.buckets[idx].spanEvents += events
	case model.SignalMetrics:
		ring.buckets[idx].metricEvents += events
	}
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
		b, err := decodeWALBatch(payload)
		if err != nil {
			c.walReplayErrors.Add(1)
			log.Printf("engine: wal replay decode error at seq=%d tenant=%s signal=%s: %v", walSeq, tenantID, signal, err)
			return nil
		}
		flushedSeq := maxFlushed[tenantSignalKey{tenantID: tenantID, signal: signal}]
		payloadLen := int64(len(payload))

		switch signal {
		case model.SignalLogs:
			var kept []model.LogRecord
			var approx, raw int64
			for _, r := range b.Logs {
				r.TenantID = tenantID
				if r.Seq > globalMaxSeq {
					globalMaxSeq = r.Seq
				}
				if r.Seq > flushedSeq {
					kept = append(kept, r)
					approx += estimateLogSize(&r)
					raw += storage.EstimateRawLogBytes(&r)
				}
			}
			if len(kept) > 0 {
				c.ring.PushLogsOwned(tenantID, kept)
				c.appendLogsL0(tenantID, kept, approx, raw, payloadLen, walSeq)
			}

		case model.SignalSpans:
			var kept []model.SpanRecord
			var approx, raw int64
			for _, r := range b.Spans {
				r.TenantID = tenantID
				if r.Seq > globalMaxSeq {
					globalMaxSeq = r.Seq
				}
				if r.Seq > flushedSeq {
					kept = append(kept, r)
					approx += estimateSpanSize(&r)
					raw += storage.EstimateRawSpanBytes(&r)
				}
			}
			if len(kept) > 0 {
				c.ring.PushSpansOwned(tenantID, kept)
				c.appendSpansL0(tenantID, kept, approx, raw, payloadLen, walSeq)
				c.topo.ObserveSpans(tenantID, kept)
				if redPts := traces.DeriveREDMetrics(kept); len(redPts) > 0 {
					c.metrics.Record(tenantID, redPts)
				}
			}

		case model.SignalMetrics:
			var kept []model.MetricPoint
			var approx, raw int64
			for _, r := range b.Metrics {
				r.TenantID = tenantID
				if r.Seq > globalMaxSeq {
					globalMaxSeq = r.Seq
				}
				if r.Seq > flushedSeq {
					kept = append(kept, r)
					approx += estimateMetricSize(&r)
					raw += storage.EstimateRawMetricBytes(&r)
				}
			}
			if len(kept) > 0 {
				c.ring.PushMetricsOwned(tenantID, kept)
				c.appendMetricsL0(tenantID, kept, approx, raw, payloadLen, walSeq)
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

const walFrameEnvelopeBytes = 31

func (c *Coordinator) appendLogsL0(tenantID string, rows []model.LogRecord, approxBytes, rawBytes, walPayloadBytes int64, walSeq uint64) bool {
	c.l0Mu.Lock()
	defer c.l0Mu.Unlock()
	b := c.getOrCreateL0Locked(tenantID, model.SignalLogs, walSeq)
	b.logChunks = append(b.logChunks, rows)
	b.totalRows += len(rows)
	b.bytes += approxBytes
	b.rawBytes += rawBytes
	c.l0Bytes += approxBytes
	if walPayloadBytes > 0 {
		b.walBytes += walFrameEnvelopeBytes + int64(len(tenantID)) + walPayloadBytes
	}
	return b.bytes >= c.cfg.FlushMaxBytes
}

func (c *Coordinator) appendSpansL0(tenantID string, rows []model.SpanRecord, approxBytes, rawBytes, walPayloadBytes int64, walSeq uint64) bool {
	c.l0Mu.Lock()
	defer c.l0Mu.Unlock()
	b := c.getOrCreateL0Locked(tenantID, model.SignalSpans, walSeq)
	b.spanChunks = append(b.spanChunks, rows)
	b.totalRows += len(rows)
	b.bytes += approxBytes
	b.rawBytes += rawBytes
	c.l0Bytes += approxBytes
	if walPayloadBytes > 0 {
		b.walBytes += walFrameEnvelopeBytes + int64(len(tenantID)) + walPayloadBytes
	}
	return b.bytes >= c.cfg.FlushMaxBytes
}

func (c *Coordinator) appendMetricsL0(tenantID string, rows []model.MetricPoint, approxBytes, rawBytes, walPayloadBytes int64, walSeq uint64) bool {
	c.l0Mu.Lock()
	defer c.l0Mu.Unlock()
	b := c.getOrCreateL0Locked(tenantID, model.SignalMetrics, walSeq)
	b.metricChunks = append(b.metricChunks, rows)
	b.totalRows += len(rows)
	b.bytes += approxBytes
	b.rawBytes += rawBytes
	c.l0Bytes += approxBytes
	if walPayloadBytes > 0 {
		b.walBytes += walFrameEnvelopeBytes + int64(len(tenantID)) + walPayloadBytes
	}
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
		c.l0Bytes += old.bytes
		cur := c.l0[k]
		if cur == nil {
			c.l0[k] = old
			continue
		}
		merged := &l0Buffer{
			logChunks:    append(old.logChunks, cur.logChunks...),
			spanChunks:   append(old.spanChunks, cur.spanChunks...),
			metricChunks: append(old.metricChunks, cur.metricChunks...),
			totalRows:    old.totalRows + cur.totalRows,
			bytes:        old.bytes + cur.bytes,
			rawBytes:     old.rawBytes + cur.rawBytes,
			walBytes:     old.walBytes + cur.walBytes,
			minWalSeq:    minNonZero(old.minWalSeq, cur.minWalSeq),
			maxWalSeq:    maxUint64(old.maxWalSeq, cur.maxWalSeq),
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
	defer func() {
		if r := recover(); r != nil {
			log.Printf("engine: flushLoop panic recovered: %v\n%s", r, debug.Stack())
		}
	}()

	interval := c.cfg.FlushInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	const (
		minFlushBackoff = 100 * time.Millisecond
		maxFlushBackoff = 5 * time.Second
	)
	var backoff time.Duration

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-c.flushNotify:
		}

		if err := c.FlushAll(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("engine: flush error: %v", err)
			if backoff == 0 {
				backoff = minFlushBackoff
			} else {
				backoff = min(backoff*2, maxFlushBackoff)
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		backoff = 0
	}
}

func (c *Coordinator) maintenanceLoop(ctx context.Context) {
	defer c.bgWG.Done()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("engine: maintenanceLoop panic recovered: %v\n%s", r, debug.Stack())
		}
	}()

	checkpointTicker := time.NewTicker(30 * time.Second)
	commandTicker := time.NewTicker(5 * time.Second)
	defer checkpointTicker.Stop()
	defer commandTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-commandTicker.C:
			if err := c.FlushCommandBuffers(ctx); err != nil && ctx.Err() == nil {
				log.Printf("engine: flush command buffers error: %v", err)
			}
		case <-checkpointTicker.C:
			if err := c.siem.CheckpointAll(ctx); err != nil && ctx.Err() == nil {
				log.Printf("engine: siem checkpoint error: %v", err)
			}
			if c.tenants != nil {
				if err := c.tenants.FlushLastUsed(ctx); err != nil && ctx.Err() == nil {
					log.Printf("engine: tenant flush last_used error: %v", err)
				}
			}
		}
	}
}

func (c *Coordinator) compactionLoop(ctx context.Context) {
	defer c.bgWG.Done()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("engine: compactionLoop panic recovered: %v\n%s", r, debug.Stack())
		}
	}()

	compactTicker := time.NewTicker(1 * time.Minute)
	defer compactTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-compactTicker.C:
			c.runCompactionPass(ctx)
		}
	}
}

func (c *Coordinator) runCompactionPass(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("engine: compaction pass panic recovered: %v\n%s", r, debug.Stack())
		}
	}()
	c.storage.DrainTombstones(ctx, false)
	if _, err := c.storage.EnforceRetention(ctx, "", time.Now().UTC()); err != nil && ctx.Err() == nil {
		log.Printf("engine: enforce retention error: %v", err)
	}
	if _, err := c.storage.CompactOnce(ctx, ""); err != nil && ctx.Err() == nil {
		log.Printf("engine: compaction error: %v", err)
	}
	c.storage.DrainTombstones(ctx, false)
	if err := c.meta.PruneCommandState(ctx, time.Now().UTC().UnixNano()); err != nil && ctx.Err() == nil {
		log.Printf("engine: prune command state error: %v", err)
	}
}

func cloneAndMeasureAttrs(src map[string]string) (dst map[string]string, approxBytes int64, rawBytes int64) {
	dst = make(map[string]string, len(src))
	var kvSum int64
	for k, v := range src {
		dst[k] = v
		l := int64(len(k) + len(v))
		approxBytes += l + 16
		kvSum += l
	}
	rawBytes = 12 + int64(len(src))*6 + kvSum
	return dst, approxBytes, rawBytes
}

func digitsUint64(v uint64) int64 {
	var n int64 = 1
	for v >= 10 {
		v /= 10
		n++
	}
	return n
}

func digitsInt64(v int64) int64 {
	if v < 0 {
		if v == -9223372036854775808 {
			return 20
		}
		return 1 + digitsUint64(uint64(-v))
	}
	return digitsUint64(uint64(v))
}

func rawLogBytesNoSeq(r *model.LogRecord, attrRaw int64) int64 {
	n := int64(99) +
		int64(len(r.TenantID)+len(r.Severity)+len(r.Service)+len(r.Body)) +
		digitsInt64(r.Timestamp) +
		digitsInt64(r.IngestTS) +
		digitsInt64(int64(r.SeverityNum)) +
		attrRaw
	if r.TraceID != "" {
		n += int64(14 + len(r.TraceID))
	}
	if r.SpanID != "" {
		n += int64(13 + len(r.SpanID))
	}
	if r.Host != "" {
		n += int64(10 + len(r.Host))
	}
	return n
}

func rawSpanBytesNoSeq(r *model.SpanRecord, attrRaw, evRaw int64) int64 {
	n := int64(148) +
		int64(len(r.TenantID)+len(r.TraceID)+len(r.SpanID)+len(r.Service)+len(r.Operation)+len(r.Kind)+len(r.StatusCode)) +
		digitsInt64(r.Timestamp) +
		digitsInt64(r.EndTimestamp) +
		digitsInt64(r.DurationNS) +
		attrRaw + evRaw
	if r.ParentSpanID != "" {
		n += int64(20 + len(r.ParentSpanID))
	}
	if r.StatusMsg != "" {
		n += int64(16 + len(r.StatusMsg))
	}
	if r.Host != "" {
		n += int64(10 + len(r.Host))
	}
	return n
}

func rawMetricBytesNoSeq(r *model.MetricPoint, attrRaw int64) int64 {
	n := int64(82) +
		int64(len(r.TenantID)+len(r.Name)+len(r.Kind)+len(r.Service)) +
		digitsInt64(r.Timestamp) + 6 + attrRaw
	if r.Count > 0 {
		n += 9 + digitsUint64(r.Count)
	}
	if r.Sum != 0 {
		n += 13
	}
	if len(r.Buckets) > 0 {
		n += 13 + int64(len(r.Buckets)*6)
	}
	if len(r.BucketCounts) > 0 {
		n += 19
		for i, c := range r.BucketCounts {
			if i > 0 {
				n++
			}
			n += digitsUint64(c)
		}
	}
	if r.Host != "" {
		n += int64(10 + len(r.Host))
	}
	if r.ExemplarTraceID != "" {
		n += int64(23 + len(r.ExemplarTraceID))
	}
	if r.ExemplarSpanID != "" {
		n += int64(22 + len(r.ExemplarSpanID))
	}
	return n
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

const (
	walBatchMagic      = "SBWB"
	walBatchVersion    = byte(1)
	walBatchKindLogs   = byte(1)
	walBatchKindSpans  = byte(2)
	walBatchKindMetric = byte(3)
)

var walBatchBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 8192)
		return &b
	},
}

func putWALBatchBuf(bufPtr *[]byte) {
	if bufPtr == nil || cap(*bufPtr) > maxPooledWALBatchCap {
		return
	}
	*bufPtr = (*bufPtr)[:0]
	walBatchBufPool.Put(bufPtr)
}

func appendWALStr(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func appendWALMap(dst []byte, m map[string]string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(m)))
	for k, v := range m {
		dst = appendWALStr(dst, k)
		dst = appendWALStr(dst, v)
	}
	return dst
}

func encodeWALLogs(dst []byte, rows []model.LogRecord) []byte {
	dst = append(dst, walBatchMagic...)
	dst = append(dst, walBatchVersion, walBatchKindLogs)
	dst = binary.AppendUvarint(dst, uint64(len(rows)))
	for i := range rows {
		r := &rows[i]
		dst = binary.AppendUvarint(dst, r.Seq)
		dst = binary.AppendVarint(dst, r.Timestamp)
		dst = binary.AppendVarint(dst, r.IngestTS)
		dst = appendWALStr(dst, r.TraceID)
		dst = appendWALStr(dst, r.SpanID)
		dst = appendWALStr(dst, r.Severity)
		dst = binary.AppendVarint(dst, int64(r.SeverityNum))
		dst = appendWALStr(dst, r.Service)
		dst = appendWALStr(dst, r.Host)
		dst = appendWALStr(dst, r.Body)
		dst = appendWALMap(dst, r.Attrs)
	}
	return dst
}

func encodeWALSpans(dst []byte, rows []model.SpanRecord) []byte {
	dst = append(dst, walBatchMagic...)
	dst = append(dst, walBatchVersion, walBatchKindSpans)
	dst = binary.AppendUvarint(dst, uint64(len(rows)))
	for i := range rows {
		r := &rows[i]
		dst = binary.AppendUvarint(dst, r.Seq)
		dst = binary.AppendVarint(dst, r.Timestamp)
		dst = binary.AppendVarint(dst, r.EndTimestamp)
		dst = binary.AppendVarint(dst, r.DurationNS)
		dst = appendWALStr(dst, r.TraceID)
		dst = appendWALStr(dst, r.SpanID)
		dst = appendWALStr(dst, r.ParentSpanID)
		dst = appendWALStr(dst, r.Service)
		dst = appendWALStr(dst, r.Operation)
		dst = appendWALStr(dst, r.Kind)
		dst = appendWALStr(dst, r.StatusCode)
		dst = appendWALStr(dst, r.StatusMsg)
		dst = appendWALStr(dst, r.Host)
		dst = appendWALMap(dst, r.Attrs)
		dst = binary.AppendUvarint(dst, uint64(len(r.Events)))
		for j := range r.Events {
			ev := &r.Events[j]
			dst = binary.AppendVarint(dst, ev.Timestamp)
			dst = appendWALStr(dst, ev.Name)
			dst = appendWALMap(dst, ev.Attrs)
		}
	}
	return dst
}

func encodeWALMetrics(dst []byte, rows []model.MetricPoint) []byte {
	dst = append(dst, walBatchMagic...)
	dst = append(dst, walBatchVersion, walBatchKindMetric)
	dst = binary.AppendUvarint(dst, uint64(len(rows)))
	for i := range rows {
		r := &rows[i]
		dst = binary.AppendUvarint(dst, r.Seq)
		dst = binary.AppendVarint(dst, r.Timestamp)
		dst = appendWALStr(dst, r.Name)
		dst = appendWALStr(dst, r.Kind)
		dst = binary.LittleEndian.AppendUint64(dst, math.Float64bits(r.Value))
		dst = binary.AppendUvarint(dst, r.Count)
		dst = binary.LittleEndian.AppendUint64(dst, math.Float64bits(r.Sum))
		dst = binary.AppendUvarint(dst, uint64(len(r.Buckets)))
		for _, b := range r.Buckets {
			dst = binary.LittleEndian.AppendUint64(dst, math.Float64bits(b))
		}
		dst = binary.AppendUvarint(dst, uint64(len(r.BucketCounts)))
		for _, c := range r.BucketCounts {
			dst = binary.AppendUvarint(dst, c)
		}
		dst = appendWALStr(dst, r.Service)
		dst = appendWALStr(dst, r.Host)
		dst = appendWALMap(dst, r.Attrs)
		dst = appendWALStr(dst, r.ExemplarTraceID)
		dst = appendWALStr(dst, r.ExemplarSpanID)
	}
	return dst
}

type walReader struct {
	b   []byte
	off int
}

func (r *walReader) readUvarint() (uint64, bool) {
	v, n := binary.Uvarint(r.b[r.off:])
	if n <= 0 {
		return 0, false
	}
	r.off += n
	return v, true
}

func (r *walReader) readVarint() (int64, bool) {
	v, n := binary.Varint(r.b[r.off:])
	if n <= 0 {
		return 0, false
	}
	r.off += n
	return v, true
}

func (r *walReader) readUint64() (uint64, bool) {
	if r.off+8 > len(r.b) {
		return 0, false
	}
	v := binary.LittleEndian.Uint64(r.b[r.off : r.off+8])
	r.off += 8
	return v, true
}

func (r *walReader) readStr() (string, bool) {
	l, ok := r.readUvarint()
	if !ok || l > uint64(len(r.b)-r.off) {
		return "", false
	}
	if l == 0 {
		return "", true
	}
	s := string(r.b[r.off : r.off+int(l)])
	r.off += int(l)
	return s, true
}

func (r *walReader) readMap() (map[string]string, bool) {
	n, ok := r.readUvarint()
	if !ok {
		return nil, false
	}
	if n == 0 {
		return nil, true
	}
	if n > uint64(len(r.b)-r.off) {
		return nil, false
	}
	m := make(map[string]string, int(n))
	for i := uint64(0); i < n; i++ {
		k, ok1 := r.readStr()
		v, ok2 := r.readStr()
		if !ok1 || !ok2 {
			return nil, false
		}
		m[k] = v
	}
	return m, true
}

func decodeWALBatch(payload []byte) (walBatch, error) {
	var out walBatch
	if len(payload) > 0 && payload[0] == '{' {
		if err := json.Unmarshal(payload, &out); err != nil {
			return walBatch{}, err
		}
		return out, nil
	}
	if len(payload) < 7 || string(payload[0:4]) != walBatchMagic || payload[4] != walBatchVersion {
		return walBatch{}, errors.New("engine: invalid binary wal batch header")
	}
	kind := payload[5]
	rd := walReader{b: payload, off: 6}
	count, ok := rd.readUvarint()
	if !ok || count > uint64(len(payload)) {
		return walBatch{}, errors.New("engine: invalid wal batch count")
	}

	switch kind {
	case walBatchKindLogs:
		rows := make([]model.LogRecord, int(count))
		for i := range rows {
			seq, ok1 := rd.readUvarint()
			ts, ok2 := rd.readVarint()
			ingTS, ok3 := rd.readVarint()
			tr, ok4 := rd.readStr()
			sp, ok5 := rd.readStr()
			sev, ok6 := rd.readStr()
			sevNum, ok7 := rd.readVarint()
			svc, ok8 := rd.readStr()
			host, ok9 := rd.readStr()
			body, ok10 := rd.readStr()
			attrs, ok11 := rd.readMap()
			if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9 && ok10 && ok11) {
				return walBatch{}, errors.New("engine: truncated binary wal log record")
			}
			rows[i] = model.LogRecord{
				Seq:         seq,
				Timestamp:   ts,
				IngestTS:    ingTS,
				TraceID:     tr,
				SpanID:      sp,
				Severity:    sev,
				SeverityNum: int32(sevNum),
				Service:     svc,
				Host:        host,
				Body:        body,
				Attrs:       attrs,
			}
		}
		out.Logs = rows
		return out, nil

	case walBatchKindSpans:
		rows := make([]model.SpanRecord, int(count))
		for i := range rows {
			seq, ok1 := rd.readUvarint()
			ts, ok2 := rd.readVarint()
			endTS, ok3 := rd.readVarint()
			dur, ok4 := rd.readVarint()
			tr, ok5 := rd.readStr()
			sp, ok6 := rd.readStr()
			psp, ok7 := rd.readStr()
			svc, ok8 := rd.readStr()
			op, ok9 := rd.readStr()
			k, ok10 := rd.readStr()
			sc, ok11 := rd.readStr()
			sm, ok12 := rd.readStr()
			host, ok13 := rd.readStr()
			attrs, ok14 := rd.readMap()
			evCount, ok15 := rd.readUvarint()
			if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9 && ok10 && ok11 && ok12 && ok13 && ok14 && ok15) {
				return walBatch{}, errors.New("engine: truncated binary wal span record")
			}
			var events []model.SpanEvent
			if evCount > 0 {
				if evCount > uint64(len(payload)-rd.off) {
					return walBatch{}, errors.New("engine: invalid binary wal span event count")
				}
				events = make([]model.SpanEvent, int(evCount))
				for j := range events {
					ets, eok1 := rd.readVarint()
					ename, eok2 := rd.readStr()
					eattrs, eok3 := rd.readMap()
					if !(eok1 && eok2 && eok3) {
						return walBatch{}, errors.New("engine: truncated binary wal span event")
					}
					events[j] = model.SpanEvent{Timestamp: ets, Name: ename, Attrs: eattrs}
				}
			}
			rows[i] = model.SpanRecord{
				Seq:          seq,
				Timestamp:    ts,
				EndTimestamp: endTS,
				DurationNS:   dur,
				TraceID:      tr,
				SpanID:       sp,
				ParentSpanID: psp,
				Service:      svc,
				Operation:    op,
				Kind:         k,
				StatusCode:   sc,
				StatusMsg:    sm,
				Host:         host,
				Attrs:        attrs,
				Events:       events,
			}
		}
		out.Spans = rows
		return out, nil

	case walBatchKindMetric:
		rows := make([]model.MetricPoint, int(count))
		for i := range rows {
			seq, ok1 := rd.readUvarint()
			ts, ok2 := rd.readVarint()
			name, ok3 := rd.readStr()
			k, ok4 := rd.readStr()
			valBits, ok5 := rd.readUint64()
			cnt, ok6 := rd.readUvarint()
			sumBits, ok7 := rd.readUint64()
			bLen, ok8 := rd.readUvarint()
			if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8) {
				return walBatch{}, errors.New("engine: truncated binary wal metric record")
			}
			var buckets []float64
			if bLen > 0 {
				if bLen > uint64(len(payload)-rd.off)/8 {
					return walBatch{}, errors.New("engine: invalid binary wal metric buckets")
				}
				buckets = make([]float64, int(bLen))
				for j := range buckets {
					bits, bok := rd.readUint64()
					if !bok {
						return walBatch{}, errors.New("engine: truncated binary wal metric bucket")
					}
					buckets[j] = math.Float64frombits(bits)
				}
			}
			bcLen, ok9 := rd.readUvarint()
			if !ok9 {
				return walBatch{}, errors.New("engine: truncated binary wal metric bucket counts")
			}
			var bucketCounts []uint64
			if bcLen > 0 {
				if bcLen > uint64(len(payload)-rd.off) {
					return walBatch{}, errors.New("engine: invalid binary wal metric bucket counts")
				}
				bucketCounts = make([]uint64, int(bcLen))
				for j := range bucketCounts {
					c, cok := rd.readUvarint()
					if !cok {
						return walBatch{}, errors.New("engine: truncated binary wal metric bucket count")
					}
					bucketCounts[j] = c
				}
			}
			svc, ok10 := rd.readStr()
			host, ok11 := rd.readStr()
			attrs, ok12 := rd.readMap()
			exTr, ok13 := rd.readStr()
			exSp, ok14 := rd.readStr()
			if !(ok10 && ok11 && ok12 && ok13 && ok14) {
				return walBatch{}, errors.New("engine: truncated binary wal metric tail")
			}
			rows[i] = model.MetricPoint{
				Seq:             seq,
				Timestamp:       ts,
				Name:            name,
				Kind:            k,
				Value:           math.Float64frombits(valBits),
				Count:           cnt,
				Sum:             math.Float64frombits(sumBits),
				Buckets:         buckets,
				BucketCounts:    bucketCounts,
				Service:         svc,
				Host:            host,
				Attrs:           attrs,
				ExemplarTraceID: exTr,
				ExemplarSpanID:  exSp,
			}
		}
		out.Metrics = rows
		return out, nil
	default:
		return walBatch{}, fmt.Errorf("engine: unknown wal batch kind %d", kind)
	}
}
