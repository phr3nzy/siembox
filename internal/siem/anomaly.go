package siem

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

const (
	RuleAnomalyEgressFirstSeen   = "siembox-anomaly-egress-first-seen"
	RuleAnomalyTLSIssuerChange   = "siembox-anomaly-tls-issuer-change"
	RuleAnomalyUnscannedDrift    = "siembox-anomaly-unscanned-image-drift"
	RuleAnomalyWAFToOrigin       = "siembox-anomaly-waf-to-origin-penetration"
	AnomalyCooldown              = 1 * time.Hour
	WAFPenetrationWindow         = 10 * time.Minute
	maxTrackedWAFBlockEntries    = 8192
	maxTrackedWAFAlertCooldowns  = 4096
	maxCachedBaselines           = 16384
	baselineFlushBatchSize       = 64
	baselineFlushInterval        = 2 * time.Second
	baselineShardCount           = 64
)

type baselineCacheKey struct {
	tenantID string
	scope    string
	kind     string
	value    string
}

type scopeStatsKey struct {
	tenantID string
	scope    string
	kind     string
}

type cachedBaselineEntry struct {
	baseline    model.TenantBaseline
	pendingHits int64
	epoch       uint64
}

type cachedScopeStats struct {
	totalHits     int64
	earliestFirst int64
	epoch         uint64
}

type wafBlockKey struct {
	tenantID string
	srcIP    string
}

type wafBlockEntry struct {
	lastBlockTS int64
	ruleID      string
	targetHost  string
}

type wafPenAlertKey struct {
	tenantID string
	srcIP    string
	service  string
}

// AnomalyDetector evaluates persistent behavioral baselines and emits early-warning SecuritySignals
// for novel egress destinations, TLS CA issuer changes, strict image digest drift, and WAF-to-origin penetrations.
type AnomalyDetector struct {
	meta         *meta.Store
	warmupEvents int
	warmupDur    time.Duration

	shardMus      [baselineShardCount]sync.Mutex
	cacheMu       sync.Mutex
	baselineCache map[baselineCacheKey]*cachedBaselineEntry
	scopeCache    map[scopeStatsKey]*cachedScopeStats
	dirty         map[baselineCacheKey]model.TenantBaseline
	lastFlush     time.Time

	mu           sync.Mutex
	nowFn        func() time.Time
	wafBlocks    map[wafBlockKey]wafBlockEntry
	wafPenAlert  map[wafPenAlertKey]int64
	hasWAFBlocks atomic.Bool
}

// NewAnomalyDetector constructs an AnomalyDetector backed by SQLite tenant_baselines.
func NewAnomalyDetector(metaStore *meta.Store, warmupEvents int, warmupDur time.Duration) *AnomalyDetector {
	if warmupEvents < 0 {
		warmupEvents = 50
	}
	if warmupDur < 0 {
		warmupDur = 10 * time.Minute
	}
	return &AnomalyDetector{
		meta:          metaStore,
		warmupEvents:  warmupEvents,
		warmupDur:     warmupDur,
		baselineCache: make(map[baselineCacheKey]*cachedBaselineEntry, 256),
		scopeCache:    make(map[scopeStatsKey]*cachedScopeStats, 64),
		dirty:         make(map[baselineCacheKey]model.TenantBaseline, 64),
		lastFlush:     time.Now().UTC(),
		nowFn:         func() time.Time { return time.Now().UTC() },
		wafBlocks:     make(map[wafBlockKey]wafBlockEntry),
		wafPenAlert:   make(map[wafPenAlertKey]int64),
	}
}

func (d *AnomalyDetector) shardFor(tenantID, scope, kind string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(tenantID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(scope))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(kind))
	return &d.shardMus[h.Sum32()%baselineShardCount]
}

// Flush persists all buffered in-memory baseline updates to SQLite in a single batch transaction.
func (d *AnomalyDetector) Flush(ctx context.Context) error {
	if d == nil || d.meta == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.cacheMu.Lock()
	if len(d.dirty) == 0 {
		d.lastFlush = time.Now().UTC()
		d.cacheMu.Unlock()
		return nil
	}
	batch := make([]model.TenantBaseline, 0, len(d.dirty))
	keys := make([]baselineCacheKey, 0, len(d.dirty))
	for k, v := range d.dirty {
		batch = append(batch, v)
		keys = append(keys, k)
	}
	clear(d.dirty)
	for _, k := range keys {
		if ent, ok := d.baselineCache[k]; ok {
			ent.pendingHits = 0
		}
	}
	d.lastFlush = time.Now().UTC()
	d.cacheMu.Unlock()

	if err := d.meta.UpsertBaselinesBatch(ctx, batch); err != nil {
		d.cacheMu.Lock()
		for i, k := range keys {
			if _, exists := d.dirty[k]; !exists {
				d.dirty[k] = batch[i]
			}
		}
		d.cacheMu.Unlock()
		return err
	}
	newEpoch := d.meta.BaselineEpoch()
	d.cacheMu.Lock()
	for _, k := range keys {
		if ent, ok := d.baselineCache[k]; ok {
			ent.epoch = newEpoch
		}
		sk := scopeStatsKey{tenantID: k.tenantID, scope: k.scope, kind: k.kind}
		if sc, ok := d.scopeCache[sk]; ok {
			sc.epoch = newEpoch
		}
	}
	d.cacheMu.Unlock()
	return nil
}

func (d *AnomalyDetector) maybePeriodicFlush(ctx context.Context) {
	d.cacheMu.Lock()
	due := len(d.dirty) >= baselineFlushBatchSize || (len(d.dirty) > 0 && time.Since(d.lastFlush) >= baselineFlushInterval)
	d.cacheMu.Unlock()
	if due {
		_ = d.Flush(ctx)
	}
}

// SetClock overrides wall-clock time for deterministic unit tests.
func (d *AnomalyDetector) SetClock(fn func() time.Time) {
	if d == nil || fn == nil {
		return
	}
	d.mu.Lock()
	d.nowFn = fn
	d.mu.Unlock()
}

func (d *AnomalyDetector) nowNS(fallback int64) int64 {
	if fallback > 0 {
		return fallback
	}
	d.mu.Lock()
	fn := d.nowFn
	d.mu.Unlock()
	return fn().UnixNano()
}

// ObserveLogs evaluates a batch of normalized LogRecords in a single pass per row's Attrs
// and acquires AnomalyDetector locks at most once per batch for clock/WAF-block updates.
func (d *AnomalyDetector) ObserveLogs(ctx context.Context, tenantID string, rows []model.LogRecord) []model.SecuritySignal {
	if d == nil || d.meta == nil || tenantID == "" || len(rows) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var fallbackNow int64
	var wafBatch []pendingWAFBlock
	var out []model.SecuritySignal

	for i := range rows {
		rec := &rows[i]
		if len(rec.Attrs) == 0 {
			continue
		}
		var (
			isCIScan       bool
			wafAction      string
			wafActionPrio  uint8
			srcIP          string
			wafRuleID      string
			wafRulePrio    uint8
			httpHost       string
			dstHost        string
			dstHostPrio    uint8
			dstIP          string
			tlsIssuer      string
			tlsIssuerPrio  uint8
			upstream       string
			upstreamPrio   uint8
			digest         string
			digestPrio     uint8
			env            string
			envPrio        uint8
		)
		for k, v := range rec.Attrs {
			switch k {
			case "activity_name":
				if v == "ci_security_scan" {
					isCIScan = true
				}
			case "waf.action":
				if tv := strings.TrimSpace(v); tv != "" {
					wafAction, wafActionPrio = tv, 1
				}
			case "aws.waf.action":
				if wafActionPrio == 0 || wafActionPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						wafAction, wafActionPrio = tv, 2
					}
				}
			case "cf.waf_action":
				if wafActionPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						wafAction, wafActionPrio = tv, 3
					}
				}
			case "src_ip":
				srcIP = strings.TrimSpace(v)
			case "aws.waf.rule_id":
				if tv := strings.TrimSpace(v); tv != "" {
					wafRuleID, wafRulePrio = tv, 1
				}
			case "cf.ray_id":
				if wafRulePrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						wafRuleID, wafRulePrio = tv, 2
					}
				}
			case "http.host":
				if tv := strings.TrimSpace(v); tv != "" {
					httpHost = tv
					if upstreamPrio == 0 || upstreamPrio > 5 {
						upstream, upstreamPrio = tv, 5
					}
				}
			case "dst_host":
				if tv := strings.TrimSpace(v); tv != "" {
					dstHost, dstHostPrio = tv, 1
					if upstreamPrio == 0 || upstreamPrio > 3 {
						upstream, upstreamPrio = tv, 3
					}
				}
			case "egress.host":
				if dstHostPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						dstHost, dstHostPrio = tv, 2
					}
				}
			case "dst_ip":
				dstIP = strings.TrimSpace(v)
			case "tls.issuer":
				if tv := strings.TrimSpace(v); tv != "" {
					tlsIssuer, tlsIssuerPrio = tv, 1
				}
			case "tls.ca.issuer":
				if tlsIssuerPrio == 0 || tlsIssuerPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						tlsIssuer, tlsIssuerPrio = tv, 2
					}
				}
			case "tls.cert.issuer":
				if tlsIssuerPrio == 0 || tlsIssuerPrio > 3 {
					if tv := strings.TrimSpace(v); tv != "" {
						tlsIssuer, tlsIssuerPrio = tv, 3
					}
				}
			case "tls.server.issuer":
				if tlsIssuerPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						tlsIssuer, tlsIssuerPrio = tv, 4
					}
				}
			case "net.peer.name":
				if tv := strings.TrimSpace(v); tv != "" {
					upstream, upstreamPrio = tv, 1
				}
			case "server.address":
				if upstreamPrio == 0 || upstreamPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						upstream, upstreamPrio = tv, 2
					}
				}
			case "tls.server.name":
				if upstreamPrio == 0 || upstreamPrio > 4 {
					if tv := strings.TrimSpace(v); tv != "" {
						upstream, upstreamPrio = tv, 4
					}
				}
			case "container.image.digest":
				if tv := strings.TrimSpace(v); tv != "" {
					digest, digestPrio = tv, 1
				}
			case "image.digest":
				if digestPrio == 0 || digestPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						digest, digestPrio = tv, 2
					}
				}
			case "image_digest":
				if digestPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						digest, digestPrio = tv, 3
					}
				}
			case "deployment.environment":
				if tv := strings.TrimSpace(v); tv != "" {
					env, envPrio = tv, 1
				}
			case "env":
				if envPrio == 0 || envPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						env, envPrio = tv, 2
					}
				}
			case "environment":
				if envPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						env, envPrio = tv, 3
					}
				}
			}
		}

		if isCIScan {
			continue
		}

		if wafAction != "" {
			upper := strings.ToUpper(wafAction)
			if upper == "BLOCK" || upper == "CHALLENGE" || upper == "MANAGED_CHALLENGE" || upper == "CAPTCHA" {
				if srcIP != "" {
					ts := rec.Timestamp
					if ts <= 0 {
						if fallbackNow == 0 {
							fallbackNow = d.nowNS(0)
						}
						ts = fallbackNow
					}
					wafBatch = append(wafBatch, pendingWAFBlock{
						srcIP:      srcIP,
						ts:         ts,
						ruleID:     wafRuleID,
						targetHost: httpHost,
					})
				}
				continue
			}
		}

		var egress string
		if dstHost != "" {
			egress = normalizeAnomalyHost(dstHost)
		}
		if egress == "" && dstIP != "" && isPublicAnomalyIP(dstIP) {
			egress = dstIP
		}
		if egress == "" && tlsIssuer == "" && digest == "" {
			continue
		}

		scope := resolveAnomalyScope(rec.Service, rec.Host)
		if scope == "" {
			continue
		}
		ts := rec.Timestamp
		if ts <= 0 {
			if fallbackNow == 0 {
				fallbackNow = d.nowNS(0)
			}
			ts = fallbackNow
		}

		if egress != "" {
			if sig := d.evalBaselineAnomaly(ctx, tenantID, scope, model.BaselineKindEgressDest, egress, ts, rec.TraceID, rec.SpanID, rec.Host, rec.Attrs); sig != nil {
				out = append(out, *sig)
			}
		}
		if tlsIssuer != "" {
			up := normalizeAnomalyHost(upstream)
			if up == "" {
				up = scope
			}
			val := up + "|" + tlsIssuer
			if sig := d.evalBaselineAnomaly(ctx, tenantID, scope, model.BaselineKindTLSIssuer, val, ts, rec.TraceID, rec.SpanID, rec.Host, rec.Attrs); sig != nil {
				out = append(out, *sig)
			}
		}
		if digest != "" {
			if sig := d.evalImageDigestDrift(ctx, tenantID, scope, env, digest, ts, rec.TraceID, rec.SpanID, rec.Host, rec.Attrs); sig != nil {
				out = append(out, *sig)
			}
		}
	}

	if len(wafBatch) > 0 {
		d.recordWAFBlocksBatch(tenantID, wafBatch)
	}
	d.maybePeriodicFlush(ctx)
	return out
}

// ObserveSpans evaluates a batch of normalized SpanRecords in a single pass per span's Attrs
// and skips WAF-to-origin lock acquisition when no WAF blocks exist.
func (d *AnomalyDetector) ObserveSpans(ctx context.Context, tenantID string, rows []model.SpanRecord) []model.SecuritySignal {
	if d == nil || d.meta == nil || tenantID == "" || len(rows) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var fallbackNow int64
	var out []model.SecuritySignal
	checkWAF := d.hasWAFBlocks.Load()

	for i := range rows {
		sp := &rows[i]
		scope := resolveAnomalyScope(sp.Service, sp.Host)
		if scope == "" {
			continue
		}
		if len(sp.Attrs) == 0 {
			continue
		}

		var (
			dstHost        string
			dstHostPrio    uint8
			dstIP          string
			tlsIssuer      string
			tlsIssuerPrio  uint8
			upstream       string
			upstreamPrio   uint8
			digest         string
			digestPrio     uint8
			env            string
			envPrio        uint8
			srcIP          string
			srcIPPrio      uint8
			httpStatusRaw  string
			httpTarget     string
			httpTargetPrio uint8
		)
		for k, v := range sp.Attrs {
			switch k {
			case "dst_host":
				if tv := strings.TrimSpace(v); tv != "" {
					dstHost, dstHostPrio = tv, 1
					if upstreamPrio == 0 || upstreamPrio > 3 {
						upstream, upstreamPrio = tv, 3
					}
				}
			case "egress.host":
				if dstHostPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						dstHost, dstHostPrio = tv, 2
					}
				}
			case "dst_ip":
				dstIP = strings.TrimSpace(v)
			case "tls.issuer":
				if tv := strings.TrimSpace(v); tv != "" {
					tlsIssuer, tlsIssuerPrio = tv, 1
				}
			case "tls.ca.issuer":
				if tlsIssuerPrio == 0 || tlsIssuerPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						tlsIssuer, tlsIssuerPrio = tv, 2
					}
				}
			case "tls.cert.issuer":
				if tlsIssuerPrio == 0 || tlsIssuerPrio > 3 {
					if tv := strings.TrimSpace(v); tv != "" {
						tlsIssuer, tlsIssuerPrio = tv, 3
					}
				}
			case "tls.server.issuer":
				if tlsIssuerPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						tlsIssuer, tlsIssuerPrio = tv, 4
					}
				}
			case "net.peer.name":
				if tv := strings.TrimSpace(v); tv != "" {
					upstream, upstreamPrio = tv, 1
				}
			case "server.address":
				if upstreamPrio == 0 || upstreamPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						upstream, upstreamPrio = tv, 2
					}
				}
			case "tls.server.name":
				if upstreamPrio == 0 || upstreamPrio > 4 {
					if tv := strings.TrimSpace(v); tv != "" {
						upstream, upstreamPrio = tv, 4
					}
				}
			case "http.host":
				if upstreamPrio == 0 || upstreamPrio > 5 {
					if tv := strings.TrimSpace(v); tv != "" {
						upstream, upstreamPrio = tv, 5
					}
				}
			case "container.image.digest":
				if tv := strings.TrimSpace(v); tv != "" {
					digest, digestPrio = tv, 1
				}
			case "image.digest":
				if digestPrio == 0 || digestPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						digest, digestPrio = tv, 2
					}
				}
			case "image_digest":
				if digestPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						digest, digestPrio = tv, 3
					}
				}
			case "deployment.environment":
				if tv := strings.TrimSpace(v); tv != "" {
					env, envPrio = tv, 1
				}
			case "env":
				if envPrio == 0 || envPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						env, envPrio = tv, 2
					}
				}
			case "environment":
				if envPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						env, envPrio = tv, 3
					}
				}
			case "src_ip":
				if tv := strings.TrimSpace(v); tv != "" {
					srcIP, srcIPPrio = tv, 1
				}
			case "client.address":
				if srcIPPrio == 0 || srcIPPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						srcIP, srcIPPrio = tv, 2
					}
				}
			case "net.peer.ip":
				if srcIPPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						srcIP, srcIPPrio = tv, 3
					}
				}
			case "http.status_code":
				httpStatusRaw = strings.TrimSpace(v)
			case "http.target":
				if tv := strings.TrimSpace(v); tv != "" {
					httpTarget, httpTargetPrio = tv, 1
				}
			case "http.route":
				if httpTargetPrio == 0 || httpTargetPrio > 2 {
					if tv := strings.TrimSpace(v); tv != "" {
						httpTarget, httpTargetPrio = tv, 2
					}
				}
			case "url.path":
				if httpTargetPrio == 0 {
					if tv := strings.TrimSpace(v); tv != "" {
						httpTarget, httpTargetPrio = tv, 3
					}
				}
			}
		}

		isClient := strings.EqualFold(sp.Kind, "CLIENT")
		var egress string
		if dstHost != "" {
			egress = normalizeAnomalyHost(dstHost)
		}
		if egress == "" && dstIP != "" && isPublicAnomalyIP(dstIP) {
			egress = dstIP
		}
		if egress == "" && isClient && upstreamPrio >= 1 && upstreamPrio <= 2 {
			peer := normalizeAnomalyHost(upstream)
			if peer != "" && peer != "localhost" && !strings.HasSuffix(peer, ".local") && !strings.HasSuffix(peer, ".internal") {
				if addr, err := netip.ParseAddr(peer); err == nil {
					if isPublicAnomalyIP(addr.String()) {
						egress = addr.String()
					}
				} else if strings.Contains(peer, ".") {
					egress = peer
				}
			}
		}

		needWAF := checkWAF && srcIP != ""
		if egress == "" && tlsIssuer == "" && digest == "" && !needWAF {
			continue
		}

		ts := sp.Timestamp
		if ts <= 0 {
			if fallbackNow == 0 {
				fallbackNow = d.nowNS(0)
			}
			ts = fallbackNow
		}

		if egress != "" {
			if sig := d.evalBaselineAnomaly(ctx, tenantID, scope, model.BaselineKindEgressDest, egress, ts, sp.TraceID, sp.SpanID, sp.Host, sp.Attrs); sig != nil {
				out = append(out, *sig)
			}
		}
		if tlsIssuer != "" {
			up := normalizeAnomalyHost(upstream)
			if up == "" {
				up = scope
			}
			val := up + "|" + tlsIssuer
			if sig := d.evalBaselineAnomaly(ctx, tenantID, scope, model.BaselineKindTLSIssuer, val, ts, sp.TraceID, sp.SpanID, sp.Host, sp.Attrs); sig != nil {
				out = append(out, *sig)
			}
		}
		if digest != "" {
			if sig := d.evalImageDigestDrift(ctx, tenantID, scope, env, digest, ts, sp.TraceID, sp.SpanID, sp.Host, sp.Attrs); sig != nil {
				out = append(out, *sig)
			}
		}
		if needWAF {
			if sig := d.evalWAFToOriginPenetrationFast(tenantID, scope, sp, srcIP, httpStatusRaw, httpTarget, ts); sig != nil {
				out = append(out, *sig)
			}
		}
	}
	d.maybePeriodicFlush(ctx)
	return out
}

type pendingWAFBlock struct {
	srcIP      string
	ts         int64
	ruleID     string
	targetHost string
}

// ObserveLog evaluates a normalized LogRecord for WAF block tracking, novel egress, TLS CA anomalies, and image drift.
func (d *AnomalyDetector) ObserveLog(ctx context.Context, tenantID string, rec model.LogRecord) []model.SecuritySignal {
	if d == nil || d.meta == nil || tenantID == "" || len(rec.Attrs) == 0 {
		return nil
	}
	if rec.Attrs["activity_name"] == "ci_security_scan" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	ts := d.nowNS(rec.Timestamp)

	// Track WAF blocks for WAF-to-origin penetration detection.
	wafAction := strings.ToUpper(firstNonEmptyMap(rec.Attrs, "waf.action", "aws.waf.action", "cf.waf_action"))
	if wafAction == "BLOCK" || wafAction == "CHALLENGE" || wafAction == "MANAGED_CHALLENGE" || wafAction == "CAPTCHA" {
		if srcIP := strings.TrimSpace(rec.Attrs["src_ip"]); srcIP != "" {
			d.recordWAFBlock(tenantID, srcIP, ts, firstNonEmptyMap(rec.Attrs, "aws.waf.rule_id", "cf.ray_id"), rec.Attrs["http.host"])
		}
		return nil
	}

	scope := resolveAnomalyScope(rec.Service, rec.Host)
	if scope == "" {
		return nil
	}

	var out []model.SecuritySignal

	if egress := extractAnomalyEgress(rec.Attrs, false); egress != "" {
		if sig := d.evalBaselineAnomaly(ctx, tenantID, scope, model.BaselineKindEgressDest, egress, ts, rec.TraceID, rec.SpanID, rec.Host, rec.Attrs); sig != nil {
			out = append(out, *sig)
		}
	}

	if tlsIssuer := firstNonEmptyMap(rec.Attrs, "tls.issuer", "tls.ca.issuer", "tls.cert.issuer", "tls.server.issuer"); tlsIssuer != "" {
		upstream := normalizeAnomalyHost(firstNonEmptyMap(rec.Attrs, "net.peer.name", "server.address", "dst_host", "tls.server.name", "http.host"))
		if upstream == "" {
			upstream = scope
		}
		val := upstream + "|" + tlsIssuer
		if sig := d.evalBaselineAnomaly(ctx, tenantID, scope, model.BaselineKindTLSIssuer, val, ts, rec.TraceID, rec.SpanID, rec.Host, rec.Attrs); sig != nil {
			out = append(out, *sig)
		}
	}

	if digest := firstNonEmptyMap(rec.Attrs, "container.image.digest", "image.digest", "image_digest"); digest != "" {
		env := firstNonEmptyMap(rec.Attrs, "deployment.environment", "env", "environment")
		if sig := d.evalImageDigestDrift(ctx, tenantID, scope, env, digest, ts, rec.TraceID, rec.SpanID, rec.Host, rec.Attrs); sig != nil {
			out = append(out, *sig)
		}
	}

	d.maybePeriodicFlush(ctx)
	return out
}

// ObserveSpan evaluates a normalized SpanRecord for novel egress, TLS CA swap, image drift, and WAF-to-origin penetration.
func (d *AnomalyDetector) ObserveSpan(ctx context.Context, tenantID string, sp model.SpanRecord) []model.SecuritySignal {
	if d == nil || d.meta == nil || tenantID == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	ts := d.nowNS(sp.Timestamp)
	scope := resolveAnomalyScope(sp.Service, sp.Host)
	if scope == "" {
		return nil
	}

	var out []model.SecuritySignal
	isClient := strings.EqualFold(sp.Kind, "CLIENT")

	if egress := extractAnomalyEgress(sp.Attrs, isClient); egress != "" {
		if sig := d.evalBaselineAnomaly(ctx, tenantID, scope, model.BaselineKindEgressDest, egress, ts, sp.TraceID, sp.SpanID, sp.Host, sp.Attrs); sig != nil {
			out = append(out, *sig)
		}
	}

	if tlsIssuer := firstNonEmptyMap(sp.Attrs, "tls.issuer", "tls.ca.issuer", "tls.cert.issuer", "tls.server.issuer"); tlsIssuer != "" {
		upstream := normalizeAnomalyHost(firstNonEmptyMap(sp.Attrs, "net.peer.name", "server.address", "dst_host", "tls.server.name", "http.host"))
		if upstream == "" {
			upstream = scope
		}
		val := upstream + "|" + tlsIssuer
		if sig := d.evalBaselineAnomaly(ctx, tenantID, scope, model.BaselineKindTLSIssuer, val, ts, sp.TraceID, sp.SpanID, sp.Host, sp.Attrs); sig != nil {
			out = append(out, *sig)
		}
	}

	if digest := firstNonEmptyMap(sp.Attrs, "container.image.digest", "image.digest", "image_digest"); digest != "" {
		env := firstNonEmptyMap(sp.Attrs, "deployment.environment", "env", "environment")
		if sig := d.evalImageDigestDrift(ctx, tenantID, scope, env, digest, ts, sp.TraceID, sp.SpanID, sp.Host, sp.Attrs); sig != nil {
			out = append(out, *sig)
		}
	}

	if sig := d.evalWAFToOriginPenetration(tenantID, scope, sp, ts); sig != nil {
		out = append(out, *sig)
	}

	d.maybePeriodicFlush(ctx)
	return out
}

func (d *AnomalyDetector) evalBaselineAnomaly(
	ctx context.Context,
	tenantID, scope, kind, value string,
	ts int64,
	traceID, spanID, host string,
	evAttrs map[string]string,
) *model.SecuritySignal {
	shard := d.shardFor(tenantID, scope, kind)
	shard.Lock()
	defer shard.Unlock()

	key := baselineCacheKey{tenantID: tenantID, scope: scope, kind: kind, value: value}
	sk := scopeStatsKey{tenantID: tenantID, scope: scope, kind: kind}
	curEpoch := d.meta.BaselineEpoch()

	var (
		existing       *model.TenantBaseline
		pendingForKey  int64
		hadDirtyForKey bool
	)
	d.cacheMu.Lock()
	if ent, ok := d.baselineCache[key]; ok && ent.epoch == curEpoch {
		cp := ent.baseline
		existing = &cp
	} else if dirtyRow, hasDirty := d.dirty[key]; hasDirty {
		pendingForKey = dirtyRow.HitCount
		hadDirtyForKey = true
	}
	d.cacheMu.Unlock()

	if existing == nil {
		loaded, err := d.meta.GetBaseline(ctx, tenantID, scope, kind, value)
		if err != nil && !errors.Is(err, meta.ErrNotFound) {
			return nil
		}
		if loaded != nil {
			if hadDirtyForKey {
				loaded.HitCount += pendingForKey
			}
			existing = loaded
			d.cacheMu.Lock()
			d.putBaselineCacheLocked(key, *loaded, pendingForKey, curEpoch)
			d.cacheMu.Unlock()
		} else if hadDirtyForKey {
			d.cacheMu.Lock()
			if dirtyRow, ok := d.dirty[key]; ok {
				cp := dirtyRow
				existing = &cp
				d.putBaselineCacheLocked(key, cp, cp.HitCount, curEpoch)
			}
			d.cacheMu.Unlock()
		}
	}

	if existing != nil {
		switch existing.State {
		case model.BaselineStateBaseline, model.BaselineStateTrusted:
			d.cacheMu.Lock()
			ent := d.baselineCache[key]
			if ent == nil {
				d.putBaselineCacheLocked(key, *existing, 1, curEpoch)
				ent = d.baselineCache[key]
			} else {
				ent.pendingHits++
			}
			if ts > ent.baseline.LastSeenTS {
				ent.baseline.LastSeenTS = ts
			}
			ent.baseline.HitCount++
			d.dirty[key] = model.TenantBaseline{
				TenantID:    tenantID,
				ScopeKey:    scope,
				Kind:        kind,
				Value:       value,
				State:       existing.State,
				FirstSeenTS: ent.baseline.FirstSeenTS,
				LastSeenTS:  ent.baseline.LastSeenTS,
				LastAlertTS: ent.baseline.LastAlertTS,
				HitCount:    ent.pendingHits,
			}
			if sc, ok := d.scopeCache[sk]; ok && sc.epoch == curEpoch {
				sc.totalHits++
			}
			d.cacheMu.Unlock()
			return nil

		case model.BaselineStateAnomalous:
			shouldAlert := existing.LastAlertTS == 0 || (ts-existing.LastAlertTS) >= AnomalyCooldown.Nanoseconds()
			nextAlertTS := existing.LastAlertTS
			if shouldAlert {
				nextAlertTS = ts
			}
			d.cacheMu.Lock()
			var extraHits int64
			if ent, ok := d.baselineCache[key]; ok {
				extraHits = ent.pendingHits
				ent.pendingHits = 0
			}
			delete(d.dirty, key)
			d.cacheMu.Unlock()

			saved, uErr := d.meta.UpsertBaseline(ctx, model.TenantBaseline{
				TenantID:    tenantID,
				ScopeKey:    scope,
				Kind:        kind,
				Value:       value,
				State:       model.BaselineStateAnomalous,
				FirstSeenTS: existing.FirstSeenTS,
				LastSeenTS:  ts,
				LastAlertTS: nextAlertTS,
				HitCount:    1 + extraHits,
			})
			if uErr == nil && saved != nil {
				newEpoch := d.meta.BaselineEpoch()
				d.cacheMu.Lock()
				d.putBaselineCacheLocked(key, *saved, 0, newEpoch)
				if sc, ok := d.scopeCache[sk]; ok {
					sc.totalHits += 1 + extraHits
					sc.epoch = newEpoch
				}
				d.cacheMu.Unlock()
			}
			if !shouldAlert {
				return nil
			}
			return d.buildBaselineSignal(ctx, tenantID, scope, kind, value, ts, traceID, spanID, host, evAttrs)
		}
	}

	// Never seen this exact value before in (tenantID, scope, kind). Check whether scope has warmed up.
	var totalHits, earliestFirst int64
	d.cacheMu.Lock()
	sc, scOK := d.scopeCache[sk]
	if scOK && sc.epoch == curEpoch {
		totalHits = sc.totalHits
		earliestFirst = sc.earliestFirst
	}
	d.cacheMu.Unlock()

	if !scOK || sc.epoch != curEpoch {
		var err error
		totalHits, earliestFirst, err = d.meta.GetBaselineScopeStats(ctx, tenantID, scope, kind)
		if err != nil {
			return nil
		}
		d.cacheMu.Lock()
		for dk, dv := range d.dirty {
			if dk.tenantID == tenantID && dk.scope == scope && dk.kind == kind {
				totalHits += dv.HitCount
				if earliestFirst == 0 || (dv.FirstSeenTS > 0 && dv.FirstSeenTS < earliestFirst) {
					earliestFirst = dv.FirstSeenTS
				}
			}
		}
		if len(d.scopeCache) >= maxCachedBaselines {
			clear(d.scopeCache)
		}
		d.scopeCache[sk] = &cachedScopeStats{
			totalHits:     totalHits,
			earliestFirst: earliestFirst,
			epoch:         curEpoch,
		}
		d.cacheMu.Unlock()
	}

	warmed := false
	if d.warmupEvents == 0 && d.warmupDur == 0 {
		warmed = true
	} else {
		if d.warmupEvents > 0 && totalHits >= int64(d.warmupEvents) {
			warmed = true
		}
		if !warmed && d.warmupDur > 0 && earliestFirst > 0 && (ts-earliestFirst) >= d.warmupDur.Nanoseconds() {
			warmed = true
		}
	}

	if !warmed {
		nb := model.TenantBaseline{
			TenantID:    tenantID,
			ScopeKey:    scope,
			Kind:        kind,
			Value:       value,
			State:       model.BaselineStateBaseline,
			FirstSeenTS: ts,
			LastSeenTS:  ts,
			HitCount:    1,
		}
		d.cacheMu.Lock()
		d.putBaselineCacheLocked(key, nb, 1, curEpoch)
		d.dirty[key] = nb
		if sc, ok := d.scopeCache[sk]; ok {
			sc.totalHits++
			if sc.earliestFirst == 0 || ts < sc.earliestFirst {
				sc.earliestFirst = ts
			}
		}
		d.cacheMu.Unlock()
		return nil
	}

	saved, uErr := d.meta.UpsertBaseline(ctx, model.TenantBaseline{
		TenantID:    tenantID,
		ScopeKey:    scope,
		Kind:        kind,
		Value:       value,
		State:       model.BaselineStateAnomalous,
		FirstSeenTS: ts,
		LastSeenTS:  ts,
		LastAlertTS: ts,
		HitCount:    1,
	})
	if uErr == nil && saved != nil {
		newEpoch := d.meta.BaselineEpoch()
		d.cacheMu.Lock()
		d.putBaselineCacheLocked(key, *saved, 0, newEpoch)
		if sc, ok := d.scopeCache[sk]; ok {
			sc.totalHits++
			sc.epoch = newEpoch
		}
		d.cacheMu.Unlock()
	}
	return d.buildBaselineSignal(ctx, tenantID, scope, kind, value, ts, traceID, spanID, host, evAttrs)
}

func (d *AnomalyDetector) putBaselineCacheLocked(key baselineCacheKey, b model.TenantBaseline, pendingHits int64, epoch uint64) {
	if len(d.baselineCache) >= maxCachedBaselines {
		for k := range d.baselineCache {
			if _, isDirty := d.dirty[k]; !isDirty {
				delete(d.baselineCache, k)
				if len(d.baselineCache) < maxCachedBaselines {
					break
				}
			}
		}
	}
	d.baselineCache[key] = &cachedBaselineEntry{
		baseline:    b,
		pendingHits: pendingHits,
		epoch:       epoch,
	}
}

func (d *AnomalyDetector) buildBaselineSignal(
	ctx context.Context,
	tenantID, scope, kind, value string,
	ts int64,
	traceID, spanID, host string,
	evAttrs map[string]string,
) *model.SecuritySignal {
	var traceIDs []string
	if traceID != "" {
		traceIDs = []string{traceID}
	}
	attrs := map[string]string{
		"signal_origin":  "behavioral_anomaly",
		"service":        scope,
		"baseline_scope": scope,
		"baseline_kind":  kind,
		"baseline_value": value,
	}
	if host != "" {
		attrs["host"] = host
	}
	if spanID != "" {
		attrs["span_id"] = spanID
	}
	if srcIP := strings.TrimSpace(evAttrs["src_ip"]); srcIP != "" {
		attrs["src_ip"] = srcIP
	}

	switch kind {
	case model.BaselineKindEgressDest:
		sev := "high"
		// Escalate to critical if service already has an open critical finding OR an active WAF/SIEM signal (24h).
		if findings, err := d.meta.ListScanFindings(ctx, tenantID, model.FindingFilter{
			Status:   model.FindingStatusOpen,
			Severity: "critical",
			Service:  scope,
			Limit:    1,
		}); err == nil && len(findings) > 0 {
			sev = "critical"
		}
		if sev != "critical" {
			since24h := ts - int64(24*time.Hour)
			if sigs, err := d.meta.ListSignals(ctx, tenantID, model.SignalFilter{
				MinTS: since24h,
				Limit: 200,
			}); err == nil {
				for _, s := range sigs {
					if s.Status != model.SignalStatusOpen && s.Status != model.SignalStatusTriaging && s.Status != model.SignalStatusEscalated {
						continue
					}
					if s.Attrs != nil && s.Attrs["activity_name"] == "ci_security_scan" {
						continue
					}
					sSvc := firstNonEmptyMap(s.Attrs, "service", "baseline_scope")
					if strings.EqualFold(sSvc, scope) || (s.EntityType == "service" && strings.EqualFold(s.EntityID, scope)) {
						sev = "critical"
						break
					}
				}
			}
		}
		attrs["dst_host"] = value
		return &model.SecuritySignal{
			ID:              uuid.NewString(),
			TenantID:        tenantID,
			Timestamp:       ts,
			RuleID:          RuleAnomalyEgressFirstSeen,
			RuleTitle:       fmt.Sprintf("First-Seen Outbound Egress Destination (%s -> %s)", scope, value),
			Severity:        sev,
			DedupKey:        RuleAnomalyEgressFirstSeen + ":" + scope + ":" + value,
			Status:          model.SignalStatusOpen,
			MITRETactics:    []string{"TA0011", "TA0010"},
			MITRETechniques: []string{"T1071", "T1048"},
			EntityType:      "service",
			EntityID:        scope,
			Summary:         fmt.Sprintf("Service %s initiated outbound connection to previously unseen destination %s", scope, value),
			MatchedTraceIDs: traceIDs,
			Attrs:           attrs,
		}

	case model.BaselineKindTLSIssuer:
		upstream, issuer, _ := strings.Cut(value, "|")
		attrs["upstream_host"] = upstream
		attrs["tls.issuer"] = issuer
		return &model.SecuritySignal{
			ID:              uuid.NewString(),
			TenantID:        tenantID,
			Timestamp:       ts,
			RuleID:          RuleAnomalyTLSIssuerChange,
			RuleTitle:       fmt.Sprintf("Unexpected TLS Certificate Authority on %s (%s)", upstream, issuer),
			Severity:        "critical",
			DedupKey:        RuleAnomalyTLSIssuerChange + ":" + scope + ":" + value,
			Status:          model.SignalStatusOpen,
			MITRETactics:    []string{"TA0005", "TA0006"},
			MITRETechniques: []string{"T1553", "T1557"},
			EntityType:      "service",
			EntityID:        scope,
			Summary:         fmt.Sprintf("Service %s observed unexpected TLS certificate issuer %q for upstream %s", scope, issuer, upstream),
			MatchedTraceIDs: traceIDs,
			Attrs:           attrs,
		}
	}
	return nil
}

func (d *AnomalyDetector) evalImageDigestDrift(
	ctx context.Context,
	tenantID, scope, env, digest string,
	ts int64,
	traceID, spanID, host string,
	evAttrs map[string]string,
) *model.SecuritySignal {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		return nil
	}
	shard := d.shardFor(tenantID, scope, model.BaselineKindImageDigest)
	shard.Lock()
	defer shard.Unlock()

	// Strict authoritative container scan verification (bypasses warm-up!).
	latestAuth, _ := d.meta.LatestAuthoritativeContainerScan(ctx, tenantID, scope, env)
	if latestAuth == nil && env != "" {
		latestAuth, _ = d.meta.LatestAuthoritativeContainerScan(ctx, tenantID, scope, "")
	}
	digestScan, _ := d.meta.HasContainerScanForDigest(ctx, tenantID, scope, env, digest)
	if digestScan == nil && env != "" {
		digestScan, _ = d.meta.HasContainerScanForDigest(ctx, tenantID, scope, "", digest)
	}

	driftKind := ""
	reason := ""
	switch {
	case digestScan == nil:
		driftKind = model.DriftStatusUnscanned
		reason = fmt.Sprintf("active container for %s is running unscanned image digest %s", scope, digest)
	case digestScan.GateFailed:
		driftKind = model.DriftStatusDrifted
		reason = fmt.Sprintf("active container for %s is running gate-failed image digest %s", scope, digest)
	case latestAuth != nil && latestAuth.ImageDigest != "" && !strings.EqualFold(latestAuth.ImageDigest, digest):
		driftKind = model.DriftStatusDrifted
		reason = fmt.Sprintf("active container for %s is running stale/drifted image digest %s (expected %s)", scope, digest, latestAuth.ImageDigest)
	case latestAuth != nil && latestAuth.GateFailed:
		driftKind = model.DriftStatusDrifted
		reason = fmt.Sprintf("latest authoritative scan for %s failed gate on digest %s", scope, digest)
	default:
		// Verified passing digest: record silently as baseline.
		_, _ = d.meta.UpsertBaseline(ctx, model.TenantBaseline{
			TenantID:    tenantID,
			ScopeKey:    scope,
			Kind:        model.BaselineKindImageDigest,
			Value:       digest,
			State:       model.BaselineStateBaseline,
			FirstSeenTS: ts,
			LastSeenTS:  ts,
			HitCount:    1,
		})
		return nil
	}

	// Check if explicitly trusted or within 1h cooldown.
	existing, err := d.meta.GetBaseline(ctx, tenantID, scope, model.BaselineKindImageDigest, digest)
	if err == nil && existing != nil {
		if existing.State == model.BaselineStateTrusted {
			_, _ = d.meta.UpsertBaseline(ctx, model.TenantBaseline{
				TenantID:    tenantID,
				ScopeKey:    scope,
				Kind:        model.BaselineKindImageDigest,
				Value:       digest,
				State:       model.BaselineStateTrusted,
				FirstSeenTS: existing.FirstSeenTS,
				LastSeenTS:  ts,
				HitCount:    1,
			})
			return nil
		}
		if existing.LastAlertTS > 0 && (ts-existing.LastAlertTS) < AnomalyCooldown.Nanoseconds() {
			_, _ = d.meta.UpsertBaseline(ctx, model.TenantBaseline{
				TenantID:    tenantID,
				ScopeKey:    scope,
				Kind:        model.BaselineKindImageDigest,
				Value:       digest,
				State:       model.BaselineStateAnomalous,
				FirstSeenTS: existing.FirstSeenTS,
				LastSeenTS:  ts,
				LastAlertTS: existing.LastAlertTS,
				HitCount:    1,
			})
			return nil
		}
	}

	_, _ = d.meta.UpsertBaseline(ctx, model.TenantBaseline{
		TenantID:    tenantID,
		ScopeKey:    scope,
		Kind:        model.BaselineKindImageDigest,
		Value:       digest,
		State:       model.BaselineStateAnomalous,
		FirstSeenTS: ts,
		LastSeenTS:  ts,
		LastAlertTS: ts,
		HitCount:    1,
	})

	var traceIDs []string
	if traceID != "" {
		traceIDs = []string{traceID}
	}
	attrs := map[string]string{
		"signal_origin":  "behavioral_anomaly",
		"service":        scope,
		"baseline_scope": scope,
		"baseline_kind":  model.BaselineKindImageDigest,
		"baseline_value": digest,
		"image_digest":   digest,
		"drift_status":   driftKind,
	}
	if latestAuth != nil && latestAuth.ImageDigest != "" {
		attrs["expected_digest"] = latestAuth.ImageDigest
	}
	if host != "" {
		attrs["host"] = host
	}
	if ctr := firstNonEmptyMap(evAttrs, "container.id", "aws.ecs.task.arn"); ctr != "" {
		attrs["container_id"] = ctr
	}
	if spanID != "" {
		attrs["span_id"] = spanID
	}

	return &model.SecuritySignal{
		ID:              uuid.NewString(),
		TenantID:        tenantID,
		Timestamp:       ts,
		RuleID:          RuleAnomalyUnscannedDrift,
		RuleTitle:       fmt.Sprintf("Container Image Digest Drift (%s: %s)", scope, strings.ToUpper(driftKind)),
		Severity:        "high",
		DedupKey:        RuleAnomalyUnscannedDrift + ":" + scope + ":" + digest,
		Status:          model.SignalStatusOpen,
		MITRETactics:    []string{"TA0001"},
		MITRETechniques: []string{"T1195.002"},
		EntityType:      "service",
		EntityID:        scope,
		Summary:         reason,
		MatchedTraceIDs: traceIDs,
		Attrs:           attrs,
	}
}

func (d *AnomalyDetector) recordWAFBlock(tenantID, srcIP string, ts int64, ruleID, targetHost string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.wafBlocks) >= maxTrackedWAFBlockEntries {
		cutoff := ts - WAFPenetrationWindow.Nanoseconds()
		for k, v := range d.wafBlocks {
			if v.lastBlockTS < cutoff {
				delete(d.wafBlocks, k)
			}
		}
		if len(d.wafBlocks) >= maxTrackedWAFBlockEntries {
			clear(d.wafBlocks)
		}
	}
	d.wafBlocks[wafBlockKey{tenantID: tenantID, srcIP: srcIP}] = wafBlockEntry{
		lastBlockTS: ts,
		ruleID:      ruleID,
		targetHost:  targetHost,
	}
	d.hasWAFBlocks.Store(true)
}

func (d *AnomalyDetector) recordWAFBlocksBatch(tenantID string, items []pendingWAFBlock) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, it := range items {
		if len(d.wafBlocks) >= maxTrackedWAFBlockEntries {
			cutoff := it.ts - WAFPenetrationWindow.Nanoseconds()
			for k, v := range d.wafBlocks {
				if v.lastBlockTS < cutoff {
					delete(d.wafBlocks, k)
				}
			}
			if len(d.wafBlocks) >= maxTrackedWAFBlockEntries {
				clear(d.wafBlocks)
			}
		}
		d.wafBlocks[wafBlockKey{tenantID: tenantID, srcIP: it.srcIP}] = wafBlockEntry{
			lastBlockTS: it.ts,
			ruleID:      it.ruleID,
			targetHost:  it.targetHost,
		}
	}
	if len(d.wafBlocks) > 0 {
		d.hasWAFBlocks.Store(true)
	}
}

// RecentWAFBlockEvent returns a StoryEvent if srcIP was blocked by WAF within the penetration window.
func (d *AnomalyDetector) RecentWAFBlockEvent(tenantID, srcIP string, nowNS int64) (model.StoryEvent, bool) {
	if d == nil || tenantID == "" || strings.TrimSpace(srcIP) == "" {
		return model.StoryEvent{}, false
	}
	srcIP = strings.TrimSpace(strings.TrimPrefix(srcIP, "ip:"))
	d.mu.Lock()
	blk, ok := d.wafBlocks[wafBlockKey{tenantID: tenantID, srcIP: srcIP}]
	d.mu.Unlock()
	if !ok || blk.lastBlockTS <= 0 {
		return model.StoryEvent{}, false
	}
	if nowNS > 0 && (nowNS-blk.lastBlockTS) > WAFPenetrationWindow.Nanoseconds() {
		return model.StoryEvent{}, false
	}
	detail := fmt.Sprintf("WAF blocked %s", srcIP)
	if blk.targetHost != "" {
		detail += " targeting " + blk.targetHost
	}
	if blk.ruleID != "" {
		detail += " (" + blk.ruleID + ")"
	}
	return model.StoryEvent{
		Timestamp: blk.lastBlockTS,
		Kind:      "waf",
		Label:     "WAF perimeter block",
		Detail:    detail,
		Entity:    "ip:" + srcIP,
	}, true
}

func (d *AnomalyDetector) evalWAFToOriginPenetration(tenantID, scope string, sp model.SpanRecord, ts int64) *model.SecuritySignal {
	if !d.hasWAFBlocks.Load() {
		return nil
	}
	srcIP := firstNonEmptyMap(sp.Attrs, "src_ip", "client.address", "net.peer.ip")
	if srcIP == "" {
		return nil
	}
	httpStatusRaw := strings.TrimSpace(sp.Attrs["http.status_code"])
	httpTarget := firstNonEmptyMap(sp.Attrs, "http.target", "http.route", "url.path")
	return d.evalWAFToOriginPenetrationFast(tenantID, scope, &sp, srcIP, httpStatusRaw, httpTarget, ts)
}

func (d *AnomalyDetector) evalWAFToOriginPenetrationFast(tenantID, scope string, sp *model.SpanRecord, srcIP, httpStatusRaw, httpTarget string, ts int64) *model.SecuritySignal {
	isError := strings.EqualFold(sp.StatusCode, "ERROR")
	httpStatus, _ := strconv.Atoi(httpStatusRaw)
	is5xx := httpStatus >= 500
	target := strings.ToLower(httpTarget + " " + sp.Operation)
	isSensitivePath := strings.Contains(target, "/admin") || strings.Contains(target, "/auth") || strings.Contains(target, "/login") || strings.Contains(target, "/members") || strings.Contains(target, "/orders")
	if !isError && !is5xx && !(httpStatus >= 200 && httpStatus < 300 && isSensitivePath) {
		return nil
	}

	d.mu.Lock()
	blk, ok := d.wafBlocks[wafBlockKey{tenantID: tenantID, srcIP: srcIP}]
	if !ok || ts < blk.lastBlockTS || (ts-blk.lastBlockTS) > WAFPenetrationWindow.Nanoseconds() {
		d.mu.Unlock()
		return nil
	}
	ak := wafPenAlertKey{tenantID: tenantID, srcIP: srcIP, service: scope}
	if prev, seen := d.wafPenAlert[ak]; seen && (ts-prev) < AnomalyCooldown.Nanoseconds() {
		d.mu.Unlock()
		return nil
	}
	if len(d.wafPenAlert) >= maxTrackedWAFAlertCooldowns {
		clear(d.wafPenAlert)
	}
	d.wafPenAlert[ak] = ts
	d.mu.Unlock()

	var traceIDs []string
	if sp.TraceID != "" {
		traceIDs = []string{sp.TraceID}
	}
	statusStr := httpStatusRaw
	if statusStr == "" {
		statusStr = sp.StatusCode
	}
	attrs := map[string]string{
		"signal_origin": "behavioral_anomaly",
		"service":       scope,
		"src_ip":        srcIP,
		"waf_rule_id":   blk.ruleID,
		"span_id":       sp.SpanID,
		"operation":     sp.Operation,
	}
	if sp.Host != "" {
		attrs["host"] = sp.Host
	}

	return &model.SecuritySignal{
		ID:              uuid.NewString(),
		TenantID:        tenantID,
		Timestamp:       ts,
		RuleID:          RuleAnomalyWAFToOrigin,
		RuleTitle:       fmt.Sprintf("WAF-to-Origin Penetration Detected (%s -> %s)", srcIP, scope),
		Severity:        "critical",
		DedupKey:        RuleAnomalyWAFToOrigin + ":" + srcIP + ":" + scope,
		Status:          model.SignalStatusOpen,
		MITRETactics:    []string{"TA0001"},
		MITRETechniques: []string{"T1190"},
		EntityType:      "ip",
		EntityID:        srcIP,
		Summary:         fmt.Sprintf("Source IP %s previously blocked by WAF reached origin service %s (%s, status=%s)", srcIP, scope, sp.Operation, statusStr),
		MatchedTraceIDs: traceIDs,
		Attrs:           attrs,
	}
}

func resolveAnomalyScope(service, host string) string {
	s := strings.TrimSpace(service)
	if s != "" && s != "unknown" && s != "ndjson" && s != "ci-scanner" {
		return s
	}
	return strings.TrimSpace(host)
}

func firstNonEmptyMap(m map[string]string, keys ...string) string {
	if len(m) == 0 {
		return ""
	}
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}

func normalizeAnomalyHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	if strings.Count(s, ":") == 1 {
		if colon := strings.IndexByte(s, ':'); colon > 0 {
			s = s[:colon]
		}
	}
	return strings.TrimSpace(s)
}

func isPublicAnomalyIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() && !addr.IsUnspecified()
}

func extractAnomalyEgress(attrs map[string]string, isClientSpan bool) string {
	if len(attrs) == 0 {
		return ""
	}
	if h := normalizeAnomalyHost(firstNonEmptyMap(attrs, "dst_host", "egress.host")); h != "" {
		return h
	}
	if ip := strings.TrimSpace(attrs["dst_ip"]); isPublicAnomalyIP(ip) {
		return ip
	}
	if isClientSpan {
		peer := normalizeAnomalyHost(firstNonEmptyMap(attrs, "net.peer.name", "server.address"))
		if peer != "" && peer != "localhost" && !strings.HasSuffix(peer, ".local") && !strings.HasSuffix(peer, ".internal") {
			if addr, err := netip.ParseAddr(peer); err == nil {
				if isPublicAnomalyIP(addr.String()) {
					return addr.String()
				}
			} else if strings.Contains(peer, ".") {
				return peer
			}
		}
	}
	return ""
}
