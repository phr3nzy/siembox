package meta

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/phr3nzy/siembox/internal/model"
)

type cachedScanSummary struct {
	gen uint64
	val *model.ScanSummary
}

type cachedRuntimeAssets struct {
	gen             uint64
	all             []model.RuntimeAsset
	containersBySvc map[string][]driftContainerInfo
	fallbackByAsset map[string]driftContainerInfo
}

type cachedContainerScans struct {
	gen        uint64
	scansBySvc map[string]*driftScanIndex
}

// metaReadCache holds generation-guarded, write-invalidated read-through caches for hot
// read-mostly control-plane tables (scan summaries, runtime assets, authoritative container
// scans). Isolates high-frequency reads from SQLite WAL global pcache1 invalidations caused
// by unrelated table writes (e.g. WAF counters, segments, signals).
type metaReadCache struct {
	scanGen  atomic.Uint64
	assetGen atomic.Uint64

	scanMu     sync.RWMutex
	summaries  map[string]cachedScanSummary
	ctrScans   map[string]cachedContainerScans

	assetMu sync.RWMutex
	assets  map[string]cachedRuntimeAssets
}

const maxMetaReadCacheEntries = 4096

func evictMetaCacheIfAtCap[K comparable, V any](m map[K]V) {
	if len(m) < maxMetaReadCacheEntries {
		return
	}
	toDelete := len(m) - maxMetaReadCacheEntries + 1
	for k := range m {
		delete(m, k)
		toDelete--
		if toDelete <= 0 {
			break
		}
	}
}

func newMetaReadCache() *metaReadCache {
	return &metaReadCache{
		summaries: make(map[string]cachedScanSummary, 8),
		ctrScans:  make(map[string]cachedContainerScans, 8),
		assets:    make(map[string]cachedRuntimeAssets, 8),
	}
}

func (c *metaReadCache) invalidateScans(tenantID string) {
	if c == nil {
		return
	}
	c.scanGen.Add(1)
	c.scanMu.Lock()
	if tenantID == "" {
		clear(c.summaries)
		clear(c.ctrScans)
	} else {
		delete(c.summaries, tenantID)
		prefix := tenantID + "\x00"
		for k := range c.summaries {
			if strings.HasPrefix(k, prefix) {
				delete(c.summaries, k)
			}
		}
		delete(c.ctrScans, tenantID)
	}
	c.scanMu.Unlock()
}

func (c *metaReadCache) invalidateAssets(tenantID string) {
	if c == nil {
		return
	}
	c.assetGen.Add(1)
	c.assetMu.Lock()
	if tenantID == "" {
		clear(c.assets)
	} else {
		delete(c.assets, tenantID)
	}
	c.assetMu.Unlock()
}

func (s *Store) loadTenantRuntimeAssets(ctx context.Context, tenantID string) (cachedRuntimeAssets, error) {
	gen := s.cache.assetGen.Load()
	s.cache.assetMu.RLock()
	if ent, ok := s.cache.assets[tenantID]; ok && ent.gen == gen {
		s.cache.assetMu.RUnlock()
		return ent, nil
	}
	s.cache.assetMu.RUnlock()

	rows, err := s.queryRead(ctx, `
		SELECT tenant_id, asset_type, asset_id, service, environment, host, region, cloud_account,
		       container_id, ecs_task_arn, image_name, image_digest, commit_sha, version,
		       internet_facing, observed_hosts_json, observed_egress_json, observed_tls_issuers_json,
		       first_seen_ts, last_seen_ts, attrs
		FROM runtime_assets
		WHERE tenant_id = ?
		ORDER BY asset_type ASC, last_seen_ts DESC, asset_id ASC
	`, tenantID)
	if err != nil {
		return cachedRuntimeAssets{}, err
	}
	defer rows.Close()
	all, err := scanRuntimeAssetRows(rows)
	if err != nil {
		return cachedRuntimeAssets{}, err
	}

	containersBySvc := make(map[string][]driftContainerInfo)
	fallbackByAsset := make(map[string]driftContainerInfo)
	for i := range all {
		a := &all[i]
		if a.AssetType == model.AssetTypeContainer {
			svcLow := strings.ToLower(strings.TrimSpace(a.Service))
			if svcLow != "" {
				containersBySvc[svcLow] = append(containersBySvc[svcLow], driftContainerInfo{
					environment: a.Environment,
					imageDigest: a.ImageDigest,
					lastSeenTS:  a.LastSeenTS,
				})
			}
		} else if a.AssetType == model.AssetTypeService && a.ImageDigest != "" {
			fallbackByAsset[strings.TrimSpace(a.AssetID)] = driftContainerInfo{
				environment: a.Environment,
				imageDigest: a.ImageDigest,
				lastSeenTS:  a.LastSeenTS,
			}
		}
	}

	ent := cachedRuntimeAssets{
		gen:             gen,
		all:             all,
		containersBySvc: containersBySvc,
		fallbackByAsset: fallbackByAsset,
	}
	s.cache.assetMu.Lock()
	if s.cache.assetGen.Load() == gen {
		evictMetaCacheIfAtCap(s.cache.assets)
		s.cache.assets[tenantID] = ent
	}
	s.cache.assetMu.Unlock()
	return ent, nil
}

func (s *Store) loadTenantContainerScans(ctx context.Context, tenantID string) (map[string]*driftScanIndex, error) {
	gen := s.cache.scanGen.Load()
	s.cache.scanMu.RLock()
	if ent, ok := s.cache.ctrScans[tenantID]; ok && ent.gen == gen {
		s.cache.scanMu.RUnlock()
		return ent.scansBySvc, nil
	}
	s.cache.scanMu.RUnlock()

	scanRows, err := s.queryRead(ctx, `
		SELECT id, timestamp, branch, service, environment, image_digest, gate_failed
		FROM scan_runs
		WHERE tenant_id = ? AND (image_digest != '' OR artifact_type = 'container')
		ORDER BY timestamp DESC, id DESC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer scanRows.Close()

	scansBySvc := make(map[string]*driftScanIndex)
	for scanRows.Next() {
		var (
			id, branch, svc, env, digest string
			ts                           int64
			gateInt                      int
		)
		if err := scanRows.Scan(&id, &ts, &branch, &svc, &env, &digest, &gateInt); err != nil {
			return nil, err
		}
		if !isAuthoritativeContainerBranch(branch) {
			continue
		}
		svcLow := strings.ToLower(strings.TrimSpace(svc))
		if svcLow == "" {
			continue
		}
		idx := scansBySvc[svcLow]
		if idx == nil {
			idx = &driftScanIndex{}
			scansBySvc[svcLow] = idx
		}
		idx.add(env, digest, &driftScanInfo{
			id:          id,
			timestamp:   ts,
			imageDigest: digest,
			gateFailed:  gateInt != 0,
		})
	}
	if err := scanRows.Err(); err != nil {
		return nil, err
	}

	s.cache.scanMu.Lock()
	if s.cache.scanGen.Load() == gen {
		evictMetaCacheIfAtCap(s.cache.ctrScans)
		s.cache.ctrScans[tenantID] = cachedContainerScans{
			gen:        gen,
			scansBySvc: scansBySvc,
		}
	}
	s.cache.scanMu.Unlock()
	return scansBySvc, nil
}

func cloneRuntimeAsset(a model.RuntimeAsset) model.RuntimeAsset {
	if len(a.ObservedHosts) > 0 {
		a.ObservedHosts = append([]string(nil), a.ObservedHosts...)
	}
	if len(a.ObservedEgress) > 0 {
		a.ObservedEgress = append([]model.ObservedDestination(nil), a.ObservedEgress...)
	}
	if len(a.ObservedTLSIssuers) > 0 {
		a.ObservedTLSIssuers = append([]model.ObservedTLSIssuer(nil), a.ObservedTLSIssuers...)
	}
	if len(a.Attrs) > 0 {
		cp := make(map[string]string, len(a.Attrs))
		for k, v := range a.Attrs {
			cp[k] = v
		}
		a.Attrs = cp
	}
	return a
}

func cloneScanSummary(src *model.ScanSummary) *model.ScanSummary {
	cp := *src
	if len(src.Branches) > 0 {
		cp.Branches = append([]string(nil), src.Branches...)
	}
	if len(src.DefaultBranches) > 0 {
		cp.DefaultBranches = make(map[string]string, len(src.DefaultBranches))
		for k, v := range src.DefaultBranches {
			cp.DefaultBranches[k] = v
		}
	}
	cp.ByScanner = make(map[string]int, len(src.ByScanner))
	for k, v := range src.ByScanner {
		cp.ByScanner[k] = v
	}
	cp.ByCategory = make(map[string]int, len(src.ByCategory))
	for k, v := range src.ByCategory {
		cp.ByCategory[k] = v
	}
	cp.OpenByService = make(map[string]int, len(src.OpenByService))
	for k, v := range src.OpenByService {
		cp.OpenByService[k] = v
	}
	if len(src.RecentRuns) > 0 {
		cp.RecentRuns = make([]model.ScanRun, len(src.RecentRuns))
		for i, r := range src.RecentRuns {
			if len(r.Attrs) > 0 {
				ra := make(map[string]string, len(r.Attrs))
				for k, v := range r.Attrs {
					ra[k] = v
				}
				r.Attrs = ra
			}
			cp.RecentRuns[i] = r
		}
	} else {
		cp.RecentRuns = []model.ScanRun{}
	}
	return &cp
}
