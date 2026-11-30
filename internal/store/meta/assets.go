package meta

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/model"
)

const (
	ActiveContainerWindow = 15 * time.Minute
	ActiveAssetWindow     = 24 * time.Hour
	PruneContainerAge     = 7 * 24 * time.Hour
	PruneWAFAndStoryAge   = 30 * 24 * time.Hour

	maxObservedHosts      = 16
	maxObservedEgress     = 32
	maxObservedTLSIssuers = 16
)

// UpsertRuntimeAssetsBatch atomically upserts discovered runtime assets in one SQLite transaction,
// merging bounded host, egress, TLS issuer, and attribute collections without clobbering existing metadata.
func (s *Store) UpsertRuntimeAssetsBatch(ctx context.Context, assets []model.RuntimeAsset) error {
	if len(assets) == 0 {
		return nil
	}
	nowNS := time.Now().UTC().UnixNano()

	touchedTenants := make(map[string]struct{}, 2)
	return s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		stmtSel, err := tx.PrepareContext(ctx, `
			SELECT service, environment, host, region, cloud_account,
			       container_id, ecs_task_arn, image_name, image_digest, commit_sha, version,
			       internet_facing, observed_hosts_json, observed_egress_json, observed_tls_issuers_json,
			       first_seen_ts, last_seen_ts, attrs
			FROM runtime_assets
			WHERE tenant_id = ? AND asset_type = ? AND asset_id = ?
		`)
		if err != nil {
			return err
		}
		defer stmtSel.Close()

		stmtUpsert, err := tx.PrepareContext(ctx, `
			INSERT INTO runtime_assets (
				tenant_id, asset_type, asset_id, service, environment, host, region, cloud_account,
				container_id, ecs_task_arn, image_name, image_digest, commit_sha, version,
				internet_facing, observed_hosts_json, observed_egress_json, observed_tls_issuers_json,
				first_seen_ts, last_seen_ts, attrs
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (tenant_id, asset_type, asset_id) DO UPDATE SET
				service = excluded.service,
				environment = excluded.environment,
				host = excluded.host,
				region = excluded.region,
				cloud_account = excluded.cloud_account,
				container_id = excluded.container_id,
				ecs_task_arn = excluded.ecs_task_arn,
				image_name = excluded.image_name,
				image_digest = excluded.image_digest,
				commit_sha = excluded.commit_sha,
				version = excluded.version,
				internet_facing = excluded.internet_facing,
				observed_hosts_json = excluded.observed_hosts_json,
				observed_egress_json = excluded.observed_egress_json,
				observed_tls_issuers_json = excluded.observed_tls_issuers_json,
				first_seen_ts = excluded.first_seen_ts,
				last_seen_ts = excluded.last_seen_ts,
				attrs = excluded.attrs
		`)
		if err != nil {
			return err
		}
		defer stmtUpsert.Close()

		for _, inc := range assets {
			inc.TenantID = strings.TrimSpace(inc.TenantID)
			inc.AssetType = strings.ToLower(strings.TrimSpace(inc.AssetType))
			inc.AssetID = strings.TrimSpace(inc.AssetID)
			if inc.TenantID == "" || inc.AssetType == "" || inc.AssetID == "" {
				continue
			}
			if inc.LastSeenTS <= 0 {
				inc.LastSeenTS = nowNS
			}
			if inc.FirstSeenTS <= 0 {
				inc.FirstSeenTS = inc.LastSeenTS
			}

			var (
				exSvc, exEnv, exHost, exRegion, exAcct        string
				exCtrID, exECS, exImgName, exImgDig           string
				exCommit, exVer                               string
				exInternet                                    int
				exHostsJSON, exEgressJSON, exTLSJSON, exAttrs string
				exFirst, exLast                               int64
			)
			rowErr := stmtSel.QueryRowContext(ctx, inc.TenantID, inc.AssetType, inc.AssetID).Scan(
				&exSvc, &exEnv, &exHost, &exRegion, &exAcct,
				&exCtrID, &exECS, &exImgName, &exImgDig, &exCommit, &exVer,
				&exInternet, &exHostsJSON, &exEgressJSON, &exTLSJSON,
				&exFirst, &exLast, &exAttrs,
			)
			if rowErr != nil && !errors.Is(rowErr, sql.ErrNoRows) {
				return rowErr
			}

			merged := inc
			if rowErr == nil {
				merged.Service = pickNonEmpty(inc.Service, exSvc)
				merged.Environment = pickNonEmpty(inc.Environment, exEnv)
				merged.Host = pickNonEmpty(inc.Host, exHost)
				merged.Region = pickNonEmpty(inc.Region, exRegion)
				merged.CloudAccount = pickNonEmpty(inc.CloudAccount, exAcct)
				merged.ContainerID = pickNonEmpty(inc.ContainerID, exCtrID)
				merged.ECSTaskARN = pickNonEmpty(inc.ECSTaskARN, exECS)
				merged.ImageName = pickNonEmpty(inc.ImageName, exImgName)
				merged.ImageDigest = pickNonEmpty(inc.ImageDigest, exImgDig)
				merged.CommitSHA = pickNonEmpty(inc.CommitSHA, exCommit)
				merged.Version = pickNonEmpty(inc.Version, exVer)
				merged.InternetFacing = inc.InternetFacing || exInternet != 0
				if exFirst > 0 && exFirst < merged.FirstSeenTS {
					merged.FirstSeenTS = exFirst
				}
				if exLast > merged.LastSeenTS {
					merged.LastSeenTS = exLast
				}

				var oldHosts []string
				_ = json.Unmarshal([]byte(exHostsJSON), &oldHosts)
				merged.ObservedHosts = mergeBoundedStrings(oldHosts, inc.ObservedHosts, maxObservedHosts)

				var oldEgress []model.ObservedDestination
				_ = json.Unmarshal([]byte(exEgressJSON), &oldEgress)
				merged.ObservedEgress = mergeObservedEgress(oldEgress, inc.ObservedEgress, maxObservedEgress)

				var oldTLS []model.ObservedTLSIssuer
				_ = json.Unmarshal([]byte(exTLSJSON), &oldTLS)
				merged.ObservedTLSIssuers = mergeObservedTLS(oldTLS, inc.ObservedTLSIssuers, maxObservedTLSIssuers)

				var oldAttrs map[string]string
				if exAttrs != "" && exAttrs != "{}" {
					_ = json.Unmarshal([]byte(exAttrs), &oldAttrs)
				}
				merged.Attrs = mergeStringMaps(oldAttrs, inc.Attrs)
			} else {
				merged.ObservedHosts = mergeBoundedStrings(nil, inc.ObservedHosts, maxObservedHosts)
				merged.ObservedEgress = mergeObservedEgress(nil, inc.ObservedEgress, maxObservedEgress)
				merged.ObservedTLSIssuers = mergeObservedTLS(nil, inc.ObservedTLSIssuers, maxObservedTLSIssuers)
			}

			hostsB := marshalJSONOrDefault(merged.ObservedHosts, "[]")
			egressB := marshalJSONOrDefault(merged.ObservedEgress, "[]")
			tlsB := marshalJSONOrDefault(merged.ObservedTLSIssuers, "[]")
			attrsB := marshalJSONOrDefault(merged.Attrs, "{}")

			if _, err := stmtUpsert.ExecContext(ctx,
				merged.TenantID, merged.AssetType, merged.AssetID,
				merged.Service, merged.Environment, merged.Host, merged.Region, merged.CloudAccount,
				merged.ContainerID, merged.ECSTaskARN, merged.ImageName, merged.ImageDigest, merged.CommitSHA, merged.Version,
				boolToInt(merged.InternetFacing), hostsB, egressB, tlsB,
				merged.FirstSeenTS, merged.LastSeenTS, attrsB,
			); err != nil {
				return err
			}
			touchedTenants[merged.TenantID] = struct{}{}
		}
		return nil
	}, func() {
		for tid := range touchedTenants {
			s.cache.invalidateAssets(tid)
		}
	})
}

// GetRuntimeAsset retrieves a single runtime asset by (tenantID, assetType, assetID).
func (s *Store) GetRuntimeAsset(ctx context.Context, tenantID, assetType, assetID string) (*model.RuntimeAsset, error) {
	row := s.queryRowRead(ctx, `
		SELECT tenant_id, asset_type, asset_id, service, environment, host, region, cloud_account,
		       container_id, ecs_task_arn, image_name, image_digest, commit_sha, version,
		       internet_facing, observed_hosts_json, observed_egress_json, observed_tls_issuers_json,
		       first_seen_ts, last_seen_ts, attrs
		FROM runtime_assets
		WHERE tenant_id = ? AND asset_type = ? AND asset_id = ?
	`, tenantID, strings.ToLower(strings.TrimSpace(assetType)), strings.TrimSpace(assetID))
	return scanRuntimeAssetRow(row)
}

// ListActiveRuntimeAssets returns all active assets for tenantID using a 15-minute liveness window for
// ephemeral container/ECS tasks and a 24-hour liveness window for services, hosts, datastores, and WAFs.
func (s *Store) ListActiveRuntimeAssets(ctx context.Context, tenantID string, nowNS int64) ([]model.RuntimeAsset, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	ctrCutoff := nowNS - ActiveContainerWindow.Nanoseconds()
	assetCutoff := nowNS - ActiveAssetWindow.Nanoseconds()

	cached, err := s.loadTenantRuntimeAssets(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]model.RuntimeAsset, 0, len(cached.all))
	for i := range cached.all {
		a := cached.all[i]
		if a.AssetType == model.AssetTypeContainer {
			if a.LastSeenTS < ctrCutoff {
				continue
			}
		} else if a.LastSeenTS < assetCutoff {
			continue
		}
		out = append(out, cloneRuntimeAsset(a))
	}
	return out, nil
}

// ListActiveContainersForService returns containers belonging to service seen within the trailing 15m window.
func (s *Store) ListActiveContainersForService(ctx context.Context, tenantID, service string, nowNS int64) ([]model.RuntimeAsset, error) {
	if tenantID == "" || strings.TrimSpace(service) == "" {
		return nil, nil
	}
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	ctrCutoff := nowNS - ActiveContainerWindow.Nanoseconds()

	rows, err := s.queryRead(ctx, `
		SELECT tenant_id, asset_type, asset_id, service, environment, host, region, cloud_account,
		       container_id, ecs_task_arn, image_name, image_digest, commit_sha, version,
		       internet_facing, observed_hosts_json, observed_egress_json, observed_tls_issuers_json,
		       first_seen_ts, last_seen_ts, attrs
		FROM runtime_assets
		WHERE tenant_id = ? AND asset_type = 'container' AND service = ? COLLATE NOCASE AND last_seen_ts >= ?
		ORDER BY last_seen_ts DESC, asset_id ASC
	`, tenantID, strings.TrimSpace(service), ctrCutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRuntimeAssetRows(rows)
}

type driftContainerInfo struct {
	environment string
	imageDigest string
	lastSeenTS  int64
}

type driftScanInfo struct {
	id          string
	timestamp   int64
	imageDigest string
	gateFailed  bool
}

type driftScanIndex struct {
	latestByEnv map[string]*driftScanInfo // envLower -> newest authoritative scan
	latestAny   *driftScanInfo
	digestByEnv map[string]*driftScanInfo // envLower+"\x00"+digestLower -> newest scan
	digestAny   map[string]*driftScanInfo // digestLower -> newest scan
}

func (idx *driftScanIndex) add(env, digest string, info *driftScanInfo) {
	envLow := strings.ToLower(strings.TrimSpace(env))
	digLow := strings.ToLower(strings.TrimSpace(digest))
	if idx.latestAny == nil {
		idx.latestAny = info
	}
	if envLow != "" {
		if idx.latestByEnv == nil {
			idx.latestByEnv = make(map[string]*driftScanInfo, 4)
		}
		if _, ok := idx.latestByEnv[envLow]; !ok {
			idx.latestByEnv[envLow] = info
		}
	}
	if digLow != "" {
		if idx.digestAny == nil {
			idx.digestAny = make(map[string]*driftScanInfo, 4)
		}
		if _, ok := idx.digestAny[digLow]; !ok {
			idx.digestAny[digLow] = info
		}
		if envLow != "" {
			if idx.digestByEnv == nil {
				idx.digestByEnv = make(map[string]*driftScanInfo, 4)
			}
			k := envLow + "\x00" + digLow
			if _, ok := idx.digestByEnv[k]; !ok {
				idx.digestByEnv[k] = info
			}
		}
	}
}

func driftStatusRank(st string) int {
	switch st {
	case model.DriftStatusUnscanned:
		return 4
	case model.DriftStatusDrifted:
		return 3
	case model.DriftStatusVerified:
		return 2
	default:
		return 1
	}
}

func evalServiceDrift(service string, containers []driftContainerInfo, fallback *driftContainerInfo, ctrCutoff int64, scans *driftScanIndex) model.DriftVerdict {
	verdict := model.DriftVerdict{
		Service: service,
		Status:  model.DriftStatusUnknown,
	}

	activeCount := 0
	for i := range containers {
		if containers[i].lastSeenTS >= ctrCutoff {
			activeCount++
		}
	}
	useFallback := false
	if activeCount == 0 && fallback != nil && fallback.imageDigest != "" && fallback.lastSeenTS >= ctrCutoff {
		activeCount = 1
		useFallback = true
	}
	verdict.ActiveContainers = activeCount
	if activeCount == 0 {
		return verdict
	}

	evalOne := func(ctr driftContainerInfo) {
		digest := strings.TrimSpace(ctr.imageDigest)
		if digest == "" {
			return
		}
		envLow := strings.ToLower(strings.TrimSpace(ctr.environment))
		digLow := strings.ToLower(digest)

		var latestAuth, digestScan *driftScanInfo
		if scans != nil {
			if envLow != "" {
				latestAuth = scans.latestByEnv[envLow]
			}
			if latestAuth == nil {
				latestAuth = scans.latestAny
			}
			if envLow != "" {
				digestScan = scans.digestByEnv[envLow+"\x00"+digLow]
			}
			if digestScan == nil {
				digestScan = scans.digestAny[digLow]
			}
		}

		var (
			ctrStatus string
			ctrReason string
		)
		switch {
		case digestScan == nil:
			ctrStatus = model.DriftStatusUnscanned
			ctrReason = "running image digest has no authoritative container scan"
			verdict.UnscannedContainers++
		case digestScan.gateFailed:
			ctrStatus = model.DriftStatusDrifted
			ctrReason = "running image digest failed container security gate"
			verdict.DriftedContainers++
		case latestAuth != nil && latestAuth.imageDigest != "" && !strings.EqualFold(latestAuth.imageDigest, digest):
			ctrStatus = model.DriftStatusDrifted
			ctrReason = "running image digest differs from latest authoritative container scan"
			verdict.DriftedContainers++
		case latestAuth != nil && latestAuth.gateFailed:
			ctrStatus = model.DriftStatusDrifted
			ctrReason = "latest authoritative container scan failed gate"
			verdict.DriftedContainers++
		default:
			ctrStatus = model.DriftStatusVerified
			ctrReason = "running image digest matches latest passing container scan"
		}

		if driftStatusRank(ctrStatus) > driftStatusRank(verdict.Status) || (verdict.RunningDigest == "" && digest != "") {
			if driftStatusRank(ctrStatus) >= driftStatusRank(verdict.Status) {
				verdict.Status = ctrStatus
				verdict.Reason = ctrReason
				verdict.RunningDigest = digest
			}
		}
		if latestAuth != nil && verdict.ExpectedDigest == "" {
			verdict.ExpectedDigest = latestAuth.imageDigest
			verdict.LastScanID = latestAuth.id
			verdict.LastScanTS = latestAuth.timestamp
		}
	}

	if useFallback {
		evalOne(*fallback)
		return verdict
	}
	for i := range containers {
		if containers[i].lastSeenTS < ctrCutoff {
			continue
		}
		evalOne(containers[i])
	}
	return verdict
}

// ComputeServiceDrift computes strict container image digest verification rolled up across active
// containers for service by worst-case precedence: unscanned > drifted > verified > unknown.
func (s *Store) ComputeServiceDrift(ctx context.Context, tenantID, service string, nowNS int64) (model.DriftVerdict, error) {
	service = strings.TrimSpace(service)
	verdict := model.DriftVerdict{
		Service: service,
		Status:  model.DriftStatusUnknown,
	}
	if tenantID == "" || service == "" {
		return verdict, nil
	}
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	ctrCutoff := nowNS - ActiveContainerWindow.Nanoseconds()

	assets, err := s.loadTenantRuntimeAssets(ctx, tenantID)
	if err != nil {
		return verdict, err
	}
	scansBySvc, err := s.loadTenantContainerScans(ctx, tenantID)
	if err != nil {
		return verdict, err
	}
	svcLow := strings.ToLower(service)
	var fbPtr *driftContainerInfo
	if fb, ok := assets.fallbackByAsset[service]; ok {
		fbPtr = &fb
	}
	return evalServiceDrift(service, assets.containersBySvc[svcLow], fbPtr, ctrCutoff, scansBySvc[svcLow]), nil
}

// ComputeAllServiceDrifts evaluates container digest verification for every requested service
// in a tenant using cached batched read-pool queries instead of N+1 per-service SQL round-trips.
func (s *Store) ComputeAllServiceDrifts(ctx context.Context, tenantID string, services []string, nowNS int64) (map[string]model.DriftVerdict, error) {
	out := make(map[string]model.DriftVerdict, len(services))
	if tenantID == "" || len(services) == 0 {
		for _, svc := range services {
			clean := strings.TrimSpace(svc)
			if clean != "" {
				out[clean] = model.DriftVerdict{Service: clean, Status: model.DriftStatusUnknown}
			}
		}
		return out, nil
	}
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	ctrCutoff := nowNS - ActiveContainerWindow.Nanoseconds()

	assets, err := s.loadTenantRuntimeAssets(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scansBySvc, err := s.loadTenantContainerScans(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	for _, rawSvc := range services {
		svc := strings.TrimSpace(rawSvc)
		if svc == "" {
			continue
		}
		svcLow := strings.ToLower(svc)
		var fbPtr *driftContainerInfo
		if fb, ok := assets.fallbackByAsset[svc]; ok {
			fbPtr = &fb
		}
		out[svc] = evalServiceDrift(svc, assets.containersBySvc[svcLow], fbPtr, ctrCutoff, scansBySvc[svcLow])
	}
	return out, nil
}

// --- Windowed WAF Hourly Stats ---

// RecordWAFHourlyDeltas atomically increments hourly WAF allow/block counters.
func (s *Store) RecordWAFHourlyDeltas(ctx context.Context, deltas []model.WAFHourlyStat) error {
	if len(deltas) == 0 {
		return nil
	}
	const q = `
		INSERT INTO waf_hourly_stats (tenant_id, hour_ts, waf_id, service, blocked_count, allowed_count)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (tenant_id, hour_ts, waf_id, service) DO UPDATE SET
			blocked_count = waf_hourly_stats.blocked_count + excluded.blocked_count,
			allowed_count = waf_hourly_stats.allowed_count + excluded.allowed_count
	`
	if len(deltas) == 1 {
		d := deltas[0]
		if strings.TrimSpace(d.TenantID) == "" || d.HourTS <= 0 {
			return nil
		}
		wafID := pickNonEmpty(d.WAFID, "waf")
		svc := strings.TrimSpace(d.Service)
		_, err := s.execWriteCached(ctx, q, d.TenantID, d.HourTS, wafID, svc, d.BlockedCount, d.AllowedCount)
		return err
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, q)
		if err != nil {
			return err
		}
		defer stmt.Close()

		for _, d := range deltas {
			if strings.TrimSpace(d.TenantID) == "" || d.HourTS <= 0 {
				continue
			}
			wafID := pickNonEmpty(d.WAFID, "waf")
			svc := strings.TrimSpace(d.Service)
			if _, err := stmt.ExecContext(ctx, d.TenantID, d.HourTS, wafID, svc, d.BlockedCount, d.AllowedCount); err != nil {
				return err
			}
		}
		return nil
	})
}

// QueryWAFStatsWindow retrieves windowed WAF hourly counters for tenantID since sinceNS.
// Because hour_ts buckets are truncated to hour boundaries, sinceNS is aligned down to its
// containing hour so events in the first 59 minutes of a trailing window (e.g. ?range=1h) are not dropped.
func (s *Store) QueryWAFStatsWindow(ctx context.Context, tenantID string, sinceNS int64) ([]model.WAFHourlyStat, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	querySince := sinceNS
	if querySince > 0 {
		querySince = time.Unix(0, querySince).UTC().Truncate(time.Hour).UnixNano()
	}
	rows, err := s.queryRead(ctx, `
		SELECT tenant_id, hour_ts, waf_id, service, blocked_count, allowed_count
		FROM waf_hourly_stats
		WHERE tenant_id = ? AND hour_ts >= ?
		ORDER BY hour_ts DESC, waf_id ASC, service ASC
	`, tenantID, querySince)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.WAFHourlyStat
	for rows.Next() {
		var r model.WAFHourlyStat
		if err := rows.Scan(&r.TenantID, &r.HourTS, &r.WAFID, &r.Service, &r.BlockedCount, &r.AllowedCount); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Explicit Asset Mappings ---

// UpsertAssetMapping creates or updates an explicit tenant asset correlation binding.
func (s *Store) UpsertAssetMapping(ctx context.Context, m model.AssetMapping) (*model.AssetMapping, error) {
	m.TenantID = strings.TrimSpace(m.TenantID)
	m.MatchKind = strings.ToLower(strings.TrimSpace(m.MatchKind))
	m.Pattern = strings.TrimSpace(m.Pattern)
	m.TargetAssetType = strings.ToLower(strings.TrimSpace(m.TargetAssetType))
	m.TargetAssetID = strings.TrimSpace(m.TargetAssetID)

	if m.TenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if !model.ValidMappingKind(m.MatchKind) {
		return nil, errors.New("meta: invalid match_kind (expected waf_host, waf_webacl, dast_host, cloud_arn_prefix, db_host, or repo)")
	}
	if m.Pattern == "" || m.TargetAssetID == "" {
		return nil, errors.New("meta: pattern and target_asset_id are required")
	}
	if m.TargetAssetType != model.AssetTypeService && m.TargetAssetType != model.AssetTypeDatastore {
		return nil, errors.New("meta: target_asset_type must be service or datastore")
	}
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	if m.CreatedAt <= 0 {
		m.CreatedAt = time.Now().UTC().UnixNano()
	}

	_, err := s.execWrite(ctx, `
		INSERT INTO asset_mappings (id, tenant_id, match_kind, pattern, target_asset_type, target_asset_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (tenant_id, match_kind, pattern) DO UPDATE SET
			target_asset_type = excluded.target_asset_type,
			target_asset_id = excluded.target_asset_id
	`, m.ID, m.TenantID, m.MatchKind, m.Pattern, m.TargetAssetType, m.TargetAssetID, m.CreatedAt)
	if err != nil {
		return nil, err
	}

	// Re-read canonical row ID in case ON CONFLICT updated an existing binding.
	var stored model.AssetMapping
	err = s.queryRowRead(ctx, `
		SELECT id, tenant_id, match_kind, pattern, target_asset_type, target_asset_id, created_at
		FROM asset_mappings
		WHERE tenant_id = ? AND match_kind = ? AND pattern = ?
	`, m.TenantID, m.MatchKind, m.Pattern).Scan(
		&stored.ID, &stored.TenantID, &stored.MatchKind, &stored.Pattern,
		&stored.TargetAssetType, &stored.TargetAssetID, &stored.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &stored, nil
}

// ListAssetMappings returns all explicit asset mappings for tenantID.
func (s *Store) ListAssetMappings(ctx context.Context, tenantID string) ([]model.AssetMapping, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx, `
		SELECT id, tenant_id, match_kind, pattern, target_asset_type, target_asset_id, created_at
		FROM asset_mappings
		WHERE tenant_id = ?
		ORDER BY match_kind ASC, pattern ASC, created_at ASC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.AssetMapping
	for rows.Next() {
		var m model.AssetMapping
		if err := rows.Scan(&m.ID, &m.TenantID, &m.MatchKind, &m.Pattern, &m.TargetAssetType, &m.TargetAssetID, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteAssetMapping deletes an explicit asset mapping by (tenantID, id).
func (s *Store) DeleteAssetMapping(ctx context.Context, tenantID, id string) error {
	res, err := s.execWrite(ctx, `DELETE FROM asset_mappings WHERE tenant_id = ? AND id = ?`, tenantID, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// MatchAssetMapping resolves (matchKind, rawValue) against an already-loaded slice of tenant asset_mappings,
// giving exact case-insensitive matches highest precedence, followed by longest prefix/wildcard glob matches.
func MatchAssetMapping(mappings []model.AssetMapping, matchKind, rawValue string) (string, string, bool) {
	val := strings.ToLower(strings.TrimSpace(rawValue))
	kind := strings.ToLower(strings.TrimSpace(matchKind))
	if val == "" || kind == "" || len(mappings) == 0 {
		return "", "", false
	}

	var (
		bestScore int
		bestType  string
		bestID    string
	)
	for _, m := range mappings {
		if !strings.EqualFold(strings.TrimSpace(m.MatchKind), kind) {
			continue
		}
		normPat := strings.ToLower(strings.TrimSpace(m.Pattern))
		if normPat == "" {
			continue
		}
		if normPat == val {
			return m.TargetAssetType, m.TargetAssetID, true
		}
		matched := false
		score := 0
		if strings.ContainsAny(normPat, "*?") {
			if ok, _ := path.Match(normPat, val); ok {
				matched = true
				score = len(strings.ReplaceAll(normPat, "*", "")) + 1
			} else if strings.HasSuffix(normPat, "*") {
				pfx := strings.TrimSuffix(normPat, "*")
				if strings.HasPrefix(val, pfx) {
					matched = true
					score = len(pfx) + 1
				}
			}
		} else if kind == model.MappingKindCloudARNPrefix && strings.HasPrefix(val, normPat) {
			matched = true
			score = len(normPat) + 1
		}
		if matched && score > bestScore {
			bestScore = score
			bestType = m.TargetAssetType
			bestID = m.TargetAssetID
		}
	}
	if bestScore > 0 {
		return bestType, bestID, true
	}
	return "", "", false
}

// ResolveMappedAsset checks explicit tenant asset_mappings for (matchKind, rawValue), giving exact
// case-insensitive matches highest precedence, followed by longest prefix/wildcard glob matches.
func (s *Store) ResolveMappedAsset(ctx context.Context, tenantID, matchKind, rawValue string) (string, string, bool) {
	val := strings.ToLower(strings.TrimSpace(rawValue))
	if tenantID == "" || val == "" {
		return "", "", false
	}
	kind := strings.ToLower(strings.TrimSpace(matchKind))
	rows, err := s.queryRead(ctx, `
		SELECT pattern, target_asset_type, target_asset_id
		FROM asset_mappings
		WHERE tenant_id = ? AND match_kind = ?
	`, tenantID, kind)
	if err != nil {
		return "", "", false
	}
	defer rows.Close()

	var subset []model.AssetMapping
	for rows.Next() {
		var m model.AssetMapping
		m.MatchKind = kind
		if err := rows.Scan(&m.Pattern, &m.TargetAssetType, &m.TargetAssetID); err != nil {
			continue
		}
		subset = append(subset, m)
	}
	return MatchAssetMapping(subset, kind, val)
}

// PruneCommandState deletes expired ephemeral containers (>7d), stale hourly WAF counters (>30d),
// and closed/false-positive attack stories (>30d) to prevent unbounded SQLite growth.
func (s *Store) PruneCommandState(ctx context.Context, nowNS int64) error {
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	ctrCutoff := nowNS - PruneContainerAge.Nanoseconds()
	oldCutoff := nowNS - PruneWAFAndStoryAge.Nanoseconds()

	return s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM runtime_assets WHERE asset_type = 'container' AND last_seen_ts < ?`, ctrCutoff); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM waf_hourly_stats WHERE hour_ts < ?`, oldCutoff); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM attack_stories WHERE status IN ('contained', 'false_positive') AND last_seen_ts < ?`, oldCutoff); err != nil {
			return err
		}
		return nil
	}, func() {
		s.cache.invalidateAssets("")
	})
}

// --- Helpers ---

func scanRuntimeAssetRow(row *sql.Row) (*model.RuntimeAsset, error) {
	var (
		a                                       model.RuntimeAsset
		internetInt                             int
		hostsJSON, egressJSON, tlsJSON, attrStr string
	)
	err := row.Scan(
		&a.TenantID, &a.AssetType, &a.AssetID, &a.Service, &a.Environment, &a.Host, &a.Region, &a.CloudAccount,
		&a.ContainerID, &a.ECSTaskARN, &a.ImageName, &a.ImageDigest, &a.CommitSHA, &a.Version,
		&internetInt, &hostsJSON, &egressJSON, &tlsJSON,
		&a.FirstSeenTS, &a.LastSeenTS, &attrStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.InternetFacing = internetInt != 0
	if hostsJSON != "" && hostsJSON != "[]" {
		_ = json.Unmarshal([]byte(hostsJSON), &a.ObservedHosts)
	}
	if egressJSON != "" && egressJSON != "[]" {
		_ = json.Unmarshal([]byte(egressJSON), &a.ObservedEgress)
	}
	if tlsJSON != "" && tlsJSON != "[]" {
		_ = json.Unmarshal([]byte(tlsJSON), &a.ObservedTLSIssuers)
	}
	if attrStr != "" && attrStr != "{}" {
		_ = json.Unmarshal([]byte(attrStr), &a.Attrs)
	}
	return &a, nil
}

func scanRuntimeAssetRows(rows *sql.Rows) ([]model.RuntimeAsset, error) {
	var out []model.RuntimeAsset
	for rows.Next() {
		var (
			a                                       model.RuntimeAsset
			internetInt                             int
			hostsJSON, egressJSON, tlsJSON, attrStr string
		)
		if err := rows.Scan(
			&a.TenantID, &a.AssetType, &a.AssetID, &a.Service, &a.Environment, &a.Host, &a.Region, &a.CloudAccount,
			&a.ContainerID, &a.ECSTaskARN, &a.ImageName, &a.ImageDigest, &a.CommitSHA, &a.Version,
			&internetInt, &hostsJSON, &egressJSON, &tlsJSON,
			&a.FirstSeenTS, &a.LastSeenTS, &attrStr,
		); err != nil {
			return nil, err
		}
		a.InternetFacing = internetInt != 0
		if hostsJSON != "" && hostsJSON != "[]" {
			_ = json.Unmarshal([]byte(hostsJSON), &a.ObservedHosts)
		}
		if egressJSON != "" && egressJSON != "[]" {
			_ = json.Unmarshal([]byte(egressJSON), &a.ObservedEgress)
		}
		if tlsJSON != "" && tlsJSON != "[]" {
			_ = json.Unmarshal([]byte(tlsJSON), &a.ObservedTLSIssuers)
		}
		if attrStr != "" && attrStr != "{}" {
			_ = json.Unmarshal([]byte(attrStr), &a.Attrs)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func pickNonEmpty(preferred, fallback string) string {
	if strings.TrimSpace(preferred) != "" {
		return strings.TrimSpace(preferred)
	}
	return strings.TrimSpace(fallback)
}

func marshalJSONOrDefault(v any, def string) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return def
	}
	return string(b)
}

func mergeBoundedStrings(existing, incoming []string, capN int) []string {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, capN)
	for _, list := range [][]string{incoming, existing} {
		for _, item := range list {
			clean := strings.ToLower(strings.TrimSpace(item))
			if clean == "" {
				continue
			}
			if _, dup := seen[clean]; dup {
				continue
			}
			seen[clean] = struct{}{}
			out = append(out, clean)
			if len(out) >= capN {
				return out
			}
		}
	}
	return out
}

func mergeObservedEgress(existing, incoming []model.ObservedDestination, capN int) []model.ObservedDestination {
	byHost := make(map[string]model.ObservedDestination, len(existing)+len(incoming))
	for _, e := range existing {
		h := strings.ToLower(strings.TrimSpace(e.Host))
		if h == "" {
			continue
		}
		e.Host = h
		byHost[h] = e
	}
	for _, inc := range incoming {
		h := strings.ToLower(strings.TrimSpace(inc.Host))
		if h == "" {
			continue
		}
		inc.Host = h
		if inc.HitCount <= 0 {
			inc.HitCount = 1
		}
		if prev, ok := byHost[h]; ok {
			if prev.FirstSeenTS > 0 && (inc.FirstSeenTS == 0 || prev.FirstSeenTS < inc.FirstSeenTS) {
				inc.FirstSeenTS = prev.FirstSeenTS
			}
			if prev.LastSeenTS > inc.LastSeenTS {
				inc.LastSeenTS = prev.LastSeenTS
			}
			inc.HitCount = prev.HitCount + inc.HitCount
			byHost[h] = inc
		} else {
			if inc.FirstSeenTS == 0 {
				inc.FirstSeenTS = inc.LastSeenTS
			}
			byHost[h] = inc
		}
	}
	out := make([]model.ObservedDestination, 0, len(byHost))
	for _, v := range byHost {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeenTS != out[j].LastSeenTS {
			return out[i].LastSeenTS > out[j].LastSeenTS
		}
		return out[i].Host < out[j].Host
	})
	if len(out) > capN {
		out = out[:capN]
	}
	return out
}

func mergeObservedTLS(existing, incoming []model.ObservedTLSIssuer, capN int) []model.ObservedTLSIssuer {
	byKey := make(map[string]model.ObservedTLSIssuer, len(existing)+len(incoming))
	makeKey := func(u, iss string) string {
		return strings.ToLower(strings.TrimSpace(u)) + "|" + strings.TrimSpace(iss)
	}
	for _, e := range existing {
		u := strings.ToLower(strings.TrimSpace(e.UpstreamHost))
		iss := strings.TrimSpace(e.Issuer)
		if iss == "" {
			continue
		}
		e.UpstreamHost = u
		e.Issuer = iss
		byKey[makeKey(u, iss)] = e
	}
	for _, inc := range incoming {
		u := strings.ToLower(strings.TrimSpace(inc.UpstreamHost))
		iss := strings.TrimSpace(inc.Issuer)
		if iss == "" {
			continue
		}
		inc.UpstreamHost = u
		inc.Issuer = iss
		if inc.HitCount <= 0 {
			inc.HitCount = 1
		}
		k := makeKey(u, iss)
		if prev, ok := byKey[k]; ok {
			if prev.FirstSeenTS > 0 && (inc.FirstSeenTS == 0 || prev.FirstSeenTS < inc.FirstSeenTS) {
				inc.FirstSeenTS = prev.FirstSeenTS
			}
			if prev.LastSeenTS > inc.LastSeenTS {
				inc.LastSeenTS = prev.LastSeenTS
			}
			inc.HitCount = prev.HitCount + inc.HitCount
			byKey[k] = inc
		} else {
			if inc.FirstSeenTS == 0 {
				inc.FirstSeenTS = inc.LastSeenTS
			}
			byKey[k] = inc
		}
	}
	out := make([]model.ObservedTLSIssuer, 0, len(byKey))
	for _, v := range byKey {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeenTS != out[j].LastSeenTS {
			return out[i].LastSeenTS > out[j].LastSeenTS
		}
		if out[i].UpstreamHost != out[j].UpstreamHost {
			return out[i].UpstreamHost < out[j].UpstreamHost
		}
		return out[i].Issuer < out[j].Issuer
	})
	if len(out) > capN {
		out = out[:capN]
	}
	return out
}

func mergeStringMaps(existing, incoming map[string]string) map[string]string {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	out := make(map[string]string, len(existing)+len(incoming))
	for k, v := range existing {
		out[k] = v
	}
	for k, v := range incoming {
		if strings.TrimSpace(v) != "" {
			out[k] = v
		}
	}
	return out
}
