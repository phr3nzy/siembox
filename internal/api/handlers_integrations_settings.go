package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/integrations"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func sanitizeIntegrationForAPI(it model.Integration) model.Integration {
	it.Secrets = nil
	if it.Config == nil {
		it.Config = map[string]any{}
	}
	if it.Discovered == nil {
		it.Discovered = []model.DiscoveredResource{}
	}
	if it.Selected == nil {
		it.Selected = []model.SelectedResource{}
	}
	return it
}

// handleListIntegrations serves GET /api/v1/integrations (owner, admin, operator, and read-only demo showcase).
func (s *Server) handleListIntegrations(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !p.CanOperate() && !p.IsDemo {
		writeJSONError(w, http.StatusForbidden, "operator, admin, or owner role required")
		return
	}
	list, err := s.coord.Meta().ListIntegrations(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]model.Integration, 0, len(list))
	for _, it := range list {
		out = append(out, sanitizeIntegrationForAPI(it))
	}
	writeJSON(w, http.StatusOK, map[string]any{"integrations": out})
}

// handleCreateIntegration serves POST /api/v1/integrations (admin/owner only; 403 for demo).
func (s *Server) handleCreateIntegration(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		Provider string                   `json:"provider"`
		Name     string                   `json:"name"`
		Config   map[string]any           `json:"config"`
		Secrets  map[string]string        `json:"secrets"`
		Selected []model.SelectedResource `json:"selected"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	prov := strings.ToLower(strings.TrimSpace(body.Provider))
	if !model.ValidIntegrationProvider(prov) {
		writeJSONError(w, http.StatusBadRequest, "invalid provider (expected github, gitlab, aws, or cloudflare)")
		return
	}
	if err := s.discoverer.ValidateConfig(body.Config); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	status := "pending"
	if len(body.Secrets) > 0 {
		status = "connected"
	}
	created, err := s.coord.Meta().CreateIntegration(r.Context(), model.Integration{
		TenantID: p.TenantID,
		Provider: prov,
		Name:     body.Name,
		Config:   body.Config,
		Secrets:  body.Secrets,
		Status:   status,
		Selected: body.Selected,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	syncedMappings, k2Attached, syncErr := s.applyIntegrationSelections(r.Context(), created)
	if syncErr != nil {
		writeJSONError(w, http.StatusBadRequest, syncErr.Error())
		return
	}

	sanitized := sanitizeIntegrationForAPI(*created)
	s.recordAudit(r, p, "integration.create", "integration", created.ID, "ok", nil, map[string]any{
		"provider":        sanitized.Provider,
		"name":            sanitized.Name,
		"has_secret":      sanitized.HasSecret,
		"has_r2_keys":     sanitized.HasR2Keys,
		"synced_mappings": syncedMappings,
		"k2_attached":     k2Attached,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"integration":     sanitized,
		"synced_mappings": syncedMappings,
		"k2_attached":     k2Attached,
	})
}

// handleUpdateIntegration serves PATCH /api/v1/integrations/{id} (admin/owner only; 403 for demo).
func (s *Server) handleUpdateIntegration(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	existing, err := s.coord.Meta().GetIntegration(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "integration not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var body struct {
		Name     *string                  `json:"name"`
		Config   map[string]any           `json:"config"`
		Secrets  map[string]string        `json:"secrets"`
		Selected []model.SelectedResource `json:"selected"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}

	before := map[string]any{
		"name":     existing.Name,
		"selected": len(existing.Selected),
	}

	if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
		existing.Name = strings.TrimSpace(*body.Name)
	}
	if body.Config != nil {
		if err := s.discoverer.ValidateConfig(body.Config); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if existing.Config == nil {
			existing.Config = map[string]any{}
		}
		for k, v := range body.Config {
			existing.Config[k] = v
		}
	}
	if len(body.Secrets) > 0 {
		if existing.Secrets == nil {
			existing.Secrets = map[string]string{}
		}
		for k, v := range body.Secrets {
			if strings.TrimSpace(v) != "" {
				existing.Secrets[k] = v
			}
		}
		if existing.Status == "pending" {
			existing.Status = "connected"
		}
	}
	if body.Selected != nil {
		existing.Selected = body.Selected
	}

	updated, err := s.coord.Meta().UpdateIntegration(r.Context(), *existing)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	syncedMappings, k2Attached, syncErr := s.applyIntegrationSelections(r.Context(), updated)
	if syncErr != nil {
		writeJSONError(w, http.StatusBadRequest, syncErr.Error())
		return
	}

	sanitized := sanitizeIntegrationForAPI(*updated)
	s.recordAudit(r, p, "integration.update", "integration", updated.ID, "ok", before, map[string]any{
		"name":            sanitized.Name,
		"selected":        len(sanitized.Selected),
		"synced_mappings": syncedMappings,
		"k2_attached":     k2Attached,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"integration":     sanitized,
		"synced_mappings": syncedMappings,
		"k2_attached":     k2Attached,
	})
}

// handleDeleteIntegration serves DELETE /api/v1/integrations/{id}.
func (s *Server) handleDeleteIntegration(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if err := s.coord.Meta().DeleteIntegration(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "integration not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, p, "integration.delete", "integration", id, "ok", nil, nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleDiscoverIntegration serves POST /api/v1/integrations/{id}/discover.
// Accessible to owner, admin, operator for live SSRF-safe discovery, and to p.IsDemo
// as a strictly non-persisting, zero-outbound-network synthetic preview.
func (s *Server) handleDiscoverIntegration(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !p.CanOperate() && !p.IsDemo {
		writeJSONError(w, http.StatusForbidden, "operator, admin, or owner role required")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	integ, err := s.coord.Meta().GetIntegration(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "integration not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Zero-network, non-persisting synthetic discovery preview for --demo-workspace.
	if p.IsDemo {
		preview := integrations.SyntheticDemoDiscovery(integ.Provider, integ)
		writeJSON(w, http.StatusOK, map[string]any{
			"integration": sanitizeIntegrationForAPI(*integ),
			"discovery":   preview,
		})
		return
	}

	discCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	res, dErr := s.discoverer.Discover(discCtx, *integ)
	nowNS := time.Now().UTC().UnixNano()
	if dErr != nil {
		integ.Status = "error"
		integ.LastError = dErr.Error()
		integ.LastSyncTS = nowNS
		_, _ = s.coord.Meta().UpdateIntegration(r.Context(), *integ)
		s.recordAudit(r, p, "integration.discover", "integration", integ.ID, "error", nil, map[string]any{
			"provider": integ.Provider,
			"error":    dErr.Error(),
		})
		status := http.StatusBadGateway
		if errors.Is(dErr, integrations.ErrBlockedURL) {
			status = http.StatusBadRequest
		}
		writeJSONError(w, status, dErr.Error())
		return
	}

	integ.Status = "connected"
	integ.LastError = ""
	integ.LastSyncTS = res.SyncedAt
	integ.Discovered = res.Resources
	updated, err := s.coord.Meta().UpdateIntegration(r.Context(), *integ)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.recordAudit(r, p, "integration.discover", "integration", integ.ID, "ok", nil, map[string]any{
		"provider":         integ.Provider,
		"discovered_count": len(res.Resources),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"integration": sanitizeIntegrationForAPI(*updated),
		"discovery":   res,
	})
}

// applyIntegrationSelections auto-creates asset_mappings (repo, cloud_arn_prefix, waf_webacl, db_host)
// and attaches Cloudflare K2 Streams when requested in SelectedResource items.
func (s *Server) applyIntegrationSelections(ctx context.Context, integ *model.Integration) (syncedMappings int, k2Attached bool, err error) {
	if integ == nil || len(integ.Selected) == 0 {
		return 0, false, nil
	}

	discoveredByID := make(map[string]model.DiscoveredResource, len(integ.Discovered))
	for _, d := range integ.Discovered {
		discoveredByID[d.ID] = d
		if d.Name != "" {
			discoveredByID[d.Name] = d
		}
	}

	for _, sel := range integ.Selected {
		kind := strings.ToLower(strings.TrimSpace(sel.Kind))
		disc, hasDisc := discoveredByID[sel.ID]
		if !hasDisc && sel.Name != "" {
			disc, hasDisc = discoveredByID[sel.Name]
		}

		// One-click Cloudflare K2 Stream attachment.
		if integ.Provider == model.IntegrationProviderCloudflare && kind == "cf_k2_stream" && sel.AttachK2 {
			streamID := strings.TrimSpace(firstNonEmptyAPI(sel.ID, sel.Name))
			cfToken := strings.TrimSpace(integ.Secrets["api_token"])
			if cfToken == "" {
				cfToken = strings.TrimSpace(integ.Secrets["token"])
			}
			if streamID != "" && cfToken != "" {
				endpoint := strings.TrimSpace(disc.Endpoint)
				if endpoint != "" {
					if vErr := integrations.ValidateBaseURL(endpoint, s.cfg.AllowPrivateWebhooks); vErr != nil {
						return syncedMappings, k2Attached, vErr
					}
				}
				startAt := firstNonEmptyAPI(sel.K2StartAt, "latest")
				ts := s.loadEffectiveTenantSettings(ctx, integ.TenantID)
				prevStreamID := ts.K2StreamID
				ts.K2ConsumeEnabled = true
				ts.K2StreamID = streamID
				ts.K2Endpoint = endpoint
				ts.K2StartAt = startAt
				ts.K2Token = cfToken
				if _, uErr := s.coord.Meta().UpsertTenantSettings(ctx, *ts); uErr != nil {
					return syncedMappings, k2Attached, uErr
				}
				if prevStreamID != "" && prevStreamID != streamID {
					s.coord.StopK2Consumer("tenant:" + integ.TenantID + ":" + prevStreamID)
				}
				_ = s.coord.StartK2Consumer("tenant:"+integ.TenantID+":"+streamID, ingest.K2Config{
					StreamID:         streamID,
					Endpoint:         endpoint,
					AllowPrivate:     s.cfg.AllowPrivateWebhooks,
					Token:            cfToken,
					TenantID:         integ.TenantID,
					SubscriptionName: ts.K2Subscription,
					StartAt:          startAt,
				})
				k2Attached = true
			}
			continue
		}

		targetID := strings.TrimSpace(sel.TargetAssetID)
		if targetID == "" {
			continue
		}
		targetType := strings.ToLower(strings.TrimSpace(sel.TargetAssetType))
		if targetType == "" {
			if kind == "rds_instance" || kind == "elasticache" {
				targetType = model.AssetTypeDatastore
			} else {
				targetType = model.AssetTypeService
			}
		}

		var mappingsToCreate []model.AssetMapping
		switch kind {
		case "repo":
			pat := firstNonEmptyAPI(sel.Name, disc.Name, sel.ID)
			if pat != "" {
				mappingsToCreate = append(mappingsToCreate, model.AssetMapping{
					TenantID:        integ.TenantID,
					MatchKind:       model.MappingKindRepo,
					Pattern:         pat,
					TargetAssetType: targetType,
					TargetAssetID:   targetID,
				})
			}
		case "waf_webacl":
			pat := firstNonEmptyAPI(disc.ARN, sel.Name, sel.ID)
			if pat != "" {
				mappingsToCreate = append(mappingsToCreate, model.AssetMapping{
					TenantID:        integ.TenantID,
					MatchKind:       model.MappingKindWAFWebACL,
					Pattern:         pat,
					TargetAssetType: targetType,
					TargetAssetID:   targetID,
				})
			}
		case "ecs_service", "rds_instance", "elasticache":
			if arn := firstNonEmptyAPI(disc.ARN, sel.ID); strings.HasPrefix(strings.ToLower(arn), "arn:") {
				mappingsToCreate = append(mappingsToCreate, model.AssetMapping{
					TenantID:        integ.TenantID,
					MatchKind:       model.MappingKindCloudARNPrefix,
					Pattern:         arn,
					TargetAssetType: targetType,
					TargetAssetID:   targetID,
				})
			}
			if disc.Endpoint != "" && (kind == "rds_instance" || kind == "elasticache") {
				mappingsToCreate = append(mappingsToCreate, model.AssetMapping{
					TenantID:        integ.TenantID,
					MatchKind:       model.MappingKindDBHost,
					Pattern:         disc.Endpoint,
					TargetAssetType: model.AssetTypeDatastore,
					TargetAssetID:   targetID,
				})
			}
		}

		for _, m := range mappingsToCreate {
			if _, mErr := s.coord.Meta().UpsertAssetMapping(ctx, m); mErr != nil {
				return syncedMappings, k2Attached, mErr
			}
			syncedMappings++
		}
	}
	if syncedMappings > 0 {
		s.coord.BumpCommandEpoch(integ.TenantID)
	}
	return syncedMappings, k2Attached, nil
}

// --- Settings Persistence & Storage Switchover ---

func (s *Server) loadEffectiveTenantSettings(ctx context.Context, tenantID string) *model.TenantSettings {
	logsDays := s.cfg.RetentionLogsDays
	if logsDays <= 0 {
		logsDays = 30
	}
	metricsDays := s.cfg.RetentionMetricsDays
	if metricsDays <= 0 {
		metricsDays = 90
	}
	platformQuota := s.cfg.TenantDiskQuotaBytes
	if platformQuota <= 0 {
		platformQuota = 10 << 30
	}
	ts := &model.TenantSettings{
		TenantID:             tenantID,
		RetentionLogsDays:    logsDays,
		RetentionSpansDays:   logsDays,
		RetentionMetricsDays: metricsDays,
		QuotaBytes:           platformQuota,
		PlatformQuotaBytes:   platformQuota,
		K2StartAt:            firstNonEmptyAPI(s.cfg.K2StartAt, "latest"),
		K2MirrorSignals:      append([]string(nil), s.cfg.K2MirrorSignals...),
	}
	if ten, err := s.coord.Meta().GetTenant(ctx, tenantID); err == nil && ten != nil {
		ts.WorkspaceName = ten.Name
		if ten.QuotaBytes > 0 {
			if ten.QuotaBytes > platformQuota {
				ts.QuotaBytes = platformQuota
			} else {
				ts.QuotaBytes = ten.QuotaBytes
			}
		}
	}
	if stored, err := s.coord.Meta().GetTenantSettings(ctx, tenantID); err == nil && stored != nil {
		ts.RetentionLogsDays = stored.RetentionLogsDays
		ts.RetentionSpansDays = stored.RetentionSpansDays
		ts.RetentionMetricsDays = stored.RetentionMetricsDays
		ts.OnboardingCompleted = stored.OnboardingCompleted
		ts.K2ConsumeEnabled = stored.K2ConsumeEnabled
		ts.K2StreamID = stored.K2StreamID
		ts.K2Endpoint = stored.K2Endpoint
		ts.K2Subscription = stored.K2Subscription
		ts.K2StartAt = stored.K2StartAt
		ts.K2Token = stored.K2Token
		ts.HasK2Token = stored.HasK2Token
		ts.K2ProduceEnabled = stored.K2ProduceEnabled
		ts.K2MirrorSignals = stored.K2MirrorSignals
		ts.UpdatedAt = stored.UpdatedAt
	}
	return ts
}

func (s *Server) loadEffectiveInstanceSettings(ctx context.Context) *model.InstanceSettings {
	is := &model.InstanceSettings{
		StorageBackend:   s.coord.ActiveStorageBackend(),
		S3Endpoint:       s.cfg.S3Endpoint,
		S3Region:         firstNonEmptyAPI(s.cfg.S3Region, "auto"),
		S3Bucket:         s.cfg.S3Bucket,
		S3Prefix:         s.cfg.S3Prefix,
		S3AccessKey:      s.cfg.S3AccessKey,
		S3SecretKey:      s.cfg.S3SecretKey,
		S3SessionToken:   s.cfg.S3SessionToken,
		HasS3Credentials: s.cfg.S3AccessKey != "" && s.cfg.S3SecretKey != "",
		S3PathStyle:      s.cfg.S3PathStyle,
		ObjectCacheBytes: s.cfg.ObjectCacheBytes,
	}
	if stored, err := s.coord.Meta().GetInstanceSettings(ctx); err == nil && stored != nil {
		is = stored
		is.StorageBackend = firstNonEmptyAPI(stored.StorageBackend, s.coord.ActiveStorageBackend())
	}
	return is
}

// handleGetSettings serves GET /api/v1/settings (read-only safe, zero raw secrets, works for demo showcase).
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	ts := s.loadEffectiveTenantSettings(r.Context(), p.TenantID)
	ts.K2Token = ""

	is := s.loadEffectiveInstanceSettings(r.Context())
	is.S3AccessKey = ""
	is.S3SecretKey = ""
	is.S3SessionToken = ""

	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_settings":     ts,
		"instance_settings":   is,
		"can_manage_storage":  s.cfg.SingleOrg && p.CanManageOwners(),
		"active_backend":      s.coord.ActiveStorageBackend(),
	})
}

// handlePatchSettings serves PATCH /api/v1/settings (admin/owner only; storage backend switchover requires single-org owner).
func (s *Server) handlePatchSettings(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		WorkspaceName        *string  `json:"workspace_name"`
		RetentionLogsDays    *int     `json:"retention_logs_days"`
		RetentionSpansDays   *int     `json:"retention_spans_days"`
		RetentionMetricsDays *int     `json:"retention_metrics_days"`
		QuotaBytes           *int64   `json:"quota_bytes"`
		OnboardingCompleted  *bool    `json:"onboarding_completed"`
		K2ConsumeEnabled     *bool    `json:"k2_consume_enabled"`
		K2StreamID           *string  `json:"k2_stream_id"`
		K2Endpoint           *string  `json:"k2_endpoint"`
		K2Subscription       *string  `json:"k2_subscription"`
		K2StartAt            *string  `json:"k2_start_at"`
		K2Token              *string  `json:"k2_token"`
		K2ProduceEnabled     *bool    `json:"k2_produce_enabled"`
		K2MirrorSignals      []string `json:"k2_mirror_signals"`

		// Instance-wide storage switchover (single-org owner only)
		StorageBackend   *string `json:"storage_backend"`
		S3Endpoint       *string `json:"s3_endpoint"`
		S3Region         *string `json:"s3_region"`
		S3Bucket         *string `json:"s3_bucket"`
		S3Prefix         *string `json:"s3_prefix"`
		S3AccessKey      *string `json:"s3_access_key"`
		S3SecretKey      *string `json:"s3_secret_key"`
		S3SessionToken   *string `json:"s3_session_token"`
		S3PathStyle      *bool   `json:"s3_path_style"`
		ObjectCacheBytes *int64  `json:"object_cache_bytes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}

	ts := s.loadEffectiveTenantSettings(r.Context(), p.TenantID)
	is := s.loadEffectiveInstanceSettings(r.Context())
	before := map[string]any{
		"retention_logs_days":    ts.RetentionLogsDays,
		"retention_spans_days":   ts.RetentionSpansDays,
		"retention_metrics_days": ts.RetentionMetricsDays,
		"quota_bytes":            ts.QuotaBytes,
		"onboarding_completed":   ts.OnboardingCompleted,
		"storage_backend":        is.StorageBackend,
	}

	// Phase 1: Authorize & validate ALL requested changes BEFORE executing any persistence write.
	var (
		newWorkspaceName string
		newQuotaBytes    int64
		quotaChanged     bool
		quotaClamped     bool
	)
	if body.WorkspaceName != nil && strings.TrimSpace(*body.WorkspaceName) != "" {
		newWorkspaceName = strings.TrimSpace(*body.WorkspaceName)
		ts.WorkspaceName = newWorkspaceName
	}
	if body.RetentionLogsDays != nil {
		if *body.RetentionLogsDays < 1 || *body.RetentionLogsDays > 3650 {
			writeJSONError(w, http.StatusBadRequest, "retention_logs_days must be between 1 and 3650")
			return
		}
		ts.RetentionLogsDays = *body.RetentionLogsDays
	}
	if body.RetentionSpansDays != nil {
		if *body.RetentionSpansDays < 1 || *body.RetentionSpansDays > 3650 {
			writeJSONError(w, http.StatusBadRequest, "retention_spans_days must be between 1 and 3650")
			return
		}
		ts.RetentionSpansDays = *body.RetentionSpansDays
	}
	if body.RetentionMetricsDays != nil {
		if *body.RetentionMetricsDays < 1 || *body.RetentionMetricsDays > 3650 {
			writeJSONError(w, http.StatusBadRequest, "retention_metrics_days must be between 1 and 3650")
			return
		}
		ts.RetentionMetricsDays = *body.RetentionMetricsDays
	}
	if body.QuotaBytes != nil {
		if *body.QuotaBytes <= 0 {
			writeJSONError(w, http.StatusBadRequest, "quota_bytes must be > 0")
			return
		}
		q := *body.QuotaBytes
		if q > ts.PlatformQuotaBytes {
			q = ts.PlatformQuotaBytes
			quotaClamped = true
		}
		newQuotaBytes = q
		quotaChanged = true
		ts.QuotaBytes = q
	}
	if body.OnboardingCompleted != nil {
		ts.OnboardingCompleted = *body.OnboardingCompleted
	}

	k2Changed := false
	prevStreamID := ts.K2StreamID
	if body.K2ConsumeEnabled != nil {
		ts.K2ConsumeEnabled = *body.K2ConsumeEnabled
		k2Changed = true
	}
	if body.K2StreamID != nil {
		ts.K2StreamID = strings.TrimSpace(*body.K2StreamID)
		k2Changed = true
	}
	if body.K2Endpoint != nil {
		ep := strings.TrimSpace(*body.K2Endpoint)
		if ep != "" {
			if err := integrations.ValidateBaseURL(ep, s.cfg.AllowPrivateWebhooks); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		ts.K2Endpoint = ep
		k2Changed = true
	}
	if body.K2Subscription != nil {
		ts.K2Subscription = strings.TrimSpace(*body.K2Subscription)
		k2Changed = true
	}
	if body.K2StartAt != nil && strings.TrimSpace(*body.K2StartAt) != "" {
		ts.K2StartAt = strings.ToLower(strings.TrimSpace(*body.K2StartAt))
		k2Changed = true
	}
	if body.K2Token != nil && strings.TrimSpace(*body.K2Token) != "" {
		ts.K2Token = strings.TrimSpace(*body.K2Token)
		k2Changed = true
	}
	if body.K2ProduceEnabled != nil {
		ts.K2ProduceEnabled = *body.K2ProduceEnabled
		k2Changed = true
	}
	if len(body.K2MirrorSignals) > 0 {
		ts.K2MirrorSignals = body.K2MirrorSignals
		k2Changed = true
	}

	// Instance-wide storage switchover (strictly gated to single-org owner).
	storageTouch := body.StorageBackend != nil || body.S3Endpoint != nil || body.S3Region != nil ||
		body.S3Bucket != nil || body.S3Prefix != nil || body.S3AccessKey != nil ||
		body.S3SecretKey != nil || body.S3SessionToken != nil || body.S3PathStyle != nil || body.ObjectCacheBytes != nil
	if storageTouch {
		if !s.cfg.SingleOrg || !p.CanManageOwners() {
			s.recordAudit(r, p, "settings.storage_switch", "instance_settings", "1", "denied", before, nil)
			writeJSONError(w, http.StatusForbidden, "instance storage switchover requires single-org owner role")
			return
		}
		if body.StorageBackend != nil {
			b := strings.ToLower(strings.TrimSpace(*body.StorageBackend))
			if b != "local" && b != "s3" && b != "r2" {
				writeJSONError(w, http.StatusBadRequest, "storage_backend must be local, s3, or r2")
				return
			}
			is.StorageBackend = b
		}
		if body.S3Endpoint != nil {
			ep := strings.TrimSpace(*body.S3Endpoint)
			if ep != "" {
				if err := integrations.ValidateBaseURL(ep, s.cfg.AllowPrivateWebhooks); err != nil {
					writeJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			is.S3Endpoint = ep
		}
		if body.S3Region != nil {
			is.S3Region = strings.TrimSpace(*body.S3Region)
		}
		if body.S3Bucket != nil {
			is.S3Bucket = strings.TrimSpace(*body.S3Bucket)
		}
		if body.S3Prefix != nil {
			is.S3Prefix = strings.TrimSpace(*body.S3Prefix)
		}
		if body.S3AccessKey != nil && strings.TrimSpace(*body.S3AccessKey) != "" {
			is.S3AccessKey = strings.TrimSpace(*body.S3AccessKey)
		}
		if body.S3SecretKey != nil && strings.TrimSpace(*body.S3SecretKey) != "" {
			is.S3SecretKey = strings.TrimSpace(*body.S3SecretKey)
		}
		if body.S3SessionToken != nil {
			is.S3SessionToken = strings.TrimSpace(*body.S3SessionToken)
		}
		if body.S3PathStyle != nil {
			is.S3PathStyle = body.S3PathStyle
		}
		if body.ObjectCacheBytes != nil && *body.ObjectCacheBytes > 0 {
			is.ObjectCacheBytes = *body.ObjectCacheBytes
		}

		effectiveS3Endpoint := is.S3Endpoint
		if is.StorageBackend == "s3" && effectiveS3Endpoint == "" && is.S3Region != "" && !strings.EqualFold(is.S3Region, "auto") {
			effectiveS3Endpoint = "https://s3." + is.S3Region + ".amazonaws.com"
			is.S3Endpoint = effectiveS3Endpoint
		}
		if err := s.coord.SwitchStorageBackend(is.StorageBackend, storage.S3Config{
			Endpoint:     effectiveS3Endpoint,
			Region:       is.S3Region,
			Bucket:       is.S3Bucket,
			Prefix:       is.S3Prefix,
			AccessKey:    is.S3AccessKey,
			SecretKey:    is.S3SecretKey,
			SessionToken: is.S3SessionToken,
			UsePathStyle: is.S3PathStyle,
		}); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("switch storage backend: %v", err))
			return
		}
	}

	// Phase 2: All validation & backend switches succeeded — commit persistence changes cleanly.
	if storageTouch {
		if savedIS, err := s.coord.Meta().UpsertInstanceSettings(r.Context(), *is); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		} else {
			is = savedIS
		}
	}
	if newWorkspaceName != "" {
		if err := s.coord.Meta().UpdateTenantName(r.Context(), p.TenantID, newWorkspaceName); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if quotaChanged {
		if err := s.coord.Meta().UpdateTenantQuota(r.Context(), p.TenantID, newQuotaBytes); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	savedTS, err := s.coord.Meta().UpsertTenantSettings(r.Context(), *ts)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	savedTS.WorkspaceName = ts.WorkspaceName
	savedTS.QuotaBytes = ts.QuotaBytes
	savedTS.PlatformQuotaBytes = ts.PlatformQuotaBytes

	if k2Changed {
		if prevStreamID != "" && (!savedTS.K2ConsumeEnabled || prevStreamID != savedTS.K2StreamID) {
			s.coord.StopK2Consumer("tenant:" + p.TenantID + ":" + prevStreamID)
		}
		if savedTS.K2ConsumeEnabled && (savedTS.K2StreamID != "" || savedTS.K2Endpoint != "") {
			_ = s.coord.StartK2Consumer("tenant:"+p.TenantID+":"+savedTS.K2StreamID, ingest.K2Config{
				StreamID:         savedTS.K2StreamID,
				Endpoint:         savedTS.K2Endpoint,
				AllowPrivate:     s.cfg.AllowPrivateWebhooks,
				Token:            savedTS.K2Token,
				TenantID:         p.TenantID,
				SubscriptionName: savedTS.K2Subscription,
				StartAt:          savedTS.K2StartAt,
			})
		}
		if s.cfg.SingleOrg {
			if savedTS.K2ProduceEnabled && (savedTS.K2StreamID != "" || savedTS.K2Endpoint != "") {
				_ = s.coord.ConfigureK2Producer(ingest.K2Config{
					StreamID:      savedTS.K2StreamID,
					Endpoint:      savedTS.K2Endpoint,
					AllowPrivate:  s.cfg.AllowPrivateWebhooks,
					Token:         savedTS.K2Token,
					MirrorSignals: savedTS.K2MirrorSignals,
				})
			} else if body.K2ProduceEnabled != nil && !*body.K2ProduceEnabled {
				_ = s.coord.ConfigureK2Producer(ingest.K2Config{})
			}
		}
	}

	savedTS.K2Token = ""
	is.S3AccessKey = ""
	is.S3SecretKey = ""
	is.S3SessionToken = ""

	s.recordAudit(r, p, "settings.update", "tenant_settings", p.TenantID, "ok", before, map[string]any{
		"retention_logs_days":    savedTS.RetentionLogsDays,
		"retention_spans_days":   savedTS.RetentionSpansDays,
		"retention_metrics_days": savedTS.RetentionMetricsDays,
		"quota_bytes":            savedTS.QuotaBytes,
		"quota_clamped":          quotaClamped,
		"onboarding_completed":   savedTS.OnboardingCompleted,
		"storage_backend":        is.StorageBackend,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_settings":   savedTS,
		"instance_settings": is,
		"quota_clamped":     quotaClamped,
		"active_backend":    s.coord.ActiveStorageBackend(),
	})
}

// handleSettingsCleanup serves POST /api/v1/settings/cleanup with dry-run + 5m single-use confirm_token.
func (s *Server) handleSettingsCleanup(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		DryRun       *bool  `json:"dry_run"`
		ConfirmToken string `json:"confirm_token"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(w, r, &body); err != nil {
			writeDecodeJSONError(w, "", err)
			return
		}
	}
	dryRun := true
	if body.DryRun != nil {
		dryRun = *body.DryRun
	}
	actorID := cleanupActorID(p)
	res, err := s.coord.RunTenantCleanup(r.Context(), p.TenantID, actorID, dryRun, body.ConfirmToken, time.Now().UTC())
	if err != nil {
		if errors.Is(err, engine.ErrInvalidCleanupToken) {
			s.recordAudit(r, p, "cleanup.execute", "storage", p.TenantID, "denied", nil, map[string]any{"reason": err.Error()})
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if dryRun {
		s.recordAudit(r, p, "cleanup.dry_run", "storage", p.TenantID, "ok", nil, map[string]any{
			"expired_segments":  res.Plan.ExpiredSegments,
			"reclaimable_bytes": res.Plan.ReclaimableBytes,
		})
	} else {
		s.recordAudit(r, p, "cleanup.execute", "storage", p.TenantID, "ok", nil, map[string]any{
			"deleted_segments":      res.DeletedSegments,
			"compacted_segments":    res.CompactedSegments,
			"freed_bytes":           res.FreedBytes,
			"pruned_containers":     res.PrunedContainers,
			"pruned_waf_stats":      res.PrunedWAFStats,
			"pruned_closed_stories": res.PrunedClosedStories,
			"pruned_sessions":       res.PrunedSessions,
		})
	}
	writeJSON(w, http.StatusOK, res)
}

func cleanupActorID(p *tenant.Principal) string {
	if p == nil {
		return ""
	}
	if p.UserID != "" {
		return "user:" + p.UserID
	}
	if p.KeyID != "" {
		return "key:" + p.KeyID
	}
	return "scope:" + string(p.Scope)
}
