package meta

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/model"
)

// --- Integrations ---

// CreateIntegration persists a new tenant integration with AES-256-GCM encrypted secrets.
func (s *Store) CreateIntegration(ctx context.Context, in model.Integration) (*model.Integration, error) {
	in.TenantID = strings.TrimSpace(in.TenantID)
	in.Provider = strings.ToLower(strings.TrimSpace(in.Provider))
	in.Name = strings.TrimSpace(in.Name)
	if in.TenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if !model.ValidIntegrationProvider(in.Provider) {
		return nil, fmt.Errorf("meta: invalid integration provider %q (expected github, gitlab, aws, or cloudflare)", in.Provider)
	}
	if in.Name == "" {
		return nil, errors.New("meta: integration name is required")
	}
	if in.ID == "" {
		in.ID = uuid.NewString()
	}
	now := time.Now().UTC().UnixNano()
	if in.CreatedAt <= 0 {
		in.CreatedAt = now
	}
	if in.UpdatedAt <= 0 {
		in.UpdatedAt = now
	}
	if in.Status == "" {
		in.Status = "pending"
	}
	if in.Config == nil {
		in.Config = map[string]any{}
	}
	if in.Discovered == nil {
		in.Discovered = []model.DiscoveredResource{}
	}
	if in.Selected == nil {
		in.Selected = []model.SelectedResource{}
	}

	secretEnc, err := s.encryptSecretMap(in.Secrets)
	if err != nil {
		return nil, err
	}
	in.HasSecret = hasAnySecret(in.Secrets)
	in.HasR2Keys = hasR2SecretKeys(in.Secrets)

	cfgJSON := marshalJSONOrDefault(in.Config, "{}")
	discJSON := marshalJSONOrDefault(in.Discovered, "[]")
	selJSON := marshalJSONOrDefault(in.Selected, "[]")

	_, err = s.execWrite(ctx, `
		INSERT INTO integrations (
			id, tenant_id, provider, name, config_json, secret_enc, status,
			last_sync_ts, last_error, discovered_json, selected_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, in.ID, in.TenantID, in.Provider, in.Name, cfgJSON, secretEnc, in.Status,
		in.LastSyncTS, in.LastError, discJSON, selJSON, in.CreatedAt, in.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &in, nil
}

// GetIntegration retrieves a single tenant integration with decrypted Secrets.
func (s *Store) GetIntegration(ctx context.Context, tenantID, id string) (*model.Integration, error) {
	row := s.queryRowRead(ctx, `
		SELECT id, tenant_id, provider, name, config_json, secret_enc, status,
		       last_sync_ts, last_error, discovered_json, selected_json, created_at, updated_at
		FROM integrations
		WHERE tenant_id = ? AND id = ?
	`, strings.TrimSpace(tenantID), strings.TrimSpace(id))
	return s.scanIntegrationRow(row)
}

// GetIntegrationByProviderAndName retrieves an integration by (tenantID, provider, name).
func (s *Store) GetIntegrationByProviderAndName(ctx context.Context, tenantID, provider, name string) (*model.Integration, error) {
	row := s.queryRowRead(ctx, `
		SELECT id, tenant_id, provider, name, config_json, secret_enc, status,
		       last_sync_ts, last_error, discovered_json, selected_json, created_at, updated_at
		FROM integrations
		WHERE tenant_id = ? AND provider = ? AND LOWER(name) = LOWER(?)
		ORDER BY created_at ASC LIMIT 1
	`, strings.TrimSpace(tenantID), strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(name))
	return s.scanIntegrationRow(row)
}

// ListIntegrations lists all integrations for tenantID ordered newest-first.
func (s *Store) ListIntegrations(ctx context.Context, tenantID string) ([]model.Integration, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx, `
		SELECT id, tenant_id, provider, name, config_json, secret_enc, status,
		       last_sync_ts, last_error, discovered_json, selected_json, created_at, updated_at
		FROM integrations
		WHERE tenant_id = ?
		ORDER BY created_at DESC, id ASC
	`, strings.TrimSpace(tenantID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Integration
	for rows.Next() {
		item, err := s.scanIntegration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

// UpdateIntegration updates mutable fields and encrypted secrets for an existing integration.
func (s *Store) UpdateIntegration(ctx context.Context, in model.Integration) (*model.Integration, error) {
	in.TenantID = strings.TrimSpace(in.TenantID)
	in.ID = strings.TrimSpace(in.ID)
	if in.TenantID == "" || in.ID == "" {
		return nil, errors.New("meta: tenant_id and integration id are required")
	}
	in.UpdatedAt = time.Now().UTC().UnixNano()
	if in.Config == nil {
		in.Config = map[string]any{}
	}
	if in.Discovered == nil {
		in.Discovered = []model.DiscoveredResource{}
	}
	if in.Selected == nil {
		in.Selected = []model.SelectedResource{}
	}

	secretEnc, err := s.encryptSecretMap(in.Secrets)
	if err != nil {
		return nil, err
	}
	in.HasSecret = hasAnySecret(in.Secrets)
	in.HasR2Keys = hasR2SecretKeys(in.Secrets)

	cfgJSON := marshalJSONOrDefault(in.Config, "{}")
	discJSON := marshalJSONOrDefault(in.Discovered, "[]")
	selJSON := marshalJSONOrDefault(in.Selected, "[]")

	res, err := s.execWrite(ctx, `
		UPDATE integrations
		SET name = ?, config_json = ?, secret_enc = ?, status = ?, last_sync_ts = ?,
		    last_error = ?, discovered_json = ?, selected_json = ?, updated_at = ?
		WHERE tenant_id = ? AND id = ?
	`, in.Name, cfgJSON, secretEnc, in.Status, in.LastSyncTS, in.LastError,
		discJSON, selJSON, in.UpdatedAt, in.TenantID, in.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return &in, nil
}

// DeleteIntegration removes a tenant integration by (tenantID, id).
func (s *Store) DeleteIntegration(ctx context.Context, tenantID, id string) error {
	res, err := s.execWrite(ctx, `DELETE FROM integrations WHERE tenant_id = ? AND id = ?`,
		strings.TrimSpace(tenantID), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) scanIntegrationRow(row *sql.Row) (*model.Integration, error) {
	item, err := s.scanIntegration(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return item, err
}

func (s *Store) scanIntegration(sc rowScanner) (*model.Integration, error) {
	var (
		it                            model.Integration
		cfgJSON, secretEnc            string
		discJSON, selJSON             string
	)
	if err := sc.Scan(
		&it.ID, &it.TenantID, &it.Provider, &it.Name, &cfgJSON, &secretEnc,
		&it.Status, &it.LastSyncTS, &it.LastError, &discJSON, &selJSON,
		&it.CreatedAt, &it.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if cfgJSON != "" {
		_ = json.Unmarshal([]byte(cfgJSON), &it.Config)
	}
	if it.Config == nil {
		it.Config = map[string]any{}
	}
	if discJSON != "" {
		_ = json.Unmarshal([]byte(discJSON), &it.Discovered)
	}
	if it.Discovered == nil {
		it.Discovered = []model.DiscoveredResource{}
	}
	if selJSON != "" {
		_ = json.Unmarshal([]byte(selJSON), &it.Selected)
	}
	if it.Selected == nil {
		it.Selected = []model.SelectedResource{}
	}
	secrets, err := s.decryptSecretMap(secretEnc)
	if err != nil {
		return nil, err
	}
	it.Secrets = secrets
	it.HasSecret = hasAnySecret(secrets)
	it.HasR2Keys = hasR2SecretKeys(secrets)
	return &it, nil
}

func (s *Store) encryptSecretMap(secrets map[string]string) (string, error) {
	if len(secrets) == 0 {
		return "", nil
	}
	clean := make(map[string]string, len(secrets))
	for k, v := range secrets {
		if strings.TrimSpace(v) != "" {
			clean[k] = v
		}
	}
	if len(clean) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return "", err
	}
	return s.encryptField(string(raw))
}

func (s *Store) decryptSecretMap(enc string) (map[string]string, error) {
	if strings.TrimSpace(enc) == "" {
		return map[string]string{}, nil
	}
	plain, err := s.decryptField(enc)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, fmt.Errorf("meta: decode integration secrets: %w", err)
	}
	return out, nil
}

func hasAnySecret(secrets map[string]string) bool {
	for _, v := range secrets {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func hasR2SecretKeys(secrets map[string]string) bool {
	return strings.TrimSpace(secrets["r2_access_key"]) != "" && strings.TrimSpace(secrets["r2_secret_key"]) != ""
}

// --- Tenant Settings ---

// GetTenantSettings returns persisted per-tenant settings or ErrNotFound if not yet saved.
func (s *Store) GetTenantSettings(ctx context.Context, tenantID string) (*model.TenantSettings, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	var (
		ts                model.TenantSettings
		onboardInt        int
		k2ConsumeInt      int
		k2ProduceInt      int
		k2TokenEnc        string
		k2MirrorJSON      string
	)
	err := s.queryRowRead(ctx, `
		SELECT tenant_id, retention_logs_days, retention_spans_days, retention_metrics_days,
		       onboarding_completed, k2_consume_enabled, k2_stream_id, k2_endpoint,
		       k2_subscription, k2_start_at, k2_token_enc, k2_produce_enabled,
		       k2_mirror_signals_json, updated_at
		FROM tenant_settings
		WHERE tenant_id = ?
	`, tenantID).Scan(
		&ts.TenantID, &ts.RetentionLogsDays, &ts.RetentionSpansDays, &ts.RetentionMetricsDays,
		&onboardInt, &k2ConsumeInt, &ts.K2StreamID, &ts.K2Endpoint,
		&ts.K2Subscription, &ts.K2StartAt, &k2TokenEnc, &k2ProduceInt,
		&k2MirrorJSON, &ts.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	k2Tok, err := s.decryptField(k2TokenEnc)
	if err != nil {
		return nil, err
	}
	ts.OnboardingCompleted = onboardInt != 0
	ts.K2ConsumeEnabled = k2ConsumeInt != 0
	ts.K2ProduceEnabled = k2ProduceInt != 0
	ts.K2Token = k2Tok
	ts.HasK2Token = k2Tok != ""
	if k2MirrorJSON != "" {
		_ = json.Unmarshal([]byte(k2MirrorJSON), &ts.K2MirrorSignals)
	}
	if len(ts.K2MirrorSignals) == 0 {
		ts.K2MirrorSignals = []string{"signals", "stories"}
	}
	return &ts, nil
}

// UpsertTenantSettings persists per-tenant retention, onboarding, and encrypted K2 stream settings.
func (s *Store) UpsertTenantSettings(ctx context.Context, ts model.TenantSettings) (*model.TenantSettings, error) {
	ts.TenantID = strings.TrimSpace(ts.TenantID)
	if ts.TenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if ts.RetentionLogsDays <= 0 {
		ts.RetentionLogsDays = 30
	}
	if ts.RetentionSpansDays <= 0 {
		ts.RetentionSpansDays = ts.RetentionLogsDays
	}
	if ts.RetentionMetricsDays <= 0 {
		ts.RetentionMetricsDays = 90
	}
	if ts.K2StartAt == "" {
		ts.K2StartAt = "latest"
	}
	if len(ts.K2MirrorSignals) == 0 {
		ts.K2MirrorSignals = []string{"signals", "stories"}
	}
	ts.UpdatedAt = time.Now().UTC().UnixNano()
	ts.HasK2Token = strings.TrimSpace(ts.K2Token) != ""

	k2TokEnc, err := s.encryptField(ts.K2Token)
	if err != nil {
		return nil, err
	}
	mirrorJSON := marshalJSONOrDefault(ts.K2MirrorSignals, `["signals","stories"]`)

	_, err = s.execWrite(ctx, `
		INSERT INTO tenant_settings (
			tenant_id, retention_logs_days, retention_spans_days, retention_metrics_days,
			onboarding_completed, k2_consume_enabled, k2_stream_id, k2_endpoint,
			k2_subscription, k2_start_at, k2_token_enc, k2_produce_enabled,
			k2_mirror_signals_json, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id) DO UPDATE SET
			retention_logs_days    = excluded.retention_logs_days,
			retention_spans_days   = excluded.retention_spans_days,
			retention_metrics_days = excluded.retention_metrics_days,
			onboarding_completed   = excluded.onboarding_completed,
			k2_consume_enabled     = excluded.k2_consume_enabled,
			k2_stream_id           = excluded.k2_stream_id,
			k2_endpoint            = excluded.k2_endpoint,
			k2_subscription        = excluded.k2_subscription,
			k2_start_at            = excluded.k2_start_at,
			k2_token_enc           = excluded.k2_token_enc,
			k2_produce_enabled     = excluded.k2_produce_enabled,
			k2_mirror_signals_json = excluded.k2_mirror_signals_json,
			updated_at             = excluded.updated_at
	`, ts.TenantID, ts.RetentionLogsDays, ts.RetentionSpansDays, ts.RetentionMetricsDays,
		boolToInt(ts.OnboardingCompleted), boolToInt(ts.K2ConsumeEnabled),
		ts.K2StreamID, ts.K2Endpoint, ts.K2Subscription, ts.K2StartAt, k2TokEnc,
		boolToInt(ts.K2ProduceEnabled), mirrorJSON, ts.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &ts, nil
}

// ListEnabledK2TenantSettings returns all persisted tenant_settings rows that have K2 consume or produce enabled.
func (s *Store) ListEnabledK2TenantSettings(ctx context.Context) ([]model.TenantSettings, error) {
	rows, err := s.queryRead(ctx, `
		SELECT tenant_id, retention_logs_days, retention_spans_days, retention_metrics_days,
		       onboarding_completed, k2_consume_enabled, k2_stream_id, k2_endpoint,
		       k2_subscription, k2_start_at, k2_token_enc, k2_produce_enabled,
		       k2_mirror_signals_json, updated_at
		FROM tenant_settings
		WHERE k2_consume_enabled != 0 OR k2_produce_enabled != 0
		ORDER BY tenant_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.TenantSettings
	for rows.Next() {
		var (
			ts           model.TenantSettings
			onboardInt   int
			k2ConsumeInt int
			k2ProduceInt int
			k2TokenEnc   string
			k2MirrorJSON string
		)
		if err := rows.Scan(
			&ts.TenantID, &ts.RetentionLogsDays, &ts.RetentionSpansDays, &ts.RetentionMetricsDays,
			&onboardInt, &k2ConsumeInt, &ts.K2StreamID, &ts.K2Endpoint,
			&ts.K2Subscription, &ts.K2StartAt, &k2TokenEnc, &k2ProduceInt,
			&k2MirrorJSON, &ts.UpdatedAt,
		); err != nil {
			return nil, err
		}
		k2Tok, err := s.decryptField(k2TokenEnc)
		if err != nil {
			return nil, err
		}
		ts.OnboardingCompleted = onboardInt != 0
		ts.K2ConsumeEnabled = k2ConsumeInt != 0
		ts.K2ProduceEnabled = k2ProduceInt != 0
		ts.K2Token = k2Tok
		ts.HasK2Token = k2Tok != ""
		if k2MirrorJSON != "" {
			_ = json.Unmarshal([]byte(k2MirrorJSON), &ts.K2MirrorSignals)
		}
		if len(ts.K2MirrorSignals) == 0 {
			ts.K2MirrorSignals = []string{"signals", "stories"}
		}
		out = append(out, ts)
	}
	return out, rows.Err()
}

// --- Instance Settings ---

// GetInstanceSettings returns persisted instance-wide storage settings or ErrNotFound if unset.
func (s *Store) GetInstanceSettings(ctx context.Context) (*model.InstanceSettings, error) {
	var (
		is           model.InstanceSettings
		accEnc       string
		secEnc       string
		sessEnc      string
		pathStyleSQL sql.NullInt64
	)
	err := s.queryRowRead(ctx, `
		SELECT storage_backend, s3_endpoint, s3_region, s3_bucket, s3_prefix,
		       s3_access_key_enc, s3_secret_key_enc, s3_session_tok_enc,
		       s3_path_style, object_cache_bytes, updated_at
		FROM instance_settings
		WHERE id = 1
	`).Scan(
		&is.StorageBackend, &is.S3Endpoint, &is.S3Region, &is.S3Bucket, &is.S3Prefix,
		&accEnc, &secEnc, &sessEnc, &pathStyleSQL, &is.ObjectCacheBytes, &is.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var dErr error
	if is.S3AccessKey, dErr = s.decryptField(accEnc); dErr != nil {
		return nil, dErr
	}
	if is.S3SecretKey, dErr = s.decryptField(secEnc); dErr != nil {
		return nil, dErr
	}
	if is.S3SessionToken, dErr = s.decryptField(sessEnc); dErr != nil {
		return nil, dErr
	}
	if pathStyleSQL.Valid {
		b := pathStyleSQL.Int64 != 0
		is.S3PathStyle = &b
	}
	is.HasS3Credentials = is.S3AccessKey != "" && is.S3SecretKey != ""
	return &is, nil
}

// UpsertInstanceSettings saves instance-wide cold object storage settings with AES-256-GCM encrypted S3/R2 keys.
func (s *Store) UpsertInstanceSettings(ctx context.Context, is model.InstanceSettings) (*model.InstanceSettings, error) {
	is.StorageBackend = strings.ToLower(strings.TrimSpace(is.StorageBackend))
	if is.StorageBackend == "" {
		is.StorageBackend = "local"
	}
	if is.StorageBackend != "local" && is.StorageBackend != "s3" && is.StorageBackend != "r2" {
		return nil, fmt.Errorf("meta: unsupported storage_backend %q", is.StorageBackend)
	}
	if is.S3Region == "" {
		is.S3Region = "auto"
	}
	if is.ObjectCacheBytes <= 0 {
		is.ObjectCacheBytes = 1 << 30
	}
	is.UpdatedAt = time.Now().UTC().UnixNano()
	is.HasS3Credentials = is.S3AccessKey != "" && is.S3SecretKey != ""

	accEnc, err := s.encryptField(is.S3AccessKey)
	if err != nil {
		return nil, err
	}
	secEnc, err := s.encryptField(is.S3SecretKey)
	if err != nil {
		return nil, err
	}
	sessEnc, err := s.encryptField(is.S3SessionToken)
	if err != nil {
		return nil, err
	}
	var pathStyleVal any
	if is.S3PathStyle != nil {
		pathStyleVal = boolToInt(*is.S3PathStyle)
	}

	_, err = s.execWrite(ctx, `
		INSERT INTO instance_settings (
			id, storage_backend, s3_endpoint, s3_region, s3_bucket, s3_prefix,
			s3_access_key_enc, s3_secret_key_enc, s3_session_tok_enc,
			s3_path_style, object_cache_bytes, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			storage_backend    = excluded.storage_backend,
			s3_endpoint        = excluded.s3_endpoint,
			s3_region          = excluded.s3_region,
			s3_bucket          = excluded.s3_bucket,
			s3_prefix          = excluded.s3_prefix,
			s3_access_key_enc  = excluded.s3_access_key_enc,
			s3_secret_key_enc  = excluded.s3_secret_key_enc,
			s3_session_tok_enc = excluded.s3_session_tok_enc,
			s3_path_style      = excluded.s3_path_style,
			object_cache_bytes = excluded.object_cache_bytes,
			updated_at         = excluded.updated_at
	`, is.StorageBackend, is.S3Endpoint, is.S3Region, is.S3Bucket, is.S3Prefix,
		accEnc, secEnc, sessEnc, pathStyleVal, is.ObjectCacheBytes, is.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &is, nil
}

// --- Per-Tenant Cleanup Preview & Prune (NEVER prunes audit_logs) ---

// PreviewTenantSQLiteCleanup counts expired ephemeral SQLite rows for tenantID without modifying data.
func (s *Store) PreviewTenantSQLiteCleanup(ctx context.Context, tenantID string, nowNS int64) (containers, wafStats, closedStories, sessions int64, err error) {
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	ctrCutoff := nowNS - PruneContainerAge.Nanoseconds()
	oldCutoff := nowNS - PruneWAFAndStoryAge.Nanoseconds()

	if err = s.queryRowRead(ctx, `SELECT COUNT(*) FROM runtime_assets WHERE tenant_id = ? AND asset_type = 'container' AND last_seen_ts < ?`, tenantID, ctrCutoff).Scan(&containers); err != nil {
		return
	}
	if err = s.queryRowRead(ctx, `SELECT COUNT(*) FROM waf_hourly_stats WHERE tenant_id = ? AND hour_ts < ?`, tenantID, oldCutoff).Scan(&wafStats); err != nil {
		return
	}
	if err = s.queryRowRead(ctx, `SELECT COUNT(*) FROM attack_stories WHERE tenant_id = ? AND status IN ('contained', 'false_positive') AND last_seen_ts < ?`, tenantID, oldCutoff).Scan(&closedStories); err != nil {
		return
	}
	if err = s.queryRowRead(ctx, `SELECT COUNT(*) FROM sessions WHERE tenant_id = ? AND expires_at <= ?`, tenantID, nowNS).Scan(&sessions); err != nil {
		return
	}
	return
}

// PruneTenantSQLiteState deletes expired ephemeral containers (>7d), stale WAF hourly stats (>30d),
// closed/false-positive attack stories (>30d), and expired sessions for tenantID.
// audit_logs is NEVER pruned.
func (s *Store) PruneTenantSQLiteState(ctx context.Context, tenantID string, nowNS int64) (containers, wafStats, closedStories, sessions int64, err error) {
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	ctrCutoff := nowNS - PruneContainerAge.Nanoseconds()
	oldCutoff := nowNS - PruneWAFAndStoryAge.Nanoseconds()

	err = s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		r1, e := tx.ExecContext(ctx, `DELETE FROM runtime_assets WHERE tenant_id = ? AND asset_type = 'container' AND last_seen_ts < ?`, tenantID, ctrCutoff)
		if e != nil {
			return e
		}
		containers, _ = r1.RowsAffected()

		r2, e := tx.ExecContext(ctx, `DELETE FROM waf_hourly_stats WHERE tenant_id = ? AND hour_ts < ?`, tenantID, oldCutoff)
		if e != nil {
			return e
		}
		wafStats, _ = r2.RowsAffected()

		r3, e := tx.ExecContext(ctx, `DELETE FROM attack_stories WHERE tenant_id = ? AND status IN ('contained', 'false_positive') AND last_seen_ts < ?`, tenantID, oldCutoff)
		if e != nil {
			return e
		}
		closedStories, _ = r3.RowsAffected()

		r4, e := tx.ExecContext(ctx, `DELETE FROM sessions WHERE tenant_id = ? AND expires_at <= ?`, tenantID, nowNS)
		if e != nil {
			return e
		}
		sessions, _ = r4.RowsAffected()
		return nil
	}, func() {
		s.cache.invalidateAssets(tenantID)
		if sessions > 0 {
			s.sessionEpoch.Add(1)
		}
	})
	return
}
