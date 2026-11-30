package model

import "strings"

const (
	IntegrationProviderGitHub     = "github"
	IntegrationProviderGitLab     = "gitlab"
	IntegrationProviderAWS        = "aws"
	IntegrationProviderCloudflare = "cloudflare"
)

// ValidIntegrationProvider reports whether provider is one of the 4 native integration providers.
func ValidIntegrationProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case IntegrationProviderGitHub,
		IntegrationProviderGitLab,
		IntegrationProviderAWS,
		IntegrationProviderCloudflare:
		return true
	default:
		return false
	}
}

// DiscoveredResource represents an external repository, cloud service, datastore, WAF, R2 bucket, or K2 stream.
type DiscoveredResource struct {
	ID            string            `json:"id"`
	Kind          string            `json:"kind"`
	Name          string            `json:"name"`
	Region        string            `json:"region,omitempty"`
	DefaultBranch string            `json:"default_branch,omitempty"`
	Language      string            `json:"language,omitempty"`
	ARN           string            `json:"arn,omitempty"`
	Endpoint      string            `json:"endpoint,omitempty"`
	URL           string            `json:"url,omitempty"`
	Meta          map[string]string `json:"meta,omitempty"`
}

// SelectedResource binds a discovered external resource for monitoring, repo-service mapping, or K2 attachment.
type SelectedResource struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	TargetAssetType string `json:"target_asset_type,omitempty"`
	TargetAssetID   string `json:"target_asset_id,omitempty"`
	AttachK2        bool   `json:"attach_k2,omitempty"`
	K2StartAt       string `json:"k2_start_at,omitempty"`
}

// Integration configures a persisted external provider connection (GitHub, GitLab, AWS, or Cloudflare).
type Integration struct {
	ID         string               `json:"id"`
	TenantID   string               `json:"tenant_id"`
	Provider   string               `json:"provider"`
	Name       string               `json:"name"`
	Config     map[string]any       `json:"config"`
	Secrets    map[string]string    `json:"-"`
	HasSecret  bool                 `json:"has_secret"`
	HasR2Keys  bool                 `json:"has_r2_keys,omitempty"`
	Status     string               `json:"status"`
	LastSyncTS int64                `json:"last_sync_ts,omitempty"`
	LastError  string               `json:"last_error,omitempty"`
	Discovered []DiscoveredResource `json:"discovered"`
	Selected   []SelectedResource   `json:"selected"`
	CreatedAt  int64                `json:"created_at"`
	UpdatedAt  int64                `json:"updated_at"`
}

// R2PreFill carries Cloudflare R2 S3-compatible endpoint defaults derived from Cloudflare discovery.
type R2PreFill struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket,omitempty"`
	HasR2Keys bool   `json:"has_r2_keys"`
}

// DiscoveryResult captures the output of a live or synthetic demo integration discovery sweep.
type DiscoveryResult struct {
	Provider         string               `json:"provider"`
	SyntheticPreview bool                 `json:"synthetic_preview,omitempty"`
	Resources        []DiscoveredResource `json:"resources"`
	CISnippet        string               `json:"ci_snippet,omitempty"`
	SuggestedR2      *R2PreFill           `json:"suggested_r2,omitempty"`
	SyncedAt         int64                `json:"synced_at"`
}

// TenantSettings stores persisted per-tenant retention, onboarding, and K2 Streams settings.
type TenantSettings struct {
	TenantID             string   `json:"tenant_id"`
	WorkspaceName        string   `json:"workspace_name,omitempty"`
	RetentionLogsDays    int      `json:"retention_logs_days"`
	RetentionSpansDays   int      `json:"retention_spans_days"`
	RetentionMetricsDays int      `json:"retention_metrics_days"`
	QuotaBytes           int64    `json:"quota_bytes"`
	PlatformQuotaBytes   int64    `json:"platform_quota_bytes"`
	OnboardingCompleted  bool     `json:"onboarding_completed"`
	K2ConsumeEnabled     bool     `json:"k2_consume_enabled"`
	K2StreamID           string   `json:"k2_stream_id,omitempty"`
	K2Endpoint           string   `json:"k2_endpoint,omitempty"`
	K2Subscription       string   `json:"k2_subscription,omitempty"`
	K2StartAt            string   `json:"k2_start_at,omitempty"`
	K2Token              string   `json:"-"`
	HasK2Token           bool     `json:"has_k2_token"`
	K2ProduceEnabled     bool     `json:"k2_produce_enabled"`
	K2MirrorSignals      []string `json:"k2_mirror_signals,omitempty"`
	UpdatedAt            int64    `json:"updated_at"`
}

// InstanceSettings stores instance-wide cold object storage settings (Local / AWS S3 / Cloudflare R2).
type InstanceSettings struct {
	StorageBackend   string `json:"storage_backend"`
	S3Endpoint       string `json:"s3_endpoint,omitempty"`
	S3Region         string `json:"s3_region,omitempty"`
	S3Bucket         string `json:"s3_bucket,omitempty"`
	S3Prefix         string `json:"s3_prefix,omitempty"`
	S3AccessKey      string `json:"-"`
	S3SecretKey      string `json:"-"`
	S3SessionToken   string `json:"-"`
	HasS3Credentials bool   `json:"has_s3_credentials"`
	S3PathStyle      *bool  `json:"s3_path_style,omitempty"`
	ObjectCacheBytes int64  `json:"object_cache_bytes"`
	UpdatedAt        int64  `json:"updated_at"`
}

// CleanupPlan reports exact expired segments and SQLite metadata rows eligible for pruning (never audit_logs).
type CleanupPlan struct {
	TenantID              string   `json:"tenant_id"`
	ExpiredSegments       int      `json:"expired_segments"`
	ExpiredSegmentIDs     []string `json:"expired_segment_ids,omitempty"`
	ReclaimableBytes      int64    `json:"reclaimable_bytes"`
	L0CompactableSegments int      `json:"l0_compactable_segments"`
	ExpiredContainers     int64    `json:"expired_containers"`
	ExpiredWAFStats       int64    `json:"expired_waf_stats"`
	ExpiredClosedStories  int64    `json:"expired_closed_stories"`
	ExpiredSessions       int64    `json:"expired_sessions"`
	AuditLogsPreserved    bool     `json:"audit_logs_preserved"`
	PlanHash              string   `json:"plan_hash"`
	ConfirmToken          string   `json:"confirm_token,omitempty"`
	ConfirmExpiresAt      int64    `json:"confirm_expires_at,omitempty"`
}

// CleanupResult summarizes a dry-run or confirmed manual compaction and retention cleanup execution.
type CleanupResult struct {
	DryRun              bool        `json:"dry_run"`
	Plan                CleanupPlan `json:"plan"`
	DeletedSegments     int         `json:"deleted_segments"`
	CompactedSegments   int         `json:"compacted_segments"`
	FreedBytes          int64       `json:"freed_bytes"`
	PrunedContainers    int64       `json:"pruned_containers"`
	PrunedWAFStats      int64       `json:"pruned_waf_stats"`
	PrunedClosedStories int64       `json:"pruned_closed_stories"`
	PrunedSessions      int64       `json:"pruned_sessions"`
	AuditLogsPreserved  bool        `json:"audit_logs_preserved"`
}
