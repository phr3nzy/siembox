package model

const (
	AssetTypeService   = "service"
	AssetTypeContainer = "container"
	AssetTypeHost      = "host"
	AssetTypeDatastore = "datastore"
	AssetTypeWAF       = "waf"
	AssetTypeActor     = "actor"
	AssetTypeEgress    = "egress"
)

const (
	DriftStatusVerified  = "verified"
	DriftStatusDrifted   = "drifted"
	DriftStatusUnscanned = "unscanned"
	DriftStatusUnknown   = "unknown"
)

const (
	BaselineStateBaseline  = "baseline"
	BaselineStateAnomalous = "anomalous"
	BaselineStateTrusted   = "trusted"

	BaselineKindEgressDest  = "egress_dest"
	BaselineKindTLSIssuer   = "tls_issuer"
	BaselineKindImageDigest = "image_digest"
)

const (
	StoryStatusOpen          = "open"
	StoryStatusInvestigating = "investigating"
	StoryStatusContained     = "contained"
	StoryStatusFalsePositive = "false_positive"
)

const (
	MappingKindWAFHost        = "waf_host"
	MappingKindWAFWebACL      = "waf_webacl"
	MappingKindDASTHost       = "dast_host"
	MappingKindCloudARNPrefix = "cloud_arn_prefix"
	MappingKindDBHost         = "db_host"
	MappingKindRepo           = "repo"
)

const (
	WebhookProviderGeneric   = "generic"
	WebhookProviderSlack     = "slack"
	WebhookProviderDiscord   = "discord"
	WebhookProviderPagerDuty = "pagerduty"
)

// ValidStoryStatus reports whether status is a valid AttackStory lifecycle state.
func ValidStoryStatus(status string) bool {
	switch status {
	case StoryStatusOpen,
		StoryStatusInvestigating,
		StoryStatusContained,
		StoryStatusFalsePositive:
		return true
	default:
		return false
	}
}

// ValidMappingKind reports whether kind is a supported asset_mappings match_kind.
func ValidMappingKind(kind string) bool {
	switch kind {
	case MappingKindWAFHost,
		MappingKindWAFWebACL,
		MappingKindDASTHost,
		MappingKindCloudARNPrefix,
		MappingKindDBHost,
		MappingKindRepo:
		return true
	default:
		return false
	}
}

// ValidWebhookProvider reports whether provider is a supported outbound alert channel provider.
func ValidWebhookProvider(provider string) bool {
	switch provider {
	case WebhookProviderGeneric,
		WebhookProviderSlack,
		WebhookProviderDiscord,
		WebhookProviderPagerDuty:
		return true
	default:
		return false
	}
}

// ObservedDestination records an outbound egress destination observed for a runtime asset.
type ObservedDestination struct {
	Host        string `json:"host"`
	FirstSeenTS int64  `json:"first_seen_ts"`
	LastSeenTS  int64  `json:"last_seen_ts"`
	HitCount    int64  `json:"hit_count,omitempty"`
	State       string `json:"state,omitempty"`
	ScopeKey    string `json:"scope_key,omitempty"`
}

// ObservedTLSIssuer records an (upstream_host, tls_issuer) certificate issuer observed for a runtime asset.
type ObservedTLSIssuer struct {
	UpstreamHost string `json:"upstream_host"`
	Issuer       string `json:"issuer"`
	FirstSeenTS  int64  `json:"first_seen_ts"`
	LastSeenTS   int64  `json:"last_seen_ts"`
	HitCount     int64  `json:"hit_count,omitempty"`
	State        string `json:"state,omitempty"`
	ScopeKey     string `json:"scope_key,omitempty"`
}

// RuntimeAsset represents a live service, container/ECS task, host, datastore, or WAF edge discovered from telemetry.
type RuntimeAsset struct {
	TenantID           string                `json:"tenant_id"`
	AssetType          string                `json:"asset_type"`
	AssetID            string                `json:"asset_id"`
	Service            string                `json:"service,omitempty"`
	Environment        string                `json:"environment,omitempty"`
	Host               string                `json:"host,omitempty"`
	Region             string                `json:"region,omitempty"`
	CloudAccount       string                `json:"cloud_account,omitempty"`
	ContainerID        string                `json:"container_id,omitempty"`
	ECSTaskARN         string                `json:"ecs_task_arn,omitempty"`
	ImageName          string                `json:"image_name,omitempty"`
	ImageDigest        string                `json:"image_digest,omitempty"`
	CommitSHA          string                `json:"commit_sha,omitempty"`
	Version            string                `json:"version,omitempty"`
	InternetFacing     bool                  `json:"internet_facing"`
	ObservedHosts      []string              `json:"observed_hosts,omitempty"`
	ObservedEgress     []ObservedDestination `json:"observed_egress,omitempty"`
	ObservedTLSIssuers []ObservedTLSIssuer   `json:"observed_tls_issuers,omitempty"`
	FirstSeenTS        int64                 `json:"first_seen_ts"`
	LastSeenTS         int64                 `json:"last_seen_ts"`
	Attrs              map[string]string     `json:"attrs,omitempty"`
}

// WAFHourlyStat tracks windowed WAF allow/block counters per tenant, UTC hour bucket, WAF edge, and target service.
type WAFHourlyStat struct {
	TenantID     string `json:"tenant_id"`
	HourTS       int64  `json:"hour_ts"`
	WAFID        string `json:"waf_id"`
	Service      string `json:"service"`
	BlockedCount int64  `json:"blocked_count"`
	AllowedCount int64  `json:"allowed_count"`
}

// AssetMapping binds external hosts, WebACLs, DAST targets, DB endpoints, or cloud ARNs to a logical service or datastore.
type AssetMapping struct {
	ID              string `json:"id"`
	TenantID        string `json:"tenant_id"`
	MatchKind       string `json:"match_kind"`
	Pattern         string `json:"pattern"`
	TargetAssetType string `json:"target_asset_type"`
	TargetAssetID   string `json:"target_asset_id"`
	CreatedAt       int64  `json:"created_at"`
}

// DriftVerdict reports strict container image digest verification status rolled up across active containers for a service.
type DriftVerdict struct {
	Service             string `json:"service"`
	Status              string `json:"status"`
	RunningDigest       string `json:"running_digest,omitempty"`
	ExpectedDigest      string `json:"expected_digest,omitempty"`
	Reason              string `json:"reason,omitempty"`
	ActiveContainers    int    `json:"active_containers"`
	DriftedContainers   int    `json:"drifted_containers"`
	UnscannedContainers int    `json:"unscanned_containers"`
	LastScanID          string `json:"last_scan_id,omitempty"`
	LastScanTS          int64  `json:"last_scan_ts,omitempty"`
}

// TenantBaseline stores learned, anomalous, or explicitly trusted behavioral baseline values per service scope.
type TenantBaseline struct {
	TenantID    string `json:"tenant_id"`
	ScopeKey    string `json:"scope_key"`
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	State       string `json:"state"`
	FirstSeenTS int64  `json:"first_seen_ts"`
	LastSeenTS  int64  `json:"last_seen_ts"`
	LastAlertTS int64  `json:"last_alert_ts"`
	HitCount    int64  `json:"hit_count"`
}

// StoryEvent represents one ordered step in an AttackStory kill-chain timeline.
type StoryEvent struct {
	Timestamp int64  `json:"timestamp"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Detail    string `json:"detail,omitempty"`
	Service   string `json:"service,omitempty"`
	Entity    string `json:"entity,omitempty"`
	TraceID   string `json:"trace_id,omitempty"`
	SpanID    string `json:"span_id,omitempty"`
	FindingID string `json:"finding_id,omitempty"`
	FilePath  string `json:"file_path,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
}

// AttackStory clusters correlated WAF events, runtime signals, anomalies, traces, and linked findings into one incident narrative.
type AttackStory struct {
	ID               string       `json:"id"`
	TenantID         string       `json:"tenant_id"`
	ClusterKey       string       `json:"cluster_key"`
	Title            string       `json:"title"`
	Severity         string       `json:"severity"`
	Status           string       `json:"status"`
	SuppressedUntil  int64        `json:"suppressed_until,omitempty"`
	PrimaryActor     string       `json:"primary_actor,omitempty"`
	AffectedServices []string     `json:"affected_services"`
	AffectedAssets   []string     `json:"affected_assets"`
	MITRETactics     []string     `json:"mitre_tactics"`
	MITRETechniques  []string     `json:"mitre_techniques"`
	SignalIDs        []string     `json:"signal_ids"`
	TraceIDs         []string     `json:"trace_ids"`
	FindingIDs       []string     `json:"finding_ids"`
	Timeline         []StoryEvent `json:"timeline"`
	SignalCount      int          `json:"signal_count"`
	FirstSeenTS      int64        `json:"first_seen_ts"`
	LastSeenTS       int64        `json:"last_seen_ts"`
	CaseID           string       `json:"case_id,omitempty"`
}

// StoryFilter scopes AttackStory queries.
type StoryFilter struct {
	Status   string
	Severity string
	Service  string
	Actor    string
	MinTS    int64
	MaxTS    int64
	Limit    int
}

// ToxicFactor explains one deterministic point contribution inside a ToxicCombination score.
type ToxicFactor struct {
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Points int    `json:"points"`
	Detail string `json:"detail,omitempty"`
}

// ToxicCombination scores multi-factor Code-to-Runtime exposure for an active service.
type ToxicCombination struct {
	Service          string        `json:"service"`
	Environment      string        `json:"environment,omitempty"`
	Score            int           `json:"score"`
	Severity         string        `json:"severity"`
	InternetFacing   bool          `json:"internet_facing"`
	DriftStatus      string        `json:"drift_status"`
	OpenFindings     int           `json:"open_findings"`
	CriticalFindings int           `json:"critical_findings"`
	HighFindings     int           `json:"high_findings"`
	ActiveStories    int           `json:"active_stories"`
	AnomalyCount     int           `json:"anomaly_count"`
	Datastores       []string      `json:"datastores,omitempty"`
	Factors          []ToxicFactor `json:"factors"`
	TopFindingID     string        `json:"top_finding_id,omitempty"`
	TopStoryID       string        `json:"top_story_id,omitempty"`
}

// AlertWebhook configures a persisted tenant outbound alert destination.
type AlertWebhook struct {
	ID             string   `json:"id"`
	TenantID       string   `json:"tenant_id"`
	Name           string   `json:"name"`
	Provider       string   `json:"provider"`
	URL            string   `json:"url"`
	Secret         string   `json:"secret,omitempty"`
	HasSecret      bool     `json:"has_secret"`
	MinSeverity    string   `json:"min_severity"`
	Events         []string `json:"events"`
	Enabled        bool     `json:"enabled"`
	LastStatusCode int      `json:"last_status_code,omitempty"`
	LastError      string   `json:"last_error,omitempty"`
	LastSentTS     int64    `json:"last_sent_ts,omitempty"`
	CreatedAt      int64    `json:"created_at"`
}
