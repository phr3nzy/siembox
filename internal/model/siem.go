package model

import "strings"

// KeyScope defines the authorization capability of a tenant API key.
type KeyScope string

const (
	ScopeIngest       KeyScope = "ingest"
	ScopeQuery        KeyScope = "query"
	ScopeAdmin        KeyScope = "admin"
	ScopeReadOnlyDemo KeyScope = "readonly_demo"
	ScopeAgent        KeyScope = "agent"
)

// Role constants define the 5-tier enterprise RBAC model.
const (
	RoleOwner    = "owner"
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleAnalyst  = "analyst"
	RoleViewer   = "viewer"
)

// ValidRole reports whether role is one of the 5 supported RBAC roles.
func ValidRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case RoleOwner, RoleAdmin, RoleOperator, RoleAnalyst, RoleViewer:
		return true
	default:
		return false
	}
}

// NormalizeRole returns the canonical lowercase role string.
func NormalizeRole(role string) string {
	return strings.ToLower(strings.TrimSpace(role))
}

// Tenant represents an isolated organization workspace.
type Tenant struct {
	ID         string `json:"id"`
	Slug       string `json:"slug"`
	Name       string `json:"name"`
	QuotaBytes int64  `json:"quota_bytes"`
	IsDemo     bool   `json:"is_demo"`
	CreatedAt  int64  `json:"created_at"`
}

// User represents an operator account authenticated via Argon2id.
type User struct {
	ID           string `json:"id"`
	TenantID     string `json:"tenant_id"`
	Email        string `json:"email"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	CreatedAt    int64  `json:"created_at"`
	DisabledAt   int64  `json:"disabled_at,omitempty"`
	LastLoginAt  int64  `json:"last_login_at,omitempty"`
}

// AuditLog is an immutable, SHA-256 hash-chained tenant governance record.
type AuditLog struct {
	ID           string `json:"id"`
	TenantID     string `json:"tenant_id"`
	Seq          int64  `json:"seq"`
	Timestamp    int64  `json:"timestamp"`
	ActorType    string `json:"actor_type"`
	ActorID      string `json:"actor_id"`
	ActorName    string `json:"actor_name"`
	Role         string `json:"role"`
	Action       string `json:"action"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Status       string `json:"status"`
	IP           string `json:"ip,omitempty"`
	BeforeJSON   string `json:"before_json,omitempty"`
	AfterJSON    string `json:"after_json,omitempty"`
	PrevHash     string `json:"prev_hash"`
	EntryHash    string `json:"entry_hash"`
}

// AuditFilter scopes queries against the immutable tenant audit log.
type AuditFilter struct {
	ActorType    string
	ActorID      string
	Action       string
	ResourceType string
	Status       string
	MinTS        int64
	MaxTS        int64
	Limit        int
}

// AuditVerifyResult reports the integrity verification result of a tenant's SHA-256 audit chain.
type AuditVerifyResult struct {
	Valid          bool   `json:"valid"`
	CheckedEntries int    `json:"checked_entries"`
	BrokenAtSeq    int64  `json:"broken_at_seq"`
	Reason         string `json:"reason,omitempty"`
}

// Session represents an authenticated operator browser/CLI session.
type Session struct {
	TokenHash string `json:"-"`
	UserID    string `json:"user_id"`
	TenantID  string `json:"tenant_id"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

// Agent permission tiers for ScopeAgent (sbx_agt_) MCP keys.
const (
	AgentPermRead     = "read"
	AgentPermTriage   = "triage"
	AgentPermOpsAdmin = "ops_admin"
)

// ValidAgentPermissions reports whether perm is a supported AI-agent permission tier.
func ValidAgentPermissions(perm string) bool {
	switch strings.ToLower(strings.TrimSpace(perm)) {
	case AgentPermRead, AgentPermTriage, AgentPermOpsAdmin:
		return true
	default:
		return false
	}
}

// NormalizeAgentPermissions returns the canonical lowercase permission tier (defaulting empty to "read").
func NormalizeAgentPermissions(perm string) string {
	p := strings.ToLower(strings.TrimSpace(perm))
	if p == "" {
		return AgentPermRead
	}
	return p
}

// APIKey stores metadata and the SHA-256 digest of a scoped API key.
type APIKey struct {
	ID               string   `json:"id"`
	TenantID         string   `json:"tenant_id"`
	Name             string   `json:"name"`
	Prefix           string   `json:"prefix"`
	KeyHash          string   `json:"-"`
	Scope            KeyScope `json:"scope"`
	AgentName        string   `json:"agent_name,omitempty"`
	AgentPermissions string   `json:"agent_permissions,omitempty"`
	ExpiresAt        int64    `json:"expires_at,omitempty"`
	RateLimitRPM     int      `json:"rate_limit_rpm,omitempty"`
	CreatedByUserID  string   `json:"created_by_user_id,omitempty"`
	CreatedAt        int64    `json:"created_at"`
	RevokedAt        int64    `json:"revoked_at,omitempty"`
	LastUsedAt       int64    `json:"last_used_at,omitempty"`
}

// RuleRecord represents a persisted tenant SIEM detection rule.
type RuleRecord struct {
	ID        string `json:"id"`
	TenantID  string `json:"tenant_id"`
	Name      string `json:"name"`
	YAMLBody  string `json:"yaml_body"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

const (
	SignalStatusOpen      = "open"
	SignalStatusTriaging  = "triaging"
	SignalStatusBenign    = "benign"
	SignalStatusEscalated = "escalated"
)

// SecuritySignal is emitted when a streaming or correlation SIEM rule fires.
type SecuritySignal struct {
	ID              string            `json:"id"`
	TenantID        string            `json:"tenant_id"`
	Timestamp       int64             `json:"timestamp"`
	RuleID          string            `json:"rule_id"`
	RuleTitle       string            `json:"rule_title"`
	Severity        string            `json:"severity"`
	DedupKey        string            `json:"dedup_key"`
	Status          string            `json:"status"`
	MITRETactics    []string          `json:"mitre_tactics,omitempty"`
	MITRETechniques []string          `json:"mitre_techniques,omitempty"`
	EntityType      string            `json:"entity_type,omitempty"`
	EntityID        string            `json:"entity_id,omitempty"`
	Summary         string            `json:"summary"`
	MatchedLogSeqs  []uint64          `json:"matched_log_seqs,omitempty"`
	MatchedTraceIDs []string          `json:"matched_trace_ids,omitempty"`
	Attrs           map[string]string `json:"attrs,omitempty"`
}

// SignalFilter scopes security signal listing queries.
type SignalFilter struct {
	Status   string `json:"status,omitempty"`
	Severity string `json:"severity,omitempty"`
	RuleID   string `json:"rule_id,omitempty"`
	EntityID string `json:"entity_id,omitempty"`
	MinTS    int64  `json:"min_ts,omitempty"`
	MaxTS    int64  `json:"max_ts,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

const (
	CaseStatusOpen          = "open"
	CaseStatusInvestigating = "investigating"
	CaseStatusResolved      = "resolved"
	CaseStatusFalsePositive = "false_positive"
)

// Case groups related security signals, raw log sequences, and distributed traces.
type Case struct {
	ID          string   `json:"id"`
	TenantID    string   `json:"tenant_id"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"`
	Assignee    string   `json:"assignee,omitempty"`
	SignalIDs   []string `json:"signal_ids,omitempty"`
	LogSeqs     []uint64 `json:"log_seqs,omitempty"`
	TraceIDs    []string `json:"trace_ids,omitempty"`
	IOCTags     []string `json:"ioc_tags,omitempty"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

// CaseComment is an immutable analyst comment or audit entry attached to a Case.
type CaseComment struct {
	ID        string `json:"id"`
	CaseID    string `json:"case_id"`
	TenantID  string `json:"tenant_id"`
	Author    string `json:"author"`
	Body      string `json:"body"`
	Kind      string `json:"kind,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

// EntityRisk tracks decaying risk scores for users, IPs, hosts, and services.
type EntityRisk struct {
	TenantID    string   `json:"tenant_id"`
	EntityType  string   `json:"entity_type"`
	EntityID    string   `json:"entity_id"`
	Score       float64  `json:"score"`
	SignalCount int64    `json:"signal_count"`
	LastSeenTS  int64    `json:"last_seen_ts"`
	RecentRules []string `json:"recent_rules,omitempty"`
	UpdatedAt   int64    `json:"updated_at"`
}
