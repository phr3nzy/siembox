package model

const (
	FindingStatusOpen          = "open"
	FindingStatusTriaging      = "triaging"
	FindingStatusResolved      = "resolved"
	FindingStatusAcceptedRisk  = "accepted_risk"
	FindingStatusFalsePositive = "false_positive"
)

const (
	FindingCategorySCA       = "sca"
	FindingCategorySAST      = "sast"
	FindingCategoryDAST      = "dast"
	FindingCategorySecret    = "secret"
	FindingCategoryIaC       = "iac"
	FindingCategoryMisconfig = "misconfig"
	FindingCategoryContainer = "container"
	FindingCategoryLicense   = "license"
)

// ValidFindingStatus reports whether status is a valid lifecycle state for a ScanFinding.
func ValidFindingStatus(status string) bool {
	switch status {
	case FindingStatusOpen,
		FindingStatusTriaging,
		FindingStatusResolved,
		FindingStatusAcceptedRisk,
		FindingStatusFalsePositive:
		return true
	default:
		return false
	}
}

// ScanIngestMetadata carries CI/repository provenance supplied via CLI flags, HTTP query params,
// X-Siembox-* headers, or a JSON upload envelope.
type ScanIngestMetadata struct {
	Format      string `json:"format,omitempty"`
	Scanner     string `json:"scanner,omitempty"`
	Repo        string `json:"repo,omitempty"`
	Branch      string `json:"branch,omitempty"`
	CommitSHA   string `json:"commit_sha,omitempty"`
	PipelineID  string `json:"pipeline_id,omitempty"`
	Service     string `json:"service,omitempty"`
	Environment string `json:"environment,omitempty"`
	Target      string `json:"target,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
	Reconcile   *bool  `json:"reconcile,omitempty"`
	GateFailed  *bool  `json:"gate_failed,omitempty"`
}

// ScanRun records a single CI/CD or local security scanner execution.
type ScanRun struct {
	ID               string            `json:"id"`
	TenantID         string            `json:"tenant_id"`
	Timestamp        int64             `json:"timestamp"`
	Scanner          string            `json:"scanner"`
	Format           string            `json:"format"`
	Repo             string            `json:"repo,omitempty"`
	Branch           string            `json:"branch,omitempty"`
	CommitSHA        string            `json:"commit_sha,omitempty"`
	PipelineID       string            `json:"pipeline_id,omitempty"`
	Service          string            `json:"service,omitempty"`
	Environment      string            `json:"environment,omitempty"`
	Target           string            `json:"target,omitempty"`
	ImageDigest      string            `json:"image_digest,omitempty"`
	ArtifactType     string            `json:"artifact_type,omitempty"`
	TotalFindings    int               `json:"total_findings"`
	NewFindings      int               `json:"new_findings"`
	ResolvedFindings int               `json:"resolved_findings"`
	CriticalCount    int               `json:"critical_count"`
	HighCount        int               `json:"high_count"`
	MediumCount      int               `json:"medium_count"`
	LowCount         int               `json:"low_count"`
	SecretCount      int               `json:"secret_count"`
	GateFailed       bool              `json:"gate_failed"`
	Attrs            map[string]string `json:"attrs,omitempty"`
}

// ScanFinding represents a deduplicated code, dependency, container, IaC, or secret finding.
type ScanFinding struct {
	ID                 string            `json:"id"`
	TenantID           string            `json:"tenant_id"`
	Fingerprint        string            `json:"fingerprint"`
	LastScanID         string            `json:"last_scan_id,omitempty"`
	Scanner            string            `json:"scanner"`
	Category           string            `json:"category"`
	RuleID             string            `json:"rule_id"`
	Title              string            `json:"title"`
	Description        string            `json:"description,omitempty"`
	Severity           string            `json:"severity"`
	Status             string            `json:"status"`
	CVE                string            `json:"cve,omitempty"`
	CWE                string            `json:"cwe,omitempty"`
	OWASP              string            `json:"owasp,omitempty"`
	CVSSScore          float64           `json:"cvss_score,omitempty"`
	Package            string            `json:"package,omitempty"`
	InstalledVersion   string            `json:"installed_version,omitempty"`
	FixedVersion       string            `json:"fixed_version,omitempty"`
	PURL               string            `json:"purl,omitempty"`
	FilePath           string            `json:"file_path,omitempty"`
	StartLine          int               `json:"start_line,omitempty"`
	EndLine            int               `json:"end_line,omitempty"`
	CodeSnippet        string            `json:"code_snippet,omitempty"`
	SnippetStartLine   int               `json:"snippet_start_line,omitempty"`
	EndpointURL        string            `json:"endpoint_url,omitempty"`
	ResourceID         string            `json:"resource_id,omitempty"`
	Remediation        string            `json:"remediation,omitempty"`
	IncomingStatus     string            `json:"-"`
	Repo               string            `json:"repo,omitempty"`
	Branch             string            `json:"branch,omitempty"`
	CommitSHA          string            `json:"commit_sha,omitempty"`
	Service            string            `json:"service,omitempty"`
	Environment        string            `json:"environment,omitempty"`
	Target             string            `json:"target,omitempty"`
	ImageDigest        string            `json:"image_digest,omitempty"`
	Occurrences        int64             `json:"occurrences"`
	FirstSeenTS        int64             `json:"first_seen_ts"`
	LastSeenTS         int64             `json:"last_seen_ts"`
	ResolvedAt         int64             `json:"resolved_at,omitempty"`
	RuntimeExposed     bool              `json:"runtime_exposed,omitempty"`
	RuntimeSignalCount int               `json:"runtime_signal_count,omitempty"`
	Attrs              map[string]string `json:"attrs,omitempty"`
}

// FindingFilter scopes deduplicated ScanFinding queries.
type FindingFilter struct {
	Status        string `json:"status,omitempty"`
	Severity      string `json:"severity,omitempty"`
	Scanner       string `json:"scanner,omitempty"`
	Category      string `json:"category,omitempty"`
	Repo          string `json:"repo,omitempty"`
	Branch        string `json:"branch,omitempty"`
	Service       string `json:"service,omitempty"`
	Search        string `json:"search,omitempty"`
	MinTS         int64  `json:"min_ts,omitempty"`
	MaxTS         int64  `json:"max_ts,omitempty"`
	ActiveOverlap bool   `json:"-"`
	Offset        int    `json:"offset,omitempty"`
	Limit         int    `json:"limit,omitempty"`
}

// ScanSummary aggregates workspace vulnerability & secret posture across scanners and repositories.
type ScanSummary struct {
	TenantID            string            `json:"tenant_id"`
	BranchScope         string            `json:"branch_scope,omitempty"`
	Branches            []string          `json:"branches,omitempty"`
	DefaultBranches     map[string]string `json:"default_branches,omitempty"`
	OpenFindings        int               `json:"open_findings"`
	CriticalOpen        int            `json:"critical_open"`
	HighOpen            int            `json:"high_open"`
	MediumOpen          int            `json:"medium_open"`
	LowOpen             int            `json:"low_open"`
	SecretsOpen         int            `json:"secrets_open"`
	FixableOpen         int            `json:"fixable_open"`
	ResolvedTotal       int            `json:"resolved_total"`
	ReposMonitored      int            `json:"repos_monitored"`
	RuntimeExposedCount int            `json:"runtime_exposed_count"`
	ByScanner           map[string]int `json:"by_scanner"`
	ByCategory          map[string]int `json:"by_category"`
	OpenByService       map[string]int `json:"open_by_service,omitempty"`
	RecentRuns          []ScanRun      `json:"recent_runs"`
}

// ScanIngestResult reports the persisted outcome of ingesting and reconciling a scan report.
type ScanIngestResult struct {
	Run      ScanRun       `json:"run"`
	Findings []ScanFinding `json:"findings,omitempty"`
}
