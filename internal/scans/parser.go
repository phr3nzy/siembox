package scans

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	FormatAuto     = "auto"
	FormatSARIF    = "sarif"
	FormatTrivy    = "trivy"
	FormatSemgrep  = "semgrep"
	FormatGitleaks = "gitleaks"
	FormatNuclei   = "nuclei"
	FormatZAP      = "zap"
	FormatCheckov  = "checkov"
	FormatProwler  = "prowler"
	FormatASFF     = "asff"
)

// ParsedScan holds normalized metadata and deduplicatable findings extracted from a scanner report.
type ParsedScan struct {
	Run                model.ScanRun
	Findings           []model.ScanFinding
	Reconcile          bool
	GateFailedOverride *bool
}

type uploadEnvelope struct {
	Format      string                       `json:"format"`
	Scanner     string                       `json:"scanner"`
	Repo        string                       `json:"repo"`
	Branch      string                       `json:"branch"`
	CommitSHA   string                       `json:"commit_sha"`
	PipelineID  string                       `json:"pipeline_id"`
	Service     string                       `json:"service"`
	Environment string                       `json:"environment"`
	Target      string                       `json:"target"`
	ImageDigest string                       `json:"image_digest"`
	Reconcile   *bool                        `json:"reconcile"`
	GateFailed  *bool                        `json:"gate_failed"`
	Snippets    map[string]SnippetAttachment `json:"snippets,omitempty"`
	Report      json.RawMessage              `json:"report"`
}

// Parse decodes a SARIF 2.1.0, Trivy, Semgrep, Gitleaks, Nuclei, OWASP ZAP, Checkov,
// Prowler, or AWS Security Hub ASFF payload (or a JSON upload envelope wrapping one)
// into a normalized ParsedScan.
func Parse(meta model.ScanIngestMetadata, rawPayload []byte, now time.Time) (*ParsedScan, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	trimmed := bytes.TrimSpace(rawPayload)
	if len(trimmed) == 0 {
		return nil, errors.New("scans: empty scan report payload")
	}

	var envSnippets map[string]SnippetAttachment

	// Unwrap optional JSON upload envelope if top-level object carries a non-empty "report" field.
	if trimmed[0] == '{' {
		var env uploadEnvelope
		if err := json.Unmarshal(trimmed, &env); err == nil && len(bytes.TrimSpace(env.Report)) > 0 {
			mergeMetaFromEnvelope(&meta, env)
			envSnippets = env.Snippets
			inner := bytes.TrimSpace(env.Report)
			// Handle string-encoded JSON inside "report"
			if len(inner) >= 2 && inner[0] == '"' {
				var innerStr string
				if sErr := json.Unmarshal(inner, &innerStr); sErr == nil {
					inner = bytes.TrimSpace([]byte(innerStr))
				}
			}
			trimmed = inner
		}
	}

	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		// Null report (e.g., Gitleaks empty output when no findings)
		if strings.EqualFold(meta.Format, FormatGitleaks) || strings.EqualFold(meta.Scanner, FormatGitleaks) {
			trimmed = []byte("[]")
		} else {
			return nil, errors.New("scans: empty report content")
		}
	}

	format := strings.ToLower(strings.TrimSpace(meta.Format))
	var (
		parser ScanParser
		ok     bool
	)
	if format == "" || format == FormatAuto {
		parser, ok = detectScanParser(trimmed, meta.Scanner)
		if !ok {
			return nil, fmt.Errorf("scans: unable to auto-detect report format (supported: %s)", strings.Join(SupportedFormats(), "|"))
		}
		format = parser.Name()
	} else {
		parser, ok = findScanParserByName(format)
		if !ok {
			return nil, fmt.Errorf("scans: unsupported scan format %q (expected auto or one of %s)", format, strings.Join(SupportedFormats(), ", "))
		}
		format = parser.Name()
	}

	reconcile := parser.DefaultReconcile()
	if meta.Reconcile != nil {
		reconcile = *meta.Reconcile
	}

	run, findings, err := parser.Parse(meta, trimmed, now)
	if err != nil {
		return nil, err
	}

	run.Format = format
	if run.Scanner == "" {
		run.Scanner = format
	}
	run.Scanner = normalizeScannerName(run.Scanner)
	run.Repo = normalizeRepoSlug(firstNonEmpty(meta.Repo, run.Repo))
	run.Branch = firstNonEmpty(meta.Branch, run.Branch)
	run.CommitSHA = firstNonEmpty(meta.CommitSHA, run.CommitSHA)
	run.PipelineID = firstNonEmpty(meta.PipelineID, run.PipelineID)
	run.Service = firstNonEmpty(meta.Service, run.Service)
	run.Environment = firstNonEmpty(meta.Environment, run.Environment)
	run.Target = firstNonEmpty(meta.Target, run.Target, "repo")
	run.ImageDigest = firstNonEmpty(meta.ImageDigest, run.ImageDigest)
	if run.ArtifactType == "" {
		if run.ImageDigest != "" {
			run.ArtifactType = "container"
		} else {
			run.ArtifactType = "repo"
		}
	}
	if run.Timestamp <= 0 {
		run.Timestamp = now.UnixNano()
	}

	// Finalize per-finding metadata, merge envelope snippets, redact all snippets, & build fingerprints.
	critOrSecret := false
	for i := range findings {
		f := &findings[i]
		f.Scanner = run.Scanner
		f.Repo = firstNonEmpty(f.Repo, run.Repo)
		f.Branch = firstNonEmpty(f.Branch, run.Branch)
		f.CommitSHA = firstNonEmpty(f.CommitSHA, run.CommitSHA)
		f.Service = firstNonEmpty(f.Service, run.Service, inferMonorepoService(f.FilePath))
		f.Environment = firstNonEmpty(f.Environment, run.Environment)
		f.Target = firstNonEmpty(f.Target, run.Target)
		f.ImageDigest = firstNonEmpty(f.ImageDigest, run.ImageDigest)
		if f.Fingerprint == "" {
			isContainer := f.ImageDigest != "" || run.ArtifactType == "container"
			f.Fingerprint = buildFingerprint(
				f.Scanner, f.Category, f.RuleID, f.Repo, f.Branch,
				scopedTargetForFingerprint(f.Repo, isContainer || f.FilePath == "", f.Target),
				f.FilePath, f.Package, f.CVE, strconv.Itoa(f.StartLine), strconv.Itoa(f.EndLine),
			)
		}
		if f.CodeSnippet == "" && len(envSnippets) > 0 {
			if att, ok := envSnippets[f.Fingerprint]; ok && att.CodeSnippet != "" {
				f.CodeSnippet = att.CodeSnippet
				f.SnippetStartLine = att.SnippetStartLine
			} else if f.FilePath != "" && f.StartLine > 0 {
				locKey := strings.TrimPrefix(strings.ReplaceAll(f.FilePath, "\\", "/"), "./") + ":" + strconv.Itoa(f.StartLine)
				if att, ok := envSnippets[locKey]; ok && att.CodeSnippet != "" {
					f.CodeSnippet = att.CodeSnippet
					f.SnippetStartLine = att.SnippetStartLine
				}
			}
		}
		if f.CodeSnippet != "" {
			f.CodeSnippet = RedactCodeSnippet(f.CodeSnippet, 1024)
			if f.SnippetStartLine <= 0 && f.StartLine > 0 {
				f.SnippetStartLine = f.StartLine
			}
		}
		if f.IncomingStatus != model.FindingStatusResolved && f.IncomingStatus != model.FindingStatusFalsePositive {
			if f.Severity == "critical" || f.Category == model.FindingCategorySecret {
				critOrSecret = true
			}
		}
	}

	if meta.GateFailed != nil {
		run.GateFailed = *meta.GateFailed
	} else if critOrSecret {
		run.GateFailed = true
	}

	return &ParsedScan{
		Run:                run,
		Findings:           findings,
		Reconcile:          reconcile,
		GateFailedOverride: meta.GateFailed,
	}, nil
}

func mergeMetaFromEnvelope(dst *model.ScanIngestMetadata, env uploadEnvelope) {
	if dst.Format == "" || strings.EqualFold(dst.Format, FormatAuto) {
		dst.Format = env.Format
	}
	if dst.Scanner == "" {
		dst.Scanner = env.Scanner
	}
	if dst.Repo == "" {
		dst.Repo = env.Repo
	}
	if dst.Branch == "" {
		dst.Branch = env.Branch
	}
	if dst.CommitSHA == "" {
		dst.CommitSHA = env.CommitSHA
	}
	if dst.PipelineID == "" {
		dst.PipelineID = env.PipelineID
	}
	if dst.Service == "" {
		dst.Service = env.Service
	}
	if dst.Environment == "" {
		dst.Environment = env.Environment
	}
	if dst.Target == "" {
		dst.Target = env.Target
	}
	if dst.ImageDigest == "" {
		dst.ImageDigest = env.ImageDigest
	}
	if dst.Reconcile == nil && env.Reconcile != nil {
		dst.Reconcile = env.Reconcile
	}
	if dst.GateFailed == nil && env.GateFailed != nil {
		dst.GateFailed = env.GateFailed
	}
}

func hasKeyFold(m map[string]json.RawMessage, target string) bool {
	_, ok := getKeyFold(m, target)
	return ok
}

func getKeyFold(m map[string]json.RawMessage, target string) (json.RawMessage, bool) {
	if v, ok := m[target]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, target) {
			return v, true
		}
	}
	return nil, false
}

// --- 1. Native Trivy JSON Parser (vuln, misconfig, secret, license) ---

type trivyReport struct {
	ArtifactID   string        `json:"ArtifactID"`
	ArtifactName string        `json:"ArtifactName"`
	ArtifactType string        `json:"ArtifactType"`
	Metadata     trivyMetadata `json:"Metadata"`
	Results      []trivyResult `json:"Results"`
}

type trivyMetadata struct {
	RepoURL string `json:"RepoURL"`
	Branch  string `json:"Branch"`
	Commit  string `json:"Commit"`
}

type trivyResult struct {
	Target            string               `json:"Target"`
	Class             string               `json:"Class"`
	Type              string               `json:"Type"`
	Vulnerabilities   []trivyVuln          `json:"Vulnerabilities"`
	Misconfigurations []trivyMisconfig     `json:"Misconfigurations"`
	Secrets           []trivySecret        `json:"Secrets"`
	Licenses          []trivyLicenseResult `json:"Licenses"`
}

type trivyVuln struct {
	VulnerabilityID  string                     `json:"VulnerabilityID"`
	PkgName          string                     `json:"PkgName"`
	InstalledVersion string                     `json:"InstalledVersion"`
	FixedVersion     string                     `json:"FixedVersion"`
	Severity         string                     `json:"Severity"`
	Title            string                     `json:"Title"`
	Description      string                     `json:"Description"`
	CweIDs           []string                   `json:"CweIDs"`
	CVSS             map[string]trivyCVSSSource `json:"CVSS"`
	PkgIdentifier    struct {
		PURL string `json:"PURL"`
	} `json:"PkgIdentifier"`
}

type trivyCVSSSource struct {
	V3Score float64 `json:"V3Score"`
	V2Score float64 `json:"V2Score"`
}

type trivyMisconfig struct {
	ID            string `json:"ID"`
	AVDID         string `json:"AVDID"`
	Type          string `json:"Type"`
	Title         string `json:"Title"`
	Description   string `json:"Description"`
	Message       string `json:"Message"`
	Resolution    string `json:"Resolution"`
	Severity      string `json:"Severity"`
	CauseMetadata struct {
		Resource  string `json:"Resource"`
		StartLine int    `json:"StartLine"`
		EndLine   int    `json:"EndLine"`
		Code      struct {
			Lines []struct {
				Number  int    `json:"Number"`
				Content string `json:"Content"`
			} `json:"Lines"`
		} `json:"Code"`
	} `json:"CauseMetadata"`
}

type trivySecret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
	Offset    int    `json:"Offset"`
	Match     string `json:"Match"`
}

type trivyLicenseResult struct {
	Severity string `json:"Severity"`
	Category string `json:"Category"`
	PkgName  string `json:"PkgName"`
	FilePath string `json:"FilePath"`
	Name     string `json:"Name"`
}

func normalizeContainerImageTarget(rawTarget string, isImage bool) (cleanTarget string, embeddedDigest string) {
	t := strings.TrimSpace(rawTarget)
	if t == "" || t == "." {
		return "repo", ""
	}
	if idx := strings.Index(t, "@sha256:"); idx >= 0 {
		embeddedDigest = t[idx+1:]
		t = t[:idx]
		isImage = true
	}
	if isImage {
		lastSlash := strings.LastIndexByte(t, '/')
		if colon := strings.LastIndexByte(t, ':'); colon > lastSlash {
			t = t[:colon]
		}
	}
	if t == "" {
		t = "repo"
	}
	return t, embeddedDigest
}

func parseTrivy(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var doc trivyReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse trivy json: %w", err)
	}

	isImage := strings.EqualFold(doc.ArtifactType, "container_image")
	target, embeddedDigest := normalizeContainerImageTarget(doc.ArtifactName, isImage)
	imgDigest := embeddedDigest
	if isImage && strings.HasPrefix(doc.ArtifactID, "sha256:") {
		imgDigest = doc.ArtifactID
	}

	artifactType := "filesystem"
	if isImage || imgDigest != "" {
		artifactType = "container"
	} else if strings.EqualFold(doc.ArtifactType, "repository") {
		artifactType = "repo"
	}

	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "trivy"),
		Format:       FormatTrivy,
		ArtifactType: artifactType,
		Repo:         normalizeRepoSlug(doc.Metadata.RepoURL),
		Branch:       strings.TrimSpace(doc.Metadata.Branch),
		CommitSHA:    strings.TrimSpace(doc.Metadata.Commit),
		Target:       target,
		ImageDigest:  imgDigest,
	}

	effRepo := normalizeRepoSlug(firstNonEmpty(meta.Repo, run.Repo))
	effBranch := firstNonEmpty(meta.Branch, run.Branch)
	effTarget := firstNonEmpty(meta.Target, run.Target)
	fpTarget := scopedTargetForFingerprint(effRepo, isImage || imgDigest != "", effTarget)
	var out []model.ScanFinding

	for _, res := range doc.Results {
		fileTarget := strings.TrimSpace(res.Target)

		for _, v := range res.Vulnerabilities {
			cat := model.FindingCategorySCA
			if isImage || strings.EqualFold(res.Class, "os-pkgs") {
				cat = model.FindingCategoryContainer
			}
			var maxCVSS float64
			for _, src := range v.CVSS {
				if src.V3Score > maxCVSS {
					maxCVSS = src.V3Score
				} else if src.V2Score > maxCVSS {
					maxCVSS = src.V2Score
				}
			}
			cwe := ""
			if len(v.CweIDs) > 0 {
				cwe = v.CweIDs[0]
			}
			cve := ""
			if strings.HasPrefix(strings.ToUpper(v.VulnerabilityID), "CVE-") {
				cve = strings.ToUpper(v.VulnerabilityID)
			}
			title := strings.TrimSpace(v.Title)
			if title == "" {
				title = fmt.Sprintf("%s in %s %s", v.VulnerabilityID, v.PkgName, v.InstalledVersion)
			}
			fp := buildFingerprint(
				"trivy", cat, v.VulnerabilityID,
				effRepo, effBranch, fpTarget,
				fileTarget, v.PkgName, v.InstalledVersion,
			)
			out = append(out, model.ScanFinding{
				Fingerprint:      fp,
				Scanner:          "trivy",
				Category:         cat,
				RuleID:           v.VulnerabilityID,
				Title:            truncateText(title, 280),
				Description:      truncateText(strings.TrimSpace(v.Description), 1200),
				Severity:         normalizeSeverity(v.Severity, maxCVSS),
				CVE:              cve,
				CWE:              cwe,
				CVSSScore:        maxCVSS,
				Package:          v.PkgName,
				InstalledVersion: v.InstalledVersion,
				FixedVersion:     v.FixedVersion,
				PURL:             v.PkgIdentifier.PURL,
				FilePath:         fileTarget,
			})
		}

		for _, m := range res.Misconfigurations {
			ruleID := firstNonEmpty(m.AVDID, m.ID)
			title := firstNonEmpty(m.Title, m.Message, ruleID)
			desc := strings.TrimSpace(m.Message)
			if m.Resolution != "" {
				desc = strings.TrimSpace(desc + " Remediation: " + m.Resolution)
			}
			var snippetLines []string
			snipStart := m.CauseMetadata.StartLine
			for idx, ln := range m.CauseMetadata.Code.Lines {
				if idx == 0 && ln.Number > 0 {
					snipStart = ln.Number
				}
				snippetLines = append(snippetLines, ln.Content)
			}
			snippet := RedactCodeSnippet(strings.Join(snippetLines, "\n"), 1024)
			fp := buildFingerprint(
				"trivy", model.FindingCategoryIaC, ruleID,
				effRepo, effBranch, fpTarget,
				fileTarget, strconv.Itoa(m.CauseMetadata.StartLine), strconv.Itoa(m.CauseMetadata.EndLine),
			)
			out = append(out, model.ScanFinding{
				Fingerprint:      fp,
				Scanner:          "trivy",
				Category:         model.FindingCategoryIaC,
				RuleID:           ruleID,
				Title:            truncateText(title, 280),
				Description:      truncateText(desc, 1200),
				Severity:         normalizeSeverity(m.Severity, 0),
				FilePath:         fileTarget,
				StartLine:        m.CauseMetadata.StartLine,
				EndLine:          m.CauseMetadata.EndLine,
				CodeSnippet:      snippet,
				SnippetStartLine: snipStart,
				ResourceID:       strings.TrimSpace(m.CauseMetadata.Resource),
				Remediation:      truncateText(strings.TrimSpace(m.Resolution), 1024),
			})
		}

		for _, s := range res.Secrets {
			ruleID := firstNonEmpty(s.RuleID, s.Category, "trivy-secret")
			title := firstNonEmpty(s.Title, "Exposed secret ("+ruleID+")")
			fp := buildFingerprint(
				"trivy", model.FindingCategorySecret, ruleID,
				effRepo, effBranch, fpTarget,
				fileTarget, strconv.Itoa(s.StartLine), strconv.Itoa(s.EndLine), strconv.Itoa(s.Offset),
			)
			out = append(out, model.ScanFinding{
				Fingerprint:      fp,
				Scanner:          "trivy",
				Category:         model.FindingCategorySecret,
				RuleID:           ruleID,
				Title:            truncateText(title, 280),
				Description:      fmt.Sprintf("Secret detected by Trivy rule %s in %s:%d (match redacted)", ruleID, fileTarget, s.StartLine),
				Severity:         normalizeSeverity(firstNonEmpty(s.Severity, "HIGH"), 0),
				FilePath:         fileTarget,
				StartLine:        s.StartLine,
				EndLine:          s.EndLine,
				CodeSnippet:      RedactCodeSnippet(redactSecretFromText(s.Match, ""), 1024),
				SnippetStartLine: s.StartLine,
			})
		}

		for _, lic := range res.Licenses {
			ruleID := "license:" + firstNonEmpty(lic.Name, "restricted")
			fp := buildFingerprint(
				"trivy", model.FindingCategoryLicense, ruleID,
				effRepo, effBranch, fpTarget,
				firstNonEmpty(lic.FilePath, fileTarget), lic.PkgName,
			)
			out = append(out, model.ScanFinding{
				Fingerprint: fp,
				Scanner:     "trivy",
				Category:    model.FindingCategoryLicense,
				RuleID:      ruleID,
				Title:       fmt.Sprintf("Restricted license %s in %s", lic.Name, firstNonEmpty(lic.PkgName, fileTarget)),
				Description: fmt.Sprintf("Category: %s", lic.Category),
				Severity:    normalizeSeverity(lic.Severity, 0),
				Package:     lic.PkgName,
				FilePath:    firstNonEmpty(lic.FilePath, fileTarget),
			})
		}
	}

	return run, out, nil
}

// --- 2. Native Semgrep JSON Parser ---

type semgrepReport struct {
	Version string          `json:"version"`
	Results []semgrepResult `json:"results"`
}

type semgrepResult struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
		Col  int `json:"col"`
	} `json:"start"`
	End struct {
		Line int `json:"line"`
		Col  int `json:"col"`
	} `json:"end"`
	Extra struct {
		Message     string          `json:"message"`
		Severity    string          `json:"severity"`
		Fingerprint string          `json:"fingerprint"`
		Lines       string          `json:"lines"`
		Fix         string          `json:"fix"`
		Metadata    semgrepMetadata `json:"metadata"`
	} `json:"extra"`
}

type semgrepMetadata struct {
	CWE        any    `json:"cwe"`
	OWASP      any    `json:"owasp"`
	Impact     string `json:"impact"`
	Likelihood string `json:"likelihood"`
	Category   string `json:"category"`
	Fix        string `json:"fix"`
}

func parseSemgrep(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var doc semgrepReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse semgrep json: %w", err)
	}

	run := model.ScanRun{
		Timestamp: now.UnixNano(),
		Scanner:   firstNonEmpty(meta.Scanner, "semgrep"),
		Format:    FormatSemgrep,
		Target:    firstNonEmpty(meta.Target, "repo"),
	}

	effRepo := normalizeRepoSlug(firstNonEmpty(meta.Repo, run.Repo))
	effBranch := firstNonEmpty(meta.Branch, run.Branch)
	fpTarget := scopedTargetForFingerprint(effRepo, false, firstNonEmpty(meta.Target, run.Target))

	out := make([]model.ScanFinding, 0, len(doc.Results))
	for _, r := range doc.Results {
		sev := mapSemgrepSeverity(r.Extra.Severity, r.Extra.Metadata.Impact, r.Extra.Metadata.Likelihood)
		cwe := extractCodePrefix(anyToStringSlice(r.Extra.Metadata.CWE), "CWE-")
		owasp := firstSliceItem(anyToStringSlice(r.Extra.Metadata.OWASP))

		cat := model.FindingCategorySAST
		checkLower := strings.ToLower(r.CheckID)
		if strings.Contains(checkLower, "docker") || strings.Contains(checkLower, "terraform") || strings.Contains(checkLower, "kubernetes") {
			cat = model.FindingCategoryIaC
		} else if strings.Contains(checkLower, "secret") || strings.Contains(checkLower, "hardcoded") {
			cat = model.FindingCategorySecret
		}

		// Semgrep OSS without login emits literal "requires login" for extra.fingerprint — never use it!
		rawFP := strings.TrimSpace(r.Extra.Fingerprint)
		var fp string
		if rawFP != "" && !strings.EqualFold(rawFP, "requires login") {
			fp = buildFingerprint(
				"semgrep", cat, r.CheckID,
				effRepo, effBranch, fpTarget,
				rawFP,
			)
		} else {
			fp = buildFingerprint(
				"semgrep", cat, r.CheckID,
				effRepo, effBranch, fpTarget,
				r.Path,
				strconv.Itoa(r.Start.Line),
				strconv.Itoa(r.End.Line),
				strconv.Itoa(r.Start.Col),
				strconv.Itoa(r.End.Col),
			)
		}

		msg := strings.TrimSpace(r.Extra.Message)
		title := shortRuleTitle(r.CheckID, msg)
		if cat == model.FindingCategorySecret {
			msg = maskInlineSecretAssignments(msg)
			title = maskInlineSecretAssignments(title)
		}

		snippet := ""
		snipStart := 0
		rawLines := strings.TrimSpace(r.Extra.Lines)
		if rawLines != "" && !strings.EqualFold(rawLines, "requires login") {
			snippet = RedactCodeSnippet(r.Extra.Lines, 1024)
			snipStart = r.Start.Line
		}
		remediation := truncateText(firstNonEmpty(r.Extra.Fix, r.Extra.Metadata.Fix), 1024)

		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          "semgrep",
			Category:         cat,
			RuleID:           r.CheckID,
			Title:            truncateText(title, 280),
			Description:      truncateText(msg, 1200),
			Severity:         sev,
			CWE:              cwe,
			OWASP:            owasp,
			FilePath:         r.Path,
			StartLine:        r.Start.Line,
			EndLine:          r.End.Line,
			CodeSnippet:      snippet,
			SnippetStartLine: snipStart,
			Remediation:      remediation,
		})
	}

	return run, out, nil
}

func mapSemgrepSeverity(sev, impact, likelihood string) string {
	s := strings.ToUpper(strings.TrimSpace(sev))
	imp := strings.ToUpper(strings.TrimSpace(impact))
	lik := strings.ToUpper(strings.TrimSpace(likelihood))
	switch s {
	case "CRITICAL":
		return "critical"
	case "ERROR":
		if imp == "HIGH" && (lik == "HIGH" || lik == "MEDIUM") {
			return "critical"
		}
		return "high"
	case "WARNING", "WARN":
		if imp == "HIGH" {
			return "high"
		}
		return "medium"
	default:
		return "low"
	}
}

// --- 3. Native Gitleaks JSON Parser (with strict secret redaction) ---

type gitleaksFinding struct {
	RuleID      string  `json:"RuleID"`
	Description string  `json:"Description"`
	StartLine   int     `json:"StartLine"`
	EndLine     int     `json:"EndLine"`
	StartColumn int     `json:"StartColumn"`
	EndColumn   int     `json:"EndColumn"`
	Match       string  `json:"Match"`
	Secret      string  `json:"Secret"`
	File        string  `json:"File"`
	Commit      string  `json:"Commit"`
	Entropy     float64 `json:"Entropy"`
	Author      string  `json:"Author"`
	Fingerprint string  `json:"Fingerprint"`
}

func parseGitleaks(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var items []gitleaksFinding
	if err := json.Unmarshal(raw, &items); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse gitleaks json: %w", err)
	}

	run := model.ScanRun{
		Timestamp: now.UnixNano(),
		Scanner:   firstNonEmpty(meta.Scanner, "gitleaks"),
		Format:    FormatGitleaks,
		Target:    firstNonEmpty(meta.Target, "repo"),
	}

	effRepo := normalizeRepoSlug(firstNonEmpty(meta.Repo, run.Repo))
	effBranch := firstNonEmpty(meta.Branch, run.Branch)
	fpTarget := scopedTargetForFingerprint(effRepo, false, firstNonEmpty(meta.Target, run.Target))

	out := make([]model.ScanFinding, 0, len(items))
	for _, it := range items {
		ruleID := firstNonEmpty(it.RuleID, "hardcoded-secret")
		if run.CommitSHA == "" && it.Commit != "" {
			run.CommitSHA = it.Commit
		}

		safeMatch := redactSecretFromText(it.Match, it.Secret)
		desc := strings.TrimSpace(it.Description)
		desc = redactSecretFromText(desc, it.Secret)
		if safeMatch != "" {
			desc = strings.TrimSpace(desc + " Match: " + safeMatch)
		}

		sev := "high"
		rl := strings.ToLower(ruleID)
		if strings.Contains(rl, "private-key") || strings.Contains(rl, "aws") || strings.Contains(rl, "stripe") || strings.Contains(rl, "gcp") || strings.Contains(rl, "github") {
			sev = "critical"
		}

		rawFP := strings.TrimSpace(it.Fingerprint)
		if rawFP == "" {
			rawFP = fmt.Sprintf("%s:%s:%d:%d", it.File, ruleID, it.StartLine, it.StartColumn)
		}
		fp := buildFingerprint(
			"gitleaks", model.FindingCategorySecret, ruleID,
			effRepo, effBranch, fpTarget,
			rawFP,
		)

		title := firstNonEmpty(it.Description, fmt.Sprintf("Hardcoded secret (%s)", ruleID))
		title = redactSecretFromText(title, it.Secret)

		var attrs map[string]string
		if it.Author != "" {
			attrs = map[string]string{"git.author": it.Author}
		}

		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          "gitleaks",
			Category:         model.FindingCategorySecret,
			RuleID:           ruleID,
			Title:            truncateText(title, 280),
			Description:      truncateText(desc, 1200),
			Severity:         sev,
			CWE:              "CWE-798",
			FilePath:         it.File,
			StartLine:        it.StartLine,
			EndLine:          it.EndLine,
			CodeSnippet:      RedactCodeSnippet(safeMatch, 1024),
			SnippetStartLine: it.StartLine,
			CommitSHA:        it.Commit,
			Attrs:            attrs,
		})
	}

	return run, out, nil
}

// --- 4. SARIF 2.1.0 Universal Parser ---

type sarifLog struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver     sarifComponent   `json:"driver"`
		Extensions []sarifComponent `json:"extensions"`
	} `json:"tool"`
	VersionControlProvenance []struct {
		RepositoryURI string `json:"repositoryUri"`
		RevisionID    string `json:"revisionId"`
		Branch        string `json:"branch"`
	} `json:"versionControlProvenance"`
	Results []sarifResult `json:"results"`
}

type sarifComponent struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	ShortDescription sarifText `json:"shortDescription"`
	FullDescription  sarifText `json:"fullDescription"`
	Help             sarifText `json:"help"`
	DefaultConfig    struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties struct {
		Tags             []string `json:"tags"`
		SecuritySeverity string   `json:"security-severity"`
	} `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Fingerprints        map[string]string `json:"fingerprints"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Locations           []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine   int       `json:"startLine"`
				EndLine     int       `json:"endLine"`
				StartColumn int       `json:"startColumn"`
				EndColumn   int       `json:"endColumn"`
				Snippet     sarifText `json:"snippet"`
			} `json:"region"`
			ContextRegion struct {
				StartLine int       `json:"startLine"`
				EndLine   int       `json:"endLine"`
				Snippet   sarifText `json:"snippet"`
			} `json:"contextRegion"`
		} `json:"physicalLocation"`
	} `json:"locations"`
}

func deterministicSARIFFingerprintSeed(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		cleanV := strings.TrimSpace(v)
		if cleanV != "" && !strings.EqualFold(cleanV, "requires login") {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(0x1f)
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strings.TrimSpace(m[k]))
	}
	return b.String()
}

func parseSARIF(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse sarif json: %w", err)
	}

	run := model.ScanRun{
		Timestamp: now.UnixNano(),
		Format:    FormatSARIF,
		Target:    firstNonEmpty(meta.Target, "repo"),
	}

	var out []model.ScanFinding

	for _, sr := range doc.Runs {
		toolName := normalizeScannerName(firstNonEmpty(meta.Scanner, sr.Tool.Driver.Name, "sarif"))
		if run.Scanner == "" {
			run.Scanner = toolName
		}
		if len(sr.VersionControlProvenance) > 0 {
			vcs := sr.VersionControlProvenance[0]
			if run.Repo == "" {
				run.Repo = normalizeRepoSlug(vcs.RepositoryURI)
			}
			if run.Branch == "" {
				run.Branch = strings.TrimSpace(vcs.Branch)
			}
			if run.CommitSHA == "" {
				run.CommitSHA = strings.TrimSpace(vcs.RevisionID)
			}
		}

		effRepo := normalizeRepoSlug(firstNonEmpty(meta.Repo, run.Repo))
		effBranch := firstNonEmpty(meta.Branch, run.Branch)
		effTarget := firstNonEmpty(meta.Target, run.Target)
		fpTarget := scopedTargetForFingerprint(effRepo, meta.ImageDigest != "" || strings.Contains(strings.ToLower(effTarget), "@sha256:"), effTarget)

		rulesByID := make(map[string]sarifRule, len(sr.Tool.Driver.Rules))
		for _, rl := range sr.Tool.Driver.Rules {
			rulesByID[rl.ID] = rl
		}
		for _, ext := range sr.Tool.Extensions {
			for _, rl := range ext.Rules {
				rulesByID[rl.ID] = rl
			}
		}

		for _, res := range sr.Results {
			ruleID := firstNonEmpty(res.RuleID, "sarif-finding")
			ruleDef := rulesByID[ruleID]

			var cvss float64
			if ruleDef.Properties.SecuritySeverity != "" {
				cvss, _ = strconv.ParseFloat(strings.TrimSpace(ruleDef.Properties.SecuritySeverity), 64)
			}
			lvl := firstNonEmpty(res.Level, ruleDef.DefaultConfig.Level)
			sev := mapSARIFSeverity(lvl, cvss)

			cwe := extractCodePrefix(ruleDef.Properties.Tags, "CWE-")
			cve := extractCodePrefix(ruleDef.Properties.Tags, "CVE-")
			if cve == "" && strings.HasPrefix(strings.ToUpper(ruleID), "CVE-") {
				cve = strings.ToUpper(ruleID)
			}

			cat := inferSARIFCategory(toolName, ruleID, ruleDef.Properties.Tags)

			var filePath string
			var startLine, endLine, startCol, endCol int
			var snippet string
			var snipStart int
			if len(res.Locations) > 0 {
				loc := res.Locations[0].PhysicalLocation
				filePath = strings.TrimPrefix(loc.ArtifactLocation.URI, "file://")
				startLine = loc.Region.StartLine
				endLine = loc.Region.EndLine
				startCol = loc.Region.StartColumn
				endCol = loc.Region.EndColumn
				if strings.TrimSpace(loc.ContextRegion.Snippet.Text) != "" {
					snippet = RedactCodeSnippet(loc.ContextRegion.Snippet.Text, 1024)
					snipStart = loc.ContextRegion.StartLine
				} else if strings.TrimSpace(loc.Region.Snippet.Text) != "" {
					snippet = RedactCodeSnippet(loc.Region.Snippet.Text, 1024)
					snipStart = loc.Region.StartLine
				}
			}

			msg := strings.TrimSpace(res.Message.Text)
			title := firstNonEmpty(strings.TrimSpace(ruleDef.ShortDescription.Text), msg, ruleID)
			desc := firstNonEmpty(msg, strings.TrimSpace(ruleDef.FullDescription.Text), strings.TrimSpace(ruleDef.Help.Text))
			if cat == model.FindingCategorySecret {
				// Mask high-entropy assignment values inside SARIF messages from secret scanners
				desc = maskInlineSecretAssignments(desc)
				title = maskInlineSecretAssignments(title)
			}

			fpSeed := deterministicSARIFFingerprintSeed(res.PartialFingerprints)
			if fpSeed == "" {
				fpSeed = deterministicSARIFFingerprintSeed(res.Fingerprints)
			}
			var fp string
			if fpSeed != "" {
				fp = buildFingerprint(
					toolName, cat, ruleID,
					effRepo, effBranch, fpTarget,
					fpSeed,
				)
			} else {
				fp = buildFingerprint(
					toolName, cat, ruleID,
					effRepo, effBranch, fpTarget,
					filePath,
					strconv.Itoa(startLine),
					strconv.Itoa(endLine),
					strconv.Itoa(startCol),
					strconv.Itoa(endCol),
				)
			}

			out = append(out, model.ScanFinding{
				Fingerprint:      fp,
				Scanner:          toolName,
				Category:         cat,
				RuleID:           ruleID,
				Title:            truncateText(title, 280),
				Description:      truncateText(desc, 1200),
				Severity:         sev,
				CVE:              cve,
				CWE:              cwe,
				CVSSScore:        cvss,
				FilePath:         filePath,
				StartLine:        startLine,
				EndLine:          endLine,
				CodeSnippet:      snippet,
				SnippetStartLine: snipStart,
				Remediation:      truncateText(strings.TrimSpace(ruleDef.Help.Text), 1024),
			})
		}
	}

	if run.Scanner == "" {
		run.Scanner = firstNonEmpty(meta.Scanner, "sarif")
	}
	return run, out, nil
}

func mapSARIFSeverity(level string, cvss float64) string {
	if cvss >= 9.0 {
		return "critical"
	}
	if cvss >= 7.0 {
		return "high"
	}
	if cvss >= 4.0 {
		return "medium"
	}
	if cvss > 0 {
		return "low"
	}
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return "high"
	case "warning":
		return "medium"
	default:
		return "low"
	}
}

func inferSARIFCategory(toolName, ruleID string, tags []string) string {
	tl := strings.ToLower(toolName)
	rl := strings.ToLower(ruleID)
	switch {
	case strings.Contains(tl, "gitleaks") || strings.Contains(tl, "trufflehog") || strings.Contains(rl, "secret"):
		return model.FindingCategorySecret
	case strings.Contains(tl, "grype") || strings.HasPrefix(rl, "cve-") || strings.HasPrefix(rl, "ghsa-"):
		return model.FindingCategorySCA
	case strings.Contains(tl, "checkov") || strings.Contains(tl, "tfsec") || strings.HasPrefix(rl, "avd-"):
		return model.FindingCategoryIaC
	}
	for _, t := range tags {
		lt := strings.ToLower(t)
		if strings.Contains(lt, "secret") {
			return model.FindingCategorySecret
		}
		if strings.Contains(lt, "iac") || strings.Contains(lt, "misconfig") {
			return model.FindingCategoryIaC
		}
	}
	return model.FindingCategorySAST
}

// --- Shared Normalization & Secret Redaction Helpers ---

func normalizeScannerName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "trivy"):
		return "trivy"
	case strings.Contains(s, "semgrep"):
		return "semgrep"
	case strings.Contains(s, "gitleaks"):
		return "gitleaks"
	case strings.Contains(s, "codeql"):
		return "codeql"
	case strings.Contains(s, "grype"):
		return "grype"
	case strings.Contains(s, "checkov"):
		return "checkov"
	case strings.Contains(s, "nuclei"):
		return "nuclei"
	case strings.Contains(s, "zap"):
		return "zap"
	case strings.Contains(s, "prowler"):
		return "prowler"
	case strings.Contains(s, "security-hub") || strings.Contains(s, "securityhub") || s == "asff":
		return "aws-security-hub"
	case strings.Contains(s, "gcp-scc") || s == "gcp_scc":
		return "gcp-scc"
	case strings.Contains(s, "azure-defender") || s == "azure_defender":
		return "azure-defender"
	case strings.Contains(s, "trufflehog"):
		return "trufflehog"
	case strings.Contains(s, "osv"):
		return "osv-scanner"
	case strings.Contains(s, "kubescape"):
		return "kubescape"
	case strings.Contains(s, "kics"):
		return "kics"
	case strings.Contains(s, "snyk"):
		return "snyk"
	case strings.Contains(s, "wiz"):
		return "wiz"
	case strings.Contains(s, "sonar"):
		return "sonarqube"
	case strings.Contains(s, "tenable") || strings.Contains(s, "nessus"):
		return "tenable"
	case strings.Contains(s, "qualys"):
		return "qualys"
	case strings.Contains(s, "crowdstrike"):
		return "crowdstrike"
	case strings.Contains(s, "burp"):
		return "burp"
	case strings.Contains(s, "cyclonedx"):
		return "cyclonedx"
	case strings.Contains(s, "gitlab"):
		return "gitlab"
	case s == "":
		return "sarif"
	default:
		return strings.ReplaceAll(s, " ", "-")
	}
}

func normalizeRepoSlug(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimSuffix(s, ".git")
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
		if slash := strings.IndexByte(s, '/'); slash >= 0 {
			s = s[slash+1:]
		}
	} else if strings.HasPrefix(s, "git@") {
		if colon := strings.IndexByte(s, ':'); colon >= 0 {
			s = s[colon+1:]
		}
	}
	return strings.Trim(s, "/")
}

func normalizeSeverity(raw string, cvss float64) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL", "CRIT", "FATAL":
		return "critical"
	case "HIGH", "ERROR":
		return "high"
	case "MEDIUM", "WARNING", "WARN":
		return "medium"
	case "LOW", "INFO", "NOTE", "NEGLIGIBLE", "UNKNOWN":
		if cvss >= 9.0 {
			return "critical"
		}
		if cvss >= 7.0 {
			return "high"
		}
		return "low"
	}
	if cvss >= 9.0 {
		return "critical"
	}
	if cvss >= 7.0 {
		return "high"
	}
	if cvss >= 4.0 {
		return "medium"
	}
	return "low"
}

// scopedTargetForFingerprint drops target differentiation for source/repo files so
// separate scan targets (e.g. "fs" and "deploy-config") on the same repository file deduplicate
// cleanly while preserving target isolation for container images and DAST/cloud scans.
func scopedTargetForFingerprint(repo string, isContainer bool, target string) string {
	if repo != "" && !isContainer {
		return ""
	}
	return target
}

func buildFingerprint(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(strings.TrimSpace(p)))
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

func redactSecretFromText(text, secret string) string {
	cleanText := strings.TrimSpace(text)
	cleanSecret := strings.TrimSpace(secret)
	if cleanSecret != "" && !strings.EqualFold(cleanSecret, "REDACTED") {
		masked := maskSecretPreview(cleanSecret)
		cleanText = strings.ReplaceAll(cleanText, cleanSecret, masked)
	}
	return maskInlineSecretAssignments(cleanText)
}

func maskSecretPreview(secret string) string {
	if len(secret) <= 8 {
		return "REDACTED"
	}
	return secret[:4] + "****REDACTED"
}

func maskInlineSecretAssignments(text string) string {
	if text == "" {
		return ""
	}
	for _, sep := range []string{"=", ":"} {
		idx := strings.Index(text, sep)
		if idx > 0 && idx+1 < len(text) {
			rhs := strings.TrimSpace(text[idx+1:])
			unq := strings.Trim(rhs, `"'`)
			if len(unq) >= 16 && !strings.EqualFold(unq, "REDACTED") && !strings.Contains(unq, " ") && !strings.Contains(unq, "****REDACTED") {
				return text[:idx+1] + "REDACTED"
			}
		}
	}
	return text
}

func anyToStringSlice(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) != "" {
			return []string{strings.TrimSpace(x)}
		}
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, elem := range x {
			if s, ok := elem.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func extractCodePrefix(items []string, prefix string) string {
	upperPfx := strings.ToUpper(prefix)
	for _, it := range items {
		up := strings.ToUpper(strings.TrimSpace(it))
		if idx := strings.Index(up, upperPfx); idx >= 0 {
			rem := up[idx:]
			end := len(rem)
			for k := len(upperPfx); k < len(rem); k++ {
				ch := rem[k]
				if (ch < '0' || ch > '9') && ch != '-' {
					end = k
					break
				}
			}
			if end > len(upperPfx) {
				return rem[:end]
			}
		}
	}
	return ""
}

func firstSliceItem(items []string) string {
	if len(items) > 0 {
		return items[0]
	}
	return ""
}

func shortRuleTitle(checkID, msg string) string {
	if msg != "" {
		if dot := strings.Index(msg, ". "); dot > 0 && dot <= 140 {
			return msg[:dot]
		}
		if len(msg) <= 140 {
			return msg
		}
	}
	if idx := strings.LastIndexByte(checkID, '.'); idx >= 0 && idx+1 < len(checkID) {
		return checkID[idx+1:]
	}
	return checkID
}

func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-1] + "…"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// inferMonorepoService extracts the application/service directory from monorepo paths
// such as "apps/checkout-api/src/..." or "services/payments-api/..." when no explicit
// service name was passed at ingest time.
func inferMonorepoService(filePath string) string {
	p := strings.TrimSpace(strings.ReplaceAll(filePath, "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	for _, root := range []string{"apps/", "services/"} {
		if strings.HasPrefix(p, root) {
			rem := p[len(root):]
			if slash := strings.IndexByte(rem, '/'); slash > 0 {
				cand := strings.TrimSpace(rem[:slash])
				if cand != "" && cand != "node_modules" && cand != "shared" {
					return cand
				}
			}
		}
	}
	return ""
}
