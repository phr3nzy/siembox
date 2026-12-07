package scans

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phr3nzy/siembox/internal/model"
)

// SnippetAttachment carries optional bounded source context sent in a scan upload envelope.
type SnippetAttachment struct {
	CodeSnippet      string `json:"code_snippet"`
	SnippetStartLine int    `json:"snippet_start_line"`
}

var (
	rePEMClosed = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMOpen   = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*`)
	reAWSKeyID  = regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b`)
	reStripeKey = regexp.MustCompile(`\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)
	reGitHubTok = regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	reSlackTok  = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	reJWT            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reBearer         = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}`)
	reURICreds       = regexp.MustCompile(`\b([a-z][a-z0-9+.-]{1,20}://)([^:@/\s"']*:)([^@/\s"']{4,})@`)
	reSecretKVQuoted = regexp.MustCompile(`(?i)([A-Z0-9_.-]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY)[A-Z0-9_.-]*)(\s*[:=]\s*)(?:"([^"\n]{6,})"|'([^'\n]{6,})'|` + "`" + `([^` + "`" + `\n]{6,})` + "`" + `)`)
	reSecretKV       = regexp.MustCompile(`(?i)([A-Z0-9_.-]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY)[A-Z0-9_.-]*)(\s*[:=]\s*)(['"` + "`" + `]?)([^\s'"` + "`" + `,;}\])]{6,})(['"` + "`" + `]?)`)
	reAWSB64Lit      = regexp.MustCompile(`(['"` + "`" + `])([A-Za-z0-9+/]{40})(['"` + "`" + `])`)
	reHTMLTags       = regexp.MustCompile(`<[^>]+>`)
)

// RedactCodeSnippet strips credentials, tokens, private keys, and secret assignments from multi-line
// source excerpts and truncates cleanly on a UTF-8 rune boundary to at most maxBytes (default 1024).
func RedactCodeSnippet(raw string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 1024
	}
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.TrimRight(s, "\n\t ")
	if strings.TrimSpace(s) == "" {
		return ""
	}

	// Normalize escaped \n inside PEM strings too so inline PEM literals are caught cleanly.
	s = rePEMClosed.ReplaceAllString(s, "-----BEGIN PRIVATE KEY----- [REDACTED] -----END PRIVATE KEY-----")
	s = rePEMOpen.ReplaceAllString(s, "-----BEGIN PRIVATE KEY----- [REDACTED]")
	s = reAWSKeyID.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = reStripeKey.ReplaceAllString(s, "[REDACTED_STRIPE_KEY]")
	s = reGitHubTok.ReplaceAllString(s, "[REDACTED_GITHUB_TOKEN]")
	s = reSlackTok.ReplaceAllString(s, "[REDACTED_SLACK_TOKEN]")
	s = reJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	s = reBearer.ReplaceAllString(s, "$1 [REDACTED]")
	s = reURICreds.ReplaceAllStringFunc(s, func(match string) string {
		parts := reURICreds.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		if strings.Contains(parts[3], "REDACTED") {
			return match
		}
		return parts[1] + parts[2] + "[REDACTED]@"
	})
	s = reSecretKVQuoted.ReplaceAllStringFunc(s, func(match string) string {
		parts := reSecretKVQuoted.FindStringSubmatch(match)
		if len(parts) != 6 {
			return match
		}
		quote := `"`
		val := parts[3]
		if parts[4] != "" {
			quote = `'`
			val = parts[4]
		} else if parts[5] != "" {
			quote = "`"
			val = parts[5]
		}
		if strings.Contains(val, "REDACTED") {
			return match
		}
		lowerVal := strings.ToLower(strings.TrimSpace(val))
		if strings.HasPrefix(lowerVal, "process.env.") || strings.HasPrefix(lowerVal, "os.getenv") || strings.HasPrefix(lowerVal, "env.") {
			return match
		}
		return parts[1] + parts[2] + quote + "[REDACTED]" + quote
	})
	s = reSecretKV.ReplaceAllStringFunc(s, func(match string) string {
		parts := reSecretKV.FindStringSubmatch(match)
		if len(parts) != 6 {
			return match
		}
		val := parts[4]
		if strings.Contains(val, "REDACTED") {
			return match
		}
		// Skip obvious placeholder identifiers like process.env.SECRET or env.API_KEY
		lowerVal := strings.ToLower(val)
		if strings.HasPrefix(lowerVal, "process.env.") || strings.HasPrefix(lowerVal, "os.getenv") || strings.HasPrefix(lowerVal, "env.") {
			return match
		}
		return parts[1] + parts[2] + parts[3] + "[REDACTED]" + parts[5]
	})
	s = reAWSB64Lit.ReplaceAllStringFunc(s, func(match string) string {
		parts := reAWSB64Lit.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		val := parts[2]
		hasUpper, hasLower, hasDigit, hasSym := false, false, false, false
		for i := 0; i < len(val); i++ {
			c := val[i]
			switch {
			case c >= 'A' && c <= 'Z':
				hasUpper = true
			case c >= 'a' && c <= 'z':
				hasLower = true
			case c >= '0' && c <= '9':
				hasDigit = true
			case c == '/' || c == '+':
				hasSym = true
			}
		}
		if hasUpper && hasLower && hasDigit && hasSym {
			return parts[1] + "[REDACTED_SECRET]" + parts[3]
		}
		return match
	})

	if len(s) <= maxBytes {
		return s
	}
	// Truncate cleanly on a UTF-8 boundary, reserving 3 bytes for "…" if needed.
	limit := maxBytes - 3
	if limit < 1 {
		limit = maxBytes
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return strings.TrimRight(s[:limit], " \t") + "…"
}

func stripSimpleHTML(raw string) string {
	if raw == "" {
		return ""
	}
	s := reHTMLTags.ReplaceAllString(raw, " ")
	s = strings.Join(strings.Fields(s), " ")
	return strings.TrimSpace(s)
}

func parseJSONRecords(raw []byte) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, err
		}
		return arr, nil
	}
	// Try single JSON object first.
	if trimmed[0] == '{' {
		var probe json.RawMessage
		if err := json.Unmarshal(trimmed, &probe); err == nil {
			return []json.RawMessage{probe}, nil
		}
	}
	// Fallback to newline-delimited JSONL.
	var records []json.RawMessage
	sc := bufio.NewScanner(bytes.NewReader(trimmed))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		cp := make([]byte, len(line))
		copy(cp, line)
		records = append(records, json.RawMessage(cp))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

func hostFromURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

// --- 5. Nuclei JSON / JSONL Parser (DAST) ---

type nucleiRecord struct {
	TemplateID  string `json:"template-id"`
	Template    string `json:"template"`
	MatcherName string `json:"matcher-name"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	MatchedAt   string `json:"matched-at"`
	URL         string `json:"url"`
	IP          string `json:"ip"`
	CurlCommand string `json:"curl-command"`
	Info        struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Description    string `json:"description"`
		Remediation    string `json:"remediation"`
		Classification struct {
			CVEID     any     `json:"cve-id"`
			CWEID     any     `json:"cwe-id"`
			CVSSScore float64 `json:"cvss-score"`
		} `json:"classification"`
	} `json:"info"`
}

func parseNuclei(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	recs, err := parseJSONRecords(raw)
	if err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse nuclei json/jsonl: %w", err)
	}

	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "nuclei"),
		Format:       FormatNuclei,
		ArtifactType: "dast",
	}

	var firstHost string
	effEnv := firstNonEmpty(meta.Environment, run.Environment)
	out := make([]model.ScanFinding, 0, len(recs))

	for _, recRaw := range recs {
		var it nucleiRecord
		if err := json.Unmarshal(recRaw, &it); err != nil {
			return model.ScanRun{}, nil, fmt.Errorf("scans: parse nuclei item: %w", err)
		}
		if it.TemplateID == "" && it.MatchedAt == "" && it.Info.Name == "" {
			continue
		}
		endpoint := firstNonEmpty(it.MatchedAt, it.URL, it.Host)
		if firstHost == "" {
			firstHost = firstNonEmpty(it.Host, endpoint)
		}
		ruleID := firstNonEmpty(it.TemplateID, it.Template, "nuclei-finding")
		title := firstNonEmpty(it.Info.Name, ruleID)
		cve := extractCodePrefix(anyToStringSlice(it.Info.Classification.CVEID), "CVE-")
		cwe := extractCodePrefix(anyToStringSlice(it.Info.Classification.CWEID), "CWE-")
		sev := normalizeSeverity(it.Info.Severity, it.Info.Classification.CVSSScore)
		effTarget := firstNonEmpty(meta.Target, firstHost, "dast")

		attrs := map[string]string{}
		if h := hostFromURL(endpoint); h != "" {
			attrs["dast.host"] = h
		}
		if it.IP != "" {
			attrs["dast.ip"] = it.IP
		}
		if it.MatcherName != "" {
			attrs["dast.matcher"] = it.MatcherName
		}
		if it.CurlCommand != "" {
			attrs["curl_hint"] = RedactCodeSnippet(it.CurlCommand, 512)
		}
		if len(attrs) == 0 {
			attrs = nil
		}

		fp := buildFingerprint(
			"nuclei", model.FindingCategoryDAST, ruleID,
			effTarget, effEnv, endpoint, it.MatcherName,
		)

		out = append(out, model.ScanFinding{
			Fingerprint: fp,
			Scanner:     "nuclei",
			Category:    model.FindingCategoryDAST,
			RuleID:      ruleID,
			Title:       truncateText(title, 280),
			Description: truncateText(strings.TrimSpace(it.Info.Description), 1200),
			Severity:    sev,
			CVE:         cve,
			CWE:         cwe,
			CVSSScore:   it.Info.Classification.CVSSScore,
			EndpointURL: endpoint,
			Remediation: truncateText(strings.TrimSpace(it.Info.Remediation), 1024),
			Target:      effTarget,
			Attrs:       attrs,
		})
	}

	run.Target = firstNonEmpty(meta.Target, firstHost, "dast")
	return run, out, nil
}

// --- 6. OWASP ZAP JSON Parser (DAST) ---

type zapReport struct {
	Version string    `json:"@version"`
	Site    []zapSite `json:"site"`
}

type zapSite struct {
	Name   string     `json:"@name"`
	Host   string     `json:"@host"`
	Port   string     `json:"@port"`
	Alerts []zapAlert `json:"alerts"`
}

type zapAlert struct {
	PluginID  string        `json:"pluginid"`
	AlertRef  string        `json:"alertRef"`
	Alert     string        `json:"alert"`
	Name      string        `json:"name"`
	RiskCode  string        `json:"riskcode"`
	RiskDesc  string        `json:"riskdesc"`
	CWEID     string        `json:"cweid"`
	Desc      string        `json:"desc"`
	Solution  string        `json:"solution"`
	Instances []zapInstance `json:"instances"`
}

type zapInstance struct {
	URI      string `json:"uri"`
	Method   string `json:"method"`
	Param    string `json:"param"`
	Evidence string `json:"evidence"`
}

func parseZAP(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var doc zapReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse zap json: %w", err)
	}

	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "zap"),
		Format:       FormatZAP,
		ArtifactType: "dast",
	}

	var firstSite string
	effEnv := firstNonEmpty(meta.Environment, run.Environment)
	var out []model.ScanFinding

	for _, site := range doc.Site {
		if firstSite == "" {
			firstSite = firstNonEmpty(site.Name, site.Host)
		}
		effTarget := firstNonEmpty(meta.Target, site.Name, site.Host, "dast")

		for _, al := range site.Alerts {
			ruleID := firstNonEmpty(al.PluginID, al.AlertRef, "zap-alert")
			title := firstNonEmpty(al.Alert, al.Name, ruleID)
			sev := mapZAPRisk(al.RiskCode, al.RiskDesc)
			cwe := ""
			cleanCWE := strings.TrimSpace(al.CWEID)
			if cleanCWE != "" && cleanCWE != "-1" && cleanCWE != "0" {
				if strings.HasPrefix(strings.ToUpper(cleanCWE), "CWE-") {
					cwe = strings.ToUpper(cleanCWE)
				} else {
					cwe = "CWE-" + cleanCWE
				}
			}

			endpoint := site.Name
			method := ""
			if len(al.Instances) > 0 {
				inst := al.Instances[0]
				method = strings.ToUpper(strings.TrimSpace(inst.Method))
				uri := strings.TrimSpace(inst.URI)
				if method != "" && uri != "" {
					endpoint = method + " " + uri
				} else if uri != "" {
					endpoint = uri
				}
			}

			attrs := map[string]string{}
			if h := firstNonEmpty(strings.ToLower(site.Host), hostFromURL(endpoint)); h != "" {
				attrs["dast.host"] = h
			}
			if method != "" {
				attrs["http.method"] = method
			}
			if len(attrs) == 0 {
				attrs = nil
			}

			fp := buildFingerprint("zap", model.FindingCategoryDAST, ruleID, effTarget, effEnv, endpoint)
			out = append(out, model.ScanFinding{
				Fingerprint: fp,
				Scanner:     "zap",
				Category:    model.FindingCategoryDAST,
				RuleID:      ruleID,
				Title:       truncateText(title, 280),
				Description: truncateText(stripSimpleHTML(al.Desc), 1200),
				Severity:    sev,
				CWE:         cwe,
				EndpointURL: endpoint,
				Remediation: truncateText(stripSimpleHTML(al.Solution), 1024),
				Target:      effTarget,
				Attrs:       attrs,
			})
		}
	}

	run.Target = firstNonEmpty(meta.Target, firstSite, "dast")
	return run, out, nil
}

func mapZAPRisk(riskCode, riskDesc string) string {
	rd := strings.ToLower(strings.TrimSpace(riskDesc))
	if strings.Contains(rd, "critical") {
		return "critical"
	}
	switch strings.TrimSpace(riskCode) {
	case "4":
		return "critical"
	case "3":
		return "high"
	case "2":
		return "medium"
	default:
		if strings.HasPrefix(rd, "high") {
			return "high"
		}
		if strings.HasPrefix(rd, "medium") {
			return "medium"
		}
		return "low"
	}
}

// --- 7. Checkov JSON Parser (IaC / Misconfig) ---

type checkovRunnerReport struct {
	CheckType string `json:"check_type"`
	Results   struct {
		FailedChecks []checkovFailedCheck `json:"failed_checks"`
	} `json:"results"`
}

type checkovFailedCheck struct {
	CheckID       string  `json:"check_id"`
	BCCheckID     string  `json:"bc_check_id"`
	CheckName     string  `json:"check_name"`
	Severity      string  `json:"severity"`
	FilePath      string  `json:"file_path"`
	RepoFilePath  string  `json:"repo_file_path"`
	FileLineRange []int   `json:"file_line_range"`
	Resource      string  `json:"resource"`
	Guideline     string  `json:"guideline"`
	CodeBlock     [][]any `json:"code_block"`
}

func parseCheckov(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	trimmed := bytes.TrimSpace(raw)
	var runners []checkovRunnerReport
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &runners); err != nil {
			return model.ScanRun{}, nil, fmt.Errorf("scans: parse checkov array: %w", err)
		}
	} else {
		var single checkovRunnerReport
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return model.ScanRun{}, nil, fmt.Errorf("scans: parse checkov object: %w", err)
		}
		runners = []checkovRunnerReport{single}
	}

	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "checkov"),
		Format:       FormatCheckov,
		ArtifactType: "repo",
		Target:       firstNonEmpty(meta.Target, "repo"),
	}

	effRepo := normalizeRepoSlug(firstNonEmpty(meta.Repo, run.Repo))
	effBranch := firstNonEmpty(meta.Branch, run.Branch)
	fpTarget := scopedTargetForFingerprint(effRepo, false, firstNonEmpty(meta.Target, run.Target))
	var out []model.ScanFinding

	for _, runner := range runners {
		ct := strings.ToLower(strings.TrimSpace(runner.CheckType))
		cat := model.FindingCategoryIaC
		if ct == "aws" || ct == "gcp" || ct == "azure" || strings.Contains(ct, "cloud") {
			cat = model.FindingCategoryMisconfig
		}

		for _, fc := range runner.Results.FailedChecks {
			ruleID := firstNonEmpty(fc.CheckID, fc.BCCheckID, "checkov-check")
			filePath := strings.TrimPrefix(firstNonEmpty(fc.RepoFilePath, fc.FilePath), "/")
			var startLine, endLine int
			if len(fc.FileLineRange) >= 1 {
				startLine = fc.FileLineRange[0]
			}
			if len(fc.FileLineRange) >= 2 {
				endLine = fc.FileLineRange[1]
			}
			snippet, snipStart := extractCheckovCodeBlock(fc.CodeBlock, startLine)
			sev := normalizeSeverity(firstNonEmpty(fc.Severity, "MEDIUM"), 0)

			fp := buildFingerprint(
				"checkov", cat, ruleID,
				effRepo, effBranch, fpTarget,
				filePath, fc.Resource, strconv.Itoa(startLine),
			)
			out = append(out, model.ScanFinding{
				Fingerprint:      fp,
				Scanner:          "checkov",
				Category:         cat,
				RuleID:           ruleID,
				Title:            truncateText(firstNonEmpty(fc.CheckName, ruleID), 280),
				Description:      truncateText(fmt.Sprintf("%s on %s", firstNonEmpty(fc.CheckName, ruleID), firstNonEmpty(fc.Resource, filePath)), 1200),
				Severity:         sev,
				FilePath:         filePath,
				StartLine:        startLine,
				EndLine:          endLine,
				CodeSnippet:      RedactCodeSnippet(snippet, 1024),
				SnippetStartLine: snipStart,
				ResourceID:       strings.TrimSpace(fc.Resource),
				Remediation:      truncateText(strings.TrimSpace(fc.Guideline), 1024),
			})
		}
	}

	return run, out, nil
}

func extractCheckovCodeBlock(rows [][]any, fallbackStart int) (string, int) {
	if len(rows) == 0 {
		return "", 0
	}
	var lines []string
	startLine := fallbackStart
	for i, row := range rows {
		if len(row) < 2 {
			continue
		}
		if i == 0 {
			switch n := row[0].(type) {
			case float64:
				if int(n) > 0 {
					startLine = int(n)
				}
			case int:
				if n > 0 {
					startLine = n
				}
			}
		}
		if lineStr, ok := row[1].(string); ok {
			lines = append(lines, strings.TrimRight(lineStr, "\r\n"))
		}
	}
	if len(lines) == 0 {
		return "", 0
	}
	return strings.Join(lines, "\n"), startLine
}

// --- 8. Prowler JSON v3/v4 & OCSF Parser (Cloud Misconfig) ---

type prowlerNativeRecord struct {
	CheckID        string `json:"CheckID"`
	CheckTitle     string `json:"CheckTitle"`
	Severity       string `json:"Severity"`
	Status         string `json:"Status"`
	StatusExtended string `json:"StatusExtended"`
	ServiceName    string `json:"ServiceName"`
	Region         string `json:"Region"`
	AccountID      string `json:"AccountId"`
	ResourceID     string `json:"ResourceId"`
	ResourceArn    string `json:"ResourceArn"`
	Remediation    struct {
		Recommendation struct {
			Text string `json:"Text"`
			URL  string `json:"Url"`
		} `json:"Recommendation"`
	} `json:"Remediation"`
	Compliance map[string]any `json:"Compliance"`
}

type prowlerOCSFRecord struct {
	StatusCode   string `json:"status_code"`
	StatusDetail string `json:"status_detail"`
	Severity     string `json:"severity"`
	FindingInfo  struct {
		UID   string `json:"uid"`
		Title string `json:"title"`
		Desc  string `json:"desc"`
	} `json:"finding_info"`
	Resources []struct {
		UID    string `json:"uid"`
		Name   string `json:"name"`
		Region string `json:"region"`
		Group  struct {
			Name string `json:"name"`
		} `json:"group"`
	} `json:"resources"`
	Cloud struct {
		Region  string `json:"region"`
		Account struct {
			UID string `json:"uid"`
		} `json:"account"`
	} `json:"cloud"`
	Remediation struct {
		Desc string `json:"desc"`
	} `json:"remediation"`
	Unmapped struct {
		CheckID    string         `json:"check_id"`
		Compliance map[string]any `json:"compliance"`
	} `json:"unmapped"`
}

func parseProwler(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	recs, err := parseJSONRecords(raw)
	if err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse prowler json: %w", err)
	}

	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "prowler"),
		Format:       FormatProwler,
		ArtifactType: "cloud",
	}

	var firstScope string
	out := make([]model.ScanFinding, 0, len(recs))

	for _, recRaw := range recs {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(recRaw, &probe); err != nil {
			continue
		}

		var (
			ruleID      string
			title       string
			desc        string
			sev         string
			statusRaw   string
			resourceID  string
			region      string
			accountID   string
			remediation string
			compliance  map[string]any
		)

		if _, isOCSF := probe["finding_info"]; isOCSF || hasKeyFold(probe, "status_code") {
			var it prowlerOCSFRecord
			if err := json.Unmarshal(recRaw, &it); err != nil {
				return model.ScanRun{}, nil, fmt.Errorf("scans: parse prowler ocsf item: %w", err)
			}
			ruleID = firstNonEmpty(it.Unmapped.CheckID, it.FindingInfo.UID, "prowler-check")
			title = firstNonEmpty(it.FindingInfo.Title, ruleID)
			desc = firstNonEmpty(it.StatusDetail, it.FindingInfo.Desc)
			sev = normalizeSeverity(it.Severity, 0)
			statusRaw = strings.ToUpper(strings.TrimSpace(it.StatusCode))
			accountID = strings.TrimSpace(it.Cloud.Account.UID)
			region = strings.TrimSpace(it.Cloud.Region)
			if len(it.Resources) > 0 {
				resourceID = firstNonEmpty(it.Resources[0].UID, it.Resources[0].Name)
				if region == "" {
					region = strings.TrimSpace(it.Resources[0].Region)
				}
			}
			remediation = strings.TrimSpace(it.Remediation.Desc)
			compliance = it.Unmapped.Compliance
		} else {
			var it prowlerNativeRecord
			if err := json.Unmarshal(recRaw, &it); err != nil {
				return model.ScanRun{}, nil, fmt.Errorf("scans: parse prowler item: %w", err)
			}
			if it.CheckID == "" && it.CheckTitle == "" {
				continue
			}
			ruleID = firstNonEmpty(it.CheckID, "prowler-check")
			title = firstNonEmpty(it.CheckTitle, ruleID)
			desc = firstNonEmpty(it.StatusExtended, it.CheckTitle)
			sev = normalizeSeverity(it.Severity, 0)
			statusRaw = strings.ToUpper(strings.TrimSpace(it.Status))
			resourceID = firstNonEmpty(it.ResourceArn, it.ResourceID)
			region = strings.TrimSpace(it.Region)
			accountID = strings.TrimSpace(it.AccountID)
			remediation = firstNonEmpty(it.Remediation.Recommendation.Text, it.Remediation.Recommendation.URL)
			compliance = it.Compliance
		}

		if firstScope == "" && (accountID != "" || region != "") {
			firstScope = strings.Trim(fmt.Sprintf("cloud:%s:%s", accountID, region), ":")
		}

		incomingStatus := ""
		switch statusRaw {
		case "PASS", "PASSED", "RESOLVED":
			incomingStatus = model.FindingStatusResolved
		case "MUTED", "SUPPRESSED":
			incomingStatus = model.FindingStatusFalsePositive
		}

		attrs := map[string]string{}
		if region != "" {
			attrs["cloud.region"] = region
		}
		if accountID != "" {
			attrs["cloud.account_id"] = accountID
		}
		if len(compliance) > 0 {
			keys := make([]string, 0, len(compliance))
			for k := range compliance {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			attrs["compliance"] = strings.Join(keys, ", ")
		}
		if len(attrs) == 0 {
			attrs = nil
		}

		fp := buildFingerprint(
			"prowler", model.FindingCategoryMisconfig, ruleID,
			accountID, region, resourceID,
		)
		out = append(out, model.ScanFinding{
			Fingerprint:    fp,
			Scanner:        "prowler",
			Category:       model.FindingCategoryMisconfig,
			RuleID:         ruleID,
			Title:          truncateText(title, 280),
			Description:    truncateText(desc, 1200),
			Severity:       sev,
			ResourceID:     resourceID,
			Remediation:    truncateText(remediation, 1024),
			IncomingStatus: incomingStatus,
			Attrs:          attrs,
		})
	}

	run.Target = firstNonEmpty(meta.Target, firstScope, "cloud")
	return run, out, nil
}

// --- 9. AWS Security Hub ASFF Parser (Cloud Misconfig) ---

type asffEnvelope struct {
	Findings []asffFinding `json:"Findings"`
}

type asffFinding struct {
	SchemaVersion string `json:"SchemaVersion"`
	ID            string `json:"Id"`
	GeneratorID   string `json:"GeneratorId"`
	AwsAccountID  string `json:"AwsAccountId"`
	Region        string `json:"Region"`
	Title         string `json:"Title"`
	Description   string `json:"Description"`
	RecordState   string `json:"RecordState"`
	Severity      struct {
		Label string `json:"Label"`
	} `json:"Severity"`
	Workflow struct {
		Status string `json:"Status"`
	} `json:"Workflow"`
	Compliance struct {
		Status              string   `json:"Status"`
		RelatedRequirements []string `json:"RelatedRequirements"`
	} `json:"Compliance"`
	Resources []struct {
		Type   string `json:"Type"`
		ID     string `json:"Id"`
		Region string `json:"Region"`
	} `json:"Resources"`
	Remediation struct {
		Recommendation struct {
			Text string `json:"Text"`
			URL  string `json:"Url"`
		} `json:"Recommendation"`
	} `json:"Remediation"`
}

func parseASFF(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	trimmed := bytes.TrimSpace(raw)
	var items []asffFinding

	if trimmed[0] == '{' {
		var env asffEnvelope
		if err := json.Unmarshal(trimmed, &env); err == nil && len(env.Findings) > 0 {
			items = env.Findings
		} else {
			recs, err := parseJSONRecords(trimmed)
			if err != nil {
				return model.ScanRun{}, nil, fmt.Errorf("scans: parse asff json: %w", err)
			}
			for _, rr := range recs {
				var single asffFinding
				if err := json.Unmarshal(rr, &single); err != nil {
					return model.ScanRun{}, nil, fmt.Errorf("scans: parse asff finding: %w", err)
				}
				items = append(items, single)
			}
		}
	} else {
		recs, err := parseJSONRecords(trimmed)
		if err != nil {
			return model.ScanRun{}, nil, fmt.Errorf("scans: parse asff array/jsonl: %w", err)
		}
		for _, rr := range recs {
			var single asffFinding
			if err := json.Unmarshal(rr, &single); err != nil {
				return model.ScanRun{}, nil, fmt.Errorf("scans: parse asff item: %w", err)
			}
			items = append(items, single)
		}
	}

	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "aws-security-hub"),
		Format:       FormatASFF,
		ArtifactType: "cloud",
	}

	var firstScope string
	out := make([]model.ScanFinding, 0, len(items))

	for _, it := range items {
		if it.ID == "" && it.GeneratorID == "" && it.Title == "" {
			continue
		}
		ruleID := firstNonEmpty(it.GeneratorID, it.ID, "asff-finding")
		// Extract concise rule tail when GeneratorId is an ARN or standard path like ".../RDS.2".
		if idx := strings.LastIndexByte(ruleID, '/'); idx >= 0 && idx+1 < len(ruleID) {
			ruleID = ruleID[idx+1:]
		}
		resourceID := ""
		region := strings.TrimSpace(it.Region)
		if len(it.Resources) > 0 {
			resourceID = strings.TrimSpace(it.Resources[0].ID)
			if region == "" {
				region = strings.TrimSpace(it.Resources[0].Region)
			}
		}
		if firstScope == "" && (it.AwsAccountID != "" || region != "") {
			firstScope = strings.Trim(fmt.Sprintf("aws:%s:%s", it.AwsAccountID, region), ":")
		}

		incomingStatus := ""
		wf := strings.ToUpper(strings.TrimSpace(it.Workflow.Status))
		rs := strings.ToUpper(strings.TrimSpace(it.RecordState))
		cs := strings.ToUpper(strings.TrimSpace(it.Compliance.Status))
		switch {
		case wf == "SUPPRESSED":
			incomingStatus = model.FindingStatusFalsePositive
		case rs == "ARCHIVED" || wf == "RESOLVED" || cs == "PASSED":
			incomingStatus = model.FindingStatusResolved
		}

		attrs := map[string]string{}
		if region != "" {
			attrs["cloud.region"] = region
		}
		if it.AwsAccountID != "" {
			attrs["cloud.account_id"] = it.AwsAccountID
		}
		if len(it.Compliance.RelatedRequirements) > 0 {
			attrs["compliance"] = strings.Join(it.Compliance.RelatedRequirements, ", ")
		}
		if len(attrs) == 0 {
			attrs = nil
		}

		fpResource := firstNonEmpty(resourceID, it.ID)
		fp := buildFingerprint(
			"asff", model.FindingCategoryMisconfig, ruleID,
			it.AwsAccountID, region, fpResource,
		)
		remediation := firstNonEmpty(it.Remediation.Recommendation.Text, it.Remediation.Recommendation.URL)

		out = append(out, model.ScanFinding{
			Fingerprint:    fp,
			Scanner:        run.Scanner,
			Category:       model.FindingCategoryMisconfig,
			RuleID:         ruleID,
			Title:          truncateText(firstNonEmpty(it.Title, ruleID), 280),
			Description:    truncateText(strings.TrimSpace(it.Description), 1200),
			Severity:       normalizeSeverity(it.Severity.Label, 0),
			ResourceID:     resourceID,
			Remediation:    truncateText(strings.TrimSpace(remediation), 1024),
			IncomingStatus: incomingStatus,
			Attrs:          attrs,
		})
	}

	run.Target = firstNonEmpty(meta.Target, firstScope, "cloud")
	return run, out, nil
}
