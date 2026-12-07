package scans

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	FormatOCSF          = "ocsf"
	FormatCycloneDX     = "cyclonedx"
	FormatGitLab        = "gitlab"
	FormatGCPSCC        = "gcp_scc"
	FormatAzureDefender = "azure_defender"
	FormatGrype         = "grype"
	FormatTruffleHog    = "trufflehog"
	FormatOSV           = "osv"
	FormatKubescape     = "kubescape"
	FormatKICS          = "kics"
	FormatSnyk          = "snyk"
	FormatWiz           = "wiz"
	FormatSonarQube     = "sonarqube"
	FormatTenable       = "tenable"
	FormatCrowdStrike   = "crowdstrike"
	FormatBurp          = "burp"
	FormatGeneric       = "generic"
)

// --- 1. Generic Normalized Findings (siembox-findings/v1) ---

type genericFindingsReport struct {
	Schema       string `json:"schema"`
	Scanner      string `json:"scanner"`
	ArtifactType string `json:"artifact_type"`
	Target       string `json:"target"`
	Repo         string `json:"repo"`
	Branch       string `json:"branch"`
	CommitSHA    string `json:"commit_sha"`
	Findings     []struct {
		RuleID       string            `json:"rule_id"`
		Title        string            `json:"title"`
		Description  string            `json:"description"`
		Severity     string            `json:"severity"`
		CVSS         float64           `json:"cvss"`
		Category     string            `json:"category"`
		FilePath     string            `json:"file_path"`
		StartLine    int               `json:"start_line"`
		EndLine      int               `json:"end_line"`
		Package      string            `json:"package"`
		Version      string            `json:"version"`
		FixedVersion string            `json:"fixed_version"`
		CVE          string            `json:"cve"`
		CWE          string            `json:"cwe"`
		ResourceID   string            `json:"resource_id"`
		EndpointURL  string            `json:"endpoint_url"`
		Remediation  string            `json:"remediation"`
		CodeSnippet  string            `json:"code_snippet"`
		Secret       string            `json:"secret"`
		Status       string            `json:"status"`
		Attrs        map[string]string `json:"attrs"`
	} `json:"findings"`
}

func detectGeneric(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	if raw, ok := getKeyFold(probe, "schema"); ok {
		var s string
		if json.Unmarshal(raw, &s) == nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "siembox-findings/") {
			return true
		}
	}
	return false
}

func parseGeneric(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var doc genericFindingsReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse generic findings: %w", err)
	}
	scannerName := firstNonEmpty(meta.Scanner, doc.Scanner, "generic")
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      scannerName,
		Format:       FormatGeneric,
		ArtifactType: doc.ArtifactType,
		Target:       doc.Target,
		Repo:         doc.Repo,
		Branch:       doc.Branch,
		CommitSHA:    doc.CommitSHA,
	}
	out := make([]model.ScanFinding, 0)
	for _, f := range doc.Findings {
		cat := firstNonEmpty(f.Category, model.FindingCategoryMisconfig)
		ruleID := firstNonEmpty(f.RuleID, f.CVE, "generic-finding")
		title := firstNonEmpty(f.Title, ruleID)
		desc := f.Description
		snippet := f.CodeSnippet
		if f.Secret != "" {
			title = redactSecretFromText(title, f.Secret)
			desc = redactSecretFromText(desc, f.Secret)
			snippet = redactSecretFromText(snippet, f.Secret)
		}
		fp := buildFingerprint(scannerName, cat, ruleID, f.FilePath, f.Package, f.CVE, f.ResourceID, f.EndpointURL, strconv.Itoa(f.StartLine))
		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          scannerName,
			Category:         cat,
			RuleID:           ruleID,
			Title:            truncateText(title, 280),
			Description:      truncateText(desc, 1200),
			Severity:         normalizeSeverity(f.Severity, f.CVSS),
			CVSSScore:        f.CVSS,
			FilePath:         f.FilePath,
			StartLine:        f.StartLine,
			EndLine:          maxInt(f.EndLine, f.StartLine),
			Package:          f.Package,
			InstalledVersion: f.Version,
			FixedVersion:     f.FixedVersion,
			CVE:              f.CVE,
			CWE:              f.CWE,
			ResourceID:       f.ResourceID,
			EndpointURL:      f.EndpointURL,
			Remediation:      truncateText(f.Remediation, 1024),
			CodeSnippet:      snippet,
			IncomingStatus:   normalizeIncomingStatus(f.Status),
			Attrs:            f.Attrs,
		})
	}
	return run, out, nil
}

// --- 2. OCSF Security Findings (class_uid 2001/2002/2003/2004) ---

type ocsfFindingRecord struct {
	ClassUID     int    `json:"class_uid"`
	ActivityID   int    `json:"activity_id"`
	Severity     string `json:"severity"`
	SeverityID   int    `json:"severity_id"`
	StatusCode   string `json:"status_code"`
	Status       string `json:"status"`
	StatusDetail string `json:"status_detail"`
	Metadata     struct {
		Product struct {
			Name       string `json:"name"`
			VendorName string `json:"vendor_name"`
		} `json:"product"`
	} `json:"metadata"`
	FindingInfo struct {
		UID   string   `json:"uid"`
		Title string   `json:"title"`
		Desc  string   `json:"desc"`
		Types []string `json:"types"`
	} `json:"finding_info"`
	Vulnerabilities []struct {
		CVE struct {
			UID  string `json:"uid"`
			CVSS []struct {
				BaseScore float64 `json:"base_score"`
			} `json:"cvss"`
		} `json:"cve"`
		AffectedPackages []struct {
			Name       string `json:"name"`
			Version    string `json:"version"`
			FixedInVer string `json:"fixed_in_version"`
		} `json:"affected_packages"`
		Remediation struct {
			Desc string `json:"desc"`
		} `json:"remediation"`
	} `json:"vulnerabilities"`
	Resources []struct {
		UID    string `json:"uid"`
		Name   string `json:"name"`
		Type   string `json:"type"`
		Region string `json:"region"`
	} `json:"resources"`
	Cloud struct {
		Provider string `json:"provider"`
		Region   string `json:"region"`
		Account  struct {
			UID string `json:"uid"`
		} `json:"account"`
	} `json:"cloud"`
	Remediation struct {
		Desc string `json:"desc"`
	} `json:"remediation"`
}

func detectOCSF(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if !hasKeyFold(probe, "class_uid") {
		return false
	}
	if strings.Contains(hint, "prowler") {
		return false
	}
	var cid int
	if rawCID, ok := getKeyFold(probe, "class_uid"); ok {
		_ = json.Unmarshal(rawCID, &cid)
	}
	return cid == 2001 || cid == 2002 || cid == 2003 || cid == 2004 || hasKeyFold(probe, "finding_info")
}

func parseOCSF(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	recs, err := parseJSONRecords(raw)
	if err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse ocsf findings: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Format:       FormatOCSF,
		ArtifactType: "cloud",
	}
	out := make([]model.ScanFinding, 0)
	for _, recRaw := range recs {
		var it ocsfFindingRecord
		if err := json.Unmarshal(recRaw, &it); err != nil {
			continue
		}
		if run.Scanner == "" {
			run.Scanner = firstNonEmpty(meta.Scanner, it.Metadata.Product.Name, "ocsf")
		}
		cat := model.FindingCategoryMisconfig
		if it.ClassUID == 2002 || len(it.Vulnerabilities) > 0 {
			cat = model.FindingCategorySCA
		}
		var cve, pkg, ver, fixed, remed string
		var cvss float64
		if len(it.Vulnerabilities) > 0 {
			v := it.Vulnerabilities[0]
			cve = v.CVE.UID
			if len(v.CVE.CVSS) > 0 {
				cvss = v.CVE.CVSS[0].BaseScore
			}
			if len(v.AffectedPackages) > 0 {
				pkg = v.AffectedPackages[0].Name
				ver = v.AffectedPackages[0].Version
				fixed = v.AffectedPackages[0].FixedInVer
			}
			remed = v.Remediation.Desc
		}
		var resID, region string
		if len(it.Resources) > 0 {
			resID = firstNonEmpty(it.Resources[0].UID, it.Resources[0].Name)
			region = it.Resources[0].Region
		}
		region = firstNonEmpty(it.Cloud.Region, region)
		sev := normalizeSeverity(it.Severity, cvss)
		if it.Severity == "" && it.SeverityID > 0 {
			sev = mapOCSFNumericSeverity(it.SeverityID, cvss)
		}
		ruleID := firstNonEmpty(it.FindingInfo.UID, cve, "ocsf-"+strconv.Itoa(it.ClassUID))
		title := firstNonEmpty(it.FindingInfo.Title, ruleID)
		desc := firstNonEmpty(it.StatusDetail, it.FindingInfo.Desc)
		remed = firstNonEmpty(it.Remediation.Desc, remed)
		attrs := map[string]string{}
		if it.Cloud.Provider != "" {
			attrs["cloud.provider"] = it.Cloud.Provider
		}
		if it.Cloud.Account.UID != "" {
			attrs["cloud.account_id"] = it.Cloud.Account.UID
		}
		if region != "" {
			attrs["cloud.region"] = region
		}
		if len(attrs) == 0 {
			attrs = nil
		}
		fp := buildFingerprint(firstNonEmpty(run.Scanner, "ocsf"), cat, ruleID, resID, pkg, cve)
		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          firstNonEmpty(run.Scanner, "ocsf"),
			Category:         cat,
			RuleID:           ruleID,
			Title:            truncateText(title, 280),
			Description:      truncateText(desc, 1200),
			Severity:         sev,
			CVSSScore:        cvss,
			Package:          pkg,
			InstalledVersion: ver,
			FixedVersion:     fixed,
			CVE:              cve,
			ResourceID:       resID,
			Remediation:      truncateText(remed, 1024),
			IncomingStatus:   normalizeIncomingStatus(firstNonEmpty(it.StatusCode, it.Status)),
			Attrs:            attrs,
		})
	}
	if run.Scanner == "" {
		run.Scanner = firstNonEmpty(meta.Scanner, "ocsf")
	}
	run.Target = firstNonEmpty(meta.Target, "cloud")
	return run, out, nil
}

func mapOCSFNumericSeverity(id int, cvss float64) string {
	switch {
	case id >= 5:
		return "critical"
	case id == 4:
		return "high"
	case id == 3:
		return "medium"
	case id >= 1:
		return normalizeSeverity("LOW", cvss)
	default:
		return normalizeSeverity("", cvss)
	}
}

// --- 3. CycloneDX 1.4-1.6 / OpenVEX ---

type cycloneDXBOM struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    struct {
		Component struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"type"`
		} `json:"component"`
		Tools any `json:"tools"`
	} `json:"metadata"`
	Components []struct {
		BOMRef  string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"components"`
	Vulnerabilities []struct {
		ID             string `json:"id"`
		Description    string `json:"description"`
		Recommendation string `json:"recommendation"`
		Ratings        []struct {
			Severity string  `json:"severity"`
			Score    float64 `json:"score"`
		} `json:"ratings"`
		CWEs    []int `json:"cwes"`
		Affects []struct {
			Ref      string `json:"ref"`
			Versions []struct {
				Version string `json:"version"`
				Status  string `json:"status"`
			} `json:"versions"`
		} `json:"affects"`
		Analysis struct {
			State string `json:"state"`
		} `json:"analysis"`
	} `json:"vulnerabilities"`
}

func detectCycloneDX(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	if raw, ok := getKeyFold(probe, "bomFormat"); ok {
		var s string
		if json.Unmarshal(raw, &s) == nil && strings.EqualFold(strings.TrimSpace(s), "CycloneDX") {
			return true
		}
	}
	return false
}

func parseCycloneDX(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var bom cycloneDXBOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse cyclonedx: %w", err)
	}
	compMap := make(map[string]struct{ name, ver string }, 16)
	for _, c := range bom.Components {
		compMap[firstNonEmpty(c.BOMRef, c.PURL, c.Name)] = struct{ name, ver string }{name: c.Name, ver: c.Version}
	}
	artType := "repo"
	if strings.EqualFold(bom.Metadata.Component.Type, "container") {
		artType = "container"
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "cyclonedx"),
		Format:       FormatCycloneDX,
		Target:       firstNonEmpty(meta.Target, bom.Metadata.Component.Name),
		ArtifactType: artType,
	}
	out := make([]model.ScanFinding, 0)
	for _, v := range bom.Vulnerabilities {
		var sevRaw string
		var cvss float64
		for _, r := range v.Ratings {
			if r.Score > cvss {
				cvss = r.Score
			}
			if sevRaw == "" {
				sevRaw = r.Severity
			}
		}
		pkg, ver := "", ""
		if len(v.Affects) > 0 {
			ref := v.Affects[0].Ref
			if c, ok := compMap[ref]; ok {
				pkg = c.name
				ver = c.ver
			} else {
				pkg = ref
			}
			if ver == "" && len(v.Affects[0].Versions) > 0 {
				ver = v.Affects[0].Versions[0].Version
			}
		}
		cwe := ""
		if len(v.CWEs) > 0 {
			cwe = fmt.Sprintf("CWE-%d", v.CWEs[0])
		}
		status := ""
		switch strings.ToLower(v.Analysis.State) {
		case "not_affected", "false_positive":
			status = model.FindingStatusFalsePositive
		case "resolved", "resolved_with_pedigree":
			status = model.FindingStatusResolved
		}
		fp := buildFingerprint(run.Scanner, model.FindingCategorySCA, v.ID, pkg, ver)
		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          run.Scanner,
			Category:         model.FindingCategorySCA,
			RuleID:           v.ID,
			Title:            truncateText(firstNonEmpty(fmt.Sprintf("%s in %s", v.ID, firstNonEmpty(pkg, "sbom")), v.ID), 280),
			Description:      truncateText(v.Description, 1200),
			Severity:         normalizeSeverity(sevRaw, cvss),
			CVSSScore:        cvss,
			Package:          pkg,
			InstalledVersion: ver,
			CVE:              v.ID,
			CWE:              cwe,
			Remediation:      truncateText(v.Recommendation, 1024),
			IncomingStatus:   status,
		})
	}
	return run, out, nil
}

// --- 4. GitLab Security Report Schema ---

type gitLabSecurityReport struct {
	Schema string `json:"schema"`
	Scan   struct {
		Type    string `json:"type"`
		Scanner struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"scanner"`
	} `json:"scan"`
	Vulnerabilities []struct {
		ID          string `json:"id"`
		Category    string `json:"category"`
		Name        string `json:"name"`
		Message     string `json:"message"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		Solution    string `json:"solution"`
		RawSecret   string `json:"raw_source_code_extract"`
		Location    struct {
			File       string `json:"file"`
			StartLine  int    `json:"start_line"`
			EndLine    int    `json:"end_line"`
			Dependency struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"dependency"`
		} `json:"location"`
		Identifiers []struct {
			Type  string `json:"type"`
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"identifiers"`
	} `json:"vulnerabilities"`
}

func detectGitLab(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	if !hasKeyFold(probe, "vulnerabilities") {
		return false
	}
	if hasKeyFold(probe, "scan") || hasKeyFold(probe, "version") {
		if rawSchema, ok := getKeyFold(probe, "schema"); ok && bytes.Contains(bytes.ToLower(rawSchema), []byte("gitlab")) {
			return true
		}
		if hasKeyFold(probe, "scan") && !hasKeyFold(probe, "bomFormat") {
			return true
		}
	}
	return false
}

func parseGitLab(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var rep gitLabSecurityReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse gitlab report: %w", err)
	}
	scannerName := firstNonEmpty(meta.Scanner, rep.Scan.Scanner.ID, rep.Scan.Scanner.Name, "gitlab")
	catDefault := mapGitLabCategory(firstNonEmpty(rep.Scan.Type))
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      scannerName,
		Format:       FormatGitLab,
		ArtifactType: "repo",
	}
	if catDefault == model.FindingCategoryContainer {
		run.ArtifactType = "container"
	}
	out := make([]model.ScanFinding, 0)
	for _, v := range rep.Vulnerabilities {
		cat := mapGitLabCategory(firstNonEmpty(v.Category, rep.Scan.Type))
		var ruleID, cve, cwe string
		for _, id := range v.Identifiers {
			switch strings.ToLower(id.Type) {
			case "cve":
				cve = firstNonEmpty(cve, id.Value, id.Name)
			case "cwe":
				cwe = firstNonEmpty(cwe, id.Value, id.Name)
			}
			ruleID = firstNonEmpty(ruleID, id.Value, id.Name)
		}
		ruleID = firstNonEmpty(ruleID, v.ID, "gitlab-finding")
		title := firstNonEmpty(v.Name, v.Message, ruleID)
		desc := firstNonEmpty(v.Description, v.Message)
		snippet := v.RawSecret
		if cat == model.FindingCategorySecret && snippet != "" {
			snippet = RedactCodeSnippet(snippet, 1024)
		}
		pkg := v.Location.Dependency.Package.Name
		ver := v.Location.Dependency.Version
		fp := buildFingerprint(scannerName, cat, ruleID, v.Location.File, pkg, cve, strconv.Itoa(v.Location.StartLine))
		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          scannerName,
			Category:         cat,
			RuleID:           ruleID,
			Title:            truncateText(title, 280),
			Description:      truncateText(desc, 1200),
			Severity:         normalizeSeverity(v.Severity, 0),
			FilePath:         v.Location.File,
			StartLine:        v.Location.StartLine,
			EndLine:          maxInt(v.Location.EndLine, v.Location.StartLine),
			Package:          pkg,
			InstalledVersion: ver,
			CVE:              cve,
			CWE:              cwe,
			Remediation:      truncateText(v.Solution, 1024),
			CodeSnippet:      snippet,
		})
	}
	return run, out, nil
}

func mapGitLabCategory(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "dependency_scanning":
		return model.FindingCategorySCA
	case "container_scanning":
		return model.FindingCategoryContainer
	case "secret_detection":
		return model.FindingCategorySecret
	case "dast":
		return model.FindingCategoryDAST
	case "iac_scanning":
		return model.FindingCategoryIaC
	default:
		return model.FindingCategorySAST
	}
}

// --- 5. GCP Security Command Center (SCC) ---

type gcpSCCFindingWrapper struct {
	Finding  gcpSCCFinding `json:"finding"`
	Resource struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
		ProjectName string `json:"projectDisplayName"`
		Location    string `json:"location"`
	} `json:"resource"`
}

type gcpSCCFinding struct {
	Name          string `json:"name"`
	Parent        string `json:"parent"`
	ResourceName  string `json:"resourceName"`
	State         string `json:"state"`
	Category      string `json:"category"`
	Severity      string `json:"severity"`
	FindingClass  string `json:"findingClass"`
	Description   string `json:"description"`
	NextSteps     string `json:"nextSteps"`
	ExternalURI   string `json:"externalUri"`
	Vulnerability struct {
		CVE struct {
			ID   string `json:"id"`
			CVSS struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"cvssv3"`
		} `json:"cve"`
	} `json:"vulnerability"`
}

func detectGCPSCC(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "gcp_scc") || strings.Contains(hint, "security-command-center") {
		return true
	}
	if hasKeyFold(probe, "finding") {
		if raw, ok := getKeyFold(probe, "finding"); ok {
			var f map[string]json.RawMessage
			if json.Unmarshal(raw, &f) == nil && hasKeyFold(f, "resourceName") && hasKeyFold(f, "category") {
				return true
			}
		}
	}
	return hasKeyFold(probe, "resourceName") && hasKeyFold(probe, "findingClass")
}

func parseGCPSCC(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	recs, err := parseJSONRecords(raw)
	if err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse gcp scc: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "gcp-scc"),
		Format:       FormatGCPSCC,
		ArtifactType: "cloud",
		Target:       firstNonEmpty(meta.Target, "gcp"),
	}
	out := make([]model.ScanFinding, 0)
	for _, recRaw := range recs {
		var w gcpSCCFindingWrapper
		_ = json.Unmarshal(recRaw, &w)
		f := w.Finding
		if f.Category == "" && f.Name == "" {
			if err := json.Unmarshal(recRaw, &f); err != nil || (f.Category == "" && f.Name == "") {
				continue
			}
		}
		resID := firstNonEmpty(f.ResourceName, w.Resource.Name)
		cve := f.Vulnerability.CVE.ID
		cvss := f.Vulnerability.CVE.CVSS.BaseScore
		cat := model.FindingCategoryMisconfig
		if cve != "" || strings.EqualFold(f.FindingClass, "VULNERABILITY") {
			cat = model.FindingCategorySCA
		}
		status := ""
		if strings.EqualFold(f.State, "INACTIVE") {
			status = model.FindingStatusResolved
		}
		ruleID := firstNonEmpty(f.Category, cve, f.Name, "gcp-scc")
		attrs := map[string]string{"cloud.provider": "gcp"}
		if w.Resource.Location != "" {
			attrs["cloud.region"] = w.Resource.Location
		}
		fp := buildFingerprint("gcp-scc", cat, ruleID, resID, cve)
		out = append(out, model.ScanFinding{
			Fingerprint:    fp,
			Scanner:        run.Scanner,
			Category:       cat,
			RuleID:         ruleID,
			Title:          truncateText(firstNonEmpty(f.Category, ruleID), 280),
			Description:    truncateText(firstNonEmpty(f.Description, f.ExternalURI), 1200),
			Severity:       normalizeSeverity(f.Severity, cvss),
			CVSSScore:      cvss,
			CVE:            cve,
			ResourceID:     resID,
			Remediation:    truncateText(f.NextSteps, 1024),
			IncomingStatus: status,
			Attrs:          attrs,
		})
	}
	return run, out, nil
}

// --- 6. Azure Defender for Cloud ---

type azureDefenderRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		DisplayName       string `json:"displayName"`
		AlertDisplayName  string `json:"alertDisplayName"`
		Description       string `json:"description"`
		Severity          string `json:"severity"`
		RemediationSteps  string `json:"remediationSteps"`
		CompromisedEntity string `json:"compromisedEntity"`
		ResourceDetails   struct {
			ID string `json:"id"`
		} `json:"resourceDetails"`
		Status struct {
			Code string `json:"code"`
		} `json:"status"`
		Metadata struct {
			AssessmentType  string `json:"assessmentType"`
			Severity        string `json:"severity"`
			Description     string `json:"description"`
			RemediationDesc string `json:"remediationDescription"`
		} `json:"metadata"`
	} `json:"properties"`
}

func detectAzureDefender(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "azure_defender") || strings.Contains(hint, "defender") {
		return true
	}
	if rawProps, ok := getKeyFold(probe, "properties"); ok {
		var p map[string]json.RawMessage
		if json.Unmarshal(rawProps, &p) == nil {
			if hasKeyFold(p, "assessmentType") || hasKeyFold(p, "alertDisplayName") || hasKeyFold(p, "resourceDetails") {
				return true
			}
			if hasKeyFold(p, "metadata") && hasKeyFold(p, "status") && hasKeyFold(probe, "id") {
				return bytes.Contains(bytes.ToLower(probe["id"]), []byte("microsoft.security"))
			}
		}
	}
	return false
}

func parseAzureDefender(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	recs, err := parseJSONRecords(raw)
	if err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse azure defender: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "azure-defender"),
		Format:       FormatAzureDefender,
		ArtifactType: "cloud",
		Target:       firstNonEmpty(meta.Target, "azure"),
	}
	out := make([]model.ScanFinding, 0)
	for _, recRaw := range recs {
		var it azureDefenderRecord
		if err := json.Unmarshal(recRaw, &it); err != nil {
			continue
		}
		p := it.Properties
		title := firstNonEmpty(p.DisplayName, p.AlertDisplayName, it.Name)
		if title == "" {
			continue
		}
		ruleID := firstNonEmpty(it.Name, title)
		resID := firstNonEmpty(p.ResourceDetails.ID, p.CompromisedEntity, it.ID)
		desc := firstNonEmpty(p.Description, p.Metadata.Description)
		remed := firstNonEmpty(p.RemediationSteps, p.Metadata.RemediationDesc)
		sev := normalizeSeverity(firstNonEmpty(p.Severity, p.Metadata.Severity), 0)
		status := ""
		if strings.EqualFold(p.Status.Code, "Healthy") || strings.EqualFold(p.Status.Code, "Resolved") {
			status = model.FindingStatusResolved
		}
		attrs := map[string]string{"cloud.provider": "azure"}
		fp := buildFingerprint("azure-defender", model.FindingCategoryMisconfig, ruleID, resID)
		out = append(out, model.ScanFinding{
			Fingerprint:    fp,
			Scanner:        run.Scanner,
			Category:       model.FindingCategoryMisconfig,
			RuleID:         ruleID,
			Title:          truncateText(title, 280),
			Description:    truncateText(desc, 1200),
			Severity:       sev,
			ResourceID:     resID,
			Remediation:    truncateText(remed, 1024),
			IncomingStatus: status,
			Attrs:          attrs,
		})
	}
	return run, out, nil
}

// --- 7. Anchore Grype JSON ---

type grypeReport struct {
	Source struct {
		Type   string `json:"type"`
		Target any    `json:"target"`
	} `json:"source"`
	Matches []struct {
		Vulnerability struct {
			ID          string `json:"id"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			Fix         struct {
				Versions []string `json:"versions"`
			} `json:"fix"`
			CVSS []struct {
				Metrics struct {
					BaseScore float64 `json:"baseScore"`
				} `json:"metrics"`
			} `json:"cvss"`
		} `json:"vulnerability"`
		Artifact struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"artifact"`
	} `json:"matches"`
}

func detectGrype(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	return hasKeyFold(probe, "matches") && hasKeyFold(probe, "descriptor")
}

func parseGrype(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var doc grypeReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse grype: %w", err)
	}
	artType := "repo"
	if strings.EqualFold(doc.Source.Type, "image") {
		artType = "container"
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "grype"),
		Format:       FormatGrype,
		ArtifactType: artType,
	}
	out := make([]model.ScanFinding, 0)
	for _, m := range doc.Matches {
		v := m.Vulnerability
		var cvss float64
		for _, c := range v.CVSS {
			if c.Metrics.BaseScore > cvss {
				cvss = c.Metrics.BaseScore
			}
		}
		fixed := firstSliceItem(v.Fix.Versions)
		fp := buildFingerprint("grype", model.FindingCategorySCA, v.ID, m.Artifact.Name, m.Artifact.Version)
		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          run.Scanner,
			Category:         model.FindingCategorySCA,
			RuleID:           v.ID,
			Title:            truncateText(fmt.Sprintf("%s in %s (%s)", v.ID, m.Artifact.Name, m.Artifact.Version), 280),
			Description:      truncateText(v.Description, 1200),
			Severity:         normalizeSeverity(v.Severity, cvss),
			CVSSScore:        cvss,
			Package:          m.Artifact.Name,
			InstalledVersion: m.Artifact.Version,
			FixedVersion:     fixed,
			CVE:              v.ID,
		})
	}
	return run, out, nil
}

// --- 8. TruffleHog JSON / NDJSON (strict secret redaction) ---

type truffleHogRecord struct {
	DetectorName   string `json:"DetectorName"`
	Verified       bool   `json:"Verified"`
	Raw            string `json:"Raw"`
	Redacted       string `json:"Redacted"`
	SourceMetadata struct {
		Data struct {
			Filesystem struct {
				File string `json:"file"`
				Line int    `json:"line"`
			} `json:"Filesystem"`
			Git struct {
				File       string `json:"file"`
				Line       int    `json:"line"`
				Repository string `json:"repository"`
			} `json:"Git"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
}

func detectTruffleHog(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	return hasKeyFold(probe, "DetectorName") && hasKeyFold(probe, "SourceMetadata") || strings.Contains(hint, "trufflehog")
}

func parseTruffleHog(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	recs, err := parseJSONRecords(raw)
	if err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse trufflehog: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "trufflehog"),
		Format:       FormatTruffleHog,
		ArtifactType: "repo",
	}
	out := make([]model.ScanFinding, 0)
	for _, recRaw := range recs {
		var it truffleHogRecord
		if err := json.Unmarshal(recRaw, &it); err != nil {
			continue
		}
		if it.DetectorName == "" {
			continue
		}
		filePath := firstNonEmpty(it.SourceMetadata.Data.Git.File, it.SourceMetadata.Data.Filesystem.File)
		line := it.SourceMetadata.Data.Git.Line
		if line == 0 {
			line = it.SourceMetadata.Data.Filesystem.Line
		}
		if run.Repo == "" && it.SourceMetadata.Data.Git.Repository != "" {
			run.Repo = normalizeRepoSlug(it.SourceMetadata.Data.Git.Repository)
		}
		sev := "high"
		if it.Verified {
			sev = "critical"
		}
		preview := maskSecretPreview(it.Raw)
		desc := fmt.Sprintf("TruffleHog detector %s flagged secret (%s, verified=%v).", it.DetectorName, preview, it.Verified)
		fp := buildFingerprint("trufflehog", model.FindingCategorySecret, it.DetectorName, filePath, strconv.Itoa(line))
		out = append(out, model.ScanFinding{
			Fingerprint: fp,
			Scanner:     run.Scanner,
			Category:    model.FindingCategorySecret,
			RuleID:      it.DetectorName,
			Title:       truncateText("Exposed Secret: "+it.DetectorName, 280),
			Description: truncateText(desc, 1200),
			Severity:    sev,
			FilePath:    filePath,
			StartLine:   line,
			EndLine:     line,
			CodeSnippet: preview,
			Remediation: "Revoke and rotate the credential immediately, purge it from history, and move secrets into a vault.",
		})
	}
	return run, out, nil
}

// --- 9. Google OSV-Scanner JSON ---

type osvScannerReport struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"package"`
			Vulnerabilities []struct {
				ID       string   `json:"id"`
				Aliases  []string `json:"aliases"`
				Summary  string   `json:"summary"`
				Severity []struct {
					Type  string `json:"type"`
					Score string `json:"score"`
				} `json:"severity"`
				DatabaseSpecific struct {
					Severity string `json:"severity"`
				} `json:"database_specific"`
			} `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

func detectOSV(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "osv") {
		return true
	}
	if rawRes, ok := probe["results"]; ok && bytes.Contains(rawRes, []byte(`"packages"`)) && bytes.Contains(rawRes, []byte(`"vulnerabilities"`)) {
		return true
	}
	return false
}

func parseOSV(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var rep osvScannerReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse osv-scanner: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "osv-scanner"),
		Format:       FormatOSV,
		ArtifactType: "repo",
	}
	out := make([]model.ScanFinding, 0)
	for _, r := range rep.Results {
		for _, p := range r.Packages {
			for _, v := range p.Vulnerabilities {
				cve := firstNonEmpty(extractCodePrefix(v.Aliases, "CVE-"), v.ID)
				sev := normalizeSeverity(v.DatabaseSpecific.Severity, 0)
				fp := buildFingerprint("osv-scanner", model.FindingCategorySCA, v.ID, r.Source.Path, p.Package.Name, p.Package.Version)
				out = append(out, model.ScanFinding{
					Fingerprint:      fp,
					Scanner:          run.Scanner,
					Category:         model.FindingCategorySCA,
					RuleID:           v.ID,
					Title:            truncateText(fmt.Sprintf("%s in %s (%s)", cve, p.Package.Name, p.Package.Version), 280),
					Description:      truncateText(v.Summary, 1200),
					Severity:         sev,
					FilePath:         r.Source.Path,
					Package:          p.Package.Name,
					InstalledVersion: p.Package.Version,
					CVE:              cve,
				})
			}
		}
	}
	return run, out, nil
}

// --- 10. Kubescape / kube-bench ---

type kubescapeReport struct {
	ClusterName string `json:"clusterAPIServerInfo"`
	Controls    map[string]struct {
		ControlID string  `json:"controlID"`
		Name      string  `json:"name"`
		BaseScore float64 `json:"baseScore"`
		Status    struct {
			Status string `json:"status"`
		} `json:"status"`
	} `json:"controls"`
	Results []struct {
		ResourceID         string `json:"resourceID"`
		AssociatedControls []struct {
			ControlID string `json:"controlID"`
			Name      string `json:"name"`
			Status    struct {
				Status string `json:"status"`
			} `json:"status"`
		} `json:"associatedControls"`
	} `json:"results"`
}

func detectKubescape(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "kubescape") {
		return true
	}
	return hasKeyFold(probe, "controls") && (hasKeyFold(probe, "summaryDetails") || hasKeyFold(probe, "clusterAPIServerInfo") || hasKeyFold(probe, "results"))
}

func parseKubescape(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var rep kubescapeReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse kubescape: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "kubescape"),
		Format:       FormatKubescape,
		ArtifactType: "cloud",
		Target:       firstNonEmpty(meta.Target, "kubernetes"),
	}
	out := make([]model.ScanFinding, 0)
	for _, r := range rep.Results {
		for _, ac := range r.AssociatedControls {
			if strings.EqualFold(ac.Status.Status, "passed") {
				continue
			}
			ctrl := rep.Controls[ac.ControlID]
			sev := normalizeSeverity("", ctrl.BaseScore)
			fp := buildFingerprint("kubescape", model.FindingCategoryMisconfig, ac.ControlID, r.ResourceID)
			out = append(out, model.ScanFinding{
				Fingerprint: fp,
				Scanner:     run.Scanner,
				Category:    model.FindingCategoryMisconfig,
				RuleID:      ac.ControlID,
				Title:       truncateText(firstNonEmpty(ac.Name, ctrl.Name, ac.ControlID), 280),
				Severity:    sev,
				CVSSScore:   ctrl.BaseScore,
				ResourceID:  r.ResourceID,
			})
		}
	}
	return run, out, nil
}

// --- 11. Checkmarx KICS IaC JSON ---

type kicsReport struct {
	Queries []struct {
		QueryName string `json:"query_name"`
		QueryID   string `json:"query_id"`
		Severity  string `json:"severity"`
		Category  string `json:"category"`
		Desc      string `json:"description"`
		Files     []struct {
			FileName    string `json:"file_name"`
			Line        int    `json:"line"`
			Remediation string `json:"remediation"`
			Resource    string `json:"resource_name"`
		} `json:"files"`
	} `json:"queries"`
}

func detectKICS(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "kics") {
		return true
	}
	if rawQ, ok := getKeyFold(probe, "queries"); ok {
		return hasKeyFold(probe, "kics_version") || bytes.Contains(rawQ, []byte(`"query_id"`)) || bytes.Contains(rawQ, []byte(`"query_name"`))
	}
	return false
}

func parseKICS(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var rep kicsReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse kics: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "kics"),
		Format:       FormatKICS,
		ArtifactType: "repo",
	}
	out := make([]model.ScanFinding, 0)
	for _, q := range rep.Queries {
		for _, f := range q.Files {
			ruleID := firstNonEmpty(q.QueryID, q.QueryName)
			fp := buildFingerprint("kics", model.FindingCategoryIaC, ruleID, f.FileName, f.Resource, strconv.Itoa(f.Line))
			out = append(out, model.ScanFinding{
				Fingerprint: fp,
				Scanner:     run.Scanner,
				Category:    model.FindingCategoryIaC,
				RuleID:      ruleID,
				Title:       truncateText(firstNonEmpty(q.QueryName, ruleID), 280),
				Description: truncateText(q.Desc, 1200),
				Severity:    normalizeSeverity(q.Severity, 0),
				FilePath:    f.FileName,
				StartLine:   f.Line,
				EndLine:     f.Line,
				ResourceID:  f.Resource,
				Remediation: truncateText(f.Remediation, 1024),
			})
		}
	}
	return run, out, nil
}

// --- 12. Snyk JSON ---

type snykReport struct {
	OK              bool   `json:"ok"`
	ProjectName     string `json:"projectName"`
	DisplayTarget   string `json:"displayTargetFile"`
	Vulnerabilities []struct {
		ID          string   `json:"id"`
		Title       string   `json:"title"`
		Description string   `json:"description"`
		Severity    string   `json:"severity"`
		CVSSScore   float64  `json:"cvssScore"`
		PackageName string   `json:"packageName"`
		Version     string   `json:"version"`
		FixedIn     []string `json:"fixedIn"`
		Identifiers struct {
			CVE []string `json:"CVE"`
			CWE []string `json:"CWE"`
		} `json:"identifiers"`
		From []string `json:"from"`
	} `json:"vulnerabilities"`
}

func detectSnyk(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "snyk") {
		return true
	}
	return hasKeyFold(probe, "vulnerabilities") && (hasKeyFold(probe, "packageManager") || hasKeyFold(probe, "displayTargetFile") || hasKeyFold(probe, "dependencyCount"))
}

func parseSnyk(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var rep snykReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse snyk: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "snyk"),
		Format:       FormatSnyk,
		Target:       firstNonEmpty(meta.Target, rep.ProjectName, rep.DisplayTarget),
		ArtifactType: "repo",
	}
	out := make([]model.ScanFinding, 0)
	for _, v := range rep.Vulnerabilities {
		cve := firstSliceItem(v.Identifiers.CVE)
		cwe := firstSliceItem(v.Identifiers.CWE)
		fixed := firstSliceItem(v.FixedIn)
		fp := buildFingerprint("snyk", model.FindingCategorySCA, v.ID, rep.DisplayTarget, v.PackageName, v.Version)
		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          run.Scanner,
			Category:         model.FindingCategorySCA,
			RuleID:           v.ID,
			Title:            truncateText(firstNonEmpty(v.Title, v.ID), 280),
			Description:      truncateText(v.Description, 1200),
			Severity:         normalizeSeverity(v.Severity, v.CVSSScore),
			CVSSScore:        v.CVSSScore,
			FilePath:         rep.DisplayTarget,
			Package:          v.PackageName,
			InstalledVersion: v.Version,
			FixedVersion:     fixed,
			CVE:              cve,
			CWE:              cwe,
		})
	}
	return run, out, nil
}

// --- 13. Wiz Issues / Vulnerabilities JSON ---

type wizIssueRecord struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
	Control     struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"control"`
	SourceRule struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"sourceRule"`
	EntitySnapshot struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		Type          string `json:"type"`
		Region        string `json:"region"`
		CloudPlatform string `json:"cloudPlatform"`
	} `json:"entitySnapshot"`
}

func detectWiz(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "wiz") {
		return true
	}
	return hasKeyFold(probe, "entitySnapshot") && (hasKeyFold(probe, "sourceRule") || hasKeyFold(probe, "control"))
}

func parseWiz(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	recs, err := parseJSONRecords(raw)
	if err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse wiz: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "wiz"),
		Format:       FormatWiz,
		ArtifactType: "cloud",
		Target:       firstNonEmpty(meta.Target, "cloud"),
	}
	out := make([]model.ScanFinding, 0)
	for _, recRaw := range recs {
		var it wizIssueRecord
		if err := json.Unmarshal(recRaw, &it); err != nil {
			continue
		}
		ruleID := firstNonEmpty(it.SourceRule.ID, it.Control.ID, it.ID, "wiz-issue")
		title := firstNonEmpty(it.SourceRule.Name, it.Control.Name, ruleID)
		resID := firstNonEmpty(it.EntitySnapshot.ID, it.EntitySnapshot.Name)
		attrs := map[string]string{}
		if it.EntitySnapshot.CloudPlatform != "" {
			attrs["cloud.provider"] = strings.ToLower(it.EntitySnapshot.CloudPlatform)
		}
		if it.EntitySnapshot.Region != "" {
			attrs["cloud.region"] = it.EntitySnapshot.Region
		}
		if len(attrs) == 0 {
			attrs = nil
		}
		fp := buildFingerprint("wiz", model.FindingCategoryMisconfig, ruleID, resID)
		out = append(out, model.ScanFinding{
			Fingerprint:    fp,
			Scanner:        run.Scanner,
			Category:       model.FindingCategoryMisconfig,
			RuleID:         ruleID,
			Title:          truncateText(title, 280),
			Description:    truncateText(it.Description, 1200),
			Severity:       normalizeSeverity(it.Severity, 0),
			ResourceID:     resID,
			Remediation:    truncateText(it.Remediation, 1024),
			IncomingStatus: normalizeIncomingStatus(it.Status),
			Attrs:          attrs,
		})
	}
	return run, out, nil
}

// --- 14. SonarQube Issues API JSON ---

type sonarQubeReport struct {
	Issues []struct {
		Key       string `json:"key"`
		Rule      string `json:"rule"`
		Severity  string `json:"severity"`
		Component string `json:"component"`
		Line      int    `json:"line"`
		Message   string `json:"message"`
		Status    string `json:"status"`
		Type      string `json:"type"`
	} `json:"issues"`
}

func detectSonarQube(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "sonar") {
		return true
	}
	if rawIssues, ok := getKeyFold(probe, "issues"); ok {
		return bytes.Contains(rawIssues, []byte(`"component"`)) && bytes.Contains(rawIssues, []byte(`"rule"`))
	}
	return false
}

func parseSonarQube(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var rep sonarQubeReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse sonarqube: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "sonarqube"),
		Format:       FormatSonarQube,
		ArtifactType: "repo",
	}
	out := make([]model.ScanFinding, 0)
	for _, it := range rep.Issues {
		sev := normalizeSeverity(it.Severity, 0)
		switch strings.ToUpper(it.Severity) {
		case "BLOCKER":
			sev = "critical"
		case "MAJOR":
			sev = "medium"
		case "MINOR", "INFO":
			sev = "low"
		}
		file := it.Component
		if idx := strings.LastIndexByte(file, ':'); idx >= 0 && idx+1 < len(file) {
			file = file[idx+1:]
		}
		fp := buildFingerprint("sonarqube", model.FindingCategorySAST, it.Rule, file, strconv.Itoa(it.Line))
		out = append(out, model.ScanFinding{
			Fingerprint:    fp,
			Scanner:        run.Scanner,
			Category:       model.FindingCategorySAST,
			RuleID:         firstNonEmpty(it.Rule, it.Key),
			Title:          truncateText(firstNonEmpty(it.Message, it.Rule), 280),
			Severity:       sev,
			FilePath:       file,
			StartLine:      it.Line,
			EndLine:        it.Line,
			IncomingStatus: normalizeIncomingStatus(it.Status),
		})
	}
	return run, out, nil
}

// --- 15. Tenable / Nessus / Qualys JSON ---

type tenableRecord struct {
	PluginID    any      `json:"plugin_id"`
	PluginName  string   `json:"plugin_name"`
	Severity    any      `json:"severity"`
	Description string   `json:"description"`
	Solution    string   `json:"solution"`
	CVE         string   `json:"cve"`
	CVEs        []string `json:"cves"`
	CVSSBase    float64  `json:"cvss3_base_score"`
	AssetHost   string   `json:"asset_hostname"`
	AssetUUID   string   `json:"asset_uuid"`
	State       string   `json:"state"`
	QID         any      `json:"qid"`
	Title       string   `json:"title"`
}

func detectTenable(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "tenable") || strings.Contains(hint, "nessus") || strings.Contains(hint, "qualys") {
		return true
	}
	if rawV, ok := getKeyFold(probe, "vulnerabilities"); ok &&
		(bytes.Contains(rawV, []byte(`"plugin_id"`)) || bytes.Contains(rawV, []byte(`"plugin_name"`)) || bytes.Contains(rawV, []byte(`"qid"`))) {
		return true
	}
	return hasKeyFold(probe, "plugin_id") || hasKeyFold(probe, "plugin_name") || hasKeyFold(probe, "qid")
}

func parseTenable(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var wrapper struct {
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	var recs []json.RawMessage
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) && json.Unmarshal(raw, &wrapper) == nil && len(wrapper.Vulnerabilities) > 0 {
		recs = wrapper.Vulnerabilities
	} else {
		var err error
		recs, err = parseJSONRecords(raw)
		if err != nil {
			return model.ScanRun{}, nil, fmt.Errorf("scans: parse tenable/qualys: %w", err)
		}
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "tenable"),
		Format:       FormatTenable,
		ArtifactType: "cloud",
	}
	out := make([]model.ScanFinding, 0)
	for _, recRaw := range recs {
		var it tenableRecord
		if err := json.Unmarshal(recRaw, &it); err != nil {
			continue
		}
		ruleID := firstNonEmpty(anyToString(it.PluginID), anyToString(it.QID), "tenable-plugin")
		title := firstNonEmpty(it.PluginName, it.Title, ruleID)
		cve := firstNonEmpty(it.CVE, firstSliceItem(it.CVEs))
		resID := firstNonEmpty(it.AssetHost, it.AssetUUID)
		sev := normalizeSeverity(anyToString(it.Severity), it.CVSSBase)
		fp := buildFingerprint(run.Scanner, model.FindingCategorySCA, ruleID, resID, cve)
		out = append(out, model.ScanFinding{
			Fingerprint:    fp,
			Scanner:        run.Scanner,
			Category:       model.FindingCategorySCA,
			RuleID:         ruleID,
			Title:          truncateText(title, 280),
			Description:    truncateText(it.Description, 1200),
			Severity:       sev,
			CVSSScore:      it.CVSSBase,
			CVE:            cve,
			ResourceID:     resID,
			Remediation:    truncateText(it.Solution, 1024),
			IncomingStatus: normalizeIncomingStatus(it.State),
		})
	}
	return run, out, nil
}

// --- 16. CrowdStrike Falcon Spotlight ---

type crowdStrikeEnvelope struct {
	Resources []crowdStrikeRecord `json:"resources"`
}

type crowdStrikeRecord struct {
	ID       string `json:"id"`
	AID      string `json:"aid"`
	Status   string `json:"status"`
	HostInfo struct {
		Hostname string `json:"hostname"`
	} `json:"host_info"`
	CVE struct {
		ID        string  `json:"id"`
		Severity  string  `json:"severity"`
		BaseScore float64 `json:"base_score"`
		Desc      string  `json:"description"`
	} `json:"cve"`
	App struct {
		ProductName string `json:"product_name_normalized"`
		ProductVer  string `json:"product_name_version"`
	} `json:"app"`
}

func detectCrowdStrike(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "crowdstrike") {
		return true
	}
	if rawRes, ok := getKeyFold(probe, "resources"); ok && bytes.Contains(rawRes, []byte(`"aid"`)) && bytes.Contains(rawRes, []byte(`"host_info"`)) {
		return true
	}
	return hasKeyFold(probe, "aid") && hasKeyFold(probe, "host_info")
}

func parseCrowdStrike(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var env crowdStrikeEnvelope
	var items []crowdStrikeRecord
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) && json.Unmarshal(raw, &env) == nil && len(env.Resources) > 0 {
		items = env.Resources
	} else {
		recs, err := parseJSONRecords(raw)
		if err != nil {
			return model.ScanRun{}, nil, fmt.Errorf("scans: parse crowdstrike: %w", err)
		}
		for _, r := range recs {
			var it crowdStrikeRecord
			if json.Unmarshal(r, &it) == nil && (it.CVE.ID != "" || it.ID != "") {
				items = append(items, it)
			}
		}
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "crowdstrike"),
		Format:       FormatCrowdStrike,
		ArtifactType: "cloud",
	}
	out := make([]model.ScanFinding, 0)
	for _, it := range items {
		resID := firstNonEmpty(it.HostInfo.Hostname, it.AID)
		ruleID := firstNonEmpty(it.CVE.ID, it.ID)
		fp := buildFingerprint("crowdstrike", model.FindingCategorySCA, ruleID, resID, it.App.ProductName)
		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          run.Scanner,
			Category:         model.FindingCategorySCA,
			RuleID:           ruleID,
			Title:            truncateText(firstNonEmpty(fmt.Sprintf("%s on %s", ruleID, firstNonEmpty(it.App.ProductName, resID)), ruleID), 280),
			Description:      truncateText(it.CVE.Desc, 1200),
			Severity:         normalizeSeverity(it.CVE.Severity, it.CVE.BaseScore),
			CVSSScore:        it.CVE.BaseScore,
			Package:          it.App.ProductName,
			InstalledVersion: it.App.ProductVer,
			CVE:              it.CVE.ID,
			ResourceID:       resID,
			IncomingStatus:   normalizeIncomingStatus(it.Status),
		})
	}
	return run, out, nil
}

// --- 17. Burp Suite JSON ---

type burpReport struct {
	IssueEvents []struct {
		Issue struct {
			Name              string `json:"name"`
			TypeIndex         int    `json:"type_index"`
			Severity          string `json:"severity"`
			Origin            string `json:"origin"`
			Path              string `json:"path"`
			Description       string `json:"description"`
			RemediationDetail string `json:"remediation"`
		} `json:"issue"`
	} `json:"issue_events"`
}

func detectBurp(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	return hasKeyFold(probe, "issue_events") || strings.Contains(hint, "burp")
}

func parseBurp(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	var rep burpReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse burp: %w", err)
	}
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      firstNonEmpty(meta.Scanner, "burp"),
		Format:       FormatBurp,
		ArtifactType: "dast",
	}
	out := make([]model.ScanFinding, 0)
	for _, ev := range rep.IssueEvents {
		iss := ev.Issue
		if iss.Name == "" {
			continue
		}
		endpoint := strings.TrimRight(iss.Origin, "/") + iss.Path
		if run.Target == "" && iss.Origin != "" {
			run.Target = hostFromURL(iss.Origin)
		}
		ruleID := firstNonEmpty(strconv.Itoa(iss.TypeIndex), iss.Name)
		fp := buildFingerprint("burp", model.FindingCategoryDAST, ruleID, endpoint)
		out = append(out, model.ScanFinding{
			Fingerprint: fp,
			Scanner:     run.Scanner,
			Category:    model.FindingCategoryDAST,
			RuleID:      ruleID,
			Title:       truncateText(iss.Name, 280),
			Description: truncateText(stripSimpleHTML(iss.Description), 1200),
			Severity:    normalizeSeverity(iss.Severity, 0),
			EndpointURL: endpoint,
			Remediation: truncateText(stripSimpleHTML(iss.RemediationDetail), 1024),
		})
	}
	if run.Target == "" {
		run.Target = firstNonEmpty(meta.Target, "dast")
	}
	return run, out, nil
}

// --- Shared helpers for universal parsers ---

func normalizeIncomingStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "resolved", "fixed", "closed", "passed", "pass", "inactive":
		return model.FindingStatusResolved
	case "false_positive", "muted", "suppressed", "dismissed", "wontfix":
		return model.FindingStatusFalsePositive
	case "accepted_risk", "ignored":
		return model.FindingStatusAcceptedRisk
	default:
		return ""
	}
}

func anyToString(v any) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprintf("%v", v))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Silence unused import lint when build tags vary.
var _ = sort.Strings
