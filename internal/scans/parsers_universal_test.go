package scans_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/scans"
)

func TestSupportedFormatsCountAndAllPresent(t *testing.T) {
	want := []string{
		scans.FormatSARIF, scans.FormatTrivy, scans.FormatSemgrep, scans.FormatGitleaks,
		scans.FormatNuclei, scans.FormatZAP, scans.FormatCheckov, scans.FormatProwler, scans.FormatASFF,
		scans.FormatGeneric, scans.FormatOCSF, scans.FormatCycloneDX, scans.FormatGitLab,
		scans.FormatGCPSCC, scans.FormatAzureDefender, scans.FormatGrype, scans.FormatTruffleHog,
		scans.FormatOSV, scans.FormatKubescape, scans.FormatKICS, scans.FormatSnyk,
		scans.FormatWiz, scans.FormatSonarQube, scans.FormatTenable, scans.FormatCrowdStrike, scans.FormatBurp,
	}
	got := scans.SupportedFormats()
	if len(got) != len(want) {
		t.Fatalf("SupportedFormats len=%d, want %d: %v", len(got), len(want), got)
	}
	gotSet := make(map[string]bool, len(got))
	for _, f := range got {
		gotSet[f] = true
	}
	for _, w := range want {
		if !gotSet[w] {
			t.Fatalf("missing format %q in SupportedFormats: %v", w, got)
		}
	}
}

func TestUniversalScanParsersAutoDetectAndNormalize(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	rawTruffleSecret := "AKIA" + "IOSFODNN7TEST99"
	rawGitLabSecret := "ghp_" + strings.Repeat("x", 36)
	rawGenericSecret := "sk_live_" + "9876543210testonly0000"

	cases := []struct {
		name      string
		wantFmt   string
		reconcile bool
		scanner   string
		payload   string
		check     func(t *testing.T, p *scans.ParsedScan)
	}{
		{
			name:      "generic",
			wantFmt:   scans.FormatGeneric,
			reconcile: false,
			scanner:   "custom-auditor",
			payload:   `{"schema":"siembox-findings/v1","scanner":"custom-auditor","artifact_type":"repo","repo":"acme/app","findings":[{"rule_id":"GEN-001","title":"Hardcoded key ` + rawGenericSecret + ` found","description":"Found ` + rawGenericSecret + `","severity":"critical","cvss":9.8,"category":"secret","file_path":"config.go","start_line":14,"secret":"` + rawGenericSecret + `","code_snippet":"const k = \"` + rawGenericSecret + `\"","cve":"CVE-2026-0001","package":"auth-sdk","version":"1.2.3","fixed_version":"1.2.4"}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.RuleID != "GEN-001" || f.Severity != "critical" || f.CVSSScore != 9.8 || f.InstalledVersion != "1.2.3" || f.FixedVersion != "1.2.4" {
					t.Fatalf("unexpected generic finding: %+v", f)
				}
				assertNoRawSecret(t, "generic", rawGenericSecret, f)
			},
		},
		{
			name:      "ocsf",
			wantFmt:   scans.FormatOCSF,
			reconcile: false,
			scanner:   "aws-inspector",
			payload:   `{"class_uid":2002,"severity":"High","status":"New","metadata":{"product":{"name":"AWS Inspector","vendor_name":"AWS"}},"cloud":{"provider":"aws","account":{"uid":"123456789012"},"region":"us-east-1"},"finding_info":{"uid":"insp-1","title":"CVE-2024-1234 in openssl"},"vulnerabilities":[{"cve":{"uid":"CVE-2024-1234","cvss":[{"base_score":8.1}]},"affected_packages":[{"name":"openssl","version":"3.0.1","fixed_in_version":"3.0.14"}],"remediation":{"desc":"Upgrade openssl"}}],"resources":[{"uid":"arn:aws:ec2:us-east-1:123:instance/i-1","region":"us-east-1"}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.CVE != "CVE-2024-1234" || f.CVSSScore != 8.1 || f.Package != "openssl" || f.InstalledVersion != "3.0.1" || f.FixedVersion != "3.0.14" || f.Severity != "high" {
					t.Fatalf("unexpected ocsf finding: %+v", f)
				}
			},
		},
		{
			name:      "cyclonedx",
			wantFmt:   scans.FormatCycloneDX,
			reconcile: true,
			scanner:   "cdxgen",
			payload:   `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"api-service","type":"application"}},"components":[{"bom-ref":"pkg:npm/lodash@4.17.20","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}],"vulnerabilities":[{"id":"CVE-2021-23337","description":"Command Injection","recommendation":"Upgrade to 4.17.21","ratings":[{"severity":"high","score":7.2}],"cwes":[77],"affects":[{"ref":"pkg:npm/lodash@4.17.20","versions":[{"version":"4.17.21","status":"unaffected"}]}]}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.CVE != "CVE-2021-23337" || f.Package != "lodash" || f.InstalledVersion != "4.17.20" || f.CVSSScore != 7.2 || f.Severity != "high" {
					t.Fatalf("unexpected cyclonedx finding: %+v", f)
				}
			},
		},
		{
			name:      "gitlab",
			wantFmt:   scans.FormatGitLab,
			reconcile: true,
			scanner:   "gitlab-secrets",
			payload:   `{"version":"15.0.0","schema":"https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v15.0.0/dist/secret-detection-report-format.json","scan":{"type":"secret_detection","scanner":{"id":"gitleaks","name":"Gitleaks"}},"vulnerabilities":[{"id":"gl-1","category":"secret_detection","name":"GitHub PAT","message":"Found token","severity":"Critical","raw_source_code_extract":"GITHUB_TOKEN=` + rawGitLabSecret + `","location":{"file":"ci.yml","start_line":8},"identifiers":[{"type":"gitleaks_rule_id","name":"GitHub","value":"github-pat"}]}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.Category != model.FindingCategorySecret || f.RuleID != "github-pat" || f.FilePath != "ci.yml" || f.StartLine != 8 {
					t.Fatalf("unexpected gitlab finding: %+v", f)
				}
				assertNoRawSecret(t, "gitlab", rawGitLabSecret, f)
			},
		},
		{
			name:      "gcp_scc",
			wantFmt:   scans.FormatGCPSCC,
			reconcile: false,
			scanner:   "gcp-scc",
			payload:   `{"finding":{"name":"organizations/1/sources/2/findings/3","resourceName":"//storage.googleapis.com/public-bucket","state":"ACTIVE","category":"PUBLIC_BUCKET_ACL","severity":"CRITICAL","findingClass":"MISCONFIGURATION","description":"Bucket is public","nextSteps":"Remove allUsers IAM binding"},"resource":{"name":"//storage.googleapis.com/public-bucket","projectDisplayName":"prod-proj","location":"us"}}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.RuleID != "PUBLIC_BUCKET_ACL" || f.Severity != "critical" || f.ResourceID == "" {
					t.Fatalf("unexpected gcp_scc finding: %+v", f)
				}
			},
		},
		{
			name:      "azure_defender",
			wantFmt:   scans.FormatAzureDefender,
			reconcile: false,
			scanner:   "azure-defender",
			payload:   `{"id":"/subscriptions/sub-1/providers/Microsoft.Security/assessments/a1","name":"a1","properties":{"displayName":"SQL Auditing Disabled","severity":"High","description":"Enable auditing","remediationSteps":"Turn on Azure SQL auditing","status":{"code":"Unhealthy"},"resourceDetails":{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Sql/servers/sql1"},"metadata":{"assessmentType":"BuiltIn","severity":"High","description":"Enable auditing"}}}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.Severity != "high" || f.ResourceID == "" {
					t.Fatalf("unexpected azure_defender finding: %+v", f)
				}
			},
		},
		{
			name:      "grype",
			wantFmt:   scans.FormatGrype,
			reconcile: true,
			scanner:   "grype",
			payload:   `{"source":{"type":"image","target":"ghcr.io/acme/api:1.0"},"descriptor":{"name":"grype","version":"0.79.0"},"matches":[{"vulnerability":{"id":"CVE-2023-44487","severity":"High","description":"HTTP/2 rapid reset","fix":{"versions":["1.21.3"]},"cvss":[{"metrics":{"baseScore":7.5}}]},"artifact":{"name":"golang.org/x/net","version":"0.14.0"}}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.CVE != "CVE-2023-44487" || f.Package != "golang.org/x/net" || f.InstalledVersion != "0.14.0" || f.FixedVersion != "1.21.3" || f.CVSSScore != 7.5 {
					t.Fatalf("unexpected grype finding: %+v", f)
				}
			},
		},
		{
			name:      "trufflehog",
			wantFmt:   scans.FormatTruffleHog,
			reconcile: true,
			scanner:   "trufflehog",
			payload:   `{"DetectorName":"AWS","Verified":true,"Raw":"` + rawTruffleSecret + `","Redacted":"AKIA**********","SourceMetadata":{"Data":{"Git":{"file":".env.prod","line":4,"repository":"https://github.com/acme/infra.git"}}}}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.Category != model.FindingCategorySecret || f.Severity != "critical" || f.FilePath != ".env.prod" || f.StartLine != 4 {
					t.Fatalf("unexpected trufflehog finding: %+v", f)
				}
				assertNoRawSecret(t, "trufflehog", rawTruffleSecret, f)
			},
		},
		{
			name:      "osv",
			wantFmt:   scans.FormatOSV,
			reconcile: true,
			scanner:   "osv-scanner",
			payload:   `{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"stdlib","version":"1.22.0"},"vulnerabilities":[{"id":"GO-2024-2687","aliases":["CVE-2024-24786"],"summary":"Infinite loop in protojson","database_specific":{"severity":"HIGH"}}]}]}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.Package != "stdlib" || f.InstalledVersion != "1.22.0" || f.CVE != "CVE-2024-24786" || f.Severity != "high" {
					t.Fatalf("unexpected osv finding: %+v", f)
				}
			},
		},
		{
			name:      "kubescape",
			wantFmt:   scans.FormatKubescape,
			reconcile: false,
			scanner:   "kubescape",
			payload:   `{"clusterAPIServerInfo":"prod-eks","controls":{"C-0012":{"controlID":"C-0012","name":"Privileged container","baseScore":8.5,"status":{"status":"failed"}}},"results":[{"resourceID":"apps/v1/prod/Deployment/web","associatedControls":[{"controlID":"C-0012","name":"Privileged container","status":{"status":"failed"}}]}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.RuleID != "C-0012" || f.ResourceID != "apps/v1/prod/Deployment/web" || f.CVSSScore != 8.5 {
					t.Fatalf("unexpected kubescape finding: %+v", f)
				}
			},
		},
		{
			name:      "kics",
			wantFmt:   scans.FormatKICS,
			reconcile: true,
			scanner:   "kics",
			payload:   `{"queries":[{"query_name":"S3 Bucket Without Versioning","query_id":"kics-s3-1","severity":"MEDIUM","category":"Backup","description":"Enable versioning","files":[{"file_name":"infra/s3.tf","line":22,"remediation":"versioning { enabled = true }","resource_name":"aws_s3_bucket.logs"}]}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.RuleID != "kics-s3-1" || f.FilePath != "infra/s3.tf" || f.StartLine != 22 || f.Severity != "medium" {
					t.Fatalf("unexpected kics finding: %+v", f)
				}
			},
		},
		{
			name:      "snyk",
			wantFmt:   scans.FormatSnyk,
			reconcile: true,
			scanner:   "snyk",
			payload:   `{"ok":false,"projectName":"checkout-web","displayTargetFile":"package-lock.json","packageManager":"npm","vulnerabilities":[{"id":"SNYK-JS-AXIOS-6032459","title":"CSRF in axios","severity":"medium","cvssScore":6.5,"packageName":"axios","version":"1.5.0","fixedIn":["1.6.0"],"identifiers":{"CVE":["CVE-2023-45857"],"CWE":["CWE-352"]}}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.Package != "axios" || f.InstalledVersion != "1.5.0" || f.FixedVersion != "1.6.0" || f.CVE != "CVE-2023-45857" || f.CVSSScore != 6.5 {
					t.Fatalf("unexpected snyk finding: %+v", f)
				}
			},
		},
		{
			name:      "wiz",
			wantFmt:   scans.FormatWiz,
			reconcile: false,
			scanner:   "wiz",
			payload:   `{"id":"wiz-iss-1","status":"OPEN","severity":"CRITICAL","description":"Admin IAM role publicly assumable","remediation":"Restrict trust policy","sourceRule":{"id":"Rule-IAM-1","name":"IAM Trust Wildcard"},"entitySnapshot":{"id":"arn:aws:iam::123:role/Admin","name":"Admin","type":"IAM_ROLE","region":"global","cloudPlatform":"AWS"}}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.Severity != "critical" || f.RuleID != "Rule-IAM-1" || f.ResourceID == "" {
					t.Fatalf("unexpected wiz finding: %+v", f)
				}
			},
		},
		{
			name:      "sonarqube",
			wantFmt:   scans.FormatSonarQube,
			reconcile: true,
			scanner:   "sonarqube",
			payload:   `{"issues":[{"key":"iss-1","rule":"go:S3649","severity":"BLOCKER","component":"acme:internal/db/query.go","line":47,"message":"SQL queries should not be vulnerable to injection attacks","status":"OPEN","type":"VULNERABILITY"}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.RuleID != "go:S3649" || f.Severity != "critical" || f.StartLine != 47 || !strings.HasSuffix(f.FilePath, "query.go") {
					t.Fatalf("unexpected sonarqube finding: %+v", f)
				}
			},
		},
		{
			name:      "tenable-wrapped",
			wantFmt:   scans.FormatTenable,
			reconcile: false,
			scanner:   "tenable",
			payload:   `{"vulnerabilities":[{"plugin_id":19506,"plugin_name":"OpenSSH < 9.8 RegreSSHion","severity":"critical","description":"Remote unauthenticated code execution","solution":"Upgrade OpenSSH >= 9.8","cve":"CVE-2024-6387","cvss3_base_score":8.1,"asset_hostname":"bastion-01","asset_uuid":"uuid-bastion-01","state":"OPEN"}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.CVE != "CVE-2024-6387" || f.CVSSScore != 8.1 || f.Severity != "critical" || f.ResourceID == "" {
					t.Fatalf("unexpected tenable finding: %+v", f)
				}
			},
		},
		{
			name:      "crowdstrike",
			wantFmt:   scans.FormatCrowdStrike,
			reconcile: false,
			scanner:   "crowdstrike",
			payload:   `{"resources":[{"id":"cs-v1","aid":"aid-prod-9","status":"open","host_info":{"hostname":"node-9"},"cve":{"id":"CVE-2024-3094","severity":"CRITICAL","base_score":10.0,"description":"xz backdoor"},"app":{"product_name_normalized":"xz-utils","product_name_version":"5.6.0"}}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.CVE != "CVE-2024-3094" || f.CVSSScore != 10.0 || f.Severity != "critical" || f.Package != "xz-utils" || f.InstalledVersion != "5.6.0" {
					t.Fatalf("unexpected crowdstrike finding: %+v", f)
				}
			},
		},
		{
			name:      "burp",
			wantFmt:   scans.FormatBurp,
			reconcile: false,
			scanner:   "burp",
			payload:   `{"issue_events":[{"issue":{"name":"Cross-site scripting (stored)","type_index":2097408,"severity":"high","origin":"https://app.example","path":"/comments","description":"Stored XSS in comment body","remediation":"HTML-encode untrusted input"}}]}`,
			check: func(t *testing.T, p *scans.ParsedScan) {
				f := p.Findings[0]
				if f.Severity != "high" || f.Category != model.FindingCategoryDAST || f.EndpointURL != "https://app.example/comments" {
					t.Fatalf("unexpected burp finding: %+v", f)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := scans.Parse(model.ScanIngestMetadata{Format: scans.FormatAuto}, []byte(tc.payload), now)
			if err != nil {
				t.Fatalf("Parse(auto): %v", err)
			}
			if parsed.Run.Format != tc.wantFmt {
				t.Fatalf("Format=%q, want %q", parsed.Run.Format, tc.wantFmt)
			}
			if parsed.Reconcile != tc.reconcile {
				t.Fatalf("Reconcile=%v, want %v", parsed.Reconcile, tc.reconcile)
			}
			if len(parsed.Findings) == 0 {
				t.Fatalf("expected >=1 finding, got 0")
			}
			tc.check(t, parsed)
		})
	}
}

func TestYAMLScanMapperAndSecretRedaction(t *testing.T) {
	dir := t.TempDir()
	spec := `
name: acme_internal_scanner
scanner: acme-dast
default_reconcile: false
artifact_type: repo
category: secret
match_has_keys:
  - custom_audit_items
items_path: custom_audit_items
rule_id_path: check.id
title_path: check.title
description_path: check.detail
severity_path: level
file_path: location.path
line_path: location.line
secret_path: raw_token
remediation_path: fix_hint
`
	if err := os.WriteFile(filepath.Join(dir, "acme_scanner.yaml"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	parsers, err := scans.LoadScanMappersFromDir(dir)
	if err != nil || len(parsers) != 1 {
		t.Fatalf("LoadScanMappersFromDir: len=%d err=%v", len(parsers), err)
	}
	scans.SetCustomScanParsers(parsers)
	t.Cleanup(func() { scans.SetCustomScanParsers(nil) })

	rawToken := "xoxb-" + "111222333444-" + "555666777888-TestSlackToken"
	report := `{"custom_audit_items":[{"check":{"id":"ACME-SEC-1","title":"Leaked token ` + rawToken + `","detail":"Matched ` + rawToken + ` in env"},"level":"critical","location":{"path":".env","line":12},"raw_token":"` + rawToken + `","fix_hint":"Rotate bot token"}]}`
	parsed, err := scans.Parse(model.ScanIngestMetadata{Format: scans.FormatAuto}, []byte(report), time.Now().UTC())
	if err != nil {
		t.Fatalf("Parse yaml scan mapper: %v", err)
	}
	if parsed.Run.Format != "acme_internal_scanner" || parsed.Run.Scanner != "acme-dast" || parsed.Reconcile {
		t.Fatalf("unexpected YAML run: %+v", parsed.Run)
	}
	if len(parsed.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(parsed.Findings))
	}
	f := parsed.Findings[0]
	if f.RuleID != "ACME-SEC-1" || f.FilePath != ".env" || f.StartLine != 12 || f.Severity != "critical" {
		t.Fatalf("unexpected YAML finding: %+v", f)
	}
	assertNoRawSecret(t, "yaml_mapper", rawToken, f)
}

func assertNoRawSecret(t *testing.T, label, secret string, f model.ScanFinding) {
	t.Helper()
	for fieldName, val := range map[string]string{
		"Title":       f.Title,
		"Description": f.Description,
		"CodeSnippet": f.CodeSnippet,
		"Remediation": f.Remediation,
	} {
		if strings.Contains(val, secret) {
			t.Fatalf("%s leaked raw secret in %s: %q", label, fieldName, val)
		}
	}
	for k, v := range f.Attrs {
		if strings.Contains(v, secret) {
			t.Fatalf("%s leaked raw secret in Attrs[%q]: %q", label, k, v)
		}
	}
}
