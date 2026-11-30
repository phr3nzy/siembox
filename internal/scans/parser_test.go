package scans_test

import (
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/scans"
)

func TestParseTrivyVulnMisconfigSecretAndLicense(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{
		"SchemaVersion": 2,
		"ArtifactID": "sha256:99aa88bb77cc",
		"ArtifactName": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api:latest",
		"ArtifactType": "container_image",
		"Metadata": {
			"RepoURL": "git@gitlab.com:acme/commerce-mono.git",
			"Branch": "main",
			"Commit": "2e71637f8c0b"
		},
		"Results": [
			{
				"Target": "pnpm-lock.yaml",
				"Class": "lang-pkgs",
				"Type": "pnpm",
				"Vulnerabilities": [
					{
						"VulnerabilityID": "CVE-2025-29927",
						"PkgName": "next",
						"InstalledVersion": "15.1.0",
						"FixedVersion": "15.2.3",
						"Severity": "CRITICAL",
						"Title": "Next.js Middleware Bypass",
						"CweIDs": ["CWE-285"],
						"CVSS": {"nvd": {"V3Score": 9.1}},
						"PkgIdentifier": {"PURL": "pkg:npm/next@15.1.0"}
					}
				],
				"Secrets": [
					{
						"RuleID": "private-key",
						"Category": "AsymmetricPrivateKey",
						"Severity": "HIGH",
						"Title": "Asymmetric Private Key",
						"StartLine": 2,
						"EndLine": 39,
						"Match": "-----BEGIN MOCK KEY----- FAKE_TEST_FIXTURE_ONLY"
					}
				],
				"Misconfigurations": [
					{
						"AVDID": "AVD-DS-0002",
						"Title": "Root container user",
						"Message": "Specify non-root USER",
						"Resolution": "Add USER node",
						"Severity": "MEDIUM",
						"CauseMetadata": {"StartLine": 12, "EndLine": 14}
					}
				],
				"Licenses": [
					{
						"Severity": "LOW",
						"Category": "restricted",
						"PkgName": "agpl-lib",
						"Name": "AGPL-3.0"
					}
				]
			}
		]
	}`)

	parsed, err := scans.Parse(model.ScanIngestMetadata{Service: "checkout-api"}, raw, now)
	if err != nil {
		t.Fatalf("scans.Parse trivy: %v", err)
	}
	if parsed.Run.Scanner != "trivy" || parsed.Run.Repo != "acme/commerce-mono" || parsed.Run.ImageDigest != "sha256:99aa88bb77cc" {
		t.Fatalf("unexpected run metadata: %+v", parsed.Run)
	}
	if len(parsed.Findings) != 4 {
		t.Fatalf("expected 4 findings (vuln, secret, misconfig, license), got %d", len(parsed.Findings))
	}
	if parsed.Findings[0].Category != model.FindingCategoryContainer || parsed.Findings[0].CVE != "CVE-2025-29927" || parsed.Findings[0].CVSSScore != 9.1 {
		t.Fatalf("unexpected container vuln finding: %+v", parsed.Findings[0])
	}
}

func TestParseSemgrepIgnoresRequiresLoginPlaceholderFingerprint(t *testing.T) {
	now := time.Now().UTC()
	raw := []byte(`{
		"version": "1.104.0",
		"results": [
			{
				"check_id": "yaml.docker-compose.security.no-new-privileges",
				"path": "apps/api/docker-compose.yml",
				"start": {"line": 10},
				"end": {"line": 10},
				"extra": {
					"message": "Service db missing no-new-privileges",
					"severity": "WARNING",
					"fingerprint": "requires login",
					"metadata": {"cwe": ["CWE-732: Incorrect Permission"], "impact": "LOW", "likelihood": "LOW"}
				}
			},
			{
				"check_id": "yaml.docker-compose.security.writable-filesystem",
				"path": "apps/api/docker-compose.yml",
				"start": {"line": 25},
				"end": {"line": 25},
				"extra": {
					"message": "Service redis writable rootfs",
					"severity": "ERROR",
					"fingerprint": "requires login",
					"metadata": {"cwe": "CWE-732", "impact": "HIGH", "likelihood": "HIGH"}
				}
			}
		]
	}`)

	parsed, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/commerce-mono", Branch: "main"}, raw, now)
	if err != nil {
		t.Fatalf("scans.Parse semgrep: %v", err)
	}
	if len(parsed.Findings) != 2 {
		t.Fatalf("expected 2 semgrep findings, got %d", len(parsed.Findings))
	}
	if parsed.Findings[0].Fingerprint == parsed.Findings[1].Fingerprint {
		t.Fatalf("semgrep OSS 'requires login' fingerprints collided: %s", parsed.Findings[0].Fingerprint)
	}
	if parsed.Findings[0].CWE != "CWE-732" || parsed.Findings[1].Severity != "critical" {
		t.Fatalf("unexpected semgrep mapping: f0=%+v f1=%+v", parsed.Findings[0], parsed.Findings[1])
	}
}

func TestParseGitleaksRedactsRawSecretsAndHandlesEmptyReports(t *testing.T) {
	now := time.Now().UTC()
	rawSecret := "mock_secret_value_99887766554433221100"
	raw := []byte(`[{
		"RuleID": "stripe-access-token",
		"Description": "Detected Stripe token ` + rawSecret + `",
		"StartLine": 4,
		"EndLine": 4,
		"Match": "STRIPE_SECRET_KEY=` + rawSecret + `",
		"Secret": "` + rawSecret + `",
		"File": ".env.prod",
		"Commit": "abc1234",
		"Author": "alice@acme.io",
		"Fingerprint": ".env.prod:stripe-access-token:4"
	}]`)

	parsed, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/pay"}, raw, now)
	if err != nil {
		t.Fatalf("scans.Parse gitleaks: %v", err)
	}
	if len(parsed.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(parsed.Findings))
	}
	f := parsed.Findings[0]
	if strings.Contains(f.Title, rawSecret) || strings.Contains(f.Description, rawSecret) {
		t.Fatalf("SECURITY BUG: raw secret leaked into persisted finding: %+v", f)
	}
	if f.Severity != "critical" || f.Category != model.FindingCategorySecret {
		t.Fatalf("expected critical secret finding, got %+v", f)
	}

	// Empty array and null Gitleaks report must parse cleanly with 0 findings
	emptyArr, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/pay"}, []byte(`[]`), now)
	if err != nil || len(emptyArr.Findings) != 0 || emptyArr.Run.Scanner != "gitleaks" {
		t.Fatalf("unexpected empty array parse: err=%v parsed=%+v", err, emptyArr)
	}
	nullRep, err := scans.Parse(model.ScanIngestMetadata{Scanner: "gitleaks", Repo: "acme/pay"}, []byte(`null`), now)
	if err != nil || len(nullRep.Findings) != 0 {
		t.Fatalf("unexpected null gitleaks parse: err=%v parsed=%+v", err, nullRep)
	}
}

func TestParseSARIF210AndEnvelopeUnwrap(t *testing.T) {
	now := time.Now().UTC()
	sarifEnvelope := []byte(`{
		"service": "checkout-api",
		"report": {
			"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
			"version": "2.1.0",
			"runs": [{
				"tool": {
					"driver": {
						"name": "CodeQL",
						"rules": [{
							"id": "js/sql-injection",
							"shortDescription": {"text": "Database query built from user-controlled sources"},
							"properties": {
								"tags": ["security", "external/cwe/cwe-089"],
								"security-severity": "9.8"
							}
						}]
					}
				},
				"versionControlProvenance": [{
					"repositoryUri": "https://github.com/acme/checkout-api.git",
					"branch": "main",
					"revisionId": "deadbeef1234"
				}],
				"results": [{
					"ruleId": "js/sql-injection",
					"level": "error",
					"message": {"text": "Query concatenates untrusted req.query.id"},
					"partialFingerprints": {"primaryLocationLineHash": "hash-abc-1"},
					"locations": [{
						"physicalLocation": {
							"artifactLocation": {"uri": "src/orders.ts"},
							"region": {"startLine": 42, "endLine": 44}
						}
					}]
				}]
			}]
		}
	}`)

	parsed, err := scans.Parse(model.ScanIngestMetadata{}, sarifEnvelope, now)
	if err != nil {
		t.Fatalf("scans.Parse sarif envelope: %v", err)
	}
	if parsed.Run.Format != "sarif" || parsed.Run.Scanner != "codeql" || parsed.Run.Repo != "acme/checkout-api" || parsed.Run.Service != "checkout-api" {
		t.Fatalf("unexpected SARIF run metadata: %+v", parsed.Run)
	}
	if len(parsed.Findings) != 1 || parsed.Findings[0].Severity != "critical" || parsed.Findings[0].FilePath != "src/orders.ts" {
		t.Fatalf("unexpected SARIF finding: %+v", parsed.Findings[0])
	}
}

func TestSemgrepSameStartLineChainedExpressionsAndMonorepoServiceInference(t *testing.T) {
	now := time.Now().UTC()
	// Regression for real monorepo chained .replaceAll() findings sharing start.line=49 with end.line=50,51,52
	raw := []byte(`{
		"version": "1.104.0",
		"results": [
			{
				"check_id": "javascript.audit.detect-replaceall-sanitization",
				"path": "apps/checkout-api/src/common/filters/slack-exception-message.ts",
				"start": {"line": 49, "col": 9},
				"end": {"line": 50, "col": 30},
				"extra": {"message": "Incomplete sanitization 1", "severity": "WARNING", "fingerprint": "requires login", "metadata": {}}
			},
			{
				"check_id": "javascript.audit.detect-replaceall-sanitization",
				"path": "apps/checkout-api/src/common/filters/slack-exception-message.ts",
				"start": {"line": 49, "col": 9},
				"end": {"line": 51, "col": 32},
				"extra": {"message": "Incomplete sanitization 2", "severity": "WARNING", "fingerprint": "requires login", "metadata": {}}
			},
			{
				"check_id": "javascript.audit.detect-replaceall-sanitization",
				"path": "apps/checkout-api/src/common/filters/slack-exception-message.ts",
				"start": {"line": 49, "col": 9},
				"end": {"line": 52, "col": 35},
				"extra": {"message": "Incomplete sanitization 3", "severity": "WARNING", "fingerprint": "requires login", "metadata": {}}
			},
			{
				"check_id": "generic.secrets.detected-api-key",
				"path": "apps/storefront-web/app/config.ts",
				"start": {"line": 12, "col": 5},
				"end": {"line": 12, "col": 40},
				"extra": {"message": "API_KEY=super_secret_inline_token_1234567890", "severity": "ERROR", "fingerprint": "requires login", "metadata": {}}
			},
			{
				"check_id": "generic.secrets.detected-api-key",
				"path": "apps/storefront-web/app/config.ts",
				"start": {"line": 12, "col": 48},
				"end": {"line": 12, "col": 84},
				"extra": {"message": "API_KEY=another_secret_inline_token_0987654321", "severity": "ERROR", "fingerprint": "requires login", "metadata": {}}
			}
		]
	}`)

	parsed, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/commerce-mono", Branch: "main"}, raw, now)
	if err != nil {
		t.Fatalf("scans.Parse: %v", err)
	}
	if len(parsed.Findings) != 5 {
		t.Fatalf("expected 5 findings, got %d", len(parsed.Findings))
	}
	seenFP := make(map[string]bool)
	for i, f := range parsed.Findings {
		if seenFP[f.Fingerprint] {
			t.Fatalf("finding %d collided on fingerprint %s: %+v", i, f.Fingerprint, f)
		}
		seenFP[f.Fingerprint] = true
	}
	if parsed.Findings[0].Service != "checkout-api" || parsed.Findings[3].Service != "storefront-web" {
		t.Fatalf("expected automatic monorepo service inference, got %q and %q", parsed.Findings[0].Service, parsed.Findings[3].Service)
	}
	if strings.Contains(parsed.Findings[3].Description, "super_secret_inline_token_1234567890") {
		t.Fatalf("expected inline Semgrep secret assignment to be masked: %+v", parsed.Findings[3])
	}
}

func TestSARIFMultiKeyFingerprintsAreDeterministicAndTrivyImageDigestNormalizesTarget(t *testing.T) {
	now := time.Now().UTC()
	sarifRaw := []byte(`{
		"version": "2.1.0",
		"runs": [{
			"tool": {"driver": {"name": "Semgrep OSS"}},
			"results": [{
				"ruleId": "js.xss",
				"level": "warning",
				"message": {"text": "XSS sink"},
				"partialFingerprints": {
					"primaryLocationLineHash": "hash-line-aaa",
					"primaryLocationStartColumnFingerprint": "col-7",
					"versionFingerprint": "v2-xyz"
				},
				"locations": [{"physicalLocation": {"artifactLocation": {"uri": "web/index.tsx"}, "region": {"startLine": 18, "startColumn": 7}}}]
			}]
		}]
	}`)

	var baselineFP string
	for iter := 0; iter < 40; iter++ {
		p, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/web", Branch: "main"}, sarifRaw, now)
		if err != nil {
			t.Fatalf("iter %d parse: %v", iter, err)
		}
		if iter == 0 {
			baselineFP = p.Findings[0].Fingerprint
		} else if p.Findings[0].Fingerprint != baselineFP {
			t.Fatalf("SARIF fingerprint changed across iterations (%q != %q) due to Go map randomization", p.Findings[0].Fingerprint, baselineFP)
		}
	}

	// Trivy container image scans across consecutive @sha256 digests / tags must produce the exact same Target & CVE Fingerprint!
	img1 := []byte(`{
		"SchemaVersion": 2,
		"ArtifactName": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api@sha256:111111111111",
		"ArtifactType": "container_image",
		"Results": [{"Target": "alpine 3.20", "Class": "os-pkgs", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0001", "PkgName": "openssl", "InstalledVersion": "3.3.0", "Severity": "HIGH"}]}]
	}`)
	img2 := []byte(`{
		"SchemaVersion": 2,
		"ArtifactName": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api@sha256:222222222222",
		"ArtifactType": "container_image",
		"Results": [{"Target": "alpine 3.20", "Class": "os-pkgs", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0001", "PkgName": "openssl", "InstalledVersion": "3.3.0", "Severity": "HIGH"}]}]
	}`)
	p1, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/commerce-mono", Branch: "main"}, img1, now)
	if err != nil {
		t.Fatalf("parse img1: %v", err)
	}
	p2, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/commerce-mono", Branch: "main"}, img2, now)
	if err != nil {
		t.Fatalf("parse img2: %v", err)
	}
	if p1.Run.Target != "123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api" || p2.Run.Target != p1.Run.Target {
		t.Fatalf("expected stable normalized container target, got %q vs %q", p1.Run.Target, p2.Run.Target)
	}
	if p1.Run.ImageDigest != "sha256:111111111111" || p2.Run.ImageDigest != "sha256:222222222222" {
		t.Fatalf("expected embedded sha256 digest extraction, got %q and %q", p1.Run.ImageDigest, p2.Run.ImageDigest)
	}
	if p1.Findings[0].Fingerprint != p2.Findings[0].Fingerprint {
		t.Fatalf("container CVE fingerprint drifted across image digests: %s vs %s", p1.Findings[0].Fingerprint, p2.Findings[0].Fingerprint)
	}
}

func TestParseNucleiZAPCheckovProwlerASFF(t *testing.T) {
	now := time.Date(2026, 11, 30, 6, 0, 0, 0, time.UTC)

	// 1. Nuclei JSONL (DAST, reconcile defaults false)
	nucleiJSONL := []byte(
		`{"template-id":"sqli-error-orders","info":{"name":"Orders SQL Injection","severity":"critical","description":"SQL error on order filter","remediation":"Use parameterized queries","classification":{"cve-id":["CVE-2025-9999"],"cwe-id":["CWE-89"],"cvss-score":9.4}},"host":"https://api.acme-shop.internal","matched-at":"https://api.acme-shop.internal/v1/orders?id=1'","curl-command":"curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef0123456789' https://api.acme-shop.internal/v1/orders"}` + "\n" +
			`{"template-id":"exposed-actuator","info":{"name":"Spring Actuator Exposed","severity":"high","description":"Actuator heapdump accessible"},"host":"https://api.acme-shop.internal","matched-at":"https://api.acme-shop.internal/actuator/env"}`,
	)
	pNuc, err := scans.Parse(model.ScanIngestMetadata{Environment: "prod"}, nucleiJSONL, now)
	if err != nil {
		t.Fatalf("parse nuclei jsonl: %v", err)
	}
	if pNuc.Run.Format != scans.FormatNuclei || pNuc.Run.ArtifactType != "dast" || pNuc.Reconcile {
		t.Fatalf("unexpected nuclei run metadata: run=%+v reconcile=%v", pNuc.Run, pNuc.Reconcile)
	}
	if len(pNuc.Findings) != 2 || pNuc.Findings[0].Category != model.FindingCategoryDAST || pNuc.Findings[0].Severity != "critical" {
		t.Fatalf("unexpected nuclei findings: %+v", pNuc.Findings)
	}
	if pNuc.Findings[0].EndpointURL != "https://api.acme-shop.internal/v1/orders?id=1'" || pNuc.Findings[0].Remediation != "Use parameterized queries" || pNuc.Findings[0].CWE != "CWE-89" {
		t.Fatalf("unexpected nuclei detail fields: %+v", pNuc.Findings[0])
	}
	if strings.Contains(pNuc.Findings[0].Attrs["curl_hint"], "eyJhbGciOiJIUzI1NiJ9") {
		t.Fatalf("JWT leaked in nuclei curl_hint: %s", pNuc.Findings[0].Attrs["curl_hint"])
	}

	// 2. OWASP ZAP JSON (DAST, reconcile defaults false)
	zapRaw := []byte(`{
		"@version": "2.15.0",
		"site": [{
			"@name": "https://app.acme-shop.internal",
			"@host": "app.acme-shop.internal",
			"alerts": [{
				"pluginid": "40018",
				"alert": "SQL Injection",
				"riskcode": "3",
				"riskdesc": "High (Medium)",
				"cweid": "89",
				"desc": "<p>SQL injection may be possible.</p>",
				"solution": "<p>Use prepared statements.</p>",
				"instances": [{"uri": "https://app.acme-shop.internal/api/orders", "method": "POST"}]
			}]
		}]
	}`)
	pZAP, err := scans.Parse(model.ScanIngestMetadata{Environment: "prod"}, zapRaw, now)
	if err != nil {
		t.Fatalf("parse zap: %v", err)
	}
	if pZAP.Run.Format != scans.FormatZAP || pZAP.Run.ArtifactType != "dast" || pZAP.Reconcile {
		t.Fatalf("unexpected zap run: %+v reconcile=%v", pZAP.Run, pZAP.Reconcile)
	}
	if len(pZAP.Findings) != 1 || pZAP.Findings[0].Category != model.FindingCategoryDAST || pZAP.Findings[0].EndpointURL != "POST https://app.acme-shop.internal/api/orders" || pZAP.Findings[0].CWE != "CWE-89" || !strings.Contains(pZAP.Findings[0].Remediation, "prepared statements") {
		t.Fatalf("unexpected zap finding: %+v", pZAP.Findings)
	}

	// 3. Checkov JSON array (IaC + code_block snippet + resource_id)
	checkovRaw := []byte(`[{
		"check_type": "terraform",
		"results": {
			"failed_checks": [{
				"check_id": "CKV_AWS_24",
				"check_name": "Ensure no security groups allow ingress from 0.0.0.0:0 to port 5432",
				"severity": "CRITICAL",
				"file_path": "/infra/terraform/rds.tf",
				"file_line_range": [26, 32],
				"resource": "aws_security_group.rds_public",
				"guideline": "Restrict ingress CIDR blocks to VPC private subnets.",
				"code_block": [
					[26, "resource \"aws_security_group\" \"rds_public\" {\n"],
					[27, "  ingress {\n"],
					[28, "    cidr_blocks = [\"0.0.0.0/0\"]\n"],
					[29, "    from_port   = 5432\n"]
				]
			}]
		}
	}]`)
	pChk, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/commerce-mono", Branch: "main"}, checkovRaw, now)
	if err != nil {
		t.Fatalf("parse checkov: %v", err)
	}
	if pChk.Run.Format != scans.FormatCheckov || len(pChk.Findings) != 1 {
		t.Fatalf("unexpected checkov result: run=%+v findings=%+v", pChk.Run, pChk.Findings)
	}
	cf := pChk.Findings[0]
	if cf.Category != model.FindingCategoryIaC || cf.ResourceID != "aws_security_group.rds_public" || cf.SnippetStartLine != 26 || !strings.Contains(cf.CodeSnippet, "0.0.0.0/0") || cf.Remediation == "" {
		t.Fatalf("unexpected checkov finding: %+v", cf)
	}

	// 4. Prowler JSON v3/v4 + OCSF (reconcile defaults false, PASS -> resolved)
	prowlerRaw := []byte(`[
		{
			"CheckID": "rds_instance_no_public_access",
			"CheckTitle": "RDS instance should not be publicly accessible",
			"Severity": "critical",
			"Status": "FAIL",
			"StatusExtended": "RDS DB acme-prod is publicly accessible",
			"Region": "eu-west-1",
			"AccountId": "123456789012",
			"ResourceArn": "arn:aws:rds:eu-west-1:123456789012:db:orders-prod",
			"Remediation": {"Recommendation": {"Text": "Disable public accessibility on RDS instance"}},
			"Compliance": {"CIS-2.0": ["2.3.2"], "SOC2": ["CC6.1"]}
		},
		{
			"CheckID": "s3_account_level_public_access_blocks",
			"CheckTitle": "S3 Block Public Access enabled",
			"Severity": "high",
			"Status": "PASS",
			"StatusExtended": "Account block public access enabled",
			"Region": "eu-west-1",
			"AccountId": "123456789012",
			"ResourceArn": "arn:aws:s3:::acme-prod-bucket"
		}
	]`)
	pProw, err := scans.Parse(model.ScanIngestMetadata{Environment: "prod"}, prowlerRaw, now)
	if err != nil {
		t.Fatalf("parse prowler: %v", err)
	}
	if pProw.Run.Format != scans.FormatProwler || pProw.Run.ArtifactType != "cloud" || pProw.Reconcile {
		t.Fatalf("unexpected prowler run: %+v reconcile=%v", pProw.Run, pProw.Reconcile)
	}
	if len(pProw.Findings) != 2 || pProw.Findings[0].Category != model.FindingCategoryMisconfig || pProw.Findings[0].ResourceID != "arn:aws:rds:eu-west-1:123456789012:db:orders-prod" || pProw.Findings[1].IncomingStatus != model.FindingStatusResolved {
		t.Fatalf("unexpected prowler findings: %+v", pProw.Findings)
	}

	// 5. AWS Security Hub ASFF (ARCHIVED/PASSED -> resolved, SUPPRESSED -> false_positive, reconcile defaults false)
	asffRaw := []byte(`{
		"Findings": [
			{
				"SchemaVersion": "2018-10-08",
				"Id": "arn:aws:securityhub:eu-west-1:123456789012:subscription/aws-foundational-security-best-practices/v/1.0.0/RDS.2/finding/1",
				"GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/RDS.2",
				"AwsAccountId": "123456789012",
				"Region": "eu-west-1",
				"Title": "RDS.2 RDS DB instances should prohibit public access",
				"Description": "Public access enabled on DB instance.",
				"Severity": {"Label": "CRITICAL"},
				"RecordState": "ACTIVE",
				"Workflow": {"Status": "NEW"},
				"Compliance": {"Status": "FAILED", "RelatedRequirements": ["CIS AWS 2.3.2"]},
				"Resources": [{"Type": "AwsRdsDbInstance", "Id": "arn:aws:rds:eu-west-1:123456789012:db:orders-prod"}],
				"Remediation": {"Recommendation": {"Text": "Modify DB instance to disable PubliclyAccessible."}}
			},
			{
				"SchemaVersion": "2018-10-08",
				"Id": "arn:aws:securityhub:eu-west-1:123456789012:subscription/aws-foundational-security-best-practices/v/1.0.0/RDS.2/finding/1",
				"GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/RDS.2",
				"AwsAccountId": "123456789012",
				"Region": "eu-west-1",
				"Title": "RDS.2 RDS DB instances should prohibit public access",
				"Severity": {"Label": "CRITICAL"},
				"RecordState": "ARCHIVED",
				"Workflow": {"Status": "RESOLVED"},
				"Compliance": {"Status": "PASSED"},
				"Resources": [{"Type": "AwsRdsDbInstance", "Id": "arn:aws:rds:eu-west-1:123456789012:db:orders-prod"}]
			},
			{
				"SchemaVersion": "2018-10-08",
				"Id": "arn:aws:securityhub:eu-west-1:123456789012:subscription/S3.1/finding/2",
				"GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/S3.1",
				"AwsAccountId": "123456789012",
				"Region": "eu-west-1",
				"Title": "S3.1 Block Public Access",
				"Severity": {"Label": "HIGH"},
				"RecordState": "ACTIVE",
				"Workflow": {"Status": "SUPPRESSED"},
				"Resources": [{"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::acme-assets"}]
			}
		]
	}`)
	pASFF, err := scans.Parse(model.ScanIngestMetadata{Environment: "prod"}, asffRaw, now)
	if err != nil {
		t.Fatalf("parse asff: %v", err)
	}
	if pASFF.Run.Format != scans.FormatASFF || pASFF.Run.ArtifactType != "cloud" || pASFF.Reconcile {
		t.Fatalf("unexpected asff run: %+v reconcile=%v", pASFF.Run, pASFF.Reconcile)
	}
	if len(pASFF.Findings) != 3 {
		t.Fatalf("expected 3 asff findings, got %d", len(pASFF.Findings))
	}
	if pASFF.Findings[0].Fingerprint != pASFF.Findings[1].Fingerprint {
		t.Fatalf("ACTIVE and ARCHIVED/RESOLVED ASFF findings for same resource must share fingerprint: %s vs %s", pASFF.Findings[0].Fingerprint, pASFF.Findings[1].Fingerprint)
	}
	if pASFF.Findings[0].IncomingStatus != "" || pASFF.Findings[1].IncomingStatus != model.FindingStatusResolved || pASFF.Findings[2].IncomingStatus != model.FindingStatusFalsePositive {
		t.Fatalf("unexpected ASFF native lifecycle statuses: %q %q %q", pASFF.Findings[0].IncomingStatus, pASFF.Findings[1].IncomingStatus, pASFF.Findings[2].IncomingStatus)
	}
}

func TestCodeSnippetRedactionNeverLeaksSecrets(t *testing.T) {
	now := time.Now().UTC()
	awsKeyID := "AKIA" + "IOSFODNN7EXAMPLE"
	awsSecret := "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY"
	stripeSecret := "sk_" + "live_" + "51H99887766554433221100AABBCCDD"
	ghSecret := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
	pemBody := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj"

	rawSnippet := strings.Join([]string{
		`const cfg = {`,
		`  AWS_ACCESS_KEY_ID: "` + awsKeyID + `",`,
		`  AWS_SECRET_ACCESS_KEY: "` + awsSecret + `",`,
		`  STRIPE_KEY: "` + stripeSecret + `",`,
		`  GH_TOKEN: "` + ghSecret + `",`,
		`  PEM: "-----BEGIN PRIVATE KEY-----\n` + pemBody + `\n-----END PRIVATE KEY-----"`,
		`};`,
		strings.Repeat("// padding line for 1024-byte truncation verification\n", 30),
	}, "\n")

	redacted := scans.RedactCodeSnippet(rawSnippet, 1024)
	if len(redacted) > 1024 {
		t.Fatalf("expected redacted snippet <= 1024 bytes, got %d", len(redacted))
	}
	for _, secret := range []string{awsSecret, stripeSecret, ghSecret, pemBody, awsKeyID} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("SECURITY BUG: secret %q survived RedactCodeSnippet:\n%s", secret, redacted)
		}
	}

	// Verify Semgrep extra.lines passes through secret redaction automatically.
	semgrepRaw := []byte(`{
		"version": "1.104.0",
		"results": [{
			"check_id": "ts.security.raw-sql",
			"path": "apps/checkout-api/src/orders/orders.controller.ts",
			"start": {"line": 142},
			"end": {"line": 144},
			"extra": {
				"message": "Raw SQL interpolation",
				"severity": "ERROR",
				"lines": "const key = \"` + stripeSecret + `\";\ndb.query(\"SELECT * FROM orders WHERE id=\" + req.id);",
				"fix": "Use parameterized $1 bindings",
				"fingerprint": "requires login",
				"metadata": {"impact": "HIGH", "likelihood": "HIGH"}
			}
		}]
	}`)
	parsed, err := scans.Parse(model.ScanIngestMetadata{Repo: "acme/commerce-mono", Branch: "main"}, semgrepRaw, now)
	if err != nil {
		t.Fatalf("parse semgrep with lines: %v", err)
	}
	if len(parsed.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(parsed.Findings))
	}
	f := parsed.Findings[0]
	if f.CodeSnippet == "" || f.SnippetStartLine != 142 || f.Remediation != "Use parameterized $1 bindings" {
		t.Fatalf("expected snippet and remediation extracted, got %+v", f)
	}
	if strings.Contains(f.CodeSnippet, stripeSecret) {
		t.Fatalf("SECURITY BUG: Stripe secret leaked in Semgrep CodeSnippet: %s", f.CodeSnippet)
	}

	// Verify server-side envelope snippet redaction & Prowler OCSF + SARIF contextRegion extraction.
	envWithRawSecret := []byte(`{
		"repo": "acme/commerce-mono",
		"branch": "main",
		"snippets": {
			"src/auth.ts:12": {"code_snippet": "const aws = \"` + awsSecret + `\";\nconst ok = true;", "snippet_start_line": 11}
		},
		"report": {
			"version": "1.104.0",
			"results": [{
				"check_id": "ts.security.auth-check",
				"path": "src/auth.ts",
				"start": {"line": 12},
				"end": {"line": 12},
				"extra": {"message": "Auth issue", "severity": "ERROR", "lines": "requires login", "fingerprint": "requires login"}
			}]
		}
	}`)
	pEnv, err := scans.Parse(model.ScanIngestMetadata{}, envWithRawSecret, now)
	if err != nil {
		t.Fatalf("parse envelope snippet: %v", err)
	}
	if len(pEnv.Findings) != 1 || pEnv.Findings[0].CodeSnippet == "" || strings.Contains(pEnv.Findings[0].CodeSnippet, awsSecret) {
		t.Fatalf("expected server-side redacted envelope snippet, got %+v", pEnv.Findings)
	}

	prowlerOCSF := []byte(`[{
		"status_code": "FAIL",
		"status_detail": "Security group allows 0.0.0.0/0",
		"severity": "Critical",
		"finding_info": {"uid": "ec2_sg_open", "title": "Open SG"},
		"resources": [{"uid": "arn:aws:ec2:eu-west-1:123456789012:security-group/sg-123", "region": "eu-west-1"}],
		"cloud": {"account": {"uid": "123456789012"}, "region": "eu-west-1"},
		"remediation": {"desc": "Restrict SG ingress"}
	}]`)
	pOCSF, err := scans.Parse(model.ScanIngestMetadata{}, prowlerOCSF, now)
	if err != nil || pOCSF.Run.Format != scans.FormatProwler || len(pOCSF.Findings) != 1 || pOCSF.Findings[0].ResourceID != "arn:aws:ec2:eu-west-1:123456789012:security-group/sg-123" {
		t.Fatalf("unexpected prowler OCSF parse: err=%v parsed=%+v", err, pOCSF)
	}

	// Regression: quoted passwords containing spaces and embedded URI connection-string passwords must be redacted.
	spacedPass := "my super secret passphrase 2026"
	uriPass := "S3cr3tDbP4ss99"
	rawConnSnippet := "DATABASE_PASSWORD = \"" + spacedPass + "\"\nDATABASE_URL = \"postgres://admin:" + uriPass + "@rds-prod.internal:5432/acme\"\nREDIS_URL = \"redis://:" + uriPass + "@redis.internal:6379\""
	redactedConn := scans.RedactCodeSnippet(rawConnSnippet, 1024)
	for _, leaked := range []string{spacedPass, "passphrase", uriPass} {
		if strings.Contains(redactedConn, leaked) {
			t.Fatalf("SECURITY BUG: RedactCodeSnippet leaked %q in:\n%s", leaked, redactedConn)
		}
	}
}
