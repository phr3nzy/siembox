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
		"ArtifactName": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/increo-api:latest",
		"ArtifactType": "container_image",
		"Metadata": {
			"RepoURL": "git@gitlab.com:increo/b2b-mono.git",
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

	parsed, err := scans.Parse(model.ScanIngestMetadata{Service: "increo-prod-api"}, raw, now)
	if err != nil {
		t.Fatalf("scans.Parse trivy: %v", err)
	}
	if parsed.Run.Scanner != "trivy" || parsed.Run.Repo != "increo/b2b-mono" || parsed.Run.ImageDigest != "sha256:99aa88bb77cc" {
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

	parsed, err := scans.Parse(model.ScanIngestMetadata{Repo: "increo/b2b-mono", Branch: "main"}, raw, now)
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
				"path": "apps/b2b-platform-api/src/common/filters/slack-exception-message.ts",
				"start": {"line": 49, "col": 9},
				"end": {"line": 50, "col": 30},
				"extra": {"message": "Incomplete sanitization 1", "severity": "WARNING", "fingerprint": "requires login", "metadata": {}}
			},
			{
				"check_id": "javascript.audit.detect-replaceall-sanitization",
				"path": "apps/b2b-platform-api/src/common/filters/slack-exception-message.ts",
				"start": {"line": 49, "col": 9},
				"end": {"line": 51, "col": 32},
				"extra": {"message": "Incomplete sanitization 2", "severity": "WARNING", "fingerprint": "requires login", "metadata": {}}
			},
			{
				"check_id": "javascript.audit.detect-replaceall-sanitization",
				"path": "apps/b2b-platform-api/src/common/filters/slack-exception-message.ts",
				"start": {"line": 49, "col": 9},
				"end": {"line": 52, "col": 35},
				"extra": {"message": "Incomplete sanitization 3", "severity": "WARNING", "fingerprint": "requires login", "metadata": {}}
			},
			{
				"check_id": "generic.secrets.detected-api-key",
				"path": "apps/b2b-platform-web/app/config.ts",
				"start": {"line": 12, "col": 5},
				"end": {"line": 12, "col": 40},
				"extra": {"message": "API_KEY=super_secret_inline_token_1234567890", "severity": "ERROR", "fingerprint": "requires login", "metadata": {}}
			},
			{
				"check_id": "generic.secrets.detected-api-key",
				"path": "apps/b2b-platform-web/app/config.ts",
				"start": {"line": 12, "col": 48},
				"end": {"line": 12, "col": 84},
				"extra": {"message": "API_KEY=another_secret_inline_token_0987654321", "severity": "ERROR", "fingerprint": "requires login", "metadata": {}}
			}
		]
	}`)

	parsed, err := scans.Parse(model.ScanIngestMetadata{Repo: "increo/mono", Branch: "main"}, raw, now)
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
	if parsed.Findings[0].Service != "b2b-platform-api" || parsed.Findings[3].Service != "b2b-platform-web" {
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
		"ArtifactName": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/twig-api@sha256:111111111111",
		"ArtifactType": "container_image",
		"Results": [{"Target": "alpine 3.20", "Class": "os-pkgs", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0001", "PkgName": "openssl", "InstalledVersion": "3.3.0", "Severity": "HIGH"}]}]
	}`)
	img2 := []byte(`{
		"SchemaVersion": 2,
		"ArtifactName": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/twig-api@sha256:222222222222",
		"ArtifactType": "container_image",
		"Results": [{"Target": "alpine 3.20", "Class": "os-pkgs", "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-0001", "PkgName": "openssl", "InstalledVersion": "3.3.0", "Severity": "HIGH"}]}]
	}`)
	p1, err := scans.Parse(model.ScanIngestMetadata{Repo: "twig/mono", Branch: "main"}, img1, now)
	if err != nil {
		t.Fatalf("parse img1: %v", err)
	}
	p2, err := scans.Parse(model.ScanIngestMetadata{Repo: "twig/mono", Branch: "main"}, img2, now)
	if err != nil {
		t.Fatalf("parse img2: %v", err)
	}
	if p1.Run.Target != "123456789012.dkr.ecr.eu-west-1.amazonaws.com/twig-api" || p2.Run.Target != p1.Run.Target {
		t.Fatalf("expected stable normalized container target, got %q vs %q", p1.Run.Target, p2.Run.Target)
	}
	if p1.Run.ImageDigest != "sha256:111111111111" || p2.Run.ImageDigest != "sha256:222222222222" {
		t.Fatalf("expected embedded sha256 digest extraction, got %q and %q", p1.Run.ImageDigest, p2.Run.ImageDigest)
	}
	if p1.Findings[0].Fingerprint != p2.Findings[0].Fingerprint {
		t.Fatalf("container CVE fingerprint drifted across image digests: %s vs %s", p1.Findings[0].Fingerprint, p2.Findings[0].Fingerprint)
	}
}
