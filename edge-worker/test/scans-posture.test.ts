import { describe, expect, it } from 'vitest';
import { compressGzip } from '../src/storage';
import type {
  CommandAssetDossier,
  CommandGraphResponse,
  CommandSitrepResponse,
  ScanFinding,
  ScanSummaryResponse,
} from '../src/types';
import { createTestWorkspace, loginAsOwner, reqJSON } from './helpers';

const INGEST_KEY = 'sbx_ing_testseedkey0123456789abcdef';

describe('multi-format scan ingest, gzip, dedup/reconcile & posture correlation', () => {
  it('ingests gzipped SARIF with --attach-source ({report, snippets}) and X-Siembox-* headers', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    const sarif = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'Semgrep',
              rules: [
                {
                  id: 'go.lang.security.sql-injection',
                  shortDescription: { text: 'SQL query built from untrusted input' },
                  properties: {
                    tags: ['security', 'CWE-89'],
                    'security-severity': '9.2',
                  },
                },
              ],
            },
          },
          results: [
            {
              ruleId: 'go.lang.security.sql-injection',
              level: 'error',
              message: { text: 'Unsanitized input passed to db.Query' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'internal/api/query.go' },
                    region: { startLine: 42, endLine: 44 },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const envelope = {
      report: sarif,
      snippets: {
        'internal/api/query.go:42': {
          code_snippet:
            'apiKey := "ghp_1234567890123456789012345"\ndb.Query("SELECT * FROM users WHERE id=" + req.ID)',
          snippet_start_line: 41,
        },
      },
    };

    const gzBody = await compressGzip(JSON.stringify(envelope));
    const uploadRes = await reqJSON<{
      run: { id: string; scanner: string; repo: string; gate_failed: boolean };
      ingested_findings: number;
      critical_count: number;
    }>(core, 'POST', '/api/v1/ingest/scan', {
      token: INGEST_KEY,
      body: gzBody,
      headers: {
        'Content-Type': 'application/json',
        'Content-Encoding': 'gzip',
        'X-Siembox-Repo': 'phr3nzy/siembox',
        'X-Siembox-Branch': 'main',
        'X-Siembox-Commit': 'deadbeef1234',
        'X-Siembox-Service': 'siemboxd',
        'X-Siembox-Env': 'prod',
      },
    });

    expect(uploadRes.status).toBe(200);
    expect(uploadRes.data.ingested_findings).toBe(1);
    expect(uploadRes.data.critical_count).toBe(1);
    expect(uploadRes.data.run.scanner).toBe('semgrep');
    expect(uploadRes.data.run.repo).toBe('phr3nzy/siembox');
    expect(uploadRes.data.run.gate_failed).toBe(true);

    // Also test { format, payload, snippets } envelope variant + govulncheck SARIF
    const govulnSarif = {
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'govulncheck',
              rules: [
                {
                  id: 'GO-2025-1234',
                  shortDescription: { text: 'HTTP/2 rapid reset DoS in golang.org/x/net' },
                  properties: { 'security-severity': '7.5' },
                },
              ],
            },
          },
          results: [
            {
              ruleId: 'GO-2025-1234',
              level: 'error',
              message: { text: 'Vulnerable call path in net/http2' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'go.mod' },
                    region: { startLine: 12 },
                  },
                },
              ],
            },
          ],
        },
      ],
    };
    const payloadEnv = { format: 'sarif', payload: govulnSarif, snippets: {} };
    const govulnRes = await reqJSON(core, 'POST', '/api/v1/ingest/scan?repo=phr3nzy/siembox&branch=main&service=siemboxd&scanner=govulncheck', {
      token: INGEST_KEY,
      body: payloadEnv,
    });
    expect(govulnRes.status).toBe(200);

    // Send live runtime NDJSON telemetry so siemboxd becomes Runtime-Exposed
    const ndjsonRes = await reqJSON<{ ingested: number }>(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body:
        JSON.stringify({
          service: 'siemboxd',
          severity: 'WARN',
          body: 'Blocked SQLi probe on /api/v1/query',
          WAFAction: 'block',
          ClientIP: '198.51.100.77',
        }) + '\n',
      headers: { 'Content-Type': 'application/x-ndjson' },
    });
    expect(ndjsonRes.status).toBe(200);
    expect(ndjsonRes.data.ingested).toBe(1);

    // Check scan summary & redacted code snippet
    const sumRes = await reqJSON<ScanSummaryResponse>(core, 'GET', '/api/v1/scans/summary', {
      token: ownerToken,
    });
    expect(sumRes.status).toBe(200);
    expect(sumRes.data.open_findings).toBe(2);
    expect(sumRes.data.critical_open).toBe(1);
    expect(sumRes.data.high_open).toBe(1);
    expect(sumRes.data.runtime_exposed_count).toBe(2);
    expect(sumRes.data.by_category.sast).toBe(1);
    expect(sumRes.data.by_category.sca).toBe(1);

    const findsRes = await reqJSON<{ findings: ScanFinding[] }>(
      core,
      'GET',
      '/api/v1/scans/findings',
      { token: ownerToken }
    );
    const sastFinding = findsRes.data.findings.find((f) => f.category === 'sast');
    expect(sastFinding?.code_snippet).toContain('[REDACTED_GITHUB_TOKEN]');
    expect(sastFinding?.code_snippet).not.toContain('ghp_1234567890123456789012345');
    expect(sastFinding?.runtime_exposed).toBe(true);

    // Verify Posture Sitrep, Service & Threat Map, Auto-Derived Attack Story & Asset Inspector Dossier
    const sitrepRes = await reqJSON<CommandSitrepResponse>(
      core,
      'GET',
      '/api/v1/command/sitrep?range=24h',
      { token: ownerToken }
    );
    expect(sitrepRes.status).toBe(200);
    expect(sitrepRes.data.summary?.posture.sast).toBe(1);
    expect(sitrepRes.data.summary?.posture.sca).toBe(1);
    expect(sitrepRes.data.summary?.active_stories).toBeGreaterThanOrEqual(1);
    expect(sitrepRes.data.toxic_combinations?.length).toBeGreaterThanOrEqual(1);
    expect(sitrepRes.data.toxic_combinations?.[0].score).toBeGreaterThanOrEqual(70);

    const graphRes = await reqJSON<CommandGraphResponse>(
      core,
      'GET',
      '/api/v1/command/graph?range=24h',
      { token: ownerToken }
    );
    expect(graphRes.status).toBe(200);
    expect(graphRes.data.nodes.some((n) => n.id === 'service:siemboxd')).toBe(true);
    expect(graphRes.data.nodes.some((n) => n.id === 'repo:phr3nzy/siembox')).toBe(true);
    expect(graphRes.data.edges.length).toBeGreaterThanOrEqual(1);

    const dossierRes = await reqJSON<CommandAssetDossier>(
      core,
      'GET',
      '/api/v1/command/assets/service/siemboxd',
      { token: ownerToken }
    );
    expect(dossierRes.status).toBe(200);
    expect(dossierRes.data.findings.length).toBe(2);
    expect(dossierRes.data.stories.length).toBeGreaterThanOrEqual(1);
    expect(dossierRes.data.findings[0].file_path).toBeTruthy();

    // Story promote to Case & triage
    const storyId = dossierRes.data.stories[0].id;
    const promoRes = await reqJSON<{ case: { id: string }; story: { case_id: string } }>(
      core,
      'POST',
      `/api/v1/command/stories/${storyId}/promote`,
      { token: ownerToken, body: {} }
    );
    expect(promoRes.status).toBe(200);
    expect(promoRes.data.case.id).toBeTruthy();
    expect(promoRes.data.story.case_id).toBe(promoRes.data.case.id);
  });

  it('parses Trivy, Semgrep ("requires login"), Gitleaks (secret redacted), and reconciles absent findings', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    // 1. Gitleaks native JSON with secret that MUST be redacted
    const rawSecret = 'mock_secret_value_99887766554433221100';
    const gitleaksRes = await reqJSON<{ ingested_findings: number; secret_count: number }>(
      core,
      'POST',
      '/api/v1/ingest/scan?format=gitleaks&repo=phr3nzy/siembox&branch=main&service=siembox-platform',
      {
        token: INGEST_KEY,
        body: [
          {
            RuleID: 'stripe-access-token',
            Description: `Detected Stripe token ${rawSecret}`,
            StartLine: 4,
            EndLine: 4,
            Match: `STRIPE_SECRET_KEY=${rawSecret}`,
            Secret: rawSecret,
            File: '.env.example',
            Commit: 'abc1234',
            Fingerprint: '.env.example:stripe-access-token:4',
          },
        ],
      }
    );
    expect(gitleaksRes.status).toBe(200);
    expect(gitleaksRes.data.secret_count).toBe(1);

    const findsAfterGit = await reqJSON<{ findings: ScanFinding[] }>(
      core,
      'GET',
      '/api/v1/scans/findings?scanner=gitleaks',
      { token: ownerToken }
    );
    const gl = findsAfterGit.data.findings[0];
    expect(gl.title).not.toContain(rawSecret);
    expect(gl.description).not.toContain(rawSecret);
    expect(gl.code_snippet).not.toContain(rawSecret);

    // 2. Empty Gitleaks `null` report with reconcile=true resolves the prior finding
    const emptyRes = await reqJSON<{ resolved_findings: number }>(
      core,
      'POST',
      '/api/v1/ingest/scan?format=gitleaks&scanner=gitleaks&repo=phr3nzy/siembox&branch=main&reconcile=true',
      {
        token: INGEST_KEY,
        body: 'null',
        headers: { 'Content-Type': 'application/json' },
      }
    );
    expect(emptyRes.status).toBe(200);
    expect(emptyRes.data.resolved_findings).toBe(1);

    // 3. Semgrep native JSON ignoring "requires login" fingerprint collision
    const semgrepRes = await reqJSON<{ ingested_findings: number }>(
      core,
      'POST',
      '/api/v1/ingest/scan?repo=phr3nzy/siembox&branch=main',
      {
        token: INGEST_KEY,
        body: {
          version: '1.104.0',
          results: [
            {
              check_id: 'rule.a',
              path: 'a.go',
              start: { line: 10, col: 1 },
              end: { line: 10, col: 20 },
              extra: {
                message: 'Issue A',
                severity: 'ERROR',
                fingerprint: 'requires login',
                lines: 'requires login',
                metadata: { impact: 'HIGH', likelihood: 'HIGH', cwe: ['CWE-79'] },
              },
            },
            {
              check_id: 'rule.b',
              path: 'a.go',
              start: { line: 20, col: 1 },
              end: { line: 20, col: 20 },
              extra: {
                message: 'Issue B',
                severity: 'WARNING',
                fingerprint: 'requires login',
                lines: 'requires login',
              },
            },
          ],
        },
      }
    );
    expect(semgrepRes.status).toBe(200);
    expect(semgrepRes.data.ingested_findings).toBe(2);

    // 4. Trivy native JSON (vuln + misconfig)
    const trivyRes = await reqJSON<{ ingested_findings: number }>(
      core,
      'POST',
      '/api/v1/ingest/scan?repo=phr3nzy/siembox&branch=main',
      {
        token: INGEST_KEY,
        body: {
          SchemaVersion: 2,
          ArtifactType: 'filesystem',
          ArtifactName: '.',
          Results: [
            {
              Target: 'go.mod',
              Class: 'lang-pkgs',
              Vulnerabilities: [
                {
                  VulnerabilityID: 'CVE-2025-99999',
                  PkgName: 'golang.org/x/crypto',
                  InstalledVersion: '0.10.0',
                  FixedVersion: '0.35.0',
                  Severity: 'HIGH',
                  Title: 'SSH auth issue',
                },
              ],
              Misconfigurations: [
                {
                  AVDID: 'AVD-DS-0002',
                  Title: 'Root user in Dockerfile',
                  Message: 'Add USER nonroot',
                  Severity: 'MEDIUM',
                  CauseMetadata: { StartLine: 15, EndLine: 15 },
                },
              ],
            },
          ],
        },
      }
    );
    expect(trivyRes.status).toBe(200);
    expect(trivyRes.data.ingested_findings).toBe(2);
  });
});
