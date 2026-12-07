import { describe, expect, it } from 'vitest';
import { dedupeRepoFileScanFindings } from '../src/scans';
import type { ScanFinding, ScanSummaryResponse } from '../src/types';
import { createTestWorkspace, loginAsOwner, reqJSON } from './helpers';

const INGEST_KEY = 'sbx_ing_testseedkey0123456789abcdef';

const TRIVY_MISCONFIG_REPORT = {
  SchemaVersion: 2,
  ArtifactName: '.',
  ArtifactType: 'filesystem',
  Results: [
    {
      Target: 'deploy/docker/Dockerfile',
      Class: 'config',
      Type: 'dockerfile',
      Misconfigurations: [
        {
          ID: 'DS002',
          Title: "Image user should not be 'root'",
          Description: 'Specify at least 1 USER command in Dockerfile',
          Severity: 'HIGH',
          Status: 'FAIL',
          CauseMetadata: { StartLine: 1, EndLine: 1 },
        },
      ],
    },
  ],
};

describe('scanner dedup, default-branch posture & storage telemetry correctness', () => {
  it('deduplicates cross-target repo scans, scopes posture to default branch, paginates findings, and merges legacy SQL duplicates', async () => {
    const { core, sql } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    const upFs = await reqJSON<{ ingested_findings: number }>(core, 'POST', '/api/v1/ingest/scan', {
      token: INGEST_KEY,
      body: TRIVY_MISCONFIG_REPORT,
      headers: {
        'X-Siembox-Repo': 'acme/repo',
        'X-Siembox-Branch': 'main',
        'X-Siembox-Target': 'fs',
      },
    });
    expect(upFs.status).toBe(200);
    expect(upFs.data.ingested_findings).toBe(1);

    const upCfg = await reqJSON<{ ingested_findings: number }>(core, 'POST', '/api/v1/ingest/scan', {
      token: INGEST_KEY,
      body: TRIVY_MISCONFIG_REPORT,
      headers: {
        'X-Siembox-Repo': 'acme/repo',
        'X-Siembox-Branch': 'main',
        'X-Siembox-Target': 'deploy-config',
      },
    });
    expect(upCfg.status).toBe(200);

    // Feature branch scan must not inflate default-branch posture
    const upBranch = await reqJSON<{ ingested_findings: number }>(core, 'POST', '/api/v1/ingest/scan', {
      token: INGEST_KEY,
      body: TRIVY_MISCONFIG_REPORT,
      headers: {
        'X-Siembox-Repo': 'acme/repo',
        'X-Siembox-Branch': 'feat/branch-1',
        'X-Siembox-Target': 'fs',
      },
    });
    expect(upBranch.status).toBe(200);

    const sumDef = await reqJSON<ScanSummaryResponse>(core, 'GET', '/api/v1/scans/summary', {
      token: ownerToken,
    });
    expect(sumDef.status).toBe(200);
    expect(sumDef.data.branch_scope).toBe('default');
    expect(sumDef.data.open_findings).toBe(1);
    expect(sumDef.data.default_branches?.['acme/repo']).toBe('main');
    expect(sumDef.data.branches).toEqual(['main', 'feat/branch-1']);

    const sumAll = await reqJSON<ScanSummaryResponse>(core, 'GET', '/api/v1/scans/summary?branch=all', {
      token: ownerToken,
    });
    expect(sumAll.status).toBe(200);
    expect(sumAll.data.branch_scope).toBe('all');
    expect(sumAll.data.open_findings).toBe(2);

    const page0 = await reqJSON<{ findings: ScanFinding[]; total: number }>(
      core,
      'GET',
      '/api/v1/scans/findings?branch=all&limit=1&offset=0',
      { token: ownerToken }
    );
    const page1 = await reqJSON<{ findings: ScanFinding[]; total: number }>(
      core,
      'GET',
      '/api/v1/scans/findings?branch=all&limit=1&offset=1',
      { token: ownerToken }
    );
    expect(page0.status).toBe(200);
    expect(page1.status).toBe(200);
    expect(page0.data.total).toBe(2);
    expect(page1.data.total).toBe(2);
    expect(page0.data.findings.length).toBe(1);
    expect(page1.data.findings.length).toBe(1);
    expect(page0.data.findings[0].id).not.toBe(page1.data.findings[0].id);

    // Simulate legacy pre-fix duplicate open rows on (repo, branch, scanner, file_path) with different fingerprints
    const existingMain = await reqJSON<{ findings: ScanFinding[] }>(
      core,
      'GET',
      '/api/v1/scans/findings?branch=main',
      { token: ownerToken }
    );
    expect(existingMain.data.findings.length).toBe(1);
    const orig = existingMain.data.findings[0];
    sql.exec(
      `INSERT INTO scan_findings (
        id, tenant_id, fingerprint, scanner, category, rule_id, cve, cwe, owasp, cvss_score,
        title, description, severity, status, package, installed_version, fixed_version, purl,
        file_path, start_line, end_line, code_snippet, snippet_start_line, endpoint_url, resource_id, remediation,
        repo, branch, commit_sha, service, environment, target, image_digest,
        occurrences, first_seen_ts, last_seen_ts, resolved_at, attrs
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      'fnd-legacy-dup',
      'default',
      'legacy-diff-target-fp',
      orig.scanner,
      orig.category,
      orig.rule_id,
      orig.cve ?? '',
      orig.cwe ?? '',
      orig.owasp ?? '',
      orig.cvss_score ?? 0,
      orig.title,
      orig.description ?? '',
      orig.severity,
      'open',
      orig.package ?? '',
      orig.installed_version ?? '',
      orig.fixed_version ?? '',
      orig.purl ?? '',
      orig.file_path ?? '',
      orig.start_line ?? 1,
      orig.end_line ?? 1,
      '',
      0,
      '',
      '',
      '',
      orig.repo ?? 'acme/repo',
      orig.branch ?? 'main',
      '',
      orig.service ?? '',
      '',
      'legacy-target',
      '',
      4,
      orig.first_seen_ts,
      orig.last_seen_ts,
      0,
      '{}'
    );

    const merged = dedupeRepoFileScanFindings(sql);
    expect(merged).toBe(1);

    const afterDedup = await reqJSON<{ findings: ScanFinding[]; total: number }>(
      core,
      'GET',
      '/api/v1/scans/findings?branch=main',
      { token: ownerToken }
    );
    expect(afterDedup.data.total).toBe(1);
    expect(afterDedup.data.findings.length).toBe(1);
    expect(afterDedup.data.findings[0].occurrences).toBe(6); // 2 (fs+deploy-config) + 4 (legacy)
  });

  it('separates scan archive blobs from telemetry segments and reports real trailing-60s throughput and stream compression', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    // Upload scan report only (writes kind='scans' blob, zero telemetry events)
    const up = await reqJSON(core, 'POST', '/api/v1/ingest/scan', {
      token: INGEST_KEY,
      body: TRIVY_MISCONFIG_REPORT,
      headers: {
        'X-Siembox-Repo': 'acme/repo',
        'X-Siembox-Branch': 'main',
        'X-Siembox-Target': 'fs',
      },
    });
    expect(up.status).toBe(200);

    type OverviewPayload = {
      ingest_bytes_per_sec: number;
      hot_ring_bytes: number;
      hot_events: number;
      segment_count: number;
      scan_archive_blobs: number;
      scan_archive_bytes: number;
      streams: Array<{
        signal: string;
        total_rows: number;
        segment_count: number;
        compression_ratio: number;
        compression_pct: number;
      }>;
    };

    const ovScansOnly = await reqJSON<OverviewPayload>(core, 'GET', '/api/v1/overview', {
      token: ownerToken,
    });
    expect(ovScansOnly.status).toBe(200);
    expect(ovScansOnly.data.scan_archive_blobs).toBeGreaterThan(0);
    expect(ovScansOnly.data.scan_archive_bytes).toBeGreaterThan(0);
    expect(ovScansOnly.data.segment_count).toBe(0);
    expect(ovScansOnly.data.ingest_bytes_per_sec).toBe(0);
    for (const s of ovScansOnly.data.streams) {
      expect(s.segment_count).toBe(0);
      expect(s.compression_ratio).toBe(0);
      expect(s.compression_pct).toBe(0);
    }

    // Now ingest real OTLP logs and confirm real hot_ring_bytes, ingest_bytes_per_sec, and honest compression
    const logRes = await reqJSON(core, 'POST', '/v1/logs', {
      token: INGEST_KEY,
      body: {
        resourceLogs: [
          {
            resource: {
              attributes: [
                { key: 'service.name', value: { stringValue: 'api-gateway' } },
                { key: 'host.name', value: { stringValue: 'node-1' } },
              ],
            },
            scopeLogs: [
              {
                logRecords: [
                  { severityNumber: 17, body: { stringValue: 'auth token signature expired during checkout' } },
                ],
              },
            ],
          },
        ],
      },
    });
    expect(logRes.status).toBe(200);

    const ovWithLogs = await reqJSON<OverviewPayload>(core, 'GET', '/api/v1/overview', {
      token: ownerToken,
    });
    expect(ovWithLogs.status).toBe(200);
    expect(ovWithLogs.data.hot_events).toBeGreaterThan(0);
    expect(ovWithLogs.data.hot_ring_bytes).toBeGreaterThan(0);
    expect(ovWithLogs.data.ingest_bytes_per_sec).toBeGreaterThan(0);

    const logStream = ovWithLogs.data.streams.find((s) => s.signal === 'logs');
    const spanStream = ovWithLogs.data.streams.find((s) => s.signal === 'spans');
    const metricStream = ovWithLogs.data.streams.find((s) => s.signal === 'metrics');
    expect(logStream?.total_rows).toBeGreaterThan(0);
    expect(logStream?.compression_ratio).toBe(1);
    expect(spanStream?.compression_ratio).toBe(0);
    expect(metricStream?.compression_ratio).toBe(0);
  });
});
