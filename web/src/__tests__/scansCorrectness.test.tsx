import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SiemboxApiClient } from '../api/client';
import type { ScanFinding, ScanRun, ScanSummaryResponse } from '../types';
import { ScansView } from '../views/ScansView';

const ALL_FINDINGS: ScanFinding[] = [
  {
    id: 'fnd-1',
    tenant_id: 'default',
    fingerprint: 'fp-1',
    scanner: 'govulncheck',
    category: 'sca',
    rule_id: 'GO-2025-0001',
    cve: 'GO-2025-0001',
    title: 'Go stdlib HTTP/2 CONTINUATION flood',
    severity: 'high',
    status: 'open',
    package: 'stdlib',
    installed_version: 'go1.22.0',
    fixed_version: 'go1.22.1',
    file_path: 'go.mod',
    repo: 'phr3nzy/siembox',
    branch: 'main',
    commit_sha: 'abc1234',
    service: 'siemboxd',
    occurrences: 1,
    first_seen_ts: 1764350000000000000,
    last_seen_ts: 1764350000000000000,
  },
  {
    id: 'fnd-2',
    tenant_id: 'default',
    fingerprint: 'fp-2',
    scanner: 'trivy',
    category: 'iac',
    rule_id: 'DS002',
    title: "Image user should not be 'root'",
    severity: 'high',
    status: 'open',
    file_path: 'deploy/docker/Dockerfile',
    start_line: 1,
    repo: 'phr3nzy/siembox',
    branch: 'main',
    commit_sha: 'abc1234',
    service: 'deploy',
    occurrences: 2,
    first_seen_ts: 1764350000000000000,
    last_seen_ts: 1764350000000000000,
  },
  {
    id: 'fnd-3',
    tenant_id: 'default',
    fingerprint: 'fp-3',
    scanner: 'semgrep',
    category: 'sast',
    rule_id: 'go.lang.security.audit',
    title: 'Unchecked filepath.Join traversal',
    severity: 'medium',
    status: 'open',
    file_path: 'internal/api/files.go',
    start_line: 42,
    repo: 'phr3nzy/siembox',
    branch: 'main',
    commit_sha: 'abc1234',
    service: 'siemboxd',
    occurrences: 1,
    first_seen_ts: 1764350000000000000,
    last_seen_ts: 1764350000000000000,
  },
];

const PIPELINE_RUNS: ScanRun[] = ['trivy', 'semgrep', 'gitleaks', 'govulncheck', 'checkov'].map(
  (scanner, idx) => ({
    id: `run-${idx + 1}`,
    tenant_id: 'default',
    timestamp: 1764350040000000000 - idx * 1_000_000_000,
    scanner,
    format: scanner === 'govulncheck' ? 'sarif' : scanner,
    repo: 'phr3nzy/siembox',
    branch: 'main',
    commit_sha: 'abc123456789',
    pipeline_id: 'gh-run-991',
    service: 'siemboxd',
    target: scanner === 'trivy' ? 'fs' : scanner,
    total_findings: 1,
    new_findings: idx === 0 ? 1 : 0,
    resolved_findings: 0,
    critical_count: 0,
    high_count: 1,
    medium_count: 0,
    low_count: 0,
    secret_count: 0,
    gate_failed: false,
  })
);

describe('ScansView correctness: dynamic scanners, branch selector, grouped pipeline runs & pagination', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('supports dynamic scanner options, branch selector queries, pagination Load more, and collapsible pipeline run groups', async () => {
    const requestedUrls: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const u = new URL(raw, 'http://localhost');
        requestedUrls.push(u.pathname + u.search);

        const json = (payload: unknown) =>
          new Response(JSON.stringify(payload), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });

        if (u.pathname === '/api/v1/scans/summary') {
          const br = u.searchParams.get('branch') ?? 'default';
          const summary: ScanSummaryResponse = {
            tenant_id: 'default',
            branch_scope: br,
            branches: ['main', 'feat/branch-1'],
            default_branches: { 'phr3nzy/siembox': 'main' },
            open_findings: br === 'all' ? 6 : 3,
            critical_open: 0,
            high_open: br === 'all' ? 4 : 2,
            medium_open: br === 'all' ? 2 : 1,
            low_open: 0,
            secrets_open: 0,
            fixable_open: 1,
            resolved_total: 0,
            repos_monitored: 1,
            runtime_exposed_count: 0,
            by_scanner: { govulncheck: 1, trivy: 1, semgrep: 1 },
            by_category: { sca: 1, iac: 1, sast: 1 },
            recent_runs: PIPELINE_RUNS,
          };
          return json(summary);
        }

        if (u.pathname === '/api/v1/scans/findings') {
          const offset = Number(u.searchParams.get('offset') ?? '0');
          if (offset >= 2) {
            return json({ findings: [ALL_FINDINGS[2]], total: 3 });
          }
          return json({ findings: ALL_FINDINGS.slice(0, 2), total: 3 });
        }

        if (u.pathname === '/api/v1/scans/runs') {
          return json({ runs: PIPELINE_RUNS });
        }

        return json({});
      })
    );

    const api = new SiemboxApiClient();
    api.setSessionToken('sbx_ses_test_token');

    render(
      <ScansView
        api={api}
        isDemo={false}
        onPivotExplorer={vi.fn()}
        onJumpToTraces={vi.fn()}
        onJumpToSiem={vi.fn()}
      />
    );

    // Total badge reflects loaded vs backend total (2 / 3) while initial page shows Load more
    expect(await screen.findByText(/Go stdlib HTTP\/2 CONTINUATION flood/i)).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Findings (2 / 3)' })).toBeInTheDocument();
    expect(screen.getByText(/Showing 2 of 3 findings/i)).toBeInTheDocument();

    // Load more requests offset=2 and appends finding #3
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(await screen.findByText(/Unchecked filepath\.Join traversal/i)).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Findings (3)' })).toBeInTheDocument();
    expect(requestedUrls.some((u) => u.includes('/api/v1/scans/findings') && u.includes('offset=2'))).toBe(true);

    // Dynamic Scanner dropdown contains govulncheck discovered from summary.by_scanner
    fireEvent.click(screen.getByLabelText(/Filter Scanner/i));
    expect(await screen.findByRole('option', { name: /govulncheck/i })).toBeInTheDocument();
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });

    // Branch selector defaults to 'default' and switching to 'All branches' refetches with branch=all
    const branchSelect = screen.getByLabelText(/Filter Branch/i);
    fireEvent.click(branchSelect);
    const allBranchesOpt = await screen.findByRole('option', { name: /All branches/i });
    fireEvent.click(allBranchesOpt);

    await waitFor(() => {
      expect(requestedUrls.some((u) => u === '/api/v1/scans/summary?branch=all')).toBe(true);
      expect(
        requestedUrls.some((u) => u.startsWith('/api/v1/scans/findings') && u.includes('branch=all'))
      ).toBe(true);
    });

    // Scan runs groups the 5 scanners sharing pipeline_id='gh-run-991' into 1 collapsible pipeline row
    fireEvent.click(screen.getByRole('tab', { name: /Scan runs/i }));
    expect(await screen.findByText('Pipelines (1)')).toBeInTheDocument();

    const expandGroupBtn = screen.getByRole('button', { name: /UTC$/ });
    expect(expandGroupBtn).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(expandGroupBtn);
    await waitFor(() => {
      expect(expandGroupBtn).toHaveAttribute('aria-expanded', 'true');
    });

    // Toggling to Individual runs displays all 5 individual scanner runs
    fireEvent.click(screen.getByRole('button', { name: 'Individual runs' }));
    expect(
      await screen.findByText('Scan runs (5)', { selector: '.sbx-panel-title' })
    ).toBeInTheDocument();
  });
});
