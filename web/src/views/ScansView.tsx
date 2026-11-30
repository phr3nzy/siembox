import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type {
  FindingStatus,
  ScanFinding,
  ScanRun,
  ScansTabId,
  ScanSummaryResponse,
  SiemTabId,
} from '../types';
import type { ScansCiSnippetTab } from '../utils/router';
import {
  formatCompactCount,
  formatNsTimestamp,
  formatNumber,
  severityRank,
} from '../utils/format';
import { highlightCode } from '../utils/highlight';
import { collectObservedSchema, evaluateSiqlFilter } from '../utils/siql';
import { toast } from '../components/ToastHost';
import { IconCheck, IconClose, IconCopy, IconPlay, IconRefresh } from '../components/Icons';
import { Select } from '../components/Select';
import { SiqlEditor } from '../components/SiqlEditor';
import { Modal } from '../components/Dialog';
import { Tooltip } from '../components/Tooltip';
import { SectionSpinner, SkeletonBar, TableSkeleton } from '../components/Skeleton';

export interface ScansRouteSync {
  tab?: ScansTabId;
  status?: string;
  severity?: string;
  scanner?: string;
  category?: string;
  runtime?: boolean;
  filter?: string;
  findingId?: string | null;
  snippet?: ScansCiSnippetTab;
  replace?: boolean;
}

interface ScansViewProps {
  api: SiemboxApiClient;
  initialTab?: ScansTabId;
  initialStatus?: string;
  initialSeverity?: string;
  initialScanner?: string;
  initialCategory?: string;
  initialRuntime?: boolean;
  initialFilter?: string;
  initialFindingId?: string;
  initialSnippet?: ScansCiSnippetTab;
  onSyncRoute?: (next: ScansRouteSync) => void;
  onPivotExplorer: (query: string) => void;
  onJumpToTraces: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onJumpToSiem: (opts: { tab: SiemTabId; severity?: string; caseId?: string }) => void;
}

type CiSnippetTab = ScansCiSnippetTab;

const STATUS_BADGE_CLASS: Record<string, string> = {
  open: 'sbx-badge-critical',
  triaging: 'sbx-badge-high',
  resolved: 'sbx-badge-ok',
  accepted_risk: 'sbx-badge-medium',
  false_positive: 'sbx-badge-low',
};

export function ScansView({
  api,
  initialTab = 'findings',
  initialStatus = 'open',
  initialSeverity = 'all',
  initialScanner = 'all',
  initialCategory = 'all',
  initialRuntime = false,
  initialFilter = '',
  initialFindingId,
  initialSnippet = 'cli',
  onSyncRoute,
  onPivotExplorer,
  onJumpToTraces,
  onJumpToSiem,
}: ScansViewProps) {
  const [tab, setTab] = useState<ScansTabId>(initialTab);
  const [tabInstant, setTabInstant] = useState(false);

  // 3 independent progressive section states (runs lazy-loaded when Scan runs tab is visited)
  const [summary, setSummary] = useState<ScanSummaryResponse | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(true);

  const [findings, setFindings] = useState<ScanFinding[] | null>(null);
  const [findingsLoading, setFindingsLoading] = useState(initialTab !== 'ci');
  const findingsGenRef = useRef(0);
  const findingsAbortRef = useRef<AbortController | null>(null);

  const [runs, setRuns] = useState<ScanRun[] | null>(null);
  const [runsLoading, setRunsLoading] = useState(initialTab === 'runs');
  const runsFetchedRef = useRef(false);
  const runsGenRef = useRef(0);
  const runsAbortRef = useRef<AbortController | null>(null);

  const [error, setError] = useState<string | null>(null);

  // Filters
  const [statusFilter, setStatusFilter] = useState(initialStatus);
  const [severityFilter, setSeverityFilter] = useState(initialSeverity);
  const [scannerFilter, setScannerFilter] = useState(initialScanner);
  const [categoryFilter, setCategoryFilter] = useState(initialCategory);
  const [runtimeOnly, setRuntimeOnly] = useState(initialRuntime);
  const [findingSiqlFilter, setFindingSiqlFilter] = useState(initialFilter);

  // Inspector & Promote-to-Case modal
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    initialFindingId ?? null
  );
  const [promoteFinding, setPromoteFinding] = useState<ScanFinding | null>(null);
  const [caseTitle, setCaseTitle] = useState('');
  const [caseDesc, setCaseDesc] = useState('');
  const [caseAssignee, setCaseAssignee] = useState('appsec@siembox.com');

  // CI snippet tab & clipboard state
  const [ciTab, setCiTab] = useState<CiSnippetTab>(initialSnippet);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Sync external URL route changes (Back/Forward or deep-link)
  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    setStatusFilter(initialStatus || 'open');
  }, [initialStatus]);

  useEffect(() => {
    setSeverityFilter(initialSeverity || 'all');
  }, [initialSeverity]);

  useEffect(() => {
    setScannerFilter(initialScanner || 'all');
  }, [initialScanner]);

  useEffect(() => {
    setCategoryFilter(initialCategory || 'all');
  }, [initialCategory]);

  useEffect(() => {
    setRuntimeOnly(Boolean(initialRuntime));
  }, [initialRuntime]);

  useEffect(() => {
    setFindingSiqlFilter(initialFilter ?? '');
  }, [initialFilter]);

  useEffect(() => {
    setSelectedFindingId(initialFindingId ?? null);
  }, [initialFindingId]);

  useEffect(() => {
    setCiTab(initialSnippet || 'cli');
  }, [initialSnippet]);

  // Section 1: Scan Posture Summary (independent)
  const loadSummary = useCallback(async () => {
    setSummaryLoading(true);
    try {
      const sumRes = await api.getScanSummary();
      setSummary(sumRes);
    } catch (err) {
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load scan posture.'));
    } finally {
      setSummaryLoading(false);
    }
  }, [api]);

  // Section 2: Deduplicated Findings (re-runs only when finding filters change, with AbortController)
  const loadFindings = useCallback(async () => {
    findingsAbortRef.current?.abort();
    const ctrl = new AbortController();
    findingsAbortRef.current = ctrl;
    const gen = ++findingsGenRef.current;

    setFindingsLoading(true);
    try {
      const findRes = await api.listScanFindings({
        status: statusFilter,
        severity: severityFilter,
        scanner: scannerFilter,
        category: categoryFilter,
        limit: 250,
        signal: ctrl.signal,
      });
      if (ctrl.signal.aborted || findingsGenRef.current !== gen) return;
      setFindings(findRes.findings ?? []);
    } catch (err) {
      if (ctrl.signal.aborted || findingsGenRef.current !== gen) return;
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load findings.'));
      setFindings((prev) => prev ?? []);
    } finally {
      if (!ctrl.signal.aborted && findingsGenRef.current === gen) {
        setFindingsLoading(false);
      }
    }
  }, [api, statusFilter, severityFilter, scannerFilter, categoryFilter]);

  // Section 3: CI Scan Runs (lazy-loaded when Scan runs tab is viewed)
  const loadRuns = useCallback(async () => {
    runsAbortRef.current?.abort();
    const ctrl = new AbortController();
    runsAbortRef.current = ctrl;
    const gen = ++runsGenRef.current;
    runsFetchedRef.current = true;

    setRunsLoading(true);
    try {
      const runRes = await api.listScanRuns({
        scanner: scannerFilter,
        limit: 50,
        signal: ctrl.signal,
      });
      if (ctrl.signal.aborted || runsGenRef.current !== gen) return;
      setRuns(runRes.runs ?? []);
    } catch (err) {
      if (ctrl.signal.aborted || runsGenRef.current !== gen) return;
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load scan runs.'));
      setRuns((prev) => prev ?? []);
    } finally {
      if (!ctrl.signal.aborted && runsGenRef.current === gen) {
        setRunsLoading(false);
      }
    }
  }, [api, scannerFilter]);

  useEffect(() => {
    void loadSummary();
    return () => {
      findingsAbortRef.current?.abort();
      runsAbortRef.current?.abort();
    };
  }, [loadSummary]);

  useEffect(() => {
    if (tab !== 'ci' || findings !== null) {
      void loadFindings();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadFindings, tab === 'ci']);

  useEffect(() => {
    if (tab === 'runs') {
      void loadRuns();
    } else if (runsFetchedRef.current) {
      void loadRuns();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadRuns, tab]);

  const refreshAll = () => {
    setError(null);
    void loadSummary();
    void loadFindings();
    if (tab === 'runs' || runsFetchedRef.current) {
      void loadRuns();
    }
  };

  const findingList = findings ?? [];
  const runList = runs ?? [];
  const anyLoading = summaryLoading || findingsLoading || runsLoading;

  const observedSchema = useMemo(
    () =>
      collectObservedSchema(
        findingList.map((f) => ({
          ...f,
          timestamp: f.last_seen_ts,
        })) as unknown as Array<Record<string, unknown>>
      ),
    [findingList]
  );

  const findingFilterState = useMemo(() => {
    const base = runtimeOnly ? findingList.filter((f) => Boolean(f.runtime_exposed)) : findingList;
    if (!findingSiqlFilter.trim()) {
      return { rows: base, valid: true };
    }
    let valid = true;
    const rows = base.filter((f) => {
      const record = {
        ...f,
        timestamp: f.last_seen_ts,
      } as unknown as Record<string, unknown>;
      const res = evaluateSiqlFilter(findingSiqlFilter, record);
      if (!res.valid) valid = false;
      return res.ok;
    });
    return { rows, valid };
  }, [findingList, runtimeOnly, findingSiqlFilter]);

  const visibleFindings = findingFilterState.rows;

  const selectedFinding = useMemo(
    () => visibleFindings.find((f) => f.id === selectedFindingId) ?? null,
    [visibleFindings, selectedFindingId]
  );

  // Optimistic <50ms status update with rollback on error
  const handleStatusChange = async (findingId: string, nextStatus: FindingStatus) => {
    setError(null);
    const prevFindings = findings;
    setFindings((prev) =>
      (prev ?? []).map((f) => (f.id === findingId ? { ...f, status: nextStatus } : f))
    );
    try {
      await api.updateScanFindingStatus(findingId, nextStatus);
      toast.success(`Finding marked ${nextStatus}`);
      api
        .getScanSummary()
        .then((s) => setSummary(s))
        .catch(() => undefined);
    } catch (err) {
      setFindings(prevFindings);
      const msg = err instanceof Error ? err.message : 'Unable to update finding status.';
      setError(msg);
      toast.error(msg);
    }
  };

  const openPromoteModal = (f: ScanFinding) => {
    const loc = f.package
      ? `${f.package}@${f.installed_version ?? 'unknown'}`
      : f.file_path
      ? `${f.file_path}${f.start_line ? `:${f.start_line}` : ''}`
      : f.target ?? f.repo ?? f.scanner;
    setPromoteFinding(f);
    setCaseTitle(`[${f.scanner.toUpperCase()}] ${f.cve || f.rule_id}: ${f.title}`);
    setCaseDesc(
      `Scanner: ${f.scanner} (${f.category})\nLocation: ${loc}\nRepo: ${f.repo ?? 'n/a'} (${
        f.branch ?? 'main'
      }@${(f.commit_sha ?? '').slice(0, 8) || 'head'})\nService: ${f.service ?? 'unmapped'}${
        f.fixed_version ? `\nFixed version: ${f.fixed_version}` : ''
      }${f.description ? `\n\n${f.description}` : ''}`
    );
  };

  const handlePromoteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!promoteFinding) return;
    setError(null);
    try {
      const iocs: string[] = [`scanner:${promoteFinding.scanner}`];
      if (promoteFinding.cve) iocs.push(`cve:${promoteFinding.cve}`);
      if (promoteFinding.service) iocs.push(`service:${promoteFinding.service}`);
      if (promoteFinding.repo) iocs.push(`repo:${promoteFinding.repo}`);
      const created = await api.createCase({
        title: caseTitle,
        description: caseDesc,
        severity: promoteFinding.severity,
        assignee: caseAssignee,
        ioc_tags: iocs,
      });
      setPromoteFinding(null);
      toast.success('Created investigation case');
      onJumpToSiem({ tab: 'cases', caseId: created.case?.id });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to create investigation case.';
      setError(msg);
      toast.error(msg);
    }
  };

  const copySnippet = (id: string, code: string) => {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(code);
    }
    setCopiedId(id);
    toast.success('Copied to clipboard');
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
  };

  const ciSnippets: Record<CiSnippetTab, { title: string; lang: string; code: string }> = useMemo(
    () => ({
      cli: {
        title: 'siembox scan upload (Trivy, Semgrep, Gitleaks, SARIF 2.1.0)',
        lang: 'bash',
        code: `# Auto-detects format & GitHub Actions / GitLab CI repo, branch, and commit SHA
export SIEMBOX_TOKEN="sbx_ing_YOUR_SCOPED_INGEST_KEY"

trivy fs --scanners vuln,misconfig,secret,license --format json --output trivy.json .
semgrep scan --config auto --json --output semgrep.json .
gitleaks detect --redact --report-format json --report-path gitleaks.json

siembox --url https://ingest.siembox.com scan upload \\
  --service checkout-api \\
  --fail-on critical \\
  trivy.json semgrep.json gitleaks.json`,
      },
      gitlab: {
        title: '.gitlab-ci.yml security posture gate',
        lang: 'yaml',
        code: `publish-security-scans:
  stage: security
  needs: [trivy-fs, semgrep-sast, gitleaks-secrets]
  script:
    - |
      for report in reports/security/trivy.json reports/security/semgrep.json reports/security/gitleaks.json; do
        [ -f "$report" ] || continue
        curl -fsSL -X POST "$SIEMBOX_URL/api/v1/ingest/scan" \\
          -H "Authorization: Bearer $SIEMBOX_INGEST_KEY" \\
          -H "Content-Type: application/json" \\
          -H "X-Siembox-Repo: $CI_PROJECT_PATH" \\
          -H "X-Siembox-Branch: $CI_COMMIT_REF_NAME" \\
          -H "X-Siembox-Commit: $CI_COMMIT_SHA" \\
          -H "X-Siembox-Pipeline: $CI_PIPELINE_ID" \\
          -H "X-Siembox-Service: checkout-api" \\
          --data-binary "@$report"
      done`,
      },
      github: {
        title: '.github/workflows/security-scans.yml',
        lang: 'yaml',
        code: `jobs:
  security-scans:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Trivy & Semgrep (SARIF / JSON)
        run: |
          trivy fs --scanners vuln,misconfig,secret --format sarif --output trivy.sarif .
          semgrep scan --config auto --json --output semgrep.json .
      - name: Push findings to Siembox
        env:
          SIEMBOX_TOKEN: \${{ secrets.SIEMBOX_INGEST_KEY }}
        run: |
          siembox --url https://ingest.siembox.com scan upload \\
            --service web-frontend \\
            --fail-on high \\
            trivy.sarif semgrep.json`,
      },
      curl: {
        title: 'Direct HTTP API (SARIF 2.1.0 / Trivy / Semgrep / Gitleaks)',
        lang: 'bash',
        code: `curl -fsSL -X POST "https://ingest.siembox.com/api/v1/ingest/scan?service=payments-api&reconcile=true" \\
  -H "Authorization: Bearer sbx_ing_YOUR_SCOPED_INGEST_KEY" \\
  -H "Content-Type: application/sarif+json" \\
  -H "X-Siembox-Repo: acme/payments-api" \\
  -H "X-Siembox-Branch: main" \\
  -H "X-Siembox-Commit: $(git rev-parse HEAD)" \\
  --data-binary @results.sarif`,
      },
    }),
    []
  );

  const openTotal = summary?.open_findings ?? 0;
  const critOpen = summary?.critical_open ?? 0;

  const explorerPivotQuery = useMemo(() => {
    const clauses: string[] = [];
    if (statusFilter !== 'all') clauses.push(`status == "${statusFilter}"`);
    if (severityFilter !== 'all') clauses.push(`severity == "${severityFilter}"`);
    if (scannerFilter !== 'all') clauses.push(`scanner == "${scannerFilter}"`);
    if (categoryFilter !== 'all') clauses.push(`category == "${categoryFilter}"`);
    if (runtimeOnly) clauses.push('runtime_exposed == true');
    if (findingSiqlFilter.trim()) clauses.push(`(${findingSiqlFilter.trim()})`);
    const whereClause = clauses.length > 0 ? ` | where ${clauses.join(' and ')}` : '';
    return `findings${whereClause} | sort by timestamp desc | limit 200`;
  }, [statusFilter, severityFilter, scannerFilter, categoryFilter, runtimeOnly, findingSiqlFilter]);

  const switchTab = (nextTab: ScansTabId, instant = false) => {
    setTabInstant(instant);
    setTab(nextTab);
    onSyncRoute?.({ tab: nextTab, replace: false });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Scans</h1>
          {anyLoading && summary !== null && <SectionSpinner label="Refreshing" />}
        </div>
        <div className="sbx-view-actions">
          <button
            type="button"
            className="sbx-btn"
            onClick={refreshAll}
            disabled={anyLoading}
          >
            <IconRefresh size={12} /> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="sbx-toast" role="alert">
          {error}
        </div>
      )}

      {/* Section 1: Asymmetric Focal Posture Strip */}
      <div
        className="sbx-posture-strip sbx-section-dim"
        data-refreshing={summaryLoading && summary !== null ? 'true' : 'false'}
      >
        <div className="sbx-posture-primary" style={{ minHeight: 112 }}>
          <span className="sbx-kpi-label">Open findings</span>
          {summary === null && summaryLoading ? (
            <>
              <SkeletonBar width={64} height={30} radius={5} />
              <div className="sbx-pill-row">
                <SkeletonBar width={38} height={18} radius={4} />
                <SkeletonBar width={38} height={18} radius={4} />
                <SkeletonBar width={38} height={18} radius={4} />
                <SkeletonBar width={38} height={18} radius={4} />
              </div>
            </>
          ) : (
            <>
              <div
                className="sbx-kpi-hero-value sbx-fade-in"
                data-testid="scans-open-hero"
                title={`${formatNumber(openTotal, 0)} open findings`}
                style={{
                  color:
                    critOpen > 0
                      ? 'var(--sev-critical-text)'
                      : openTotal > 0
                      ? 'var(--sev-high)'
                      : 'var(--sev-ok)',
                }}
              >
                {formatCompactCount(openTotal)}
              </div>
              <div className="sbx-pill-row">
                {(
                  [
                    { id: 'critical', count: summary?.critical_open ?? 0 },
                    { id: 'high', count: summary?.high_open ?? 0 },
                    { id: 'medium', count: summary?.medium_open ?? 0 },
                    { id: 'low', count: summary?.low_open ?? 0 },
                  ] as const
                ).map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    className={`sbx-badge sbx-badge-${severityRank(s.id)}`}
                    title={`${formatNumber(s.count, 0)} ${s.id} findings`}
                    style={{
                      cursor: 'pointer',
                      outline:
                        severityFilter === s.id ? '1px solid var(--text-primary)' : undefined,
                    }}
                    onClick={() => {
                      const nextSev = severityFilter === s.id ? 'all' : s.id;
                      setTab('findings');
                      setStatusFilter('open');
                      setSeverityFilter(nextSev);
                      onSyncRoute?.({
                        tab: 'findings',
                        status: 'open',
                        severity: nextSev,
                        replace: true,
                      });
                    }}
                  >
                    {s.id[0].toUpperCase()} {formatCompactCount(s.count)}
                  </button>
                ))}
              </div>
            </>
          )}
        </div>

        <div className="sbx-posture-cell" style={{ minHeight: 112 }}>
          <span className="sbx-kpi-label">Runtime exposed</span>
          {summary === null && summaryLoading ? (
            <>
              <SkeletonBar width={48} height={22} radius={5} />
              <SkeletonBar width={116} height={24} radius={5} />
            </>
          ) : (
            <>
              <div
                className="sbx-kpi-value sbx-fade-in"
                style={{
                  color:
                    (summary?.runtime_exposed_count ?? 0) > 0
                      ? 'var(--sev-critical-text)'
                      : 'var(--text-primary)',
                }}
              >
                {summary ? formatNumber(summary.runtime_exposed_count, 0) : '—'}
              </div>
              <div className="sbx-kpi-sub">
                <button
                  type="button"
                  className={`sbx-chip ${runtimeOnly ? 'active' : ''}`}
                  aria-pressed={runtimeOnly}
                  onClick={() => {
                    const next = !runtimeOnly;
                    setTab('findings');
                    setRuntimeOnly(next);
                    onSyncRoute?.({ tab: 'findings', runtime: next, replace: true });
                  }}
                >
                  {runtimeOnly ? 'Showing live services' : 'Filter live services'}
                </button>
              </div>
            </>
          )}
        </div>

        <div className="sbx-posture-cell" style={{ minHeight: 112 }}>
          <span className="sbx-kpi-label">Fixable &amp; secrets</span>
          {summary === null && summaryLoading ? (
            <>
              <SkeletonBar width={88} height={22} radius={5} />
              <SkeletonBar width={96} height={24} radius={5} />
            </>
          ) : (
            <>
              <div className="sbx-kpi-value sbx-fade-in">
                {summary ? formatNumber(summary.fixable_open, 0) : '—'}{' '}
                <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>
                  fixable
                </span>
              </div>
              <div className="sbx-kpi-sub mono">
                <button
                  type="button"
                  className="sbx-chip"
                  onClick={() => {
                    const nextCat = categoryFilter === 'secret' ? 'all' : 'secret';
                    setTab('findings');
                    setStatusFilter('open');
                    setCategoryFilter(nextCat);
                    onSyncRoute?.({
                      tab: 'findings',
                      status: 'open',
                      category: nextCat,
                      replace: true,
                    });
                  }}
                >
                  {summary?.secrets_open ?? 0} open secrets
                </button>
              </div>
            </>
          )}
        </div>

        <div className="sbx-posture-cell" style={{ minHeight: 112 }}>
          <span className="sbx-kpi-label">Resolved</span>
          {summary === null && summaryLoading ? (
            <>
              <SkeletonBar width={48} height={22} radius={5} />
              <SkeletonBar width={110} height={24} radius={5} />
            </>
          ) : (
            <>
              <div className="sbx-kpi-value sbx-fade-in" style={{ color: 'var(--sev-ok)' }}>
                {summary ? formatNumber(summary.resolved_total, 0) : '—'}
              </div>
              <div className="sbx-kpi-sub">
                <span className="mono">{summary?.repos_monitored ?? 0} repos</span>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    const nextSt = statusFilter === 'resolved' ? 'open' : 'resolved';
                    setTab('findings');
                    setStatusFilter(nextSt);
                    onSyncRoute?.({ tab: 'findings', status: nextSt, replace: true });
                  }}
                >
                  {statusFilter === 'resolved' ? 'Show open' : 'View resolved'}
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Sub-navigation Tabs */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 8,
        }}
      >
        <div className="sbx-tabs">
          {(
            [
              {
                id: 'findings',
                label: `Findings (${findings === null && findingsLoading ? '…' : visibleFindings.length})`,
              },
              {
                id: 'runs',
                label: `Scan runs${runs !== null ? ` (${runList.length})` : runsLoading ? ' (…)' : ''}`,
              },
              { id: 'ci', label: 'CI integration' },
            ] as Array<{ id: ScansTabId; label: string }>
          ).map((t, idx, arr) => (
            <button
              key={t.id}
              type="button"
              className={`sbx-tab ${tab === t.id ? 'active' : ''}`}
              aria-pressed={tab === t.id}
              onClick={() => switchTab(t.id, false)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowRight') {
                  e.preventDefault();
                  const next = arr[(idx + 1) % arr.length];
                  switchTab(next.id, true);
                  (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                } else if (e.key === 'ArrowLeft') {
                  e.preventDefault();
                  const prev = arr[(idx - 1 + arr.length) % arr.length];
                  switchTab(prev.id, true);
                  (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                }
              }}
            >
              {t.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          onClick={() => onPivotExplorer(explorerPivotQuery)}
        >
          <IconPlay size={11} /> Open in Explorer
        </button>
      </div>

      {/* TAB 1: Deduplicated Findings */}
      {tab === 'findings' && (
        <div
          key="findings"
          className="sbx-tab-stage"
          data-instant={tabInstant ? 'true' : 'false'}
          style={{ display: 'grid', gap: 12, minWidth: 0 }}
        >
          <div
            className="sbx-panel sbx-section-dim"
            data-refreshing={findingsLoading && findings !== null ? 'true' : 'false'}
          >
            <div
              className="sbx-panel-header"
              style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-start', gap: 8, flexWrap: 'wrap' }}
            >
              <Select
                ariaLabel="Filter Finding Status"
                value={statusFilter}
                options={[
                  { value: 'all', label: 'All statuses' },
                  { value: 'open', label: 'open' },
                  { value: 'triaging', label: 'triaging' },
                  { value: 'resolved', label: 'resolved' },
                  { value: 'accepted_risk', label: 'accepted_risk' },
                  { value: 'false_positive', label: 'false_positive' },
                ]}
                onChange={(val) => {
                  setStatusFilter(val);
                  onSyncRoute?.({ status: val, replace: true });
                }}
              />
              <Select
                ariaLabel="Filter Finding Severity"
                value={severityFilter}
                options={[
                  { value: 'all', label: 'All severities' },
                  { value: 'critical', label: 'critical' },
                  { value: 'high', label: 'high' },
                  { value: 'medium', label: 'medium' },
                  { value: 'low', label: 'low' },
                ]}
                onChange={(val) => {
                  setSeverityFilter(val);
                  onSyncRoute?.({ severity: val, replace: true });
                }}
              />
              <Select
                ariaLabel="Filter Scanner"
                mono
                value={scannerFilter}
                options={[
                  { value: 'all', label: 'All scanners' },
                  { value: 'trivy', label: 'trivy' },
                  { value: 'semgrep', label: 'semgrep' },
                  { value: 'gitleaks', label: 'gitleaks' },
                  { value: 'codeql', label: 'codeql' },
                ]}
                onChange={(val) => {
                  setScannerFilter(val);
                  onSyncRoute?.({ scanner: val, replace: true });
                }}
              />
              <Select
                ariaLabel="Filter Category"
                mono
                value={categoryFilter}
                options={[
                  { value: 'all', label: 'All categories' },
                  { value: 'sca', label: 'sca' },
                  { value: 'sast', label: 'sast' },
                  { value: 'secret', label: 'secret' },
                  { value: 'container', label: 'container' },
                  { value: 'iac', label: 'iac' },
                  { value: 'license', label: 'license' },
                ]}
                onChange={(val) => {
                  setCategoryFilter(val);
                  onSyncRoute?.({ category: val, replace: true });
                }}
              />

              <SiqlEditor
                ariaLabel="Filter Findings SiQL"
                mode="filter"
                compact
                defaultSignal="findings"
                value={findingSiqlFilter}
                onChange={(val) => {
                  setFindingSiqlFilter(val);
                  onSyncRoute?.({ filter: val, replace: true });
                }}
                onSubmit={() => onPivotExplorer(explorerPivotQuery)}
                observedFields={observedSchema.fields}
                observedValues={observedSchema.values}
                invalid={!findingFilterState.valid}
                placeholder='Filter findings via SiQL, e.g. scanner == "trivy" and fixed_version != ""'
                style={{ minWidth: 'min(220px, 100%)', flex: '1 1 220px' }}
              />

              {(runtimeOnly ||
                findingSiqlFilter.trim() !== '' ||
                severityFilter !== 'all' ||
                scannerFilter !== 'all' ||
                categoryFilter !== 'all') && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    setRuntimeOnly(false);
                    setFindingSiqlFilter('');
                    setSeverityFilter('all');
                    setScannerFilter('all');
                    setCategoryFilter('all');
                    onSyncRoute?.({
                      runtime: false,
                      filter: '',
                      severity: 'all',
                      scanner: 'all',
                      category: 'all',
                      replace: true,
                    });
                  }}
                >
                  <IconClose size={11} /> Reset filters
                </button>
              )}
            </div>

            <div className="sbx-table-wrap sbx-table-scroll" style={{ minHeight: 200 }}>
              <table className="sbx-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Scanner</th>
                    <th>Finding</th>
                    <th>Package / Path</th>
                    <th>Repo @ Commit</th>
                    <th>Runtime</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody
                  onClick={(e) => {
                    if (window.getSelection()?.toString()) return;
                    const target = e.target as HTMLElement | null;
                    if (!target || target.closest('button, a, input, select')) return;
                    const rowEl = target.closest('tr[data-finding-id]') as HTMLElement | null;
                    const fid = rowEl?.dataset.findingId;
                    if (!fid) return;
                    const nextId = selectedFindingId === fid ? null : fid;
                    setSelectedFindingId(nextId);
                    onSyncRoute?.({ findingId: nextId, replace: false });
                  }}
                >
                  {findings === null && findingsLoading ? (
                    <TableSkeleton columns={8} rows={5} />
                  ) : visibleFindings.length === 0 ? (
                    <tr>
                      <td
                        colSpan={8}
                        style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}
                      >
                        No scan findings match active filters.
                      </td>
                    </tr>
                  ) : (
                    visibleFindings.map((f) => {
                      const isSelected = selectedFindingId === f.id;
                      const locationLabel = f.package
                        ? `${f.package}${f.installed_version ? `@${f.installed_version}` : ''}${
                            f.fixed_version ? ` -> ${f.fixed_version}` : ''
                          }`
                        : f.file_path
                        ? `${f.file_path}${f.start_line ? `:${f.start_line}` : ''}`
                        : f.target ?? '—';

                      const toggleSelect = () => {
                        const nextId = isSelected ? null : f.id;
                        setSelectedFindingId(nextId);
                        onSyncRoute?.({ findingId: nextId, replace: false });
                      };

                      return (
                        <tr
                          key={f.id}
                          data-finding-id={f.id}
                          className={`clickable ${isSelected ? 'selected' : ''}`}
                        >
                          <td>
                            <span className={`sbx-badge sbx-badge-${severityRank(f.severity)}`}>
                              {f.severity}
                            </span>
                          </td>
                          <td>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                              <span className="mono" style={{ fontWeight: 600, fontSize: 11.5 }}>
                                {f.scanner}
                              </span>
                              <span className="sbx-badge sbx-badge-low">{f.category}</span>
                            </div>
                          </td>
                          <td style={{ maxWidth: 300 }}>
                            <button
                              type="button"
                              className="sbx-row-trigger-btn"
                              aria-expanded={isSelected}
                              title={f.title}
                              onClick={toggleSelect}
                              onKeyDown={(e) => {
                                if (e.key === 'ArrowDown') {
                                  const nextTr = e.currentTarget.closest('tr')?.nextElementSibling;
                                  const nextBtn = nextTr?.querySelector('.sbx-row-trigger-btn') as HTMLElement | null;
                                  if (nextBtn) {
                                    e.preventDefault();
                                    nextBtn.focus();
                                  }
                                } else if (e.key === 'ArrowUp') {
                                  const prevTr = e.currentTarget.closest('tr')?.previousElementSibling;
                                  const prevBtn = prevTr?.querySelector('.sbx-row-trigger-btn') as HTMLElement | null;
                                  if (prevBtn) {
                                    e.preventDefault();
                                    prevBtn.focus();
                                  }
                                }
                              }}
                            >
                              {f.title}
                            </button>
                            <div
                              className="mono"
                              style={{
                                fontSize: 11,
                                color: 'var(--text-muted)',
                                display: 'flex',
                                gap: 8,
                              }}
                            >
                              <span>{f.cve || f.rule_id}</span>
                              {f.cwe && <span>{f.cwe}</span>}
                              {typeof f.cvss_score === 'number' && f.cvss_score > 0 && (
                                <span>CVSS {f.cvss_score.toFixed(1)}</span>
                              )}
                            </div>
                          </td>
                          <td
                            className="mono"
                            style={{
                              maxWidth: 220,
                              fontSize: 11.5,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {locationLabel}
                          </td>
                          <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                            {f.repo ? (
                              <span>
                                {f.repo}
                                {f.commit_sha ? (
                                  <span style={{ color: 'var(--text-muted)' }}>
                                    @{f.commit_sha.slice(0, 7)}
                                  </span>
                                ) : null}
                              </span>
                            ) : (
                              '—'
                            )}
                          </td>
                          <td>
                            {f.runtime_exposed && f.service ? (
                              <Tooltip content={`Inspect live traces for ${f.service}`}>
                                <button
                                  type="button"
                                  className="sbx-badge sbx-badge-critical"
                                  style={{ cursor: 'pointer' }}
                                  onClick={() => onJumpToTraces(f.service, 'waterfall')}
                                >
                                  LIVE: {f.service}
                                  {f.runtime_signal_count
                                    ? ` (${formatCompactCount(f.runtime_signal_count)})`
                                    : ''}
                                </button>
                              </Tooltip>
                            ) : f.service ? (
                              <span
                                className="mono"
                                style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}
                              >
                                {f.service}
                              </span>
                            ) : (
                              <span style={{ color: 'var(--text-muted)' }}>—</span>
                            )}
                          </td>
                          <td>
                            <span
                              className={`sbx-badge ${
                                STATUS_BADGE_CLASS[f.status] ?? 'sbx-badge-low'
                              }`}
                            >
                              {f.status}
                            </span>
                          </td>
                          <td>
                            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                              {f.status !== 'triaging' && f.status !== 'resolved' && (
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() => void handleStatusChange(f.id, 'triaging')}
                                >
                                  Triage
                                </button>
                              )}
                              {f.status !== 'resolved' ? (
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() => void handleStatusChange(f.id, 'resolved')}
                                >
                                  Resolve
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() => void handleStatusChange(f.id, 'open')}
                                >
                                  Reopen
                                </button>
                              )}
                              {f.status !== 'accepted_risk' && (
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() => void handleStatusChange(f.id, 'accepted_risk')}
                                >
                                  Accept risk
                                </button>
                              )}
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                onClick={() => openPromoteModal(f)}
                              >
                                Case
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Expandable Finding Inspector Drawer */}
          {selectedFinding && (
            <div
              key={selectedFinding.id}
              className="sbx-panel sbx-inspector-enter"
              data-testid="finding-detail-drawer"
            >
              <div className="sbx-panel-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="sbx-panel-title">Finding inspector</span>
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                    {selectedFinding.cve || selectedFinding.rule_id}
                  </span>
                  {selectedFinding.service && (
                    <>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() =>
                          onPivotExplorer(
                            `logs | where service == "${selectedFinding.service}" | sort by timestamp desc | limit 200`
                          )
                        }
                      >
                        Service logs
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => onJumpToTraces(selectedFinding.service, 'waterfall')}
                      >
                        Service traces
                      </button>
                    </>
                  )}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  {selectedFinding.status !== 'false_positive' && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => void handleStatusChange(selectedFinding.id, 'false_positive')}
                    >
                      Mark false positive
                    </button>
                  )}
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => {
                      setSelectedFindingId(null);
                      onSyncRoute?.({ findingId: null, replace: true });
                    }}
                  >
                    <IconClose size={12} /> Close
                  </button>
                </div>
              </div>

              <div className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(min(190px, 100%), 1fr))',
                    gap: 10,
                  }}
                >
                  <div>
                    <div className="sbx-kpi-label">Scanner / category</div>
                    <div className="mono" style={{ marginTop: 2 }}>
                      {selectedFinding.scanner} / {selectedFinding.category}
                    </div>
                  </div>
                  <div>
                    <div className="sbx-kpi-label">Repository &amp; ref</div>
                    <div className="mono" style={{ marginTop: 2 }}>
                      {selectedFinding.repo ?? '—'} ({selectedFinding.branch ?? 'main'}@
                      {(selectedFinding.commit_sha ?? '').slice(0, 8) || 'head'})
                    </div>
                  </div>
                  <div>
                    <div className="sbx-kpi-label">First / last seen</div>
                    <div className="mono" style={{ marginTop: 2, fontSize: 11.5 }}>
                      {formatNsTimestamp(selectedFinding.first_seen_ts)} /{' '}
                      {formatNsTimestamp(selectedFinding.last_seen_ts)}
                    </div>
                  </div>
                  <div>
                    <div className="sbx-kpi-label">Occurrences</div>
                    <div className="mono" style={{ marginTop: 2 }}>
                      {selectedFinding.occurrences} scan runs
                    </div>
                  </div>
                  {selectedFinding.package && (
                    <div>
                      <div className="sbx-kpi-label">Remediation</div>
                      <div className="mono" style={{ marginTop: 2 }}>
                        {selectedFinding.package} {selectedFinding.installed_version ?? ''}
                        {selectedFinding.fixed_version
                          ? ` -> upgrade to ${selectedFinding.fixed_version}`
                          : ' (no upstream fix)'}
                      </div>
                    </div>
                  )}
                  {selectedFinding.file_path && (
                    <div>
                      <div className="sbx-kpi-label">Source path</div>
                      <div className="mono" style={{ marginTop: 2 }}>
                        {selectedFinding.file_path}
                        {selectedFinding.start_line ? `:${selectedFinding.start_line}` : ''}
                      </div>
                    </div>
                  )}
                </div>

                {selectedFinding.description && (
                  <div
                    className="mono"
                    style={{
                      padding: '8px 10px',
                      borderRadius: 6,
                      background: 'var(--bg-canvas)',
                      border: '1px solid var(--border-hairline)',
                      fontSize: 12,
                      color: 'var(--text-secondary)',
                      whiteSpace: 'pre-wrap',
                    }}
                  >
                    {selectedFinding.description}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: CI Scan Runs */}
      {tab === 'runs' && (
        <div
          key="runs"
          className="sbx-panel sbx-tab-stage sbx-section-dim"
          data-instant={tabInstant ? 'true' : 'false'}
          data-refreshing={runsLoading && runs !== null ? 'true' : 'false'}
        >
          <div className="sbx-table-wrap sbx-table-scroll" style={{ minHeight: 180 }}>
            <table className="sbx-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Scanner</th>
                  <th>Format</th>
                  <th>Repository / Branch</th>
                  <th>Commit</th>
                  <th>Service</th>
                  <th>Delta</th>
                  <th>C / H / M / L</th>
                  <th>Gate</th>
                </tr>
              </thead>
              <tbody>
                {runs === null && runsLoading ? (
                  <TableSkeleton columns={9} rows={4} />
                ) : runList.length === 0 ? (
                  <tr>
                    <td
                      colSpan={9}
                      style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}
                    >
                      No CI scan runs ingested yet.
                    </td>
                  </tr>
                ) : (
                  runList.map((r) => (
                    <tr key={r.id}>
                      <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                        {formatNsTimestamp(r.timestamp)}
                      </td>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {r.scanner}
                      </td>
                      <td>
                        <span className="sbx-badge sbx-badge-low">{r.format}</span>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {r.repo || '—'}
                        {r.branch ? (
                          <span style={{ color: 'var(--text-muted)' }}> ({r.branch})</span>
                        ) : null}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {r.commit_sha ? r.commit_sha.slice(0, 8) : '—'}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {r.service || r.target || '—'}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                        <span
                          style={{
                            color: r.new_findings > 0 ? 'var(--sev-high)' : 'var(--text-muted)',
                          }}
                        >
                          +{r.new_findings} new
                        </span>{' '}
                        /{' '}
                        <span
                          style={{
                            color:
                              r.resolved_findings > 0 ? 'var(--sev-ok)' : 'var(--text-muted)',
                          }}
                        >
                          -{r.resolved_findings} fixed
                        </span>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                        {r.critical_count} / {r.high_count} / {r.medium_count} / {r.low_count}
                      </td>
                      <td>
                        <span
                          className={`sbx-badge ${
                            r.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                          }`}
                        >
                          {r.gate_failed ? 'FAILED' : 'PASSED'}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: CI Integration Snippets */}
      {tab === 'ci' && (
        <div
          key="ci"
          className="sbx-panel sbx-tab-stage"
          data-instant={tabInstant ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <div className="sbx-tabs">
              {(
                [
                  { id: 'cli', label: 'siembox CLI' },
                  { id: 'gitlab', label: 'GitLab CI' },
                  { id: 'github', label: 'GitHub Actions' },
                  { id: 'curl', label: 'cURL / SARIF' },
                ] as Array<{ id: CiSnippetTab; label: string }>
              ).map((t, idx, arr) => (
                <button
                  key={t.id}
                  type="button"
                  className={`sbx-tab ${ciTab === t.id ? 'active' : ''}`}
                  aria-pressed={ciTab === t.id}
                  onClick={() => {
                    setCiTab(t.id);
                    onSyncRoute?.({ tab: 'ci', snippet: t.id, replace: true });
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'ArrowRight') {
                      e.preventDefault();
                      const next = arr[(idx + 1) % arr.length];
                      setCiTab(next.id);
                      onSyncRoute?.({ tab: 'ci', snippet: next.id, replace: true });
                      (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                    } else if (e.key === 'ArrowLeft') {
                      e.preventDefault();
                      const prev = arr[(idx - 1 + arr.length) % arr.length];
                      setCiTab(prev.id);
                      onSyncRoute?.({ tab: 'ci', snippet: prev.id, replace: true });
                      (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                    }
                  }}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => copySnippet(ciTab, ciSnippets[ciTab].code)}
            >
              {copiedId === ciTab ? <IconCheck size={12} /> : <IconCopy size={12} />}
              {copiedId === ciTab ? 'Copied' : 'Copy snippet'}
            </button>
          </div>

          <div className="sbx-panel-body">
            <div
              className="mono"
              style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginBottom: 8 }}
            >
              {ciSnippets[ciTab].title}
            </div>
            <pre
              className="sbx-pre"
              dangerouslySetInnerHTML={{
                __html: highlightCode(ciSnippets[ciTab].lang, ciSnippets[ciTab].code),
              }}
            />
          </div>
        </div>
      )}

      {/* Promote Finding to Case Modal */}
      <Modal
        open={Boolean(promoteFinding)}
        onClose={() => setPromoteFinding(null)}
        ariaLabel="Promote Scan Finding to Case"
        width="min(500px, 100%)"
      >
        {promoteFinding && (
          <>
            <div className="sbx-panel-header">
              <span className="sbx-panel-title">Promote finding to case</span>
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                aria-label="Close dialog"
                onClick={() => setPromoteFinding(null)}
              >
                <IconClose size={12} />
              </button>
            </div>
            <form
              onSubmit={handlePromoteSubmit}
              className="sbx-panel-body"
              style={{ display: 'grid', gap: 10 }}
            >
              <label style={{ display: 'grid', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Case title</span>
                <input
                  required
                  className="sbx-input"
                  value={caseTitle}
                  onChange={(e) => setCaseTitle(e.target.value)}
                />
              </label>
              <label style={{ display: 'grid', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Assignee</span>
                <input
                  className="sbx-input mono"
                  value={caseAssignee}
                  onChange={(e) => setCaseAssignee(e.target.value)}
                />
              </label>
              <label style={{ display: 'grid', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Investigation notes</span>
                <textarea
                  rows={5}
                  className="sbx-textarea mono"
                  value={caseDesc}
                  onChange={(e) => setCaseDesc(e.target.value)}
                />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
                <button
                  type="button"
                  className="sbx-btn"
                  onClick={() => setPromoteFinding(null)}
                >
                  Cancel
                </button>
                <button type="submit" className="sbx-btn sbx-btn-primary">
                  Create case
                </button>
              </div>
            </form>
          </>
        )}
      </Modal>
    </div>
  );
}
