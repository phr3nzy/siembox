import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';
import {
  FocalStrip,
  PromoteCaseModal,
  ViewHeader,
  useCopyFeedback,
  type PromoteCasePayload,
} from '../components/shared';
import type {
  FindingStatus,
  ScanFinding,
  ScanRun,
  ScansTabId,
  ScanSummaryResponse,
  SiemTabId,
} from '../types';
import type { ScansCiSnippetTab } from '../utils/router';
import { formatCompactCount, formatNumber, pluralize, severityRank } from '../utils/format';
import { evaluateSiqlFilter } from '@siembox/ui/dom';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  IconClose,
  IconExplorer,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
  Tooltip,
  toast,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import { CiTab } from './scans/CiTab';
import {
  FindingsTab,
  findingLocationLabel,
  type FindingSortKey,
} from './scans/FindingsTab';
import { RunsTab } from './scans/RunsTab';
import '../styles/views-m3a.css';

export interface ScansRouteSync {
  tab?: ScansTabId;
  status?: string;
  severity?: string;
  scanner?: string;
  branch?: string;
  category?: string;
  runtime?: boolean;
  filter?: string;
  findingId?: string | null;
  snippet?: ScansCiSnippetTab;
  replace?: boolean;
}

export interface ScansViewProps {
  api: SiemboxApiClient;
  isDemo?: boolean;
  initialTab?: ScansTabId;
  initialStatus?: string;
  initialSeverity?: string;
  initialScanner?: string;
  initialBranch?: string;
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

function isAbortErr(err: unknown, signal: AbortSignal): boolean {
  if (signal.aborted) return true;
  return err instanceof DOMException && err.name === 'AbortError';
}

export function ScansView({
  api,
  isDemo = false,
  initialTab = 'findings',
  initialStatus = 'open',
  initialSeverity = 'all',
  initialScanner = 'all',
  initialBranch = 'default',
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

  const { copy } = useCopyFeedback();

  const [summary, setSummary] = useState<ScanSummaryResponse | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const summaryGenRef = useRef(0);
  const summaryAbortRef = useRef<AbortController | null>(null);

  const [findings, setFindings] = useState<ScanFinding[] | null>(null);
  const [findingsTotal, setFindingsTotal] = useState<number | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [findingsLoading, setFindingsLoading] = useState(initialTab !== 'ci');
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const findingsGenRef = useRef(0);
  const findingsAbortRef = useRef<AbortController | null>(null);
  const loadMoreAbortRef = useRef<AbortController | null>(null);

  const [runs, setRuns] = useState<ScanRun[] | null>(null);
  const [runsLoading, setRunsLoading] = useState(initialTab === 'runs');
  const [runsError, setRunsError] = useState<string | null>(null);
  const runsFetchedRef = useRef(false);
  const runsGenRef = useRef(0);
  const runsAbortRef = useRef<AbortController | null>(null);

  const [error, setError] = useState<string | null>(null);

  // Filters & sorting
  const [statusFilter, setStatusFilter] = useState(initialStatus);
  const [severityFilter, setSeverityFilter] = useState(initialSeverity);
  const [scannerFilter, setScannerFilter] = useState(initialScanner);
  const [branchFilter, setBranchFilter] = useState(initialBranch || 'default');
  const [categoryFilter, setCategoryFilter] = useState(initialCategory);
  const [runtimeOnly, setRuntimeOnly] = useState(initialRuntime);
  const [findingSiqlFilter, setFindingSiqlFilter] = useState(initialFilter);
  const [sortKey, setSortKey] = useState<FindingSortKey | null>('severity');
  const [sortDir, setSortDir] = useState<DataGridSortDirection>('descending');

  // Inspector & Promote-to-Case modal
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    initialFindingId ?? null
  );
  const [promoteFinding, setPromoteFinding] = useState<ScanFinding | null>(null);
  const [promoteDefaultTitle, setPromoteDefaultTitle] = useState('');
  const [promoteDefaultDesc, setPromoteDefaultDesc] = useState('');
  const [promoteSubmitting, setPromoteSubmitting] = useState(false);

  // Bulk status mutation confirmation
  const [pendingBulkStatus, setPendingBulkStatus] = useState<{
    ids: string[];
    status: FindingStatus;
    label: string;
  } | null>(null);

  // CI snippet tab
  const [ciTab, setCiTab] = useState<CiSnippetTab>(initialSnippet);
  const [isCompactSplit, setIsCompactSplit] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 1100px)').matches
      : false
  );

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(max-width: 1100px)');
    const onChange = (e: MediaQueryListEvent) => setIsCompactSplit(e.matches);
    setIsCompactSplit(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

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
    setBranchFilter(initialBranch || 'default');
  }, [initialBranch]);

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

  const loadSummary = useCallback(async () => {
    summaryAbortRef.current?.abort();
    const ctrl = new AbortController();
    summaryAbortRef.current = ctrl;
    const gen = ++summaryGenRef.current;

    setSummaryLoading(true);
    try {
      const sumRes = await api.getScanSummary({ branch: branchFilter, signal: ctrl.signal });
      if (ctrl.signal.aborted || summaryGenRef.current !== gen) return;
      setSummary(sumRes);
    } catch (err) {
      if (isAbortErr(err, ctrl.signal) || summaryGenRef.current !== gen) return;
      setError(
        (prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load scan posture.')
      );
    } finally {
      if (!ctrl.signal.aborted && summaryGenRef.current === gen) {
        setSummaryLoading(false);
      }
    }
  }, [api, branchFilter]);

  const loadFindings = useCallback(async () => {
    findingsAbortRef.current?.abort();
    loadMoreAbortRef.current?.abort();
    const ctrl = new AbortController();
    findingsAbortRef.current = ctrl;
    const gen = ++findingsGenRef.current;

    setFindings(null);
    setFindingsTotal(null);
    setFindingsLoading(true);
    setFindingsError(null);
    try {
      const findRes = await api.listScanFindings({
        status: statusFilter,
        severity: severityFilter,
        scanner: scannerFilter,
        branch: branchFilter,
        category: categoryFilter,
        offset: 0,
        limit: 250,
        signal: ctrl.signal,
      });
      if (ctrl.signal.aborted || findingsGenRef.current !== gen) return;
      const list = findRes.findings ?? [];
      setFindings(list);
      setFindingsTotal(findRes.total ?? list.length);
    } catch (err) {
      if (isAbortErr(err, ctrl.signal) || findingsGenRef.current !== gen) return;
      const msg = err instanceof Error ? err.message : 'Failed to load findings.';
      setFindingsError(msg);
      setError((prev) => prev ?? msg);
    } finally {
      if (!ctrl.signal.aborted && findingsGenRef.current === gen) {
        setFindingsLoading(false);
      }
    }
  }, [api, statusFilter, severityFilter, scannerFilter, branchFilter, categoryFilter]);

  const loadMoreFindings = async () => {
    if (loadingMore || findings === null) return;
    loadMoreAbortRef.current?.abort();
    const ctrl = new AbortController();
    loadMoreAbortRef.current = ctrl;
    setLoadingMore(true);
    try {
      const res = await api.listScanFindings({
        status: statusFilter,
        severity: severityFilter,
        scanner: scannerFilter,
        branch: branchFilter,
        category: categoryFilter,
        offset: findings.length,
        limit: 250,
        signal: ctrl.signal,
      });
      if (ctrl.signal.aborted) return;
      const next = res.findings ?? [];
      setFindings((prev) => {
        const base = prev ?? [];
        const seen = new Set(base.map((f) => f.id));
        const merged = [...base];
        for (const item of next) {
          if (!seen.has(item.id)) merged.push(item);
        }
        return merged;
      });
      if (typeof res.total === 'number') setFindingsTotal(res.total);
    } catch (err) {
      if (isAbortErr(err, ctrl.signal)) return;
      const msg = err instanceof Error ? err.message : 'Failed to load more findings.';
      toast.error(msg);
    } finally {
      if (!ctrl.signal.aborted) {
        setLoadingMore(false);
      }
    }
  };

  const loadRuns = useCallback(async () => {
    runsAbortRef.current?.abort();
    const ctrl = new AbortController();
    runsAbortRef.current = ctrl;
    const gen = ++runsGenRef.current;
    runsFetchedRef.current = true;

    setRunsLoading(true);
    setRunsError(null);
    try {
      const runRes = await api.listScanRuns({
        scanner: scannerFilter,
        limit: 50,
        signal: ctrl.signal,
      });
      if (ctrl.signal.aborted || runsGenRef.current !== gen) return;
      setRuns(runRes.runs ?? []);
    } catch (err) {
      if (isAbortErr(err, ctrl.signal) || runsGenRef.current !== gen) return;
      const msg = err instanceof Error ? err.message : 'Failed to load scan runs.';
      setRunsError(msg);
      setError((prev) => prev ?? msg);
    } finally {
      if (!ctrl.signal.aborted && runsGenRef.current === gen) {
        setRunsLoading(false);
      }
    }
  }, [api, scannerFilter]);

  useEffect(() => {
    void loadSummary();
    return () => {
      summaryAbortRef.current?.abort();
      findingsAbortRef.current?.abort();
      loadMoreAbortRef.current?.abort();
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
    if (tab === 'runs' || runsFetchedRef.current) {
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
    recordAgentTelemetry({ kind: 'action', name: 'scans:refresh_all', detail: { tab } });
  };

  const findingList = findings ?? [];
  const runList = runs ?? [];
  const anyLoading = summaryLoading || findingsLoading || runsLoading;

  const visibleFindingsCount = useMemo(() => {
    const base = runtimeOnly ? findingList.filter((f) => Boolean(f.runtime_exposed)) : findingList;
    if (!findingSiqlFilter.trim()) return base.length;
    return base.filter((f) => {
      const res = evaluateSiqlFilter(findingSiqlFilter, {
        ...f,
        timestamp: f.last_seen_ts,
      } as unknown as Record<string, unknown>);
      return res.ok;
    }).length;
  }, [findingList, runtimeOnly, findingSiqlFilter]);

  const handleStatusChange = async (findingId: string, nextStatus: FindingStatus) => {
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to update findings.');
      return;
    }
    setError(null);
    const prevFindings = findings;
    setFindings((prev) =>
      (prev ?? []).map((f) => (f.id === findingId ? { ...f, status: nextStatus } : f))
    );
    try {
      await api.updateScanFindingStatus(findingId, nextStatus);
      toast.success(`Finding marked ${nextStatus}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'scans:finding_status',
        detail: { findingId, status: nextStatus },
      });
      api
        .getScanSummary({ branch: branchFilter })
        .then((s) => setSummary(s))
        .catch(() => undefined);
    } catch (err) {
      setFindings(prevFindings);
      const msg = err instanceof Error ? err.message : 'Unable to update finding status.';
      setError(msg);
      toast.error(msg);
    }
  };

  const handleBulkStatusChange = async (ids: string[], nextStatus: FindingStatus) => {
    if (ids.length === 0) return;
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to bulk-update findings.');
      return;
    }
    setError(null);
    const prevFindings = findings;
    const idSet = new Set(ids);
    setFindings((prev) =>
      (prev ?? []).map((f) => (idSet.has(f.id) ? { ...f, status: nextStatus } : f))
    );
    try {
      await Promise.all(ids.map((id) => api.updateScanFindingStatus(id, nextStatus)));
      toast.success(
        `Updated ${ids.length} ${pluralize(ids.length, 'finding')} to ${nextStatus}`
      );
      recordAgentTelemetry({
        kind: 'action',
        name: 'scans:bulk_finding_status',
        detail: { count: ids.length, status: nextStatus },
      });
      api
        .getScanSummary({ branch: branchFilter })
        .then((s) => setSummary(s))
        .catch(() => undefined);
    } catch (err) {
      setFindings(prevFindings);
      const msg = err instanceof Error ? err.message : 'Unable to bulk-update findings.';
      setError(msg);
      toast.error(msg);
    }
  };

  const openPromoteModal = (f: ScanFinding) => {
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to promote findings to cases.');
      return;
    }
    const loc = findingLocationLabel(f);
    setPromoteFinding(f);
    setPromoteDefaultTitle(`[${f.scanner.toUpperCase()}] ${f.cve || f.rule_id}: ${f.title}`);
    setPromoteDefaultDesc(
      `Scanner: ${f.scanner} (${f.category})\nLocation: ${loc}\nRepo: ${f.repo ?? 'n/a'} (${
        f.branch ?? 'main'
      }@${(f.commit_sha ?? '').slice(0, 8) || 'head'})\nService: ${f.service ?? 'unmapped'}${
        f.fixed_version ? `\nFixed version: ${f.fixed_version}` : ''
      }${f.description ? `\n\n${f.description}` : ''}`
    );
  };

  const handlePromoteSubmit = async ({ title, assignee, description }: PromoteCasePayload) => {
    if (!promoteFinding || isDemo) return;
    setError(null);
    setPromoteSubmitting(true);
    try {
      const iocs: string[] = [`scanner:${promoteFinding.scanner}`];
      if (promoteFinding.cve) iocs.push(`cve:${promoteFinding.cve}`);
      if (promoteFinding.service) iocs.push(`service:${promoteFinding.service}`);
      if (promoteFinding.repo) iocs.push(`repo:${promoteFinding.repo}`);
      const created = await api.createCase({
        title,
        description,
        severity: promoteFinding.severity,
        assignee,
        ioc_tags: iocs,
      });
      setPromoteFinding(null);
      toast.success('Created investigation case');
      recordAgentTelemetry({
        kind: 'action',
        name: 'scans:promote_to_case',
        detail: { findingId: promoteFinding.id, caseId: created.case?.id },
      });
      onJumpToSiem({ tab: 'cases', caseId: created.case?.id });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to create investigation case.';
      setError(msg);
      toast.error(msg);
    } finally {
      setPromoteSubmitting(false);
    }
  };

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
    if (nextTab === 'runs') {
      setSelectedFindingId(null);
    }
    onSyncRoute?.({
      tab: nextTab,
      findingId: nextTab === 'runs' ? null : undefined,
      replace: false,
    });
    updateConsoleAgentContext({
      view: 'scans',
      routePath: `${window.location.pathname}${window.location.search}`,
    });
    recordAgentTelemetry({ kind: 'action', name: `scans:tab:${nextTab}` });
  };

  const scannerEntries = Object.entries(summary?.by_scanner ?? {}).sort((a, b) => b[1] - a[1]);
  const categoryEntries = Object.entries(summary?.by_category ?? {}).sort((a, b) => b[1] - a[1]);

  const dynamicScannerOptions = useMemo(() => {
    const known = new Set<string>(['trivy', 'semgrep', 'gitleaks', 'govulncheck', 'codeql']);
    for (const sc of Object.keys(summary?.by_scanner ?? {})) {
      if (sc) known.add(sc);
    }
    for (const r of runList) {
      if (r.scanner) known.add(r.scanner);
    }
    if (scannerFilter && scannerFilter !== 'all') known.add(scannerFilter);
    return [
      { value: 'all', label: 'All scanners' },
      ...Array.from(known)
        .sort((a, b) => a.localeCompare(b))
        .map((sc) => ({ value: sc, label: sc })),
    ];
  }, [summary?.by_scanner, runList, scannerFilter]);

  const branchOptions = useMemo(() => {
    const opts = [
      { value: 'default', label: 'Default branch' },
      { value: 'all', label: 'All branches' },
    ];
    const seen = new Set(['default', 'all']);
    for (const br of summary?.branches ?? []) {
      if (br && !seen.has(br)) {
        seen.add(br);
        opts.push({ value: br, label: br });
      }
    }
    if (branchFilter && !seen.has(branchFilter)) {
      opts.push({ value: branchFilter, label: branchFilter });
    }
    return opts;
  }, [summary?.branches, branchFilter]);

  const findingsTabLabel = useMemo(() => {
    if (findings === null) return 'Findings';
    if (
      findingsTotal !== null &&
      findingsTotal > findingList.length &&
      visibleFindingsCount === findingList.length
    ) {
      return `Findings (${findingList.length} / ${findingsTotal})`;
    }
    return `Findings (${visibleFindingsCount})`;
  }, [findings, findingsTotal, findingList.length, visibleFindingsCount]);

  const runsTabLabel = useMemo(
    () => (runs === null ? 'Scan runs' : `Scan runs (${runList.length})`),
    [runs, runList.length]
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 }}>
      <ViewHeader
        title="Scans"
        meta={
          summary
            ? `${summary.repos_monitored} ${pluralize(summary.repos_monitored, 'repo')}`
            : undefined
        }
        loading={anyLoading}
        onRefresh={refreshAll}
      />

      {error && (
        <div className="sbx-toast" role="alert">
          {error}
        </div>
      )}

      {/* Section 1: Asymmetric Focal Posture Strip */}
      <FocalStrip
        testId="scans-focal-strip"
        loading={summary === null && summaryLoading}
        refreshing={summaryLoading && summary !== null}
        primary={{
          id: 'open',
          label: 'Open findings',
          value: formatCompactCount(openTotal),
          testId: 'scans-open-hero',
          ariaLabel: `${formatCompactCount(openTotal)} open findings`,
          tone: critOpen > 0 ? 'critical' : openTotal > 0 ? 'high' : 'ok',
          onClick: () => {
            setTab('findings');
            setStatusFilter('open');
            setSeverityFilter('all');
            onSyncRoute?.({
              tab: 'findings',
              status: 'open',
              severity: 'all',
              replace: true,
            });
          },
          sub: (
            <div className="sbx-pill-row" style={{ alignItems: 'center' }}>
              {(
                [
                  { id: 'critical', count: summary?.critical_open ?? 0 },
                  { id: 'high', count: summary?.high_open ?? 0 },
                  { id: 'medium', count: summary?.medium_open ?? 0 },
                  { id: 'low', count: summary?.low_open ?? 0 },
                ] as const
              ).map((s) => (
                <Tooltip key={s.id} content={`${formatNumber(s.count, 0)} ${s.id} findings`}>
                  <button
                    type="button"
                    className={`sbx-badge sbx-badge-${severityRank(s.id)}`}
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
                </Tooltip>
              ))}

              {scannerEntries.length > 0 && (
                <Popover>
                  <PopoverTrigger
                    stopPropagation
                    render={
                      <button
                        type="button"
                        className="sbx-m3a-info-chip-btn"
                        aria-label="Breakdown of open findings"
                      />
                    }
                  >
                    Breakdown
                  </PopoverTrigger>
                  <PopoverContent stopPropagation side="bottom" align="start">
                    <PopoverArrow />
                    <div className="sbx-m3a-popup-head">
                      <PopoverTitle>Open Findings Breakdown</PopoverTitle>
                      <PopoverClose aria-label="Close open findings breakdown">
                        <IconClose size={11} />
                      </PopoverClose>
                    </div>
                    <PopoverDescription>
                      Click any scanner below to filter the findings queue.
                    </PopoverDescription>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 8 }}>
                      {scannerEntries.map(([sc, cnt]) => (
                        <button
                          key={sc}
                          type="button"
                          className="sbx-chip"
                          onClick={() => {
                            setTab('findings');
                            setScannerFilter(sc);
                            onSyncRoute?.({ tab: 'findings', scanner: sc, replace: true });
                          }}
                        >
                          {sc}: {cnt}
                        </button>
                      ))}
                    </div>
                    {categoryEntries.length > 0 && (
                      <div className="sbx-m3a-kv-grid" style={{ marginTop: 8 }}>
                        {categoryEntries.slice(0, 4).map(([cat, cnt]) => (
                          <React.Fragment key={cat}>
                            <span className="sbx-m3a-kv-key">{cat}</span>
                            <span className="sbx-m3a-kv-val">{formatNumber(cnt, 0)}</span>
                          </React.Fragment>
                        ))}
                      </div>
                    )}
                  </PopoverContent>
                </Popover>
              )}
            </div>
          ),
        }}
        cells={[
          {
            id: 'runtime',
            label: 'Runtime exposed',
            value: summary ? formatNumber(summary.runtime_exposed_count, 0) : '—',
            tone: (summary?.runtime_exposed_count ?? 0) > 0 ? 'critical' : 'default',
            sub: (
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
            ),
          },
          {
            id: 'fixable',
            label: 'Fixable & secrets',
            value: summary ? (
              <>
                {formatNumber(summary.fixable_open, 0)}{' '}
                <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>
                  fixable
                </span>
              </>
            ) : (
              '—'
            ),
            sub: (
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
                {summary?.secrets_open ?? 0} open {pluralize(summary?.secrets_open ?? 0, 'secret')}
              </button>
            ),
          },
          {
            id: 'resolved',
            label: 'Resolved',
            value: summary ? formatNumber(summary.resolved_total, 0) : '—',
            tone: 'ok',
            sub: (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="mono">
                  {summary?.repos_monitored ?? 0}{' '}
                  {pluralize(summary?.repos_monitored ?? 0, 'repo')}
                </span>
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
            ),
          },
        ]}
      />

      {/* Sub-navigation Tabs */}
      <Tabs<ScansTabId>
        value={tab}
        onValueChange={(nextTab, details) => {
          if (!nextTab) return;
          if (!guardAgentChange(details, { allowAgent: true, label: `Scans tab ${nextTab}` })) {
            return;
          }
          switchTab(nextTab, details.reason === 'list-navigation');
        }}
      >
        <div className="sbx-m3a-tabs-bar">
          <TabsList aria-label="Scans workspace sections" className="sbx-tabs">
            <TabsTab value="findings" className={`sbx-tab ${tab === 'findings' ? 'active' : ''}`}>
              {findingsTabLabel}
            </TabsTab>
            <TabsTab value="runs" className={`sbx-tab ${tab === 'runs' ? 'active' : ''}`}>
              {runsTabLabel}
            </TabsTab>
            <TabsTab value="ci" className={`sbx-tab ${tab === 'ci' ? 'active' : ''}`}>
              CI integration
            </TabsTab>
            <TabsIndicator />
          </TabsList>

          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => onPivotExplorer(explorerPivotQuery)}
          >
            <IconExplorer size={11} /> Open in Explorer
          </button>
        </div>

        <TabsPanel value="findings">
          {tab === 'findings' && (
            <FindingsTab
              findings={findings}
              findingsTotal={findingsTotal}
              findingsLoading={findingsLoading}
              loadingMore={loadingMore}
              findingsError={findingsError}
              isDemo={isDemo}
              isCompactSplit={isCompactSplit}
              tabInstant={tabInstant}
              statusFilter={statusFilter}
              severityFilter={severityFilter}
              scannerFilter={scannerFilter}
              branchFilter={branchFilter}
              categoryFilter={categoryFilter}
              runtimeOnly={runtimeOnly}
              findingSiqlFilter={findingSiqlFilter}
              scannerOptions={dynamicScannerOptions}
              branchOptions={branchOptions}
              selectedFindingId={selectedFindingId}
              explorerPivotQuery={explorerPivotQuery}
              sortKey={sortKey}
              sortDir={sortDir}
              onSortChange={(nextKey, nextDir) => {
                setSortKey(nextKey);
                setSortDir(nextDir);
              }}
              onStatusFilterChange={(val) => {
                setStatusFilter(val);
                onSyncRoute?.({ status: val, replace: true });
              }}
              onSeverityFilterChange={(val) => {
                setSeverityFilter(val);
                onSyncRoute?.({ severity: val, replace: true });
              }}
              onScannerFilterChange={(val) => {
                setScannerFilter(val);
                onSyncRoute?.({ scanner: val, replace: true });
              }}
              onBranchFilterChange={(val) => {
                setBranchFilter(val);
                onSyncRoute?.({ branch: val, replace: true });
              }}
              onCategoryFilterChange={(val) => {
                setCategoryFilter(val);
                onSyncRoute?.({ category: val, replace: true });
              }}
              onSiqlFilterChange={(val) => {
                setFindingSiqlFilter(val);
                onSyncRoute?.({ filter: val, replace: true });
              }}
              onResetFilters={() => {
                setRuntimeOnly(false);
                setFindingSiqlFilter('');
                setStatusFilter('open');
                setSeverityFilter('all');
                setScannerFilter('all');
                setBranchFilter('default');
                setCategoryFilter('all');
                onSyncRoute?.({
                  runtime: false,
                  filter: '',
                  status: 'open',
                  severity: 'all',
                  scanner: 'all',
                  branch: 'default',
                  category: 'all',
                  replace: true,
                });
              }}
              onRetryFindings={() => void loadFindings()}
              onLoadMore={() => void loadMoreFindings()}
              onSelectFindingId={(nextId) => {
                setSelectedFindingId(nextId);
                onSyncRoute?.({ findingId: nextId, replace: nextId === null });
              }}
              onStatusChange={handleStatusChange}
              onRequestBulkStatus={(ids, status, label) =>
                setPendingBulkStatus({ ids, status, label })
              }
              onOpenPromoteModal={openPromoteModal}
              onPivotExplorer={onPivotExplorer}
              onJumpToTraces={onJumpToTraces}
              onOpenCiTab={() => switchTab('ci')}
              onCopyText={(text, id) => void copy(text, id)}
            />
          )}
        </TabsPanel>

        <TabsPanel value="runs">
          {tab === 'runs' && (
            <RunsTab
              runs={runs}
              runsLoading={runsLoading}
              runsError={runsError}
              tabInstant={tabInstant}
              onRetryRuns={() => void loadRuns()}
              onOpenCiTab={() => switchTab('ci')}
            />
          )}
        </TabsPanel>

        <TabsPanel value="ci">
          {tab === 'ci' && (
            <CiTab
              ciTab={ciTab}
              tabInstant={tabInstant}
              onCiTabChange={(next) => {
                setCiTab(next);
                onSyncRoute?.({ tab: 'ci', snippet: next, replace: true });
              }}
            />
          )}
        </TabsPanel>
      </Tabs>

      <PromoteCaseModal
        open={Boolean(promoteFinding)}
        onClose={() => setPromoteFinding(null)}
        ariaLabel="Promote Scan Finding to Case"
        heading="Promote finding to case"
        initialTitle={promoteDefaultTitle}
        initialAssignee="appsec@siembox.com"
        initialDescription={promoteDefaultDesc}
        notesLabel="Investigation notes"
        notesRows={5}
        submitLabel="Create case"
        submitting={promoteSubmitting}
        onSubmit={handlePromoteSubmit}
      />

      {/* Guarded Bulk Finding Status Update Confirmation */}
      <AlertDialog
        open={Boolean(pendingBulkStatus)}
        onOpenChange={(nextOpen, details) => {
          if (!nextOpen) {
            if (details.returnValue === 'confirm' && pendingBulkStatus) {
              const allowed = guardAgentChange(details, {
                requireConfirm: true,
                confirmed: true,
                isDemo,
                label: `Bulk update ${pendingBulkStatus.ids.length} findings to ${pendingBulkStatus.status}`,
              });
              if (allowed) {
                void handleBulkStatusChange(pendingBulkStatus.ids, pendingBulkStatus.status);
              }
            }
            setPendingBulkStatus(null);
          }
        }}
      >
        <AlertDialogBackdrop />
        <AlertDialogContent>
          <AlertDialogTitle>Confirm bulk finding status update</AlertDialogTitle>
          <AlertDialogDescription>
            Update {pendingBulkStatus?.ids.length ?? 0} selected scan{' '}
            {pluralize(pendingBulkStatus?.ids.length ?? 0, 'finding')} to{' '}
            <strong>{pendingBulkStatus?.label}</strong>?
          </AlertDialogDescription>
          <div>
            <AlertDialogClose value="cancel">Cancel</AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              data-agent-confirm={`Update ${pendingBulkStatus?.ids.length ?? 0} findings to ${pendingBulkStatus?.status ?? ''}`}
            >
              Apply Status Update
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
