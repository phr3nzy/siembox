import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';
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
import { highlightCode } from '@siembox/ui/dom';
import { collectObservedSchema, evaluateSiqlFilter } from '@siembox/ui/dom';
import { toast } from '@siembox/ui/react';
import {
  IconBriefcase,
  IconCheck,
  IconClose,
  IconCopy,
  IconExplorer,
  IconMoreVertical,
  IconRefresh,
  IconRotateCcw,
  IconWrench,
} from '@siembox/ui/react';
import { ExpandableSegment } from '@siembox/ui/react';
import { Select } from '@siembox/ui/react';
import { SiqlEditor } from '@siembox/ui/react';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  Modal,
} from '@siembox/ui/react';
import { Tooltip } from '@siembox/ui/react';
import {
  DataGrid,
  DataGridBody,
  DataGridCell,
  DataGridCheckbox,
  DataGridColumn,
  DataGridEmpty,
  DataGridHeader,
  DataGridHeaderRow,
  DataGridRow,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  Menu,
  MenuContent,
  MenuContextTrigger,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuSeparator,
  MenuShortcut,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  Resizable,
  ResizableHandle,
  ResizablePanel,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
  useSelection,
  useVirtualList,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import { ListSkeleton, SectionSpinner, SkeletonBar } from '@siembox/ui/react';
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

interface ScansViewProps {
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
type FindingSortKey = 'severity' | 'scanner' | 'title' | 'location' | 'runtime' | 'status';

const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const STATUS_BADGE_CLASS: Record<string, string> = {
  open: 'sbx-badge-critical',
  triaging: 'sbx-badge-high',
  resolved: 'sbx-badge-ok',
  accepted_risk: 'sbx-badge-medium',
  false_positive: 'sbx-badge-low',
};

function findingLocationLabel(f: ScanFinding): string {
  if (f.package) {
    return `${f.package}${f.installed_version ? `@${f.installed_version}` : ''}${
      f.fixed_version ? ` -> ${f.fixed_version}` : ''
    }`;
  }
  if (f.file_path) {
    return `${f.file_path}${f.start_line ? `:${f.start_line}` : ''}`;
  }
  return f.target ?? '—';
}

function copyText(value: string, label: string): void {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(value);
  }
  toast.success(`${label} copied`);
}

function inferSnippetLang(filePath?: string, code?: string): string {
  const lower = (filePath ?? '').toLowerCase();
  if (lower.endsWith('.go')) return 'go';
  if (lower.endsWith('.ts') || lower.endsWith('.tsx') || lower.endsWith('.js') || lower.endsWith('.jsx'))
    return 'typescript';
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml';
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.tf') || lower.endsWith('.hcl')) return 'hcl';
  if (lower.endsWith('.sh') || lower.endsWith('.bash')) return 'bash';
  const trimmed = (code ?? '').trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json';
  if (/^[a-zA-Z_][\w-]*:\s/m.test(trimmed)) return 'yaml';
  return 'bash';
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

  const [summary, setSummary] = useState<ScanSummaryResponse | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(true);

  const [findings, setFindings] = useState<ScanFinding[] | null>(null);
  const [findingsTotal, setFindingsTotal] = useState<number | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [findingsLoading, setFindingsLoading] = useState(initialTab !== 'ci');
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const findingsGenRef = useRef(0);
  const findingsAbortRef = useRef<AbortController | null>(null);

  const [runs, setRuns] = useState<ScanRun[] | null>(null);
  const [runsLoading, setRunsLoading] = useState(initialTab === 'runs');
  const [runsError, setRunsError] = useState<string | null>(null);
  const [runsGrouped, setRunsGrouped] = useState(true);
  const [expandedRunGroups, setExpandedRunGroups] = useState<Record<string, boolean>>({});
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
  const [caseTitle, setCaseTitle] = useState('');
  const [caseDesc, setCaseDesc] = useState('');
  const [caseAssignee, setCaseAssignee] = useState('appsec@siembox.com');

  // Bulk status mutation confirmation
  const [pendingBulkStatus, setPendingBulkStatus] = useState<{
    ids: string[];
    status: FindingStatus;
    label: string;
  } | null>(null);

  // CI snippet tab & clipboard state
  const [ciTab, setCiTab] = useState<CiSnippetTab>(initialSnippet);
  const [copiedId, setCopiedId] = useState<string | null>(null);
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
    setSummaryLoading(true);
    try {
      const sumRes = await api.getScanSummary({ branch: branchFilter });
      setSummary(sumRes);
    } catch (err) {
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load scan posture.'));
    } finally {
      setSummaryLoading(false);
    }
  }, [api, branchFilter]);

  const loadFindings = useCallback(async () => {
    findingsAbortRef.current?.abort();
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
      if (ctrl.signal.aborted || findingsGenRef.current !== gen) return;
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
      });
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
      const msg = err instanceof Error ? err.message : 'Failed to load more findings.';
      toast.error(msg);
    } finally {
      setLoadingMore(false);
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
      if (ctrl.signal.aborted || runsGenRef.current !== gen) return;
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
    recordAgentTelemetry({ kind: 'action', name: 'scans:refresh_all', detail: { tab } });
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

  const sortedFindings = useMemo(() => {
    if (!sortKey || sortDir === 'none') return visibleFindings;
    const dir = sortDir === 'ascending' ? 1 : -1;
    return [...visibleFindings].sort((a, b) => {
      switch (sortKey) {
        case 'severity': {
          const sevDiff =
            (SEVERITY_ORDER[a.severity.toLowerCase()] ?? 0) -
            (SEVERITY_ORDER[b.severity.toLowerCase()] ?? 0);
          if (sevDiff !== 0) return sevDiff * dir;
          return ((a.cvss_score ?? 0) - (b.cvss_score ?? 0)) * dir;
        }
        case 'scanner':
          return a.scanner.localeCompare(b.scanner) * dir;
        case 'title':
          return a.title.localeCompare(b.title) * dir;
        case 'location':
          return findingLocationLabel(a).localeCompare(findingLocationLabel(b)) * dir;
        case 'runtime':
          return (
            ((a.runtime_exposed ? 1 : 0) - (b.runtime_exposed ? 1 : 0)) * dir ||
            ((a.runtime_signal_count ?? 0) - (b.runtime_signal_count ?? 0)) * dir
          );
        case 'status':
          return String(a.status).localeCompare(String(b.status)) * dir;
        default:
          return 0;
      }
    });
  }, [visibleFindings, sortKey, sortDir]);

  const sortedFindingIds = useMemo(() => sortedFindings.map((f) => f.id), [sortedFindings]);
  const findingSelection = useSelection({
    order: sortedFindingIds,
    multiple: true,
  });

  const findingVirtual = useVirtualList({
    count: () => sortedFindings.length,
    estimate: () => 58,
    key: (idx) => sortedFindings[idx]?.id ?? idx,
    overscan: 10,
    keep: () =>
      sortedFindings.reduce<number[]>((acc, f, idx) => {
        if (findingSelection.isSelected(f.id) || selectedFindingId === f.id) acc.push(idx);
        return acc;
      }, []),
  });

  useEffect(() => {
    findingVirtual.refresh();
  }, [sortedFindings, findingVirtual.refresh]);

  const selectedFinding = useMemo(
    () => visibleFindings.find((f) => f.id === selectedFindingId) ?? null,
    [visibleFindings, selectedFindingId]
  );

  const exposedServices = useMemo(() => {
    const counts = new Map<string, number>();
    for (const f of findingList) {
      if (f.runtime_exposed && f.service) {
        counts.set(f.service, (counts.get(f.service) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [findingList]);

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
      findingSelection.setSelected([]);
      toast.success(
        `Updated ${ids.length} finding${ids.length === 1 ? '' : 's'} to ${nextStatus}`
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
    if (!promoteFinding || isDemo) return;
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

  const allFindingsSelected =
    sortedFindings.length > 0 && findingSelection.selected.length === sortedFindings.length;
  const virtualRows = findingVirtual.items;

  const scannerEntries = Object.entries(summary?.by_scanner ?? {}).sort((a, b) => b[1] - a[1]);
  const categoryEntries = Object.entries(summary?.by_category ?? {}).sort((a, b) => b[1] - a[1]);
  const recentRuns = summary?.recent_runs ?? [];
  const passedRuns = recentRuns.filter((r) => !r.gate_failed).length;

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

  const groupedRunPipelines = useMemo(() => {
    const groups: Array<{
      key: string;
      timestamp: number;
      repo: string;
      branch: string;
      commit_sha: string;
      pipeline_id: string;
      runs: ScanRun[];
      new_findings: number;
      resolved_findings: number;
      critical_count: number;
      high_count: number;
      medium_count: number;
      low_count: number;
      gate_failed: boolean;
    }> = [];
    const byKey = new Map<string, (typeof groups)[number]>();
    for (const r of runList) {
      const bucket = r.pipeline_id
        ? `pid:${r.pipeline_id}`
        : r.commit_sha
        ? `sha:${r.commit_sha}`
        : `ts:${Math.floor(r.timestamp / (5 * 60 * 1e9))}`;
      const key = `${r.repo || r.target || ''}|${r.branch || ''}|${bucket}`;
      let grp = byKey.get(key);
      if (!grp) {
        grp = {
          key,
          timestamp: r.timestamp,
          repo: r.repo || r.target || '',
          branch: r.branch || '',
          commit_sha: r.commit_sha || '',
          pipeline_id: r.pipeline_id || '',
          runs: [],
          new_findings: 0,
          resolved_findings: 0,
          critical_count: 0,
          high_count: 0,
          medium_count: 0,
          low_count: 0,
          gate_failed: false,
        };
        byKey.set(key, grp);
        groups.push(grp);
      }
      grp.runs.push(r);
      if (r.timestamp > grp.timestamp) grp.timestamp = r.timestamp;
      grp.new_findings += r.new_findings;
      grp.resolved_findings += r.resolved_findings;
      grp.critical_count += r.critical_count;
      grp.high_count += r.high_count;
      grp.medium_count += r.medium_count;
      grp.low_count += r.low_count;
      if (r.gate_failed) grp.gate_failed = true;
    }
    return groups;
  }, [runList]);

  const renderFindingsGrid = () => (
    <div
      className="sbx-panel sbx-section-dim"
      data-refreshing={findingsLoading && findings !== null ? 'true' : 'false'}
    >
      <div
        className="sbx-panel-header"
        style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-start', gap: 8, flexWrap: 'wrap' }}
      >
        {findingSelection.selected.length > 0 ? (
          <div className="sbx-m3a-bulk-inline" role="region" aria-label="Bulk finding actions">
            <span className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
              {findingSelection.selected.length} finding
              {findingSelection.selected.length === 1 ? '' : 's'} selected
            </span>
            <div className="sbx-m3a-bulk-actions">
              {(
                [
                  { status: 'open', label: 'Open' },
                  { status: 'triaging', label: 'Triaging' },
                  { status: 'resolved', label: 'Resolved' },
                  { status: 'false_positive', label: 'False positive' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.status}
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  disabled={isDemo}
                  title={isDemo ? 'Read-only demo: sign in as admin to update findings' : undefined}
                  onClick={() =>
                    setPendingBulkStatus({
                      ids: [...findingSelection.selected],
                      status: opt.status,
                      label: opt.label,
                    })
                  }
                >
                  Mark {opt.label}
                </button>
              ))}
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                onClick={() => findingSelection.setSelected([])}
              >
                Clear selection
              </button>
            </div>
          </div>
        ) : (
          <>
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
              options={dynamicScannerOptions}
              onChange={(val) => {
                setScannerFilter(val);
                onSyncRoute?.({ scanner: val, replace: true });
              }}
            />
            <Select
              ariaLabel="Filter Branch"
              mono
              value={branchFilter}
              options={branchOptions}
              onChange={(val) => {
                setBranchFilter(val);
                onSyncRoute?.({ branch: val, replace: true });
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
              branchFilter !== 'default' ||
              categoryFilter !== 'all') && (
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                onClick={() => {
                  setRuntimeOnly(false);
                  setFindingSiqlFilter('');
                  setSeverityFilter('all');
                  setScannerFilter('all');
                  setBranchFilter('default');
                  setCategoryFilter('all');
                  onSyncRoute?.({
                    runtime: false,
                    filter: '',
                    severity: 'all',
                    scanner: 'all',
                    branch: 'default',
                    category: 'all',
                    replace: true,
                  });
                }}
              >
                <IconClose size={11} /> Reset filters
              </button>
            )}
          </>
        )}
      </div>

      <DataGrid
        aria-label="Deduplicated scan findings grid"
        className="sbx-m3a-data-grid"
        multiple
        value={findingSelection.selected}
        order={sortedFindingIds}
        onValueChange={(next, details) => {
          if (!guardAgentChange(details, { allowAgent: true, isDemo, label: 'Select findings' })) {
            return;
          }
          findingSelection.setSelected(next);
        }}
        sortKey={sortKey}
        sortDir={sortDir}
        onSortChange={(sort) => {
          setSortKey((sort.key as FindingSortKey | null) ?? null);
          setSortDir(sort.direction);
        }}
      >
        <div ref={findingVirtual.scrollerRef} className="sbx-m3a-grid-scroll sbx-scroll-x">
          <div className="sbx-m3a-grid-inner">
            <DataGridHeader>
              <DataGridHeaderRow className="sbx-m3a-findings-cols">
                <DataGridColumn value="select">
                  <div className="sbx-m3a-header-check-wrap">
                    <input
                      type="checkbox"
                      className="sbx-checkbox"
                      aria-label="Select all visible findings"
                      checked={allFindingsSelected}
                      onChange={() => findingSelection.toggleAll()}
                    />
                  </div>
                </DataGridColumn>
                <DataGridColumn value="severity" sortable>
                  Severity
                </DataGridColumn>
                <DataGridColumn value="scanner" sortable>
                  Scanner
                </DataGridColumn>
                <DataGridColumn value="title" sortable>
                  Finding
                </DataGridColumn>
                <DataGridColumn value="location" sortable>
                  Package / Path
                </DataGridColumn>
                <DataGridColumn value="runtime" sortable>
                  Runtime
                </DataGridColumn>
                <DataGridColumn value="status" sortable>
                  Status
                </DataGridColumn>
                <DataGridColumn value="actions">Actions</DataGridColumn>
              </DataGridHeaderRow>
            </DataGridHeader>

            {findings === null && findingsLoading ? (
              <div style={{ padding: 12 }}>
                <ListSkeleton rows={5} />
              </div>
            ) : findingsError && findingList.length === 0 ? (
              <DataGridEmpty>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span style={{ color: 'var(--sev-critical-text)' }}>{findingsError}</span>
                  <button type="button" className="sbx-btn sbx-btn-xs" onClick={() => void loadFindings()}>
                    Retry
                  </button>
                </div>
              </DataGridEmpty>
            ) : sortedFindings.length === 0 ? (
              <DataGridEmpty>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span>No scan findings match active filters.</span>
                  {(runtimeOnly ||
                    findingSiqlFilter.trim() !== '' ||
                    statusFilter !== 'open' ||
                    severityFilter !== 'all' ||
                    scannerFilter !== 'all' ||
                    categoryFilter !== 'all') ? (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => {
                        setRuntimeOnly(false);
                        setFindingSiqlFilter('');
                        setStatusFilter('all');
                        setSeverityFilter('all');
                        setScannerFilter('all');
                        setCategoryFilter('all');
                        onSyncRoute?.({
                          runtime: false,
                          filter: '',
                          status: 'all',
                          severity: 'all',
                          scanner: 'all',
                          category: 'all',
                          replace: true,
                        });
                      }}
                    >
                      Reset filters
                    </button>
                  ) : (
                    <button type="button" className="sbx-btn sbx-btn-xs" onClick={() => switchTab('ci')}>
                      Open CI integration
                    </button>
                  )}
                </div>
              </DataGridEmpty>
            ) : (
              <DataGridBody
                className="sbx-m3a-grid-virtual-body"
                style={{ height: `${findingVirtual.totalSize}px` }}
              >
                {(virtualRows.length > 0
                  ? virtualRows
                  : sortedFindings.slice(0, 14).map((f, index) => ({
                      index,
                      key: f.id,
                      start: index * 58,
                      size: 58,
                    }))
                ).map((item) => {
                  const f = sortedFindings[item.index];
                  if (!f) return null;
                  const isInspected = selectedFindingId === f.id;
                  const locLabel = findingLocationLabel(f);
                  const toggleInspect = () => {
                    const nextId = isInspected ? null : f.id;
                    setSelectedFindingId(nextId);
                    onSyncRoute?.({ findingId: nextId, replace: false });
                  };

                  return (
                    <Menu key={f.id}>
                      <MenuContextTrigger
                        render={
                          <DataGridRow
                            value={f.id}
                            ref={findingVirtual.measureRow(item.index)}
                            data-finding-id={f.id}
                            className={`sbx-m3a-virtual-row sbx-m3a-findings-cols clickable ${
                              isInspected ? 'selected' : ''
                            }`}
                            style={{ transform: `translateY(${item.start}px)` }}
                            onClick={(e) => {
                              const target = e.target as HTMLElement | null;
                              if (!target || target.closest('button, a, input, select')) return;
                              toggleInspect();
                            }}
                          >
                            <DataGridCell>
                              <DataGridCheckbox
                                value={f.id}
                                aria-label={`Select finding ${f.title} (${f.id})`}
                                onClick={() => findingSelection.toggle(f.id)}
                              />
                            </DataGridCell>
                            <DataGridCell>
                              <span className={`sbx-badge sbx-badge-${severityRank(f.severity)}`}>
                                {f.severity}
                              </span>
                            </DataGridCell>
                            <DataGridCell>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 5, flexWrap: 'wrap' }}>
                                <span className="mono" style={{ fontWeight: 600, fontSize: 11.5 }}>
                                  {f.scanner}
                                </span>
                                <span className="sbx-badge sbx-badge-low">{f.category}</span>
                              </div>
                            </DataGridCell>
                            <DataGridCell>
                              <div className="sbx-m3a-grid-cell-stack">
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                                  <HoverCard>
                                    <HoverCardTrigger
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-row-trigger-btn"
                                          aria-label={`${f.title} (${f.id})`}
                                          aria-expanded={isInspected}
                                          title={f.title}
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            toggleInspect();
                                          }}
                                        />
                                      }
                                    >
                                      {f.title}
                                    </HoverCardTrigger>
                                    <HoverCardContent stopPropagation side="bottom" align="start">
                                      <HoverCardArrow />
                                      <div className="sbx-ui-card-meta">
                                        <div className="sbx-ui-card-title">{f.title}</div>
                                        <div className="sbx-m3a-kv-grid">
                                          <span className="sbx-m3a-kv-key">Identifier</span>
                                          <span className="sbx-m3a-kv-val">{f.cve || f.rule_id}</span>
                                          <span className="sbx-m3a-kv-key">CWE / OWASP</span>
                                          <span className="sbx-m3a-kv-val">
                                            {[f.cwe, f.owasp].filter(Boolean).join(' · ') || '—'}
                                          </span>
                                          <span className="sbx-m3a-kv-key">CVSS</span>
                                          <span className="sbx-m3a-kv-val">
                                            {typeof f.cvss_score === 'number' && f.cvss_score > 0
                                              ? f.cvss_score.toFixed(1)
                                              : '—'}
                                          </span>
                                          <span className="sbx-m3a-kv-key">Location</span>
                                          <span className="sbx-m3a-kv-val">{locLabel}</span>
                                          <span className="sbx-m3a-kv-key">Occurrences</span>
                                          <span className="sbx-m3a-kv-val">{f.occurrences} runs</span>
                                        </div>
                                      </div>
                                    </HoverCardContent>
                                  </HoverCard>

                                  <Popover>
                                    <PopoverTrigger
                                      stopPropagation
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-m3a-info-chip-btn"
                                          aria-label={`Fix — Remediation details for finding ${f.id}`}
                                        />
                                      }
                                    >
                                      <IconWrench size={10} />
                                      Fix
                                    </PopoverTrigger>
                                    <PopoverContent stopPropagation side="bottom" align="start">
                                      <PopoverArrow />
                                      <div className="sbx-m3a-popup-head">
                                        <PopoverTitle>{f.cve || f.rule_id}</PopoverTitle>
                                        <PopoverClose aria-label={`Close remediation for ${f.id}`}>
                                          <IconClose size={11} />
                                        </PopoverClose>
                                      </div>
                                      <PopoverDescription>
                                        {f.remediation ||
                                          (f.fixed_version
                                            ? `Upgrade ${f.package ?? 'dependency'} from ${
                                                f.installed_version ?? 'current'
                                              } to ${f.fixed_version}.`
                                            : f.description || 'Review source location and apply defense-in-depth controls.')}
                                      </PopoverDescription>
                                      <div className="sbx-m3a-kv-grid">
                                        <span className="sbx-m3a-kv-key">Path / PURL</span>
                                        <span className="sbx-m3a-kv-val">{f.purl || locLabel}</span>
                                        <span className="sbx-m3a-kv-key">Repo</span>
                                        <span className="sbx-m3a-kv-val">
                                          {f.repo ?? '—'}@{f.commit_sha ? f.commit_sha.slice(0, 7) : 'head'}
                                        </span>
                                      </div>
                                      {f.code_snippet && (
                                        <pre
                                          className="sbx-pre"
                                          style={{ marginTop: 8, maxHeight: 110, fontSize: 10.5 }}
                                          dangerouslySetInnerHTML={{
                                            __html: highlightCode(
                                              inferSnippetLang(f.file_path, f.code_snippet),
                                              f.code_snippet,
                                            ),
                                          }}
                                        />
                                      )}
                                      <div className="sbx-m3a-popup-actions">
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-xs"
                                          onClick={() => copyText(locLabel, 'Location')}
                                        >
                                          Copy LoC
                                        </button>
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-xs"
                                          onClick={() => copyText(f.cve || f.rule_id, 'CVE/Rule')}
                                        >
                                          Copy CVE
                                        </button>
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                          onClick={() => openPromoteModal(f)}
                                        >
                                          Promote to Case
                                        </button>
                                      </div>
                                    </PopoverContent>
                                  </Popover>
                                </div>

                                <ExpandableSegment className="mono" >
                                  <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                    {[
                                      f.cve || f.rule_id,
                                      f.cwe,
                                      typeof f.cvss_score === 'number' && f.cvss_score > 0
                                        ? `CVSS ${f.cvss_score.toFixed(1)}`
                                        : null,
                                    ]
                                      .filter(Boolean)
                                      .join(' · ')}
                                  </span>
                                </ExpandableSegment>
                              </div>
                            </DataGridCell>
                            <DataGridCell className="mono" style={{ fontSize: 11.5 }}>
                              <div className="sbx-m3a-grid-cell-stack">
                                <ExpandableSegment>{locLabel}</ExpandableSegment>
                                {f.repo && (
                                  <ExpandableSegment>
                                    <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                                      {f.repo}
                                      {f.commit_sha ? `@${f.commit_sha.slice(0, 7)}` : ''}
                                    </span>
                                  </ExpandableSegment>
                                )}
                              </div>
                            </DataGridCell>
                            <DataGridCell>
                              {f.runtime_exposed && f.service ? (
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                                  <Tooltip content={`Inspect live traces for ${f.service}`}>
                                    <button
                                      type="button"
                                      className="sbx-link-btn mono"
                                      style={{ minWidth: 0, textAlign: 'left' }}
                                      aria-label={`Inspect runtime traces for ${f.service} (${f.id})`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        onJumpToTraces(f.service, 'waterfall');
                                      }}
                                    >
                                      <ExpandableSegment>{f.service}</ExpandableSegment>
                                    </button>
                                  </Tooltip>
                                  {typeof f.runtime_signal_count === 'number' && f.runtime_signal_count > 0 && (
                                    <span className="sbx-badge sbx-badge-critical">
                                      {formatCompactCount(f.runtime_signal_count)}
                                    </span>
                                  )}
                                </div>
                              ) : f.service ? (
                                <ExpandableSegment className="mono">
                                  <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                    {f.service}
                                  </span>
                                </ExpandableSegment>
                              ) : (
                                <span style={{ color: 'var(--text-muted)' }}>—</span>
                              )}
                            </DataGridCell>
                            <DataGridCell>
                              <span
                                className={`sbx-badge ${
                                  STATUS_BADGE_CLASS[f.status] ?? 'sbx-badge-low'
                                }`}
                              >
                                {f.status}
                              </span>
                            </DataGridCell>
                            <DataGridCell>
                              <div className="sbx-m3a-grid-actions">
                                {f.status !== 'resolved' ? (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={isDemo}
                                    title={isDemo ? 'Read-only demo: sign in as admin to resolve findings' : undefined}
                                    aria-label={`Resolve finding ${f.id} (${f.cve || f.rule_id})`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void handleStatusChange(f.id, 'resolved');
                                    }}
                                  >
                                    <IconCheck size={11} /> Resolve
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={isDemo}
                                    title={isDemo ? 'Read-only demo: sign in as admin to reopen findings' : undefined}
                                    aria-label={`Reopen finding ${f.id} (${f.cve || f.rule_id})`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void handleStatusChange(f.id, 'open');
                                    }}
                                  >
                                    <IconRotateCcw size={11} /> Reopen
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  disabled={isDemo}
                                  title={isDemo ? 'Read-only demo: sign in as admin to create cases' : undefined}
                                  aria-label={`Case from finding ${f.id} (${f.cve || f.rule_id})`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    openPromoteModal(f);
                                  }}
                                >
                                  <IconBriefcase size={11} /> Case
                                </button>
                                <MenuTrigger
                                  stopPropagation
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      title="More finding actions"
                                      aria-label={`Actions menu for finding ${f.id}`}
                                    />
                                  }
                                >
                                  <IconMoreVertical size={12} />
                                </MenuTrigger>
                              </div>
                            </DataGridCell>
                          </DataGridRow>
                        }
                      />
                      <MenuContent stopPropagation>
                        <MenuGroup>
                          <MenuGroupLabel>Finding Actions</MenuGroupLabel>
                          <MenuItem onSelect={() => openPromoteModal(f)}>
                            Promote to Case
                          </MenuItem>
                          <MenuItem onSelect={() => copyText(locLabel, 'Location')}>
                            Copy LoC / Package
                            <MenuShortcut>LoC</MenuShortcut>
                          </MenuItem>
                          <MenuItem onSelect={() => copyText(f.cve || f.rule_id, 'CVE / Rule ID')}>
                            Copy CVE / Rule ID
                            <MenuShortcut>CVE</MenuShortcut>
                          </MenuItem>
                        </MenuGroup>
                        <MenuSeparator />
                        <MenuGroup>
                          <MenuGroupLabel>Status &amp; Suppress</MenuGroupLabel>
                          <MenuItem disabled={isDemo} onSelect={() => void handleStatusChange(f.id, 'triaging')}>
                            Mark In-Progress (Triaging)
                          </MenuItem>
                          <MenuItem disabled={isDemo} onSelect={() => void handleStatusChange(f.id, 'resolved')}>
                            Mark Resolved
                          </MenuItem>
                          <MenuItem disabled={isDemo} onSelect={() => void handleStatusChange(f.id, 'accepted_risk')}>
                            Accept Risk
                          </MenuItem>
                          <MenuItem disabled={isDemo} onSelect={() => void handleStatusChange(f.id, 'false_positive')}>
                            Suppress (False Positive)
                          </MenuItem>
                        </MenuGroup>
                        {f.service && (
                          <>
                            <MenuSeparator />
                            <MenuGroup>
                              <MenuGroupLabel>Runtime Telemetry</MenuGroupLabel>
                              <MenuItem
                                onSelect={() =>
                                  onPivotExplorer(
                                    `logs | where service == "${f.service}" | sort by timestamp desc | limit 200`
                                  )
                                }
                              >
                                Open Service Logs
                              </MenuItem>
                              <MenuItem onSelect={() => onJumpToTraces(f.service, 'waterfall')}>
                                Inspect Service Traces
                              </MenuItem>
                            </MenuGroup>
                          </>
                        )}
                      </MenuContent>
                    </Menu>
                  );
                })}
              </DataGridBody>
            )}
          </div>
        </div>
      </DataGrid>
      {findings !== null && findingsTotal !== null && findingList.length < findingsTotal && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '8px 12px',
            borderTop: '1px solid var(--border-hairline)',
          }}
        >
          <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
            Showing {formatNumber(findingList.length, 0)} of {formatNumber(findingsTotal, 0)} findings
          </span>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            disabled={loadingMore}
            onClick={() => void loadMoreFindings()}
          >
            {loadingMore ? 'Loading…' : 'Load more'}
          </button>
        </div>
      )}
    </div>
  );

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

      {/* Section 1: Asymmetric Focal Posture Strip with HoverCard & Popover Breakdown */}
      <div
        className="sbx-posture-strip sbx-m3a-scans-kpi-grid sbx-section-dim"
        data-refreshing={summaryLoading && summary !== null ? 'true' : 'false'}
      >
        <div className="sbx-posture-primary" style={{ minHeight: 112 }}>
          <div className="sbx-m3a-kpi-head-row">
            <HoverCard>
              <HoverCardTrigger
                render={
                  <button
                    type="button"
                    className="sbx-m3a-kpi-hover-trigger"
                    aria-label="Open findings summary breakdown"
                  />
                }
              >
                <span className="sbx-kpi-label">Open findings</span>
              </HoverCardTrigger>
              <HoverCardContent side="bottom" align="start">
                <HoverCardArrow />
                <div className="sbx-ui-card-meta">
                  <div className="sbx-ui-card-title">Open Findings by Scanner &amp; Category</div>
                  <div className="sbx-m3a-kv-grid">
                    {scannerEntries.slice(0, 4).map(([sc, cnt]) => (
                      <React.Fragment key={sc}>
                        <span className="sbx-m3a-kv-key">{sc}</span>
                        <span className="sbx-m3a-kv-val">{formatNumber(cnt, 0)}</span>
                      </React.Fragment>
                    ))}
                    {categoryEntries.slice(0, 3).map(([cat, cnt]) => (
                      <React.Fragment key={cat}>
                        <span className="sbx-m3a-kv-key">cat:{cat}</span>
                        <span className="sbx-m3a-kv-val">{formatNumber(cnt, 0)}</span>
                      </React.Fragment>
                    ))}
                  </div>
                </div>
              </HoverCardContent>
            </HoverCard>

            <Popover>
              <PopoverTrigger
                stopPropagation
                render={
                  <button
                    type="button"
                    className="sbx-m3a-info-chip-btn"
                    aria-label="Inspect open findings breakdown"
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
              </PopoverContent>
            </Popover>
          </div>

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
              <Tooltip content={`Filter to ${formatNumber(openTotal, 0)} open findings`}>
                <button
                  type="button"
                  className="sbx-kpi-hero-value sbx-fade-in"
                  data-testid="scans-open-hero"
                  onClick={() => {
                    setTab('findings');
                    setStatusFilter('open');
                    setSeverityFilter('all');
                    onSyncRoute?.({ tab: 'findings', status: 'open', severity: 'all', replace: true });
                  }}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    padding: 0,
                    textAlign: 'left',
                    width: 'fit-content',
                    cursor: 'pointer',
                    color:
                      critOpen > 0
                        ? 'var(--sev-critical-text)'
                        : openTotal > 0
                        ? 'var(--sev-high)'
                        : 'var(--sev-ok)',
                  }}
                >
                  {formatCompactCount(openTotal)}
                </button>
              </Tooltip>
              <div className="sbx-pill-row">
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
              </div>
            </>
          )}
        </div>

        <div className="sbx-posture-cell" style={{ minHeight: 112 }}>
          <div className="sbx-m3a-kpi-head-row">
            <HoverCard>
              <HoverCardTrigger
                render={
                  <button
                    type="button"
                    className="sbx-m3a-kpi-hover-trigger"
                    aria-label="Runtime exposed findings telemetry"
                  />
                }
              >
                <span className="sbx-kpi-label">Runtime exposed</span>
              </HoverCardTrigger>
              <HoverCardContent side="bottom" align="start">
                <HoverCardArrow />
                <div className="sbx-ui-card-meta">
                  <div className="sbx-ui-card-title">Live Workload Exposure</div>
                  <div className="sbx-m3a-kv-grid">
                    <span className="sbx-m3a-kv-key">Exposed Findings</span>
                    <span className="sbx-m3a-kv-val">
                      {summary ? formatNumber(summary.runtime_exposed_count, 0) : '0'}
                    </span>
                    <span className="sbx-m3a-kv-key">Live Services</span>
                    <span className="sbx-m3a-kv-val">{exposedServices.length}</span>
                  </div>
                </div>
              </HoverCardContent>
            </HoverCard>
          </div>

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
          <div className="sbx-m3a-kpi-head-row">
            <HoverCard>
              <HoverCardTrigger
                render={
                  <button
                    type="button"
                    className="sbx-m3a-kpi-hover-trigger"
                    aria-label="Fixable & secrets — dependencies and secrets telemetry"
                  />
                }
              >
                <span className="sbx-kpi-label">Fixable &amp; secrets</span>
              </HoverCardTrigger>
              <HoverCardContent side="bottom" align="start">
                <HoverCardArrow />
                <div className="sbx-ui-card-meta">
                  <div className="sbx-ui-card-title">Remediation Velocity</div>
                  <div className="sbx-m3a-kv-grid">
                    <span className="sbx-m3a-kv-key">Patchable Open</span>
                    <span className="sbx-m3a-kv-val">{summary?.fixable_open ?? 0}</span>
                    <span className="sbx-m3a-kv-key">Open Secrets</span>
                    <span className="sbx-m3a-kv-val">{summary?.secrets_open ?? 0}</span>
                  </div>
                </div>
              </HoverCardContent>
            </HoverCard>
          </div>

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
          <div className="sbx-m3a-kpi-head-row">
            <HoverCard>
              <HoverCardTrigger
                render={
                  <button
                    type="button"
                    className="sbx-m3a-kpi-hover-trigger"
                    aria-label="Resolved findings and CI gate pass rate"
                  />
                }
              >
                <span className="sbx-kpi-label">Resolved</span>
              </HoverCardTrigger>
              <HoverCardContent side="bottom" align="end">
                <HoverCardArrow />
                <div className="sbx-ui-card-meta">
                  <div className="sbx-ui-card-title">Repository Posture</div>
                  <div className="sbx-m3a-kv-grid">
                    <span className="sbx-m3a-kv-key">Resolved Total</span>
                    <span className="sbx-m3a-kv-val">{summary?.resolved_total ?? 0}</span>
                    <span className="sbx-m3a-kv-key">Repos Monitored</span>
                    <span className="sbx-m3a-kv-val">{summary?.repos_monitored ?? 0}</span>
                    <span className="sbx-m3a-kv-key">Recent Gate Pass</span>
                    <span className="sbx-m3a-kv-val">
                      {recentRuns.length > 0 ? `${passedRuns}/${recentRuns.length} runs` : '—'}
                    </span>
                  </div>
                </div>
              </HoverCardContent>
            </HoverCard>
          </div>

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
              Findings (
              {findings === null && findingsLoading
                ? '…'
                : findingsTotal !== null && findingsTotal > findingList.length && visibleFindings.length === findingList.length
                ? `${findingList.length} / ${findingsTotal}`
                : visibleFindings.length}
              )
            </TabsTab>
            <TabsTab value="runs" className={`sbx-tab ${tab === 'runs' ? 'active' : ''}`}>
              Scan runs{runs !== null ? ` (${runList.length})` : runsLoading ? ' (…)' : ''}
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

        {/* TAB 1: Deduplicated Findings (with Resizable Inspector Split) */}
        <TabsPanel value="findings">
          {tab === 'findings' && (
            <div
              key="findings"
              className="sbx-tab-stage"
              data-instant={tabInstant ? 'true' : 'false'}
              style={{ display: 'grid', gap: 12, minWidth: 0 }}
            >
              <Resizable
                orientation={isCompactSplit ? 'vertical' : 'horizontal'}
                autoSaveId="siembox:scans-findings-split"
                className="sbx-m3a-scans-split"
                data-inspector-open={selectedFinding ? 'true' : 'false'}
              >
                <ResizablePanel id="scans-findings-list" defaultSize={62} minSize={35}>
                  {renderFindingsGrid()}
                </ResizablePanel>

                {selectedFinding && (
                  <>
                    <ResizableHandle aria-label="Resize findings grid and finding inspector" />

                    <ResizablePanel
                      id="scans-finding-inspector"
                      defaultSize={38}
                      minSize={24}
                      collapsible
                    >
                      <div
                        key={selectedFinding.id}
                        className="sbx-panel sbx-inspector-enter"
                        data-testid="finding-detail-drawer"
                        style={{ height: '100%', display: 'flex', flexDirection: 'column' }}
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

                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
            {selectedFinding.status !== 'false_positive' && (
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                style={{ whiteSpace: 'nowrap' }}
                disabled={isDemo}
                title={isDemo ? 'Read-only demo: sign in as admin to update findings' : undefined}
                onClick={() => void handleStatusChange(selectedFinding.id, 'false_positive')}
              >
                False positive
              </button>
            )}
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              style={{ whiteSpace: 'nowrap' }}
                              onClick={() => {
                                setSelectedFindingId(null);
                                onSyncRoute?.({ findingId: null, replace: true });
                              }}
                            >
                              <IconClose size={12} /> Close
                            </button>
                          </div>
                        </div>

                        <div className="sbx-panel-body sbx-split-scroll" style={{ display: 'grid', gap: 12 }}>
                          <div
                            style={{
                              display: 'grid',
                              gridTemplateColumns: 'repeat(auto-fit, minmax(min(170px, 100%), 1fr))',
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
                            {selectedFinding.purl && (
                              <div>
                                <div className="sbx-kpi-label">Dependency PURL</div>
                                <div className="mono sbx-wrap-anywhere" style={{ marginTop: 2, fontSize: 11 }}>
                                  {selectedFinding.purl}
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
                    </ResizablePanel>
                  </>
                )}
              </Resizable>
            </div>
          )}
        </TabsPanel>

        {/* TAB 2: CI Scan Runs (Pipeline-Grouped by Default) */}
        <TabsPanel value="runs">
          {tab === 'runs' && (
            <div
              key="runs"
              className="sbx-panel sbx-tab-stage sbx-section-dim"
              data-instant={tabInstant ? 'true' : 'false'}
              data-refreshing={runsLoading && runs !== null ? 'true' : 'false'}
            >
              <div className="sbx-panel-header">
                <span className="sbx-panel-title">
                  {runsGrouped
                    ? `Pipelines (${groupedRunPipelines.length})`
                    : `Scan runs (${runList.length})`}
                </span>
                <div style={{ display: 'inline-flex', gap: 6 }}>
                  <button
                    type="button"
                    className={`sbx-chip ${runsGrouped ? 'active' : ''}`}
                    onClick={() => setRunsGrouped(true)}
                  >
                    Grouped
                  </button>
                  <button
                    type="button"
                    className={`sbx-chip ${!runsGrouped ? 'active' : ''}`}
                    onClick={() => setRunsGrouped(false)}
                  >
                    Individual runs
                  </button>
                </div>
              </div>
              <div className="sbx-table-wrap sbx-table-scroll" style={{ minHeight: 180 }}>
                <table className="sbx-table" style={{ minWidth: 920 }}>
                  <colgroup>
                    <col style={{ width: 164 }} />
                    <col style={{ width: 180 }} />
                    <col style={{ width: 190 }} />
                    <col style={{ width: 80 }} />
                    <col style={{ width: 112 }} />
                    <col style={{ width: 112 }} />
                    <col style={{ width: 80 }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>{runsGrouped ? 'Scanners' : 'Scanner / Format'}</th>
                      <th>Repository / Branch</th>
                      <th>Commit</th>
                      <th>Delta</th>
                      <th>C / H / M / L</th>
                      <th>Gate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs === null && runsLoading ? (
                      <tr>
                        <td colSpan={7}>
                          <ListSkeleton rows={4} />
                        </td>
                      </tr>
                    ) : runsError && runList.length === 0 ? (
                      <tr>
                        <td
                          colSpan={7}
                          style={{ textAlign: 'center', padding: 24, color: 'var(--sev-critical-text)' }}
                        >
                          <span>{runsError}</span>{' '}
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            style={{ marginLeft: 8 }}
                            onClick={() => void loadRuns()}
                          >
                            Retry
                          </button>
                        </td>
                      </tr>
                    ) : runList.length === 0 ? (
                      <tr>
                        <td
                          colSpan={7}
                          style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}
                        >
                          <span>No CI scan runs ingested yet.</span>{' '}
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            style={{ marginLeft: 8 }}
                            onClick={() => switchTab('ci')}
                          >
                            Open CI integration
                          </button>
                        </td>
                      </tr>
                    ) : runsGrouped ? (
                      groupedRunPipelines.map((grp) => {
                        const isExpanded = Boolean(expandedRunGroups[grp.key]);
                        return (
                          <React.Fragment key={grp.key}>
                            <tr
                              className="clickable"
                              onClick={() =>
                                setExpandedRunGroups((prev) => ({
                                  ...prev,
                                  [grp.key]: !prev[grp.key],
                                }))
                              }
                            >
                              <td
                                className="mono"
                                style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}
                                title={formatNsTimestamp(grp.timestamp)}
                              >
                                <button
                                  type="button"
                                  className="sbx-m3a-title-btn mono"
                                  aria-expanded={isExpanded}
                                  style={{ fontSize: 11.5 }}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setExpandedRunGroups((prev) => ({
                                      ...prev,
                                      [grp.key]: !prev[grp.key],
                                    }));
                                  }}
                                >
                                  {isExpanded ? '▾ ' : '▸ '}
                                  {formatNsTimestamp(grp.timestamp).slice(0, 19)} UTC
                                </button>
                              </td>
                              <td>
                                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                  {grp.runs.map((r) => (
                                    <span
                                      key={r.id}
                                      className={`sbx-badge ${
                                        r.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                                      }`}
                                      title={`${r.scanner} (${r.service || r.target || r.format}): ${
                                        r.total_findings
                                      } findings`}
                                    >
                                      {r.scanner}
                                    </span>
                                  ))}
                                </div>
                              </td>
                              <td className="mono" style={{ fontSize: 11.5 }}>
                                <ExpandableSegment>
                                  {grp.repo || '—'}
                                  {grp.branch ? (
                                    <span style={{ color: 'var(--text-muted)' }}> ({grp.branch})</span>
                                  ) : null}
                                </ExpandableSegment>
                              </td>
                              <td className="mono" style={{ fontSize: 11.5 }}>
                                {grp.commit_sha ? grp.commit_sha.slice(0, 8) : '—'}
                              </td>
                              <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                                <span
                                  style={{
                                    color: grp.new_findings > 0 ? 'var(--sev-high)' : 'var(--text-muted)',
                                  }}
                                >
                                  +{grp.new_findings} new
                                </span>
                                {grp.resolved_findings > 0 && (
                                  <>
                                    {' '}
                                    /{' '}
                                    <span style={{ color: 'var(--sev-ok)' }}>
                                      -{grp.resolved_findings} fixed
                                    </span>
                                  </>
                                )}
                              </td>
                              <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                                {grp.critical_count} / {grp.high_count} / {grp.medium_count} /{' '}
                                {grp.low_count}
                              </td>
                              <td>
                                <span
                                  className={`sbx-badge ${
                                    grp.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                                  }`}
                                >
                                  {grp.gate_failed ? 'FAILED' : 'PASSED'}
                                </span>
                              </td>
                            </tr>
                            {isExpanded &&
                              grp.runs.map((r) => (
                                <tr key={r.id} style={{ background: 'var(--bg-canvas)' }}>
                                  <td
                                    className="mono"
                                    style={{ fontSize: 11, paddingLeft: 24, color: 'var(--text-muted)' }}
                                  >
                                    {r.service || r.target || '—'}
                                  </td>
                                  <td className="mono" style={{ fontSize: 11.5 }}>
                                    <span style={{ fontWeight: 600 }}>{r.scanner}</span>{' '}
                                    <span className="sbx-badge sbx-badge-low">{r.format}</span>
                                  </td>
                                  <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                    {r.total_findings} total ({r.secret_count} secrets)
                                  </td>
                                  <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                    {r.environment || '—'}
                                  </td>
                                  <td className="mono" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                                    +{r.new_findings} new
                                    {r.resolved_findings > 0 ? ` / -${r.resolved_findings} fixed` : ''}
                                  </td>
                                  <td className="mono" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                                    {r.critical_count} / {r.high_count} / {r.medium_count} /{' '}
                                    {r.low_count}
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
                              ))}
                          </React.Fragment>
                        );
                      })
                    ) : (
                      runList.map((r) => (
                        <tr key={r.id}>
                          <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }} title={formatNsTimestamp(r.timestamp)}>
                            <ExpandableSegment>{formatNsTimestamp(r.timestamp).slice(0, 19)} UTC</ExpandableSegment>
                          </td>
                          <td className="mono" style={{ fontWeight: 600 }}>
                            <HoverCard>
                              <HoverCardTrigger
                                render={
                                  <button
                                    type="button"
                                    className="sbx-m3a-title-btn"
                                    aria-label={`${r.scanner} — Scan run ${r.id} summary`}
                                  />
                                }
                              >
                                {r.scanner} ({r.service || r.target || r.format})
                              </HoverCardTrigger>
                              <HoverCardContent side="bottom" align="start">
                                <HoverCardArrow />
                                <div className="sbx-ui-card-meta">
                                  <div className="sbx-ui-card-title">Run {r.id}</div>
                                  <div className="sbx-m3a-kv-grid">
                                    <span className="sbx-m3a-kv-key">Format</span>
                                    <span className="sbx-m3a-kv-val">{r.format}</span>
                                    <span className="sbx-m3a-kv-key">Pipeline</span>
                                    <span className="sbx-m3a-kv-val">{r.pipeline_id || '—'}</span>
                                    <span className="sbx-m3a-kv-key">Environment</span>
                                    <span className="sbx-m3a-kv-val">{r.environment || '—'}</span>
                                    <span className="sbx-m3a-kv-key">Secrets</span>
                                    <span className="sbx-m3a-kv-val">{r.secret_count}</span>
                                    <span className="sbx-m3a-kv-key">Total</span>
                                    <span className="sbx-m3a-kv-val">{r.total_findings}</span>
                                  </div>
                                </div>
                              </HoverCardContent>
                            </HoverCard>
                          </td>
                          <td className="mono" style={{ fontSize: 11.5 }}>
                            <ExpandableSegment>
                              {r.repo || '—'}
                              {r.branch ? (
                                <span style={{ color: 'var(--text-muted)' }}> ({r.branch})</span>
                              ) : null}
                            </ExpandableSegment>
                          </td>
                          <td className="mono" style={{ fontSize: 11.5 }}>
                            {r.commit_sha ? r.commit_sha.slice(0, 8) : '—'}
                          </td>
                          <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                            <span
                              style={{
                                color: r.new_findings > 0 ? 'var(--sev-high)' : 'var(--text-muted)',
                              }}
                            >
                              +{r.new_findings} new
                            </span>
                            {r.resolved_findings > 0 && (
                              <>
                                {' '}
                                /{' '}
                                <span style={{ color: 'var(--sev-ok)' }}>
                                  -{r.resolved_findings} fixed
                                </span>
                              </>
                            )}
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
        </TabsPanel>

        {/* TAB 3: CI Integration Snippets */}
        <TabsPanel value="ci">
          {tab === 'ci' && (
            <div
              key="ci"
              className="sbx-panel sbx-tab-stage"
              data-instant={tabInstant ? 'true' : 'false'}
            >
              <Tabs<CiSnippetTab>
                value={ciTab}
                onValueChange={(next) => {
                  if (!next) return;
                  setCiTab(next);
                  onSyncRoute?.({ tab: 'ci', snippet: next, replace: true });
                }}
              >
                <div className="sbx-panel-header">
                  <TabsList aria-label="CI integration platforms" className="sbx-tabs">
                    <TabsTab value="cli" className={`sbx-tab ${ciTab === 'cli' ? 'active' : ''}`}>
                      siembox CLI
                    </TabsTab>
                    <TabsTab value="gitlab" className={`sbx-tab ${ciTab === 'gitlab' ? 'active' : ''}`}>
                      GitLab CI
                    </TabsTab>
                    <TabsTab value="github" className={`sbx-tab ${ciTab === 'github' ? 'active' : ''}`}>
                      GitHub Actions
                    </TabsTab>
                    <TabsTab value="curl" className={`sbx-tab ${ciTab === 'curl' ? 'active' : ''}`}>
                      cURL / SARIF
                    </TabsTab>
                    <TabsIndicator />
                  </TabsList>

                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => copySnippet(ciTab, ciSnippets[ciTab].code)}
                  >
                    {copiedId === ciTab ? <IconCheck size={12} /> : <IconCopy size={12} />}
                    {copiedId === ciTab ? 'Copied' : 'Copy snippet'}
                  </button>
                </div>

                {(['cli', 'gitlab', 'github', 'curl'] as const).map((snippetKey) => (
                  <TabsPanel key={snippetKey} value={snippetKey}>
                    {ciTab === snippetKey && (
                      <div className="sbx-panel-body">
                        <div
                          className="mono"
                          style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginBottom: 8 }}
                        >
                          {ciSnippets[snippetKey].title}
                        </div>
                        <pre
                          className="sbx-pre"
                          dangerouslySetInnerHTML={{
                            __html: highlightCode(
                              ciSnippets[snippetKey].lang,
                              ciSnippets[snippetKey].code
                            ),
                          }}
                        />
                      </div>
                    )}
                  </TabsPanel>
                ))}
              </Tabs>
            </div>
          )}
        </TabsPanel>
      </Tabs>

      {/* Promote Finding to Case Modal */}
      <Modal
        open={Boolean(promoteFinding)}
        onClose={() => setPromoteFinding(null)}
        ariaLabel="Promote Scan Finding to Case"
        width="min(500px, 100%)"
        container={typeof document !== 'undefined' ? document.body : undefined}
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
            Update {pendingBulkStatus?.ids.length ?? 0} selected scan finding
            {(pendingBulkStatus?.ids.length ?? 0) === 1 ? '' : 's'} to{' '}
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
