import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from '@ui-sdk/react/collapsible';
import { Meter, MeterIndicator, MeterTrack } from '@ui-sdk/react/meter';
import type { SiemboxApiClient } from '../api/client';
import { recordAgentTelemetry, updateConsoleAgentContext } from '../agent/consoleAgent';
import type {
  CommandFocus,
  EntityRisk,
  MITREResponse,
  OverviewResponse,
  OverviewStreamStats,
  ScanSummaryResponse,
  ScansTabId,
  ServiceRED,
  SiemTabId,
} from '../types';
import {
  escapeSiqlString,
  formatBytes,
  formatCompactCount,
  formatCompactRuleLabel,
  formatCompressionRatio,
  formatDurationMs,
  formatNsTimestamp,
  formatNumber,
  formatRelativeAge,
  severityRank,
} from '../utils/format';
import {
  IconCheck,
  IconChevronDown,
  IconExplorer,
  IconMetrics,
  IconMoreHorizontal,
  IconRefresh,
  IconSiem,
  IconTraces,
} from '../components/Icons';
import { SectionSpinner, SkeletonBar, TableSkeleton } from '../components/Skeleton';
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
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuSeparator,
  MenuTrigger,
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
  useRovingFocus,
  useSelection,
  type DataGridSortDirection,
} from '../components/ui';
import '../styles/views-m2b.css';

interface OverviewViewProps {
  api: SiemboxApiClient;
  onJumpToSiem: (opts: {
    tab: SiemTabId;
    severity?: string;
    status?: string;
    technique?: string;
    filter?: string;
    ruleId?: string;
  }) => void;
  onJumpToTraces: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onPivotExplorer: (query: string) => void;
  onJumpToMetrics?: (metricName?: string) => void;
  onJumpToScans?: (opts?: {
    tab?: ScansTabId;
    severity?: string;
    category?: string;
    scanner?: string;
    runtime?: boolean;
  }) => void;
  onJumpToPosture?: (opts?: { asset?: string; focus?: CommandFocus }) => void;
}

const STREAM_LABELS: Record<string, string> = {
  logs: 'Logs',
  spans: 'Spans',
  metrics: 'Metrics',
};

function sortIconFor(
  activeKey: string | null,
  activeDir: DataGridSortDirection,
  colKey: string
): string {
  if (activeKey !== colKey || activeDir === 'none') return '↕';
  return activeDir === 'ascending' ? '↑' : '↓';
}

function buildFallbackStreams(posture: OverviewResponse | null): OverviewStreamStats[] {
  const epsBySignal: Record<string, number> = {
    logs: posture?.ingest_logs_eps ?? 0,
    spans: posture?.ingest_spans_eps ?? 0,
    metrics: posture?.ingest_metrics_eps ?? 0,
  };
  if (posture?.streams && posture.streams.length > 0) {
    return posture.streams.map((st) => ({
      ...st,
      ingest_eps: st.ingest_eps ?? epsBySignal[st.signal] ?? 0,
    }));
  }
  const retLogs = posture?.retention_logs_days ?? 30;
  const retMetrics = posture?.retention_metrics_days ?? 90;
  return (['logs', 'spans', 'metrics'] as const).map((signal) => ({
    signal,
    ingest_eps: epsBySignal[signal] ?? 0,
    total_rows: 0,
    cold_rows: 0,
    l0_rows: 0,
    l0_raw_bytes: 0,
    hot_rows: 0,
    raw_bytes: 0,
    storage_bytes: 0,
    saved_bytes: 0,
    compression_ratio: 0,
    compression_pct: 0,
    segment_count: 0,
    l0_segments: 0,
    l1_segments: 0,
    retention_days: signal === 'metrics' ? retMetrics : retLogs,
  }));
}

export function OverviewView({
  api,
  onJumpToSiem,
  onJumpToTraces,
  onPivotExplorer,
  onJumpToMetrics,
  onJumpToScans,
  onJumpToPosture,
}: OverviewViewProps) {
  // Independent per-section state so fast sections render immediately without waiting on slower ones
  const [posture, setPosture] = useState<OverviewResponse | null>(null);
  const [postureLoading, setPostureLoading] = useState(true);

  const [scans, setScans] = useState<ScanSummaryResponse | null>(null);
  const [scansLoading, setScansLoading] = useState(true);

  const [mitre, setMitre] = useState<MITREResponse | null>(null);
  const [mitreLoading, setMitreLoading] = useState(true);

  const [entities, setEntities] = useState<EntityRisk[] | null>(null);
  const [entitiesLoading, setEntitiesLoading] = useState(true);

  const [services, setServices] = useState<ServiceRED[] | null>(null);
  const [serviceEdges, setServiceEdges] = useState<number>(0);
  const [servicesLoading, setServicesLoading] = useState(true);

  const [streamsTab, setStreamsTab] = useState<'streams' | 'compaction'>('streams');
  const [tieringOpen, setTieringOpen] = useState(false);

  const [entitySort, setEntitySort] = useState<{
    key: string | null;
    direction: DataGridSortDirection;
  }>({ key: null, direction: 'none' });

  const [serviceSort, setServiceSort] = useState<{
    key: string | null;
    direction: DataGridSortDirection;
  }>({ key: null, direction: 'none' });

  const [error, setError] = useState<string | null>(null);
  const reqGenRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  const kpiRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
    defaultStop: 'signals',
  });

  const streamRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: 'logs',
  });

  const mitreRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
  });

  const pivotToPosture = useCallback(
    (opts?: { asset?: string; focus?: CommandFocus }) => {
      recordAgentTelemetry({
        kind: 'action',
        name: 'overview_pivot_posture',
        detail: { asset: opts?.asset ?? null, focus: opts?.focus ?? null },
      });
      if (onJumpToPosture) {
        onJumpToPosture(opts);
        return;
      }
      const qs = new URLSearchParams();
      if (opts?.asset?.trim()) qs.set('asset', opts.asset.trim());
      if (opts?.focus) qs.set('focus', opts.focus);
      const url = qs.toString() ? `/posture?${qs.toString()}` : '/posture';
      window.history.pushState(null, '', url);
      window.dispatchEvent(new PopStateEvent('popstate'));
    },
    [onJumpToPosture]
  );

  const loadSections = useCallback(() => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const gen = ++reqGenRef.current;

    setError(null);
    setPostureLoading(true);
    setScansLoading(true);
    setMitreLoading(true);
    setEntitiesLoading(true);
    setServicesLoading(true);

    const isStale = () => ctrl.signal.aborted || reqGenRef.current !== gen;

    // Fire all 5 sections independently (never blocking each other behind Promise.all)
    void api
      .getOverview({ section: 'entities', limit: 7, signal: ctrl.signal })
      .then((res) => {
        if (!isStale()) setEntities(res.top_entities ?? []);
      })
      .catch((err) => {
        if (isStale()) return;
        setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load entities.'));
        setEntities((prev) => prev ?? []);
      })
      .finally(() => {
        if (!isStale()) setEntitiesLoading(false);
      });

    void api
      .getOverview({ section: 'services', signal: ctrl.signal })
      .then((res) => {
        if (!isStale()) {
          setServices(res.services ?? []);
          setServiceEdges(res.service_edges ?? 0);
        }
      })
      .catch((err) => {
        if (isStale()) return;
        setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load services.'));
        setServices((prev) => prev ?? []);
      })
      .finally(() => {
        if (!isStale()) setServicesLoading(false);
      });

    void api
      .getMitre({ signal: ctrl.signal })
      .then((res) => {
        if (!isStale()) setMitre({ tactics: res?.tactics ?? [] });
      })
      .catch(() => {
        if (!isStale()) setMitre((prev) => prev ?? { tactics: [] });
      })
      .finally(() => {
        if (!isStale()) setMitreLoading(false);
      });

    void api
      .getScanSummary({ signal: ctrl.signal })
      .then((res) => {
        if (!isStale()) setScans(res);
      })
      .catch(() => {
        if (!isStale()) {
          setScans(
            (prev) =>
              prev ?? {
                tenant_id: '',
                open_findings: 0,
                critical_open: 0,
                high_open: 0,
                medium_open: 0,
                low_open: 0,
                secrets_open: 0,
                fixable_open: 0,
                resolved_total: 0,
                repos_monitored: 0,
                runtime_exposed_count: 0,
                by_scanner: {},
                by_category: {},
                recent_runs: [],
              }
          );
        }
      })
      .finally(() => {
        if (!isStale()) setScansLoading(false);
      });

    void api
      .getOverview({ section: 'posture', signal: ctrl.signal })
      .then((res) => {
        if (!isStale()) setPosture(res);
      })
      .catch((err) => {
        if (isStale()) return;
        setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load overview.'));
      })
      .finally(() => {
        if (!isStale()) setPostureLoading(false);
      });
  }, [api]);

  useEffect(() => {
    loadSections();
    return () => {
      abortRef.current?.abort();
    };
  }, [loadSections]);

  useEffect(() => {
    updateConsoleAgentContext({
      view: 'overview',
      ...(posture?.tenant_id ? { tenantId: posture.tenant_id } : {}),
    });
  }, [posture?.tenant_id]);

  const anyLoading =
    postureLoading || scansLoading || mitreLoading || entitiesLoading || servicesLoading;

  const sevCounts = posture?.signals_by_severity ?? {};
  const totalOpenSignals = Object.values(sevCounts).reduce(
    (sum, n) => sum + (typeof n === 'number' && Number.isFinite(n) ? n : 0),
    0
  );

  const sigStatus = posture?.signals_by_status ?? {};
  const triagingSignals = sigStatus.triaging ?? 0;
  const escalatedSignals = sigStatus.escalated ?? 0;
  const benignSignals = sigStatus.benign ?? 0;
  const openOnlySignals = sigStatus.open ?? totalOpenSignals;

  const quotaPct =
    posture && posture.quota_bytes > 0
      ? Math.min(100, (posture.storage_bytes / posture.quota_bytes) * 100)
      : 0;

  const storageCompression = formatCompressionRatio(
    posture?.storage_raw_bytes,
    posture?.storage_bytes
  );

  const segCount = posture?.segment_count ?? 0;
  const l0Segs = posture?.l0_segments ?? 0;
  const l1Segs = posture?.l1_segments ?? 0;
  const coldRows = posture?.cold_rows ?? 0;

  const caseStatus = posture?.cases_by_status;
  const caseOpenNew = caseStatus ? (caseStatus.open ?? 0) : (posture?.open_cases ?? 0);
  const caseInvestigating = caseStatus?.investigating ?? 0;
  const caseResolved = (caseStatus?.resolved ?? 0) + (caseStatus?.false_positive ?? 0);

  const streams = buildFallbackStreams(posture);
  const totalStoredRecords = streams.reduce((acc, st) => acc + (st.total_rows ?? 0), 0);

  // MITRE coverage rollups
  const tactics = mitre?.tactics ?? [];
  const coveredTactics = tactics.filter((t) =>
    t.techniques.some((tech) => tech.rule_count > 0)
  ).length;
  const totalTechniques = tactics.reduce((acc, t) => acc + t.techniques.length, 0);
  const coveredTechniques = tactics.reduce(
    (acc, t) => acc + t.techniques.filter((tech) => tech.rule_count > 0).length,
    0
  );

  const healthyServices = (services ?? []).filter((s) => s.errors === 0).length;
  const scanRecentRuns = (scans?.recent_runs ?? []).slice(0, 4);
  const scannerEntries = Object.entries(scans?.by_scanner ?? {}).sort((a, b) => b[1] - a[1]);

  const sortedEntities = useMemo(() => {
    const list = [...(entities ?? [])];
    if (!entitySort.key || entitySort.direction === 'none') return list;
    const mul = entitySort.direction === 'ascending' ? 1 : -1;
    list.sort((a, b) => {
      switch (entitySort.key) {
        case 'entity_id':
          return mul * `${a.entity_type}:${a.entity_id}`.localeCompare(`${b.entity_type}:${b.entity_id}`);
        case 'score':
          return mul * (a.score - b.score);
        case 'signal_count':
          return mul * (a.signal_count - b.signal_count);
        case 'last_seen_ts':
          return mul * (a.last_seen_ts - b.last_seen_ts);
        case 'rule':
          return mul * (a.recent_rules?.[0] ?? '').localeCompare(b.recent_rules?.[0] ?? '');
        default:
          return 0;
      }
    });
    return list;
  }, [entities, entitySort]);

  const entityOrder = useMemo(
    () => sortedEntities.map((e) => `${e.entity_type}:${e.entity_id}`),
    [sortedEntities]
  );

  const entitySelection = useSelection({
    order: entityOrder,
    multiple: true,
  });

  const sortedServices = useMemo(() => {
    const list = [...(services ?? [])];
    if (!serviceSort.key || serviceSort.direction === 'none') return list;
    const mul = serviceSort.direction === 'ascending' ? 1 : -1;
    list.sort((a, b) => {
      switch (serviceSort.key) {
        case 'service':
          return mul * a.service.localeCompare(b.service);
        case 'requests':
          return mul * (a.requests - b.requests);
        case 'error_rate':
          return mul * (a.error_rate - b.error_rate);
        case 'p50_ms':
          return mul * ((a.p50_ms ?? 0) - (b.p50_ms ?? 0));
        case 'p95_ms':
          return mul * (a.p95_ms - b.p95_ms);
        case 'p99_ms':
          return mul * ((a.p99_ms ?? 0) - (b.p99_ms ?? 0));
        default:
          return 0;
      }
    });
    return list;
  }, [services, serviceSort]);

  const serviceOrder = useMemo(
    () => sortedServices.map((s) => s.service),
    [sortedServices]
  );

  const serviceSelection = useSelection({
    order: serviceOrder,
    multiple: true,
  });

  const maxServiceLatencyMs = useMemo(() => {
    let maxMs = 1;
    for (const s of services ?? []) {
      maxMs = Math.max(maxMs, s.p99_ms ?? 0, s.p95_ms ?? 0, s.p50_ms ?? 0);
    }
    return maxMs;
  }, [services]);

  const handleRefresh = () => {
    recordAgentTelemetry({ kind: 'action', name: 'overview_refresh' });
    loadSections();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Overview</h1>
          {anyLoading && posture !== null && <SectionSpinner label="Refreshing" />}
        </div>
        <div className="sbx-view-actions">
          <button
            type="button"
            className="sbx-btn"
            onClick={handleRefresh}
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

      {/* Band 1: Asymmetric Focal Posture Strip */}
      <div
        className="sbx-posture-strip sbx-section-dim"
        data-refreshing={postureLoading && posture !== null ? 'true' : 'false'}
      >
        {/* Cell 1: Open signals (Primary Focal Hero) */}
        <div className="sbx-posture-primary" style={{ minHeight: 136 }}>
          <div className="sbx-kpi-head">
            <span className="sbx-kpi-label">Open signals</span>
            {posture && (posture.total_rules ?? 0) > 0 && (
              <HoverCard delay={250} closeDelay={120}>
                <HoverCardTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-link-btn"
                      style={{ fontSize: 11 }}
                      onClick={() => {
                        recordAgentTelemetry({ kind: 'action', name: 'overview_jump_siem_rules' });
                        onJumpToSiem({ tab: 'rules' });
                      }}
                    >
                      {formatCompactCount(posture.enabled_rules ?? posture.total_rules)} rules
                    </button>
                  }
                />
                <HoverCardContent side="bottom" align="end">
                  <HoverCardArrow />
                  <div className="sbx-ui-card-meta">
                    <div className="sbx-ui-card-title">Detection Rules Coverage</div>
                    <div className="sbx-ui-card-row">
                      <span>Enabled rules</span>
                      <span className="mono">
                        {formatNumber(posture.enabled_rules ?? posture.total_rules, 0)} /{' '}
                        {formatNumber(posture.total_rules, 0)}
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Correlation keys</span>
                      <span className="mono">{formatNumber(posture.correlation_keys ?? 0, 0)}</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Active signals</span>
                      <span className="mono">{formatNumber(totalOpenSignals, 0)}</span>
                    </div>
                    <div className="sbx-m2b-card-note">Click to inspect YAML rules &amp; replay studio.</div>
                  </div>
                </HoverCardContent>
              </HoverCard>
            )}
          </div>
          {posture === null && postureLoading ? (
            <>
              <SkeletonBar width={68} height={30} radius={5} />
              <div className="sbx-pill-row">
                <SkeletonBar width={38} height={18} radius={4} />
                <SkeletonBar width={38} height={18} radius={4} />
                <SkeletonBar width={38} height={18} radius={4} />
                <SkeletonBar width={38} height={18} radius={4} />
              </div>
              <SkeletonBar width="78%" height={11} />
            </>
          ) : (
            <>
              <HoverCard delay={250} closeDelay={120}>
                <HoverCardTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-m2b-kpi-trigger sbx-kpi-hero-value sbx-fade-in"
                      aria-label={`${formatCompactCount(totalOpenSignals)} open signals (${formatNumber(totalOpenSignals, 0)})`}
                      {...kpiRoving.getItemProps<HTMLButtonElement>('signals', {
                        preferred: true,
                        props: {
                          style: {
                            color:
                              (sevCounts.critical ?? 0) > 0
                                ? 'var(--sev-critical-text)'
                                : totalOpenSignals > 0
                                ? 'var(--sev-high)'
                                : 'var(--sev-ok)',
                          },
                          onClick: () => {
                            kpiRoving.remember('signals');
                            onJumpToSiem({ tab: 'signals' });
                          },
                        },
                      })}
                    >
                      {formatCompactCount(totalOpenSignals)}
                    </button>
                  }
                />
                <HoverCardContent side="bottom" align="start">
                  <HoverCardArrow />
                  <div className="sbx-ui-card-meta">
                    <div className="sbx-ui-card-title">
                      Active Signals ({formatNumber(totalOpenSignals, 0)})
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Critical / High</span>
                      <span className="mono">
                        {formatNumber(sevCounts.critical ?? 0, 0)} /{' '}
                        {formatNumber(sevCounts.high ?? 0, 0)}
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Medium / Low</span>
                      <span className="mono">
                        {formatNumber(sevCounts.medium ?? 0, 0)} /{' '}
                        {formatNumber(sevCounts.low ?? 0, 0)}
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Triaging / Escalated</span>
                      <span className="mono">
                        {formatNumber(triagingSignals, 0)} / {formatNumber(escalatedSignals, 0)}
                      </span>
                    </div>
                    <div className="sbx-m2b-card-note">
                      Press Enter or click to open SIEM Signals queue.
                    </div>
                  </div>
                </HoverCardContent>
              </HoverCard>

              <div className="sbx-pill-row">
                {(['critical', 'high', 'medium', 'low'] as const).map((sev) => {
                  const count = sevCounts[sev] ?? 0;
                  const share =
                    totalOpenSignals > 0 ? ((count / totalOpenSignals) * 100).toFixed(0) : '0';
                  return (
                    <HoverCard key={sev} delay={260} closeDelay={100}>
                      <HoverCardTrigger
                        render={
                          <button
                            type="button"
                            className={`sbx-badge sbx-badge-${severityRank(sev)}`}
                            aria-label={`${sev[0].toUpperCase()} ${formatCompactCount(count)} — ${formatNumber(count, 0)} ${sev} signals`}
                            onClick={() => {
                              recordAgentTelemetry({
                                kind: 'action',
                                name: 'overview_jump_siem_severity',
                                detail: { severity: sev, count },
                              });
                              onJumpToSiem({ tab: 'signals', severity: sev });
                            }}
                          >
                            {sev[0].toUpperCase()} {formatCompactCount(count)}
                          </button>
                        }
                      />
                      <HoverCardContent side="bottom" align="start">
                        <HoverCardArrow />
                        <div className="sbx-ui-card-meta">
                          <div className="sbx-ui-card-title" style={{ textTransform: 'capitalize' }}>
                            {sev} Severity Signals
                          </div>
                          <div className="sbx-ui-card-row">
                            <span>Exact count</span>
                            <span className="mono">{formatNumber(count, 0)}</span>
                          </div>
                          <div className="sbx-ui-card-row">
                            <span>Share of active</span>
                            <span className="mono">{share}%</span>
                          </div>
                          <div className="sbx-m2b-card-note">
                            Click to filter SIEM Signals by {sev}.
                          </div>
                        </div>
                      </HoverCardContent>
                    </HoverCard>
                  );
                })}
              </div>

              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <Popover>
                  <PopoverTrigger
                    className="sbx-m2b-inline-btn sbx-m2b-hint-dotted"
                    aria-label={`${formatCompactCount(triagingSignals)} triaging, ${formatCompactCount(escalatedSignals)} escalated — Signal triage and correlation breakdown`}
                  >
                    <span>
                      {formatCompactCount(triagingSignals)} triaging,{' '}
                      {formatCompactCount(escalatedSignals)} escalated
                    </span>
                  </PopoverTrigger>
                  <PopoverContent side="bottom" align="start" className="sbx-m2b-popover-wide">
                    <PopoverArrow />
                    <div className="sbx-topbar-popover-head">
                      <PopoverTitle>Signal Triage &amp; Correlation</PopoverTitle>
                      <PopoverClose aria-label="Close signal triage breakdown">×</PopoverClose>
                    </div>
                    <PopoverDescription>
                      Live breakdown of detection signal workflow states and stateful correlation keys.
                    </PopoverDescription>
                    <div className="sbx-ui-card-meta" style={{ marginTop: 8 }}>
                      <div className="sbx-ui-card-row">
                        <span>Open (unassigned)</span>
                        <span className="mono">{formatNumber(openOnlySignals, 0)}</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Triaging</span>
                        <span className="mono">{formatNumber(triagingSignals, 0)}</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Escalated</span>
                        <span className="mono">{formatNumber(escalatedSignals, 0)}</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Benign</span>
                        <span className="mono">{formatNumber(benignSignals, 0)}</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Correlation keys</span>
                        <span className="mono">{formatNumber(posture?.correlation_keys ?? 0, 0)}</span>
                      </div>
                    </div>
                    <div className="sbx-m2b-popover-actions">
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => onJumpToSiem({ tab: 'signals', status: 'triaging' })}
                      >
                        Triaging
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => onJumpToSiem({ tab: 'signals', status: 'escalated' })}
                      >
                        Escalated
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() =>
                          onPivotExplorer('signals | sort by timestamp desc | limit 200')
                        }
                      >
                        Explorer SiQL
                      </button>
                    </div>
                  </PopoverContent>
                </Popover>

                <HoverCard delay={250} closeDelay={100}>
                  <HoverCardTrigger
                    render={
                      <button
                        type="button"
                        className="sbx-m2b-inline-btn"
                        aria-label={`${formatCompactCount(posture?.correlation_keys ?? 0)} corr keys (${formatNumber(posture?.correlation_keys ?? 0, 0)} active stateful correlation keys)`}
                      >
                        {formatCompactCount(posture?.correlation_keys ?? 0)} corr keys
                      </button>
                    }
                  />
                  <HoverCardContent side="bottom" align="end">
                    <HoverCardArrow />
                    <div className="sbx-ui-card-meta">
                      <div className="sbx-ui-card-title">Stateful Correlation Windows</div>
                      <div className="sbx-ui-card-row">
                        <span>Active keys</span>
                        <span className="mono">{formatNumber(posture?.correlation_keys ?? 0, 0)}</span>
                      </div>
                      <div className="sbx-m2b-card-note">
                        In-memory sliding windows tracking sequence &amp; threshold rules.
                      </div>
                    </div>
                  </HoverCardContent>
                </HoverCard>
              </div>
            </>
          )}
        </div>

        {/* Cell 2: Ingest rate & durability buffer */}
        <div className="sbx-posture-cell" style={{ minHeight: 136 }}>
          <div className="sbx-kpi-head">
            <span className="sbx-kpi-label">Ingest rate</span>
            {(posture?.live_subscribers ?? 0) > 0 && (
              <HoverCard delay={250} closeDelay={100}>
                <HoverCardTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-badge sbx-badge-ok"
                      aria-label={`${formatCompactCount(posture?.live_subscribers ?? 0)} tail — ${formatNumber(posture?.live_subscribers ?? 0, 0)} active WebSocket tail subscribers`}
                      onClick={() => onPivotExplorer('logs | sort by timestamp desc | limit 200')}
                    >
                      {formatCompactCount(posture?.live_subscribers ?? 0)} tail
                    </button>
                  }
                />
                <HoverCardContent side="bottom" align="end">
                  <HoverCardArrow />
                  <div className="sbx-ui-card-meta">
                    <div className="sbx-ui-card-title">Live WebSocket Tail</div>
                    <div className="sbx-ui-card-row">
                      <span>Subscribers</span>
                      <span className="mono">{formatNumber(posture?.live_subscribers ?? 0, 0)}</span>
                    </div>
                    <div className="sbx-m2b-card-note">
                      Real-time streaming frames pushed before L0 Parquet flush.
                    </div>
                  </div>
                </HoverCardContent>
              </HoverCard>
            )}
          </div>
          {posture === null && postureLoading ? (
            <>
              <SkeletonBar width={94} height={22} radius={5} />
              <SkeletonBar width="84%" height={11} />
              <SkeletonBar width="70%" height={11} />
            </>
          ) : (
            <>
              <Popover>
                <PopoverTrigger
                  className="sbx-m2b-kpi-trigger sbx-kpi-value sbx-fade-in"
                  aria-label={`${posture ? formatNumber(posture.ingest_eps, 1) : '—'} EPS — Ingest rate details`}
                  {...kpiRoving.getItemProps<HTMLButtonElement>('ingest', {
                    props: {
                      onClick: () => kpiRoving.remember('ingest'),
                    },
                  })}
                >
                  <span>{posture ? formatNumber(posture.ingest_eps, 1) : '—'}</span>{' '}
                  <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>
                    EPS
                  </span>
                </PopoverTrigger>
                <PopoverContent side="bottom" align="start" className="sbx-m2b-popover-wide">
                  <PopoverArrow />
                  <div className="sbx-topbar-popover-head">
                    <PopoverTitle>Ingestion Throughput &amp; Buffer</PopoverTitle>
                    <PopoverClose aria-label="Close ingest breakdown">×</PopoverClose>
                  </div>
                  <PopoverDescription>
                    10-second sliding ingestion throughput and durability WAL/L0 backlog.
                  </PopoverDescription>
                  <div className="sbx-ui-card-meta" style={{ marginTop: 8 }}>
                    <div className="sbx-ui-card-row">
                      <span>Total throughput</span>
                      <span className="mono">
                        {posture ? `${formatNumber(posture.ingest_eps, 1)} EPS (${formatBytes(posture.ingest_bytes_per_sec)}/s)` : '—'}
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Logs / Spans / Metrics</span>
                      <span className="mono">
                        {formatNumber(posture?.ingest_logs_eps ?? 0, 1)} /{' '}
                        {formatNumber(posture?.ingest_spans_eps ?? 0, 1)} /{' '}
                        {formatNumber(posture?.ingest_metrics_eps ?? 0, 1)} EPS
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Unflushed WAL</span>
                      <span className="mono">{formatBytes(posture?.wal_bytes ?? 0)}</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>L0 compaction backlog</span>
                      <span className="mono">
                        {formatNumber(posture?.l0_buffered_rows ?? 0, 0)} rows (
                        {formatBytes(posture?.l0_buffered_bytes ?? 0)})
                      </span>
                    </div>
                  </div>
                  <div className="sbx-m2b-popover-actions">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onPivotExplorer('logs | sort by timestamp desc | limit 200')}
                    >
                      Logs SiQL
                    </button>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() =>
                        onJumpToMetrics
                          ? onJumpToMetrics()
                          : onPivotExplorer('metrics | sort by timestamp desc | limit 200')
                      }
                    >
                      Metrics
                    </button>
                  </div>
                </PopoverContent>
              </Popover>

              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <span>{posture ? `${formatBytes(posture.ingest_bytes_per_sec)}/s` : '—'}</span>
                <HoverCard delay={250} closeDelay={100}>
                  <HoverCardTrigger
                    render={
                      <button
                        type="button"
                        className="sbx-m2b-inline-btn"
                        aria-label={`L ${formatNumber(posture?.ingest_logs_eps ?? 0, 1)} / S ${formatNumber(posture?.ingest_spans_eps ?? 0, 1)} / M ${formatNumber(posture?.ingest_metrics_eps ?? 0, 1)} — Per-signal EPS breakdown`}
                      >
                        L {formatNumber(posture?.ingest_logs_eps ?? 0, 1)} / S{' '}
                        {formatNumber(posture?.ingest_spans_eps ?? 0, 1)} / M{' '}
                        {formatNumber(posture?.ingest_metrics_eps ?? 0, 1)}
                      </button>
                    }
                  />
                  <HoverCardContent side="bottom" align="end">
                    <HoverCardArrow />
                    <div className="sbx-ui-card-meta">
                      <div className="sbx-ui-card-title">Per-Signal Ingestion Rate</div>
                      <div className="sbx-ui-card-row">
                        <span>Logs</span>
                        <span className="mono">{formatNumber(posture?.ingest_logs_eps ?? 0, 1)} EPS</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Spans</span>
                        <span className="mono">{formatNumber(posture?.ingest_spans_eps ?? 0, 1)} EPS</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Metrics</span>
                        <span className="mono">{formatNumber(posture?.ingest_metrics_eps ?? 0, 1)} EPS</span>
                      </div>
                    </div>
                  </HoverCardContent>
                </HoverCard>
              </div>
              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <HoverCard delay={250} closeDelay={100}>
                  <HoverCardTrigger
                    render={
                      <button
                        type="button"
                        className="sbx-m2b-inline-btn"
                        aria-label={`WAL ${formatBytes(posture?.wal_bytes ?? 0)} — WAL durability buffer`}
                      >
                        WAL {formatBytes(posture?.wal_bytes ?? 0)}
                      </button>
                    }
                  />
                  <HoverCardContent side="bottom" align="start">
                    <HoverCardArrow />
                    <div className="sbx-ui-card-meta">
                      <div className="sbx-ui-card-title">Durability WAL Frames</div>
                      <div className="sbx-ui-card-row">
                        <span>Unflushed WAL</span>
                        <span className="mono">{formatBytes(posture?.wal_bytes ?? 0)}</span>
                      </div>
                      <div className="sbx-m2b-card-note">
                        Append-only tenant write-ahead log synced before L0 Parquet flush.
                      </div>
                    </div>
                  </HoverCardContent>
                </HoverCard>
                <HoverCard delay={250} closeDelay={100}>
                  <HoverCardTrigger
                    render={
                      <button
                        type="button"
                        className="sbx-m2b-inline-btn"
                        aria-label={`L0 ${formatCompactCount(posture?.l0_buffered_rows ?? 0)} rows — L0 buffer`}
                      >
                        L0 {formatCompactCount(posture?.l0_buffered_rows ?? 0)} rows
                      </button>
                    }
                  />
                  <HoverCardContent side="bottom" align="end">
                    <HoverCardArrow />
                    <div className="sbx-ui-card-meta">
                      <div className="sbx-ui-card-title">L0 → L1 Compaction Queue</div>
                      <div className="sbx-ui-card-row">
                        <span>Buffered L0 rows</span>
                        <span className="mono">{formatNumber(posture?.l0_buffered_rows ?? 0, 0)}</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Buffered L0 bytes</span>
                        <span className="mono">{formatBytes(posture?.l0_buffered_bytes ?? 0)}</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Segments (L0 / L1)</span>
                        <span className="mono">
                          {formatNumber(l0Segs, 0)} / {formatNumber(l1Segs, 0)}
                        </span>
                      </div>
                    </div>
                  </HoverCardContent>
                </HoverCard>
              </div>
            </>
          )}
        </div>

        {/* Cell 3: Storage, Zstd Parquet Compression & Tiering */}
        <div className="sbx-posture-cell" style={{ minHeight: 136 }}>
          <div className="sbx-kpi-head">
            <span className="sbx-kpi-label">Storage</span>
            {posture && posture.quota_bytes > 0 && (
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                {quotaPct.toFixed(1)}%
              </span>
            )}
          </div>
          {posture === null && postureLoading ? (
            <>
              <SkeletonBar width={118} height={22} radius={5} />
              <SkeletonBar width="100%" height={4} radius={99} />
              <SkeletonBar width="88%" height={12} />
              <SkeletonBar width="80%" height={11} />
            </>
          ) : (
            <>
              <HoverCard delay={250} closeDelay={100}>
                <HoverCardTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-m2b-kpi-trigger sbx-kpi-value sbx-fade-in"
                      aria-label={`${posture ? `${formatBytes(posture.storage_bytes)} / ${formatBytes(posture.quota_bytes)}` : '— / —'} — Storage used`}
                      {...kpiRoving.getItemProps<HTMLButtonElement>('storage', {
                        props: {
                          onClick: () => kpiRoving.remember('storage'),
                        },
                      })}
                    >
                      <span>{posture ? formatBytes(posture.storage_bytes) : '—'}</span>{' '}
                      <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>
                        / {posture ? formatBytes(posture.quota_bytes) : '—'}
                      </span>
                    </button>
                  }
                />
                <HoverCardContent side="bottom" align="start">
                  <HoverCardArrow />
                  <div className="sbx-ui-card-meta">
                    <div className="sbx-ui-card-title">Zstd Parquet Storage Tiering</div>
                    <div className="sbx-ui-card-row">
                      <span>On disk / Quota</span>
                      <span className="mono">
                        {posture ? `${formatBytes(posture.storage_bytes)} / ${formatBytes(posture.quota_bytes)} (${quotaPct.toFixed(1)}%)` : '—'}
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Cold Parquet rows</span>
                      <span className="mono">{formatNumber(coldRows, 0)}</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Retention (Logs / Metrics)</span>
                      <span className="mono">
                        {posture?.retention_logs_days ?? 30}d / {posture?.retention_metrics_days ?? 90}d
                      </span>
                    </div>
                  </div>
                </HoverCardContent>
              </HoverCard>

              <Meter
                value={quotaPct}
                min={0}
                max={100}
                aria-label="Storage quota usage"
                className={
                  quotaPct >= 85
                    ? 'sbx-m2b-meter-critical'
                    : quotaPct >= 65
                    ? 'sbx-m2b-meter-warn'
                    : undefined
                }
              >
                <MeterTrack className="sbx-progress-track">
                  <MeterIndicator className="sbx-progress-fill" />
                </MeterTrack>
              </Meter>

              <div
                className="sbx-kpi-sub mono"
                data-testid="overview-storage-compression"
                style={{ fontSize: 11 }}
              >
                <HoverCard delay={250} closeDelay={100}>
                  <HoverCardTrigger
                    render={
                      <button
                        type="button"
                        className="sbx-m2b-inline-btn"
                        aria-label={`Raw ${posture?.storage_raw_bytes !== undefined ? formatBytes(posture.storage_raw_bytes) : '—'} — Uncompressed telemetry volume`}
                      >
                        Raw{' '}
                        {posture?.storage_raw_bytes !== undefined
                          ? formatBytes(posture.storage_raw_bytes)
                          : '—'}
                      </button>
                    }
                  />
                  <HoverCardContent side="bottom" align="start">
                    <HoverCardArrow />
                    <div className="sbx-ui-card-meta">
                      <div className="sbx-ui-card-title">Uncompressed Telemetry</div>
                      <div className="sbx-ui-card-row">
                        <span>Raw bytes</span>
                        <span className="mono">
                          {posture?.storage_raw_bytes !== undefined
                            ? `${formatNumber(posture.storage_raw_bytes, 0)} B`
                            : '—'}
                        </span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>On-disk bytes</span>
                        <span className="mono">
                          {posture ? `${formatNumber(posture.storage_bytes, 0)} B` : '—'}
                        </span>
                      </div>
                    </div>
                  </HoverCardContent>
                </HoverCard>

                <Popover>
                  <PopoverTrigger
                    render={
                      <button
                        type="button"
                        className={
                          storageCompression?.isCompressing
                            ? 'sbx-badge sbx-badge-ok'
                            : storageCompression
                            ? 'sbx-badge sbx-badge-low'
                            : 'sbx-m2b-inline-btn'
                        }
                        aria-label={`${
                          storageCompression?.isCompressing && storageCompression.savedPctText
                            ? `${storageCompression.ratioText} (${storageCompression.savedPctText})`
                            : storageCompression
                            ? `${storageCompression.ratioText} ratio`
                            : (posture?.l0_buffered_rows ?? 0) > 0
                            ? 'L0 pending'
                            : 'Zstd Parquet'
                        } — Storage compression and L0 to L1 compaction breakdown`}
                      >
                        {storageCompression?.isCompressing && storageCompression.savedPctText
                          ? `${storageCompression.ratioText} (${storageCompression.savedPctText})`
                          : storageCompression
                          ? `${storageCompression.ratioText} ratio`
                          : (posture?.l0_buffered_rows ?? 0) > 0
                          ? 'L0 pending'
                          : 'Zstd Parquet'}
                      </button>
                    }
                  />
                  <PopoverContent side="bottom" align="end" className="sbx-m2b-popover-wide">
                    <PopoverArrow />
                    <div className="sbx-topbar-popover-head">
                      <PopoverTitle>Compression &amp; Compaction Formula</PopoverTitle>
                      <PopoverClose aria-label="Close compression breakdown">×</PopoverClose>
                    </div>
                    <PopoverDescription>
                      Zstd Parquet + Bloom sidecar efficiency and L0 → L1 compaction backlog.
                    </PopoverDescription>
                    <div className="sbx-ui-card-meta" style={{ marginTop: 8 }}>
                      <div className="sbx-m2b-card-formula">
                        {posture?.storage_raw_bytes && posture.storage_bytes > 0
                          ? `${formatBytes(posture.storage_raw_bytes)} / ${formatBytes(posture.storage_bytes)} = ${storageCompression?.ratioText ?? '—'}`
                          : 'Awaiting initial cold Parquet flush'}
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Bytes saved</span>
                        <span className="mono">
                          {storageCompression?.savedBytes
                            ? `${formatBytes(storageCompression.savedBytes)} (${storageCompression.savedPctText ?? '—'})`
                            : '0 B (L0 header overhead)'}
                        </span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>L0 → L1 compaction</span>
                        <span className="mono">
                          {formatNumber(l0Segs, 0)} L0 / {formatNumber(l1Segs, 0)} L1 compacted
                        </span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>L0 pending flush</span>
                        <span className="mono">
                          {formatNumber(posture?.l0_buffered_rows ?? 0, 0)} rows
                        </span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Retention policy</span>
                        <span className="mono">
                          {posture?.retention_logs_days ?? 30}d logs · {posture?.retention_metrics_days ?? 90}d metrics
                        </span>
                      </div>
                    </div>
                  </PopoverContent>
                </Popover>
              </div>

              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <HoverCard delay={250} closeDelay={100}>
                  <HoverCardTrigger
                    render={
                      <button
                        type="button"
                        className="sbx-m2b-inline-btn"
                        aria-label={`HotRing ${posture ? formatBytes(posture.hot_ring_bytes) : '—'} — HotRing memory buffer details`}
                      >
                        HotRing {posture ? formatBytes(posture.hot_ring_bytes) : '—'}
                      </button>
                    }
                  />
                  <HoverCardContent side="bottom" align="start">
                    <HoverCardArrow />
                    <div className="sbx-ui-card-meta">
                      <div className="sbx-ui-card-title">HotRing In-Memory Buffer</div>
                      <div className="sbx-ui-card-row">
                        <span>Used / Capacity</span>
                        <span className="mono">
                          {posture
                            ? `${formatBytes(posture.hot_ring_bytes)} / ${formatBytes(posture.hot_ring_cap_bytes ?? 0)}`
                            : '—'}
                        </span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Warm events</span>
                        <span className="mono">{formatNumber(posture?.hot_events ?? 0, 0)}</span>
                      </div>
                    </div>
                  </HoverCardContent>
                </HoverCard>

                <HoverCard delay={250} closeDelay={100}>
                  <HoverCardTrigger
                    render={
                      <button
                        type="button"
                        className="sbx-m2b-inline-btn"
                        aria-label={`${formatCompactCount(segCount)} segments${l1Segs > 0 ? ` (${formatCompactCount(l1Segs)} L1)` : ''} — Segment tiering breakdown`}
                      >
                        {formatCompactCount(segCount)} segments
                        {l1Segs > 0 ? ` (${formatCompactCount(l1Segs)} L1)` : ''}
                      </button>
                    }
                  />
                  <HoverCardContent side="bottom" align="end">
                    <HoverCardArrow />
                    <div className="sbx-ui-card-meta">
                      <div className="sbx-ui-card-title">Parquet Segments Breakdown</div>
                      <div className="sbx-ui-card-row">
                        <span>Total segments</span>
                        <span className="mono">{formatNumber(segCount, 0)}</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>L0 / L1 compacted</span>
                        <span className="mono">
                          {formatNumber(l0Segs, 0)} L0 / {formatNumber(l1Segs, 0)} L1
                        </span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Cold rows</span>
                        <span className="mono">{formatNumber(coldRows, 0)}</span>
                      </div>
                    </div>
                  </HoverCardContent>
                </HoverCard>
              </div>
            </>
          )}
        </div>

        {/* Cell 4: Open cases & active topology footprint */}
        <div className="sbx-posture-cell" style={{ minHeight: 136 }}>
          <div className="sbx-kpi-head">
            <span className="sbx-kpi-label">Open cases</span>
            {posture?.tracked_entities !== undefined && (
              <HoverCard delay={250} closeDelay={100}>
                <HoverCardTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-link-btn"
                      style={{ fontSize: 11 }}
                      aria-label={`${formatCompactCount(posture.tracked_entities)} entities — ${formatNumber(posture.tracked_entities, 0)} tracked in risk engine`}
                      onClick={() => onJumpToSiem({ tab: 'entities' })}
                    >
                      {formatCompactCount(posture.tracked_entities)} entities
                    </button>
                  }
                />
                <HoverCardContent side="bottom" align="end">
                  <HoverCardArrow />
                  <div className="sbx-ui-card-meta">
                    <div className="sbx-ui-card-title">Entity Risk Engine</div>
                    <div className="sbx-ui-card-row">
                      <span>Tracked entities</span>
                      <span className="mono">{formatNumber(posture.tracked_entities, 0)}</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Active services / hosts</span>
                      <span className="mono">
                        {formatNumber(posture.active_services ?? 0, 0)} /{' '}
                        {formatNumber(posture.active_hosts ?? 0, 0)}
                      </span>
                    </div>
                    <div className="sbx-m2b-card-note">Click to inspect entity risk leaderboard.</div>
                  </div>
                </HoverCardContent>
              </HoverCard>
            )}
          </div>
          {posture === null && postureLoading ? (
            <>
              <SkeletonBar width={42} height={22} radius={5} />
              <SkeletonBar width="78%" height={11} />
              <SkeletonBar width={74} height={24} radius={5} />
            </>
          ) : (
            <>
              <Popover>
                <PopoverTrigger
                  className="sbx-m2b-kpi-trigger sbx-kpi-value sbx-fade-in"
                  aria-label={`${posture ? formatNumber(posture.open_cases, 0) : '—'} — Open cases and topology breakdown`}
                  {...kpiRoving.getItemProps<HTMLButtonElement>('cases', {
                    props: {
                      onClick: () => kpiRoving.remember('cases'),
                    },
                  })}
                >
                  {posture ? formatNumber(posture.open_cases, 0) : '—'}
                </PopoverTrigger>
                <PopoverContent side="bottom" align="end" className="sbx-m2b-popover-wide">
                  <PopoverArrow />
                  <div className="sbx-topbar-popover-head">
                    <PopoverTitle>Caseboard &amp; Topology Footprint</PopoverTitle>
                    <PopoverClose aria-label="Close caseboard breakdown">×</PopoverClose>
                  </div>
                  <PopoverDescription>
                    Incident response queue status and live monitored infrastructure footprint.
                  </PopoverDescription>
                  <div className="sbx-ui-card-meta" style={{ marginTop: 8 }}>
                    <div className="sbx-ui-card-row">
                      <span>Open / Investigating</span>
                      <span className="mono">
                        {formatNumber(caseOpenNew, 0)} / {formatNumber(caseInvestigating, 0)}
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Closed (resolved / FP)</span>
                      <span className="mono">{formatNumber(caseResolved, 0)}</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Services / Hosts</span>
                      <span className="mono">
                        {formatNumber(posture?.active_services ?? 0, 0)} /{' '}
                        {formatNumber(posture?.active_hosts ?? 0, 0)}
                      </span>
                    </div>
                  </div>
                  <div className="sbx-m2b-popover-actions">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onJumpToSiem({ tab: 'cases' })}
                    >
                      SIEM Caseboard
                    </button>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onJumpToTraces(undefined, 'topology')}
                    >
                      Service Map
                    </button>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => pivotToPosture({ focus: 'stories' })}
                    >
                      Posture
                    </button>
                  </div>
                </PopoverContent>
              </Popover>

              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <span>
                  {formatCompactCount(caseOpenNew)} open, {formatCompactCount(caseInvestigating)}{' '}
                  active
                </span>
                <span>{formatCompactCount(caseResolved)} closed</span>
              </div>
              <div className="sbx-kpi-sub">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => onJumpToSiem({ tab: 'cases' })}
                >
                  Caseboard
                </button>
                {posture?.active_services !== undefined && (
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    {formatCompactCount(posture.active_services)} svcs,{' '}
                    {formatCompactCount(posture.active_hosts ?? 0)} hosts
                  </span>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      {/* Band 2: Telemetry Streams (Per-Signal Compression & Volume) & CI Scan Posture */}
      <div className="sbx-two-col">
        <div
          className="sbx-panel sbx-section-dim"
          data-testid="overview-streams-panel"
          data-refreshing={postureLoading && posture !== null ? 'true' : 'false'}
        >
          <Tabs
            value={streamsTab}
            onValueChange={(next) => {
              const tab = next === 'compaction' ? 'compaction' : 'streams';
              setStreamsTab(tab);
              recordAgentTelemetry({
                kind: 'action',
                name: 'overview_streams_tab',
                detail: { tab },
              });
            }}
          >
            <div className="sbx-panel-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h2 className="sbx-panel-title">Telemetry streams</h2>
                {postureLoading && <SectionSpinner label="Loading" />}
                {posture && (
                  <HoverCard delay={250} closeDelay={100}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-m2b-inline-btn mono"
                          style={{ fontSize: 11, color: 'var(--text-muted)' }}
                          aria-label={`${formatCompactCount(totalStoredRecords)} records, ${formatCompactCount(posture.metric_series ?? 0)} series — Telemetry streams rollup summary`}
                        >
                          {formatCompactCount(totalStoredRecords)} records,{' '}
                          {formatCompactCount(posture.metric_series ?? 0)} series
                        </button>
                      }
                    />
                    <HoverCardContent side="bottom" align="start">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">Telemetry Inventory</div>
                        <div className="sbx-ui-card-row">
                          <span>Stored records</span>
                          <span className="mono">{formatNumber(totalStoredRecords, 0)}</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Active metric series</span>
                          <span className="mono">
                            {formatNumber(posture.metric_series ?? 0, 0)} across{' '}
                            {formatNumber(posture.metric_names ?? 0, 0)} names
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Retention (Logs / Metrics)</span>
                          <span className="mono">
                            {posture.retention_logs_days ?? 30}d /{' '}
                            {posture.retention_metrics_days ?? 90}d
                          </span>
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
                )}
              </div>
              <TabsList aria-label="Telemetry streams views">
                <TabsTab value="streams">Streams</TabsTab>
                <TabsTab value="compaction">Compaction &amp; Retention</TabsTab>
                <TabsIndicator />
              </TabsList>
            </div>

            <TabsPanel value="streams">
              <div className="sbx-table-wrap sbx-table-scroll-sm" style={{ minHeight: 220 }}>
                <table className="sbx-table sbx-table-compact" style={{ minWidth: 530 }}>
                  <colgroup>
                    <col style={{ width: 78 }} />
                    <col style={{ width: 60 }} />
                    <col style={{ width: 38 }} />
                    <col style={{ width: 58 }} />
                    <col style={{ width: 58 }} />
                    <col style={{ width: 48 }} />
                    <col style={{ width: 64 }} />
                    <col style={{ width: 126 }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th>Stream</th>
                      <th>Records</th>
                      <th>EPS</th>
                      <th>Raw</th>
                      <th>On disk</th>
                      <th>Ratio</th>
                      <th>Segs</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {posture === null && postureLoading ? (
                      <TableSkeleton columns={8} rows={3} />
                    ) : (
                      streams.map((st) => {
                        const comp = formatCompressionRatio(st.raw_bytes, st.storage_bytes);
                        const label = STREAM_LABELS[st.signal] ?? st.signal;
                        const l0Only = st.storage_bytes === 0 && st.l0_rows > 0;
                        const jumpStream = () => {
                          streamRoving.remember(st.signal);
                          if (st.signal === 'spans') {
                            onJumpToTraces(undefined, 'waterfall');
                          } else if (st.signal === 'metrics') {
                            if (onJumpToMetrics) onJumpToMetrics();
                            else onPivotExplorer('metrics | sort by timestamp desc | limit 200');
                          } else {
                            onPivotExplorer('logs | sort by timestamp desc | limit 200');
                          }
                        };
                        return (
                          <tr key={st.signal} className="sbx-fade-in">
                            <td style={{ fontWeight: 500 }}>
                              <HoverCard delay={240} closeDelay={100}>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-m2b-inline-btn"
                                      aria-label={`${label} ${st.retention_days}d — ${label} stream (${st.retention_days} day retention)`}
                                      {...streamRoving.getItemProps<HTMLButtonElement>(st.signal, {
                                        props: {
                                          onClick: jumpStream,
                                        },
                                      })}
                                    >
                                      <span>{label}</span>{' '}
                                      <span
                                        className="mono"
                                        style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                                      >
                                        {st.retention_days}d
                                      </span>
                                    </button>
                                  }
                                />
                                <HoverCardContent side="bottom" align="start">
                                  <HoverCardArrow />
                                  <div className="sbx-ui-card-meta">
                                    <div className="sbx-ui-card-title">{label} Telemetry Stream</div>
                                    <div className="sbx-ui-card-row">
                                      <span>Ingestion throughput</span>
                                      <span className="mono">{formatNumber(st.ingest_eps ?? 0, 1)} EPS</span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>Retention policy</span>
                                      <span className="mono">{st.retention_days} days</span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>Cold / L0 / Hot</span>
                                      <span className="mono">
                                        {formatCompactCount(st.cold_rows)} / {formatCompactCount(st.l0_rows)} /{' '}
                                        {formatCompactCount(st.hot_rows)}
                                      </span>
                                    </div>
                                    {(st.min_ts || st.max_ts) && (
                                      <div className="sbx-ui-card-row">
                                        <span>Window</span>
                                        <span className="mono">
                                          {formatRelativeAge(st.max_ts)}
                                        </span>
                                      </div>
                                    )}
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </td>
                            <td className="mono">
                              <HoverCard delay={240} closeDelay={100}>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-m2b-inline-btn"
                                      aria-label={`${formatCompactCount(st.total_rows)} — ${label} records (${formatNumber(st.total_rows, 0)})`}
                                    >
                                      {formatCompactCount(st.total_rows)}
                                    </button>
                                  }
                                />
                                <HoverCardContent side="bottom" align="start">
                                  <HoverCardArrow />
                                  <div className="sbx-ui-card-meta">
                                    <div className="sbx-ui-card-title">{label} Record Tiers</div>
                                    <div className="sbx-ui-card-row">
                                      <span>Total stored</span>
                                      <span className="mono">{formatNumber(st.total_rows, 0)}</span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>Cold Parquet</span>
                                      <span className="mono">{formatNumber(st.cold_rows, 0)}</span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>Unflushed L0 / HotRing</span>
                                      <span className="mono">
                                        {formatNumber(st.l0_rows, 0)} / {formatNumber(st.hot_rows, 0)}
                                      </span>
                                    </div>
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </td>
                            <td className="mono" style={{ color: 'var(--text-secondary)' }}>
                              {formatNumber(st.ingest_eps ?? 0, 1)}
                            </td>
                            <td className="mono">
                              <HoverCard delay={240} closeDelay={100}>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-m2b-inline-btn"
                                      aria-label={`${l0Only ? 'pending' : formatBytes(st.raw_bytes)} — ${label} raw size`}
                                    >
                                      {l0Only ? (
                                        <span style={{ color: 'var(--text-muted)' }}>pending</span>
                                      ) : (
                                        formatBytes(st.raw_bytes)
                                      )}
                                    </button>
                                  }
                                />
                                <HoverCardContent side="bottom" align="start">
                                  <HoverCardArrow />
                                  <div className="sbx-ui-card-meta">
                                    <div className="sbx-ui-card-title">{label} Uncompressed Volume</div>
                                    <div className="sbx-ui-card-row">
                                      <span>Cold raw bytes</span>
                                      <span className="mono">{formatNumber(st.raw_bytes, 0)} B</span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>L0 buffered raw</span>
                                      <span className="mono">
                                        {formatBytes(st.l0_raw_bytes ?? 0)} ({formatNumber(st.l0_rows, 0)} rows)
                                      </span>
                                    </div>
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </td>
                            <td className="mono">
                              {l0Only ? (
                                <span style={{ color: 'var(--text-muted)' }}>—</span>
                              ) : (
                                formatBytes(st.storage_bytes)
                              )}
                            </td>
                            <td>
                              {comp ? (
                                <Popover>
                                  <PopoverTrigger
                                    stopPropagation
                                    render={
                                      <button
                                        type="button"
                                        className={
                                          comp.isCompressing
                                            ? 'sbx-badge sbx-badge-ok'
                                            : 'sbx-badge sbx-badge-low'
                                        }
                                        aria-label={`${comp.ratioText} — Compression details for ${st.signal} stream`}
                                      >
                                        {comp.ratioText}
                                      </button>
                                    }
                                  />
                                  <PopoverContent side="bottom" align="end" className="sbx-m2b-popover-wide">
                                    <PopoverArrow />
                                    <div className="sbx-topbar-popover-head">
                                      <PopoverTitle>{label} Compression &amp; L0→L1</PopoverTitle>
                                      <PopoverClose aria-label={`Close ${st.signal} compression`}>
                                        ×
                                      </PopoverClose>
                                    </div>
                                    <div className="sbx-ui-card-meta">
                                      <div className="sbx-m2b-card-formula">
                                        {formatBytes(st.raw_bytes)} / {formatBytes(st.storage_bytes)} ={' '}
                                        {comp.ratioText}
                                      </div>
                                      <div className="sbx-ui-card-row">
                                        <span>Savings</span>
                                        <span className="mono">
                                          {comp.savedPctText
                                            ? `${comp.savedPctText} (${formatBytes(comp.savedBytes)})`
                                            : 'Header overhead on small L0'}
                                        </span>
                                      </div>
                                      <div className="sbx-ui-card-row">
                                        <span>L0 → L1 segments</span>
                                        <span className="mono">
                                          {formatNumber(st.l0_segments, 0)} L0 /{' '}
                                          {formatNumber(st.l1_segments, 0)} L1
                                        </span>
                                      </div>
                                      <div className="sbx-ui-card-row">
                                        <span>Unflushed L0 rows</span>
                                        <span className="mono">{formatNumber(st.l0_rows, 0)}</span>
                                      </div>
                                    </div>
                                  </PopoverContent>
                                </Popover>
                              ) : (
                                <span className="mono" style={{ color: 'var(--text-muted)' }}>
                                  —
                                </span>
                              )}
                            </td>
                            <td className="mono">
                              <HoverCard delay={240} closeDelay={100}>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-m2b-inline-btn"
                                      aria-label={`${formatCompactCount(st.segment_count)}${st.l1_segments > 0 ? ` /${formatCompactCount(st.l1_segments)}L1` : ''} — ${label} segments breakdown`}
                                    >
                                      {formatCompactCount(st.segment_count)}
                                      {st.l1_segments > 0 && (
                                        <span style={{ color: 'var(--text-muted)', fontSize: 10 }}>
                                          {' '}/{formatCompactCount(st.l1_segments)}L1
                                        </span>
                                      )}
                                    </button>
                                  }
                                />
                                <HoverCardContent side="bottom" align="end">
                                  <HoverCardArrow />
                                  <div className="sbx-ui-card-meta">
                                    <div className="sbx-ui-card-title">{label} Segments</div>
                                    <div className="sbx-ui-card-row">
                                      <span>Total segments</span>
                                      <span className="mono">{formatNumber(st.segment_count, 0)}</span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>L0 (uncompacted)</span>
                                      <span className="mono">{formatNumber(st.l0_segments, 0)}</span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>L1 (compacted)</span>
                                      <span className="mono">{formatNumber(st.l1_segments, 0)}</span>
                                    </div>
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </td>
                            <td style={{ textAlign: 'right' }}>
                              <div className="sbx-m2b-row-actions">
                                {st.signal === 'spans' ? (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-compact"
                                    onClick={() => onJumpToTraces(undefined, 'waterfall')}
                                  >
                                    <IconTraces size={10} /> Traces
                                  </button>
                                ) : st.signal === 'metrics' ? (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-compact"
                                    onClick={() =>
                                      onJumpToMetrics
                                        ? onJumpToMetrics()
                                        : onPivotExplorer(
                                            'metrics | sort by timestamp desc | limit 200'
                                          )
                                    }
                                  >
                                    <IconMetrics size={10} /> Metrics
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-compact"
                                    onClick={() =>
                                      onPivotExplorer('logs | sort by timestamp desc | limit 200')
                                    }
                                  >
                                    <IconExplorer size={10} /> Explorer
                                  </button>
                                )}
                                <Menu>
                                  <MenuTrigger
                                    stopPropagation
                                    className="sbx-m2b-icon-btn"
                                    aria-label={`Actions for ${st.signal} stream`}
                                  >
                                    <IconMoreHorizontal size={12} />
                                  </MenuTrigger>
                                  <MenuContent align="end" sideOffset={4} stopPropagation>
                                    <MenuGroup>
                                      <MenuGroupLabel>{label} Pivots</MenuGroupLabel>
                                      <MenuItem
                                        onSelect={() => {
                                          recordAgentTelemetry({
                                            kind: 'action',
                                            name: 'overview_stream_pivot_explorer',
                                            detail: { signal: st.signal },
                                          });
                                          onPivotExplorer(
                                            `${st.signal} | sort by timestamp desc | limit 200`
                                          );
                                        }}
                                      >
                                        Pivot to Explorer SiQL
                                      </MenuItem>
                                      <MenuItem
                                        onSelect={() => onJumpToTraces(undefined, 'waterfall')}
                                      >
                                        Pivot to Traces
                                      </MenuItem>
                                      <MenuItem onSelect={() => onJumpToSiem({ tab: 'signals' })}>
                                        Pivot to SIEM
                                      </MenuItem>
                                      <MenuItem onSelect={() => pivotToPosture({ focus: 'toxic' })}>
                                        Pivot to Posture
                                      </MenuItem>
                                    </MenuGroup>
                                  </MenuContent>
                                </Menu>
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </TabsPanel>

            <TabsPanel value="compaction">
              <div className="sbx-m2b-compaction-grid">
                {streams.map((st) => {
                  const label = STREAM_LABELS[st.signal] ?? st.signal;
                  const l1Pct =
                    st.segment_count > 0
                      ? Math.round((st.l1_segments / st.segment_count) * 100)
                      : 0;
                  const comp = formatCompressionRatio(st.raw_bytes, st.storage_bytes);
                  return (
                    <div key={st.signal} className="sbx-m2b-compaction-card">
                      <div className="sbx-ui-card-row">
                        <strong style={{ fontSize: 12 }}>{label}</strong>
                        <span className="sbx-badge sbx-badge-low">{st.retention_days}d</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Throughput</span>
                        <span className="mono">{formatNumber(st.ingest_eps ?? 0, 1)} EPS</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>L1 Compacted</span>
                        <span className="mono">
                          {st.l1_segments}/{st.segment_count} ({l1Pct}%)
                        </span>
                      </div>
                      <Meter
                        value={l1Pct}
                        min={0}
                        max={100}
                        aria-label={`${label} L1 compaction ratio`}
                      >
                        <MeterTrack className="sbx-progress-track">
                          <MeterIndicator className="sbx-progress-fill" />
                        </MeterTrack>
                      </Meter>
                      <div className="sbx-ui-card-row">
                        <span>L0 backlog</span>
                        <span className="mono">
                          {formatCompactCount(st.l0_rows)} rows · {comp?.ratioText ?? '—'}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </TabsPanel>
          </Tabs>

          <Collapsible open={tieringOpen} onOpenChange={setTieringOpen}>
            <CollapsibleTrigger>
              <span>Tiering &amp; compaction pipeline</span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                  {formatCompactCount(l0Segs)} L0 · {formatCompactCount(l1Segs)} L1 · WAL{' '}
                  {formatBytes(posture?.wal_bytes ?? 0)}
                </span>
                <IconChevronDown size={12} className="sbx-m2b-collapse-chevron" />
              </span>
            </CollapsibleTrigger>
            <CollapsiblePanel>
              <div className="sbx-ui-card-meta">
                <div className="sbx-ui-card-row">
                  <span>HotRing utilization</span>
                  <span className="mono">
                    {posture
                      ? `${formatBytes(posture.hot_ring_bytes)} / ${formatBytes(posture.hot_ring_cap_bytes ?? 0)} (${formatNumber(posture.hot_events ?? 0, 0)} events)`
                      : '—'}
                  </span>
                </div>
                <div className="sbx-ui-card-row">
                  <span>L0 buffered awaiting Parquet flush</span>
                  <span className="mono">
                    {formatNumber(posture?.l0_buffered_rows ?? 0, 0)} rows (
                    {formatBytes(posture?.l0_buffered_bytes ?? 0)})
                  </span>
                </div>
                <div className="sbx-ui-card-row">
                  <span>Cold Parquet rows</span>
                  <span className="mono">{formatNumber(coldRows, 0)}</span>
                </div>
              </div>
            </CollapsiblePanel>
          </Collapsible>
        </div>

        <div
          className="sbx-panel sbx-section-dim"
          data-testid="overview-scans-panel"
          data-refreshing={scansLoading && scans !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <h2 className="sbx-panel-title">CI scan posture</h2>
              {scansLoading && <SectionSpinner label="Loading" />}
            </div>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() =>
                onJumpToScans
                  ? onJumpToScans({ tab: 'findings' })
                  : onPivotExplorer('findings | sort by last_seen_ts desc | limit 200')
              }
            >
              Scans
            </button>
          </div>
          {scans === null && scansLoading ? (
            <div style={{ minHeight: 220, display: 'flex', flexDirection: 'column' }}>
              <div
                style={{
                  padding: '9px 12px',
                  borderBottom: '1px solid var(--border-hairline)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  gap: 8,
                }}
              >
                <div style={{ display: 'flex', gap: 6 }}>
                  <SkeletonBar width={48} height={18} radius={4} />
                  <SkeletonBar width={36} height={18} radius={4} />
                  <SkeletonBar width={36} height={18} radius={4} />
                  <SkeletonBar width={36} height={18} radius={4} />
                </div>
                <SkeletonBar width={110} height={16} radius={4} />
              </div>
              <div className="sbx-table-wrap">
                <table className="sbx-table sbx-table-compact">
                  <tbody>
                    <TableSkeleton columns={4} rows={4} />
                  </tbody>
                </table>
              </div>
            </div>
          ) : (
            <div style={{ minHeight: 220, display: 'flex', flexDirection: 'column' }}>
              <div
                style={{
                  padding: '8px 12px',
                  borderBottom: '1px solid var(--border-hairline)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    flexWrap: 'wrap',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 6,
                  }}
                >
                  <div className="sbx-pill-row">
                    <HoverCard delay={240} closeDelay={100}>
                      <HoverCardTrigger
                        render={
                          <button
                            type="button"
                            className="sbx-m2b-inline-btn mono"
                            style={{ fontSize: 11.5, fontWeight: 600, marginRight: 2 }}
                            aria-label={`${formatCompactCount(scans?.open_findings ?? 0)} open — ${formatNumber(scans?.open_findings ?? 0, 0)} CI security findings`}
                            onClick={() => onJumpToScans?.({ tab: 'findings' })}
                          >
                            {formatCompactCount(scans?.open_findings ?? 0)} open
                          </button>
                        }
                      />
                      <HoverCardContent side="bottom" align="start">
                        <HoverCardArrow />
                        <div className="sbx-ui-card-meta">
                          <div className="sbx-ui-card-title">CI Security Posture</div>
                          <div className="sbx-ui-card-row">
                            <span>Open findings</span>
                            <span className="mono">{formatNumber(scans?.open_findings ?? 0, 0)}</span>
                          </div>
                          <div className="sbx-ui-card-row">
                            <span>Fixable / Resolved</span>
                            <span className="mono">
                              {formatNumber(scans?.fixable_open ?? 0, 0)} /{' '}
                              {formatNumber(scans?.resolved_total ?? 0, 0)}
                            </span>
                          </div>
                          <div className="sbx-ui-card-row">
                            <span>Repos monitored</span>
                            <span className="mono">{formatNumber(scans?.repos_monitored ?? 0, 0)}</span>
                          </div>
                        </div>
                      </HoverCardContent>
                    </HoverCard>

                    {(
                      [
                        ['critical', scans?.critical_open ?? 0],
                        ['high', scans?.high_open ?? 0],
                        ['medium', scans?.medium_open ?? 0],
                        ['low', scans?.low_open ?? 0],
                      ] as const
                    ).map(([sev, cnt]) => (
                      <HoverCard key={sev} delay={250} closeDelay={100}>
                        <HoverCardTrigger
                          render={
                            <button
                              type="button"
                              className={`sbx-badge sbx-badge-${severityRank(sev)}`}
                              aria-label={`${sev[0].toUpperCase()} ${formatCompactCount(cnt)} — ${formatNumber(cnt, 0)} open ${sev} scan findings`}
                              onClick={() => onJumpToScans?.({ tab: 'findings', severity: sev })}
                            >
                              {sev[0].toUpperCase()} {formatCompactCount(cnt)}
                            </button>
                          }
                        />
                        <HoverCardContent side="bottom" align="start">
                          <HoverCardArrow />
                          <div className="sbx-ui-card-meta">
                            <div className="sbx-ui-card-title" style={{ textTransform: 'capitalize' }}>
                              {sev} Scan Findings
                            </div>
                            <div className="sbx-ui-card-row">
                              <span>Open count</span>
                              <span className="mono">{formatNumber(cnt, 0)}</span>
                            </div>
                            <div className="sbx-m2b-card-note">
                              Click to filter Scans findings by {sev}.
                            </div>
                          </div>
                        </HoverCardContent>
                      </HoverCard>
                    ))}
                  </div>
                  <div className="sbx-pill-row">
                    {(scans?.runtime_exposed_count ?? 0) > 0 && (
                      <HoverCard delay={250} closeDelay={100}>
                        <HoverCardTrigger
                          render={
                            <button
                              type="button"
                              className="sbx-badge sbx-badge-critical"
                              onClick={() => onJumpToScans?.({ tab: 'findings', runtime: true })}
                            >
                              {formatCompactCount(scans?.runtime_exposed_count ?? 0)} runtime
                            </button>
                          }
                        />
                        <HoverCardContent side="bottom" align="end">
                          <HoverCardArrow />
                          <div className="sbx-ui-card-meta">
                            <div className="sbx-ui-card-title">Runtime-Exposed Findings</div>
                            <div className="sbx-ui-card-row">
                              <span>Active services affected</span>
                              <span className="mono">
                                {formatNumber(scans?.runtime_exposed_count ?? 0, 0)}
                              </span>
                            </div>
                            <div className="sbx-m2b-card-note">
                              Vulnerabilities correlated with live service traffic.
                            </div>
                          </div>
                        </HoverCardContent>
                      </HoverCard>
                    )}
                    {(scans?.secrets_open ?? 0) > 0 && (
                      <HoverCard delay={250} closeDelay={100}>
                        <HoverCardTrigger
                          render={
                            <button
                              type="button"
                              className="sbx-badge sbx-badge-high"
                              aria-label={`${formatCompactCount(scans?.secrets_open ?? 0)} ${(scans?.secrets_open ?? 0) === 1 ? 'secret' : 'secrets'} — Open leaked credentials or API tokens`}
                              onClick={() => onJumpToScans?.({ tab: 'findings', category: 'secret' })}
                            >
                              {formatCompactCount(scans?.secrets_open ?? 0)}{' '}
                              {(scans?.secrets_open ?? 0) === 1 ? 'secret' : 'secrets'}
                            </button>
                          }
                        />
                        <HoverCardContent side="bottom" align="end">
                          <HoverCardArrow />
                          <div className="sbx-ui-card-meta">
                            <div className="sbx-ui-card-title">Exposed Secrets</div>
                            <div className="sbx-ui-card-row">
                              <span>Open credential findings</span>
                              <span className="mono">{formatNumber(scans?.secrets_open ?? 0, 0)}</span>
                            </div>
                            <div className="sbx-m2b-card-note">
                              Click to inspect leaked keys &amp; tokens in Scans.
                            </div>
                          </div>
                        </HoverCardContent>
                      </HoverCard>
                    )}
                    <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {formatCompactCount(scans?.fixable_open ?? 0)} fixable,{' '}
                      {formatCompactCount(scans?.resolved_total ?? 0)} resolved
                    </span>
                  </div>
                </div>

                {scannerEntries.length > 0 && (
                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 6,
                    }}
                  >
                    <div className="sbx-pill-row" data-testid="overview-scanner-pills">
                      {scannerEntries.map(([scanner, cnt]) => (
                        <HoverCard key={scanner} delay={250} closeDelay={100}>
                          <HoverCardTrigger
                            render={
                              <button
                                type="button"
                                className="sbx-badge sbx-badge-low"
                                onClick={() => onJumpToScans?.({ tab: 'findings', scanner })}
                              >
                                {scanner} {formatCompactCount(cnt)}
                              </button>
                            }
                          />
                          <HoverCardContent side="bottom" align="start">
                            <HoverCardArrow />
                            <div className="sbx-ui-card-meta">
                              <div className="sbx-ui-card-title">Scanner: {scanner}</div>
                              <div className="sbx-ui-card-row">
                                <span>Open findings</span>
                                <span className="mono">{formatNumber(cnt, 0)}</span>
                              </div>
                              <div className="sbx-ui-card-row">
                                <span>Share of open</span>
                                <span className="mono">
                                  {(scans?.open_findings ?? 0) > 0
                                    ? `${Math.round((cnt / (scans?.open_findings ?? 1)) * 100)}%`
                                    : '0%'}
                                </span>
                              </div>
                            </div>
                          </HoverCardContent>
                        </HoverCard>
                      ))}
                    </div>
                    <div className="sbx-pill-row">
                      <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                        {formatCompactCount(scans?.repos_monitored ?? 0)}{' '}
                        {(scans?.repos_monitored ?? 0) === 1 ? 'repo' : 'repos'}
                      </span>
                      <button
                        type="button"
                        className="sbx-link-btn"
                        style={{ fontSize: 11 }}
                        onClick={() => onJumpToScans?.({ tab: 'runs' })}
                      >
                        Scan runs
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {scanRecentRuns.length > 0 ? (
                <div className="sbx-table-wrap sbx-table-scroll-sm">
                  <table className="sbx-table sbx-table-compact" style={{ minWidth: 460 }}>
                    <colgroup>
                      <col />
                      <col style={{ width: 116 }} />
                      <col style={{ width: 84 }} />
                      <col style={{ width: 80 }} />
                    </colgroup>
                    <thead>
                      <tr>
                        <th>Repo</th>
                        <th>Scanner</th>
                        <th>Findings</th>
                        <th>Gate</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scanRecentRuns.map((run) => {
                        const repoLabel = run.repo || run.target || 'scan';
                        return (
                          <tr key={run.id} className="sbx-fade-in">
                            <td
                              className="mono"
                              style={{
                                fontSize: 11.5,
                                maxWidth: 190,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                              }}
                            >
                              <HoverCard delay={240} closeDelay={100}>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-m2b-inline-btn"
                                      style={{ maxWidth: '100%' }}
                                      aria-label={`${repoLabel}${run.commit_sha ? ` ${run.commit_sha.slice(0, 7)}` : ''} — Scan target (${run.scanner}, ${run.id})`}
                                      onClick={() =>
                                        onJumpToScans?.({ tab: 'runs', scanner: run.scanner })
                                      }
                                    >
                                      <span
                                        style={{
                                          minWidth: 0,
                                          overflow: 'hidden',
                                          textOverflow: 'ellipsis',
                                          whiteSpace: 'nowrap',
                                        }}
                                      >
                                        {repoLabel}
                                      </span>
                                      {run.commit_sha && (
                                        <>
                                          {' '}
                                          <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                                            {run.commit_sha.slice(0, 7)}
                                          </span>
                                        </>
                                      )}
                                    </button>
                                  }
                                />
                                <HoverCardContent side="bottom" align="start">
                                  <HoverCardArrow />
                                  <div className="sbx-ui-card-meta">
                                    <div className="sbx-ui-card-title">{repoLabel}</div>
                                    {run.branch && (
                                      <div className="sbx-ui-card-row">
                                        <span>Branch</span>
                                        <span className="mono">{run.branch}</span>
                                      </div>
                                    )}
                                    {run.commit_sha && (
                                      <div className="sbx-ui-card-row">
                                        <span>Commit</span>
                                        <span className="mono">{run.commit_sha.slice(0, 12)}</span>
                                      </div>
                                    )}
                                    <div className="sbx-ui-card-row">
                                      <span>C / H / M / L</span>
                                      <span className="mono">
                                        {run.critical_count}/{run.high_count}/{run.medium_count}/
                                        {run.low_count}
                                      </span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>Scanned</span>
                                      <span className="mono">{formatRelativeAge(run.timestamp)}</span>
                                    </div>
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </td>
                            <td>
                              <button
                                type="button"
                                className="sbx-badge sbx-badge-low"
                                aria-label={`${run.scanner} scan run ${run.id}`}
                                onClick={() =>
                                  onJumpToScans?.({ tab: 'findings', scanner: run.scanner })
                                }
                              >
                                {run.scanner}
                              </button>
                            </td>
                            <td className="mono" style={{ fontSize: 11.5 }}>
                              <span>{formatCompactCount(run.total_findings)}</span>
                              {(run.new_findings > 0 || run.resolved_findings > 0) && (
                                <span style={{ color: 'var(--text-muted)', marginLeft: 5 }}>
                                  {run.new_findings > 0 ? `+${run.new_findings}` : ''}
                                  {run.new_findings > 0 && run.resolved_findings > 0 ? ' / ' : ''}
                                  {run.resolved_findings > 0 ? `-${run.resolved_findings}` : ''}
                                </span>
                              )}
                            </td>
                            <td>
                              <Popover>
                                <PopoverTrigger
                                  stopPropagation
                                  render={
                                    <button
                                      type="button"
                                      className={`sbx-badge ${
                                        run.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                                      }`}
                                      aria-label={`${run.gate_failed ? 'FAILED' : 'PASS'} gate for ${repoLabel} (${run.scanner}, ${run.id})`}
                                    >
                                      {run.gate_failed ? 'FAILED' : 'PASS'}
                                    </button>
                                  }
                                />
                                <PopoverContent side="bottom" align="end" className="sbx-m2b-popover-wide">
                                  <PopoverArrow />
                                  <div className="sbx-topbar-popover-head">
                                    <PopoverTitle>
                                      Gate {run.gate_failed ? 'FAILED' : 'PASS'} · {run.scanner}
                                    </PopoverTitle>
                                    <PopoverClose aria-label={`Close gate details for ${run.id}`}>
                                      ×
                                    </PopoverClose>
                                  </div>
                                  <div className="sbx-ui-card-meta">
                                    <div className="sbx-ui-card-row">
                                      <span>Target</span>
                                      <span className="mono">{repoLabel}</span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>New / Resolved</span>
                                      <span className="mono">
                                        +{run.new_findings} / -{run.resolved_findings}
                                      </span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>Secrets detected</span>
                                      <span className="mono">{run.secret_count}</span>
                                    </div>
                                  </div>
                                  <div className="sbx-m2b-popover-actions">
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      onClick={() =>
                                        onJumpToScans?.({ tab: 'runs', scanner: run.scanner })
                                      }
                                    >
                                      Scan Runs
                                    </button>
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      onClick={() =>
                                        onPivotExplorer(
                                          `findings | where scanner == "${escapeSiqlString(run.scanner)}" | sort by last_seen_ts desc | limit 200`
                                        )
                                      }
                                    >
                                      Explorer SiQL
                                    </button>
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      onClick={() =>
                                        pivotToPosture(
                                          run.service ? { asset: run.service } : { focus: 'drift' }
                                        )
                                      }
                                    >
                                      Posture
                                    </button>
                                  </div>
                                </PopoverContent>
                              </Popover>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div
                  style={{
                    padding: '16px 12px',
                    color: 'var(--text-muted)',
                    fontSize: 12,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 12,
                    flex: 1,
                  }}
                >
                  <span>
                    {scannerEntries.length > 0
                      ? 'Open findings reconciled; no recent CI gate runs in window.'
                      : 'No CI scan reports ingested yet.'}
                  </span>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() =>
                      onJumpToScans?.({ tab: scannerEntries.length > 0 ? 'runs' : 'ci' })
                    }
                  >
                    {scannerEntries.length > 0 ? 'Scan runs' : 'CI setup'}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Band 3: MITRE Tactic Strip (loads independently, reserves stable height) */}
      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={mitreLoading && mitre !== null ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <h2 className="sbx-panel-title">MITRE ATT&amp;CK tactics</h2>
            {mitreLoading && <SectionSpinner label="Loading" />}
            {mitre && tactics.length > 0 && (
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                {coveredTactics}/{tactics.length} tactics, {coveredTechniques}/{totalTechniques}{' '}
                techniques
              </span>
            )}
          </div>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => onJumpToSiem({ tab: 'mitre' })}
          >
            Coverage matrix
          </button>
        </div>
        <div
          className="sbx-panel-body"
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(156px, 100%), 1fr))',
            gap: 8,
            minHeight: 96,
          }}
        >
          {mitre === null && mitreLoading ? (
            Array.from({ length: 14 }, (_, idx) => (
              <SkeletonBar key={idx} width="100%" height={67} radius={5} />
            ))
          ) : tactics.length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>
              No MITRE tactics loaded.
            </div>
          ) : (
            tactics.map((tactic, idx) => {
              const rules = tactic.techniques.reduce((acc, t) => acc + t.rule_count, 0);
              const active = tactic.techniques.reduce((acc, t) => acc + t.active_signals, 0);
              const coveredTechs = tactic.techniques.filter((t) => t.rule_count > 0).length;
              const topTechs = [...tactic.techniques]
                .sort((a, b) => b.active_signals - a.active_signals || b.rule_count - a.rule_count)
                .slice(0, 4);
              const firstTechId = topTechs[0]?.id ?? tactic.techniques[0]?.id;

              return (
                <div key={tactic.id} className="sbx-m2b-mitre-tile">
                  <HoverCard delay={250} closeDelay={110}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          data-testid={`overview-tactic-${tactic.id}`}
                          className="sbx-mitre-cell sbx-m2b-mitre-btn sbx-fade-in"
                          aria-label={`${tactic.id} ${active > 0 ? `${formatCompactCount(active)} active ` : ''}${tactic.name} ${formatCompactCount(rules)} ${rules === 1 ? 'rule' : 'rules'} ${coveredTechs}/${tactic.techniques.length} tech (${formatNumber(rules, 0)} rules, ${coveredTechs} of ${tactic.techniques.length} techniques, ${formatNumber(active, 0)} active signals)`}
                          {...mitreRoving.getItemProps<HTMLButtonElement>(tactic.id, {
                            preferred: idx === 0,
                            props: {
                              style: {
                                minWidth: 0,
                                background:
                                  active > 0 ? 'rgba(244, 63, 94, 0.1)' : 'var(--bg-canvas)',
                                borderColor:
                                  active > 0
                                    ? 'rgba(244, 63, 94, 0.42)'
                                    : 'var(--border-hairline)',
                              },
                              onClick: () => {
                                mitreRoving.remember(tactic.id);
                                recordAgentTelemetry({
                                  kind: 'action',
                                  name: 'overview_mitre_tile_click',
                                  detail: { tacticId: tactic.id, active, rules },
                                });
                                onJumpToSiem({
                                  tab: 'mitre',
                                  technique: firstTechId,
                                });
                              },
                            },
                          })}
                        >
                          <div
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              gap: 6,
                              minHeight: 18,
                            }}
                          >
                            <span
                              className="mono"
                              style={{ fontSize: 10.5, color: 'var(--text-muted)', flexShrink: 0 }}
                            >
                              {tactic.id}
                            </span>
                            {active > 0 && (
                              <span className="sbx-badge sbx-badge-critical" style={{ flexShrink: 0 }}>
                                {formatCompactCount(active)} active
                              </span>
                            )}
                          </div>
                          <div
                            style={{
                              fontWeight: 600,
                              fontSize: 12,
                              margin: '2px 0 4px',
                              whiteSpace: 'nowrap',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                            }}
                          >
                            {tactic.name}
                          </div>
                          <div
                            className="mono"
                            style={{
                              fontSize: 10.5,
                              color: 'var(--text-muted)',
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              gap: 6,
                            }}
                          >
                            <span
                              style={{
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {formatCompactCount(rules)} {rules === 1 ? 'rule' : 'rules'}
                            </span>
                            <span style={{ flexShrink: 0 }}>
                              {coveredTechs}/{tactic.techniques.length} tech
                            </span>
                          </div>
                        </button>
                      }
                    />
                    <HoverCardContent side="bottom" align="start" className="sbx-m2b-popover-wide">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">
                          {tactic.id} · {tactic.name}
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Covered rules</span>
                          <span className="mono">{formatNumber(rules, 0)}</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Techniques covered</span>
                          <span className="mono">
                            {coveredTechs} / {tactic.techniques.length}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Recent active hits</span>
                          <span className="mono">{formatNumber(active, 0)}</span>
                        </div>
                        {topTechs.length > 0 && (
                          <div
                            style={{
                              marginTop: 4,
                              paddingTop: 4,
                              borderTop: '1px solid var(--border-hairline)',
                              display: 'flex',
                              flexDirection: 'column',
                              gap: 3,
                            }}
                          >
                            {topTechs.map((tech) => (
                              <div key={tech.id} className="sbx-ui-card-row" style={{ fontSize: 11 }}>
                                <span
                                  style={{
                                    overflow: 'hidden',
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap',
                                  }}
                                >
                                  {tech.id} {tech.name}
                                </span>
                                <span className="mono" style={{ flexShrink: 0 }}>
                                  {tech.rule_count}r / {tech.active_signals}h
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </HoverCardContent>
                  </HoverCard>

                  <Menu>
                    <MenuTrigger
                      stopPropagation
                      className="sbx-m2b-icon-btn sbx-m2b-mitre-menu-btn"
                      aria-label={`Quick pivots for ${tactic.id} ${tactic.name}`}
                    >
                      <IconMoreHorizontal size={12} />
                    </MenuTrigger>
                    <MenuContent align="end" sideOffset={4} stopPropagation>
                      <MenuGroup>
                        <MenuGroupLabel>{tactic.id} Pivots</MenuGroupLabel>
                        <MenuItem
                          onSelect={() => {
                            recordAgentTelemetry({
                              kind: 'action',
                              name: 'overview_mitre_pivot_siem',
                              detail: { tacticId: tactic.id },
                            });
                            onJumpToSiem({ tab: 'mitre', technique: firstTechId });
                          }}
                        >
                          Pivot to SIEM Matrix
                        </MenuItem>
                        <MenuItem
                          onSelect={() =>
                            onJumpToSiem({
                              tab: 'signals',
                              technique: firstTechId,
                            })
                          }
                        >
                          Pivot to SIEM Signals
                        </MenuItem>
                        <MenuItem
                          onSelect={() =>
                            onPivotExplorer(
                              `signals | where mitre_tactics == "${escapeSiqlString(tactic.id)}" | sort by timestamp desc | limit 200`
                            )
                          }
                        >
                          Pivot to Explorer SiQL
                        </MenuItem>
                        <MenuItem onSelect={() => pivotToPosture({ focus: 'stories' })}>
                          Pivot to Posture
                        </MenuItem>
                      </MenuGroup>
                      {topTechs.length > 0 && (
                        <>
                          <MenuSeparator />
                          <MenuGroup>
                            <MenuGroupLabel>Top Techniques</MenuGroupLabel>
                            {topTechs.slice(0, 3).map((tech) => (
                              <MenuItem
                                key={tech.id}
                                onSelect={() =>
                                  onJumpToSiem({ tab: 'mitre', technique: tech.id })
                                }
                              >
                                {tech.id} ({tech.rule_count}r / {tech.active_signals}h)
                              </MenuItem>
                            ))}
                          </MenuGroup>
                        </>
                      )}
                    </MenuContent>
                  </Menu>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Band 4: Risky Entities & Service Health (Sortable & Selectable DataGrids) */}
      <div className="sbx-two-col sbx-two-col-dense">
        <div
          className="sbx-panel sbx-section-dim"
          data-refreshing={entitiesLoading && entities !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <h2 className="sbx-panel-title">Risky entities</h2>
              {entitiesLoading && <SectionSpinner label="Loading" />}
            </div>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToSiem({ tab: 'entities' })}
            >
              Entity risk
            </button>
          </div>

          {entitySelection.selected.length > 0 && (
            <div className="sbx-m2b-bulk-bar">
              <span className="mono">{entitySelection.selected.length} selected</span>
              <div className="sbx-pill-row">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-compact"
                  onClick={() => {
                    const ids = entitySelection.selected
                      .map((k) => k.split(':').slice(1).join(':'))
                      .filter(Boolean);
                    if (ids.length === 0) return;
                    recordAgentTelemetry({
                      kind: 'action',
                      name: 'overview_entities_bulk_explorer',
                      detail: { count: ids.length },
                    });
                    onPivotExplorer(
                      `signals | search "${escapeSiqlString(ids[0])}" | sort by timestamp desc | limit 200`
                    );
                  }}
                >
                  Explorer SiQL
                </button>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-compact"
                  onClick={() => entitySelection.setSelected([])}
                >
                  Clear
                </button>
              </div>
            </div>
          )}

          <div className="sbx-m2b-grid-wrap sbx-scroll-x" style={{ minHeight: 248 }}>
            {entities === null && entitiesLoading ? (
              <div className="sbx-table-wrap sbx-table-scroll-sm">
                <table className="sbx-table sbx-table-compact">
                  <tbody>
                    <TableSkeleton columns={6} rows={6} />
                  </tbody>
                </table>
              </div>
            ) : (
              <DataGrid
                className="sbx-m2b-grid sbx-m2b-grid-entities"
                aria-label="Risky entities"
                multiple
                value={entitySelection.selected}
                onValueChange={(next, details) => {
                  entitySelection.setSelected(next);
                  recordAgentTelemetry({
                    kind: 'action',
                    name: 'overview_entities_select',
                    detail: { count: next.length, reason: details.reason },
                  });
                }}
                sortKey={entitySort.key}
                sortDir={entitySort.direction}
                onSortChange={(sort) => {
                  setEntitySort(sort);
                  recordAgentTelemetry({
                    kind: 'action',
                    name: 'overview_entities_sort',
                    detail: sort,
                  });
                }}
              >
                <DataGridHeader>
                  <DataGridHeaderRow>
                    <DataGridColumn value="select" aria-label="Select all entities">
                      <button
                        type="button"
                        role="checkbox"
                        data-slot="data-grid-checkbox"
                        className="sbx-ui-data-grid-checkbox"
                        aria-label="Toggle all risky entities"
                        aria-checked={
                          sortedEntities.length > 0 &&
                          entitySelection.selected.length === sortedEntities.length
                            ? 'true'
                            : entitySelection.selected.length > 0
                            ? 'mixed'
                            : 'false'
                        }
                        data-checked={
                          sortedEntities.length > 0 &&
                          entitySelection.selected.length === sortedEntities.length
                            ? ''
                            : undefined
                        }
                        onClick={(e) => {
                          e.stopPropagation();
                          entitySelection.toggleAll();
                        }}
                      >
                        {sortedEntities.length > 0 &&
                        entitySelection.selected.length === sortedEntities.length ? (
                          <IconCheck size={11} />
                        ) : null}
                      </button>
                    </DataGridColumn>
                    <DataGridColumn value="entity_id" sortable>
                      Entity {sortIconFor(entitySort.key, entitySort.direction, 'entity_id')}
                    </DataGridColumn>
                    <DataGridColumn value="score" sortable>
                      Score {sortIconFor(entitySort.key, entitySort.direction, 'score')}
                    </DataGridColumn>
                    <DataGridColumn value="signal_count" sortable>
                      Sig {sortIconFor(entitySort.key, entitySort.direction, 'signal_count')}
                    </DataGridColumn>
                    <DataGridColumn value="last_seen_ts" sortable>
                      Seen {sortIconFor(entitySort.key, entitySort.direction, 'last_seen_ts')}
                    </DataGridColumn>
                    <DataGridColumn value="rule" sortable>
                      Rule {sortIconFor(entitySort.key, entitySort.direction, 'rule')}
                    </DataGridColumn>
                    <DataGridColumn value="actions" aria-label="Entity actions" />
                  </DataGridHeaderRow>
                </DataGridHeader>
                <DataGridBody>
                  {sortedEntities.length === 0 ? (
                    <DataGridEmpty>No elevated-risk entities.</DataGridEmpty>
                  ) : (
                    sortedEntities.map((ent) => {
                      const rowKey = `${ent.entity_type}:${ent.entity_id}`;
                      const rules = ent.recent_rules ?? [];
                      const primaryRule = rules[0];
                      const extraRuleCount = Math.max(0, rules.length - 1);
                      const riskTier =
                        ent.score >= 75 ? 'Critical' : ent.score >= 45 ? 'High' : 'Elevated';

                      return (
                        <DataGridRow key={rowKey} value={rowKey} className="sbx-fade-in">
                          <DataGridCell>
                            <DataGridCheckbox
                              value={rowKey}
                              aria-label={`Select entity ${ent.entity_type} ${ent.entity_id}`}
                            >
                              {entitySelection.isSelected(rowKey) ? <IconCheck size={11} /> : null}
                            </DataGridCheckbox>
                          </DataGridCell>
                          <DataGridCell>
                            <HoverCard delay={240} closeDelay={100}>
                              <HoverCardTrigger
                                render={
                                  <button
                                    type="button"
                                    className="sbx-m2b-inline-btn"
                                    style={{ maxWidth: '100%' }}
                                    aria-label={`Entity ${ent.entity_type} ${ent.entity_id}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onJumpToSiem({
                                        tab: 'signals',
                                        filter: `entity_id == "${escapeSiqlString(ent.entity_id)}"`,
                                      });
                                    }}
                                  >
                                    <span className="sbx-badge sbx-badge-low" style={{ marginRight: 3 }}>
                                      {ent.entity_type}
                                    </span>{' '}
                                    <span
                                      className="mono"
                                      style={{
                                        fontWeight: 500,
                                        overflow: 'hidden',
                                        textOverflow: 'ellipsis',
                                      }}
                                    >
                                      {ent.entity_id}
                                    </span>
                                  </button>
                                }
                              />
                              <HoverCardContent side="bottom" align="start" stopPropagation>
                                <HoverCardArrow />
                                <div className="sbx-ui-card-meta">
                                  <div className="sbx-ui-card-title">
                                    {ent.entity_type}:{ent.entity_id}
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Risk score ({riskTier})</span>
                                    <span className="mono">{ent.score.toFixed(1)} / 100</span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Matched signals</span>
                                    <span className="mono">{formatNumber(ent.signal_count, 0)}</span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Last seen</span>
                                    <span className="mono">{formatNsTimestamp(ent.last_seen_ts)}</span>
                                  </div>
                                  {rules.length > 0 && (
                                    <div className="sbx-ui-card-row">
                                      <span>Recent rules</span>
                                      <span className="mono">{rules.slice(0, 2).map(formatCompactRuleLabel).join(', ')}</span>
                                    </div>
                                  )}
                                </div>
                              </HoverCardContent>
                            </HoverCard>
                          </DataGridCell>
                          <DataGridCell className="mono">
                            <Popover>
                              <PopoverTrigger
                                stopPropagation
                                render={
                                  <button
                                    type="button"
                                    className="sbx-m2b-inline-btn"
                                    aria-label={`${ent.score.toFixed(1)} — Risk drivers for ${ent.entity_type} ${ent.entity_id}`}
                                  >
                                    <span
                                      style={{
                                        color:
                                          ent.score >= 75
                                            ? 'var(--sev-critical-text)'
                                            : ent.score >= 45
                                            ? 'var(--sev-high)'
                                            : 'var(--accent-cyan)',
                                        fontWeight: 600,
                                      }}
                                    >
                                      {ent.score.toFixed(1)}
                                    </span>
                                    <div className="sbx-progress-track" style={{ width: 22 }}>
                                      <div
                                        className="sbx-progress-fill"
                                        style={{
                                          width: `${Math.min(100, ent.score)}%`,
                                          background:
                                            ent.score >= 75
                                              ? 'var(--sev-critical)'
                                              : 'var(--sev-high)',
                                        }}
                                      />
                                    </div>
                                  </button>
                                }
                              />
                              <PopoverContent
                                side="bottom"
                                align="start"
                                className="sbx-m2b-popover-wide"
                                stopPropagation
                              >
                                <PopoverArrow />
                                <div className="sbx-topbar-popover-head">
                                  <PopoverTitle>Entity Risk Drivers</PopoverTitle>
                                  <PopoverClose aria-label={`Close risk drivers for ${ent.entity_id}`}>
                                    ×
                                  </PopoverClose>
                                </div>
                                <div className="sbx-ui-card-meta">
                                  <div className="sbx-ui-card-row">
                                    <span>Entity</span>
                                    <span className="mono">{rowKey}</span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Score ({riskTier})</span>
                                    <span className="mono">{ent.score.toFixed(1)} / 100</span>
                                  </div>
                                  <Meter
                                    value={Math.min(100, ent.score)}
                                    min={0}
                                    max={100}
                                    aria-label={`Risk score meter for ${ent.entity_id}`}
                                    className={
                                      ent.score >= 75
                                        ? 'sbx-m2b-meter-critical'
                                        : 'sbx-m2b-meter-warn'
                                    }
                                  >
                                    <MeterTrack className="sbx-progress-track">
                                      <MeterIndicator className="sbx-progress-fill" />
                                    </MeterTrack>
                                  </Meter>
                                  <div className="sbx-ui-card-row">
                                    <span>Signal volume</span>
                                    <span className="mono">{formatNumber(ent.signal_count, 0)} signals</span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Triggering rules ({rules.length})</span>
                                    <span className="mono">
                                      {rules.length > 0
                                        ? rules.slice(0, 3).map(formatCompactRuleLabel).join(', ')
                                        : 'None'}
                                    </span>
                                  </div>
                                </div>
                                <div className="sbx-m2b-popover-actions">
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() =>
                                      onJumpToSiem({
                                        tab: 'signals',
                                        filter: `entity_id == "${escapeSiqlString(ent.entity_id)}"`,
                                      })
                                    }
                                  >
                                    SIEM Signals
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() =>
                                      onPivotExplorer(
                                        `logs | search "${escapeSiqlString(ent.entity_id)}" | sort by timestamp desc | limit 200`
                                      )
                                    }
                                  >
                                    Explorer Logs
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() => pivotToPosture({ asset: ent.entity_id })}
                                  >
                                    Posture
                                  </button>
                                </div>
                              </PopoverContent>
                            </Popover>
                          </DataGridCell>
                          <DataGridCell className="mono">
                            {formatCompactCount(ent.signal_count)}
                          </DataGridCell>
                          <DataGridCell className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                            <HoverCard delay={240} closeDelay={100}>
                              <HoverCardTrigger
                                render={
                                  <button
                                    type="button"
                                    className="sbx-m2b-inline-btn"
                                    aria-label={`${formatRelativeAge(ent.last_seen_ts)} — Last seen for ${ent.entity_type} ${ent.entity_id} (${formatNsTimestamp(ent.last_seen_ts)})`}
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    {formatRelativeAge(ent.last_seen_ts)}
                                  </button>
                                }
                              />
                              <HoverCardContent side="bottom" align="center" stopPropagation>
                                <HoverCardArrow />
                                <div className="sbx-ui-card-meta">
                                  <div className="sbx-ui-card-title">Last Activity</div>
                                  <div className="sbx-ui-card-row">
                                    <span>Timestamp</span>
                                    <span className="mono">{formatNsTimestamp(ent.last_seen_ts)}</span>
                                  </div>
                                </div>
                              </HoverCardContent>
                            </HoverCard>
                          </DataGridCell>
                          <DataGridCell>
                            {primaryRule ? (
                              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4, maxWidth: '100%', minWidth: 0 }}>
                                <HoverCard delay={240} closeDelay={100}>
                                  <HoverCardTrigger
                                    render={
                                      <button
                                        type="button"
                                        className="sbx-badge sbx-badge-high"
                                        aria-label={`${formatCompactRuleLabel(primaryRule)} — rule ${primaryRule} for ${ent.entity_id}`}
                                        style={{
                                          maxWidth: '100%',
                                          overflow: 'hidden',
                                          textOverflow: 'ellipsis',
                                          whiteSpace: 'nowrap',
                                          display: 'inline-block',
                                          verticalAlign: 'middle',
                                        }}
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          onJumpToSiem({ tab: 'rules', ruleId: primaryRule });
                                        }}
                                      >
                                        {formatCompactRuleLabel(primaryRule)}
                                      </button>
                                    }
                                  />
                                  <HoverCardContent side="bottom" align="start" stopPropagation>
                                    <HoverCardArrow />
                                    <div className="sbx-ui-card-meta">
                                      <div className="sbx-ui-card-title">{primaryRule}</div>
                                      <div className="sbx-ui-card-row">
                                        <span>Triggered rules</span>
                                        <span className="mono">{rules.length}</span>
                                      </div>
                                      <div className="sbx-m2b-card-note">
                                        Click to open rule definition in SIEM Rule Studio.
                                      </div>
                                    </div>
                                  </HoverCardContent>
                                </HoverCard>
                                {extraRuleCount > 0 && (
                                  <Popover>
                                    <PopoverTrigger
                                      stopPropagation
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-badge sbx-badge-low"
                                          aria-label={`+${extraRuleCount} — Show ${extraRuleCount} additional rules for ${ent.entity_id}`}
                                        >
                                          +{extraRuleCount}
                                        </button>
                                      }
                                    />
                                    <PopoverContent side="bottom" align="end" stopPropagation>
                                      <PopoverArrow />
                                      <PopoverTitle>Triggered Rules ({rules.length})</PopoverTitle>
                                      <div className="sbx-ui-card-meta" style={{ marginTop: 6 }}>
                                        {rules.map((r) => (
                                          <button
                                            key={r}
                                            type="button"
                                            className="sbx-link-btn"
                                            style={{ fontSize: 11.5 }}
                                            onClick={() => onJumpToSiem({ tab: 'rules', ruleId: r })}
                                          >
                                            {r}
                                          </button>
                                        ))}
                                      </div>
                                    </PopoverContent>
                                  </Popover>
                                )}
                              </div>
                            ) : (
                              <span className="mono" style={{ color: 'var(--text-muted)' }}>
                                —
                              </span>
                            )}
                          </DataGridCell>
                          <DataGridCell style={{ textAlign: 'right' }}>
                            <div className="sbx-m2b-row-actions">
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-compact"
                                aria-label={`Signals for ${ent.entity_type} ${ent.entity_id}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onJumpToSiem({
                                    tab: 'signals',
                                    filter: `entity_id == "${escapeSiqlString(ent.entity_id)}"`,
                                  });
                                }}
                              >
                                <IconSiem size={11} /> Signals
                              </button>
                              <Menu>
                                <MenuTrigger
                                  stopPropagation
                                  className="sbx-m2b-icon-btn"
                                  aria-label={`Quick pivots for entity ${ent.entity_type} ${ent.entity_id}`}
                                >
                                  <IconMoreHorizontal size={12} />
                                </MenuTrigger>
                                <MenuContent align="end" sideOffset={4} stopPropagation>
                                  <MenuGroup>
                                    <MenuGroupLabel>{ent.entity_id} Pivots</MenuGroupLabel>
                                    <MenuItem
                                      onSelect={() =>
                                        onPivotExplorer(
                                          `logs | search "${escapeSiqlString(ent.entity_id)}" | sort by timestamp desc | limit 200`
                                        )
                                      }
                                    >
                                      Pivot to Explorer Logs SiQL
                                    </MenuItem>
                                    <MenuItem
                                      onSelect={() =>
                                        onPivotExplorer(
                                          `signals | where entity_id == "${escapeSiqlString(ent.entity_id)}" | sort by timestamp desc | limit 200`
                                        )
                                      }
                                    >
                                      Pivot to Explorer Signals SiQL
                                    </MenuItem>
                                    <MenuItem
                                      onSelect={() =>
                                        onJumpToSiem({
                                          tab: 'signals',
                                          filter: `entity_id == "${escapeSiqlString(ent.entity_id)}"`,
                                        })
                                      }
                                    >
                                      Pivot to SIEM Signals
                                    </MenuItem>
                                    <MenuItem onSelect={() => onJumpToSiem({ tab: 'entities' })}>
                                      Pivot to SIEM Entities
                                    </MenuItem>
                                    <MenuItem onSelect={() => pivotToPosture({ asset: ent.entity_id })}>
                                      Pivot to Posture
                                    </MenuItem>
                                  </MenuGroup>
                                </MenuContent>
                              </Menu>
                            </div>
                          </DataGridCell>
                        </DataGridRow>
                      );
                    })
                  )}
                </DataGridBody>
              </DataGrid>
            )}
          </div>
        </div>

        <div
          className="sbx-panel sbx-section-dim"
          data-refreshing={servicesLoading && services !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <h2 className="sbx-panel-title">Services</h2>
              {servicesLoading && <SectionSpinner label="Loading" />}
              {services && services.length > 0 && (
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  {healthyServices}/{services.length} error-free
                  {serviceEdges > 0 ? `, ${serviceEdges} edges` : ''}
                </span>
              )}
            </div>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToTraces(undefined, 'topology')}
            >
              Service map
            </button>
          </div>

          {serviceSelection.selected.length > 0 && (
            <div className="sbx-m2b-bulk-bar">
              <span className="mono">{serviceSelection.selected.length} selected</span>
              <div className="sbx-pill-row">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-compact"
                  onClick={() => {
                    const first = serviceSelection.selected[0];
                    if (!first) return;
                    onPivotExplorer(
                      `spans | where service == "${escapeSiqlString(first)}" | sort by timestamp desc | limit 200`
                    );
                  }}
                >
                  Spans SiQL
                </button>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-compact"
                  onClick={() => serviceSelection.setSelected([])}
                >
                  Clear
                </button>
              </div>
            </div>
          )}

          <div className="sbx-m2b-grid-wrap sbx-scroll-x" style={{ minHeight: 248 }}>
            {services === null && servicesLoading ? (
              <div className="sbx-table-wrap sbx-table-scroll-sm">
                <table className="sbx-table sbx-table-compact">
                  <tbody>
                    <TableSkeleton columns={7} rows={6} />
                  </tbody>
                </table>
              </div>
            ) : (
              <DataGrid
                className="sbx-m2b-grid sbx-m2b-grid-services"
                aria-label="Services RED metrics"
                multiple
                value={serviceSelection.selected}
                onValueChange={(next, details) => {
                  serviceSelection.setSelected(next);
                  recordAgentTelemetry({
                    kind: 'action',
                    name: 'overview_services_select',
                    detail: { count: next.length, reason: details.reason },
                  });
                }}
                sortKey={serviceSort.key}
                sortDir={serviceSort.direction}
                onSortChange={(sort) => {
                  setServiceSort(sort);
                  recordAgentTelemetry({
                    kind: 'action',
                    name: 'overview_services_sort',
                    detail: sort,
                  });
                }}
              >
                <DataGridHeader>
                  <DataGridHeaderRow>
                    <DataGridColumn value="select" aria-label="Select all services">
                      <button
                        type="button"
                        role="checkbox"
                        data-slot="data-grid-checkbox"
                        className="sbx-ui-data-grid-checkbox"
                        aria-label="Toggle all services"
                        aria-checked={
                          sortedServices.length > 0 &&
                          serviceSelection.selected.length === sortedServices.length
                            ? 'true'
                            : serviceSelection.selected.length > 0
                            ? 'mixed'
                            : 'false'
                        }
                        data-checked={
                          sortedServices.length > 0 &&
                          serviceSelection.selected.length === sortedServices.length
                            ? ''
                            : undefined
                        }
                        onClick={(e) => {
                          e.stopPropagation();
                          serviceSelection.toggleAll();
                        }}
                      >
                        {sortedServices.length > 0 &&
                        serviceSelection.selected.length === sortedServices.length ? (
                          <IconCheck size={11} />
                        ) : null}
                      </button>
                    </DataGridColumn>
                    <DataGridColumn value="service" sortable>
                      Service {sortIconFor(serviceSort.key, serviceSort.direction, 'service')}
                    </DataGridColumn>
                    <DataGridColumn value="requests" sortable>
                      Reqs {sortIconFor(serviceSort.key, serviceSort.direction, 'requests')}
                    </DataGridColumn>
                    <DataGridColumn value="error_rate" sortable>
                      Err % {sortIconFor(serviceSort.key, serviceSort.direction, 'error_rate')}
                    </DataGridColumn>
                    <DataGridColumn value="p50_ms" sortable>
                      p50 {sortIconFor(serviceSort.key, serviceSort.direction, 'p50_ms')}
                    </DataGridColumn>
                    <DataGridColumn value="p95_ms" sortable>
                      p95 {sortIconFor(serviceSort.key, serviceSort.direction, 'p95_ms')}
                    </DataGridColumn>
                    <DataGridColumn value="p99_ms" sortable>
                      p99 {sortIconFor(serviceSort.key, serviceSort.direction, 'p99_ms')}
                    </DataGridColumn>
                    <DataGridColumn value="actions" aria-label="Service actions" />
                  </DataGridHeaderRow>
                </DataGridHeader>
                <DataGridBody>
                  {sortedServices.length === 0 ? (
                    <DataGridEmpty>No span telemetry ingested yet.</DataGridEmpty>
                  ) : (
                    sortedServices.map((svc) => {
                      const errPct = svc.error_rate * 100;
                      const tailSpread =
                        svc.p99_ms !== undefined && svc.p50_ms !== undefined && svc.p50_ms > 0
                          ? `${(svc.p99_ms / svc.p50_ms).toFixed(1)}x`
                          : '—';

                      return (
                        <DataGridRow key={svc.service} value={svc.service} className="sbx-fade-in">
                          <DataGridCell>
                            <DataGridCheckbox
                              value={svc.service}
                              aria-label={`Select service ${svc.service}`}
                            >
                              {serviceSelection.isSelected(svc.service) ? <IconCheck size={11} /> : null}
                            </DataGridCheckbox>
                          </DataGridCell>
                          <DataGridCell className="mono" style={{ fontWeight: 500 }}>
                            <HoverCard delay={240} closeDelay={100}>
                              <HoverCardTrigger
                                render={
                                  <button
                                    type="button"
                                    className="sbx-m2b-inline-btn"
                                    style={{ maxWidth: '100%' }}
                                    aria-label={`Service ${svc.service}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onJumpToTraces(svc.service, 'waterfall');
                                    }}
                                  >
                                    <span
                                      style={{
                                        overflow: 'hidden',
                                        textOverflow: 'ellipsis',
                                        whiteSpace: 'nowrap',
                                      }}
                                    >
                                      {svc.service}
                                    </span>
                                  </button>
                                }
                              />
                              <HoverCardContent side="bottom" align="start" stopPropagation>
                                <HoverCardArrow />
                                <div className="sbx-ui-card-meta">
                                  <div className="sbx-ui-card-title">{svc.service} (RED)</div>
                                  <div className="sbx-ui-card-row">
                                    <span>Rate</span>
                                    <span className="mono">{formatNumber(svc.requests, 0)} reqs</span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Errors</span>
                                    <span className="mono">
                                      {formatNumber(svc.errors, 0)} ({errPct.toFixed(2)}%)
                                    </span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>p50 / p95 / p99</span>
                                    <span className="mono">
                                      {svc.p50_ms !== undefined ? formatDurationMs(svc.p50_ms) : '—'} /{' '}
                                      {formatDurationMs(svc.p95_ms)} /{' '}
                                      {svc.p99_ms !== undefined ? formatDurationMs(svc.p99_ms) : '—'}
                                    </span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Tail ratio (p99/p50)</span>
                                    <span className="mono">{tailSpread}</span>
                                  </div>
                                </div>
                              </HoverCardContent>
                            </HoverCard>
                          </DataGridCell>
                          <DataGridCell className="mono">{formatCompactCount(svc.requests)}</DataGridCell>
                          <DataGridCell>
                            <span
                              className={`sbx-badge ${
                                errPct >= 2
                                  ? 'sbx-badge-critical'
                                  : errPct > 0
                                  ? 'sbx-badge-high'
                                  : 'sbx-badge-ok'
                              }`}
                            >
                              {errPct >= 10 ? errPct.toFixed(1) : errPct.toFixed(2)}%
                            </span>
                          </DataGridCell>
                          <DataGridCell className="mono">
                            {svc.p50_ms !== undefined ? formatDurationMs(svc.p50_ms) : '—'}
                          </DataGridCell>
                          <DataGridCell className="mono">
                            <Popover>
                              <PopoverTrigger
                                stopPropagation
                                render={
                                  <button
                                    type="button"
                                    className="sbx-m2b-inline-btn sbx-m2b-hint-dotted"
                                    aria-label={`${formatDurationMs(svc.p95_ms)} — RED latency breakdown for ${svc.service}`}
                                  >
                                    {formatDurationMs(svc.p95_ms)}
                                  </button>
                                }
                              />
                              <PopoverContent
                                side="bottom"
                                align="end"
                                className="sbx-m2b-popover-wide"
                                stopPropagation
                              >
                                <PopoverArrow />
                                <div className="sbx-topbar-popover-head">
                                  <PopoverTitle>{svc.service} · RED Latency</PopoverTitle>
                                  <PopoverClose aria-label={`Close RED breakdown for ${svc.service}`}>
                                    ×
                                  </PopoverClose>
                                </div>
                                <div className="sbx-ui-card-meta">
                                  <div className="sbx-ui-card-row">
                                    <span>p50 median</span>
                                    <span className="mono">
                                      {svc.p50_ms !== undefined ? formatDurationMs(svc.p50_ms) : '—'}
                                    </span>
                                  </div>
                                  <Meter
                                    value={svc.p50_ms ?? 0}
                                    min={0}
                                    max={maxServiceLatencyMs}
                                    aria-label={`${svc.service} p50 latency`}
                                  >
                                    <MeterTrack className="sbx-progress-track">
                                      <MeterIndicator className="sbx-progress-fill" />
                                    </MeterTrack>
                                  </Meter>
                                  <div className="sbx-ui-card-row">
                                    <span>p95 latency</span>
                                    <span className="mono">{formatDurationMs(svc.p95_ms)}</span>
                                  </div>
                                  <Meter
                                    value={svc.p95_ms}
                                    min={0}
                                    max={maxServiceLatencyMs}
                                    aria-label={`${svc.service} p95 latency`}
                                    className="sbx-m2b-meter-warn"
                                  >
                                    <MeterTrack className="sbx-progress-track">
                                      <MeterIndicator className="sbx-progress-fill" />
                                    </MeterTrack>
                                  </Meter>
                                  <div className="sbx-ui-card-row">
                                    <span>p99 tail</span>
                                    <span className="mono">
                                      {svc.p99_ms !== undefined ? formatDurationMs(svc.p99_ms) : '—'}
                                    </span>
                                  </div>
                                  <Meter
                                    value={svc.p99_ms ?? svc.p95_ms}
                                    min={0}
                                    max={maxServiceLatencyMs}
                                    aria-label={`${svc.service} p99 latency`}
                                    className="sbx-m2b-meter-critical"
                                  >
                                    <MeterTrack className="sbx-progress-track">
                                      <MeterIndicator className="sbx-progress-fill" />
                                    </MeterTrack>
                                  </Meter>
                                  <div className="sbx-ui-card-row">
                                    <span>Errors / Requests</span>
                                    <span className="mono">
                                      {formatNumber(svc.errors, 0)} / {formatNumber(svc.requests, 0)} (
                                      {errPct.toFixed(2)}%)
                                    </span>
                                  </div>
                                </div>
                                <div className="sbx-m2b-popover-actions">
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() => onJumpToTraces(svc.service, 'waterfall')}
                                  >
                                    Traces
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() =>
                                      onJumpToMetrics
                                        ? onJumpToMetrics('http.server.duration_ms')
                                        : onPivotExplorer(
                                            `metrics | where service == "${escapeSiqlString(svc.service)}" | limit 200`
                                          )
                                    }
                                  >
                                    Metrics
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() => pivotToPosture({ asset: svc.service })}
                                  >
                                    Posture
                                  </button>
                                </div>
                              </PopoverContent>
                            </Popover>
                          </DataGridCell>
                          <DataGridCell className="mono">
                            {svc.p99_ms !== undefined ? formatDurationMs(svc.p99_ms) : '—'}
                          </DataGridCell>
                          <DataGridCell style={{ textAlign: 'right' }}>
                            <div className="sbx-m2b-row-actions">
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-compact"
                                aria-label={`Traces for ${svc.service}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onJumpToTraces(svc.service, 'waterfall');
                                }}
                              >
                                <IconTraces size={11} /> Traces
                              </button>
                              <Menu>
                                <MenuTrigger
                                  stopPropagation
                                  className="sbx-m2b-icon-btn"
                                  aria-label={`Quick pivots for service ${svc.service}`}
                                >
                                  <IconMoreHorizontal size={12} />
                                </MenuTrigger>
                                <MenuContent align="end" sideOffset={4} stopPropagation>
                                  <MenuGroup>
                                    <MenuGroupLabel>{svc.service} Pivots</MenuGroupLabel>
                                    <MenuItem
                                      onSelect={() => onJumpToTraces(svc.service, 'waterfall')}
                                    >
                                      Pivot to Traces Waterfall
                                    </MenuItem>
                                    <MenuItem
                                      onSelect={() => onJumpToTraces(svc.service, 'topology')}
                                    >
                                      Pivot to Service Topology
                                    </MenuItem>
                                    <MenuItem
                                      onSelect={() =>
                                        onPivotExplorer(
                                          `logs | where service == "${escapeSiqlString(svc.service)}" | sort by timestamp desc | limit 200`
                                        )
                                      }
                                    >
                                      Pivot to Explorer Logs SiQL
                                    </MenuItem>
                                    <MenuItem
                                      onSelect={() =>
                                        onPivotExplorer(
                                          `spans | where service == "${escapeSiqlString(svc.service)}" | sort by timestamp desc | limit 200`
                                        )
                                      }
                                    >
                                      Pivot to Explorer Spans SiQL
                                    </MenuItem>
                                    <MenuItem
                                      onSelect={() =>
                                        onJumpToSiem({
                                          tab: 'signals',
                                          filter: `service == "${escapeSiqlString(svc.service)}"`,
                                        })
                                      }
                                    >
                                      Pivot to SIEM Signals
                                    </MenuItem>
                                    <MenuItem
                                      onSelect={() => pivotToPosture({ asset: svc.service })}
                                    >
                                      Pivot to Posture
                                    </MenuItem>
                                  </MenuGroup>
                                </MenuContent>
                              </Menu>
                            </div>
                          </DataGridCell>
                        </DataGridRow>
                      );
                    })
                  )}
                </DataGridBody>
              </DataGrid>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
