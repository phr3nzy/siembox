import { useCallback, useEffect, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type {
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
import { IconRefresh } from '../components/Icons';
import { SectionSpinner, SkeletonBar, TableSkeleton } from '../components/Skeleton';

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
}

const STREAM_LABELS: Record<string, string> = {
  logs: 'Logs',
  spans: 'Spans',
  metrics: 'Metrics',
};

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

  const [error, setError] = useState<string | null>(null);
  const reqGenRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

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
            onClick={loadSections}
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
              <button
                type="button"
                className="sbx-link-btn"
                style={{ fontSize: 11 }}
                title={`${formatNumber(posture.enabled_rules ?? posture.total_rules, 0)} of ${formatNumber(posture.total_rules, 0)} detection rules enabled`}
                onClick={() => onJumpToSiem({ tab: 'rules' })}
              >
                {formatCompactCount(posture.enabled_rules ?? posture.total_rules)} rules
              </button>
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
              <div
                className="sbx-kpi-hero-value sbx-fade-in"
                title={`${formatNumber(totalOpenSignals, 0)} active signals`}
                style={{
                  color:
                    (sevCounts.critical ?? 0) > 0
                      ? 'var(--sev-critical-text)'
                      : totalOpenSignals > 0
                      ? 'var(--sev-high)'
                      : 'var(--sev-ok)',
                }}
              >
                {formatCompactCount(totalOpenSignals)}
              </div>
              <div className="sbx-pill-row">
                {(['critical', 'high', 'medium', 'low'] as const).map((sev) => {
                  const count = sevCounts[sev] ?? 0;
                  return (
                    <button
                      key={sev}
                      type="button"
                      className={`sbx-badge sbx-badge-${severityRank(sev)}`}
                      title={`${formatNumber(count, 0)} ${sev} signals`}
                      onClick={() => onJumpToSiem({ tab: 'signals', severity: sev })}
                    >
                      {sev[0].toUpperCase()} {formatCompactCount(count)}
                    </button>
                  );
                })}
              </div>
              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <span
                  title={`${formatNumber(sigStatus.open ?? totalOpenSignals, 0)} open, ${formatNumber(triagingSignals, 0)} triaging, ${formatNumber(escalatedSignals, 0)} escalated, ${formatNumber(benignSignals, 0)} benign`}
                >
                  {formatCompactCount(triagingSignals)} triaging,{' '}
                  {formatCompactCount(escalatedSignals)} escalated
                </span>
                <span
                  title={`${formatNumber(posture?.correlation_keys ?? 0, 0)} active stateful correlation keys`}
                >
                  {formatCompactCount(posture?.correlation_keys ?? 0)} corr keys
                </span>
              </div>
            </>
          )}
        </div>

        {/* Cell 2: Ingest rate & durability buffer */}
        <div className="sbx-posture-cell" style={{ minHeight: 136 }}>
          <div className="sbx-kpi-head">
            <span className="sbx-kpi-label">Ingest rate</span>
            {(posture?.live_subscribers ?? 0) > 0 && (
              <span
                className="sbx-badge sbx-badge-ok"
                title={`${formatNumber(posture?.live_subscribers ?? 0, 0)} active WebSocket tail subscribers`}
              >
                {formatCompactCount(posture?.live_subscribers ?? 0)} tail
              </span>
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
              <div className="sbx-kpi-value sbx-fade-in">
                {posture ? formatNumber(posture.ingest_eps, 1) : '—'}{' '}
                <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>
                  EPS
                </span>
              </div>
              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <span>{posture ? `${formatBytes(posture.ingest_bytes_per_sec)}/s` : '—'}</span>
                <span
                  title={`Logs ${formatNumber(posture?.ingest_logs_eps ?? 0, 1)} EPS, Spans ${formatNumber(posture?.ingest_spans_eps ?? 0, 1)} EPS, Metrics ${formatNumber(posture?.ingest_metrics_eps ?? 0, 1)} EPS`}
                >
                  L {formatNumber(posture?.ingest_logs_eps ?? 0, 1)} / S{' '}
                  {formatNumber(posture?.ingest_spans_eps ?? 0, 1)} / M{' '}
                  {formatNumber(posture?.ingest_metrics_eps ?? 0, 1)}
                </span>
              </div>
              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <span title="Unflushed tenant WAL frames on disk">
                  WAL {formatBytes(posture?.wal_bytes ?? 0)}
                </span>
                <span
                  title={`${formatNumber(posture?.l0_buffered_rows ?? 0, 0)} unflushed rows (${formatBytes(posture?.l0_buffered_bytes ?? 0)}) queued in L0`}
                >
                  L0 {formatCompactCount(posture?.l0_buffered_rows ?? 0)} rows
                </span>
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
              <div className="sbx-kpi-value sbx-fade-in">
                {posture ? formatBytes(posture.storage_bytes) : '—'}{' '}
                <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>
                  / {posture ? formatBytes(posture.quota_bytes) : '—'}
                </span>
              </div>
              <div className="sbx-progress-track">
                <div className="sbx-progress-fill" style={{ width: `${quotaPct.toFixed(1)}%` }} />
              </div>
              <div
                className="sbx-kpi-sub mono"
                data-testid="overview-storage-compression"
                style={{ fontSize: 11 }}
              >
                <span
                  title={
                    posture?.storage_raw_bytes !== undefined
                      ? `${formatNumber(posture.storage_raw_bytes, 0)} B uncompressed telemetry`
                      : undefined
                  }
                >
                  Raw{' '}
                  {posture?.storage_raw_bytes !== undefined
                    ? formatBytes(posture.storage_raw_bytes)
                    : '—'}
                </span>
                {storageCompression?.isCompressing && storageCompression.savedPctText ? (
                  <span
                    className="sbx-badge sbx-badge-ok"
                    title={`${formatBytes(posture?.storage_raw_bytes)} uncompressed vs ${formatBytes(posture?.storage_bytes)} on disk (${formatBytes(storageCompression.savedBytes)} saved via Zstd Parquet)`}
                  >
                    {storageCompression.ratioText} ({storageCompression.savedPctText})
                  </span>
                ) : storageCompression ? (
                  <span
                    className="sbx-badge sbx-badge-low"
                    title={`${formatBytes(posture?.storage_raw_bytes)} uncompressed vs ${formatBytes(posture?.storage_bytes)} on disk (Parquet + Bloom sidecar header overhead on small L0 segments before L1 compaction)`}
                  >
                    {storageCompression.ratioText} ratio
                  </span>
                ) : (posture?.l0_buffered_rows ?? 0) > 0 ? (
                  <span
                    style={{ color: 'var(--text-muted)' }}
                    title={`${formatNumber(posture?.l0_buffered_rows ?? 0, 0)} rows buffered in L0 awaiting Parquet flush`}
                  >
                    L0 pending
                  </span>
                ) : (
                  <span style={{ color: 'var(--text-muted)' }}>Zstd Parquet</span>
                )}
              </div>
              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <span
                  title={
                    posture?.hot_ring_cap_bytes
                      ? `HotRing ${formatBytes(posture.hot_ring_bytes)} / ${formatBytes(posture.hot_ring_cap_bytes)} cap (${formatNumber(posture.hot_events ?? 0, 0)} warm events)`
                      : undefined
                  }
                >
                  HotRing {posture ? formatBytes(posture.hot_ring_bytes) : '—'}
                </span>
                <span
                  title={`${formatNumber(segCount, 0)} segments (${formatNumber(l0Segs, 0)} L0, ${formatNumber(l1Segs, 0)} L1 compacted), ${formatNumber(coldRows, 0)} cold rows`}
                >
                  {formatCompactCount(segCount)} segments
                  {l1Segs > 0 ? ` (${formatCompactCount(l1Segs)} L1)` : ''}
                </span>
              </div>
            </>
          )}
        </div>

        {/* Cell 4: Open cases & active topology footprint */}
        <div className="sbx-posture-cell" style={{ minHeight: 136 }}>
          <div className="sbx-kpi-head">
            <span className="sbx-kpi-label">Open cases</span>
            {posture?.tracked_entities !== undefined && (
              <button
                type="button"
                className="sbx-link-btn"
                style={{ fontSize: 11 }}
                title={`${formatNumber(posture.tracked_entities, 0)} entities tracked in risk engine`}
                onClick={() => onJumpToSiem({ tab: 'entities' })}
              >
                {formatCompactCount(posture.tracked_entities)} entities
              </button>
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
              <div className="sbx-kpi-value sbx-fade-in">
                {posture ? formatNumber(posture.open_cases, 0) : '—'}
              </div>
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
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <h2 className="sbx-panel-title">Telemetry streams</h2>
              {postureLoading && <SectionSpinner label="Loading" />}
            </div>
            {posture && (
              <span
                className="mono"
                style={{ fontSize: 11, color: 'var(--text-muted)' }}
                title={`${formatNumber(totalStoredRecords, 0)} total stored records, ${formatNumber(posture.metric_series ?? 0, 0)} active metric series across ${formatNumber(posture.metric_names ?? 0, 0)} metric names`}
              >
                {formatCompactCount(totalStoredRecords)} records,{' '}
                {formatCompactCount(posture.metric_series ?? 0)} series
              </span>
            )}
          </div>
          <div className="sbx-table-wrap sbx-table-scroll-sm" style={{ minHeight: 220 }}>
            <table className="sbx-table sbx-table-compact">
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
                    return (
                      <tr key={st.signal} className="sbx-fade-in">
                        <td style={{ fontWeight: 500 }}>
                          <span>{label}</span>
                          <span
                            className="mono"
                            style={{ marginLeft: 5, fontSize: 10.5, color: 'var(--text-muted)' }}
                            title={`${st.retention_days} day retention policy`}
                          >
                            {st.retention_days}d
                          </span>
                        </td>
                        <td
                          className="mono"
                          title={`${formatNumber(st.total_rows, 0)} total (${formatNumber(st.cold_rows, 0)} cold Parquet + ${formatNumber(st.l0_rows, 0)} unflushed L0, ${formatNumber(st.hot_rows, 0)} warm in HotRing)`}
                        >
                          {formatCompactCount(st.total_rows)}
                        </td>
                        <td
                          className="mono"
                          style={{ color: 'var(--text-secondary)' }}
                          title={`${formatNumber(st.ingest_eps ?? 0, 1)} events/sec (10s window)`}
                        >
                          {formatNumber(st.ingest_eps ?? 0, 1)}
                        </td>
                        <td
                          className="mono"
                          title={
                            l0Only
                              ? `${formatNumber(st.l0_rows, 0)} rows (${formatBytes(st.l0_raw_bytes ?? 0)} raw) buffered in L0 awaiting Parquet flush`
                              : `${formatNumber(st.raw_bytes, 0)} B uncompressed cold Parquet`
                          }
                        >
                          {l0Only ? (
                            <span style={{ color: 'var(--text-muted)' }}>pending</span>
                          ) : (
                            formatBytes(st.raw_bytes)
                          )}
                        </td>
                        <td
                          className="mono"
                          title={`${formatNumber(st.storage_bytes, 0)} B compressed on disk`}
                        >
                          {l0Only ? (
                            <span style={{ color: 'var(--text-muted)' }}>—</span>
                          ) : (
                            formatBytes(st.storage_bytes)
                          )}
                        </td>
                        <td>
                          {comp?.isCompressing ? (
                            <span
                              className="sbx-badge sbx-badge-ok"
                              title={
                                comp.savedPctText
                                  ? `${comp.savedPctText} (${formatBytes(comp.savedBytes)})`
                                  : undefined
                              }
                            >
                              {comp.ratioText}
                            </span>
                          ) : comp ? (
                            <span
                              className="sbx-badge sbx-badge-low"
                              title={`${formatBytes(st.raw_bytes)} raw vs ${formatBytes(st.storage_bytes)} on disk (Parquet + Bloom sidecar header overhead on small L0 segments before L1 compaction)`}
                            >
                              {comp.ratioText}
                            </span>
                          ) : (
                            <span className="mono" style={{ color: 'var(--text-muted)' }}>
                              —
                            </span>
                          )}
                        </td>
                        <td
                          className="mono"
                          title={`${formatNumber(st.segment_count, 0)} segments (${formatNumber(st.l0_segments, 0)} L0, ${formatNumber(st.l1_segments, 0)} L1 compacted)`}
                        >
                          {formatCompactCount(st.segment_count)}
                          {st.l1_segments > 0 && (
                            <span style={{ color: 'var(--text-muted)', fontSize: 10 }}>
                              /{formatCompactCount(st.l1_segments)}L1
                            </span>
                          )}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          {st.signal === 'spans' ? (
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-compact"
                              onClick={() => onJumpToTraces(undefined, 'waterfall')}
                            >
                              Traces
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
                              Metrics
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-compact"
                              onClick={() =>
                                onPivotExplorer('logs | sort by timestamp desc | limit 200')
                              }
                            >
                              Explorer
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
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
                  padding: '8px 11px',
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
                    <span
                      className="mono"
                      style={{ fontSize: 11.5, fontWeight: 600, marginRight: 2 }}
                      title={`${formatNumber(scans?.open_findings ?? 0, 0)} open CI security findings`}
                    >
                      {formatCompactCount(scans?.open_findings ?? 0)} open
                    </span>
                    {(
                      [
                        ['critical', scans?.critical_open ?? 0],
                        ['high', scans?.high_open ?? 0],
                        ['medium', scans?.medium_open ?? 0],
                        ['low', scans?.low_open ?? 0],
                      ] as const
                    ).map(([sev, cnt]) => (
                      <button
                        key={sev}
                        type="button"
                        className={`sbx-badge sbx-badge-${severityRank(sev)}`}
                        title={`${formatNumber(cnt, 0)} open ${sev} scan findings`}
                        onClick={() => onJumpToScans?.({ tab: 'findings', severity: sev })}
                      >
                        {sev[0].toUpperCase()} {formatCompactCount(cnt)}
                      </button>
                    ))}
                  </div>
                  <div className="sbx-pill-row">
                    {(scans?.runtime_exposed_count ?? 0) > 0 && (
                      <button
                        type="button"
                        className="sbx-badge sbx-badge-critical"
                        title="Open findings affecting services with active runtime traffic"
                        onClick={() => onJumpToScans?.({ tab: 'findings', runtime: true })}
                      >
                        {formatCompactCount(scans?.runtime_exposed_count ?? 0)} runtime
                      </button>
                    )}
                    {(scans?.secrets_open ?? 0) > 0 && (
                      <button
                        type="button"
                        className="sbx-badge sbx-badge-high"
                        title="Open leaked credentials or API tokens"
                        onClick={() => onJumpToScans?.({ tab: 'findings', category: 'secret' })}
                      >
                        {formatCompactCount(scans?.secrets_open ?? 0)}{' '}
                        {(scans?.secrets_open ?? 0) === 1 ? 'secret' : 'secrets'}
                      </button>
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
                        <button
                          key={scanner}
                          type="button"
                          className="sbx-badge sbx-badge-low"
                          title={`Filter open findings reported by ${scanner}`}
                          onClick={() => onJumpToScans?.({ tab: 'findings', scanner })}
                        >
                          {scanner} {formatCompactCount(cnt)}
                        </button>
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
                  <table className="sbx-table sbx-table-compact">
                    <thead>
                      <tr>
                        <th>Repo</th>
                        <th>Scanner</th>
                        <th>Findings</th>
                        <th>Gate</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scanRecentRuns.map((run) => (
                        <tr key={run.id} className="sbx-fade-in">
                          <td
                            className="mono"
                            style={{
                              fontSize: 11.5,
                              maxWidth: 190,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                            }}
                            title={`${run.repo || run.target || 'scan'}${run.commit_sha ? ` @ ${run.commit_sha}` : ''}`}
                          >
                            <span>{run.repo || run.target || 'scan'}</span>
                            {run.commit_sha && (
                              <span style={{ color: 'var(--text-muted)', marginLeft: 5 }}>
                                {run.commit_sha.slice(0, 7)}
                              </span>
                            )}
                          </td>
                          <td>
                            <button
                              type="button"
                              className="sbx-badge sbx-badge-low"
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
                            <button
                              type="button"
                              className={`sbx-badge ${
                                run.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                              }`}
                              title="Inspect CI scan run history"
                              onClick={() =>
                                onJumpToScans?.({ tab: 'runs', scanner: run.scanner })
                              }
                            >
                              {run.gate_failed ? 'FAILED' : 'PASS'}
                            </button>
                          </td>
                        </tr>
                      ))}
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
            tactics.map((tactic) => {
              const rules = tactic.techniques.reduce((acc, t) => acc + t.rule_count, 0);
              const active = tactic.techniques.reduce((acc, t) => acc + t.active_signals, 0);
              const coveredTechs = tactic.techniques.filter((t) => t.rule_count > 0).length;
              const rulesLabel = `${formatNumber(rules, 0)} ${rules === 1 ? 'rule' : 'rules'}`;
              const activeLabel = `${formatNumber(active, 0)} active ${active === 1 ? 'signal' : 'signals'}`;
              return (
                <button
                  key={tactic.id}
                  type="button"
                  data-testid={`overview-tactic-${tactic.id}`}
                  className="sbx-mitre-cell sbx-fade-in"
                  title={`${tactic.id} ${tactic.name}: ${rulesLabel}, ${coveredTechs}/${tactic.techniques.length} techniques, ${activeLabel}`}
                  onClick={() =>
                    onJumpToSiem({
                      tab: 'mitre',
                      technique: tactic.techniques[0]?.id,
                    })
                  }
                  style={{
                    margin: 0,
                    minWidth: 0,
                    background: active > 0 ? 'rgba(244, 63, 94, 0.1)' : 'var(--bg-canvas)',
                    borderColor:
                      active > 0 ? 'rgba(244, 63, 94, 0.42)' : 'var(--border-hairline)',
                  }}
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
                      <span
                        className="sbx-badge sbx-badge-critical"
                        style={{ flexShrink: 0 }}
                        title={activeLabel}
                      >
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
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {formatCompactCount(rules)} {rules === 1 ? 'rule' : 'rules'}
                    </span>
                    <span style={{ flexShrink: 0 }}>
                      {coveredTechs}/{tactic.techniques.length} tech
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Band 4: Risky Entities & Service Health (independent section queries) */}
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
          <div className="sbx-table-wrap sbx-table-scroll-sm" style={{ minHeight: 248 }}>
            <table className="sbx-table sbx-table-compact">
              <thead>
                <tr>
                  <th>Entity</th>
                  <th>Score</th>
                  <th>Sig</th>
                  <th>Seen</th>
                  <th>Rule</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {entities === null && entitiesLoading ? (
                  <TableSkeleton columns={6} rows={6} />
                ) : (entities ?? []).length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
                      style={{ color: 'var(--text-muted)', textAlign: 'center', padding: 24 }}
                    >
                      No elevated-risk entities.
                    </td>
                  </tr>
                ) : (
                  entities!.map((ent) => {
                    const rules = ent.recent_rules ?? [];
                    const primaryRule = rules[0];
                    const extraRuleCount = Math.max(0, rules.length - 1);
                    return (
                      <tr key={`${ent.entity_type}:${ent.entity_id}`} className="sbx-fade-in">
                        <td
                          style={{
                            maxWidth: 146,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                          title={`${ent.entity_type}:${ent.entity_id}`}
                        >
                          <span className="sbx-badge sbx-badge-low" style={{ marginRight: 5 }}>
                            {ent.entity_type}
                          </span>
                          <span className="mono" style={{ fontWeight: 500 }}>
                            {ent.entity_id}
                          </span>
                        </td>
                        <td className="mono">
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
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
                            <div className="sbx-progress-track" style={{ width: 24 }}>
                              <div
                                className="sbx-progress-fill"
                                style={{
                                  width: `${Math.min(100, ent.score)}%`,
                                  background:
                                    ent.score >= 75 ? 'var(--sev-critical)' : 'var(--sev-high)',
                                }}
                              />
                            </div>
                          </div>
                        </td>
                        <td className="mono" title={`${formatNumber(ent.signal_count, 0)} signals`}>
                          {formatCompactCount(ent.signal_count)}
                        </td>
                        <td
                          className="mono"
                          style={{ fontSize: 11, color: 'var(--text-secondary)' }}
                          title={formatNsTimestamp(ent.last_seen_ts)}
                        >
                          {formatRelativeAge(ent.last_seen_ts)}
                        </td>
                        <td>
                          {primaryRule ? (
                            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                              <button
                                type="button"
                                title={`Inspect rule ${primaryRule}`}
                                className="sbx-badge sbx-badge-high"
                                style={{
                                  maxWidth: 96,
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  display: 'inline-block',
                                  verticalAlign: 'middle',
                                }}
                                onClick={() =>
                                  onJumpToSiem({ tab: 'rules', ruleId: primaryRule })
                                }
                              >
                                {formatCompactRuleLabel(primaryRule)}
                              </button>
                              {extraRuleCount > 0 && (
                                <span
                                  className="sbx-badge sbx-badge-low"
                                  title={rules.join(', ')}
                                >
                                  +{extraRuleCount}
                                </span>
                              )}
                            </div>
                          ) : (
                            <span className="mono" style={{ color: 'var(--text-muted)' }}>
                              —
                            </span>
                          )}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', gap: 3 }}>
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-compact"
                              onClick={() =>
                                onJumpToSiem({
                                  tab: 'signals',
                                  filter: `entity_id == "${escapeSiqlString(ent.entity_id)}"`,
                                })
                              }
                            >
                              Signals
                            </button>
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-compact"
                              onClick={() =>
                                onPivotExplorer(
                                  `logs | search "${escapeSiqlString(ent.entity_id)}" | sort by timestamp desc | limit 200`
                                )
                              }
                            >
                              Logs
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
          <div className="sbx-table-wrap sbx-table-scroll-sm" style={{ minHeight: 248 }}>
            <table className="sbx-table sbx-table-compact">
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Reqs</th>
                  <th>Err %</th>
                  <th>p50</th>
                  <th>p95</th>
                  <th>p99</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {services === null && servicesLoading ? (
                  <TableSkeleton columns={7} rows={6} />
                ) : (services ?? []).length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      style={{ color: 'var(--text-muted)', textAlign: 'center', padding: 24 }}
                    >
                      No span telemetry ingested yet.
                    </td>
                  </tr>
                ) : (
                  services!.map((svc) => {
                    const errPct = svc.error_rate * 100;
                    return (
                      <tr key={svc.service} className="sbx-fade-in">
                        <td
                          className="mono"
                          style={{
                            fontWeight: 500,
                            maxWidth: 118,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                          title={svc.service}
                        >
                          {svc.service}
                        </td>
                        <td
                          className="mono"
                          title={`${formatNumber(svc.requests, 0)} requests (${formatNumber(svc.errors, 0)} errors)`}
                        >
                          {formatCompactCount(svc.requests)}
                        </td>
                        <td>
                          <span
                            className={`sbx-badge ${
                              errPct >= 2
                                ? 'sbx-badge-critical'
                                : errPct > 0
                                ? 'sbx-badge-high'
                                : 'sbx-badge-ok'
                            }`}
                            title={`${formatNumber(svc.errors, 0)} errors / ${formatNumber(svc.requests, 0)} requests (${errPct.toFixed(2)}%)`}
                          >
                            {errPct >= 10 ? errPct.toFixed(1) : errPct.toFixed(2)}%
                          </span>
                        </td>
                        <td className="mono">
                          {svc.p50_ms !== undefined ? formatDurationMs(svc.p50_ms) : '—'}
                        </td>
                        <td className="mono">{formatDurationMs(svc.p95_ms)}</td>
                        <td className="mono">
                          {svc.p99_ms !== undefined ? formatDurationMs(svc.p99_ms) : '—'}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', gap: 3 }}>
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-compact"
                              onClick={() => onJumpToTraces(svc.service, 'waterfall')}
                            >
                              Traces
                            </button>
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-compact"
                              onClick={() =>
                                onPivotExplorer(
                                  `logs | where service == "${escapeSiqlString(svc.service)}" | sort by timestamp desc | limit 200`
                                )
                              }
                            >
                              Logs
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
      </div>
    </div>
  );
}
