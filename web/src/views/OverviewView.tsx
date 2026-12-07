import { useCallback, useEffect, useRef, useState } from 'react';
import { Meter, MeterIndicator, MeterTrack } from '@ui-sdk/react/meter';
import type { SiemboxApiClient } from '../api/client';
import { recordAgentTelemetry, updateConsoleAgentContext } from '../agent/consoleAgent';
import { FocalStrip, ViewHeader } from '../components/shared';
import type {
  CommandFocus,
  EntityRisk,
  MITREResponse,
  OverviewResponse,
  ScanSummaryResponse,
  ScansTabId,
  ServiceRED,
  SiemTabId,
} from '../types';
import {
  formatBytes,
  formatCompactCount,
  formatCompressionRatio,
  formatNumber,
  severityRank,
} from '../utils/format';
import { OverviewEntitiesPanel } from './overview/OverviewEntitiesPanel';
import { OverviewMitrePanel } from './overview/OverviewMitrePanel';
import { OverviewScansPanel } from './overview/OverviewScansPanel';
import { OverviewServicesPanel } from './overview/OverviewServicesPanel';
import { OverviewStreamsPanel } from './overview/OverviewStreamsPanel';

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

export function OverviewView({
  api,
  onJumpToSiem,
  onJumpToTraces,
  onPivotExplorer,
  onJumpToMetrics,
  onJumpToScans,
  onJumpToPosture,
}: OverviewViewProps) {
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

  const quotaPct =
    posture && posture.quota_bytes > 0
      ? Math.min(100, (posture.storage_bytes / posture.quota_bytes) * 100)
      : 0;

  const storageCompression = formatCompressionRatio(
    posture?.storage_raw_bytes,
    posture?.storage_bytes
  );

  const segCount = posture?.segment_count ?? 0;
  const l1Segs = posture?.l1_segments ?? 0;

  const caseStatus = posture?.cases_by_status;
  const caseOpenNew = caseStatus ? (caseStatus.open ?? 0) : (posture?.open_cases ?? 0);
  const caseInvestigating = caseStatus?.investigating ?? 0;
  const caseResolved = (caseStatus?.resolved ?? 0) + (caseStatus?.false_positive ?? 0);

  const handleRefresh = () => {
    recordAgentTelemetry({ kind: 'action', name: 'overview_refresh' });
    loadSections();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
      <ViewHeader
        title="Overview"
        loading={anyLoading && posture === null}
        refreshing={anyLoading && posture !== null}
        onRefresh={handleRefresh}
      />

      {error && (
        <div className="sbx-toast" role="alert">
          {error}
        </div>
      )}

      <FocalStrip
        loading={posture === null && postureLoading}
        refreshing={postureLoading && posture !== null}
        primary={{
          id: 'signals',
          label: (
            <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, width: '100%' }}>
              <span>Open signals</span>
              {posture && (posture.total_rules ?? 0) > 0 && (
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
              )}
            </span>
          ),
          value: formatCompactCount(totalOpenSignals),
          tone:
            (sevCounts.critical ?? 0) > 0
              ? 'critical'
              : totalOpenSignals > 0
              ? 'high'
              : (posture?.enabled_rules ?? posture?.total_rules ?? 0) > 0
              ? 'ok'
              : 'default',
          ariaLabel: `${formatCompactCount(totalOpenSignals)} open signals (${formatNumber(totalOpenSignals, 0)})`,
          onClick: () => onJumpToSiem({ tab: 'signals' }),
          sub: (
            <div style={{ display: 'grid', gap: 6 }}>
              <div className="sbx-pill-row">
                {(['critical', 'high', 'medium', 'low'] as const).map((sev) => {
                  const count = sevCounts[sev] ?? 0;
                  return (
                    <button
                      key={sev}
                      type="button"
                      className={`sbx-badge sbx-badge-${severityRank(sev)}`}
                      aria-label={`${sev[0].toUpperCase()} ${formatCompactCount(count)} ${sev} signals`}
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
                  );
                })}
              </div>
              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <span>
                  {formatCompactCount(triagingSignals)} triaging,{' '}
                  {formatCompactCount(escalatedSignals)} escalated
                </span>
                <span>{formatCompactCount(posture?.correlation_keys ?? 0)} corr keys</span>
              </div>
            </div>
          ),
        }}
        cells={[
          {
            id: 'ingest',
            label: (
              <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, width: '100%' }}>
                <span>Ingest rate</span>
                {(posture?.live_subscribers ?? 0) > 0 && (
                  <button
                    type="button"
                    className="sbx-badge sbx-badge-ok"
                    aria-label={`${formatCompactCount(posture?.live_subscribers ?? 0)} tail subscribers`}
                    onClick={() => onPivotExplorer('logs | sort by timestamp desc | limit 200')}
                  >
                    {formatCompactCount(posture?.live_subscribers ?? 0)} tail
                  </button>
                )}
              </span>
            ),
            value: (
              <>
                <span>{posture ? formatNumber(posture.ingest_eps, 1) : '—'}</span>{' '}
                <span style={{ fontSize: 12, fontWeight: 400, color: 'var(--text-muted)' }}>EPS</span>
              </>
            ),
            sub: (
              <div style={{ display: 'grid', gap: 4 }}>
                <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                  <span>{posture ? `${formatBytes(posture.ingest_bytes_per_sec)}/s` : '—'}</span>
                  <span>
                    L {formatNumber(posture?.ingest_logs_eps ?? 0, 1)} / S{' '}
                    {formatNumber(posture?.ingest_spans_eps ?? 0, 1)} / M{' '}
                    {formatNumber(posture?.ingest_metrics_eps ?? 0, 1)}
                  </span>
                </div>
                <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                  <span>Buffer {formatBytes(posture?.wal_bytes ?? 0)}</span>
                  <span>Pending {formatCompactCount(posture?.l0_buffered_rows ?? 0)} rows</span>
                </div>
              </div>
            ),
          },
          {
            id: 'storage',
            label: (
              <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, width: '100%' }}>
                <span>Storage</span>
                {posture && posture.quota_bytes > 0 && (
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    {quotaPct.toFixed(1)}%
                  </span>
                )}
              </span>
            ),
            value: (
              <>
                <span>{posture ? formatBytes(posture.storage_bytes) : '—'}</span>{' '}
                <span style={{ fontSize: 12, fontWeight: 400, color: 'var(--text-muted)' }}>
                  / {posture ? formatBytes(posture.quota_bytes) : '—'}
                </span>
              </>
            ),
            sub: (
              <div style={{ display: 'grid', gap: 4 }}>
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
                  <span>
                    Raw{' '}
                    {posture?.storage_raw_bytes !== undefined
                      ? formatBytes(posture.storage_raw_bytes)
                      : '—'}
                  </span>
                  <span
                    className={
                      storageCompression?.isCompressing
                        ? 'sbx-badge sbx-badge-ok'
                        : storageCompression
                        ? 'sbx-badge sbx-badge-low'
                        : ''
                    }
                  >
                    {storageCompression?.isCompressing && storageCompression.savedPctText
                      ? `${storageCompression.ratioText} (${storageCompression.savedPctText})`
                      : storageCompression
                      ? `${storageCompression.ratioText} ratio`
                      : (posture?.l0_buffered_rows ?? 0) > 0
                      ? 'Pending flush'
                      : 'Compressed'}
                  </span>
                </div>
                <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                  <span>Memory {posture ? formatBytes(posture.hot_ring_bytes) : '—'}</span>
                  <span>
                    {formatCompactCount(segCount)} segments
                    {l1Segs > 0 ? ` (${formatCompactCount(l1Segs)} compacted)` : ''}
                  </span>
                </div>
              </div>
            ),
          },
          {
            id: 'cases',
            label: (
              <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, width: '100%' }}>
                <span>Open cases</span>
                {posture?.tracked_entities !== undefined && (
                  <button
                    type="button"
                    className="sbx-link-btn"
                    style={{ fontSize: 11 }}
                    onClick={() => onJumpToSiem({ tab: 'entities' })}
                  >
                    {formatCompactCount(posture.tracked_entities)} entities
                  </button>
                )}
              </span>
            ),
            value: posture ? formatNumber(posture.open_cases, 0) : '—',
            ariaLabel: `${posture ? formatNumber(posture.open_cases, 0) : '—'} open cases`,
            onClick: () => onJumpToSiem({ tab: 'cases' }),
            sub: (
              <div style={{ display: 'grid', gap: 4 }}>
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
              </div>
            ),
          },
        ]}
      />

      <div className="sbx-two-col">
        <OverviewStreamsPanel
          posture={posture}
          loading={postureLoading}
          onJumpToSiem={onJumpToSiem}
          onJumpToTraces={onJumpToTraces}
          onPivotExplorer={onPivotExplorer}
          onJumpToMetrics={onJumpToMetrics}
          onPivotPosture={pivotToPosture}
        />

        <OverviewScansPanel
          scans={scans}
          loading={scansLoading}
          onJumpToScans={onJumpToScans}
          onPivotExplorer={onPivotExplorer}
        />
      </div>

      <OverviewMitrePanel mitre={mitre} loading={mitreLoading} onJumpToSiem={onJumpToSiem} />

      <div className="sbx-two-col sbx-two-col-dense">
        <OverviewEntitiesPanel
          entities={entities}
          loading={entitiesLoading}
          onJumpToSiem={onJumpToSiem}
          onPivotExplorer={onPivotExplorer}
          onPivotPosture={pivotToPosture}
        />

        <OverviewServicesPanel
          services={services}
          serviceEdges={serviceEdges}
          loading={servicesLoading}
          onJumpToTraces={onJumpToTraces}
          onPivotExplorer={onPivotExplorer}
          onJumpToSiem={onJumpToSiem}
          onPivotPosture={pivotToPosture}
        />
      </div>
    </div>
  );
}
