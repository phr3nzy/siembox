import { useCallback, useEffect, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type {
  EntityRisk,
  MITREResponse,
  OverviewResponse,
  ServiceRED,
  SiemTabId,
} from '../types';
import {
  formatBytes,
  formatCompactCount,
  formatDurationMs,
  formatNumber,
  severityRank,
} from '../utils/format';
import { IconRefresh } from '../components/Icons';
import { SectionSpinner, SkeletonBar, TableSkeleton } from '../components/Skeleton';

interface OverviewViewProps {
  api: SiemboxApiClient;
  onJumpToSiem: (opts: { tab: SiemTabId; severity?: string; technique?: string }) => void;
  onJumpToTraces: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onPivotExplorer: (query: string) => void;
}

export function OverviewView({
  api,
  onJumpToSiem,
  onJumpToTraces,
  onPivotExplorer,
}: OverviewViewProps) {
  // Independent per-section state so fast sections render immediately without waiting on slower ones
  const [posture, setPosture] = useState<OverviewResponse | null>(null);
  const [postureLoading, setPostureLoading] = useState(true);

  const [mitre, setMitre] = useState<MITREResponse | null>(null);
  const [mitreLoading, setMitreLoading] = useState(true);

  const [entities, setEntities] = useState<EntityRisk[] | null>(null);
  const [entitiesLoading, setEntitiesLoading] = useState(true);

  const [services, setServices] = useState<ServiceRED[] | null>(null);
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
    setMitreLoading(true);
    setEntitiesLoading(true);
    setServicesLoading(true);

    const isStale = () => ctrl.signal.aborted || reqGenRef.current !== gen;

    // Fire all 4 sections independently (never blocking each other behind Promise.all)
    void api
      .getOverview({ section: 'entities', limit: 10, signal: ctrl.signal })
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
        if (!isStale()) setServices(res.services ?? []);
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
      .getMitre()
      .then((res) => {
        if (!isStale()) setMitre(res);
      })
      .catch(() => {
        if (!isStale()) setMitre((prev) => prev ?? { tactics: [] });
      })
      .finally(() => {
        if (!isStale()) setMitreLoading(false);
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

  const anyLoading = postureLoading || mitreLoading || entitiesLoading || servicesLoading;

  const sevCounts = posture?.signals_by_severity ?? {};
  const totalOpenSignals =
    (sevCounts.critical ?? 0) +
    (sevCounts.high ?? 0) +
    (sevCounts.medium ?? 0) +
    (sevCounts.low ?? 0);

  const quotaPct =
    posture && posture.quota_bytes > 0
      ? Math.min(100, (posture.storage_bytes / posture.quota_bytes) * 100)
      : 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <h1 style={{ margin: 0, fontSize: 16, fontWeight: 600, letterSpacing: '-0.015em' }}>
            Overview
          </h1>
          {anyLoading && posture !== null && <SectionSpinner label="Refreshing" />}
        </div>
        <button
          type="button"
          className="sbx-btn"
          onClick={loadSections}
          disabled={anyLoading}
        >
          <IconRefresh size={12} /> Refresh
        </button>
      </div>

      {error && (
        <div className="sbx-toast" role="alert">
          {error}
        </div>
      )}

      {/* Section 1: Asymmetric Focal Posture Strip */}
      <div
        className="sbx-posture-strip sbx-section-dim"
        data-refreshing={postureLoading && posture !== null ? 'true' : 'false'}
      >
        <div className="sbx-posture-primary" style={{ minHeight: 112 }}>
          <span className="sbx-kpi-label">Open signals</span>
          {posture === null && postureLoading ? (
            <>
              <SkeletonBar width={68} height={30} radius={5} />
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
                title={`${formatNumber(totalOpenSignals, 0)} open signals`}
                style={{
                  color:
                    (sevCounts.critical ?? 0) > 0
                      ? 'var(--sev-critical)'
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
                      style={{ cursor: 'pointer' }}
                      title={`${formatNumber(count, 0)} ${sev} signals`}
                      onClick={() => onJumpToSiem({ tab: 'signals', severity: sev })}
                    >
                      {sev[0].toUpperCase()} {formatCompactCount(count)}
                    </button>
                  );
                })}
              </div>
            </>
          )}
        </div>

        <div className="sbx-posture-cell" style={{ minHeight: 112 }}>
          <span className="sbx-kpi-label">Ingest rate</span>
          {posture === null && postureLoading ? (
            <>
              <SkeletonBar width={94} height={22} radius={5} />
              <SkeletonBar width={70} height={12} />
            </>
          ) : (
            <>
              <div className="sbx-kpi-value sbx-fade-in">
                {posture ? formatNumber(posture.ingest_eps, 1) : '—'}{' '}
                <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>
                  EPS
                </span>
              </div>
              <div className="sbx-kpi-sub mono">
                <span>{posture ? `${formatBytes(posture.ingest_bytes_per_sec)}/s` : '—'}</span>
              </div>
            </>
          )}
        </div>

        <div className="sbx-posture-cell" style={{ minHeight: 112 }}>
          <span className="sbx-kpi-label">Storage</span>
          {posture === null && postureLoading ? (
            <>
              <SkeletonBar width={118} height={22} radius={5} />
              <SkeletonBar width="100%" height={4} radius={99} />
              <SkeletonBar width="80%" height={12} />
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
              <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
                <span>HotRing {posture ? formatBytes(posture.hot_ring_bytes) : '—'}</span>
                <span title={`${formatNumber(posture?.segment_count ?? 0, 0)} segments`}>
                  {formatCompactCount(posture?.segment_count ?? 0)} segments
                </span>
              </div>
            </>
          )}
        </div>

        <div className="sbx-posture-cell" style={{ minHeight: 112 }}>
          <span className="sbx-kpi-label">Open cases</span>
          {posture === null && postureLoading ? (
            <>
              <SkeletonBar width={42} height={22} radius={5} />
              <SkeletonBar width={74} height={24} radius={5} />
            </>
          ) : (
            <>
              <div className="sbx-kpi-value sbx-fade-in">
                {posture ? formatNumber(posture.open_cases, 0) : '—'}
              </div>
              <div className="sbx-kpi-sub">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => onJumpToSiem({ tab: 'cases' })}
                >
                  Caseboard
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Section 2: MITRE Tactic Strip (loads independently, reserves stable height) */}
      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={mitreLoading && mitre !== null ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <h2 className="sbx-panel-title">MITRE ATT&amp;CK tactics</h2>
            {mitreLoading && <SectionSpinner label="Loading" />}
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
            gridTemplateColumns: 'repeat(auto-fit, minmax(172px, 1fr))',
            gap: 8,
            minHeight: 96,
          }}
        >
          {mitre === null && mitreLoading ? (
            Array.from({ length: 14 }, (_, idx) => (
              <SkeletonBar key={idx} width="100%" height={67} radius={5} />
            ))
          ) : (mitre?.tactics ?? []).length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>
              No MITRE tactics loaded.
            </div>
          ) : (
            mitre!.tactics.map((tactic) => {
              const rules = tactic.techniques.reduce((acc, t) => acc + t.rule_count, 0);
              const active = tactic.techniques.reduce((acc, t) => acc + t.active_signals, 0);
              const rulesLabel = `${formatNumber(rules, 0)} ${rules === 1 ? 'rule' : 'rules'}`;
              const activeLabel = `${formatNumber(active, 0)} active ${active === 1 ? 'signal' : 'signals'}`;
              return (
                <button
                  key={tactic.id}
                  type="button"
                  data-testid={`overview-tactic-${tactic.id}`}
                  className="sbx-mitre-cell sbx-fade-in"
                  title={`${tactic.id} ${tactic.name} — ${rulesLabel}, ${activeLabel}`}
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
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                    }}
                  >
                    {formatCompactCount(rules)} {rules === 1 ? 'rule' : 'rules'}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Section 3 & 4: Risky Entities & Service Health (independent section queries) */}
      <div className="sbx-two-col">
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
          <div className="sbx-table-wrap" style={{ minHeight: 248 }}>
            <table className="sbx-table">
              <thead>
                <tr>
                  <th>Entity</th>
                  <th>Score</th>
                  <th>Signals</th>
                  <th>Rules</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {entities === null && entitiesLoading ? (
                  <TableSkeleton columns={5} rows={6} />
                ) : (entities ?? []).length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      style={{ color: 'var(--text-muted)', textAlign: 'center', padding: 24 }}
                    >
                      No elevated-risk entities.
                    </td>
                  </tr>
                ) : (
                  entities!.map((ent) => (
                    <tr key={`${ent.entity_type}:${ent.entity_id}`} className="sbx-fade-in">
                      <td>
                        <span className="sbx-badge sbx-badge-low" style={{ marginRight: 6 }}>
                          {ent.entity_type}
                        </span>
                        <span className="mono" style={{ fontWeight: 500 }}>
                          {ent.entity_id}
                        </span>
                      </td>
                      <td className="mono" style={{ minWidth: 108 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span
                            style={{
                              color:
                                ent.score >= 75
                                  ? 'var(--sev-critical)'
                                  : ent.score >= 45
                                  ? 'var(--sev-high)'
                                  : 'var(--accent-cyan)',
                              fontWeight: 600,
                            }}
                          >
                            {ent.score.toFixed(1)}
                          </span>
                          <div className="sbx-progress-track" style={{ width: 52 }}>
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
                      <td>
                        <div className="sbx-pill-row">
                          {(ent.recent_rules ?? []).slice(0, 2).map((r) => (
                            <span
                              key={r}
                              title={r}
                              className="sbx-badge sbx-badge-high"
                              style={{
                                maxWidth: 210,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                display: 'inline-block',
                              }}
                            >
                              {r}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() =>
                            onPivotExplorer(
                              `logs | search "${ent.entity_id}" | sort by timestamp desc | limit 200`
                            )
                          }
                        >
                          Logs
                        </button>
                      </td>
                    </tr>
                  ))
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
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <h2 className="sbx-panel-title">Services</h2>
              {servicesLoading && <SectionSpinner label="Loading" />}
            </div>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToTraces(undefined, 'topology')}
            >
              Service map
            </button>
          </div>
          <div className="sbx-table-wrap" style={{ minHeight: 248 }}>
            <table className="sbx-table">
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Requests</th>
                  <th>Errors</th>
                  <th>Error %</th>
                  <th>p95</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {services === null && servicesLoading ? (
                  <TableSkeleton columns={6} rows={6} />
                ) : (services ?? []).length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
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
                        <td className="mono" style={{ fontWeight: 500 }}>
                          {svc.service}
                        </td>
                        <td className="mono" title={`${formatNumber(svc.requests, 0)} requests`}>
                          {formatCompactCount(svc.requests)}
                        </td>
                        <td className="mono" title={`${formatNumber(svc.errors, 0)} errors`}>
                          {formatCompactCount(svc.errors)}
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
                          >
                            {errPct.toFixed(2)}%
                          </span>
                        </td>
                        <td className="mono">{formatDurationMs(svc.p95_ms)}</td>
                        <td style={{ textAlign: 'right' }}>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() => onJumpToTraces(svc.service, 'waterfall')}
                          >
                            Traces
                          </button>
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
