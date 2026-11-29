import { useCallback, useEffect, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type { MITREResponse, OverviewResponse, SiemTabId } from '../types';
import { formatBytes, formatDurationMs, formatNumber, severityRank } from '../utils/format';
import { IconRefresh } from '../components/Icons';

interface OverviewViewProps {
  api: SiemboxApiClient;
  onJumpToSiem: (opts: { tab: SiemTabId; severity?: string; technique?: string }) => void;
  onJumpToTraces: (service?: string) => void;
  onPivotExplorer: (query: string) => void;
}

export function OverviewView({
  api,
  onJumpToSiem,
  onJumpToTraces,
  onPivotExplorer,
}: OverviewViewProps) {
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [mitre, setMitre] = useState<MITREResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, mt] = await Promise.all([
        api.getOverview(),
        api.getMitre().catch(() => ({ tactics: [] })),
      ]);
      setOverview(ov);
      setMitre(mt);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load overview.');
    } finally {
      setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void load();
  }, [load]);

  const sevCounts = overview?.signals_by_severity ?? {};
  const totalOpenSignals =
    (sevCounts.critical ?? 0) +
    (sevCounts.high ?? 0) +
    (sevCounts.medium ?? 0) +
    (sevCounts.low ?? 0);

  const quotaPct =
    overview && overview.quota_bytes > 0
      ? Math.min(100, (overview.storage_bytes / overview.quota_bytes) * 100)
      : 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <h1 style={{ margin: 0, fontSize: 16, fontWeight: 600, letterSpacing: '-0.015em' }}>
          Overview
        </h1>
        <button type="button" className="sbx-btn" onClick={() => void load()} disabled={loading}>
          <IconRefresh size={12} /> Refresh
        </button>
      </div>

      {error && <div className="sbx-toast" role="alert">{error}</div>}

      {/* Asymmetric Focal Posture Strip (Saarinen L5 + Unslop U23) */}
      <div className="sbx-posture-strip">
        <div className="sbx-posture-primary">
          <span className="sbx-kpi-label">Open signals</span>
          <div
            className="sbx-kpi-hero-value"
            style={{
              color:
                (sevCounts.critical ?? 0) > 0
                  ? 'var(--sev-critical)'
                  : totalOpenSignals > 0
                  ? 'var(--sev-high)'
                  : 'var(--sev-ok)',
            }}
          >
            {formatNumber(totalOpenSignals, 0)}
          </div>
          <div className="sbx-pill-row">
            {(['critical', 'high', 'medium', 'low'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                className={`sbx-badge sbx-badge-${severityRank(sev)}`}
                style={{ cursor: 'pointer' }}
                onClick={() => onJumpToSiem({ tab: 'signals', severity: sev })}
              >
                {sev[0].toUpperCase()} {sevCounts[sev] ?? 0}
              </button>
            ))}
          </div>
        </div>

        <div className="sbx-posture-cell">
          <span className="sbx-kpi-label">Ingest rate</span>
          <div className="sbx-kpi-value">
            {overview ? formatNumber(overview.ingest_eps, 1) : '—'}{' '}
            <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>EPS</span>
          </div>
          <div className="sbx-kpi-sub mono">
            <span>{overview ? `${formatBytes(overview.ingest_bytes_per_sec)}/s` : '—'}</span>
          </div>
        </div>

        <div className="sbx-posture-cell">
          <span className="sbx-kpi-label">Storage</span>
          <div className="sbx-kpi-value">
            {overview ? formatBytes(overview.storage_bytes) : '—'}{' '}
            <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--text-muted)' }}>
              / {overview ? formatBytes(overview.quota_bytes) : '—'}
            </span>
          </div>
          <div className="sbx-progress-track">
            <div className="sbx-progress-fill" style={{ width: `${quotaPct.toFixed(1)}%` }} />
          </div>
          <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
            <span>HotRing {overview ? formatBytes(overview.hot_ring_bytes) : '—'}</span>
            <span>{overview?.segment_count ?? 0} segments</span>
          </div>
        </div>

        <div className="sbx-posture-cell">
          <span className="sbx-kpi-label">Open cases</span>
          <div className="sbx-kpi-value">{overview ? formatNumber(overview.open_cases, 0) : '—'}</div>
          <div className="sbx-kpi-sub">
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToSiem({ tab: 'cases' })}
            >
              Caseboard
            </button>
          </div>
        </div>
      </div>

      {/* MITRE Tactic Strip */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <h2 className="sbx-panel-title">MITRE ATT&amp;CK tactics</h2>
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
            gridTemplateColumns: 'repeat(auto-fit, minmax(148px, 1fr))',
            gap: 8,
          }}
        >
          {(mitre?.tactics ?? []).length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>
              No MITRE tactics loaded.
            </div>
          ) : (
            mitre!.tactics.map((tactic) => {
              const rules = tactic.techniques.reduce((acc, t) => acc + t.rule_count, 0);
              const active = tactic.techniques.reduce((acc, t) => acc + t.active_signals, 0);
              return (
                <button
                  key={tactic.id}
                  type="button"
                  className="sbx-mitre-cell"
                  onClick={() =>
                    onJumpToSiem({
                      tab: 'mitre',
                      technique: tactic.techniques[0]?.id,
                    })
                  }
                  style={{
                    margin: 0,
                    background: active > 0 ? 'rgba(244, 63, 94, 0.1)' : 'var(--bg-canvas)',
                    borderColor:
                      active > 0 ? 'rgba(244, 63, 94, 0.42)' : 'var(--border-hairline)',
                  }}
                >
                  <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                    {tactic.id}
                  </div>
                  <div style={{ fontWeight: 600, fontSize: 12, margin: '2px 0 6px' }}>
                    {tactic.name}
                  </div>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <span className="sbx-badge sbx-badge-low">{rules} rules</span>
                    {active > 0 && (
                      <span className="sbx-badge sbx-badge-critical">{active} active</span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Risky Entities & Service Health */}
      <div className="sbx-two-col">
        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <h2 className="sbx-panel-title">Risky entities</h2>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToSiem({ tab: 'entities' })}
            >
              Entity risk
            </button>
          </div>
          <div className="sbx-table-wrap">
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
                {(overview?.top_entities ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ color: 'var(--text-muted)', textAlign: 'center', padding: 16 }}>
                      No elevated-risk entities.
                    </td>
                  </tr>
                ) : (
                  overview!.top_entities.map((ent) => (
                    <tr key={`${ent.entity_type}:${ent.entity_id}`}>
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
                              style={{
                                height: '100%',
                                width: `${Math.min(100, ent.score)}%`,
                                background:
                                  ent.score >= 75 ? 'var(--sev-critical)' : 'var(--sev-high)',
                              }}
                            />
                          </div>
                        </div>
                      </td>
                      <td className="mono">{ent.signal_count}</td>
                      <td>
                        <div className="sbx-pill-row">
                          {(ent.recent_rules ?? []).slice(0, 2).map((r) => (
                            <span key={r} className="sbx-badge sbx-badge-high">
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

        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <h2 className="sbx-panel-title">Services</h2>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToTraces()}
            >
              Service map
            </button>
          </div>
          <div className="sbx-table-wrap">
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
                {(overview?.services ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ color: 'var(--text-muted)', textAlign: 'center', padding: 16 }}>
                      No span telemetry ingested yet.
                    </td>
                  </tr>
                ) : (
                  overview!.services.map((svc) => {
                    const errPct = svc.error_rate * 100;
                    return (
                      <tr key={svc.service}>
                        <td className="mono" style={{ fontWeight: 500 }}>
                          {svc.service}
                        </td>
                        <td className="mono">{formatNumber(svc.requests, 0)}</td>
                        <td className="mono">{formatNumber(svc.errors, 0)}</td>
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
                            onClick={() => onJumpToTraces(svc.service)}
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
