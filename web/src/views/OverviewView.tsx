import { useCallback, useEffect, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type { MITREResponse, OverviewResponse, SiemTabId } from '../types';
import { formatBytes, formatDurationMs, formatNumber, severityRank } from '../utils/format';
import { IconArrowRight, IconRefresh } from '../components/Icons';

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
      setError(err instanceof Error ? err.message : 'Failed to load overview telemetry');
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
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 16, fontWeight: 700, letterSpacing: '-0.01em' }}>
            Operator Command Deck
          </h1>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Real-time WAL/HotRing ingest velocity, Zstd Parquet footprint, active SIEM detections, and RED service posture
          </div>
        </div>
        <button type="button" className="sbx-btn" onClick={() => void load()} disabled={loading}>
          <IconRefresh size={13} /> Refresh
        </button>
      </div>

      {error && <div className="sbx-toast">{error}</div>}

      {/* Top 4 KPI Cards */}
      <div className="sbx-kpi-grid">
        <div className="sbx-kpi-card">
          <span className="sbx-kpi-label">Live Ingest Velocity</span>
          <div className="sbx-kpi-value" style={{ color: 'var(--accent-cyan)' }}>
            {overview ? formatNumber(overview.ingest_eps, 1) : '—'}{' '}
            <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-muted)' }}>EPS</span>
          </div>
          <div className="sbx-kpi-sub mono">
            <span>{overview ? `${formatBytes(overview.ingest_bytes_per_sec)}/s wire` : '—'}</span>
            <span className="sbx-badge sbx-badge-ok">WAL SYNC</span>
          </div>
        </div>

        <div className="sbx-kpi-card">
          <span className="sbx-kpi-label">Columnar Storage & Quota</span>
          <div className="sbx-kpi-value">
            {overview ? formatBytes(overview.storage_bytes) : '—'}{' '}
            <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-muted)' }}>
              / {overview ? formatBytes(overview.quota_bytes) : '—'}
            </span>
          </div>
          <div className="sbx-progress-track">
            <div className="sbx-progress-fill" style={{ width: `${quotaPct.toFixed(1)}%` }} />
          </div>
          <div className="sbx-kpi-sub mono" style={{ fontSize: 11 }}>
            <span>HotRing: {overview ? formatBytes(overview.hot_ring_bytes) : '—'}</span>
            <span>{overview?.segment_count ?? 0} Parquet+.sbidx</span>
          </div>
        </div>

        <div className="sbx-kpi-card">
          <span className="sbx-kpi-label">Open Security Signals</span>
          <div
            className="sbx-kpi-value"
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
                {sev[0].toUpperCase()}: {sevCounts[sev] ?? 0}
              </button>
            ))}
          </div>
        </div>

        <div className="sbx-kpi-card">
          <span className="sbx-kpi-label">Active Investigation Cases</span>
          <div className="sbx-kpi-value">{overview ? formatNumber(overview.open_cases, 0) : '—'}</div>
          <div className="sbx-kpi-sub">
            <span>Correlated incident timelines</span>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToSiem({ tab: 'cases' })}
            >
              Caseboard <IconArrowRight size={11} />
            </button>
          </div>
        </div>
      </div>

      {/* Interactive Mini MITRE Strip */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <h2 className="sbx-panel-title">MITRE ATT&CK Live Tactic Posture</h2>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => onJumpToSiem({ tab: 'mitre' })}
          >
            Full Coverage Matrix <IconArrowRight size={11} />
          </button>
        </div>
        <div
          className="sbx-panel-body"
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
            gap: 8,
          }}
        >
          {(mitre?.tactics ?? []).length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>
              No tactic telemetry loaded yet.
            </div>
          ) : (
            mitre!.tactics.map((tactic) => {
              const rules = tactic.techniques.reduce((acc, t) => acc + t.rule_count, 0);
              const active = tactic.techniques.reduce((acc, t) => acc + t.active_signals, 0);
              return (
                <button
                  key={tactic.id}
                  type="button"
                  onClick={() =>
                    onJumpToSiem({
                      tab: 'mitre',
                      technique: tactic.techniques[0]?.id,
                    })
                  }
                  style={{
                    background:
                      active > 0 ? 'rgba(244, 63, 94, 0.11)' : 'var(--bg-canvas)',
                    border: `1px solid ${
                      active > 0 ? 'rgba(244, 63, 94, 0.45)' : 'var(--border-hairline)'
                    }`,
                    borderRadius: 6,
                    padding: '8px 10px',
                    textAlign: 'left',
                    cursor: 'pointer',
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

      {/* Bottom 2 Columns: Top Risky Entities & Service RED Health */}
      <div className="sbx-two-col">
        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <h2 className="sbx-panel-title">Top Risky Entities (Decaying Score)</h2>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToSiem({ tab: 'entities' })}
            >
              Leaderboard
            </button>
          </div>
          <div className="sbx-table-wrap">
            <table className="sbx-table">
              <thead>
                <tr>
                  <th>Entity</th>
                  <th>Risk Score</th>
                  <th>Signals</th>
                  <th>Recent Detections</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {(overview?.top_entities ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ color: 'var(--text-muted)', textAlign: 'center' }}>
                      Zero elevated risk entities in workspace
                    </td>
                  </tr>
                ) : (
                  overview!.top_entities.map((ent) => (
                    <tr key={`${ent.entity_type}:${ent.entity_id}`}>
                      <td>
                        <span className="sbx-badge sbx-badge-low" style={{ marginRight: 6 }}>
                          {ent.entity_type}
                        </span>
                        <span className="mono" style={{ fontWeight: 600 }}>
                          {ent.entity_id}
                        </span>
                      </td>
                      <td className="mono" style={{ minWidth: 115 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                          <span
                            style={{
                              color:
                                ent.score >= 75
                                  ? 'var(--sev-critical)'
                                  : ent.score >= 45
                                  ? 'var(--sev-high)'
                                  : 'var(--accent-cyan)',
                              fontWeight: 700,
                            }}
                          >
                            {ent.score.toFixed(1)}
                          </span>
                          <div className="sbx-progress-track" style={{ width: 56 }}>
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
                      <td>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() =>
                            onPivotExplorer(
                              `logs | search "${ent.entity_id}" | sort by timestamp desc | limit 200`
                            )
                          }
                        >
                          Pivot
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
            <h2 className="sbx-panel-title">Service RED Telemetry Health</h2>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToTraces()}
            >
              Service Map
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
                  <th>p95 Latency</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {(overview?.services ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ color: 'var(--text-muted)', textAlign: 'center' }}>
                      Awaiting OTLP span telemetry
                    </td>
                  </tr>
                ) : (
                  overview!.services.map((svc) => {
                    const errPct = svc.error_rate * 100;
                    return (
                      <tr key={svc.service}>
                        <td className="mono" style={{ fontWeight: 600 }}>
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
                        <td>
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
