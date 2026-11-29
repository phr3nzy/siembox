import { useCallback, useEffect, useMemo, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type { MetricSamplePoint, MetricSeriesResponse } from '../types';
import { formatNsTimestamp, formatShortTime } from '../utils/format';
import { IconArrowRight, IconRefresh } from '../components/Icons';

interface MetricsViewProps {
  api: SiemboxApiClient;
  onJumpToTrace: (traceId: string) => void;
}

const SERIES_COLORS = ['#38bdf8', '#a855f7', '#10b981', '#f59e0b', '#f43f5e'];

export function MetricsView({ api, onJumpToTrace }: MetricsViewProps) {
  const [metricNames, setMetricNames] = useState<string[]>([]);
  const [selectedName, setSelectedName] = useState('http.server.duration_ms');
  const [step, setStep] = useState('1m');
  const [showQuantiles, setShowQuantiles] = useState(true);
  const [seriesRes, setSeriesRes] = useState<MetricSeriesResponse | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listMetricNames()
      .then((res) => {
        const list = res.names ?? [];
        setMetricNames(list);
        if (list.length > 0 && !list.includes(selectedName)) {
          setSelectedName(list[0]);
        }
      })
      .catch(() => {
        setMetricNames(['http.server.duration_ms']);
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  const loadSeries = useCallback(async () => {
    if (!selectedName) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.getMetricSeries({ name: selectedName, step });
      setSeriesRes(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load metric series');
    } finally {
      setLoading(false);
    }
  }, [api, selectedName, step]);

  useEffect(() => {
    void loadSeries();
  }, [loadSeries]);

  // Compute SVG chart geometry
  const chart = useMemo(() => {
    const series = seriesRes?.series ?? [];
    const allPoints: Array<{ service: string; pt: MetricSamplePoint }> = [];
    for (const s of series) {
      for (const pt of s.points) {
        allPoints.push({ service: s.service, pt });
      }
    }
    if (allPoints.length === 0) {
      return {
        series: [],
        minTs: 0,
        maxTs: 0,
        maxVal: 100,
        exemplars: [] as Array<{
          service: string;
          pt: MetricSamplePoint;
          x: number;
          y: number;
          isPrimaryForTrace: boolean;
        }>,
      };
    }

    const timestamps = allPoints.map((x) => x.pt.timestamp);
    const minTs = Math.min(...timestamps);
    const maxTs = Math.max(...timestamps);
    const spanTs = Math.max(1, maxTs - minTs);

    let maxVal = 1;
    for (const { pt } of allPoints) {
      maxVal = Math.max(
        maxVal,
        pt.value ?? 0,
        showQuantiles ? pt.p99 ?? 0 : 0,
        showQuantiles ? pt.p95 ?? 0 : 0
      );
    }
    maxVal *= 1.12;

    const padL = 54;
    const padR = 24;
    const padT = 18;
    const padB = 30;
    const plotW = 760 - padL - padR;
    const plotH = 250 - padT - padB;

    const toX = (ts: number) =>
      allPoints.length === 1 ? padL + plotW / 2 : padL + ((ts - minTs) / spanTs) * plotW;
    const toY = (v: number) => padT + plotH - (v / maxVal) * plotH;

    const seenExemplarIds = new Set<string>();
    const exemplars: Array<{
      service: string;
      pt: MetricSamplePoint;
      x: number;
      y: number;
      isPrimaryForTrace: boolean;
    }> = [];

    const mappedSeries = series.map((s, sIdx) => {
      const sorted = [...s.points].sort((a, b) => a.timestamp - b.timestamp);
      const valPath = sorted
        .map((p, i) => `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.value).toFixed(1)}`)
        .join(' ');
      const p95Path = sorted
        .filter((p) => p.p95 !== undefined)
        .map(
          (p, i) =>
            `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.p95 ?? p.value).toFixed(1)}`
        )
        .join(' ');
      const p99Path = sorted
        .filter((p) => p.p99 !== undefined)
        .map(
          (p, i) =>
            `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.p99 ?? p.value).toFixed(1)}`
        )
        .join(' ');

      for (const pt of sorted) {
        if (pt.exemplar_trace_id) {
          const isPrimary = !seenExemplarIds.has(pt.exemplar_trace_id);
          seenExemplarIds.add(pt.exemplar_trace_id);
          const yVal = showQuantiles && pt.p99 !== undefined ? pt.p99 : pt.value;
          exemplars.push({
            service: s.service,
            pt,
            x: toX(pt.timestamp),
            y: toY(yVal),
            isPrimaryForTrace: isPrimary,
          });
        }
      }

      return {
        service: s.service,
        color: SERIES_COLORS[sIdx % SERIES_COLORS.length],
        points: sorted,
        valPath,
        p95Path,
        p99Path,
      };
    });

    return {
      series: mappedSeries,
      minTs,
      maxTs,
      maxVal,
      exemplars,
      padL,
      padT,
      plotW,
      plotH,
    };
  }, [seriesRes, showQuantiles]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span className="sbx-panel-title">Metrics Studio & Trace Exemplars</span>
            <select
              aria-label="Metric Name"
              className="sbx-select mono"
              value={selectedName}
              onChange={(e) => setSelectedName(e.target.value)}
            >
              {(metricNames.length > 0 ? metricNames : [selectedName]).map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
            <select
              aria-label="Rollup Step"
              className="sbx-select mono"
              value={step}
              onChange={(e) => setStep(e.target.value)}
            >
              <option value="10s">10s step</option>
              <option value="1m">1m step</option>
              <option value="5m">5m step</option>
              <option value="1h">1h step</option>
            </select>
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                fontSize: 12,
                color: 'var(--text-secondary)',
                cursor: 'pointer',
              }}
            >
              <input
                type="checkbox"
                checked={showQuantiles}
                onChange={(e) => setShowQuantiles(e.target.checked)}
              />
              Overlay p95 / p99 Quantiles
            </label>
          </div>

          <button type="button" className="sbx-btn" onClick={() => void loadSeries()} disabled={loading}>
            <IconRefresh size={13} /> Refresh
          </button>
        </div>

        <div className="sbx-panel-body">
          {error && <div className="sbx-toast">{error}</div>}

          <svg
            viewBox="0 0 760 250"
            style={{ width: '100%', height: 250, display: 'block' }}
            role="img"
            aria-label={`Time-series chart for ${selectedName}`}
          >
            {/* Horizontal Y Gridlines */}
            {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
              const y = 18 + (1 - frac) * 202;
              const labelVal = (chart.maxVal * frac).toFixed(1);
              return (
                <g key={frac}>
                  <line
                    x1={54}
                    y1={y}
                    x2={736}
                    y2={y}
                    stroke="var(--border-hairline)"
                    strokeDasharray={frac === 0 ? undefined : '3 3'}
                  />
                  <text
                    x={48}
                    y={y + 3}
                    textAnchor="end"
                    fill="var(--text-muted)"
                    fontSize={10}
                    fontFamily="var(--font-mono)"
                  >
                    {labelVal}
                  </text>
                </g>
              );
            })}

            {/* Multi-series Lines */}
            {chart.series.map((s) => (
              <g key={s.service}>
                <path d={s.valPath} fill="none" stroke={s.color} strokeWidth={2.2} />
                {showQuantiles && s.p95Path && (
                  <path
                    d={s.p95Path}
                    fill="none"
                    stroke="var(--sev-high)"
                    strokeWidth={1.6}
                    strokeDasharray="5 3"
                  />
                )}
                {showQuantiles && s.p99Path && (
                  <path
                    d={s.p99Path}
                    fill="none"
                    stroke="var(--sev-critical)"
                    strokeWidth={1.6}
                    strokeDasharray="2 3"
                  />
                )}
              </g>
            ))}

            {/* Clickable Trace Exemplar Diamonds */}
            {chart.exemplars.map((ex, idx) => (
              <g
                key={`${ex.pt.exemplar_trace_id}-${idx}`}
                data-testid={
                  ex.isPrimaryForTrace
                    ? `exemplar-${ex.pt.exemplar_trace_id}`
                    : undefined
                }
                role="button"
                tabIndex={0}
                aria-label={`Jump to exemplar trace ${ex.pt.exemplar_trace_id}`}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHoverIdx(idx)}
                onMouseLeave={() => setHoverIdx(null)}
                onClick={() => onJumpToTrace(ex.pt.exemplar_trace_id!)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onJumpToTrace(ex.pt.exemplar_trace_id!);
                  }
                }}
              >
                <polygon
                  points={`${ex.x},${ex.y - 8} ${ex.x + 8},${ex.y} ${ex.x},${ex.y + 8} ${ex.x - 8},${ex.y}`}
                  fill="var(--sev-critical)"
                  stroke="#ffffff"
                  strokeWidth={1.4}
                />
                {hoverIdx === idx && (
                  <g transform={`translate(${Math.min(540, Math.max(60, ex.x - 85))}, ${Math.max(12, ex.y - 36)})`}>
                    <rect
                      width={195}
                      height={24}
                      rx={4}
                      fill="var(--bg-elevated)"
                      stroke="var(--accent-cyan)"
                    />
                    <text
                      x={8}
                      y={15}
                      fill="var(--text-primary)"
                      fontSize={10}
                      fontFamily="var(--font-mono)"
                    >
                      Exemplar {ex.pt.exemplar_trace_id?.slice(0, 10)}… (Click)
                    </text>
                  </g>
                )}
              </g>
            ))}

            {/* X-axis Start/End Timestamps */}
            {chart.minTs > 0 && (
              <>
                <text
                  x={54}
                  y={242}
                  fill="var(--text-muted)"
                  fontSize={10}
                  fontFamily="var(--font-mono)"
                >
                  {formatShortTime(chart.minTs)}
                </text>
                <text
                  x={736}
                  y={242}
                  textAnchor="end"
                  fill="var(--text-muted)"
                  fontSize={10}
                  fontFamily="var(--font-mono)"
                >
                  {formatShortTime(chart.maxTs)}
                </text>
              </>
            )}
          </svg>

          {/* Legend */}
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', marginTop: 8, fontSize: 11.5 }}>
            {chart.series.map((s) => (
              <span key={s.service} className="mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <span style={{ width: 10, height: 10, borderRadius: 2, background: s.color }} />
                {s.service} (value)
              </span>
            ))}
            {showQuantiles && (
              <>
                <span className="mono" style={{ color: 'var(--sev-high)' }}>
                  -- p95 quantile
                </span>
                <span className="mono" style={{ color: 'var(--sev-critical)' }}>
                  ·· p99 quantile
                </span>
              </>
            )}
            <span className="mono" style={{ color: 'var(--sev-critical)' }}>
              ◆ Trace Exemplar (Click diamond to open waterfall)
            </span>
          </div>
        </div>
      </div>

      {/* Captured Exemplars Table */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">
            Captured High-Latency Trace Exemplars ({chart.exemplars.length})
          </span>
        </div>
        <div className="sbx-table-wrap">
          <table className="sbx-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Service</th>
                <th>Sample Value</th>
                <th>p95 / p99</th>
                <th>Trace ID</th>
                <th>Span ID</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {chart.exemplars.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}>
                    No trace exemplars attached to current metric window
                  </td>
                </tr>
              ) : (
                chart.exemplars.map((ex, i) => (
                  <tr key={`${ex.pt.exemplar_trace_id}-${i}`}>
                    <td className="mono">{formatNsTimestamp(ex.pt.timestamp)}</td>
                    <td className="mono">{ex.service}</td>
                    <td className="mono">{ex.pt.value.toFixed(1)}</td>
                    <td className="mono">
                      {ex.pt.p95?.toFixed(1) ?? '—'} / {ex.pt.p99?.toFixed(1) ?? '—'}
                    </td>
                    <td className="mono" style={{ color: 'var(--accent-cyan)' }}>
                      {ex.pt.exemplar_trace_id}
                    </td>
                    <td className="mono">{ex.pt.exemplar_span_id ?? '—'}</td>
                    <td>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-primary sbx-btn-xs"
                        onClick={() => onJumpToTrace(ex.pt.exemplar_trace_id!)}
                      >
                        Inspect Waterfall <IconArrowRight size={11} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
