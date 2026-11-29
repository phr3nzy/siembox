import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type { MetricSamplePoint, MetricSeriesResponse } from '../types';
import { formatNsTimestamp, formatShortTime } from '../utils/format';
import { IconRefresh } from '../components/Icons';
import { Select } from '../components/Select';
import { Switch } from '../components/Switch';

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
  const [scrubPoint, setScrubPoint] = useState<{
    x: number;
    timestamp: number;
    rows: Array<{ service: string; color: string; pt: MetricSamplePoint }>;
  } | null>(null);
  const [hiddenServices, setHiddenServices] = useState<Set<string>>(() => new Set());
  const svgRef = useRef<SVGSVGElement>(null);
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
      spanTs,
      maxVal,
      exemplars,
      padL,
      padT,
      plotW,
      plotH,
      toX,
    };
  }, [seriesRes, showQuantiles]);

  const handleSvgPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const svg = svgRef.current;
    if (!svg || chart.series.length === 0) return;
    const rect = svg.getBoundingClientRect();
    if (!rect.width) return;
    const svgX = ((e.clientX - rect.left) / rect.width) * 760;
    const padL = chart.padL ?? 54;
    const plotW = chart.plotW ?? 682;
    if (svgX < padL || svgX > padL + plotW) {
      setScrubPoint(null);
      return;
    }
    const frac = Math.max(0, Math.min(1, (svgX - padL) / plotW));
    const targetTs = chart.minTs + frac * (chart.spanTs ?? 1);
    const rows: Array<{ service: string; color: string; pt: MetricSamplePoint }> = [];
    let snappedX = svgX;
    let snappedTs = targetTs;
    let bestOverallDist = Infinity;

    for (const s of chart.series) {
      if (hiddenServices.has(s.service) || s.points.length === 0) continue;
      let best = s.points[0];
      let bestDist = Math.abs(best.timestamp - targetTs);
      for (const pt of s.points) {
        const d = Math.abs(pt.timestamp - targetTs);
        if (d < bestDist) {
          best = pt;
          bestDist = d;
        }
      }
      rows.push({ service: s.service, color: s.color, pt: best });
      if (bestDist < bestOverallDist) {
        bestOverallDist = bestDist;
        if (chart.toX) snappedX = chart.toX(best.timestamp);
        snappedTs = best.timestamp;
      }
    }

    setScrubPoint(rows.length > 0 ? { x: snappedX, timestamp: snappedTs, rows } : null);
  };

  const toggleServiceVisibility = (svc: string) => {
    setHiddenServices((prev) => {
      const next = new Set(prev);
      if (next.has(svc)) next.delete(svc);
      else next.add(svc);
      return next;
    });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span className="sbx-panel-title">Metrics</span>
            <Select
              ariaLabel="Metric Name"
              mono
              value={selectedName}
              options={(metricNames.length > 0 ? metricNames : [selectedName]).map((n) => ({
                value: n,
                label: n,
              }))}
              onChange={(val) => setSelectedName(val)}
              minMenuWidth={220}
            />
            <Select
              ariaLabel="Rollup Step"
              mono
              value={step}
              options={[
                { value: '10s', label: '10s step' },
                { value: '1m', label: '1m step' },
                { value: '5m', label: '5m step' },
                { value: '1h', label: '1h step' },
              ]}
              onChange={(val) => setStep(val)}
            />
            <Switch
              checked={showQuantiles}
              onChange={setShowQuantiles}
              label="Overlay p95 / p99 Quantiles"
            />
          </div>

          <button type="button" className="sbx-btn" onClick={() => void loadSeries()} disabled={loading}>
            <IconRefresh size={13} /> Refresh
          </button>
        </div>

        <div className="sbx-panel-body">
          {error && <div className="sbx-toast">{error}</div>}

          <svg
            ref={svgRef}
            viewBox="0 0 760 250"
            style={{ width: '100%', height: 250, display: 'block', cursor: 'crosshair' }}
            role="img"
            aria-label={`Time-series chart for ${selectedName}`}
            onPointerMove={handleSvgPointerMove}
            onPointerLeave={() => setScrubPoint(null)}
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
            {chart.series
              .filter((s) => !hiddenServices.has(s.service))
              .map((s) => (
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

            {/* Interactive Crosshair Scrub Readout */}
            {scrubPoint && (() => {
              const rowLabels = scrubPoint.rows.map(
                (r) =>
                  `${r.service}: ${r.pt.value.toFixed(1)}${
                    showQuantiles && r.pt.p95 !== undefined ? ` (p95 ${r.pt.p95.toFixed(1)})` : ''
                  }`
              );
              const maxLen = Math.max(14, ...rowLabels.map((l) => l.length));
              const cardW = Math.min(340, Math.max(194, Math.ceil(maxLen * 6.4 + 18)));
              const cardX = Math.min(736 - cardW, Math.max(60, scrubPoint.x + 10));
              return (
                <g pointerEvents="none">
                  <line
                    x1={scrubPoint.x}
                    y1={18}
                    x2={scrubPoint.x}
                    y2={220}
                    stroke="var(--border-strong)"
                    strokeDasharray="3 3"
                  />
                  <g transform={`translate(${cardX}, 22)`}>
                    <rect
                      width={cardW}
                      height={24 + scrubPoint.rows.length * 16}
                      rx={5}
                      fill="var(--bg-elevated)"
                      stroke="var(--border-strong)"
                    />
                    <text
                      x={8}
                      y={15}
                      fill="var(--text-muted)"
                      fontSize={10}
                      fontFamily="var(--font-mono)"
                    >
                      {formatShortTime(scrubPoint.timestamp)}
                    </text>
                    {scrubPoint.rows.map((r, rIdx) => (
                      <text
                        key={r.service}
                        x={8}
                        y={31 + rIdx * 16}
                        fill={r.color}
                        fontSize={10}
                        fontFamily="var(--font-mono)"
                      >
                        {rowLabels[rIdx]}
                      </text>
                    ))}
                  </g>
                </g>
              );
            })()}

            {/* Clickable Trace Exemplar Diamonds */}
            {chart.exemplars.map((ex, idx) => (
              <g
                key={`${ex.pt.exemplar_trace_id}-${idx}`}
                className="sbx-exemplar-node"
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
                onFocus={() => setHoverIdx(idx)}
                onBlur={() => setHoverIdx(null)}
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
                      Exemplar {ex.pt.exemplar_trace_id?.slice(0, 10)}…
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

          {/* Compact Interactive Series Strip */}
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', marginTop: 8, fontSize: 11.5 }}>
            {chart.series.map((s) => {
              const latest = s.points[s.points.length - 1];
              const isHidden = hiddenServices.has(s.service);
              return (
                <button
                  key={s.service}
                  type="button"
                  className="sbx-chip"
                  aria-pressed={!isHidden}
                  onClick={() => toggleServiceVisibility(s.service)}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 6,
                    opacity: isHidden ? 0.45 : 1,
                  }}
                >
                  <span style={{ width: 8, height: 8, borderRadius: 2, background: s.color }} />
                  {s.service}{latest ? ` ${latest.value.toFixed(1)}` : ''}
                </button>
              );
            })}
            {showQuantiles && (
              <>
                <span className="mono" style={{ color: 'var(--sev-high)' }}>
                  -- p95
                </span>
                <span className="mono" style={{ color: 'var(--sev-critical)' }}>
                  ·· p99
                </span>
              </>
            )}
            <span className="mono" style={{ color: 'var(--sev-critical)' }}>
              ◆ Exemplar
            </span>
          </div>
        </div>
      </div>

      {/* Captured Exemplars Table */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">
            Trace exemplars ({chart.exemplars.length})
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
                        Inspect Waterfall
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
