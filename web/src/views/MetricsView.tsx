import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type { MetricSamplePoint, MetricSeriesResponse } from '../types';
import { formatNsTimestamp, formatShortTime } from '../utils/format';
import { useContainerWidth } from '../utils/useContainerWidth';
import { IconRefresh } from '../components/Icons';
import { Select } from '../components/Select';
import { Switch } from '../components/Switch';
import { ChartSkeleton, SectionSpinner, TableSkeleton } from '../components/Skeleton';

interface MetricsViewProps {
  api: SiemboxApiClient;
  initialName?: string;
  initialStep?: string;
  initialShowQuantiles?: boolean;
  onSyncRoute?: (next: { name: string; step: string; quantiles: boolean }) => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
}

const SERIES_COLORS = ['#38bdf8', '#a855f7', '#10b981', '#f59e0b', '#f43f5e'];
const CHART_HEIGHT = 250;

export function MetricsView({
  api,
  initialName,
  initialStep,
  initialShowQuantiles,
  onSyncRoute,
  onJumpToTrace,
}: MetricsViewProps) {
  const [metricNames, setMetricNames] = useState<string[]>([]);
  const [selectedName, setSelectedName] = useState(initialName ?? 'http.server.duration_ms');
  const [step, setStep] = useState(initialStep ?? '1m');
  const [showQuantiles, setShowQuantiles] = useState(initialShowQuantiles ?? true);

  const [seriesRes, setSeriesRes] = useState<MetricSeriesResponse | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [scrubPoint, setScrubPoint] = useState<{
    x: number;
    timestamp: number;
    rows: Array<{ service: string; color: string; pt: MetricSamplePoint }>;
  } | null>(null);
  const [hiddenServices, setHiddenServices] = useState<Set<string>>(() => new Set());

  const chartWrapRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const svgWidth = useContainerWidth(chartWrapRef, 760);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const seriesReqGenRef = useRef(0);
  const seriesAbortRef = useRef<AbortController | null>(null);

  // Sync from URL back/forward navigation (including restoring defaults when query params are cleared)
  useEffect(() => {
    const nextName = initialName ?? metricNames[0] ?? 'http.server.duration_ms';
    if (nextName !== selectedName) setSelectedName(nextName);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialName]);

  useEffect(() => {
    const nextStep = initialStep ?? '1m';
    if (nextStep !== step) setStep(nextStep);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialStep]);

  useEffect(() => {
    const nextQ = initialShowQuantiles ?? true;
    if (nextQ !== showQuantiles) {
      setShowQuantiles(nextQ);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialShowQuantiles]);

  // Section 1: Metric catalog names load independently without blocking chart series
  useEffect(() => {
    let cancelled = false;
    api
      .listMetricNames()
      .then((res) => {
        if (cancelled) return;
        const list = res.names ?? [];
        setMetricNames(list);
        if (list.length > 0 && !initialName && !list.includes(selectedName)) {
          setSelectedName(list[0]);
        }
      })
      .catch(() => {
        if (!cancelled) setMetricNames(['http.server.duration_ms']);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  // Section 2: Time-series rollup + exemplars load independently with AbortController cancellation
  const loadSeries = useCallback(async () => {
    if (!selectedName) return;
    seriesAbortRef.current?.abort();
    const ctrl = new AbortController();
    seriesAbortRef.current = ctrl;
    const gen = ++seriesReqGenRef.current;

    setLoading(true);
    setError(null);
    setScrubPoint(null);
    try {
      const res = await api.getMetricSeries({ name: selectedName, step, signal: ctrl.signal });
      if (ctrl.signal.aborted || seriesReqGenRef.current !== gen) return;
      setSeriesRes(res);
    } catch (err) {
      if (ctrl.signal.aborted || seriesReqGenRef.current !== gen) return;
      setError(err instanceof Error ? err.message : 'Failed to load metric series.');
    } finally {
      if (!ctrl.signal.aborted && seriesReqGenRef.current === gen) {
        setLoading(false);
      }
    }
  }, [api, selectedName, step]);

  useEffect(() => {
    void loadSeries();
    return () => {
      seriesAbortRef.current?.abort();
    };
  }, [loadSeries]);

  const updateRouteParams = (next: {
    name?: string;
    step?: string;
    quantiles?: boolean;
  }) => {
    const merged = {
      name: next.name ?? selectedName,
      step: next.step ?? step,
      quantiles: next.quantiles ?? showQuantiles,
    };
    onSyncRoute?.(merged);
  };

  // Compute responsive SVG chart geometry matching container width 1:1
  const chart = useMemo(() => {
    const padL = 54;
    const padR = 24;
    const padT = 18;
    const padB = 30;
    const plotW = Math.max(120, svgWidth - padL - padR);
    const plotH = CHART_HEIGHT - padT - padB;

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
        spanTs: 1,
        maxVal: 100,
        exemplars: [] as Array<{
          service: string;
          pt: MetricSamplePoint;
          x: number;
          y: number;
          isPrimaryForTrace: boolean;
        }>,
        padL,
        padR,
        padT,
        padB,
        plotW,
        plotH,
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

    const toX = (ts: number) =>
      allPoints.length === 1 || minTs === maxTs
        ? padL + plotW / 2
        : padL + ((ts - minTs) / spanTs) * plotW;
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
        .map(
          (p, i) => `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.value).toFixed(1)}`
        )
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
      padR,
      padT,
      padB,
      plotW,
      plotH,
      toX,
      toY,
    };
  }, [seriesRes, showQuantiles, svgWidth]);

  // Exact aspect-ratio-safe SVG coordinate conversion + strict 2D plot bounds guard
  const handleSvgPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const svg = svgRef.current;
    if (!svg || chart.series.length === 0) return;
    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const scale = Math.min(rect.width / svgWidth, rect.height / CHART_HEIGHT);
    if (scale <= 0) return;
    const renderedW = svgWidth * scale;
    const renderedH = CHART_HEIGHT * scale;
    const offsetX = (rect.width - renderedW) / 2;
    const offsetY = (rect.height - renderedH) / 2;

    const localX = e.clientX - rect.left - offsetX;
    const localY = e.clientY - rect.top - offsetY;
    if (localX < 0 || localX > renderedW || localY < 0 || localY > renderedH) {
      if (scrubPoint !== null) setScrubPoint(null);
      return;
    }

    const svgX = localX / scale;
    const svgY = localY / scale;
    const { padL, padT, plotW, plotH } = chart;

    // Strictly reject pointer positions outside the inner plot rectangle (axes, gutters, margins)
    if (svgX < padL || svgX > padL + plotW || svgY < padT || svgY > padT + plotH) {
      if (scrubPoint !== null) setScrubPoint(null);
      return;
    }

    const frac = Math.max(0, Math.min(1, (svgX - padL) / plotW));
    const targetTs = chart.minTs + frac * chart.spanTs;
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
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Metrics</h1>
          {loading && seriesRes !== null && <SectionSpinner label="Refreshing" />}
        </div>
        <div className="sbx-view-actions">
          <button
            type="button"
            className="sbx-btn"
            onClick={() => void loadSeries()}
            disabled={loading}
          >
            <IconRefresh size={13} /> Refresh
          </button>
        </div>
      </div>

      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span className="sbx-panel-title">Time series</span>
            <Select
              ariaLabel="Metric Name"
              mono
              value={selectedName}
              options={(metricNames.length > 0 ? metricNames : [selectedName]).map((n) => ({
                value: n,
                label: n,
              }))}
              onChange={(val) => {
                setSelectedName(val);
                updateRouteParams({ name: val });
              }}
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
              onChange={(val) => {
                setStep(val);
                updateRouteParams({ step: val });
              }}
            />
            <Switch
              checked={showQuantiles}
              onChange={(checked) => {
                setShowQuantiles(checked);
                updateRouteParams({ quantiles: checked });
              }}
              label="Overlay p95 / p99 Quantiles"
            />
          </div>
        </div>

        <div
          ref={chartWrapRef}
          className="sbx-panel-body sbx-section-dim"
          data-refreshing={loading && seriesRes !== null ? 'true' : 'false'}
        >
          {error && <div className="sbx-toast" role="alert">{error}</div>}

          {seriesRes === null && loading ? (
            <ChartSkeleton height={CHART_HEIGHT} variant="line" />
          ) : (
            <svg
              ref={svgRef}
              viewBox={`0 0 ${svgWidth} ${CHART_HEIGHT}`}
              style={{ width: '100%', height: CHART_HEIGHT, display: 'block', cursor: 'default' }}
              role="img"
              aria-label={`Time-series chart for ${selectedName}`}
              onPointerMove={handleSvgPointerMove}
              onPointerLeave={() => {
                setScrubPoint(null);
                setHoverIdx(null);
              }}
              onMouseLeave={() => {
                setScrubPoint(null);
                setHoverIdx(null);
              }}
            >
              {/* Horizontal Y Gridlines */}
              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const y = chart.padT + (1 - frac) * chart.plotH;
                const labelVal = (chart.maxVal * frac).toFixed(1);
                return (
                  <g key={frac}>
                    <line
                      x1={chart.padL}
                      y1={y}
                      x2={chart.padL + chart.plotW}
                      y2={y}
                      stroke="var(--border-hairline)"
                      strokeDasharray={frac === 0 ? undefined : '3 3'}
                    />
                    <text
                      x={chart.padL - 6}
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

              {/* Exact Plot-Area Crosshair Hit Surface */}
              <rect
                data-testid="metrics-plot-bounds"
                x={chart.padL}
                y={chart.padT}
                width={chart.plotW}
                height={chart.plotH}
                fill="transparent"
                style={{ cursor: 'crosshair' }}
              />

              {/* Multi-series Lines */}
              {chart.series
                .filter((s) => !hiddenServices.has(s.service))
                .map((s) => (
                  <g key={s.service} pointerEvents="none">
                    <path d={s.valPath} fill="none" stroke={s.color} strokeWidth={2.2} />
                    {showQuantiles && s.p95Path && (
                      <path
                        d={s.p95Path}
                        fill="none"
                        stroke="var(--sev-high)"
                        strokeWidth={1.5}
                        strokeDasharray="5 3"
                      />
                    )}
                    {showQuantiles && s.p99Path && (
                      <path
                        d={s.p99Path}
                        fill="none"
                        stroke="var(--sev-critical)"
                        strokeWidth={1.5}
                        strokeDasharray="2 3"
                      />
                    )}
                  </g>
                ))}

              {/* Interactive Crosshair Scrub Readout (deflects away from top-band series & exemplars) */}
              {scrubPoint && (() => {
                const rowLabels = scrubPoint.rows.map(
                  (r) =>
                    `${r.service}: ${r.pt.value.toFixed(1)}${
                      showQuantiles && r.pt.p95 !== undefined ? ` (p95 ${r.pt.p95.toFixed(1)})` : ''
                    }`
                );
                const maxLen = Math.max(14, ...rowLabels.map((l) => l.length));
                const maxAllowedW = Math.max(140, chart.plotW - 12);
                const cardW = Math.min(maxAllowedW, 340, Math.max(180, Math.ceil(maxLen * 6.4 + 18)));
                const cardH = 24 + scrubPoint.rows.length * 16;
                const maxCardX = Math.max(chart.padL + 4, chart.padL + chart.plotW - cardW);
                const cardX = Math.min(maxCardX, Math.max(chart.padL + 4, scrubPoint.x + 10));

                let minOccupiedY = Infinity;
                if (chart.toY) {
                  for (const r of scrubPoint.rows) {
                    minOccupiedY = Math.min(minOccupiedY, chart.toY(r.pt.value));
                    if (showQuantiles && r.pt.p99 !== undefined) {
                      minOccupiedY = Math.min(minOccupiedY, chart.toY(r.pt.p99));
                    }
                  }
                }
                for (const ex of chart.exemplars) {
                  if (ex.x >= cardX - 10 && ex.x <= cardX + cardW + 10) {
                    minOccupiedY = Math.min(minOccupiedY, ex.y - 8);
                  }
                }
                const placeLow = minOccupiedY < chart.padT + cardH + 14;
                const cardY = placeLow
                  ? Math.max(chart.padT + 4, chart.padT + chart.plotH - cardH - 6)
                  : chart.padT + 4;

                return (
                  <g data-testid="metrics-scrub-tooltip" pointerEvents="none">
                    <line
                      x1={scrubPoint.x}
                      y1={chart.padT}
                      x2={scrubPoint.x}
                      y2={chart.padT + chart.plotH}
                      stroke="var(--border-strong)"
                      strokeDasharray="3 3"
                    />
                    {hoverIdx === null && (
                      <g transform={`translate(${cardX}, ${cardY})`}>
                        <rect
                          width={cardW}
                          height={cardH}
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
                    )}
                  </g>
                );
              })()}

              {/* Clickable Trace Exemplar Diamonds */}
              {chart.exemplars
                .filter((ex) => !hiddenServices.has(ex.service))
                .map((ex, idx) => {
                  const r = hoverIdx === idx ? 7.5 : 5.5;
                  const tipY = ex.y - 36 < chart.padT ? ex.y + 12 : ex.y - 36;
                  return (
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
                      onClick={() =>
                        onJumpToTrace(ex.pt.exemplar_trace_id!, ex.pt.exemplar_span_id)
                      }
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onJumpToTrace(ex.pt.exemplar_trace_id!, ex.pt.exemplar_span_id);
                        }
                      }}
                    >
                      <circle cx={ex.x} cy={ex.y} r={12} fill="transparent" />
                      <polygon
                        points={`${ex.x},${ex.y - r} ${ex.x + r},${ex.y} ${ex.x},${ex.y + r} ${ex.x - r},${ex.y}`}
                        fill="var(--sev-critical)"
                        stroke="#ffffff"
                        strokeWidth={1.3}
                      />
                      {hoverIdx === idx && (() => {
                        const tipW = Math.min(206, Math.max(120, chart.plotW - 4));
                        const tipX = Math.min(
                          Math.max(chart.padL, chart.padL + chart.plotW - tipW),
                          Math.max(chart.padL, ex.x - tipW / 2)
                        );
                        return (
                          <g pointerEvents="none" transform={`translate(${tipX}, ${tipY})`}>
                            <rect
                              width={tipW}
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
                              {ex.pt.exemplar_span_id ? ` · ${ex.pt.exemplar_span_id.slice(0, 8)}` : ''}
                            </text>
                          </g>
                        );
                      })()}
                    </g>
                  );
                })}

              {/* X-axis Start/End Timestamps */}
              {chart.minTs > 0 && (
                <>
                  <text
                    x={chart.padL}
                    y={CHART_HEIGHT - 8}
                    fill="var(--text-muted)"
                    fontSize={10}
                    fontFamily="var(--font-mono)"
                  >
                    {formatShortTime(chart.minTs)}
                  </text>
                  <text
                    x={chart.padL + chart.plotW}
                    y={CHART_HEIGHT - 8}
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
          )}

          {/* Compact Interactive Series Strip */}
          <div
            style={{
              display: 'flex',
              gap: 10,
              flexWrap: 'wrap',
              alignItems: 'center',
              marginTop: 8,
              minHeight: 24,
              fontSize: 11.5,
            }}
          >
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
                  {s.service}
                  {latest ? ` ${latest.value.toFixed(1)}` : ''}
                </button>
              );
            })}
            {showQuantiles && (
              <>
                <span className="mono" style={{ color: 'var(--sev-high)' }}>
                  -- p95
                </span>
                <span className="mono" style={{ color: 'var(--sev-critical-text)' }}>
                  ·· p99
                </span>
              </>
            )}
            <span className="mono" style={{ color: 'var(--sev-critical-text)' }}>
              ◆ Exemplar
            </span>
          </div>
        </div>
      </div>

      {/* Captured Exemplars Table */}
      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={loading && seriesRes !== null ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">
            Trace exemplars ({seriesRes === null && loading ? '…' : chart.exemplars.length})
          </span>
        </div>
        <div className="sbx-table-wrap sbx-table-scroll-sm" style={{ minHeight: 168 }}>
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
              {seriesRes === null && loading ? (
                <TableSkeleton columns={7} rows={4} />
              ) : chart.exemplars.length === 0 ? (
                <tr>
                  <td
                    colSpan={7}
                    style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}
                  >
                    No trace exemplars attached to current metric window.
                  </td>
                </tr>
              ) : (
                chart.exemplars.map((ex, i) => (
                  <tr key={`${ex.pt.exemplar_trace_id}-${i}`} className="sbx-fade-in">
                    <td className="mono">{formatNsTimestamp(ex.pt.timestamp)}</td>
                    <td className="mono">{ex.service}</td>
                    <td className="mono">{ex.pt.value.toFixed(1)}</td>
                    <td className="mono">
                      {ex.pt.p95?.toFixed(1) ?? '—'} / {ex.pt.p99?.toFixed(1) ?? '—'}
                    </td>
                    <td className="mono">
                      <button
                        type="button"
                        className="sbx-link-btn"
                        onClick={() =>
                          onJumpToTrace(ex.pt.exemplar_trace_id!, ex.pt.exemplar_span_id)
                        }
                      >
                        {ex.pt.exemplar_trace_id}
                      </button>
                    </td>
                    <td className="mono">
                      {ex.pt.exemplar_span_id ? (
                        <button
                          type="button"
                          className="sbx-link-btn"
                          onClick={() =>
                            onJumpToTrace(ex.pt.exemplar_trace_id!, ex.pt.exemplar_span_id)
                          }
                        >
                          {ex.pt.exemplar_span_id}
                        </button>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-primary sbx-btn-xs"
                        onClick={() =>
                          onJumpToTrace(ex.pt.exemplar_trace_id!, ex.pt.exemplar_span_id)
                        }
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
