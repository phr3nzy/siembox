import React, { useRef, useState } from 'react';
import {
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
} from '@siembox/ui/react';
import type { MetricSamplePoint } from '../../types';
import { escapeSiqlString, formatNsTimestamp, formatShortTime } from '../../utils/format';
import { CHART_HEIGHT, type MetricsChartModel } from './metricsUtils';

interface MetricsChartProps {
  selectedName: string;
  chart: MetricsChartModel;
  svgWidth: number;
  showQuantiles: boolean;
  showExemplarsOverlay: boolean;
  hiddenServices: Set<string>;
  chartWrapRef: React.RefObject<HTMLDivElement | null>;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onPivotExplorer: (query: string) => void;
}

export function MetricsChart({
  selectedName,
  chart,
  svgWidth,
  showQuantiles,
  showExemplarsOverlay,
  hiddenServices,
  chartWrapRef,
  onJumpToTrace,
  onPivotExplorer,
}: MetricsChartProps) {
  const svgRef = useRef<SVGSVGElement>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [scrubPoint, setScrubPoint] = useState<{
    x: number;
    timestamp: number;
    rows: Array<{ service: string; color: string; pt: MetricSamplePoint }>;
  } | null>(null);
  const [contextExemplar, setContextExemplar] = useState<{
    service: string;
    pt: MetricSamplePoint;
    anchor: HTMLElement;
  } | null>(null);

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

  const visibleSeries = chart.series.filter((s) => !hiddenServices.has(s.service));
  const showDirectLabels = svgWidth >= 640 && visibleSeries.length > 0 && visibleSeries.length <= 4;
  const labelYByService = new Map<string, number>();
  if (showDirectLabels && chart.toY) {
    const minY = chart.padT + 10;
    const maxY = chart.padT + chart.plotH - 6;
    const minGap = 16;
    const candidates = visibleSeries
      .map((s) => {
        const lastPt = s.points[s.points.length - 1];
        if (!lastPt || !chart.toY) return null;
        return {
          service: s.service,
          y: Math.max(minY, Math.min(maxY, chart.toY(lastPt.value))),
        };
      })
      .filter((item): item is { service: string; y: number } => item !== null)
      .sort((a, b) => a.y - b.y);
    const placed: number[] = [];
    for (let i = 0; i < candidates.length; i++) {
      const prev = i === 0 ? -Infinity : placed[i - 1] + minGap;
      placed.push(Math.max(candidates[i].y, prev));
    }
    if (placed.length > 0 && placed[placed.length - 1] > maxY) {
      placed[placed.length - 1] = maxY;
      for (let i = placed.length - 2; i >= 0; i--) {
        placed[i] = Math.min(placed[i], placed[i + 1] - minGap);
      }
      if (placed[0] < minY) {
        placed[0] = minY;
        for (let i = 1; i < placed.length; i++) {
          placed[i] = Math.max(placed[i], placed[i - 1] + minGap);
        }
      }
    }
    for (let i = 0; i < candidates.length; i++) {
      if (placed[i] >= minY && placed[i] <= maxY) {
        labelYByService.set(candidates[i].service, placed[i]);
      }
    }
  }

  return (
    <>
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
                strokeOpacity={frac === 0 ? 1 : 0.45}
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

        <rect
          data-testid="metrics-plot-bounds"
          x={chart.padL}
          y={chart.padT}
          width={chart.plotW}
          height={chart.plotH}
          fill="transparent"
          style={{ cursor: 'crosshair' }}
        />

        {visibleSeries.map((s) => {
          const placedY = labelYByService.get(s.service);
          return (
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
              {placedY !== undefined && (
                <text
                  x={chart.padL + chart.plotW + 8}
                  y={placedY}
                  textAnchor="start"
                  dominantBaseline="central"
                  fill={s.color}
                  fontSize={10}
                  fontWeight={600}
                  fontFamily="var(--font-mono)"
                >
                  {s.service} {s.stats.latest.toFixed(1)}
                </text>
              )}
            </g>
          );
        })}

        {scrubPoint && (() => {
          const rowLabels = scrubPoint.rows.map(
            (r) =>
              `${r.service}: ${r.pt.value.toFixed(1)}${
                showQuantiles && r.pt.p95 !== undefined ? ` (p95 ${r.pt.p95.toFixed(1)})` : ''
              }`,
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

        {showExemplarsOverlay &&
          chart.exemplars
            .filter((ex) => !hiddenServices.has(ex.service))
            .map((ex, idx) => {
              const r = hoverIdx === idx ? 7.5 : 5.5;
              const tipY = ex.y - 48 < chart.padT ? ex.y + 12 : ex.y - 48;
              return (
                <g
                  key={`${ex.pt.exemplar_trace_id}-${idx}`}
                  className="sbx-exemplar-node"
                  data-testid={
                    ex.isPrimaryForTrace ? `exemplar-${ex.pt.exemplar_trace_id}` : undefined
                  }
                  role="button"
                  tabIndex={0}
                  aria-label={`Jump to exemplar trace ${ex.pt.exemplar_trace_id} (row ${idx + 1})`}
                  style={{ cursor: 'pointer' }}
                  onMouseEnter={() => setHoverIdx(idx)}
                  onMouseLeave={() => setHoverIdx(null)}
                  onFocus={() => setHoverIdx(idx)}
                  onBlur={() => setHoverIdx(null)}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    if (chartWrapRef.current) {
                      setContextExemplar({
                        service: ex.service,
                        pt: ex.pt,
                        anchor: chartWrapRef.current,
                      });
                    }
                  }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onJumpToTrace(ex.pt.exemplar_trace_id!, ex.pt.exemplar_span_id);
                  }}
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
                    const tipW = Math.min(236, Math.max(140, chart.plotW - 4));
                    const tipX = Math.min(
                      Math.max(chart.padL, chart.padL + chart.plotW - tipW),
                      Math.max(chart.padL, ex.x - tipW / 2),
                    );
                    return (
                      <g aria-hidden="true" pointerEvents="none" transform={`translate(${tipX}, ${tipY})`}>
                        <rect
                          width={tipW}
                          height={38}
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
                          {ex.service} · {ex.pt.value.toFixed(1)}
                          {ex.pt.p99 !== undefined ? ` (p99 ${ex.pt.p99.toFixed(1)})` : ''}
                        </text>
                        <text
                          x={8}
                          y={29}
                          fill="var(--text-muted)"
                          fontSize={9.5}
                          fontFamily="var(--font-mono)"
                        >
                          {ex.pt.exemplar_trace_id?.slice(0, 10)}…
                          {ex.pt.exemplar_span_id ? ` · ${ex.pt.exemplar_span_id.slice(0, 8)}` : ''}
                        </text>
                      </g>
                    );
                  })()}
                </g>
              );
            })}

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

      <Popover
        open={contextExemplar !== null}
        onOpenChange={(open) => {
          if (!open) setContextExemplar(null);
        }}
      >
        <PopoverContent
          anchor={contextExemplar?.anchor ?? null}
          side="top"
          align="center"
          className="sbx-m2b-popover-wide"
        >
          {contextExemplar && (
            <>
              <PopoverArrow />
              <div className="sbx-topbar-popover-head">
                <PopoverTitle>Exemplar Preview · {contextExemplar.service}</PopoverTitle>
                <PopoverClose aria-label="Close exemplar diamond preview">×</PopoverClose>
              </div>
              <PopoverDescription>
                Trace sample captured at {formatNsTimestamp(contextExemplar.pt.timestamp)}.
              </PopoverDescription>
              <div className="sbx-ui-card-meta" style={{ marginTop: 8 }}>
                <div className="sbx-ui-card-row">
                  <span>Sample value</span>
                  <span className="mono">{contextExemplar.pt.value.toFixed(2)}</span>
                </div>
                <div className="sbx-ui-card-row">
                  <span>p95 / p99</span>
                  <span className="mono">
                    {contextExemplar.pt.p95?.toFixed(1) ?? '—'} /{' '}
                    {contextExemplar.pt.p99?.toFixed(1) ?? '—'}
                  </span>
                </div>
                <div className="sbx-ui-card-row">
                  <span>Trace ID</span>
                  <span className="mono">{contextExemplar.pt.exemplar_trace_id}</span>
                </div>
              </div>
              <div className="sbx-m2b-popover-actions">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-primary sbx-btn-xs"
                  onClick={() => {
                    const pt = contextExemplar.pt;
                    setContextExemplar(null);
                    onJumpToTrace(pt.exemplar_trace_id!, pt.exemplar_span_id);
                  }}
                >
                  Inspect Waterfall
                </button>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    const tid = contextExemplar.pt.exemplar_trace_id ?? '';
                    setContextExemplar(null);
                    onPivotExplorer(
                      `logs | where trace_id == "${escapeSiqlString(tid)}" | sort by timestamp desc | limit 200`,
                    );
                  }}
                >
                  Logs SiQL
                </button>
              </div>
            </>
          )}
        </PopoverContent>
      </Popover>
    </>
  );
}
