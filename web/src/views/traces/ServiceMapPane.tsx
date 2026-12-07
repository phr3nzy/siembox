import React, { useMemo, useRef, useState } from 'react';
import {
  ChartSkeleton,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  IconClose,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  SectionSpinner,
  createHoverCardController,
  createPopoverController,
  useRovingFocus,
} from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { TopologyEdge, TopologyResponse } from '../../types';
import { formatCompactCount } from '../../utils/format';
import { useContainerWidth } from '../../utils/useContainerWidth';
import {
  TOPO_NODE_H,
  TOPO_NODE_W,
  TOPO_PILL_H,
  buildSugiyamaLayout,
  formatCompactMs,
  resolveTopologyGraph,
  truncateLabel,
  type TopoInspectorPayload,
} from './tracesUtils';

interface ServiceMapPaneProps {
  topology: TopologyResponse | null;
  topologyLoading: boolean;
  tabInstant: boolean;
  hasActiveFilters: boolean;
  resolvedContainer: HTMLElement | undefined;
  onOpenServiceTraces: (service: string) => void;
  onClearFilters: () => void;
  onConfigureOtlp: () => void;
  onPivotExplorer: (query: string) => void;
}

export function ServiceMapPane({
  topology,
  topologyLoading,
  tabInstant,
  hasActiveFilters,
  resolvedContainer,
  onOpenServiceTraces,
  onClearFilters,
  onConfigureOtlp,
  onPivotExplorer,
}: ServiceMapPaneProps) {
  const [topoZoom, setTopoZoom] = useState<'fit' | number>('fit');
  const [customPositions, setCustomPositions] = useState<Record<string, { x: number; y: number }>>(
    {},
  );
  const [hoveredService, setHoveredService] = useState<string | null>(null);
  const [draggingService, setDraggingService] = useState<string | null>(null);
  const topoViewportRef = useRef<HTMLDivElement>(null);
  const topoViewportWidth = useContainerWidth(topoViewportRef, 820);
  const topoSvgRef = useRef<SVGSVGElement>(null);
  const dragSessionRef = useRef<{
    service: string;
    pointerId: number;
    startClientX: number;
    startClientY: number;
    origX: number;
    origY: number;
    moved: boolean;
  } | null>(null);

  const [topoHover] = useState(() => createHoverCardController<TopoInspectorPayload>());
  const [topoPopover] = useState(() => createPopoverController<TopoInspectorPayload>());
  const topoSummaryRoving = useRovingFocus({ orientation: 'horizontal', loop: true });

  const defaultGraphLayout = useMemo(
    () => buildSugiyamaLayout(topology, topoViewportWidth),
    [topology, topoViewportWidth],
  );
  const resolvedGraph = useMemo(
    () => resolveTopologyGraph(defaultGraphLayout, customPositions),
    [defaultGraphLayout, customPositions],
  );
  const hasCustomPositions = Object.keys(customPositions).length > 0;

  const connectedToHovered = useMemo(() => {
    if (!hoveredService) return null;
    const set = new Set<string>([hoveredService]);
    for (const e of defaultGraphLayout.edges) {
      if (e.source === hoveredService) set.add(e.target);
      if (e.target === hoveredService) set.add(e.source);
    }
    return set;
  }, [hoveredService, defaultGraphLayout.edges]);

  const serviceNeighbors = useMemo(() => {
    const map = new Map<string, { upstream: TopologyEdge[]; downstream: TopologyEdge[] }>();
    for (const n of topology?.nodes ?? []) {
      map.set(n.service, { upstream: [], downstream: [] });
    }
    for (const e of defaultGraphLayout.edges) {
      map.get(e.source)?.downstream.push(e);
      map.get(e.target)?.upstream.push(e);
    }
    return map;
  }, [topology?.nodes, defaultGraphLayout.edges]);

  const openServiceFromMap = (service: string) => {
    topoHover.close();
    topoPopover.close();
    onOpenServiceTraces(service);
  };

  const handleNodePointerDown = (
    e: React.PointerEvent<SVGGElement>,
    service: string,
    x: number,
    y: number,
  ) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    e.stopPropagation();
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // Synthetic events in tests may omit pointer capture
    }
    dragSessionRef.current = {
      service,
      pointerId: e.pointerId,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origX: x,
      origY: y,
      moved: false,
    };
  };

  const handleNodePointerMove = (e: React.PointerEvent<SVGGElement>) => {
    const sess = dragSessionRef.current;
    if (!sess || sess.pointerId !== e.pointerId) return;

    const rawDx = e.clientX - sess.startClientX;
    const rawDy = e.clientY - sess.startClientY;
    if (!sess.moved && Math.hypot(rawDx, rawDy) < 4) return;

    sess.moved = true;
    topoHover.close();
    if (draggingService !== sess.service) {
      setDraggingService(sess.service);
    }

    const svg = topoSvgRef.current;
    const rect = svg?.getBoundingClientRect();
    const uniformScale =
      rect && rect.width > 0 && rect.height > 0
        ? Math.min(rect.width / resolvedGraph.width, rect.height / resolvedGraph.height)
        : 1;
    const invScale = uniformScale > 0 ? 1 / uniformScale : 1;

    const nextX = Math.max(16, Math.round(sess.origX + rawDx * invScale));
    const nextY = Math.max(16, Math.round(sess.origY + rawDy * invScale));

    setCustomPositions((prev) => ({
      ...prev,
      [sess.service]: { x: nextX, y: nextY },
    }));
  };

  const handleNodePointerUp = (e: React.PointerEvent<SVGGElement>, service: string) => {
    const sess = dragSessionRef.current;
    if (!sess || sess.pointerId !== e.pointerId) return;
    dragSessionRef.current = null;
    setDraggingService(null);
    try {
      if (e.currentTarget.hasPointerCapture?.(e.pointerId)) {
        e.currentTarget.releasePointerCapture(e.pointerId);
      }
    } catch {
      // Ignore
    }
    if (!sess.moved) {
      openServiceFromMap(service);
    }
  };

  const handleNodePointerCancel = () => {
    dragSessionRef.current = null;
    setDraggingService(null);
  };

  return (
    <div
      key="topology"
      className="sbx-panel sbx-tab-stage"
      data-instant={tabInstant ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <h2 className="sbx-panel-title">Service dependency graph</h2>
          {topologyLoading && topology !== null && <SectionSpinner label="Refreshing" />}
        </div>
        <div className="sbx-map-toolbar" style={{ position: 'static' }}>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Zoom out service map"
            onClick={() =>
              setTopoZoom((prev) => {
                const cur = prev === 'fit' ? 1 : prev;
                return Math.max(0.5, Math.round((cur - 0.15) * 100) / 100);
              })
            }
          >
            −
          </button>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Zoom in service map"
            onClick={() =>
              setTopoZoom((prev) => {
                const cur = prev === 'fit' ? 1 : prev;
                return Math.min(2, Math.round((cur + 0.15) * 100) / 100);
              })
            }
          >
            +
          </button>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-pressed={topoZoom === 'fit'}
            onClick={() => setTopoZoom('fit')}
          >
            Fit
          </button>
          {(hasCustomPositions || topoZoom !== 'fit') && (
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => {
                setCustomPositions({});
                setTopoZoom('fit');
              }}
            >
              Reset layout
            </button>
          )}
        </div>
      </div>

      <div className="sbx-panel-body">
        <div className="sbx-topo-viewport" ref={topoViewportRef}>
          {topology === null && topologyLoading ? (
            <ChartSkeleton height={360} variant="topology" />
          ) : resolvedGraph.positioned.length === 0 ? (
            hasActiveFilters ? (
              <EmptyState
                title="No traces match current filters"
                detail="Clear your active service, duration, or status filters to inspect topology."
                actionLabel="Clear filters"
                onAction={onClearFilters}
              />
            ) : (
              <EmptyState
                title="No traces ingested yet"
                detail="Send OpenTelemetry traces to the collector OTLP endpoint to build the service dependency map."
                actionLabel="Configure OTLP"
                onAction={onConfigureOtlp}
              />
            )
          ) : (
            <svg
              ref={topoSvgRef}
              data-testid="service-topology-svg"
              viewBox={`0 0 ${resolvedGraph.width} ${resolvedGraph.height}`}
              preserveAspectRatio="xMidYMid meet"
              width={topoZoom === 'fit' ? '100%' : Math.round(resolvedGraph.width * topoZoom)}
              height={topoZoom === 'fit' ? undefined : Math.round(resolvedGraph.height * topoZoom)}
              style={
                topoZoom === 'fit'
                  ? {
                      width: '100%',
                      height: 'auto',
                      maxHeight: 520,
                      display: 'block',
                    }
                  : {
                      width: Math.round(resolvedGraph.width * topoZoom),
                      height: Math.round(resolvedGraph.height * topoZoom),
                      display: 'block',
                    }
              }
            >
              <defs>
                <clipPath id="sbx-topo-title-clip">
                  <rect x={0} y={0} width={TOPO_NODE_W - 28} height={34} />
                </clipPath>
                <marker
                  id="sbx-arrow-cyan"
                  viewBox="0 0 10 10"
                  refX="9"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--accent-cyan)" />
                </marker>
                <marker
                  id="sbx-arrow-err"
                  viewBox="0 0 10 10"
                  refX="9"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--sev-critical)" />
                </marker>
              </defs>

              <g className="sbx-topo-edges">
                {resolvedGraph.renderedEdges.map(({ edge, path }) => {
                  const hasErr = edge.errors > 0;
                  const dimmed =
                    hoveredService !== null &&
                    edge.source !== hoveredService &&
                    edge.target !== hoveredService;
                  return (
                    <g
                      key={`edge-${edge.source}->${edge.target}`}
                      className="sbx-topo-edge-group"
                      data-dimmed={dimmed ? 'true' : 'false'}
                    >
                      <path
                        d={path}
                        fill="none"
                        stroke={hasErr ? 'var(--sev-critical)' : 'var(--accent-cyan)'}
                        strokeWidth={Math.min(3.6, 1.6 + edge.calls / 320)}
                        strokeOpacity={0.85}
                        markerEnd={hasErr ? 'url(#sbx-arrow-err)' : 'url(#sbx-arrow-cyan)'}
                      />
                    </g>
                  );
                })}
              </g>

              <g className="sbx-topo-nodes">
                {resolvedGraph.positioned.map(({ x, y, node }) => {
                  const errRate = node.calls > 0 ? (node.errors / node.calls) * 100 : 0;
                  const isDragging = draggingService === node.service;
                  const dimmed =
                    connectedToHovered !== null && !connectedToHovered.has(node.service);

                  return (
                    <g
                      key={node.service}
                      data-testid={`topo-node-${node.service}`}
                      className="sbx-topo-node"
                      data-dragging={isDragging ? 'true' : 'false'}
                      data-dimmed={dimmed ? 'true' : 'false'}
                      role="button"
                      tabIndex={0}
                      aria-label={`Filter traces for ${node.service}`}
                      transform={`translate(${x}, ${y})`}
                      onMouseEnter={(e) => {
                        setHoveredService(node.service);
                        if (!draggingService) {
                          void topoHover.open({
                            payload: { kind: 'node', node },
                            anchor: e.currentTarget,
                          });
                        }
                      }}
                      onMouseLeave={() => {
                        setHoveredService((prev) => (prev === node.service ? null : prev));
                        topoHover.close();
                      }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        topoHover.close();
                        void topoPopover.open({
                          payload: { kind: 'node', node },
                          anchor: { x: e.clientX, y: e.clientY },
                        });
                      }}
                      onPointerDown={(e) => handleNodePointerDown(e, node.service, x, y)}
                      onPointerMove={handleNodePointerMove}
                      onPointerUp={(e) => handleNodePointerUp(e, node.service)}
                      onPointerCancel={handleNodePointerCancel}
                      onClick={(e) => {
                        if (e.detail === 0) {
                          openServiceFromMap(node.service);
                        }
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          openServiceFromMap(node.service);
                        } else if (e.key === 'i' || (e.shiftKey && e.key === 'F10')) {
                          e.preventDefault();
                          void topoPopover.open({
                            payload: { kind: 'node', node },
                            anchor: e.currentTarget,
                          });
                        } else if (e.altKey && e.key.startsWith('Arrow')) {
                          e.preventDefault();
                          const step = 20;
                          const dx =
                            e.key === 'ArrowRight' ? step : e.key === 'ArrowLeft' ? -step : 0;
                          const dy =
                            e.key === 'ArrowDown' ? step : e.key === 'ArrowUp' ? -step : 0;
                          setCustomPositions((prev) => ({
                            ...prev,
                            [node.service]: {
                              x: Math.max(16, x + dx),
                              y: Math.max(16, y + dy),
                            },
                          }));
                        }
                      }}
                    >
                      <rect
                        className="sbx-topo-card"
                        width={TOPO_NODE_W}
                        height={TOPO_NODE_H}
                        rx={8}
                        fill="var(--bg-elevated)"
                        stroke={node.errors > 0 ? 'var(--sev-critical)' : 'var(--accent-cyan)'}
                        strokeWidth={1.4}
                      />

                      <g fill="var(--text-muted)" opacity={0.65}>
                        <circle cx={TOPO_NODE_W - 18} cy={16} r={1.3} />
                        <circle cx={TOPO_NODE_W - 13} cy={16} r={1.3} />
                        <circle cx={TOPO_NODE_W - 18} cy={21} r={1.3} />
                        <circle cx={TOPO_NODE_W - 13} cy={21} r={1.3} />
                      </g>

                      {node.service.length > 22 && <title>{node.service}</title>}
                      <circle
                        cx={15}
                        cy={20}
                        r={3.5}
                        fill={node.errors > 0 ? 'var(--sev-critical)' : 'var(--sev-ok)'}
                      />
                      <text
                        aria-hidden="true"
                        x={25}
                        y={24}
                        clipPath="url(#sbx-topo-title-clip)"
                        fill="var(--text-primary)"
                        fontWeight={600}
                        fontSize={12.5}
                        fontFamily="var(--font-mono)"
                      >
                        {truncateLabel(node.service, 22)}
                      </text>

                      <text
                        aria-hidden="true"
                        x={14}
                        y={48}
                        fill="var(--text-secondary)"
                        fontSize={11}
                        fontFamily="var(--font-mono)"
                      >
                        {formatCompactCount(node.calls)} req · {errRate.toFixed(1)}% err
                      </text>

                      <line
                        x1={12}
                        y1={59}
                        x2={TOPO_NODE_W - 12}
                        y2={59}
                        stroke="var(--border-hairline)"
                      />

                      <text
                        aria-hidden="true"
                        x={14}
                        y={75}
                        fill="var(--text-muted)"
                        fontSize={10}
                        fontFamily="var(--font-mono)"
                      >
                        p50 {formatCompactMs(node.p50_ms)} · p95 {formatCompactMs(node.p95_ms)} ·
                        p99 {formatCompactMs(node.p99_ms)}
                      </text>
                    </g>
                  );
                })}
              </g>

              <g className="sbx-topo-labels">
                {resolvedGraph.renderedEdges.map(({ edge, label, pillW, labelX, labelY }) => {
                  const dimmed =
                    hoveredService !== null &&
                    edge.source !== hoveredService &&
                    edge.target !== hoveredService;
                  return (
                    <g
                      key={`pill-${edge.source}->${edge.target}`}
                      className="sbx-topo-edge-pill sbx-topo-edge-pill-btn"
                      data-dimmed={dimmed ? 'true' : 'false'}
                      transform={`translate(${labelX.toFixed(1)}, ${labelY.toFixed(1)})`}
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect edge ${edge.source} to ${edge.target}: ${label}`}
                      onMouseEnter={(e) => {
                        void topoHover.open({
                          payload: { kind: 'edge', edge },
                          anchor: e.currentTarget,
                        });
                      }}
                      onMouseLeave={() => topoHover.close()}
                      onClick={(e) => {
                        e.stopPropagation();
                        topoHover.close();
                        void topoPopover.open({
                          payload: { kind: 'edge', edge },
                          anchor: e.currentTarget,
                        });
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          void topoPopover.open({
                            payload: { kind: 'edge', edge },
                            anchor: e.currentTarget,
                          });
                        }
                      }}
                    >
                      <rect
                        x={-pillW / 2}
                        y={-11}
                        width={pillW}
                        height={TOPO_PILL_H}
                        rx={5}
                        fill="var(--bg-surface)"
                        stroke={
                          edge.errors > 0 ? 'rgba(244, 63, 94, 0.45)' : 'var(--border-strong)'
                        }
                      />
                      <text
                        aria-hidden="true"
                        x={0}
                        y={3.5}
                        textAnchor="middle"
                        fill="var(--text-primary)"
                        fontSize={10}
                        fontFamily="var(--font-mono)"
                      >
                        {label}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          )}
        </div>
      </div>

      {resolvedGraph.positioned.length > 0 && (
        <div className="sbx-topo-summary-strip" role="group" aria-label="Service RED quick inspect">
          <span style={{ fontSize: 11, color: 'var(--text-muted)', marginRight: 4 }}>Services:</span>
          {resolvedGraph.positioned.map(({ node }) => {
            const errRate = node.calls > 0 ? (node.errors / node.calls) * 100 : 0;
            const errRateText = `${errRate.toFixed(1)}% err`;
            const chipProps = topoSummaryRoving.getItemProps<HTMLButtonElement>(node.service, {
              props: {
                className: `sbx-chip ${node.errors > 0 ? 'active' : ''}`,
                'aria-label': `${node.service} ${errRateText} — Inspect RED metrics`,
                onClick: (e) => {
                  void topoPopover.open({
                    payload: { kind: 'node', node },
                    anchor: e.currentTarget,
                  });
                },
              },
            });
            return (
              <button key={node.service} type="button" {...chipProps}>
                <span>{node.service}</span>{' '}
                <span style={{ color: node.errors > 0 ? 'var(--sev-critical-text)' : 'var(--text-muted)' }}>
                  {errRateText}
                </span>
              </button>
            );
          })}
        </div>
      )}

      <HoverCard controller={topoHover} delay={160} closeDelay={100} container={resolvedContainer}>
        <HoverCardContent<TopoInspectorPayload> side="top" align="center" container={resolvedContainer}>
          {(state) => {
            const p = state.payload;
            if (!p) return null;
            if (p.kind === 'node') {
              const { node } = p;
              const errRate = node.calls > 0 ? (node.errors / node.calls) * 100 : 0;
              const rel = serviceNeighbors.get(node.service);
              return (
                <>
                  <HoverCardArrow />
                  <div className="sbx-ui-card-meta">
                    <div className="sbx-ui-card-title mono">{node.service}</div>
                    <div className="sbx-ui-card-row">
                      <span>Throughput / Errors</span>
                      <span className="mono">
                        {formatCompactCount(node.calls)} req ({errRate.toFixed(1)}% err)
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>RED Latency</span>
                      <span className="mono">
                        p50 {formatCompactMs(node.p50_ms)} · p95 {formatCompactMs(node.p95_ms)} ·
                        p99 {formatCompactMs(node.p99_ms)}
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Topology links</span>
                      <span className="mono">
                        {rel?.upstream.length ?? 0} in / {rel?.downstream.length ?? 0} out
                      </span>
                    </div>
                  </div>
                </>
              );
            }
            const { edge } = p;
            const errRate = edge.calls > 0 ? (edge.errors / edge.calls) * 100 : 0;
            return (
              <>
                <HoverCardArrow />
                <div className="sbx-ui-card-meta">
                  <div className="sbx-ui-card-title mono">
                    {edge.source} → {edge.target}
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>Calls / Error Rate</span>
                    <span className="mono">
                      {formatCompactCount(edge.calls)} ({errRate.toFixed(1)}% err)
                    </span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>Latency</span>
                    <span className="mono">
                      p95 {formatCompactMs(edge.p95_ms)}
                      {edge.p99_ms !== undefined ? ` · p99 ${formatCompactMs(edge.p99_ms)}` : ''}
                    </span>
                  </div>
                </div>
              </>
            );
          }}
        </HoverCardContent>
      </HoverCard>

      <Popover controller={topoPopover} container={resolvedContainer}>
        <PopoverContent<TopoInspectorPayload>
          side="bottom"
          align="center"
          container={resolvedContainer}
          style={{ width: 'min(340px, var(--available-width, calc(100vw - 24px)))' }}
        >
          {(state) => {
            const p = state.payload;
            if (!p) return null;
            if (p.kind === 'node') {
              const { node } = p;
              const errRate = node.calls > 0 ? (node.errors / node.calls) * 100 : 0;
              const rel = serviceNeighbors.get(node.service);
              return (
                <>
                  <PopoverArrow />
                  <div className="sbx-topbar-popover-head">
                    <PopoverTitle className="mono">{node.service}</PopoverTitle>
                    <PopoverClose aria-label="Close service topology details">
                      <IconClose size={11} />
                    </PopoverClose>
                  </div>
                  <PopoverDescription className="mono">
                    {formatCompactCount(node.calls)} calls · {node.errors} errors (
                    {errRate.toFixed(1)}%) · p50 {formatCompactMs(node.p50_ms)} · p95{' '}
                    {formatCompactMs(node.p95_ms)} · p99 {formatCompactMs(node.p99_ms)}
                  </PopoverDescription>
                  {rel && (rel.upstream.length > 0 || rel.downstream.length > 0) && (
                    <div style={{ display: 'grid', gap: 6, marginTop: 8, fontSize: 11 }}>
                      {rel.upstream.length > 0 && (
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', alignItems: 'center' }}>
                          <span style={{ color: 'var(--text-muted)' }}>Upstream:</span>
                          {rel.upstream.map((u) => (
                            <button
                              key={u.source}
                              type="button"
                              className="sbx-chip"
                              onClick={() => openServiceFromMap(u.source)}
                            >
                              {u.source}
                            </button>
                          ))}
                        </div>
                      )}
                      {rel.downstream.length > 0 && (
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', alignItems: 'center' }}>
                          <span style={{ color: 'var(--text-muted)' }}>Downstream:</span>
                          {rel.downstream.map((d) => (
                            <button
                              key={d.target}
                              type="button"
                              className="sbx-chip"
                              onClick={() => openServiceFromMap(d.target)}
                            >
                              {d.target}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                  <div className="sbx-topbar-popover-actions">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs sbx-btn-primary"
                      onClick={() => openServiceFromMap(node.service)}
                    >
                      Filter Service Traces
                    </button>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => {
                        topoPopover.close();
                        onPivotExplorer(
                          `logs | where service == "${node.service}" | sort by timestamp desc | limit 200`,
                        );
                      }}
                    >
                      Service Logs in Explorer
                    </button>
                  </div>
                </>
              );
            }

            const { edge } = p;
            const errRate = edge.calls > 0 ? (edge.errors / edge.calls) * 100 : 0;
            return (
              <>
                <PopoverArrow />
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle className="mono">
                    {edge.source} → {edge.target}
                  </PopoverTitle>
                  <PopoverClose aria-label="Close edge topology details">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <PopoverDescription className="mono">
                  {formatCompactCount(edge.calls)} calls · {edge.errors} errors ({errRate.toFixed(1)}
                  %) · p95 {formatCompactMs(edge.p95_ms)}
                  {edge.p99_ms !== undefined ? ` · p99 ${formatCompactMs(edge.p99_ms)}` : ''}
                </PopoverDescription>
                <div className="sbx-topbar-popover-actions">
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs sbx-btn-primary"
                    onClick={() => openServiceFromMap(edge.target)}
                  >
                    Filter {edge.target} Traces
                  </button>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => {
                      topoPopover.close();
                      onPivotExplorer(
                        `spans | where service == "${edge.target}" | sort by timestamp desc | limit 200`,
                      );
                    }}
                  >
                    Target Spans in Explorer
                  </button>
                </div>
              </>
            );
          }}
        </PopoverContent>
      </Popover>
    </div>
  );
}
