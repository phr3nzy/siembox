import React, { useMemo, useRef, useState } from 'react';
import type { CommandGraphEdge, CommandGraphNode } from '../types';
import { formatCompactCount } from '../utils/format';

interface TacticalGraphProps {
  nodes: CommandGraphNode[];
  edges: CommandGraphEdge[];
  selectedNodeId?: string | null;
  onSelectNode: (node: CommandGraphNode) => void;
}

const NODE_W = 204;
const NODE_H = 82;
const COL_GAP = 144;
const ROW_GAP = 42;
const PAD_X = 28;
const PAD_Y = 44;
const PILL_H = 20;

interface CubicCurve {
  x1: number;
  y1: number;
  cx1: number;
  cy1: number;
  cx2: number;
  cy2: number;
  x2: number;
  y2: number;
}

function evalCubicAt(c: CubicCurve, t: number): { x: number; y: number } {
  const mt = 1 - t;
  const mt2 = mt * mt;
  const t2 = t * t;
  return {
    x: mt2 * mt * c.x1 + 3 * mt2 * t * c.cx1 + 3 * mt * t2 * c.cx2 + t2 * t * c.x2,
    y: mt2 * mt * c.y1 + 3 * mt2 * t * c.cy1 + 3 * mt * t2 * c.cy2 + t2 * t * c.y2,
  };
}

function truncateText(text: string, maxChars: number): string {
  return text.length > maxChars ? `${text.slice(0, maxChars - 1)}…` : text;
}

function formatCompactMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '0ms';
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
  if (ms >= 10) return `${ms.toFixed(0)}ms`;
  return `${ms.toFixed(1)}ms`;
}

function computeSmartEdge(
  src: { x: number; y: number },
  dst: { x: number; y: number },
  obstacles: Array<{ x: number; y: number }>,
  pairOffset = 0
): { path: string; curve: CubicCurve; labelX: number; labelY: number } {
  const srcCx = src.x + NODE_W / 2;
  const srcCy = src.y + NODE_H / 2;
  const dstCx = dst.x + NODE_W / 2;
  const dstCy = dst.y + NODE_H / 2;

  let x1: number;
  let y1: number;
  let x2: number;
  let y2: number;
  let cx1: number;
  let cy1: number;
  let cx2: number;
  let cy2: number;

  const isLeftToRight = dst.x >= src.x + NODE_W * 0.55;
  const isRightToLeft = !isLeftToRight && dst.x + NODE_W <= src.x + NODE_W * 0.45;

  if (isLeftToRight || isRightToLeft) {
    x1 = isLeftToRight ? src.x + NODE_W : src.x;
    y1 = srcCy + pairOffset;
    x2 = isLeftToRight ? dst.x : dst.x + NODE_W;
    y2 = dstCy + pairOffset;
    const span = Math.max(46, Math.abs(x2 - x1) * 0.48);
    cx1 = isLeftToRight ? x1 + span : x1 - span;
    cy1 = y1;
    cx2 = isLeftToRight ? x2 - span : x2 + span;
    cy2 = y2;

    const minCorridorX = Math.min(x1, x2) + 8;
    const maxCorridorX = Math.max(x1, x2) - 8;
    const blocking = obstacles.filter((obs) => {
      if (obs.x + NODE_W < minCorridorX || obs.x > maxCorridorX) return false;
      const ox = obs.x + NODE_W / 2;
      const frac = Math.max(0, Math.min(1, (ox - x1) / (x2 - x1 || 1)));
      const lineY = y1 + (y2 - y1) * frac;
      return lineY >= obs.y - 22 && lineY <= obs.y + NODE_H + 22;
    });

    if (blocking.length > 0) {
      const minTop = Math.min(...blocking.map((o) => o.y));
      const maxBot = Math.max(...blocking.map((o) => o.y + NODE_H));
      const avgY = (y1 + y2) / 2;
      const midAbove = minTop - 30;
      const midBelow = maxBot + 30;
      const targetMidY =
        midAbove >= 26 && Math.abs(midAbove - avgY) <= Math.abs(midBelow - avgY)
          ? midAbove
          : midBelow;
      const ctrlY = Math.max(12, (targetMidY - 0.25 * avgY) / 0.75);
      cy1 = ctrlY;
      cy2 = ctrlY;
    }
  } else {
    const topY = Math.min(src.y, dst.y) + NODE_H;
    const botY = Math.max(src.y, dst.y);
    const blockingVert = obstacles.filter(
      (obs) =>
        obs.y + NODE_H > topY + 4 &&
        obs.y < botY - 4 &&
        srcCx >= obs.x - 20 &&
        srcCx <= obs.x + NODE_W + 20
    );

    if (blockingVert.length > 0) {
      x1 = src.x + NODE_W;
      y1 = srcCy + pairOffset;
      x2 = dst.x + NODE_W;
      y2 = dstCy + pairOffset;
      const maxRight = Math.max(x1, x2, ...blockingVert.map((o) => o.x + NODE_W));
      const avgX = (x1 + x2) / 2;
      const targetMidX = maxRight + 84;
      const ctrlX = (targetMidX - 0.25 * avgX) / 0.75;
      cx1 = ctrlX;
      cy1 = y1;
      cx2 = ctrlX;
      cy2 = y2;
    } else if (dstCy >= srcCy) {
      x1 = srcCx + pairOffset;
      y1 = src.y + NODE_H;
      x2 = dstCx + pairOffset;
      y2 = dst.y;
      const span = Math.max(36, Math.abs(y2 - y1) * 0.5);
      cx1 = x1;
      cy1 = y1 + span;
      cx2 = x2;
      cy2 = y2 - span;
    } else {
      x1 = srcCx + pairOffset;
      y1 = src.y;
      x2 = dstCx + pairOffset;
      y2 = dst.y + NODE_H;
      const span = Math.max(36, Math.abs(y1 - y2) * 0.5);
      cx1 = x1;
      cy1 = y1 - span;
      cx2 = x2;
      cy2 = y2 + span;
    }
  }

  const curve: CubicCurve = { x1, y1, cx1, cy1, cx2, cy2, x2, y2 };
  const mid = evalCubicAt(curve, 0.5);
  return {
    path: `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${cx1.toFixed(1)} ${cy1.toFixed(1)}, ${cx2.toFixed(1)} ${cy2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`,
    curve,
    labelX: mid.x,
    labelY: mid.y,
  };
}

function edgePillLabel(edge: CommandGraphEdge): string {
  if (edge.badge) return edge.badge;
  if (edge.blocked_count && edge.blocked_count > 0) {
    return `${formatCompactCount(edge.blocked_count)} blocked`;
  }
  if (edge.calls && edge.calls > 0 && edge.p95_ms && edge.p95_ms > 0) {
    return `${formatCompactCount(edge.calls)} · ${formatCompactMs(edge.p95_ms)}`;
  }
  if (edge.calls && edge.calls > 0) {
    return `${formatCompactCount(edge.calls)} req`;
  }
  return '';
}

function statusStroke(node: CommandGraphNode, isSelected: boolean): string {
  if (isSelected) return 'var(--accent-cyan)';
  if (node.status === 'critical') return 'var(--sev-critical)';
  if (node.status === 'warn') return 'var(--sev-high)';
  return 'var(--border-strong)';
}

function statusDotFill(node: CommandGraphNode): string {
  if (node.status === 'critical') return 'var(--sev-critical)';
  if (node.status === 'warn') return 'var(--sev-high)';
  return 'var(--sev-ok)';
}

function nodeSubline(node: CommandGraphNode): string {
  if (node.asset_type === 'actor') {
    const n = Math.max(1, node.active_stories);
    return `${n} active ${n === 1 ? 'story' : 'stories'}`;
  }
  if (node.asset_type === 'waf') {
    const blk = node.waf_blocks ?? 0;
    return `${formatCompactCount(blk)} blocked · ${formatCompactCount(node.calls)} req`;
  }
  if (node.asset_type === 'egress') {
    return `${formatCompactCount(Math.max(1, node.calls))} outbound hits`;
  }
  if (node.asset_type === 'datastore') {
    if (node.calls > 0) {
      return `${formatCompactCount(node.calls)} ops · p95 ${formatCompactMs(node.p95_ms)}`;
    }
    return node.environment ? `datastore · ${node.environment}` : 'datastore';
  }
  if (node.calls > 0) {
    const errPct = node.error_rate >= 10 ? node.error_rate.toFixed(0) : node.error_rate.toFixed(1);
    return `${formatCompactCount(node.calls)} req · ${errPct}% err · ${formatCompactMs(node.p95_ms)}`;
  }
  const ctrs = node.running_containers ?? 0;
  return ctrs > 0 ? `${ctrs} active ${ctrs === 1 ? 'container' : 'containers'}` : node.environment || 'service';
}

function nodeRightTag(node: CommandGraphNode): { text: string; bg: string; color: string } | null {
  if (node.drift_status === 'drifted') {
    return { text: 'DRIFT', bg: 'rgba(244, 63, 94, 0.18)', color: '#fda4af' };
  }
  if (node.drift_status === 'unscanned') {
    return { text: 'UNSCANNED', bg: 'rgba(245, 158, 11, 0.18)', color: '#fcd34d' };
  }
  if (node.toxic_score >= 55) {
    return {
      text: `RISK ${node.toxic_score}`,
      bg: node.toxic_score >= 80 ? 'rgba(244, 63, 94, 0.18)' : 'rgba(245, 158, 11, 0.18)',
      color: node.toxic_score >= 80 ? '#fda4af' : '#fcd34d',
    };
  }
  if (node.asset_type === 'waf' && (node.waf_blocks ?? 0) > 0) {
    return { text: 'WAF', bg: 'rgba(245, 158, 11, 0.16)', color: '#fcd34d' };
  }
  if (node.asset_type === 'actor') {
    return { text: 'ACTOR', bg: 'rgba(244, 63, 94, 0.18)', color: '#fda4af' };
  }
  if (node.asset_type === 'egress' && node.status === 'critical') {
    return { text: 'NEW', bg: 'rgba(244, 63, 94, 0.18)', color: '#fda4af' };
  }
  return null;
}

function postureSummary(counts?: Record<string, number>): string {
  if (!counts) return '';
  const order: Array<[string, string]> = [
    ['sast', 'SAST'],
    ['dast', 'DAST'],
    ['sca', 'SCA'],
    ['secret', 'SEC'],
    ['iac', 'IaC'],
    ['misconfig', 'CFG'],
    ['container', 'IMG'],
  ];
  const parts: string[] = [];
  for (const [k, label] of order) {
    const v = counts[k] ?? 0;
    if (v > 0) parts.push(`${label} ${v}`);
  }
  return parts.slice(0, 3).join(' · ');
}

export function TacticalGraph({
  nodes,
  edges,
  selectedNodeId,
  onSelectNode,
}: TacticalGraphProps) {
  const svgRef = useRef<SVGSVGElement>(null);
  const [customPositions, setCustomPositions] = useState<Record<string, { x: number; y: number }>>(
    {}
  );
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const dragSessionRef = useRef<{
    nodeId: string;
    pointerId: number;
    startClientX: number;
    startClientY: number;
    origX: number;
    origY: number;
    moved: boolean;
  } | null>(null);

  // Assign discrete visual columns: layer 0 (Actors), layer 1 (WAF), layer 2 services
  // split cleanly into upstream/downstream sub-columns when service->service edges exist,
  // and final column for layer 3 (Datastores & Outbound Egress).
  const baseLayout = useMemo(() => {
    const svcIds = new Set(nodes.filter((n) => n.layer === 2).map((n) => n.id));
    const svcInbound = new Map<string, number>();
    for (const id of svcIds) svcInbound.set(id, 0);
    for (const e of edges) {
      if (svcIds.has(e.source) && svcIds.has(e.target) && e.source !== e.target) {
        svcInbound.set(e.target, (svcInbound.get(e.target) ?? 0) + 1);
      }
    }
    const hasServiceChain = Array.from(svcInbound.values()).some((cnt) => cnt > 0);

    const colBuckets = new Map<number, { header: string; nodes: CommandGraphNode[] }>();
    const pushCol = (colIdx: number, header: string, node: CommandGraphNode) => {
      let bucket = colBuckets.get(colIdx);
      if (!bucket) {
        bucket = { header, nodes: [] };
        colBuckets.set(colIdx, bucket);
      }
      bucket.nodes.push(node);
    };

    for (const n of nodes) {
      if (n.layer <= 0) {
        pushCol(0, 'Actors', n);
      } else if (n.layer === 1) {
        pushCol(1, 'WAF / Edge', n);
      } else if (n.layer === 2) {
        if (hasServiceChain && (svcInbound.get(n.id) ?? 0) > 0) {
          pushCol(3, 'Core Services', n);
        } else {
          pushCol(2, hasServiceChain ? 'Edge Services' : 'Services', n);
        }
      } else {
        pushCol(hasServiceChain ? 4 : 3, 'Datastores & Egress', n);
      }
    }

    const sortedCols = Array.from(colBuckets.entries()).sort((a, b) => a[0] - b[0]);
    const maxRows = Math.max(1, ...sortedCols.map(([, b]) => b.nodes.length));
    const totalColH = maxRows * NODE_H + Math.max(0, maxRows - 1) * ROW_GAP;

    const positioned: Array<{ node: CommandGraphNode; x: number; y: number }> = [];
    const columnHeaders: Array<{ x: number; label: string }> = [];

    sortedCols.forEach(([, bucket], visualCol) => {
      const colX = PAD_X + visualCol * (NODE_W + COL_GAP);
      columnHeaders.push({ x: colX, label: bucket.header });
      const colH = bucket.nodes.length * NODE_H + Math.max(0, bucket.nodes.length - 1) * ROW_GAP;
      const startY = PAD_Y + Math.round((totalColH - colH) / 2);
      bucket.nodes.forEach((node, rowIdx) => {
        positioned.push({
          node,
          x: colX,
          y: startY + rowIdx * (NODE_H + ROW_GAP),
        });
      });
    });

    return { positioned, columnHeaders };
  }, [nodes, edges]);

  const resolvedGraph = useMemo(() => {
    const posById = new Map<string, { node: CommandGraphNode; x: number; y: number }>();
    let maxX = 560;
    let maxY = 260;

    const allPositioned = baseLayout.positioned.map((p) => {
      const custom = customPositions[p.node.id];
      const x = custom ? custom.x : p.x;
      const y = custom ? custom.y : p.y;
      maxX = Math.max(maxX, x + NODE_W + PAD_X);
      maxY = Math.max(maxY, y + NODE_H + PAD_Y);
      const entry = { node: p.node, x, y };
      posById.set(p.node.id, entry);
      return entry;
    });

    const pairSet = new Set(edges.map((e) => `${e.source}->${e.target}`));

    const rawEdges = edges
      .map((edge) => {
        const src = posById.get(edge.source);
        const dst = posById.get(edge.target);
        if (!src || !dst) return null;
        const obstacles = allPositioned
          .filter((p) => p.node.id !== edge.source && p.node.id !== edge.target)
          .map((p) => ({ x: p.x, y: p.y }));
        const hasReverse = pairSet.has(`${edge.target}->${edge.source}`);
        const pairOffset = hasReverse ? (edge.source < edge.target ? -10 : 10) : 0;
        const geom = computeSmartEdge(src, dst, obstacles, pairOffset);
        const pillText = edgePillLabel(edge);
        const pillW = pillText ? Math.max(66, Math.round(pillText.length * 6.4 + 16)) : 0;
        return {
          edge,
          path: geom.path,
          curve: geom.curve,
          pillText,
          pillW,
          labelX: geom.labelX,
          labelY: geom.labelY,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    // Relax edge pills against node boxes and against each other
    const pillEdges = rawEdges.filter((e) => e.pillW > 0);
    for (let iter = 0; iter < 8; iter++) {
      for (const item of pillEdges) {
        for (const n of allPositioned) {
          const halfW = item.pillW / 2 + 5;
          const halfH = PILL_H / 2 + 5;
          if (
            item.labelX + halfW > n.x &&
            item.labelX - halfW < n.x + NODE_W &&
            item.labelY + halfH > n.y &&
            item.labelY - halfH < n.y + NODE_H
          ) {
            const nCy = n.y + NODE_H / 2;
            item.labelY =
              item.labelY < nCy ? Math.max(24, n.y - halfH) : n.y + NODE_H + halfH;
          }
        }
      }
      for (let i = 0; i < pillEdges.length; i++) {
        for (let j = i + 1; j < pillEdges.length; j++) {
          const a = pillEdges[i];
          const b = pillEdges[j];
          const minDx = (a.pillW + b.pillW) / 2 + 6;
          const minDy = PILL_H + 6;
          if (Math.abs(a.labelX - b.labelX) < minDx && Math.abs(a.labelY - b.labelY) < minDy) {
            const push = (minDy - Math.abs(a.labelY - b.labelY)) / 2 + 1;
            if (a.labelY <= b.labelY) {
              a.labelY = Math.max(24, a.labelY - push);
              b.labelY += push;
            } else {
              a.labelY += push;
              b.labelY = Math.max(24, b.labelY - push);
            }
          }
        }
      }
    }

    for (const item of rawEdges) {
      if (item.pillW > 0) {
        maxX = Math.max(maxX, item.labelX + item.pillW / 2 + 20);
        maxY = Math.max(maxY, item.labelY + PILL_H / 2 + 20);
      }
      maxX = Math.max(maxX, item.curve.cx1 + 20, item.curve.cx2 + 20);
      maxY = Math.max(maxY, item.curve.cy1 + 20, item.curve.cy2 + 20);
    }

    return {
      positioned: allPositioned,
      renderedEdges: rawEdges,
      width: Math.round(maxX),
      height: Math.round(maxY),
    };
  }, [baseLayout, customPositions, edges]);

  const activeFocusId = hoveredId ?? selectedNodeId ?? null;
  const connectedIds = useMemo(() => {
    if (!activeFocusId) return null;
    const set = new Set<string>([activeFocusId]);
    for (const e of edges) {
      if (e.source === activeFocusId) set.add(e.target);
      if (e.target === activeFocusId) set.add(e.source);
    }
    return set;
  }, [activeFocusId, edges]);

  const hasCustomPositions = Object.keys(customPositions).length > 0;

  const handlePointerDown = (
    e: React.PointerEvent<SVGGElement>,
    node: CommandGraphNode,
    x: number,
    y: number
  ) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    e.stopPropagation();
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // Synthetic test events may omit pointer capture
    }
    dragSessionRef.current = {
      nodeId: node.id,
      pointerId: e.pointerId,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origX: x,
      origY: y,
      moved: false,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<SVGGElement>) => {
    const sess = dragSessionRef.current;
    if (!sess || sess.pointerId !== e.pointerId) return;
    const rawDx = e.clientX - sess.startClientX;
    const rawDy = e.clientY - sess.startClientY;
    if (!sess.moved && Math.hypot(rawDx, rawDy) < 4) return;

    sess.moved = true;
    if (draggingId !== sess.nodeId) setDraggingId(sess.nodeId);

    const rect = svgRef.current?.getBoundingClientRect();
    const uniformScale =
      rect && rect.width > 0 && rect.height > 0
        ? Math.min(rect.width / resolvedGraph.width, rect.height / resolvedGraph.height)
        : 1;
    const invScale = uniformScale > 0 ? 1 / uniformScale : 1;

    const nextX = Math.max(16, Math.round(sess.origX + rawDx * invScale));
    const nextY = Math.max(24, Math.round(sess.origY + rawDy * invScale));
    setCustomPositions((prev) => ({ ...prev, [sess.nodeId]: { x: nextX, y: nextY } }));
  };

  const handlePointerUp = (e: React.PointerEvent<SVGGElement>, node: CommandGraphNode) => {
    const sess = dragSessionRef.current;
    if (!sess || sess.pointerId !== e.pointerId) return;
    dragSessionRef.current = null;
    setDraggingId(null);
    try {
      if (e.currentTarget.hasPointerCapture?.(e.pointerId)) {
        e.currentTarget.releasePointerCapture(e.pointerId);
      }
    } catch {
      // Ignore
    }
    if (!sess.moved) {
      onSelectNode(node);
    }
  };

  const handlePointerCancel = () => {
    dragSessionRef.current = null;
    setDraggingId(null);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, minWidth: 0 }}>
      {hasCustomPositions && (
        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => setCustomPositions({})}
          >
            Reset layout
          </button>
        </div>
      )}

      <div className="sbx-topo-viewport">
        {resolvedGraph.positioned.length === 0 ? (
          <div style={{ padding: 36, textAlign: 'center', color: 'var(--text-muted)' }}>
            No runtime assets or telemetry graph edges discovered in this window.
          </div>
        ) : (
          <svg
            ref={svgRef}
            data-testid="tactical-graph-svg"
            viewBox={`0 0 ${resolvedGraph.width} ${resolvedGraph.height}`}
            width={resolvedGraph.width}
            height={resolvedGraph.height}
            style={{ width: resolvedGraph.width, height: resolvedGraph.height, display: 'block' }}
          >
            <defs>
              <marker
                id="sbx-tac-arrow-cyan"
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
                id="sbx-tac-arrow-err"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--sev-critical)" />
              </marker>
              <marker
                id="sbx-tac-arrow-warn"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--sev-high)" />
              </marker>
            </defs>

            {/* Subtle Layer Column Headers */}
            <g className="sbx-tactical-headers">
              {baseLayout.columnHeaders.map((col) => (
                <text
                  key={`${col.x}-${col.label}`}
                  x={col.x + 2}
                  y={22}
                  fontSize={10.5}
                  fontWeight={600}
                  letterSpacing="0.04em"
                  fill="var(--text-muted)"
                >
                  {col.label.toUpperCase()}
                </text>
              ))}
            </g>

            {/* Layer 1: Directed Tactical Edges */}
            <g className="sbx-topo-edges">
              {resolvedGraph.renderedEdges.map(({ edge, path }) => {
                const isAnom = Boolean(edge.anomalous || edge.kind === 'tls_anomaly');
                const isWafBlk = (edge.blocked_count ?? 0) > 0;
                const hasErr = (edge.errors ?? 0) > 0;
                const stroke = isAnom || hasErr
                  ? 'var(--sev-critical)'
                  : isWafBlk
                  ? 'var(--sev-high)'
                  : 'var(--accent-cyan)';
                const marker = isAnom || hasErr
                  ? 'url(#sbx-tac-arrow-err)'
                  : isWafBlk
                  ? 'url(#sbx-tac-arrow-warn)'
                  : 'url(#sbx-tac-arrow-cyan)';
                const dimmed =
                  activeFocusId !== null &&
                  edge.source !== activeFocusId &&
                  edge.target !== activeFocusId;
                return (
                  <g
                    key={edge.id}
                    className="sbx-topo-edge-group"
                    data-dimmed={dimmed ? 'true' : 'false'}
                  >
                    <path
                      d={path}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={isAnom ? 2.2 : 1.7}
                      strokeDasharray={isAnom ? '6 4' : undefined}
                      strokeOpacity={0.88}
                      markerEnd={marker}
                    />
                  </g>
                );
              })}
            </g>

            {/* Layer 2: Draggable Code-to-Runtime Asset Nodes */}
            <g className="sbx-topo-nodes">
              {resolvedGraph.positioned.map(({ node, x, y }) => {
                const isSelected = selectedNodeId === node.id;
                const isDragging = draggingId === node.id;
                const dimmed = connectedIds !== null && !connectedIds.has(node.id);
                const rightTag = nodeRightTag(node);
                const posture = postureSummary(node.posture_counts);

                return (
                  <g
                    key={node.id}
                    data-testid={`tactical-node-${node.id}`}
                    className="sbx-topo-node sbx-tactical-node"
                    data-selected={isSelected ? 'true' : 'false'}
                    data-dragging={isDragging ? 'true' : 'false'}
                    data-dimmed={dimmed ? 'true' : 'false'}
                    role="button"
                    tabIndex={0}
                    aria-label={`Inspect ${node.asset_type} ${node.label}`}
                    transform={`translate(${x}, ${y})`}
                    onMouseEnter={() => setHoveredId(node.id)}
                    onMouseLeave={() => setHoveredId((prev) => (prev === node.id ? null : prev))}
                    onPointerDown={(e) => handlePointerDown(e, node, x, y)}
                    onPointerMove={handlePointerMove}
                    onPointerUp={(e) => handlePointerUp(e, node)}
                    onPointerCancel={handlePointerCancel}
                    onClick={(e) => {
                      if (e.detail === 0) {
                        onSelectNode(node);
                      }
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectNode(node);
                      } else if (e.altKey && e.key.startsWith('Arrow')) {
                        e.preventDefault();
                        const step = 20;
                        const dx =
                          e.key === 'ArrowRight' ? step : e.key === 'ArrowLeft' ? -step : 0;
                        const dy =
                          e.key === 'ArrowDown' ? step : e.key === 'ArrowUp' ? -step : 0;
                        setCustomPositions((prev) => ({
                          ...prev,
                          [node.id]: {
                            x: Math.max(16, x + dx),
                            y: Math.max(24, y + dy),
                          },
                        }));
                      }
                    }}
                  >
                    {node.label.length > 18 && <title>{node.label}</title>}
                    <rect
                      className="sbx-topo-card"
                      width={NODE_W}
                      height={NODE_H}
                      rx={7}
                      fill={isSelected ? 'var(--bg-hover)' : 'var(--bg-elevated)'}
                      stroke={statusStroke(node, isSelected)}
                      strokeWidth={isSelected ? 2 : 1.3}
                    />

                    {/* Live status indicator */}
                    <circle cx={14} cy={20} r={4} fill={statusDotFill(node)} />

                    {/* Asset name */}
                    <text
                      x={25}
                      y={24}
                      fontSize={12}
                      fontWeight={600}
                      fill="var(--text-primary)"
                    >
                      {truncateText(node.label, rightTag ? 15 : 22)}
                    </text>

                    {/* Abnormal right-aligned status pill only */}
                    {rightTag && (
                      <g transform={`translate(${NODE_W - Math.max(46, rightTag.text.length * 6.2 + 12) - 8}, 10)`}>
                        <rect
                          width={Math.max(46, rightTag.text.length * 6.2 + 12)}
                          height={17}
                          rx={4}
                          fill={rightTag.bg}
                        />
                        <text
                          x={Math.max(46, rightTag.text.length * 6.2 + 12) / 2}
                          y={11.5}
                          textAnchor="middle"
                          fontSize={9.5}
                          fontWeight={600}
                          fontFamily="var(--font-mono)"
                          fill={rightTag.color}
                        >
                          {rightTag.text}
                        </text>
                      </g>
                    )}

                    {/* Compact telemetry subline */}
                    <text
                      x={14}
                      y={46}
                      fontSize={10.5}
                      fontFamily="var(--font-mono)"
                      fill="var(--text-secondary)"
                    >
                      {truncateText(nodeSubline(node), 29)}
                    </text>

                    {/* Bottom posture summary (only when critical/high findings exist) */}
                    {posture ? (
                      <text
                        x={14}
                        y={67}
                        fontSize={10}
                        fontWeight={600}
                        fontFamily="var(--font-mono)"
                        fill="var(--sev-high)"
                      >
                        {truncateText(posture, 30)}
                      </text>
                    ) : node.environment && node.asset_type === 'service' ? (
                      <text
                        x={14}
                        y={67}
                        fontSize={10}
                        fontFamily="var(--font-mono)"
                        fill="var(--text-muted)"
                      >
                        {node.environment}
                      </text>
                    ) : null}
                  </g>
                );
              })}
            </g>

            {/* Layer 3: Collision-Free Edge Pills */}
            <g className="sbx-topo-pills" style={{ pointerEvents: 'none' }}>
              {resolvedGraph.renderedEdges.map(({ edge, pillText, pillW, labelX, labelY }) => {
                if (!pillText || pillW === 0) return null;
                const isAnom = Boolean(edge.anomalous || edge.kind === 'tls_anomaly');
                const isWaf = (edge.blocked_count ?? 0) > 0;
                const dimmed =
                  activeFocusId !== null &&
                  edge.source !== activeFocusId &&
                  edge.target !== activeFocusId;
                return (
                  <g
                    key={`pill-${edge.id}`}
                    className="sbx-topo-edge-pill"
                    data-dimmed={dimmed ? 'true' : 'false'}
                    transform={`translate(${labelX.toFixed(1)}, ${labelY.toFixed(1)})`}
                  >
                    <rect
                      x={-pillW / 2}
                      y={-PILL_H / 2}
                      width={pillW}
                      height={PILL_H}
                      rx={10}
                      fill={
                        isAnom
                          ? '#2b1219'
                          : isWaf
                          ? '#261d0e'
                          : 'var(--bg-surface)'
                      }
                      stroke={
                        isAnom
                          ? 'var(--sev-critical)'
                          : isWaf
                          ? 'var(--sev-high)'
                          : 'var(--border-strong)'
                      }
                      strokeWidth={1}
                    />
                    <text
                      x={0}
                      y={3.5}
                      textAnchor="middle"
                      fontSize={9.5}
                      fontWeight={600}
                      fontFamily="var(--font-mono)"
                      fill={
                        isAnom
                          ? '#fda4af'
                          : isWaf
                          ? '#fcd34d'
                          : 'var(--text-secondary)'
                      }
                    >
                      {pillText}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        )}
      </div>
    </div>
  );
}
