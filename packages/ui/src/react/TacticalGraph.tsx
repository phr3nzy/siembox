import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { formatCompactCount } from '../dom/format';
import { IconClose, IconMaximize, IconMinimize, IconMinus, IconPlus } from './Icons';
import { Tooltip } from './Tooltip';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  Menu,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuSeparator,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  useRovingFocus,
  useTypeahead,
} from './ui';

export interface CommandGraphNode {
  id: string;
  asset_type: string;
  asset_id: string;
  label: string;
  layer: number;
  environment?: string;
  status: 'ok' | 'warn' | 'critical' | string;
  drift_status?: string;
  internet_facing: boolean;
  calls: number;
  errors: number;
  error_rate: number;
  p95_ms: number;
  p99_ms: number;
  posture_counts?: Record<string, number>;
  active_stories: number;
  anomaly_count: number;
  toxic_score: number;
  waf_blocks?: number;
  image_digest?: string;
  running_containers?: number;
}

export interface CommandGraphEdge {
  id: string;
  source: string;
  target: string;
  kind: string;
  label?: string;
  calls?: number;
  errors?: number;
  p95_ms?: number;
  p99_ms?: number;
  blocked_count?: number;
  anomalous?: boolean;
  badge?: string;
}

export interface TacticalGraphTelemetryEvent {
  kind: string;
  name: string;
  detail?: Record<string, unknown>;
}

export interface TacticalGraphContextUpdate {
  routePath?: string;
  [key: string]: unknown;
}

export interface TacticalGraphProps {
  nodes: CommandGraphNode[];
  edges: CommandGraphEdge[];
  selectedNodeId?: string | null;
  onSelectNode: (node: CommandGraphNode) => void;
  onPivotExplorer?: (node: CommandGraphNode) => void;
  onPivotTraces?: (node: CommandGraphNode) => void;
  onPivotScans?: (node: CommandGraphNode) => void;
  onTelemetry?: (event: TacticalGraphTelemetryEvent) => void;
  onContextUpdate?: (update: TacticalGraphContextUpdate) => void;
}

type GraphFilterMode = 'all' | 'critical' | 'drifted' | 'internet';

const FILTER_OPTIONS: Array<{ id: GraphFilterMode; label: string; description: string }> = [
  { id: 'all', label: 'All Assets', description: 'Show every discovered actor, edge, service, and datastore.' },
  { id: 'critical', label: 'High Risk', description: 'Critical/warn status, toxic score >= 55, or active stories.' },
  { id: 'drifted', label: 'Drift & Anomalies', description: 'Drifted/unscanned digests or behavioral anomalies.' },
  { id: 'internet', label: 'Edge & Egress', description: 'Internet-facing workloads, actors, WAF, and egress.' },
];

const NODE_W = 204;
const NODE_H = 82;
const COL_GAP = 144;
const ROW_GAP = 42;
const PAD_X = 28;
const PAD_Y = 44;
const PILL_H = 20;
const MIN_ZOOM = 0.4;
const MAX_ZOOM = 2.2;
const ZOOM_STEP = 1.2;

function clampZoom(z: number): number {
  return Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, Math.round(z * 1000) / 1000));
}

export interface CubicCurve {
  x1: number;
  y1: number;
  cx1: number;
  cy1: number;
  cx2: number;
  cy2: number;
  x2: number;
  y2: number;
}

export function evalCubicAt(c: CubicCurve, t: number): { x: number; y: number } {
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

function statusBadgeClass(status: string): string {
  if (status === 'critical') return 'sbx-badge-critical';
  if (status === 'warn') return 'sbx-badge-high';
  return 'sbx-badge-ok';
}

function nodeSubline(node: CommandGraphNode): string {
  if (node.asset_type === 'repo') {
    const totalFindings = Object.values(node.posture_counts ?? {}).reduce(
      (sum, count) => sum + (Number.isFinite(count) ? count : 0),
      0
    );
    if (totalFindings > 0) {
      return `${formatCompactCount(totalFindings)} open ${totalFindings === 1 ? 'finding' : 'findings'}`;
    }
    return node.environment ? `repository · ${node.environment}` : '0 open findings';
  }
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

function postureEntries(counts?: Record<string, number>): Array<{ key: string; label: string; count: number }> {
  if (!counts) return [];
  const order: Array<[string, string]> = [
    ['sast', 'SAST'],
    ['dast', 'DAST'],
    ['sca', 'SCA'],
    ['secret', 'SEC'],
    ['iac', 'IaC'],
    ['misconfig', 'CFG'],
    ['container', 'IMG'],
  ];
  const entries: Array<{ key: string; label: string; count: number }> = [];
  for (const [k, label] of order) {
    const v = counts[k] ?? 0;
    if (v > 0) entries.push({ key: k, label, count: v });
  }
  return entries;
}

function postureSummary(counts?: Record<string, number>): string {
  return postureEntries(counts)
    .slice(0, 3)
    .map((e) => `${e.label} ${e.count}`)
    .join(' · ');
}

function matchesGraphFilter(node: CommandGraphNode, filterMode: GraphFilterMode): boolean {
  if (filterMode === 'all') return true;
  if (filterMode === 'critical') {
    return (
      node.status === 'critical' ||
      node.status === 'warn' ||
      node.toxic_score >= 55 ||
      node.active_stories > 0
    );
  }
  if (filterMode === 'drifted') {
    return (
      node.drift_status === 'drifted' ||
      node.drift_status === 'unscanned' ||
      node.anomaly_count > 0
    );
  }
  return (
    node.internet_facing ||
    node.asset_type === 'actor' ||
    node.asset_type === 'waf' ||
    node.asset_type === 'egress'
  );
}

export function TacticalGraph({
  nodes,
  edges,
  selectedNodeId,
  onSelectNode,
  onPivotExplorer,
  onPivotTraces,
  onPivotScans,
  onTelemetry,
  onContextUpdate,
}: TacticalGraphProps) {
  const recordAgentTelemetry = useCallback(
    (event: TacticalGraphTelemetryEvent) => {
      onTelemetry?.(event);
    },
    [onTelemetry]
  );
  const updateConsoleAgentContext = useCallback(
    (update: TacticalGraphContextUpdate) => {
      onContextUpdate?.(update);
    },
    [onContextUpdate]
  );
  const frameRef = useRef<HTMLDivElement>(null);
  const viewportRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const nodeElsRef = useRef<Map<string, SVGGElement>>(new Map());
  const edgeElsRef = useRef<Map<string, SVGElement>>(new Map());
  const hoverCloseTimerRef = useRef<number | null>(null);
  const hasUserAdjustedViewRef = useRef(false);
  const hasAutoFittedRef = useRef(false);
  const [isNarrowViewport, setIsNarrowViewport] = useState(false);

  const [customPositions, setCustomPositions] = useState<Record<string, { x: number; y: number }>>(
    {}
  );
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [hoverCardNodeId, setHoverCardNodeId] = useState<string | null>(null);
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [panning, setPanning] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [fallbackFullscreen, setFallbackFullscreen] = useState(false);

  const [filterMode, setFilterMode] = useState<GraphFilterMode>('all');
  const [focusedNeighborsNodeId, setFocusedNeighborsNodeId] = useState<string | null>(null);
  const [filterPopoverOpen, setFilterPopoverOpen] = useState(false);
  const [assetIndexOpen, setAssetIndexOpen] = useState(false);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [contextMenu, setContextMenu] = useState<{
    open: boolean;
    node: CommandGraphNode | null;
    point: { x: number; y: number } | null;
  }>({ open: false, node: null, point: null });

  const [view, setView] = useState<{ zoom: number; panX: number; panY: number }>({
    zoom: 1,
    panX: 0,
    panY: 0,
  });
  const viewRef = useRef(view);
  viewRef.current = view;

  const commitView = useCallback((next: { zoom: number; panX: number; panY: number }) => {
    viewRef.current = next;
    setView(next);
  }, []);

  const dragSessionRef = useRef<{
    nodeId: string;
    pointerId: number;
    startClientX: number;
    startClientY: number;
    origX: number;
    origY: number;
    moved: boolean;
  } | null>(null);

  const activePointersRef = useRef<Map<number, { x: number; y: number }>>(new Map());
  const panSessionRef = useRef<{
    pointerId: number;
    startClientX: number;
    startClientY: number;
    origPanX: number;
    origPanY: number;
  } | null>(null);
  const pinchSessionRef = useRef<{
    prevDist: number;
    prevMidX: number;
    prevMidY: number;
  } | null>(null);
  const touchPinchRef = useRef<{
    prevDist: number;
    prevMidX: number;
    prevMidY: number;
  } | null>(null);

  const cancelHoverClose = useCallback(() => {
    if (hoverCloseTimerRef.current !== null) {
      window.clearTimeout(hoverCloseTimerRef.current);
      hoverCloseTimerRef.current = null;
    }
  }, []);

  const scheduleHoverClose = useCallback(
    (nodeId: string) => {
      cancelHoverClose();
      hoverCloseTimerRef.current = window.setTimeout(() => {
        setHoverCardNodeId((prev) => (prev === nodeId ? null : prev));
        setHoveredId((prev) => (prev === nodeId ? null : prev));
      }, 180);
    },
    [cancelHoverClose]
  );

  useEffect(() => {
    return () => cancelHoverClose();
  }, [cancelHoverClose]);

  const popupContainer =
    isFullscreen && frameRef.current
      ? frameRef.current
      : typeof document !== 'undefined'
      ? document.body
      : undefined;

  const nodeById = useMemo(() => {
    const map = new Map<string, CommandGraphNode>();
    for (const n of nodes) map.set(n.id, n);
    return map;
  }, [nodes]);

  const neighborIdsMap = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const n of nodes) map.set(n.id, new Set<string>());
    for (const e of edges) {
      map.get(e.source)?.add(e.target);
      map.get(e.target)?.add(e.source);
    }
    return map;
  }, [nodes, edges]);

  const visibleNodes = useMemo(() => {
    let base = nodes;
    if (focusedNeighborsNodeId && nodeById.has(focusedNeighborsNodeId)) {
      const allowed = new Set<string>([
        focusedNeighborsNodeId,
        ...(neighborIdsMap.get(focusedNeighborsNodeId) ?? []),
      ]);
      base = base.filter((n) => allowed.has(n.id));
    }
    if (filterMode !== 'all') {
      base = base.filter((n) => matchesGraphFilter(n, filterMode));
    }
    return base;
  }, [nodes, filterMode, focusedNeighborsNodeId, nodeById, neighborIdsMap]);

  const visibleEdges = useMemo(() => {
    const visibleSet = new Set(visibleNodes.map((n) => n.id));
    return edges.filter((e) => visibleSet.has(e.source) && visibleSet.has(e.target));
  }, [edges, visibleNodes]);

  // Assign discrete visual columns: layer 0 (Actors), layer 1 (WAF), layer 2 services
  // split cleanly into upstream/downstream sub-columns when service->service edges exist,
  // and final column for layer 3 (Datastores & Outbound Egress).
  const baseLayout = useMemo(() => {
    const svcIds = new Set(visibleNodes.filter((n) => n.layer === 2).map((n) => n.id));
    const svcInbound = new Map<string, number>();
    for (const id of svcIds) svcInbound.set(id, 0);
    for (const e of visibleEdges) {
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

    for (const n of visibleNodes) {
      if (n.asset_type === 'repo') {
        pushCol(0, 'Repositories', n);
      } else if (n.layer <= 0) {
        pushCol(1, 'Actors', n);
      } else if (n.layer === 1) {
        pushCol(2, 'WAF / Edge', n);
      } else if (n.layer === 2) {
        if (hasServiceChain && (svcInbound.get(n.id) ?? 0) > 0) {
          pushCol(4, 'Core Services', n);
        } else {
          pushCol(3, hasServiceChain ? 'Edge Services' : 'Services', n);
        }
      } else {
        pushCol(hasServiceChain ? 5 : 4, 'Datastores & Egress', n);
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
  }, [visibleNodes, visibleEdges]);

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

    const pairSet = new Set(visibleEdges.map((e) => `${e.source}->${e.target}`));

    const rawEdges = visibleEdges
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
  }, [baseLayout, customPositions, visibleEdges]);

  const activeFocusId = hoveredId ?? selectedNodeId ?? null;
  const connectedIds = useMemo(() => {
    if (!activeFocusId) return null;
    const set = new Set<string>([activeFocusId]);
    for (const e of visibleEdges) {
      if (e.source === activeFocusId) set.add(e.target);
      if (e.target === activeFocusId) set.add(e.source);
    }
    return set;
  }, [activeFocusId, visibleEdges]);

  const hasCustomPositions = Object.keys(customPositions).length > 0;

  const selectNodeWithTelemetry = useCallback(
    (node: CommandGraphNode, source = 'graph') => {
      recordAgentTelemetry({
        kind: 'action',
        name: 'tactical_graph.select_node',
        detail: {
          nodeId: node.id,
          assetType: node.asset_type,
          toxicScore: node.toxic_score,
          status: node.status,
          source,
        },
      });
      if (typeof window !== 'undefined') {
        updateConsoleAgentContext({
          routePath: `${window.location.pathname}${window.location.search}`,
        });
      }
      onSelectNode(node);
    },
    [onSelectNode]
  );

  const toggleNeighborFocus = useCallback((node: CommandGraphNode) => {
    setFocusedNeighborsNodeId((prev) => {
      const next = prev === node.id ? null : node.id;
      recordAgentTelemetry({
        kind: 'action',
        name: 'tactical_graph.focus_neighbors',
        detail: { nodeId: node.id, active: next !== null },
      });
      return next;
    });
  }, []);

  const handleFilterModeChange = useCallback((nextMode: GraphFilterMode) => {
    setFilterMode(nextMode);
    recordAgentTelemetry({
      kind: 'action',
      name: 'tactical_graph.filter_change',
      detail: { filterMode: nextMode },
    });
    if (typeof window !== 'undefined') {
      updateConsoleAgentContext({
        routePath: `${window.location.pathname}${window.location.search}`,
      });
    }
  }, []);

  // Apply cursor-focal zoom anchored at viewport-local coordinates (cx, cy)
  const zoomAroundViewportPoint = useCallback(
    (nextZoomRaw: number, cx: number, cy: number) => {
      const cur = viewRef.current;
      const nextZoom = clampZoom(nextZoomRaw);
      if (Math.abs(nextZoom - cur.zoom) < 0.0005) return;
      const worldX = (cx - cur.panX) / cur.zoom;
      const worldY = (cy - cur.panY) / cur.zoom;
      commitView({
        zoom: nextZoom,
        panX: Math.round((cx - worldX * nextZoom) * 100) / 100,
        panY: Math.round((cy - worldY * nextZoom) * 100) / 100,
      });
    },
    [commitView]
  );

  // Native non-passive wheel listener so Ctrl/Meta+wheel (and trackpad pinch) zooms cleanly
  // without triggering browser page zoom, while plain mouse scroll scrolls the page normally.
  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      const cx = rect.width > 0 ? e.clientX - rect.left : e.clientX;
      const cy = rect.height > 0 ? e.clientY - rect.top : e.clientY;
      const clampedDelta = Math.max(-140, Math.min(140, e.deltaY));
      const factor = Math.exp(-clampedDelta * 0.0022);
      zoomAroundViewportPoint(viewRef.current.zoom * factor, cx, cy);
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [zoomAroundViewportPoint]);

  // Sync native browser Fullscreen API state + Escape exit for CSS fallback
  useEffect(() => {
    const onFsChange = () => {
      const active = Boolean(frameRef.current && document.fullscreenElement === frameRef.current);
      setIsFullscreen(active);
      if (!active) setFallbackFullscreen(false);
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  useEffect(() => {
    if (!isFullscreen && !fallbackFullscreen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (
          document.querySelector(
            '[role="dialog"], [role="alertdialog"], [data-slot="popover-content"][data-open], [data-slot="menu-content"][data-open]'
          )
        ) {
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        if (
          document.fullscreenElement === frameRef.current &&
          typeof document.exitFullscreen === 'function'
        ) {
          void document.exitFullscreen().catch(() => {});
        }
        setFallbackFullscreen(false);
        setIsFullscreen(false);
        recordAgentTelemetry({
          kind: 'action',
          name: 'tactical_graph.fullscreen',
          detail: { fullscreen: false, trigger: 'escape' },
        });
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isFullscreen, fallbackFullscreen]);

  const handleZoomStep = useCallback(
    (direction: 1 | -1) => {
      const rect = viewportRef.current?.getBoundingClientRect();
      const cx = rect && rect.width > 0 ? rect.width / 2 : 360;
      const cy = rect && rect.height > 0 ? rect.height / 2 : 200;
      const factor = direction > 0 ? ZOOM_STEP : 1 / ZOOM_STEP;
      const targetZoom = clampZoom(viewRef.current.zoom * factor);
      hasUserAdjustedViewRef.current = true;
      zoomAroundViewportPoint(targetZoom, cx, cy);
      recordAgentTelemetry({
        kind: 'action',
        name: 'tactical_graph.zoom',
        detail: { direction: direction > 0 ? 'in' : 'out', zoom: targetZoom },
      });
    },
    [zoomAroundViewportPoint]
  );

  const handleFit = useCallback(() => {
    const vp = viewportRef.current;
    const vpW = vp?.clientWidth || vp?.getBoundingClientRect().width || 720;
    const vpH = vp?.clientHeight || vp?.getBoundingClientRect().height || 420;
    if (resolvedGraph.positioned.length === 0) {
      commitView({ zoom: 1, panX: 0, panY: 0 });
      return;
    }
    const minX = Math.min(...resolvedGraph.positioned.map((p) => p.x)) - 20;
    const minY = Math.min(...resolvedGraph.positioned.map((p) => p.y)) - 28;
    const maxX = Math.max(...resolvedGraph.positioned.map((p) => p.x + NODE_W)) + 20;
    const maxY = Math.max(...resolvedGraph.positioned.map((p) => p.y + NODE_H)) + 20;
    const contentW = Math.max(120, maxX - minX);
    const contentH = Math.max(100, maxY - minY);
    const fitZoom = clampZoom(Math.min((vpW - 32) / contentW, (vpH - 32) / contentH, 1.35));
    const panX = Math.round((vpW - contentW * fitZoom) / 2 - minX * fitZoom);
    const panY = Math.round((vpH - contentH * fitZoom) / 2 - minY * fitZoom);
    hasUserAdjustedViewRef.current = false;
    commitView({ zoom: fitZoom, panX, panY });
    recordAgentTelemetry({
      kind: 'action',
      name: 'tactical_graph.fit',
      detail: { zoom: fitZoom, panX, panY },
    });
  }, [resolvedGraph.positioned, commitView, recordAgentTelemetry]);

  // Auto-fit on initial graph layout and on container resize so nodes never clip at 1440px or vanish at 375px.
  // Only auto-fit when the viewport has real measured dimensions (> 0) so 0x0 headless/jsdom mounts keep zoom=1.
  useEffect(() => {
    if (resolvedGraph.positioned.length === 0) return;
    const vp = viewportRef.current;
    const measuredW = vp?.clientWidth || vp?.getBoundingClientRect().width || 0;
    const measuredH = vp?.clientHeight || vp?.getBoundingClientRect().height || 0;
    if (measuredW <= 0 || measuredH <= 0) return;
    if (!hasAutoFittedRef.current || !hasUserAdjustedViewRef.current) {
      hasAutoFittedRef.current = true;
      handleFit();
    }
  }, [resolvedGraph.positioned.length, handleFit]);

  useEffect(() => {
    const vp = viewportRef.current;
    if (!vp) return;
    const updateSize = (width: number, height: number) => {
      if (width > 0) {
        setIsNarrowViewport(width < 640);
      }
      if (width > 0 && height > 0 && !hasUserAdjustedViewRef.current && resolvedGraph.positioned.length > 0) {
        handleFit();
      }
    };
    const initW = vp.clientWidth || vp.getBoundingClientRect().width || 0;
    const initH = vp.clientHeight || vp.getBoundingClientRect().height || 0;
    updateSize(initW, initH);
    if (typeof ResizeObserver === 'undefined') return;
    let lastW = vp.clientWidth;
    let lastH = vp.clientHeight;
    const ro = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      const nextW = Math.round(entry.contentRect.width);
      const nextH = Math.round(entry.contentRect.height);
      if (nextW === lastW && nextH === lastH) return;
      lastW = nextW;
      lastH = nextH;
      updateSize(nextW, nextH);
    });
    ro.observe(vp);
    return () => ro.disconnect();
  }, [handleFit, resolvedGraph.positioned.length]);

  const handleReset = useCallback(() => {
    hasUserAdjustedViewRef.current = true;
    setCustomPositions({});
    setFilterMode('all');
    setFocusedNeighborsNodeId(null);
    commitView({ zoom: 1, panX: 0, panY: 0 });
    recordAgentTelemetry({
      kind: 'action',
      name: 'tactical_graph.reset',
      detail: { zoom: 1 },
    });
  }, [commitView]);

  const handleToggleFullscreen = useCallback(async () => {
    const frame = frameRef.current;
    if (!frame) return;
    if (isFullscreen) {
      if (document.fullscreenElement === frame && typeof document.exitFullscreen === 'function') {
        try {
          await document.exitFullscreen();
        } catch {
          // Fall through to state reset
        }
      }
      setFallbackFullscreen(false);
      setIsFullscreen(false);
      recordAgentTelemetry({
        kind: 'action',
        name: 'tactical_graph.fullscreen',
        detail: { fullscreen: false },
      });
      return;
    }
    if (typeof frame.requestFullscreen === 'function') {
      try {
        await frame.requestFullscreen();
        setIsFullscreen(true);
        setFallbackFullscreen(false);
        recordAgentTelemetry({
          kind: 'action',
          name: 'tactical_graph.fullscreen',
          detail: { fullscreen: true, native: true },
        });
        return;
      } catch {
        // Fallback to CSS fixed-viewport fullscreen when native API is blocked
      }
    }
    setFallbackFullscreen(true);
    setIsFullscreen(true);
    recordAgentTelemetry({
      kind: 'action',
      name: 'tactical_graph.fullscreen',
      detail: { fullscreen: true, native: false },
    });
  }, [isFullscreen]);

  // Viewport canvas pan & 2-finger pinch pointer handlers
  const handleViewportPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement | null;
    if (
      target?.closest(
        '.sbx-tactical-node, .sbx-map-toolbar, .sbx-m2a-edge-hit, .sbx-m2a-edge-pill-btn'
      )
    ) {
      return;
    }
    if (e.pointerType === 'mouse' && e.button !== 0) return;

    setHoverCardNodeId(null);
    activePointersRef.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // Synthetic test events may omit pointer capture
    }

    if (activePointersRef.current.size === 1) {
      panSessionRef.current = {
        pointerId: e.pointerId,
        startClientX: e.clientX,
        startClientY: e.clientY,
        origPanX: viewRef.current.panX,
        origPanY: viewRef.current.panY,
      };
      pinchSessionRef.current = null;
      setPanning(true);
    } else if (activePointersRef.current.size === 2) {
      const pts = Array.from(activePointersRef.current.values());
      const dist = Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y);
      pinchSessionRef.current = {
        prevDist: Math.max(1, dist),
        prevMidX: (pts[0].x + pts[1].x) / 2,
        prevMidY: (pts[0].y + pts[1].y) / 2,
      };
      panSessionRef.current = null;
      setPanning(true);
    }
  };

  const handleViewportPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!activePointersRef.current.has(e.pointerId)) return;
    activePointersRef.current.set(e.pointerId, { x: e.clientX, y: e.clientY });

    if (activePointersRef.current.size >= 2 && pinchSessionRef.current) {
      const pts = Array.from(activePointersRef.current.values());
      const nextDist = Math.max(1, Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y));
      const nextMidX = (pts[0].x + pts[1].x) / 2;
      const nextMidY = (pts[0].y + pts[1].y) / 2;
      const prev = pinchSessionRef.current;
      const cur = viewRef.current;
      const rect = viewportRef.current?.getBoundingClientRect();
      const left = rect?.left ?? 0;
      const top = rect?.top ?? 0;

      const ratio = nextDist / prev.prevDist;
      const nextZoom = clampZoom(cur.zoom * ratio);
      const worldX = (prev.prevMidX - left - cur.panX) / cur.zoom;
      const worldY = (prev.prevMidY - top - cur.panY) / cur.zoom;
      commitView({
        zoom: nextZoom,
        panX: Math.round((nextMidX - left - worldX * nextZoom) * 100) / 100,
        panY: Math.round((nextMidY - top - worldY * nextZoom) * 100) / 100,
      });
      pinchSessionRef.current = {
        prevDist: nextDist,
        prevMidX: nextMidX,
        prevMidY: nextMidY,
      };
      return;
    }

    const panSess = panSessionRef.current;
    if (!panSess || panSess.pointerId !== e.pointerId) return;
    const dx = e.clientX - panSess.startClientX;
    const dy = e.clientY - panSess.startClientY;
    commitView({
      zoom: viewRef.current.zoom,
      panX: Math.round(panSess.origPanX + dx),
      panY: Math.round(panSess.origPanY + dy),
    });
  };

  const finishViewportPointer = (e: React.PointerEvent<HTMLDivElement>) => {
    activePointersRef.current.delete(e.pointerId);
    try {
      if (e.currentTarget.hasPointerCapture?.(e.pointerId)) {
        e.currentTarget.releasePointerCapture(e.pointerId);
      }
    } catch {
      // Ignore
    }
    if (activePointersRef.current.size < 2) {
      pinchSessionRef.current = null;
    }
    if (activePointersRef.current.size === 1) {
      const [remId, pt] = Array.from(activePointersRef.current.entries())[0];
      panSessionRef.current = {
        pointerId: remId,
        startClientX: pt.x,
        startClientY: pt.y,
        origPanX: viewRef.current.panX,
        origPanY: viewRef.current.panY,
      };
    } else if (activePointersRef.current.size === 0) {
      panSessionRef.current = null;
      setPanning(false);
    }
  };

  // Fallback TouchEvent 2-finger pinch handler for environments emitting TouchEvents directly
  const handleTouchStart = (e: React.TouchEvent<HTMLDivElement>) => {
    if (e.touches.length >= 2) {
      dragSessionRef.current = null;
      setDraggingId(null);
      panSessionRef.current = null;
    }
    if (activePointersRef.current.size >= 2 || e.touches.length !== 2) return;
    const t0 = e.touches[0];
    const t1 = e.touches[1];
    touchPinchRef.current = {
      prevDist: Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY)),
      prevMidX: (t0.clientX + t1.clientX) / 2,
      prevMidY: (t0.clientY + t1.clientY) / 2,
    };
  };

  const handleTouchMove = (e: React.TouchEvent<HTMLDivElement>) => {
    if (activePointersRef.current.size >= 2 || e.touches.length !== 2 || !touchPinchRef.current) {
      return;
    }
    const t0 = e.touches[0];
    const t1 = e.touches[1];
    const nextDist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
    const nextMidX = (t0.clientX + t1.clientX) / 2;
    const nextMidY = (t0.clientY + t1.clientY) / 2;
    const prev = touchPinchRef.current;
    const cur = viewRef.current;
    const rect = viewportRef.current?.getBoundingClientRect();
    const left = rect?.left ?? 0;
    const top = rect?.top ?? 0;

    const nextZoom = clampZoom(cur.zoom * (nextDist / prev.prevDist));
    const worldX = (prev.prevMidX - left - cur.panX) / cur.zoom;
    const worldY = (prev.prevMidY - top - cur.panY) / cur.zoom;
    commitView({
      zoom: nextZoom,
      panX: Math.round((nextMidX - left - worldX * nextZoom) * 100) / 100,
      panY: Math.round((nextMidY - top - worldY * nextZoom) * 100) / 100,
    });
    touchPinchRef.current = {
      prevDist: nextDist,
      prevMidX: nextMidX,
      prevMidY: nextMidY,
    };
  };

  const handleTouchEnd = (e: React.TouchEvent<HTMLDivElement>) => {
    if (e.touches.length < 2) {
      touchPinchRef.current = null;
    }
  };

  // Zoom-compensated 1:1 node drag handlers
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
    e.stopPropagation();
    const rawDx = e.clientX - sess.startClientX;
    const rawDy = e.clientY - sess.startClientY;
    if (!sess.moved && Math.hypot(rawDx, rawDy) < 4) return;

    sess.moved = true;
    setHoverCardNodeId(null);
    if (draggingId !== sess.nodeId) setDraggingId(sess.nodeId);

    const activeZoom = viewRef.current.zoom || 1;
    const invScale = 1 / activeZoom;
    const nextX = Math.max(16, Math.round(sess.origX + rawDx * invScale));
    const nextY = Math.max(24, Math.round(sess.origY + rawDy * invScale));
    setCustomPositions((prev) => ({ ...prev, [sess.nodeId]: { x: nextX, y: nextY } }));
  };

  const handlePointerUp = (e: React.PointerEvent<SVGGElement>, node: CommandGraphNode) => {
    const sess = dragSessionRef.current;
    if (!sess || sess.pointerId !== e.pointerId) return;
    e.stopPropagation();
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
      selectNodeWithTelemetry(node, 'pointer');
    }
  };

  const handlePointerCancel = () => {
    dragSessionRef.current = null;
    setDraggingId(null);
  };

  const toolbarRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
    defaultStop: 'zoom-in',
  });

  const assetIndexRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: selectedNodeId ?? visibleNodes[0]?.id ?? null,
  });
  const assetIndexTypeahead = useTypeahead();

  const zoomPct = Math.round(view.zoom * 100);
  const viewDirty =
    hasCustomPositions ||
    filterMode !== 'all' ||
    focusedNeighborsNodeId !== null ||
    Math.abs(view.zoom - 1) > 0.005 ||
    Math.abs(view.panX) > 0.5 ||
    Math.abs(view.panY) > 0.5;

  const hoverCardNode = useMemo(
    () => (hoverCardNodeId ? visibleNodes.find((n) => n.id === hoverCardNodeId) ?? null : null),
    [hoverCardNodeId, visibleNodes]
  );

  const hoverCardAnchor = useMemo(() => {
    if (!hoverCardNodeId) return null;
    return {
      getBoundingClientRect: () => {
        const el = nodeElsRef.current.get(hoverCardNodeId);
        return el ? el.getBoundingClientRect() : { x: 0, y: 0, width: 0, height: 0 };
      },
    };
  }, [hoverCardNodeId]);

  const selectedEdge = useMemo(
    () => (selectedEdgeId ? visibleEdges.find((e) => e.id === selectedEdgeId) ?? null : null),
    [selectedEdgeId, visibleEdges]
  );

  const selectedEdgeAnchor = useMemo(() => {
    if (!selectedEdgeId) return null;
    return {
      getBoundingClientRect: () => {
        const el = edgeElsRef.current.get(selectedEdgeId);
        return el ? el.getBoundingClientRect() : { x: 0, y: 0, width: 0, height: 0 };
      },
    };
  }, [selectedEdgeId]);

  const activeToolbarNode = useMemo(() => {
    if (selectedNodeId) {
      const found = nodeById.get(selectedNodeId);
      if (found) return found;
    }
    return visibleNodes[0] ?? nodes[0] ?? null;
  }, [selectedNodeId, nodeById, visibleNodes, nodes]);

  const renderNodeQuickActions = (node: CommandGraphNode) => (
    <div className="sbx-m2a-card-actions">
      <button
        type="button"
        className="sbx-btn sbx-btn-xs sbx-btn-primary"
        onClick={(e) => {
          e.stopPropagation();
          setHoverCardNodeId(null);
          selectNodeWithTelemetry(node, 'hover-card');
        }}
      >
        Inspect Asset
      </button>
      <button
        type="button"
        className="sbx-btn sbx-btn-xs"
        onClick={(e) => {
          e.stopPropagation();
          setHoverCardNodeId(null);
          toggleNeighborFocus(node);
        }}
      >
        {focusedNeighborsNodeId === node.id ? 'Show All' : 'Focus Neighbors'}
      </button>
      {onPivotTraces && (
        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          onClick={(e) => {
            e.stopPropagation();
            setHoverCardNodeId(null);
            onPivotTraces(node);
          }}
        >
          Traces
        </button>
      )}
      {onPivotExplorer && (
        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          onClick={(e) => {
            e.stopPropagation();
            setHoverCardNodeId(null);
            onPivotExplorer(node);
          }}
        >
          Explorer
        </button>
      )}
    </div>
  );

  return (
    <div
      ref={frameRef}
      data-testid="tactical-graph-frame"
      className={`sbx-map-frame ${isNarrowViewport ? 'is-toolbar-docked' : ''}`.trim()}
      data-narrow={isNarrowViewport ? 'true' : 'false'}
      data-fullscreen={isFullscreen ? 'true' : 'false'}
      data-fallback-fullscreen={fallbackFullscreen ? 'true' : 'false'}
    >
      {/* Top-Right Floating Map Controls */}
      <div
        className="sbx-map-toolbar"
        role="toolbar"
        aria-label="Service & Threat Map controls"
        data-testid="map-toolbar"
      >
        <Tooltip content="Zoom out">
          <button
            type="button"
            className="sbx-btn sbx-btn-xs sbx-map-tool-btn"
            aria-label="Zoom out"
            aria-disabled={view.zoom <= MIN_ZOOM + 0.001 || undefined}
            {...toolbarRoving.getItemProps<HTMLButtonElement>('zoom-out', {
              disabled: view.zoom <= MIN_ZOOM + 0.001,
              props: {
                onClick: () => {
                  if (view.zoom <= MIN_ZOOM + 0.001) return;
                  toolbarRoving.remember('zoom-out');
                  handleZoomStep(-1);
                },
              },
            })}
          >
            <IconMinus size={12} />
          </button>
        </Tooltip>

        <Tooltip content="Reset zoom to 100%">
          <button
            type="button"
            className="sbx-btn sbx-btn-xs sbx-map-zoom-btn mono tabular"
            data-testid="map-zoom-readout"
            aria-label={`${zoomPct}% — Reset zoom to 100%`}
            {...toolbarRoving.getItemProps<HTMLButtonElement>('zoom-reset', {
              props: {
                onClick: () => {
                  toolbarRoving.remember('zoom-reset');
                  commitView({ zoom: 1, panX: 0, panY: 0 });
                  recordAgentTelemetry({
                    kind: 'action',
                    name: 'tactical_graph.zoom',
                    detail: { direction: 'reset', zoom: 1 },
                  });
                },
              },
            })}
          >
            {zoomPct}%
          </button>
        </Tooltip>

        <Tooltip content="Zoom in">
          <button
            type="button"
            className="sbx-btn sbx-btn-xs sbx-map-tool-btn"
            aria-label="Zoom in"
            aria-disabled={view.zoom >= MAX_ZOOM - 0.001 || undefined}
            {...toolbarRoving.getItemProps<HTMLButtonElement>('zoom-in', {
              preferred: true,
              disabled: view.zoom >= MAX_ZOOM - 0.001,
              props: {
                onClick: () => {
                  if (view.zoom >= MAX_ZOOM - 0.001) return;
                  toolbarRoving.remember('zoom-in');
                  handleZoomStep(1);
                },
              },
            })}
          >
            <IconPlus size={12} />
          </button>
        </Tooltip>

        <span className="sbx-map-tool-sep" aria-hidden="true" />

        <Tooltip content="Fit all visible assets inside viewport">
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Fit map"
            {...toolbarRoving.getItemProps<HTMLButtonElement>('fit', {
              props: {
                onClick: () => {
                  toolbarRoving.remember('fit');
                  handleFit();
                },
              },
            })}
          >
            Fit
          </button>
        </Tooltip>

        <Tooltip content="Reset node positions, filters, and zoom">
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Reset layout"
            data-dirty={viewDirty ? 'true' : 'false'}
            {...toolbarRoving.getItemProps<HTMLButtonElement>('reset', {
              props: {
                onClick: () => {
                  toolbarRoving.remember('reset');
                  handleReset();
                },
              },
            })}
          >
            Reset
          </button>
        </Tooltip>

        <Popover
          open={filterPopoverOpen}
          onOpenChange={setFilterPopoverOpen}
          container={popupContainer}
        >
          <PopoverTrigger
            {...toolbarRoving.getItemProps<HTMLButtonElement>('filter', {
              props: {
                onClick: () => toolbarRoving.remember('filter'),
              },
            })}
            render={(triggerProps) => (
              <Tooltip content="Filter visible graph nodes & neighbor isolation">
                <button
                  type="button"
                  {...triggerProps}
                  className={`sbx-btn sbx-btn-xs ${
                    filterMode !== 'all' || focusedNeighborsNodeId ? 'sbx-btn-primary' : ''
                  }`}
                  aria-label={`Filter${filterMode !== 'all' ? ` (${filterMode})` : ''} — map assets`}
                >
                  Filter{filterMode !== 'all' ? ` (${filterMode})` : ''}
                </button>
              </Tooltip>
            )}
          />
          <PopoverContent
            align="end"
            side="bottom"
            container={popupContainer}
            className="sbx-m2a-card"
          >
            <PopoverArrow />
            <div className="sbx-m2a-card-head">
              <PopoverTitle>Map Asset Filter</PopoverTitle>
              <PopoverClose aria-label="Close map filter">
                <IconClose size={11} />
              </PopoverClose>
            </div>
            <PopoverDescription>
              Slice the tactical topology by risk posture, runtime drift, or perimeter exposure.
            </PopoverDescription>
            <div style={{ display: 'grid', gap: 4 }}>
              {FILTER_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  className={`sbx-m2a-asset-index-btn`}
                  data-selected={filterMode === opt.id ? 'true' : 'false'}
                  onClick={() => handleFilterModeChange(opt.id)}
                >
                  <div>
                    <div style={{ fontWeight: 600 }}>{opt.label}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {opt.description}
                    </div>
                  </div>
                </button>
              ))}
            </div>
            {focusedNeighborsNodeId && (
              <div className="sbx-m2a-card-actions">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => setFocusedNeighborsNodeId(null)}
                >
                  Clear Neighbor Focus ({nodeById.get(focusedNeighborsNodeId)?.label ?? focusedNeighborsNodeId})
                </button>
              </div>
            )}
          </PopoverContent>
        </Popover>

        <Popover
          open={assetIndexOpen}
          onOpenChange={setAssetIndexOpen}
          container={popupContainer}
        >
          <PopoverTrigger
            {...toolbarRoving.getItemProps<HTMLButtonElement>('assets', {
              props: {
                onClick: () => toolbarRoving.remember('assets'),
              },
            })}
            render={(triggerProps) => (
              <Tooltip content="Browse map assets">
                <button
                  type="button"
                  {...triggerProps}
                  className="sbx-btn sbx-btn-xs"
                  aria-label={`Assets (${visibleNodes.length}) — Browse map assets`}
                >
                  Assets ({visibleNodes.length})
                </button>
              </Tooltip>
            )}
          />
          <PopoverContent
            align="end"
            side="bottom"
            container={popupContainer}
            className="sbx-m2a-card"
          >
            <PopoverArrow />
            <div className="sbx-m2a-card-head">
              <PopoverTitle>Map Asset Directory</PopoverTitle>
              <PopoverClose aria-label="Close asset directory">
                <IconClose size={11} />
              </PopoverClose>
            </div>
            <div
              className="sbx-m2a-asset-index-list"
              role="listbox"
              aria-label="Graph assets"
              onKeyDown={(e) => {
                const labels = visibleNodes.map((n) => n.label);
                const curIdx = Math.max(
                  0,
                  visibleNodes.findIndex((n) => n.id === assetIndexRoving.activeKey)
                );
                assetIndexTypeahead.handleKeyDown(e, labels, curIdx, (idx) => {
                  const matched = visibleNodes[idx];
                  if (matched) assetIndexRoving.focus(matched.id);
                });
              }}
            >
              {visibleNodes.map((n) => {
                const isSelected = selectedNodeId === n.id;
                return (
                  <button
                    key={n.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    className="sbx-m2a-asset-index-btn"
                    data-selected={isSelected ? 'true' : 'false'}
                    {...assetIndexRoving.getItemProps<HTMLButtonElement>(n.id, {
                      preferred: isSelected,
                      props: {
                        onClick: () => {
                          assetIndexRoving.remember(n.id);
                          selectNodeWithTelemetry(n, 'asset-directory');
                          setAssetIndexOpen(false);
                        },
                      },
                    })}
                  >
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                      <span
                        aria-hidden="true"
                        style={{
                          width: 7,
                          height: 7,
                          borderRadius: 99,
                          background: statusDotFill(n),
                          flexShrink: 0,
                        }}
                      />
                      <span className="sbx-cell-truncate">{n.label}</span>
                    </span>
                    <span className={`sbx-badge ${statusBadgeClass(n.status)} tabular`}>
                      {n.toxic_score > 0 ? `R${n.toxic_score}` : n.asset_type}
                    </span>
                  </button>
                );
              })}
            </div>
          </PopoverContent>
        </Popover>

        {activeToolbarNode && (
          <Menu container={popupContainer}>
            <MenuTrigger
              {...toolbarRoving.getItemProps<HTMLButtonElement>('node-menu', {
                props: {
                  onClick: () => toolbarRoving.remember('node-menu'),
                },
              })}
              render={(triggerProps) => (
                <Tooltip content={`Quick pivot actions for ${activeToolbarNode.label}`}>
                  <button
                    type="button"
                    {...triggerProps}
                    className="sbx-btn sbx-btn-xs"
                    aria-label="Selected asset actions"
                  >
                    Actions
                  </button>
                </Tooltip>
              )}
            />
            <MenuContent align="end" side="bottom" container={popupContainer}>
              <MenuGroup>
                <MenuGroupLabel>{activeToolbarNode.label}</MenuGroupLabel>
                <MenuItem onSelect={() => selectNodeWithTelemetry(activeToolbarNode, 'toolbar-menu')}>
                  Inspect Asset Dossier
                </MenuItem>
                <MenuItem onSelect={() => toggleNeighborFocus(activeToolbarNode)}>
                  {focusedNeighborsNodeId === activeToolbarNode.id
                    ? 'Show All Neighbors'
                    : 'Focus 1-Hop Neighbors'}
                </MenuItem>
                <MenuSeparator />
                {onPivotTraces && (
                  <MenuItem onSelect={() => onPivotTraces(activeToolbarNode)}>
                    Pivot to Traces
                  </MenuItem>
                )}
                {onPivotExplorer && (
                  <MenuItem onSelect={() => onPivotExplorer(activeToolbarNode)}>
                    Pivot to Explorer Logs
                  </MenuItem>
                )}
                {onPivotScans && (
                  <MenuItem onSelect={() => onPivotScans(activeToolbarNode)}>
                    Open Posture Scans
                  </MenuItem>
                )}
                {customPositions[activeToolbarNode.id] && (
                  <>
                    <MenuSeparator />
                    <MenuItem
                      onSelect={() =>
                        setCustomPositions((prev) => {
                          const next = { ...prev };
                          delete next[activeToolbarNode.id];
                          return next;
                        })
                      }
                    >
                      Reset Node Position
                    </MenuItem>
                  </>
                )}
              </MenuGroup>
            </MenuContent>
          </Menu>
        )}

        <Tooltip content={isFullscreen ? 'Exit fullscreen' : 'Expand map fullscreen'} shortcut="Esc">
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label={isFullscreen ? 'Exit fullscreen' : 'Fullscreen'}
            aria-pressed={isFullscreen}
            {...toolbarRoving.getItemProps<HTMLButtonElement>('fullscreen', {
              props: {
                onClick: () => {
                  toolbarRoving.remember('fullscreen');
                  void handleToggleFullscreen();
                },
              },
            })}
          >
            {isFullscreen ? <IconMinimize size={12} /> : <IconMaximize size={12} />}
            <span className="sbx-map-fs-label">{isFullscreen ? 'Exit' : 'Fullscreen'}</span>
          </button>
        </Tooltip>
      </div>

      {/* Node Context Menu (opened on right-click on any graph node) */}
      <Menu
        open={contextMenu.open}
        onOpenChange={(open) => {
          if (!open) setContextMenu((prev) => ({ ...prev, open: false }));
        }}
        container={popupContainer}
      >
        {contextMenu.node && contextMenu.point && (
          <MenuContent
            anchor={contextMenu.point}
            side="right"
            align="start"
            container={popupContainer}
            stopPropagation
          >
            <MenuGroup>
              <MenuGroupLabel>
                {contextMenu.node.asset_type.toUpperCase()} · {contextMenu.node.label}
              </MenuGroupLabel>
              <MenuItem
                onSelect={() => selectNodeWithTelemetry(contextMenu.node!, 'context-menu')}
              >
                Inspect Asset
              </MenuItem>
              <MenuItem onSelect={() => toggleNeighborFocus(contextMenu.node!)}>
                {focusedNeighborsNodeId === contextMenu.node.id
                  ? 'Clear Neighbor Focus'
                  : 'Focus Neighbors'}
              </MenuItem>
              <MenuSeparator />
              {onPivotTraces && (
                <MenuItem onSelect={() => onPivotTraces(contextMenu.node!)}>
                  Pivot to Traces
                </MenuItem>
              )}
              {onPivotExplorer && (
                <MenuItem onSelect={() => onPivotExplorer(contextMenu.node!)}>
                  Pivot to Explorer
                </MenuItem>
              )}
              {onPivotScans && (
                <MenuItem onSelect={() => onPivotScans(contextMenu.node!)}>
                  Open Findings in Scans
                </MenuItem>
              )}
              {customPositions[contextMenu.node.id] && (
                <>
                  <MenuSeparator />
                  <MenuItem
                    onSelect={() => {
                      const id = contextMenu.node!.id;
                      setCustomPositions((prev) => {
                        const next = { ...prev };
                        delete next[id];
                        return next;
                      });
                    }}
                  >
                    Reset Node Position
                  </MenuItem>
                </>
              )}
            </MenuGroup>
          </MenuContent>
        )}
      </Menu>

      {/* Rich Node HoverCard (risk score, blast radius, findings, quick pivots) */}
      <HoverCard
        open={Boolean(
          hoverCardNode &&
            !draggingId &&
            !panning &&
            !contextMenu.open &&
            !selectedEdgeId
        )}
        onOpenChange={(open) => {
          if (!open) setHoverCardNodeId(null);
        }}
        delay={180}
        closeDelay={150}
        container={popupContainer}
      >
        {hoverCardNode && hoverCardAnchor && (
          <HoverCardContent
            anchor={hoverCardAnchor}
            side="top"
            align="center"
            container={popupContainer}
            stopPropagation
            className="sbx-m2a-card"
            onMouseEnter={cancelHoverClose}
            onMouseLeave={() => scheduleHoverClose(hoverCardNode.id)}
          >
            <HoverCardArrow />
            <div className="sbx-m2a-card-head">
              <div style={{ minWidth: 0 }}>
                <div className="sbx-m2a-card-title">{hoverCardNode.label}</div>
                <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  {hoverCardNode.asset_type}
                  {hoverCardNode.environment ? ` · ${hoverCardNode.environment}` : ''}
                  {hoverCardNode.internet_facing ? ' · internet-facing' : ''}
                </div>
              </div>
              <span className={`sbx-badge ${statusBadgeClass(hoverCardNode.status)} tabular`}>
                {hoverCardNode.toxic_score > 0
                  ? `RISK ${hoverCardNode.toxic_score}/100`
                  : hoverCardNode.status.toUpperCase()}
              </span>
            </div>

            <div className="sbx-m2a-kv-grid">
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">Blast Radius</span>
                <span className="sbx-m2a-kv-v tabular">
                  {(neighborIdsMap.get(hoverCardNode.id)?.size ?? 0)} connected
                </span>
              </div>
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">Stories / Anomalies</span>
                <span className="sbx-m2a-kv-v tabular">
                  {hoverCardNode.active_stories} stories · {hoverCardNode.anomaly_count} anom
                </span>
              </div>
              {hoverCardNode.asset_type === 'repo' ? (
                <>
                  <div className="sbx-m2a-kv">
                    <span className="sbx-m2a-kv-k">Open Findings</span>
                    <span className="sbx-m2a-kv-v tabular">
                      {formatCompactCount(
                        Object.values(hoverCardNode.posture_counts ?? {}).reduce(
                          (sum, c) => sum + (Number.isFinite(c) ? c : 0),
                          0
                        )
                      )}
                    </span>
                  </div>
                  <div className="sbx-m2a-kv">
                    <span className="sbx-m2a-kv-k">Scan Pillars</span>
                    <span className="sbx-m2a-kv-v tabular">
                      {postureSummary(hoverCardNode.posture_counts) || 'clean'}
                    </span>
                  </div>
                </>
              ) : (
                <>
                  <div className="sbx-m2a-kv">
                    <span className="sbx-m2a-kv-k">Throughput / Errors</span>
                    <span className="sbx-m2a-kv-v tabular">
                      {formatCompactCount(hoverCardNode.calls)} req ({hoverCardNode.error_rate.toFixed(1)}% err)
                    </span>
                  </div>
                  <div className="sbx-m2a-kv">
                    <span className="sbx-m2a-kv-k">Latency / Integrity</span>
                    <span className="sbx-m2a-kv-v tabular">
                      p95 {formatCompactMs(hoverCardNode.p95_ms)} · {hoverCardNode.drift_status ?? 'ok'}
                    </span>
                  </div>
                </>
              )}
            </div>

            {postureEntries(hoverCardNode.posture_counts).length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                {postureEntries(hoverCardNode.posture_counts).map((p) => (
                  <span key={p.key} className="sbx-badge sbx-badge-high tabular">
                    {p.label} {p.count}
                  </span>
                ))}
              </div>
            )}

            {renderNodeQuickActions(hoverCardNode)}
          </HoverCardContent>
        )}
      </HoverCard>

      {/* Edge Telemetry Popover */}
      <Popover
        open={Boolean(selectedEdge)}
        onOpenChange={(open) => {
          if (!open) setSelectedEdgeId(null);
        }}
        container={popupContainer}
      >
        {selectedEdge && selectedEdgeAnchor && (
          <PopoverContent
            anchor={selectedEdgeAnchor}
            side="top"
            align="center"
            container={popupContainer}
            stopPropagation
            className="sbx-m2a-card"
          >
            <PopoverArrow />
            <div className="sbx-m2a-card-head">
              <div>
                <PopoverTitle>
                  {nodeById.get(selectedEdge.source)?.label ?? selectedEdge.source} →{' '}
                  {nodeById.get(selectedEdge.target)?.label ?? selectedEdge.target}
                </PopoverTitle>
                <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  Edge kind: {selectedEdge.kind}
                  {selectedEdge.anomalous ? ' · ANOMALOUS' : ''}
                </div>
              </div>
              <PopoverClose aria-label="Close edge details">
                <IconClose size={11} />
              </PopoverClose>
            </div>
            <div className="sbx-m2a-kv-grid">
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">Requests / Calls</span>
                <span className="sbx-m2a-kv-v tabular">
                  {formatCompactCount(selectedEdge.calls ?? 0)}
                </span>
              </div>
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">Errors / Blocked</span>
                <span className="sbx-m2a-kv-v tabular">
                  {formatCompactCount(selectedEdge.errors ?? 0)} err ·{' '}
                  {formatCompactCount(selectedEdge.blocked_count ?? 0)} blk
                </span>
              </div>
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">p95 Latency</span>
                <span className="sbx-m2a-kv-v tabular">
                  {formatCompactMs(selectedEdge.p95_ms ?? 0)}
                </span>
              </div>
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">p99 Latency</span>
                <span className="sbx-m2a-kv-v tabular">
                  {formatCompactMs(selectedEdge.p99_ms ?? 0)}
                </span>
              </div>
            </div>
            <div className="sbx-m2a-card-actions">
              {nodeById.get(selectedEdge.source) && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    const src = nodeById.get(selectedEdge.source);
                    if (src) selectNodeWithTelemetry(src, 'edge-popover');
                    setSelectedEdgeId(null);
                  }}
                >
                  Inspect Source
                </button>
              )}
              {nodeById.get(selectedEdge.target) && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs sbx-btn-primary"
                  onClick={() => {
                    const dst = nodeById.get(selectedEdge.target);
                    if (dst) selectNodeWithTelemetry(dst, 'edge-popover');
                    setSelectedEdgeId(null);
                  }}
                >
                  Inspect Target
                </button>
              )}
              {onPivotExplorer && nodeById.get(selectedEdge.target) && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    const dst = nodeById.get(selectedEdge.target);
                    if (dst) onPivotExplorer(dst);
                    setSelectedEdgeId(null);
                  }}
                >
                  Explorer
                </button>
              )}
            </div>
          </PopoverContent>
        )}
      </Popover>

      <div
        ref={viewportRef}
        data-testid="tactical-graph-viewport"
        className="sbx-map-viewport"
        data-panning={panning ? 'true' : 'false'}
        onPointerDown={handleViewportPointerDown}
        onPointerMove={handleViewportPointerMove}
        onPointerUp={finishViewportPointer}
        onPointerCancel={finishViewportPointer}
        onTouchStart={handleTouchStart}
        onTouchMove={handleTouchMove}
        onTouchEnd={handleTouchEnd}
        onTouchCancel={handleTouchEnd}
      >
        {resolvedGraph.positioned.length === 0 ? (
          <div className="sbx-map-empty">
            {nodes.length > 0 ? (
              <div style={{ display: 'grid', gap: 8, justifyItems: 'center' }}>
                <span>No assets match the active map filter.</span>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={handleReset}
                >
                  Reset Map Filter
                </button>
              </div>
            ) : (
              'No runtime assets or telemetry graph edges discovered in this window.'
            )}
          </div>
        ) : (
          <div
            data-testid="tactical-graph-stage"
            className="sbx-map-stage"
            data-zoom={view.zoom.toFixed(3)}
            data-pan-x={Math.round(view.panX)}
            data-pan-y={Math.round(view.panY)}
            style={{
              transform: `translate3d(${view.panX}px, ${view.panY}px, 0) scale(${view.zoom})`,
            }}
          >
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
                    fontSize={11}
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
                        strokeWidth={selectedEdgeId === edge.id ? 2.8 : isAnom ? 2.2 : 1.7}
                        strokeDasharray={isAnom ? '6 4' : undefined}
                        strokeOpacity={0.88}
                        markerEnd={marker}
                      />
                      <path
                        ref={(el) => {
                          if (el) {
                            edgeElsRef.current.set(edge.id, el);
                          } else {
                            edgeElsRef.current.delete(edge.id);
                          }
                        }}
                        d={path}
                        className="sbx-m2a-edge-hit"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedEdgeId((prev) => (prev === edge.id ? null : edge.id));
                          recordAgentTelemetry({
                            kind: 'action',
                            name: 'tactical_graph.inspect_edge',
                            detail: { edgeId: edge.id, source: edge.source, target: edge.target },
                          });
                        }}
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
                      ref={(el) => {
                        if (el) {
                          nodeElsRef.current.set(node.id, el);
                        } else {
                          nodeElsRef.current.delete(node.id);
                        }
                      }}
                      data-testid={`tactical-node-${node.id}`}
                      className="sbx-topo-node sbx-tactical-node"
                      data-selected={isSelected ? 'true' : 'false'}
                      data-dragging={isDragging ? 'true' : 'false'}
                      data-dimmed={dimmed ? 'true' : 'false'}
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect ${node.asset_type} ${node.label}`}
                      transform={`translate(${x}, ${y})`}
                      onMouseEnter={() => {
                        cancelHoverClose();
                        setHoveredId(node.id);
                        setHoverCardNodeId(node.id);
                      }}
                      onMouseLeave={() => {
                        scheduleHoverClose(node.id);
                      }}
                      onFocus={() => {
                        cancelHoverClose();
                        setHoveredId(node.id);
                      }}
                      onBlur={() => {
                        setHoveredId((prev) => (prev === node.id ? null : prev));
                      }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        setHoverCardNodeId(null);
                        setContextMenu({
                          open: true,
                          node,
                          point: { x: e.clientX, y: e.clientY },
                        });
                      }}
                      onPointerDown={(e) => handlePointerDown(e, node, x, y)}
                      onPointerMove={handlePointerMove}
                      onPointerUp={(e) => handlePointerUp(e, node)}
                      onPointerCancel={handlePointerCancel}
                      onClick={(e) => {
                        if (e.detail === 0) {
                          selectNodeWithTelemetry(node, 'keyboard');
                        }
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          selectNodeWithTelemetry(node, 'keyboard');
                        } else if (e.key === 'F10' && e.shiftKey) {
                          e.preventDefault();
                          const rect = e.currentTarget.getBoundingClientRect();
                          setContextMenu({
                            open: true,
                            node,
                            point: { x: rect.left + 16, y: rect.top + 16 },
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
                            [node.id]: {
                              x: Math.max(16, x + dx),
                              y: Math.max(24, y + dy),
                            },
                          }));
                        }
                      }}
                    >
                      <rect
                        className="sbx-topo-card"
                        width={NODE_W}
                        height={NODE_H}
                        rx={6}
                        fill={isSelected ? 'var(--bg-hover)' : 'var(--bg-elevated)'}
                        stroke={statusStroke(node, isSelected)}
                        strokeWidth={isSelected ? 2 : 1.3}
                      />

                      {/* Live status indicator */}
                      <circle cx={14} cy={20} r={4} fill={statusDotFill(node)} />

                      {/* Asset name */}
                      <text
                        aria-hidden="true"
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
                        <g
                          aria-hidden="true"
                          transform={`translate(${NODE_W - Math.max(46, rightTag.text.length * 6.2 + 12) - 8}, 10)`}
                        >
                          <rect
                            width={Math.max(46, rightTag.text.length * 6.2 + 12)}
                            height={17}
                            rx={4}
                            fill={rightTag.bg}
                          />
                          <text
                            aria-hidden="true"
                            x={Math.max(46, rightTag.text.length * 6.2 + 12) / 2}
                            y={11.5}
                            textAnchor="middle"
                            fontSize={10}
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
                        aria-hidden="true"
                        x={14}
                        y={46}
                        fontSize={11}
                        fontFamily="var(--font-mono)"
                        fill="var(--text-secondary)"
                      >
                        {truncateText(nodeSubline(node), 29)}
                      </text>

                      {/* Bottom posture summary (only when critical/high findings exist) */}
                      {posture ? (
                        <text
                          aria-hidden="true"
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
                          aria-hidden="true"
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

              {/* Layer 3: Collision-Free Interactive Edge Pills */}
              <g className="sbx-topo-pills">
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
                      ref={(el) => {
                        if (el) edgeElsRef.current.set(edge.id, el);
                      }}
                      className="sbx-topo-edge-pill sbx-m2a-edge-pill-btn"
                      data-dimmed={dimmed ? 'true' : 'false'}
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect path ${edge.source} to ${edge.target}: ${pillText}`}
                      transform={`translate(${labelX.toFixed(1)}, ${labelY.toFixed(1)})`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedEdgeId((prev) => (prev === edge.id ? null : edge.id));
                        recordAgentTelemetry({
                          kind: 'action',
                          name: 'tactical_graph.inspect_edge',
                          detail: { edgeId: edge.id, source: edge.source, target: edge.target },
                        });
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          e.stopPropagation();
                          setSelectedEdgeId((prev) => (prev === edge.id ? null : edge.id));
                        }
                      }}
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
                          selectedEdgeId === edge.id
                            ? 'var(--accent-cyan)'
                            : isAnom
                            ? 'var(--sev-critical)'
                            : isWaf
                            ? 'var(--sev-high)'
                            : 'var(--border-strong)'
                        }
                        strokeWidth={selectedEdgeId === edge.id ? 1.6 : 1}
                      />
                      <text
                        aria-hidden="true"
                        x={0}
                        y={3.5}
                        textAnchor="middle"
                        fontSize={10}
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
          </div>
        )}
      </div>
    </div>
  );
}
