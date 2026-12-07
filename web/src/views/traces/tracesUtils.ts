import type { WaterfallDataItem } from '@ui-sdk/react/waterfall';
import { evalCubicAt as evalUiCubicAt, type CubicCurve as UiCubicCurve } from '@siembox/ui/react';
import type {
  SpanRecord,
  TopologyEdge,
  TopologyNode,
  TopologyResponse,
  TraceDetailResponse,
} from '../../types';
import { formatCompactCount } from '../../utils/format';

export interface SpanMeta {
  span: SpanRecord;
  depth: number;
  isCritical: boolean;
  isErr: boolean;
  selfTimeNs: number;
  startOffsetMs: number;
}

export type TopoInspectorPayload =
  | { kind: 'node'; node: TopologyNode }
  | { kind: 'edge'; edge: TopologyEdge };

export const TOPO_NODE_W = 220;
export const TOPO_NODE_H = 88;
export const TOPO_COL_GAP = 228;
export const TOPO_ROW_GAP = 72;
export const TOPO_PAD_X = 56;
export const TOPO_PAD_Y = 56;
export const TOPO_PILL_H = 22;

export function formatCompactMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0ms';
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
  if (ms >= 10) return `${ms.toFixed(0)}ms`;
  return ms % 1 === 0 ? `${ms.toFixed(0)}ms` : `${ms.toFixed(1)}ms`;
}

export function truncateLabel(text: string, maxChars: number): string {
  return text.length > maxChars ? `${text.slice(0, maxChars - 1)}…` : text;
}

export function computeSmartEdge(
  src: { x: number; y: number },
  dst: { x: number; y: number },
  obstacles: Array<{ x: number; y: number }>,
  pairOffset = 0,
): { path: string; curve: UiCubicCurve; labelX: number; labelY: number } {
  const srcCx = src.x + TOPO_NODE_W / 2;
  const srcCy = src.y + TOPO_NODE_H / 2;
  const dstCx = dst.x + TOPO_NODE_W / 2;
  const dstCy = dst.y + TOPO_NODE_H / 2;

  let x1: number;
  let y1: number;
  let x2: number;
  let y2: number;
  let cx1: number;
  let cy1: number;
  let cx2: number;
  let cy2: number;

  const isLeftToRight = dst.x >= src.x + TOPO_NODE_W * 0.55;
  const isRightToLeft = !isLeftToRight && dst.x + TOPO_NODE_W <= src.x + TOPO_NODE_W * 0.45;

  if (isLeftToRight || isRightToLeft) {
    x1 = isLeftToRight ? src.x + TOPO_NODE_W : src.x;
    y1 = srcCy + pairOffset;
    x2 = isLeftToRight ? dst.x : dst.x + TOPO_NODE_W;
    y2 = dstCy + pairOffset;
    const span = Math.max(56, Math.abs(x2 - x1) * 0.5);
    cx1 = isLeftToRight ? x1 + span : x1 - span;
    cy1 = y1;
    cx2 = isLeftToRight ? x2 - span : x2 + span;
    cy2 = y2;

    const minCorridorX = Math.min(x1, x2) + 8;
    const maxCorridorX = Math.max(x1, x2) - 8;
    const blocking = obstacles.filter((obs) => {
      if (obs.x + TOPO_NODE_W < minCorridorX || obs.x > maxCorridorX) return false;
      const ox = obs.x + TOPO_NODE_W / 2;
      const frac = Math.max(0, Math.min(1, (ox - x1) / (x2 - x1 || 1)));
      const lineY = y1 + (y2 - y1) * frac;
      return lineY >= obs.y - 26 && lineY <= obs.y + TOPO_NODE_H + 26;
    });

    if (blocking.length > 0) {
      const minTop = Math.min(...blocking.map((o) => o.y));
      const maxBot = Math.max(...blocking.map((o) => o.y + TOPO_NODE_H));
      const avgY = (y1 + y2) / 2;
      const midAbove = minTop - 34;
      const midBelow = maxBot + 34;
      const targetMidY =
        midAbove >= 26 && Math.abs(midAbove - avgY) <= Math.abs(midBelow - avgY)
          ? midAbove
          : midBelow;
      const ctrlY = (targetMidY - 0.25 * avgY) / 0.75;
      cy1 = ctrlY;
      cy2 = ctrlY;
    }
  } else {
    const topY = Math.min(src.y, dst.y) + TOPO_NODE_H;
    const botY = Math.max(src.y, dst.y);
    const blockingVert = obstacles.filter(
      (obs) =>
        obs.y + TOPO_NODE_H > topY + 4 &&
        obs.y < botY - 4 &&
        srcCx >= obs.x - 24 &&
        srcCx <= obs.x + TOPO_NODE_W + 24,
    );

    if (blockingVert.length > 0) {
      x1 = src.x + TOPO_NODE_W;
      y1 = srcCy + pairOffset;
      x2 = dst.x + TOPO_NODE_W;
      y2 = dstCy + pairOffset;
      const maxRight = Math.max(x1, x2, ...blockingVert.map((o) => o.x + TOPO_NODE_W));
      const avgX = (x1 + x2) / 2;
      const targetMidX = maxRight + 96;
      const ctrlX = (targetMidX - 0.25 * avgX) / 0.75;
      cx1 = ctrlX;
      cy1 = y1;
      cx2 = ctrlX;
      cy2 = y2;
    } else if (dstCy >= srcCy) {
      x1 = srcCx + pairOffset;
      y1 = src.y + TOPO_NODE_H;
      x2 = dstCx + pairOffset;
      y2 = dst.y;
      const span = Math.max(44, Math.abs(y2 - y1) * 0.5);
      cx1 = x1;
      cy1 = y1 + span;
      cx2 = x2;
      cy2 = y2 - span;
    } else {
      x1 = srcCx + pairOffset;
      y1 = src.y;
      x2 = dstCx + pairOffset;
      y2 = dst.y + TOPO_NODE_H;
      const span = Math.max(44, Math.abs(y1 - y2) * 0.5);
      cx1 = x1;
      cy1 = y1 - span;
      cx2 = x2;
      cy2 = y2 + span;
    }
  }

  const curve: UiCubicCurve = { x1, y1, cx1, cy1, cx2, cy2, x2, y2 };
  const mid = evalUiCubicAt(curve, 0.5);

  return {
    path: `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${cx1.toFixed(1)} ${cy1.toFixed(1)}, ${cx2.toFixed(1)} ${cy2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`,
    curve,
    labelX: mid.x,
    labelY: mid.y,
  };
}

export function buildWaterfallModel(traceDetail: TraceDetailResponse | null) {
  const rawSpans = traceDetail?.spans ?? [];
  if (!traceDetail || rawSpans.length === 0) {
    return {
      items: [] as WaterfallDataItem[],
      criticalItems: [] as WaterfallDataItem[],
      metaMap: new Map<string, SpanMeta>(),
      parentIds: [] as string[],
      totalDurationMs: 1,
    };
  }

  const spans = [...rawSpans].sort((a, b) => a.timestamp - b.timestamp);
  const byId = new Map(spans.map((s) => [s.span_id, s]));
  const childrenMap = new Map<string, SpanRecord[]>();
  const roots: SpanRecord[] = [];

  for (const s of spans) {
    if (s.parent_span_id && byId.has(s.parent_span_id)) {
      const arr = childrenMap.get(s.parent_span_id) ?? [];
      arr.push(s);
      childrenMap.set(s.parent_span_id, arr);
    } else {
      roots.push(s);
    }
  }

  const critSet = new Set(traceDetail.critical_path_span_ids ?? []);
  const traceStart = traceDetail.start_ts || Math.min(...spans.map((s) => s.timestamp));
  const totalNs = Math.max(
    1,
    traceDetail.duration_ns || 0,
    ...spans.map((s) => Math.max(0, (s.end_timestamp || s.timestamp + s.duration_ns) - traceStart)),
  );
  const totalDurationMs = Math.max(0.1, totalNs / 1_000_000);

  const metaMap = new Map<string, SpanMeta>();
  const parentIds: string[] = [];
  const visited = new Set<string>();

  const buildItem = (span: SpanRecord, depth: number): WaterfallDataItem | null => {
    if (visited.has(span.span_id)) return null;
    visited.add(span.span_id);

    const kids = childrenMap.get(span.span_id) ?? [];
    const intervals = kids
      .map(
        (k) =>
          [
            Math.max(span.timestamp, k.timestamp),
            Math.min(span.end_timestamp, k.end_timestamp),
          ] as const,
      )
      .filter(([a, b]) => b > a)
      .sort((a, b) => a[0] - b[0]);

    let childBusyNs = 0;
    let curStart = -1;
    let curEnd = -1;
    for (const [s, e] of intervals) {
      if (curStart < 0) {
        curStart = s;
        curEnd = e;
      } else if (s <= curEnd) {
        curEnd = Math.max(curEnd, e);
      } else {
        childBusyNs += curEnd - curStart;
        curStart = s;
        curEnd = e;
      }
    }
    if (curStart >= 0) childBusyNs += curEnd - curStart;

    const startOffsetMs = Math.max(0, (span.timestamp - traceStart) / 1_000_000);
    const durationMs = Math.max(0.01, span.duration_ns / 1_000_000);
    const clampedStartMs = Math.min(totalDurationMs, startOffsetMs);
    const clampedDurationMs = Math.min(
      durationMs,
      Math.max(0.01, totalDurationMs - clampedStartMs),
    );
    const selfTimeNs = Math.max(0, span.duration_ns - childBusyNs);

    metaMap.set(span.span_id, {
      span,
      depth,
      isCritical: critSet.has(span.span_id),
      isErr: span.status_code === 'ERROR',
      selfTimeNs,
      startOffsetMs,
    });

    const childItems = kids
      .map((k) => buildItem(k, depth + 1))
      .filter((x): x is WaterfallDataItem => x !== null);

    if (childItems.length > 0) {
      parentIds.push(span.span_id);
    }

    return {
      value: span.span_id,
      label: `${span.service} · ${span.operation}`,
      start: clampedStartMs,
      duration: clampedDurationMs,
      ...(childItems.length > 0 ? { children: childItems } : {}),
    };
  };

  const items: WaterfallDataItem[] = [];
  for (const r of roots) {
    const node = buildItem(r, 0);
    if (node) items.push(node);
  }
  for (const s of spans) {
    if (!visited.has(s.span_id)) {
      const node = buildItem(s, 0);
      if (node) items.push(node);
    }
  }

  const filterCritical = (list: WaterfallDataItem[]): WaterfallDataItem[] => {
    const out: WaterfallDataItem[] = [];
    for (const item of list) {
      const filteredKids = item.children ? filterCritical(item.children) : [];
      const isSelfCrit = critSet.has(item.value);
      if (isSelfCrit || filteredKids.length > 0) {
        out.push({
          ...item,
          ...(filteredKids.length > 0 ? { children: filteredKids } : { children: undefined }),
        });
      }
    }
    return out;
  };

  const criticalItems = critSet.size > 0 ? filterCritical(items) : items;

  return {
    items,
    criticalItems,
    metaMap,
    parentIds,
    totalDurationMs,
  };
}

export function buildSugiyamaLayout(
  topology: TopologyResponse | null,
  topoViewportWidth: number,
) {
  const nodes = topology?.nodes ?? [];
  const edges = topology?.edges ?? [];
  if (nodes.length === 0) {
    return {
      defaultPosMap: new Map<string, { x: number; y: number; node: TopologyNode }>(),
      edges: [] as TopologyEdge[],
      baseWidth: 820,
      baseHeight: 340,
    };
  }

  const inDegree = new Map<string, number>();
  const adj = new Map<string, string[]>();
  const incoming = new Map<string, string[]>();
  for (const n of nodes) {
    inDegree.set(n.service, 0);
    adj.set(n.service, []);
    incoming.set(n.service, []);
  }
  for (const e of edges) {
    if (adj.has(e.source) && inDegree.has(e.target) && e.source !== e.target) {
      adj.get(e.source)!.push(e.target);
      incoming.get(e.target)!.push(e.source);
      inDegree.set(e.target, (inDegree.get(e.target) ?? 0) + 1);
    }
  }

  const layerOf = new Map<string, number>();
  const relaxCount = new Map<string, number>();
  const queue: string[] = [];

  for (const [svc, deg] of inDegree.entries()) {
    if (deg === 0) {
      layerOf.set(svc, 0);
      queue.push(svc);
    }
  }
  if (queue.length === 0 && nodes.length > 0) {
    const seed = [...nodes].sort((a, b) => b.calls - a.calls)[0];
    layerOf.set(seed.service, 0);
    queue.push(seed.service);
  }

  const maxLayerCap = Math.max(1, nodes.length - 1);
  while (queue.length > 0) {
    const cur = queue.shift()!;
    const curL = layerOf.get(cur) ?? 0;
    for (const nxt of adj.get(cur) ?? []) {
      const count = relaxCount.get(nxt) ?? 0;
      if (count >= nodes.length) continue;
      const proposed = Math.min(maxLayerCap, curL + 1);
      if ((layerOf.get(nxt) ?? -1) < proposed) {
        layerOf.set(nxt, proposed);
        relaxCount.set(nxt, count + 1);
        queue.push(nxt);
      }
    }
  }

  for (const n of nodes) {
    if (!layerOf.has(n.service)) {
      layerOf.set(n.service, 0);
    }
  }

  const distinctLayers = Array.from(new Set(layerOf.values())).sort((a, b) => a - b);
  const layerRemap = new Map(distinctLayers.map((l, idx) => [l, idx]));

  const byLayer = new Map<number, TopologyNode[]>();
  const isolatedNodes: TopologyNode[] = [];
  for (const n of nodes) {
    const isIsolated =
      (inDegree.get(n.service) ?? 0) === 0 && (adj.get(n.service)?.length ?? 0) === 0;
    if (isIsolated && nodes.length > 3) {
      isolatedNodes.push(n);
      continue;
    }
    const l = layerRemap.get(layerOf.get(n.service) ?? 0) ?? 0;
    const arr = byLayer.get(l) ?? [];
    arr.push(n);
    byLayer.set(l, arr);
  }

  if (isolatedNodes.length > 0) {
    isolatedNodes.sort((a, b) => b.calls - a.calls || a.service.localeCompare(b.service));
    const startCol = byLayer.size > 0 ? Math.max(...Array.from(byLayer.keys())) + 1 : 0;
    const rowsPerCol = 3;
    isolatedNodes.forEach((n, idx) => {
      const col = startCol + Math.floor(idx / rowsPerCol);
      const arr = byLayer.get(col) ?? [];
      arr.push(n);
      byLayer.set(col, arr);
    });
  }

  const orderIndex = new Map<string, number>();
  const sortedLayerKeys = Array.from(byLayer.keys()).sort((a, b) => a - b);
  for (const l of sortedLayerKeys) {
    const arr = byLayer.get(l) ?? [];
    if (l === 0) {
      arr.sort((a, b) => b.calls - a.calls || a.service.localeCompare(b.service));
    } else {
      arr.sort((a, b) => {
        const predsA = (incoming.get(a.service) ?? []).filter((p) => orderIndex.has(p));
        const predsB = (incoming.get(b.service) ?? []).filter((p) => orderIndex.has(p));
        const baryA =
          predsA.length > 0
            ? predsA.reduce((sum, p) => sum + (orderIndex.get(p) ?? 0), 0) / predsA.length
            : Number.MAX_SAFE_INTEGER;
        const baryB =
          predsB.length > 0
            ? predsB.reduce((sum, p) => sum + (orderIndex.get(p) ?? 0), 0) / predsB.length
            : Number.MAX_SAFE_INTEGER;
        if (baryA !== baryB) return baryA - baryB;
        return b.calls - a.calls || a.service.localeCompare(b.service);
      });
    }
    arr.forEach((n, idx) => orderIndex.set(n.service, idx));
  }

  const maxLayer = Math.max(0, sortedLayerKeys.length - 1);
  const maxRows = Math.max(1, ...Array.from(byLayer.values()).map((arr) => arr.length));

  const layerStepX = TOPO_NODE_W + TOPO_COL_GAP;
  const rowStepY = TOPO_NODE_H + TOPO_ROW_GAP;

  const contentWidth = maxLayer * layerStepX + TOPO_NODE_W;
  const baseWidth = Math.max(820, topoViewportWidth, TOPO_PAD_X * 2 + contentWidth);
  const baseHeight = Math.max(360, TOPO_PAD_Y * 2 + (maxRows - 1) * rowStepY + TOPO_NODE_H);

  const startX =
    maxLayer === 0
      ? Math.round((baseWidth - TOPO_NODE_W) / 2)
      : Math.max(TOPO_PAD_X, Math.round((baseWidth - contentWidth) / 2));

  const defaultPosMap = new Map<string, { x: number; y: number; node: TopologyNode }>();
  sortedLayerKeys.forEach((rawLayer, colIdx) => {
    const arr = byLayer.get(rawLayer) ?? [];
    const colX = startX + colIdx * layerStepX;
    const colContentH = (arr.length - 1) * rowStepY + TOPO_NODE_H;
    const startY = Math.round((baseHeight - colContentH) / 2);
    arr.forEach((n, idx) => {
      defaultPosMap.set(n.service, {
        x: colX,
        y: startY + idx * rowStepY,
        node: n,
      });
    });
  });

  return { defaultPosMap, edges, baseWidth, baseHeight };
}

export function resolveTopologyGraph(
  defaultGraphLayout: ReturnType<typeof buildSugiyamaLayout>,
  customPositions: Record<string, { x: number; y: number }>,
) {
  const posMap = new Map<string, { x: number; y: number; node: TopologyNode }>();
  let maxX = defaultGraphLayout.baseWidth;
  let maxY = defaultGraphLayout.baseHeight;

  for (const [svc, item] of defaultGraphLayout.defaultPosMap.entries()) {
    const custom = customPositions[svc];
    const x = custom ? custom.x : item.x;
    const y = custom ? custom.y : item.y;
    posMap.set(svc, { x, y, node: item.node });
    maxX = Math.max(maxX, x + TOPO_NODE_W + TOPO_PAD_X);
    maxY = Math.max(maxY, y + TOPO_NODE_H + TOPO_PAD_Y);
  }

  const allPositioned = Array.from(posMap.values());
  const edgeSet = new Set(defaultGraphLayout.edges.map((e) => `${e.source}->${e.target}`));

  const rawEdges = defaultGraphLayout.edges
    .map((edge) => {
      const src = posMap.get(edge.source);
      const dst = posMap.get(edge.target);
      if (!src || !dst) return null;
      const hasReverse = edgeSet.has(`${edge.target}->${edge.source}`);
      const pairOffset = hasReverse ? (edge.source < edge.target ? -16 : 16) : 0;
      const obstacles = allPositioned.filter(
        (p) => p.node.service !== edge.source && p.node.service !== edge.target,
      );
      const geom = computeSmartEdge(src, dst, obstacles, pairOffset);
      const label =
        edge.p99_ms !== undefined
          ? `${formatCompactCount(edge.calls)}c · p95 ${formatCompactMs(edge.p95_ms)} · p99 ${formatCompactMs(edge.p99_ms)}`
          : `${formatCompactCount(edge.calls)}c · p95 ${formatCompactMs(edge.p95_ms)}`;
      const pillW = Math.max(106, Math.ceil(label.length * 5.9 + 16));
      return {
        edge,
        path: geom.path,
        curve: geom.curve,
        label,
        pillW,
        labelX: geom.labelX,
        labelY: geom.labelY,
      };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null);

  const overlapsAnyNode = (px: number, py: number, pw: number) =>
    allPositioned.some(
      (n) =>
        px + pw / 2 + 4 > n.x &&
        px - pw / 2 - 4 < n.x + TOPO_NODE_W &&
        py + TOPO_PILL_H / 2 + 4 > n.y &&
        py - TOPO_PILL_H / 2 - 4 < n.y + TOPO_NODE_H,
    );

  for (let i = 0; i < rawEdges.length; i++) {
    for (let j = i + 1; j < rawEdges.length; j++) {
      const a = rawEdges[i];
      const b = rawEdges[j];
      const minDx = (a.pillW + b.pillW) / 2 + 6;
      if (Math.abs(a.labelX - b.labelX) < minDx && Math.abs(a.labelY - b.labelY) < TOPO_PILL_H + 4) {
        const candA = evalUiCubicAt(a.curve, 0.36);
        const candB = evalUiCubicAt(b.curve, 0.36);
        if (
          Math.abs(candA.y - candB.y) >= TOPO_PILL_H + 6 &&
          !overlapsAnyNode(candA.x, candA.y, a.pillW) &&
          !overlapsAnyNode(candB.x, candB.y, b.pillW)
        ) {
          a.labelX = candA.x;
          a.labelY = candA.y;
          b.labelX = candB.x;
          b.labelY = candB.y;
        }
      }
    }
  }

  for (let iter = 0; iter < 8; iter++) {
    for (const item of rawEdges) {
      for (const n of allPositioned) {
        const halfW = item.pillW / 2 + 6;
        const halfH = TOPO_PILL_H / 2 + 6;
        if (
          item.labelX + halfW > n.x &&
          item.labelX - halfW < n.x + TOPO_NODE_W &&
          item.labelY + halfH > n.y &&
          item.labelY - halfH < n.y + TOPO_NODE_H
        ) {
          const nCy = n.y + TOPO_NODE_H / 2;
          item.labelY = item.labelY < nCy ? Math.max(18, n.y - halfH) : n.y + TOPO_NODE_H + halfH;
        }
      }
    }
    for (let i = 0; i < rawEdges.length; i++) {
      for (let j = i + 1; j < rawEdges.length; j++) {
        const a = rawEdges[i];
        const b = rawEdges[j];
        const minDx = (a.pillW + b.pillW) / 2 + 6;
        const minDy = TOPO_PILL_H + 6;
        if (Math.abs(a.labelX - b.labelX) < minDx && Math.abs(a.labelY - b.labelY) < minDy) {
          const push = (minDy - Math.abs(a.labelY - b.labelY)) / 2 + 1;
          if (a.labelY <= b.labelY) {
            a.labelY = Math.max(18, a.labelY - push);
            b.labelY += push;
          } else {
            a.labelY += push;
            b.labelY = Math.max(18, b.labelY - push);
          }
        }
      }
    }
  }

  for (const item of rawEdges) {
    maxX = Math.max(maxX, item.labelX + item.pillW / 2 + 24, item.curve.cx1 + 24, item.curve.cx2 + 24);
    maxY = Math.max(maxY, item.labelY + TOPO_PILL_H / 2 + 24, item.curve.cy1 + 24, item.curve.cy2 + 24);
  }

  return {
    positioned: allPositioned,
    renderedEdges: rawEdges,
    width: Math.round(maxX),
    height: Math.round(maxY),
  };
}
