import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type {
  SpanRecord,
  TopologyEdge,
  TopologyNode,
  TopologyResponse,
  TraceDetailResponse,
  TraceSummary,
} from '../types';
import {
  formatCompactCount,
  formatDurationMs,
  formatDurationNs,
  formatNsTimestamp,
  severityRank,
} from '../utils/format';
import { highlightCode } from '../utils/highlight';
import { useContainerWidth } from '../utils/useContainerWidth';
import { IconRefresh } from '../components/Icons';
import { Select } from '../components/Select';
import {
  ChartSkeleton,
  ListSkeleton,
  SectionSpinner,
  SkeletonBar,
} from '../components/Skeleton';

export interface TracesRouteSync {
  mode?: 'waterfall' | 'topology';
  traceId?: string | null;
  spanId?: string | null;
  tab?: 'spans' | 'logs';
  service?: string;
  status?: string;
  minMs?: string;
  replace?: boolean;
}

interface TracesViewProps {
  api: SiemboxApiClient;
  initialMode?: 'waterfall' | 'topology';
  initialTab?: 'spans' | 'logs';
  initialService?: string;
  initialStatus?: string;
  initialMinMs?: string;
  focusedTraceId?: string | null;
  focusedSpanId?: string | null;
  onSyncRoute?: (next: TracesRouteSync) => void;
  onPivotExplorer: (query: string) => void;
}

interface WaterfallNode {
  span: SpanRecord;
  depth: number;
  isCritical: boolean;
  offsetPct: number;
  widthPct: number;
}

const TOPO_NODE_W = 220;
const TOPO_NODE_H = 88;
const TOPO_COL_GAP = 228;
const TOPO_ROW_GAP = 72;
const TOPO_PAD_X = 56;
const TOPO_PAD_Y = 56;
const TOPO_PILL_H = 22;

function formatCompactMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0ms';
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
  if (ms >= 10) return `${ms.toFixed(0)}ms`;
  return ms % 1 === 0 ? `${ms.toFixed(0)}ms` : `${ms.toFixed(1)}ms`;
}

function truncateLabel(text: string, maxChars: number): string {
  return text.length > maxChars ? `${text.slice(0, maxChars - 1)}…` : text;
}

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

function computeSmartEdge(
  src: { x: number; y: number },
  dst: { x: number; y: number },
  obstacles: Array<{ x: number; y: number }>,
  pairOffset = 0
): { path: string; curve: CubicCurve; labelX: number; labelY: number } {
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

    // Deflect skip-layer curves around any intermediate obstacle cards in the horizontal corridor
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
    // Same-column / vertically stacked: check if an intermediate row sits between src and dst
    const topY = Math.min(src.y, dst.y) + TOPO_NODE_H;
    const botY = Math.max(src.y, dst.y);
    const blockingVert = obstacles.filter(
      (obs) =>
        obs.y + TOPO_NODE_H > topY + 4 &&
        obs.y < botY - 4 &&
        srcCx >= obs.x - 24 &&
        srcCx <= obs.x + TOPO_NODE_W + 24
    );

    if (blockingVert.length > 0) {
      // Arch cleanly around the right side of the column so intermediate cards stay untouched
      x1 = src.x + TOPO_NODE_W;
      y1 = srcCy + pairOffset;
      x2 = dst.x + TOPO_NODE_W;
      y2 = dstCy + pairOffset;
      const maxRight = Math.max(
        x1,
        x2,
        ...blockingVert.map((o) => o.x + TOPO_NODE_W)
      );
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

  const curve: CubicCurve = { x1, y1, cx1, cy1, cx2, cy2, x2, y2 };
  const mid = evalCubicAt(curve, 0.5);

  return {
    path: `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${cx1.toFixed(1)} ${cy1.toFixed(1)}, ${cx2.toFixed(1)} ${cy2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`,
    curve,
    labelX: mid.x,
    labelY: mid.y,
  };
}

export function TracesView({
  api,
  initialMode = 'waterfall',
  initialTab = 'spans',
  initialService,
  initialStatus = 'all',
  initialMinMs = '',
  focusedTraceId,
  focusedSpanId,
  onSyncRoute,
  onPivotExplorer,
}: TracesViewProps) {
  const [mode, setMode] = useState<'waterfall' | 'topology'>(initialMode);
  const [detailTab, setDetailTab] = useState<'spans' | 'logs'>(initialTab);
  const [tabInstant, setTabInstant] = useState(false);

  const [serviceFilter, setServiceFilter] = useState(initialService ?? '');
  const [minDurationMs, setMinDurationMs] = useState(initialMinMs);
  const [statusFilter, setStatusFilter] = useState(initialStatus);

  // Section 1: Trace list state
  const [traces, setTraces] = useState<TraceSummary[] | null>(null);
  const [tracesLoading, setTracesLoading] = useState(initialMode !== 'topology');
  const tracesFetchedRef = useRef(false);
  const traceListGenRef = useRef(0);
  const traceListAbortRef = useRef<AbortController | null>(null);

  // Section 2: Active trace waterfall & logs state
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(focusedTraceId ?? null);
  const [traceDetail, setTraceDetail] = useState<TraceDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(Boolean(focusedTraceId));
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(focusedSpanId ?? null);
  const desiredSpanRef = useRef<string | null>(focusedSpanId ?? null);

  // Section 3: Service dependency topology state + interactive drag state
  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [topologyLoading, setTopologyLoading] = useState(initialMode === 'topology');
  const topoFetchedRef = useRef(false);
  const topoGenRef = useRef(0);
  const topoAbortRef = useRef<AbortController | null>(null);
  const [customPositions, setCustomPositions] = useState<Record<string, { x: number; y: number }>>(
    {}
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

  const [error, setError] = useState<string | null>(null);
  const appliedFilterRef = useRef({
    service: initialService ?? '',
    status: initialStatus,
    minMs: initialMinMs,
  });

  // Sync external URL route changes (Back/Forward or deep-link jumps)
  useEffect(() => {
    setMode(initialMode);
  }, [initialMode]);

  useEffect(() => {
    setDetailTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    desiredSpanRef.current = focusedSpanId ?? null;
    if (focusedSpanId) {
      setSelectedSpanId(focusedSpanId);
    } else if (traceDetail && traceDetail.spans.length > 0) {
      setSelectedSpanId(traceDetail.spans[0].span_id);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusedSpanId]);

  useEffect(() => {
    if (focusedTraceId) {
      setSelectedTraceId(focusedTraceId);
      setMode('waterfall');
    } else if (traces && traces.length > 0) {
      setSelectedTraceId((prev) =>
        prev && traces.some((t) => t.trace_id === prev) ? prev : traces[0].trace_id
      );
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusedTraceId]);

  // Independent loader: Trace summaries list (with AbortController race protection)
  const loadTraceList = useCallback(
    async (overrides?: {
      service?: string;
      status?: string;
      minMs?: string;
      ignoreFocused?: boolean;
    }) => {
      traceListAbortRef.current?.abort();
      const ctrl = new AbortController();
      traceListAbortRef.current = ctrl;
      const gen = ++traceListGenRef.current;

      const svc = overrides?.service !== undefined ? overrides.service : serviceFilter;
      const st = overrides?.status !== undefined ? overrides.status : statusFilter;
      const minMs = overrides?.minMs !== undefined ? overrides.minMs : minDurationMs;
      appliedFilterRef.current = { service: svc, status: st, minMs };
      tracesFetchedRef.current = true;

      setTracesLoading(true);
      setError(null);
      try {
        const traceListRes = await api.listTraces({
          service: svc.trim() || undefined,
          min_duration_ms: minMs ? Number(minMs) : undefined,
          status: st,
          limit: 50,
          signal: ctrl.signal,
        });
        if (ctrl.signal.aborted || traceListGenRef.current !== gen) return;
        const list = traceListRes.traces ?? [];
        setTraces(list);
        setSelectedTraceId((prev) => {
          if (!overrides?.ignoreFocused && focusedTraceId) return focusedTraceId;
          if (prev && list.some((t) => t.trace_id === prev)) return prev;
          return list[0]?.trace_id ?? null;
        });
      } catch (err) {
        if (ctrl.signal.aborted || traceListGenRef.current !== gen) return;
        setError(err instanceof Error ? err.message : 'Failed to load distributed traces.');
        setTraces((prev) => prev ?? []);
      } finally {
        if (!ctrl.signal.aborted && traceListGenRef.current === gen) {
          setTracesLoading(false);
        }
      }
    },
    [api, serviceFilter, minDurationMs, statusFilter, focusedTraceId]
  );

  // Independent loader: Service topology graph (only scanned when viewing Service Map)
  const loadTopology = useCallback(async () => {
    topoAbortRef.current?.abort();
    const ctrl = new AbortController();
    topoAbortRef.current = ctrl;
    const gen = ++topoGenRef.current;
    topoFetchedRef.current = true;

    setTopologyLoading(true);
    try {
      const topoRes = await api.getTopology({ signal: ctrl.signal });
      if (ctrl.signal.aborted || topoGenRef.current !== gen) return;
      setTopology(topoRes);
    } catch (err) {
      if (ctrl.signal.aborted || topoGenRef.current !== gen) return;
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load topology.'));
      setTopology((prev) => prev ?? { nodes: [], edges: [] });
    } finally {
      if (!ctrl.signal.aborted && topoGenRef.current === gen) {
        setTopologyLoading(false);
      }
    }
  }, [api]);

  // Progressive active-mode loading: only run expensive span queries for the active mode
  useEffect(() => {
    if (mode === 'topology') {
      if (!topoFetchedRef.current) {
        void loadTopology();
      }
    } else if (!tracesFetchedRef.current) {
      void loadTraceList({
        service: initialService ?? '',
        status: initialStatus,
        minMs: initialMinMs,
      });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode]);

  // Re-sync trace filters & re-query when URL query params change (e.g. Browser Back/Forward)
  useEffect(() => {
    const nextSvc = initialService ?? '';
    const nextSt = initialStatus;
    const nextMin = initialMinMs;
    setServiceFilter(nextSvc);
    setStatusFilter(nextSt);
    setMinDurationMs(nextMin);

    const prev = appliedFilterRef.current;
    if (prev.service !== nextSvc || prev.status !== nextSt || prev.minMs !== nextMin) {
      if (mode === 'waterfall' || focusedTraceId) {
        void loadTraceList({ service: nextSvc, status: nextSt, minMs: nextMin });
      } else {
        tracesFetchedRef.current = false;
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialService, initialStatus, initialMinMs]);

  useEffect(() => {
    return () => {
      traceListAbortRef.current?.abort();
      topoAbortRef.current?.abort();
    };
  }, []);

  // Independent loader: Selected trace waterfall & correlated logs
  useEffect(() => {
    if (mode !== 'waterfall' && !focusedTraceId) {
      return;
    }
    if (!selectedTraceId) {
      setTraceDetail(null);
      return;
    }
    const ctrl = new AbortController();
    let cancelled = false;
    setDetailLoading(true);
    api
      .getTrace(selectedTraceId, { signal: ctrl.signal })
      .then((res) => {
        if (cancelled || ctrl.signal.aborted) return;
        setTraceDetail(res);
        const targetSpan = desiredSpanRef.current;
        if (targetSpan && res.spans.some((s) => s.span_id === targetSpan)) {
          setSelectedSpanId(targetSpan);
        } else {
          setSelectedSpanId((prev) =>
            prev && res.spans.some((s) => s.span_id === prev)
              ? prev
              : res.spans[0]?.span_id ?? null
          );
        }
      })
      .catch((err) => {
        if (!cancelled && !ctrl.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Failed to load trace waterfall.');
        }
      })
      .finally(() => {
        if (!cancelled && !ctrl.signal.aborted) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
      ctrl.abort();
    };
  }, [api, selectedTraceId, mode, focusedTraceId]);

  // Assemble hierarchical span waterfall rows
  const waterfallRows: WaterfallNode[] = useMemo(() => {
    if (!traceDetail || traceDetail.spans.length === 0) return [];
    const spans = [...traceDetail.spans].sort((a, b) => a.timestamp - b.timestamp);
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
    const traceStart =
      traceDetail.start_ts || Math.min(...spans.map((s) => s.timestamp));
    const totalNs = Math.max(
      1,
      traceDetail.duration_ns ||
        Math.max(...spans.map((s) => s.end_timestamp - traceStart))
    );

    const ordered: WaterfallNode[] = [];
    const visited = new Set<string>();

    const walk = (span: SpanRecord, depth: number) => {
      if (visited.has(span.span_id)) return;
      visited.add(span.span_id);
      const offsetPct = Math.max(
        0,
        Math.min(98, ((span.timestamp - traceStart) / totalNs) * 100)
      );
      const widthPct = Math.max(
        1.2,
        Math.min(100 - offsetPct, (span.duration_ns / totalNs) * 100)
      );
      ordered.push({
        span,
        depth,
        isCritical: critSet.has(span.span_id),
        offsetPct,
        widthPct,
      });
      const kids = childrenMap.get(span.span_id) ?? [];
      for (const k of kids) walk(k, depth + 1);
    };

    for (const r of roots) walk(r, 0);
    for (const s of spans) {
      if (!visited.has(s.span_id)) walk(s, 0);
    }
    return ordered;
  }, [traceDetail]);

  const activeSpan = useMemo(
    () => traceDetail?.spans.find((s) => s.span_id === selectedSpanId) ?? null,
    [traceDetail, selectedSpanId]
  );

  // Cycle-safe Sugiyama Layered DAG with generous breathing space regardless of node count
  const defaultGraphLayout = useMemo(() => {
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
    // Pure cycle fallback: seed highest-call service at layer 0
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

    // Compact sparse layer indices to 0..K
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

    // Balance isolated root-only services across columns of <=3 rows so large disconnected sets breathe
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

    // Barycenter ordering pass to minimize edge crossings within each layer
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
    const baseWidth = Math.max(
      820,
      topoViewportWidth,
      TOPO_PAD_X * 2 + contentWidth
    );
    const baseHeight = Math.max(
      360,
      TOPO_PAD_Y * 2 + (maxRows - 1) * rowStepY + TOPO_NODE_H
    );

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
  }, [topology, topoViewportWidth]);

  // Merge canonical layout with user-dragged coordinates + obstacle-safe curves & pill de-collision
  const resolvedGraph = useMemo(() => {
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
          (p) => p.node.service !== edge.source && p.node.service !== edge.target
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
          py - TOPO_PILL_H / 2 - 4 < n.y + TOPO_NODE_H
      );

    // Separate crossing edge pills along their own Bezier curves first, then relax remaining overlaps
    for (let i = 0; i < rawEdges.length; i++) {
      for (let j = i + 1; j < rawEdges.length; j++) {
        const a = rawEdges[i];
        const b = rawEdges[j];
        const minDx = (a.pillW + b.pillW) / 2 + 6;
        if (Math.abs(a.labelX - b.labelX) < minDx && Math.abs(a.labelY - b.labelY) < TOPO_PILL_H + 4) {
          const candA = evalCubicAt(a.curve, 0.36);
          const candB = evalCubicAt(b.curve, 0.36);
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
            item.labelY =
              item.labelY < nCy ? Math.max(18, n.y - halfH) : n.y + TOPO_NODE_H + halfH;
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
  }, [defaultGraphLayout, customPositions]);

  const hasCustomPositions = Object.keys(customPositions).length > 0;

  const openServiceTraces = useCallback(
    (service: string) => {
      setServiceFilter(service);
      setTabInstant(false);
      setMode('waterfall');
      onSyncRoute?.({
        mode: 'waterfall',
        service,
        traceId: null,
        spanId: null,
      });
      void loadTraceList({ service });
    },
    [loadTraceList, onSyncRoute]
  );

  const handleNodePointerDown = (
    e: React.PointerEvent<SVGGElement>,
    service: string,
    x: number,
    y: number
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
      openServiceTraces(service);
    }
  };

  const handleNodePointerCancel = () => {
    dragSessionRef.current = null;
    setDraggingService(null);
  };

  const submitSearch = () => {
    desiredSpanRef.current = null;
    onSyncRoute?.({
      mode,
      service: serviceFilter,
      status: statusFilter,
      minMs: minDurationMs,
      traceId: null,
      spanId: null,
      replace: true,
    });
    if (mode === 'topology') {
      tracesFetchedRef.current = false;
      void loadTopology();
    } else {
      topoFetchedRef.current = false;
      void loadTraceList({ ignoreFocused: true });
    }
  };

  const connectedToHovered = useMemo(() => {
    if (!hoveredService) return null;
    const set = new Set<string>([hoveredService]);
    for (const e of defaultGraphLayout.edges) {
      if (e.source === hoveredService) set.add(e.target);
      if (e.target === hoveredService) set.add(e.source);
    }
    return set;
  }, [hoveredService, defaultGraphLayout.edges]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Traces</h1>
          {((tracesLoading && traces !== null) || (topologyLoading && topology !== null)) && (
            <SectionSpinner label="Loading" />
          )}
        </div>
        <div className="sbx-view-actions">
          <button
            type="button"
            className="sbx-btn sbx-btn-primary"
            onClick={submitSearch}
            disabled={tracesLoading}
          >
            <IconRefresh size={13} /> Search Traces
          </button>
        </div>
      </div>

      {/* Top Mode & Filter Bar */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div className="sbx-tabs">
            <button
              type="button"
              className={`sbx-tab ${mode === 'waterfall' ? 'active' : ''}`}
              aria-pressed={mode === 'waterfall'}
              onClick={() => {
                setTabInstant(false);
                setMode('waterfall');
                onSyncRoute?.({ mode: 'waterfall' });
              }}
              onKeyDown={(e) => {
                if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                  e.preventDefault();
                  setTabInstant(true);
                  setMode('topology');
                  onSyncRoute?.({ mode: 'topology' });
                  (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                }
              }}
            >
              Trace Waterfall
            </button>
            <button
              type="button"
              className={`sbx-tab ${mode === 'topology' ? 'active' : ''}`}
              aria-pressed={mode === 'topology'}
              onClick={() => {
                setTabInstant(false);
                setMode('topology');
                onSyncRoute?.({ mode: 'topology' });
              }}
              onKeyDown={(e) => {
                if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                  e.preventDefault();
                  setTabInstant(true);
                  setMode('waterfall');
                  onSyncRoute?.({ mode: 'waterfall' });
                  (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                }
              }}
            >
              Service Map{topology !== null ? ` (${topology.nodes.length})` : ''}
            </button>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <input
              aria-label="Filter Service"
              className="sbx-input mono"
              style={{ flex: '1 1 150px', maxWidth: 220 }}
              placeholder="Service (e.g. api-gateway)"
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  submitSearch();
                }
              }}
            />
            <input
              aria-label="Min Duration ms"
              className="sbx-input mono"
              style={{ flex: '0 1 125px', minWidth: 96 }}
              placeholder="Min ms (e.g. 50)"
              value={minDurationMs}
              onChange={(e) => setMinDurationMs(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  submitSearch();
                }
              }}
            />
            <Select
              ariaLabel="Span Status"
              align="right"
              value={statusFilter}
              options={[
                { value: 'all', label: 'All Statuses' },
                { value: 'ERROR', label: 'Errors Only' },
                { value: 'OK', label: 'OK Only' },
              ]}
              onChange={(val) => {
                setStatusFilter(val);
                onSyncRoute?.({ status: val, replace: true });
                void loadTraceList({ status: val });
              }}
            />
          </div>
        </div>
      </div>

      {error && <div className="sbx-toast" role="alert">{error}</div>}

      {mode === 'topology' ? (
        <div
          key="topology"
          className="sbx-panel sbx-tab-stage"
          data-instant={tabInstant ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span className="sbx-panel-title">Service dependency graph</span>
              {topologyLoading && topology !== null && <SectionSpinner label="Refreshing" />}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              {hasCustomPositions && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => setCustomPositions({})}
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
                <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>
                  No service spans ingested yet.
                </div>
              ) : (
                <svg
                  ref={topoSvgRef}
                  data-testid="service-topology-svg"
                  viewBox={`0 0 ${resolvedGraph.width} ${resolvedGraph.height}`}
                  width={resolvedGraph.width}
                  height={resolvedGraph.height}
                  style={{
                    width: resolvedGraph.width,
                    height: resolvedGraph.height,
                    display: 'block',
                  }}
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

                  {/* Layer 1: Directed Dependency Curves */}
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

                  {/* Layer 2: Draggable Service Cards with Full RED + p50/p95/p99 Metrics */}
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
                          onMouseEnter={() => setHoveredService(node.service)}
                          onMouseLeave={() =>
                            setHoveredService((prev) => (prev === node.service ? null : prev))
                          }
                          onPointerDown={(e) => handleNodePointerDown(e, node.service, x, y)}
                          onPointerMove={handleNodePointerMove}
                          onPointerUp={(e) => handleNodePointerUp(e, node.service)}
                          onPointerCancel={handleNodePointerCancel}
                          onClick={(e) => {
                            // Keyboard/synthetic click fallback when pointerdown wasn't fired
                            if (e.detail === 0) {
                              openServiceTraces(node.service);
                            }
                          }}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              openServiceTraces(node.service);
                            } else if (e.altKey && e.key.startsWith('Arrow')) {
                              e.preventDefault();
                              const step = 20;
                              const dx =
                                e.key === 'ArrowRight'
                                  ? step
                                  : e.key === 'ArrowLeft'
                                  ? -step
                                  : 0;
                              const dy =
                                e.key === 'ArrowDown'
                                  ? step
                                  : e.key === 'ArrowUp'
                                  ? -step
                                  : 0;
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

                          {/* Drag grip dots (top-right subtle affordance) */}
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
                            x={14}
                            y={75}
                            fill="var(--text-muted)"
                            fontSize={10}
                            fontFamily="var(--font-mono)"
                          >
                            p50 {formatCompactMs(node.p50_ms)} · p95 {formatCompactMs(node.p95_ms)}{' '}
                            · p99 {formatCompactMs(node.p99_ms)}
                          </text>
                        </g>
                      );
                    })}
                  </g>

                  {/* Layer 3: Unobscured Edge Latency Pills (with p95 + p99 & collision avoidance) */}
                  <g className="sbx-topo-labels" pointerEvents="none">
                    {resolvedGraph.renderedEdges.map(({ edge, label, pillW, labelX, labelY }) => {
                      const dimmed =
                        hoveredService !== null &&
                        edge.source !== hoveredService &&
                        edge.target !== hoveredService;
                      return (
                        <g
                          key={`pill-${edge.source}->${edge.target}`}
                          className="sbx-topo-edge-pill"
                          data-dimmed={dimmed ? 'true' : 'false'}
                          transform={`translate(${labelX.toFixed(1)}, ${labelY.toFixed(1)})`}
                        >
                          <rect
                            x={-pillW / 2}
                            y={-11}
                            width={pillW}
                            height={TOPO_PILL_H}
                            rx={5}
                            fill="var(--bg-surface)"
                            stroke={
                              edge.errors > 0
                                ? 'rgba(244, 63, 94, 0.45)'
                                : 'var(--border-strong)'
                            }
                          />
                          <text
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
        </div>
      ) : (
        <div
          key="waterfall"
          className="sbx-traces-split sbx-tab-stage"
          data-instant={tabInstant ? 'true' : 'false'}
        >
          {/* Section 1: Trace List */}
          <div
            className="sbx-panel sbx-split-pane sbx-section-dim"
            data-refreshing={tracesLoading && traces !== null ? 'true' : 'false'}
          >
            <div className="sbx-panel-header">
              <span className="sbx-panel-title">
                Recent Traces ({traces === null && tracesLoading ? '…' : traces?.length ?? 0})
              </span>
              {tracesLoading && traces !== null && <SectionSpinner label="Loading" />}
            </div>
            <div className="sbx-split-scroll" style={{ minHeight: 200 }}>
              {traces === null && tracesLoading ? (
                <ListSkeleton rows={6} />
              ) : (traces ?? []).length === 0 ? (
                <div style={{ padding: 24, textAlign: 'center', color: 'var(--text-muted)' }}>
                  No traces matched active filters.
                </div>
              ) : (
                traces!.map((tr, tIdx) => (
                  <button
                    key={tr.trace_id}
                    type="button"
                    className={`sbx-list-item ${selectedTraceId === tr.trace_id ? 'active' : ''}`}
                    onClick={() => {
                      desiredSpanRef.current = null;
                      setSelectedTraceId(tr.trace_id);
                      onSyncRoute?.({ traceId: tr.trace_id, spanId: null });
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'ArrowDown' && tIdx + 1 < traces!.length) {
                        e.preventDefault();
                        const nextId = traces![tIdx + 1].trace_id;
                        desiredSpanRef.current = null;
                        setSelectedTraceId(nextId);
                        onSyncRoute?.({ traceId: nextId, spanId: null, replace: true });
                        (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                      } else if (e.key === 'ArrowUp' && tIdx > 0) {
                        e.preventDefault();
                        const prevId = traces![tIdx - 1].trace_id;
                        desiredSpanRef.current = null;
                        setSelectedTraceId(prevId);
                        onSyncRoute?.({ traceId: prevId, spanId: null, replace: true });
                        (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                      }
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 6,
                        width: '100%',
                      }}
                    >
                      <span className="mono" style={{ fontWeight: 600, fontSize: 12 }}>
                        {tr.root_service}
                      </span>
                      <span className="mono" style={{ color: 'var(--accent-cyan)', fontSize: 11.5 }}>
                        {formatDurationMs(tr.duration_ms)}
                      </span>
                    </div>
                    <div
                      className="mono"
                      style={{
                        fontSize: 11.5,
                        color: 'var(--text-secondary)',
                        margin: '2px 0 5px',
                      }}
                    >
                      {tr.root_operation}
                    </div>
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                      <span className="sbx-badge sbx-badge-low">{tr.span_count} spans</span>
                      {tr.error_count > 0 && (
                        <span className="sbx-badge sbx-badge-critical">
                          {tr.error_count} errors
                        </span>
                      )}
                      <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                        {tr.trace_id.slice(0, 10)}…
                      </span>
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>

          {/* Section 2: Span Waterfall & Correlated Logs */}
          <div
            className="sbx-panel sbx-split-pane sbx-section-dim"
            data-refreshing={detailLoading && traceDetail !== null ? 'true' : 'false'}
          >
            {(detailLoading || tracesLoading) && !traceDetail ? (
              <div
                aria-busy="true"
                aria-label="Loading trace waterfall"
                style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}
              >
                <div className="sbx-panel-header">
                  <div style={{ display: 'grid', gap: 5, minWidth: 0, flex: '1 1 180px' }}>
                    <SkeletonBar width="min(260px, 100%)" height={14} />
                    <SkeletonBar width="min(190px, 100%)" height={11} />
                  </div>
                  <SkeletonBar width="min(210px, 100%)" height={28} radius={6} />
                </div>
                <div
                  className="sbx-panel-body sbx-split-scroll"
                  style={{ display: 'grid', alignContent: 'start', gap: 10 }}
                >
                  {Array.from({ length: 6 }, (_, idx) => (
                    <SkeletonBar key={idx} width="100%" height={34} radius={5} />
                  ))}
                  <SkeletonBar width="100%" height={138} radius={6} />
                </div>
              </div>
            ) : !traceDetail ? (
              <div
                className="sbx-split-scroll"
                style={{ padding: 28, color: 'var(--text-muted)', textAlign: 'center' }}
              >
                Select a trace to inspect its span waterfall and critical path.
              </div>
            ) : (
              <>
                <div className="sbx-panel-header">
                  <div style={{ minWidth: 0 }}>
                    <div className="mono sbx-wrap-anywhere" style={{ fontWeight: 600, fontSize: 12.5 }}>
                      Trace {traceDetail.trace_id}
                    </div>
                    <div
                      className="mono"
                      style={{
                        fontSize: 11,
                        color: 'var(--text-muted)',
                        display: 'flex',
                        gap: 12,
                        flexWrap: 'wrap',
                        marginTop: 2,
                      }}
                    >
                      <span>Duration {formatDurationNs(traceDetail.duration_ns)}</span>
                      <span>{traceDetail.spans.length} spans</span>
                      <span>{traceDetail.critical_path_span_ids?.length ?? 0} critical path</span>
                    </div>
                  </div>
                  <div className="sbx-tabs">
                    <button
                      type="button"
                      className={`sbx-tab ${detailTab === 'spans' ? 'active' : ''}`}
                      aria-pressed={detailTab === 'spans'}
                      onClick={() => {
                        setTabInstant(false);
                        setDetailTab('spans');
                        onSyncRoute?.({ tab: 'spans', replace: true });
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                          e.preventDefault();
                          setTabInstant(true);
                          setDetailTab('logs');
                          onSyncRoute?.({ tab: 'logs', replace: true });
                          (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                        }
                      }}
                    >
                      Span Waterfall ({traceDetail.spans.length})
                    </button>
                    <button
                      type="button"
                      className={`sbx-tab ${detailTab === 'logs' ? 'active' : ''}`}
                      aria-pressed={detailTab === 'logs'}
                      onClick={() => {
                        setTabInstant(false);
                        setDetailTab('logs');
                        onSyncRoute?.({ tab: 'logs', replace: true });
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                          e.preventDefault();
                          setTabInstant(true);
                          setDetailTab('spans');
                          onSyncRoute?.({ tab: 'spans', replace: true });
                          (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                        }
                      }}
                    >
                      Correlated Logs ({traceDetail.logs?.length ?? 0})
                    </button>
                  </div>
                </div>

                {detailTab === 'spans' ? (
                  <div
                    key="spans-tab"
                    className="sbx-panel-body sbx-split-scroll sbx-tab-stage"
                    data-instant={tabInstant ? 'true' : 'false'}
                    style={{ display: 'grid', alignContent: 'start', gap: 12 }}
                  >
                    <div
                      style={{
                        border: '1px solid var(--border-hairline)',
                        borderRadius: 6,
                        overflow: 'hidden',
                      }}
                    >
                      {waterfallRows.map(
                        ({ span, depth, isCritical, offsetPct, widthPct }, wIdx) => {
                          const isErr = span.status_code === 'ERROR';
                          const selectSpan = (replaceHistory = true) => {
                            desiredSpanRef.current = span.span_id;
                            setSelectedSpanId(span.span_id);
                            onSyncRoute?.({
                              traceId: traceDetail.trace_id,
                              spanId: span.span_id,
                              replace: replaceHistory,
                            });
                          };
                          return (
                            <div
                              key={span.span_id}
                              data-testid={`waterfall-span-${span.span_id}`}
                              tabIndex={0}
                              role="button"
                              aria-pressed={selectedSpanId === span.span_id}
                              className={`sbx-waterfall-row ${
                                selectedSpanId === span.span_id ? 'selected' : ''
                              }`}
                              onClick={() => selectSpan(false)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter' || e.key === ' ') {
                                  e.preventDefault();
                                  selectSpan(true);
                                } else if (e.key === 'ArrowDown' && wIdx + 1 < waterfallRows.length) {
                                  e.preventDefault();
                                  const nextSpanId = waterfallRows[wIdx + 1].span.span_id;
                                  desiredSpanRef.current = nextSpanId;
                                  setSelectedSpanId(nextSpanId);
                                  onSyncRoute?.({
                                    traceId: traceDetail.trace_id,
                                    spanId: nextSpanId,
                                    replace: true,
                                  });
                                  (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                                } else if (e.key === 'ArrowUp' && wIdx > 0) {
                                  e.preventDefault();
                                  const prevSpanId = waterfallRows[wIdx - 1].span.span_id;
                                  desiredSpanRef.current = prevSpanId;
                                  setSelectedSpanId(prevSpanId);
                                  onSyncRoute?.({
                                    traceId: traceDetail.trace_id,
                                    spanId: prevSpanId,
                                    replace: true,
                                  });
                                  (
                                    e.currentTarget.previousElementSibling as HTMLElement | null
                                  )?.focus();
                                }
                              }}
                            >
                              <div
                                style={{
                                  paddingLeft: Math.min(depth, 6) * 14,
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: 6,
                                  overflow: 'hidden',
                                  minWidth: 0,
                                }}
                              >
                                <span className="sbx-badge sbx-badge-low">{span.service}</span>
                                <span
                                  className="mono"
                                  style={{
                                    fontSize: 11.5,
                                    overflow: 'hidden',
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap',
                                  }}
                                >
                                  {span.operation}
                                </span>
                              </div>

                              {/* SVG Timeline Bar + Critical Path / Error Badges */}
                              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                <svg
                                  viewBox="0 0 300 18"
                                  style={{ flex: 1, height: 18, display: 'block' }}
                                >
                                  <rect
                                    x={0}
                                    y={6}
                                    width={300}
                                    height={6}
                                    rx={3}
                                    fill="var(--bg-elevated)"
                                  />
                                  <rect
                                    x={(offsetPct / 100) * 300}
                                    y={3}
                                    width={Math.max(4, (widthPct / 100) * 300)}
                                    height={12}
                                    rx={3}
                                    fill={
                                      isErr
                                        ? 'var(--sev-critical)'
                                        : isCritical
                                        ? 'var(--accent-cyan)'
                                        : 'var(--text-muted)'
                                    }
                                  />
                                </svg>
                                {isCritical && (
                                  <span className="sbx-badge sbx-badge-high">CRITICAL PATH</span>
                                )}
                                {isErr && (
                                  <span className="sbx-badge sbx-badge-critical">ERROR</span>
                                )}
                              </div>

                              <div
                                className="mono"
                                style={{
                                  textAlign: 'right',
                                  fontSize: 11.5,
                                  color: 'var(--text-secondary)',
                                }}
                              >
                                {formatDurationNs(span.duration_ns)}
                              </div>
                            </div>
                          );
                        }
                      )}
                    </div>

                    {/* Selected Span Inspector */}
                    {activeSpan && (
                      <div
                        key={activeSpan.span_id}
                        data-testid="active-span-inspector"
                        className="sbx-inspector-enter"
                        style={{
                          padding: 11,
                          borderRadius: 6,
                          background: 'var(--bg-canvas)',
                          border: '1px solid var(--border-hairline)',
                          display: 'grid',
                          gap: 8,
                        }}
                      >
                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: 8,
                            flexWrap: 'wrap',
                          }}
                        >
                          <span className="mono sbx-wrap-anywhere" style={{ fontWeight: 600 }}>
                            {activeSpan.service} :: {activeSpan.operation} ({activeSpan.span_id})
                          </span>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() =>
                              onPivotExplorer(
                                `logs | where trace_id == "${activeSpan.trace_id}" | limit 200`
                              )
                            }
                          >
                            Query Trace Logs in Explorer
                          </button>
                        </div>
                        {activeSpan.status_msg && (
                          <div
                            className="mono"
                            style={{ color: 'var(--sev-critical-text)', fontSize: 11.5 }}
                          >
                            Status: {activeSpan.status_msg}
                          </div>
                        )}
                        <pre
                          className="sbx-pre"
                          dangerouslySetInnerHTML={{
                            __html: highlightCode(
                              'json',
                              JSON.stringify(activeSpan.attrs ?? {}, null, 2)
                            ),
                          }}
                        />
                      </div>
                    )}
                  </div>
                ) : (
                  <div
                    key="logs-tab"
                    className="sbx-table-wrap sbx-split-scroll-both sbx-tab-stage"
                    data-instant={tabInstant ? 'true' : 'false'}
                  >
                    <table className="sbx-table">
                      <thead>
                        <tr>
                          <th>Timestamp</th>
                          <th>Severity</th>
                          <th>Service</th>
                          <th>Span ID</th>
                          <th>Body</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(traceDetail.logs ?? []).length === 0 ? (
                          <tr>
                            <td
                              colSpan={5}
                              style={{ textAlign: 'center', padding: 20, color: 'var(--text-muted)' }}
                            >
                              No correlated logs recorded on this trace.
                            </td>
                          </tr>
                        ) : (
                          (traceDetail.logs ?? []).map((lg, i) => (
                            <tr key={lg.seq ?? i}>
                              <td className="mono">{formatNsTimestamp(lg.timestamp)}</td>
                              <td>
                                <span className={`sbx-badge sbx-badge-${severityRank(lg.severity)}`}>
                                  {lg.severity}
                                </span>
                              </td>
                              <td className="mono">{lg.service}</td>
                              <td className="mono">
                                {lg.span_id ? (
                                  <button
                                    type="button"
                                    className="sbx-link-btn"
                                    onClick={() => {
                                      desiredSpanRef.current = lg.span_id!;
                                      setSelectedSpanId(lg.span_id!);
                                      setTabInstant(false);
                                      setDetailTab('spans');
                                      onSyncRoute?.({
                                        traceId: traceDetail.trace_id,
                                        spanId: lg.span_id!,
                                        tab: 'spans',
                                        replace: false,
                                      });
                                    }}
                                  >
                                    {lg.span_id}
                                  </button>
                                ) : (
                                  '—'
                                )}
                              </td>
                              <td className="mono">{lg.body}</td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
