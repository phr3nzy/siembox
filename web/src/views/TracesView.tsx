import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Waterfall,
  WaterfallAxis,
  WaterfallBar,
  WaterfallCell,
  WaterfallColumnHeader,
  WaterfallHeaderRow,
  WaterfallIndicator,
  WaterfallMark,
  WaterfallRow,
  WaterfallRowHeader,
  WaterfallTick,
  createWaterfallController,
  visibleWaterfallRows,
  type WaterfallDataItem,
} from '@ui-sdk/react/waterfall';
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
import { highlightCode } from '@siembox/ui/dom';
import { useContainerWidth } from '../utils/useContainerWidth';
import { recordAgentTelemetry, updateConsoleAgentContext } from '../agent/consoleAgent';
import { IconClose, IconCopy, IconRefresh } from '@siembox/ui/react';
import { ExpandableSegment } from '@siembox/ui/react';
import { Select } from '@siembox/ui/react';
import { Tooltip } from '@siembox/ui/react';
import {
  ChartSkeleton,
  ListSkeleton,
  SectionSpinner,
  SkeletonBar,
} from '@siembox/ui/react';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  Resizable,
  ResizableHandle,
  ResizablePanel,
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaCorner,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
  createHoverCardController,
  createPopoverController,
  useRovingFocus,
  useTypeahead,
} from '@siembox/ui/react';
import '../styles/views-m2c.css';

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

interface SpanMeta {
  span: SpanRecord;
  depth: number;
  isCritical: boolean;
  isErr: boolean;
  selfTimeNs: number;
  startOffsetMs: number;
}

type TopoInspectorPayload =
  | { kind: 'node'; node: TopologyNode }
  | { kind: 'edge'; edge: TopologyEdge };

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
  pairOffset = 0,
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
      const maxRight = Math.max(
        x1,
        x2,
        ...blockingVert.map((o) => o.x + TOPO_NODE_W),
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
  const [showRawSpanJson, setShowRawSpanJson] = useState(false);
  const [expandedLogIdx, setExpandedLogIdx] = useState<number | null>(null);
  const [topoZoom, setTopoZoom] = useState<'fit' | number>('fit');
  const [copiedSpanField, setCopiedSpanField] = useState<string | null>(null);

  const copySpanField = useCallback((key: string, value: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(value);
    }
    setCopiedSpanField(key);
    window.setTimeout(() => {
      setCopiedSpanField((prev) => (prev === key ? null : prev));
    }, 1500);
  }, []);
  const desiredSpanRef = useRef<string | null>(focusedSpanId ?? null);

  // Waterfall @ui-sdk/react/waterfall controls
  const [waterfallCtrl] = useState(() => createWaterfallController());
  const [pendingRevealSpanId, setPendingRevealSpanId] = useState<string | null>(null);
  const [expandedSpans, setExpandedSpans] = useState<string[]>([]);
  const [criticalOnly, setCriticalOnly] = useState(false);
  const [zoomRange, setZoomRange] = useState<[number, number] | null>(null);
  const [isCompactSplit, setIsCompactSplit] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 1100px)').matches
      : false,
  );

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mql = window.matchMedia('(max-width: 1100px)');
    const sync = () => setIsCompactSplit(mql.matches);
    sync();
    mql.addEventListener?.('change', sync);
    return () => mql.removeEventListener?.('change', sync);
  }, []);

  // Section 3: Service dependency topology state + interactive drag + hover/popover
  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [topologyLoading, setTopologyLoading] = useState(initialMode === 'topology');
  const topoFetchedRef = useRef(false);
  const topoGenRef = useRef(0);
  const topoAbortRef = useRef<AbortController | null>(null);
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

  const [error, setError] = useState<string | null>(null);
  const appliedFilterRef = useRef({
    service: initialService ?? '',
    status: initialStatus,
    minMs: initialMinMs,
  });

  const resolvedContainer = typeof document !== 'undefined' ? document.body : undefined;

  useEffect(() => {
    updateConsoleAgentContext({ view: 'traces' });
  }, []);

  // Sync external URL route changes (Back/Forward or deep-link jumps)
  useEffect(() => {
    setMode(initialMode);
  }, [initialMode]);

  useEffect(() => {
    setDetailTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    desiredSpanRef.current = focusedSpanId ?? null;
    const spans = traceDetail?.spans ?? [];
    if (focusedSpanId) {
      setSelectedSpanId(focusedSpanId);
    } else if (spans.length > 0) {
      setSelectedSpanId(spans[0].span_id);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusedSpanId]);

  useEffect(() => {
    if (focusedTraceId) {
      setSelectedTraceId(focusedTraceId);
      setMode('waterfall');
    } else if (traces && traces.length > 0) {
      setSelectedTraceId((prev) =>
        prev && traces.some((t) => t.trace_id === prev) ? prev : traces[0].trace_id,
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
        recordAgentTelemetry({
          kind: 'action',
          name: 'traces_list_loaded',
          detail: {
            service: svc.trim() || null,
            status: st,
            minMs: minMs || null,
            count: list.length,
          },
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
    [api, serviceFilter, minDurationMs, statusFilter, focusedTraceId],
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
      const normalizedTopo: TopologyResponse = {
        nodes: topoRes.nodes ?? [],
        edges: topoRes.edges ?? [],
      };
      setTopology(normalizedTopo);
      recordAgentTelemetry({
        kind: 'action',
        name: 'traces_topology_loaded',
        detail: {
          nodes: normalizedTopo.nodes.length,
          edges: normalizedTopo.edges.length,
        },
      });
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

  // Progressive active-mode loading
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

  // Re-sync trace filters & re-query when URL query params change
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
        const spans = res.spans ?? [];
        const normalizedTrace: TraceDetailResponse = {
          ...res,
          spans,
          critical_path_span_ids: res.critical_path_span_ids ?? [],
          logs: res.logs ?? [],
        };
        setTraceDetail(normalizedTrace);
        const targetSpan = desiredSpanRef.current;
        if (targetSpan && spans.some((s) => s.span_id === targetSpan)) {
          setSelectedSpanId(targetSpan);
        } else {
          setSelectedSpanId((prev) =>
            prev && spans.some((s) => s.span_id === prev)
              ? prev
              : spans[0]?.span_id ?? null,
          );
        }
        recordAgentTelemetry({
          kind: 'action',
          name: 'traces_detail_loaded',
          detail: {
            traceId: res.trace_id,
            spans: spans.length,
            logs: normalizedTrace.logs?.length ?? 0,
          },
        });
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

  // Assemble hierarchical WaterfallData + SpanMeta map for @ui-sdk/react/waterfall
  const waterfallModel = useMemo(() => {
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
  }, [traceDetail]);

  // Expand all parent spans and reset zoom range whenever a new trace loads
  useEffect(() => {
    setExpandedSpans(waterfallModel.parentIds);
    setZoomRange([0, waterfallModel.totalDurationMs]);
  }, [traceDetail?.trace_id, waterfallModel.parentIds, waterfallModel.totalDurationMs]);

  // Reveal a span only after Waterfall is mounted & attached in the 'spans' tab
  useEffect(() => {
    if (
      !pendingRevealSpanId ||
      mode !== 'waterfall' ||
      detailTab !== 'spans' ||
      !traceDetail ||
      !waterfallModel.metaMap.has(pendingRevealSpanId)
    ) {
      return;
    }
    const targetId = pendingRevealSpanId;
    if (waterfallCtrl.getValue() !== undefined) {
      waterfallCtrl.reveal(targetId);
      setPendingRevealSpanId(null);
      return;
    }
    let cancelled = false;
    const raf = requestAnimationFrame(() => {
      if (cancelled) return;
      if (waterfallCtrl.getValue() !== undefined) {
        waterfallCtrl.reveal(targetId);
      }
      setPendingRevealSpanId((prev) => (prev === targetId ? null : prev));
    });
    return () => {
      cancelled = true;
      cancelAnimationFrame(raf);
    };
  }, [pendingRevealSpanId, mode, detailTab, traceDetail, waterfallModel.metaMap, waterfallCtrl]);

  const activeWaterfallItems = criticalOnly ? waterfallModel.criticalItems : waterfallModel.items;
  const visibleRows = useMemo(
    () => visibleWaterfallRows(activeWaterfallItems, expandedSpans),
    [activeWaterfallItems, expandedSpans],
  );
  const fullRange: [number, number] = useMemo(
    () => [0, waterfallModel.totalDurationMs],
    [waterfallModel.totalDurationMs],
  );
  const effectiveRange = zoomRange ?? fullRange;

  const zoomWaterfall = (factor: number) => {
    const [start, end] = effectiveRange;
    const total = fullRange[1];
    const center = (start + end) / 2;
    const nextHalf = Math.max(0.05, Math.min(((end - start) * factor) / 2, total / 2));
    const from = Math.min(Math.max(0, center - nextHalf), Math.max(0, total - nextHalf * 2));
    setZoomRange([from, Math.min(total, from + nextHalf * 2)]);
  };

  const activeSpan = useMemo(
    () => (traceDetail?.spans ?? []).find((s) => s.span_id === selectedSpanId) ?? null,
    [traceDetail, selectedSpanId],
  );
  const activeSpanMeta = activeSpan ? waterfallModel.metaMap.get(activeSpan.span_id) : undefined;

  // Cycle-safe Sugiyama Layered DAG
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
    const baseWidth = Math.max(
      820,
      topoViewportWidth,
      TOPO_PAD_X * 2 + contentWidth,
    );
    const baseHeight = Math.max(
      360,
      TOPO_PAD_Y * 2 + (maxRows - 1) * rowStepY + TOPO_NODE_H,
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
      topoHover.close();
      topoPopover.close();
      setServiceFilter(service);
      setTabInstant(false);
      setMode('waterfall');
      onSyncRoute?.({
        mode: 'waterfall',
        service,
        traceId: null,
        spanId: null,
      });
      recordAgentTelemetry({
        kind: 'action',
        name: 'traces_filter_service',
        detail: { service },
      });
      void loadTraceList({ service });
    },
    [loadTraceList, onSyncRoute, topoHover, topoPopover],
  );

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
    recordAgentTelemetry({
      kind: 'action',
      name: 'traces_search',
      detail: { mode, service: serviceFilter, status: statusFilter, minMs: minDurationMs },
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

  // Roving focus for mode switch, trace list, and topology summary strip
  const modeRoving = useRovingFocus({ orientation: 'horizontal', loop: true });
  const traceListRoving = useRovingFocus({ orientation: 'vertical', loop: false });
  const traceListTypeahead = useTypeahead(500);
  const topoSummaryRoving = useRovingFocus({ orientation: 'horizontal', loop: true });

  const switchMode = (nextMode: 'waterfall' | 'topology', instant = false) => {
    setTabInstant(instant);
    setMode(nextMode);
    onSyncRoute?.({ mode: nextMode });
    recordAgentTelemetry({
      kind: 'action',
      name: 'traces_mode_change',
      detail: { mode: nextMode },
    });
  };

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
          <div className="sbx-tabs" role="group" aria-label="Traces view mode">
            <button
              type="button"
              {...modeRoving.getItemProps<HTMLButtonElement>('waterfall', {
                props: {
                  className: `sbx-tab ${mode === 'waterfall' ? 'active' : ''}`,
                  'aria-pressed': mode === 'waterfall',
                  onClick: () => switchMode('waterfall', false),
                  onKeyDown: (e) => {
                    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                      switchMode('topology', true);
                    }
                  },
                },
              })}
            >
              Trace Waterfall
            </button>
            <button
              type="button"
              {...modeRoving.getItemProps<HTMLButtonElement>('topology', {
                props: {
                  className: `sbx-tab ${mode === 'topology' ? 'active' : ''}`,
                  'aria-pressed': mode === 'topology',
                  onClick: () => switchMode('topology', false),
                  onKeyDown: (e) => {
                    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                      switchMode('waterfall', true);
                    }
                  },
                },
              })}
            >
              Service Map{topology !== null ? ` (${(topology.nodes ?? []).length})` : ''}
            </button>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <input
              aria-label="Filter Service"
              className="sbx-input mono"
              style={{ flex: '1 1 150px', minWidth: 140, maxWidth: 220 }}
              placeholder="Service"
              title="Filter by service name"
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
              style={{ flex: '0 1 116px', minWidth: 100 }}
              placeholder="Min ms"
              title="Minimum trace duration in milliseconds"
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

      {error && (
        <div className="sbx-toast" role="alert">
          {error}
        </div>
      )}

      {mode === 'topology' ? (
        <div
          key="topology"
          className="sbx-panel sbx-tab-stage"
          data-instant={tabInstant ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <span className="sbx-panel-title">Service dependency graph</span>
              {topologyLoading && topology !== null && <SectionSpinner label="Refreshing" />}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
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
                className={`sbx-btn sbx-btn-xs ${topoZoom === 'fit' ? 'sbx-btn-primary' : ''}`}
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
                <div
                  style={{
                    padding: 32,
                    textAlign: 'center',
                    color: 'var(--text-muted)',
                    display: 'grid',
                    gap: 10,
                    justifyItems: 'center',
                  }}
                >
                  <div>No service spans ingested yet.</div>
                  <div style={{ fontSize: 12 }}>
                    Ingest OpenTelemetry traces or switch to Trace Waterfall to inspect available spans.
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'center' }}>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => switchMode('waterfall', false)}
                    >
                      Open Trace Waterfall
                    </button>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => void loadTopology()}
                    >
                      Refresh
                    </button>
                  </div>
                </div>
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

                  {/* Layer 2: Draggable Service Cards with Full RED + HoverCard/Popover */}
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
                              openServiceTraces(node.service);
                            }
                          }}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              openServiceTraces(node.service);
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
                            p50 {formatCompactMs(node.p50_ms)} · p95 {formatCompactMs(node.p95_ms)}{' '}
                            · p99 {formatCompactMs(node.p99_ms)}
                          </text>
                        </g>
                      );
                    })}
                  </g>

                  {/* Layer 3: Interactive Edge Latency Pills */}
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
                              edge.errors > 0
                                ? 'rgba(244, 63, 94, 0.45)'
                                : 'var(--border-strong)'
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

          {/* Keyboard-accessible Service Summary Strip with Roving Focus & Popover */}
          {resolvedGraph.positioned.length > 0 && (
            <div
              className="sbx-topo-summary-strip"
              role="group"
              aria-label="Service RED quick inspect"
            >
              <span style={{ fontSize: 11, color: 'var(--text-muted)', marginRight: 4 }}>
                Services:
              </span>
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
        </div>
      ) : (
        <Resizable
          key="waterfall"
          autoSaveId="siembox:traces-split"
          orientation={isCompactSplit ? 'vertical' : 'horizontal'}
          className="sbx-traces-resizable sbx-tab-stage"
          data-instant={tabInstant ? 'true' : 'false'}
        >
          {/* Section 1: Trace List inside ScrollArea */}
          <ResizablePanel
            defaultSize={28}
            minSize={20}
            className="sbx-panel sbx-split-pane sbx-section-dim"
            data-refreshing={tracesLoading && traces !== null ? 'true' : 'false'}
          >
            <div className="sbx-panel-header">
              <span className="sbx-panel-title">
                Recent Traces ({traces === null && tracesLoading ? '…' : traces?.length ?? 0})
              </span>
              {tracesLoading && traces !== null && <SectionSpinner label="Loading" />}
            </div>
            <ScrollArea className="sbx-traces-scroll" type="auto">
              <ScrollAreaViewport
                role="region"
                aria-label="Recent traces"
                onKeyDown={(e) => {
                  const list = traces ?? [];
                  if (list.length === 0) return;
                  const curIdx = list.findIndex((t) => t.trace_id === selectedTraceId);
                  traceListTypeahead.handleKeyDown(
                    e,
                    list.map((t) => `${t.root_service} ${t.root_operation}`),
                    curIdx,
                    (matchIdx) => {
                      const matched = list[matchIdx];
                      if (matched) {
                        desiredSpanRef.current = null;
                        setSelectedTraceId(matched.trace_id);
                        traceListRoving.focus(matched.trace_id);
                      }
                    },
                  );
                }}
              >
                <ScrollAreaContent>
                  {traces === null && tracesLoading ? (
                    <ListSkeleton rows={6} />
                  ) : (traces ?? []).length === 0 ? (
                    <div
                      style={{
                        padding: 24,
                        textAlign: 'center',
                        color: 'var(--text-muted)',
                        display: 'grid',
                        gap: 8,
                        justifyItems: 'center',
                      }}
                    >
                      <div>No traces matched active filters.</div>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'center' }}>
                        {(serviceFilter.trim() !== '' ||
                          minDurationMs.trim() !== '' ||
                          statusFilter !== 'all') && (
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() => {
                              setServiceFilter('');
                              setMinDurationMs('');
                              setStatusFilter('all');
                              onSyncRoute?.({
                                service: '',
                                minMs: '',
                                status: 'all',
                                replace: true,
                              });
                              void loadTraceList({ service: '', minMs: '', status: 'all' });
                            }}
                          >
                            Clear filters
                          </button>
                        )}
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => void loadTraceList()}
                        >
                          Refresh
                        </button>
                      </div>
                    </div>
                  ) : (
                    traces!.map((tr, tIdx) => {
                      const itemProps = traceListRoving.getItemProps<HTMLButtonElement>(
                        tr.trace_id,
                        {
                          props: {
                            className: `sbx-list-item ${
                              selectedTraceId === tr.trace_id ? 'active' : ''
                            }`,
                            onClick: () => {
                              desiredSpanRef.current = null;
                              setSelectedTraceId(tr.trace_id);
                              onSyncRoute?.({ traceId: tr.trace_id, spanId: null });
                            },
                            onKeyDown: (e) => {
                              if (e.key === 'ArrowDown' && tIdx + 1 < traces!.length) {
                                const nextId = traces![tIdx + 1].trace_id;
                                desiredSpanRef.current = null;
                                setSelectedTraceId(nextId);
                                onSyncRoute?.({ traceId: nextId, spanId: null, replace: true });
                              } else if (e.key === 'ArrowUp' && tIdx > 0) {
                                const prevId = traces![tIdx - 1].trace_id;
                                desiredSpanRef.current = null;
                                setSelectedTraceId(prevId);
                                onSyncRoute?.({ traceId: prevId, spanId: null, replace: true });
                              }
                            },
                          },
                        },
                      );
                      return (
                        <button key={tr.trace_id} type="button" {...itemProps}>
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
                            <span
                              className="mono"
                              style={{ color: 'var(--accent-cyan)', fontSize: 11.5 }}
                            >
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
                          <div
                            style={{
                              display: 'flex',
                              gap: 6,
                              alignItems: 'center',
                              flexWrap: 'wrap',
                            }}
                          >
                            <span className="sbx-badge sbx-badge-low">{tr.span_count} spans</span>
                            {tr.error_count > 0 && (
                              <span className="sbx-badge sbx-badge-critical">
                                {tr.error_count === 1 ? '1 error' : `${tr.error_count} errors`}
                              </span>
                            )}
                            <span
                              className="mono"
                              style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                            >
                              {tr.trace_id.slice(0, 10)}…
                            </span>
                          </div>
                        </button>
                      );
                    })
                  )}
                </ScrollAreaContent>
              </ScrollAreaViewport>
              <ScrollAreaScrollbar orientation="vertical">
                <ScrollAreaThumb />
              </ScrollAreaScrollbar>
            </ScrollArea>
          </ResizablePanel>

          <ResizableHandle aria-label="Resize traces list and span waterfall" />

          {/* Section 2: Span Waterfall (@ui-sdk/react/waterfall) & Correlated Logs */}
          <ResizablePanel
            defaultSize={72}
            minSize={40}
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
              <Tabs
                value={detailTab}
                onValueChange={(next) => {
                  if (next === 'spans' || next === 'logs') {
                    setTabInstant(false);
                    setDetailTab(next);
                    onSyncRoute?.({ tab: next, replace: true });
                  }
                }}
                style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, gap: 0 }}
              >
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
                      <span>{traceDetail.spans?.length ?? 0} spans</span>
                      <span>{traceDetail.critical_path_span_ids?.length ?? 0} critical path</span>
                    </div>
                  </div>
                  <TabsList aria-label="Trace detail sections">
                    <TabsTab value="spans">Span Waterfall ({traceDetail.spans?.length ?? 0})</TabsTab>
                    <TabsTab value="logs">
                      Correlated Logs ({traceDetail.logs?.length ?? 0})
                    </TabsTab>
                    <TabsIndicator />
                  </TabsList>
                </div>

                <TabsPanel
                  value="spans"
                  style={{
                    flex: 1,
                    minHeight: 0,
                    display: detailTab === 'spans' ? 'flex' : 'none',
                    flexDirection: 'column',
                  }}
                >
                  <ScrollArea className="sbx-traces-scroll" type="auto">
                    <ScrollAreaViewport role="region" aria-label="Span waterfall and inspector">
                      <ScrollAreaContent>
                        <div
                          className="sbx-panel-body sbx-tab-stage"
                          data-instant={tabInstant ? 'true' : 'false'}
                          style={{ display: 'grid', alignContent: 'start', gap: 12 }}
                        >
                          {/* Waterfall Controls: Expand/Collapse, Critical Path Filter & Zoom */}
                          <div className="sbx-wf-toolbar">
                            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => waterfallCtrl.expandAll()}
                              >
                                Expand all
                              </button>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => waterfallCtrl.collapseAll()}
                              >
                                Collapse all
                              </button>
                              <button
                                type="button"
                                className={`sbx-chip ${criticalOnly ? 'active' : ''}`}
                                aria-pressed={criticalOnly}
                                onClick={() => setCriticalOnly((v) => !v)}
                              >
                                Critical path only
                              </button>
                            </div>
                            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => zoomWaterfall(0.5)}
                              >
                                Zoom +
                              </button>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => zoomWaterfall(2)}
                              >
                                Zoom -
                              </button>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => setZoomRange(fullRange)}
                              >
                                Reset zoom
                              </button>
                            </div>
                          </div>

                          {/* @ui-sdk/react/waterfall Treegrid */}
                          <Waterfall
                            aria-label="Trace span waterfall"
                            className="sbx-traces-waterfall"
                            items={activeWaterfallItems}
                            controller={waterfallCtrl}
                            range={effectiveRange}
                            expanded={expandedSpans}
                            onExpandedChange={(next) => setExpandedSpans(next)}
                            value={selectedSpanId}
                            onValueChange={(nextSpanId) => {
                              if (!nextSpanId) return;
                              desiredSpanRef.current = nextSpanId;
                              setSelectedSpanId(nextSpanId);
                              onSyncRoute?.({
                                traceId: traceDetail.trace_id,
                                spanId: nextSpanId,
                                replace: false,
                              });
                              recordAgentTelemetry({
                                kind: 'action',
                                name: 'traces_select_span',
                                detail: { traceId: traceDetail.trace_id, spanId: nextSpanId },
                              });
                            }}
                            getBarLabel={(item, { start, duration }) => {
                              const meta = waterfallModel.metaMap.get(item.value);
                              const selfTxt = meta ? formatDurationNs(meta.selfTimeNs) : '';
                              return `${item.label}, starts at ${start}, lasts ${duration}${
                                selfTxt ? `, self time ${selfTxt}` : ''
                              }`;
                            }}
                          >
                            <WaterfallHeaderRow>
                              <WaterfallColumnHeader>Span</WaterfallColumnHeader>
                              <WaterfallColumnHeader aria-label="Timeline">
                                <WaterfallAxis maxTicks={5}>
                                  {({ ticks }) => {
                                    const [rangeStart, rangeEnd] = effectiveRange;
                                    const spanMs = Math.max(0.001, rangeEnd - rangeStart);
                                    return ticks
                                      .filter(
                                        (tick) => ((tick.time - rangeStart) / spanMs) * 100 <= 78,
                                      )
                                      .map((tick) => (
                                        <WaterfallTick key={tick.time} time={tick.time}>
                                          {tick.label}
                                        </WaterfallTick>
                                      ));
                                  }}
                                </WaterfallAxis>
                                <WaterfallMark time={waterfallModel.totalDurationMs}>
                                  Trace End
                                </WaterfallMark>
                              </WaterfallColumnHeader>
                              <WaterfallColumnHeader>Duration</WaterfallColumnHeader>
                            </WaterfallHeaderRow>

                            {visibleRows.map(({ item }) => {
                              const meta = waterfallModel.metaMap.get(item.value);
                              if (!meta) return null;
                              const { span, isCritical, isErr, selfTimeNs, startOffsetMs } = meta;
                              const hasChildren = Boolean(item.children && item.children.length > 0);
                              const attrEntries = Object.entries(span.attrs ?? {});
                              return (
                                <WaterfallRow
                                  key={item.value}
                                  value={item.value}
                                  data-testid={`waterfall-span-${span.span_id}`}
                                  data-critical={isCritical ? 'true' : undefined}
                                  data-error={isErr ? 'true' : undefined}
                                  className={selectedSpanId === span.span_id ? 'selected' : ''}
                                >
                                  <WaterfallRowHeader title={`${span.service} :: ${span.operation}`}>
                                    <div className="sbx-wf-row-meta">
                                      {hasChildren && (
                                        <WaterfallIndicator aria-hidden="true">▸</WaterfallIndicator>
                                      )}
                                      <span className="sbx-badge sbx-badge-low sbx-wf-svc-badge">
                                        {span.service}
                                      </span>
                                      {isCritical && (
                                        <span
                                          className="sbx-badge sbx-badge-high sbx-wf-status-chip"
                                          title="On trace critical path"
                                        >
                                          CRITICAL PATH
                                        </span>
                                      )}
                                      {isErr && (
                                        <span
                                          className="sbx-badge sbx-badge-critical sbx-wf-status-chip"
                                          title={span.status_msg || 'Span status ERROR'}
                                        >
                                          ERROR
                                        </span>
                                      )}
                                    </div>
                                    <span className="mono sbx-wf-op" title={span.operation}>
                                      {span.operation}
                                    </span>
                                  </WaterfallRowHeader>

                                  <WaterfallBar
                                    data-critical={isCritical ? 'true' : undefined}
                                    data-error={isErr ? 'true' : undefined}
                                  >
                                    <HoverCard
                                      delay={280}
                                      closeDelay={120}
                                      container={resolvedContainer}
                                    >
                                      <HoverCardTrigger
                                        aria-label={`${span.service} ${span.operation} (${formatDurationNs(span.duration_ns)})`}
                                        render={
                                          <span
                                            className="sbx-wf-bar-hit"
                                            aria-hidden="true"
                                          />
                                        }
                                      />
                                      <HoverCardContent
                                        side="top"
                                        align="center"
                                        container={resolvedContainer}
                                      >
                                        <HoverCardArrow />
                                        <div className="sbx-ui-card-meta">
                                          <div className="sbx-ui-card-title mono">
                                            {span.service} :: {span.operation}
                                          </div>
                                          <div className="sbx-ui-card-row">
                                            <span>Duration / Self-time</span>
                                            <span className="mono">
                                              {formatDurationNs(span.duration_ns)} /{' '}
                                              {formatDurationNs(selfTimeNs)}
                                            </span>
                                          </div>
                                          <div className="sbx-ui-card-row">
                                            <span>Start offset / Status</span>
                                            <span className="mono">
                                              +{formatCompactMs(startOffsetMs)} · {span.status_code}
                                            </span>
                                          </div>
                                          {span.status_msg && (
                                            <div
                                              className="mono"
                                              style={{
                                                fontSize: 11,
                                                color: 'var(--sev-critical-text)',
                                              }}
                                            >
                                              {span.status_msg}
                                            </div>
                                          )}
                                          {attrEntries.slice(0, 3).map(([k, v]) => (
                                            <div key={k} className="sbx-ui-card-row">
                                              <span className="mono">{k}</span>
                                              <span
                                                className="mono"
                                                style={{
                                                  maxWidth: 160,
                                                  overflow: 'hidden',
                                                  textOverflow: 'ellipsis',
                                                }}
                                              >
                                                {v}
                                              </span>
                                            </div>
                                          ))}
                                          <div
                                            style={{
                                              display: 'flex',
                                              gap: 6,
                                              flexWrap: 'wrap',
                                              marginTop: 4,
                                            }}
                                          >
                                            <button
                                              type="button"
                                              className="sbx-btn sbx-btn-xs"
                                              onClick={(e) => {
                                                e.stopPropagation();
                                                setSelectedSpanId(span.span_id);
                                                setDetailTab('logs');
                                                onSyncRoute?.({
                                                  traceId: traceDetail.trace_id,
                                                  spanId: span.span_id,
                                                  tab: 'logs',
                                                  replace: false,
                                                });
                                              }}
                                            >
                                              Correlated Logs
                                            </button>
                                            <button
                                              type="button"
                                              className="sbx-btn sbx-btn-xs sbx-btn-primary"
                                              onClick={(e) => {
                                                e.stopPropagation();
                                                onPivotExplorer(
                                                  `logs | where trace_id == "${span.trace_id}" and span_id == "${span.span_id}" | limit 200`,
                                                );
                                              }}
                                            >
                                              Explorer Logs
                                            </button>
                                          </div>
                                        </div>
                                      </HoverCardContent>
                                    </HoverCard>
                                  </WaterfallBar>

                                  <WaterfallCell className="sbx-wf-duration-cell">
                                    <span>{formatDurationNs(span.duration_ns)}</span>
                                  </WaterfallCell>
                                </WaterfallRow>
                              );
                            })}
                          </Waterfall>

                          {/* Selected Span Inspector */}
                          {activeSpan && (
                            <div
                              key={activeSpan.span_id}
                              data-testid="active-span-inspector"
                              className="sbx-inspector-enter sbx-traces-inspector"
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
                                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                                  {activeSpanMeta && (
                                    <Tooltip content="Exclusive self-time excluding child spans">
                                      <span
                                        className="sbx-badge sbx-badge-low"
                                        tabIndex={0}
                                        aria-label={`Self ${formatDurationNs(activeSpanMeta.selfTimeNs)} — Exclusive self-time`}
                                      >
                                        Self {formatDurationNs(activeSpanMeta.selfTimeNs)}
                                      </span>
                                    </Tooltip>
                                  )}
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    aria-pressed={showRawSpanJson}
                                    onClick={() => setShowRawSpanJson((prev) => !prev)}
                                  >
                                    {showRawSpanJson ? 'Structured' : 'Raw JSON'}
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() =>
                                      onPivotExplorer(
                                        `logs | where trace_id == "${activeSpan.trace_id}" | limit 200`,
                                      )
                                    }
                                  >
                                    Query Trace Logs in Explorer
                                  </button>
                                </div>
                              </div>
                              {activeSpan.status_msg && (
                                <div
                                  className="mono"
                                  style={{ color: 'var(--sev-critical-text)', fontSize: 12 }}
                                >
                                  Status: {activeSpan.status_msg}
                                </div>
                              )}
                              {showRawSpanJson ? (
                                <pre
                                  className="sbx-pre"
                                  dangerouslySetInnerHTML={{
                                    __html: highlightCode(
                                      'json',
                                      JSON.stringify(
                                        {
                                          span_id: activeSpan.span_id,
                                          trace_id: activeSpan.trace_id,
                                          parent_span_id: activeSpan.parent_span_id ?? null,
                                          service: activeSpan.service,
                                          operation: activeSpan.operation,
                                          status_code: activeSpan.status_code,
                                          duration_ns: activeSpan.duration_ns,
                                          attrs: activeSpan.attrs ?? {},
                                        },
                                        null,
                                        2,
                                      ),
                                    ),
                                  }}
                                />
                              ) : (
                                <>
                                  <dl className="sbx-traces-attr-dl">
                                    {(
                                      [
                                        ['service', activeSpan.service],
                                        ['trace_id', activeSpan.trace_id],
                                        ['span_id', activeSpan.span_id],
                                        ...(activeSpan.parent_span_id
                                          ? ([['parent_span_id', activeSpan.parent_span_id]] as Array<[string, string]>)
                                          : []),
                                        ['duration', formatDurationNs(activeSpan.duration_ns)],
                                        ...(activeSpan.timestamp
                                          ? ([['started', formatNsTimestamp(activeSpan.timestamp)]] as Array<[string, string]>)
                                          : []),
                                        ['status', activeSpan.status_code || '—'],
                                        ...Object.entries(activeSpan.attrs ?? {}).map(
                                          ([k, v]) => [k, String(v ?? '')] as [string, string],
                                        ),
                                      ] as Array<[string, string]>
                                    ).map(([k, v]) => {
                                      const lowerKey = k.toLowerCase();
                                      const isService = lowerKey === 'service';
                                      const isHost =
                                        lowerKey === 'host' || lowerKey === 'host.name';
                                      const isIp =
                                        lowerKey === 'src_ip' ||
                                        lowerKey === 'client.address' ||
                                        lowerKey === 'net.peer.ip';
                                      const isUrl =
                                        lowerKey === 'http.target' ||
                                        lowerKey === 'url' ||
                                        lowerKey === 'http.url';
                                      const isTrace = lowerKey === 'trace_id';
                                      const isSpan = lowerKey === 'span_id';

                                      return (
                                        <div key={k} className="sbx-traces-attr-row">
                                          <dt className="sbx-traces-attr-key" title={k}>
                                            {k}
                                          </dt>
                                          <dd className="sbx-traces-attr-val">{v || '—'}</dd>
                                          <div className="sbx-traces-attr-actions">
                                            {v && (
                                              <button
                                                type="button"
                                                className="sbx-btn sbx-btn-xs"
                                                aria-label={`Copy ${k}`}
                                                onClick={() => copySpanField(k, v)}
                                              >
                                                <IconCopy size={11} />{' '}
                                                {copiedSpanField === k ? 'Copied' : 'Copy'}
                                              </button>
                                            )}
                                            {v && isService && (
                                              <>
                                                <button
                                                  type="button"
                                                  className="sbx-btn sbx-btn-xs"
                                                  onClick={() => {
                                                    setServiceFilter(v);
                                                    onSyncRoute?.({ service: v, replace: true });
                                                    void loadTraceList({ service: v });
                                                  }}
                                                >
                                                  Filter Traces
                                                </button>
                                                <button
                                                  type="button"
                                                  className="sbx-btn sbx-btn-xs"
                                                  aria-label={`Explorer — filter ${k}`}
                                                  onClick={() =>
                                                    onPivotExplorer(
                                                      `logs | where service == "${v}" | limit 200`,
                                                    )
                                                  }
                                                >
                                                  Explorer
                                                </button>
                                              </>
                                            )}
                                            {v && isHost && (
                                              <button
                                                type="button"
                                                className="sbx-btn sbx-btn-xs"
                                                aria-label={`Explorer — filter ${k}`}
                                                onClick={() =>
                                                  onPivotExplorer(
                                                    `logs | where host == "${v}" | limit 200`,
                                                  )
                                                }
                                              >
                                                Explorer
                                              </button>
                                            )}
                                            {v && isIp && (
                                              <button
                                                type="button"
                                                className="sbx-btn sbx-btn-xs"
                                                aria-label={`Explorer — filter ${k}`}
                                                onClick={() =>
                                                  onPivotExplorer(
                                                    `logs | where attrs.src_ip == "${v}" or message contains "${v}" | limit 200`,
                                                  )
                                                }
                                              >
                                                Explorer
                                              </button>
                                            )}
                                            {v && isUrl && (
                                              <button
                                                type="button"
                                                className="sbx-btn sbx-btn-xs"
                                                aria-label={`Explorer — filter ${k}`}
                                                onClick={() =>
                                                  onPivotExplorer(`logs | search "${v}" | limit 200`)
                                                }
                                              >
                                                Explorer
                                              </button>
                                            )}
                                            {v && isTrace && (
                                              <button
                                                type="button"
                                                className="sbx-btn sbx-btn-xs"
                                                aria-label={`Explorer — filter ${k}`}
                                                onClick={() =>
                                                  onPivotExplorer(
                                                    `logs | where trace_id == "${v}" | limit 200`,
                                                  )
                                                }
                                              >
                                                Explorer
                                              </button>
                                            )}
                                            {v && isSpan && (
                                              <button
                                                type="button"
                                                className="sbx-btn sbx-btn-xs"
                                                aria-label={`Explorer — filter ${k}`}
                                                onClick={() =>
                                                  onPivotExplorer(
                                                    `logs | where trace_id == "${activeSpan.trace_id}" and span_id == "${v}" | limit 200`,
                                                  )
                                                }
                                              >
                                                Explorer
                                              </button>
                                            )}
                                          </div>
                                        </div>
                                      );
                                    })}
                                  </dl>
                                  {Object.keys(activeSpan.attrs ?? {}).length === 0 && (
                                    <div
                                      className="mono"
                                      style={{ fontSize: 12, color: 'var(--text-muted)' }}
                                    >
                                      No span attributes recorded for this span.
                                    </div>
                                  )}
                                </>
                              )}
                            </div>
                          )}
                        </div>
                      </ScrollAreaContent>
                    </ScrollAreaViewport>
                    <ScrollAreaScrollbar orientation="vertical">
                      <ScrollAreaThumb />
                    </ScrollAreaScrollbar>
                    <ScrollAreaScrollbar orientation="horizontal">
                      <ScrollAreaThumb />
                    </ScrollAreaScrollbar>
                    <ScrollAreaCorner />
                  </ScrollArea>
                </TabsPanel>

                <TabsPanel
                  value="logs"
                  style={{
                    flex: 1,
                    minHeight: 0,
                    display: detailTab === 'logs' ? 'flex' : 'none',
                    flexDirection: 'column',
                  }}
                >
                  <ScrollArea className="sbx-traces-scroll" type="auto">
                    <ScrollAreaViewport role="region" aria-label="Correlated trace logs">
                      <ScrollAreaContent>
                        <div
                          className="sbx-table-wrap sbx-tab-stage"
                          data-instant={tabInstant ? 'true' : 'false'}
                        >
                          <table className="sbx-table" style={{ minWidth: 756 }}>
                            <colgroup>
                              <col style={{ width: 226 }} />
                              <col style={{ width: 84 }} />
                              <col style={{ width: 128 }} />
                              <col style={{ width: 144 }} />
                              <col />
                            </colgroup>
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
                                    style={{
                                      textAlign: 'center',
                                      padding: 20,
                                      color: 'var(--text-muted)',
                                    }}
                                  >
                                    No correlated logs recorded on this trace.
                                  </td>
                                </tr>
                              ) : (
                                (traceDetail.logs ?? []).map((lg, i) => {
                                  const isExpanded = expandedLogIdx === i;
                                  return (
                                    <React.Fragment key={lg.seq ?? i}>
                                      <tr
                                        style={{ cursor: 'pointer' }}
                                        aria-expanded={isExpanded}
                                        onClick={() => setExpandedLogIdx((prev) => (prev === i ? null : i))}
                                      >
                                        <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                                          <ExpandableSegment>{formatNsTimestamp(lg.timestamp)}</ExpandableSegment>
                                        </td>
                                        <td>
                                          <span
                                            className={`sbx-badge sbx-badge-${severityRank(lg.severity)}`}
                                          >
                                            {lg.severity}
                                          </span>
                                        </td>
                                        <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                                          <ExpandableSegment>{lg.service}</ExpandableSegment>
                                        </td>
                                        <td className="mono" onClick={(e) => e.stopPropagation()}>
                                          {lg.span_id ? (
                                            <button
                                              type="button"
                                              className="sbx-link-btn"
                                              style={{ width: '100%', textAlign: 'left', overflow: 'hidden', display: 'block' }}
                                              onClick={() => {
                                                const targetSpanId = lg.span_id!;
                                                desiredSpanRef.current = targetSpanId;
                                                setSelectedSpanId(targetSpanId);
                                                if (
                                                  criticalOnly &&
                                                  !waterfallModel.metaMap.get(targetSpanId)?.isCritical
                                                ) {
                                                  setCriticalOnly(false);
                                                }
                                                setTabInstant(false);
                                                setPendingRevealSpanId(targetSpanId);
                                                setDetailTab('spans');
                                                onSyncRoute?.({
                                                  traceId: traceDetail.trace_id,
                                                  spanId: targetSpanId,
                                                  tab: 'spans',
                                                  replace: false,
                                                });
                                              }}
                                            >
                                              <ExpandableSegment>{lg.span_id}</ExpandableSegment>
                                            </button>
                                          ) : (
                                            '—'
                                          )}
                                        </td>
                                        <td className="mono">
                                          <ExpandableSegment align="right">{lg.body}</ExpandableSegment>
                                        </td>
                                      </tr>
                                      {isExpanded && (
                                        <tr className="sbx-traces-log-expanded">
                                          <td colSpan={5} style={{ background: 'var(--bg-canvas)', padding: '10px 12px' }}>
                                            <div className="mono" style={{ fontSize: 12, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', color: 'var(--text-primary)' }}>
                                              {lg.body}
                                            </div>
                                            {lg.attrs && Object.keys(lg.attrs).length > 0 && (
                                              <div className="mono" style={{ marginTop: 6, fontSize: 11, color: 'var(--text-muted)', display: 'flex', flexWrap: 'wrap', gap: '4px 12px' }}>
                                                {Object.entries(lg.attrs).map(([ak, av]) => (
                                                  <span key={ak}>{ak}={String(av)}</span>
                                                ))}
                                              </div>
                                            )}
                                          </td>
                                        </tr>
                                      )}
                                    </React.Fragment>
                                  );
                                })
                              )}
                            </tbody>
                          </table>
                        </div>
                      </ScrollAreaContent>
                    </ScrollAreaViewport>
                    <ScrollAreaScrollbar orientation="vertical">
                      <ScrollAreaThumb />
                    </ScrollAreaScrollbar>
                    <ScrollAreaScrollbar orientation="horizontal">
                      <ScrollAreaThumb />
                    </ScrollAreaScrollbar>
                    <ScrollAreaCorner />
                  </ScrollArea>
                </TabsPanel>
              </Tabs>
            )}
          </ResizablePanel>
        </Resizable>
      )}

      {/* Topology Node & Edge HoverCard (RED + Upstream/Downstream Preview) */}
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

      {/* Topology Node & Edge Interactive Popover (Upstream/Downstream Links + Pivots) */}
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
                              onClick={() => openServiceTraces(u.source)}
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
                              onClick={() => openServiceTraces(d.target)}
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
                      onClick={() => openServiceTraces(node.service)}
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
                    onClick={() => openServiceTraces(edge.target)}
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
