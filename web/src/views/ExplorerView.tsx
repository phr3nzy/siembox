import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import type { SiemboxApiClient } from '../api/client';
import type { QueryResult, SignalType } from '../types';
import {
  appendSiqlFilter,
  escapeSiqlString,
  formatDurationMs,
  formatNsTimestamp,
  formatNumber,
  formatShortTime,
  severityRank,
} from '../utils/format';
import { highlightCode } from '@siembox/ui/dom';
import { collectObservedSchema } from '@siembox/ui/dom';
import { useContainerWidth } from '../utils/useContainerWidth';
import { recordAgentTelemetry, updateConsoleAgentContext } from '../agent/consoleAgent';
import { toast } from '@siembox/ui/react';
import { IconCheck, IconClose, IconCopy, IconMoreHorizontal, IconPause, IconPlay } from '@siembox/ui/react';
import { ExpandableSegment } from '@siembox/ui/react';
import { Select } from '@siembox/ui/react';
import { SiqlEditor } from '@siembox/ui/react';
import { Tooltip } from '@siembox/ui/react';
import {
  ChartSkeleton,
  SectionSpinner,
  SkeletonBar,
  TableSkeleton,
} from '@siembox/ui/react';
import {
  DataGrid,
  DataGridBody,
  DataGridCell,
  DataGridColumn,
  DataGridHeader,
  DataGridHeaderRow,
  DataGridRow,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  Menu,
  MenuContent,
  MenuContextTrigger,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuSeparator,
  MenuShortcut,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  Resizable,
  ResizableHandle,
  ResizablePanel,
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaCorner,
  ScrollAreaScrollToEnd,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
  createMenuController,
  createPopoverController,
  useReorder,
  useRovingFocus,
  useSelection,
  useTypeahead,
  useVirtualList,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import '../styles/views-m2c.css';

export interface ExplorerRouteSync {
  query?: string;
  range?: string;
  limit?: number;
  tail?: boolean;
  tailSignal?: SignalType;
  tailFilter?: string;
  replace?: boolean;
}

interface ExplorerViewProps {
  api: SiemboxApiClient;
  initialQuery?: string;
  initialRange?: string;
  initialLimit?: number;
  initialTail?: boolean;
  initialTailSignal?: SignalType;
  initialTailFilter?: string;
  onSyncRoute?: (next: ExplorerRouteSync) => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
}

interface HistogramBin {
  idx: number;
  startTs: number;
  endTs: number;
  total: number;
  errors: number;
  warns: number;
  infos: number;
}

interface RowMenuPayload {
  row: Record<string, unknown>;
  idx: number;
}

const DEFAULT_SIQL_QUERY = 'logs | where severity == "ERROR" | sort by timestamp desc | limit 200';

function getExplorerColumnWidth(col: string): number {
  switch (col) {
    case 'timestamp':
      return 204;
    case 'severity':
      return 86;
    case 'service':
      return 122;
    case 'host':
      return 116;
    case 'trace_id':
      return 130;
    case 'body':
      return 390;
    default:
      return 140;
  }
}

const SIQL_PRESETS: Array<{ label: string; signal: SignalType; query: string }> = [
  {
    label: 'Error Logs',
    signal: 'logs',
    query: DEFAULT_SIQL_QUERY,
  },
  {
    label: 'Slow / Error Spans',
    signal: 'spans',
    query: 'spans | where status_code == "ERROR" or duration_ns > 100000000 | limit 200',
  },
  {
    label: 'Metrics p95 Rollup',
    signal: 'metrics',
    query: 'metrics | stats avg(value), p95(value) by service, bin(timestamp, 1m)',
  },
  {
    label: 'High/Critical Signals',
    signal: 'signals',
    query: 'signals | where severity == "critical" or severity == "high" | limit 100',
  },
  {
    label: 'Open Scan Findings',
    signal: 'findings',
    query: 'findings | where status == "open" | sort by timestamp desc | limit 200',
  },
];

const STAGE_HELPERS: Array<{ label: string; snippet: string }> = [
  { label: '| where', snippet: ' | where severity == "ERROR"' },
  { label: '| search', snippet: ' | search "timeout"' },
  { label: '| stats by service', snippet: ' | stats count() by service' },
  { label: '| bin(timestamp, 1m)', snippet: ' | stats count() by bin(timestamp, 1m)' },
  { label: '| parse', snippet: ' | parse body "user=* ip=*" as user, ip' },
  { label: '| json', snippet: ' | json body' },
  { label: '| sort desc', snippet: ' | sort by timestamp desc' },
  { label: '| limit 100', snippet: ' | limit 100' },
];

const TIME_WINDOWS: Array<{ id: string; label: string; durationNs: number }> = [
  { id: '15m', label: 'Last 15m', durationNs: 15 * 60 * 1_000_000_000 },
  { id: '1h', label: 'Last 1h', durationNs: 60 * 60 * 1_000_000_000 },
  { id: '6h', label: 'Last 6h', durationNs: 6 * 60 * 60 * 1_000_000_000 },
  { id: '24h', label: 'Last 24h', durationNs: 24 * 60 * 60 * 1_000_000_000 },
  { id: 'all', label: 'All Time', durationNs: 0 },
];

function appendSiqlContainsFilter(currentQuery: string, field: string, value: string): string {
  const clause = `where ${field} contains "${escapeSiqlString(value)}"`;
  const parts = currentQuery
    .split('|')
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    return `logs | ${clause} | limit 200`;
  }
  const tailIdx = parts.findIndex(
    (stage, idx) => idx > 0 && /^(sort\b|limit\b|fields\b)/i.test(stage),
  );
  if (tailIdx === -1) {
    parts.push(clause);
  } else {
    parts.splice(tailIdx, 0, clause);
  }
  return parts.join(' | ');
}

function getStableRowKey(row: Record<string, unknown>, idx: number): string {
  if (row.seq !== undefined && row.seq !== null) {
    return `seq:${String(row.seq)}:${idx}`;
  }
  const trace = typeof row.trace_id === 'string' ? row.trace_id : '';
  const span = typeof row.span_id === 'string' ? row.span_id : '';
  const ts = row.timestamp !== undefined ? String(row.timestamp) : '';
  if (trace || span || ts) {
    return `${ts}:${trace}:${span}:${idx}`;
  }
  return `row:${idx}`;
}

function compareValues(a: unknown, b: unknown): number {
  if (a === b) return 0;
  if (a === undefined || a === null || a === '') return 1;
  if (b === undefined || b === null || b === '') return -1;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  const numA = Number(a);
  const numB = Number(b);
  if (
    typeof a !== 'boolean' &&
    typeof b !== 'boolean' &&
    Number.isFinite(numA) &&
    Number.isFinite(numB) &&
    String(a).trim() !== '' &&
    String(b).trim() !== ''
  ) {
    return numA - numB;
  }
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function formatCellSummary(val: unknown): string {
  if (val === null || val === undefined || val === '') return '—';
  if (Array.isArray(val)) {
    if (val.length === 0) return '[]';
    const preview = val.slice(0, 2).map((item) => (typeof item === 'object' ? '…' : String(item))).join(', ');
    return val.length > 2 ? `[${preview}, +${val.length - 2}]` : `[${preview}]`;
  }
  if (isPlainObject(val)) {
    const entries = Object.entries(val).filter(([, v]) => v !== undefined && v !== null && v !== '');
    if (entries.length === 0) return '{}';
    const preview = entries
      .slice(0, 2)
      .map(([k, v]) => `${k}=${typeof v === 'object' ? '…' : String(v)}`)
      .join(', ');
    return entries.length > 2 ? `${preview} (+${entries.length - 2})` : preview;
  }
  return String(val);
}

function summarizeRecord(rec: Record<string, unknown>): string {
  const preferred = [
    rec.body,
    rec.title,
    rec.message,
    rec.operation,
    rec.http_path,
    rec.rule_id,
    rec.cve,
  ].find((v) => typeof v === 'string' && v.trim() !== '');
  if (typeof preferred === 'string') return preferred;
  const parts: string[] = [];
  for (const [k, v] of Object.entries(rec)) {
    if (k === 'attrs' || v === null || v === undefined || v === '' || typeof v === 'object') continue;
    parts.push(`${k}=${String(v)}`);
    if (parts.length >= 4) break;
  }
  return parts.length > 0 ? parts.join(' · ') : 'Event record';
}

export function ExplorerView({
  api,
  initialQuery,
  initialRange = 'all',
  initialLimit = 200,
  initialTail = false,
  initialTailSignal = 'logs',
  initialTailFilter = '',
  onSyncRoute,
  onJumpToTrace,
}: ExplorerViewProps) {
  const [query, setQuery] = useState(initialQuery ?? DEFAULT_SIQL_QUERY);
  const [timeWindow, setTimeWindow] = useState(initialRange);
  const [limit, setLimit] = useState(initialLimit);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedRowIdx, setSelectedRowIdx] = useState<number | null>(null);
  const [inspectorTab, setInspectorTab] = useState<'attributes' | 'json' | 'context'>('attributes');

  // Histogram brush & hover state
  const [brushStartBin, setBrushStartBin] = useState<number | null>(null);
  const [brushEndBin, setBrushEndBin] = useState<number | null>(null);
  const [isDraggingBrush, setIsDraggingBrush] = useState(false);
  const [hoverBinIdx, setHoverBinIdx] = useState<number | null>(null);
  const didDragBrushRef = useRef(false);
  const histWrapRef = useRef<HTMLDivElement>(null);
  const histWidth = useContainerWidth(histWrapRef, 720);
  const [histBinPopover] = useState(() => createPopoverController<HistogramBin>());

  // Live WebSocket tail state
  const [tailActive, setTailActive] = useState(initialTail);
  const [tailPaused, setTailPaused] = useState(false);
  const [tailConnected, setTailConnected] = useState(false);
  const [tailSignal, setTailSignal] = useState<SignalType>(initialTailSignal);
  const [tailFilter, setTailFilter] = useState(initialTailFilter);
  const [tailRows, setTailRows] = useState<Array<Record<string, unknown>>>([]);
  const tailPausedRef = useRef(false);
  tailPausedRef.current = tailPaused;

  // Facet filter text & sorting & column customization
  const [facetSearch, setFacetSearch] = useState('');
  const [sortState, setSortState] = useState<{
    key: string | null;
    direction: DataGridSortDirection;
  }>({ key: null, direction: 'none' });
  const [columnOrder, setColumnOrder] = useState<string[]>([]);
  const [hiddenColumns, setHiddenColumns] = useState<Set<string>>(() => new Set());

  const [rowMenu] = useState(() => createMenuController<RowMenuPayload>());
  const [isCompactSplit, setIsCompactSplit] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 900px)').matches
      : false,
  );

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mql = window.matchMedia('(max-width: 900px)');
    const sync = () => setIsCompactSplit(mql.matches);
    sync();
    mql.addEventListener?.('change', sync);
    return () => mql.removeEventListener?.('change', sync);
  }, []);

  const queryGenRef = useRef(0);
  const queryAbortRef = useRef<AbortController | null>(null);
  const appliedQueryRef = useRef<{ query: string; range: string; limit: number } | null>(null);

  const resolvedContainer = typeof document !== 'undefined' ? document.body : undefined;

  useEffect(() => {
    updateConsoleAgentContext({ view: 'explorer' });
  }, []);

  useEffect(() => {
    if (!isDraggingBrush) return;
    const stop = () => setIsDraggingBrush(false);
    window.addEventListener('pointerup', stop);
    return () => window.removeEventListener('pointerup', stop);
  }, [isDraggingBrush]);

  useEffect(() => {
    setTailSignal(initialTailSignal);
  }, [initialTailSignal]);

  useEffect(() => {
    setTailFilter(initialTailFilter);
  }, [initialTailFilter]);

  const runQuery = useCallback(
    async (
      overrideQuery?: string,
      opts?: { range?: string; rowLimit?: number; syncUrl?: boolean },
    ) => {
      const q = (overrideQuery ?? query).trim();
      if (!q) return;
      const activeRange = opts?.range ?? timeWindow;
      const activeLimit = opts?.rowLimit ?? limit;
      appliedQueryRef.current = { query: q, range: activeRange, limit: activeLimit };

      if (opts?.syncUrl) {
        onSyncRoute?.({
          query: q,
          range: activeRange,
          limit: activeLimit,
          tail: false,
          replace: true,
        });
      }

      queryAbortRef.current?.abort();
      const ctrl = new AbortController();
      queryAbortRef.current = ctrl;
      const gen = ++queryGenRef.current;

      setLoading(true);
      setError(null);
      setSelectedRowIdx(null);
      setBrushStartBin(null);
      setBrushEndBin(null);
      try {
        const win = TIME_WINDOWS.find((w) => w.id === activeRange);
        const nowNs = Date.now() * 1_000_000;
        const startNs = win && win.durationNs > 0 ? nowNs - win.durationNs : 0;
        const endNs = win && win.durationNs > 0 ? nowNs : 0;
        const res = await api.query(
          {
            query: q,
            start_ns: startNs,
            end_ns: endNs,
            limit: activeLimit,
          },
          { signal: ctrl.signal },
        );
        if (ctrl.signal.aborted || queryGenRef.current !== gen) return;
        setResult(res);
        recordAgentTelemetry({
          kind: 'action',
          name: 'explorer_query',
          detail: {
            query: q,
            range: activeRange,
            limit: activeLimit,
            rowCount: res.rows.length,
          },
        });
      } catch (err) {
        if (ctrl.signal.aborted || queryGenRef.current !== gen) return;
        setError(err instanceof Error ? err.message : 'SiQL query failed.');
      } finally {
        if (!ctrl.signal.aborted && queryGenRef.current === gen) {
          setLoading(false);
        }
      }
    },
    [api, query, timeWindow, limit, onSyncRoute],
  );

  // Sync URL query, range, limit, and tail mode on mount, cross-view pivots, and Browser Back/Forward
  useEffect(() => {
    const nextQ = (initialQuery ?? DEFAULT_SIQL_QUERY).trim();
    setQuery(nextQ);
    setTimeWindow(initialRange);
    setLimit(initialLimit);
    setTailActive(initialTail);

    if (initialTail) {
      setLoading(false);
      return;
    }

    const prev = appliedQueryRef.current;
    if (
      !prev ||
      prev.query !== nextQ ||
      prev.range !== initialRange ||
      prev.limit !== initialLimit
    ) {
      void runQuery(nextQ, { range: initialRange, rowLimit: initialLimit, syncUrl: false });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialQuery, initialRange, initialLimit, initialTail]);

  useEffect(() => {
    return () => {
      queryAbortRef.current?.abort();
    };
  }, []);

  // Manage Live Tail WebSocket lifecycle
  useEffect(() => {
    if (!tailActive) {
      setTailConnected(false);
      return;
    }
    const closeSocket = api.openTailSocket({
      signal: tailSignal,
      filter: tailFilter,
      onStateChange: (connected) => setTailConnected(connected),
      onError: (msg) => setError(msg),
      onFrame: (frame) => {
        if (tailPausedRef.current) return;
        setTailRows((prev) => [...prev, frame.record].slice(-400));
      },
    });
    return () => {
      closeSocket();
      setTailConnected(false);
    };
  }, [api, tailActive, tailSignal, tailFilter]);

  const rawRows = useMemo(
    () => (tailActive ? [...tailRows].reverse() : result?.rows ?? []),
    [tailActive, tailRows, result],
  );
  const isInitialLoading = !tailActive && loading && result === null;

  // Compute 24-bin SVG Event Volume Histogram
  const histogram = useMemo(() => {
    const timestamps = rawRows
      .map((r) => Number(r.timestamp ?? 0))
      .filter((ts) => ts > 0);
    if (timestamps.length === 0) {
      return { bins: [] as HistogramBin[], minTs: 0, maxTs: 0, step: 0, maxCount: 1 };
    }
    const minTs = Math.min(...timestamps);
    const maxTs = Math.max(...timestamps);
    const span = Math.max(maxTs - minTs, 1_000_000_000);
    const binCount = 24;
    const step = span / binCount;
    const bins: HistogramBin[] = Array.from({ length: binCount }, (_, idx) => ({
      idx,
      startTs: minTs + idx * step,
      endTs: minTs + (idx + 1) * step,
      total: 0,
      errors: 0,
      warns: 0,
      infos: 0,
    }));

    for (const row of rawRows) {
      const ts = Number(row.timestamp ?? 0);
      if (ts <= 0) continue;
      const bIdx = Math.min(binCount - 1, Math.max(0, Math.floor((ts - minTs) / step)));
      bins[bIdx].total += 1;
      const sev = String(row.severity ?? row.status_code ?? '').toLowerCase();
      if (sev === 'error' || sev === 'critical' || sev === 'fatal' || sev === 'high') {
        bins[bIdx].errors += 1;
      } else if (sev === 'warn' || sev === 'warning' || sev === 'medium') {
        bins[bIdx].warns += 1;
      } else {
        bins[bIdx].infos += 1;
      }
    }
    const maxCount = Math.max(1, ...bins.map((b) => b.total));
    return { bins, minTs, maxTs, step, maxCount };
  }, [rawRows]);

  // Apply interactive histogram brush selection to displayed rows
  const displayedRows = useMemo(() => {
    if (brushStartBin === null || brushEndBin === null || histogram.bins.length === 0) {
      return rawRows;
    }
    const lo = Math.min(brushStartBin, brushEndBin);
    const hi = Math.max(brushStartBin, brushEndBin);
    const minTs = histogram.bins[lo]?.startTs ?? 0;
    const maxTs = histogram.bins[hi]?.endTs ?? Number.MAX_SAFE_INTEGER;
    return rawRows.filter((r) => {
      const ts = Number(r.timestamp ?? 0);
      return ts >= minTs && ts <= maxTs;
    });
  }, [rawRows, brushStartBin, brushEndBin, histogram.bins]);

  // Sort displayed rows using DataGridSortDirection semantics
  const sortedRows = useMemo(() => {
    if (!sortState.key || sortState.direction === 'none') {
      return displayedRows;
    }
    const key = sortState.key;
    const dir = sortState.direction === 'ascending' ? 1 : -1;
    return [...displayedRows].sort((a, b) => compareValues(a[key], b[key]) * dir);
  }, [displayedRows, sortState]);

  // Dynamic Facet Counts from displayedRows (with full cardinality for Popover)
  const facets = useMemo(() => {
    const fields = ['severity', 'service', 'host', 'status_code', 'scanner', 'category', 'repo'];
    const needle = facetSearch.trim().toLowerCase();
    const groups: Array<{
      field: string;
      totalCardinality: number;
      allValues: Array<{ val: string; count: number }>;
      values: Array<{ val: string; count: number }>;
    }> = [];

    for (const f of fields) {
      const counts = new Map<string, number>();
      for (const r of displayedRows) {
        const v = r[f];
        if (typeof v === 'string' && v) {
          counts.set(v, (counts.get(v) ?? 0) + 1);
        }
      }
      if (counts.size > 0) {
        const allValues = Array.from(counts.entries())
          .map(([val, count]) => ({ val, count }))
          .sort((a, b) => b.count - a.count);
        const filtered = needle
          ? allValues.filter(
              (item) =>
                item.val.toLowerCase().includes(needle) || f.toLowerCase().includes(needle),
            )
          : allValues;
        if (filtered.length > 0) {
          groups.push({
            field: f,
            totalCardinality: counts.size,
            allValues,
            values: filtered.slice(0, 6),
          });
        }
      }
    }

    const ipCounts = new Map<string, number>();
    for (const r of displayedRows) {
      const attrs = r.attrs as Record<string, unknown> | undefined;
      const ip = attrs?.src_ip;
      if (typeof ip === 'string' && ip) {
        ipCounts.set(ip, (ipCounts.get(ip) ?? 0) + 1);
      }
    }
    if (ipCounts.size > 0) {
      const allValues = Array.from(ipCounts.entries())
        .map(([val, count]) => ({ val, count }))
        .sort((a, b) => b.count - a.count);
      const filtered = needle
        ? allValues.filter(
            (item) =>
              item.val.toLowerCase().includes(needle) || 'attrs.src_ip'.includes(needle),
          )
        : allValues;
      if (filtered.length > 0) {
        groups.push({
          field: 'attrs.src_ip',
          totalCardinality: ipCounts.size,
          allValues,
          values: filtered.slice(0, 5),
        });
      }
    }

    return groups;
  }, [displayedRows, facetSearch]);

  const handleApplyFilter = useCallback(
    (field: string, value: string, op: 'eq' | 'neq' | 'contains' = 'eq') => {
      const next =
        op === 'contains'
          ? appendSiqlContainsFilter(query, field, value)
          : appendSiqlFilter(query, field, value, op === 'neq');
      setQuery(next);
      recordAgentTelemetry({
        kind: 'action',
        name: 'explorer_apply_filter',
        detail: { field, value, op },
      });
      if (!tailActive) {
        void runQuery(next, { syncUrl: true });
      }
    },
    [query, tailActive, runQuery],
  );

  const selectedRow =
    selectedRowIdx !== null && sortedRows[selectedRowIdx] ? sortedRows[selectedRowIdx] : null;

  // Escape closes row inspector drawer cleanly without breaking open top-layer popups/dialogs
  useEffect(() => {
    if (selectedRowIdx === null) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return;
      if (
        document.querySelector(
          '[data-slot="dialog-content"][data-open], [data-slot="alert-dialog-content"][data-open], [data-slot="drawer-content"][data-open], [data-slot="menu-content"][data-open], [data-slot="popover-content"][data-open], [data-slot="select-content"][data-open]',
        )
      ) {
        return;
      }
      setSelectedRowIdx(null);
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [selectedRowIdx]);

  const observedSchema = useMemo(() => collectObservedSchema(displayedRows), [displayedRows]);

  const baseColumns = useMemo(() => {
    if (result?.columns && result.columns.length > 0 && !tailActive) {
      return result.columns.filter((c) => c !== 'attrs');
    }
    if (tailActive && tailSignal === 'findings') {
      return ['timestamp', 'severity', 'scanner', 'category', 'service', 'rule_id', 'title'];
    }
    return ['timestamp', 'severity', 'service', 'host', 'trace_id', 'body'];
  }, [result, tailActive, tailSignal]);

  // Keep columnOrder synchronized when query schema changes
  useEffect(() => {
    setColumnOrder((prev) => {
      const retained = prev.filter((c) => baseColumns.includes(c));
      const added = baseColumns.filter((c) => !retained.includes(c));
      const next = [...retained, ...added];
      if (next.length === prev.length && next.every((c, i) => c === prev[i])) return prev;
      return next;
    });
  }, [baseColumns]);

  const orderedColumns = columnOrder.length > 0 ? columnOrder : baseColumns;
  const columns = useMemo(() => {
    const visible = orderedColumns.filter((c) => !hiddenColumns.has(c));
    return visible.length > 0 ? visible : orderedColumns.slice(0, 1);
  }, [orderedColumns, hiddenColumns]);

  // Column reorder primitive (@ui-sdk/core createReorder)
  const columnReorder = useReorder({
    value: orderedColumns,
    onValueChange: (next) => {
      setColumnOrder(next);
      recordAgentTelemetry({
        kind: 'action',
        name: 'explorer_reorder_columns',
        detail: { order: next },
      });
    },
    orientation: 'vertical',
    label: (key) => key,
  });

  // Multi-row selection (@ui-sdk/core createSelection)
  const rowKeys = useMemo(
    () => sortedRows.map((row, idx) => getStableRowKey(row, idx)),
    [sortedRows],
  );
  const rowKeyToIndex = useMemo(() => {
    const map = new Map<string, number>();
    rowKeys.forEach((k, idx) => map.set(k, idx));
    return map;
  }, [rowKeys]);

  const selection = useSelection({
    order: rowKeys,
    multiple: true,
  });

  // Virtualizer (@ui-sdk/core createVirtualizer via useVirtualList)
  const virtualList = useVirtualList({
    count: () => sortedRows.length,
    estimate: () => 36,
    key: (i) => rowKeys[i] ?? String(i),
    overscan: 20,
    keep: () => (selectedRowIdx !== null ? [selectedRowIdx] : []),
  });

  const { refresh: refreshVirtualList } = virtualList;
  useEffect(() => {
    refreshVirtualList();
  }, [sortedRows, refreshVirtualList]);

  const virtualItems =
    virtualList.items.length > 0 || sortedRows.length === 0
      ? virtualList.items
      : sortedRows.slice(0, 20).map((_, index) => ({
          index,
          key: rowKeys[index] ?? String(index),
          start: index * 36,
          size: 36,
        }));
  const topSpacerHeight = virtualItems.length > 0 ? virtualItems[0].start : 0;
  const bottomSpacerHeight =
    virtualItems.length > 0
      ? Math.max(
          0,
          virtualList.totalSize -
            (virtualItems[virtualItems.length - 1].start +
              virtualItems[virtualItems.length - 1].size),
        )
      : 0;

  // Roving focus & typeahead for histogram bins and facet sidebar
  const histRoving = useRovingFocus({ orientation: 'horizontal', loop: false });
  const facetRoving = useRovingFocus({ orientation: 'vertical', loop: true });
  const facetTypeahead = useTypeahead(500);

  const flatFacetItems = useMemo(() => {
    const list: Array<{ key: string; field: string; val: string; label: string }> = [];
    for (const grp of facets) {
      for (const item of grp.values) {
        list.push({
          key: `${grp.field}::${item.val}`,
          field: grp.field,
          val: item.val,
          label: `${item.val} ${grp.field}`,
        });
      }
    }
    return list;
  }, [facets]);

  // Attribute occurrence map for AttributeChip HoverCard
  const attrOccurrenceMap = useMemo(() => {
    const counts = new Map<string, number>();
    for (const row of displayedRows) {
      for (const [k, v] of Object.entries(row)) {
        if (k === 'attrs' && v && typeof v === 'object') {
          for (const [ak, av] of Object.entries(v as Record<string, unknown>)) {
            const key = `attrs.${ak}=${String(av)}`;
            counts.set(key, (counts.get(key) ?? 0) + 1);
          }
        } else if (v !== undefined && v !== null && v !== '') {
          const key = `${k}=${String(v)}`;
          counts.set(key, (counts.get(key) ?? 0) + 1);
        }
      }
    }
    return counts;
  }, [displayedRows]);

  // Bulk selection helpers
  const selectedRowsData = useMemo(
    () =>
      selection.selected
        .map((k) => {
          const idx = rowKeyToIndex.get(k);
          return idx !== undefined ? sortedRows[idx] : undefined;
        })
        .filter((r): r is Record<string, unknown> => r !== undefined),
    [selection.selected, rowKeyToIndex, sortedRows],
  );

  const commonSelectedService = useMemo(() => {
    if (selectedRowsData.length === 0) return null;
    const svcs = new Set(
      selectedRowsData
        .map((r) => (typeof r.service === 'string' ? r.service : ''))
        .filter(Boolean),
    );
    return svcs.size === 1 ? Array.from(svcs)[0] : null;
  }, [selectedRowsData]);

  const handleBulkCopyJson = () => {
    const raw = JSON.stringify(selectedRowsData, null, 2);
    if (navigator.clipboard?.writeText) void navigator.clipboard.writeText(raw);
    toast.success(`Copied ${selectedRowsData.length} records as JSON`);
    recordAgentTelemetry({
      kind: 'action',
      name: 'explorer_bulk_copy',
      detail: { count: selectedRowsData.length },
    });
  };

  const handleBulkExportNdjson = () => {
    const ndjson = selectedRowsData.map((r) => JSON.stringify(r)).join('\n');
    try {
      const blob = new Blob([ndjson], { type: 'application/x-ndjson' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `siembox-explorer-${Date.now()}.ndjson`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success(`Exported ${selectedRowsData.length} records as NDJSON`);
    } catch {
      if (navigator.clipboard?.writeText) void navigator.clipboard.writeText(ndjson);
      toast.success(`Copied ${selectedRowsData.length} NDJSON lines`);
    }
    recordAgentTelemetry({
      kind: 'action',
      name: 'explorer_bulk_export',
      detail: { count: selectedRowsData.length },
    });
  };

  const toggleSortColumn = (col: string) => {
    setSortState((prev) => {
      if (prev.key !== col) return { key: col, direction: 'ascending' };
      if (prev.direction === 'ascending') return { key: col, direction: 'descending' };
      return { key: null, direction: 'none' };
    });
    recordAgentTelemetry({
      kind: 'action',
      name: 'explorer_sort',
      detail: { column: col },
    });
  };

  const selectResultRow = useCallback(
    (idx: number | null) => {
      setSelectedRowIdx(idx);
      if (idx !== null && sortedRows[idx]) {
        const r = sortedRows[idx];
        recordAgentTelemetry({
          kind: 'action',
          name: 'explorer_select_row',
          detail: {
            index: idx,
            service: r.service ?? null,
            traceId: r.trace_id ?? null,
          },
        });
      }
    },
    [sortedRows],
  );

  const zoomToBin = (bin: HistogramBin) => {
    setBrushStartBin(bin.idx);
    setBrushEndBin(bin.idx);
    histBinPopover.close();
    recordAgentTelemetry({
      kind: 'action',
      name: 'explorer_zoom_bin',
      detail: { binIdx: bin.idx, startTs: bin.startTs, endTs: bin.endTs, total: bin.total },
    });
  };

  const filterBinErrors = (bin: HistogramBin) => {
    setBrushStartBin(bin.idx);
    setBrushEndBin(bin.idx);
    histBinPopover.close();
    handleApplyFilter('severity', 'ERROR', 'eq');
  };

  const primaryCol = columns.includes('body')
    ? 'body'
    : columns.includes('title')
    ? 'title'
    : columns[0];

  const renderTablePanel = () => (
    <div
      className="sbx-panel sbx-section-dim sbx-explorer-table-panel"
      data-refreshing={loading && result !== null ? 'true' : 'false'}
    >
      {/* Results Toolbar: Row Count, Sort Reset, Column Manager Popover */}
      <div className="sbx-explorer-toolbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className="sbx-panel-title">
            {tailActive ? 'Live Events' : 'Results'} ({sortedRows.length})
          </span>
          {sortState.key && sortState.direction !== 'none' && (
            <button
              type="button"
              className="sbx-chip active"
              onClick={() => setSortState({ key: null, direction: 'none' })}
            >
              Sort: {sortState.key} ({sortState.direction === 'ascending' ? 'asc' : 'desc'}) ×
            </button>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          {selection.selected.length > 0 && (
            <div className="sbx-explorer-bulk-inline" role="region" aria-label="Bulk selection actions">
              <span className="sbx-badge sbx-badge-low">{selection.selected.length} selected</span>
              {commonSelectedService && (
                <>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => handleApplyFilter('service', commonSelectedService, 'eq')}
                  >
                    Include {commonSelectedService}
                  </button>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => handleApplyFilter('service', commonSelectedService, 'neq')}
                  >
                    Exclude {commonSelectedService}
                  </button>
                </>
              )}
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={handleBulkCopyJson}>
                <IconCopy size={11} /> Copy JSON
              </button>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={handleBulkExportNdjson}>
                Export NDJSON
              </button>
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                onClick={() => selection.setSelected([])}
              >
                Clear
              </button>
            </div>
          )}
          <Popover container={resolvedContainer}>
            <PopoverTrigger
              aria-label={`Columns (${columns.length}/${orderedColumns.length}) — Manage columns`}
              className="sbx-btn sbx-btn-xs"
            >
              Columns ({columns.length}/{orderedColumns.length})
            </PopoverTrigger>
            <PopoverContent side="bottom" align="end" style={{ width: 'min(300px, var(--available-width, calc(100vw - 24px)))' }}>
              <PopoverArrow />
              <div className="sbx-topbar-popover-head">
                <PopoverTitle>Column Order & Visibility</PopoverTitle>
                <PopoverClose aria-label="Close column manager">
                  <IconClose size={11} />
                </PopoverClose>
              </div>
              <div className="sbx-col-manager-list">
                {orderedColumns.map((col, idx) => {
                  const isHidden = hiddenColumns.has(col);
                  return (
                    <div
                      key={col}
                      tabIndex={0}
                      {...columnReorder.getItemProps(col, {
                        props: { className: 'sbx-col-manager-item mono' },
                      })}
                    >
                      <label
                        style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', minWidth: 0, flex: 1 }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <input
                          type="checkbox"
                          className="sbx-checkbox"
                          checked={!isHidden}
                          aria-label={`Toggle column ${col}`}
                          onChange={() => {
                            setHiddenColumns((prev) => {
                              const next = new Set(prev);
                              if (next.has(col)) {
                                next.delete(col);
                              } else if (orderedColumns.length - next.size > 1) {
                                next.add(col);
                              }
                              return next;
                            });
                          }}
                        />
                        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {col}
                        </span>
                      </label>
                      <div style={{ display: 'flex', gap: 4, flexShrink: 0 }}>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          aria-label={`Move ${col} up`}
                          disabled={idx === 0}
                          onClick={(e) => {
                            e.stopPropagation();
                            columnReorder.move(col, Math.max(0, idx - 1));
                          }}
                        >
                          ↑
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          aria-label={`Move ${col} down`}
                          disabled={idx === orderedColumns.length - 1}
                          onClick={(e) => {
                            e.stopPropagation();
                            columnReorder.move(col, Math.min(orderedColumns.length - 1, idx + 1));
                          }}
                        >
                          ↓
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
              <div className="sbx-topbar-popover-actions">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    setColumnOrder(baseColumns);
                    setHiddenColumns(new Set());
                  }}
                >
                  Reset columns
                </button>
              </div>
            </PopoverContent>
          </Popover>
        </div>
      </div>

      {/* Live Tail Follow Stream (ScrollArea with stickToEnd) */}
      {tailActive && (
        tailRows.length > 0 ? (
          <ScrollArea
            stickToEnd={!tailPaused}
            className="sbx-tail-scroll"
            aria-label="Live tail stream"
          >
            <ScrollAreaViewport role="log" aria-label="Live tail events">
              <ScrollAreaContent>
                {tailRows.map((rec, idx) => {
                  const rawSev = rec.severity ?? rec.status_code;
                  const sev =
                    rawSev !== undefined && rawSev !== null && String(rawSev).trim() !== ''
                      ? String(rawSev).trim()
                      : '';
                  const svc =
                    rec.service !== undefined && rec.service !== null && String(rec.service).trim() !== ''
                      ? String(rec.service)
                      : '—';
                  const body = summarizeRecord(rec);
                  return (
                    <div
                      key={getStableRowKey(rec, idx)}
                      className="sbx-tail-row mono"
                      onClick={() => {
                        const revIdx = tailRows.length - 1 - idx;
                        selectResultRow(revIdx >= 0 ? revIdx : 0);
                      }}
                    >
                      <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                        {formatShortTime(Number(rec.timestamp))}
                      </span>
                      <span className={`sbx-badge sbx-badge-${sev ? severityRank(sev) : 'low'}`}>
                        {sev || '—'}
                      </span>
                      <span style={{ color: 'var(--accent-cyan)', flexShrink: 0 }}>{svc}</span>
                      <span
                        style={{
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          minWidth: 0,
                          flex: 1,
                        }}
                      >
                        {body}
                      </span>
                    </div>
                  );
                })}
              </ScrollAreaContent>
            </ScrollAreaViewport>
            <ScrollAreaScrollbar orientation="vertical">
              <ScrollAreaThumb />
            </ScrollAreaScrollbar>
            <ScrollAreaScrollToEnd>Jump to latest</ScrollAreaScrollToEnd>
          </ScrollArea>
        ) : (
          <div style={{ padding: '24px 14px', color: 'var(--text-muted)', fontSize: 12, borderTop: '1px solid var(--border-hairline)' }}>
            Waiting for live events on {tailSignal} stream…
          </div>
        )
      )}

      {/* Virtualized Results Table inside @ui-sdk ScrollArea + DataGrid */}
      {!tailActive && (
      <ScrollArea className="sbx-table-wrap sbx-explorer-table-scroll" type="auto">
        <ScrollAreaViewport
          ref={virtualList.scrollerRef}
          role="region"
          aria-label="Explorer query results"
          className="sbx-table-scroll"
          style={{ minHeight: 220 }}
        >
          <ScrollAreaContent>
            <DataGrid
              aria-label="Explorer results"
              multiple
              value={selection.selected}
              onValueChange={(next, details) => {
                if (details.reason === 'row-press' && details.event instanceof MouseEvent) {
                  return;
                }
                selection.setSelected(next);
              }}
              sortKey={sortState.key}
              sortDir={sortState.direction}
              onSortChange={(next) => {
                setSortState(next);
                recordAgentTelemetry({
                  kind: 'action',
                  name: 'explorer_sort',
                  detail: { column: next.key, direction: next.direction },
                });
              }}
              render={
                <table
                  className="sbx-table"
                  style={{
                    minWidth:
                      44 +
                      42 +
                      columns.reduce((acc, col) => acc + getExplorerColumnWidth(col), 0),
                  }}
                />
              }
            >
              <DataGridHeader render={<thead />}>
                <DataGridHeaderRow render={<tr />}>
                  <DataGridColumn
                    value="__select__"
                    render={<th className="sbx-explorer-select-cell" style={{ width: 44 }} />}
                  >
                    <input
                      type="checkbox"
                      className="sbx-checkbox"
                      aria-label="Select all rows"
                      checked={sortedRows.length > 0 && selection.selected.length === sortedRows.length}
                      onChange={() => selection.toggleAll()}
                    />
                  </DataGridColumn>
                  {columns.map((col) => {
                    const isSorted = sortState.key === col && sortState.direction !== 'none';
                    const colWidth = getExplorerColumnWidth(col);
                    const dirIndicator =
                      sortState.key === col
                        ? sortState.direction === 'ascending'
                          ? ' ▲'
                          : sortState.direction === 'descending'
                          ? ' ▼'
                          : ''
                        : '';
                    return (
                      <DataGridColumn key={col} value={col} sortable render={<th style={{ width: colWidth }} />}>
                        <button
                          type="button"
                          className="sbx-col-sort-btn"
                          data-sorted={isSorted ? sortState.direction : undefined}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleSortColumn(col);
                          }}
                        >
                          <span>{col}</span>
                          {dirIndicator && <span aria-hidden="true">{dirIndicator}</span>}
                        </button>
                      </DataGridColumn>
                    );
                  })}
                  <DataGridColumn
                    value="__actions__"
                    render={<th style={{ width: 42 }} aria-label="Row actions" />}
                  />
                </DataGridHeaderRow>
              </DataGridHeader>
              <DataGridBody
                render={<tbody />}
                onClick={(e) => {
                  if (window.getSelection()?.toString()) return;
                  const target = e.target as HTMLElement | null;
                  if (!target || target.closest('button, a, input, select')) return;
                  const rowEl = target.closest('tr[data-row-idx]') as HTMLElement | null;
                  if (!rowEl) return;
                  const idx = Number(rowEl.dataset.rowIdx);
                  if (!Number.isNaN(idx)) {
                    selectResultRow(selectedRowIdx === idx ? null : idx);
                  }
                }}
              >
                {isInitialLoading ? (
                  <TableSkeleton columns={columns.length + 2} rows={6} />
                ) : sortedRows.length === 0 ? (
                  <tr>
                    <td
                      colSpan={columns.length + 2}
                      style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}
                    >
                      <div style={{ display: 'grid', gap: 8, justifyItems: 'center' }}>
                        <div>No telemetry events matched query.</div>
                        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'center' }}>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() => {
                              const resetQ = 'logs | limit 200';
                              setQuery(resetQ);
                              void runQuery(resetQ, { range: 'all', syncUrl: true });
                            }}
                          >
                            Clear filters
                          </button>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() => {
                              setTimeWindow('all');
                              void runQuery(query, { range: 'all', syncUrl: true });
                            }}
                          >
                            Widen range
                          </button>
                        </div>
                      </div>
                    </td>
                  </tr>
                ) : (
                  <>
                    {topSpacerHeight > 0 && (
                      <tr aria-hidden="true" style={{ height: topSpacerHeight }}>
                        <td colSpan={columns.length + 2} style={{ padding: 0, border: 'none' }} />
                      </tr>
                    )}
                    {virtualItems.map((vItem) => {
                      const rIdx = vItem.index;
                      const row = sortedRows[rIdx];
                      if (!row) return null;
                      const rKey = rowKeys[rIdx] ?? String(rIdx);
                      const isRowChecked = selection.isSelected(rKey);

                      const handleRowKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
                        if (e.key === ' ' || e.key === 'Enter') {
                          e.stopPropagation();
                          return;
                        }
                        if (e.key === 'ArrowDown' && rIdx + 1 < sortedRows.length) {
                          e.preventDefault();
                          e.stopPropagation();
                          const nextIdx = rIdx + 1;
                          selectResultRow(nextIdx);
                          virtualList.scrollToIndex(nextIdx, { align: 'auto' });
                          requestAnimationFrame(() => {
                            const targetBtn = document.querySelector(
                              `tr[data-row-idx="${nextIdx}"] .sbx-row-trigger-btn`,
                            ) as HTMLElement | null;
                            targetBtn?.focus();
                          });
                        } else if (e.key === 'ArrowUp' && rIdx > 0) {
                          e.preventDefault();
                          e.stopPropagation();
                          const prevIdx = rIdx - 1;
                          selectResultRow(prevIdx);
                          virtualList.scrollToIndex(prevIdx, { align: 'auto' });
                          requestAnimationFrame(() => {
                            const targetBtn = document.querySelector(
                              `tr[data-row-idx="${prevIdx}"] .sbx-row-trigger-btn`,
                            ) as HTMLElement | null;
                            targetBtn?.focus();
                          });
                        }
                      };

                      return (
                        <DataGridRow
                          key={vItem.key}
                          value={rKey}
                          ref={virtualList.measureRow(rIdx)}
                          data-row-idx={rIdx}
                          className={`clickable ${selectedRowIdx === rIdx ? 'selected' : ''}`}
                          render={<tr />}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            void rowMenu.open({
                              payload: { row, idx: rIdx },
                              anchor: { x: e.clientX, y: e.clientY },
                            });
                          }}
                        >
                          <DataGridCell
                            render={
                              <td className="sbx-explorer-select-cell" style={{ width: 44 }} />
                            }
                          >
                            <input
                              type="checkbox"
                              className="sbx-checkbox"
                              checked={isRowChecked}
                              aria-label={`Select row ${rIdx + 1}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                if (e.shiftKey) {
                                  selection.extend(rKey, { event: e.nativeEvent });
                                } else {
                                  selection.toggle(rKey, e.nativeEvent);
                                }
                              }}
                              onChange={() => {
                                // Handled by onClick for shift-extend support
                              }}
                            />
                          </DataGridCell>
                          {columns.map((col) => {
                            const val = row[col];
                            if (col === 'timestamp') {
                              const tsVal = val ?? row.last_seen_ts;
                              const formatted = formatNsTimestamp(Number(tsVal));
                              return (
                                <DataGridCell
                                  key={col}
                                  render={
                                    <td
                                      className="mono"
                                      style={{ whiteSpace: 'nowrap', fontSize: 11.5 }}
                                    />
                                  }
                                >
                                  {col === primaryCol ? (
                                    <button
                                      type="button"
                                      className="sbx-row-trigger-btn mono"
                                      aria-expanded={selectedRowIdx === rIdx}
                                      onClick={() =>
                                        selectResultRow(selectedRowIdx === rIdx ? null : rIdx)
                                      }
                                      onKeyDown={handleRowKeyDown}
                                    >
                                      <ExpandableSegment>{formatted}</ExpandableSegment>
                                    </button>
                                  ) : (
                                    <ExpandableSegment>{formatted}</ExpandableSegment>
                                  )}
                                </DataGridCell>
                              );
                            }
                            if (col === 'severity' || col === 'status_code') {
                              const s = String(val ?? '').trim();
                              return (
                                <DataGridCell key={col} render={<td />}>
                                  <span
                                    className={`sbx-badge sbx-badge-${s ? severityRank(s) : 'low'}`}
                                  >
                                    {s || '—'}
                                  </span>
                                </DataGridCell>
                              );
                            }
                            if (col === 'trace_id' && typeof val === 'string' && val) {
                              const rowSpanId =
                                typeof row.span_id === 'string' && row.span_id
                                  ? row.span_id
                                  : undefined;
                              return (
                                <DataGridCell key={col} render={<td className="mono" />}>
                                  <button
                                    type="button"
                                    className="sbx-link-btn"
                                    aria-label={`${val.slice(0, 12)}… — Open trace ${val} (row ${rIdx + 1})`}
                                    onClick={() => onJumpToTrace(val, rowSpanId)}
                                  >
                                    {val.slice(0, 12)}…
                                  </button>
                                </DataGridCell>
                              );
                            }
                            if (
                              col === 'span_id' &&
                              typeof val === 'string' &&
                              val &&
                              typeof row.trace_id === 'string' &&
                              row.trace_id
                            ) {
                              return (
                                <DataGridCell key={col} render={<td className="mono" />}>
                                  <button
                                    type="button"
                                    className="sbx-link-btn"
                                    style={{ width: '100%', textAlign: 'left', overflow: 'hidden', display: 'block' }}
                                    aria-label={`${val} — Open span ${val} (row ${rIdx + 1})`}
                                    onClick={() => onJumpToTrace(String(row.trace_id), val)}
                                  >
                                    <ExpandableSegment>{val}</ExpandableSegment>
                                  </button>
                                </DataGridCell>
                              );
                            }
                            const textVal = formatCellSummary(val);
                            const isPivotEntity =
                              col !== primaryCol &&
                              typeof val === 'string' &&
                              val.trim() !== '' &&
                              (col === 'service' ||
                                col === 'host' ||
                                col === 'src_ip' ||
                                col === 'cve' ||
                                col === 'rule_id');
                            return (
                              <DataGridCell
                                key={col}
                                render={
                                  <td
                                    className="mono"
                                    style={{
                                      maxWidth: col === 'body' ? 460 : 180,
                                    }}
                                  />
                                }
                              >
                                {col === primaryCol ? (
                                  <button
                                    type="button"
                                    className="sbx-row-trigger-btn mono"
                                    style={{ width: '100%', textAlign: 'left' }}
                                    aria-expanded={selectedRowIdx === rIdx}
                                    title={textVal}
                                    onClick={() =>
                                      selectResultRow(selectedRowIdx === rIdx ? null : rIdx)
                                    }
                                    onKeyDown={handleRowKeyDown}
                                  >
                                    <ExpandableSegment align={col === 'body' ? 'right' : 'left'}>
                                      {textVal}
                                    </ExpandableSegment>
                                  </button>
                                ) : isPivotEntity ? (
                                  <button
                                    type="button"
                                    className="sbx-link-btn"
                                    style={{ width: '100%', textAlign: 'left', overflow: 'hidden', display: 'block' }}
                                    aria-label={`${textVal} — filter ${col} (row ${rIdx + 1})`}
                                    title={`Filter ${col} == "${val}"`}
                                    onClick={() => handleApplyFilter(col, String(val), 'eq')}
                                  >
                                    <ExpandableSegment>{textVal}</ExpandableSegment>
                                  </button>
                                ) : (
                                  <ExpandableSegment>{textVal}</ExpandableSegment>
                                )}
                              </DataGridCell>
                            );
                          })}
                          <DataGridCell render={<td style={{ width: 42, textAlign: 'right' }} />}>
                            <MenuContextTrigger
                              controller={rowMenu}
                              payload={{ row, idx: rIdx }}
                              stopPropagation
                            >
                              <MenuTrigger
                                controller={rowMenu}
                                payload={{ row, idx: rIdx }}
                                stopPropagation
                                aria-label={`Row ${rIdx + 1} actions`}
                                className="sbx-btn sbx-btn-xs"
                              >
                                <IconMoreHorizontal size={12} />
                              </MenuTrigger>
                            </MenuContextTrigger>
                          </DataGridCell>
                        </DataGridRow>
                      );
                    })}
                    {bottomSpacerHeight > 0 && (
                      <tr aria-hidden="true" style={{ height: bottomSpacerHeight }}>
                        <td colSpan={columns.length + 2} style={{ padding: 0, border: 'none' }} />
                      </tr>
                    )}
                  </>
                )}
              </DataGridBody>
            </DataGrid>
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
      )}
    </div>
  );

  const renderInspectorPanel = () => {
    if (!selectedRow || selectedRowIdx === null) return null;
    const matchedTraceId =
      typeof selectedRow.trace_id === 'string' && selectedRow.trace_id
        ? selectedRow.trace_id
        : Array.isArray(selectedRow.matched_trace_ids) &&
          typeof selectedRow.matched_trace_ids[0] === 'string' &&
          selectedRow.matched_trace_ids[0]
        ? selectedRow.matched_trace_ids[0]
        : undefined;
    const matchedSpanId =
      typeof selectedRow.span_id === 'string' && selectedRow.span_id
        ? selectedRow.span_id
        : undefined;

    const selectedTs = Number(selectedRow.timestamp ?? 0);
    const contextStart = Math.max(0, selectedRowIdx - 4);
    const contextEnd = Math.min(sortedRows.length, selectedRowIdx + 5);
    const contextSlice = sortedRows.slice(contextStart, contextEnd);

    return (
      <div
        key={selectedRowIdx}
        className="sbx-panel sbx-explorer-drawer"
        data-testid="explorer-row-drawer"
      >
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 }}>
            <span className="sbx-panel-title">Record inspector</span>
            {matchedTraceId && (
              <button
                type="button"
                className="sbx-btn sbx-btn-primary sbx-btn-xs"
                style={{ whiteSpace: 'nowrap' }}
                onClick={() => onJumpToTrace(matchedTraceId, matchedSpanId)}
              >
                {matchedSpanId
                  ? `Inspect Span ${matchedSpanId.slice(0, 8)}`
                  : `Jump to Trace ${matchedTraceId.slice(0, 8)}`}
              </button>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => {
                const raw = JSON.stringify(selectedRow, null, 2);
                if (navigator.clipboard?.writeText) void navigator.clipboard.writeText(raw);
                toast.success('Copied record JSON');
              }}
            >
              <IconCopy size={11} /> Copy JSON
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => setSelectedRowIdx(null)}
            >
              <IconClose size={12} /> Close
            </button>
          </div>
        </div>

        <div className="sbx-panel-body">
          <Tabs
            value={inspectorTab}
            onValueChange={(next) => {
              if (next === 'attributes' || next === 'json' || next === 'context') {
                setInspectorTab(next);
              }
            }}
          >
            <TabsList aria-label="Record inspector sections">
              <TabsTab value="attributes">Attributes</TabsTab>
              <TabsTab value="json">JSON</TabsTab>
              <TabsTab value="context">Context ({contextSlice.length})</TabsTab>
              <TabsIndicator />
            </TabsList>

            <TabsPanel value="attributes">
              {(() => {
                const identityKeys = new Set([
                  'service',
                  'host',
                  'user',
                  'trace_id',
                  'span_id',
                  'scanner',
                  'category',
                  'rule_id',
                  'cve',
                  'package',
                  'repo',
                  'branch',
                ]);
                const timingKeys = new Set([
                  'timestamp',
                  'last_seen_ts',
                  'first_seen_ts',
                  'duration_ns',
                  'duration_ms',
                ]);
                const networkKeys = new Set([
                  'src_ip',
                  'dst_ip',
                  'client_ip',
                  'http_method',
                  'http_path',
                  'status_code',
                  'url',
                  'port',
                  'protocol',
                ]);
                const scalarEntries = Object.entries(selectedRow).filter(
                  ([k, v]) =>
                    k !== 'attrs' &&
                    v !== undefined &&
                    v !== null &&
                    v !== '' &&
                    !isPlainObject(v),
                );
                const groups: Array<{ title: string; entries: Array<[string, unknown]> }> = [
                  {
                    title: 'Identity',
                    entries: scalarEntries.filter(([k]) => identityKeys.has(k)),
                  },
                  {
                    title: 'Timing',
                    entries: scalarEntries.filter(([k]) => timingKeys.has(k)),
                  },
                  {
                    title: 'Network / HTTP',
                    entries: scalarEntries.filter(([k]) => networkKeys.has(k)),
                  },
                  {
                    title: 'Record Fields',
                    entries: scalarEntries.filter(
                      ([k]) => !identityKeys.has(k) && !timingKeys.has(k) && !networkKeys.has(k),
                    ),
                  },
                ].filter((g) => g.entries.length > 0);
                const attrEntries = Object.entries(
                  (selectedRow.attrs as Record<string, unknown> | undefined) ?? {},
                );

                return (
                  <div style={{ display: 'grid', gap: 12, minWidth: 0, maxWidth: '100%' }}>
                    {groups.map((grp) => (
                      <div key={grp.title} style={{ display: 'grid', gap: 6, minWidth: 0 }}>
                        <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-muted)' }}>
                          {grp.title}
                        </div>
                        <div className="sbx-explorer-attr-grid">
                          {grp.entries.map(([k, rawV]) => {
                            const v =
                              (k === 'timestamp' || k === 'last_seen_ts' || k === 'first_seen_ts') &&
                              typeof rawV === 'number'
                                ? formatNsTimestamp(rawV)
                                : formatCellSummary(rawV);
                            const filterVal = String(rawV);
                            const occurrences = attrOccurrenceMap.get(`${k}=${filterVal}`) ?? 1;
                            return (
                              <AttributeChip
                                key={k}
                                field={k}
                                value={v}
                                occurrences={occurrences}
                                totalRows={displayedRows.length}
                                container={resolvedContainer}
                                onInclude={() => handleApplyFilter(k, filterVal, 'eq')}
                                onExclude={() => handleApplyFilter(k, filterVal, 'neq')}
                                onContains={() => handleApplyFilter(k, filterVal, 'contains')}
                                onJumpToTrace={
                                  k === 'trace_id'
                                    ? () =>
                                        onJumpToTrace(
                                          filterVal,
                                          typeof selectedRow.span_id === 'string'
                                            ? selectedRow.span_id
                                            : undefined,
                                        )
                                    : undefined
                                }
                              />
                            );
                          })}
                        </div>
                      </div>
                    ))}
                    {attrEntries.length > 0 && (
                      <div style={{ display: 'grid', gap: 6, minWidth: 0 }}>
                        <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-muted)' }}>
                          Attributes
                        </div>
                        <div className="sbx-explorer-attr-grid">
                          {attrEntries.map(([ak, av]) => {
                            const fieldPath = `attrs.${ak}`;
                            const v = formatCellSummary(av);
                            const filterVal = String(av);
                            const occurrences =
                              attrOccurrenceMap.get(`${fieldPath}=${filterVal}`) ?? 1;
                            return (
                              <AttributeChip
                                key={fieldPath}
                                field={fieldPath}
                                value={v}
                                occurrences={occurrences}
                                totalRows={displayedRows.length}
                                container={resolvedContainer}
                                onInclude={() => handleApplyFilter(fieldPath, filterVal, 'eq')}
                                onExclude={() => handleApplyFilter(fieldPath, filterVal, 'neq')}
                                onContains={() =>
                                  handleApplyFilter(fieldPath, filterVal, 'contains')
                                }
                              />
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })()}
            </TabsPanel>

            <TabsPanel value="json">
              <div style={{ display: 'grid', gap: 6, minWidth: 0, maxWidth: '100%' }}>
                <div style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-muted)' }}>
                  Raw JSON
                </div>
                <ScrollArea className="sbx-explorer-json-scroll" type="auto">
                  <ScrollAreaViewport role="region" aria-label="Raw record JSON">
                    <ScrollAreaContent>
                      <pre
                        className="sbx-pre"
                        dangerouslySetInnerHTML={{
                          __html: highlightCode('json', JSON.stringify(selectedRow, null, 2)),
                        }}
                      />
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
              </div>
            </TabsPanel>

            <TabsPanel value="context">
              <div style={{ display: 'grid', gap: 6, minWidth: 0, maxWidth: '100%' }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6 }}>
                  <span style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-muted)' }}>
                    Surrounding Events (±4)
                  </span>
                  {typeof selectedRow.service === 'string' && selectedRow.service && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() =>
                        handleApplyFilter('service', String(selectedRow.service), 'eq')
                      }
                    >
                      Pivot service: {String(selectedRow.service)}
                    </button>
                  )}
                </div>
                {contextSlice.map((ctxRow, offset) => {
                  const actualIdx = contextStart + offset;
                  const isCurrent = actualIdx === selectedRowIdx;
                  const ctxTs = Number(ctxRow.timestamp ?? 0);
                  const deltaMs =
                    selectedTs > 0 && ctxTs > 0 ? (ctxTs - selectedTs) / 1_000_000 : null;
                  return (
                    <button
                      key={getStableRowKey(ctxRow, actualIdx)}
                      type="button"
                      className={`sbx-context-item mono ${isCurrent ? 'current' : ''}`}
                      onClick={() => selectResultRow(actualIdx)}
                    >
                      <span
                        style={{
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          minWidth: 0,
                          flex: 1,
                        }}
                      >
                        {formatShortTime(ctxTs)} · {String(ctxRow.service ?? '—')} ·{' '}
                        {String(ctxRow.body ?? ctxRow.title ?? '—')}
                      </span>
                      <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                        {isCurrent
                          ? 'current'
                          : deltaMs !== null
                          ? `${deltaMs >= 0 ? '+' : ''}${formatDurationMs(Math.abs(deltaMs))}`
                          : `#${actualIdx + 1}`}
                      </span>
                    </button>
                  );
                })}
              </div>
            </TabsPanel>
          </Tabs>
        </div>
      </div>
    );
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Explorer</h1>
          {loading && result !== null && !tailActive && <SectionSpinner label="Querying" />}
        </div>
        <div className="sbx-view-actions">
          <Select
            ariaLabel="Time Range"
            value={timeWindow}
            align="right"
            options={TIME_WINDOWS.map((w) => ({ value: w.id, label: w.label }))}
            onChange={(val) => {
              setTimeWindow(val);
              if (!tailActive) {
                void runQuery(undefined, { range: val, syncUrl: true });
              } else {
                onSyncRoute?.({ range: val, replace: true });
              }
            }}
          />
          <Select
            ariaLabel="Row Limit"
            mono
            align="right"
            value={limit}
            options={[
              { value: 100, label: '100 rows' },
              { value: 200, label: '200 rows' },
              { value: 500, label: '500 rows' },
            ]}
            onChange={(val) => {
              setLimit(val);
              if (!tailActive) {
                void runQuery(undefined, { rowLimit: val, syncUrl: true });
              } else {
                onSyncRoute?.({ limit: val, replace: true });
              }
            }}
          />
          <button
            type="button"
            className={`sbx-btn ${tailActive ? 'sbx-btn-danger' : ''}`}
            onClick={() => {
              const next = !tailActive;
              setTailActive(next);
              recordAgentTelemetry({
                kind: 'action',
                name: 'explorer_toggle_tail',
                detail: { active: next, signal: tailSignal },
              });
              onSyncRoute?.({
                tail: next,
                tailSignal,
                tailFilter,
                replace: false,
              });
            }}
          >
            <IconPlay size={12} /> {tailActive ? 'Stop Live Tail' : 'Live Tail'}
          </button>
        </div>
      </div>

      {/* Query Editor Panel */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span className="sbx-panel-title">Query</span>
            <div className="sbx-pill-row">
              {SIQL_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  className="sbx-chip"
                  onClick={() => {
                    setTailActive(false);
                    setQuery(p.query);
                    void runQuery(p.query, { syncUrl: true });
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="sbx-panel-body" style={{ display: 'grid', gap: 8 }}>
          {!tailActive ? (
            <>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <SiqlEditor
                  ariaLabel="SiQL Query"
                  mode="query"
                  value={query}
                  onChange={setQuery}
                  onSubmit={() => void runQuery(undefined, { syncUrl: true })}
                  observedFields={observedSchema.fields}
                  observedValues={observedSchema.values}
                  placeholder='logs | where severity == "ERROR" | limit 200'
                />
                <Button
                  type="button"
                  className="sbx-btn sbx-btn-primary sbx-explorer-run-btn"
                  onClick={() => void runQuery(undefined, { syncUrl: true })}
                  disabled={loading}
                >
                  <IconPlay size={13} /> {loading ? 'Executing…' : 'Run Query'}
                </Button>
              </div>

              <div className="sbx-pill-row">
                <span style={{ fontSize: 11, color: 'var(--text-muted)', marginRight: 4 }}>
                  Insert stage:
                </span>
                {STAGE_HELPERS.map((h) => (
                  <button
                    key={h.label}
                    type="button"
                    className="sbx-chip"
                    onClick={() => setQuery((prev) => `${prev.trim()}${h.snippet}`)}
                  >
                    {h.label}
                  </button>
                ))}
              </div>
            </>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span className={`sbx-badge ${tailConnected ? 'sbx-badge-ok' : 'sbx-badge-medium'}`}>
                {tailConnected ? 'WS STREAMING' : 'CONNECTING / IDLE'}
              </span>
              <Select
                ariaLabel="Live Tail Signal"
                mono
                value={tailSignal}
                options={[
                  { value: 'logs', label: 'logs' },
                  { value: 'spans', label: 'spans' },
                  { value: 'signals', label: 'signals' },
                  { value: 'findings', label: 'findings' },
                ]}
                onChange={(val) => {
                  setTailSignal(val);
                  onSyncRoute?.({ tail: true, tailSignal: val, replace: true });
                }}
              />
              <SiqlEditor
                ariaLabel="Live Tail Filter"
                mode="filter"
                compact
                defaultSignal={tailSignal}
                observedFields={observedSchema.fields}
                observedValues={observedSchema.values}
                placeholder='Optional pushdown filter, e.g. severity == "ERROR"'
                value={tailFilter}
                onChange={(val) => {
                  setTailFilter(val);
                  onSyncRoute?.({ tail: true, tailFilter: val, replace: true });
                }}
              />
              <button
                type="button"
                className="sbx-btn"
                onClick={() => setTailPaused((p) => !p)}
              >
                {tailPaused ? <IconPlay size={12} /> : <IconPause size={12} />}
                {tailPaused ? 'Resume' : 'Pause'}
              </button>
              <button type="button" className="sbx-btn" onClick={() => setTailRows([])}>
                Clear ({tailRows.length})
              </button>
            </div>
          )}

          {/* Execution & Segment Pruning Stats Bar */}
          {!tailActive && (
            <div
              className="mono"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: 10,
                minHeight: 30,
                padding: '8px 12px',
                borderRadius: 4,
                background: 'var(--bg-canvas)',
                border: '1px solid var(--border-hairline)',
                fontSize: 12,
                color: 'var(--text-secondary)',
              }}
            >
              {isInitialLoading ? (
                <>
                  <SkeletonBar width="min(320px, 100%)" height={12} />
                  <SkeletonBar width={58} height={12} />
                </>
              ) : result?.stats ? (
                <>
                  <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                    <span>
                      Latency:{' '}
                      <strong style={{ color: 'var(--accent-cyan)' }}>
                        {result.stats.duration_ms.toFixed(1)} ms
                      </strong>
                    </span>
                    <span>
                      Rows scanned: <strong>{formatNumber(result.stats.rows_scanned, 0)}</strong> (
                      {formatNumber(result.stats.hot_rows_scanned, 0)} in memory)
                    </span>
                    <span>
                      Segments: <strong>{result.stats.segments_evaluated} evaluated</strong>,{' '}
                      <strong style={{ color: 'var(--sev-ok)' }}>
                        {result.stats.segments_pruned} pruned
                      </strong>
                    </span>
                  </div>
                  <span>{displayedRows.length} rows</span>
                </>
              ) : (
                <span>Ready</span>
              )}
            </div>
          )}
        </div>
      </div>

      {error && (
        <div className="sbx-toast" role="alert">
          {error}
        </div>
      )}

      {/* Interactive SVG Event-Volume Histogram with HoverCard, Popover & Keyboard Brush */}
      {(isInitialLoading || histogram.bins.length > 0) && (
        <div
          className="sbx-panel sbx-section-dim"
          data-refreshing={loading && result !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <span className="sbx-panel-title">Event volume</span>
              {hoverBinIdx !== null && histogram.bins[hoverBinIdx] && (
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                  {formatShortTime(histogram.bins[hoverBinIdx].startTs)}{' '}
                  <strong>{histogram.bins[hoverBinIdx].total}</strong> events
                  {histogram.bins[hoverBinIdx].errors > 0 && (
                    <span style={{ color: 'var(--sev-critical-text)' }}>
                      {' '}
                      ({histogram.bins[hoverBinIdx].errors} err)
                    </span>
                  )}
                </span>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              {brushStartBin !== null && brushEndBin !== null && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    setBrushStartBin(null);
                    setBrushEndBin(null);
                  }}
                >
                  Reset time brush
                </button>
              )}
            </div>
          </div>
          <div
            ref={histWrapRef}
            className="sbx-panel-body"
            style={{ padding: '12px 16px' }}
            onPointerUp={() => setIsDraggingBrush(false)}
            onMouseLeave={() => setHoverBinIdx(null)}
          >
            {isInitialLoading ? (
              <ChartSkeleton height={86} variant="bars" />
            ) : (
              <div className="sbx-hist-stage">
                <svg
                  viewBox={`0 0 ${histWidth} 86`}
                  style={{ width: '100%', height: 86, display: 'block', userSelect: 'none' }}
                  role="img"
                  aria-label="Event volume histogram"
                >
                  {histogram.bins.map((b) => {
                    const slotW = histWidth / histogram.bins.length;
                    const barW = Math.max(3, slotW - 4);
                    const x = b.idx * slotW + 2;
                    const totalH = Math.max(
                      b.total > 0 ? 4 : 1,
                      (b.total / histogram.maxCount) * 62,
                    );
                    const errH = b.total > 0 ? (b.errors / histogram.maxCount) * 62 : 0;
                    const inBrush =
                      brushStartBin !== null &&
                      brushEndBin !== null &&
                      b.idx >= Math.min(brushStartBin, brushEndBin) &&
                      b.idx <= Math.max(brushStartBin, brushEndBin);
                    const isHovered = hoverBinIdx === b.idx;

                    return (
                      <g key={b.idx}>
                        <rect
                          x={x}
                          y={0}
                          width={barW}
                          height={66}
                          fill={
                            inBrush
                              ? 'rgba(56, 189, 248, 0.16)'
                              : isHovered
                              ? 'rgba(255, 255, 255, 0.04)'
                              : 'transparent'
                          }
                        />
                        <rect
                          x={x}
                          y={66 - totalH}
                          width={barW}
                          height={totalH}
                          rx={2}
                          fill={isHovered ? 'var(--accent-cyan)' : 'rgba(56, 189, 248, 0.65)'}
                        />
                        {errH > 0 && (
                          <rect
                            x={x}
                            y={66 - errH}
                            width={barW}
                            height={errH}
                            rx={2}
                            fill="var(--sev-critical)"
                          />
                        )}
                      </g>
                    );
                  })}
                  <line x1={0} y1={67} x2={histWidth} y2={67} stroke="var(--border-hairline)" />
                  <text
                    x={4}
                    y={10}
                    fill="var(--text-muted)"
                    fontSize={10}
                    fontFamily="var(--font-mono)"
                  >
                    {histogram.maxCount}
                  </text>
                  <text
                    x={4}
                    y={81}
                    fill="var(--text-muted)"
                    fontSize={10}
                    fontFamily="var(--font-mono)"
                  >
                    {formatShortTime(histogram.minTs)}
                  </text>
                  <text
                    x={histWidth - 4}
                    y={81}
                    textAnchor="end"
                    fill="var(--text-muted)"
                    fontSize={10}
                    fontFamily="var(--font-mono)"
                  >
                    {formatShortTime(histogram.maxTs)}
                  </text>
                </svg>

                {/* Keyboard-accessible dynamic-bin interactive overlay with HoverCard + Popover */}
                <div
                  className="sbx-hist-hit-grid"
                  style={{
                    gridTemplateColumns: `repeat(${Math.max(1, histogram.bins.length)}, minmax(0, 1fr))`,
                  }}
                  role="group"
                  aria-label="Histogram time bins"
                >
                  {histogram.bins.map((b) => {
                    const binKey = `bin-${b.idx}`;
                    const binLabel = `Histogram bin ${b.idx + 1} (${formatShortTime(b.startTs)}): ${b.total} events, ${b.errors} errors`;
                    const itemProps = histRoving.getItemProps<HTMLButtonElement>(binKey, {
                      props: {
                        className: 'sbx-hist-bar-btn',
                        'aria-label': binLabel,
                        onPointerDown: () => {
                          didDragBrushRef.current = false;
                          setBrushStartBin(b.idx);
                          setBrushEndBin(b.idx);
                          setIsDraggingBrush(true);
                        },
                        onPointerEnter: () => {
                          setHoverBinIdx(b.idx);
                          if (isDraggingBrush) {
                            didDragBrushRef.current = true;
                            setBrushEndBin(b.idx);
                          }
                        },
                        onClick: (e) => {
                          if (!didDragBrushRef.current) {
                            void histBinPopover.open({ payload: b, anchor: e.currentTarget });
                          }
                        },
                        onKeyDown: (e) => {
                          if (e.shiftKey && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
                            e.preventDefault();
                            const delta = e.key === 'ArrowRight' ? 1 : -1;
                            const nextEnd = Math.min(
                              histogram.bins.length - 1,
                              Math.max(0, (brushEndBin ?? b.idx) + delta),
                            );
                            setBrushStartBin((prev) => prev ?? b.idx);
                            setBrushEndBin(nextEnd);
                            histRoving.focus(`bin-${nextEnd}`);
                          } else if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            zoomToBin(b);
                          } else if (e.key === 'Backspace') {
                            e.preventDefault();
                            setBrushStartBin(null);
                            setBrushEndBin(null);
                          }
                        },
                      },
                    });
                    return (
                      <HoverCard key={b.idx} delay={250} closeDelay={120} container={resolvedContainer}>
                        <HoverCardTrigger
                          aria-label={binLabel}
                          render={<button type="button" {...itemProps} />}
                        />
                        <HoverCardContent side="bottom" align="center" container={resolvedContainer}>
                          <HoverCardArrow />
                          <div className="sbx-ui-card-meta">
                            <div className="sbx-ui-card-title mono">
                              {formatShortTime(b.startTs)} – {formatShortTime(b.endTs)}
                            </div>
                            <div className="sbx-ui-card-row">
                              <span>Total events</span>
                              <strong className="mono">{b.total}</strong>
                            </div>
                            <div className="sbx-ui-card-row">
                              <span>Errors / Warn / Info</span>
                              <span className="mono">
                                <span style={{ color: 'var(--sev-critical-text)' }}>{b.errors}</span>
                                {' / '}
                                <span style={{ color: 'var(--sev-high)' }}>{b.warns}</span>
                                {' / '}
                                <span>{b.infos}</span>
                              </span>
                            </div>
                            <div style={{ display: 'flex', gap: 6, marginTop: 4 }}>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs sbx-btn-primary"
                                onClick={() => zoomToBin(b)}
                              >
                                Zoom to bin
                              </button>
                              {b.errors > 0 && (
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() => filterBinErrors(b)}
                                >
                                  Errors only
                                </button>
                              )}
                            </div>
                          </div>
                        </HoverCardContent>
                      </HoverCard>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Controlled Histogram Bin Action Popover */}
      <Popover controller={histBinPopover} container={resolvedContainer}>
        <PopoverContent<HistogramBin>
          side="bottom"
          align="center"
          container={resolvedContainer}
        >
          {(state) => {
            const b = state.payload;
            if (!b) return null;
            return (
              <>
                <PopoverArrow />
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle className="mono">
                    Window {formatShortTime(b.startTs)} – {formatShortTime(b.endTs)}
                  </PopoverTitle>
                  <PopoverClose aria-label="Close bin details">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <PopoverDescription>
                  {b.total} total events · {b.errors} errors · {b.warns} warnings · {b.infos} info
                </PopoverDescription>
                <div className="sbx-topbar-popover-actions">
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs sbx-btn-primary"
                    onClick={() => zoomToBin(b)}
                  >
                    Zoom to bin
                  </button>
                  {b.errors > 0 && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => filterBinErrors(b)}
                    >
                      Filter errors
                    </button>
                  )}
                </div>
              </>
            );
          }}
        </PopoverContent>
      </Popover>

      {/* Facet Sidebar + Results Table + Row Inspector */}
      <div className="sbx-explorer-grid">
        <div
          className="sbx-panel sbx-facets-panel sbx-section-dim"
          data-refreshing={loading && result !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">Field facets</span>
          </div>
          <div
            className="sbx-panel-body sbx-facets-body"
            style={{ minHeight: 180 }}
            onKeyDown={(e) => {
              if ((e.target as HTMLElement)?.tagName === 'INPUT') return;
              const activeIdx = flatFacetItems.findIndex(
                (item) => item.key === facetRoving.activeKey,
              );
              facetTypeahead.handleKeyDown(
                e,
                flatFacetItems.map((i) => i.label),
                activeIdx,
                (matchIdx) => {
                  const matched = flatFacetItems[matchIdx];
                  if (matched) facetRoving.focus(matched.key);
                },
              );
            }}
          >
            <input
              type="search"
              aria-label="Filter facets"
              className="sbx-input sbx-input-compact mono"
              placeholder="Type or filter facets…"
              value={facetSearch}
              onChange={(e) => setFacetSearch(e.target.value)}
            />
            {isInitialLoading ? (
              Array.from({ length: 3 }, (_, gIdx) => (
                <div key={gIdx} style={{ display: 'grid', gap: 5 }}>
                  <SkeletonBar width={74} height={11} />
                  <SkeletonBar width="100%" height={24} radius={5} />
                  <SkeletonBar width="100%" height={24} radius={5} />
                </div>
              ))
            ) : facets.length === 0 ? (
              <div style={{ fontSize: 12, color: 'var(--text-muted)', display: 'grid', gap: 8 }}>
                <div>No facetable fields in current result set.</div>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  style={{ justifySelf: 'start' }}
                  onClick={() => {
                    const resetQ = 'logs | limit 200';
                    setQuery(resetQ);
                    setTimeWindow('all');
                    void runQuery(resetQ, { range: 'all', syncUrl: true });
                  }}
                >
                  Widen range & reset query
                </button>
              </div>
            ) : (
              facets.map((grp) => (
                <div key={grp.field} style={{ display: 'grid', gap: 4 }}>
                  <div className="sbx-facet-group-head">
                    <span
                      className="mono"
                      style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)' }}
                    >
                      {grp.field}
                    </span>
                    <Popover container={resolvedContainer}>
                      <PopoverTrigger
                        aria-label={`${grp.totalCardinality} values — Inspect ${grp.field} cardinality`}
                        className="sbx-facet-group-trigger"
                      >
                        {grp.totalCardinality} values
                      </PopoverTrigger>
                      <PopoverContent
                        side="right"
                        align="start"
                        container={resolvedContainer}
                        style={{ width: 'min(300px, calc(100vw - 24px))' }}
                      >
                        <PopoverArrow />
                        <div className="sbx-topbar-popover-head">
                          <PopoverTitle className="mono">{grp.field}</PopoverTitle>
                          <PopoverClose aria-label={`Close ${grp.field} facet popover`}>
                            <IconClose size={11} />
                          </PopoverClose>
                        </div>
                        <PopoverDescription>
                          {grp.totalCardinality} unique values across {displayedRows.length} rows
                        </PopoverDescription>
                        <div className="sbx-col-manager-list">
                          {grp.allValues.slice(0, 12).map((item) => {
                            const pct =
                              displayedRows.length > 0
                                ? Math.round((item.count / displayedRows.length) * 100)
                                : 0;
                            return (
                              <div
                                key={item.val}
                                style={{
                                  display: 'grid',
                                  gap: 4,
                                  padding: '5px 7px',
                                  borderRadius: 5,
                                  background: 'var(--bg-canvas)',
                                  border: '1px solid var(--border-hairline)',
                                }}
                              >
                                <div
                                  className="mono"
                                  style={{
                                    display: 'flex',
                                    justifyContent: 'space-between',
                                    gap: 6,
                                    fontSize: 11,
                                  }}
                                >
                                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                    {item.val}
                                  </span>
                                  <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                                    {item.count} ({pct}%)
                                  </span>
                                </div>
                                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() => handleApplyFilter(grp.field, item.val, 'eq')}
                                  >
                                    = Include
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() => handleApplyFilter(grp.field, item.val, 'neq')}
                                  >
                                    != Exclude
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() =>
                                      handleApplyFilter(grp.field, item.val, 'contains')
                                    }
                                  >
                                    contains
                                  </button>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </PopoverContent>
                    </Popover>
                  </div>
                  {grp.values.map((item) => {
                    const itemKey = `${grp.field}::${item.val}`;
                    const pct =
                      displayedRows.length > 0
                        ? ((item.count / displayedRows.length) * 100).toFixed(1)
                        : '0.0';
                    const rovingProps = facetRoving.getItemProps<HTMLButtonElement>(itemKey, {
                      props: {
                        className: 'sbx-facet-btn',
                        onClick: () => handleApplyFilter(grp.field, item.val, 'eq'),
                      },
                    });
                    return (
                      <HoverCard
                        key={item.val}
                        delay={400}
                        closeDelay={120}
                        container={resolvedContainer}
                      >
                        <HoverCardTrigger
                          render={
                            <button type="button" {...rovingProps}>
                              <span
                                className="mono"
                                style={{
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                  minWidth: 0,
                                  flex: 1,
                                  textAlign: 'left',
                                }}
                              >
                                {item.val}
                              </span>
                              <span
                                className="mono"
                                style={{ color: 'var(--text-muted)', flexShrink: 0 }}
                              >
                                {item.count}
                              </span>
                            </button>
                          }
                        />
                        <HoverCardContent
                          side="right"
                          align="start"
                          container={resolvedContainer}
                        >
                          <HoverCardArrow />
                          <div className="sbx-ui-card-meta">
                            <div className="sbx-ui-card-title mono">
                              {grp.field} = {item.val}
                            </div>
                            <div className="sbx-ui-card-row">
                              <span>Occurrences</span>
                              <span className="mono">
                                {item.count} ({pct}%)
                              </span>
                            </div>
                            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs sbx-btn-primary"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleApplyFilter(grp.field, item.val, 'eq');
                                }}
                              >
                                == Include
                              </button>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleApplyFilter(grp.field, item.val, 'neq');
                                }}
                              >
                                != Exclude
                              </button>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleApplyFilter(grp.field, item.val, 'contains');
                                }}
                              >
                                contains
                              </button>
                            </div>
                          </div>
                        </HoverCardContent>
                      </HoverCard>
                    );
                  })}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Results Table & Resizable Row Inspector (stable parent keeps table mounted) */}
        <div style={{ display: 'grid', gap: 12, minWidth: 0 }}>
          <Resizable
            autoSaveId="siembox:explorer-inspector-split"
            orientation={isCompactSplit ? 'vertical' : 'horizontal'}
            className="sbx-explorer-resizable"
          >
            <ResizablePanel id="explorer-table" defaultSize={60} minSize={35}>
              {renderTablePanel()}
            </ResizablePanel>
            {selectedRow && (
              <>
                <ResizableHandle aria-label="Resize results table and record inspector" />
                <ResizablePanel id="explorer-inspector" defaultSize={40} minSize={28}>
                  {renderInspectorPanel()}
                </ResizablePanel>
              </>
            )}
          </Resizable>
        </div>
      </div>

      {/* Shared Row Context & Action Menu (@ui-sdk/react/menu) */}
      <Menu
        controller={rowMenu}
        container={resolvedContainer}
        onAction={(action) => {
          const payload = rowMenu.getPayload();
          if (!payload) return;
          const { row, idx } = payload;
          const rKey = rowKeys[idx] ?? String(idx);

          if (action === 'inspect') {
            selectResultRow(idx);
          } else if (action === 'copy-json') {
            const raw = JSON.stringify(row, null, 2);
            if (navigator.clipboard?.writeText) void navigator.clipboard.writeText(raw);
            toast.success('Copied record JSON');
          } else if (action === 'toggle-select') {
            selection.toggle(rKey);
          } else if (action === 'include-service' && typeof row.service === 'string') {
            handleApplyFilter('service', row.service, 'eq');
          } else if (action === 'exclude-service' && typeof row.service === 'string') {
            handleApplyFilter('service', row.service, 'neq');
          } else if (action === 'include-severity' && typeof row.severity === 'string') {
            handleApplyFilter('severity', row.severity, 'eq');
          } else if (action === 'jump-trace' && typeof row.trace_id === 'string') {
            onJumpToTrace(
              row.trace_id,
              typeof row.span_id === 'string' ? row.span_id : undefined,
            );
          }
        }}
      >
        <MenuContent<RowMenuPayload> align="end" container={resolvedContainer}>
          {(state) => {
            const payload = state.payload;
            const row = payload?.row;
            const idx = payload?.idx ?? 0;
            const rKey = rowKeys[idx] ?? String(idx);
            const isSel = selection.isSelected(rKey);
            const svc = row && typeof row.service === 'string' ? row.service : null;
            const sev = row && typeof row.severity === 'string' ? row.severity : null;
            const traceId = row && typeof row.trace_id === 'string' ? row.trace_id : null;
            return (
              <>
                <MenuGroup>
                  <MenuGroupLabel>Row #{idx + 1}</MenuGroupLabel>
                  <MenuItem value="inspect" stopPropagation>
                    Inspect Record <MenuShortcut>Enter</MenuShortcut>
                  </MenuItem>
                  <MenuItem value="copy-json" stopPropagation>
                    Copy JSON
                  </MenuItem>
                  <MenuItem value="toggle-select" stopPropagation>
                    {isSel ? (
                      <>
                        <IconCheck size={11} /> Deselect Row
                      </>
                    ) : (
                      'Select Row'
                    )}
                  </MenuItem>
                </MenuGroup>
                {(svc || sev || traceId) && <MenuSeparator />}
                {(svc || sev) && (
                  <MenuGroup>
                    <MenuGroupLabel>Filter SiQL</MenuGroupLabel>
                    {svc && (
                      <MenuItem value="include-service" stopPropagation>
                        Include service == "{svc}"
                      </MenuItem>
                    )}
                    {svc && (
                      <MenuItem value="exclude-service" stopPropagation>
                        Exclude service != "{svc}"
                      </MenuItem>
                    )}
                    {sev && (
                      <MenuItem value="include-severity" stopPropagation>
                        Include severity == "{sev}"
                      </MenuItem>
                    )}
                  </MenuGroup>
                )}
                {traceId && (
                  <>
                    <MenuSeparator />
                    <MenuItem value="jump-trace" stopPropagation>
                      Pivot to Trace ({traceId.slice(0, 8)}…)
                    </MenuItem>
                  </>
                )}
              </>
            );
          }}
        </MenuContent>
      </Menu>
    </div>
  );
}

function AttributeChip({
  field,
  value,
  occurrences,
  totalRows,
  container,
  onInclude,
  onExclude,
  onContains,
  onJumpToTrace,
}: {
  field: string;
  value: string;
  occurrences: number;
  totalRows: number;
  container?: Element | DocumentFragment | null;
  onInclude: () => void;
  onExclude: () => void;
  onContains: () => void;
  onJumpToTrace?: () => void;
}): React.ReactElement {
  const pct = totalRows > 0 ? ((occurrences / totalRows) * 100).toFixed(1) : '0.0';
  const pivotTarget =
    field === 'service' || field === 'host'
      ? { label: 'Open Posture', href: `/posture?asset=${encodeURIComponent(`${field}:${value}`)}` }
      : field === 'cve'
      ? { label: 'Open Scans', href: `/scans?q=${encodeURIComponent(value)}` }
      : null;

  return (
    <div className="sbx-explorer-attr-chip">
      <HoverCard delay={350} closeDelay={120} container={container}>
        <HoverCardTrigger
          aria-label={`${field}=${value} — Inspect attribute`}
          render={
            <button
              type="button"
              className="mono sbx-explorer-attr-chip-text"
              aria-label={`${field}=${value} — Inspect attribute`}
            >
              {`${field}=${value}`}
            </button>
          }
        />
        <HoverCardContent side="top" align="start" container={container}>
          <HoverCardArrow />
          <div className="sbx-ui-card-meta">
            <div className="sbx-ui-card-title mono">{field}</div>
            <div className="sbx-ui-card-row">
              <span>Value</span>
              <span className="mono" style={{ maxWidth: 180, overflowWrap: 'anywhere' }}>
                {value}
              </span>
            </div>
            <div className="sbx-ui-card-row">
              <span>Match density</span>
              <span className="mono">
                {occurrences}/{totalRows} ({pct}%)
              </span>
            </div>
            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onInclude}>
                == Include
              </button>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onExclude}>
                != Exclude
              </button>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onContains}>
                contains
              </button>
              {onJumpToTrace && (
                <button type="button" className="sbx-btn sbx-btn-xs" onClick={onJumpToTrace}>
                  Open Trace
                </button>
              )}
              {pivotTarget && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    window.history.pushState(null, '', pivotTarget.href);
                    window.dispatchEvent(new PopStateEvent('popstate'));
                  }}
                >
                  {pivotTarget.label}
                </button>
              )}
            </div>
          </div>
        </HoverCardContent>
      </HoverCard>
      <div className="sbx-explorer-attr-chip-actions">
        <Tooltip content={`Include ${field} == "${value}"`}>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label={`+ Filter — Add ${field} to SiQL filter`}
            onClick={onInclude}
          >
            + Filter
          </button>
        </Tooltip>
        <Tooltip content={`Exclude ${field} != "${value}"`}>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label={`Exclude ${field} in SiQL filter`}
            onClick={onExclude}
          >
            <span aria-hidden="true">− </span>Exclude
          </button>
        </Tooltip>
      </div>
    </div>
  );
}
