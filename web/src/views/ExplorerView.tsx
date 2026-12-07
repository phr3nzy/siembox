import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { collectObservedSchema } from '@siembox/ui/dom';
import {
  IconCheck,
  IconPlay,
  Menu,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuSeparator,
  MenuShortcut,
  Select,
  createMenuController,
  toast,
  useReorder,
  useSelection,
  useVirtualList,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import type { SiemboxApiClient } from '../api/client';
import { recordAgentTelemetry, updateConsoleAgentContext } from '../agent/consoleAgent';
import {
  ViewHeader,
  useCopyFeedback,
  useTimeRange,
  type TimeRangePreset,
} from '../components/shared';
import type { QueryResult, SignalType } from '../types';
import { appendSiqlFilter } from '../utils/format';
import { ExplorerFacets, type FacetGroup } from './explorer/ExplorerFacets';
import { ExplorerHistogram } from './explorer/ExplorerHistogram';
import { ExplorerInspector } from './explorer/ExplorerInspector';
import { ExplorerQueryBar } from './explorer/ExplorerQueryBar';
import { ExplorerResultsTable } from './explorer/ExplorerResultsTable';
import {
  DEFAULT_SIQL_QUERY,
  TIME_WINDOWS,
  appendSiqlContainsFilter,
  compareValues,
  getStableRowKey,
  type HistogramBin,
  type RowMenuPayload,
} from './explorer/explorerUtils';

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
  const timeCtx = useTimeRange();
  const prevCtxRangeRef = useRef(timeCtx.range);
  const { isCopied, copy } = useCopyFeedback();

  const [query, setQuery] = useState(initialQuery ?? DEFAULT_SIQL_QUERY);
  const [timeWindow, setTimeWindow] = useState(initialRange);
  const [limit, setLimit] = useState(initialLimit);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedRowIdx, setSelectedRowIdx] = useState<number | null>(null);

  const [brushStartBin, setBrushStartBin] = useState<number | null>(null);
  const [brushEndBin, setBrushEndBin] = useState<number | null>(null);
  const [isDraggingBrush, setIsDraggingBrush] = useState(false);

  const [tailActive, setTailActive] = useState(initialTail);
  const [tailPaused, setTailPaused] = useState(false);
  const [tailConnected, setTailConnected] = useState(false);
  const [tailSignal, setTailSignal] = useState<SignalType>(initialTailSignal);
  const [tailFilter, setTailFilter] = useState(initialTailFilter);
  const [tailRows, setTailRows] = useState<Array<Record<string, unknown>>>([]);
  const tailPausedRef = useRef(false);
  tailPausedRef.current = tailPaused;

  const [facetSearch, setFacetSearch] = useState('');
  const [sortState, setSortState] = useState<{
    key: string | null;
    direction: DataGridSortDirection;
  }>({ key: null, direction: 'none' });
  const [columnOrder, setColumnOrder] = useState<string[]>([]);
  const [hiddenColumns, setHiddenColumns] = useState<Set<string>>(() => new Set());

  const [rowMenu] = useState(() => createMenuController<RowMenuPayload>());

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
      opts?: { range?: string; rowLimit?: number; syncUrl?: boolean }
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
          { signal: ctrl.signal }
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
    [api, query, timeWindow, limit, onSyncRoute]
  );

  // Sync URL query, range, limit, and tail mode on mount & route changes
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

  // Sync when global TimeRangeContext changes after mount
  const runQueryRef = useRef(runQuery);
  runQueryRef.current = runQuery;

  useEffect(() => {
    if (prevCtxRangeRef.current === timeCtx.range) return;
    prevCtxRangeRef.current = timeCtx.range;
    if (appliedQueryRef.current?.range === timeCtx.range && timeWindow === timeCtx.range) {
      return;
    }
    setTimeWindow(timeCtx.range);
    if (!tailActive) {
      void runQueryRef.current(undefined, { range: timeCtx.range, syncUrl: true });
    } else {
      onSyncRoute?.({ range: timeCtx.range, replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [timeCtx.range]);

  useEffect(() => {
    return () => {
      queryAbortRef.current?.abort();
    };
  }, []);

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
    [tailActive, tailRows, result]
  );
  const isInitialLoading = !tailActive && loading && result === null;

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

  const sortedRows = useMemo(() => {
    if (!sortState.key || sortState.direction === 'none') {
      return displayedRows;
    }
    const key = sortState.key;
    const dir = sortState.direction === 'ascending' ? 1 : -1;
    return [...displayedRows].sort((a, b) => compareValues(a[key], b[key]) * dir);
  }, [displayedRows, sortState]);

  const facets = useMemo(() => {
    const fields = ['severity', 'service', 'host', 'status_code', 'scanner', 'category', 'repo'];
    const needle = facetSearch.trim().toLowerCase();
    const groups: FacetGroup[] = [];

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
              (item) => item.val.toLowerCase().includes(needle) || f.toLowerCase().includes(needle)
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
            (item) => item.val.toLowerCase().includes(needle) || 'attrs.src_ip'.includes(needle)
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
    [query, tailActive, runQuery]
  );

  const selectedRow =
    selectedRowIdx !== null && sortedRows[selectedRowIdx] ? sortedRows[selectedRowIdx] : null;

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

  const rowKeys = useMemo(
    () => sortedRows.map((row, idx) => getStableRowKey(row, idx)),
    [sortedRows]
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
              virtualItems[virtualItems.length - 1].size)
        )
      : 0;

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

  const selectedRowsData = useMemo(
    () =>
      selection.selected
        .map((k) => {
          const idx = rowKeyToIndex.get(k);
          return idx !== undefined ? sortedRows[idx] : undefined;
        })
        .filter((r): r is Record<string, unknown> => r !== undefined),
    [selection.selected, rowKeyToIndex, sortedRows]
  );

  const commonSelectedService = useMemo(() => {
    if (selectedRowsData.length === 0) return null;
    const svcs = new Set(
      selectedRowsData.map((r) => (typeof r.service === 'string' ? r.service : '')).filter(Boolean)
    );
    return svcs.size === 1 ? Array.from(svcs)[0] : null;
  }, [selectedRowsData]);

  const handleBulkCopyJson = () => {
    const raw = JSON.stringify(selectedRowsData, null, 2);
    void copy(raw, 'bulk-json');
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
      void copy(ndjson, 'bulk-ndjson');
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
    [sortedRows]
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
      <ViewHeader
        title="Explorer"
        refreshing={loading && result !== null && !tailActive}
        refreshingLabel="Querying"
        actions={
          <>
            <Select
              ariaLabel="Time Range"
              value={timeWindow}
              align="right"
              options={TIME_WINDOWS.map((w) => ({ value: w.id, label: w.label }))}
              onChange={(val) => {
                setTimeWindow(val);
                timeCtx.setRange(val as TimeRangePreset);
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
          </>
        }
      />

      <ExplorerQueryBar
        tailActive={tailActive}
        tailConnected={tailConnected}
        tailSignal={tailSignal}
        tailFilter={tailFilter}
        tailPaused={tailPaused}
        tailRowCount={tailRows.length}
        query={query}
        loading={loading}
        isInitialLoading={isInitialLoading}
        result={result}
        displayedCount={displayedRows.length}
        observedFields={observedSchema.fields}
        observedValues={observedSchema.values}
        onQueryChange={setQuery}
        onRunQuery={(override) => void runQuery(override, { syncUrl: true })}
        onSelectPreset={(presetQuery) => {
          setTailActive(false);
          setQuery(presetQuery);
          void runQuery(presetQuery, { syncUrl: true });
        }}
        onTailSignalChange={(val) => {
          setTailSignal(val);
          onSyncRoute?.({ tail: true, tailSignal: val, replace: true });
        }}
        onTailFilterChange={(val) => {
          setTailFilter(val);
          onSyncRoute?.({ tail: true, tailFilter: val, replace: true });
        }}
        onToggleTailPause={() => setTailPaused((p) => !p)}
        onClearTail={() => setTailRows([])}
      />

      {error && (
        <div className="sbx-toast" role="alert">
          {error}
        </div>
      )}

      <ExplorerHistogram
        isInitialLoading={isInitialLoading}
        loading={loading}
        hasResult={result !== null}
        histogram={histogram}
        brushStartBin={brushStartBin}
        brushEndBin={brushEndBin}
        isDraggingBrush={isDraggingBrush}
        onBrushStart={(idx) => {
          setBrushStartBin(idx);
          setBrushEndBin(idx);
          setIsDraggingBrush(true);
        }}
        onBrushDrag={(idx) => setBrushEndBin(idx)}
        onBrushEnd={() => setIsDraggingBrush(false)}
        onResetBrush={() => {
          setBrushStartBin(null);
          setBrushEndBin(null);
        }}
        onSetBrushRange={(s, e) => {
          setBrushStartBin(s);
          setBrushEndBin(e);
        }}
        onFilterBinErrors={() => handleApplyFilter('severity', 'ERROR', 'eq')}
        resolvedContainer={resolvedContainer}
      />

      <div className="sbx-explorer-grid">
        <ExplorerFacets
          facets={facets}
          facetSearch={facetSearch}
          onFacetSearchChange={setFacetSearch}
          displayedRowCount={displayedRows.length}
          isInitialLoading={isInitialLoading}
          loading={loading}
          hasResult={result !== null}
          timeWindow={timeWindow}
          query={query}
          onApplyFilter={handleApplyFilter}
          onResetToAllLogs={() => {
            setQuery(DEFAULT_SIQL_QUERY);
            setTimeWindow('all');
            void runQuery(DEFAULT_SIQL_QUERY, { range: 'all', syncUrl: true });
          }}
          resolvedContainer={resolvedContainer}
        />

        <div style={{ minWidth: 0 }}>
          <ExplorerResultsTable
            tailActive={tailActive}
            tailPaused={tailPaused}
            tailSignal={tailSignal}
            tailRows={tailRows}
            loading={loading}
            isInitialLoading={isInitialLoading}
            hasResult={result !== null}
            sortedRows={sortedRows}
            rowKeys={rowKeys}
            columns={columns}
            orderedColumns={orderedColumns}
            hiddenColumns={hiddenColumns}
            selectedRowIdx={selectedRowIdx}
            sortState={sortState}
            selectionSelected={selection.selected}
            isRowSelected={(k) => selection.isSelected(k)}
            commonSelectedService={commonSelectedService}
            timeWindow={timeWindow}
            query={query}
            isCopiedJson={isCopied('bulk-json')}
            virtualList={virtualList}
            virtualItems={virtualItems}
            topSpacerHeight={topSpacerHeight}
            bottomSpacerHeight={bottomSpacerHeight}
            columnReorder={columnReorder}
            rowMenu={rowMenu}
            resolvedContainer={resolvedContainer}
            onSortChange={(next) => {
              setSortState(next);
              recordAgentTelemetry({
                kind: 'action',
                name: 'explorer_sort',
                detail: { column: next.key, direction: next.direction },
              });
            }}
            onToggleSortColumn={toggleSortColumn}
            onSelectResultRow={selectResultRow}
            onSelectionChange={(next) => selection.setSelected(next)}
            onToggleAllSelection={() => selection.toggleAll()}
            onToggleRowSelection={(rKey, ev, shiftKey) => {
              if (shiftKey) {
                selection.extend(rKey, { event: ev });
              } else {
                selection.toggle(rKey, ev);
              }
            }}
            onClearSelection={() => selection.setSelected([])}
            onBulkCopyJson={handleBulkCopyJson}
            onBulkExportNdjson={handleBulkExportNdjson}
            onToggleColumnVisibility={(col) => {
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
            onResetColumns={() => {
              setColumnOrder(baseColumns);
              setHiddenColumns(new Set());
            }}
            onApplyFilter={handleApplyFilter}
            onJumpToTrace={onJumpToTrace}
            onClearFiltersQuery={() => {
              setQuery(DEFAULT_SIQL_QUERY);
              void runQuery(DEFAULT_SIQL_QUERY, { range: 'all', syncUrl: true });
            }}
            onWidenRange={() => {
              setTimeWindow('all');
              void runQuery(query, { range: 'all', syncUrl: true });
            }}
          />
        </div>
      </div>

      <ExplorerInspector
        selectedRow={selectedRow}
        selectedRowIdx={selectedRowIdx}
        sortedRows={sortedRows}
        displayedCount={displayedRows.length}
        attrOccurrenceMap={attrOccurrenceMap}
        resolvedContainer={resolvedContainer}
        onClose={() => setSelectedRowIdx(null)}
        onSelectRow={selectResultRow}
        onApplyFilter={handleApplyFilter}
        onJumpToTrace={onJumpToTrace}
      />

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
            void copy(JSON.stringify(row, null, 2), `row-${idx}`);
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
              typeof row.span_id === 'string' ? row.span_id : undefined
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
