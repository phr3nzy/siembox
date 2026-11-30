import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type { QueryResult, SignalType } from '../types';
import {
  appendSiqlFilter,
  formatNsTimestamp,
  formatNumber,
  formatShortTime,
  severityRank,
} from '../utils/format';
import { highlightCode } from '../utils/highlight';
import { collectObservedSchema } from '../utils/siql';
import { useContainerWidth } from '../utils/useContainerWidth';
import { toast } from '../components/ToastHost';
import { IconClose, IconCopy, IconPause, IconPlay } from '../components/Icons';
import { Select } from '../components/Select';
import { SiqlEditor } from '../components/SiqlEditor';
import { Tooltip } from '../components/Tooltip';
import {
  ChartSkeleton,
  SectionSpinner,
  SkeletonBar,
  TableSkeleton,
} from '../components/Skeleton';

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

const DEFAULT_SIQL_QUERY = 'logs | where severity == "ERROR" | sort by timestamp desc | limit 200';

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

  // Histogram brush & hover state
  const [brushStartBin, setBrushStartBin] = useState<number | null>(null);
  const [brushEndBin, setBrushEndBin] = useState<number | null>(null);
  const [isDraggingBrush, setIsDraggingBrush] = useState(false);
  const [hoverBinIdx, setHoverBinIdx] = useState<number | null>(null);
  const histWrapRef = useRef<HTMLDivElement>(null);
  const histWidth = useContainerWidth(histWrapRef, 720);

  useEffect(() => {
    if (!isDraggingBrush) return;
    const stop = () => setIsDraggingBrush(false);
    window.addEventListener('pointerup', stop);
    return () => window.removeEventListener('pointerup', stop);
  }, [isDraggingBrush]);

  // Live WebSocket tail state
  const [tailActive, setTailActive] = useState(initialTail);
  const [tailPaused, setTailPaused] = useState(false);
  const [tailConnected, setTailConnected] = useState(false);
  const [tailSignal, setTailSignal] = useState<SignalType>(initialTailSignal);
  const [tailFilter, setTailFilter] = useState(initialTailFilter);
  const [tailRows, setTailRows] = useState<Array<Record<string, unknown>>>([]);
  const tailPausedRef = useRef(false);
  tailPausedRef.current = tailPaused;

  const queryGenRef = useRef(0);
  const queryAbortRef = useRef<AbortController | null>(null);
  const appliedQueryRef = useRef<{ query: string; range: string; limit: number } | null>(null);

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
        setTailRows((prev) => [frame.record, ...prev].slice(0, 400));
      },
    });
    return () => {
      closeSocket();
      setTailConnected(false);
    };
  }, [api, tailActive, tailSignal, tailFilter]);

  const rawRows = tailActive ? tailRows : result?.rows ?? [];
  const isInitialLoading = !tailActive && loading && result === null;

  // Compute 24-bin SVG Event Volume Histogram
  const histogram = useMemo(() => {
    const timestamps = rawRows
      .map((r) => Number(r.timestamp ?? 0))
      .filter((ts) => ts > 0);
    if (timestamps.length === 0) {
      return { bins: [], minTs: 0, maxTs: 0, step: 0, maxCount: 1 };
    }
    const minTs = Math.min(...timestamps);
    const maxTs = Math.max(...timestamps);
    const span = Math.max(maxTs - minTs, 1_000_000_000);
    const binCount = 24;
    const step = span / binCount;
    const bins = Array.from({ length: binCount }, (_, idx) => ({
      idx,
      startTs: minTs + idx * step,
      endTs: minTs + (idx + 1) * step,
      total: 0,
      errors: 0,
    }));

    for (const row of rawRows) {
      const ts = Number(row.timestamp ?? 0);
      if (ts <= 0) continue;
      const bIdx = Math.min(binCount - 1, Math.max(0, Math.floor((ts - minTs) / step)));
      bins[bIdx].total += 1;
      const sev = String(row.severity ?? row.status_code ?? '').toLowerCase();
      if (sev === 'error' || sev === 'critical' || sev === 'high') {
        bins[bIdx].errors += 1;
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

  // Dynamic Facet Counts from rows
  const facets = useMemo(() => {
    const fields = ['severity', 'service', 'host', 'status_code', 'scanner', 'category', 'repo'];
    const groups: Array<{ field: string; values: Array<{ val: string; count: number }> }> = [];

    for (const f of fields) {
      const counts = new Map<string, number>();
      for (const r of displayedRows) {
        const v = r[f];
        if (typeof v === 'string' && v) {
          counts.set(v, (counts.get(v) ?? 0) + 1);
        }
      }
      if (counts.size > 0) {
        groups.push({
          field: f,
          values: Array.from(counts.entries())
            .map(([val, count]) => ({ val, count }))
            .sort((a, b) => b.count - a.count)
            .slice(0, 6),
        });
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
      groups.push({
        field: 'attrs.src_ip',
        values: Array.from(ipCounts.entries())
          .map(([val, count]) => ({ val, count }))
          .sort((a, b) => b.count - a.count)
          .slice(0, 5),
      });
    }

    return groups;
  }, [displayedRows]);

  const handleApplyFilter = (field: string, value: string, negate = false) => {
    const next = appendSiqlFilter(query, field, value, negate);
    setQuery(next);
    if (!tailActive) {
      void runQuery(next, { syncUrl: true });
    }
  };

  const selectedRow =
    selectedRowIdx !== null && displayedRows[selectedRowIdx]
      ? displayedRows[selectedRowIdx]
      : null;

  const observedSchema = useMemo(
    () => collectObservedSchema(displayedRows),
    [displayedRows]
  );

  const columns = useMemo(() => {
    if (result?.columns && result.columns.length > 0 && !tailActive) {
      return result.columns.filter((c) => c !== 'attrs');
    }
    if (tailActive && tailSignal === 'findings') {
      return ['timestamp', 'severity', 'scanner', 'category', 'service', 'rule_id', 'title'];
    }
    return ['timestamp', 'severity', 'service', 'host', 'trace_id', 'body'];
  }, [result, tailActive, tailSignal]);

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
            <span className="sbx-panel-title">SiQL explorer</span>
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

        <div className="sbx-panel-body" style={{ display: 'grid', gap: 9 }}>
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
                <button
                  type="button"
                  className="sbx-btn sbx-btn-primary"
                  style={{ minHeight: 34 }}
                  onClick={() => void runQuery(undefined, { syncUrl: true })}
                  disabled={loading}
                >
                  <IconPlay size={13} /> {loading ? 'Executing…' : 'Run Query'}
                </button>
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
              <span className="sbx-badge sbx-badge-ok">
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
                padding: '6px 10px',
                borderRadius: 5,
                background: 'var(--bg-canvas)',
                border: '1px solid var(--border-hairline)',
                fontSize: 11.5,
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
                  <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
                    <span>
                      Latency:{' '}
                      <strong style={{ color: 'var(--accent-cyan)' }}>
                        {result.stats.duration_ms.toFixed(1)} ms
                      </strong>
                    </span>
                    <span>
                      Rows scanned: <strong>{formatNumber(result.stats.rows_scanned, 0)}</strong> (
                      {formatNumber(result.stats.hot_rows_scanned, 0)} HotRing)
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

      {error && <div className="sbx-toast" role="alert">{error}</div>}

      {/* Interactive SVG Event-Volume Histogram (reserves stable height during initial query) */}
      {(isInitialLoading || histogram.bins.length > 0) && (
        <div
          className="sbx-panel sbx-section-dim"
          data-refreshing={loading && result !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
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
          <div
            ref={histWrapRef}
            className="sbx-panel-body"
            style={{ padding: '10px 14px' }}
            onPointerUp={() => setIsDraggingBrush(false)}
            onMouseLeave={() => setHoverBinIdx(null)}
          >
            {isInitialLoading ? (
              <ChartSkeleton height={86} variant="bars" />
            ) : (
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
                    (b.total / histogram.maxCount) * 62
                  );
                  const errH = b.total > 0 ? (b.errors / histogram.maxCount) * 62 : 0;
                  const inBrush =
                    brushStartBin !== null &&
                    brushEndBin !== null &&
                    b.idx >= Math.min(brushStartBin, brushEndBin) &&
                    b.idx <= Math.max(brushStartBin, brushEndBin);
                  const isHovered = hoverBinIdx === b.idx;

                  return (
                    <g
                      key={b.idx}
                      style={{ cursor: 'crosshair' }}
                      onPointerDown={() => {
                        setBrushStartBin(b.idx);
                        setBrushEndBin(b.idx);
                        setIsDraggingBrush(true);
                      }}
                      onPointerEnter={() => {
                        setHoverBinIdx(b.idx);
                        if (isDraggingBrush) setBrushEndBin(b.idx);
                      }}
                    >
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
            )}
          </div>
        </div>
      )}

      {/* Facet Sidebar + Results Table + Row Inspector */}
      <div className="sbx-explorer-grid">
        <div
          className="sbx-panel sbx-facets-panel sbx-section-dim"
          data-refreshing={loading && result !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">Field facets</span>
          </div>
          <div className="sbx-panel-body sbx-facets-body" style={{ minHeight: 180 }}>
            {isInitialLoading ? (
              Array.from({ length: 3 }, (_, gIdx) => (
                <div key={gIdx} style={{ display: 'grid', gap: 5 }}>
                  <SkeletonBar width={74} height={11} />
                  <SkeletonBar width="100%" height={24} radius={5} />
                  <SkeletonBar width="100%" height={24} radius={5} />
                </div>
              ))
            ) : facets.length === 0 ? (
              <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                No facetable fields in current result set.
              </div>
            ) : (
              facets.map((grp) => (
                <div key={grp.field} style={{ display: 'grid', gap: 4 }}>
                  <div
                    className="mono"
                    style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)' }}
                  >
                    {grp.field}
                  </div>
                  {grp.values.map((item) => (
                    <button
                      key={item.val}
                      type="button"
                      className="sbx-facet-btn"
                      onClick={() => handleApplyFilter(grp.field, item.val)}
                    >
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
                      <span className="mono" style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                        {item.count}
                      </span>
                    </button>
                  ))}
                </div>
              ))
            )}
          </div>
        </div>

        <div style={{ display: 'grid', gap: 12, minWidth: 0 }}>
          <div
            className="sbx-panel sbx-section-dim"
            data-refreshing={loading && result !== null ? 'true' : 'false'}
          >
            <div className="sbx-table-wrap sbx-table-scroll" style={{ minHeight: 220 }}>
              <table className="sbx-table">
                <thead>
                  <tr>
                    {columns.map((col) => (
                      <th key={col}>{col}</th>
                    ))}
                  </tr>
                </thead>
                <tbody
                  onClick={(e) => {
                    if (window.getSelection()?.toString()) return;
                    const target = e.target as HTMLElement | null;
                    if (!target || target.closest('button, a, input, select')) return;
                    const rowEl = target.closest('tr[data-row-idx]') as HTMLElement | null;
                    if (!rowEl) return;
                    const idx = Number(rowEl.dataset.rowIdx);
                    if (!Number.isNaN(idx)) {
                      setSelectedRowIdx((prev) => (prev === idx ? null : idx));
                    }
                  }}
                >
                  {isInitialLoading ? (
                    <TableSkeleton columns={columns.length} rows={6} />
                  ) : displayedRows.length === 0 ? (
                    <tr>
                      <td
                        colSpan={columns.length}
                        style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}
                      >
                        No telemetry events matched query.
                      </td>
                    </tr>
                  ) : (
                    displayedRows.map((row, rIdx) => {
                      const primaryCol = columns.includes('body')
                        ? 'body'
                        : columns.includes('title')
                        ? 'title'
                        : columns[0];
                      const handleRowKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
                        if (e.key === 'ArrowDown' && rIdx + 1 < displayedRows.length) {
                          e.preventDefault();
                          setSelectedRowIdx(rIdx + 1);
                          const nextTr = e.currentTarget.closest('tr')?.nextElementSibling;
                          (nextTr?.querySelector('.sbx-row-trigger-btn') as HTMLElement | null)?.focus();
                        } else if (e.key === 'ArrowUp' && rIdx > 0) {
                          e.preventDefault();
                          setSelectedRowIdx(rIdx - 1);
                          const prevTr = e.currentTarget.closest('tr')?.previousElementSibling;
                          (prevTr?.querySelector('.sbx-row-trigger-btn') as HTMLElement | null)?.focus();
                        }
                      };
                      return (
                        <tr
                          key={rIdx}
                          data-row-idx={rIdx}
                          className={`clickable ${selectedRowIdx === rIdx ? 'selected' : ''}`}
                        >
                          {columns.map((col) => {
                            const val = row[col];
                            if (col === 'timestamp') {
                              const tsVal = val ?? row.last_seen_ts;
                              const formatted = formatNsTimestamp(Number(tsVal));
                              return (
                                <td
                                  key={col}
                                  className="mono"
                                  style={{ whiteSpace: 'nowrap', fontSize: 11.5 }}
                                >
                                  {col === primaryCol ? (
                                    <button
                                      type="button"
                                      className="sbx-row-trigger-btn mono"
                                      aria-expanded={selectedRowIdx === rIdx}
                                      onClick={() =>
                                        setSelectedRowIdx((prev) => (prev === rIdx ? null : rIdx))
                                      }
                                      onKeyDown={handleRowKeyDown}
                                    >
                                      {formatted}
                                    </button>
                                  ) : (
                                    formatted
                                  )}
                                </td>
                              );
                            }
                            if (col === 'severity' || col === 'status_code') {
                              const s = String(val ?? '');
                              return (
                                <td key={col}>
                                  <span className={`sbx-badge sbx-badge-${severityRank(s)}`}>
                                    {s || 'INFO'}
                                  </span>
                                </td>
                              );
                            }
                            if (col === 'trace_id' && typeof val === 'string' && val) {
                              const rowSpanId =
                                typeof row.span_id === 'string' && row.span_id
                                  ? row.span_id
                                  : undefined;
                              return (
                                <td key={col} className="mono">
                                  <button
                                    type="button"
                                    className="sbx-link-btn"
                                    aria-label={`Open trace ${val}`}
                                    onClick={() => onJumpToTrace(val, rowSpanId)}
                                  >
                                    {val.slice(0, 12)}…
                                  </button>
                                </td>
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
                                <td key={col} className="mono">
                                  <button
                                    type="button"
                                    className="sbx-link-btn"
                                    aria-label={`Open span ${val}`}
                                    onClick={() => onJumpToTrace(String(row.trace_id), val)}
                                  >
                                    {val}
                                  </button>
                                </td>
                              );
                            }
                            const textVal =
                              typeof val === 'object' && val !== null
                                ? JSON.stringify(val)
                                : String(val ?? '—');
                            return (
                              <td
                                key={col}
                                className="mono"
                                style={{
                                  maxWidth: col === 'body' ? 460 : 180,
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                }}
                              >
                                {col === primaryCol ? (
                                  <button
                                    type="button"
                                    className="sbx-row-trigger-btn mono"
                                    aria-expanded={selectedRowIdx === rIdx}
                                    title={textVal}
                                    onClick={() =>
                                      setSelectedRowIdx((prev) => (prev === rIdx ? null : rIdx))
                                    }
                                    onKeyDown={handleRowKeyDown}
                                  >
                                    {textVal}
                                  </button>
                                ) : (
                                  textVal
                                )}
                              </td>
                            );
                          })}
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Expandable JSON & Attribute Inspector Drawer */}
          {selectedRow && (() => {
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
            return (
            <div
              key={selectedRowIdx}
              className="sbx-panel sbx-inspector-enter"
              data-testid="explorer-row-drawer"
            >
              <div className="sbx-panel-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="sbx-panel-title">Record inspector</span>
                  {matchedTraceId && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-primary sbx-btn-xs"
                      onClick={() => onJumpToTrace(matchedTraceId, matchedSpanId)}
                    >
                      {matchedSpanId
                        ? `Inspect Span (${matchedSpanId.slice(0, 8)}…)`
                        : `Jump to Trace (${matchedTraceId.slice(0, 8)}…)`}
                    </button>
                  )}
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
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

              <div className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
                <div style={{ display: 'grid', gap: 6 }}>
                  <div style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-muted)' }}>
                    Fields
                  </div>
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fill, minmax(min(250px, 100%), 1fr))',
                      gap: 6,
                    }}
                  >
                    {(
                      [
                        'service',
                        'severity',
                        'host',
                        'trace_id',
                        'span_id',
                        'scanner',
                        'category',
                        'rule_id',
                        'cve',
                        'package',
                        'repo',
                        'branch',
                      ] as const
                    )
                      .filter((k) => selectedRow[k] !== undefined && selectedRow[k] !== '')
                      .map((k) => {
                        const v = String(selectedRow[k]);
                        return (
                          <AttributeChip
                            key={k}
                            field={k}
                            value={v}
                            onInclude={() => handleApplyFilter(k, v, false)}
                            onExclude={() => handleApplyFilter(k, v, true)}
                          />
                        );
                      })}
                    {Object.entries(
                      (selectedRow.attrs as Record<string, unknown> | undefined) ?? {}
                    ).map(([ak, av]) => {
                      const fieldPath = `attrs.${ak}`;
                      const v = String(av);
                      return (
                        <AttributeChip
                          key={fieldPath}
                          field={fieldPath}
                          value={v}
                          onInclude={() => handleApplyFilter(fieldPath, v, false)}
                          onExclude={() => handleApplyFilter(fieldPath, v, true)}
                        />
                      );
                    })}
                  </div>
                </div>

                <div>
                  <div
                    style={{
                      fontSize: 11.5,
                      fontWeight: 500,
                      color: 'var(--text-muted)',
                      marginBottom: 6,
                    }}
                  >
                    Raw JSON
                  </div>
                  <pre
                    className="sbx-pre"
                    dangerouslySetInnerHTML={{
                      __html: highlightCode('json', JSON.stringify(selectedRow, null, 2)),
                    }}
                  />
                </div>
              </div>
            </div>
            );
          })()}
        </div>
      </div>
    </div>
  );
}

function AttributeChip({
  field,
  value,
  onInclude,
  onExclude,
}: {
  field: string;
  value: string;
  onInclude: () => void;
  onExclude: () => void;
}): React.ReactElement {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 6,
        padding: '6px 8px',
        background: 'var(--bg-canvas)',
        border: '1px solid var(--border-hairline)',
        borderRadius: 5,
        minWidth: 0,
      }}
    >
      <div
        className="mono"
        style={{ fontSize: 11, overflow: 'hidden', textOverflow: 'ellipsis', minWidth: 0, flex: '1 1 120px' }}
      >
        <span style={{ color: 'var(--text-muted)' }}>{field}=</span>
        <span style={{ color: 'var(--text-primary)' }}>{value}</span>
      </div>
      <div style={{ display: 'flex', gap: 4, flexShrink: 0 }}>
        <Tooltip content={`Include ${field} == "${value}"`}>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label={`Add ${field} to SiQL filter`}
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
            -
          </button>
        </Tooltip>
      </div>
    </div>
  );
}
