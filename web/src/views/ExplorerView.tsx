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
import { toast } from '../components/ToastHost';
import { IconClose, IconCopy, IconPause, IconPlay } from '../components/Icons';
import { Select } from '../components/Select';
import { SiqlEditor } from '../components/SiqlEditor';
import { Tooltip } from '../components/Tooltip';

interface ExplorerViewProps {
  api: SiemboxApiClient;
  initialQuery?: string;
  onJumpToTrace: (traceId: string) => void;
}

const SIQL_PRESETS: Array<{ label: string; signal: SignalType; query: string }> = [
  {
    label: 'Error Logs',
    signal: 'logs',
    query: 'logs | where severity == "ERROR" | sort by timestamp desc | limit 200',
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

export function ExplorerView({ api, initialQuery, onJumpToTrace }: ExplorerViewProps) {
  const [query, setQuery] = useState(
    initialQuery ?? 'logs | where severity == "ERROR" | sort by timestamp desc | limit 200'
  );
  const [timeWindow, setTimeWindow] = useState('all');
  const [limit, setLimit] = useState(200);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedRowIdx, setSelectedRowIdx] = useState<number | null>(null);

  // Histogram brush & hover state
  const [brushStartBin, setBrushStartBin] = useState<number | null>(null);
  const [brushEndBin, setBrushEndBin] = useState<number | null>(null);
  const [isDraggingBrush, setIsDraggingBrush] = useState(false);
  const [hoverBinIdx, setHoverBinIdx] = useState<number | null>(null);

  useEffect(() => {
    if (!isDraggingBrush) return;
    const stop = () => setIsDraggingBrush(false);
    window.addEventListener('pointerup', stop);
    return () => window.removeEventListener('pointerup', stop);
  }, [isDraggingBrush]);

  // Live WebSocket tail state
  const [tailActive, setTailActive] = useState(false);
  const [tailPaused, setTailPaused] = useState(false);
  const [tailConnected, setTailConnected] = useState(false);
  const [tailSignal, setTailSignal] = useState<SignalType>('logs');
  const [tailFilter, setTailFilter] = useState('');
  const [tailRows, setTailRows] = useState<Array<Record<string, unknown>>>([]);
  const tailPausedRef = useRef(false);
  tailPausedRef.current = tailPaused;

  const runQuery = useCallback(
    async (overrideQuery?: string) => {
      const q = (overrideQuery ?? query).trim();
      if (!q) return;
      setLoading(true);
      setError(null);
      setSelectedRowIdx(null);
      setBrushStartBin(null);
      setBrushEndBin(null);
      try {
        const win = TIME_WINDOWS.find((w) => w.id === timeWindow);
        const nowNs = Date.now() * 1_000_000;
        const startNs = win && win.durationNs > 0 ? nowNs - win.durationNs : 0;
        const endNs = win && win.durationNs > 0 ? nowNs : 0;
        const res = await api.query({
          query: q,
          start_ns: startNs,
          end_ns: endNs,
          limit,
        });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'SiQL query failed');
      } finally {
        setLoading(false);
      }
    },
    [api, query, timeWindow, limit]
  );

  useEffect(() => {
    if (initialQuery) {
      setQuery(initialQuery);
      void runQuery(initialQuery);
    } else {
      void runQuery();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialQuery]);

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

    // Also inspect attrs.src_ip if present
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
      void runQuery(next);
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
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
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
                    void runQuery(p.query);
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Select
              ariaLabel="Time Range"
              value={timeWindow}
              align="right"
              options={TIME_WINDOWS.map((w) => ({ value: w.id, label: w.label }))}
              onChange={(val) => setTimeWindow(val)}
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
              onChange={(val) => setLimit(val)}
            />
            <button
              type="button"
              className={`sbx-btn ${tailActive ? 'sbx-btn-danger' : ''}`}
              onClick={() => setTailActive((v) => !v)}
            >
              <IconPlay size={12} /> {tailActive ? 'Stop Live Tail' : 'Live Tail'}
            </button>
          </div>
        </div>

        <div className="sbx-panel-body" style={{ display: 'grid', gap: 9 }}>
          {!tailActive ? (
            <>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <SiqlEditor
                  ariaLabel="SiQL Query"
                  mode="query"
                  value={query}
                  onChange={setQuery}
                  onSubmit={() => void runQuery()}
                  observedFields={observedSchema.fields}
                  observedValues={observedSchema.values}
                  placeholder='logs | where severity == "ERROR" | limit 200'
                />
                <button
                  type="button"
                  className="sbx-btn sbx-btn-primary"
                  style={{ height: 34 }}
                  onClick={() => void runQuery()}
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
                onChange={(val) => setTailSignal(val)}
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
                onChange={setTailFilter}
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
          {result?.stats && !tailActive && (
            <div
              className="mono"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: 10,
                padding: '6px 10px',
                borderRadius: 5,
                background: 'var(--bg-canvas)',
                border: '1px solid var(--border-hairline)',
                fontSize: 11.5,
                color: 'var(--text-secondary)',
              }}
            >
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
            </div>
          )}
        </div>
      </div>

      {error && <div className="sbx-toast">{error}</div>}

      {/* Interactive SVG Event-Volume Histogram */}
      {histogram.bins.length > 0 && (
        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span className="sbx-panel-title">Event volume</span>
              {hoverBinIdx !== null && histogram.bins[hoverBinIdx] && (
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                  {formatShortTime(histogram.bins[hoverBinIdx].startTs)}{' '}
                  <strong>{histogram.bins[hoverBinIdx].total}</strong> events
                  {histogram.bins[hoverBinIdx].errors > 0 && (
                    <span style={{ color: 'var(--sev-critical)' }}>
                      {' '}({histogram.bins[hoverBinIdx].errors} err)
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
            className="sbx-panel-body"
            style={{ padding: '10px 14px' }}
            onPointerUp={() => setIsDraggingBrush(false)}
            onMouseLeave={() => setHoverBinIdx(null)}
          >
            <svg
              viewBox="0 0 720 86"
              style={{ width: '100%', height: 86, display: 'block', userSelect: 'none' }}
              role="img"
              aria-label="Event volume histogram"
            >
              {histogram.bins.map((b) => {
                const barW = 720 / histogram.bins.length - 4;
                const x = b.idx * (720 / histogram.bins.length) + 2;
                const totalH = Math.max(b.total > 0 ? 4 : 1, (b.total / histogram.maxCount) * 62);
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
              <line x1={0} y1={67} x2={720} y2={67} stroke="var(--border-hairline)" />
              <text x={4} y={81} fill="var(--text-muted)" fontSize={10} fontFamily="var(--font-mono)">
                {formatShortTime(histogram.minTs)}
              </text>
              <text
                x={716}
                y={81}
                textAnchor="end"
                fill="var(--text-muted)"
                fontSize={10}
                fontFamily="var(--font-mono)"
              >
                {formatShortTime(histogram.maxTs)}
              </text>
            </svg>
          </div>
        </div>
      )}

      {/* Facet Sidebar + Results Table + Row Inspector */}
      <div className="sbx-explorer-grid">
        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">Field facets</span>
          </div>
          <div className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
            {facets.length === 0 ? (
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
                          maxWidth: 140,
                        }}
                      >
                        {item.val}
                      </span>
                      <span className="mono" style={{ color: 'var(--text-muted)' }}>
                        {item.count}
                      </span>
                    </button>
                  ))}
                </div>
              ))
            )}
          </div>
        </div>

        <div style={{ display: 'grid', gap: 12 }}>
          <div className="sbx-panel">
            <div className="sbx-table-wrap">
              <table className="sbx-table">
                <thead>
                  <tr>
                    {columns.map((col) => (
                      <th key={col}>{col}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {displayedRows.length === 0 ? (
                    <tr>
                      <td
                        colSpan={columns.length}
                        style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}
                      >
                        No telemetry events matched query
                      </td>
                    </tr>
                  ) : (
                    displayedRows.map((row, rIdx) => (
                      <tr
                        key={rIdx}
                        tabIndex={0}
                        className={`clickable ${selectedRowIdx === rIdx ? 'selected' : ''}`}
                        onClick={() =>
                          setSelectedRowIdx((prev) => (prev === rIdx ? null : rIdx))
                        }
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedRowIdx((prev) => (prev === rIdx ? null : rIdx));
                          } else if (e.key === 'ArrowDown' && rIdx + 1 < displayedRows.length) {
                            e.preventDefault();
                            setSelectedRowIdx(rIdx + 1);
                            (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                          } else if (e.key === 'ArrowUp' && rIdx > 0) {
                            e.preventDefault();
                            setSelectedRowIdx(rIdx - 1);
                            (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                          }
                        }}
                      >
                        {columns.map((col) => {
                          const val = row[col];
                          if (col === 'timestamp') {
                            const tsVal = val ?? row.last_seen_ts;
                            return (
                              <td key={col} className="mono" style={{ whiteSpace: 'nowrap', fontSize: 11.5 }}>
                                {formatNsTimestamp(Number(tsVal))}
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
                            return (
                              <td key={col} className="mono">
                                <span style={{ color: 'var(--accent-cyan)' }}>
                                  {val.slice(0, 12)}…
                                </span>
                              </td>
                            );
                          }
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
                              {typeof val === 'object' && val !== null
                                ? JSON.stringify(val)
                                : String(val ?? '—')}
                            </td>
                          );
                        })}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Expandable JSON & Attribute Inspector Drawer */}
          {selectedRow && (
            <div className="sbx-panel" data-testid="explorer-row-drawer">
              <div className="sbx-panel-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="sbx-panel-title">Record inspector</span>
                  {typeof selectedRow.trace_id === 'string' && selectedRow.trace_id && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-primary sbx-btn-xs"
                      onClick={() => onJumpToTrace(String(selectedRow.trace_id))}
                    >
                      Jump to Trace ({String(selectedRow.trace_id).slice(0, 8)}…)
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
                      gridTemplateColumns: 'repeat(auto-fill, minmax(270px, 1fr))',
                      gap: 6,
                    }}
                  >
                    {(
                      [
                        'service',
                        'severity',
                        'host',
                        'trace_id',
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
          )}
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
        gap: 6,
        padding: '5px 8px',
        background: 'var(--bg-canvas)',
        border: '1px solid var(--border-hairline)',
        borderRadius: 5,
      }}
    >
      <div className="mono" style={{ fontSize: 11, overflow: 'hidden', textOverflow: 'ellipsis' }}>
        <span style={{ color: 'var(--text-muted)' }}>{field}=</span>
        <span style={{ color: 'var(--text-primary)' }}>{value}</span>
      </div>
      <div style={{ display: 'flex', gap: 4 }}>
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
