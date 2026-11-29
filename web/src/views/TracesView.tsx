import { useCallback, useEffect, useMemo, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type {
  SpanRecord,
  TopologyResponse,
  TraceDetailResponse,
  TraceSummary,
} from '../types';
import {
  formatDurationMs,
  formatDurationNs,
  formatNsTimestamp,
  formatNumber,
  severityRank,
} from '../utils/format';
import { highlightCode } from '../utils/highlight';
import { IconRefresh } from '../components/Icons';
import { Select } from '../components/Select';

interface TracesViewProps {
  api: SiemboxApiClient;
  initialService?: string;
  focusedTraceId?: string | null;
  onPivotExplorer: (query: string) => void;
}

interface WaterfallNode {
  span: SpanRecord;
  depth: number;
  isCritical: boolean;
  offsetPct: number;
  widthPct: number;
}

export function TracesView({
  api,
  initialService,
  focusedTraceId,
  onPivotExplorer,
}: TracesViewProps) {
  const [mode, setMode] = useState<'waterfall' | 'topology'>('waterfall');
  const [detailTab, setDetailTab] = useState<'spans' | 'logs'>('spans');
  const [serviceFilter, setServiceFilter] = useState(initialService ?? '');
  const [minDurationMs, setMinDurationMs] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const [traces, setTraces] = useState<TraceSummary[]>([]);
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(focusedTraceId ?? null);
  const [traceDetail, setTraceDetail] = useState<TraceDetailResponse | null>(null);
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);
  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadListAndTopology = useCallback(
    async (svcOverride?: string) => {
      setLoading(true);
      setError(null);
      try {
        const svc = svcOverride !== undefined ? svcOverride : serviceFilter;
        const [traceListRes, topoRes] = await Promise.all([
          api.listTraces({
            service: svc.trim() || undefined,
            min_duration_ms: minDurationMs ? Number(minDurationMs) : undefined,
            status: statusFilter,
            limit: 50,
          }),
          api.getTopology(),
        ]);
        setTraces(traceListRes.traces ?? []);
        setTopology(topoRes);
        const preferred =
          focusedTraceId ??
          (selectedTraceId && traceListRes.traces.some((t) => t.trace_id === selectedTraceId)
            ? selectedTraceId
            : traceListRes.traces[0]?.trace_id ?? null);
        setSelectedTraceId(preferred);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load distributed traces');
      } finally {
        setLoading(false);
      }
    },
    [api, serviceFilter, minDurationMs, statusFilter, focusedTraceId, selectedTraceId]
  );

  useEffect(() => {
    if (initialService !== undefined) {
      setServiceFilter(initialService);
    }
  }, [initialService]);

  useEffect(() => {
    if (focusedTraceId) {
      setSelectedTraceId(focusedTraceId);
      setMode('waterfall');
    }
  }, [focusedTraceId]);

  useEffect(() => {
    void loadListAndTopology();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!selectedTraceId) {
      setTraceDetail(null);
      return;
    }
    let cancelled = false;
    api
      .getTrace(selectedTraceId)
      .then((res) => {
        if (!cancelled) {
          setTraceDetail(res);
          setSelectedSpanId(res.spans[0]?.span_id ?? null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to load trace waterfall');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [api, selectedTraceId]);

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

  // Compute Layered Directed Service Dependency Graph coordinates
  const graphLayout = useMemo(() => {
    const nodes = topology?.nodes ?? [];
    const edges = topology?.edges ?? [];
    if (nodes.length === 0) return { positioned: [], edges: [], width: 760, height: 320 };

    const inDegree = new Map<string, number>();
    const adj = new Map<string, string[]>();
    for (const n of nodes) {
      inDegree.set(n.service, 0);
      adj.set(n.service, []);
    }
    for (const e of edges) {
      if (adj.has(e.source) && inDegree.has(e.target)) {
        adj.get(e.source)!.push(e.target);
        inDegree.set(e.target, (inDegree.get(e.target) ?? 0) + 1);
      }
    }

    const layerOf = new Map<string, number>();
    const queue: string[] = [];
    for (const [svc, deg] of inDegree.entries()) {
      if (deg === 0) {
        layerOf.set(svc, 0);
        queue.push(svc);
      }
    }
    while (queue.length > 0) {
      const cur = queue.shift()!;
      const curL = layerOf.get(cur) ?? 0;
      for (const nxt of adj.get(cur) ?? []) {
        const proposed = Math.min(4, curL + 1);
        if ((layerOf.get(nxt) ?? -1) < proposed) {
          layerOf.set(nxt, proposed);
          queue.push(nxt);
        }
      }
    }
    for (const n of nodes) {
      if (!layerOf.has(n.service)) layerOf.set(n.service, 0);
    }

    const byLayer = new Map<number, typeof nodes>();
    for (const n of nodes) {
      const l = layerOf.get(n.service) ?? 0;
      const list = byLayer.get(l) ?? [];
      list.push(n);
      byLayer.set(l, list);
    }

    const maxLayer = Math.max(0, ...Array.from(byLayer.keys()));
    const maxRows = Math.max(1, ...Array.from(byLayer.values()).map((arr) => arr.length));
    const width = Math.max(760, (maxLayer + 1) * 260);
    const height = Math.max(280, maxRows * 115 + 40);

    const posMap = new Map<string, { x: number; y: number; node: (typeof nodes)[number] }>();
    for (const [layer, arr] of byLayer.entries()) {
      const colX = maxLayer === 0 ? width / 2 - 95 : 40 + layer * ((width - 270) / maxLayer);
      arr.forEach((n, idx) => {
        const spacing = height / (arr.length + 1);
        posMap.set(n.service, { x: colX, y: spacing * (idx + 1) - 34, node: n });
      });
    }

    return {
      positioned: Array.from(posMap.values()),
      posMap,
      edges,
      width,
      height,
    };
  }, [topology]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {/* Top Mode & Filter Bar */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div className="sbx-tabs">
            <button
              type="button"
              className={`sbx-tab ${mode === 'waterfall' ? 'active' : ''}`}
              aria-pressed={mode === 'waterfall'}
              onClick={() => setMode('waterfall')}
              onKeyDown={(e) => {
                if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                  e.preventDefault();
                  setMode('topology');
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
              onClick={() => setMode('topology')}
              onKeyDown={(e) => {
                if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                  e.preventDefault();
                  setMode('waterfall');
                  (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                }
              }}
            >
              Service Map ({topology?.nodes.length ?? 0})
            </button>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <input
              aria-label="Filter Service"
              className="sbx-input mono"
              placeholder="Service (e.g. api-gateway)"
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void loadListAndTopology();
                }
              }}
            />
            <input
              aria-label="Min Duration ms"
              className="sbx-input mono"
              style={{ width: 125 }}
              placeholder="Min ms (e.g. 50)"
              value={minDurationMs}
              onChange={(e) => setMinDurationMs(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void loadListAndTopology();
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
              onChange={(val) => setStatusFilter(val)}
            />
            <button
              type="button"
              className="sbx-btn sbx-btn-primary"
              onClick={() => void loadListAndTopology()}
              disabled={loading}
            >
              <IconRefresh size={13} /> Search Traces
            </button>
          </div>
        </div>
      </div>

      {error && <div className="sbx-toast">{error}</div>}

      {mode === 'topology' ? (
        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">Service dependency graph</span>
          </div>
          <div className="sbx-panel-body" style={{ overflowX: 'auto' }}>
            <svg
              data-testid="service-topology-svg"
              viewBox={`0 0 ${graphLayout.width} ${graphLayout.height}`}
              style={{ width: '100%', minWidth: 680, height: graphLayout.height }}
            >
              <defs>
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

              {graphLayout.edges.map((edge) => {
                const src = graphLayout.posMap?.get(edge.source);
                const dst = graphLayout.posMap?.get(edge.target);
                if (!src || !dst) return null;
                const x1 = src.x + 190;
                const y1 = src.y + 34;
                const x2 = dst.x;
                const y2 = dst.y + 34;
                const cx = (x1 + x2) / 2;
                const hasErr = edge.errors > 0;
                return (
                  <g key={`${edge.source}->${edge.target}`}>
                    <path
                      d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                      fill="none"
                      stroke={hasErr ? 'var(--sev-critical)' : 'var(--accent-cyan)'}
                      strokeWidth={Math.min(4, 1.5 + edge.calls / 250)}
                      strokeOpacity={0.8}
                      markerEnd={hasErr ? 'url(#sbx-arrow-err)' : 'url(#sbx-arrow-cyan)'}
                    />
                    <rect
                      x={cx - 52}
                      y={(y1 + y2) / 2 - 11}
                      width={104}
                      height={20}
                      rx={4}
                      fill="var(--bg-canvas)"
                      stroke="var(--border-hairline)"
                    />
                    <text
                      x={cx}
                      y={(y1 + y2) / 2 + 3}
                      textAnchor="middle"
                      fill="var(--text-secondary)"
                      fontSize={10}
                      fontFamily="var(--font-mono)"
                    >
                      {edge.calls}c, p95 {edge.p95_ms.toFixed(0)}ms
                    </text>
                  </g>
                );
              })}

              {graphLayout.positioned.map(({ x, y, node }) => {
                const errRate = node.calls > 0 ? (node.errors / node.calls) * 100 : 0;
                const openServiceTraces = () => {
                  setServiceFilter(node.service);
                  setMode('waterfall');
                  void loadListAndTopology(node.service);
                };
                return (
                  <g
                    key={node.service}
                    className="sbx-topo-node"
                    role="button"
                    tabIndex={0}
                    aria-label={`Filter traces for ${node.service}`}
                    transform={`translate(${x}, ${y})`}
                    style={{ cursor: 'pointer' }}
                    onClick={openServiceTraces}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        openServiceTraces();
                      }
                    }}
                  >
                    <rect
                      width={190}
                      height={68}
                      rx={7}
                      fill="var(--bg-elevated)"
                      stroke={node.errors > 0 ? 'var(--sev-critical)' : 'var(--accent-cyan)'}
                      strokeWidth={1.4}
                    />
                    <text
                      x={12}
                      y={22}
                      fill="var(--text-primary)"
                      fontWeight={600}
                      fontSize={12.5}
                      fontFamily="var(--font-mono)"
                    >
                      {node.service}
                    </text>
                    <text
                      x={12}
                      y={41}
                      fill="var(--text-secondary)"
                      fontSize={10.5}
                      fontFamily="var(--font-mono)"
                    >
                      {formatNumber(node.calls, 0)} req, {errRate.toFixed(1)}% err
                    </text>
                    <text
                      x={12}
                      y={57}
                      fill="var(--text-muted)"
                      fontSize={10}
                      fontFamily="var(--font-mono)"
                    >
                      p50 {node.p50_ms.toFixed(0)}ms / p95 {node.p95_ms.toFixed(0)}ms
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      ) : (
        <div className="sbx-traces-split">
          {/* Trace List */}
          <div className="sbx-panel">
            <div className="sbx-panel-header">
              <span className="sbx-panel-title">Recent Traces ({traces.length})</span>
            </div>
            <div style={{ maxHeight: 580, overflowY: 'auto' }}>
              {traces.map((tr, tIdx) => (
                <button
                  key={tr.trace_id}
                  type="button"
                  className={`sbx-list-item ${selectedTraceId === tr.trace_id ? 'active' : ''}`}
                  onClick={() => setSelectedTraceId(tr.trace_id)}
                  onKeyDown={(e) => {
                    if (e.key === 'ArrowDown' && tIdx + 1 < traces.length) {
                      e.preventDefault();
                      setSelectedTraceId(traces[tIdx + 1].trace_id);
                      (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                    } else if (e.key === 'ArrowUp' && tIdx > 0) {
                      e.preventDefault();
                      setSelectedTraceId(traces[tIdx - 1].trace_id);
                      (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                    }
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6, width: '100%' }}>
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
              ))}
            </div>
          </div>

          {/* Span Waterfall & Correlated Logs */}
          <div className="sbx-panel">
            {!traceDetail ? (
              <div style={{ padding: 28, color: 'var(--text-muted)', textAlign: 'center' }}>
                Select a trace to inspect its span waterfall and critical path.
              </div>
            ) : (
              <>
                <div className="sbx-panel-header">
                  <div>
                    <div className="mono" style={{ fontWeight: 600, fontSize: 12.5 }}>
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
                      onClick={() => setDetailTab('spans')}
                      onKeyDown={(e) => {
                        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                          e.preventDefault();
                          setDetailTab('logs');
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
                      onClick={() => setDetailTab('logs')}
                      onKeyDown={(e) => {
                        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                          e.preventDefault();
                          setDetailTab('spans');
                          (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                        }
                      }}
                    >
                      Correlated Logs ({traceDetail.logs?.length ?? 0})
                    </button>
                  </div>
                </div>

                {detailTab === 'spans' ? (
                  <div className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
                    <div
                      style={{
                        border: '1px solid var(--border-hairline)',
                        borderRadius: 6,
                        overflow: 'hidden',
                      }}
                    >
                      {waterfallRows.map(({ span, depth, isCritical, offsetPct, widthPct }, wIdx) => {
                        const isErr = span.status_code === 'ERROR';
                        return (
                          <div
                            key={span.span_id}
                            tabIndex={0}
                            role="button"
                            className={`sbx-waterfall-row ${selectedSpanId === span.span_id ? 'selected' : ''}`}
                            onClick={() => setSelectedSpanId(span.span_id)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.preventDefault();
                                setSelectedSpanId(span.span_id);
                              } else if (e.key === 'ArrowDown' && wIdx + 1 < waterfallRows.length) {
                                e.preventDefault();
                                setSelectedSpanId(waterfallRows[wIdx + 1].span.span_id);
                                (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                              } else if (e.key === 'ArrowUp' && wIdx > 0) {
                                e.preventDefault();
                                setSelectedSpanId(waterfallRows[wIdx - 1].span.span_id);
                                (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                              }
                            }}
                          >
                            <div
                              style={{
                                paddingLeft: depth * 16,
                                display: 'flex',
                                alignItems: 'center',
                                gap: 6,
                                overflow: 'hidden',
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
                              {isErr && <span className="sbx-badge sbx-badge-critical">ERROR</span>}
                            </div>

                            <div
                              className="mono"
                              style={{ textAlign: 'right', fontSize: 11.5, color: 'var(--text-secondary)' }}
                            >
                              {formatDurationNs(span.duration_ns)}
                            </div>
                          </div>
                        );
                      })}
                    </div>

                    {/* Selected Span Inspector */}
                    {activeSpan && (
                      <div
                        style={{
                          padding: 11,
                          borderRadius: 6,
                          background: 'var(--bg-canvas)',
                          border: '1px solid var(--border-hairline)',
                          display: 'grid',
                          gap: 8,
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span className="mono" style={{ fontWeight: 600 }}>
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
                          <div className="mono" style={{ color: 'var(--sev-critical)', fontSize: 11.5 }}>
                            Status: {activeSpan.status_msg}
                          </div>
                        )}
                        <pre
                          className="sbx-pre"
                          dangerouslySetInnerHTML={{
                            __html: highlightCode('json', JSON.stringify(activeSpan.attrs ?? {}, null, 2)),
                          }}
                        />
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="sbx-table-wrap">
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
                        {(traceDetail.logs ?? []).map((lg, i) => (
                          <tr key={lg.seq ?? i}>
                            <td className="mono">{formatNsTimestamp(lg.timestamp)}</td>
                            <td>
                              <span className={`sbx-badge sbx-badge-${severityRank(lg.severity)}`}>
                                {lg.severity}
                              </span>
                            </td>
                            <td className="mono">{lg.service}</td>
                            <td className="mono">{lg.span_id ?? '—'}</td>
                            <td className="mono">{lg.body}</td>
                          </tr>
                        ))}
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
