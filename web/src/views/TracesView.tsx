import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createWaterfallController } from '@ui-sdk/react/waterfall';
import {
  Resizable,
  ResizableHandle,
  Select,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsTab,
} from '@siembox/ui/react';
import type { SiemboxApiClient } from '../api/client';
import { recordAgentTelemetry, updateConsoleAgentContext } from '../agent/consoleAgent';
import { ViewHeader, useTimeRange } from '../components/shared';
import type { TopologyResponse, TraceDetailResponse, TraceSummary } from '../types';
import { ServiceMapPane } from './traces/ServiceMapPane';
import { TraceListPane } from './traces/TraceListPane';
import { TraceWaterfallPane } from './traces/TraceWaterfallPane';
import { buildWaterfallModel } from './traces/tracesUtils';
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
  const { range, getResolved } = useTimeRange();
  const [mode, setMode] = useState<'waterfall' | 'topology'>(initialMode);
  const [detailTab, setDetailTab] = useState<'spans' | 'logs'>(initialTab);
  const [tabInstant, setTabInstant] = useState(false);

  const [serviceFilter, setServiceFilter] = useState(initialService ?? '');
  const [minDurationMs, setMinDurationMs] = useState(initialMinMs);
  const [statusFilter, setStatusFilter] = useState(initialStatus);

  const [traces, setTraces] = useState<TraceSummary[] | null>(null);
  const [tracesLoading, setTracesLoading] = useState(initialMode !== 'topology');
  const tracesFetchedRef = useRef(false);
  const traceListGenRef = useRef(0);
  const traceListAbortRef = useRef<AbortController | null>(null);

  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(focusedTraceId ?? null);
  const [traceDetail, setTraceDetail] = useState<TraceDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(Boolean(focusedTraceId));
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(focusedSpanId ?? null);
  const [expandedLogIdx, setExpandedLogIdx] = useState<number | null>(null);
  const desiredSpanRef = useRef<string | null>(focusedSpanId ?? null);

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

  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [topologyLoading, setTopologyLoading] = useState(initialMode === 'topology');
  const topoFetchedRef = useRef(false);
  const topoGenRef = useRef(0);
  const topoAbortRef = useRef<AbortController | null>(null);

  const [error, setError] = useState<string | null>(null);
  const appliedFilterRef = useRef({
    service: initialService ?? '',
    status: initialStatus,
    minMs: initialMinMs,
  });
  const prevTimeRangeRef = useRef(range);

  const resolvedContainer = typeof document !== 'undefined' ? document.body : undefined;
  const hasActiveFilters =
    serviceFilter.trim() !== '' || minDurationMs.trim() !== '' || statusFilter !== 'all';

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mql = window.matchMedia('(max-width: 1100px)');
    const sync = () => setIsCompactSplit(mql.matches);
    sync();
    mql.addEventListener?.('change', sync);
    return () => mql.removeEventListener?.('change', sync);
  }, []);

  useEffect(() => {
    updateConsoleAgentContext({ view: 'traces' });
  }, []);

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

      const { start_ns, end_ns } = getResolved();

      setTracesLoading(true);
      setError(null);
      try {
        const traceListRes = await api.listTraces({
          service: svc.trim() || undefined,
          min_duration_ms: minMs ? Number(minMs) : undefined,
          status: st,
          limit: 50,
          ...(range !== 'all' ? { start_ns, end_ns } : {}),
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
    [api, serviceFilter, minDurationMs, statusFilter, focusedTraceId, range, getResolved],
  );

  const loadTopology = useCallback(async () => {
    topoAbortRef.current?.abort();
    const ctrl = new AbortController();
    topoAbortRef.current = ctrl;
    const gen = ++topoGenRef.current;
    topoFetchedRef.current = true;

    const { start_ns, end_ns } = getResolved();

    setTopologyLoading(true);
    try {
      const topoRes = await api.getTopology({
        ...(range !== 'all' ? { start_ns, end_ns } : {}),
        signal: ctrl.signal,
      });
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
  }, [api, range, getResolved]);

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

  useEffect(() => {
    if (prevTimeRangeRef.current === range) return;
    prevTimeRangeRef.current = range;
    if (mode === 'topology') {
      tracesFetchedRef.current = false;
      void loadTopology();
    } else {
      topoFetchedRef.current = false;
      void loadTraceList();
    }
  }, [range, mode, loadTopology, loadTraceList]);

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
            prev && spans.some((s) => s.span_id === prev) ? prev : spans[0]?.span_id ?? null,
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

  const waterfallModel = useMemo(() => buildWaterfallModel(traceDetail), [traceDetail]);

  useEffect(() => {
    setExpandedSpans(waterfallModel.parentIds);
    setZoomRange([0, waterfallModel.totalDurationMs]);
  }, [traceDetail?.trace_id, waterfallModel.parentIds, waterfallModel.totalDurationMs]);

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

  const activeSpan = useMemo(
    () => (traceDetail?.spans ?? []).find((s) => s.span_id === selectedSpanId) ?? null,
    [traceDetail, selectedSpanId],
  );
  const activeSpanMeta = activeSpan ? waterfallModel.metaMap.get(activeSpan.span_id) : undefined;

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

  const clearFilters = () => {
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
  };

  const openConfigureOtlp = () => {
    if (typeof window !== 'undefined') {
      window.history.pushState({}, '', '/onboarding');
      window.dispatchEvent(new PopStateEvent('popstate'));
    }
  };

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
      recordAgentTelemetry({
        kind: 'action',
        name: 'traces_filter_service',
        detail: { service },
      });
      void loadTraceList({ service });
    },
    [loadTraceList, onSyncRoute],
  );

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
      <ViewHeader
        title="Traces"
        refreshing={(tracesLoading && traces !== null) || (topologyLoading && topology !== null)}
        onRefresh={submitSearch}
        refreshLabel="Refresh"
      />

      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <Tabs
            value={mode}
            onValueChange={(next) => {
              if (next === 'waterfall' || next === 'topology') {
                switchMode(next, false);
              }
            }}
          >
            <TabsList aria-label="Traces view mode">
              <TabsTab value="waterfall">Trace Waterfall</TabsTab>
              <TabsTab value="topology">
                Service Map{topology !== null ? ` (${(topology.nodes ?? []).length})` : ''}
              </TabsTab>
              <TabsIndicator />
            </TabsList>
          </Tabs>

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
        <ServiceMapPane
          topology={topology}
          topologyLoading={topologyLoading}
          tabInstant={tabInstant}
          hasActiveFilters={hasActiveFilters}
          resolvedContainer={resolvedContainer}
          onOpenServiceTraces={openServiceTraces}
          onClearFilters={clearFilters}
          onConfigureOtlp={openConfigureOtlp}
          onPivotExplorer={onPivotExplorer}
        />
      ) : (
        <Resizable
          key="waterfall"
          autoSaveId="siembox:traces-split"
          orientation={isCompactSplit ? 'vertical' : 'horizontal'}
          className="sbx-traces-resizable sbx-tab-stage"
          data-instant={tabInstant ? 'true' : 'false'}
        >
          <TraceListPane
            traces={traces}
            tracesLoading={tracesLoading}
            selectedTraceId={selectedTraceId}
            hasActiveFilters={hasActiveFilters}
            onSelectTrace={(traceId, replace) => {
              desiredSpanRef.current = null;
              setSelectedTraceId(traceId);
              onSyncRoute?.({ traceId, spanId: null, ...(replace ? { replace: true } : {}) });
            }}
            onClearFilters={clearFilters}
            onConfigureOtlp={openConfigureOtlp}
          />

          <ResizableHandle aria-label="Resize traces list and span waterfall" />

          <TraceWaterfallPane
            traceDetail={traceDetail}
            detailLoading={detailLoading}
            tracesLoading={tracesLoading}
            detailTab={detailTab}
            tabInstant={tabInstant}
            waterfallCtrl={waterfallCtrl}
            waterfallModel={waterfallModel}
            expandedSpans={expandedSpans}
            criticalOnly={criticalOnly}
            zoomRange={zoomRange}
            selectedSpanId={selectedSpanId}
            activeSpan={activeSpan}
            activeSpanMeta={activeSpanMeta}
            expandedLogIdx={expandedLogIdx}
            resolvedContainer={resolvedContainer}
            onDetailTabChange={(next) => {
              setTabInstant(false);
              setDetailTab(next);
              onSyncRoute?.({ tab: next, replace: true });
            }}
            onExpandedSpansChange={setExpandedSpans}
            onToggleCriticalOnly={() => setCriticalOnly((v) => !v)}
            onZoomChange={setZoomRange}
            onSelectSpan={(spanId, tab) => {
              if (!traceDetail) return;
              desiredSpanRef.current = spanId;
              setSelectedSpanId(spanId);
              if (tab === 'spans' && criticalOnly && !waterfallModel.metaMap.get(spanId)?.isCritical) {
                setCriticalOnly(false);
              }
              if (tab) {
                setTabInstant(false);
                if (tab === 'spans') setPendingRevealSpanId(spanId);
                setDetailTab(tab);
              }
              onSyncRoute?.({
                traceId: traceDetail.trace_id,
                spanId,
                ...(tab ? { tab } : {}),
                replace: false,
              });
            }}
            onFilterService={(svc) => {
              setServiceFilter(svc);
              onSyncRoute?.({ service: svc, replace: true });
              void loadTraceList({ service: svc });
            }}
            onPivotExplorer={onPivotExplorer}
            onToggleLogIdx={(i) => setExpandedLogIdx((prev) => (prev === i ? null : i))}
          />
        </Resizable>
      )}
    </div>
  );
}
