import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChartSkeleton,
  IconChevronDown,
  Menu,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuTrigger,
  Select,
  Switch,
  toast,
} from '@siembox/ui/react';
import type { SiemboxApiClient } from '../api/client';
import { recordAgentTelemetry, updateConsoleAgentContext } from '../agent/consoleAgent';
import { EmptyState, ViewHeader, useCopyFeedback, useTimeRange } from '../components/shared';
import type { MetricSeriesResponse } from '../types';
import { useContainerWidth } from '../utils/useContainerWidth';
import { ExemplarsTable } from './metrics/ExemplarsTable';
import { MetricsChart } from './metrics/MetricsChart';
import { MetricsLegend } from './metrics/MetricsLegend';
import {
  CHART_HEIGHT,
  buildMetricPromQlQuery,
  buildMetricSiqlQuery,
  buildMetricsChartModel,
  type SeriesSummaryStats,
} from './metrics/metricsUtils';
import '../styles/views-m2b.css';

interface MetricsViewProps {
  api: SiemboxApiClient;
  initialName?: string;
  initialStep?: string;
  initialShowQuantiles?: boolean;
  onSyncRoute?: (next: { name: string; step: string; quantiles: boolean }) => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onPivotExplorer?: (query: string) => void;
}

export function MetricsView({
  api,
  initialName,
  initialStep,
  initialShowQuantiles,
  onSyncRoute,
  onJumpToTrace,
  onPivotExplorer,
}: MetricsViewProps) {
  const { range, getResolved } = useTimeRange();
  const { copy } = useCopyFeedback();

  const [metricNames, setMetricNames] = useState<string[]>([]);
  const [selectedName, setSelectedName] = useState(initialName ?? 'http.server.duration_ms');
  const [step, setStep] = useState(initialStep ?? '1m');
  const [showQuantiles, setShowQuantiles] = useState(initialShowQuantiles ?? true);
  const [showExemplarsOverlay, setShowExemplarsOverlay] = useState(true);

  const [seriesRes, setSeriesRes] = useState<MetricSeriesResponse | null>(null);
  const [hiddenServices, setHiddenServices] = useState<Set<string>>(() => new Set());

  const chartWrapRef = useRef<HTMLDivElement>(null);
  const svgWidth = useContainerWidth(chartWrapRef, 760);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const seriesReqGenRef = useRef(0);
  const seriesAbortRef = useRef<AbortController | null>(null);

  const pivotToExplorer = useCallback(
    (query: string) => {
      recordAgentTelemetry({
        kind: 'action',
        name: 'metrics_pivot_explorer',
        detail: { query },
      });
      if (onPivotExplorer) {
        onPivotExplorer(query);
        return;
      }
      const qs = new URLSearchParams({ q: query });
      window.history.pushState(null, '', `/explorer?${qs.toString()}`);
      window.dispatchEvent(new PopStateEvent('popstate'));
    },
    [onPivotExplorer],
  );

  const pivotToTracesService = useCallback((service: string) => {
    recordAgentTelemetry({
      kind: 'action',
      name: 'metrics_pivot_traces_service',
      detail: { service },
    });
    const qs = new URLSearchParams({ service });
    window.history.pushState(null, '', `/traces?${qs.toString()}`);
    window.dispatchEvent(new PopStateEvent('popstate'));
  }, []);

  const jumpToTraceWithTelemetry = useCallback(
    (traceId: string, spanId?: string) => {
      recordAgentTelemetry({
        kind: 'action',
        name: 'metrics_jump_trace',
        detail: { traceId, spanId: spanId ?? null, metric: selectedName },
      });
      onJumpToTrace(traceId, spanId);
    },
    [onJumpToTrace, selectedName],
  );

  useEffect(() => {
    updateConsoleAgentContext({ view: 'metrics' });
  }, []);

  useEffect(() => {
    const nextName = initialName ?? metricNames[0] ?? 'http.server.duration_ms';
    if (nextName !== selectedName) setSelectedName(nextName);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialName]);

  useEffect(() => {
    const nextStep = initialStep ?? '1m';
    if (nextStep !== step) setStep(nextStep);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialStep]);

  useEffect(() => {
    const nextQ = initialShowQuantiles ?? true;
    if (nextQ !== showQuantiles) {
      setShowQuantiles(nextQ);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialShowQuantiles]);

  useEffect(() => {
    let cancelled = false;
    api
      .listMetricNames()
      .then((res) => {
        if (cancelled) return;
        const list = res.names ?? [];
        setMetricNames(list);
        if (list.length > 0 && !initialName && !list.includes(selectedName)) {
          setSelectedName(list[0]);
        }
      })
      .catch(() => {
        if (!cancelled) setMetricNames(['http.server.duration_ms']);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  const loadSeries = useCallback(async () => {
    if (!selectedName) return;
    seriesAbortRef.current?.abort();
    const ctrl = new AbortController();
    seriesAbortRef.current = ctrl;
    const gen = ++seriesReqGenRef.current;

    const { start_ns, end_ns } = getResolved();

    setLoading(true);
    setError(null);
    try {
      const res = await api.getMetricSeries({
        name: selectedName,
        step,
        ...(range !== 'all' ? { start_ns, end_ns } : {}),
        signal: ctrl.signal,
      });
      if (ctrl.signal.aborted || seriesReqGenRef.current !== gen) return;
      setSeriesRes(res);
    } catch (err) {
      if (ctrl.signal.aborted || seriesReqGenRef.current !== gen) return;
      setError(err instanceof Error ? err.message : 'Failed to load metric series.');
    } finally {
      if (!ctrl.signal.aborted && seriesReqGenRef.current === gen) {
        setLoading(false);
      }
    }
  }, [api, selectedName, step, range, getResolved]);

  useEffect(() => {
    void loadSeries();
    return () => {
      seriesAbortRef.current?.abort();
    };
  }, [loadSeries]);

  const updateRouteParams = (next: {
    name?: string;
    step?: string;
    quantiles?: boolean;
  }) => {
    onSyncRoute?.({
      name: next.name ?? selectedName,
      step: next.step ?? step,
      quantiles: next.quantiles ?? showQuantiles,
    });
  };

  const chart = useMemo(
    () => buildMetricsChartModel(seriesRes, showQuantiles, svgWidth),
    [seriesRes, showQuantiles, svgWidth],
  );

  const seriesStatsByService = useMemo(() => {
    const map = new Map<string, SeriesSummaryStats>();
    for (const s of chart.series) {
      map.set(s.service, s.stats);
    }
    return map;
  }, [chart.series]);

  const toggleServiceVisibility = (svc: string) => {
    setHiddenServices((prev) => {
      const next = new Set(prev);
      if (next.has(svc)) next.delete(svc);
      else next.add(svc);
      recordAgentTelemetry({
        kind: 'action',
        name: 'metrics_toggle_series',
        detail: { service: svc, hidden: next.has(svc), metric: selectedName },
      });
      return next;
    });
  };

  const showAllSeries = () => {
    setHiddenServices(new Set());
    recordAgentTelemetry({
      kind: 'action',
      name: 'metrics_show_all_series',
      detail: { metric: selectedName },
    });
  };

  const copyText = (label: string, text: string) => {
    recordAgentTelemetry({
      kind: 'action',
      name: 'metrics_copy_query',
      detail: { label, metric: selectedName },
    });
    void copy(text, label).then((ok) => {
      if (ok) toast.success(`Copied ${label}`);
      else toast.info(text);
    });
  };

  const exportSeries = (format: 'json' | 'csv') => {
    const visible = chart.series.filter((s) => !hiddenServices.has(s.service));
    let content = '';
    let mime = 'application/json';
    if (format === 'json') {
      content = JSON.stringify(
        {
          metric: selectedName,
          step,
          series: visible.map((s) => ({
            service: s.service,
            stats: s.stats,
            points: s.points,
          })),
        },
        null,
        2,
      );
    } else {
      mime = 'text/csv';
      const lines = ['timestamp,service,value,p50,p95,p99,exemplar_trace_id,exemplar_span_id'];
      for (const s of visible) {
        for (const p of s.points) {
          lines.push(
            [
              p.timestamp,
              `"${s.service.replace(/"/g, '""')}"`,
              p.value,
              p.p50 ?? '',
              p.p95 ?? '',
              p.p99 ?? '',
              p.exemplar_trace_id ?? '',
              p.exemplar_span_id ?? '',
            ].join(','),
          );
        }
      }
      content = lines.join('\n');
    }

    recordAgentTelemetry({
      kind: 'action',
      name: 'metrics_export',
      detail: { format, metric: selectedName, seriesCount: visible.length },
    });

    try {
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${selectedName.replace(/[^a-zA-Z0-9._-]/g, '_')}-${step}.${format}`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Exported ${format.toUpperCase()} (${visible.length} series)`);
    } catch {
      toast.info(`Prepared ${format.toUpperCase()} export`);
    }
  };

  const switchTo1hStep = () => {
    setStep('1h');
    updateRouteParams({ step: '1h' });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
      <ViewHeader
        title="Metrics"
        refreshing={loading && seriesRes !== null}
        onRefresh={() => {
          recordAgentTelemetry({ kind: 'action', name: 'metrics_refresh' });
          void loadSeries();
        }}
      />

      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <h2 className="sbx-panel-title mono">{selectedName}</h2>
            <Select
              ariaLabel="Metric Name"
              mono
              value={selectedName}
              options={(metricNames.length > 0 ? metricNames : [selectedName]).map((n) => ({
                value: n,
                label: n,
              }))}
              onChange={(val) => {
                setSelectedName(val);
                updateRouteParams({ name: val });
                recordAgentTelemetry({
                  kind: 'action',
                  name: 'metrics_select_metric',
                  detail: { name: val },
                });
              }}
              minMenuWidth={220}
            />
            <Select
              ariaLabel="Rollup Step"
              mono
              value={step}
              options={[
                { value: '10s', label: '10s step' },
                { value: '1m', label: '1m step' },
                { value: '5m', label: '5m step' },
                { value: '1h', label: '1h step' },
              ]}
              onChange={(val) => {
                setStep(val);
                updateRouteParams({ step: val });
                recordAgentTelemetry({
                  kind: 'action',
                  name: 'metrics_select_step',
                  detail: { step: val },
                });
              }}
            />
            <Switch
              checked={showQuantiles}
              onChange={(checked) => {
                setShowQuantiles(checked);
                updateRouteParams({ quantiles: checked });
                recordAgentTelemetry({
                  kind: 'action',
                  name: 'metrics_toggle_quantiles',
                  detail: { quantiles: checked },
                });
              }}
              label="Overlay p95 / p99 Quantiles"
            />
            <Switch
              checked={showExemplarsOverlay}
              onChange={setShowExemplarsOverlay}
              label="Exemplars"
            />
          </div>

          <Menu>
            <MenuTrigger
              className="sbx-btn sbx-btn-xs"
              aria-label="Chart Options — export, query, and step options"
            >
              <span>Chart Options</span>
              <IconChevronDown size={12} />
            </MenuTrigger>
            <MenuContent align="end" sideOffset={6}>
              <MenuGroup>
                <MenuGroupLabel>Display</MenuGroupLabel>
                <MenuItem disabled={hiddenServices.size === 0} onSelect={showAllSeries}>
                  Show All Series ({chart.series.length})
                </MenuItem>
              </MenuGroup>
              <MenuGroup>
                <MenuGroupLabel>Query &amp; Export</MenuGroupLabel>
                <MenuItem
                  onSelect={() =>
                    copyText('SiQL query', buildMetricSiqlQuery(selectedName))
                  }
                >
                  Copy SiQL Query
                </MenuItem>
                <MenuItem
                  onSelect={() =>
                    copyText(
                      'PromQL expression',
                      buildMetricPromQlQuery(selectedName, step, showQuantiles),
                    )
                  }
                >
                  Copy PromQL Expression
                </MenuItem>
                <MenuItem onSelect={() => pivotToExplorer(buildMetricSiqlQuery(selectedName))}>
                  Open in Explorer
                </MenuItem>
                <MenuItem onSelect={() => exportSeries('json')}>Export Series JSON</MenuItem>
                <MenuItem onSelect={() => exportSeries('csv')}>Export Series CSV</MenuItem>
              </MenuGroup>
            </MenuContent>
          </Menu>
        </div>

        <div
          ref={chartWrapRef}
          className="sbx-panel-body sbx-section-dim"
          data-refreshing={loading && seriesRes !== null ? 'true' : 'false'}
        >
          {error && (
            <div className="sbx-toast" role="alert">
              {error}
            </div>
          )}

          {seriesRes === null && loading ? (
            <ChartSkeleton height={CHART_HEIGHT} variant="line" />
          ) : chart.series.length === 0 ? (
            <EmptyState
              title={`No metric samples recorded for ${selectedName}`}
              detail={`No data points found at the ${step} rollup interval.`}
              actionLabel={step !== '1h' ? 'Switch to 1h step' : undefined}
              onAction={step !== '1h' ? switchTo1hStep : undefined}
            />
          ) : (
            <MetricsChart
              selectedName={selectedName}
              chart={chart}
              svgWidth={svgWidth}
              showQuantiles={showQuantiles}
              showExemplarsOverlay={showExemplarsOverlay}
              hiddenServices={hiddenServices}
              chartWrapRef={chartWrapRef}
              onJumpToTrace={jumpToTraceWithTelemetry}
              onPivotExplorer={pivotToExplorer}
            />
          )}

          <MetricsLegend
            selectedName={selectedName}
            chart={chart}
            svgWidth={svgWidth}
            showQuantiles={showQuantiles}
            showExemplarsOverlay={showExemplarsOverlay}
            hiddenServices={hiddenServices}
            onToggleService={toggleServiceVisibility}
            onShowAll={showAllSeries}
            onPivotExplorer={pivotToExplorer}
            onPivotTracesService={pivotToTracesService}
          />
        </div>
      </div>

      <ExemplarsTable
        selectedName={selectedName}
        step={step}
        loading={loading}
        seriesRes={seriesRes}
        chartHasSeries={chart.series.length > 0}
        exemplars={chart.exemplars}
        seriesStatsByService={seriesStatsByService}
        onSwitchTo1hStep={switchTo1hStep}
        onJumpToTrace={jumpToTraceWithTelemetry}
        onPivotTracesService={pivotToTracesService}
        onPivotExplorer={pivotToExplorer}
        onCopyText={copyText}
      />
    </div>
  );
}
