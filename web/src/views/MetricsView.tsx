import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from '@ui-sdk/react/collapsible';
import { Meter, MeterIndicator, MeterTrack } from '@ui-sdk/react/meter';
import type { SiemboxApiClient } from '../api/client';
import { recordAgentTelemetry, updateConsoleAgentContext } from '../agent/consoleAgent';
import type { MetricSamplePoint, MetricSeriesResponse } from '../types';
import { escapeSiqlString, formatNsTimestamp, formatShortTime } from '../utils/format';
import { useContainerWidth } from '../utils/useContainerWidth';
import { IconCheck, IconChevronDown, IconEye, IconRefresh, IconTraces } from '../components/Icons';
import { ExpandableSegment } from '../components/ExpandableSegment';
import { Select } from '../components/Select';
import { Switch } from '../components/Switch';
import { toast } from '../components/ToastHost';
import { ChartSkeleton, SectionSpinner, TableSkeleton } from '../components/Skeleton';
import {
  DataGrid,
  DataGridBody,
  DataGridCell,
  DataGridCheckbox,
  DataGridColumn,
  DataGridEmpty,
  DataGridHeader,
  DataGridHeaderRow,
  DataGridRow,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  Menu,
  MenuCheckboxItem,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSeparator,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  useRovingFocus,
  useSelection,
  type DataGridSortDirection,
} from '../components/ui';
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

const SERIES_COLORS = ['#38bdf8', '#a855f7', '#10b981', '#f59e0b', '#f43f5e'];
const CHART_HEIGHT = 250;

function toSeconds(ts: number): number {
  if (ts > 1e15) return ts / 1e9;
  if (ts > 1e12) return ts / 1e3;
  return ts;
}

function sortIndicator(
  activeKey: string | null,
  activeDir: DataGridSortDirection,
  colKey: string
): string {
  if (activeKey !== colKey || activeDir === 'none') return '↕';
  return activeDir === 'ascending' ? '↑' : '↓';
}

interface SeriesSummaryStats {
  min: number;
  max: number;
  avg: number;
  latest: number;
  p50: number | null;
  p95: number | null;
  p99: number | null;
  ratePerSec: number | null;
  samplesPerMin: number | null;
  exemplarCount: number;
}

function computeSeriesStats(points: MetricSamplePoint[]): SeriesSummaryStats {
  if (points.length === 0) {
    return {
      min: 0,
      max: 0,
      avg: 0,
      latest: 0,
      p50: null,
      p95: null,
      p99: null,
      ratePerSec: null,
      samplesPerMin: null,
      exemplarCount: 0,
    };
  }
  let min = Infinity;
  let max = -Infinity;
  let sum = 0;
  const p50Vals: number[] = [];
  const p95Vals: number[] = [];
  const p99Vals: number[] = [];
  let exemplarCount = 0;

  for (const pt of points) {
    if (pt.value < min) min = pt.value;
    if (pt.value > max) max = pt.value;
    sum += pt.value;
    if (pt.p50 !== undefined) p50Vals.push(pt.p50);
    if (pt.p95 !== undefined) p95Vals.push(pt.p95);
    if (pt.p99 !== undefined) p99Vals.push(pt.p99);
    if (pt.exemplar_trace_id) exemplarCount += 1;
  }

  const sortedVals = [...points].map((p) => p.value).sort((a, b) => a - b);
  const medianVal = sortedVals[Math.floor(sortedVals.length / 2)] ?? 0;
  const avgOf = (arr: number[]) =>
    arr.length > 0 ? arr.reduce((a, b) => a + b, 0) / arr.length : null;

  const first = points[0];
  const last = points[points.length - 1];
  const spanSec = points.length >= 2 ? toSeconds(last.timestamp) - toSeconds(first.timestamp) : 0;

  return {
    min,
    max,
    avg: sum / points.length,
    latest: last.value,
    p50: avgOf(p50Vals) ?? medianVal,
    p95: avgOf(p95Vals),
    p99: avgOf(p99Vals),
    ratePerSec: spanSec > 0 ? (last.value - first.value) / spanSec : null,
    samplesPerMin: spanSec > 0 ? (points.length / spanSec) * 60 : null,
    exemplarCount,
  };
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
  const [metricNames, setMetricNames] = useState<string[]>([]);
  const [selectedName, setSelectedName] = useState(initialName ?? 'http.server.duration_ms');
  const [step, setStep] = useState(initialStep ?? '1m');
  const [showQuantiles, setShowQuantiles] = useState(initialShowQuantiles ?? true);
  const [showExemplarsOverlay, setShowExemplarsOverlay] = useState(true);
  const [statsOpen, setStatsOpen] = useState(false);

  const [seriesRes, setSeriesRes] = useState<MetricSeriesResponse | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [scrubPoint, setScrubPoint] = useState<{
    x: number;
    timestamp: number;
    rows: Array<{ service: string; color: string; pt: MetricSamplePoint }>;
  } | null>(null);
  const [hiddenServices, setHiddenServices] = useState<Set<string>>(() => new Set());
  const [exemplarSort, setExemplarSort] = useState<{
    key: string | null;
    direction: DataGridSortDirection;
  }>({ key: null, direction: 'none' });

  const [contextExemplar, setContextExemplar] = useState<{
    service: string;
    pt: MetricSamplePoint;
    anchor: HTMLElement;
  } | null>(null);

  const chartWrapRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const svgWidth = useContainerWidth(chartWrapRef, 760);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const seriesReqGenRef = useRef(0);
  const seriesAbortRef = useRef<AbortController | null>(null);

  const seriesRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
  });

  const exemplarStripRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
  });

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
    [onPivotExplorer]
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
    [onJumpToTrace, selectedName]
  );

  useEffect(() => {
    updateConsoleAgentContext({ view: 'metrics' });
  }, []);

  // Sync from URL back/forward navigation (including restoring defaults when query params are cleared)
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

  // Section 1: Metric catalog names load independently without blocking chart series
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

  // Section 2: Time-series rollup + exemplars load independently with AbortController cancellation
  const loadSeries = useCallback(async () => {
    if (!selectedName) return;
    seriesAbortRef.current?.abort();
    const ctrl = new AbortController();
    seriesAbortRef.current = ctrl;
    const gen = ++seriesReqGenRef.current;

    setLoading(true);
    setError(null);
    setScrubPoint(null);
    setContextExemplar(null);
    try {
      const res = await api.getMetricSeries({ name: selectedName, step, signal: ctrl.signal });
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
  }, [api, selectedName, step]);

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
    const merged = {
      name: next.name ?? selectedName,
      step: next.step ?? step,
      quantiles: next.quantiles ?? showQuantiles,
    };
    onSyncRoute?.(merged);
  };

  // Compute responsive SVG chart geometry matching container width 1:1
  const chart = useMemo(() => {
    const padL = 54;
    const padR = 24;
    const padT = 18;
    const padB = 30;
    const plotW = Math.max(120, svgWidth - padL - padR);
    const plotH = CHART_HEIGHT - padT - padB;

    const series = seriesRes?.series ?? [];
    const allPoints: Array<{ service: string; pt: MetricSamplePoint }> = [];
    for (const s of series) {
      for (const pt of s.points) {
        allPoints.push({ service: s.service, pt });
      }
    }
    if (allPoints.length === 0) {
      return {
        series: [],
        minTs: 0,
        maxTs: 0,
        spanTs: 1,
        maxVal: 100,
        exemplars: [] as Array<{
          service: string;
          color: string;
          pt: MetricSamplePoint;
          x: number;
          y: number;
          isPrimaryForTrace: boolean;
        }>,
        padL,
        padR,
        padT,
        padB,
        plotW,
        plotH,
      };
    }

    const timestamps = allPoints.map((x) => x.pt.timestamp);
    const minTs = Math.min(...timestamps);
    const maxTs = Math.max(...timestamps);
    const spanTs = Math.max(1, maxTs - minTs);

    let maxVal = 1;
    for (const { pt } of allPoints) {
      maxVal = Math.max(
        maxVal,
        pt.value ?? 0,
        showQuantiles ? pt.p99 ?? 0 : 0,
        showQuantiles ? pt.p95 ?? 0 : 0
      );
    }
    maxVal *= 1.12;

    const toX = (ts: number) =>
      allPoints.length === 1 || minTs === maxTs
        ? padL + plotW / 2
        : padL + ((ts - minTs) / spanTs) * plotW;
    const toY = (v: number) => padT + plotH - (v / maxVal) * plotH;

    const seenExemplarIds = new Set<string>();
    const exemplars: Array<{
      service: string;
      color: string;
      pt: MetricSamplePoint;
      x: number;
      y: number;
      isPrimaryForTrace: boolean;
    }> = [];

    const mappedSeries = series.map((s, sIdx) => {
      const color = SERIES_COLORS[sIdx % SERIES_COLORS.length];
      const sorted = [...s.points].sort((a, b) => a.timestamp - b.timestamp);
      const stats = computeSeriesStats(sorted);
      const valPath = sorted
        .map(
          (p, i) => `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.value).toFixed(1)}`
        )
        .join(' ');
      const p95Path = sorted
        .filter((p) => p.p95 !== undefined)
        .map(
          (p, i) =>
            `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.p95 ?? p.value).toFixed(1)}`
        )
        .join(' ');
      const p99Path = sorted
        .filter((p) => p.p99 !== undefined)
        .map(
          (p, i) =>
            `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.p99 ?? p.value).toFixed(1)}`
        )
        .join(' ');

      for (const pt of sorted) {
        if (pt.exemplar_trace_id) {
          const isPrimary = !seenExemplarIds.has(pt.exemplar_trace_id);
          seenExemplarIds.add(pt.exemplar_trace_id);
          const yVal = showQuantiles && pt.p99 !== undefined ? pt.p99 : pt.value;
          exemplars.push({
            service: s.service,
            color,
            pt,
            x: toX(pt.timestamp),
            y: toY(yVal),
            isPrimaryForTrace: isPrimary,
          });
        }
      }

      return {
        service: s.service,
        color,
        points: sorted,
        stats,
        valPath,
        p95Path,
        p99Path,
      };
    });

    return {
      series: mappedSeries,
      minTs,
      maxTs,
      spanTs,
      maxVal,
      exemplars,
      padL,
      padR,
      padT,
      padB,
      plotW,
      plotH,
      toX,
      toY,
    };
  }, [seriesRes, showQuantiles, svgWidth]);

  const seriesStatsByService = useMemo(() => {
    const map = new Map<string, SeriesSummaryStats>();
    for (const s of chart.series) {
      map.set(s.service, s.stats);
    }
    return map;
  }, [chart.series]);

  const sortedExemplars = useMemo(() => {
    const list = [...chart.exemplars];
    if (!exemplarSort.key || exemplarSort.direction === 'none') return list;
    const mul = exemplarSort.direction === 'ascending' ? 1 : -1;
    list.sort((a, b) => {
      switch (exemplarSort.key) {
        case 'timestamp':
          return mul * (a.pt.timestamp - b.pt.timestamp);
        case 'service':
          return mul * a.service.localeCompare(b.service);
        case 'value':
          return mul * (a.pt.value - b.pt.value);
        case 'p95':
          return mul * ((a.pt.p95 ?? 0) - (b.pt.p95 ?? 0));
        case 'trace':
          return mul * (a.pt.exemplar_trace_id ?? '').localeCompare(b.pt.exemplar_trace_id ?? '');
        default:
          return 0;
      }
    });
    return list;
  }, [chart.exemplars, exemplarSort]);

  const exemplarRowKeys = useMemo(
    () => sortedExemplars.map((ex, i) => `${ex.pt.exemplar_trace_id ?? 'ex'}-${i}`),
    [sortedExemplars]
  );

  const exemplarSelection = useSelection({
    order: exemplarRowKeys,
    multiple: true,
  });

  // Exact aspect-ratio-safe SVG coordinate conversion + strict 2D plot bounds guard
  const handleSvgPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const svg = svgRef.current;
    if (!svg || chart.series.length === 0) return;
    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const scale = Math.min(rect.width / svgWidth, rect.height / CHART_HEIGHT);
    if (scale <= 0) return;
    const renderedW = svgWidth * scale;
    const renderedH = CHART_HEIGHT * scale;
    const offsetX = (rect.width - renderedW) / 2;
    const offsetY = (rect.height - renderedH) / 2;

    const localX = e.clientX - rect.left - offsetX;
    const localY = e.clientY - rect.top - offsetY;
    if (localX < 0 || localX > renderedW || localY < 0 || localY > renderedH) {
      if (scrubPoint !== null) setScrubPoint(null);
      return;
    }

    const svgX = localX / scale;
    const svgY = localY / scale;
    const { padL, padT, plotW, plotH } = chart;

    // Strictly reject pointer positions outside the inner plot rectangle (axes, gutters, margins)
    if (svgX < padL || svgX > padL + plotW || svgY < padT || svgY > padT + plotH) {
      if (scrubPoint !== null) setScrubPoint(null);
      return;
    }

    const frac = Math.max(0, Math.min(1, (svgX - padL) / plotW));
    const targetTs = chart.minTs + frac * chart.spanTs;
    const rows: Array<{ service: string; color: string; pt: MetricSamplePoint }> = [];
    let snappedX = svgX;
    let snappedTs = targetTs;
    let bestOverallDist = Infinity;

    for (const s of chart.series) {
      if (hiddenServices.has(s.service) || s.points.length === 0) continue;
      let best = s.points[0];
      let bestDist = Math.abs(best.timestamp - targetTs);
      for (const pt of s.points) {
        const d = Math.abs(pt.timestamp - targetTs);
        if (d < bestDist) {
          best = pt;
          bestDist = d;
        }
      }
      rows.push({ service: s.service, color: s.color, pt: best });
      if (bestDist < bestOverallDist) {
        bestOverallDist = bestDist;
        if (chart.toX) snappedX = chart.toX(best.timestamp);
        snappedTs = best.timestamp;
      }
    }

    setScrubPoint(rows.length > 0 ? { x: snappedX, timestamp: snappedTs, rows } : null);
  };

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

  const isolateService = (svc: string) => {
    const next = new Set(chart.series.map((s) => s.service).filter((name) => name !== svc));
    setHiddenServices(next);
    recordAgentTelemetry({
      kind: 'action',
      name: 'metrics_isolate_series',
      detail: { service: svc, metric: selectedName },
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

  const buildSiqlQuery = (serviceFilter?: string) => {
    const escapedMetric = escapeSiqlString(selectedName);
    if (serviceFilter) {
      return `metrics | where name == "${escapedMetric}" and service == "${escapeSiqlString(serviceFilter)}" | sort by timestamp desc | limit 200`;
    }
    return `metrics | where name == "${escapedMetric}" | sort by timestamp desc | limit 200`;
  };

  const buildPromQlQuery = (serviceFilter?: string) => {
    const metricIdent = selectedName.replace(/[^a-zA-Z0-9_:]/g, '_');
    const labels = serviceFilter ? `{service="${serviceFilter}"}` : '';
    return showQuantiles
      ? `histogram_quantile(0.95, sum by (le, service) (rate(${metricIdent}_bucket${labels}[${step}])))`
      : `rate(${metricIdent}${labels}[${step}])`;
  };

  const copyText = (label: string, text: string) => {
    recordAgentTelemetry({
      kind: 'action',
      name: 'metrics_copy_query',
      detail: { label, metric: selectedName },
    });
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard
        .writeText(text)
        .then(() => toast.success(`Copied ${label}`))
        .catch(() => toast.info(text));
    } else {
      toast.info(text);
    }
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
        2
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
            ].join(',')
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Metrics</h1>
          {loading && seriesRes !== null && <SectionSpinner label="Refreshing" />}
        </div>
        <div className="sbx-view-actions">
          <button
            type="button"
            className="sbx-btn"
            onClick={() => {
              recordAgentTelemetry({ kind: 'action', name: 'metrics_refresh' });
              void loadSeries();
            }}
            disabled={loading}
          >
            <IconRefresh size={13} /> Refresh
          </button>
        </div>
      </div>

      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span className="sbx-panel-title">Time series</span>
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
                <MenuGroupLabel>Rollup Step</MenuGroupLabel>
                <MenuRadioGroup
                  value={step}
                  onValueChange={(nextStep) => {
                    if (!nextStep) return;
                    setStep(nextStep);
                    updateRouteParams({ step: nextStep });
                    recordAgentTelemetry({
                      kind: 'action',
                      name: 'metrics_menu_step',
                      detail: { step: nextStep },
                    });
                  }}
                >
                  <MenuRadioItem value="10s">10s step</MenuRadioItem>
                  <MenuRadioItem value="1m">1m step</MenuRadioItem>
                  <MenuRadioItem value="5m">5m step</MenuRadioItem>
                  <MenuRadioItem value="1h">1h step</MenuRadioItem>
                </MenuRadioGroup>
              </MenuGroup>
              <MenuSeparator />
              <MenuGroup>
                <MenuGroupLabel>Display</MenuGroupLabel>
                <MenuCheckboxItem
                  value="quantiles"
                  checked={showQuantiles}
                  onCheckedChange={(checked) => {
                    setShowQuantiles(checked);
                    updateRouteParams({ quantiles: checked });
                  }}
                >
                  Overlay p95 / p99 Quantiles
                </MenuCheckboxItem>
                <MenuCheckboxItem
                  value="exemplars"
                  checked={showExemplarsOverlay}
                  onCheckedChange={(checked) => setShowExemplarsOverlay(checked)}
                >
                  Show Trace Exemplars
                </MenuCheckboxItem>
                <MenuItem
                  disabled={hiddenServices.size === 0}
                  onSelect={showAllSeries}
                >
                  Show All Series ({chart.series.length})
                </MenuItem>
              </MenuGroup>
              <MenuSeparator />
              <MenuGroup>
                <MenuGroupLabel>Query &amp; Export</MenuGroupLabel>
                <MenuItem onSelect={() => copyText('SiQL query', buildSiqlQuery())}>
                  Copy SiQL Query
                </MenuItem>
                <MenuItem onSelect={() => copyText('PromQL expression', buildPromQlQuery())}>
                  Copy PromQL Expression
                </MenuItem>
                <MenuItem onSelect={() => pivotToExplorer(buildSiqlQuery())}>
                  Pivot to Explorer SiQL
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
          {error && <div className="sbx-toast" role="alert">{error}</div>}

          {seriesRes === null && loading ? (
            <ChartSkeleton height={CHART_HEIGHT} variant="line" />
          ) : (
            <svg
              ref={svgRef}
              viewBox={`0 0 ${svgWidth} ${CHART_HEIGHT}`}
              style={{ width: '100%', height: CHART_HEIGHT, display: 'block', cursor: 'default' }}
              role="img"
              aria-label={`Time-series chart for ${selectedName}`}
              onPointerMove={handleSvgPointerMove}
              onPointerLeave={() => {
                setScrubPoint(null);
                setHoverIdx(null);
              }}
              onMouseLeave={() => {
                setScrubPoint(null);
                setHoverIdx(null);
              }}
            >
              {/* Horizontal Y Gridlines */}
              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const y = chart.padT + (1 - frac) * chart.plotH;
                const labelVal = (chart.maxVal * frac).toFixed(1);
                return (
                  <g key={frac}>
                    <line
                      x1={chart.padL}
                      y1={y}
                      x2={chart.padL + chart.plotW}
                      y2={y}
                      stroke="var(--border-hairline)"
                      strokeDasharray={frac === 0 ? undefined : '3 3'}
                    />
                    <text
                      x={chart.padL - 6}
                      y={y + 3}
                      textAnchor="end"
                      fill="var(--text-muted)"
                      fontSize={10}
                      fontFamily="var(--font-mono)"
                    >
                      {labelVal}
                    </text>
                  </g>
                );
              })}

              {/* Exact Plot-Area Crosshair Hit Surface */}
              <rect
                data-testid="metrics-plot-bounds"
                x={chart.padL}
                y={chart.padT}
                width={chart.plotW}
                height={chart.plotH}
                fill="transparent"
                style={{ cursor: 'crosshair' }}
              />

              {/* Multi-series Lines */}
              {chart.series
                .filter((s) => !hiddenServices.has(s.service))
                .map((s) => (
                  <g key={s.service} pointerEvents="none">
                    <path d={s.valPath} fill="none" stroke={s.color} strokeWidth={2.2} />
                    {showQuantiles && s.p95Path && (
                      <path
                        d={s.p95Path}
                        fill="none"
                        stroke="var(--sev-high)"
                        strokeWidth={1.5}
                        strokeDasharray="5 3"
                      />
                    )}
                    {showQuantiles && s.p99Path && (
                      <path
                        d={s.p99Path}
                        fill="none"
                        stroke="var(--sev-critical)"
                        strokeWidth={1.5}
                        strokeDasharray="2 3"
                      />
                    )}
                  </g>
                ))}

              {/* Interactive Crosshair Scrub Readout */}
              {scrubPoint && (() => {
                const rowLabels = scrubPoint.rows.map(
                  (r) =>
                    `${r.service}: ${r.pt.value.toFixed(1)}${
                      showQuantiles && r.pt.p95 !== undefined ? ` (p95 ${r.pt.p95.toFixed(1)})` : ''
                    }`
                );
                const maxLen = Math.max(14, ...rowLabels.map((l) => l.length));
                const maxAllowedW = Math.max(140, chart.plotW - 12);
                const cardW = Math.min(maxAllowedW, 340, Math.max(180, Math.ceil(maxLen * 6.4 + 18)));
                const cardH = 24 + scrubPoint.rows.length * 16;
                const maxCardX = Math.max(chart.padL + 4, chart.padL + chart.plotW - cardW);
                const cardX = Math.min(maxCardX, Math.max(chart.padL + 4, scrubPoint.x + 10));

                let minOccupiedY = Infinity;
                if (chart.toY) {
                  for (const r of scrubPoint.rows) {
                    minOccupiedY = Math.min(minOccupiedY, chart.toY(r.pt.value));
                    if (showQuantiles && r.pt.p99 !== undefined) {
                      minOccupiedY = Math.min(minOccupiedY, chart.toY(r.pt.p99));
                    }
                  }
                }
                for (const ex of chart.exemplars) {
                  if (ex.x >= cardX - 10 && ex.x <= cardX + cardW + 10) {
                    minOccupiedY = Math.min(minOccupiedY, ex.y - 8);
                  }
                }
                const placeLow = minOccupiedY < chart.padT + cardH + 14;
                const cardY = placeLow
                  ? Math.max(chart.padT + 4, chart.padT + chart.plotH - cardH - 6)
                  : chart.padT + 4;

                return (
                  <g data-testid="metrics-scrub-tooltip" pointerEvents="none">
                    <line
                      x1={scrubPoint.x}
                      y1={chart.padT}
                      x2={scrubPoint.x}
                      y2={chart.padT + chart.plotH}
                      stroke="var(--border-strong)"
                      strokeDasharray="3 3"
                    />
                    {hoverIdx === null && (
                      <g transform={`translate(${cardX}, ${cardY})`}>
                        <rect
                          width={cardW}
                          height={cardH}
                          rx={5}
                          fill="var(--bg-elevated)"
                          stroke="var(--border-strong)"
                        />
                        <text
                          x={8}
                          y={15}
                          fill="var(--text-muted)"
                          fontSize={10}
                          fontFamily="var(--font-mono)"
                        >
                          {formatShortTime(scrubPoint.timestamp)}
                        </text>
                        {scrubPoint.rows.map((r, rIdx) => (
                          <text
                            key={r.service}
                            x={8}
                            y={31 + rIdx * 16}
                            fill={r.color}
                            fontSize={10}
                            fontFamily="var(--font-mono)"
                          >
                            {rowLabels[rIdx]}
                          </text>
                        ))}
                      </g>
                    )}
                  </g>
                );
              })()}

              {/* Clickable Trace Exemplar Diamonds */}
              {showExemplarsOverlay &&
                chart.exemplars
                  .filter((ex) => !hiddenServices.has(ex.service))
                  .map((ex, idx) => {
                    const r = hoverIdx === idx ? 7.5 : 5.5;
                    const tipY = ex.y - 48 < chart.padT ? ex.y + 12 : ex.y - 48;
                    return (
                      <g
                        key={`${ex.pt.exemplar_trace_id}-${idx}`}
                        className="sbx-exemplar-node"
                        data-testid={
                          ex.isPrimaryForTrace
                            ? `exemplar-${ex.pt.exemplar_trace_id}`
                            : undefined
                        }
                        role="button"
                        tabIndex={0}
                        aria-label={`Jump to exemplar trace ${ex.pt.exemplar_trace_id} (row ${idx + 1})`}
                        style={{ cursor: 'pointer' }}
                        onMouseEnter={() => setHoverIdx(idx)}
                        onMouseLeave={() => setHoverIdx(null)}
                        onFocus={() => setHoverIdx(idx)}
                        onBlur={() => setHoverIdx(null)}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          if (chartWrapRef.current) {
                            setContextExemplar({
                              service: ex.service,
                              pt: ex.pt,
                              anchor: chartWrapRef.current,
                            });
                          }
                        }}
                        onClick={(e) => {
                          e.stopPropagation();
                          jumpToTraceWithTelemetry(ex.pt.exemplar_trace_id!, ex.pt.exemplar_span_id);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            jumpToTraceWithTelemetry(
                              ex.pt.exemplar_trace_id!,
                              ex.pt.exemplar_span_id
                            );
                          }
                        }}
                      >
                        <circle cx={ex.x} cy={ex.y} r={12} fill="transparent" />
                        <polygon
                          points={`${ex.x},${ex.y - r} ${ex.x + r},${ex.y} ${ex.x},${ex.y + r} ${ex.x - r},${ex.y}`}
                          fill="var(--sev-critical)"
                          stroke="#ffffff"
                          strokeWidth={1.3}
                        />
                        {hoverIdx === idx && (() => {
                          const tipW = Math.min(236, Math.max(140, chart.plotW - 4));
                          const tipX = Math.min(
                            Math.max(chart.padL, chart.padL + chart.plotW - tipW),
                            Math.max(chart.padL, ex.x - tipW / 2)
                          );
                          return (
                            <g aria-hidden="true" pointerEvents="none" transform={`translate(${tipX}, ${tipY})`}>
                              <rect
                                width={tipW}
                                height={38}
                                rx={4}
                                fill="var(--bg-elevated)"
                                stroke="var(--accent-cyan)"
                              />
                              <text
                                x={8}
                                y={15}
                                fill="var(--text-primary)"
                                fontSize={10}
                                fontFamily="var(--font-mono)"
                              >
                                {ex.service} · {ex.pt.value.toFixed(1)}
                                {ex.pt.p99 !== undefined ? ` (p99 ${ex.pt.p99.toFixed(1)})` : ''}
                              </text>
                              <text
                                x={8}
                                y={29}
                                fill="var(--text-muted)"
                                fontSize={9.5}
                                fontFamily="var(--font-mono)"
                              >
                                {ex.pt.exemplar_trace_id?.slice(0, 10)}…
                                {ex.pt.exemplar_span_id ? ` · ${ex.pt.exemplar_span_id.slice(0, 8)}` : ''}
                              </text>
                            </g>
                          );
                        })()}
                      </g>
                    );
                  })}

              {/* X-axis Start/End Timestamps */}
              {chart.minTs > 0 && (
                <>
                  <text
                    x={chart.padL}
                    y={CHART_HEIGHT - 8}
                    fill="var(--text-muted)"
                    fontSize={10}
                    fontFamily="var(--font-mono)"
                  >
                    {formatShortTime(chart.minTs)}
                  </text>
                  <text
                    x={chart.padL + chart.plotW}
                    y={CHART_HEIGHT - 8}
                    textAnchor="end"
                    fill="var(--text-muted)"
                    fontSize={10}
                    fontFamily="var(--font-mono)"
                  >
                    {formatShortTime(chart.maxTs)}
                  </text>
                </>
              )}
            </svg>
          )}

          {/* Controlled Popover for right-clicked SVG Exemplar diamond */}
          <Popover
            open={contextExemplar !== null}
            onOpenChange={(open) => {
              if (!open) setContextExemplar(null);
            }}
          >
            <PopoverContent
              anchor={contextExemplar?.anchor ?? null}
              side="top"
              align="center"
              className="sbx-m2b-popover-wide"
            >
              {contextExemplar && (
                <>
                  <PopoverArrow />
                  <div className="sbx-topbar-popover-head">
                    <PopoverTitle>Exemplar Preview · {contextExemplar.service}</PopoverTitle>
                    <PopoverClose aria-label="Close exemplar diamond preview">×</PopoverClose>
                  </div>
                  <PopoverDescription>
                    Trace sample captured at {formatNsTimestamp(contextExemplar.pt.timestamp)}.
                  </PopoverDescription>
                  <div className="sbx-ui-card-meta" style={{ marginTop: 8 }}>
                    <div className="sbx-ui-card-row">
                      <span>Sample value</span>
                      <span className="mono">{contextExemplar.pt.value.toFixed(2)}</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>p95 / p99</span>
                      <span className="mono">
                        {contextExemplar.pt.p95?.toFixed(1) ?? '—'} /{' '}
                        {contextExemplar.pt.p99?.toFixed(1) ?? '—'}
                      </span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Trace ID</span>
                      <span className="mono">{contextExemplar.pt.exemplar_trace_id}</span>
                    </div>
                  </div>
                  <div className="sbx-m2b-popover-actions">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-primary sbx-btn-xs"
                      onClick={() => {
                        const pt = contextExemplar.pt;
                        setContextExemplar(null);
                        jumpToTraceWithTelemetry(pt.exemplar_trace_id!, pt.exemplar_span_id);
                      }}
                    >
                      Inspect Waterfall
                    </button>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => {
                        const tid = contextExemplar.pt.exemplar_trace_id ?? '';
                        setContextExemplar(null);
                        pivotToExplorer(
                          `logs | where trace_id == "${escapeSiqlString(tid)}" | sort by timestamp desc | limit 200`
                        );
                      }}
                    >
                      Logs SiQL
                    </button>
                  </div>
                </>
              )}
            </PopoverContent>
          </Popover>

          {/* Interactive Series Legend Strip with Roving Focus, HoverCard Stats & Popover/Menu Controls */}
          <div className="sbx-m2b-chip-strip" role="group" aria-label="Chart series legend">
            {chart.series.map((s, idx) => {
              const isHidden = hiddenServices.has(s.service);
              const { stats } = s;
              return (
                <div key={s.service} className="sbx-m2b-chip-group">
                  <HoverCard delay={240} closeDelay={110}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-chip"
                          aria-pressed={!isHidden}
                          aria-label={`${s.service}${s.points.length > 0 ? ` ${stats.latest.toFixed(1)}` : ''} — Toggle series visibility`}
                          {...seriesRoving.getItemProps<HTMLButtonElement>(s.service, {
                            preferred: idx === 0,
                            props: {
                              style: { opacity: isHidden ? 0.45 : 1 },
                              onClick: () => {
                                seriesRoving.remember(s.service);
                                toggleServiceVisibility(s.service);
                              },
                            },
                          })}
                        >
                          <span
                            style={{ width: 8, height: 8, borderRadius: 2, background: s.color }}
                          />
                          <span>{s.service}</span>{' '}
                          {s.points.length > 0 && <span>{stats.latest.toFixed(1)}</span>}
                        </button>
                      }
                    />
                    <HoverCardContent side="top" align="start" className="sbx-m2b-popover-wide">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">
                          {s.service} · {selectedName}
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>min / avg / max</span>
                          <span className="mono">
                            {stats.min.toFixed(1)} / {stats.avg.toFixed(1)} / {stats.max.toFixed(1)}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>p50 / p95 / p99</span>
                          <span className="mono">
                            {stats.p50 !== null ? stats.p50.toFixed(1) : '—'} /{' '}
                            {stats.p95 !== null ? stats.p95.toFixed(1) : '—'} /{' '}
                            {stats.p99 !== null ? stats.p99.toFixed(1) : '—'}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Rate / Cadence</span>
                          <span className="mono">
                            {stats.ratePerSec !== null
                              ? `${stats.ratePerSec >= 0 ? '+' : ''}${stats.ratePerSec.toFixed(2)}/s`
                              : '—'}{' '}
                            ·{' '}
                            {stats.samplesPerMin !== null
                              ? `${stats.samplesPerMin.toFixed(1)} samp/m`
                              : `${s.points.length} pts`}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Trace exemplars</span>
                          <span className="mono">{stats.exemplarCount}</span>
                        </div>
                        <div className="sbx-m2b-card-note">
                          Click chip to {isHidden ? 'show' : 'hide'} series; use menu for pivots.
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>

                  <Popover>
                    <PopoverTrigger
                      stopPropagation
                      className="sbx-m2b-chip-menu-btn"
                      aria-label={`Chart series menu for ${s.service}`}
                    >
                      ⋯
                    </PopoverTrigger>
                    <PopoverContent side="top" align="start" className="sbx-m2b-popover-wide">
                      <PopoverArrow />
                      <div className="sbx-topbar-popover-head">
                        <PopoverTitle>{s.service} Series Breakdown</PopoverTitle>
                        <PopoverClose aria-label={`Close series options for ${s.service}`}>
                          ×
                        </PopoverClose>
                      </div>
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-row">
                          <span>Min / Max</span>
                          <span className="mono">
                            {stats.min.toFixed(2)} / {stats.max.toFixed(2)}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Avg / Latest</span>
                          <span className="mono">
                            {stats.avg.toFixed(2)} / {stats.latest.toFixed(2)}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>p50 / p95 / p99</span>
                          <span className="mono">
                            {stats.p50 !== null ? stats.p50.toFixed(1) : '—'} /{' '}
                            {stats.p95 !== null ? stats.p95.toFixed(1) : '—'} /{' '}
                            {stats.p99 !== null ? stats.p99.toFixed(1) : '—'}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Rate delta</span>
                          <span className="mono">
                            {stats.ratePerSec !== null
                              ? `${stats.ratePerSec >= 0 ? '+' : ''}${stats.ratePerSec.toFixed(3)}/s`
                              : '—'}
                          </span>
                        </div>
                        <Meter
                          value={stats.latest}
                          min={0}
                          max={Math.max(1, chart.maxVal)}
                          aria-label={`${s.service} latest value relative to window max`}
                        >
                          <MeterTrack className="sbx-progress-track">
                            <MeterIndicator className="sbx-progress-fill" />
                          </MeterTrack>
                        </Meter>
                      </div>
                      <div className="sbx-m2b-popover-actions">
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => toggleServiceVisibility(s.service)}
                        >
                          {isHidden ? 'Show' : 'Hide'}
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => isolateService(s.service)}
                        >
                          Isolate
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => pivotToExplorer(buildSiqlQuery(s.service))}
                        >
                          Explorer SiQL
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => pivotToTracesService(s.service)}
                        >
                          Traces
                        </button>
                      </div>
                    </PopoverContent>
                  </Popover>
                </div>
              );
            })}

            {hiddenServices.size > 0 && (
              <button
                type="button"
                className="sbx-btn sbx-btn-compact"
                aria-label="Restore all hidden series"
                {...seriesRoving.getItemProps<HTMLButtonElement>('__show_all__', {
                  props: { onClick: showAllSeries },
                })}
              >
                Show all
              </button>
            )}

            {showQuantiles && (
              <>
                <span className="mono" style={{ color: 'var(--sev-high)' }}>
                  -- p95
                </span>
                <span className="mono" style={{ color: 'var(--sev-critical-text)' }}>
                  ·· p99
                </span>
              </>
            )}
            <span className="mono" style={{ color: 'var(--sev-critical-text)' }}>
              ◆ Exemplar
            </span>
          </div>

          {/* Interactive Exemplar Preview Quick-Strip */}
          {chart.exemplars.length > 0 && (
            <div
              className="sbx-m2b-exemplar-quick-strip"
              role="group"
              aria-label="Quick exemplar trace previews"
            >
              <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                Exemplar previews:
              </span>
              {chart.exemplars.slice(0, 6).map((ex, idx) => {
                const traceId = ex.pt.exemplar_trace_id ?? `ex-${idx}`;
                const seriesStats = seriesStatsByService.get(ex.service);
                const delta =
                  seriesStats !== undefined ? ex.pt.value - seriesStats.avg : null;
                return (
                  <Popover key={`${traceId}-${idx}`}>
                    <PopoverTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-badge sbx-badge-low"
                          aria-label={`${ex.service} ${ex.pt.value.toFixed(1)} — Preview exemplar ${traceId} (#${idx + 1})`}
                          {...exemplarStripRoving.getItemProps<HTMLButtonElement>(
                            `${traceId}-${idx}`,
                            {
                              preferred: idx === 0,
                              props: {
                                onClick: () => exemplarStripRoving.remember(`${traceId}-${idx}`),
                              },
                            }
                          )}
                        >
                          <span aria-hidden="true">◆</span> {ex.service} {ex.pt.value.toFixed(1)}
                        </button>
                      }
                    />
                    <PopoverContent side="top" align="start" className="sbx-m2b-popover-wide">
                      <PopoverArrow />
                      <div className="sbx-topbar-popover-head">
                        <PopoverTitle>Exemplar · {ex.service}</PopoverTitle>
                        <PopoverClose aria-label={`Close preview for ${traceId}`}>×</PopoverClose>
                      </div>
                      <PopoverDescription>
                        Trace sample captured at {formatNsTimestamp(ex.pt.timestamp)}.
                      </PopoverDescription>
                      <div className="sbx-ui-card-meta" style={{ marginTop: 8 }}>
                        <div className="sbx-ui-card-row">
                          <span>Sample / Series avg</span>
                          <span className="mono">
                            {ex.pt.value.toFixed(2)}
                            {delta !== null
                              ? ` (${delta >= 0 ? '+' : ''}${delta.toFixed(1)})`
                              : ''}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>p50 / p95 / p99</span>
                          <span className="mono">
                            {ex.pt.p50?.toFixed(1) ?? '—'} / {ex.pt.p95?.toFixed(1) ?? '—'} /{' '}
                            {ex.pt.p99?.toFixed(1) ?? '—'}
                          </span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Trace ID</span>
                          <span className="mono">{traceId}</span>
                        </div>
                        {ex.pt.exemplar_span_id && (
                          <div className="sbx-ui-card-row">
                            <span>Span ID</span>
                            <span className="mono">{ex.pt.exemplar_span_id}</span>
                          </div>
                        )}
                      </div>
                      <div className="sbx-m2b-popover-actions">
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-primary sbx-btn-xs"
                          onClick={() =>
                            jumpToTraceWithTelemetry(
                              ex.pt.exemplar_trace_id!,
                              ex.pt.exemplar_span_id
                            )
                          }
                        >
                          Inspect Waterfall
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => copyText('Trace ID', traceId)}
                        >
                          Copy Trace ID
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() =>
                            pivotToExplorer(
                              `logs | where trace_id == "${escapeSiqlString(traceId)}" | sort by timestamp desc | limit 200`
                            )
                          }
                        >
                          Logs SiQL
                        </button>
                      </div>
                    </PopoverContent>
                  </Popover>
                );
              })}
            </div>
          )}
        </div>

        {chart.series.length > 0 && (
          <Collapsible open={statsOpen} onOpenChange={setStatsOpen}>
            <CollapsibleTrigger>
              <span>Series statistics matrix ({chart.series.length} services)</span>
              <IconChevronDown size={12} className="sbx-m2b-collapse-chevron" />
            </CollapsibleTrigger>
            <CollapsiblePanel>
              <div className="sbx-m2b-series-stats-grid">
                {chart.series.map((s) => (
                  <div key={s.service} className="sbx-m2b-series-stat-card">
                    <div className="sbx-ui-card-row">
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <span
                          style={{
                            width: 8,
                            height: 8,
                            borderRadius: 2,
                            background: s.color,
                          }}
                        />
                        <strong className="mono" style={{ fontSize: 11.5 }}>
                          {s.service}
                        </strong>
                      </span>
                      <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                        {s.points.length} pts · {s.stats.exemplarCount} ex
                      </span>
                    </div>
                    <div className="sbx-m2b-stat-kv">
                      <span>min {s.stats.min.toFixed(1)}</span>
                      <span>avg {s.stats.avg.toFixed(1)}</span>
                      <span>max {s.stats.max.toFixed(1)}</span>
                      <span>p50 {s.stats.p50 !== null ? s.stats.p50.toFixed(1) : '—'}</span>
                      <span>p95 {s.stats.p95 !== null ? s.stats.p95.toFixed(1) : '—'}</span>
                      <span>p99 {s.stats.p99 !== null ? s.stats.p99.toFixed(1) : '—'}</span>
                    </div>
                  </div>
                ))}
              </div>
            </CollapsiblePanel>
          </Collapsible>
        )}
      </div>

      {/* Captured Exemplars Table (Sortable & Selectable DataGrid with HoverCard & Popover previews) */}
      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={loading && seriesRes !== null ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">
            Trace exemplars ({seriesRes === null && loading ? '…' : chart.exemplars.length})
          </span>
        </div>

        {exemplarSelection.selected.length > 0 && (
          <div className="sbx-m2b-bulk-bar">
            <span className="mono">{exemplarSelection.selected.length} exemplars selected</span>
            <div className="sbx-pill-row">
              <button
                type="button"
                className="sbx-btn sbx-btn-compact"
                onClick={() => {
                  const firstKey = exemplarSelection.selected[0];
                  const idx = exemplarRowKeys.indexOf(firstKey);
                  const ex = idx >= 0 ? sortedExemplars[idx] : undefined;
                  if (ex?.pt.exemplar_trace_id) {
                    pivotToExplorer(
                      `logs | where trace_id == "${escapeSiqlString(ex.pt.exemplar_trace_id)}" | sort by timestamp desc | limit 200`
                    );
                  }
                }}
              >
                Explorer Trace Logs
              </button>
              <button
                type="button"
                className="sbx-btn sbx-btn-compact"
                onClick={() => exemplarSelection.setSelected([])}
              >
                Clear
              </button>
            </div>
          </div>
        )}

        <div className="sbx-m2b-grid-wrap sbx-scroll-x" style={{ minHeight: 168 }}>
          {seriesRes === null && loading ? (
            <div className="sbx-table-wrap sbx-table-scroll-sm">
              <table className="sbx-table">
                <tbody>
                  <TableSkeleton columns={7} rows={4} />
                </tbody>
              </table>
            </div>
          ) : (
            <DataGrid
              className="sbx-m2b-grid sbx-m2b-grid-exemplars"
              aria-label="Trace exemplars"
              multiple
              value={exemplarSelection.selected}
              onValueChange={(next) => exemplarSelection.setSelected(next)}
              sortKey={exemplarSort.key}
              sortDir={exemplarSort.direction}
              onSortChange={(sort) => {
                setExemplarSort(sort);
                recordAgentTelemetry({
                  kind: 'action',
                  name: 'metrics_exemplars_sort',
                  detail: sort,
                });
              }}
            >
              <DataGridHeader>
                <DataGridHeaderRow>
                  <DataGridColumn value="select" aria-label="Select all exemplars">
                    <button
                      type="button"
                      role="checkbox"
                      data-slot="data-grid-checkbox"
                      className="sbx-ui-data-grid-checkbox"
                      aria-label="Toggle all trace exemplars"
                      aria-checked={
                        sortedExemplars.length > 0 &&
                        exemplarSelection.selected.length === sortedExemplars.length
                          ? 'true'
                          : exemplarSelection.selected.length > 0
                          ? 'mixed'
                          : 'false'
                      }
                      data-checked={
                        sortedExemplars.length > 0 &&
                        exemplarSelection.selected.length === sortedExemplars.length
                          ? ''
                          : undefined
                      }
                      onClick={(e) => {
                        e.stopPropagation();
                        exemplarSelection.toggleAll();
                      }}
                    >
                      {sortedExemplars.length > 0 &&
                      exemplarSelection.selected.length === sortedExemplars.length ? (
                        <IconCheck size={11} />
                      ) : null}
                    </button>
                  </DataGridColumn>
                  <DataGridColumn value="timestamp" sortable>
                    Timestamp {sortIndicator(exemplarSort.key, exemplarSort.direction, 'timestamp')}
                  </DataGridColumn>
                  <DataGridColumn value="service" sortable>
                    Service {sortIndicator(exemplarSort.key, exemplarSort.direction, 'service')}
                  </DataGridColumn>
                  <DataGridColumn value="value" sortable>
                    Sample Value {sortIndicator(exemplarSort.key, exemplarSort.direction, 'value')}
                  </DataGridColumn>
                  <DataGridColumn value="p95" sortable>
                    p95 / p99 {sortIndicator(exemplarSort.key, exemplarSort.direction, 'p95')}
                  </DataGridColumn>
                  <DataGridColumn value="trace" sortable>
                    Trace ID {sortIndicator(exemplarSort.key, exemplarSort.direction, 'trace')}
                  </DataGridColumn>
                  <DataGridColumn value="span">Span ID</DataGridColumn>
                  <DataGridColumn value="actions" aria-label="Exemplar actions" />
                </DataGridHeaderRow>
              </DataGridHeader>
              <DataGridBody>
                {sortedExemplars.length === 0 ? (
                  <DataGridEmpty>
                    No trace exemplars attached to current metric window.
                  </DataGridEmpty>
                ) : (
                  sortedExemplars.map((ex, i) => {
                    const rowKey = `${ex.pt.exemplar_trace_id ?? 'ex'}-${i}`;
                    const traceId = ex.pt.exemplar_trace_id ?? '';
                    const seriesStats = seriesStatsByService.get(ex.service);
                    return (
                      <DataGridRow key={rowKey} value={rowKey} className="sbx-fade-in">
                        <DataGridCell>
                          <DataGridCheckbox
                            value={rowKey}
                            aria-label={`Select exemplar ${traceId} row ${i + 1}`}
                          >
                            {exemplarSelection.isSelected(rowKey) ? <IconCheck size={11} /> : null}
                          </DataGridCheckbox>
                        </DataGridCell>
                        <DataGridCell className="mono">
                          <ExpandableSegment>{formatNsTimestamp(ex.pt.timestamp)}</ExpandableSegment>
                        </DataGridCell>
                        <DataGridCell className="mono">
                          <ExpandableSegment>{ex.service}</ExpandableSegment>
                        </DataGridCell>
                        <DataGridCell className="mono">{ex.pt.value.toFixed(1)}</DataGridCell>
                        <DataGridCell className="mono">
                          {ex.pt.p95?.toFixed(1) ?? '—'} / {ex.pt.p99?.toFixed(1) ?? '—'}
                        </DataGridCell>
                        <DataGridCell className="mono">
                          <HoverCard delay={240} closeDelay={100}>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  className="sbx-link-btn"
                                  style={{ width: '100%', textAlign: 'left' }}
                                  aria-label={`${traceId} — Jump to trace row ${i + 1}`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    jumpToTraceWithTelemetry(traceId, ex.pt.exemplar_span_id);
                                  }}
                                >
                                  <ExpandableSegment>{traceId}</ExpandableSegment>
                                </button>
                              }
                            />
                            <HoverCardContent side="top" align="start" stopPropagation>
                              <HoverCardArrow />
                              <div className="sbx-ui-card-meta">
                                <div className="sbx-ui-card-title">Trace Exemplar Preview</div>
                                <div className="sbx-ui-card-row">
                                  <span>Service</span>
                                  <span className="mono">{ex.service}</span>
                                </div>
                                <div className="sbx-ui-card-row">
                                  <span>Sample / Avg</span>
                                  <span className="mono">
                                    {ex.pt.value.toFixed(2)} /{' '}
                                    {seriesStats ? seriesStats.avg.toFixed(2) : '—'}
                                  </span>
                                </div>
                                <div className="sbx-ui-card-row">
                                  <span>p95 / p99</span>
                                  <span className="mono">
                                    {ex.pt.p95?.toFixed(1) ?? '—'} / {ex.pt.p99?.toFixed(1) ?? '—'}
                                  </span>
                                </div>
                                <div className="sbx-m2b-card-note">
                                  Click to jump directly to trace waterfall.
                                </div>
                              </div>
                            </HoverCardContent>
                          </HoverCard>
                        </DataGridCell>
                        <DataGridCell className="mono">
                          {ex.pt.exemplar_span_id ? (
                            <button
                              type="button"
                              className="sbx-link-btn mono"
                              style={{ width: '100%', textAlign: 'left', overflow: 'hidden', display: 'block' }}
                              aria-label={`${ex.pt.exemplar_span_id} — Jump to span row ${i + 1}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                jumpToTraceWithTelemetry(traceId, ex.pt.exemplar_span_id);
                              }}
                            >
                              <ExpandableSegment>{ex.pt.exemplar_span_id}</ExpandableSegment>
                            </button>
                          ) : (
                            '—'
                          )}
                        </DataGridCell>
                        <DataGridCell style={{ textAlign: 'right' }}>
                          <div className="sbx-m2b-row-actions">
                            <Popover>
                              <PopoverTrigger
                                stopPropagation
                                render={
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    aria-label={`Preview exemplar ${traceId} row ${i + 1}`}
                                  >
                                    <IconEye size={11} /> Preview
                                  </button>
                                }
                              />
                              <PopoverContent
                                side="top"
                                align="end"
                                className="sbx-m2b-popover-wide"
                                stopPropagation
                              >
                                <PopoverArrow />
                                <div className="sbx-topbar-popover-head">
                                  <PopoverTitle>Exemplar · {ex.service}</PopoverTitle>
                                  <PopoverClose aria-label={`Close exemplar row preview ${i + 1}`}>
                                    ×
                                  </PopoverClose>
                                </div>
                                <div className="sbx-ui-card-meta">
                                  <div className="sbx-ui-card-row">
                                    <span>Metric</span>
                                    <span className="mono">{selectedName}</span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Timestamp</span>
                                    <span className="mono">{formatNsTimestamp(ex.pt.timestamp)}</span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Value / p95 / p99</span>
                                    <span className="mono">
                                      {ex.pt.value.toFixed(1)} / {ex.pt.p95?.toFixed(1) ?? '—'} /{' '}
                                      {ex.pt.p99?.toFixed(1) ?? '—'}
                                    </span>
                                  </div>
                                  <div className="sbx-ui-card-row">
                                    <span>Trace ID</span>
                                    <span className="mono">{traceId}</span>
                                  </div>
                                </div>
                                <div className="sbx-m2b-popover-actions">
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                    onClick={() =>
                                      jumpToTraceWithTelemetry(traceId, ex.pt.exemplar_span_id)
                                    }
                                  >
                                    Inspect Waterfall
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() =>
                                      pivotToExplorer(
                                        `logs | where trace_id == "${escapeSiqlString(traceId)}" | sort by timestamp desc | limit 200`
                                      )
                                    }
                                  >
                                    Logs SiQL
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() => copyText('Trace ID', traceId)}
                                  >
                                    Copy ID
                                  </button>
                                </div>
                              </PopoverContent>
                            </Popover>

                            <button
                              type="button"
                              className="sbx-btn sbx-btn-primary sbx-btn-xs"
                              aria-label={`Inspect Waterfall for ${traceId} row ${i + 1}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                jumpToTraceWithTelemetry(traceId, ex.pt.exemplar_span_id);
                              }}
                            >
                              <IconTraces size={11} /> Inspect Waterfall
                            </button>
                          </div>
                        </DataGridCell>
                      </DataGridRow>
                    );
                  })
                )}
              </DataGridBody>
            </DataGrid>
          )}
        </div>
      </div>
    </div>
  );
}
