import type { DataGridSortDirection } from '@siembox/ui/react';
import type { MetricSamplePoint, MetricSeriesResponse } from '../../types';
import { escapeSiqlString } from '../../utils/format';

export const SERIES_COLORS = ['#38bdf8', '#a855f7', '#10b981', '#f59e0b', '#f43f5e'];
export const CHART_HEIGHT = 250;

export function toSeconds(ts: number): number {
  if (ts > 1e15) return ts / 1e9;
  if (ts > 1e12) return ts / 1e3;
  return ts;
}

export function sortIndicator(
  activeKey: string | null,
  activeDir: DataGridSortDirection,
  colKey: string,
): string {
  if (activeKey !== colKey || activeDir === 'none') return '↕';
  return activeDir === 'ascending' ? '↑' : '↓';
}

export interface SeriesSummaryStats {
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

export interface MappedSeries {
  service: string;
  color: string;
  points: MetricSamplePoint[];
  stats: SeriesSummaryStats;
  valPath: string;
  p95Path: string;
  p99Path: string;
}

export interface ChartExemplar {
  service: string;
  color: string;
  pt: MetricSamplePoint;
  x: number;
  y: number;
  isPrimaryForTrace: boolean;
}

export interface MetricsChartModel {
  series: MappedSeries[];
  minTs: number;
  maxTs: number;
  spanTs: number;
  maxVal: number;
  exemplars: ChartExemplar[];
  padL: number;
  padR: number;
  padT: number;
  padB: number;
  plotW: number;
  plotH: number;
  toX?: (ts: number) => number;
  toY?: (v: number) => number;
}

export function computeSeriesStats(points: MetricSamplePoint[]): SeriesSummaryStats {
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

export function buildMetricsChartModel(
  seriesRes: MetricSeriesResponse | null,
  showQuantiles: boolean,
  svgWidth: number,
): MetricsChartModel {
  const padL = 54;
  const padT = 18;
  const padB = 30;
  const series = seriesRes?.series ?? [];
  const padR = svgWidth >= 640 && series.length > 0 && series.length <= 4 ? 124 : 24;
  const plotW = Math.max(120, svgWidth - padL - padR);
  const plotH = CHART_HEIGHT - padT - padB;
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
      exemplars: [],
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
      showQuantiles ? pt.p95 ?? 0 : 0,
    );
  }
  maxVal *= 1.12;

  const toX = (ts: number) =>
    allPoints.length === 1 || minTs === maxTs
      ? padL + plotW / 2
      : padL + ((ts - minTs) / spanTs) * plotW;
  const toY = (v: number) => padT + plotH - (v / maxVal) * plotH;

  const seenExemplarIds = new Set<string>();
  const exemplars: ChartExemplar[] = [];

  const mappedSeries: MappedSeries[] = series.map((s, sIdx) => {
    const color = SERIES_COLORS[sIdx % SERIES_COLORS.length];
    const sorted = [...s.points].sort((a, b) => a.timestamp - b.timestamp);
    const stats = computeSeriesStats(sorted);
    const valPath = sorted
      .map(
        (p, i) => `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.value).toFixed(1)}`,
      )
      .join(' ');
    const p95Path = sorted
      .filter((p) => p.p95 !== undefined)
      .map(
        (p, i) =>
          `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.p95 ?? p.value).toFixed(1)}`,
      )
      .join(' ');
    const p99Path = sorted
      .filter((p) => p.p99 !== undefined)
      .map(
        (p, i) =>
          `${i === 0 ? 'M' : 'L'} ${toX(p.timestamp).toFixed(1)} ${toY(p.p99 ?? p.value).toFixed(1)}`,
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
}

export function buildMetricSiqlQuery(metricName: string, serviceFilter?: string): string {
  const escapedMetric = escapeSiqlString(metricName);
  if (serviceFilter) {
    return `metrics | where name == "${escapedMetric}" and service == "${escapeSiqlString(serviceFilter)}" | sort by timestamp desc | limit 200`;
  }
  return `metrics | where name == "${escapedMetric}" | sort by timestamp desc | limit 200`;
}

export function buildMetricPromQlQuery(
  metricName: string,
  step: string,
  showQuantiles: boolean,
  serviceFilter?: string,
): string {
  const metricIdent = metricName.replace(/[^a-zA-Z0-9_:]/g, '_');
  const labels = serviceFilter ? `{service="${serviceFilter}"}` : '';
  return showQuantiles
    ? `histogram_quantile(0.95, sum by (le, service) (rate(${metricIdent}_bucket${labels}[${step}])))`
    : `rate(${metricIdent}${labels}[${step}])`;
}
