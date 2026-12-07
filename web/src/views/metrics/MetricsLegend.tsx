import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  useRovingFocus,
} from '@siembox/ui/react';
import { buildMetricSiqlQuery, type MetricsChartModel } from './metricsUtils';

interface MetricsLegendProps {
  selectedName: string;
  chart: MetricsChartModel;
  svgWidth: number;
  showQuantiles: boolean;
  showExemplarsOverlay: boolean;
  hiddenServices: Set<string>;
  onToggleService: (svc: string) => void;
  onShowAll: () => void;
  onPivotExplorer: (query: string) => void;
  onPivotTracesService: (service: string) => void;
}

export function MetricsLegend({
  selectedName,
  chart,
  svgWidth,
  showQuantiles,
  showExemplarsOverlay,
  hiddenServices,
  onToggleService,
  onShowAll,
  onPivotExplorer,
  onPivotTracesService,
}: MetricsLegendProps) {
  const seriesRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
  });

  if (chart.series.length === 0) return null;

  const directLabelsCoverAll =
    svgWidth >= 640 && chart.series.length <= 4 && hiddenServices.size === 0;
  const visibleSeries = chart.series.filter((s) => !hiddenServices.has(s.service));
  const hasQuantileData =
    showQuantiles && visibleSeries.some((s) => Boolean(s.p95Path) || Boolean(s.p99Path));
  const hasVisibleExemplars =
    showExemplarsOverlay && chart.exemplars.some((ex) => !hiddenServices.has(ex.service));

  // U16: Hide series legend when direct end-of-line labels cover <= 4 visible series;
  // only render compact quantile / exemplar key indicators when overlay data exists.
  if (directLabelsCoverAll && !hasQuantileData && !hasVisibleExemplars) {
    return null;
  }

  return (
    <div className="sbx-m2b-chip-strip" role="group" aria-label="Chart series legend">
      {!directLabelsCoverAll &&
        chart.series.map((s, idx) => {
          const isHidden = hiddenServices.has(s.service);
          const { stats } = s;
          return (
            <HoverCard key={s.service} delay={240} closeDelay={110}>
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
                          onToggleService(s.service);
                        },
                      },
                    })}
                  >
                    <span style={{ width: 8, height: 8, borderRadius: 2, background: s.color }} />
                    <span>{s.service}</span>
                    {s.points.length > 0 && <span> {stats.latest.toFixed(1)}</span>}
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
                        ? (() => {
                            const normRate = Math.abs(stats.ratePerSec) < 0.005 ? 0 : stats.ratePerSec;
                            return `${normRate > 0 ? '+' : ''}${normRate.toFixed(2)}/s`;
                          })()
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
                  <div className="sbx-m2b-popover-actions">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onPivotExplorer(buildMetricSiqlQuery(selectedName, s.service))}
                    >
                      Open in Explorer
                    </button>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onPivotTracesService(s.service)}
                    >
                      Traces
                    </button>
                  </div>
                </div>
              </HoverCardContent>
            </HoverCard>
          );
        })}

      {hiddenServices.size > 0 && (
        <button
          type="button"
          className="sbx-btn sbx-btn-compact"
          aria-label="Restore all hidden series"
          {...seriesRoving.getItemProps<HTMLButtonElement>('__show_all__', {
            props: { onClick: onShowAll },
          })}
        >
          Show all
        </button>
      )}

      {hasQuantileData && (
        <>
          <span className="mono" style={{ color: 'var(--sev-high)', fontSize: 11 }}>
            -- p95
          </span>
          <span className="mono" style={{ color: 'var(--sev-critical-text)', fontSize: 11 }}>
            ·· p99
          </span>
        </>
      )}

      {hasVisibleExemplars && (
        <span className="mono" style={{ color: 'var(--sev-critical-text)', fontSize: 11 }}>
          ◆ Exemplar
        </span>
      )}
    </div>
  );
}
