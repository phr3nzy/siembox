import { useMemo, useState } from 'react';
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
  ExpandableSegment,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconCheck,
  IconEye,
  IconTraces,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverTitle,
  PopoverTrigger,
  TableSkeleton,
  useSelection,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import { recordAgentTelemetry } from '../../agent/consoleAgent';
import type { MetricSeriesResponse } from '../../types';
import { escapeSiqlString, formatNsTimestamp } from '../../utils/format';
import {
  sortIndicator,
  type ChartExemplar,
  type SeriesSummaryStats,
} from './metricsUtils';

interface ExemplarsTableProps {
  selectedName: string;
  step: string;
  loading: boolean;
  seriesRes: MetricSeriesResponse | null;
  chartHasSeries: boolean;
  exemplars: ChartExemplar[];
  seriesStatsByService: Map<string, SeriesSummaryStats>;
  onSwitchTo1hStep: () => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onPivotTracesService: (service: string) => void;
  onPivotExplorer: (query: string) => void;
  onCopyText: (label: string, text: string) => void;
}

const EXEMPLAR_GRID_STYLE = {
  gridTemplateColumns:
    '32px minmax(112px, 1fr) minmax(96px, 0.9fr) minmax(132px, 0.95fr) minmax(114px, 0.9fr) minmax(112px, 1fr) minmax(104px, 0.9fr) minmax(204px, auto)',
  columnGap: 12,
  minWidth: 960,
} as const;

export function ExemplarsTable({
  selectedName,
  step,
  loading,
  seriesRes,
  chartHasSeries,
  exemplars,
  seriesStatsByService,
  onSwitchTo1hStep,
  onJumpToTrace,
  onPivotTracesService,
  onPivotExplorer,
  onCopyText,
}: ExemplarsTableProps) {
  const [exemplarSort, setExemplarSort] = useState<{
    key: string | null;
    direction: DataGridSortDirection;
  }>({ key: null, direction: 'none' });

  const sortedExemplars = useMemo(() => {
    const list = [...exemplars];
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
  }, [exemplars, exemplarSort]);

  const exemplarRowKeys = useMemo(
    () => sortedExemplars.map((ex, i) => `${ex.pt.exemplar_trace_id ?? 'ex'}-${i}`),
    [sortedExemplars],
  );

  const exemplarSelection = useSelection({
    order: exemplarRowKeys,
    multiple: true,
  });

  return (
    <div
      className="sbx-panel sbx-section-dim"
      data-refreshing={loading && seriesRes !== null ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <h2 className="sbx-panel-title">
          Trace exemplars ({seriesRes === null && loading ? '…' : exemplars.length})
        </h2>
        {exemplarSelection.selected.length > 0 && (
          <div className="sbx-m2b-header-bulk">
            <span className="mono">{exemplarSelection.selected.length} selected</span>
            <button
              type="button"
              className="sbx-btn sbx-btn-compact"
              onClick={() => {
                const traceIds = exemplarSelection.selected
                  .map((key) => {
                    const idx = exemplarRowKeys.indexOf(key);
                    return idx >= 0 ? sortedExemplars[idx]?.pt.exemplar_trace_id : undefined;
                  })
                  .filter((id): id is string => Boolean(id));
                if (traceIds.length === 0) return;
                const pred = traceIds
                  .map((id) => `trace_id == "${escapeSiqlString(id)}"`)
                  .join(' or ');
                onPivotExplorer(`logs | where ${pred} | sort by timestamp desc | limit 200`);
              }}
            >
              Open in Explorer
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-compact"
              onClick={() => exemplarSelection.setSelected([])}
            >
              Clear
            </button>
          </div>
        )}
      </div>

      <div className="sbx-table-wrap sbx-m2b-grid-wrap" style={{ minHeight: 168 }}>
        {seriesRes === null && loading ? (
          <table className="sbx-table">
            <tbody>
              <TableSkeleton columns={7} rows={4} />
            </tbody>
          </table>
        ) : (
          <DataGrid
            className="sbx-m2b-grid sbx-m2b-grid-exemplars"
            style={{ minWidth: 640 }}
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
              <DataGridHeaderRow style={EXEMPLAR_GRID_STYLE}>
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
                <DataGridColumn value="timestamp" sortable style={{ whiteSpace: 'nowrap' }}>
                  Timestamp {sortIndicator(exemplarSort.key, exemplarSort.direction, 'timestamp')}
                </DataGridColumn>
                <DataGridColumn value="service" sortable style={{ whiteSpace: 'nowrap' }}>
                  Service {sortIndicator(exemplarSort.key, exemplarSort.direction, 'service')}
                </DataGridColumn>
                <DataGridColumn value="value" sortable style={{ whiteSpace: 'nowrap' }}>
                  Sample Value {sortIndicator(exemplarSort.key, exemplarSort.direction, 'value')}
                </DataGridColumn>
                <DataGridColumn value="p95" sortable style={{ whiteSpace: 'nowrap' }}>
                  p95 / p99 {sortIndicator(exemplarSort.key, exemplarSort.direction, 'p95')}
                </DataGridColumn>
                <DataGridColumn value="trace" sortable style={{ whiteSpace: 'nowrap' }}>
                  Trace ID {sortIndicator(exemplarSort.key, exemplarSort.direction, 'trace')}
                </DataGridColumn>
                <DataGridColumn value="span" style={{ whiteSpace: 'nowrap' }}>
                  Span ID
                </DataGridColumn>
                <DataGridColumn value="actions" aria-label="Exemplar actions" />
              </DataGridHeaderRow>
            </DataGridHeader>
            <DataGridBody>
              {sortedExemplars.length === 0 ? (
                <DataGridEmpty>
                  <span>No trace exemplars in current window.</span>
                  {chartHasSeries && step !== '1h' && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      style={{ marginLeft: 8 }}
                      onClick={onSwitchTo1hStep}
                    >
                      Switch to 1h step
                    </button>
                  )}
                </DataGridEmpty>
              ) : (
                sortedExemplars.map((ex, i) => {
                  const rowKey = `${ex.pt.exemplar_trace_id ?? 'ex'}-${i}`;
                  const traceId = ex.pt.exemplar_trace_id ?? '';
                  const seriesStats = seriesStatsByService.get(ex.service);
                  return (
                    <DataGridRow key={rowKey} value={rowKey} style={EXEMPLAR_GRID_STYLE}>
                      <DataGridCell>
                        <DataGridCheckbox
                          value={rowKey}
                          aria-label={`Select exemplar ${traceId} row ${i + 1}`}
                        >
                          {exemplarSelection.isSelected(rowKey) ? <IconCheck size={11} /> : null}
                        </DataGridCheckbox>
                      </DataGridCell>
                      <DataGridCell className="mono" title={formatNsTimestamp(ex.pt.timestamp)}>
                        <ExpandableSegment>
                          {formatNsTimestamp(ex.pt.timestamp).slice(11, 19)}
                        </ExpandableSegment>
                      </DataGridCell>
                      <DataGridCell className="mono">
                        <button
                          type="button"
                          className="sbx-m2b-inline-btn"
                          style={{ maxWidth: '100%' }}
                          aria-label={`${ex.service} — Traces for ${ex.service} row ${i + 1}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            onPivotTracesService(ex.service);
                          }}
                        >
                          <ExpandableSegment>{ex.service}</ExpandableSegment>
                        </button>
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
                                  onJumpToTrace(traceId, ex.pt.exemplar_span_id);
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
                            style={{
                              width: '100%',
                              textAlign: 'left',
                              overflow: 'hidden',
                              display: 'block',
                            }}
                            aria-label={`${ex.pt.exemplar_span_id} — Jump to span row ${i + 1}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              onJumpToTrace(traceId, ex.pt.exemplar_span_id);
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
                                  onClick={() => onJumpToTrace(traceId, ex.pt.exemplar_span_id)}
                                >
                                  Inspect Waterfall
                                </button>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() =>
                                    onPivotExplorer(
                                      `logs | where trace_id == "${escapeSiqlString(traceId)}" | sort by timestamp desc | limit 200`,
                                    )
                                  }
                                >
                                  Logs SiQL
                                </button>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() => onCopyText('Trace ID', traceId)}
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
                              onJumpToTrace(traceId, ex.pt.exemplar_span_id);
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
  );
}
