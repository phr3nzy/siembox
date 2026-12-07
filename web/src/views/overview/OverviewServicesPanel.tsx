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
  IconCheck,
  IconExplorer,
  IconMoreVertical,
  IconTraces,
  Menu,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuTrigger,
  SectionSpinner,
  TableSkeleton,
  useSelection,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { CommandFocus, ServiceRED, SiemTabId } from '../../types';
import { escapeSiqlString, formatCompactCount, formatDurationMs } from '../../utils/format';
import { recordAgentTelemetry } from '../../agent/consoleAgent';

function sortIconFor(
  activeKey: string | null,
  activeDir: DataGridSortDirection,
  colKey: string
): string {
  if (activeKey !== colKey || activeDir === 'none') return '↕';
  return activeDir === 'ascending' ? '↑' : '↓';
}

function hasSpanMetrics(svc: ServiceRED): boolean {
  return (
    svc.requests > 0 &&
    ((svc.p50_ms ?? 0) > 0 || svc.p95_ms > 0 || (svc.p99_ms ?? 0) > 0)
  );
}

function formatServiceLatency(svc: ServiceRED, val: number | undefined): string {
  if (val === undefined || val === null || !Number.isFinite(val)) return '—';
  if (val <= 0 && !hasSpanMetrics(svc)) return '—';
  return formatDurationMs(val);
}

export interface OverviewServicesPanelProps {
  services: ServiceRED[] | null;
  serviceEdges: number;
  loading: boolean;
  onJumpToTraces: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onPivotExplorer: (query: string) => void;
  onJumpToSiem: (opts: { tab: SiemTabId; filter?: string }) => void;
  onPivotPosture: (opts?: { asset?: string; focus?: CommandFocus }) => void;
}

export function OverviewServicesPanel({
  services,
  serviceEdges,
  loading,
  onJumpToTraces,
  onPivotExplorer,
  onJumpToSiem,
  onPivotPosture,
}: OverviewServicesPanelProps) {
  const [serviceSort, setServiceSort] = useState<{
    key: string | null;
    direction: DataGridSortDirection;
  }>({ key: null, direction: 'none' });

  const instrumentedServices = (services ?? []).filter((s) => hasSpanMetrics(s));
  const healthyServices = instrumentedServices.filter((s) => s.errors === 0).length;

  const sortedServices = useMemo(() => {
    const list = [...(services ?? [])];
    if (!serviceSort.key || serviceSort.direction === 'none') return list;
    const mul = serviceSort.direction === 'ascending' ? 1 : -1;
    list.sort((a, b) => {
      switch (serviceSort.key) {
        case 'service':
          return mul * a.service.localeCompare(b.service);
        case 'requests':
          return mul * (a.requests - b.requests);
        case 'error_rate':
          return mul * (a.error_rate - b.error_rate);
        case 'p50_ms':
          return mul * ((a.p50_ms ?? 0) - (b.p50_ms ?? 0));
        case 'p95_ms':
          return mul * (a.p95_ms - b.p95_ms);
        case 'p99_ms':
          return mul * ((a.p99_ms ?? 0) - (b.p99_ms ?? 0));
        default:
          return 0;
      }
    });
    return list;
  }, [services, serviceSort]);

  const serviceOrder = useMemo(
    () => sortedServices.map((s) => s.service),
    [sortedServices]
  );

  const serviceSelection = useSelection({
    order: serviceOrder,
    multiple: true,
  });

  return (
    <div
      className="sbx-panel sbx-section-dim"
      data-refreshing={loading && services !== null ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <h2 className="sbx-panel-title">Services</h2>
          {loading && <SectionSpinner label="Loading" />}
          {services && services.length > 0 && (
            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              {instrumentedServices.length > 0
                ? `${healthyServices}/${instrumentedServices.length} error-free`
                : `${services.length} log-derived`}
              {serviceEdges > 0 ? `, ${serviceEdges} edges` : ''}
            </span>
          )}
        </div>
        {serviceSelection.selected.length > 0 ? (
          <div className="sbx-m2b-header-bulk">
            <span className="mono">{serviceSelection.selected.length} selected</span>
            <button
              type="button"
              className="sbx-btn sbx-btn-compact"
              onClick={() => {
                if (serviceSelection.selected.length === 0) return;
                const pred = serviceSelection.selected
                  .map((svc) => `service == "${escapeSiqlString(svc)}"`)
                  .join(' or ');
                const anyWithSpans = serviceSelection.selected.some((svcName) => {
                  const found = (services ?? []).find((s) => s.service === svcName);
                  return found ? hasSpanMetrics(found) : false;
                });
                const signal = anyWithSpans ? 'spans' : 'logs';
                onPivotExplorer(`${signal} | where ${pred} | sort by timestamp desc | limit 200`);
              }}
            >
              Open in Explorer
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-compact"
              onClick={() => serviceSelection.setSelected([])}
            >
              Clear
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => onJumpToTraces(undefined, 'topology')}
          >
            Service map
          </button>
        )}
      </div>

      <div className="sbx-table-wrap" style={{ minHeight: 248 }}>
        {services === null && loading ? (
          <div className="sbx-table-wrap sbx-table-scroll-sm">
            <table className="sbx-table sbx-table-compact">
              <tbody>
                <TableSkeleton columns={7} rows={6} />
              </tbody>
            </table>
          </div>
        ) : (
          <DataGrid
            className="sbx-m2b-grid sbx-m2b-grid-services"
            aria-label="Services RED metrics"
            multiple
            value={serviceSelection.selected}
            onValueChange={(next, details) => {
              serviceSelection.setSelected(next);
              recordAgentTelemetry({
                kind: 'action',
                name: 'overview_services_select',
                detail: { count: next.length, reason: details.reason },
              });
            }}
            sortKey={serviceSort.key}
            sortDir={serviceSort.direction}
            onSortChange={(sort) => {
              setServiceSort(sort);
              recordAgentTelemetry({
                kind: 'action',
                name: 'overview_services_sort',
                detail: sort,
              });
            }}
          >
            <DataGridHeader>
              <DataGridHeaderRow>
                <DataGridColumn value="select" aria-label="Select all services">
                  <button
                    type="button"
                    role="checkbox"
                    data-slot="data-grid-checkbox"
                    className="sbx-ui-data-grid-checkbox"
                    aria-label="Toggle all services"
                    aria-checked={
                      sortedServices.length > 0 &&
                      serviceSelection.selected.length === sortedServices.length
                        ? 'true'
                        : serviceSelection.selected.length > 0
                        ? 'mixed'
                        : 'false'
                    }
                    data-checked={
                      sortedServices.length > 0 &&
                      serviceSelection.selected.length === sortedServices.length
                        ? ''
                        : undefined
                    }
                    onClick={(e) => {
                      e.stopPropagation();
                      serviceSelection.toggleAll();
                    }}
                  >
                    {sortedServices.length > 0 &&
                    serviceSelection.selected.length === sortedServices.length ? (
                      <IconCheck size={11} />
                    ) : null}
                  </button>
                </DataGridColumn>
                <DataGridColumn value="service" sortable>
                  Service {sortIconFor(serviceSort.key, serviceSort.direction, 'service')}
                </DataGridColumn>
                <DataGridColumn value="requests" sortable>
                  Reqs {sortIconFor(serviceSort.key, serviceSort.direction, 'requests')}
                </DataGridColumn>
                <DataGridColumn value="error_rate" sortable>
                  Err % {sortIconFor(serviceSort.key, serviceSort.direction, 'error_rate')}
                </DataGridColumn>
                <DataGridColumn value="p50_ms" sortable>
                  p50 {sortIconFor(serviceSort.key, serviceSort.direction, 'p50_ms')}
                </DataGridColumn>
                <DataGridColumn value="p95_ms" sortable>
                  p95 {sortIconFor(serviceSort.key, serviceSort.direction, 'p95_ms')}
                </DataGridColumn>
                <DataGridColumn value="p99_ms" sortable>
                  p99 {sortIconFor(serviceSort.key, serviceSort.direction, 'p99_ms')}
                </DataGridColumn>
                <DataGridColumn value="actions" aria-label="Service actions" />
              </DataGridHeaderRow>
            </DataGridHeader>
            <DataGridBody>
              {sortedServices.length === 0 ? (
                <DataGridEmpty>
                  <EmptyState title="No span telemetry ingested yet." />
                </DataGridEmpty>
              ) : (
                sortedServices.map((svc) => {
                  const errPct = svc.error_rate * 100;
                  const traceBacked = hasSpanMetrics(svc);

                  return (
                    <DataGridRow key={svc.service} value={svc.service}>
                      <DataGridCell>
                        <DataGridCheckbox
                          value={svc.service}
                          aria-label={`Select service ${svc.service}`}
                        >
                          {serviceSelection.isSelected(svc.service) ? <IconCheck size={11} /> : null}
                        </DataGridCheckbox>
                      </DataGridCell>
                      <DataGridCell className="mono" style={{ fontWeight: 500 }}>
                        <button
                          type="button"
                          className="sbx-m2b-inline-btn"
                          style={{ maxWidth: '100%' }}
                          aria-label={`Service ${svc.service}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            if (traceBacked) {
                              onJumpToTraces(svc.service, 'waterfall');
                            } else {
                              onPivotExplorer(
                                `logs | where service == "${escapeSiqlString(svc.service)}" | sort by timestamp desc | limit 200`
                              );
                            }
                          }}
                        >
                          <span
                            style={{
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {svc.service}
                          </span>
                        </button>
                      </DataGridCell>
                      <DataGridCell className="mono">
                        {svc.requests > 0 ? formatCompactCount(svc.requests) : '—'}
                      </DataGridCell>
                      <DataGridCell>
                        {svc.requests === 0 ? (
                          <span className="sbx-badge sbx-badge-low" title="Log-derived service (no spans)">
                            logs
                          </span>
                        ) : (
                          <span
                            className={`sbx-badge ${
                              errPct >= 2
                                ? 'sbx-badge-critical'
                                : errPct > 0
                                ? 'sbx-badge-high'
                                : 'sbx-badge-ok'
                            }`}
                          >
                            {errPct >= 10 ? errPct.toFixed(1) : errPct.toFixed(2)}%
                          </span>
                        )}
                      </DataGridCell>
                      <DataGridCell className="mono">
                        {formatServiceLatency(svc, svc.p50_ms)}
                      </DataGridCell>
                      <DataGridCell className="mono">
                        {formatServiceLatency(svc, svc.p95_ms)}
                      </DataGridCell>
                      <DataGridCell className="mono">
                        {formatServiceLatency(svc, svc.p99_ms)}
                      </DataGridCell>
                      <DataGridCell style={{ textAlign: 'right' }}>
                        <div className="sbx-m2b-row-actions">
                          {traceBacked ? (
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-compact"
                              aria-label={`Traces for ${svc.service}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                onJumpToTraces(svc.service, 'waterfall');
                              }}
                            >
                              <IconTraces size={11} /> Traces
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-compact"
                              aria-label={`Logs for ${svc.service}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                onPivotExplorer(
                                  `logs | where service == "${escapeSiqlString(svc.service)}" | sort by timestamp desc | limit 200`
                                );
                              }}
                            >
                              <IconExplorer size={11} /> Logs
                            </button>
                          )}
                          <Menu>
                            <MenuTrigger
                              stopPropagation
                              className="sbx-m2b-icon-btn"
                              aria-label={`Quick pivots for service ${svc.service}`}
                            >
                              <IconMoreVertical size={12} />
                            </MenuTrigger>
                            <MenuContent align="end" sideOffset={4} stopPropagation>
                              <MenuGroup>
                                <MenuGroupLabel>{svc.service} Pivots</MenuGroupLabel>
                                <MenuItem
                                  onSelect={() =>
                                    onPivotExplorer(
                                      `logs | where service == "${escapeSiqlString(svc.service)}" | sort by timestamp desc | limit 200`
                                    )
                                  }
                                >
                                  Service logs (log-derived)
                                </MenuItem>
                                <MenuItem
                                  onSelect={() => onJumpToTraces(svc.service, 'waterfall')}
                                >
                                  Trace waterfall (trace-derived)
                                </MenuItem>
                                <MenuItem
                                  onSelect={() => onJumpToTraces(svc.service, 'topology')}
                                >
                                  Service topology (trace-derived)
                                </MenuItem>
                                <MenuItem
                                  onSelect={() =>
                                    onPivotExplorer(
                                      `spans | where service == "${escapeSiqlString(svc.service)}" | sort by timestamp desc | limit 200`
                                    )
                                  }
                                >
                                  Service spans (SiQL)
                                </MenuItem>
                                <MenuItem
                                  onSelect={() =>
                                    onJumpToSiem({
                                      tab: 'signals',
                                      filter: `service == "${escapeSiqlString(svc.service)}"`,
                                    })
                                  }
                                >
                                  SIEM signals
                                </MenuItem>
                                <MenuItem onSelect={() => onPivotPosture({ asset: svc.service })}>
                                  Asset posture
                                </MenuItem>
                              </MenuGroup>
                            </MenuContent>
                          </Menu>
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
