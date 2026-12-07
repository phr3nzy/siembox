import { useState } from 'react';
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from '@ui-sdk/react/collapsible';
import { Meter, MeterIndicator, MeterTrack } from '@ui-sdk/react/meter';
import {
  IconExplorer,
  IconMetrics,
  IconMoreVertical,
  IconTraces,
  IconChevronDown,
  Menu,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuTrigger,
  SectionSpinner,
  TableSkeleton,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
  useRovingFocus,
} from '@siembox/ui/react';
import type { CommandFocus, OverviewResponse, OverviewStreamStats, SiemTabId } from '../../types';
import { formatBytes, formatCompactCount, formatCompressionRatio, formatNumber } from '../../utils/format';
import { recordAgentTelemetry } from '../../agent/consoleAgent';

const STREAM_LABELS: Record<string, string> = {
  logs: 'Logs',
  spans: 'Spans',
  metrics: 'Metrics',
};

function buildFallbackStreams(posture: OverviewResponse | null): OverviewStreamStats[] {
  const epsBySignal: Record<string, number> = {
    logs: posture?.ingest_logs_eps ?? 0,
    spans: posture?.ingest_spans_eps ?? 0,
    metrics: posture?.ingest_metrics_eps ?? 0,
  };
  if (posture?.streams && posture.streams.length > 0) {
    return posture.streams.map((st) => ({
      ...st,
      ingest_eps: st.ingest_eps ?? epsBySignal[st.signal] ?? 0,
    }));
  }
  const retLogs = posture?.retention_logs_days ?? 30;
  const retMetrics = posture?.retention_metrics_days ?? 90;
  return (['logs', 'spans', 'metrics'] as const).map((signal) => ({
    signal,
    ingest_eps: epsBySignal[signal] ?? 0,
    total_rows: 0,
    cold_rows: 0,
    l0_rows: 0,
    l0_raw_bytes: 0,
    hot_rows: 0,
    raw_bytes: 0,
    storage_bytes: 0,
    saved_bytes: 0,
    compression_ratio: 0,
    compression_pct: 0,
    segment_count: 0,
    l0_segments: 0,
    l1_segments: 0,
    retention_days: signal === 'metrics' ? retMetrics : retLogs,
  }));
}

export interface OverviewStreamsPanelProps {
  posture: OverviewResponse | null;
  loading: boolean;
  onJumpToSiem: (opts: { tab: SiemTabId }) => void;
  onJumpToTraces: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onPivotExplorer: (query: string) => void;
  onJumpToMetrics?: (metricName?: string) => void;
  onPivotPosture: (opts?: { asset?: string; focus?: CommandFocus }) => void;
}

export function OverviewStreamsPanel({
  posture,
  loading,
  onJumpToSiem,
  onJumpToTraces,
  onPivotExplorer,
  onJumpToMetrics,
  onPivotPosture,
}: OverviewStreamsPanelProps) {
  const [streamsTab, setStreamsTab] = useState<'streams' | 'compaction'>('streams');
  const [tieringOpen, setTieringOpen] = useState(false);

  const streamRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: 'logs',
  });

  const streams = buildFallbackStreams(posture);
  const totalStoredRecords = streams.reduce((acc, st) => acc + (st.total_rows ?? 0), 0);
  const l0Segs = posture?.l0_segments ?? 0;
  const l1Segs = posture?.l1_segments ?? 0;
  const coldRows = posture?.cold_rows ?? 0;

  return (
    <div
      className="sbx-panel sbx-section-dim"
      data-testid="overview-streams-panel"
      data-refreshing={loading && posture !== null ? 'true' : 'false'}
    >
      <Tabs
        value={streamsTab}
        onValueChange={(next) => {
          const tab = next === 'compaction' ? 'compaction' : 'streams';
          setStreamsTab(tab);
          recordAgentTelemetry({
            kind: 'action',
            name: 'overview_streams_tab',
            detail: { tab },
          });
        }}
      >
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <h2 className="sbx-panel-title">Telemetry streams</h2>
            {loading && <SectionSpinner label="Loading" />}
            {posture && (
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                {formatCompactCount(totalStoredRecords)} records,{' '}
                {formatCompactCount(posture.metric_series ?? 0)} series
              </span>
            )}
          </div>
          <TabsList aria-label="Telemetry streams views">
            <TabsTab value="streams">Streams</TabsTab>
            <TabsTab value="compaction">Compaction &amp; Retention</TabsTab>
            <TabsIndicator />
          </TabsList>
        </div>

        <TabsPanel value="streams">
          <div className="sbx-table-wrap sbx-table-scroll-sm" style={{ minHeight: 220 }}>
            <table className="sbx-table sbx-table-compact" style={{ minWidth: 552 }}>
              <colgroup>
                <col style={{ width: 92 }} />
                <col style={{ width: 60 }} />
                <col style={{ width: 48 }} />
                <col style={{ width: 68 }} />
                <col style={{ width: 68 }} />
                <col style={{ width: 48 }} />
                <col style={{ width: 52 }} />
                <col style={{ width: 116 }} />
              </colgroup>
              <thead>
                <tr>
                  <th>Stream</th>
                  <th>Records</th>
                  <th>EPS</th>
                  <th>Raw</th>
                  <th>On disk</th>
                  <th>Ratio</th>
                  <th>Segs</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {posture === null && loading ? (
                  <TableSkeleton columns={8} rows={3} />
                ) : (
                  streams.map((st) => {
                    const comp = formatCompressionRatio(st.raw_bytes, st.storage_bytes);
                    const label = STREAM_LABELS[st.signal] ?? st.signal;
                    const l0Only = st.storage_bytes === 0 && st.l0_rows > 0;
                    const jumpStream = () => {
                      streamRoving.remember(st.signal);
                      if (st.signal === 'spans') {
                        onJumpToTraces(undefined, 'waterfall');
                      } else if (st.signal === 'metrics') {
                        if (onJumpToMetrics) onJumpToMetrics();
                        else onPivotExplorer('metrics | sort by timestamp desc | limit 200');
                      } else {
                        onPivotExplorer('logs | sort by timestamp desc | limit 200');
                      }
                    };
                    return (
                      <tr key={st.signal}>
                        <td style={{ fontWeight: 500 }}>
                          <button
                            type="button"
                            className="sbx-m2b-inline-btn"
                            aria-label={`${label} ${st.retention_days}d`}
                            {...streamRoving.getItemProps<HTMLButtonElement>(st.signal, {
                              props: { onClick: jumpStream },
                            })}
                          >
                            <span>{label}</span>{' '}
                            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                              {st.retention_days}d
                            </span>
                          </button>
                        </td>
                        <td className="mono" title={formatNumber(st.total_rows, 0)}>
                          {formatCompactCount(st.total_rows)}
                        </td>
                        <td className="mono" style={{ color: 'var(--text-secondary)' }}>
                          {formatNumber(st.ingest_eps ?? 0, 1)}
                        </td>
                        <td className="mono">
                          {l0Only ? (
                            <span style={{ color: 'var(--text-muted)' }}>pending</span>
                          ) : (
                            formatBytes(st.raw_bytes)
                          )}
                        </td>
                        <td className="mono">
                          {l0Only ? (
                            <span style={{ color: 'var(--text-muted)' }}>—</span>
                          ) : (
                            formatBytes(st.storage_bytes)
                          )}
                        </td>
                        <td>
                          {comp ? (
                            <span
                              className={`sbx-badge ${
                                comp.isCompressing ? 'sbx-badge-ok' : 'sbx-badge-low'
                              }`}
                              title={comp.savedPctText ?? undefined}
                            >
                              {comp.ratioText}
                            </span>
                          ) : (
                            <span className="mono" style={{ color: 'var(--text-muted)' }}>
                              —
                            </span>
                          )}
                        </td>
                        <td
                          className="mono"
                          title={`${formatNumber(st.l0_segments, 0)} L0 / ${formatNumber(st.l1_segments, 0)} L1`}
                        >
                          {formatCompactCount(st.segment_count)}
                          {st.l1_segments > 0 && (
                            <span style={{ color: 'var(--text-muted)', fontSize: 10 }}>
                              {' '}
                              /{formatCompactCount(st.l1_segments)}L1
                            </span>
                          )}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div className="sbx-m2b-row-actions">
                            {st.signal === 'spans' ? (
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-compact"
                                onClick={() => onJumpToTraces(undefined, 'waterfall')}
                              >
                                <IconTraces size={10} /> Traces
                              </button>
                            ) : st.signal === 'metrics' ? (
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-compact"
                                onClick={() =>
                                  onJumpToMetrics
                                    ? onJumpToMetrics()
                                    : onPivotExplorer('metrics | sort by timestamp desc | limit 200')
                                }
                              >
                                <IconMetrics size={10} /> Metrics
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-compact"
                                onClick={() =>
                                  onPivotExplorer('logs | sort by timestamp desc | limit 200')
                                }
                              >
                                <IconExplorer size={10} /> Explorer
                              </button>
                            )}
                            <Menu>
                              <MenuTrigger
                                stopPropagation
                                className="sbx-m2b-icon-btn"
                                aria-label={`Actions for ${st.signal} stream`}
                              >
                                <IconMoreVertical size={12} />
                              </MenuTrigger>
                              <MenuContent align="end" sideOffset={4} stopPropagation>
                                <MenuGroup>
                                  <MenuGroupLabel>{label} Pivots</MenuGroupLabel>
                                  <MenuItem
                                    onSelect={() => {
                                      recordAgentTelemetry({
                                        kind: 'action',
                                        name: 'overview_stream_pivot_explorer',
                                        detail: { signal: st.signal },
                                      });
                                      onPivotExplorer(
                                        `${st.signal} | sort by timestamp desc | limit 200`
                                      );
                                    }}
                                  >
                                    Pivot to Explorer SiQL
                                  </MenuItem>
                                  <MenuItem onSelect={() => onJumpToTraces(undefined, 'waterfall')}>
                                    Pivot to Traces
                                  </MenuItem>
                                  <MenuItem onSelect={() => onJumpToSiem({ tab: 'signals' })}>
                                    Pivot to SIEM
                                  </MenuItem>
                                  <MenuItem onSelect={() => onPivotPosture({ focus: 'toxic' })}>
                                    Pivot to Posture
                                  </MenuItem>
                                </MenuGroup>
                              </MenuContent>
                            </Menu>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </TabsPanel>

        <TabsPanel value="compaction">
          <div className="sbx-m2b-compaction-grid">
            {streams.map((st) => {
              const label = STREAM_LABELS[st.signal] ?? st.signal;
              const l1Pct =
                st.segment_count > 0 ? Math.round((st.l1_segments / st.segment_count) * 100) : 0;
              const comp = formatCompressionRatio(st.raw_bytes, st.storage_bytes);
              return (
                <div key={st.signal} className="sbx-m2b-compaction-card">
                  <div className="sbx-ui-card-row">
                    <strong style={{ fontSize: 12 }}>{label}</strong>
                    <span className="sbx-badge sbx-badge-low">{st.retention_days}d</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>Throughput</span>
                    <span className="mono">{formatNumber(st.ingest_eps ?? 0, 1)} EPS</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>L1 Compacted</span>
                    <span className="mono">
                      {st.l1_segments}/{st.segment_count} ({l1Pct}%)
                    </span>
                  </div>
                  <Meter value={l1Pct} min={0} max={100} aria-label={`${label} L1 compaction ratio`}>
                    <MeterTrack className="sbx-progress-track">
                      <MeterIndicator className="sbx-progress-fill" />
                    </MeterTrack>
                  </Meter>
                  <div className="sbx-ui-card-row">
                    <span>L0 backlog</span>
                    <span className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {formatCompactCount(st.l0_rows)} rows · {comp?.ratioText ?? '—'}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </TabsPanel>
      </Tabs>

      <Collapsible open={tieringOpen} onOpenChange={setTieringOpen}>
        <CollapsibleTrigger>
          <span>Tiering &amp; compaction pipeline</span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              {formatCompactCount(l0Segs)} uncompacted · {formatCompactCount(l1Segs)} compacted · buffer{' '}
              {formatBytes(posture?.wal_bytes ?? 0)}
            </span>
            <IconChevronDown size={12} className="sbx-m2b-collapse-chevron" />
          </span>
        </CollapsibleTrigger>
        <CollapsiblePanel>
          <div className="sbx-ui-card-meta">
            <div className="sbx-ui-card-row">
              <span>Memory buffer utilization</span>
              <span className="mono">
                {posture
                  ? `${formatBytes(posture.hot_ring_bytes)} / ${formatBytes(posture.hot_ring_cap_bytes ?? 0)} (${formatNumber(posture.hot_events ?? 0, 0)} events)`
                  : '—'}
              </span>
            </div>
            <div className="sbx-ui-card-row">
              <span>Buffered awaiting flush</span>
              <span className="mono">
                {formatNumber(posture?.l0_buffered_rows ?? 0, 0)} rows (
                {formatBytes(posture?.l0_buffered_bytes ?? 0)})
              </span>
            </div>
            <div className="sbx-ui-card-row">
              <span>Cold stored rows</span>
              <span className="mono">{formatNumber(coldRows, 0)}</span>
            </div>
          </div>
        </CollapsiblePanel>
      </Collapsible>
    </div>
  );
}
