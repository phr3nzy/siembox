import React from 'react';
import {
  Waterfall,
  WaterfallAxis,
  WaterfallBar,
  WaterfallCell,
  WaterfallColumnHeader,
  WaterfallHeaderRow,
  WaterfallIndicator,
  WaterfallMark,
  WaterfallRow,
  WaterfallRowHeader,
  WaterfallTick,
  visibleWaterfallRows,
  type WaterfallController,
} from '@ui-sdk/react/waterfall';
import {
  ExpandableSegment,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  ResizablePanel,
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaCorner,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
  SkeletonBar,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
} from '@siembox/ui/react';
import { recordAgentTelemetry } from '../../agent/consoleAgent';
import type { SpanRecord, TraceDetailResponse } from '../../types';
import { formatDurationNs, formatNsTimestamp, severityRank } from '../../utils/format';
import { SpanInspector } from './SpanInspector';
import { buildWaterfallModel, formatCompactMs, type SpanMeta } from './tracesUtils';

interface TraceWaterfallPaneProps {
  traceDetail: TraceDetailResponse | null;
  detailLoading: boolean;
  tracesLoading: boolean;
  detailTab: 'spans' | 'logs';
  tabInstant: boolean;
  waterfallCtrl: WaterfallController;
  waterfallModel: ReturnType<typeof buildWaterfallModel>;
  expandedSpans: string[];
  criticalOnly: boolean;
  zoomRange: [number, number] | null;
  selectedSpanId: string | null;
  activeSpan: SpanRecord | null;
  activeSpanMeta?: SpanMeta;
  expandedLogIdx: number | null;
  resolvedContainer: HTMLElement | undefined;
  onDetailTabChange: (tab: 'spans' | 'logs') => void;
  onExpandedSpansChange: (next: string[]) => void;
  onToggleCriticalOnly: () => void;
  onZoomChange: (next: [number, number]) => void;
  onSelectSpan: (spanId: string, tab?: 'spans' | 'logs') => void;
  onFilterService: (service: string) => void;
  onPivotExplorer: (query: string) => void;
  onToggleLogIdx: (idx: number) => void;
}

export function TraceWaterfallPane({
  traceDetail,
  detailLoading,
  tracesLoading,
  detailTab,
  tabInstant,
  waterfallCtrl,
  waterfallModel,
  expandedSpans,
  criticalOnly,
  zoomRange,
  selectedSpanId,
  activeSpan,
  activeSpanMeta,
  expandedLogIdx,
  resolvedContainer,
  onDetailTabChange,
  onExpandedSpansChange,
  onToggleCriticalOnly,
  onZoomChange,
  onSelectSpan,
  onFilterService,
  onPivotExplorer,
  onToggleLogIdx,
}: TraceWaterfallPaneProps) {
  const activeWaterfallItems = criticalOnly ? waterfallModel.criticalItems : waterfallModel.items;
  const visibleRows = visibleWaterfallRows(activeWaterfallItems, expandedSpans);
  const fullRange: [number, number] = [0, waterfallModel.totalDurationMs];
  const effectiveRange = zoomRange ?? fullRange;

  const zoomWaterfall = (factor: number) => {
    const [start, end] = effectiveRange;
    const total = fullRange[1];
    const center = (start + end) / 2;
    const nextHalf = Math.max(0.05, Math.min(((end - start) * factor) / 2, total / 2));
    const from = Math.min(Math.max(0, center - nextHalf), Math.max(0, total - nextHalf * 2));
    onZoomChange([from, Math.min(total, from + nextHalf * 2)]);
  };

  return (
    <ResizablePanel
      defaultSize={72}
      minSize={40}
      className="sbx-panel sbx-split-pane sbx-section-dim"
      data-refreshing={detailLoading && traceDetail !== null ? 'true' : 'false'}
    >
      {(detailLoading || tracesLoading) && !traceDetail ? (
        <div
          aria-busy="true"
          aria-label="Loading trace waterfall"
          style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}
        >
          <div className="sbx-panel-header">
            <div style={{ display: 'grid', gap: 5, minWidth: 0, flex: '1 1 180px' }}>
              <SkeletonBar width="min(260px, 100%)" height={14} />
              <SkeletonBar width="min(190px, 100%)" height={11} />
            </div>
            <SkeletonBar width="min(210px, 100%)" height={28} radius={6} />
          </div>
          <div
            className="sbx-panel-body sbx-split-scroll"
            style={{ display: 'grid', alignContent: 'start', gap: 10 }}
          >
            {Array.from({ length: 6 }, (_, idx) => (
              <SkeletonBar key={idx} width="100%" height={34} radius={5} />
            ))}
            <SkeletonBar width="100%" height={138} radius={6} />
          </div>
        </div>
      ) : !traceDetail ? (
        <div
          className="sbx-split-scroll"
          style={{ padding: 28, color: 'var(--text-muted)', textAlign: 'center' }}
        >
          Select a trace to inspect its span waterfall and critical path.
        </div>
      ) : (
        <Tabs
          value={detailTab}
          onValueChange={(next) => {
            if (next === 'spans' || next === 'logs') {
              onDetailTabChange(next);
            }
          }}
          style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, gap: 0 }}
        >
          <div className="sbx-panel-header">
            <div style={{ minWidth: 0 }}>
              <div className="mono sbx-wrap-anywhere" style={{ fontWeight: 600, fontSize: 12.5 }}>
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
                <span>{traceDetail.spans?.length ?? 0} spans</span>
                <span>{traceDetail.critical_path_span_ids?.length ?? 0} critical path</span>
              </div>
            </div>
            <TabsList aria-label="Trace detail sections">
              <TabsTab value="spans">Span Waterfall ({traceDetail.spans?.length ?? 0})</TabsTab>
              <TabsTab value="logs">Correlated Logs ({traceDetail.logs?.length ?? 0})</TabsTab>
              <TabsIndicator />
            </TabsList>
          </div>

          <TabsPanel
            value="spans"
            style={{
              flex: 1,
              minHeight: 0,
              display: detailTab === 'spans' ? 'flex' : 'none',
              flexDirection: 'column',
            }}
          >
            <ScrollArea className="sbx-traces-scroll" type="auto">
              <ScrollAreaViewport role="region" aria-label="Span waterfall and inspector">
                <ScrollAreaContent>
                  <div
                    className="sbx-panel-body sbx-tab-stage"
                    data-instant={tabInstant ? 'true' : 'false'}
                    style={{ display: 'grid', alignContent: 'start', gap: 12 }}
                  >
                    <div className="sbx-wf-toolbar">
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => waterfallCtrl.expandAll()}
                        >
                          Expand all
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => waterfallCtrl.collapseAll()}
                        >
                          Collapse all
                        </button>
                        <button
                          type="button"
                          className={`sbx-chip ${criticalOnly ? 'active' : ''}`}
                          aria-pressed={criticalOnly}
                          onClick={onToggleCriticalOnly}
                        >
                          Critical path only
                        </button>
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => zoomWaterfall(0.5)}
                        >
                          Zoom +
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => zoomWaterfall(2)}
                        >
                          Zoom -
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => onZoomChange(fullRange)}
                        >
                          Reset zoom
                        </button>
                      </div>
                    </div>

                    <Waterfall
                      aria-label="Trace span waterfall"
                      className="sbx-traces-waterfall"
                      items={activeWaterfallItems}
                      controller={waterfallCtrl}
                      range={effectiveRange}
                      expanded={expandedSpans}
                      onExpandedChange={onExpandedSpansChange}
                      value={selectedSpanId}
                      onValueChange={(nextSpanId) => {
                        if (!nextSpanId) return;
                        onSelectSpan(nextSpanId);
                        recordAgentTelemetry({
                          kind: 'action',
                          name: 'traces_select_span',
                          detail: { traceId: traceDetail.trace_id, spanId: nextSpanId },
                        });
                      }}
                      getBarLabel={(item, { start, duration }) => {
                        const meta = waterfallModel.metaMap.get(item.value);
                        const selfTxt = meta ? formatDurationNs(meta.selfTimeNs) : '';
                        return `${item.label}, starts at ${start}, lasts ${duration}${
                          selfTxt ? `, self time ${selfTxt}` : ''
                        }`;
                      }}
                    >
                      <WaterfallHeaderRow>
                        <WaterfallColumnHeader>Span</WaterfallColumnHeader>
                        <WaterfallColumnHeader aria-label="Timeline">
                          <WaterfallAxis maxTicks={5}>
                            {({ ticks }) => {
                              const [rangeStart, rangeEnd] = effectiveRange;
                              const spanMs = Math.max(0.001, rangeEnd - rangeStart);
                              return ticks
                                .filter((tick) => ((tick.time - rangeStart) / spanMs) * 100 <= 64)
                                .map((tick) => (
                                  <WaterfallTick key={tick.time} time={tick.time}>
                                    {tick.label}
                                  </WaterfallTick>
                                ));
                            }}
                          </WaterfallAxis>
                          <WaterfallMark time={waterfallModel.totalDurationMs}>
                            Trace End
                          </WaterfallMark>
                        </WaterfallColumnHeader>
                        <WaterfallColumnHeader>Duration</WaterfallColumnHeader>
                      </WaterfallHeaderRow>

                      {visibleRows.map(({ item }) => {
                        const meta = waterfallModel.metaMap.get(item.value);
                        if (!meta) return null;
                        const { span, isCritical, isErr, selfTimeNs, startOffsetMs } = meta;
                        const hasChildren = Boolean(item.children && item.children.length > 0);
                        const attrEntries = Object.entries(span.attrs ?? {});
                        return (
                          <WaterfallRow
                            key={item.value}
                            value={item.value}
                            data-testid={`waterfall-span-${span.span_id}`}
                            data-critical={isCritical ? 'true' : undefined}
                            data-error={isErr ? 'true' : undefined}
                            className={selectedSpanId === span.span_id ? 'selected' : ''}
                          >
                            <WaterfallRowHeader title={`${span.service} :: ${span.operation}`}>
                              <div className="sbx-wf-row-meta">
                                {hasChildren && (
                                  <WaterfallIndicator aria-hidden="true">▸</WaterfallIndicator>
                                )}
                                <span className="sbx-badge sbx-badge-low sbx-wf-svc-badge">
                                  {span.service}
                                </span>
                                {isCritical && (
                                  <span
                                    className="sbx-badge sbx-badge-high sbx-wf-status-chip"
                                    title="On trace critical path"
                                  >
                                    CRITICAL PATH
                                  </span>
                                )}
                                {isErr && (
                                  <span
                                    className="sbx-badge sbx-badge-critical sbx-wf-status-chip"
                                    title={span.status_msg || 'Span status ERROR'}
                                  >
                                    ERROR
                                  </span>
                                )}
                              </div>
                              <span className="mono sbx-wf-op" title={span.operation}>
                                {span.operation}
                              </span>
                            </WaterfallRowHeader>

                            <WaterfallBar
                              data-critical={isCritical ? 'true' : undefined}
                              data-error={isErr ? 'true' : undefined}
                            >
                              <HoverCard delay={280} closeDelay={120} container={resolvedContainer}>
                                <HoverCardTrigger
                                  aria-label={`${span.service} ${span.operation} (${formatDurationNs(span.duration_ns)})`}
                                  render={<span className="sbx-wf-bar-hit" aria-hidden="true" />}
                                />
                                <HoverCardContent
                                  side="top"
                                  align="center"
                                  container={resolvedContainer}
                                >
                                  <HoverCardArrow />
                                  <div className="sbx-ui-card-meta">
                                    <div className="sbx-ui-card-title mono">
                                      {span.service} :: {span.operation}
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>Duration / Self-time</span>
                                      <span className="mono">
                                        {formatDurationNs(span.duration_ns)} /{' '}
                                        {formatDurationNs(selfTimeNs)}
                                      </span>
                                    </div>
                                    <div className="sbx-ui-card-row">
                                      <span>Start offset / Status</span>
                                      <span className="mono">
                                        +{formatCompactMs(startOffsetMs)} · {span.status_code}
                                      </span>
                                    </div>
                                    {span.status_msg && (
                                      <div
                                        className="mono"
                                        style={{ fontSize: 11, color: 'var(--sev-critical-text)' }}
                                      >
                                        {span.status_msg}
                                      </div>
                                    )}
                                    {attrEntries.slice(0, 3).map(([k, v]) => (
                                      <div key={k} className="sbx-ui-card-row">
                                        <span className="mono">{k}</span>
                                        <span
                                          className="mono"
                                          style={{
                                            maxWidth: 160,
                                            overflow: 'hidden',
                                            textOverflow: 'ellipsis',
                                          }}
                                        >
                                          {v}
                                        </span>
                                      </div>
                                    ))}
                                    <div
                                      style={{
                                        display: 'flex',
                                        gap: 6,
                                        flexWrap: 'wrap',
                                        marginTop: 4,
                                      }}
                                    >
                                      <button
                                        type="button"
                                        className="sbx-btn sbx-btn-xs"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          onSelectSpan(span.span_id, 'logs');
                                        }}
                                      >
                                        Correlated Logs
                                      </button>
                                      <button
                                        type="button"
                                        className="sbx-btn sbx-btn-xs sbx-btn-primary"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          onPivotExplorer(
                                            `logs | where trace_id == "${span.trace_id}" and span_id == "${span.span_id}" | limit 200`,
                                          );
                                        }}
                                      >
                                        Explorer Logs
                                      </button>
                                    </div>
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </WaterfallBar>

                            <WaterfallCell className="sbx-wf-duration-cell">
                              <span>{formatDurationNs(span.duration_ns)}</span>
                            </WaterfallCell>
                          </WaterfallRow>
                        );
                      })}
                    </Waterfall>

                    {activeSpan && (
                      <SpanInspector
                        activeSpan={activeSpan}
                        activeSpanMeta={activeSpanMeta}
                        onFilterService={onFilterService}
                        onPivotExplorer={onPivotExplorer}
                      />
                    )}
                  </div>
                </ScrollAreaContent>
              </ScrollAreaViewport>
              <ScrollAreaScrollbar orientation="vertical">
                <ScrollAreaThumb />
              </ScrollAreaScrollbar>
              <ScrollAreaScrollbar orientation="horizontal">
                <ScrollAreaThumb />
              </ScrollAreaScrollbar>
              <ScrollAreaCorner />
            </ScrollArea>
          </TabsPanel>

          <TabsPanel
            value="logs"
            style={{
              flex: 1,
              minHeight: 0,
              display: detailTab === 'logs' ? 'flex' : 'none',
              flexDirection: 'column',
            }}
          >
            <ScrollArea className="sbx-traces-scroll" type="auto">
              <ScrollAreaViewport role="region" aria-label="Correlated trace logs">
                <ScrollAreaContent>
                  <div
                    className="sbx-table-wrap sbx-tab-stage"
                    data-instant={tabInstant ? 'true' : 'false'}
                  >
                    <table className="sbx-table" style={{ minWidth: 756 }}>
                      <colgroup>
                        <col style={{ width: 226 }} />
                        <col style={{ width: 84 }} />
                        <col style={{ width: 128 }} />
                        <col style={{ width: 144 }} />
                        <col />
                      </colgroup>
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
                        {(traceDetail.logs ?? []).length === 0 ? (
                          <tr>
                            <td
                              colSpan={5}
                              style={{
                                textAlign: 'center',
                                padding: 20,
                                color: 'var(--text-muted)',
                              }}
                            >
                              No correlated logs recorded on this trace.
                            </td>
                          </tr>
                        ) : (
                          (traceDetail.logs ?? []).map((lg, i) => {
                            const isExpanded = expandedLogIdx === i;
                            return (
                              <React.Fragment key={lg.seq ?? i}>
                                <tr
                                  style={{ cursor: 'pointer' }}
                                  aria-expanded={isExpanded}
                                  onClick={() => onToggleLogIdx(i)}
                                >
                                  <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                                    <ExpandableSegment>{formatNsTimestamp(lg.timestamp)}</ExpandableSegment>
                                  </td>
                                  <td>
                                    <span
                                      className={`sbx-badge sbx-badge-${severityRank(lg.severity)}`}
                                    >
                                      {lg.severity}
                                    </span>
                                  </td>
                                  <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                                    <ExpandableSegment>{lg.service}</ExpandableSegment>
                                  </td>
                                  <td className="mono" onClick={(e) => e.stopPropagation()}>
                                    {lg.span_id ? (
                                      <button
                                        type="button"
                                        className="sbx-link-btn"
                                        style={{
                                          width: '100%',
                                          textAlign: 'left',
                                          overflow: 'hidden',
                                          display: 'block',
                                        }}
                                        onClick={() => onSelectSpan(lg.span_id!, 'spans')}
                                      >
                                        <ExpandableSegment>{lg.span_id}</ExpandableSegment>
                                      </button>
                                    ) : (
                                      '—'
                                    )}
                                  </td>
                                  <td className="mono">
                                    <ExpandableSegment align="right">{lg.body}</ExpandableSegment>
                                  </td>
                                </tr>
                                {isExpanded && (
                                  <tr className="sbx-traces-log-expanded">
                                    <td
                                      colSpan={5}
                                      style={{ background: 'var(--bg-canvas)', padding: '10px 12px' }}
                                    >
                                      <div
                                        className="mono"
                                        style={{
                                          fontSize: 12,
                                          whiteSpace: 'pre-wrap',
                                          overflowWrap: 'anywhere',
                                          color: 'var(--text-primary)',
                                        }}
                                      >
                                        {lg.body}
                                      </div>
                                      {lg.attrs && Object.keys(lg.attrs).length > 0 && (
                                        <div
                                          className="mono"
                                          style={{
                                            marginTop: 6,
                                            fontSize: 11,
                                            color: 'var(--text-muted)',
                                            display: 'flex',
                                            flexWrap: 'wrap',
                                            gap: '4px 12px',
                                          }}
                                        >
                                          {Object.entries(lg.attrs).map(([ak, av]) => (
                                            <span key={ak}>
                                              {ak}={String(av)}
                                            </span>
                                          ))}
                                        </div>
                                      )}
                                    </td>
                                  </tr>
                                )}
                              </React.Fragment>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </ScrollAreaContent>
              </ScrollAreaViewport>
              <ScrollAreaScrollbar orientation="vertical">
                <ScrollAreaThumb />
              </ScrollAreaScrollbar>
              <ScrollAreaScrollbar orientation="horizontal">
                <ScrollAreaThumb />
              </ScrollAreaScrollbar>
              <ScrollAreaCorner />
            </ScrollArea>
          </TabsPanel>
        </Tabs>
      )}
    </ResizablePanel>
  );
}
