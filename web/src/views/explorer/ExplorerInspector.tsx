import React, { useState } from 'react';
import {
  Drawer,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
  Tooltip,
} from '@siembox/ui/react';
import { InspectorPanel } from '../../components/shared';
import { formatDurationMs, formatNsTimestamp, formatShortTime } from '../../utils/format';
import {
  formatCellSummary,
  getStableRowKey,
  isPlainObject,
  isTimestampField,
} from './explorerUtils';

export interface ExplorerInspectorProps {
  selectedRow: Record<string, unknown> | null;
  selectedRowIdx: number | null;
  sortedRows: Array<Record<string, unknown>>;
  displayedCount: number;
  attrOccurrenceMap: Map<string, number>;
  resolvedContainer?: Element | DocumentFragment;
  onClose: () => void;
  onSelectRow: (idx: number) => void;
  onApplyFilter: (field: string, value: string, op: 'eq' | 'neq' | 'contains') => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
}

export function ExplorerInspector({
  selectedRow,
  selectedRowIdx,
  sortedRows,
  displayedCount,
  attrOccurrenceMap,
  resolvedContainer,
  onClose,
  onSelectRow,
  onApplyFilter,
  onJumpToTrace,
}: ExplorerInspectorProps) {
  const [inspectorTab, setInspectorTab] = useState<'attributes' | 'context'>('attributes');

  const isOpen = Boolean(selectedRow && selectedRowIdx !== null);

  const matchedTraceId =
    selectedRow && typeof selectedRow.trace_id === 'string' && selectedRow.trace_id
      ? selectedRow.trace_id
      : selectedRow &&
        Array.isArray(selectedRow.matched_trace_ids) &&
        typeof selectedRow.matched_trace_ids[0] === 'string' &&
        selectedRow.matched_trace_ids[0]
      ? selectedRow.matched_trace_ids[0]
      : undefined;
  const matchedSpanId =
    selectedRow && typeof selectedRow.span_id === 'string' && selectedRow.span_id
      ? selectedRow.span_id
      : undefined;

  const selectedTs = selectedRow ? Number(selectedRow.timestamp ?? 0) : 0;
  const contextStart = selectedRowIdx !== null ? Math.max(0, selectedRowIdx - 4) : 0;
  const contextEnd =
    selectedRowIdx !== null ? Math.min(sortedRows.length, selectedRowIdx + 5) : 0;
  const contextSlice = sortedRows.slice(contextStart, contextEnd);

  const identityKeys = new Set([
    'service',
    'host',
    'user',
    'trace_id',
    'span_id',
    'scanner',
    'category',
    'rule_id',
    'cve',
    'package',
    'repo',
    'branch',
  ]);
  const timingKeys = new Set([
    'timestamp',
    'ingest_ts',
    'last_seen_ts',
    'first_seen_ts',
    'duration_ns',
    'duration_ms',
  ]);
  const networkKeys = new Set([
    'src_ip',
    'dst_ip',
    'client_ip',
    'http_method',
    'http_path',
    'status_code',
    'url',
    'port',
    'protocol',
  ]);

  const scalarEntries = selectedRow
    ? Object.entries(selectedRow).filter(
        ([k, v]) => k !== 'attrs' && v !== undefined && v !== null && v !== '' && !isPlainObject(v)
      )
    : [];
  const groups: Array<{ title: string; entries: Array<[string, unknown]> }> = [
    {
      title: 'Identity',
      entries: scalarEntries.filter(([k]) => identityKeys.has(k)),
    },
    {
      title: 'Timing',
      entries: scalarEntries.filter(([k]) => timingKeys.has(k)),
    },
    {
      title: 'Network / HTTP',
      entries: scalarEntries.filter(([k]) => networkKeys.has(k)),
    },
    {
      title: 'Record Fields',
      entries: scalarEntries.filter(
        ([k]) => !identityKeys.has(k) && !timingKeys.has(k) && !networkKeys.has(k)
      ),
    },
  ].filter((g) => g.entries.length > 0);
  const attrEntries = selectedRow
    ? Object.entries((selectedRow.attrs as Record<string, unknown> | undefined) ?? {})
    : [];

  return (
    <Drawer
      side="right"
      open={isOpen}
      onClose={onClose}
      ariaLabel="Record inspector"
    >
      {selectedRow && selectedRowIdx !== null && (
        <InspectorPanel
          testId="explorer-row-drawer"
          title="Record inspector"
          subtitle={
            typeof selectedRow.service === 'string'
              ? `${selectedRow.service}${selectedRow.timestamp ? ` · ${formatNsTimestamp(Number(selectedRow.timestamp))}` : ''}`
              : undefined
          }
          data={selectedRow}
          onClose={onClose}
          className="sbx-explorer-drawer"
          actions={
            matchedTraceId ? (
              <button
                type="button"
                className="sbx-btn sbx-btn-primary sbx-btn-xs"
                style={{ whiteSpace: 'nowrap' }}
                onClick={() => onJumpToTrace(matchedTraceId, matchedSpanId)}
              >
                {matchedSpanId
                  ? `Inspect Span ${matchedSpanId.slice(0, 8)}`
                  : `Jump to Trace ${matchedTraceId.slice(0, 8)}`}
              </button>
            ) : undefined
          }
        >
          <Tabs
            value={inspectorTab}
            onValueChange={(next) => {
              if (next === 'attributes' || next === 'context') {
                setInspectorTab(next);
              }
            }}
          >
            <TabsList aria-label="Record inspector sections">
              <TabsTab value="attributes">Attributes</TabsTab>
              <TabsTab value="context">Context ({contextSlice.length})</TabsTab>
              <TabsIndicator />
            </TabsList>

            <TabsPanel value="attributes">
              <div style={{ display: 'grid', gap: 12, minWidth: 0, maxWidth: '100%' }}>
                {groups.map((grp) => (
                  <div key={grp.title} style={{ display: 'grid', gap: 6, minWidth: 0 }}>
                    <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-muted)' }}>
                      {grp.title}
                    </div>
                    <div className="sbx-explorer-attr-grid">
                      {grp.entries.map(([k, rawV]) => {
                        const v =
                          isTimestampField(k) && typeof rawV === 'number' && rawV > 0
                            ? formatNsTimestamp(rawV)
                            : formatCellSummary(rawV);
                        const filterVal = String(rawV);
                        const occurrences = attrOccurrenceMap.get(`${k}=${filterVal}`) ?? 1;
                        return (
                          <AttributeChip
                            key={k}
                            field={k}
                            value={v}
                            occurrences={occurrences}
                            totalRows={displayedCount}
                            container={resolvedContainer}
                            onInclude={() => onApplyFilter(k, filterVal, 'eq')}
                            onExclude={() => onApplyFilter(k, filterVal, 'neq')}
                            onContains={() => onApplyFilter(k, filterVal, 'contains')}
                            onJumpToTrace={
                              k === 'trace_id'
                                ? () =>
                                    onJumpToTrace(
                                      filterVal,
                                      typeof selectedRow.span_id === 'string'
                                        ? selectedRow.span_id
                                        : undefined
                                    )
                                : undefined
                            }
                          />
                        );
                      })}
                    </div>
                  </div>
                ))}
                {attrEntries.length > 0 && (
                  <div style={{ display: 'grid', gap: 6, minWidth: 0 }}>
                    <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-muted)' }}>
                      Attributes
                    </div>
                    <div className="sbx-explorer-attr-grid">
                      {attrEntries.map(([ak, av]) => {
                        const fieldPath = `attrs.${ak}`;
                        const v =
                          isTimestampField(ak) && typeof av === 'number' && av > 0
                            ? formatNsTimestamp(av)
                            : formatCellSummary(av);
                        const filterVal = String(av);
                        const occurrences = attrOccurrenceMap.get(`${fieldPath}=${filterVal}`) ?? 1;
                        return (
                          <AttributeChip
                            key={fieldPath}
                            field={fieldPath}
                            value={v}
                            occurrences={occurrences}
                            totalRows={displayedCount}
                            container={resolvedContainer}
                            onInclude={() => onApplyFilter(fieldPath, filterVal, 'eq')}
                            onExclude={() => onApplyFilter(fieldPath, filterVal, 'neq')}
                            onContains={() => onApplyFilter(fieldPath, filterVal, 'contains')}
                          />
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </TabsPanel>

            <TabsPanel value="context">
              <div style={{ display: 'grid', gap: 6, minWidth: 0, maxWidth: '100%' }}>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: 6,
                  }}
                >
                  <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-muted)' }}>
                    Surrounding Events (±4)
                  </span>
                  {typeof selectedRow.service === 'string' && selectedRow.service && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onApplyFilter('service', String(selectedRow.service), 'eq')}
                    >
                      Pivot service: {String(selectedRow.service)}
                    </button>
                  )}
                </div>
                {contextSlice.map((ctxRow, offset) => {
                  const actualIdx = contextStart + offset;
                  const isCurrent = actualIdx === selectedRowIdx;
                  const ctxTs = Number(ctxRow.timestamp ?? 0);
                  const deltaMs =
                    selectedTs > 0 && ctxTs > 0 ? (ctxTs - selectedTs) / 1_000_000 : null;
                  return (
                    <button
                      key={getStableRowKey(ctxRow, actualIdx)}
                      type="button"
                      className={`sbx-context-item mono ${isCurrent ? 'current' : ''}`}
                      onClick={() => onSelectRow(actualIdx)}
                    >
                      <span
                        style={{
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          minWidth: 0,
                          flex: 1,
                        }}
                      >
                        {formatShortTime(ctxTs)} · {String(ctxRow.service ?? '—')} ·{' '}
                        {String(ctxRow.body ?? ctxRow.title ?? '—')}
                      </span>
                      <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                        {isCurrent
                          ? 'current'
                          : deltaMs !== null
                          ? `${deltaMs >= 0 ? '+' : ''}${formatDurationMs(Math.abs(deltaMs))}`
                          : `#${actualIdx + 1}`}
                      </span>
                    </button>
                  );
                })}
              </div>
            </TabsPanel>
          </Tabs>
        </InspectorPanel>
      )}
    </Drawer>
  );
}

function AttributeChip({
  field,
  value,
  occurrences,
  totalRows,
  container,
  onInclude,
  onExclude,
  onContains,
  onJumpToTrace,
}: {
  field: string;
  value: string;
  occurrences: number;
  totalRows: number;
  container?: Element | DocumentFragment | null;
  onInclude: () => void;
  onExclude: () => void;
  onContains: () => void;
  onJumpToTrace?: () => void;
}): React.ReactElement {
  const pct = totalRows > 0 ? ((occurrences / totalRows) * 100).toFixed(1) : '0.0';
  const pivotTarget =
    field === 'service' || field === 'host'
      ? { label: 'Open Posture', href: `/posture?asset=${encodeURIComponent(`${field}:${value}`)}` }
      : field === 'cve'
      ? { label: 'Open Scans', href: `/scans?q=${encodeURIComponent(value)}` }
      : null;

  return (
    <div className="sbx-explorer-attr-chip">
      <HoverCard delay={350} closeDelay={120} container={container}>
        <HoverCardTrigger
          aria-label={`${field}=${value} — Inspect attribute`}
          render={
            <button
              type="button"
              className="mono sbx-explorer-attr-chip-text"
              aria-label={`${field}=${value} — Inspect attribute`}
            >
              {`${field}=${value}`}
            </button>
          }
        />
        <HoverCardContent side="top" align="start" container={container}>
          <HoverCardArrow />
          <div className="sbx-ui-card-meta">
            <div className="sbx-ui-card-title mono">{field}</div>
            <div className="sbx-ui-card-row">
              <span>Value</span>
              <span className="mono" style={{ maxWidth: 180, overflowWrap: 'anywhere' }}>
                {value}
              </span>
            </div>
            <div className="sbx-ui-card-row">
              <span>Match density</span>
              <span className="mono">
                {occurrences}/{totalRows} ({pct}%)
              </span>
            </div>
            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onInclude}>
                == Include
              </button>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onExclude}>
                != Exclude
              </button>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onContains}>
                contains
              </button>
              {onJumpToTrace && (
                <button type="button" className="sbx-btn sbx-btn-xs" onClick={onJumpToTrace}>
                  Open Trace
                </button>
              )}
              {pivotTarget && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    window.history.pushState(null, '', pivotTarget.href);
                    window.dispatchEvent(new PopStateEvent('popstate'));
                  }}
                >
                  {pivotTarget.label}
                </button>
              )}
            </div>
          </div>
        </HoverCardContent>
      </HoverCard>
      <div className="sbx-explorer-attr-chip-actions">
        <Tooltip content={`Include ${field} == "${value}"`}>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label={`+ Filter — Add ${field} to SiQL filter`}
            onClick={onInclude}
          >
            + Filter
          </button>
        </Tooltip>
        <Tooltip content={`Exclude ${field} != "${value}"`}>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label={`Exclude ${field} in SiQL filter`}
            onClick={onExclude}
          >
            <span aria-hidden="true">− </span>Exclude
          </button>
        </Tooltip>
      </div>
    </div>
  );
}
