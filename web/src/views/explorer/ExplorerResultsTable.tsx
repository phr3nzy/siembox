import {
  DataGrid,
  DataGridBody,
  DataGridCell,
  DataGridColumn,
  DataGridHeader,
  DataGridHeaderRow,
  DataGridRow,
  ExpandableSegment,
  IconCheck,
  IconClose,
  IconCopy,
  IconMoreHorizontal,
  MenuContextTrigger,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverTitle,
  PopoverTrigger,
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaCorner,
  ScrollAreaScrollToEnd,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
  TableSkeleton,
  type DataGridSortDirection,
  type MenuController,
} from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { SignalType } from '../../types';
import { formatNsTimestamp, formatShortTime, severityRank } from '../../utils/format';
import {
  DEFAULT_SIQL_QUERY,
  formatCellSummary,
  getExplorerColumnWidth,
  getStableRowKey,
  isTimestampField,
  summarizeRecord,
  type RowMenuPayload,
} from './explorerUtils';

export interface ExplorerResultsTableProps {
  tailActive: boolean;
  tailPaused: boolean;
  tailSignal: SignalType;
  tailRows: Array<Record<string, unknown>>;
  loading: boolean;
  isInitialLoading: boolean;
  hasResult: boolean;
  sortedRows: Array<Record<string, unknown>>;
  rowKeys: string[];
  columns: string[];
  orderedColumns: string[];
  hiddenColumns: Set<string>;
  selectedRowIdx: number | null;
  sortState: { key: string | null; direction: DataGridSortDirection };
  selectionSelected: string[];
  isRowSelected: (key: string) => boolean;
  commonSelectedService: string | null;
  timeWindow: string;
  query: string;
  isCopiedJson: boolean;
  virtualList: {
    scrollerRef: React.RefCallback<HTMLElement> | React.RefObject<HTMLElement | null>;
    measureRow: (index: number) => React.RefCallback<HTMLElement>;
    scrollToIndex: (index: number, opts?: { align?: 'auto' | 'start' | 'center' | 'end' }) => void;
  };
  virtualItems: Array<{ index: number; key: string; start: number; size: number }>;
  topSpacerHeight: number;
  bottomSpacerHeight: number;
  columnReorder: {
    getItemProps: (key: string, opts?: Record<string, unknown>) => Record<string, unknown>;
    move: (key: string, toIndex: number) => void;
  };
  rowMenu: MenuController<RowMenuPayload>;
  resolvedContainer?: Element | DocumentFragment;
  onSortChange: (next: { key: string | null; direction: DataGridSortDirection }) => void;
  onToggleSortColumn: (col: string) => void;
  onSelectResultRow: (idx: number | null) => void;
  onSelectionChange: (next: string[], reason?: string) => void;
  onToggleAllSelection: () => void;
  onToggleRowSelection: (key: string, event: MouseEvent | KeyboardEvent, shiftKey: boolean) => void;
  onClearSelection: () => void;
  onBulkCopyJson: () => void;
  onBulkExportNdjson: () => void;
  onToggleColumnVisibility: (col: string) => void;
  onResetColumns: () => void;
  onApplyFilter: (field: string, value: string, op: 'eq' | 'neq' | 'contains') => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onClearFiltersQuery: () => void;
  onWidenRange: () => void;
}

export function ExplorerResultsTable({
  tailActive,
  tailPaused,
  tailSignal,
  tailRows,
  loading,
  isInitialLoading,
  hasResult,
  sortedRows,
  rowKeys,
  columns,
  orderedColumns,
  hiddenColumns,
  selectedRowIdx,
  sortState,
  selectionSelected,
  isRowSelected,
  commonSelectedService,
  timeWindow,
  query,
  isCopiedJson,
  virtualList,
  virtualItems,
  topSpacerHeight,
  bottomSpacerHeight,
  columnReorder,
  rowMenu,
  resolvedContainer,
  onSortChange,
  onToggleSortColumn,
  onSelectResultRow,
  onSelectionChange,
  onToggleAllSelection,
  onToggleRowSelection,
  onClearSelection,
  onBulkCopyJson,
  onBulkExportNdjson,
  onToggleColumnVisibility,
  onResetColumns,
  onApplyFilter,
  onJumpToTrace,
  onClearFiltersQuery,
  onWidenRange,
}: ExplorerResultsTableProps) {
  const primaryCol = columns.includes('body')
    ? 'body'
    : columns.includes('title')
    ? 'title'
    : columns[0];

  const hasCustomQuery = query.trim() !== DEFAULT_SIQL_QUERY && query.trim() !== 'logs | limit 200';
  const canWidenRange = timeWindow !== 'all';

  return (
    <div
      className="sbx-panel sbx-section-dim sbx-explorer-table-panel"
      data-refreshing={loading && hasResult ? 'true' : 'false'}
    >
      <div className="sbx-explorer-toolbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <h2 className="sbx-panel-title">
            {tailActive ? 'Live Events' : 'Results'} ({sortedRows.length})
          </h2>
          {sortState.key && sortState.direction !== 'none' && (
            <button
              type="button"
              className="sbx-chip active"
              onClick={() => onSortChange({ key: null, direction: 'none' })}
            >
              Sort: {sortState.key} ({sortState.direction === 'ascending' ? 'asc' : 'desc'}) ×
            </button>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          {selectionSelected.length > 0 && (
            <div className="sbx-explorer-bulk-inline" role="region" aria-label="Bulk selection actions">
              <span className="sbx-badge sbx-badge-low">{selectionSelected.length} selected</span>
              {commonSelectedService && (
                <>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => onApplyFilter('service', commonSelectedService, 'eq')}
                  >
                    Include {commonSelectedService}
                  </button>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => onApplyFilter('service', commonSelectedService, 'neq')}
                  >
                    Exclude {commonSelectedService}
                  </button>
                </>
              )}
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onBulkCopyJson}>
                {isCopiedJson ? <IconCheck size={11} /> : <IconCopy size={11} />}
                {isCopiedJson ? 'Copied' : 'Copy JSON'}
              </button>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onBulkExportNdjson}>
                Export NDJSON
              </button>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onClearSelection}>
                Clear
              </button>
            </div>
          )}

          <Popover container={resolvedContainer}>
            <PopoverTrigger
              aria-label={`Columns (${columns.length}/${orderedColumns.length}) — Manage columns`}
              className="sbx-btn sbx-btn-xs"
            >
              Columns ({columns.length}/{orderedColumns.length})
            </PopoverTrigger>
            <PopoverContent
              side="bottom"
              align="end"
              style={{ width: 'min(300px, var(--available-width, calc(100vw - 24px)))' }}
            >
              <PopoverArrow />
              <div className="sbx-topbar-popover-head">
                <PopoverTitle>Column Order &amp; Visibility</PopoverTitle>
                <PopoverClose aria-label="Close column manager">
                  <IconClose size={11} />
                </PopoverClose>
              </div>
              <div className="sbx-col-manager-list">
                {orderedColumns.map((col, idx) => {
                  const isHidden = hiddenColumns.has(col);
                  return (
                    <div
                      key={col}
                      tabIndex={0}
                      {...columnReorder.getItemProps(col, {
                        props: { className: 'sbx-col-manager-item mono' },
                      })}
                    >
                      <label
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 6,
                          cursor: 'pointer',
                          minWidth: 0,
                          flex: 1,
                        }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <input
                          type="checkbox"
                          className="sbx-checkbox"
                          checked={!isHidden}
                          aria-label={`Toggle column ${col}`}
                          onChange={() => onToggleColumnVisibility(col)}
                        />
                        <span
                          style={{
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {col}
                        </span>
                      </label>
                      <div style={{ display: 'flex', gap: 4, flexShrink: 0 }}>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          aria-label={`Move ${col} up`}
                          disabled={idx === 0}
                          onClick={(e) => {
                            e.stopPropagation();
                            columnReorder.move(col, Math.max(0, idx - 1));
                          }}
                        >
                          ↑
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          aria-label={`Move ${col} down`}
                          disabled={idx === orderedColumns.length - 1}
                          onClick={(e) => {
                            e.stopPropagation();
                            columnReorder.move(col, Math.min(orderedColumns.length - 1, idx + 1));
                          }}
                        >
                          ↓
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
              <div className="sbx-topbar-popover-actions">
                <button type="button" className="sbx-btn sbx-btn-xs" onClick={onResetColumns}>
                  Reset columns
                </button>
              </div>
            </PopoverContent>
          </Popover>
        </div>
      </div>

      {tailActive &&
        (tailRows.length > 0 ? (
          <ScrollArea
            stickToEnd={!tailPaused}
            className="sbx-tail-scroll"
            aria-label="Live tail stream"
          >
            <ScrollAreaViewport role="log" aria-label="Live tail events">
              <ScrollAreaContent>
                {tailRows.map((rec, idx) => {
                  const rawSev = rec.severity ?? rec.status_code;
                  const sev =
                    rawSev !== undefined && rawSev !== null && String(rawSev).trim() !== ''
                      ? String(rawSev).trim()
                      : '';
                  const svc =
                    rec.service !== undefined && rec.service !== null && String(rec.service).trim() !== ''
                      ? String(rec.service)
                      : '—';
                  const body = summarizeRecord(rec);
                  return (
                    <div
                      key={getStableRowKey(rec, idx)}
                      className="sbx-tail-row mono"
                      onClick={() => {
                        const revIdx = tailRows.length - 1 - idx;
                        onSelectResultRow(revIdx >= 0 ? revIdx : 0);
                      }}
                    >
                      <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                        {formatShortTime(Number(rec.timestamp))}
                      </span>
                      <span className={`sbx-badge sbx-badge-${sev ? severityRank(sev) : 'low'}`}>
                        {sev || '—'}
                      </span>
                      <span style={{ color: 'var(--accent-cyan)', flexShrink: 0 }}>{svc}</span>
                      <span
                        style={{
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          minWidth: 0,
                          flex: 1,
                        }}
                      >
                        {body}
                      </span>
                    </div>
                  );
                })}
              </ScrollAreaContent>
            </ScrollAreaViewport>
            <ScrollAreaScrollbar orientation="vertical">
              <ScrollAreaThumb />
            </ScrollAreaScrollbar>
            <ScrollAreaScrollToEnd>Jump to latest</ScrollAreaScrollToEnd>
          </ScrollArea>
        ) : (
          <EmptyState title={`Waiting for live events on ${tailSignal} stream…`} />
        ))}

      {!tailActive && (
        <ScrollArea className="sbx-table-wrap sbx-explorer-table-scroll" type="auto">
          <ScrollAreaViewport
            ref={virtualList.scrollerRef as React.Ref<HTMLDivElement>}
            role="region"
            aria-label="Explorer query results"
            className="sbx-table-scroll"
            style={{ minHeight: 220 }}
          >
            <ScrollAreaContent>
              <DataGrid
                aria-label="Explorer results"
                multiple
                value={selectionSelected}
                onValueChange={(next, details) => {
                  if (details.reason === 'row-press' && details.event instanceof MouseEvent) {
                    return;
                  }
                  onSelectionChange(next, details.reason);
                }}
                sortKey={sortState.key}
                sortDir={sortState.direction}
                onSortChange={onSortChange}
                render={
                  <table
                    className="sbx-table"
                    style={{
                      minWidth:
                        44 +
                        42 +
                        columns.reduce((acc, col) => acc + getExplorerColumnWidth(col), 0),
                    }}
                  />
                }
              >
                <DataGridHeader render={<thead />}>
                  <DataGridHeaderRow render={<tr />}>
                    <DataGridColumn
                      value="__select__"
                      render={<th className="sbx-explorer-select-cell" style={{ width: 44 }} />}
                    >
                      <input
                        type="checkbox"
                        className="sbx-checkbox"
                        aria-label="Select all rows"
                        checked={sortedRows.length > 0 && selectionSelected.length === sortedRows.length}
                        onChange={onToggleAllSelection}
                      />
                    </DataGridColumn>
                    {columns.map((col) => {
                      const isSorted = sortState.key === col && sortState.direction !== 'none';
                      const colWidth = getExplorerColumnWidth(col);
                      const dirIndicator =
                        sortState.key === col
                          ? sortState.direction === 'ascending'
                            ? ' ▲'
                            : sortState.direction === 'descending'
                            ? ' ▼'
                            : ''
                          : '';
                      return (
                        <DataGridColumn
                          key={col}
                          value={col}
                          sortable
                          render={<th style={{ width: colWidth }} />}
                        >
                          <button
                            type="button"
                            className="sbx-col-sort-btn"
                            data-sorted={isSorted ? sortState.direction : undefined}
                            onClick={(e) => {
                              e.stopPropagation();
                              onToggleSortColumn(col);
                            }}
                          >
                            <span>{col}</span>
                            {dirIndicator && <span aria-hidden="true">{dirIndicator}</span>}
                          </button>
                        </DataGridColumn>
                      );
                    })}
                    <DataGridColumn
                      value="__actions__"
                      render={<th style={{ width: 42 }} aria-label="Row actions" />}
                    />
                  </DataGridHeaderRow>
                </DataGridHeader>
                <DataGridBody
                  render={<tbody />}
                  onClick={(e) => {
                    if (window.getSelection()?.toString()) return;
                    const target = e.target as HTMLElement | null;
                    if (!target || target.closest('button, a, input, select')) return;
                    const rowEl = target.closest('tr[data-row-idx]') as HTMLElement | null;
                    if (!rowEl) return;
                    const idx = Number(rowEl.dataset.rowIdx);
                    if (!Number.isNaN(idx)) {
                      onSelectResultRow(selectedRowIdx === idx ? null : idx);
                    }
                  }}
                >
                  {isInitialLoading ? (
                    <TableSkeleton columns={columns.length + 2} rows={6} />
                  ) : sortedRows.length === 0 ? (
                    <tr>
                      <td colSpan={columns.length + 2}>
                        <EmptyState
                          title="No telemetry events matched query."
                          actionLabel={
                            hasCustomQuery
                              ? 'Clear filters'
                              : canWidenRange
                              ? 'Widen range'
                              : undefined
                          }
                          onAction={
                            hasCustomQuery
                              ? onClearFiltersQuery
                              : canWidenRange
                              ? onWidenRange
                              : undefined
                          }
                        />
                      </td>
                    </tr>
                  ) : (
                    <>
                      {topSpacerHeight > 0 && (
                        <tr aria-hidden="true" style={{ height: topSpacerHeight }}>
                          <td colSpan={columns.length + 2} style={{ padding: 0, border: 'none' }} />
                        </tr>
                      )}
                      {virtualItems.map((vItem) => {
                        const rIdx = vItem.index;
                        const row = sortedRows[rIdx];
                        if (!row) return null;
                        const rKey = rowKeys[rIdx] ?? String(rIdx);
                        const isRowChecked = isRowSelected(rKey);

                        const handleRowKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
                          if (e.key === ' ' || e.key === 'Enter') {
                            e.stopPropagation();
                            return;
                          }
                          if (e.key === 'ArrowDown' && rIdx + 1 < sortedRows.length) {
                            e.preventDefault();
                            e.stopPropagation();
                            const nextIdx = rIdx + 1;
                            onSelectResultRow(nextIdx);
                            virtualList.scrollToIndex(nextIdx, { align: 'auto' });
                            requestAnimationFrame(() => {
                              const targetBtn = document.querySelector(
                                `tr[data-row-idx="${nextIdx}"] .sbx-row-trigger-btn`
                              ) as HTMLElement | null;
                              targetBtn?.focus();
                            });
                          } else if (e.key === 'ArrowUp' && rIdx > 0) {
                            e.preventDefault();
                            e.stopPropagation();
                            const prevIdx = rIdx - 1;
                            onSelectResultRow(prevIdx);
                            virtualList.scrollToIndex(prevIdx, { align: 'auto' });
                            requestAnimationFrame(() => {
                              const targetBtn = document.querySelector(
                                `tr[data-row-idx="${prevIdx}"] .sbx-row-trigger-btn`
                              ) as HTMLElement | null;
                              targetBtn?.focus();
                            });
                          }
                        };

                        return (
                          <DataGridRow
                            key={vItem.key}
                            value={rKey}
                            ref={virtualList.measureRow(rIdx)}
                            data-row-idx={rIdx}
                            className={`clickable ${selectedRowIdx === rIdx ? 'selected' : ''}`}
                            render={<tr />}
                            onContextMenu={(e) => {
                              e.preventDefault();
                              void rowMenu.open({
                                payload: { row, idx: rIdx },
                                anchor: { x: e.clientX, y: e.clientY },
                              });
                            }}
                          >
                            <DataGridCell
                              render={
                                <td className="sbx-explorer-select-cell" style={{ width: 44 }} />
                              }
                            >
                              <input
                                type="checkbox"
                                className="sbx-checkbox"
                                checked={isRowChecked}
                                aria-label={`Select row ${rIdx + 1}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onToggleRowSelection(rKey, e.nativeEvent, e.shiftKey);
                                }}
                                onChange={() => undefined}
                              />
                            </DataGridCell>
                            {columns.map((col) => {
                              const val = row[col];
                              if (isTimestampField(col)) {
                                const tsVal = val ?? (col === 'timestamp' ? row.last_seen_ts : undefined);
                                const formatted =
                                  tsVal !== undefined && tsVal !== null && Number(tsVal) > 0
                                    ? formatNsTimestamp(Number(tsVal))
                                    : '—';
                                return (
                                  <DataGridCell
                                    key={col}
                                    render={
                                      <td
                                        className="mono"
                                        style={{ whiteSpace: 'nowrap', fontSize: 11.5 }}
                                      />
                                    }
                                  >
                                    {col === primaryCol ? (
                                      <button
                                        type="button"
                                        className="sbx-row-trigger-btn mono"
                                        aria-expanded={selectedRowIdx === rIdx}
                                        onClick={() =>
                                          onSelectResultRow(selectedRowIdx === rIdx ? null : rIdx)
                                        }
                                        onKeyDown={handleRowKeyDown}
                                      >
                                        <ExpandableSegment>{formatted}</ExpandableSegment>
                                      </button>
                                    ) : (
                                      <ExpandableSegment>{formatted}</ExpandableSegment>
                                    )}
                                  </DataGridCell>
                                );
                              }
                              if (col === 'severity' || col === 'status_code') {
                                const s = String(val ?? '').trim();
                                return (
                                  <DataGridCell key={col} render={<td />}>
                                    <span
                                      className={`sbx-badge sbx-badge-${s ? severityRank(s) : 'low'}`}
                                    >
                                      {s || '—'}
                                    </span>
                                  </DataGridCell>
                                );
                              }
                              if (col === 'trace_id' && typeof val === 'string' && val) {
                                const rowSpanId =
                                  typeof row.span_id === 'string' && row.span_id
                                    ? row.span_id
                                    : undefined;
                                return (
                                  <DataGridCell key={col} render={<td className="mono" />}>
                                    <button
                                      type="button"
                                      className="sbx-link-btn"
                                      aria-label={`${val.slice(0, 12)}… — Open trace ${val} (row ${rIdx + 1})`}
                                      onClick={() => onJumpToTrace(val, rowSpanId)}
                                    >
                                      {val.slice(0, 12)}…
                                    </button>
                                  </DataGridCell>
                                );
                              }
                              if (
                                col === 'span_id' &&
                                typeof val === 'string' &&
                                val &&
                                typeof row.trace_id === 'string' &&
                                row.trace_id
                              ) {
                                return (
                                  <DataGridCell key={col} render={<td className="mono" />}>
                                    <button
                                      type="button"
                                      className="sbx-link-btn"
                                      style={{
                                        width: '100%',
                                        textAlign: 'left',
                                        overflow: 'hidden',
                                        display: 'block',
                                      }}
                                      aria-label={`${val} — Open span ${val} (row ${rIdx + 1})`}
                                      onClick={() => onJumpToTrace(String(row.trace_id), val)}
                                    >
                                      <ExpandableSegment>{val}</ExpandableSegment>
                                    </button>
                                  </DataGridCell>
                                );
                              }
                              const textVal = formatCellSummary(val);
                              const isPivotEntity =
                                col !== primaryCol &&
                                typeof val === 'string' &&
                                val.trim() !== '' &&
                                (col === 'service' ||
                                  col === 'host' ||
                                  col === 'src_ip' ||
                                  col === 'cve' ||
                                  col === 'rule_id');
                              return (
                                <DataGridCell
                                  key={col}
                                  render={
                                    <td
                                      className="mono"
                                      style={{ maxWidth: col === 'body' ? 460 : 180 }}
                                    />
                                  }
                                >
                                  {col === primaryCol ? (
                                    <button
                                      type="button"
                                      className="sbx-row-trigger-btn mono"
                                      style={{ width: '100%', textAlign: 'left' }}
                                      aria-expanded={selectedRowIdx === rIdx}
                                      title={textVal}
                                      onClick={() =>
                                        onSelectResultRow(selectedRowIdx === rIdx ? null : rIdx)
                                      }
                                      onKeyDown={handleRowKeyDown}
                                    >
                                      <ExpandableSegment align={col === 'body' ? 'right' : 'left'}>
                                        {textVal}
                                      </ExpandableSegment>
                                    </button>
                                  ) : isPivotEntity ? (
                                    <button
                                      type="button"
                                      className="sbx-link-btn"
                                      style={{
                                        width: '100%',
                                        textAlign: 'left',
                                        overflow: 'hidden',
                                        display: 'block',
                                      }}
                                      aria-label={`${textVal} — filter ${col} (row ${rIdx + 1})`}
                                      title={`Filter ${col} == "${val}"`}
                                      onClick={() => onApplyFilter(col, String(val), 'eq')}
                                    >
                                      <ExpandableSegment>{textVal}</ExpandableSegment>
                                    </button>
                                  ) : (
                                    <ExpandableSegment>{textVal}</ExpandableSegment>
                                  )}
                                </DataGridCell>
                              );
                            })}
                            <DataGridCell render={<td style={{ width: 42, textAlign: 'right' }} />}>
                              <MenuContextTrigger
                                controller={rowMenu}
                                payload={{ row, idx: rIdx }}
                                stopPropagation
                              >
                                <MenuTrigger
                                  controller={rowMenu}
                                  payload={{ row, idx: rIdx }}
                                  stopPropagation
                                  aria-label={`Row ${rIdx + 1} actions`}
                                  className="sbx-btn sbx-btn-xs"
                                >
                                  <IconMoreHorizontal size={12} />
                                </MenuTrigger>
                              </MenuContextTrigger>
                            </DataGridCell>
                          </DataGridRow>
                        );
                      })}
                      {bottomSpacerHeight > 0 && (
                        <tr aria-hidden="true" style={{ height: bottomSpacerHeight }}>
                          <td colSpan={columns.length + 2} style={{ padding: 0, border: 'none' }} />
                        </tr>
                      )}
                    </>
                  )}
                </DataGridBody>
              </DataGrid>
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
      )}
    </div>
  );
}
