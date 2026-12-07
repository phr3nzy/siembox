import React, { useEffect, useMemo, useState } from 'react';
import { guardAgentChange } from '../../agent/consoleAgent';
import { EmptyState, FilterBar, InspectorPanel } from '../../components/shared';
import type { SecuritySignal, SignalStatus } from '../../types';
import { formatNsTimestamp, pluralize, severityRank } from '../../utils/format';
import { collectObservedSchema, evaluateSiqlFilter } from '@siembox/ui/dom';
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
  IconBriefcase,
  IconClock,
  IconClose,
  IconMoreVertical,
  IconTraces,
  ListSkeleton,
  Menu,
  MenuContent,
  MenuContextTrigger,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuSeparator,
  MenuTrigger,
  Resizable,
  ResizableHandle,
  ResizablePanel,
  SiqlEditor,
  useSelection,
  useVirtualList,
  type DataGridSortDirection,
} from '@siembox/ui/react';

export type SignalSortKey = 'timestamp' | 'severity' | 'rule_title' | 'entity' | 'status';

const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export interface SignalsTabProps {
  signals: SecuritySignal[] | null;
  signalsLoading: boolean;
  isDemo: boolean;
  isCompactSplit: boolean;
  tabInstant: boolean;
  severityFilter: string;
  statusFilter: string;
  techniqueFilter: string | null;
  signalSiqlFilter: string;
  suppressedSignalIds: string[];
  onSeverityChange: (val: string) => void;
  onStatusChange: (val: string) => void;
  onClearTechnique: () => void;
  onSiqlFilterChange: (val: string) => void;
  onClearSuppressed: () => void;
  onResetFilters: () => void;
  onTriage: (sigId: string, nextStatus: SignalStatus) => Promise<void>;
  onRequestBulkAction: (ids: string[], action: 'resolve' | 'suppress') => void;
  onBulkTriage: (ids: string[], nextStatus: SignalStatus) => Promise<void>;
  onOpenPromoteModal: (items: SecuritySignal[]) => void;
  onOpenRule: (ruleId: string) => void;
  onOpenMitreTechnique: (techniqueId: string) => void;
  onOpenRulesTab: () => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onPivotExplorer: (query: string) => void;
  onCopySignalId: (id: string) => void;
}

export function SignalsTab({
  signals,
  signalsLoading,
  isDemo,
  isCompactSplit,
  tabInstant,
  severityFilter,
  statusFilter,
  techniqueFilter,
  signalSiqlFilter,
  suppressedSignalIds,
  onSeverityChange,
  onStatusChange,
  onClearTechnique,
  onSiqlFilterChange,
  onClearSuppressed,
  onResetFilters,
  onTriage,
  onRequestBulkAction,
  onBulkTriage,
  onOpenPromoteModal,
  onOpenRule,
  onOpenMitreTechnique,
  onOpenRulesTab,
  onJumpToTrace,
  onPivotExplorer,
  onCopySignalId,
}: SignalsTabProps): React.JSX.Element {
  const [sigSortKey, setSigSortKey] = useState<SignalSortKey | null>('timestamp');
  const [sigSortDir, setSigSortDir] = useState<DataGridSortDirection>('descending');
  const [selectedSignalId, setSelectedSignalId] = useState<string | null>(null);

  const signalList = signals ?? [];

  const signalObservedSchema = useMemo(
    () => collectObservedSchema(signalList as unknown as Array<Record<string, unknown>>),
    [signalList]
  );

  const signalFilterState = useMemo(() => {
    const suppressedSet = new Set(suppressedSignalIds);
    const unsuppressed = suppressedSet.size
      ? signalList.filter((s) => !suppressedSet.has(s.id))
      : signalList;
    const base = techniqueFilter
      ? unsuppressed.filter((s) => (s.mitre_techniques ?? []).includes(techniqueFilter))
      : unsuppressed;
    if (!signalSiqlFilter.trim()) {
      return { rows: base, valid: true };
    }
    let valid = true;
    const rows = base.filter((s) => {
      const res = evaluateSiqlFilter(signalSiqlFilter, s as unknown as Record<string, unknown>);
      if (!res.valid) valid = false;
      return res.ok;
    });
    return { rows, valid };
  }, [signalList, suppressedSignalIds, techniqueFilter, signalSiqlFilter]);

  const visibleSignals = signalFilterState.rows;

  const sortedSignals = useMemo(() => {
    if (!sigSortKey || sigSortDir === 'none') return visibleSignals;
    const dir = sigSortDir === 'ascending' ? 1 : -1;
    return [...visibleSignals].sort((a, b) => {
      switch (sigSortKey) {
        case 'timestamp':
          return (a.timestamp - b.timestamp) * dir;
        case 'severity':
          return (
            ((SEVERITY_ORDER[a.severity.toLowerCase()] ?? 0) -
              (SEVERITY_ORDER[b.severity.toLowerCase()] ?? 0)) *
            dir
          );
        case 'rule_title':
          return a.rule_title.localeCompare(b.rule_title) * dir;
        case 'entity':
          return (
            `${a.entity_type ?? ''}:${a.entity_id ?? ''}`.localeCompare(
              `${b.entity_type ?? ''}:${b.entity_id ?? ''}`
            ) * dir
          );
        case 'status':
          return String(a.status).localeCompare(String(b.status)) * dir;
        default:
          return 0;
      }
    });
  }, [visibleSignals, sigSortKey, sigSortDir]);

  const sortedSignalIds = useMemo(() => sortedSignals.map((s) => s.id), [sortedSignals]);
  const signalSelection = useSelection({
    order: sortedSignalIds,
    multiple: true,
  });

  const sigVirtual = useVirtualList({
    count: () => sortedSignals.length,
    estimate: () => 82,
    key: (idx) => sortedSignals[idx]?.id ?? idx,
    overscan: 10,
    keep: () =>
      sortedSignals.reduce<number[]>((acc, s, idx) => {
        if (signalSelection.isSelected(s.id) || selectedSignalId === s.id) acc.push(idx);
        return acc;
      }, []),
  });

  useEffect(() => {
    sigVirtual.refresh();
  }, [sortedSignals, sigVirtual.refresh]);

  const selectedSignal = useMemo(
    () => visibleSignals.find((s) => s.id === selectedSignalId) ?? null,
    [visibleSignals, selectedSignalId]
  );

  const hasActiveFilters =
    severityFilter !== 'all' ||
    statusFilter !== 'all' ||
    techniqueFilter !== null ||
    signalSiqlFilter.trim() !== '' ||
    suppressedSignalIds.length > 0;

  const allSignalsSelected =
    sortedSignals.length > 0 && signalSelection.selected.length === sortedSignals.length;

  const virtualRows = sigVirtual.items;

  // Balanced column tracks so Rule & Summary never leaves an empty void before Entity
  const gridColsStyle = !isCompactSplit
    ? {
        gridTemplateColumns: selectedSignal
          ? '36px 136px 76px minmax(180px, 1.15fr) minmax(124px, 0.75fr) 84px 82px 160px'
          : '36px 148px 80px minmax(220px, 1.25fr) minmax(150px, 0.85fr) minmax(96px, 0.5fr) 88px 168px',
      }
    : undefined;

  const inspectorFields = useMemo(() => {
    if (!selectedSignal) return [];
    const base = [
      { key: 'id', label: 'Signal ID', value: selectedSignal.id },
      { key: 'rule_id', label: 'Rule ID', value: selectedSignal.rule_id },
      { key: 'severity', label: 'Severity', value: selectedSignal.severity },
      { key: 'status', label: 'Status', value: selectedSignal.status },
      { key: 'timestamp', label: 'Timestamp', value: selectedSignal.timestamp },
      {
        key: 'entity',
        label: 'Entity',
        value: selectedSignal.entity_id
          ? `${selectedSignal.entity_type ?? 'entity'}:${selectedSignal.entity_id}`
          : '—',
      },
      { key: 'dedup_key', label: 'Dedup key', value: selectedSignal.dedup_key },
      {
        key: 'mitre_tactics',
        label: 'MITRE tactics',
        value: (selectedSignal.mitre_tactics ?? []).join(', ') || '—',
      },
      {
        key: 'mitre_techniques',
        label: 'MITRE techniques',
        value: (selectedSignal.mitre_techniques ?? []).join(', ') || '—',
      },
      { key: 'summary', label: 'Summary', value: selectedSignal.summary },
      {
        key: 'evidence',
        label: 'Evidence',
        value: `${(selectedSignal.matched_log_seqs ?? []).length} logs · ${(selectedSignal.matched_trace_ids ?? []).length} traces`,
      },
    ];
    for (const [k, v] of Object.entries(selectedSignal.attrs ?? {})) {
      base.push({ key: `attr.${k}`, label: k, value: v });
    }
    return base;
  }, [selectedSignal]);

  const gridCard = (
    <div
      className="sbx-panel sbx-section-dim"
      data-refreshing={signalsLoading && signals !== null ? 'true' : 'false'}
    >
      <div
        className="sbx-panel-header"
        style={{ display: 'grid', gap: 8, alignItems: 'center' }}
      >
        <FilterBar
          selects={[
            {
              id: 'siem-severity',
              ariaLabel: 'Signal Severity Filter',
              value: severityFilter,
              onChange: onSeverityChange,
              options: [
                { value: 'all', label: 'All severities' },
                { value: 'critical', label: 'Critical' },
                { value: 'high', label: 'High' },
                { value: 'medium', label: 'Medium' },
                { value: 'low', label: 'Low' },
              ],
            },
            {
              id: 'siem-status',
              ariaLabel: 'Signal Status Filter',
              value: statusFilter,
              onChange: onStatusChange,
              options: [
                { value: 'all', label: 'All statuses' },
                { value: 'open', label: 'Open' },
                { value: 'triaging', label: 'Triaging' },
                { value: 'escalated', label: 'Escalated' },
                { value: 'benign', label: 'Benign' },
              ],
            },
          ]}
          hasActiveFilters={hasActiveFilters}
          onReset={onResetFilters}
          resetLabel="Reset filters"
        >
          <SiqlEditor
            ariaLabel="Filter Signals SiQL"
            mode="filter"
            compact
            defaultSignal="signals"
            invalid={!signalFilterState.valid}
            observedFields={signalObservedSchema.fields}
            observedValues={signalObservedSchema.values}
            placeholder='Filter signals, e.g. entity_type == "ip" or summary contains "SSH"'
            value={signalSiqlFilter}
            onChange={onSiqlFilterChange}
            onSubmit={() => {
              if (signalSiqlFilter.trim()) {
                onPivotExplorer(`signals | where ${signalSiqlFilter.trim()} | limit 200`);
              }
            }}
            style={{ minWidth: 'min(220px, 100%)', flex: '1 1 220px' }}
          />
          {techniqueFilter && (
            <span className="sbx-badge sbx-badge-critical" style={{ gap: 6 }}>
              MITRE: {techniqueFilter}
              <button
                type="button"
                className="sbx-inline-dismiss"
                aria-label="Clear MITRE filter"
                onClick={onClearTechnique}
              >
                <IconClose size={10} />
              </button>
            </span>
          )}
          {suppressedSignalIds.length > 0 && (
            <button type="button" className="sbx-chip" onClick={onClearSuppressed}>
              Show {suppressedSignalIds.length} suppressed
            </button>
          )}
          {signalSiqlFilter.trim() && (
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() =>
                onPivotExplorer(`signals | where ${signalSiqlFilter.trim()} | limit 200`)
              }
            >
              Open in Explorer
            </button>
          )}
        </FilterBar>

        {signalSelection.selected.length > 0 && (
          <div className="sbx-selection-bar" role="region" aria-label="Bulk signal triage actions">
            <span className="mono" style={{ fontWeight: 600 }}>
              {signalSelection.selected.length}{' '}
              {pluralize(signalSelection.selected.length, 'signal')} selected
            </span>
            <span aria-hidden="true">|</span>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              disabled={isDemo}
              title={isDemo ? 'Read-only demo: sign in as admin to triage signals' : undefined}
              onClick={() => void onBulkTriage(signalSelection.selected, 'triaging')}
            >
              Acknowledge selected
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              disabled={isDemo}
              title={isDemo ? 'Read-only demo: sign in as admin to triage signals' : undefined}
              onClick={() => onRequestBulkAction([...signalSelection.selected], 'resolve')}
            >
              Resolve selected
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              disabled={isDemo}
              title={isDemo ? 'Read-only demo: sign in as admin to suppress signals' : undefined}
              onClick={() => onRequestBulkAction([...signalSelection.selected], 'suppress')}
            >
              Suppress selected
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-primary sbx-btn-xs"
              disabled={isDemo}
              title={isDemo ? 'Read-only demo: sign in as admin to create cases' : undefined}
              onClick={() => {
                const selectedSet = new Set(signalSelection.selected);
                onOpenPromoteModal(sortedSignals.filter((s) => selectedSet.has(s.id)));
              }}
            >
              Promote selected to Case
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => signalSelection.setSelected([])}
            >
              Clear selection
            </button>
          </div>
        )}
      </div>

      <DataGrid
        aria-label="Streaming detection signals grid"
        className="sbx-m3a-data-grid"
        multiple
        value={signalSelection.selected}
        order={sortedSignalIds}
        onValueChange={(next, details) => {
          if (details.reason === 'row-press') return;
          if (!guardAgentChange(details, { allowAgent: true, isDemo, label: 'Select signals' })) {
            return;
          }
          signalSelection.setSelected(next);
        }}
        sortKey={sigSortKey}
        sortDir={sigSortDir}
        onSortChange={(sort) => {
          setSigSortKey((sort.key as SignalSortKey | null) ?? null);
          setSigSortDir(sort.direction);
        }}
      >
        <div ref={sigVirtual.scrollerRef} className="sbx-table-wrap sbx-m3a-grid-scroll">
          <div className="sbx-m3a-grid-inner">
            <DataGridHeader>
              <DataGridHeaderRow className="sbx-m3a-signals-cols" style={gridColsStyle}>
                <DataGridColumn value="select">
                  <div className="sbx-m3a-header-check-wrap">
                    <input
                      type="checkbox"
                      className="sbx-checkbox"
                      aria-label="Select all visible signals"
                      checked={allSignalsSelected}
                      onChange={() => signalSelection.toggleAll()}
                    />
                  </div>
                </DataGridColumn>
                <DataGridColumn value="timestamp" sortable>
                  Time
                </DataGridColumn>
                <DataGridColumn value="severity" sortable>
                  Severity
                </DataGridColumn>
                <DataGridColumn value="rule_title" sortable>
                  Rule &amp; Summary
                </DataGridColumn>
                <DataGridColumn value="entity" sortable>
                  Entity
                </DataGridColumn>
                <DataGridColumn value="mitre">MITRE</DataGridColumn>
                <DataGridColumn value="status" sortable>
                  Status
                </DataGridColumn>
                <DataGridColumn value="actions">Actions</DataGridColumn>
              </DataGridHeaderRow>
            </DataGridHeader>

            {signals === null && signalsLoading ? (
              <div style={{ padding: 12 }}>
                <ListSkeleton rows={5} />
              </div>
            ) : sortedSignals.length === 0 ? (
              <DataGridEmpty>
                {hasActiveFilters ? (
                  <EmptyState
                    title="No signals match active filters."
                    detail="Adjust severity, status, MITRE technique, or SiQL filters."
                    actionLabel="Reset filters"
                    onAction={onResetFilters}
                  />
                ) : (
                  <EmptyState
                    title="No detection signals yet."
                    detail="Signals appear here as correlation rules match incoming logs and traces."
                    actionLabel="Open Rule Studio"
                    onAction={onOpenRulesTab}
                  />
                )}
              </DataGridEmpty>
            ) : (
              <DataGridBody
                className="sbx-m3a-grid-virtual-body"
                style={{ height: `${sigVirtual.totalSize}px` }}
              >
                {(virtualRows.length > 0
                  ? virtualRows
                  : sortedSignals.slice(0, 12).map((s, index) => ({
                      index,
                      key: s.id,
                      start: index * 82,
                      size: 82,
                    }))
                ).map((item) => {
                  const sig = sortedSignals[item.index];
                  if (!sig) return null;
                  const isInspected = selectedSignalId === sig.id;
                  const toggleInspect = () => {
                    setSelectedSignalId((prev) => (prev === sig.id ? null : sig.id));
                  };
                  return (
                    <Menu key={sig.id}>
                      <MenuContextTrigger
                        render={
                          <DataGridRow
                            value={sig.id}
                            ref={sigVirtual.measureRow(item.index)}
                            className={`sbx-m3a-virtual-row sbx-m3a-signals-cols clickable ${
                              isInspected ? 'selected' : ''
                            }`}
                            style={{ transform: `translateY(${item.start}px)`, ...gridColsStyle }}
                            onClick={(e) => {
                              const target = e.target as HTMLElement | null;
                              if (
                                !target ||
                                target.closest('button, a, input, select, [role="checkbox"]')
                              ) {
                                return;
                              }
                              toggleInspect();
                            }}
                          >
                            <DataGridCell>
                              <DataGridCheckbox
                                value={sig.id}
                                aria-label={`Select signal ${sig.rule_title} (${sig.id})`}
                              />
                            </DataGridCell>
                            <DataGridCell
                              className="mono"
                              style={{ fontSize: 11, whiteSpace: 'nowrap' }}
                            >
                              <ExpandableSegment>{formatNsTimestamp(sig.timestamp)}</ExpandableSegment>
                            </DataGridCell>
                            <DataGridCell>
                              <span className={`sbx-badge sbx-badge-${severityRank(sig.severity)}`}>
                                {sig.severity}
                              </span>
                            </DataGridCell>
                            <DataGridCell>
                              <div className="sbx-m3a-grid-cell-stack">
                                <button
                                  type="button"
                                  className="sbx-row-trigger-btn"
                                  aria-label={`${sig.rule_title} (${sig.id})`}
                                  aria-expanded={isInspected}
                                  title={sig.rule_title}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    toggleInspect();
                                  }}
                                >
                                  {sig.rule_title}
                                </button>

                                <ExpandableSegment className="mono">
                                  <span style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                                    {sig.summary}
                                  </span>
                                </ExpandableSegment>

                                {(sig.matched_trace_ids ?? []).length > 0 && (
                                  <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                                    {sig.matched_trace_ids!.map((tid) => (
                                      <button
                                        key={tid}
                                        type="button"
                                        className="sbx-btn sbx-btn-xs mono"
                                        aria-label={`Trace ${tid.slice(0, 10)}… (${sig.id})`}
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          onJumpToTrace(tid, sig.attrs?.span_id);
                                        }}
                                      >
                                        <IconTraces size={10} />
                                        Trace {tid.slice(0, 10)}…
                                      </button>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </DataGridCell>
                            <DataGridCell className="mono">
                              {sig.entity_id ? (
                                <button
                                  type="button"
                                  className="sbx-link-btn"
                                  style={{ width: '100%', textAlign: 'left' }}
                                  aria-label={`${sig.entity_type ?? 'entity'}:${sig.entity_id} — Filter logs for signal ${sig.id}`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onPivotExplorer(
                                      `logs | search "${sig.entity_id}" | sort by timestamp desc | limit 200`
                                    );
                                  }}
                                >
                                  <ExpandableSegment>
                                    {`${sig.entity_type ?? 'entity'}:${sig.entity_id}`}
                                  </ExpandableSegment>
                                </button>
                              ) : (
                                '—'
                              )}
                            </DataGridCell>
                            <DataGridCell>
                              <div className="sbx-pill-row">
                                {(sig.mitre_techniques ?? []).map((t) => (
                                  <button
                                    key={t}
                                    type="button"
                                    className="sbx-badge sbx-badge-low"
                                    style={{ cursor: 'pointer' }}
                                    aria-label={`${t} — View technique for signal ${sig.id}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onOpenMitreTechnique(t);
                                    }}
                                  >
                                    {t}
                                  </button>
                                ))}
                              </div>
                            </DataGridCell>
                            <DataGridCell>
                              <span
                                className={`sbx-badge ${
                                  sig.status === 'benign'
                                    ? 'sbx-badge-ok'
                                    : sig.status === 'escalated'
                                    ? 'sbx-badge-critical'
                                    : sig.status === 'triaging'
                                    ? 'sbx-badge-medium'
                                    : 'sbx-badge-high'
                                }`}
                              >
                                {sig.status}
                              </span>
                            </DataGridCell>
                            <DataGridCell>
                              <div className="sbx-m3a-grid-actions">
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  disabled={isDemo}
                                  title={
                                    isDemo
                                      ? 'Read-only demo: sign in as admin to triage signals'
                                      : undefined
                                  }
                                  aria-label={`Triaging signal ${sig.rule_title} (${sig.id})`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void onTriage(sig.id, 'triaging');
                                  }}
                                >
                                  <IconClock size={11} /> Triaging
                                </button>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  disabled={isDemo}
                                  title={
                                    isDemo
                                      ? 'Read-only demo: sign in as admin to create cases'
                                      : undefined
                                  }
                                  aria-label={`Promote to Case for signal ${sig.rule_title} (${sig.id})`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onOpenPromoteModal([sig]);
                                  }}
                                >
                                  <IconBriefcase size={11} /> Case
                                </button>
                                <MenuTrigger
                                  stopPropagation
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      title="More signal actions"
                                      aria-label={`Signal actions menu for ${sig.rule_title} (${sig.id})`}
                                    />
                                  }
                                >
                                  <IconMoreVertical size={12} />
                                </MenuTrigger>
                              </div>
                            </DataGridCell>
                          </DataGridRow>
                        }
                      />
                      <MenuContent stopPropagation>
                        <MenuGroup>
                          <MenuGroupLabel>Signal Triage</MenuGroupLabel>
                          <MenuItem
                            disabled={isDemo}
                            onSelect={() => void onTriage(sig.id, 'triaging')}
                          >
                            Acknowledge (Triaging)
                          </MenuItem>
                          <MenuItem
                            disabled={isDemo}
                            onSelect={() => void onTriage(sig.id, 'escalated')}
                          >
                            Escalate Severity
                          </MenuItem>
                          <MenuItem
                            disabled={isDemo}
                            onSelect={() => void onTriage(sig.id, 'benign')}
                          >
                            Mark Benign / Resolve
                          </MenuItem>
                          <MenuItem
                            disabled={isDemo}
                            onSelect={() => onRequestBulkAction([sig.id], 'suppress')}
                          >
                            Suppress Signal
                          </MenuItem>
                          <MenuItem disabled={isDemo} onSelect={() => onOpenPromoteModal([sig])}>
                            Promote to Case
                          </MenuItem>
                        </MenuGroup>
                        <MenuSeparator />
                        <MenuGroup>
                          <MenuGroupLabel>Investigation</MenuGroupLabel>
                          <MenuItem onSelect={() => onOpenRule(sig.rule_id)}>
                            Inspect Rule in Studio
                          </MenuItem>
                          {sig.entity_id && (
                            <MenuItem
                              onSelect={() =>
                                onPivotExplorer(
                                  `logs | search "${sig.entity_id}" | sort by timestamp desc | limit 200`
                                )
                              }
                            >
                              Pivot Entity in Explorer
                            </MenuItem>
                          )}
                          {(sig.matched_trace_ids ?? []).length > 0 && (
                            <MenuItem
                              onSelect={() =>
                                onJumpToTrace(sig.matched_trace_ids![0], sig.attrs?.span_id)
                              }
                            >
                              Jump to Matched Trace
                            </MenuItem>
                          )}
                          <MenuItem onSelect={() => onCopySignalId(sig.id)}>Copy Signal ID</MenuItem>
                        </MenuGroup>
                      </MenuContent>
                    </Menu>
                  );
                })}
              </DataGridBody>
            )}
          </div>
        </div>
      </DataGrid>
    </div>
  );

  return (
    <div
      key="signals"
      className="sbx-tab-stage"
      data-instant={tabInstant ? 'true' : 'false'}
      style={{ display: 'grid', gap: 12, minWidth: 0 }}
    >
      <Resizable
        orientation={isCompactSplit ? 'vertical' : 'horizontal'}
        autoSaveId="siembox:siem-signals-split"
        className="sbx-m3a-scans-split"
        data-inspector-open={selectedSignal ? 'true' : 'false'}
      >
        <ResizablePanel id="siem-signals-list" defaultSize={selectedSignal ? 64 : 100} minSize={38}>
          {gridCard}
        </ResizablePanel>

        {selectedSignal && (
          <>
            <ResizableHandle aria-label="Resize signals queue and signal inspector" />
            <ResizablePanel id="siem-signal-inspector" defaultSize={36} minSize={24} collapsible>
              <InspectorPanel
                testId="signal-detail-inspector"
                title={selectedSignal.rule_title}
                subtitle={`${selectedSignal.rule_id} · ${selectedSignal.id}`}
                data={selectedSignal as unknown as Record<string, unknown>}
                fields={inspectorFields}
                onClose={() => setSelectedSignalId(null)}
                actions={
                  <>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onOpenRule(selectedSignal.rule_id)}
                    >
                      Open rule logic
                    </button>
                    {selectedSignal.entity_id && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() =>
                          onPivotExplorer(
                            `logs | search "${selectedSignal.entity_id}" | sort by timestamp desc | limit 200`
                          )
                        }
                      >
                        Entity logs
                      </button>
                    )}
                    {(selectedSignal.matched_trace_ids ?? []).length > 0 && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() =>
                          onJumpToTrace(
                            selectedSignal.matched_trace_ids![0],
                            selectedSignal.attrs?.span_id
                          )
                        }
                      >
                        Jump to trace
                      </button>
                    )}
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-primary sbx-btn-xs"
                      disabled={isDemo}
                      title={
                        isDemo ? 'Read-only demo: sign in as admin to create cases' : undefined
                      }
                      onClick={() => onOpenPromoteModal([selectedSignal])}
                    >
                      Promote to case
                    </button>
                  </>
                }
              />
            </ResizablePanel>
          </>
        )}
      </Resizable>
    </div>
  );
}
