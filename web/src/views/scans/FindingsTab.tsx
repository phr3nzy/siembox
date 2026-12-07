import React, { useEffect, useMemo } from 'react';
import { guardAgentChange } from '../../agent/consoleAgent';
import { EmptyState, FilterBar, InspectorPanel } from '../../components/shared';
import type { FindingStatus, ScanFinding } from '../../types';
import { formatCompactCount, formatNumber, pluralize, severityRank } from '../../utils/format';
import { collectObservedSchema, evaluateSiqlFilter, highlightCode } from '@siembox/ui/dom';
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
  IconCheck,
  IconClose,
  IconMoreVertical,
  IconRotateCcw,
  IconWrench,
  ListSkeleton,
  Menu,
  MenuContent,
  MenuContextTrigger,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuSeparator,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  Resizable,
  ResizableHandle,
  ResizablePanel,
  SiqlEditor,
  Tooltip,
  useSelection,
  useVirtualList,
  type DataGridSortDirection,
} from '@siembox/ui/react';

export type FindingSortKey = 'severity' | 'scanner' | 'title' | 'location' | 'runtime' | 'status';

const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const STATUS_BADGE_CLASS: Record<string, string> = {
  open: 'sbx-badge-critical',
  triaging: 'sbx-badge-high',
  resolved: 'sbx-badge-ok',
  accepted_risk: 'sbx-badge-medium',
  false_positive: 'sbx-badge-low',
};

export function findingLocationLabel(f: ScanFinding): string {
  if (f.package) {
    return `${f.package}${f.installed_version ? `@${f.installed_version}` : ''}${
      f.fixed_version ? ` -> ${f.fixed_version}` : ''
    }`;
  }
  if (f.file_path) {
    return `${f.file_path}${f.start_line ? `:${f.start_line}` : ''}`;
  }
  return f.target ?? '—';
}

function inferSnippetLang(filePath?: string, code?: string): string {
  const lower = (filePath ?? '').toLowerCase();
  if (lower.endsWith('.go')) return 'go';
  if (
    lower.endsWith('.ts') ||
    lower.endsWith('.tsx') ||
    lower.endsWith('.js') ||
    lower.endsWith('.jsx')
  ) {
    return 'typescript';
  }
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml';
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.tf') || lower.endsWith('.hcl')) return 'hcl';
  if (lower.endsWith('.sh') || lower.endsWith('.bash')) return 'bash';
  const trimmed = (code ?? '').trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json';
  if (/^[a-zA-Z_][\w-]*:\s/m.test(trimmed)) return 'yaml';
  return 'bash';
}

export interface FindingsTabProps {
  findings: ScanFinding[] | null;
  findingsTotal: number | null;
  findingsLoading: boolean;
  loadingMore: boolean;
  findingsError: string | null;
  isDemo: boolean;
  isCompactSplit: boolean;
  tabInstant: boolean;
  statusFilter: string;
  severityFilter: string;
  scannerFilter: string;
  branchFilter: string;
  categoryFilter: string;
  runtimeOnly: boolean;
  findingSiqlFilter: string;
  scannerOptions: Array<{ value: string; label: string }>;
  branchOptions: Array<{ value: string; label: string }>;
  selectedFindingId: string | null;
  explorerPivotQuery: string;
  sortKey: FindingSortKey | null;
  sortDir: DataGridSortDirection;
  onSortChange: (key: FindingSortKey | null, dir: DataGridSortDirection) => void;
  onStatusFilterChange: (val: string) => void;
  onSeverityFilterChange: (val: string) => void;
  onScannerFilterChange: (val: string) => void;
  onBranchFilterChange: (val: string) => void;
  onCategoryFilterChange: (val: string) => void;
  onSiqlFilterChange: (val: string) => void;
  onResetFilters: () => void;
  onRetryFindings: () => void;
  onLoadMore: () => void;
  onSelectFindingId: (id: string | null) => void;
  onStatusChange: (findingId: string, nextStatus: FindingStatus) => Promise<void>;
  onRequestBulkStatus: (ids: string[], status: FindingStatus, label: string) => void;
  onOpenPromoteModal: (finding: ScanFinding) => void;
  onPivotExplorer: (query: string) => void;
  onJumpToTraces: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onOpenCiTab: () => void;
  onCopyText: (text: string, id: string) => void;
}

export function FindingsTab({
  findings,
  findingsTotal,
  findingsLoading,
  loadingMore,
  findingsError,
  isDemo,
  isCompactSplit,
  tabInstant,
  statusFilter,
  severityFilter,
  scannerFilter,
  branchFilter,
  categoryFilter,
  runtimeOnly,
  findingSiqlFilter,
  scannerOptions,
  branchOptions,
  selectedFindingId,
  explorerPivotQuery,
  sortKey,
  sortDir,
  onSortChange,
  onStatusFilterChange,
  onSeverityFilterChange,
  onScannerFilterChange,
  onBranchFilterChange,
  onCategoryFilterChange,
  onSiqlFilterChange,
  onResetFilters,
  onRetryFindings,
  onLoadMore,
  onSelectFindingId,
  onStatusChange,
  onRequestBulkStatus,
  onOpenPromoteModal,
  onPivotExplorer,
  onJumpToTraces,
  onOpenCiTab,
  onCopyText,
}: FindingsTabProps): React.JSX.Element {
  const findingList = findings ?? [];

  const observedSchema = useMemo(
    () =>
      collectObservedSchema(
        findingList.map((f) => ({
          ...f,
          timestamp: f.last_seen_ts,
        })) as unknown as Array<Record<string, unknown>>
      ),
    [findingList]
  );

  const findingFilterState = useMemo(() => {
    const base = runtimeOnly ? findingList.filter((f) => Boolean(f.runtime_exposed)) : findingList;
    if (!findingSiqlFilter.trim()) {
      return { rows: base, valid: true };
    }
    let valid = true;
    const rows = base.filter((f) => {
      const record = {
        ...f,
        timestamp: f.last_seen_ts,
      } as unknown as Record<string, unknown>;
      const res = evaluateSiqlFilter(findingSiqlFilter, record);
      if (!res.valid) valid = false;
      return res.ok;
    });
    return { rows, valid };
  }, [findingList, runtimeOnly, findingSiqlFilter]);

  const visibleFindings = findingFilterState.rows;

  const sortedFindings = useMemo(() => {
    if (!sortKey || sortDir === 'none') return visibleFindings;
    const dir = sortDir === 'ascending' ? 1 : -1;
    return [...visibleFindings].sort((a, b) => {
      switch (sortKey) {
        case 'severity': {
          const sevDiff =
            (SEVERITY_ORDER[a.severity.toLowerCase()] ?? 0) -
            (SEVERITY_ORDER[b.severity.toLowerCase()] ?? 0);
          if (sevDiff !== 0) return sevDiff * dir;
          return ((a.cvss_score ?? 0) - (b.cvss_score ?? 0)) * dir;
        }
        case 'scanner':
          return a.scanner.localeCompare(b.scanner) * dir;
        case 'title':
          return a.title.localeCompare(b.title) * dir;
        case 'location':
          return findingLocationLabel(a).localeCompare(findingLocationLabel(b)) * dir;
        case 'runtime':
          return (
            ((a.runtime_exposed ? 1 : 0) - (b.runtime_exposed ? 1 : 0)) * dir ||
            ((a.runtime_signal_count ?? 0) - (b.runtime_signal_count ?? 0)) * dir
          );
        case 'status':
          return String(a.status).localeCompare(String(b.status)) * dir;
        default:
          return 0;
      }
    });
  }, [visibleFindings, sortKey, sortDir]);

  const sortedFindingIds = useMemo(() => sortedFindings.map((f) => f.id), [sortedFindings]);
  const findingSelection = useSelection({
    order: sortedFindingIds,
    multiple: true,
  });

  // Clear stale selection IDs if findings reload
  useEffect(() => {
    const idSet = new Set(sortedFindingIds);
    const remaining = findingSelection.selected.filter((id) => idSet.has(id));
    if (remaining.length !== findingSelection.selected.length) {
      findingSelection.setSelected(remaining);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sortedFindingIds]);

  const findingVirtual = useVirtualList({
    count: () => sortedFindings.length,
    estimate: () => 58,
    key: (idx) => sortedFindings[idx]?.id ?? idx,
    overscan: 10,
    keep: () =>
      sortedFindings.reduce<number[]>((acc, f, idx) => {
        if (findingSelection.isSelected(f.id) || selectedFindingId === f.id) acc.push(idx);
        return acc;
      }, []),
  });

  useEffect(() => {
    findingVirtual.refresh();
  }, [sortedFindings, findingVirtual.refresh]);

  const selectedFinding = useMemo(
    () => visibleFindings.find((f) => f.id === selectedFindingId) ?? null,
    [visibleFindings, selectedFindingId]
  );

  const hasActiveFilters =
    runtimeOnly ||
    findingSiqlFilter.trim() !== '' ||
    statusFilter !== 'open' ||
    severityFilter !== 'all' ||
    scannerFilter !== 'all' ||
    branchFilter !== 'default' ||
    categoryFilter !== 'all';

  const allFindingsSelected =
    sortedFindings.length > 0 && findingSelection.selected.length === sortedFindings.length;
  const virtualRows = findingVirtual.items;

  const inspectorFields = useMemo(() => {
    if (!selectedFinding) return [];
    const fields: Array<{ key: string; label: string; value: unknown }> = [
      {
        key: 'scanner_cat',
        label: 'Scanner / category',
        value: `${selectedFinding.scanner} / ${selectedFinding.category}`,
      },
      { key: 'severity', label: 'Severity', value: selectedFinding.severity },
      { key: 'status', label: 'Status', value: selectedFinding.status },
      {
        key: 'identifier',
        label: 'Identifier',
        value: selectedFinding.cve || selectedFinding.rule_id,
      },
    ];
    if (selectedFinding.cwe || selectedFinding.owasp) {
      fields.push({
        key: 'cwe_owasp',
        label: 'CWE / OWASP',
        value: [selectedFinding.cwe, selectedFinding.owasp].filter(Boolean).join(' · '),
      });
    }
    if (typeof selectedFinding.cvss_score === 'number' && selectedFinding.cvss_score > 0) {
      fields.push({
        key: 'cvss_score',
        label: 'CVSS',
        value: selectedFinding.cvss_score.toFixed(1),
      });
    }
    fields.push(
      {
        key: 'repo_ref',
        label: 'Repository & ref',
        value: `${selectedFinding.repo ?? '—'} (${selectedFinding.branch ?? 'main'}@${
          (selectedFinding.commit_sha ?? '').slice(0, 8) || 'head'
        })`,
      },
      { key: 'first_seen_ts', label: 'First seen', value: selectedFinding.first_seen_ts },
      { key: 'last_seen_ts', label: 'Last seen', value: selectedFinding.last_seen_ts },
      {
        key: 'occurrences',
        label: 'Occurrences',
        value: `${selectedFinding.occurrences} ${pluralize(selectedFinding.occurrences, 'scan run')}`,
      }
    );
    if (selectedFinding.package) {
      fields.push({
        key: 'package_remediation',
        label: 'Remediation',
        value: `${selectedFinding.package} ${selectedFinding.installed_version ?? ''}${
          selectedFinding.fixed_version
            ? ` -> upgrade to ${selectedFinding.fixed_version}`
            : ' (no upstream fix)'
        }`,
      });
    } else if (selectedFinding.remediation) {
      fields.push({
        key: 'remediation',
        label: 'Remediation',
        value: selectedFinding.remediation,
      });
    }
    if (selectedFinding.file_path) {
      fields.push({
        key: 'file_path',
        label: 'Source path',
        value: `${selectedFinding.file_path}${
          selectedFinding.start_line ? `:${selectedFinding.start_line}` : ''
        }`,
      });
    }
    if (selectedFinding.purl) {
      fields.push({ key: 'purl', label: 'Dependency PURL', value: selectedFinding.purl });
    }
    if (selectedFinding.description) {
      fields.push({
        key: 'description',
        label: 'Description',
        value: selectedFinding.description,
      });
    }
    return fields;
  }, [selectedFinding]);

  const gridCard = (
    <div
      className="sbx-panel sbx-section-dim"
      data-refreshing={findingsLoading && findings !== null ? 'true' : 'false'}
    >
      <div
        className="sbx-panel-header"
        style={{ display: 'grid', gap: 8, alignItems: 'center' }}
      >
        <FilterBar
          selects={[
            {
              id: 'scans-status',
              ariaLabel: 'Filter Finding Status',
              value: statusFilter,
              onChange: onStatusFilterChange,
              options: [
                { value: 'all', label: 'All statuses' },
                { value: 'open', label: 'Open' },
                { value: 'triaging', label: 'Triaging' },
                { value: 'resolved', label: 'Resolved' },
                { value: 'accepted_risk', label: 'Accepted risk' },
                { value: 'false_positive', label: 'False positive' },
              ],
            },
            {
              id: 'scans-severity',
              ariaLabel: 'Filter Finding Severity',
              value: severityFilter,
              onChange: onSeverityFilterChange,
              options: [
                { value: 'all', label: 'All severities' },
                { value: 'critical', label: 'Critical' },
                { value: 'high', label: 'High' },
                { value: 'medium', label: 'Medium' },
                { value: 'low', label: 'Low' },
              ],
            },
            {
              id: 'scans-scanner',
              ariaLabel: 'Filter Scanner',
              mono: true,
              value: scannerFilter,
              onChange: onScannerFilterChange,
              options: scannerOptions,
            },
            {
              id: 'scans-branch',
              ariaLabel: 'Filter Branch',
              mono: true,
              value: branchFilter,
              onChange: onBranchFilterChange,
              options: branchOptions,
            },
            {
              id: 'scans-category',
              ariaLabel: 'Filter Category',
              mono: true,
              value: categoryFilter,
              onChange: onCategoryFilterChange,
              options: [
                { value: 'all', label: 'All categories' },
                { value: 'sca', label: 'sca' },
                { value: 'sast', label: 'sast' },
                { value: 'secret', label: 'secret' },
                { value: 'container', label: 'container' },
                { value: 'iac', label: 'iac' },
                { value: 'license', label: 'license' },
              ],
            },
          ]}
          hasActiveFilters={hasActiveFilters}
          onReset={onResetFilters}
          resetLabel="Reset filters"
        >
          <SiqlEditor
            ariaLabel="Filter Findings SiQL"
            mode="filter"
            compact
            defaultSignal="findings"
            value={findingSiqlFilter}
            onChange={onSiqlFilterChange}
            onSubmit={() => onPivotExplorer(explorerPivotQuery)}
            observedFields={observedSchema.fields}
            observedValues={observedSchema.values}
            invalid={!findingFilterState.valid}
            placeholder='Filter findings via SiQL, e.g. scanner == "trivy" and fixed_version != ""'
            style={{ minWidth: 'min(220px, 100%)', flex: '1 1 220px' }}
          />
        </FilterBar>

        {findingSelection.selected.length > 0 && (
          <div className="sbx-selection-bar" role="region" aria-label="Bulk finding actions">
            <span className="mono" style={{ fontWeight: 600 }}>
              {findingSelection.selected.length}{' '}
              {pluralize(findingSelection.selected.length, 'finding')} selected
            </span>
            <span aria-hidden="true">|</span>
            {(
              [
                { status: 'open', label: 'Open' },
                { status: 'triaging', label: 'Triaging' },
                { status: 'resolved', label: 'Resolved' },
                { status: 'false_positive', label: 'False positive' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.status}
                type="button"
                className="sbx-btn sbx-btn-xs"
                disabled={isDemo}
                title={
                  isDemo ? 'Read-only demo: sign in as admin to update findings' : undefined
                }
                onClick={() =>
                  onRequestBulkStatus([...findingSelection.selected], opt.status, opt.label)
                }
              >
                Mark {opt.label}
              </button>
            ))}
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => findingSelection.setSelected([])}
            >
              Clear selection
            </button>
          </div>
        )}
      </div>

      <DataGrid
        aria-label="Deduplicated scan findings grid"
        className="sbx-m3a-data-grid"
        multiple
        value={findingSelection.selected}
        order={sortedFindingIds}
        onValueChange={(next, details) => {
          // Only checkbox-press / select-all / imperative toggles selection; clicking a row opens inspector
          if (details.reason === 'row-press') return;
          if (!guardAgentChange(details, { allowAgent: true, isDemo, label: 'Select findings' })) {
            return;
          }
          findingSelection.setSelected(next);
        }}
        sortKey={sortKey}
        sortDir={sortDir}
        onSortChange={(sort) => {
          onSortChange((sort.key as FindingSortKey | null) ?? null, sort.direction);
        }}
      >
        <div ref={findingVirtual.scrollerRef} className="sbx-table-wrap sbx-m3a-grid-scroll">
          <div className="sbx-m3a-grid-inner">
            <DataGridHeader>
              <DataGridHeaderRow className="sbx-m3a-findings-cols">
                <DataGridColumn value="select">
                  <div className="sbx-m3a-header-check-wrap">
                    <input
                      type="checkbox"
                      className="sbx-checkbox"
                      aria-label="Select all visible findings"
                      checked={allFindingsSelected}
                      onChange={() => findingSelection.toggleAll()}
                    />
                  </div>
                </DataGridColumn>
                <DataGridColumn value="severity" sortable>
                  Severity
                </DataGridColumn>
                <DataGridColumn value="scanner" sortable>
                  Scanner
                </DataGridColumn>
                <DataGridColumn value="title" sortable>
                  Finding
                </DataGridColumn>
                <DataGridColumn value="location" sortable>
                  Package / Path
                </DataGridColumn>
                <DataGridColumn value="runtime" sortable>
                  Runtime
                </DataGridColumn>
                <DataGridColumn value="status" sortable>
                  Status
                </DataGridColumn>
                <DataGridColumn value="actions">Actions</DataGridColumn>
              </DataGridHeaderRow>
            </DataGridHeader>

            {findings === null && findingsLoading ? (
              <div style={{ padding: 12 }}>
                <ListSkeleton rows={5} />
              </div>
            ) : findingsError && findingList.length === 0 ? (
              <DataGridEmpty>
                <EmptyState
                  title={findingsError}
                  actionLabel="Retry"
                  onAction={onRetryFindings}
                />
              </DataGridEmpty>
            ) : sortedFindings.length === 0 ? (
              <DataGridEmpty>
                {hasActiveFilters ? (
                  <EmptyState
                    title="No scan findings match active filters."
                    detail="Adjust status, severity, scanner, branch, or SiQL filters."
                    actionLabel="Reset filters"
                    onAction={onResetFilters}
                  />
                ) : (
                  <EmptyState
                    title="No scan findings ingested yet."
                    detail="Upload Trivy, Semgrep, Gitleaks, or SARIF scan reports from CI."
                    actionLabel="Open CI integration"
                    onAction={onOpenCiTab}
                  />
                )}
              </DataGridEmpty>
            ) : (
              <DataGridBody
                className="sbx-m3a-grid-virtual-body"
                style={{ height: `${findingVirtual.totalSize}px` }}
              >
                {(virtualRows.length > 0
                  ? virtualRows
                  : sortedFindings.slice(0, 14).map((f, index) => ({
                      index,
                      key: f.id,
                      start: index * 58,
                      size: 58,
                    }))
                ).map((item) => {
                  const f = sortedFindings[item.index];
                  if (!f) return null;
                  const isInspected = selectedFindingId === f.id;
                  const locLabel = findingLocationLabel(f);
                  const hasFix = Boolean(f.fixed_version?.trim());
                  const toggleInspect = () => {
                    onSelectFindingId(isInspected ? null : f.id);
                  };

                  return (
                    <Menu key={f.id}>
                      <MenuContextTrigger
                        render={
                          <DataGridRow
                            value={f.id}
                            ref={findingVirtual.measureRow(item.index)}
                            data-finding-id={f.id}
                            className={`sbx-m3a-virtual-row sbx-m3a-findings-cols clickable ${
                              isInspected ? 'selected' : ''
                            }`}
                            style={{ transform: `translateY(${item.start}px)` }}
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
                                value={f.id}
                                aria-label={`Select finding ${f.title} (${f.id})`}
                              />
                            </DataGridCell>
                            <DataGridCell>
                              <span className={`sbx-badge sbx-badge-${severityRank(f.severity)}`}>
                                {f.severity}
                              </span>
                            </DataGridCell>
                            <DataGridCell>
                              <div
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: 5,
                                  flexWrap: 'wrap',
                                }}
                              >
                                <span className="mono" style={{ fontWeight: 600, fontSize: 11.5 }}>
                                  {f.scanner}
                                </span>
                                <span className="sbx-badge sbx-badge-low">{f.category}</span>
                              </div>
                            </DataGridCell>
                            <DataGridCell>
                              <div className="sbx-m3a-grid-cell-stack">
                                <div
                                  style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: 6,
                                    minWidth: 0,
                                  }}
                                >
                                  <button
                                    type="button"
                                    className="sbx-row-trigger-btn"
                                    aria-label={`${f.title} (${f.id})`}
                                    aria-expanded={isInspected}
                                    title={f.title}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      toggleInspect();
                                    }}
                                  >
                                    {f.title}
                                  </button>

                                  {hasFix && (
                                    <Popover>
                                      <PopoverTrigger
                                        stopPropagation
                                        render={
                                          <button
                                            type="button"
                                            className="sbx-m3a-info-chip-btn"
                                            aria-label={`Fix — Remediation details for finding ${f.id}`}
                                          />
                                        }
                                      >
                                        <IconWrench size={10} />
                                        Fix
                                      </PopoverTrigger>
                                      <PopoverContent stopPropagation side="bottom" align="start">
                                        <PopoverArrow />
                                        <div className="sbx-m3a-popup-head">
                                          <PopoverTitle>{f.cve || f.rule_id}</PopoverTitle>
                                          <PopoverClose aria-label={`Close remediation for ${f.id}`}>
                                            <IconClose size={11} />
                                          </PopoverClose>
                                        </div>
                                        <PopoverDescription>
                                          {f.remediation ||
                                            `Upgrade ${f.package ?? 'dependency'} from ${
                                              f.installed_version ?? 'current'
                                            } to ${f.fixed_version}.`}
                                        </PopoverDescription>
                                        <div className="sbx-m3a-kv-grid">
                                          <span className="sbx-m3a-kv-key">Path / PURL</span>
                                          <span className="sbx-m3a-kv-val">{f.purl || locLabel}</span>
                                          {f.repo?.trim() && (
                                            <>
                                              <span className="sbx-m3a-kv-key">Repo</span>
                                              <span className="sbx-m3a-kv-val">
                                                {f.repo.trim()}@{f.commit_sha ? f.commit_sha.slice(0, 7) : 'head'}
                                              </span>
                                            </>
                                          )}
                                        </div>
                                        <div className="sbx-m3a-popup-actions">
                                          <button
                                            type="button"
                                            className="sbx-btn sbx-btn-xs"
                                            onClick={() => onCopyText(locLabel, `loc:${f.id}`)}
                                          >
                                            Copy location
                                          </button>
                                          {f.cve && (
                                            <button
                                              type="button"
                                              className="sbx-btn sbx-btn-xs"
                                              onClick={() => onCopyText(f.cve!, `cve:${f.id}`)}
                                            >
                                              Copy CVE
                                            </button>
                                          )}
                                          <button
                                            type="button"
                                            className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                            disabled={isDemo}
                                            onClick={() => onOpenPromoteModal(f)}
                                          >
                                            Promote to Case
                                          </button>
                                        </div>
                                      </PopoverContent>
                                    </Popover>
                                  )}
                                </div>

                                <ExpandableSegment className="mono">
                                  <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                    {[
                                      f.cve || f.rule_id,
                                      f.cwe,
                                      typeof f.cvss_score === 'number' && f.cvss_score > 0
                                        ? `CVSS ${f.cvss_score.toFixed(1)}`
                                        : null,
                                    ]
                                      .filter(Boolean)
                                      .join(' · ')}
                                  </span>
                                </ExpandableSegment>
                              </div>
                            </DataGridCell>
                            <DataGridCell className="mono" style={{ fontSize: 11.5 }}>
                              <div className="sbx-m3a-grid-cell-stack">
                                <ExpandableSegment>{locLabel}</ExpandableSegment>
                                {f.repo && (
                                  <ExpandableSegment>
                                    <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                                      {f.repo}
                                      {f.commit_sha ? `@${f.commit_sha.slice(0, 7)}` : ''}
                                    </span>
                                  </ExpandableSegment>
                                )}
                              </div>
                            </DataGridCell>
                            <DataGridCell>
                              {f.runtime_exposed && f.service ? (
                                <div
                                  style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: 6,
                                    minWidth: 0,
                                  }}
                                >
                                  <Tooltip content={`Inspect live traces for ${f.service}`}>
                                    <button
                                      type="button"
                                      className="sbx-link-btn mono"
                                      style={{ minWidth: 0, textAlign: 'left' }}
                                      aria-label={`Inspect runtime traces for ${f.service} (${f.id})`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        onJumpToTraces(f.service, 'waterfall');
                                      }}
                                    >
                                      <ExpandableSegment>{f.service}</ExpandableSegment>
                                    </button>
                                  </Tooltip>
                                  {typeof f.runtime_signal_count === 'number' &&
                                    f.runtime_signal_count > 0 && (
                                      <span className="sbx-badge sbx-badge-critical">
                                        {formatCompactCount(f.runtime_signal_count)}
                                      </span>
                                    )}
                                </div>
                              ) : f.service ? (
                                <ExpandableSegment className="mono">
                                  <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                    {f.service}
                                  </span>
                                </ExpandableSegment>
                              ) : (
                                <span style={{ color: 'var(--text-muted)' }}>—</span>
                              )}
                            </DataGridCell>
                            <DataGridCell>
                              <span
                                className={`sbx-badge ${
                                  STATUS_BADGE_CLASS[f.status] ?? 'sbx-badge-low'
                                }`}
                              >
                                {f.status}
                              </span>
                            </DataGridCell>
                            <DataGridCell>
                              <div className="sbx-m3a-grid-actions">
                                {f.status !== 'resolved' ? (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={isDemo}
                                    title={
                                      isDemo
                                        ? 'Read-only demo: sign in as admin to resolve findings'
                                        : undefined
                                    }
                                    aria-label={`Resolve finding ${f.id} (${f.cve || f.rule_id})`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void onStatusChange(f.id, 'resolved');
                                    }}
                                  >
                                    <IconCheck size={11} /> Resolve
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={isDemo}
                                    title={
                                      isDemo
                                        ? 'Read-only demo: sign in as admin to reopen findings'
                                        : undefined
                                    }
                                    aria-label={`Reopen finding ${f.id} (${f.cve || f.rule_id})`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void onStatusChange(f.id, 'open');
                                    }}
                                  >
                                    <IconRotateCcw size={11} /> Reopen
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  disabled={isDemo}
                                  title={
                                    isDemo
                                      ? 'Read-only demo: sign in as admin to create cases'
                                      : undefined
                                  }
                                  aria-label={`Case from finding ${f.id} (${f.cve || f.rule_id})`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onOpenPromoteModal(f);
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
                                      title="More finding actions"
                                      aria-label={`Actions menu for finding ${f.id}`}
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
                          <MenuGroupLabel>Finding Actions</MenuGroupLabel>
                          <MenuItem disabled={isDemo} onSelect={() => onOpenPromoteModal(f)}>
                            Promote to Case
                          </MenuItem>
                          <MenuItem onSelect={() => onCopyText(locLabel, `loc:${f.id}`)}>
                            Copy location / package
                          </MenuItem>
                          {f.cve && (
                            <MenuItem onSelect={() => onCopyText(f.cve!, `cve:${f.id}`)}>
                              Copy CVE
                            </MenuItem>
                          )}
                        </MenuGroup>
                        <MenuSeparator />
                        <MenuGroup>
                          <MenuGroupLabel>Status &amp; Suppress</MenuGroupLabel>
                          <MenuItem
                            disabled={isDemo}
                            onSelect={() => void onStatusChange(f.id, 'triaging')}
                          >
                            Mark In-Progress (Triaging)
                          </MenuItem>
                          <MenuItem
                            disabled={isDemo}
                            onSelect={() => void onStatusChange(f.id, 'resolved')}
                          >
                            Mark Resolved
                          </MenuItem>
                          <MenuItem
                            disabled={isDemo}
                            onSelect={() => void onStatusChange(f.id, 'accepted_risk')}
                          >
                            Accept Risk
                          </MenuItem>
                          <MenuItem
                            disabled={isDemo}
                            onSelect={() => void onStatusChange(f.id, 'false_positive')}
                          >
                            Suppress (False Positive)
                          </MenuItem>
                        </MenuGroup>
                        {f.service && (
                          <>
                            <MenuSeparator />
                            <MenuGroup>
                              <MenuGroupLabel>Runtime Telemetry</MenuGroupLabel>
                              <MenuItem
                                onSelect={() =>
                                  onPivotExplorer(
                                    `logs | where service == "${f.service}" | sort by timestamp desc | limit 200`
                                  )
                                }
                              >
                                Open Service Logs
                              </MenuItem>
                              <MenuItem onSelect={() => onJumpToTraces(f.service, 'waterfall')}>
                                Inspect Service Traces
                              </MenuItem>
                            </MenuGroup>
                          </>
                        )}
                      </MenuContent>
                    </Menu>
                  );
                })}
              </DataGridBody>
            )}
          </div>
        </div>
      </DataGrid>

      {findings !== null && findingsTotal !== null && findingList.length < findingsTotal && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '8px 12px',
            borderTop: '1px solid var(--border-hairline)',
          }}
        >
          <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
            Showing {formatNumber(findingList.length, 0)} of {formatNumber(findingsTotal, 0)}{' '}
            {pluralize(findingsTotal, 'finding')}
          </span>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            disabled={loadingMore}
            onClick={onLoadMore}
          >
            {loadingMore ? 'Loading…' : 'Load more'}
          </button>
        </div>
      )}
    </div>
  );

  return (
    <div
      key="findings"
      className="sbx-tab-stage"
      data-instant={tabInstant ? 'true' : 'false'}
      style={{ display: 'grid', gap: 12, minWidth: 0 }}
    >
      <Resizable
        orientation={isCompactSplit ? 'vertical' : 'horizontal'}
        autoSaveId="siembox:scans-findings-split"
        className="sbx-m3a-scans-split"
        data-inspector-open={selectedFinding ? 'true' : 'false'}
      >
        <ResizablePanel id="scans-findings-list" defaultSize={62} minSize={35}>
          {gridCard}
        </ResizablePanel>

        {selectedFinding && (
          <>
            <ResizableHandle aria-label="Resize findings grid and finding inspector" />

            <ResizablePanel
              id="scans-finding-inspector"
              defaultSize={38}
              minSize={24}
              collapsible
            >
              <InspectorPanel
                key={selectedFinding.id}
                testId="finding-detail-drawer"
                title="Finding inspector"
                subtitle={selectedFinding.cve || selectedFinding.rule_id}
                data={selectedFinding as unknown as Record<string, unknown>}
                fields={inspectorFields}
                onClose={() => onSelectFindingId(null)}
                actions={
                  <>
                    {selectedFinding.service && (
                      <>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() =>
                            onPivotExplorer(
                              `logs | where service == "${selectedFinding.service}" | sort by timestamp desc | limit 200`
                            )
                          }
                        >
                          Service logs
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => onJumpToTraces(selectedFinding.service, 'waterfall')}
                        >
                          Service traces
                        </button>
                      </>
                    )}
                    {selectedFinding.cve && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() =>
                          onCopyText(selectedFinding.cve!, `inspector-cve:${selectedFinding.id}`)
                        }
                      >
                        Copy CVE
                      </button>
                    )}
                    {selectedFinding.status !== 'false_positive' && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        disabled={isDemo}
                        title={
                          isDemo
                            ? 'Read-only demo: sign in as admin to update findings'
                            : undefined
                        }
                        onClick={() => void onStatusChange(selectedFinding.id, 'false_positive')}
                      >
                        False positive
                      </button>
                    )}
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-primary sbx-btn-xs"
                      disabled={isDemo}
                      title={
                        isDemo ? 'Read-only demo: sign in as admin to create cases' : undefined
                      }
                      onClick={() => onOpenPromoteModal(selectedFinding)}
                    >
                      Promote to case
                    </button>
                  </>
                }
              >
                {selectedFinding.code_snippet && (
                  <pre
                    className="sbx-pre"
                    style={{ maxHeight: 160, fontSize: 11 }}
                    dangerouslySetInnerHTML={{
                      __html: highlightCode(
                        inferSnippetLang(selectedFinding.file_path, selectedFinding.code_snippet),
                        selectedFinding.code_snippet
                      ),
                    }}
                  />
                )}
              </InspectorPanel>
            </ResizablePanel>
          </>
        )}
      </Resizable>
    </div>
  );
}
