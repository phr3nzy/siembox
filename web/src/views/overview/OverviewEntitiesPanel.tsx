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
  IconMoreVertical,
  IconSiem,
  Menu,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverContent,
  PopoverTitle,
  PopoverTrigger,
  SectionSpinner,
  TableSkeleton,
  useSelection,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { CommandFocus, EntityRisk, SiemTabId } from '../../types';
import {
  escapeSiqlString,
  formatCompactCount,
  formatCompactRuleLabel,
  formatNsTimestamp,
  formatRelativeAge,
} from '../../utils/format';
import { recordAgentTelemetry } from '../../agent/consoleAgent';

function sortIconFor(
  activeKey: string | null,
  activeDir: DataGridSortDirection,
  colKey: string
): string {
  if (activeKey !== colKey || activeDir === 'none') return '↕';
  return activeDir === 'ascending' ? '↑' : '↓';
}

export interface OverviewEntitiesPanelProps {
  entities: EntityRisk[] | null;
  loading: boolean;
  onJumpToSiem: (opts: { tab: SiemTabId; filter?: string; ruleId?: string }) => void;
  onPivotExplorer: (query: string) => void;
  onPivotPosture: (opts?: { asset?: string; focus?: CommandFocus }) => void;
}

export function OverviewEntitiesPanel({
  entities,
  loading,
  onJumpToSiem,
  onPivotExplorer,
  onPivotPosture,
}: OverviewEntitiesPanelProps) {
  const [entitySort, setEntitySort] = useState<{
    key: string | null;
    direction: DataGridSortDirection;
  }>({ key: null, direction: 'none' });

  const sortedEntities = useMemo(() => {
    const list = [...(entities ?? [])];
    if (!entitySort.key || entitySort.direction === 'none') return list;
    const mul = entitySort.direction === 'ascending' ? 1 : -1;
    list.sort((a, b) => {
      switch (entitySort.key) {
        case 'entity_id':
          return mul * `${a.entity_type}:${a.entity_id}`.localeCompare(`${b.entity_type}:${b.entity_id}`);
        case 'score':
          return mul * (a.score - b.score);
        case 'signal_count':
          return mul * (a.signal_count - b.signal_count);
        case 'last_seen_ts':
          return mul * (a.last_seen_ts - b.last_seen_ts);
        case 'rule':
          return mul * (a.recent_rules?.[0] ?? '').localeCompare(b.recent_rules?.[0] ?? '');
        default:
          return 0;
      }
    });
    return list;
  }, [entities, entitySort]);

  const entityOrder = useMemo(
    () => sortedEntities.map((e) => `${e.entity_type}:${e.entity_id}`),
    [sortedEntities]
  );

  const entitySelection = useSelection({
    order: entityOrder,
    multiple: true,
  });

  return (
    <div
      className="sbx-panel sbx-section-dim"
      data-refreshing={loading && entities !== null ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <h2 className="sbx-panel-title">Risky entities</h2>
          {loading && <SectionSpinner label="Loading" />}
        </div>
        {entitySelection.selected.length > 0 ? (
          <div className="sbx-m2b-header-bulk">
            <span className="mono">{entitySelection.selected.length} selected</span>
            <button
              type="button"
              className="sbx-btn sbx-btn-compact"
              onClick={() => {
                const ids = entitySelection.selected
                  .map((k) => k.split(':').slice(1).join(':'))
                  .filter(Boolean);
                if (ids.length === 0) return;
                recordAgentTelemetry({
                  kind: 'action',
                  name: 'overview_entities_bulk_explorer',
                  detail: { count: ids.length },
                });
                const pred = ids.map((id) => `entity_id == "${escapeSiqlString(id)}"`).join(' or ');
                onPivotExplorer(`signals | where ${pred} | sort by timestamp desc | limit 200`);
              }}
            >
              Open in Explorer
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-compact"
              onClick={() => entitySelection.setSelected([])}
            >
              Clear
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => onJumpToSiem({ tab: 'entities' })}
          >
            Entity risk
          </button>
        )}
      </div>

      <div className="sbx-table-wrap" style={{ minHeight: 248 }}>
        {entities === null && loading ? (
          <div className="sbx-table-wrap sbx-table-scroll-sm">
            <table className="sbx-table sbx-table-compact">
              <tbody>
                <TableSkeleton columns={6} rows={6} />
              </tbody>
            </table>
          </div>
        ) : (
          <DataGrid
            className="sbx-m2b-grid sbx-m2b-grid-entities"
            aria-label="Risky entities"
            multiple
            value={entitySelection.selected}
            onValueChange={(next, details) => {
              entitySelection.setSelected(next);
              recordAgentTelemetry({
                kind: 'action',
                name: 'overview_entities_select',
                detail: { count: next.length, reason: details.reason },
              });
            }}
            sortKey={entitySort.key}
            sortDir={entitySort.direction}
            onSortChange={(sort) => {
              setEntitySort(sort);
              recordAgentTelemetry({
                kind: 'action',
                name: 'overview_entities_sort',
                detail: sort,
              });
            }}
          >
            <DataGridHeader>
              <DataGridHeaderRow>
                <DataGridColumn value="select" aria-label="Select all entities">
                  <button
                    type="button"
                    role="checkbox"
                    data-slot="data-grid-checkbox"
                    className="sbx-ui-data-grid-checkbox"
                    aria-label="Toggle all risky entities"
                    aria-checked={
                      sortedEntities.length > 0 &&
                      entitySelection.selected.length === sortedEntities.length
                        ? 'true'
                        : entitySelection.selected.length > 0
                        ? 'mixed'
                        : 'false'
                    }
                    data-checked={
                      sortedEntities.length > 0 &&
                      entitySelection.selected.length === sortedEntities.length
                        ? ''
                        : undefined
                    }
                    onClick={(e) => {
                      e.stopPropagation();
                      entitySelection.toggleAll();
                    }}
                  >
                    {sortedEntities.length > 0 &&
                    entitySelection.selected.length === sortedEntities.length ? (
                      <IconCheck size={11} />
                    ) : null}
                  </button>
                </DataGridColumn>
                <DataGridColumn value="entity_id" sortable>
                  Entity {sortIconFor(entitySort.key, entitySort.direction, 'entity_id')}
                </DataGridColumn>
                <DataGridColumn value="score" sortable>
                  Score {sortIconFor(entitySort.key, entitySort.direction, 'score')}
                </DataGridColumn>
                <DataGridColumn value="signal_count" sortable>
                  Sig {sortIconFor(entitySort.key, entitySort.direction, 'signal_count')}
                </DataGridColumn>
                <DataGridColumn value="last_seen_ts" sortable>
                  Seen {sortIconFor(entitySort.key, entitySort.direction, 'last_seen_ts')}
                </DataGridColumn>
                <DataGridColumn value="rule" sortable>
                  Rule {sortIconFor(entitySort.key, entitySort.direction, 'rule')}
                </DataGridColumn>
                <DataGridColumn value="actions" aria-label="Entity actions" />
              </DataGridHeaderRow>
            </DataGridHeader>
            <DataGridBody>
              {sortedEntities.length === 0 ? (
                <DataGridEmpty>
                  <EmptyState title="No elevated-risk entities." />
                </DataGridEmpty>
              ) : (
                sortedEntities.map((ent) => {
                  const rowKey = `${ent.entity_type}:${ent.entity_id}`;
                  const rules = ent.recent_rules ?? [];
                  const primaryRule = rules[0];
                  const extraRuleCount = Math.max(0, rules.length - 1);

                  return (
                    <DataGridRow key={rowKey} value={rowKey}>
                      <DataGridCell>
                        <DataGridCheckbox
                          value={rowKey}
                          aria-label={`Select entity ${ent.entity_type} ${ent.entity_id}`}
                        >
                          {entitySelection.isSelected(rowKey) ? <IconCheck size={11} /> : null}
                        </DataGridCheckbox>
                      </DataGridCell>
                      <DataGridCell>
                        <button
                          type="button"
                          className="sbx-m2b-inline-btn"
                          style={{ maxWidth: '100%' }}
                          aria-label={`Entity ${ent.entity_type} ${ent.entity_id}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            onJumpToSiem({
                              tab: 'signals',
                              filter: `entity_id == "${escapeSiqlString(ent.entity_id)}"`,
                            });
                          }}
                        >
                          <span className="sbx-badge sbx-badge-low" style={{ marginRight: 3 }}>
                            {ent.entity_type}
                          </span>{' '}
                          <span
                            className="mono"
                            style={{
                              fontWeight: 500,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                            }}
                          >
                            {ent.entity_id}
                          </span>
                        </button>
                      </DataGridCell>
                      <DataGridCell className="mono">
                        <span
                          style={{
                            color:
                              ent.score >= 75
                                ? 'var(--sev-critical-text)'
                                : ent.score >= 45
                                ? 'var(--sev-high)'
                                : 'var(--accent-cyan)',
                            fontWeight: 600,
                          }}
                        >
                          {ent.score.toFixed(1)}
                        </span>
                      </DataGridCell>
                      <DataGridCell className="mono">{formatCompactCount(ent.signal_count)}</DataGridCell>
                      <DataGridCell
                        className="mono"
                        style={{ fontSize: 11, color: 'var(--text-secondary)' }}
                        title={formatNsTimestamp(ent.last_seen_ts)}
                      >
                        {formatRelativeAge(ent.last_seen_ts)}
                      </DataGridCell>
                      <DataGridCell>
                        {primaryRule ? (
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4, maxWidth: '100%', minWidth: 0 }}>
                            <button
                              type="button"
                              className="sbx-m2b-rule-link"
                              aria-label={`${formatCompactRuleLabel(primaryRule)} — rule ${primaryRule} for ${ent.entity_id}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                onJumpToSiem({ tab: 'rules', ruleId: primaryRule });
                              }}
                            >
                              {formatCompactRuleLabel(primaryRule)}
                            </button>
                            {extraRuleCount > 0 && (
                              <Popover>
                                <PopoverTrigger
                                  stopPropagation
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-badge sbx-badge-low"
                                      aria-label={`+${extraRuleCount} — Show ${extraRuleCount} additional rules for ${ent.entity_id}`}
                                    >
                                      +{extraRuleCount}
                                    </button>
                                  }
                                />
                                <PopoverContent side="bottom" align="end" stopPropagation>
                                  <PopoverArrow />
                                  <PopoverTitle>Triggered Rules ({rules.length})</PopoverTitle>
                                  <div className="sbx-ui-card-meta" style={{ marginTop: 6 }}>
                                    {rules.map((r) => (
                                      <button
                                        key={r}
                                        type="button"
                                        className="sbx-link-btn"
                                        style={{ fontSize: 12 }}
                                        onClick={() => onJumpToSiem({ tab: 'rules', ruleId: r })}
                                      >
                                        {r}
                                      </button>
                                    ))}
                                  </div>
                                </PopoverContent>
                              </Popover>
                            )}
                          </div>
                        ) : (
                          <span className="mono" style={{ color: 'var(--text-muted)' }}>
                            —
                          </span>
                        )}
                      </DataGridCell>
                      <DataGridCell style={{ textAlign: 'right' }}>
                        <div className="sbx-m2b-row-actions">
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-compact"
                            aria-label={`Signals for ${ent.entity_type} ${ent.entity_id}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              onJumpToSiem({
                                tab: 'signals',
                                filter: `entity_id == "${escapeSiqlString(ent.entity_id)}"`,
                              });
                            }}
                          >
                            <IconSiem size={11} /> Signals
                          </button>
                          <Menu>
                            <MenuTrigger
                              stopPropagation
                              className="sbx-m2b-icon-btn"
                              aria-label={`Quick pivots for entity ${ent.entity_type} ${ent.entity_id}`}
                            >
                              <IconMoreVertical size={12} />
                            </MenuTrigger>
                            <MenuContent align="end" sideOffset={4} stopPropagation>
                              <MenuGroup>
                                <MenuGroupLabel>{ent.entity_id} Pivots</MenuGroupLabel>
                                <MenuItem
                                  onSelect={() =>
                                    onPivotExplorer(
                                      `logs | search "${escapeSiqlString(ent.entity_id)}" | sort by timestamp desc | limit 200`
                                    )
                                  }
                                >
                                  Pivot to Explorer Logs SiQL
                                </MenuItem>
                                <MenuItem
                                  onSelect={() =>
                                    onPivotExplorer(
                                      `signals | where entity_id == "${escapeSiqlString(ent.entity_id)}" | sort by timestamp desc | limit 200`
                                    )
                                  }
                                >
                                  Pivot to Explorer Signals SiQL
                                </MenuItem>
                                <MenuItem
                                  onSelect={() =>
                                    onJumpToSiem({
                                      tab: 'signals',
                                      filter: `entity_id == "${escapeSiqlString(ent.entity_id)}"`,
                                    })
                                  }
                                >
                                  Pivot to SIEM Signals
                                </MenuItem>
                                <MenuItem onSelect={() => onJumpToSiem({ tab: 'entities' })}>
                                  Pivot to SIEM Entities
                                </MenuItem>
                                <MenuItem onSelect={() => onPivotPosture({ asset: ent.entity_id })}>
                                  Pivot to Posture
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
