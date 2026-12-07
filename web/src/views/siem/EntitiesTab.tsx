import React, { useMemo } from 'react';
import { EmptyState } from '../../components/shared';
import type { EntityRisk, SecuritySignal } from '../../types';
import { formatCompactCount, formatNsTimestamp, pluralize } from '../../utils/format';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconClose,
  IconMoreVertical,
  Menu,
  MenuContent,
  MenuContextTrigger,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  SkeletonBar,
  Tooltip,
  useRovingFocus,
  useSelection,
} from '@siembox/ui/react';

export interface EntitiesTabProps {
  entities: EntityRisk[] | null;
  entitiesLoading: boolean;
  signalList: SecuritySignal[];
  tabInstant: boolean;
  onViewSignals: () => void;
  onFilterSignalsByEntity: (entityId: string) => void;
  onOpenRule: (ruleId: string) => void;
  onPivotExplorer: (query: string) => void;
  onCopyEntityId: (entityId: string) => void;
}

export function EntitiesTab({
  entities,
  entitiesLoading,
  signalList,
  tabInstant,
  onViewSignals,
  onFilterSignalsByEntity,
  onOpenRule,
  onPivotExplorer,
  onCopyEntityId,
}: EntitiesTabProps): React.JSX.Element {
  const entityList = entities ?? [];
  const entityKeys = useMemo(
    () => entityList.map((e) => `${e.entity_type}:${e.entity_id}`),
    [entityList]
  );
  const entitySelection = useSelection({
    order: entityKeys,
    multiple: true,
  });
  const entityRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
    defaultStop: entityKeys[0] ?? null,
  });

  return (
    <div
      key="entities"
      className="sbx-panel sbx-tab-stage sbx-section-dim"
      data-instant={tabInstant ? 'true' : 'false'}
      data-refreshing={entitiesLoading && entities !== null ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <span className="sbx-panel-title">Entity risk</span>
        {entitySelection.selected.length > 0 && (
          <div className="sbx-selection-bar">
            <span className="mono" style={{ fontWeight: 600 }}>
              {entitySelection.selected.length} selected
            </span>
            <button
              type="button"
              className="sbx-btn sbx-btn-primary sbx-btn-xs"
              onClick={() => {
                const ids = entitySelection.selected.map((k) => k.split(':').slice(1).join(':'));
                onPivotExplorer(
                  `logs | search "${ids[0]}" | sort by timestamp desc | limit 200`
                );
              }}
            >
              Investigate Selected
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => entitySelection.setSelected([])}
            >
              Clear
            </button>
          </div>
        )}
      </div>
      <div
        className="sbx-panel-body"
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fill, minmax(min(280px, 100%), 1fr))',
          gap: 12,
          minHeight: 160,
        }}
      >
        {entities === null && entitiesLoading ? (
          Array.from({ length: 4 }, (_, idx) => (
            <SkeletonBar key={idx} width="100%" height={134} radius={7} />
          ))
        ) : entityList.length === 0 ? (
          <div style={{ gridColumn: '1 / -1' }}>
            <EmptyState
              title="No elevated-risk entities."
              detail="Entity risk scores accumulate when detection rules trigger repeatedly."
              actionLabel="View signals"
              onAction={onViewSignals}
            />
          </div>
        ) : (
          entityList.map((ent) => {
            const entKey = `${ent.entity_type}:${ent.entity_id}`;
            const isEntSelected = entitySelection.isSelected(entKey);
            const clamped = Math.max(0, Math.min(100, ent.score));
            const angle = (clamped / 100) * Math.PI;
            const endX = 60 - 44 * Math.cos(angle);
            const endY = 58 - 44 * Math.sin(angle);
            const gaugeColor =
              clamped >= 75
                ? 'var(--sev-critical)'
                : clamped >= 45
                ? 'var(--sev-high)'
                : 'var(--accent-cyan)';
            const relatedSignals = signalList.filter((s) => s.entity_id === ent.entity_id);
            const cardRovingProps = entityRoving.getItemProps<HTMLDivElement>(entKey, {
              preferred: isEntSelected,
            });

            return (
              <Menu key={entKey}>
                <MenuContextTrigger
                  render={
                    <div
                      className="sbx-m3a-entity-card"
                      data-selected={isEntSelected ? 'true' : 'false'}
                      {...cardRovingProps}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: 8,
                          minWidth: 0,
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <input
                              type="checkbox"
                              className="sbx-checkbox"
                              aria-label={`Select entity ${entKey}`}
                              checked={isEntSelected}
                              onChange={() => entitySelection.toggle(entKey)}
                            />
                            <span className="sbx-badge sbx-badge-low">{ent.entity_type}</span>
                          </div>
                          <div
                            className="mono sbx-wrap-anywhere"
                            style={{ fontWeight: 600, fontSize: 13, marginTop: 4 }}
                          >
                            {ent.entity_id}
                          </div>
                          <Tooltip content={`Filter signals for ${ent.entity_id}`}>
                            <button
                              type="button"
                              className="sbx-m3a-kpi-hover-trigger mono"
                              style={{
                                fontSize: 11,
                                color: 'var(--text-muted)',
                                minHeight: 20,
                                cursor: 'pointer',
                              }}
                              onClick={() => onFilterSignalsByEntity(ent.entity_id)}
                            >
                              {formatCompactCount(ent.signal_count)} correlated{' '}
                              {pluralize(ent.signal_count, 'signal')}
                            </button>
                          </Tooltip>
                        </div>

                        <HoverCard>
                          <HoverCardTrigger
                            stopPropagation
                            render={
                              <button
                                type="button"
                                className="sbx-m3a-gauge-btn"
                                aria-label={`${clamped.toFixed(1)} — Risk score drivers for ${ent.entity_id}`}
                              />
                            }
                          >
                            <svg viewBox="0 0 120 68" style={{ width: 112, height: 64, flexShrink: 0 }}>
                              <path
                                d="M 16 58 A 44 44 0 0 1 104 58"
                                fill="none"
                                stroke="var(--bg-elevated)"
                                strokeWidth={9}
                                strokeLinecap="round"
                              />
                              {clamped > 0 && (
                                <path
                                  d={`M 16 58 A 44 44 0 0 1 ${endX.toFixed(1)} ${endY.toFixed(1)}`}
                                  fill="none"
                                  stroke={gaugeColor}
                                  strokeWidth={9}
                                  strokeLinecap="round"
                                />
                              )}
                              <text
                                x={60}
                                y={54}
                                textAnchor="middle"
                                fill={gaugeColor}
                                fontWeight={600}
                                fontSize={16}
                                fontFamily="var(--font-mono)"
                              >
                                {clamped.toFixed(1)}
                              </text>
                            </svg>
                          </HoverCardTrigger>
                          <HoverCardContent stopPropagation side="top" align="end">
                            <HoverCardArrow />
                            <div className="sbx-ui-card-meta">
                              <div className="sbx-ui-card-title">
                                Risk Score Drivers: {ent.entity_id}
                              </div>
                              <div className="sbx-m3a-kv-grid">
                                <span className="sbx-m3a-kv-key">Composite Score</span>
                                <span className="sbx-m3a-kv-val">{clamped.toFixed(1)} / 100</span>
                                <span className="sbx-m3a-kv-key">Correlated Signals</span>
                                <span className="sbx-m3a-kv-val">{ent.signal_count}</span>
                                <span className="sbx-m3a-kv-key">Triggering Rules</span>
                                <span className="sbx-m3a-kv-val">
                                  {(ent.recent_rules ?? []).length}
                                </span>
                                <span className="sbx-m3a-kv-key">Last Activity</span>
                                <span className="sbx-m3a-kv-val">
                                  {formatNsTimestamp(ent.last_seen_ts)}
                                </span>
                              </div>
                            </div>
                          </HoverCardContent>
                        </HoverCard>
                      </div>

                      <div className="sbx-pill-row">
                        {(ent.recent_rules ?? []).map((r) => (
                          <Tooltip key={r} content={`Inspect rule ${r} in Studio`}>
                            <button
                              type="button"
                              className="sbx-badge sbx-badge-high"
                              aria-label={`${r} — Inspect rule in Studio for ${entKey}`}
                              style={{
                                maxWidth: '100%',
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                display: 'inline-block',
                                cursor: 'pointer',
                              }}
                              onClick={() => onOpenRule(r)}
                            >
                              {r}
                            </button>
                          </Tooltip>
                        ))}
                      </div>

                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: 6,
                          flexWrap: 'wrap',
                        }}
                      >
                        <span
                          className="mono"
                          style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                          title={formatNsTimestamp(ent.last_seen_ts)}
                        >
                          Last seen: {formatNsTimestamp(ent.last_seen_ts).slice(0, 19)} UTC
                        </span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                          <Popover>
                            <PopoverTrigger
                              stopPropagation
                              render={
                                <button
                                  type="button"
                                  className="sbx-m3a-info-chip-btn"
                                  aria-label={`Blast radius for ${ent.entity_id}`}
                                />
                              }
                            >
                              Blast radius
                            </PopoverTrigger>
                            <PopoverContent stopPropagation side="top" align="end">
                              <PopoverArrow />
                              <div className="sbx-m3a-popup-head">
                                <PopoverTitle>Blast Radius: {entKey}</PopoverTitle>
                                <PopoverClose aria-label={`Close ${ent.entity_id} blast radius`}>
                                  <IconClose size={11} />
                                </PopoverClose>
                              </div>
                              <PopoverDescription>
                                {relatedSignals.length > 0
                                  ? `${relatedSignals.length} active ${pluralize(relatedSignals.length, 'signal')} in queue for this entity.`
                                  : `${ent.signal_count} historical correlated ${pluralize(ent.signal_count, 'signal')} across ${(ent.recent_rules ?? []).length} ${pluralize((ent.recent_rules ?? []).length, 'rule')}.`}
                              </PopoverDescription>
                              {relatedSignals.slice(0, 3).map((rs) => (
                                <div
                                  key={rs.id}
                                  className="mono"
                                  style={{
                                    fontSize: 11,
                                    marginTop: 6,
                                    padding: '4px 6px',
                                    background: 'var(--bg-canvas)',
                                    border: '1px solid var(--border-hairline)',
                                    borderRadius: 4,
                                  }}
                                >
                                  [{rs.severity}] {rs.rule_title}
                                </div>
                              ))}
                              <div className="sbx-m3a-popup-actions">
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                  onClick={() => onFilterSignalsByEntity(ent.entity_id)}
                                >
                                  Filter Signals
                                </button>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() =>
                                    onPivotExplorer(
                                      `logs | search "${ent.entity_id}" | sort by timestamp desc | limit 200`
                                    )
                                  }
                                >
                                  Open Explorer
                                </button>
                              </div>
                            </PopoverContent>
                          </Popover>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            aria-label={`Investigate ${ent.entity_type} ${ent.entity_id}`}
                            onClick={() =>
                              onPivotExplorer(
                                `logs | search "${ent.entity_id}" | sort by timestamp desc | limit 200`
                              )
                            }
                          >
                            Investigate
                          </button>
                          <MenuTrigger
                            stopPropagation
                            render={
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                aria-label={`Entity actions for ${ent.entity_id}`}
                              />
                            }
                          >
                            <IconMoreVertical size={12} />
                          </MenuTrigger>
                        </div>
                      </div>
                    </div>
                  }
                />
                <MenuContent stopPropagation>
                  <MenuGroup>
                    <MenuGroupLabel>{entKey}</MenuGroupLabel>
                    <MenuItem
                      onSelect={() =>
                        onPivotExplorer(
                          `logs | search "${ent.entity_id}" | sort by timestamp desc | limit 200`
                        )
                      }
                    >
                      Investigate in Explorer
                    </MenuItem>
                    <MenuItem onSelect={() => onFilterSignalsByEntity(ent.entity_id)}>
                      Filter Signals for Entity
                    </MenuItem>
                    <MenuItem onSelect={() => entitySelection.toggle(entKey)}>
                      {isEntSelected ? 'Deselect Entity' : 'Select Entity'}
                    </MenuItem>
                    <MenuItem onSelect={() => onCopyEntityId(ent.entity_id)}>
                      Copy Entity ID
                    </MenuItem>
                  </MenuGroup>
                </MenuContent>
              </Menu>
            );
          })
        )}
      </div>
    </div>
  );
}
