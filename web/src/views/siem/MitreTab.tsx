import React from 'react';
import { EmptyState } from '../../components/shared';
import type { MITREResponse, MITRETechniqueCell, SecuritySignal, SiemRule } from '../../types';
import { formatCompactCount, formatNumber, pluralize, severityRank } from '../../utils/format';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconClose,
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
} from '@siembox/ui/react';

export interface MitreTabProps {
  mitre: MITREResponse | null;
  mitreLoading: boolean;
  mitreViewportRef: React.RefObject<HTMLDivElement | null>;
  selectedMitreCell: MITRETechniqueCell | null;
  signalList: SecuritySignal[];
  ruleList: SiemRule[];
  tabInstant: boolean;
  onSelectMitreCell: (cell: MITRETechniqueCell | null) => void;
  onFilterSignalsByTechnique: (techniqueId: string) => void;
  onOpenRule: (ruleId: string) => void;
  onOpenRulesTab: () => void;
}

export function MitreTab({
  mitre,
  mitreLoading,
  mitreViewportRef,
  selectedMitreCell,
  signalList,
  ruleList,
  tabInstant,
  onSelectMitreCell,
  onFilterSignalsByTechnique,
  onOpenRule,
  onOpenRulesTab,
}: MitreTabProps): React.JSX.Element {
  const mitreRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
    defaultStop: selectedMitreCell?.id ?? mitre?.tactics?.[0]?.techniques?.[0]?.id ?? null,
  });

  return (
    <div
      key="mitre"
      className="sbx-tab-stage"
      data-instant={tabInstant ? 'true' : 'false'}
      style={{ display: 'grid', gap: 12, minWidth: 0 }}
    >
      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={mitreLoading && mitre !== null ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">MITRE ATT&amp;CK matrix</span>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <span className="sbx-badge sbx-badge-critical">Active Signal</span>
            <span className="sbx-badge sbx-badge-ok">Covered by Rule</span>
          </div>
        </div>
        <div className="sbx-panel-body">
          <div
            ref={mitreViewportRef}
            className="sbx-mitre-viewport"
            data-testid="mitre-matrix-scroll"
            data-has-inspector={selectedMitreCell ? 'true' : 'false'}
          >
            {mitre === null && mitreLoading ? (
              <div className="sbx-mitre-grid" aria-busy="true">
                {Array.from({ length: 8 }, (_, colIdx) => (
                  <div key={colIdx} className="sbx-mitre-col" style={{ paddingBottom: 6 }}>
                    <div className="sbx-mitre-col-head">
                      <SkeletonBar width={54} height={10} />
                      <SkeletonBar width={110} height={13} style={{ marginTop: 4 }} />
                    </div>
                    {Array.from({ length: 4 + (colIdx % 3) }, (__, rowIdx) => (
                      <div key={rowIdx} style={{ margin: 6 }}>
                        <SkeletonBar width="100%" height={68} radius={5} />
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            ) : (mitre?.tactics ?? []).length === 0 ? (
              <EmptyState
                title="No MITRE tactics loaded."
                detail="Detection rules tagged with MITRE ATT&CK techniques populate this matrix."
                actionLabel="Open Rule Studio"
                onAction={onOpenRulesTab}
              />
            ) : (
              <div className="sbx-mitre-grid" role="region" aria-label="MITRE ATT&CK techniques matrix">
                {mitre!.tactics.map((tactic) => (
                  <div key={tactic.id} className="sbx-mitre-col">
                    <div className="sbx-mitre-col-head">
                      <div className="mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                        {tactic.id}
                      </div>
                      <div>{tactic.name}</div>
                    </div>
                    {tactic.techniques.map((tech) => {
                      const cls =
                        tech.active_signals > 0
                          ? 'active-alert'
                          : tech.rule_count > 0
                          ? 'covered'
                          : '';
                      const isSel = selectedMitreCell?.id === tech.id;
                      const matchingSignals = signalList.filter((s) =>
                        (s.mitre_techniques ?? []).includes(tech.id)
                      );
                      const matchingRules = ruleList.filter((r) =>
                        (r.mitre_techniques ?? []).includes(tech.id)
                      );
                      const cellRovingProps = mitreRoving.getItemProps<HTMLButtonElement>(
                        tech.id,
                        {
                          preferred: isSel,
                          props: {
                            onClick: () => {
                              mitreRoving.remember(tech.id);
                              onSelectMitreCell(isSel ? null : tech);
                            },
                          },
                        }
                      );

                      return (
                        <div key={tech.id} className="sbx-m3a-mitre-cell-wrap">
                          <HoverCard>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  data-testid={`mitre-cell-${tech.id}`}
                                  className={`sbx-mitre-cell ${cls} ${isSel ? 'selected' : ''}`}
                                  aria-pressed={isSel}
                                  {...cellRovingProps}
                                />
                              }
                            >
                              <div
                                style={{
                                  display: 'flex',
                                  justifyContent: 'space-between',
                                  alignItems: 'center',
                                  gap: 6,
                                  marginBottom: 4,
                                }}
                              >
                                <span
                                  className="mono"
                                  style={{ fontWeight: 600, fontSize: 11, flexShrink: 0 }}
                                >
                                  {tech.id}
                                </span>
                                {tech.active_signals > 0 && (
                                  <span
                                    className="sbx-badge sbx-badge-critical"
                                    style={{ flexShrink: 0 }}
                                  >
                                    {formatCompactCount(tech.active_signals)} sig
                                  </span>
                                )}
                              </div>
                              <div style={{ fontSize: 11.5, marginBottom: 5 }}>{tech.name}</div>
                              <div
                                className="mono"
                                style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                              >
                                {formatCompactCount(tech.rule_count)} active{' '}
                                {pluralize(tech.rule_count, 'rule')}
                              </div>
                            </HoverCardTrigger>
                            <HoverCardContent side="right" align="start">
                              <HoverCardArrow />
                              <div className="sbx-ui-card-meta">
                                <div className="sbx-ui-card-title">
                                  {tech.id}: {tech.name}
                                </div>
                                <div className="sbx-m3a-kv-grid">
                                  <span className="sbx-m3a-kv-key">Tactic</span>
                                  <span className="sbx-m3a-kv-val">
                                    {tactic.id} ({tactic.name})
                                  </span>
                                  <span className="sbx-m3a-kv-key">Covered Rules</span>
                                  <span className="sbx-m3a-kv-val">
                                    {formatNumber(tech.rule_count, 0)}
                                  </span>
                                  <span className="sbx-m3a-kv-key">Hit Count</span>
                                  <span className="sbx-m3a-kv-val">
                                    {formatNumber(tech.active_signals, 0)} active signals
                                  </span>
                                </div>
                                {matchingSignals.length > 0 && (
                                  <div style={{ marginTop: 6, display: 'grid', gap: 4 }}>
                                    <span className="sbx-kpi-label">Recent signals</span>
                                    {matchingSignals.slice(0, 2).map((ms) => (
                                      <div
                                        key={ms.id}
                                        className="mono"
                                        style={{
                                          fontSize: 11,
                                          color: 'var(--text-secondary)',
                                        }}
                                      >
                                        [{ms.severity}] {ms.rule_title}
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </HoverCardContent>
                          </HoverCard>

                          <Popover>
                            <PopoverTrigger
                              stopPropagation
                              render={(triggerProps) => (
                                <Tooltip content={`Inspect ${tech.id} coverage`}>
                                  <button
                                    type="button"
                                    {...triggerProps}
                                    className={
                                      triggerProps.className
                                        ? `${triggerProps.className} sbx-m3a-mitre-inspect-btn`
                                        : 'sbx-m3a-mitre-inspect-btn'
                                    }
                                    aria-label={`Inspect ${tech.id} ${tech.name} coverage`}
                                  >
                                    i
                                  </button>
                                </Tooltip>
                              )}
                            />
                            <PopoverContent stopPropagation side="right" align="start">
                              <PopoverArrow />
                              <div className="sbx-m3a-popup-head">
                                <PopoverTitle>
                                  {tech.id}: {tech.name}
                                </PopoverTitle>
                                <PopoverClose aria-label={`Close ${tech.id} details`}>
                                  <IconClose size={11} />
                                </PopoverClose>
                              </div>
                              <PopoverDescription>
                                Tactic {tactic.id} ({tactic.name}): {formatNumber(tech.rule_count, 0)}{' '}
                                {pluralize(tech.rule_count, 'rule')},{' '}
                                {formatNumber(tech.active_signals, 0)} active hits.
                              </PopoverDescription>
                              {matchingRules.length > 0 && (
                                <div style={{ marginTop: 8, display: 'grid', gap: 4 }}>
                                  <span className="sbx-kpi-label">Covered rules</span>
                                  {matchingRules.slice(0, 4).map((mr) => (
                                    <button
                                      key={mr.id}
                                      type="button"
                                      className="sbx-link-btn"
                                      style={{ fontSize: 11.5 }}
                                      onClick={() => onOpenRule(mr.id)}
                                    >
                                      {mr.title} ({mr.level})
                                    </button>
                                  ))}
                                </div>
                              )}
                              {matchingSignals.length > 0 && (
                                <div style={{ marginTop: 8, display: 'grid', gap: 4 }}>
                                  <span className="sbx-kpi-label">Recent signal previews</span>
                                  {matchingSignals.slice(0, 3).map((ms) => (
                                    <div
                                      key={ms.id}
                                      className="mono"
                                      style={{
                                        fontSize: 11,
                                        color: 'var(--text-secondary)',
                                        padding: '4px 6px',
                                        borderRadius: 4,
                                        background: 'var(--bg-canvas)',
                                        border: '1px solid var(--border-hairline)',
                                      }}
                                    >
                                      <span className={`sbx-badge sbx-badge-${severityRank(ms.severity)}`}>
                                        {ms.severity}
                                      </span>{' '}
                                      {ms.rule_title}
                                    </div>
                                  ))}
                                </div>
                              )}
                              <div className="sbx-m3a-popup-actions">
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                  onClick={() => onFilterSignalsByTechnique(tech.id)}
                                >
                                  Filter Signals by {tech.id}
                                </button>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={onOpenRulesTab}
                                >
                                  Rule Studio
                                </button>
                              </div>
                            </PopoverContent>
                          </Popover>
                        </div>
                      );
                    })}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {selectedMitreCell && (
        <div key={selectedMitreCell.id} className="sbx-panel">
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">
              {selectedMitreCell.id}: {selectedMitreCell.name}
            </span>
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="sbx-btn sbx-btn-primary sbx-btn-xs"
                onClick={() => onFilterSignalsByTechnique(selectedMitreCell.id)}
              >
                Filter Signals Queue by {selectedMitreCell.id}
              </button>
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                aria-label="Close technique focus"
                onClick={() => onSelectMitreCell(null)}
              >
                <IconClose size={12} />
              </button>
            </div>
          </div>
          <div className="sbx-panel-body mono" style={{ fontSize: 12 }}>
            <strong>{formatNumber(selectedMitreCell.rule_count, 0)}</strong>{' '}
            {pluralize(selectedMitreCell.rule_count, 'rule')} covering technique,{' '}
            <strong>{formatNumber(selectedMitreCell.active_signals, 0)}</strong> active{' '}
            {pluralize(selectedMitreCell.active_signals, 'signal')}
          </div>
        </div>
      )}
    </div>
  );
}
