import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  SectionSpinner,
  SkeletonBar,
  useRovingFocus,
} from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { MITREResponse, SiemTabId } from '../../types';
import { formatCompactCount, formatNumber } from '../../utils/format';
import { recordAgentTelemetry } from '../../agent/consoleAgent';

export interface OverviewMitrePanelProps {
  mitre: MITREResponse | null;
  loading: boolean;
  onJumpToSiem: (opts: { tab: SiemTabId; technique?: string }) => void;
}

export function OverviewMitrePanel({ mitre, loading, onJumpToSiem }: OverviewMitrePanelProps) {
  const mitreRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
  });

  const tactics = mitre?.tactics ?? [];
  const coveredTactics = tactics.filter((t) =>
    t.techniques.some((tech) => tech.rule_count > 0)
  ).length;
  const totalTechniques = tactics.reduce((acc, t) => acc + t.techniques.length, 0);
  const coveredTechniques = tactics.reduce(
    (acc, t) => acc + t.techniques.filter((tech) => tech.rule_count > 0).length,
    0
  );

  return (
    <div
      className="sbx-panel sbx-section-dim"
      data-refreshing={loading && mitre !== null ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <h2 className="sbx-panel-title">MITRE ATT&amp;CK tactics</h2>
          {loading && <SectionSpinner label="Loading" />}
          {mitre && tactics.length > 0 && (
            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              {coveredTactics}/{tactics.length} tactics, {coveredTechniques}/{totalTechniques}{' '}
              techniques
            </span>
          )}
        </div>
        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          onClick={() => onJumpToSiem({ tab: 'mitre' })}
        >
          Coverage matrix
        </button>
      </div>

      <div
        className="sbx-panel-body"
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(156px, 100%), 1fr))',
          gap: 8,
          minHeight: 96,
        }}
      >
        {mitre === null && loading ? (
          Array.from({ length: 14 }, (_, idx) => (
            <SkeletonBar key={idx} width="100%" height={67} radius={5} />
          ))
        ) : tactics.length === 0 ? (
          <EmptyState title="No MITRE tactics loaded." />
        ) : (
          tactics.map((tactic, idx) => {
            const rules = tactic.techniques.reduce((acc, t) => acc + t.rule_count, 0);
            const active = tactic.techniques.reduce((acc, t) => acc + t.active_signals, 0);
            const coveredTechs = tactic.techniques.filter((t) => t.rule_count > 0).length;
            const firstTechId = tactic.techniques[0]?.id;
            const topTechs = [...tactic.techniques]
              .sort((a, b) => b.active_signals - a.active_signals || b.rule_count - a.rule_count)
              .slice(0, 3);

            return (
              <div key={tactic.id} style={{ display: 'flex', minWidth: 0 }}>
                <HoverCard delay={250} closeDelay={110}>
                  <HoverCardTrigger
                    render={
                      <button
                        type="button"
                        data-testid={`overview-tactic-${tactic.id}`}
                        className="sbx-mitre-cell sbx-m2b-mitre-btn"
                        aria-label={`${tactic.id} ${active > 0 ? `${formatCompactCount(active)} active ` : ''}${tactic.name} ${formatCompactCount(rules)} ${rules === 1 ? 'rule' : 'rules'} ${coveredTechs}/${tactic.techniques.length} tech (${formatNumber(rules, 0)} rules, ${coveredTechs} of ${tactic.techniques.length} techniques, ${formatNumber(active, 0)} active signals)`}
                        {...mitreRoving.getItemProps<HTMLButtonElement>(tactic.id, {
                          preferred: idx === 0,
                          props: {
                            style: {
                              minWidth: 0,
                              background:
                                active > 0 ? 'rgba(244, 63, 94, 0.1)' : 'var(--bg-canvas)',
                              borderColor:
                                active > 0 ? 'rgba(244, 63, 94, 0.42)' : 'var(--border-hairline)',
                            },
                            onClick: () => {
                              mitreRoving.remember(tactic.id);
                              recordAgentTelemetry({
                                kind: 'action',
                                name: 'overview_mitre_tile_click',
                                detail: { tacticId: tactic.id, active, rules },
                              });
                              onJumpToSiem({
                                tab: 'mitre',
                                technique: firstTechId,
                              });
                            },
                          },
                        })}
                      >
                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: 6,
                            minHeight: 18,
                          }}
                        >
                          <span
                            className="mono"
                            style={{ fontSize: 11, color: 'var(--text-muted)', flexShrink: 0 }}
                          >
                            {tactic.id}
                          </span>
                          {active > 0 && (
                            <span className="sbx-badge sbx-badge-critical" style={{ flexShrink: 0 }}>
                              {formatCompactCount(active)} active
                            </span>
                          )}
                        </div>
                        <div
                          style={{
                            fontWeight: 600,
                            fontSize: 12,
                            margin: '2px 0 4px',
                            whiteSpace: 'nowrap',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                        >
                          {tactic.name}
                        </div>
                        <div
                          className="mono"
                          style={{
                            fontSize: 11,
                            color: 'var(--text-muted)',
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: 6,
                          }}
                        >
                          <span
                            style={{
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {formatCompactCount(rules)} {rules === 1 ? 'rule' : 'rules'}
                          </span>
                          <span style={{ flexShrink: 0 }}>
                            {coveredTechs}/{tactic.techniques.length} tech
                          </span>
                        </div>
                      </button>
                    }
                  />
                  <HoverCardContent side="bottom" align="start" className="sbx-m2b-popover-wide">
                    <HoverCardArrow />
                    <div className="sbx-ui-card-meta">
                      <div className="sbx-ui-card-title">
                        {tactic.id} · {tactic.name}
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Covered rules</span>
                        <span className="mono">{formatNumber(rules, 0)}</span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Techniques covered</span>
                        <span className="mono">
                          {coveredTechs} / {tactic.techniques.length}
                        </span>
                      </div>
                      <div className="sbx-ui-card-row">
                        <span>Recent active hits</span>
                        <span className="mono">{formatNumber(active, 0)}</span>
                      </div>
                      {topTechs.length > 0 && (
                        <div
                          style={{
                            marginTop: 4,
                            paddingTop: 4,
                            borderTop: '1px solid var(--border-hairline)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: 3,
                          }}
                        >
                          {topTechs.map((tech) => (
                            <div key={tech.id} className="sbx-ui-card-row" style={{ fontSize: 11 }}>
                              <span
                                style={{
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                }}
                              >
                                {tech.id} {tech.name}
                              </span>
                              <span className="mono" style={{ flexShrink: 0 }}>
                                {tech.rule_count}r / {tech.active_signals}h
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </HoverCardContent>
                </HoverCard>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
