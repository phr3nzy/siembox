import React, { useMemo } from 'react';
import { EmptyState } from '../../components/shared';
import type { ReplayResponse, SiemRule } from '../../types';
import { severityRank } from '../../utils/format';
import {
  CodeEditor,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconCheck,
  IconClose,
  IconEye,
  IconMoreVertical,
  IconPlay,
  IconPlus,
  IconZap,
  ListSkeleton,
  Menu,
  MenuContent,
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
  Resizable,
  ResizableHandle,
  ResizablePanel,
  useRovingFocus,
} from '@siembox/ui/react';

export const STARTER_SIGMA_RULE_YAML = `title: Custom Detection Rule
id: custom-rule-001
status: experimental
level: medium
logsource:
  category: application
detection:
  selection:
    severity: ERROR
  condition: selection
tags:
  - attack.initial_access`;

function parseRuleYamlMeta(yamlText: string): {
  title: string;
  id: string;
  status: string;
  level: string;
  category: string;
  correlationType: string;
  window: string;
  groupBy: string;
  tags: string[];
} {
  const matchField = (key: string): string => {
    const m = yamlText.match(new RegExp(`^${key}:\\s*(.+)$`, 'm'));
    return m ? m[1].trim() : '—';
  };
  const tagMatches = Array.from(yamlText.matchAll(/^\s*-\s+(attack\.[^\s#]+)/gm)).map(
    (m) => m[1]
  );
  return {
    title: matchField('title'),
    id: matchField('id'),
    status: matchField('status'),
    level: matchField('level'),
    category: matchField('\\s+category'),
    correlationType: matchField('\\s+type'),
    window: matchField('\\s+window'),
    groupBy: matchField('\\s+group_by'),
    tags: tagMatches,
  };
}

export interface RulesTabProps {
  rules: SiemRule[] | null;
  rulesLoading: boolean;
  selectedRuleId: string | null;
  ruleYaml: string;
  spansJson: string;
  logsJson: string;
  replayResult: ReplayResponse | null;
  replaying: boolean;
  isDemo: boolean;
  isCompactSplit: boolean;
  tabInstant: boolean;
  onSelectRule: (rule: SiemRule) => void;
  onNewRule: () => void;
  onRuleYamlChange: (next: string) => void;
  onSpansJsonChange: (next: string) => void;
  onLogsJsonChange: (next: string) => void;
  onLoadSampleAttack: () => void;
  onSaveRule: () => void;
  onRequestDisableRule: (rule: SiemRule) => void;
  onRunReplay: () => void;
  onCopyYaml: (yaml: string) => void;
}

export function RulesTab({
  rules,
  rulesLoading,
  selectedRuleId,
  ruleYaml,
  spansJson,
  logsJson,
  replayResult,
  replaying,
  isDemo,
  isCompactSplit,
  tabInstant,
  onSelectRule,
  onNewRule,
  onRuleYamlChange,
  onSpansJsonChange,
  onLogsJsonChange,
  onLoadSampleAttack,
  onSaveRule,
  onRequestDisableRule,
  onRunReplay,
  onCopyYaml,
}: RulesTabProps): React.JSX.Element {
  const ruleList = rules ?? [];
  const parsedRuleMeta = useMemo(() => parseRuleYamlMeta(ruleYaml), [ruleYaml]);
  const selectedRuleObj = useMemo(
    () => ruleList.find((r) => r.id === selectedRuleId) ?? null,
    [ruleList, selectedRuleId]
  );

  const ruleRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: selectedRuleId ?? ruleList[0]?.id ?? null,
  });

  return (
    <Resizable
      key="rules"
      orientation={isCompactSplit ? 'vertical' : 'horizontal'}
      autoSaveId="siembox:siem-rules-split"
      className="sbx-rules-split sbx-m3a-resizable-split sbx-tab-stage"
      data-instant={tabInstant ? 'true' : 'false'}
    >
      <ResizablePanel id="siem-rules-list" defaultSize={28} minSize={18} maxSize={48} collapsible>
        <div
          className="sbx-panel sbx-split-pane sbx-section-dim"
          data-refreshing={rulesLoading && rules !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">
              {rules === null ? 'Detection rules' : `Detection rules (${ruleList.length})`}
            </span>
          </div>
          <div className="sbx-split-scroll" style={{ minHeight: 200 }}>
            {rules === null && rulesLoading ? (
              <ListSkeleton rows={4} />
            ) : ruleList.length === 0 ? (
              <EmptyState
                title="No detection rules loaded."
                detail="Author a new Sigma rule or load sample fixtures in the studio."
                actionLabel="New rule"
                onAction={onNewRule}
              />
            ) : (
              ruleList.map((r) => {
                const isActiveRule = ruleYaml === r.yaml_body || selectedRuleId === r.id;
                const rProps = ruleRoving.getItemProps<HTMLButtonElement>(r.id, {
                  preferred: isActiveRule,
                  props: {
                    onClick: () => {
                      ruleRoving.remember(r.id);
                      onSelectRule(r);
                    },
                  },
                });
                return (
                  <HoverCard key={r.id}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className={`sbx-list-item ${isActiveRule ? 'active' : ''}`}
                          {...rProps}
                        />
                      }
                    >
                      <div style={{ fontWeight: 600, fontSize: 12 }}>{r.title}</div>
                      <div style={{ display: 'flex', gap: 5, marginTop: 5, flexWrap: 'wrap' }}>
                        <span className={`sbx-badge sbx-badge-${severityRank(r.level)}`}>
                          {r.level}
                        </span>
                        <span className="sbx-badge sbx-badge-low">{r.type}</span>
                        {r.builtin && <span className="sbx-badge sbx-badge-low">builtin</span>}
                        {!r.enabled && <span className="sbx-badge sbx-badge-low">disabled</span>}
                      </div>
                    </HoverCardTrigger>
                    <HoverCardContent side="right" align="start">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">{r.title}</div>
                        <div className="sbx-m3a-kv-grid">
                          <span className="sbx-m3a-kv-key">Rule ID</span>
                          <span className="sbx-m3a-kv-val">{r.id}</span>
                          <span className="sbx-m3a-kv-key">Engine Type</span>
                          <span className="sbx-m3a-kv-val">{r.type}</span>
                          <span className="sbx-m3a-kv-key">Status</span>
                          <span className="sbx-m3a-kv-val">
                            {r.enabled ? 'Enabled' : 'Disabled'}
                          </span>
                          <span className="sbx-m3a-kv-key">MITRE</span>
                          <span className="sbx-m3a-kv-val">
                            {(r.mitre_techniques ?? []).join(', ') || 'none'}
                          </span>
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
                );
              })
            )}
          </div>
        </div>
      </ResizablePanel>

      <ResizableHandle aria-label="Resize detection rules list and rule studio" />

      <ResizablePanel id="siem-rules-editor" defaultSize={72} minSize={40}>
        <div className="sbx-panel sbx-split-pane">
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span className="sbx-panel-title">Sigma rule &amp; replay sandbox</span>
              <Popover>
                <PopoverTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-m3a-info-chip-btn"
                      aria-label="Inspect rule info and replay guide"
                    />
                  }
                >
                  <IconEye size={10} />
                  Rule info
                </PopoverTrigger>
                <PopoverContent side="bottom" align="start">
                  <PopoverArrow />
                  <div className="sbx-m3a-popup-head">
                    <PopoverTitle>{parsedRuleMeta.title}</PopoverTitle>
                    <PopoverClose aria-label="Close rule info">
                      <IconClose size={11} />
                    </PopoverClose>
                  </div>
                  <div className="sbx-m3a-kv-grid">
                    <span className="sbx-m3a-kv-key">Rule ID</span>
                    <span className="sbx-m3a-kv-val">{parsedRuleMeta.id}</span>
                    <span className="sbx-m3a-kv-key">Level / Status</span>
                    <span className="sbx-m3a-kv-val">
                      {parsedRuleMeta.level} · {parsedRuleMeta.status}
                    </span>
                    <span className="sbx-m3a-kv-key">Correlation</span>
                    <span className="sbx-m3a-kv-val">
                      {parsedRuleMeta.correlationType} (window {parsedRuleMeta.window}, group{' '}
                      {parsedRuleMeta.groupBy})
                    </span>
                    <span className="sbx-m3a-kv-key">Tags</span>
                    <span className="sbx-m3a-kv-val">
                      {parsedRuleMeta.tags.join(', ') || '—'}
                    </span>
                  </div>
                  <PopoverDescription style={{ marginTop: 8 }}>
                    Replay evaluates Sigma YAML against the sample spans and logs in memory without
                    writing to production storage.
                  </PopoverDescription>
                </PopoverContent>
              </Popover>
            </div>

            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onNewRule}>
                <IconPlus size={11} /> New rule
              </button>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onLoadSampleAttack}>
                <IconZap size={11} /> Load sample attack
              </button>
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                disabled={isDemo}
                title={isDemo ? 'Read-only demo: sign in as admin to save rules' : undefined}
                onClick={onSaveRule}
              >
                <IconCheck size={11} /> Save rule
              </button>
              <button
                type="button"
                className="sbx-btn sbx-btn-primary sbx-btn-xs"
                onClick={onRunReplay}
                disabled={replaying}
              >
                <IconPlay size={12} /> {replaying ? 'Replaying…' : 'Run replay'}
              </button>
              <Menu>
                <MenuTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      aria-label="More rule actions"
                    />
                  }
                >
                  <IconMoreVertical size={12} />
                </MenuTrigger>
                <MenuContent align="end">
                  <MenuGroup>
                    <MenuGroupLabel>Rule actions</MenuGroupLabel>
                    <MenuItem onSelect={() => onCopyYaml(ruleYaml)}>Copy YAML</MenuItem>
                    {selectedRuleObj && selectedRuleObj.enabled && (
                      <MenuItem
                        disabled={isDemo}
                        destructive
                        onSelect={() => onRequestDisableRule(selectedRuleObj)}
                      >
                        Disable rule
                      </MenuItem>
                    )}
                  </MenuGroup>
                </MenuContent>
              </Menu>
            </div>
          </div>

          <div
            className="sbx-panel-body sbx-split-scroll"
            style={{ display: 'grid', alignContent: 'start', gap: 10 }}
          >
            <label style={{ display: 'grid', gap: 4 }}>
              <span style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-secondary)' }}>
                Sigma rule YAML
              </span>
              <CodeEditor
                ariaLabel="Sigma Rule YAML"
                language="yaml"
                rows={11}
                readOnly={isDemo}
                value={ruleYaml}
                onChange={onRuleYamlChange}
              />
            </label>

            <div className="sbx-two-col">
              <label style={{ display: 'grid', gap: 4 }}>
                <span
                  style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-secondary)' }}
                >
                  Sample spans (JSON)
                </span>
                <CodeEditor
                  ariaLabel="Sample Spans JSON"
                  language="json"
                  rows={6}
                  readOnly={isDemo}
                  value={spansJson}
                  onChange={onSpansJsonChange}
                />
              </label>
              <label style={{ display: 'grid', gap: 4 }}>
                <span
                  style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-secondary)' }}
                >
                  Sample logs (JSON)
                </span>
                <CodeEditor
                  ariaLabel="Sample Logs JSON"
                  language="json"
                  rows={6}
                  readOnly={isDemo}
                  value={logsJson}
                  onChange={onLogsJsonChange}
                />
              </label>
            </div>

            {replayResult && (
              <div
                style={{
                  padding: 12,
                  borderRadius: 6,
                  background: 'var(--bg-canvas)',
                  border: '1px solid var(--border-strong)',
                  display: 'grid',
                  gap: 8,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span
                    className={`sbx-badge ${
                      replayResult.valid ? 'sbx-badge-ok' : 'sbx-badge-high'
                    }`}
                  >
                    {replayResult.valid ? 'Valid YAML' : 'Invalid rule'}
                  </span>
                  <span
                    className={`sbx-badge ${
                      replayResult.matched_count > 0 ? 'sbx-badge-critical' : 'sbx-badge-low'
                    }`}
                  >
                    {replayResult.matched_count} matched
                  </span>
                </div>

                {(replayResult.diagnostics ?? []).length > 0 && (
                  <div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginBottom: 4 }}>
                      Correlation diagnostics
                    </div>
                    <ul className="mono" style={{ margin: 0, paddingLeft: 18, fontSize: 11.5 }}>
                      {replayResult.diagnostics.map((d, idx) => (
                        <li key={idx} style={{ marginBottom: 3, color: 'var(--accent-cyan)' }}>
                          {d}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {(replayResult.signals ?? []).map((sig) => (
                  <div
                    key={sig.id}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 5,
                      background: 'var(--sev-critical-dim)',
                      border: '1px solid rgba(244, 63, 94, 0.4)',
                    }}
                  >
                    <div style={{ fontWeight: 600 }}>{sig.rule_title}</div>
                    <div className="mono" style={{ fontSize: 11.5 }}>
                      {sig.summary}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </ResizablePanel>
    </Resizable>
  );
}
