import React from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  ExpandableSegment,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconCheck,
  IconClose,
  IconCopy,
  IconShieldCheck,
  IconTrash,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
  SectionSpinner,
  Select,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
} from '@siembox/ui/react';
import { highlightCode } from '@siembox/ui/dom';
import { guardAgentChange, type GuardAgentChangeDetails } from '../../agent/consoleAgent';
import type {
  APIKeyRecord,
  AgentPermissions,
  AuditLogEntry,
  AuditVerifyResult,
} from '../../types';
import { formatNsTimestamp } from '../../utils/format';
import { useCopyFeedback } from '../shared';
import { AGENT_PERM_OPTIONS } from './types';

export interface AgentsSectionProps {
  isDemo: boolean;
  canAdmin: boolean;
  canQueryAudit: boolean;
  baseOrigin: string;
  onPivotExplorer?: (query: string) => void;
  auditVerify: AuditVerifyResult | null;
  auditVerifying: boolean;
  onVerifyAuditChain: () => void;
  keysLoading: boolean;
  keysBusy: boolean;
  keysError: string | null;
  agentName: string;
  onAgentNameChange: (val: string) => void;
  agentPerm: AgentPermissions;
  onAgentPermChange: (val: AgentPermissions) => void;
  agentRpm: string;
  onAgentRpmChange: (val: string) => void;
  agentExpiryDays: string;
  onAgentExpiryDaysChange: (val: string) => void;
  onCreateAgentKeySubmit: (e: React.FormEvent) => void;
  onAgentKeySource: (source: string | undefined) => void;
  mintedAgentKey: string | null;
  agentKeys: APIKeyRecord[];
  onRevokeKey: (record: APIKeyRecord, details?: GuardAgentChangeDetails) => void;
  mcpSnippetTab: 'http' | 'stdio';
  onMcpSnippetTabChange: (val: 'http' | 'stdio') => void;
  mcpSnippets: { http: string; stdio: string };
  auditRows: AuditLogEntry[];
  auditEntries: AuditLogEntry[] | null;
  auditLoading: boolean;
  auditError: string | null;
  auditActorFilter: string;
  onAuditActorFilterChange: (val: string) => void;
  auditVirtual: {
    scrollerRef: React.RefCallback<HTMLDivElement>;
    totalSize: number;
    items: Array<{ index: number; key: string | number; start: number }>;
    measureRow: (index: number) => React.RefCallback<HTMLElement>;
  };
}

export function AgentsSection({
  isDemo,
  canAdmin,
  canQueryAudit,
  baseOrigin,
  onPivotExplorer,
  auditVerify,
  auditVerifying,
  onVerifyAuditChain,
  keysLoading,
  keysBusy,
  keysError,
  agentName,
  onAgentNameChange,
  agentPerm,
  onAgentPermChange,
  agentRpm,
  onAgentRpmChange,
  agentExpiryDays,
  onAgentExpiryDaysChange,
  onCreateAgentKeySubmit,
  onAgentKeySource,
  mintedAgentKey,
  agentKeys,
  onRevokeKey,
  mcpSnippetTab,
  onMcpSnippetTabChange,
  mcpSnippets,
  auditRows,
  auditEntries,
  auditLoading,
  auditError,
  auditActorFilter,
  onAuditActorFilterChange,
  auditVirtual,
}: AgentsSectionProps): React.JSX.Element {
  const { isCopied, copy } = useCopyFeedback();

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className="sbx-panel-title">AI Agents (MCP) &amp; Immutable Audit Trail</span>
          <Popover>
            <PopoverTrigger
              render={
                <button
                  type="button"
                  className="sbx-m3b-info-btn"
                  aria-label="MCP endpoints — endpoint and tool details"
                >
                  MCP endpoints
                </button>
              }
            />
            <PopoverContent side="bottom" align="start">
              <PopoverArrow />
              <div className="sbx-m3b-popover-meta">
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle>Model Context Protocol (MCP)</PopoverTitle>
                  <PopoverClose aria-label="Close MCP endpoint details">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <PopoverDescription>
                  Expose SIEMbox telemetry tools over Streamable HTTP or CLI stdio with per-agent RPM
                  rate limits.
                </PopoverDescription>
                <div className="sbx-m3b-kv-list mono">
                  <div className="sbx-m3b-kv-row">
                    <span>HTTP URL</span>
                    <span>{baseOrigin}/mcp</span>
                  </div>
                  <div className="sbx-m3b-kv-row">
                    <span>Tools</span>
                    <span>siql_query, posture, traces, triage</span>
                  </div>
                  <div className="sbx-m3b-kv-row">
                    <span>Audit</span>
                    <span>Every call SHA-256 chained</span>
                  </div>
                </div>
              </div>
            </PopoverContent>
          </Popover>
        </div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          {onPivotExplorer && canQueryAudit && (
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onPivotExplorer('audit | sort by seq desc | limit 100')}
            >
              Query in Explorer
            </button>
          )}
          <HoverCard delay={250} closeDelay={120}>
            <HoverCardTrigger
              render={
                <button
                  type="button"
                  className="sbx-btn sbx-btn-primary sbx-btn-xs"
                  disabled={!canQueryAudit || auditVerifying}
                  onClick={onVerifyAuditChain}
                >
                  <IconShieldCheck size={12} />
                  {auditVerifying ? 'Verifying…' : 'Verify Chain Integrity'}
                </button>
              }
            />
            <HoverCardContent side="bottom" align="end">
              <HoverCardArrow />
              <div className="sbx-ui-card-meta">
                <div className="sbx-ui-card-title">SHA-256 Chain Verification</div>
                <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                  Recomputes every entry hash from genesis <code className="mono">seq=1</code> to
                  detect out-of-band deletions or tampering.
                </p>
              </div>
            </HoverCardContent>
          </HoverCard>
        </div>
      </div>

      {auditVerify && (
        <div
          data-testid="audit-verify-result"
          className="sbx-dossier-meta-card mono"
          style={{
            borderColor: auditVerify.valid
              ? 'rgba(16, 185, 129, 0.45)'
              : 'rgba(244, 63, 94, 0.5)',
            color: auditVerify.valid ? 'var(--sev-ok)' : 'var(--sev-critical-text)',
            fontSize: 11.5,
          }}
        >
          {auditVerify.valid
            ? `SHA-256 hash chain verified · ${auditVerify.checked_entries} entries intact from genesis seq=1`
            : `Hash chain broken at seq=${auditVerify.broken_at_seq}${auditVerify.reason ? ` (${auditVerify.reason})` : ''}`}
        </div>
      )}

      <div className="sbx-settings-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="sbx-panel-title">Scoped AI Agent Keys (sbx_agt_)</span>
          {keysLoading && <SectionSpinner label="Loading" />}
        </div>

        {isDemo || !canAdmin ? (
          <div className="sbx-readonly-notice" data-testid="settings-agents-keys-readonly">
            <strong>{isDemo ? 'Read-only demo:' : 'Admin access required:'}</strong> minting or
            revoking <code className="mono">sbx_agt_</code> MCP keys requires an authenticated admin
            or owner session.
          </div>
        ) : (
          <>
            {keysError && (
              <div className="sbx-toast" role="alert">
                {keysError}
              </div>
            )}
            <form onSubmit={onCreateAgentKeySubmit} className="sbx-settings-grid-2">
              <div className="sbx-m3b-field">
                <label htmlFor="settings-agent-name" className="sbx-field-label">
                  Agent name
                </label>
                <input
                  id="settings-agent-name"
                  aria-label="Agent Key Name"
                  className="sbx-input mono"
                  required
                  value={agentName}
                  onChange={(e) => onAgentNameChange(e.target.value)}
                />
              </div>
              <div className="sbx-m3b-field">
                <span className="sbx-field-label">Permission tier</span>
                <Select
                  ariaLabel="Agent Permission Tier"
                  mono
                  value={agentPerm}
                  options={AGENT_PERM_OPTIONS}
                  onChange={(v) => onAgentPermChange(v as AgentPermissions)}
                />
              </div>
              <div className="sbx-m3b-field">
                <label htmlFor="settings-agent-rpm" className="sbx-field-label">
                  Rate limit (RPM)
                </label>
                <input
                  id="settings-agent-rpm"
                  aria-label="Agent Rate Limit RPM"
                  type="number"
                  min={10}
                  max={6000}
                  className="sbx-input mono"
                  value={agentRpm}
                  onChange={(e) => onAgentRpmChange(e.target.value)}
                />
              </div>
              <div className="sbx-m3b-field">
                <label htmlFor="settings-agent-expiry" className="sbx-field-label">
                  Expires in (days)
                </label>
                <input
                  id="settings-agent-expiry"
                  aria-label="Agent Key Expiry Days"
                  type="number"
                  min={0}
                  className="sbx-input mono"
                  value={agentExpiryDays}
                  onChange={(e) => onAgentExpiryDaysChange(e.target.value)}
                />
              </div>
              <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end' }}>
                <Button
                  type="submit"
                  className="sbx-btn sbx-btn-primary"
                  disabled={keysBusy}
                  data-agent-confirm="Mint AI agent MCP key"
                  onClick={(_e, details) => onAgentKeySource(details.source)}
                >
                  Mint AI Agent Key
                </Button>
              </div>
            </form>

            {mintedAgentKey && (
              <div
                data-testid="minted-agent-key-banner"
                data-agent-secret=""
                className="sbx-dossier-meta-card mono"
                style={{
                  borderColor: 'rgba(16, 185, 129, 0.45)',
                  background: 'var(--sev-ok-dim)',
                  fontSize: 11.5,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="sbx-wrap-anywhere">
                    <strong>Shown once:</strong> {mintedAgentKey}
                  </span>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => void copy(mintedAgentKey, 'agent-key')}
                  >
                    {isCopied('agent-key') ? <IconCheck size={11} /> : <IconCopy size={11} />}
                    {isCopied('agent-key') ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>
            )}

            {agentKeys.length > 0 && (
              <div className="sbx-table-wrap">
                <table className="sbx-table sbx-table-compact sbx-settings-table" style={{ minWidth: 540 }}>
                  <colgroup>
                    <col />
                    <col style={{ width: 124 }} />
                    <col style={{ width: 78 }} />
                    <col style={{ width: 64 }} />
                    <col style={{ width: 108 }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th>Agent</th>
                      <th>Prefix</th>
                      <th>Tier</th>
                      <th>RPM</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {agentKeys.map((k) => (
                      <tr key={k.id}>
                        <td className="mono" style={{ fontWeight: 500 }}>
                          {k.agent_name || k.name}
                        </td>
                        <td className="mono">{k.prefix}…</td>
                        <td>
                          <span className="sbx-badge sbx-badge-low mono">
                            {k.agent_permissions || 'read'}
                          </span>
                        </td>
                        <td className="mono tabular">{k.rate_limit_rpm ?? 120}</td>
                        <td style={{ textAlign: 'right' }}>
                          <Button
                            type="button"
                            className="sbx-btn sbx-btn-danger sbx-btn-xs"
                            disabled={keysBusy}
                            aria-label={`Revoke API key ${k.agent_name || k.name}`}
                            data-agent-confirm={`Revoke API key ${k.agent_name || k.name}`}
                            onClick={(_e, details) => onRevokeKey(k, details)}
                          >
                            <IconTrash size={11} /> Revoke
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}

        <Tabs<'http' | 'stdio'>
          value={mcpSnippetTab}
          onValueChange={(next, details) => {
            if (!next) return;
            if (!guardAgentChange(details, { label: 'Switch MCP snippet tab' })) return;
            onMcpSnippetTabChange(next);
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', paddingTop: 4 }}>
            <TabsList aria-label="MCP transport snippets">
              <TabsTab value="http">Streamable HTTP (/mcp)</TabsTab>
              <TabsTab value="stdio">CLI Stdio (siembox mcp)</TabsTab>
              <TabsIndicator />
            </TabsList>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => void copy(mcpSnippets[mcpSnippetTab], `mcp-${mcpSnippetTab}`)}
            >
              {isCopied(`mcp-${mcpSnippetTab}`) ? <IconCheck size={11} /> : <IconCopy size={11} />}
              {isCopied(`mcp-${mcpSnippetTab}`) ? 'Copied' : 'Copy JSON'}
            </button>
          </div>
          <TabsPanel value="http">
            <pre
              className="sbx-pre"
              data-agent-secret={mintedAgentKey ? '' : undefined}
              dangerouslySetInnerHTML={{
                __html: highlightCode('json', mcpSnippets.http),
              }}
            />
          </TabsPanel>
          <TabsPanel value="stdio">
            <pre
              className="sbx-pre"
              data-agent-secret={mintedAgentKey ? '' : undefined}
              dangerouslySetInnerHTML={{
                __html: highlightCode('json', mcpSnippets.stdio),
              }}
            />
          </TabsPanel>
        </Tabs>
      </div>

      <div className="sbx-settings-card" data-testid="settings-audit-table">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="sbx-panel-title">Immutable Audit Log</span>
            <span className="sbx-badge sbx-badge-low mono tabular">{auditRows.length}</span>
            {auditLoading && <SectionSpinner label="Loading" />}
          </div>
          {canQueryAudit && (
            <Select
              ariaLabel="Filter Audit Actor Type"
              align="right"
              value={auditActorFilter}
              options={[
                { value: 'all', label: 'All Actors' },
                { value: 'agent', label: 'AI Agents' },
                { value: 'user', label: 'Users' },
                { value: 'api_key', label: 'API Keys' },
              ]}
              onChange={onAuditActorFilterChange}
            />
          )}
        </div>
        {!canQueryAudit ? (
          <div className="sbx-readonly-notice" data-testid="settings-audit-readonly">
            <strong>Analyst, admin, or owner role required.</strong> Inspecting and verifying the
            SHA-256 governance audit log requires analyst, admin, or owner access.
          </div>
        ) : (
          <>
            {auditError && (
              <div className="sbx-toast" role="alert">
                {auditError}
              </div>
            )}
            <ScrollArea className="sbx-m3b-scroll-area" style={{ height: 224 }}>
              <ScrollAreaViewport ref={auditVirtual.scrollerRef} style={{ height: 224 }}>
                <ScrollAreaContent>
                  <div className="sbx-m3b-audit-header">
                    <span>Seq</span>
                    <span>Actor</span>
                    <span>Action</span>
                    <span>Resource</span>
                    <span>Status</span>
                    <span>Hash</span>
                  </div>
                  {auditEntries === null && auditLoading ? (
                    <div style={{ padding: 14, color: 'var(--text-muted)', fontSize: 12 }}>
                      Loading audit entries…
                    </div>
                  ) : auditRows.length === 0 ? (
                    <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 14, fontSize: 12 }}>
                      No audit records match this filter.
                    </div>
                  ) : (
                    <div
                      style={{
                        position: 'relative',
                        height: `${auditVirtual.totalSize}px`,
                        minWidth: 580,
                      }}
                    >
                      {auditVirtual.items.map((vItem) => {
                        const ev = auditRows[vItem.index];
                        if (!ev) return null;
                        return (
                          <div
                            key={vItem.key}
                            ref={auditVirtual.measureRow(vItem.index)}
                            className="sbx-m3b-audit-row"
                            style={{
                              position: 'absolute',
                              top: 0,
                              left: 0,
                              width: '100%',
                              transform: `translateY(${vItem.start}px)`,
                            }}
                          >
                            <span className="mono tabular">#{ev.seq}</span>
                            <span className="mono sbx-cell-truncate">
                              <ExpandableSegment>
                                <span className={`sbx-badge ${ev.actor_type === 'agent' ? 'sbx-badge-high' : 'sbx-badge-low'}`}>
                                  {ev.actor_type}
                                </span>{' '}
                                {ev.actor_name || ev.actor_id}
                              </ExpandableSegment>
                            </span>
                            <span className="mono sbx-cell-truncate">
                              <ExpandableSegment>{ev.action}</ExpandableSegment>
                            </span>
                            <span className="mono sbx-cell-truncate">
                              <ExpandableSegment>{ev.resource_type}:{ev.resource_id}</ExpandableSegment>
                            </span>
                            <span>
                              <span className={`sbx-badge ${ev.status === 'ok' ? 'sbx-badge-low' : 'sbx-badge-critical'}`}>
                                {ev.status}
                              </span>
                            </span>
                            <span>
                              <Popover>
                                <PopoverTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-m3b-hash-btn"
                                      aria-label={`${ev.entry_hash ? `${ev.entry_hash.slice(0, 8)}…` : '—'} — Audit hash proof for seq ${ev.seq}`}
                                    >
                                      {ev.entry_hash ? `${ev.entry_hash.slice(0, 8)}…` : '—'}
                                    </button>
                                  }
                                />
                                <PopoverContent side="left" align="center">
                                  <PopoverArrow />
                                  <div className="sbx-m3b-popover-meta">
                                    <div className="sbx-topbar-popover-head">
                                      <PopoverTitle>Audit Entry #{ev.seq} Hash Proof</PopoverTitle>
                                      <PopoverClose aria-label={`Close audit proof #${ev.seq}`}>
                                        <IconClose size={11} />
                                      </PopoverClose>
                                    </div>
                                    <PopoverDescription>
                                      Chained SHA-256 digest linking previous sequence into tamper-evident log.
                                    </PopoverDescription>
                                    <div className="sbx-m3b-kv-list mono">
                                      <div className="sbx-m3b-kv-row">
                                        <span>Timestamp</span>
                                        <span>{formatNsTimestamp(ev.timestamp)}</span>
                                      </div>
                                      <div className="sbx-m3b-kv-row">
                                        <span>Actor</span>
                                        <span>{ev.actor_type}:{ev.actor_name || ev.actor_id}</span>
                                      </div>
                                      <div className="sbx-m3b-kv-row">
                                        <span>Prev hash</span>
                                        <span>{ev.prev_hash || 'genesis (0000…)'}</span>
                                      </div>
                                      <div className="sbx-m3b-kv-row">
                                        <span>Entry hash</span>
                                        <span>{ev.entry_hash || '—'}</span>
                                      </div>
                                    </div>
                                  </div>
                                </PopoverContent>
                              </Popover>
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </ScrollAreaContent>
              </ScrollAreaViewport>
              <ScrollAreaScrollbar orientation="vertical">
                <ScrollAreaThumb />
              </ScrollAreaScrollbar>
              <ScrollAreaScrollbar orientation="horizontal">
                <ScrollAreaThumb />
              </ScrollAreaScrollbar>
            </ScrollArea>
          </>
        )}
      </div>
    </>
  );
}
