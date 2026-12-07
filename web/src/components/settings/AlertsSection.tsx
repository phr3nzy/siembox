import React from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import {
  ExpandableSegment,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconArrowUpRight,
  IconClose,
  IconTrash,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverTitle,
  PopoverTrigger,
  SectionSpinner,
  Select,
  TableSkeleton,
} from '@siembox/ui/react';
import type { GuardAgentChangeDetails } from '../../agent/consoleAgent';
import type { AlertWebhook, WebhookProvider } from '../../types';
import { formatNsTimestamp } from '../../utils/format';
import {
  WEBHOOK_EVENTS,
  WEBHOOK_PROVIDER_INFO,
  severityBadgeClass,
} from './types';

export interface AlertsSectionProps {
  isDemo: boolean;
  canAdmin: boolean;
  webhooks: AlertWebhook[] | null;
  whLoading: boolean;
  whBusy: boolean;
  whError: string | null;
  whName: string;
  onWhNameChange: (val: string) => void;
  whProvider: WebhookProvider;
  onWhProviderChange: (val: WebhookProvider) => void;
  whUrl: string;
  onWhUrlChange: (val: string) => void;
  whSecret: string;
  onWhSecretChange: (val: string) => void;
  whMinSev: string;
  onWhMinSevChange: (val: string) => void;
  whEvents: string[];
  onToggleWhEvent: (eventId: string) => void;
  whTestResult: Record<string, { ok: boolean; text: string }>;
  onCreateWebhook: (e: React.FormEvent) => void;
  onTestWebhook: (id: string) => void;
  onDeleteWebhook: (hook: AlertWebhook, details?: GuardAgentChangeDetails) => void;
  onWebhookButtonSource: (source: string | undefined) => void;
}

export function AlertsSection({
  isDemo,
  canAdmin,
  webhooks,
  whLoading,
  whBusy,
  whError,
  whName,
  onWhNameChange,
  whProvider,
  onWhProviderChange,
  whUrl,
  onWhUrlChange,
  whSecret,
  onWhSecretChange,
  whMinSev,
  onWhMinSevChange,
  whEvents,
  onToggleWhEvent,
  whTestResult,
  onCreateWebhook,
  onTestWebhook,
  onDeleteWebhook,
  onWebhookButtonSource,
}: AlertsSectionProps): React.JSX.Element {
  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
        <span className="sbx-panel-title">Alerts &amp; Webhooks</span>
        {whLoading && <SectionSpinner label="Loading" />}
      </div>

      {isDemo || !canAdmin ? (
        <div className="sbx-readonly-notice" data-testid="settings-alerts-readonly">
          <strong>{isDemo ? 'Read-only demo.' : 'Admin access required.'}</strong> Outbound webhook
          URLs and signing secrets require an authenticated admin or owner session.
        </div>
      ) : (
        <>
          {whError && (
            <div className="sbx-toast" role="alert">
              {whError}
            </div>
          )}
          <div className="sbx-table-wrap">
            <table className="sbx-table sbx-table-compact sbx-settings-table" style={{ minWidth: 780 }}>
              <colgroup>
                <col style={{ width: 120 }} />
                <col style={{ width: 88 }} />
                <col />
                <col style={{ width: 86 }} />
                <col style={{ width: 160 }} />
                <col style={{ width: 108 }} />
                <col style={{ width: 168 }} />
              </colgroup>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Provider</th>
                  <th>Destination URL</th>
                  <th>Severity</th>
                  <th>Events</th>
                  <th>Last Delivery</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {webhooks === null && whLoading ? (
                  <TableSkeleton columns={7} rows={2} />
                ) : (webhooks ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}>
                      No outbound alert webhooks configured.
                    </td>
                  </tr>
                ) : (
                  (webhooks ?? []).map((hook) => {
                    const provMeta =
                      WEBHOOK_PROVIDER_INFO[hook.provider as WebhookProvider] ??
                      WEBHOOK_PROVIDER_INFO.generic;
                    const deliveryText = whTestResult[hook.id]
                      ? whTestResult[hook.id].text
                      : hook.last_status_code
                      ? `HTTP ${hook.last_status_code}`
                      : 'Never sent';
                    return (
                      <tr key={hook.id}>
                        <td style={{ fontWeight: 500 }}>{hook.name}</td>
                        <td>
                          <HoverCard delay={250} closeDelay={120}>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  className="sbx-badge sbx-badge-low mono"
                                  aria-label={`${hook.provider.toUpperCase()} — Webhook provider details for ${hook.name}`}
                                >
                                  {hook.provider.toUpperCase()}
                                </button>
                              }
                            />
                            <HoverCardContent side="top" align="start">
                              <HoverCardArrow />
                              <div className="sbx-ui-card-meta">
                                <div className="sbx-ui-card-title">{provMeta.format}</div>
                                <div className="sbx-ui-card-row">
                                  <span>Signature</span>
                                  <span className="mono">{provMeta.header}</span>
                                </div>
                              </div>
                            </HoverCardContent>
                          </HoverCard>
                        </td>
                        <td className="mono" style={{ fontSize: 11 }}>
                          <ExpandableSegment>{hook.url}</ExpandableSegment>
                        </td>
                        <td>
                          <span className={severityBadgeClass(hook.min_severity)}>
                            {hook.min_severity.toUpperCase()}
                          </span>
                        </td>
                        <td className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                          <ExpandableSegment>
                            {hook.events.length > 0 ? hook.events.join(', ') : '—'}
                          </ExpandableSegment>
                        </td>
                        <td>
                          <Popover>
                            <PopoverTrigger
                              render={
                                <button
                                  type="button"
                                  className="sbx-m3b-hash-btn"
                                  aria-label={`${deliveryText} — Delivery telemetry for ${hook.name}`}
                                >
                                  {deliveryText}
                                </button>
                              }
                            />
                            <PopoverContent side="top" align="end">
                              <PopoverArrow />
                              <div className="sbx-m3b-popover-meta">
                                <div className="sbx-topbar-popover-head">
                                  <PopoverTitle>Webhook Delivery Status</PopoverTitle>
                                  <PopoverClose aria-label={`Close delivery status for ${hook.name}`}>
                                    <IconClose size={11} />
                                  </PopoverClose>
                                </div>
                                <div className="sbx-m3b-kv-list mono">
                                  <div className="sbx-m3b-kv-row">
                                    <span>Last status</span>
                                    <span>{deliveryText}</span>
                                  </div>
                                  <div className="sbx-m3b-kv-row">
                                    <span>Signing secret</span>
                                    <span>{hook.has_secret ? 'HMAC configured' : 'None'}</span>
                                  </div>
                                  <div className="sbx-m3b-kv-row">
                                    <span>Last sent</span>
                                    <span>
                                      {hook.last_sent_ts
                                        ? formatNsTimestamp(hook.last_sent_ts)
                                        : 'Never'}
                                    </span>
                                  </div>
                                  {hook.last_error && (
                                    <div className="sbx-m3b-kv-row">
                                      <span>Error</span>
                                      <span style={{ color: 'var(--sev-critical-text)' }}>
                                        {hook.last_error}
                                      </span>
                                    </div>
                                  )}
                                </div>
                              </div>
                            </PopoverContent>
                          </Popover>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', gap: 4 }}>
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              disabled={whBusy}
                              aria-label={`Test webhook ${hook.name}`}
                              onClick={() => onTestWebhook(hook.id)}
                            >
                              <IconArrowUpRight size={11} /> Test
                            </button>
                            <Button
                              type="button"
                              className="sbx-btn sbx-btn-danger sbx-btn-xs"
                              disabled={whBusy}
                              aria-label={`Delete webhook ${hook.name}`}
                              data-agent-confirm={`Delete alert webhook ${hook.name}`}
                              onClick={(_e, details) => onDeleteWebhook(hook, details)}
                            >
                              <IconTrash size={11} /> Delete
                            </Button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <form className="sbx-settings-card" onSubmit={onCreateWebhook}>
            <div className="sbx-settings-grid-2">
              <div className="sbx-m3b-field">
                <label htmlFor="settings-wh-name" className="sbx-field-label">
                  Webhook name
                </label>
                <input
                  id="settings-wh-name"
                  aria-label="Settings Webhook Name"
                  className="sbx-input"
                  required
                  placeholder="SOC Slack"
                  value={whName}
                  onChange={(e) => onWhNameChange(e.target.value)}
                />
              </div>
              <div className="sbx-m3b-field">
                <span className="sbx-field-label">Provider</span>
                <Select
                  ariaLabel="Settings Webhook Provider"
                  value={whProvider}
                  options={[
                    { value: 'slack', label: 'Slack (Block Kit)' },
                    { value: 'discord', label: 'Discord (Embed)' },
                    { value: 'pagerduty', label: 'PagerDuty (Events v2)' },
                    { value: 'generic', label: 'Generic (HMAC-SHA256)' },
                  ]}
                  onChange={(v) => onWhProviderChange(v as WebhookProvider)}
                />
              </div>
              <div className="sbx-m3b-field">
                <label htmlFor="settings-wh-url" className="sbx-field-label">
                  Destination URL
                </label>
                <input
                  id="settings-wh-url"
                  aria-label="Settings Webhook URL"
                  className="sbx-input mono"
                  required
                  placeholder="https://hooks.slack.com/services/..."
                  value={whUrl}
                  onChange={(e) => onWhUrlChange(e.target.value)}
                />
              </div>
              <div className="sbx-m3b-field">
                <span className="sbx-field-label">Minimum severity</span>
                <Select
                  ariaLabel="Settings Webhook Severity"
                  value={whMinSev}
                  options={[
                    { value: 'critical', label: 'Critical' },
                    { value: 'high', label: 'High' },
                    { value: 'medium', label: 'Medium' },
                    { value: 'low', label: 'Low' },
                  ]}
                  onChange={onWhMinSevChange}
                />
              </div>
            </div>
            <div className="sbx-m3b-field">
              <label htmlFor="settings-wh-secret" className="sbx-field-label">
                Signing secret / routing key (optional)
              </label>
              <PasswordInput
                value={whSecret}
                onValueChange={onWhSecretChange}
                autoComplete="off"
              >
                <PasswordInputControl
                  id="settings-wh-secret"
                  aria-label="Settings Webhook Secret"
                  className="sbx-input mono"
                  placeholder="Optional HMAC secret or PagerDuty key"
                  data-agent-secret=""
                  onChange={(e) => onWhSecretChange(e.target.value)}
                />
                <PasswordInputToggle aria-label="Show or hide webhook credential">
                  {(st) => (st.visible ? 'Hide' : 'Show')}
                </PasswordInputToggle>
              </PasswordInput>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                {WEBHOOK_EVENTS.map((ev) => (
                  <label key={ev.id} className="sbx-checkbox-label">
                    <input
                      type="checkbox"
                      className="sbx-checkbox"
                      checked={whEvents.includes(ev.id)}
                      onChange={() => onToggleWhEvent(ev.id)}
                    />
                    <span>{ev.label}</span>
                  </label>
                ))}
              </div>
              <Button
                type="submit"
                className="sbx-btn sbx-btn-primary"
                disabled={whBusy}
                data-agent-confirm="Create alert webhook"
                onClick={(_e, details) => onWebhookButtonSource(details.source)}
              >
                Add Webhook
              </Button>
            </div>
          </form>
        </>
      )}
    </>
  );
}
