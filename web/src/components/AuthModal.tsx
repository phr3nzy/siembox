import React, { useEffect, useState } from 'react';
import {
  Field,
  FieldDescription,
  FieldLabel,
} from '@ui-sdk/react/field';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import type { LoginRequest } from '../types';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';
import { IconClose, IconLock, SiemboxLogo } from './Icons';
import { Modal } from './Dialog';
import { Tooltip } from './Tooltip';
import {
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
} from './ui';
import '../styles/views-m3b.css';

interface AuthModalProps {
  open: boolean;
  required: boolean;
  singleOrg?: boolean;
  onClose: () => void;
  onLogin: (req: LoginRequest) => Promise<void>;
}

export function AuthModal({
  open,
  required,
  singleOrg = true,
  onClose,
  onLogin,
}: AuthModalProps) {
  const [mode, setMode] = useState<'credentials' | 'apikey'>('credentials');
  const [tenantSlug, setTenantSlug] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    updateConsoleAgentContext({ openModals: ['auth'] });
    recordAgentTelemetry({
      kind: 'modal',
      name: 'auth.open',
      detail: { required, singleOrg, mode },
    });
  }, [open, required, singleOrg, mode]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === 'credentials') {
        await onLogin({
          email: email.trim(),
          password,
          ...(!singleOrg && tenantSlug.trim() ? { tenant_slug: tenantSlug.trim() } : {}),
        });
      } else {
        await onLogin({ api_key: apiKey.trim() });
      }
      recordAgentTelemetry({
        kind: 'action',
        name: 'auth.login_success',
        detail: { mode },
      });
      onClose();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Sign-in failed.';
      setError(msg);
      recordAgentTelemetry({
        kind: 'action',
        name: 'auth.login_error',
        detail: { mode, message: msg },
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      required={required}
      onClose={onClose}
      ariaLabel="Sign in"
      width="min(440px, 92vw)"
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
          <SiemboxLogo size={20} alt="" />
          <span className="sbx-panel-title">Sign in</span>
          <Popover>
            <PopoverTrigger
              render={
                <button
                  type="button"
                  className="sbx-m3b-info-btn"
                  aria-label="Authentication security guide"
                >
                  <IconLock size={10} /> Security
                </button>
              }
            />
            <PopoverContent side="bottom" align="start">
              <PopoverArrow />
              <div className="sbx-m3b-popover-meta">
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle>Session &amp; Secret Protection</PopoverTitle>
                  <PopoverClose aria-label="Close authentication guide">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <PopoverDescription>
                  Sign in with workspace email/password or a scoped <code className="mono">sbx_adm_</code> /{' '}
                  <code className="mono">sbx_qry_</code> API key. Passwords and tokens are marked{' '}
                  <code className="mono">data-agent-secret</code> and stay redacted from Agent Bridge snapshots.
                </PopoverDescription>
                <div className="sbx-m3b-kv-list mono">
                  <div className="sbx-m3b-kv-row">
                    <span>Demo mode</span>
                    <span>{required ? 'Disabled (auth required)' : 'Read-only preview'}</span>
                  </div>
                  <div className="sbx-m3b-kv-row">
                    <span>Tenant mode</span>
                    <span>{singleOrg ? 'Single-org' : 'Multi-tenant slug'}</span>
                  </div>
                </div>
              </div>
            </PopoverContent>
          </Popover>
        </div>
        {!required && (
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Close sign-in dialog"
            onClick={onClose}
          >
            <IconClose size={12} />
          </button>
        )}
      </div>

      <form onSubmit={handleSubmit} className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
        <Tabs<'credentials' | 'apikey'>
          value={mode}
          onValueChange={(next, details) => {
            if (!next) return;
            if (!guardAgentChange(details, { label: 'Switch authentication method' })) return;
            setMode(next);
            setError(null);
            recordAgentTelemetry({
              kind: 'action',
              name: 'auth.mode_change',
              detail: { mode: next },
            });
          }}
        >
          <TabsList aria-label="Authentication method">
            <TabsTab value="credentials">Email &amp; password</TabsTab>
            <TabsTab value="apikey">API key</TabsTab>
            <TabsIndicator />
          </TabsList>

          {mode === 'credentials' ? (
            <TabsPanel value="credentials" style={{ display: 'grid', gap: 10 }}>
              {!singleOrg && (
                <Field name="tenant_slug" className="sbx-m3b-field">
                  <div className="sbx-m3b-field-head">
                    <FieldLabel htmlFor="sbx-auth-tenant" className="sbx-m3b-label">
                      Workspace Slug
                    </FieldLabel>
                    <Tooltip content="Your multi-tenant organization slug (e.g. acme-prod)">
                      <button
                        type="button"
                        className="sbx-m3b-info-btn"
                        aria-label="Workspace slug help"
                      >
                        ?
                      </button>
                    </Tooltip>
                  </div>
                  <input
                    id="sbx-auth-tenant"
                    className="sbx-input mono"
                    type="text"
                    autoComplete="organization"
                    required
                    placeholder="acme-prod"
                    value={tenantSlug}
                    onChange={(e) => setTenantSlug(e.target.value)}
                  />
                </Field>
              )}

              <Field name="email" className="sbx-m3b-field">
                <div className="sbx-m3b-field-head">
                  <FieldLabel htmlFor="sbx-auth-email" className="sbx-m3b-label">
                    Email
                  </FieldLabel>
                  <Tooltip content="Workspace account email assigned an owner, admin, operator, analyst, or viewer role">
                    <button
                      type="button"
                      className="sbx-m3b-info-btn"
                      aria-label="RBAC hint — Email sign-in help"
                    >
                      RBAC hint
                    </button>
                  </Tooltip>
                </div>
                <input
                  id="sbx-auth-email"
                  className="sbx-input"
                  type="email"
                  autoComplete="email"
                  required
                  placeholder="soc@acme.io"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </Field>

              <Field name="password" className="sbx-m3b-field">
                <div className="sbx-m3b-field-head">
                  <FieldLabel htmlFor="sbx-auth-password" className="sbx-m3b-label">
                    Password
                  </FieldLabel>
                  <Tooltip content="Secret input is automatically redacted from Agent Bridge telemetry and snapshots">
                    <button
                      type="button"
                      className="sbx-badge sbx-badge-low mono"
                      style={{ fontSize: 10 }}
                      aria-label="Secret input redaction active"
                    >
                      secret
                    </button>
                  </Tooltip>
                </div>
                <PasswordInput
                  value={password}
                  onValueChange={(val) => setPassword(val)}
                  required
                  autoComplete="current-password"
                >
                  <PasswordInputControl
                    id="sbx-auth-password"
                    className="sbx-input"
                    data-agent-secret=""
                    placeholder="Enter workspace password"
                    onChange={(e) => setPassword(e.target.value)}
                  />
                  <PasswordInputToggle aria-label="Show / Hide masked field (auth-pass)">
                    {(st) => (st.visible ? 'Hide' : 'Show')}
                  </PasswordInputToggle>
                </PasswordInput>
              </Field>
            </TabsPanel>
          ) : (
            <TabsPanel value="apikey" style={{ display: 'grid', gap: 10 }}>
              <Field name="api_key" className="sbx-m3b-field">
                <div className="sbx-m3b-field-head">
                  <FieldLabel htmlFor="sbx-auth-key" className="sbx-m3b-label">
                    API key
                  </FieldLabel>
                  <Popover>
                    <PopoverTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-m3b-info-btn"
                          aria-label="Key scopes — API key scope format"
                        >
                          Key scopes
                        </button>
                      }
                    />
                    <PopoverContent side="bottom" align="end">
                      <PopoverArrow />
                      <div className="sbx-m3b-popover-meta">
                        <div className="sbx-topbar-popover-head">
                          <PopoverTitle>Scoped API Key Prefixes</PopoverTitle>
                          <PopoverClose aria-label="Close API key scope guide">
                            <IconClose size={11} />
                          </PopoverClose>
                        </div>
                        <PopoverDescription>
                          Use an <code className="mono">admin</code> or <code className="mono">query</code> key to authenticate console sessions.
                        </PopoverDescription>
                        <div className="sbx-m3b-kv-list mono">
                          <div className="sbx-m3b-kv-row">
                            <span>sbx_adm_*</span>
                            <span>Full admin &amp; settings</span>
                          </div>
                          <div className="sbx-m3b-kv-row">
                            <span>sbx_qry_*</span>
                            <span>Read-only SiQL &amp; posture</span>
                          </div>
                          <div className="sbx-m3b-kv-row">
                            <span>sbx_ing_*</span>
                            <span>Ingest-only (no UI login)</span>
                          </div>
                        </div>
                      </div>
                    </PopoverContent>
                  </Popover>
                </div>
                <PasswordInput
                  value={apiKey}
                  onValueChange={(val) => setApiKey(val)}
                  required
                  autoComplete="off"
                >
                  <PasswordInputControl
                    id="sbx-auth-key"
                    className="sbx-input mono"
                    data-agent-secret=""
                    placeholder="sbx_adm_..."
                    onChange={(e) => setApiKey(e.target.value)}
                  />
                  <PasswordInputToggle aria-label="Show / Hide masked field (auth-cred)">
                    {(st) => (st.visible ? 'Hide' : 'Show')}
                  </PasswordInputToggle>
                </PasswordInput>
                <FieldDescription style={{ margin: 0, fontSize: 11, color: 'var(--text-muted)' }}>
                  Mint scoped keys in Onboarding or Settings → API Keys.
                </FieldDescription>
              </Field>
            </TabsPanel>
          )}
        </Tabs>

        {error && <div className="sbx-toast" role="alert">{error}</div>}

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4, flexWrap: 'wrap' }}>
          {!required && (
            <Tooltip content="Explore seeded posture, traces, SIEM, and scans without mutating state">
              <button type="button" className="sbx-btn" onClick={onClose}>
                Continue in demo
              </button>
            </Tooltip>
          )}
          <button type="submit" className="sbx-btn sbx-btn-primary" disabled={submitting}>
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
