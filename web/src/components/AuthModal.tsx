import React, { useEffect, useRef, useState } from 'react';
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
} from '../agent/consoleAgent';
import {
  IconClose,
  Modal,
  SiemboxLogo,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
} from '@siembox/ui/react';
import '../styles/views-m3b.css';

interface AuthModalProps {
  open: boolean;
  required: boolean;
  singleOrg?: boolean;
  isAuthenticated?: boolean;
  onClose: () => void;
  onLogin: (req: LoginRequest) => Promise<void>;
}

export function AuthModal({
  open,
  required,
  singleOrg = true,
  isAuthenticated = false,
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
  const emailInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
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
      initialFocus={() => emailInputRef.current}
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
          <SiemboxLogo size={20} alt="" />
          <span className="sbx-panel-title">Sign in</span>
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
                </div>
                <input
                  ref={emailInputRef}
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
                    onChange={(e) => setPassword(e.target.value)}
                  />
                  <PasswordInputToggle aria-label="Show or hide password credential">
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
                  <PasswordInputToggle aria-label="Show or hide key credential">
                    {(st) => (st.visible ? 'Hide' : 'Show')}
                  </PasswordInputToggle>
                </PasswordInput>
                <FieldDescription style={{ margin: 0, fontSize: 11, color: 'var(--text-muted)' }}>
                  Use a scoped <code className="mono">sbx_adm_</code> or{' '}
                  <code className="mono">sbx_qry_</code> key created in Onboarding or Settings.
                </FieldDescription>
              </Field>
            </TabsPanel>
          )}
        </Tabs>

        {error && <div className="sbx-toast" role="alert">{error}</div>}

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4, flexWrap: 'wrap' }}>
          {!required && !isAuthenticated && (
            <button type="button" className="sbx-btn" onClick={onClose}>
              Continue in demo
            </button>
          )}
          <button type="submit" className="sbx-btn sbx-btn-primary" disabled={submitting}>
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
