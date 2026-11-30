import React, { useState } from 'react';
import type { LoginRequest } from '../types';
import { IconClose, SiemboxLogo } from './Icons';
import { Modal } from './Dialog';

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
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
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
      width="min(420px, 92vw)"
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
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
        <div className="sbx-tabs">
          <button
            type="button"
            className={`sbx-tab ${mode === 'credentials' ? 'active' : ''}`}
            aria-pressed={mode === 'credentials'}
            onClick={() => setMode('credentials')}
          >
            Email &amp; password
          </button>
          <button
            type="button"
            className={`sbx-tab ${mode === 'apikey' ? 'active' : ''}`}
            aria-pressed={mode === 'apikey'}
            onClick={() => setMode('apikey')}
          >
            API key
          </button>
        </div>

        {mode === 'credentials' ? (
          <>
            {!singleOrg && (
              <div style={{ display: 'grid', gap: 4 }}>
                <label
                  htmlFor="sbx-auth-tenant"
                  style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}
                >
                  Workspace Slug
                </label>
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
              </div>
            )}
            <div style={{ display: 'grid', gap: 4 }}>
              <label htmlFor="sbx-auth-email" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                Email
              </label>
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
            </div>
            <div style={{ display: 'grid', gap: 4 }}>
              <label htmlFor="sbx-auth-password" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                Password
              </label>
              <input
                id="sbx-auth-password"
                className="sbx-input"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          </>
        ) : (
          <div style={{ display: 'grid', gap: 4 }}>
            <label htmlFor="sbx-auth-key" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
              API key
            </label>
            <input
              id="sbx-auth-key"
              className="sbx-input mono"
              type="password"
              autoComplete="off"
              required
              placeholder="sbx_adm_..."
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>
        )}

        {error && <div className="sbx-toast" role="alert">{error}</div>}

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
          {!required && (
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
