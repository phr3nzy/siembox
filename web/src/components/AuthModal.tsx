import React, { useState } from 'react';
import type { LoginRequest } from '../types';
import { IconClose, IconLock } from './Icons';

interface AuthModalProps {
  open: boolean;
  required: boolean;
  onClose: () => void;
  onLogin: (req: LoginRequest) => Promise<void>;
}

export function AuthModal({ open, required, onClose, onLogin }: AuthModalProps) {
  const [mode, setMode] = useState<'credentials' | 'apikey'>('credentials');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === 'credentials') {
        await onLogin({ email: email.trim(), password });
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
    <div
      className="sbx-backdrop"
      onClick={() => {
        if (!required) onClose();
      }}
    >
      <div
        className="sbx-modal"
        style={{ width: 'min(420px, 92vw)' }}
        role="dialog"
        aria-modal="true"
        aria-label="Sign in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <IconLock size={14} />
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
              onClick={() => setMode('credentials')}
            >
              Email &amp; password
            </button>
            <button
              type="button"
              className={`sbx-tab ${mode === 'apikey' ? 'active' : ''}`}
              onClick={() => setMode('apikey')}
            >
              API key
            </button>
          </div>

          {mode === 'credentials' ? (
            <>
              <div style={{ display: 'grid', gap: 4 }}>
                <label htmlFor="sbx-auth-email" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                  Email
                </label>
                <input
                  id="sbx-auth-email"
                  className="sbx-input"
                  type="email"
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
      </div>
    </div>
  );
}
