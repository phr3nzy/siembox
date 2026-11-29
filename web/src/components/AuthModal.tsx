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
      setError(err instanceof Error ? err.message : 'Authentication failed');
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
        style={{ width: 'min(440px, 92vw)' }}
        role="dialog"
        aria-modal="true"
        aria-label="Operator Sign In"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <IconLock size={15} />
            <span className="sbx-panel-title">Siembox Operator Sign In</span>
          </div>
          {!required && (
            <button type="button" className="sbx-btn sbx-btn-xs" onClick={onClose}>
              <IconClose size={13} />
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
              Email & Password
            </button>
            <button
              type="button"
              className={`sbx-tab ${mode === 'apikey' ? 'active' : ''}`}
              onClick={() => setMode('apikey')}
            >
              Scoped API Key
            </button>
          </div>

          {mode === 'credentials' ? (
            <>
              <label style={{ display: 'grid', gap: 5 }}>
                <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Operator Email</span>
                <input
                  className="sbx-input"
                  type="email"
                  required
                  placeholder="soc@organization.io"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </label>
              <label style={{ display: 'grid', gap: 5 }}>
                <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Password</span>
                <input
                  className="sbx-input"
                  type="password"
                  required
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </label>
            </>
          ) : (
            <label style={{ display: 'grid', gap: 5 }}>
              <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                Bearer API Key (sbx_adm_... / sbx_qry_...)
              </span>
              <input
                className="sbx-input mono"
                type="password"
                required
                placeholder="sbx_adm_..."
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
              />
            </label>
          )}

          {error && <div className="sbx-toast">{error}</div>}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
            {!required && (
              <button type="button" className="sbx-btn" onClick={onClose}>
                Continue in Read-Only Demo
              </button>
            )}
            <button type="submit" className="sbx-btn sbx-btn-primary" disabled={submitting}>
              {submitting ? 'Authenticating...' : 'Authenticate Session'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
