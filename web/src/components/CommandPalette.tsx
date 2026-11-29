import React, { useEffect, useMemo, useRef, useState } from 'react';
import type { ConsoleViewId, SiemTabId } from '../types';
import { IconClose, IconSearch } from './Icons';

export interface PaletteCommand {
  id: string;
  group: 'Navigation' | 'SIEM Modules' | 'Quick SiQL Queries' | 'Session';
  label: string;
  hint: string;
  action: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (view: ConsoleViewId) => void;
  onNavigateSiem: (tab: SiemTabId) => void;
  onRunSiqlPreset: (query: string) => void;
  onOpenAuthModal: () => void;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onNavigateSiem,
  onRunSiqlPreset,
  onOpenAuthModal,
}: CommandPaletteProps) {
  const [search, setSearch] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const commands: PaletteCommand[] = useMemo(
    () => [
      {
        id: 'nav-overview',
        group: 'Navigation',
        label: 'Command Deck (Overview)',
        hint: 'G O',
        action: () => onNavigate('overview'),
      },
      {
        id: 'nav-explorer',
        group: 'Navigation',
        label: 'Unified Explorer & Live Tail',
        hint: 'G E',
        action: () => onNavigate('explorer'),
      },
      {
        id: 'nav-traces',
        group: 'Navigation',
        label: 'Traces & Service Dependency Map',
        hint: 'G T',
        action: () => onNavigate('traces'),
      },
      {
        id: 'nav-metrics',
        group: 'Navigation',
        label: 'Metrics Studio & Exemplars',
        hint: 'G M',
        action: () => onNavigate('metrics'),
      },
      {
        id: 'nav-siem',
        group: 'Navigation',
        label: 'SIEM Command Center',
        hint: 'G S',
        action: () => onNavigate('siem'),
      },
      {
        id: 'nav-onboarding',
        group: 'Navigation',
        label: 'Settings & Onboarding',
        hint: 'G K',
        action: () => onNavigate('onboarding'),
      },
      {
        id: 'siem-mitre',
        group: 'SIEM Modules',
        label: 'SIEM: MITRE ATT&CK Coverage Matrix',
        hint: 'Matrix',
        action: () => onNavigateSiem('mitre'),
      },
      {
        id: 'siem-replay',
        group: 'SIEM Modules',
        label: 'SIEM: Rule Studio & Live Replay Sandbox',
        hint: 'Sigma',
        action: () => onNavigateSiem('rules'),
      },
      {
        id: 'siem-cases',
        group: 'SIEM Modules',
        label: 'SIEM: Investigation Caseboard',
        hint: 'Cases',
        action: () => onNavigateSiem('cases'),
      },
      {
        id: 'siql-errors',
        group: 'Quick SiQL Queries',
        label: 'Query: Error Logs Across All Services',
        hint: 'SiQL',
        action: () =>
          onRunSiqlPreset('logs | where severity == "ERROR" | sort by timestamp desc | limit 200'),
      },
      {
        id: 'siql-slow-spans',
        group: 'Quick SiQL Queries',
        label: 'Query: Slow Spans > 100ms or Status ERROR',
        hint: 'SiQL',
        action: () =>
          onRunSiqlPreset(
            'spans | where duration_ns > 100000000 or status_code == "ERROR" | limit 200'
          ),
      },
      {
        id: 'session-login',
        group: 'Session',
        label: 'Authenticate Operator Session / API Key',
        hint: 'Auth',
        action: () => onOpenAuthModal(),
      },
    ],
    [onNavigate, onNavigateSiem, onRunSiqlPreset, onOpenAuthModal]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (c) =>
        c.label.toLowerCase().includes(q) ||
        c.group.toLowerCase().includes(q) ||
        c.hint.toLowerCase().includes(q)
    );
  }, [commands, search]);

  useEffect(() => {
    if (open) {
      setSearch('');
      setActiveIdx(0);
      setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  if (!open) return null;

  const execute = (cmd: PaletteCommand | undefined) => {
    if (!cmd) return;
    cmd.action();
    onClose();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIdx((prev) => (filtered.length === 0 ? 0 : (prev + 1) % filtered.length));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIdx((prev) =>
        filtered.length === 0 ? 0 : (prev - 1 + filtered.length) % filtered.length
      );
    } else if (e.key === 'Enter') {
      e.preventDefault();
      execute(filtered[activeIdx]);
    }
  };

  return (
    <div className="sbx-backdrop" onClick={onClose} role="presentation">
      <div
        className="sbx-modal"
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '11px 14px',
            borderBottom: '1px solid var(--border-hairline)',
          }}
        >
          <IconSearch size={16} />
          <input
            ref={inputRef}
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setActiveIdx(0);
            }}
            placeholder="Type a command, view, or SiQL preset..."
            aria-label="Command Palette Search"
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              fontSize: 13.5,
            }}
          />
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={onClose}
            aria-label="Close Command Palette"
          >
            <IconClose size={13} /> ESC
          </button>
        </div>

        <div
          role="listbox"
          aria-label="Available Commands"
          style={{ maxHeight: 360, overflowY: 'auto' }}
        >
          {filtered.length === 0 ? (
            <div style={{ padding: 18, color: 'var(--text-muted)', textAlign: 'center' }}>
              No matching commands for "{search}"
            </div>
          ) : (
            filtered.map((cmd, idx) => (
              <div
                key={cmd.id}
                role="option"
                aria-selected={idx === activeIdx}
                className={`sbx-palette-item ${idx === activeIdx ? 'active' : ''}`}
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => execute(cmd)}
              >
                <div>
                  <div style={{ fontWeight: 500 }}>{cmd.label}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{cmd.group}</div>
                </div>
                <span className="sbx-kbd">{cmd.hint}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
