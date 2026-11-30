import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import type { CommandFocus, ConsoleViewId, SiemTabId } from '../types';
import { highlightSiql, normalizeSignalSource } from '../utils/siql';
import { IconClose, IconSearch } from './Icons';
import { useDialogFocusTrap } from './Dialog';
import { SiqlEditor } from './SiqlEditor';

export interface PaletteCommand {
  id: string;
  group: 'Views' | 'Posture' | 'SIEM' | 'SiQL presets' | 'Session';
  label: string;
  hint: string;
  siqlPreview?: string;
  action: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (view: ConsoleViewId) => void;
  onNavigateCommand?: (focus?: CommandFocus) => void;
  onNavigateSiem: (tab: SiemTabId) => void;
  onRunSiqlPreset: (query: string) => void;
  onOpenAuthModal: () => void;
  onOpenSettings?: () => void;
  onOpenSetupWizard?: () => void;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onNavigateCommand,
  onNavigateSiem,
  onRunSiqlPreset,
  onOpenAuthModal,
  onOpenSettings,
  onOpenSetupWizard,
}: CommandPaletteProps) {
  const [search, setSearch] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const dialogRef = useRef<HTMLDivElement>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useDialogFocusTrap(open, dialogRef);

  const commands: PaletteCommand[] = useMemo(
    () => [
      {
        id: 'nav-posture',
        group: 'Views',
        label: 'Posture',
        hint: 'G P',
        action: () => onNavigate('posture'),
      },
      {
        id: 'nav-overview',
        group: 'Views',
        label: 'Overview',
        hint: 'G O',
        action: () => onNavigate('overview'),
      },
      {
        id: 'nav-explorer',
        group: 'Views',
        label: 'Explorer & Live Tail',
        hint: 'G E',
        action: () => onNavigate('explorer'),
      },
      {
        id: 'nav-traces',
        group: 'Views',
        label: 'Traces & Service Map',
        hint: 'G T',
        action: () => onNavigate('traces'),
      },
      {
        id: 'nav-metrics',
        group: 'Views',
        label: 'Metrics & Exemplars',
        hint: 'G M',
        action: () => onNavigate('metrics'),
      },
      {
        id: 'nav-siem',
        group: 'Views',
        label: 'SIEM Detections',
        hint: 'G S',
        action: () => onNavigate('siem'),
      },
      {
        id: 'nav-scans',
        group: 'Views',
        label: 'Scans & Code Posture',
        hint: 'G C',
        action: () => onNavigate('scans'),
      },
      {
        id: 'nav-onboarding',
        group: 'Views',
        label: 'Settings & Onboarding',
        hint: 'G K',
        action: () => onNavigate('onboarding'),
      },
      {
        id: 'cmd-stories',
        group: 'Posture',
        label: 'Active Attack Stories',
        hint: 'Stories',
        action: () => (onNavigateCommand ? onNavigateCommand('stories') : onNavigate('posture')),
      },
      {
        id: 'cmd-toxic',
        group: 'Posture',
        label: 'Toxic Combinations',
        hint: 'Risk',
        action: () => (onNavigateCommand ? onNavigateCommand('toxic') : onNavigate('posture')),
      },
      {
        id: 'siem-mitre',
        group: 'SIEM',
        label: 'MITRE ATT&CK Matrix',
        hint: 'Matrix',
        action: () => onNavigateSiem('mitre'),
      },
      {
        id: 'siem-replay',
        group: 'SIEM',
        label: 'Rule Studio & Replay',
        hint: 'Sigma',
        action: () => onNavigateSiem('rules'),
      },
      {
        id: 'siem-cases',
        group: 'SIEM',
        label: 'Caseboard',
        hint: 'Cases',
        action: () => onNavigateSiem('cases'),
      },
      {
        id: 'siem-webhooks',
        group: 'SIEM',
        label: 'Alert Webhooks',
        hint: 'Alerts',
        action: () => onNavigateSiem('webhooks'),
      },
      {
        id: 'siql-stories',
        group: 'SiQL presets',
        label: 'Active Attack Stories',
        hint: 'SiQL',
        action: () =>
          onRunSiqlPreset('stories | where status != "false_positive" | sort by last_seen_ts desc | limit 100'),
      },
      {
        id: 'siql-audit',
        group: 'SiQL presets',
        label: 'AI Agent & Governance Audit Trail',
        hint: 'SiQL',
        action: () => onRunSiqlPreset('audit | sort by seq desc | limit 100'),
      },
      {
        id: 'siql-errors',
        group: 'SiQL presets',
        label: 'Error logs across services',
        hint: 'SiQL',
        action: () =>
          onRunSiqlPreset('logs | where severity == "ERROR" | sort by timestamp desc | limit 200'),
      },
      {
        id: 'siql-slow-spans',
        group: 'SiQL presets',
        label: 'Slow spans > 100ms or ERROR',
        hint: 'SiQL',
        action: () =>
          onRunSiqlPreset(
            'spans | where duration_ns > 100000000 or status_code == "ERROR" | limit 200'
          ),
      },
      {
        id: 'siql-open-findings',
        group: 'SiQL presets',
        label: 'Open critical & high scan findings',
        hint: 'SiQL',
        action: () =>
          onRunSiqlPreset(
            'findings | where status == "open" and (severity == "critical" or severity == "high") | sort by timestamp desc | limit 200'
          ),
      },
      ...(onOpenSettings
        ? [
            {
              id: 'session-settings',
              group: 'Session' as const,
              label: 'Workspace Settings',
              hint: 'Ctrl+,',
              action: () => onOpenSettings(),
            },
          ]
        : []),
      ...(onOpenSetupWizard
        ? [
            {
              id: 'session-wizard',
              group: 'Session' as const,
              label: 'Guided Setup Wizard',
              hint: 'Setup',
              action: () => onOpenSetupWizard(),
            },
          ]
        : []),
      {
        id: 'session-login',
        group: 'Session',
        label: 'Sign in with credentials or API key',
        hint: 'Auth',
        action: () => onOpenAuthModal(),
      },
    ],
    [
      onNavigate,
      onNavigateCommand,
      onNavigateSiem,
      onRunSiqlPreset,
      onOpenAuthModal,
      onOpenSettings,
      onOpenSetupWizard,
    ]
  );

  const filtered: PaletteCommand[] = useMemo(() => {
    const trimmed = search.trim();
    if (!trimmed) return commands;
    const q = trimmed.toLowerCase();
    const matches = commands.filter(
      (c) =>
        c.label.toLowerCase().includes(q) ||
        c.group.toLowerCase().includes(q) ||
        c.hint.toLowerCase().includes(q)
    );
    const firstWord = trimmed.split(/[\s|]/)[0] ?? '';
    const looksLikeSiql =
      trimmed.includes('|') ||
      (normalizeSignalSource(firstWord) !== null && trimmed.includes(' '));
    if (looksLikeSiql) {
      return [
        {
          id: 'adhoc-siql-run',
          group: 'SiQL presets',
          label: `Run query: ${trimmed}`,
          hint: 'Enter',
          siqlPreview: trimmed,
          action: () => onRunSiqlPreset(trimmed),
        },
        ...matches,
      ];
    }
    return matches;
  }, [commands, search, onRunSiqlPreset]);

  const isSiqlMode = useMemo(() => {
    const trimmed = search.trimStart();
    if (!trimmed) return false;
    const firstWord = trimmed.split(/[\s|]/)[0] ?? '';
    return (
      trimmed.includes('|') ||
      (normalizeSignalSource(firstWord) !== null && /[\s|]/.test(trimmed))
    );
  }, [search]);

  useEffect(() => {
    if (open) {
      setSearch('');
      setActiveIdx(0);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    optionRefs.current[activeIdx]?.scrollIntoView?.({ block: 'nearest' });
  }, [open, activeIdx]);

  if (!open) return null;

  const execute = (cmd: PaletteCommand | undefined) => {
    if (!cmd) return;
    cmd.action();
    onClose();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      if (e.defaultPrevented) return;
      e.preventDefault();
      e.stopPropagation();
      e.nativeEvent?.stopImmediatePropagation?.();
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

  const overlay = (
    <div className="sbx-backdrop" role="presentation">
      <button
        type="button"
        tabIndex={-1}
        aria-label="Close Command Palette"
        className="sbx-backdrop-scrim"
        onClick={onClose}
      />
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="sbx-modal sbx-palette-modal"
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette"
        onKeyDown={handleKeyDown}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '8px 14px',
            borderBottom: '1px solid var(--border-hairline)',
          }}
        >
          <IconSearch size={15} />
          <SiqlEditor
            bare
            autoFocus={open}
            mode="query"
            enableCompletions={isSiqlMode}
            value={search}
            onChange={(val) => {
              setSearch(val);
              setActiveIdx(0);
            }}
            placeholder="Type a command, view, or SiQL preset..."
            ariaLabel="Command Palette Search"
            externalActiveDescendant={
              filtered[activeIdx] ? `sbx-cmd-${filtered[activeIdx].id}` : undefined
            }
          />
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={onClose}
            aria-label="Close Command Palette"
          >
            <IconClose size={12} /> <span className="sbx-hide-mobile">Esc</span>
          </button>
        </div>

        <div
          role="listbox"
          aria-label="Available Commands"
          style={{
            maxHeight: 'min(352px, calc(100dvh - 140px))',
            overflowY: 'auto',
            overscrollBehavior: 'contain',
            borderRadius: '0 0 8px 8px',
          }}
        >
          {filtered.length === 0 ? (
            <div style={{ padding: 16, color: 'var(--text-muted)', textAlign: 'center' }}>
              No commands matching "{search}".
            </div>
          ) : (
            filtered.map((cmd, idx) => (
              <button
                key={cmd.id}
                type="button"
                id={`sbx-cmd-${cmd.id}`}
                ref={(el) => {
                  optionRefs.current[idx] = el;
                }}
                role="option"
                tabIndex={-1}
                aria-selected={idx === activeIdx}
                className={`sbx-palette-item ${idx === activeIdx ? 'active' : ''}`}
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => execute(cmd)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flex: 1 }}>
                  {cmd.siqlPreview ? (
                    <span
                      className="mono"
                      style={{ fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                      dangerouslySetInnerHTML={{ __html: highlightSiql(cmd.siqlPreview) }}
                    />
                  ) : (
                    <span
                      style={{
                        fontWeight: 500,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {cmd.label}
                    </span>
                  )}
                  <span style={{ fontSize: 11, color: 'var(--text-muted)', flexShrink: 0 }}>
                    {cmd.group}
                  </span>
                </div>
                <span className="sbx-kbd">{cmd.hint}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );

  return typeof document !== 'undefined' ? createPortal(overlay, document.body) : overlay;
}
