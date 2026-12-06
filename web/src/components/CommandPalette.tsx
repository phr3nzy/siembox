import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  Dialog,
  DialogBackdrop,
  DialogContent,
  DialogTitle,
  createDialogController,
} from '@ui-sdk/react/dialog';
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandGroupLabel,
  CommandInput,
  CommandItem,
  CommandItemText,
  CommandList,
  CommandPage,
  CommandSeparator,
  CommandStatus,
  createCommandController,
} from '@ui-sdk/react/command';
import type { CommandFocus, ConsoleViewId, SiemTabId } from '../types';
import { highlightSiql, normalizeSignalSource } from '../utils/siql';
import { IconChevronDown, IconClose, IconSearch } from './Icons';
import { SiqlEditor } from './SiqlEditor';

function isShortcutHint(hint: string): boolean {
  return hint === 'Enter' || hint.includes('+') || /^G\s+[A-Z]$/.test(hint);
}

export interface PaletteCommand {
  id: string;
  group: 'Views' | 'Posture' | 'SIEM' | 'SiQL presets' | 'Session';
  label: string;
  hint: string;
  siqlPreview?: string;
  keywords?: string[];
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

const PAGE_LABELS: Record<string, string> = {
  siql: 'SIQL Presets & Templates',
  views: 'Views & Workspaces',
  agent: 'Agent & Security Actions',
};

function normalizeCommandSearchText(text: string): string {
  return text
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

function scoreCommandMatch(
  label: string,
  keywords: readonly string[] | undefined,
  query: string,
): number {
  const needle = normalizeCommandSearchText(query).trim();
  if (!needle) return 1;

  const normLabel = normalizeCommandSearchText(label);
  const normKeywords = (keywords ?? []).map(normalizeCommandSearchText);

  if (normLabel === needle) return 1;
  if (normLabel.startsWith(needle)) return 0.95;
  const labelIdx = normLabel.indexOf(needle);
  if (labelIdx !== -1) {
    const atWordStart = labelIdx === 0 || /[^a-z0-9]/.test(normLabel[labelIdx - 1] ?? '');
    return atWordStart ? 0.88 : 0.78;
  }

  let bestKeywordScore = 0;
  for (const kw of normKeywords) {
    if (kw === needle) {
      bestKeywordScore = Math.max(bestKeywordScore, 0.7);
    } else if (kw.startsWith(needle)) {
      bestKeywordScore = Math.max(bestKeywordScore, 0.65);
    } else if (kw.includes(needle)) {
      bestKeywordScore = Math.max(bestKeywordScore, 0.58);
    }
  }
  if (bestKeywordScore > 0) return bestKeywordScore;

  const tokens = needle.split(/\s+/).filter(Boolean);
  if (tokens.length > 1) {
    const haystacks = [normLabel, ...normKeywords];
    if (tokens.every((token) => haystacks.some((haystack) => haystack.includes(token)))) {
      return 0.45;
    }
  }

  return 0;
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
  const [pages, setPages] = useState<string[]>([]);
  const commandController = useMemo(() => createCommandController(), []);
  const dialogController = useMemo(() => createDialogController(), []);
  const openRef = useRef(open);
  openRef.current = open;

  useLayoutEffect(() => {
    if (open && !dialogController.isOpen()) {
      dialogController.setOpen(true);
    } else if (!open && dialogController.isOpen()) {
      dialogController.setOpen(false);
    }
  }, [open, dialogController]);

  useEffect(() => {
    if (open) {
      setSearch('');
      setPages([]);
    }
  }, [open]);

  const commands: PaletteCommand[] = useMemo(
    () => [
      {
        id: 'nav-posture',
        group: 'Views',
        label: 'Posture',
        hint: 'G P',
        keywords: ['command', 'attack', 'risk', 'views'],
        action: () => onNavigate('posture'),
      },
      {
        id: 'nav-overview',
        group: 'Views',
        label: 'Overview',
        hint: 'G O',
        keywords: ['dashboard', 'kpis', 'views'],
        action: () => onNavigate('overview'),
      },
      {
        id: 'nav-explorer',
        group: 'Views',
        label: 'Explorer & Live Tail',
        hint: 'G E',
        keywords: ['logs', 'siql', 'tail', 'views'],
        action: () => onNavigate('explorer'),
      },
      {
        id: 'nav-traces',
        group: 'Views',
        label: 'Traces & Service Map',
        hint: 'G T',
        keywords: ['spans', 'waterfall', 'topology', 'views'],
        action: () => onNavigate('traces'),
      },
      {
        id: 'nav-metrics',
        group: 'Views',
        label: 'Metrics & Exemplars',
        hint: 'G M',
        keywords: ['prometheus', 'red', 'charts', 'views'],
        action: () => onNavigate('metrics'),
      },
      {
        id: 'nav-siem',
        group: 'Views',
        label: 'SIEM Detections',
        hint: 'G S',
        keywords: ['alerts', 'detections', 'rules', 'views'],
        action: () => onNavigate('siem'),
      },
      {
        id: 'nav-scans',
        group: 'Views',
        label: 'Scans & Code Posture',
        hint: 'G C',
        keywords: ['vulnerabilities', 'cve', 'sast', 'views'],
        action: () => onNavigate('scans'),
      },
      {
        id: 'nav-onboarding',
        group: 'Views',
        label: 'Settings & Onboarding',
        hint: 'G K',
        keywords: ['ingest', 'otel', 'sdk', 'views'],
        action: () => onNavigate('onboarding'),
      },
      {
        id: 'cmd-stories',
        group: 'Posture',
        label: 'Active Attack Stories',
        hint: 'Stories',
        keywords: ['posture', 'stories', 'attack'],
        action: () =>
          onNavigateCommand ? onNavigateCommand('stories') : onNavigate('posture'),
      },
      {
        id: 'cmd-toxic',
        group: 'Posture',
        label: 'Toxic Combinations',
        hint: 'Risk',
        keywords: ['posture', 'toxic', 'risk'],
        action: () =>
          onNavigateCommand ? onNavigateCommand('toxic') : onNavigate('posture'),
      },
      {
        id: 'siem-mitre',
        group: 'SIEM',
        label: 'MITRE ATT&CK Matrix',
        hint: 'Matrix',
        keywords: ['siem', 'mitre', 'attck', 'techniques'],
        action: () => onNavigateSiem('mitre'),
      },
      {
        id: 'siem-replay',
        group: 'SIEM',
        label: 'Rule Studio & Replay',
        hint: 'Sigma',
        keywords: ['siem', 'sigma', 'rules', 'replay'],
        action: () => onNavigateSiem('rules'),
      },
      {
        id: 'siem-cases',
        group: 'SIEM',
        label: 'Caseboard',
        hint: 'Cases',
        keywords: ['siem', 'cases', 'incidents'],
        action: () => onNavigateSiem('cases'),
      },
      {
        id: 'siem-webhooks',
        group: 'SIEM',
        label: 'Alert Webhooks',
        hint: 'Alerts',
        keywords: ['siem', 'webhooks', 'notifications'],
        action: () => onNavigateSiem('webhooks'),
      },
      {
        id: 'siql-stories',
        group: 'SiQL presets',
        label: 'Active Attack Stories',
        hint: 'SiQL',
        keywords: ['siql', 'stories', 'presets'],
        action: () =>
          onRunSiqlPreset(
            'stories | where status != "false_positive" | sort by last_seen_ts desc | limit 100',
          ),
      },
      {
        id: 'siql-audit',
        group: 'SiQL presets',
        label: 'AI Agent & Governance Audit Trail',
        hint: 'SiQL',
        keywords: ['siql', 'audit', 'agent', 'governance'],
        action: () => onRunSiqlPreset('audit | sort by seq desc | limit 100'),
      },
      {
        id: 'siql-errors',
        group: 'SiQL presets',
        label: 'Error logs across services',
        hint: 'SiQL',
        keywords: ['siql', 'logs', 'error', 'presets'],
        action: () =>
          onRunSiqlPreset(
            'logs | where severity == "ERROR" | sort by timestamp desc | limit 200',
          ),
      },
      {
        id: 'siql-slow-spans',
        group: 'SiQL presets',
        label: 'Slow spans > 100ms or ERROR',
        hint: 'SiQL',
        keywords: ['siql', 'spans', 'latency', 'traces', 'presets'],
        action: () =>
          onRunSiqlPreset(
            'spans | where duration_ns > 100000000 or status_code == "ERROR" | limit 200',
          ),
      },
      {
        id: 'siql-open-findings',
        group: 'SiQL presets',
        label: 'Open critical & high scan findings',
        hint: 'SiQL',
        keywords: ['siql', 'findings', 'scans', 'critical', 'presets'],
        action: () =>
          onRunSiqlPreset(
            'findings | where status == "open" and (severity == "critical" or severity == "high") | sort by timestamp desc | limit 200',
          ),
      },
      ...(onOpenSettings
        ? [
            {
              id: 'session-settings',
              group: 'Session' as const,
              label: 'Workspace Settings',
              hint: 'Ctrl+,',
              keywords: ['session', 'settings', 'preferences'],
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
              keywords: ['session', 'wizard', 'setup', 'onboarding'],
              action: () => onOpenSetupWizard(),
            },
          ]
        : []),
      {
        id: 'session-login',
        group: 'Session',
        label: 'Sign in with credentials or API key',
        hint: 'Auth',
        keywords: ['session', 'auth', 'login', 'api key'],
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
    ],
  );

  const subpageCommands = useMemo(() => {
    const siqlExtra: PaletteCommand[] = [
      {
        id: 'siql-sub-stories',
        group: 'SiQL presets',
        label: 'Active Attack Stories',
        hint: 'SiQL',
        keywords: ['siql', 'stories', 'presets'],
        action: () =>
          onRunSiqlPreset(
            'stories | where status != "false_positive" | sort by last_seen_ts desc | limit 100',
          ),
      },
      {
        id: 'siql-sub-errors',
        group: 'SiQL presets',
        label: 'Error logs across services',
        hint: 'SiQL',
        keywords: ['siql', 'logs', 'error', 'presets'],
        action: () =>
          onRunSiqlPreset(
            'logs | where severity == "ERROR" | sort by timestamp desc | limit 200',
          ),
      },
      {
        id: 'siql-sub-findings',
        group: 'SiQL presets',
        label: 'Open critical & high scan findings',
        hint: 'SiQL',
        keywords: ['siql', 'findings', 'scans', 'critical', 'presets'],
        action: () =>
          onRunSiqlPreset(
            'findings | where status == "open" and (severity == "critical" or severity == "high") | sort by timestamp desc | limit 200',
          ),
      },
      {
        id: 'siql-sub-signals',
        group: 'SiQL presets',
        label: 'High-severity SIEM signals (last 200)',
        hint: 'SiQL',
        keywords: ['siql', 'signals', 'siem'],
        action: () =>
          onRunSiqlPreset(
            'signals | where severity == "critical" or severity == "high" | sort by timestamp desc | limit 200',
          ),
      },
      {
        id: 'siql-sub-span-errors',
        group: 'SiQL presets',
        label: 'Failed distributed trace spans',
        hint: 'SiQL',
        keywords: ['siql', 'spans', 'errors', 'traces'],
        action: () =>
          onRunSiqlPreset(
            'spans | where status_code == "ERROR" | sort by start_time_ns desc | limit 100',
          ),
      },
    ];

    const viewsExtra: PaletteCommand[] = commands
      .filter((c) => c.group === 'Views' || c.group === 'Posture' || c.group === 'SIEM')
      .map((c) => ({ ...c, id: `sub-views-${c.id}` }));

    const agentExtra: PaletteCommand[] = [
      ...commands
        .filter((c) => c.group === 'Session')
        .map((c) => ({ ...c, id: `sub-agent-${c.id}` })),
      {
        id: 'agent-sub-audit',
        group: 'Session',
        label: 'Inspect Agent & Governance Audit Trail',
        hint: 'SiQL',
        keywords: ['agent', 'audit', 'telemetry'],
        action: () => onRunSiqlPreset('audit | sort by seq desc | limit 100'),
      },
      {
        id: 'agent-sub-posture',
        group: 'Posture',
        label: 'Inspect Attack Path Posture & Toxic Risks',
        hint: 'Posture',
        keywords: ['agent', 'posture', 'toxic'],
        action: () =>
          onNavigateCommand ? onNavigateCommand('toxic') : onNavigate('posture'),
      },
    ];

    return { siqlExtra, viewsExtra, agentExtra };
  }, [commands, onNavigate, onNavigateCommand, onRunSiqlPreset]);

  const trimmed = search.trim();
  const firstWord = trimmed.split(/[\s|]/)[0] ?? '';
  const looksLikeSiql =
    Boolean(trimmed) &&
    (trimmed.includes('|') ||
      (normalizeSignalSource(firstWord) !== null && trimmed.includes(' ')));

  const isSiqlMode = useMemo(() => {
    const startTrimmed = search.trimStart();
    if (!startTrimmed) return false;
    const head = startTrimmed.split(/[\s|]/)[0] ?? '';
    return (
      startTrimmed.includes('|') ||
      (normalizeSignalSource(head) !== null && /[\s|]/.test(startTrimmed))
    );
  }, [search]);

  const commandMap = useMemo(() => {
    const map = new Map<string, PaletteCommand>();
    for (const c of commands) map.set(c.id, c);
    for (const c of subpageCommands.siqlExtra) map.set(c.id, c);
    for (const c of subpageCommands.viewsExtra) map.set(c.id, c);
    for (const c of subpageCommands.agentExtra) map.set(c.id, c);
    return map;
  }, [commands, subpageCommands]);

  const handleAction = useCallback(
    (value: string) => {
      if (value === 'adhoc-siql-run' && trimmed) {
        onRunSiqlPreset(trimmed);
        onClose();
        return;
      }
      const cmd = commandMap.get(value);
      if (cmd) {
        cmd.action();
        onClose();
      }
    },
    [commandMap, onClose, onRunSiqlPreset, trimmed],
  );

  const commandFilter = useCallback(
    (item: { label: string; keywords?: string[] }, query: string) =>
      scoreCommandMatch(item.label, item.keywords, query),
    [],
  );

  const groupedRootCommands = useMemo(() => {
    const order: Array<PaletteCommand['group']> = [
      'Views',
      'Posture',
      'SIEM',
      'SiQL presets',
      'Session',
    ];
    return order
      .map((group) => {
        const groupItems = commands.filter((c) => c.group === group);
        const sortedItems = trimmed
          ? [...groupItems].sort((a, b) => {
              const scoreB = scoreCommandMatch(
                b.label,
                [b.group, b.hint, ...(b.keywords ?? [])],
                trimmed,
              );
              const scoreA = scoreCommandMatch(
                a.label,
                [a.group, a.hint, ...(a.keywords ?? [])],
                trimmed,
              );
              return scoreB - scoreA;
            })
          : groupItems;
        return {
          group,
          items: sortedItems,
        };
      })
      .filter((entry) => entry.items.length > 0);
  }, [commands, trimmed]);

  const resolvedContainer = typeof document !== 'undefined' ? document.body : undefined;
  const currentSubpage = pages[pages.length - 1];

  return (
    <Dialog
      controller={dialogController}
      defaultOpen={open}
      modal={true}
      dismissible={true}
      closeOnOutsidePress={true}
      container={resolvedContainer}
      onOpenChange={(nextOpen) => {
        if (!nextOpen && openRef.current) {
          onClose();
        }
      }}
    >
      <DialogBackdrop
        className="sbx-backdrop sbx-modal-backdrop sbx-palette-backdrop"
        data-instant="true"
      />
      <DialogContent
        aria-label="Command Palette"
        className="sbx-modal sbx-palette-modal"
        data-instant="true"
        container={resolvedContainer}
      >
        <DialogTitle className="sr-only">Command Palette</DialogTitle>
        <Command
          controller={commandController}
          loop
          autoHighlight
          filter={commandFilter}
          query={search}
          onQueryChange={setSearch}
          pages={pages}
          onPagesChange={setPages}
          onAction={handleAction}
          className="sbx-command-root"
        >
          <div className="sbx-palette-header">
            <IconSearch size={15} />
            <CommandInput
              aria-label="Command Palette Search"
              render={(cmdInputProps) => (
                <SiqlEditor
                  bare
                  autoFocus={open}
                  mode="query"
                  enableCompletions={isSiqlMode}
                  value={search}
                  onChange={setSearch}
                  onSubmit={() => {
                    if (looksLikeSiql && !commandController.getValue()) {
                      onRunSiqlPreset(trimmed);
                      onClose();
                    }
                  }}
                  placeholder="Type a command, view, or SiQL preset..."
                  ariaLabel="Command Palette Search"
                  inputProps={cmdInputProps}
                />
              )}
            />
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={onClose}
              aria-label="Close Command Palette"
            >
              <IconClose size={12} /> <span className="sbx-hide-mobile" aria-hidden="true">Esc</span>
            </button>
          </div>

          {currentSubpage && (
            <div className="sbx-palette-subbar">
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                onClick={() => setPages((prev) => prev.slice(0, -1))}
                aria-label="Back to root commands"
              >
                <span aria-hidden="true">←</span> Back
              </button>
              <span className="sbx-palette-subpage-title">
                {PAGE_LABELS[currentSubpage] ?? currentSubpage}
              </span>
            </div>
          )}

          <CommandList
            aria-label="Available Commands"
            className="sbx-palette-list"
          >
            <CommandPage>
              {looksLikeSiql && (
                <CommandGroup>
                  <CommandGroupLabel className="sbx-palette-group-label">
                    Run SIQL Query
                  </CommandGroupLabel>
                  <CommandItem
                    value="adhoc-siql-run"
                    label={`Run query: ${trimmed}`}
                    keywords={[trimmed, 'siql', 'run', 'query']}
                    className="sbx-palette-item"
                    render={<button type="button" />}
                  >
                    <div className="sbx-palette-item-main">
                      <span
                        className="mono sbx-palette-siql-preview"
                        dangerouslySetInnerHTML={{ __html: highlightSiql(trimmed) }}
                      />
                      <span className="sbx-palette-item-group">SiQL</span>
                    </div>
                    <span className="sbx-kbd">Enter</span>
                  </CommandItem>
                </CommandGroup>
              )}

              {groupedRootCommands.map((section, idx) => (
                <React.Fragment key={section.group}>
                  {idx > 0 && <CommandSeparator className="sbx-palette-sep" />}
                  <CommandGroup>
                    <CommandGroupLabel className="sbx-palette-group-label">
                      {section.group}
                    </CommandGroupLabel>
                    {section.items.map((cmd) => (
                      <CommandItem
                        key={cmd.id}
                        value={cmd.id}
                        label={cmd.label}
                        keywords={[cmd.group, cmd.hint, ...(cmd.keywords ?? [])]}
                        className="sbx-palette-item"
                        render={<button type="button" />}
                      >
                        <div className="sbx-palette-item-main">
                          <CommandItemText className="sbx-palette-item-label" />
                          <span className="sbx-palette-item-group">{cmd.group}</span>
                        </div>
                        {isShortcutHint(cmd.hint) ? (
                          <span className="sbx-kbd">{cmd.hint}</span>
                        ) : (
                          <span className="sbx-palette-item-hint">{cmd.hint}</span>
                        )}
                      </CommandItem>
                    ))}
                  </CommandGroup>
                </React.Fragment>
              ))}

              <CommandSeparator className="sbx-palette-sep" />
              <CommandGroup>
                <CommandGroupLabel className="sbx-palette-group-label">
                  Browse Categories
                </CommandGroupLabel>
                <CommandItem
                  value="drill-siql"
                  label="Browse SIQL Presets & Templates"
                  keywords={['siql', 'templates', 'drilldown', 'presets']}
                  page="siql"
                  className="sbx-palette-item"
                  render={<button type="button" />}
                >
                  <div className="sbx-palette-item-main">
                    <CommandItemText className="sbx-palette-item-label" />
                    <span className="sbx-palette-item-group">Subpage</span>
                  </div>
                  <IconChevronDown size={13} className="sbx-palette-subpage-chevron" aria-hidden="true" />
                </CommandItem>
                <CommandItem
                  value="drill-views"
                  label="Browse Views & Workspaces"
                  keywords={['views', 'navigation', 'workspaces', 'drilldown']}
                  page="views"
                  className="sbx-palette-item"
                  render={<button type="button" />}
                >
                  <div className="sbx-palette-item-main">
                    <CommandItemText className="sbx-palette-item-label" />
                    <span className="sbx-palette-item-group">Subpage</span>
                  </div>
                  <IconChevronDown size={13} className="sbx-palette-subpage-chevron" aria-hidden="true" />
                </CommandItem>
                <CommandItem
                  value="drill-agent"
                  label="Browse Agent & Security Actions"
                  keywords={['agent', 'security', 'session', 'drilldown']}
                  page="agent"
                  className="sbx-palette-item"
                  render={<button type="button" />}
                >
                  <div className="sbx-palette-item-main">
                    <CommandItemText className="sbx-palette-item-label" />
                    <span className="sbx-palette-item-group">Subpage</span>
                  </div>
                  <IconChevronDown size={13} className="sbx-palette-subpage-chevron" aria-hidden="true" />
                </CommandItem>
              </CommandGroup>
            </CommandPage>

            <CommandPage value="siql">
              <CommandGroup>
                <CommandGroupLabel className="sbx-palette-group-label">
                  SIQL Query Templates
                </CommandGroupLabel>
                {subpageCommands.siqlExtra.map((cmd) => (
                  <CommandItem
                    key={cmd.id}
                    value={cmd.id}
                    label={cmd.label}
                    keywords={[cmd.group, cmd.hint, ...(cmd.keywords ?? [])]}
                    className="sbx-palette-item"
                    render={<button type="button" />}
                  >
                    <div className="sbx-palette-item-main">
                      <CommandItemText className="sbx-palette-item-label" />
                      <span className="sbx-palette-item-group">{cmd.group}</span>
                    </div>
                    {isShortcutHint(cmd.hint) ? (
                      <span className="sbx-kbd">{cmd.hint}</span>
                    ) : (
                      <span className="sbx-palette-item-hint">{cmd.hint}</span>
                    )}
                  </CommandItem>
                ))}
              </CommandGroup>
            </CommandPage>

            <CommandPage value="views">
              <CommandGroup>
                <CommandGroupLabel className="sbx-palette-group-label">
                  Views & Workspaces
                </CommandGroupLabel>
                {subpageCommands.viewsExtra.map((cmd) => (
                  <CommandItem
                    key={cmd.id}
                    value={cmd.id}
                    label={cmd.label}
                    keywords={[cmd.group, cmd.hint, ...(cmd.keywords ?? [])]}
                    className="sbx-palette-item"
                    render={<button type="button" />}
                  >
                    <div className="sbx-palette-item-main">
                      <CommandItemText className="sbx-palette-item-label" />
                      <span className="sbx-palette-item-group">{cmd.group}</span>
                    </div>
                    {isShortcutHint(cmd.hint) ? (
                      <span className="sbx-kbd">{cmd.hint}</span>
                    ) : (
                      <span className="sbx-palette-item-hint">{cmd.hint}</span>
                    )}
                  </CommandItem>
                ))}
              </CommandGroup>
            </CommandPage>

            <CommandPage value="agent">
              <CommandGroup>
                <CommandGroupLabel className="sbx-palette-group-label">
                  Agent & Security Actions
                </CommandGroupLabel>
                {subpageCommands.agentExtra.map((cmd) => (
                  <CommandItem
                    key={cmd.id}
                    value={cmd.id}
                    label={cmd.label}
                    keywords={[cmd.group, cmd.hint, ...(cmd.keywords ?? [])]}
                    className="sbx-palette-item"
                    render={<button type="button" />}
                  >
                    <div className="sbx-palette-item-main">
                      <CommandItemText className="sbx-palette-item-label" />
                      <span className="sbx-palette-item-group">{cmd.group}</span>
                    </div>
                    {isShortcutHint(cmd.hint) ? (
                      <span className="sbx-kbd">{cmd.hint}</span>
                    ) : (
                      <span className="sbx-palette-item-hint">{cmd.hint}</span>
                    )}
                  </CommandItem>
                ))}
              </CommandGroup>
            </CommandPage>
          </CommandList>

          <CommandEmpty className="sbx-palette-empty">
            No commands matching &ldquo;{search}&rdquo;.
          </CommandEmpty>
          <CommandStatus className="sr-only">
            {(state) =>
              state.status === 'loading' ? 'Loading commands' : 'Commands ready'
            }
          </CommandStatus>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
