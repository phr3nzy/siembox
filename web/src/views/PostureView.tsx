import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Collapsible,
  CollapsiblePanel,
  CollapsibleTrigger,
} from '@ui-sdk/react/collapsible';
import {
  Timeline,
  TimelineConnector,
  TimelineDescription,
  TimelineItem,
  TimelineMarker,
  TimelineTime,
  TimelineTitle,
} from '@ui-sdk/react/timeline';
import type { SiemboxApiClient } from '../api/client';
import type {
  AssetMapping,
  AttackStory,
  CommandAssetDossier,
  CommandFocus,
  CommandGraphNode,
  CommandGraphResponse,
  CommandRange,
  CommandSitrepResponse,
  MappingKind,
  ScanFinding,
  ScansTabId,
  SiemTabId,
  StoryStatus,
  ToxicCombination,
} from '../types';
import {
  formatCompactCount,
  formatNsTimestamp,
  formatRelativeAge,
} from '../utils/format';
import { highlightCode } from '@siembox/ui/dom';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';
import {
  IconClose,
  IconExplorer,
  IconRefresh,
  IconScans,
  IconShieldCheck,
  IconTraces,
  IconTrash,
} from '@siembox/ui/react';
import { ExpandableSegment } from '@siembox/ui/react';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  Modal,
} from '@siembox/ui/react';
import { Select } from '@siembox/ui/react';
import { Tooltip } from '@siembox/ui/react';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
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
} from '@siembox/ui/react';
import {
  ChartSkeleton,
  CommandSitrepSkeleton,
  DossierSkeleton,
  SectionSpinner,
  TableSkeleton,
} from '@siembox/ui/react';
import { TacticalGraph } from '@siembox/ui/react';
import { toast } from '@siembox/ui/react';
import '../styles/views-m2a.css';

export interface PostureRouteSync {
  asset?: string | null;
  storyId?: string | null;
  focus?: CommandFocus | null;
  range?: CommandRange;
  replace?: boolean;
}

export interface PostureViewProps {
  api: SiemboxApiClient;
  isDemo?: boolean;
  initialAsset?: string;
  initialStoryId?: string;
  initialFocus?: CommandFocus;
  initialRange?: CommandRange;
  onSyncRoute?: (next: PostureRouteSync) => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onJumpToTracesByService: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onPivotExplorer: (query: string) => void;
  onJumpToSiem: (opts: {
    tab: SiemTabId;
    severity?: string;
    status?: string;
    technique?: string;
    filter?: string;
    caseId?: string;
    ruleId?: string;
  }) => void;
  onJumpToScans: (opts?: {
    tab?: ScansTabId;
    severity?: string;
    category?: string;
    scanner?: string;
    runtime?: boolean;
  }) => void;
}

type DossierTabId = 'all' | 'findings' | 'runtime' | 'activity';

type PendingBaselineConfirm =
  | {
      kind: 'trust_all_anomalies';
      assetLabel: string;
      items: Array<{ scopeKey: string; baselineKind: string; value: string; display: string }>;
    }
  | {
      kind: 'delete_mapping';
      id: string;
      pattern: string;
    };

const POSTURE_PILLARS: Array<{ key: string; label: string; summary: string }> = [
  { key: 'sast', label: 'SAST', summary: 'Static source-code vulnerability & taint analysis findings.' },
  { key: 'dast', label: 'DAST', summary: 'Dynamic endpoint probing & live HTTP exploitability checks.' },
  { key: 'sca', label: 'SCA', summary: 'Software composition dependencies, CVEs, and upgrade paths.' },
  { key: 'secret', label: 'Secret', summary: 'Hardcoded credentials, tokens, and key material exposed in repos.' },
  { key: 'iac', label: 'IaC', summary: 'Terraform, Kubernetes, and cloud template misconfigurations.' },
  { key: 'misconfig', label: 'Misconfig', summary: 'Runtime and service security posture configuration drift.' },
  { key: 'container', label: 'Container', summary: 'Container image CVEs, base-layer risk, and digest verification.' },
];

const STORY_STATUS_OPTIONS: Array<{ id: StoryStatus; label: string }> = [
  { id: 'open', label: 'Open' },
  { id: 'investigating', label: 'Investigating' },
  { id: 'contained', label: 'Contained' },
  { id: 'false_positive', label: 'False positive' },
];

const MAPPING_KIND_OPTIONS: Array<{ value: MappingKind; label: string }> = [
  { value: 'repo', label: 'Repository (repo)' },
  { value: 'waf_host', label: 'WAF Host (waf_host)' },
  { value: 'waf_webacl', label: 'WAF WebACL (waf_webacl)' },
  { value: 'dast_host', label: 'DAST Host (dast_host)' },
  { value: 'cloud_arn_prefix', label: 'Cloud ARN Prefix (cloud_arn_prefix)' },
  { value: 'db_host', label: 'DB Host (db_host)' },
];

function splitAssetKey(raw: string): { assetType: string; assetId: string } {
  const idx = raw.indexOf(':');
  if (idx > 0) {
    return { assetType: raw.slice(0, idx), assetId: raw.slice(idx + 1) };
  }
  return { assetType: 'service', assetId: raw };
}

function detectSnippetLang(filePath?: string): string {
  const fp = (filePath ?? '').toLowerCase();
  if (
    fp.endsWith('.ts') ||
    fp.endsWith('.tsx') ||
    fp.endsWith('.js') ||
    fp.endsWith('.jsx') ||
    fp.endsWith('.mjs')
  ) {
    return 'typescript';
  }
  if (fp.endsWith('.go')) return 'go';
  if (fp.endsWith('.py')) return 'python';
  if (fp.endsWith('.tf') || fp.endsWith('.hcl')) return 'hcl';
  if (fp.endsWith('.yml') || fp.endsWith('.yaml')) return 'yaml';
  if (fp.endsWith('.json')) return 'json';
  if (fp.endsWith('.sh') || fp.endsWith('.bash')) return 'bash';
  if (fp.endsWith('.toml')) return 'toml';
  return 'plain';
}

function sevBadgeClass(sev: string): string {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'sbx-badge-critical';
  if (s === 'high') return 'sbx-badge-high';
  if (s === 'medium') return 'sbx-badge-medium';
  return 'sbx-badge-low';
}

function driftBadgeProps(status?: string): { cls: string; label: string } | null {
  switch ((status ?? '').toLowerCase()) {
    case 'drifted':
      return { cls: 'sbx-badge-critical', label: 'DRIFT' };
    case 'unscanned':
      return { cls: 'sbx-badge-high', label: 'UNSCANNED' };
    case 'verified':
      return { cls: 'sbx-badge-ok', label: 'VERIFIED' };
    default:
      return null;
  }
}

function shortDigest(digest?: string): string {
  if (!digest) return '';
  if (digest.length <= 20) return digest;
  return `${digest.slice(0, 19)}…`;
}

function escapeSiqlString(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function buildGraphNodeSiql(node: CommandGraphNode): string {
  if (node.asset_type === 'service') {
    return `logs | where service == "${escapeSiqlString(node.asset_id)}" | sort by timestamp desc | limit 200`;
  }
  if (node.asset_type === 'actor') {
    if (node.asset_id.startsWith('ip:')) {
      return `logs | where attrs.src_ip == "${escapeSiqlString(node.asset_id.slice(3))}" | sort by timestamp desc | limit 200`;
    }
    if (node.asset_id.startsWith('user:')) {
      return `logs | where attrs.user.name == "${escapeSiqlString(node.asset_id.slice(5))}" | sort by timestamp desc | limit 200`;
    }
  }
  return `logs | search "${escapeSiqlString(node.asset_id)}" | sort by timestamp desc | limit 200`;
}

interface InspectorCardProps {
  id: string;
  label: string;
  badge?: React.ReactNode;
  hoverContent?: React.ReactNode;
  summary: React.ReactNode;
  expandedContent: React.ReactNode;
  actionLabel?: string;
  onAction?: () => void;
}

/**
 * Equal-height Asset Inspector card backed by `@ui-sdk/react/collapsible` + `HoverCard`:
 * - Default collapsed state clamps summary cleanly to 2 lines so sibling grid cells keep identical height.
 * - Expand / Collapse trigger (`aria-expanded`) reveals full wrapped details strictly within card bounds.
 */
function InspectorCard({
  id,
  label,
  badge,
  hoverContent,
  summary,
  expandedContent,
  actionLabel,
  onAction,
}: InspectorCardProps) {
  const [expanded, setExpanded] = useState(false);

  return (
    <Collapsible
      open={expanded}
      onOpenChange={(next) => setExpanded(next)}
      data-testid={`inspector-card-${id}`}
      className="sbx-inspector-card"
      data-expanded={expanded ? 'true' : 'false'}
    >
      <div className="sbx-inspector-card-head">
        {hoverContent ? (
          <HoverCard>
            <HoverCardTrigger
              render={
                <button
                  type="button"
                  className="sbx-m2a-label-trigger sbx-inspector-card-label"
                  aria-label={`Inspect ${label} details`}
                >
                  <span>{label}</span>
                </button>
              }
            />
            <HoverCardContent side="top" align="start" className="sbx-m2a-card">
              <HoverCardArrow />
              {hoverContent}
            </HoverCardContent>
          </HoverCard>
        ) : (
          <span className="sbx-inspector-card-label">{label}</span>
        )}
        {badge}
      </div>

      <div className={`sbx-inspector-card-body ${expanded ? 'is-expanded' : 'sbx-clamp-2'}`}>
        {expanded ? (
          <CollapsiblePanel>{expandedContent}</CollapsiblePanel>
        ) : (
          summary
        )}
      </div>

      <div className="sbx-inspector-card-foot">
        <CollapsibleTrigger
          type="button"
          className="sbx-inspector-expand-btn"
          aria-label={`${expanded ? 'Collapse' : 'Expand'} ${label}`}
        >
          {expanded ? 'Collapse' : 'Expand'}
        </CollapsibleTrigger>
        {actionLabel && onAction && (
          <button
            type="button"
            className="sbx-link-btn"
            style={{ fontSize: 11 }}
            onClick={onAction}
          >
            {actionLabel}
          </button>
        )}
      </div>
    </Collapsible>
  );
}

function FindingLocCard({
  finding,
  defaultExpanded,
  onOpenScans,
}: {
  finding: ScanFinding;
  defaultExpanded: boolean;
  onOpenScans?: () => void;
}) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const lang = useMemo(() => detectSnippetLang(finding.file_path), [finding.file_path]);
  const snippetLines = useMemo(
    () => (finding.code_snippet ? finding.code_snippet.split('\n') : []),
    [finding.code_snippet]
  );
  const startLineNum =
    finding.snippet_start_line && finding.snippet_start_line > 0
      ? finding.snippet_start_line
      : finding.start_line && finding.start_line > 0
      ? finding.start_line
      : 1;

  return (
    <Collapsible
      open={expanded}
      onOpenChange={(next) => setExpanded(next)}
      className="sbx-dossier-finding"
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 4, paddingRight: 8, minWidth: 0 }}>
        <CollapsibleTrigger
          type="button"
          className="sbx-dossier-finding-head"
          style={{ flex: 1, minWidth: 0 }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flex: 1 }}>
            <span className={`sbx-badge ${sevBadgeClass(finding.severity)}`}>
              {finding.severity.toUpperCase()}
            </span>
            <span className="sbx-badge sbx-badge-low">{finding.category.toUpperCase()}</span>
            <span className="sbx-dossier-finding-title">{finding.title}</span>
          </div>
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)', flexShrink: 0 }}>
            {finding.scanner}
          </span>
        </CollapsibleTrigger>

        <Popover>
          <PopoverTrigger
            type="button"
            stopPropagation
            className="sbx-m2a-info-chip"
            aria-label={`Details — Finding context for ${finding.title}`}
          >
            Details
          </PopoverTrigger>
          <PopoverContent align="end" side="bottom" stopPropagation className="sbx-m2a-card">
            <PopoverArrow />
            <div className="sbx-m2a-card-head">
              <PopoverTitle>{finding.title}</PopoverTitle>
              <PopoverClose aria-label={`Close ${finding.title} details`}>Close</PopoverClose>
            </div>
            {finding.description && (
              <PopoverDescription>{finding.description}</PopoverDescription>
            )}
            <div className="sbx-m2a-kv-grid">
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">Rule / Scanner</span>
                <span className="sbx-m2a-kv-v">
                  {finding.rule_id} ({finding.scanner})
                </span>
              </div>
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">CWE / CVE / CVSS</span>
                <span className="sbx-m2a-kv-v">
                  {[finding.cwe, finding.cve, finding.cvss_score ? `CVSS ${finding.cvss_score}` : '']
                    .filter(Boolean)
                    .join(' · ') || '—'}
                </span>
              </div>
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">Occurrences</span>
                <span className="sbx-m2a-kv-v tabular">{finding.occurrences}</span>
              </div>
              <div className="sbx-m2a-kv">
                <span className="sbx-m2a-kv-k">Runtime Exposure</span>
                <span className="sbx-m2a-kv-v">
                  {finding.runtime_exposed
                    ? `Exposed (${finding.runtime_signal_count ?? 0} sig)`
                    : 'Not observed in runtime'}
                </span>
              </div>
            </div>
            {onOpenScans && (
              <div className="sbx-m2a-card-actions">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs sbx-btn-primary"
                  onClick={onOpenScans}
                >
                  Inspect in Scans
                </button>
              </div>
            )}
          </PopoverContent>
        </Popover>
      </div>

      <CollapsiblePanel className="sbx-dossier-finding-body">
        {finding.file_path && (
          <div
            className="mono sbx-wrap-anywhere"
            style={{
              fontSize: 11,
              color: 'var(--text-secondary)',
              display: 'flex',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap',
            }}
          >
            <span>
              {finding.file_path}
              {finding.start_line ? `:${finding.start_line}` : ''}
            </span>
            {finding.commit_sha && (
              <span style={{ color: 'var(--text-muted)' }}>
                commit {finding.commit_sha.slice(0, 10)}
              </span>
            )}
          </div>
        )}

        {finding.code_snippet && snippetLines.length > 0 && (
          <div className="sbx-loc-block mono" data-testid={`dossier-loc-${finding.id}`}>
            {snippetLines.map((line, idx) => {
              const lineNum = startLineNum + idx;
              const isOffending = Boolean(finding.start_line && lineNum === finding.start_line);
              return (
                <div
                  key={lineNum}
                  data-testid={`loc-line-${lineNum}`}
                  data-highlighted={isOffending ? 'true' : 'false'}
                  className="sbx-loc-line"
                >
                  <span className="sbx-loc-gutter">{lineNum}</span>
                  <span
                    className="sbx-loc-code"
                    dangerouslySetInnerHTML={{
                      __html: line ? highlightCode(lang, line) : '&nbsp;',
                    }}
                  />
                </div>
              );
            })}
          </div>
        )}

        {finding.endpoint_url && (
          <div className="sbx-dossier-proof mono">
            <span className="sbx-dossier-proof-label">DAST Endpoint</span>
            <span>{finding.endpoint_url}</span>
          </div>
        )}

        {finding.resource_id && (
          <div className="sbx-dossier-proof mono">
            <span className="sbx-dossier-proof-label">Cloud Resource</span>
            <span>{finding.resource_id}</span>
          </div>
        )}

        {finding.package && (
          <div className="mono sbx-wrap-anywhere" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
            {finding.package} {finding.installed_version ?? ''}
            {finding.fixed_version ? ` -> fix ${finding.fixed_version}` : ''}
            {finding.cve ? ` (${finding.cve})` : ''}
          </div>
        )}

        {finding.remediation && (
          <div className="sbx-wrap-anywhere" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
            <strong style={{ color: 'var(--text-primary)' }}>Remediation: </strong>
            {finding.remediation}
          </div>
        )}
      </CollapsiblePanel>
    </Collapsible>
  );
}

export function PostureView({
  api,
  isDemo = false,
  initialAsset,
  initialStoryId,
  initialFocus,
  initialRange = '24h',
  onSyncRoute,
  onJumpToTrace,
  onJumpToTracesByService,
  onPivotExplorer,
  onJumpToSiem,
  onJumpToScans,
}: PostureViewProps) {
  const [range, setRange] = useState<CommandRange>(initialRange);
  const [selectedAsset, setSelectedAsset] = useState<string | null>(initialAsset ?? null);
  const dossierPanelRef = useRef<HTMLDivElement | null>(null);
  const [selectedStoryId, setSelectedStoryId] = useState<string | null>(initialStoryId ?? null);
  const [focus, setFocus] = useState<CommandFocus | undefined>(initialFocus);
  const [dossierTab, setDossierTab] = useState<DossierTabId>('all');
  const [findingsLimit, setFindingsLimit] = useState<number>(12);
  const [isCompactSplit, setIsCompactSplit] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 1100px)').matches
      : false
  );

  // Independent progressive data slices
  const [sitrep, setSitrep] = useState<CommandSitrepResponse | null>(null);
  const [sitrepLoading, setSitrepLoading] = useState(true);
  const sitrepAbortRef = useRef<AbortController | null>(null);
  const sitrepGenRef = useRef(0);

  const [graph, setGraph] = useState<CommandGraphResponse | null>(null);
  const [graphLoading, setGraphLoading] = useState(true);
  const graphAbortRef = useRef<AbortController | null>(null);
  const graphGenRef = useRef(0);

  const [dossier, setDossier] = useState<CommandAssetDossier | null>(null);
  const [dossierLoading, setDossierLoading] = useState(Boolean(initialAsset));
  const dossierAbortRef = useRef<AbortController | null>(null);
  const dossierGenRef = useRef(0);

  const [fetchedStory, setFetchedStory] = useState<AttackStory | null>(null);
  const [storyLoading, setStoryLoading] = useState(false);

  // Asset Mappings modal & AlertDialog state
  const [mappingsOpen, setMappingsOpen] = useState(false);
  const [mappings, setMappings] = useState<AssetMapping[] | null>(null);
  const [mappingsLoading, setMappingsLoading] = useState(false);
  const [newMatchKind, setNewMatchKind] = useState<MappingKind>('repo');
  const [newPattern, setNewPattern] = useState('');
  const [newTargetType, setNewTargetType] = useState<'service' | 'datastore'>('service');
  const [newTargetId, setNewTargetId] = useState('');
  const [mutating, setMutating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<PendingBaselineConfirm | null>(null);

  useEffect(() => {
    setFindingsLimit(12);
  }, [selectedAsset, dossierTab]);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(max-width: 1100px)');
    const onChange = (e: MediaQueryListEvent) => setIsCompactSplit(e.matches);
    setIsCompactSplit(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    setRange(initialRange ?? '24h');
  }, [initialRange]);

  useEffect(() => {
    setSelectedAsset(initialAsset ?? null);
    setDossierTab('all');
  }, [initialAsset]);

  useEffect(() => {
    setSelectedStoryId(initialStoryId ?? null);
  }, [initialStoryId]);

  useEffect(() => {
    setFocus(initialFocus);
  }, [initialFocus]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    updateConsoleAgentContext({
      routePath: `${window.location.pathname}${window.location.search}`,
    });
  }, [range, selectedAsset, selectedStoryId, focus]);

  const loadSitrep = useCallback(
    async (targetRange: CommandRange) => {
      sitrepAbortRef.current?.abort();
      const ctrl = new AbortController();
      sitrepAbortRef.current = ctrl;
      const gen = ++sitrepGenRef.current;
      setSitrepLoading(true);
      try {
        const res = await api.getCommandSitrep({ range: targetRange, signal: ctrl.signal });
        if (ctrl.signal.aborted || sitrepGenRef.current !== gen) return;
        setSitrep(res);
        setError(null);
      } catch (err) {
        if (ctrl.signal.aborted || sitrepGenRef.current !== gen) return;
        setError(err instanceof Error ? err.message : 'Failed to load posture sitrep.');
      } finally {
        if (!ctrl.signal.aborted && sitrepGenRef.current === gen) {
          setSitrepLoading(false);
        }
      }
    },
    [api]
  );

  const loadGraph = useCallback(
    async (targetRange: CommandRange) => {
      graphAbortRef.current?.abort();
      const ctrl = new AbortController();
      graphAbortRef.current = ctrl;
      const gen = ++graphGenRef.current;
      setGraphLoading(true);
      try {
        const res = await api.getCommandGraph({ range: targetRange, signal: ctrl.signal });
        if (ctrl.signal.aborted || graphGenRef.current !== gen) return;
        setGraph(res);
      } catch (err) {
        if (ctrl.signal.aborted || graphGenRef.current !== gen) return;
        setError(
          (prev) => prev ?? (err instanceof Error ? err.message : 'Failed to load service map.')
        );
      } finally {
        if (!ctrl.signal.aborted && graphGenRef.current === gen) {
          setGraphLoading(false);
        }
      }
    },
    [api]
  );

  const loadDossier = useCallback(
    async (assetKey: string, targetRange: CommandRange) => {
      dossierAbortRef.current?.abort();
      const ctrl = new AbortController();
      dossierAbortRef.current = ctrl;
      const gen = ++dossierGenRef.current;
      setDossierLoading(true);
      const { assetType, assetId } = splitAssetKey(assetKey);
      try {
        const res = await api.getCommandAssetDossier(assetType, assetId, {
          range: targetRange,
          signal: ctrl.signal,
        });
        if (ctrl.signal.aborted || dossierGenRef.current !== gen) return;
        setDossier(res);
      } catch (err) {
        if (ctrl.signal.aborted || dossierGenRef.current !== gen) return;
        setError(err instanceof Error ? err.message : 'Failed to load asset inspector.');
        setDossier(null);
      } finally {
        if (!ctrl.signal.aborted && dossierGenRef.current === gen) {
          setDossierLoading(false);
        }
      }
    },
    [api]
  );

  useEffect(() => {
    void loadSitrep(range);
    void loadGraph(range);
    return () => {
      sitrepAbortRef.current?.abort();
      graphAbortRef.current?.abort();
    };
  }, [range, loadSitrep, loadGraph]);

  useEffect(() => {
    if (!selectedAsset) {
      dossierAbortRef.current?.abort();
      setDossier(null);
      setDossierLoading(false);
      return;
    }
    void loadDossier(selectedAsset, range);
    return () => {
      dossierAbortRef.current?.abort();
    };
  }, [selectedAsset, range, loadDossier]);

  const stories = sitrep?.stories ?? [];
  const toxicList: ToxicCombination[] = sitrep?.toxic_combinations ?? [];
  const summary = sitrep?.summary;

  const storyOrder = useMemo(() => stories.map((s) => s.id), [stories]);
  const storySelection = useSelection({
    order: storyOrder,
    multiple: true,
  });
  const storiesRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: selectedStoryId ?? stories[0]?.id ?? null,
  });
  const toxicRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: toxicList[0]?.service ?? null,
  });

  const activeStory = useMemo(() => {
    if (!selectedStoryId) return null;
    const fromSitrep = stories.find((s) => s.id === selectedStoryId);
    if (fromSitrep) return fromSitrep;
    if (fetchedStory?.id === selectedStoryId) return fetchedStory;
    return null;
  }, [selectedStoryId, stories, fetchedStory]);

  useEffect(() => {
    if (!selectedStoryId) {
      setFetchedStory(null);
      setStoryLoading(false);
      return;
    }
    if (stories.some((s) => s.id === selectedStoryId)) {
      setStoryLoading(false);
      return;
    }
    const ctrl = new AbortController();
    setStoryLoading(true);
    api
      .getCommandStory(selectedStoryId, { signal: ctrl.signal })
      .then((res) => {
        if (!ctrl.signal.aborted) setFetchedStory(res.story);
      })
      .catch(() => {
        // Sitrep may still populate or story may not exist
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setStoryLoading(false);
      });
    return () => ctrl.abort();
  }, [selectedStoryId, stories, api]);

  const selectAsset = useCallback(
    (assetKey: string) => {
      setSelectedStoryId(null);
      setSelectedAsset(assetKey);
      setDossierTab('all');
      onSyncRoute?.({ asset: assetKey, storyId: null, replace: false });
      recordAgentTelemetry({
        kind: 'action',
        name: 'posture.select_asset',
        detail: { assetKey },
      });
      if (
        typeof window !== 'undefined' &&
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(max-width: 767px)').matches
      ) {
        window.requestAnimationFrame(() => {
          const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
          dossierPanelRef.current?.scrollIntoView({
            behavior: reduced ? 'auto' : 'smooth',
            block: 'start',
          });
        });
      }
    },
    [onSyncRoute]
  );

  const selectStory = useCallback(
    (storyId: string) => {
      setSelectedAsset(null);
      setSelectedStoryId(storyId);
      onSyncRoute?.({ storyId, asset: null, replace: false });
      recordAgentTelemetry({
        kind: 'action',
        name: 'posture.select_story',
        detail: { storyId },
      });
    },
    [onSyncRoute]
  );

  const clearSelection = useCallback(() => {
    setSelectedAsset(null);
    setSelectedStoryId(null);
    onSyncRoute?.({ asset: null, storyId: null, replace: false });
    recordAgentTelemetry({
      kind: 'action',
      name: 'posture.clear_selection',
    });
  }, [onSyncRoute]);

  const handleRangeChange = (nextRange: string) => {
    const r = (nextRange === '1h' || nextRange === '7d' ? nextRange : '24h') as CommandRange;
    setRange(r);
    onSyncRoute?.({ range: r, replace: true });
    recordAgentTelemetry({
      kind: 'action',
      name: 'posture.range_change',
      detail: { range: r },
    });
  };

  const handleTrustBaseline = async (scopeKey: string, kind: string, value: string) => {
    if (isDemo) {
      toast.info('Read-only demo mode: sign in as analyst or admin to update baselines.');
      return;
    }
    if (!guardAgentChange({ source: 'ui' }, { isDemo, label: `Trust ${kind}` })) {
      return;
    }
    setMutating(true);
    try {
      await api.trustCommandBaseline({ scope_key: scopeKey, kind, value });
      setDossier((prev) => {
        if (!prev) return prev;
        if (kind === 'egress_dest') {
          return {
            ...prev,
            observed_egress: prev.observed_egress.map((eg) =>
              eg.host === value ? { ...eg, state: 'trusted' } : eg
            ),
          };
        }
        if (kind === 'tls_issuer') {
          return {
            ...prev,
            observed_tls_issuers: prev.observed_tls_issuers.map((tls) =>
              `${tls.upstream_host}|${tls.issuer}` === value ? { ...tls, state: 'trusted' } : tls
            ),
          };
        }
        return prev;
      });
      toast.success('Baseline updated to trusted');
      recordAgentTelemetry({
        kind: 'action',
        name: 'posture.trust_baseline',
        detail: { scopeKey, kind, value },
      });
      void loadGraph(range);
      void loadSitrep(range);
      if (selectedAsset) void loadDossier(selectedAsset, range);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to trust baseline.');
    } finally {
      setMutating(false);
    }
  };

  const executeConfirmedBaselineAction = async (action: PendingBaselineConfirm) => {
    if (
      !guardAgentChange(
        { source: 'ui' },
        { requireConfirm: true, confirmed: true, isDemo, label: action.kind }
      )
    ) {
      return;
    }
    if (action.kind === 'trust_all_anomalies') {
      if (isDemo) {
        toast.info('Read-only demo mode: sign in as analyst or admin to update baselines.');
        return;
      }
      setMutating(true);
      try {
        for (const item of action.items) {
          await api.trustCommandBaseline({
            scope_key: item.scopeKey,
            kind: item.baselineKind,
            value: item.value,
          });
        }
        toast.success(`Trusted ${action.items.length} baseline entries`);
        recordAgentTelemetry({
          kind: 'action',
          name: 'posture.trust_all_anomalies',
          detail: { count: action.items.length, asset: action.assetLabel },
        });
        void loadGraph(range);
        void loadSitrep(range);
        if (selectedAsset) void loadDossier(selectedAsset, range);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : 'Failed to trust all anomalies.');
      } finally {
        setMutating(false);
      }
      return;
    }

    if (action.kind === 'delete_mapping') {
      await handleDeleteMapping(action.id);
    }
  };

  const handleStoryStatus = async (storyId: string, status: StoryStatus) => {
    if (isDemo) {
      toast.info('Read-only demo mode: sign in as analyst or admin to update story status.');
      return;
    }
    setMutating(true);
    try {
      const res = await api.updateCommandStoryStatus(storyId, status);
      setFetchedStory(res.story);
      setSitrep((prev) =>
        prev
          ? {
              ...prev,
              stories: (prev.stories ?? []).map((s) => (s.id === storyId ? res.story : s)),
            }
          : prev
      );
      toast.success(`Story marked ${status.replace('_', ' ')}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'posture.story_status',
        detail: { storyId, status },
      });
      void loadSitrep(range);
      void loadGraph(range);
      if (selectedAsset) void loadDossier(selectedAsset, range);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update story status.');
    } finally {
      setMutating(false);
    }
  };

  const handlePromoteStory = async (storyId: string) => {
    if (isDemo) {
      toast.info('Read-only demo mode: sign in as analyst or admin to promote stories.');
      return;
    }
    setMutating(true);
    try {
      const res = await api.promoteCommandStory(storyId);
      setFetchedStory(res.story);
      setSitrep((prev) =>
        prev
          ? {
              ...prev,
              stories: (prev.stories ?? []).map((s) => (s.id === storyId ? res.story : s)),
            }
          : prev
      );
      toast.success(`Promoted to case ${res.case.id}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'posture.promote_story',
        detail: { storyId, caseId: res.case.id },
      });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to promote story.');
    } finally {
      setMutating(false);
    }
  };

  const openMappingsModal = async () => {
    setMappingsOpen(true);
    setMappingsLoading(true);
    recordAgentTelemetry({
      kind: 'action',
      name: 'posture.open_mappings',
    });
    try {
      const res = await api.listCommandMappings();
      setMappings(res.mappings ?? []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load asset mappings.');
      setMappings([]);
    } finally {
      setMappingsLoading(false);
    }
  };

  const handleCreateMapping = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo) return;
    if (!newPattern.trim() || !newTargetId.trim()) return;
    setMutating(true);
    try {
      const res = await api.createCommandMapping({
        match_kind: newMatchKind,
        pattern: newPattern.trim(),
        target_asset_type: newTargetType,
        target_asset_id: newTargetId.trim(),
      });
      setMappings((prev) => [
        ...(prev ?? []).filter((m) => m.id !== res.mapping.id),
        res.mapping,
      ]);
      setNewPattern('');
      setNewTargetId('');
      toast.success('Asset mapping saved');
      recordAgentTelemetry({
        kind: 'action',
        name: 'posture.create_mapping',
        detail: { kind: newMatchKind, target: `${newTargetType}:${newTargetId.trim()}` },
      });
      void loadGraph(range);
      void loadSitrep(range);
      if (selectedAsset) void loadDossier(selectedAsset, range);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save mapping.');
    } finally {
      setMutating(false);
    }
  };

  const handleDeleteMapping = async (id: string) => {
    if (isDemo) return;
    setMutating(true);
    try {
      await api.deleteCommandMapping(id);
      setMappings((prev) => (prev ?? []).filter((m) => m.id !== id));
      toast.info('Asset mapping removed');
      recordAgentTelemetry({
        kind: 'action',
        name: 'posture.delete_mapping',
        detail: { id },
      });
      void loadGraph(range);
      void loadSitrep(range);
      if (selectedAsset) void loadDossier(selectedAsset, range);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove mapping.');
    } finally {
      setMutating(false);
    }
  };

  const handleGraphSelect = useCallback(
    (node: CommandGraphNode) => {
      selectAsset(node.id);
    },
    [selectAsset]
  );

  const selectedGraphNodeId = useMemo(() => {
    if (!selectedAsset) return null;
    if (dossier?.resolved_target) return dossier.resolved_target;
    return selectedAsset;
  }, [selectedAsset, dossier?.resolved_target]);

  const dossierServiceScope = useMemo(() => {
    if (!dossier) return '';
    if (dossier.resolved_target) {
      return splitAssetKey(dossier.resolved_target).assetId;
    }
    return dossier.asset?.service || dossier.asset_id;
  }, [dossier]);

  const dossierLogsSiql = useMemo(() => {
    if (!dossier) return 'logs | sort by timestamp desc | limit 200';
    const rawId = dossier.asset_id;
    if (dossier.asset_type === 'actor') {
      if (rawId.startsWith('ip:')) {
        return `logs | where attrs.src_ip == "${escapeSiqlString(rawId.slice(3))}" | sort by timestamp desc | limit 200`;
      }
      if (rawId.startsWith('user:')) {
        return `logs | where attrs.user.name == "${escapeSiqlString(rawId.slice(5))}" | sort by timestamp desc | limit 200`;
      }
      return `logs | search "${escapeSiqlString(rawId)}" | sort by timestamp desc | limit 200`;
    }
    if (dossier.asset_type === 'egress') {
      return `logs | search "${escapeSiqlString(rawId)}" | sort by timestamp desc | limit 200`;
    }
    if (dossier.asset_type === 'datastore') {
      const target = dossierServiceScope || rawId;
      return `logs | search "${escapeSiqlString(target)}" | sort by timestamp desc | limit 200`;
    }
    return `logs | where service == "${escapeSiqlString(dossierServiceScope)}" | sort by timestamp desc | limit 200`;
  }, [dossier, dossierServiceScope]);

  const driftBadge = driftBadgeProps(dossier?.drift?.status);

  const activePillarsSummary = useMemo(() => {
    const parts: string[] = [];
    for (const p of POSTURE_PILLARS) {
      const c = summary?.posture?.[p.key] ?? 0;
      if (c > 0) parts.push(`${p.label} ${formatCompactCount(c)}`);
    }
    return parts;
  }, [summary?.posture]);

  const anomalousBaselineItems = useMemo(() => {
    if (!dossier) return [];
    const items: Array<{
      scopeKey: string;
      baselineKind: string;
      value: string;
      display: string;
    }> = [];
    for (const eg of dossier.observed_egress ?? []) {
      if (eg.state === 'anomalous') {
        items.push({
          scopeKey: eg.scope_key || dossierServiceScope,
          baselineKind: 'egress_dest',
          value: eg.host,
          display: `Egress ${eg.host}`,
        });
      }
    }
    for (const tls of dossier.observed_tls_issuers ?? []) {
      if (tls.state === 'anomalous') {
        items.push({
          scopeKey: tls.scope_key || dossierServiceScope,
          baselineKind: 'tls_issuer',
          value: `${tls.upstream_host}|${tls.issuer}`,
          display: `TLS CA ${tls.issuer} (${tls.upstream_host})`,
        });
      }
    }
    return items;
  }, [dossier, dossierServiceScope]);

  const dossierRuntimeCount =
    (dossier?.observed_egress ?? []).length + (dossier?.observed_tls_issuers ?? []).length;
  const dossierActivityCount =
    (dossier?.stories ?? []).length +
    (dossier?.recent_signals ?? []).length +
    (dossier?.recent_traces ?? []).length;

  const hasRuntimeTelemetry = Boolean(
    summary &&
      (summary.verified_services > 0 ||
        summary.drifted_services > 0 ||
        summary.unscanned_services > 0 ||
        summary.anomalies_24h > 0),
  );

  return (
    <div
      data-testid="command-center-root"
      style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}
    >
      {/* Top Toolbar */}
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Posture</h1>
          {(sitrepLoading || graphLoading) && (sitrep !== null || graph !== null) && (
            <SectionSpinner label="Syncing" />
          )}
        </div>

        <div className="sbx-view-actions">
          <Select
            ariaLabel="Posture Time Window"
            align="right"
            value={range}
            options={[
              { value: '1h', label: 'Last 1h' },
              { value: '24h', label: 'Last 24h' },
              { value: '7d', label: 'Last 7d' },
            ]}
            onChange={handleRangeChange}
          />
          <Tooltip content="Manage explicit repo, WAF, DAST, cloud ARN, and DB asset mappings">
            <button
              type="button"
              className="sbx-btn"
              onClick={() => void openMappingsModal()}
            >
              Asset Mappings
            </button>
          </Tooltip>
          <Tooltip content="Reload sitrep, service threat map, and active dossier">
            <button
              type="button"
              className="sbx-btn"
              aria-disabled={sitrepLoading || graphLoading || undefined}
              onClick={() => {
                if (sitrepLoading || graphLoading) return;
                recordAgentTelemetry({
                  kind: 'action',
                  name: 'posture.refresh',
                  detail: { range },
                });
                void loadSitrep(range);
                void loadGraph(range);
                if (selectedAsset) void loadDossier(selectedAsset, range);
              }}
            >
              <IconRefresh size={13} /> Refresh
            </button>
          </Tooltip>
        </div>
      </div>

      {error && <div className="sbx-toast" role="alert">{error}</div>}

      {/* Band 1: Asymmetric 4-Cell Posture Strip */}
      {sitrep === null && sitrepLoading ? (
        <CommandSitrepSkeleton />
      ) : (
        <div className="sbx-posture-strip" data-testid="command-sitrep-strip">
          {/* Focal Cell 1: Active Attack Stories */}
          <div className="sbx-posture-primary">
            <HoverCard>
              <HoverCardTrigger
                render={
                  <button
                    type="button"
                    className="sbx-m2a-label-trigger sbx-posture-label"
                    aria-label="Active attack stories correlation details"
                  >
                    <span>Active Attack Stories</span>
                  </button>
                }
              />
              <HoverCardContent side="bottom" align="start" className="sbx-m2a-card">
                <HoverCardArrow />
                <div className="sbx-m2a-card-head">
                  <span className="sbx-m2a-card-title">Correlated Kill Chains</span>
                  <span className="sbx-badge sbx-badge-low tabular">
                    {formatCompactCount(summary?.active_stories ?? stories.length)} active
                  </span>
                </div>
                <div className="sbx-m2a-card-sub">
                  Clusters WAF blocks, runtime SIEM signals, trace spans, and vulnerable code
                  assets into unified actor-to-target kill chains.
                </div>
                <div className="sbx-m2a-kv-grid">
                  <div className="sbx-m2a-kv">
                    <span className="sbx-m2a-kv-k">Critical / High</span>
                    <span className="sbx-m2a-kv-v tabular">
                      {summary?.critical_stories ?? 0} crit · {summary?.high_stories ?? 0} high
                    </span>
                  </div>
                  <div className="sbx-m2a-kv">
                    <span className="sbx-m2a-kv-k">Lead Actor</span>
                    <span className="sbx-m2a-kv-v">
                      {stories[0]?.primary_actor || 'None active'}
                    </span>
                  </div>
                </div>
                {stories[0] && (
                  <div className="sbx-m2a-card-actions">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs sbx-btn-primary"
                      onClick={() => selectStory(stories[0].id)}
                    >
                      Inspect Lead Story
                    </button>
                  </div>
                )}
              </HoverCardContent>
            </HoverCard>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 10 }}>
              <span className="sbx-posture-hero tabular" data-testid="command-stories-hero">
                {formatCompactCount(summary?.active_stories ?? stories.length)}
              </span>
              {stories[0] && (
                <button
                  type="button"
                  className="sbx-link-btn"
                  style={{ fontSize: 12 }}
                  onClick={() => selectStory(stories[0].id)}
                >
                  Inspect lead story
                </button>
              )}
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
              {(summary?.critical_stories ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-critical">
                  {summary?.critical_stories} critical
                </span>
              )}
              {(summary?.high_stories ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-high">
                  {summary?.high_stories} high
                </span>
              )}
              {(summary?.active_stories ?? 0) === 0 &&
                (hasRuntimeTelemetry ? (
                  <span className="sbx-badge sbx-badge-ok">No active kill chains</span>
                ) : (
                  <span className="sbx-badge sbx-badge-low">Unknown</span>
                ))}
            </div>
          </div>

          {/* Cell 2: Toxic Combinations */}
          <div className="sbx-posture-cell">
            <HoverCard>
              <HoverCardTrigger
                render={
                  <button
                    type="button"
                    className="sbx-m2a-label-trigger sbx-posture-label"
                    aria-label="Toxic combinations scoring details"
                  >
                    <span>Toxic Combinations</span>
                  </button>
                }
              />
              <HoverCardContent side="bottom" align="start" className="sbx-m2a-card">
                <HoverCardArrow />
                <div className="sbx-m2a-card-head">
                  <span className="sbx-m2a-card-title">2-Hop Code-to-Runtime Risk</span>
                  <span className="sbx-badge sbx-badge-critical tabular">
                    {summary?.toxic_count ?? toxicList.length} paths
                  </span>
                </div>
                <div className="sbx-m2a-card-sub">
                  Compounds internet exposure, image drift, critical/high findings, active kill
                  chains, and anomalous egress/TLS into a 0–100 score.
                </div>
                {toxicList.slice(0, 3).length > 0 && (
                  <div className="sbx-m2a-factor-list">
                    {toxicList.slice(0, 3).map((tc) => (
                      <div key={tc.service} className="sbx-m2a-factor-item">
                        <button
                          type="button"
                          className="sbx-link-btn mono"
                          style={{ fontSize: 11 }}
                          aria-label={`${tc.service} — Toxic combination summary`}
                          onClick={() => selectAsset(`service:${tc.service}`)}
                        >
                          {tc.service}
                        </button>
                        <span className="mono tabular">{tc.score}/100</span>
                      </div>
                    ))}
                  </div>
                )}
              </HoverCardContent>
            </HoverCard>
            <div className="sbx-posture-value tabular">
              {formatCompactCount(summary?.toxic_count ?? toxicList.length)}
            </div>
            {summary?.top_toxic_service ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="sbx-link-btn mono"
                  style={{ fontSize: 12 }}
                  aria-label={`${summary.top_toxic_service} — Top toxic service`}
                  onClick={() => selectAsset(`service:${summary.top_toxic_service}`)}
                >
                  {summary.top_toxic_service}
                </button>
                <span className="sbx-badge sbx-badge-critical tabular">
                  {summary.top_toxic_score}/100
                </span>
              </div>
            ) : (
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                {hasRuntimeTelemetry ? 'No high-risk paths detected' : 'Telemetry uninstrumented'}
              </div>
            )}
          </div>

          {/* Cell 3: Runtime Integrity & Behavioral Anomalies */}
          <div className="sbx-posture-cell">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
              <span className="sbx-posture-label">Runtime Integrity</span>
              <Popover>
                <PopoverTrigger
                  type="button"
                  className="sbx-m2a-info-chip"
                  aria-label="Inspect runtime integrity breakdown"
                >
                  <IconShieldCheck size={10} /> Breakdown
                </PopoverTrigger>
                <PopoverContent side="bottom" align="end" className="sbx-m2a-card">
                  <PopoverArrow />
                  <div className="sbx-m2a-card-head">
                    <PopoverTitle>Runtime Integrity &amp; Drift</PopoverTitle>
                    <PopoverClose aria-label="Close integrity breakdown">Close</PopoverClose>
                  </div>
                  <PopoverDescription>
                    Compares running container image digests against scanned CI builds and monitors
                    outbound egress / TLS issuers against learned baselines.
                  </PopoverDescription>
                  <div className="sbx-m2a-kv-grid">
                    <div className="sbx-m2a-kv">
                      <span className="sbx-m2a-kv-k">Verified Services</span>
                      <span className="sbx-m2a-kv-v tabular">{summary?.verified_services ?? 0}</span>
                    </div>
                    <div className="sbx-m2a-kv">
                      <span className="sbx-m2a-kv-k">Drifted Services</span>
                      <span className="sbx-m2a-kv-v tabular">{summary?.drifted_services ?? 0}</span>
                    </div>
                    <div className="sbx-m2a-kv">
                      <span className="sbx-m2a-kv-k">Unscanned</span>
                      <span className="sbx-m2a-kv-v tabular">{summary?.unscanned_services ?? 0}</span>
                    </div>
                    <div className="sbx-m2a-kv">
                      <span className="sbx-m2a-kv-k">Anomalies (24h)</span>
                      <span className="sbx-m2a-kv-v tabular">{summary?.anomalies_24h ?? 0}</span>
                    </div>
                  </div>
                  <div className="sbx-m2a-card-actions">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onJumpToScans({ tab: 'runs' })}
                    >
                      View Scan Runs
                    </button>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onJumpToSiem({ tab: 'signals' })}
                    >
                      Open SIEM Signals
                    </button>
                  </div>
                </PopoverContent>
              </Popover>
            </div>
            {!hasRuntimeTelemetry ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <span className="sbx-badge sbx-badge-low" style={{ width: 'fit-content' }}>
                  Uninstrumented
                </span>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  0 verified services
                </span>
              </div>
            ) : (summary?.drifted_services ?? 0) === 0 &&
              (summary?.unscanned_services ?? 0) === 0 &&
              (summary?.anomalies_24h ?? 0) === 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <span className="sbx-badge sbx-badge-ok" style={{ width: 'fit-content' }}>
                  All verified
                </span>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  {summary?.verified_services ?? 0} verified services
                </span>
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {(summary?.drifted_services ?? 0) > 0 && (
                    <span className="sbx-badge sbx-badge-critical tabular">
                      {summary?.drifted_services} drifted
                    </span>
                  )}
                  {(summary?.unscanned_services ?? 0) > 0 && (
                    <span className="sbx-badge sbx-badge-high tabular">
                      {summary?.unscanned_services} unscanned
                    </span>
                  )}
                  {(summary?.anomalies_24h ?? 0) > 0 && (
                    <span className="sbx-badge sbx-badge-high tabular">
                      {summary?.anomalies_24h} anomalies
                    </span>
                  )}
                </div>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  {summary?.verified_services ?? 0} verified services
                </span>
              </div>
            )}
          </div>

          {/* Cell 4: 7-Pillar Posture + WAF */}
          <div className="sbx-posture-cell">
            <div className="sbx-m2a-posture-head">
              <span className="sbx-posture-label">7-Pillar Posture</span>
              {(summary?.posture?.waf_blocks ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-high mono tabular">
                  WAF {formatCompactCount(summary?.posture?.waf_blocks ?? 0)} blk
                </span>
              )}
            </div>
            <div className="sbx-posture-pillars">
              {POSTURE_PILLARS.map((pillar) => {
                const count = summary?.posture?.[pillar.key] ?? 0;
                return (
                  <HoverCard key={pillar.key} delay={250} closeDelay={120}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className={`sbx-pillar-chip tabular ${count > 0 ? 'has-findings' : ''}`}
                          onClick={() => onJumpToScans({ tab: 'findings', category: pillar.key })}
                        >
                          <span>{pillar.label}</span>
                          <span className="mono">{formatCompactCount(count)}</span>
                        </button>
                      }
                    />
                    <HoverCardContent side="bottom" align="end" className="sbx-m2a-card">
                      <HoverCardArrow />
                      <div className="sbx-m2a-card-head">
                        <span className="sbx-m2a-card-title">{pillar.label} Pillar</span>
                        <span
                          className={`sbx-badge ${
                            count > 0 ? 'sbx-badge-high' : 'sbx-badge-ok'
                          } tabular`}
                        >
                          {formatCompactCount(count)} open
                        </span>
                      </div>
                      <div className="sbx-m2a-card-sub">{pillar.summary}</div>
                      <div className="sbx-m2a-card-actions">
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs sbx-btn-primary"
                          onClick={() =>
                            onJumpToScans({ tab: 'findings', category: pillar.key })
                          }
                        >
                          Filter {pillar.label} Findings
                        </button>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Band 2: Interactive Service & Threat Map + Pinned Asset Inspector (Resizable) */}
      <Resizable
        autoSaveId="siembox:posture-split"
        orientation={isCompactSplit ? 'vertical' : 'horizontal'}
        className="sbx-command-split sbx-command-resizable"
      >
        <ResizablePanel id="posture-map" defaultSize={58} minSize={30}>
          <div className="sbx-panel sbx-command-map-panel">
            <div className="sbx-panel-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0, flexWrap: 'wrap' }}>
                <span className="sbx-panel-title">Service &amp; Threat Map</span>
                {graph && (
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    {(graph.nodes ?? []).length} assets · {(graph.edges ?? []).length} paths
                  </span>
                )}
              </div>
            </div>
            <div className="sbx-panel-body sbx-command-map-body">
              {graph === null && graphLoading ? (
                <ChartSkeleton height={360} variant="topology" />
              ) : (
                <TacticalGraph
                  nodes={graph?.nodes ?? []}
                  edges={graph?.edges ?? []}
                  selectedNodeId={selectedGraphNodeId}
                  onSelectNode={handleGraphSelect}
                  onPivotExplorer={(node) => onPivotExplorer(buildGraphNodeSiql(node))}
                  onPivotTraces={(node) =>
                    onJumpToTracesByService(
                      node.asset_type === 'service' ? node.asset_id : undefined,
                      'waterfall'
                    )
                  }
                  onPivotScans={() => onJumpToScans({ tab: 'findings' })}
                />
              )}
            </div>
          </div>
        </ResizablePanel>

        <ResizableHandle
          aria-label="Resize Service & Threat Map and Asset Inspector panes"
          className="sbx-command-resize-handle"
        />

        {/* Right Pane: Pinned Asset Inspector OR Attack Story Kill-Chain Inspector */}
        <ResizablePanel id="posture-inspector" defaultSize={42} minSize={26}>
          <div className="sbx-panel sbx-command-dossier-panel">
            {selectedAsset ? (
              <div
                ref={dossierPanelRef}
                data-testid="command-tactical-dossier"
                className="sbx-command-dossier"
              >
                <div className="sbx-panel-header">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                    <HoverCard>
                      <HoverCardTrigger
                        render={
                          <button
                            type="button"
                            className="sbx-m2a-inline-trigger sbx-panel-title"
                            style={{
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            aria-label={`Asset Inspector details for ${
                              dossier?.asset_id ?? splitAssetKey(selectedAsset).assetId
                            }`}
                          >
                            Asset Inspector ·{' '}
                            {dossier?.asset_id ?? splitAssetKey(selectedAsset).assetId}
                          </button>
                        }
                      />
                      <HoverCardContent side="bottom" align="start" className="sbx-m2a-card">
                        <HoverCardArrow />
                        <div className="sbx-m2a-card-head">
                          <span className="sbx-m2a-card-title">
                            {dossier?.asset_type ?? splitAssetKey(selectedAsset).assetType}:
                            {dossier?.asset_id ?? splitAssetKey(selectedAsset).assetId}
                          </span>
                          {driftBadge && (
                            <span className={`sbx-badge ${driftBadge.cls}`}>
                              {driftBadge.label}
                            </span>
                          )}
                        </div>
                        <div className="sbx-m2a-kv-grid">
                          <div className="sbx-m2a-kv">
                            <span className="sbx-m2a-kv-k">Resolved Target</span>
                            <span className="sbx-m2a-kv-v">
                              {dossier?.resolved_target ?? selectedAsset}
                            </span>
                          </div>
                          <div className="sbx-m2a-kv">
                            <span className="sbx-m2a-kv-k">Environment / Region</span>
                            <span className="sbx-m2a-kv-v">
                              {[dossier?.asset?.environment, dossier?.asset?.region]
                                .filter(Boolean)
                                .join(' · ') || '—'}
                            </span>
                          </div>
                          <div className="sbx-m2a-kv">
                            <span className="sbx-m2a-kv-k">Host</span>
                            <span className="sbx-m2a-kv-v">{dossier?.asset?.host || '—'}</span>
                          </div>
                          <div className="sbx-m2a-kv">
                            <span className="sbx-m2a-kv-k">Last Seen</span>
                            <span className="sbx-m2a-kv-v">
                              {dossier?.asset?.last_seen_ts
                                ? formatRelativeAge(dossier.asset.last_seen_ts)
                                : '—'}
                            </span>
                          </div>
                        </div>
                      </HoverCardContent>
                    </HoverCard>
                    {driftBadge && (
                      <span className={`sbx-badge ${driftBadge.cls}`}>{driftBadge.label}</span>
                    )}
                  </div>
                  <Tooltip content="Close asset inspector">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      aria-label="Close inspector"
                      onClick={clearSelection}
                    >
                      <IconClose size={12} />
                    </button>
                  </Tooltip>
                </div>

                {dossierLoading && !dossier ? (
                  <DossierSkeleton />
                ) : !dossier ? (
                  <div className="sbx-panel-body sbx-dossier-body" style={{ color: 'var(--text-muted)' }}>
                    No telemetry or posture records found for {selectedAsset}.
                  </div>
                ) : (
                  <div className="sbx-panel-body sbx-dossier-body">
                    {/* Asset Identity & Cross-View Pivots */}
                    <div
                      style={{
                        display: 'flex',
                        flexWrap: 'wrap',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        minWidth: 0,
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          gap: 6,
                          flexWrap: 'wrap',
                          alignItems: 'center',
                          minWidth: 0,
                        }}
                      >
                        <span className="sbx-badge sbx-badge-low">
                          {dossier.asset_type.toUpperCase()}
                        </span>
                        {dossier.resolved_target && (
                          <span
                            className="mono sbx-wrap-anywhere"
                            style={{ fontSize: 11, color: 'var(--accent-cyan)' }}
                          >
                            Mapped to {dossier.resolved_target}
                          </span>
                        )}
                        {dossier.asset?.environment && (
                          <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                            {dossier.asset.environment}
                          </span>
                        )}
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <Tooltip content="Inspect service traces waterfall">
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() => onJumpToTracesByService(dossierServiceScope, 'waterfall')}
                          >
                            <IconTraces size={11} /> Traces
                          </button>
                        </Tooltip>
                        <Tooltip content="Query asset logs in Explorer">
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() => onPivotExplorer(dossierLogsSiql)}
                          >
                            <IconExplorer size={11} /> Logs
                          </button>
                        </Tooltip>
                        <Tooltip content="View all open posture scan findings">
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() => onJumpToScans({ tab: 'findings' })}
                          >
                            <IconScans size={11} /> Scans
                          </button>
                        </Tooltip>
                      </div>
                    </div>

                    {/* Dossier Sub-View Tabs (Roving Focus; "All" default keeps all slices visible) */}
                    {(() => {
                      const overviewCardsBlock = (
                        <div
                          className="sbx-inspector-card-grid"
                          data-testid="asset-inspector-cards"
                        >
                          <InspectorCard
                            id="runtime-telemetry"
                            label="Runtime Telemetry"
                            badge={
                              <span className="sbx-badge sbx-badge-low mono tabular">
                                {formatCompactCount(Number(dossier.red?.calls ?? 0))} req
                              </span>
                            }
                            hoverContent={
                              <>
                                <div className="sbx-m2a-card-head">
                                  <span className="sbx-m2a-card-title">RED &amp; WAF Telemetry</span>
                                </div>
                                <div className="sbx-m2a-card-sub">
                                  Request rate, error percentage, tail latency percentiles, and edge
                                  WAF block volume over the selected window.
                                </div>
                              </>
                            }
                            summary={
                              <span className="mono tabular">
                                Err {Number(dossier.red?.error_rate ?? 0).toFixed(1)}% · p95{' '}
                                {Number(dossier.red?.p95_ms ?? 0).toFixed(0)}ms
                                {Number(dossier.waf?.blocked_count ?? 0) > 0
                                  ? ` · WAF ${formatCompactCount(Number(dossier.waf?.blocked_count ?? 0))} blk`
                                  : ''}
                              </span>
                            }
                            expandedContent={
                              <dl className="sbx-m2a-kv-grid">
                                <div className="sbx-m2a-kv">
                                  <dt className="sbx-m2a-kv-k">Requests</dt>
                                  <dd className="sbx-m2a-kv-v tabular">
                                    {formatCompactCount(Number(dossier.red?.calls ?? 0))}
                                  </dd>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <dt className="sbx-m2a-kv-k">Errors</dt>
                                  <dd className="sbx-m2a-kv-v tabular">
                                    {formatCompactCount(Number(dossier.red?.errors ?? 0))} (
                                    {Number(dossier.red?.error_rate ?? 0).toFixed(1)}%)
                                  </dd>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <dt className="sbx-m2a-kv-k">Latency (p95 / p99)</dt>
                                  <dd className="sbx-m2a-kv-v tabular">
                                    {Number(dossier.red?.p95_ms ?? 0).toFixed(1)}ms /{' '}
                                    {Number(dossier.red?.p99_ms ?? 0).toFixed(1)}ms
                                  </dd>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <dt className="sbx-m2a-kv-k">WAF (Blocked / Allowed)</dt>
                                  <dd className="sbx-m2a-kv-v tabular">
                                    {formatCompactCount(Number(dossier.waf?.blocked_count ?? 0))} /{' '}
                                    {formatCompactCount(Number(dossier.waf?.allowed_count ?? 0))}
                                  </dd>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <dt className="sbx-m2a-kv-k">Containers</dt>
                                  <dd className="sbx-m2a-kv-v tabular">
                                    {(dossier.containers ?? []).length}
                                  </dd>
                                </div>
                              </dl>
                            }
                          />

                          <InspectorCard
                            id="image-integrity"
                            label="Image & Integrity"
                            badge={
                              <span className="sbx-badge sbx-badge-low mono tabular">
                                {dossier.drift?.active_containers ?? (dossier.containers ?? []).length}{' '}
                                {(dossier.drift?.active_containers ?? (dossier.containers ?? []).length) === 1
                                  ? 'ctr'
                                  : 'ctrs'}
                              </span>
                            }
                            hoverContent={
                              <>
                                <div className="sbx-m2a-card-head">
                                  <span className="sbx-m2a-card-title">Digest Drift Verification</span>
                                </div>
                                <div className="sbx-m2a-card-sub">
                                  Verifies live container SHA-256 digests against the latest CI image
                                  scan to detect unverified or drifted deployments.
                                </div>
                              </>
                            }
                            summary={
                              <span className="mono">
                                {dossier.drift?.reason
                                  ? `${shortDigest(dossier.drift.running_digest) || 'no digest'} · ${dossier.drift.reason}`
                                  : shortDigest(dossier.drift?.running_digest || dossier.asset?.image_digest) ||
                                    'No container image digest observed.'}
                              </span>
                            }
                            expandedContent={
                              <dl className="sbx-m2a-kv-grid">
                                <div className="sbx-m2a-kv">
                                  <dt className="sbx-m2a-kv-k">Running Digest</dt>
                                  <dd className="sbx-m2a-kv-v">
                                    {dossier.drift?.running_digest || dossier.asset?.image_digest || '—'}
                                  </dd>
                                </div>
                                {dossier.drift?.expected_digest && (
                                  <div className="sbx-m2a-kv">
                                    <dt className="sbx-m2a-kv-k">Expected Digest</dt>
                                    <dd className="sbx-m2a-kv-v" style={{ color: 'var(--sev-ok)' }}>
                                      {dossier.drift.expected_digest}
                                    </dd>
                                  </div>
                                )}
                                {dossier.asset?.commit_sha && (
                                  <div className="sbx-m2a-kv">
                                    <dt className="sbx-m2a-kv-k">Commit SHA</dt>
                                    <dd className="sbx-m2a-kv-v">{dossier.asset.commit_sha}</dd>
                                  </div>
                                )}
                                {dossier.drift?.reason && (
                                  <div className="sbx-m2a-kv">
                                    <dt className="sbx-m2a-kv-k">Verification Status</dt>
                                    <dd className="sbx-m2a-kv-v" style={{ color: 'var(--text-secondary)' }}>
                                      {dossier.drift.reason}
                                    </dd>
                                  </div>
                                )}
                              </dl>
                            }
                          />

                          {dossier.toxic && (dossier.toxic.factors ?? []).length > 0 && (
                            <InspectorCard
                              id="toxic-risk"
                              label="Toxic Risk Score"
                              badge={
                                <span
                                  className={`sbx-badge ${sevBadgeClass(dossier.toxic.severity)} tabular`}
                                >
                                  {dossier.toxic.score}/100
                                </span>
                              }
                              hoverContent={
                                <>
                                  <div className="sbx-m2a-card-head">
                                    <span className="sbx-m2a-card-title">Toxic Score Drivers</span>
                                    <span
                                      className={`sbx-badge ${sevBadgeClass(dossier.toxic.severity)} tabular`}
                                    >
                                      {dossier.toxic.score}/100
                                    </span>
                                  </div>
                                  <div className="sbx-m2a-factor-list">
                                    {(dossier.toxic.factors ?? []).map((f) => (
                                      <div key={`hc-${f.kind}-${f.label}`} className="sbx-m2a-factor-item">
                                        <span>{f.label}</span>
                                        <span className="mono tabular">+{f.points} pts</span>
                                      </div>
                                    ))}
                                  </div>
                                </>
                              }
                              summary={
                                <span>
                                  {(dossier.toxic.factors ?? [])
                                    .map((f) => `${f.label} +${f.points}`)
                                    .join(' · ')}
                                </span>
                              }
                              expandedContent={
                                <div className="sbx-m2a-factor-list">
                                  {(dossier.toxic.factors ?? []).map((f) => (
                                    <div key={`det-${f.kind}-${f.label}`} className="sbx-m2a-factor-item">
                                      <div>
                                        <div style={{ fontWeight: 500, color: 'var(--text-primary)' }}>
                                          {f.label}
                                        </div>
                                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                          {f.detail ?? f.kind}
                                        </div>
                                      </div>
                                      <span
                                        className={`sbx-badge ${
                                          f.points >= 20 ? 'sbx-badge-critical' : 'sbx-badge-high'
                                        } tabular`}
                                      >
                                        +{f.points}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              }
                            />
                          )}

                          <InspectorCard
                            id="asset-context"
                            label="Identity & Mappings"
                            badge={
                              <span className="sbx-badge sbx-badge-low mono tabular">
                                {(dossier.mappings ?? []).length} linked
                              </span>
                            }
                            hoverContent={
                              <>
                                <div className="sbx-m2a-card-head">
                                  <span className="sbx-m2a-card-title">Asset Correlation Keys</span>
                                </div>
                                <div className="sbx-m2a-card-sub">
                                  Links repositories, WAF hosts, DAST targets, cloud ARNs, and DB
                                  hosts to this runtime entity.
                                </div>
                              </>
                            }
                            summary={
                              <span className="mono">
                                {dossier.asset_type}:{dossier.asset_id}
                                {(dossier.mappings ?? []).length > 0
                                  ? ` · ${(dossier.mappings ?? [])
                                      .map((m) => `${m.match_kind} ${m.pattern}`)
                                      .join(', ')}`
                                  : ''}
                              </span>
                            }
                            expandedContent={
                              <dl className="sbx-m2a-kv-grid">
                                <div className="sbx-m2a-kv">
                                  <dt className="sbx-m2a-kv-k">Asset</dt>
                                  <dd className="sbx-m2a-kv-v">
                                    {dossier.asset_type}:{dossier.asset_id}
                                  </dd>
                                </div>
                                {dossier.resolved_target && (
                                  <div className="sbx-m2a-kv">
                                    <dt className="sbx-m2a-kv-k">Resolved Target</dt>
                                    <dd className="sbx-m2a-kv-v">{dossier.resolved_target}</dd>
                                  </div>
                                )}
                                {dossier.asset?.region && (
                                  <div className="sbx-m2a-kv">
                                    <dt className="sbx-m2a-kv-k">Region</dt>
                                    <dd className="sbx-m2a-kv-v">{dossier.asset.region}</dd>
                                  </div>
                                )}
                                {(dossier.mappings ?? []).length > 0 ? (
                                  (dossier.mappings ?? []).map((m) => (
                                    <div key={m.id} className="sbx-m2a-kv">
                                      <dt className="sbx-m2a-kv-k">{m.match_kind}</dt>
                                      <dd className="sbx-m2a-kv-v">{m.pattern}</dd>
                                    </div>
                                  ))
                                ) : (
                                  <div className="sbx-m2a-kv">
                                    <dt className="sbx-m2a-kv-k">Mappings</dt>
                                    <dd className="sbx-m2a-kv-v" style={{ color: 'var(--text-muted)' }}>
                                      None linked
                                    </dd>
                                  </div>
                                )}
                              </dl>
                            }
                          />
                        </div>
                      );

                      const findingsBlock = (
                        <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
                        <div className="sbx-dossier-section-title">
                          Findings ({(dossier.findings ?? []).length})
                        </div>
                        {(dossier.findings ?? []).length === 0 ? (
                          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                            No open findings linked to this asset.
                          </div>
                        ) : (
                          <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
                            {(dossier.findings ?? []).slice(0, findingsLimit).map((f, idx) => (
                              <FindingLocCard
                                key={f.id}
                                finding={f}
                                defaultExpanded={idx < 2}
                                onOpenScans={() =>
                                  onJumpToScans({
                                    tab: 'findings',
                                    category: f.category,
                                    scanner: f.scanner,
                                  })
                                }
                              />
                            ))}
                            {(dossier.findings ?? []).length > findingsLimit && (
                              <div className="sbx-dossier-findings-more">
                                <span
                                  className="mono tabular"
                                  style={{ fontSize: 11, color: 'var(--text-muted)' }}
                                >
                                  Showing {Math.min(findingsLimit, (dossier.findings ?? []).length)} of{' '}
                                  {(dossier.findings ?? []).length} findings
                                </span>
                                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() => setFindingsLimit((n) => n + 25)}
                                  >
                                    Show{' '}
                                    {Math.min(25, (dossier.findings ?? []).length - findingsLimit)} more
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={() => onJumpToScans({ tab: 'findings' })}
                                  >
                                    <IconScans size={11} /> View in Scans
                                  </button>
                                </div>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                      );

                      const runtimeBlock =
                        (dossier.observed_egress ?? []).length > 0 ||
                        (dossier.observed_tls_issuers ?? []).length > 0 ? (
                          <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
                          <div
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              flexWrap: 'wrap',
                              gap: 8,
                            }}
                          >
                            <div className="sbx-dossier-section-title">
                              Runtime Egress &amp; TLS Issuers
                            </div>
                            {anomalousBaselineItems.length > 0 && (
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                disabled={isDemo || mutating}
                                aria-label={`Trust All Anomalies (${anomalousBaselineItems.length}) — for ${dossier.asset_id}`}
                                onClick={() =>
                                  setPendingConfirm({
                                    kind: 'trust_all_anomalies',
                                    assetLabel: dossier.asset_id,
                                    items: anomalousBaselineItems,
                                  })
                                }
                              >
                                Trust All Anomalies ({anomalousBaselineItems.length})
                              </button>
                            )}
                          </div>

                          {(dossier.observed_egress ?? []).map((eg, idx) => {
                            const scope = eg.scope_key || dossierServiceScope;
                            return (
                              <div
                                key={`eg-${scope}-${eg.host}-${idx}`}
                                className="sbx-dossier-baseline-row"
                              >
                                <div
                                  style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: 6,
                                    minWidth: 0,
                                    flexWrap: 'wrap',
                                  }}
                                >
                                  <HoverCard>
                                    <HoverCardTrigger
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-m2a-inline-trigger mono sbx-wrap-anywhere"
                                          style={{ fontSize: 11.5 }}
                                        >
                                          {eg.host}
                                        </button>
                                      }
                                    />
                                    <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                                      <HoverCardArrow />
                                      <div className="sbx-m2a-card-head">
                                        <span className="sbx-m2a-card-title">Observed Egress Destination</span>
                                        <span className="sbx-badge sbx-badge-low">{eg.state ?? 'observed'}</span>
                                      </div>
                                      <div className="sbx-m2a-kv-grid">
                                        <div className="sbx-m2a-kv">
                                          <span className="sbx-m2a-kv-k">Scope</span>
                                          <span className="sbx-m2a-kv-v">{scope}</span>
                                        </div>
                                        <div className="sbx-m2a-kv">
                                          <span className="sbx-m2a-kv-k">Hits</span>
                                          <span className="sbx-m2a-kv-v tabular">{eg.hit_count ?? 1}</span>
                                        </div>
                                        <div className="sbx-m2a-kv">
                                          <span className="sbx-m2a-kv-k">First Seen</span>
                                          <span className="sbx-m2a-kv-v">{formatRelativeAge(eg.first_seen_ts)}</span>
                                        </div>
                                        <div className="sbx-m2a-kv">
                                          <span className="sbx-m2a-kv-k">Last Seen</span>
                                          <span className="sbx-m2a-kv-v">{formatRelativeAge(eg.last_seen_ts)}</span>
                                        </div>
                                      </div>
                                    </HoverCardContent>
                                  </HoverCard>
                                  {eg.scope_key && dossier.asset_type === 'egress' && (
                                    <span
                                      className="mono"
                                      style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                                    >
                                      from {eg.scope_key}
                                    </span>
                                  )}
                                  {eg.state === 'anomalous' && (
                                    <span className="sbx-badge sbx-badge-critical">Anomalous</span>
                                  )}
                                  {eg.state === 'trusted' && (
                                    <span className="sbx-badge sbx-badge-ok">TRUSTED</span>
                                  )}
                                </div>
                                {eg.state === 'anomalous' && (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    style={{ flexShrink: 0 }}
                                    disabled={isDemo || mutating}
                                    aria-label={`Trust in Baseline — ${eg.host}`}
                                    onClick={() =>
                                      void handleTrustBaseline(scope, 'egress_dest', eg.host)
                                    }
                                  >
                                    Trust in Baseline
                                  </button>
                                )}
                              </div>
                            );
                          })}

                          {(dossier.observed_tls_issuers ?? []).map((tls, idx) => {
                            const keyVal = `${tls.upstream_host}|${tls.issuer}`;
                            const scope = tls.scope_key || dossierServiceScope;
                            return (
                              <div
                                key={`tls-${scope}-${keyVal}-${idx}`}
                                className="sbx-dossier-baseline-row"
                              >
                                <div
                                  style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: 6,
                                    minWidth: 0,
                                    flexWrap: 'wrap',
                                  }}
                                >
                                  <span
                                    className="mono sbx-wrap-anywhere"
                                    style={{ fontSize: 11, color: 'var(--text-secondary)' }}
                                  >
                                    {tls.upstream_host}
                                  </span>
                                  <HoverCard>
                                    <HoverCardTrigger
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-m2a-inline-trigger mono sbx-wrap-anywhere"
                                          style={{ fontSize: 11 }}
                                          aria-label={`TLS issuer ${tls.issuer} for ${tls.upstream_host}`}
                                        >
                                          {tls.issuer}
                                        </button>
                                      }
                                    />
                                    <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                                      <HoverCardArrow />
                                      <div className="sbx-m2a-card-head">
                                        <span className="sbx-m2a-card-title">Observed TLS Certificate CA</span>
                                        <span className="sbx-badge sbx-badge-low">{tls.state ?? 'observed'}</span>
                                      </div>
                                      <div className="sbx-m2a-kv-grid">
                                        <div className="sbx-m2a-kv">
                                          <span className="sbx-m2a-kv-k">Upstream</span>
                                          <span className="sbx-m2a-kv-v">{tls.upstream_host}</span>
                                        </div>
                                        <div className="sbx-m2a-kv">
                                          <span className="sbx-m2a-kv-k">Hits</span>
                                          <span className="sbx-m2a-kv-v tabular">{tls.hit_count ?? 1}</span>
                                        </div>
                                        <div className="sbx-m2a-kv">
                                          <span className="sbx-m2a-kv-k">First Seen</span>
                                          <span className="sbx-m2a-kv-v">{formatRelativeAge(tls.first_seen_ts)}</span>
                                        </div>
                                        <div className="sbx-m2a-kv">
                                          <span className="sbx-m2a-kv-k">Last Seen</span>
                                          <span className="sbx-m2a-kv-v">{formatRelativeAge(tls.last_seen_ts)}</span>
                                        </div>
                                      </div>
                                    </HoverCardContent>
                                  </HoverCard>
                                  {tls.scope_key && dossier.asset_type === 'egress' && (
                                    <span
                                      className="mono"
                                      style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                                    >
                                      ({tls.scope_key})
                                    </span>
                                  )}
                                  {tls.state === 'anomalous' && (
                                    <span className="sbx-badge sbx-badge-critical">Anomalous TLS CA</span>
                                  )}
                                  {tls.state === 'trusted' && (
                                    <span className="sbx-badge sbx-badge-ok">TRUSTED</span>
                                  )}
                                </div>
                                {tls.state === 'anomalous' && (
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    style={{ flexShrink: 0 }}
                                    disabled={isDemo || mutating}
                                    aria-label={`Trust in Baseline — ${tls.issuer} for ${tls.upstream_host}`}
                                    onClick={() =>
                                      void handleTrustBaseline(scope, 'tls_issuer', keyVal)
                                    }
                                  >
                                    Trust in Baseline
                                  </button>
                                )}
                              </div>
                            );
                          })}
                        </div>
                        ) : null;

                      const hasActivity =
                        (dossier.stories ?? []).length > 0 ||
                        (dossier.recent_signals ?? []).length > 0 ||
                        (dossier.recent_traces ?? []).length > 0;

                      const activityBlock = hasActivity ? (
                        <>
                          {(dossier.stories ?? []).length > 0 && (
                      <div
                        style={{ display: 'grid', gap: 6, minWidth: 0 }}
                        data-testid="dossier-linked-stories"
                      >
                        <div className="sbx-dossier-section-title">
                          Linked Attack Stories ({(dossier.stories ?? []).length})
                        </div>
                        {(dossier.stories ?? []).map((st) => (
                          <div key={st.id} className="sbx-dossier-baseline-row">
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flex: 1 }}>
                              <span className={`sbx-badge ${sevBadgeClass(st.severity)}`}>
                                {st.severity.toUpperCase()}
                              </span>
                              <HoverCard>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-link-btn sbx-cell-truncate-btn"
                                      style={{ fontSize: 11.5 }}
                                      onClick={() => selectStory(st.id)}
                                    >
                                      {st.title}
                                    </button>
                                  }
                                />
                                <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                                  <HoverCardArrow />
                                  <div className="sbx-m2a-card-head">
                                    <span className="sbx-m2a-card-title">{st.title}</span>
                                    <span className={`sbx-badge ${sevBadgeClass(st.severity)}`}>
                                      {st.severity.toUpperCase()}
                                    </span>
                                  </div>
                                  <div className="sbx-m2a-kv-grid">
                                    <div className="sbx-m2a-kv">
                                      <span className="sbx-m2a-kv-k">Actor</span>
                                      <span className="sbx-m2a-kv-v">{st.primary_actor || '—'}</span>
                                    </div>
                                    <div className="sbx-m2a-kv">
                                      <span className="sbx-m2a-kv-k">Status / Signals</span>
                                      <span className="sbx-m2a-kv-v">
                                        {st.status} · {st.signal_count} sig
                                      </span>
                                    </div>
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </div>
                            <span
                              className="mono tabular"
                              style={{ fontSize: 10.5, color: 'var(--text-muted)', flexShrink: 0 }}
                            >
                              {st.signal_count} sig
                            </span>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Recent Security Signals */}
                    {(dossier.recent_signals ?? []).length > 0 && (
                      <div
                        style={{ display: 'grid', gap: 6, minWidth: 0 }}
                        data-testid="dossier-recent-signals"
                      >
                        <div className="sbx-dossier-section-title">
                          Recent Signals ({(dossier.recent_signals ?? []).length})
                        </div>
                        {(dossier.recent_signals ?? []).slice(0, 5).map((sig) => (
                          <div key={sig.id} className="sbx-dossier-baseline-row">
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flex: 1 }}>
                              <span className={`sbx-badge ${sevBadgeClass(sig.severity)}`}>
                                {sig.severity.toUpperCase()}
                              </span>
                              <HoverCard>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-m2a-inline-trigger sbx-cell-truncate"
                                      style={{ fontSize: 11.5 }}
                                      onClick={() =>
                                        onJumpToSiem({
                                          tab: 'signals',
                                          filter: `rule_id == "${sig.rule_id}"`,
                                        })
                                      }
                                    >
                                      {sig.rule_title}
                                    </button>
                                  }
                                />
                                <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                                  <HoverCardArrow />
                                  <div className="sbx-m2a-card-head">
                                    <span className="sbx-m2a-card-title">{sig.rule_title}</span>
                                    <span className={`sbx-badge ${sevBadgeClass(sig.severity)}`}>
                                      {sig.severity.toUpperCase()}
                                    </span>
                                  </div>
                                  <div className="sbx-m2a-card-sub">{sig.summary}</div>
                                  <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                                    Rule {sig.rule_id} · {formatRelativeAge(sig.timestamp)}
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            </div>
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              style={{ flexShrink: 0 }}
                              onClick={() =>
                                onJumpToSiem({
                                  tab: 'signals',
                                  filter: `rule_id == "${sig.rule_id}"`,
                                })
                              }
                            >
                              SIEM
                            </button>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Recent Traces */}
                    {(dossier.recent_traces ?? []).length > 0 && (
                      <div style={{ display: 'grid', gap: 6, minWidth: 0 }}>
                        <div className="sbx-dossier-section-title">Recent Traces</div>
                        {(dossier.recent_traces ?? []).slice(0, 5).map((tr) => (
                          <div
                            key={`${tr.trace_id}-${tr.span_id}`}
                            className="sbx-dossier-baseline-row"
                          >
                            <HoverCard>
                              <HoverCardTrigger
                                render={
                                  <button
                                    type="button"
                                    className="sbx-link-btn mono sbx-cell-truncate-btn"
                                    style={{ fontSize: 11.5, textAlign: 'left', flex: 1 }}
                                    onClick={() => onJumpToTrace(tr.trace_id, tr.span_id)}
                                  >
                                    {tr.operation}
                                  </button>
                                }
                              />
                              <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                                <HoverCardArrow />
                                <div className="sbx-m2a-card-head">
                                  <span className="sbx-m2a-card-title">{tr.operation}</span>
                                  <span
                                    className={`sbx-badge ${
                                      tr.status_code === 'ERROR' ? 'sbx-badge-critical' : 'sbx-badge-ok'
                                    }`}
                                  >
                                    {tr.status_code}
                                  </span>
                                </div>
                                <div className="sbx-m2a-kv-grid">
                                  <div className="sbx-m2a-kv">
                                    <span className="sbx-m2a-kv-k">Trace ID</span>
                                    <span className="sbx-m2a-kv-v">{tr.trace_id}</span>
                                  </div>
                                  <div className="sbx-m2a-kv">
                                    <span className="sbx-m2a-kv-k">Duration</span>
                                    <span className="sbx-m2a-kv-v tabular">
                                      {tr.duration_ms.toFixed(1)}ms
                                    </span>
                                  </div>
                                </div>
                              </HoverCardContent>
                            </HoverCard>
                            <span
                              className={`mono tabular ${
                                tr.status_code === 'ERROR' ? 'sbx-text-critical' : ''
                              }`}
                              style={{ fontSize: 11, flexShrink: 0 }}
                            >
                              {tr.duration_ms.toFixed(1)}ms
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                        </>
                      ) : null;

                      return (
                        <Tabs<DossierTabId>
                          value={dossierTab}
                          onValueChange={(val) => {
                            if (!val) return;
                            setDossierTab(val);
                            recordAgentTelemetry({
                              kind: 'action',
                              name: 'posture.dossier_tab',
                              detail: { tab: val, asset: selectedAsset },
                            });
                          }}
                        >
                          <TabsList aria-label="Asset dossier sections" className="sbx-m2a-tabs-list">
                            <TabsTab value="all">Overview</TabsTab>
                            <TabsTab value="findings">
                              Findings ({(dossier.findings ?? []).length})
                            </TabsTab>
                            <TabsTab value="runtime">Runtime ({dossierRuntimeCount})</TabsTab>
                            <TabsTab value="activity">Activity ({dossierActivityCount})</TabsTab>
                            <TabsIndicator />
                          </TabsList>
                          <TabsPanel value="all" className="sbx-m2a-tabs-panel">
                            {dossierTab === 'all' && (
                              <>
                                {overviewCardsBlock}
                                {findingsBlock}
                                {runtimeBlock}
                                {activityBlock}
                              </>
                            )}
                          </TabsPanel>
                          <TabsPanel value="findings" className="sbx-m2a-tabs-panel">
                            {dossierTab === 'findings' && findingsBlock}
                          </TabsPanel>
                          <TabsPanel value="runtime" className="sbx-m2a-tabs-panel">
                            {dossierTab === 'runtime' &&
                              (runtimeBlock ?? (
                                <div className="sbx-m2a-empty-note">
                                  No runtime drift or anomaly baselines recorded for this asset.
                                </div>
                              ))}
                          </TabsPanel>
                          <TabsPanel value="activity" className="sbx-m2a-tabs-panel">
                            {dossierTab === 'activity' &&
                              (activityBlock ?? (
                                <div className="sbx-m2a-empty-note">
                                  No recent stories, signals, or traces recorded for this asset.
                                </div>
                              ))}
                          </TabsPanel>
                        </Tabs>
                      );
                    })()}
                  </div>
                )}
              </div>
            ) : selectedStoryId ? (
              <div data-testid="command-story-inspector" className="sbx-command-dossier">
                <div className="sbx-panel-header">
                  <span className="sbx-panel-title">Attack Story Kill Chain</span>
                  <Tooltip content="Close story inspector">
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      aria-label="Close story inspector"
                      onClick={clearSelection}
                    >
                      <IconClose size={12} />
                    </button>
                  </Tooltip>
                </div>

                {storyLoading && !activeStory ? (
                  <DossierSkeleton />
                ) : !activeStory ? (
                  <div className="sbx-panel-body sbx-dossier-body" style={{ color: 'var(--text-muted)' }}>
                    Attack story not found.
                  </div>
                ) : (
                  <div className="sbx-panel-body sbx-dossier-body">
                    <div style={{ display: 'grid', gap: 6, minWidth: 0 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span className={`sbx-badge ${sevBadgeClass(activeStory.severity)}`}>
                          {activeStory.severity.toUpperCase()}
                        </span>
                        <span className="sbx-badge sbx-badge-low">{activeStory.status}</span>
                        {activeStory.primary_actor && (
                          <Tooltip content={`Search logs for ${activeStory.primary_actor} in Explorer`}>
                            <button
                              type="button"
                              className="sbx-link-btn mono sbx-wrap-anywhere"
                              style={{ fontSize: 12 }}
                              onClick={() =>
                                onPivotExplorer(`logs | search "${activeStory.primary_actor}"`)
                              }
                            >
                              <IconExplorer size={11} /> {activeStory.primary_actor}
                            </button>
                          </Tooltip>
                        )}
                      </div>
                      <h2 className="sbx-wrap-anywhere" style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>
                        {activeStory.title.replace(/->/g, '›')}
                      </h2>
                    </div>

                    {/* Lifecycle Status & Promote-to-Case Controls */}
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                      {STORY_STATUS_OPTIONS.map((st) => (
                        <button
                          key={st.id}
                          type="button"
                          disabled={isDemo || mutating}
                          className={`sbx-btn sbx-btn-xs ${
                            activeStory.status === st.id ? 'sbx-btn-primary' : ''
                          }`}
                          onClick={() => void handleStoryStatus(activeStory.id, st.id)}
                        >
                          {st.label}
                        </button>
                      ))}
                      {activeStory.case_id ? (
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs sbx-btn-primary"
                          onClick={() =>
                            onJumpToSiem({ tab: 'cases', caseId: activeStory.case_id })
                          }
                        >
                          Open Case
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs sbx-btn-primary"
                          disabled={isDemo || mutating}
                          onClick={() => void handlePromoteStory(activeStory.id)}
                        >
                          Promote to Case
                        </button>
                      )}
                    </div>

                    {/* MITRE & Affected Services */}
                    <dl className="sbx-m2a-meta-rows">
                      {(activeStory.mitre_tactics ?? []).length > 0 && (
                        <div className="sbx-m2a-meta-row">
                          <dt className="sbx-m2a-meta-k">Tactics</dt>
                          <dd className="sbx-m2a-meta-v">
                            {(activeStory.mitre_tactics ?? []).map((tac) => (
                              <HoverCard key={tac}>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-badge sbx-badge-high mono"
                                      onClick={() => onJumpToSiem({ tab: 'mitre' })}
                                    >
                                      {tac}
                                    </button>
                                  }
                                />
                                <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                                  <HoverCardArrow />
                                  <div className="sbx-m2a-card-head">
                                    <span className="sbx-m2a-card-title">MITRE ATT&amp;CK Tactic</span>
                                    <span className="sbx-badge sbx-badge-high mono">{tac}</span>
                                  </div>
                                  <div className="sbx-m2a-card-sub">
                                    Observed stage in kill-chain correlation. Open in the SIEM
                                    ATT&amp;CK Matrix for full coverage.
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            ))}
                          </dd>
                        </div>
                      )}
                      {(activeStory.mitre_techniques ?? []).length > 0 && (
                        <div className="sbx-m2a-meta-row">
                          <dt className="sbx-m2a-meta-k">Techniques</dt>
                          <dd className="sbx-m2a-meta-v">
                            {(activeStory.mitre_techniques ?? []).map((tech) => (
                              <HoverCard key={tech}>
                                <HoverCardTrigger
                                  render={
                                    <button
                                      type="button"
                                      className="sbx-badge sbx-badge-low mono"
                                      onClick={() => onJumpToSiem({ tab: 'mitre', technique: tech })}
                                    >
                                      {tech}
                                    </button>
                                  }
                                />
                                <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                                  <HoverCardArrow />
                                  <div className="sbx-m2a-card-head">
                                    <span className="sbx-m2a-card-title">Technique {tech}</span>
                                  </div>
                                  <div className="sbx-m2a-card-sub">
                                    Open {tech} detection rules and active signals in SIEM.
                                  </div>
                                </HoverCardContent>
                              </HoverCard>
                            ))}
                          </dd>
                        </div>
                      )}
                      {(activeStory.affected_services ?? []).length > 0 && (
                        <div className="sbx-m2a-meta-row">
                          <dt className="sbx-m2a-meta-k">Services</dt>
                          <dd className="sbx-m2a-meta-v">
                            {(activeStory.affected_services ?? []).map((svc) => (
                              <button
                                key={svc}
                                type="button"
                                className="sbx-m2a-info-chip"
                                onClick={() => selectAsset(`service:${svc}`)}
                              >
                                {svc}
                              </button>
                            ))}
                          </dd>
                        </div>
                      )}
                    </dl>

                    {/* Chronological Kill-Chain Timeline (@ui-sdk/react/timeline) */}
                    <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
                      <div className="sbx-dossier-section-title">
                        Kill-Chain Timeline ({(activeStory.timeline ?? []).length})
                      </div>
                      <Timeline
                        aria-label="Attack story kill-chain timeline"
                        orientation="vertical"
                      >
                        {(activeStory.timeline ?? []).map((ev, idx) => {
                          const iso = Number.isFinite(ev.timestamp)
                            ? new Date(Math.floor(ev.timestamp / 1e6)).toISOString()
                            : undefined;
                          return (
                            <TimelineItem
                              key={`${ev.timestamp}-${idx}`}
                              value={`${ev.timestamp}-${idx}`}
                              status="complete"
                            >
                              <TimelineMarker />
                              <TimelineConnector />
                              <TimelineTime dateTime={iso}>
                                <div className="sbx-m2a-timeline-step-head">
                                  <span className="sbx-badge sbx-badge-low mono">
                                    {ev.kind.toUpperCase()}
                                  </span>
                                  <span>{formatNsTimestamp(ev.timestamp)}</span>
                                </div>
                              </TimelineTime>
                              <TimelineTitle className="sbx-wrap-anywhere">{ev.label}</TimelineTitle>
                              <TimelineDescription>
                                {ev.detail && (
                                  <div
                                    className="mono sbx-wrap-anywhere"
                                    style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 2 }}
                                  >
                                    {ev.detail}
                                  </div>
                                )}
                                {ev.file_path && (
                                  <button
                                    type="button"
                                    className="sbx-link-btn mono sbx-wrap-anywhere"
                                    style={{ fontSize: 11, marginTop: 4 }}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onJumpToScans({ tab: 'findings' });
                                    }}
                                  >
                                    <IconScans size={10} /> {ev.file_path}
                                    {ev.start_line ? `:${ev.start_line}` : ''}
                                  </button>
                                )}
                                <div className="sbx-m2a-timeline-actions">
                                  {ev.trace_id && (
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        onJumpToTrace(ev.trace_id!, ev.span_id);
                                      }}
                                    >
                                      Open Trace
                                    </button>
                                  )}
                                  {ev.service && (
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        selectAsset(`service:${ev.service}`);
                                      }}
                                    >
                                      {ev.finding_id
                                        ? `Inspect LoC (${ev.service})`
                                        : `Inspect ${ev.service}`}
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      if (ev.trace_id) {
                                        onPivotExplorer(
                                          `logs | where trace_id == "${ev.trace_id}" | sort by timestamp asc | limit 200`
                                        );
                                      } else if (ev.service) {
                                        onPivotExplorer(
                                          `logs | where service == "${ev.service}" | sort by timestamp desc | limit 200`
                                        );
                                      } else if (ev.entity) {
                                        const rawEnt = ev.entity.replace(/^ip:|^user:/, '');
                                        onPivotExplorer(
                                          `logs | search "${rawEnt}" | sort by timestamp desc | limit 200`
                                        );
                                      } else {
                                        onPivotExplorer(`stories | where id == "${activeStory.id}"`);
                                      }
                                    }}
                                  >
                                    Explorer
                                  </button>
                                </div>
                              </TimelineDescription>
                            </TimelineItem>
                          );
                        })}
                      </Timeline>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="sbx-command-dossier" data-testid="asset-inspector-overview">
                <div className="sbx-panel-header">
                  <span className="sbx-panel-title">Asset Inspector</span>
                </div>
                <div className="sbx-panel-body sbx-dossier-body">
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                    Select a map node or attack story to inspect findings, drift, egress, and traces.
                  </div>
                  <div
                    className="sbx-inspector-card-grid"
                    data-testid="asset-inspector-cards"
                  >
                    <InspectorCard
                      id="lead-story"
                      label="Lead Attack Story"
                      badge={
                        stories[0] ? (
                          <span className={`sbx-badge ${sevBadgeClass(stories[0].severity)}`}>
                            {stories[0].severity.toUpperCase()}
                          </span>
                        ) : hasRuntimeTelemetry ? (
                          <span className="sbx-badge sbx-badge-ok">CLEAR</span>
                        ) : (
                          <span className="sbx-badge sbx-badge-low">UNKNOWN</span>
                        )
                      }
                      hoverContent={
                        stories[0] ? (
                          <>
                            <div className="sbx-m2a-card-head">
                              <span className="sbx-m2a-card-title">{stories[0].title}</span>
                            </div>
                            <div className="sbx-m2a-card-sub">
                              Actor {stories[0].primary_actor || 'unknown'} ·{' '}
                              {stories[0].signal_count} signals ·{' '}
                              {(stories[0].affected_services ?? []).join(', ') || 'no services'}
                            </div>
                          </>
                        ) : undefined
                      }
                      summary={
                        stories[0]
                          ? stories[0].title
                          : hasRuntimeTelemetry
                            ? 'No active multi-stage attacks detected in this window.'
                            : 'No runtime telemetry yet. Send logs or traces from this service to detect attacks.'
                      }
                      expandedContent={
                        stories[0] ? (
                          <dl className="sbx-m2a-kv-grid">
                            <div className="sbx-m2a-kv" style={{ gridColumn: '1 / -1' }}>
                              <dt className="sbx-m2a-kv-k">Story</dt>
                              <dd className="sbx-m2a-kv-v">{stories[0].title}</dd>
                            </div>
                            <div className="sbx-m2a-kv">
                              <dt className="sbx-m2a-kv-k">Primary Actor</dt>
                              <dd className="sbx-m2a-kv-v">
                                {stories[0].primary_actor || 'unknown'}
                              </dd>
                            </div>
                            <div className="sbx-m2a-kv">
                              <dt className="sbx-m2a-kv-k">Signals</dt>
                              <dd className="sbx-m2a-kv-v tabular">{stories[0].signal_count}</dd>
                            </div>
                            {(stories[0].affected_services ?? []).length > 0 && (
                              <div className="sbx-m2a-kv" style={{ gridColumn: '1 / -1' }}>
                                <dt className="sbx-m2a-kv-k">Affected Services</dt>
                                <dd className="sbx-m2a-kv-v">
                                  {stories[0].affected_services.join(', ')}
                                </dd>
                              </div>
                            )}
                          </dl>
                        ) : (
                          <span>
                            {hasRuntimeTelemetry
                              ? 'No active multi-stage attacks detected in this window.'
                              : 'No runtime telemetry yet. Send logs or traces from this service to detect attacks.'}
                          </span>
                        )
                      }
                      actionLabel={stories[0] ? 'Open story' : undefined}
                      onAction={stories[0] ? () => selectStory(stories[0].id) : undefined}
                    />

                    <InspectorCard
                      id="top-toxic"
                      label="Top Toxic Service"
                      badge={
                        toxicList[0] ? (
                          <span
                            className={`sbx-badge ${sevBadgeClass(toxicList[0].severity)} tabular`}
                          >
                            {toxicList[0].score}/100
                          </span>
                        ) : hasRuntimeTelemetry ? (
                          <span className="sbx-badge sbx-badge-ok">LOW</span>
                        ) : (
                          <span className="sbx-badge sbx-badge-low">UNKNOWN</span>
                        )
                      }
                      hoverContent={
                        toxicList[0] ? (
                          <>
                            <div className="sbx-m2a-card-head">
                              <span className="sbx-m2a-card-title">{toxicList[0].service}</span>
                              <span className="sbx-badge sbx-badge-critical tabular">
                                {toxicList[0].score}/100
                              </span>
                            </div>
                            <div className="sbx-m2a-factor-list">
                              {(toxicList[0].factors ?? []).map((f) => (
                                <div key={f.label} className="sbx-m2a-factor-item">
                                  <span>{f.label}</span>
                                  <span className="mono tabular">+{f.points}</span>
                                </div>
                              ))}
                            </div>
                          </>
                        ) : undefined
                      }
                      summary={
                        toxicList[0] ? (
                          <span className="mono">
                            {toxicList[0].service}:{' '}
                            {(toxicList[0].factors ?? [])
                              .map((f) => `${f.label} +${f.points}`)
                              .join(' · ')}
                          </span>
                        ) : (
                          'No services currently exceed the toxic risk threshold.'
                        )
                      }
                      expandedContent={
                        toxicList[0] ? (
                          <div style={{ display: 'grid', gap: 4 }}>
                            <div className="mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                              {toxicList[0].service} ({toxicList[0].environment || 'prod'})
                            </div>
                            <div style={{ fontSize: 11.5 }}>
                              {(toxicList[0].factors ?? [])
                                .map((f) => `${f.label} (+${f.points})`)
                                .join(' · ')}
                            </div>
                            <div className="mono" style={{ fontSize: 11 }}>
                              Open findings: {toxicList[0].open_findings} ({toxicList[0].critical_findings}{' '}
                              critical) · Drift: {toxicList[0].drift_status}
                            </div>
                          </div>
                        ) : (
                          <span>No services currently exceed the toxic risk threshold.</span>
                        )
                      }
                      actionLabel={toxicList[0] ? 'Inspect service' : undefined}
                      onAction={
                        toxicList[0]
                          ? () => selectAsset(`service:${toxicList[0].service}`)
                          : undefined
                      }
                    />

                    <InspectorCard
                      id="integrity-summary"
                      label="Runtime Integrity"
                      badge={
                        (summary?.drifted_services ?? 0) > 0 ? (
                          <span className="sbx-badge sbx-badge-critical tabular">
                            {summary?.drifted_services} DRIFT
                          </span>
                        ) : (
                          <span className="sbx-badge sbx-badge-ok">VERIFIED</span>
                        )
                      }
                      summary={
                        <span className="mono tabular">
                          {summary?.verified_services ?? 0} verified ·{' '}
                          {summary?.drifted_services ?? 0} drifted ·{' '}
                          {summary?.unscanned_services ?? 0} unscanned ·{' '}
                          {summary?.anomalies_24h ?? 0} anomalies
                        </span>
                      }
                      expandedContent={
                        <div className="mono tabular" style={{ display: 'grid', gap: 4 }}>
                          <div>Verified digests: {summary?.verified_services ?? 0}</div>
                          <div>Drifted services: {summary?.drifted_services ?? 0}</div>
                          <div>Unscanned workloads: {summary?.unscanned_services ?? 0}</div>
                          <div>Behavioral anomalies (egress / TLS): {summary?.anomalies_24h ?? 0}</div>
                        </div>
                      }
                    />

                    <InspectorCard
                      id="pillar-exposure"
                      label="7-Pillar Coverage"
                      badge={
                        (summary?.posture?.waf_blocks ?? 0) > 0 ? (
                          <span className="sbx-badge sbx-badge-high mono tabular">
                            {formatCompactCount(summary?.posture?.waf_blocks ?? 0)} WAF blk
                          </span>
                        ) : (
                          <span className="sbx-badge sbx-badge-low">7 PILLARS</span>
                        )
                      }
                      summary={
                        <span className="mono">
                          {activePillarsSummary.length > 0
                            ? activePillarsSummary.join(' · ')
                            : 'Zero open scan findings across all 7 security pillars.'}
                        </span>
                      }
                      expandedContent={
                        <div className="mono tabular" style={{ display: 'grid', gap: 3 }}>
                          {POSTURE_PILLARS.map((p) => (
                            <div
                              key={p.key}
                              style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}
                            >
                              <span>{p.label}</span>
                              <span>{formatCompactCount(summary?.posture?.[p.key] ?? 0)}</span>
                            </div>
                          ))}
                        </div>
                      }
                      actionLabel="Open scans"
                      onAction={() => onJumpToScans({ tab: 'findings' })}
                    />
                  </div>
                </div>
              </div>
            )}
          </div>
        </ResizablePanel>
      </Resizable>

      {/* Band 3: Live Attack Stories & Toxic Combinations Tables */}
      <div className="sbx-two-col sbx-two-col-dense">
        {/* Attack Stories Table */}
        <div
          className={`sbx-panel ${focus === 'stories' ? 'sbx-panel-focused' : ''}`}
          data-testid="command-stories-panel"
        >
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">Live Attack Stories</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              {storySelection.selected.length > 0 && (
                <>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs sbx-btn-primary"
                    onClick={() => {
                      const quoted = storySelection.selected
                        .map((id) => `"${escapeSiqlString(id)}"`)
                        .join(', ');
                      onPivotExplorer(`stories | where id in (${quoted})`);
                    }}
                  >
                    Query {storySelection.selected.length} Selected
                  </button>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => storySelection.setSelected([])}
                  >
                    Clear
                  </button>
                </>
              )}
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                onClick={() =>
                  onPivotExplorer('stories | sort by last_seen_ts desc | limit 100')
                }
              >
                Query SiQL
              </button>
            </div>
          </div>
          <div className="sbx-table-wrap sbx-table-scroll-sm">
            <table className="sbx-table sbx-table-compact sbx-command-table">
              <colgroup>
                <col style={{ width: 44 }} />
                <col style={{ width: 78 }} />
                <col />
                <col style={{ width: 118 }} />
                <col style={{ width: 58 }} />
                <col style={{ width: 64 }} />
              </colgroup>
              <thead>
                <tr>
                  <th className="sbx-m2a-select-cell">
                    <input
                      type="checkbox"
                      className="sbx-checkbox"
                      aria-label="Select all attack stories"
                      checked={stories.length > 0 && storySelection.selected.length === stories.length}
                      onChange={() => storySelection.toggleAll()}
                    />
                  </th>
                  <th>Severity</th>
                  <th>Story</th>
                  <th>Actor</th>
                  <th style={{ textAlign: 'right' }}>Signals</th>
                  <th style={{ textAlign: 'right' }}>Age</th>
                </tr>
              </thead>
              <tbody>
                {sitrep === null && sitrepLoading ? (
                  <TableSkeleton columns={6} rows={4} />
                ) : stories.length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
                      style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}
                    >
                      No active attack stories in this window.
                    </td>
                  </tr>
                ) : (
                  stories.map((st, idx) => {
                    const isChecked = storySelection.isSelected(st.id);
                    const rowItemProps = storiesRoving.getItemProps<HTMLButtonElement>(st.id, {
                      preferred: selectedStoryId === st.id,
                      props: {
                        onClick: () => {
                          storiesRoving.remember(st.id);
                          selectStory(st.id);
                        },
                      },
                    });
                    return (
                      <tr
                        key={st.id}
                        className={selectedStoryId === st.id ? 'selected' : ''}
                        data-selected={isChecked ? 'true' : undefined}
                      >
                        <td className="sbx-m2a-select-cell">
                          <input
                            type="checkbox"
                            className="sbx-checkbox"
                            aria-label={`Select story ${st.title}`}
                            checked={isChecked}
                            onChange={(e) => {
                              e.stopPropagation();
                              storySelection.toggle(st.id);
                            }}
                          />
                        </td>
                        <td>
                          <span className={`sbx-badge ${sevBadgeClass(st.severity)}`}>
                            {st.severity.toUpperCase()}
                          </span>
                        </td>
                        <td className="sbx-cell-truncate">
                          <HoverCard>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  className="sbx-link-btn sbx-cell-truncate-btn"
                                  style={{ fontSize: 12 }}
                                  {...rowItemProps}
                                >
                                  {st.title}
                                </button>
                              }
                            />
                            <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                              <HoverCardArrow />
                              <div className="sbx-m2a-card-head">
                                <span className="sbx-m2a-card-title">{st.title}</span>
                                <span className={`sbx-badge ${sevBadgeClass(st.severity)}`}>
                                  {st.severity.toUpperCase()}
                                </span>
                              </div>
                              <div className="sbx-m2a-kv-grid">
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Primary Actor</span>
                                  <span className="sbx-m2a-kv-v">{st.primary_actor || '—'}</span>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Affected Services</span>
                                  <span className="sbx-m2a-kv-v">
                                    {(st.affected_services ?? []).join(', ') || '—'}
                                  </span>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">MITRE Tactics</span>
                                  <span className="sbx-m2a-kv-v">
                                    {(st.mitre_tactics ?? []).join(', ') || '—'}
                                  </span>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Timeline Steps</span>
                                  <span className="sbx-m2a-kv-v tabular">
                                    {(st.timeline ?? []).length} events
                                  </span>
                                </div>
                              </div>
                            </HoverCardContent>
                          </HoverCard>
                        </td>
                        <td className="mono sbx-cell-truncate" style={{ fontSize: 12 }}>
                          <HoverCard>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  className="sbx-m2a-inline-trigger sbx-cell-truncate"
                                  style={{ width: '100%' }}
                                  aria-label={`Actor details for ${st.primary_actor || st.affected_services[0] || st.title} (story ${idx + 1})`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    if (st.primary_actor) {
                                      onPivotExplorer(`logs | search "${st.primary_actor}"`);
                                    } else if (st.affected_services[0]) {
                                      selectAsset(`service:${st.affected_services[0]}`);
                                    }
                                  }}
                                >
                                  {st.primary_actor || (st.affected_services[0] ?? '—')}
                                </button>
                              }
                            />
                            <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                              <HoverCardArrow />
                              <div className="sbx-m2a-card-head">
                                <span className="sbx-m2a-card-title">
                                  {st.primary_actor || (st.affected_services[0] ?? 'Unknown actor')}
                                </span>
                              </div>
                              <div className="sbx-m2a-card-sub">
                                First seen {formatRelativeAge(st.first_seen_ts)} · Last seen{' '}
                                {formatRelativeAge(st.last_seen_ts)}
                              </div>
                              {st.primary_actor && (
                                <div className="sbx-m2a-card-actions">
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs sbx-btn-primary"
                                    onClick={() =>
                                      onPivotExplorer(`logs | search "${st.primary_actor}"`)
                                    }
                                  >
                                    <IconExplorer size={11} /> Query in Explorer
                                  </button>
                                </div>
                              )}
                            </HoverCardContent>
                          </HoverCard>
                        </td>
                        <td className="mono tabular" style={{ textAlign: 'right' }}>
                          <Popover>
                            <PopoverTrigger
                              type="button"
                              stopPropagation
                              className="sbx-m2a-info-chip"
                              aria-label={`Inspect ${st.signal_count} signals for story ${st.id}`}
                            >
                              {st.signal_count}
                            </PopoverTrigger>
                            <PopoverContent side="left" align="center" stopPropagation className="sbx-m2a-card">
                              <PopoverArrow />
                              <div className="sbx-m2a-card-head">
                                <PopoverTitle>Correlated Signals ({st.signal_count})</PopoverTitle>
                                <PopoverClose aria-label="Close signal summary">Close</PopoverClose>
                              </div>
                              <div className="sbx-m2a-kv-grid">
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Techniques</span>
                                  <span className="sbx-m2a-kv-v">
                                    {(st.mitre_techniques ?? []).join(', ') || '—'}
                                  </span>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Traces / Findings</span>
                                  <span className="sbx-m2a-kv-v tabular">
                                    {(st.trace_ids ?? []).length} tr · {(st.finding_ids ?? []).length} fnd
                                  </span>
                                </div>
                              </div>
                              <div className="sbx-m2a-card-actions">
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs sbx-btn-primary"
                                  onClick={() => selectStory(st.id)}
                                >
                                  Open Kill Chain
                                </button>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  onClick={() =>
                                    onPivotExplorer(`stories | where id == "${st.id}"`)
                                  }
                                >
                                  Explorer
                                </button>
                              </div>
                            </PopoverContent>
                          </Popover>
                        </td>
                        <td
                          className="mono"
                          style={{ fontSize: 11, color: 'var(--text-muted)', textAlign: 'right' }}
                        >
                          {formatRelativeAge(st.last_seen_ts)}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Toxic Combinations Table */}
        <div
          className={`sbx-panel ${focus === 'toxic' ? 'sbx-panel-focused' : ''}`}
          data-testid="command-toxic-panel"
        >
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">Toxic Combinations</span>
            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              2-hop Code-to-Runtime Risk
            </span>
          </div>
          <div className="sbx-table-wrap sbx-table-scroll-sm">
            <table className="sbx-table sbx-table-compact sbx-command-table">
              <colgroup>
                <col style={{ width: 146 }} />
                <col style={{ width: 68 }} />
                <col style={{ width: 92 }} />
                <col />
              </colgroup>
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Score</th>
                  <th>Integrity</th>
                  <th>Factors</th>
                </tr>
              </thead>
              <tbody>
                {sitrep === null && sitrepLoading ? (
                  <TableSkeleton columns={4} rows={4} />
                ) : toxicList.length === 0 ? (
                  <tr>
                    <td
                      colSpan={4}
                      style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}
                    >
                      No services exceed the toxic risk threshold.
                    </td>
                  </tr>
                ) : (
                  toxicList.map((tc) => {
                    const db = driftBadgeProps(tc.drift_status);
                    const factorsText = (tc.factors ?? [])
                      .slice(0, 3)
                      .map((f) => `${f.label} +${f.points}`)
                      .join(' · ');
                    const toxicRowProps = toxicRoving.getItemProps<HTMLButtonElement>(tc.service, {
                      preferred: selectedAsset === `service:${tc.service}`,
                      props: {
                        onClick: () => {
                          toxicRoving.remember(tc.service);
                          selectAsset(`service:${tc.service}`);
                        },
                      },
                    });
                    return (
                      <tr
                        key={tc.service}
                        className={selectedAsset === `service:${tc.service}` ? 'selected' : ''}
                      >
                        <td className="sbx-cell-truncate">
                          <HoverCard>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  className="sbx-link-btn mono sbx-cell-truncate-btn"
                                  aria-label={`${tc.service} — Toxic combination service`}
                                  {...toxicRowProps}
                                >
                                  {tc.service}
                                </button>
                              }
                            />
                            <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                              <HoverCardArrow />
                              <div className="sbx-m2a-card-head">
                                <span className="sbx-m2a-card-title">{tc.service}</span>
                                <span className={`sbx-badge ${sevBadgeClass(tc.severity)} tabular`}>
                                  {tc.score}/100
                                </span>
                              </div>
                              <div className="sbx-m2a-kv-grid">
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Exposure</span>
                                  <span className="sbx-m2a-kv-v">
                                    {tc.internet_facing ? 'Internet-facing' : 'Internal'}
                                  </span>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Open Findings</span>
                                  <span className="sbx-m2a-kv-v tabular">
                                    {tc.open_findings} ({tc.critical_findings} crit)
                                  </span>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Stories / Anom</span>
                                  <span className="sbx-m2a-kv-v tabular">
                                    {tc.active_stories} stories · {tc.anomaly_count} anom
                                  </span>
                                </div>
                                <div className="sbx-m2a-kv">
                                  <span className="sbx-m2a-kv-k">Datastores</span>
                                  <span className="sbx-m2a-kv-v">
                                    {(tc.datastores ?? []).length > 0 ? (
                                      <span style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                        {(tc.datastores ?? []).map((ds) => (
                                          <button
                                            key={ds}
                                            type="button"
                                            className="sbx-m2a-info-chip"
                                            onClick={() => selectAsset(`datastore:${ds}`)}
                                          >
                                            {ds}
                                          </button>
                                        ))}
                                      </span>
                                    ) : (
                                      '—'
                                    )}
                                  </span>
                                </div>
                              </div>
                            </HoverCardContent>
                          </HoverCard>
                        </td>
                        <td>
                          <span className={`sbx-badge ${sevBadgeClass(tc.severity)} tabular`}>
                            {tc.score}/100
                          </span>
                        </td>
                        <td>
                          {db ? (
                            <span className={`sbx-badge ${db.cls}`}>{db.label}</span>
                          ) : (
                            <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>unknown</span>
                          )}
                        </td>
                        <td
                          className="sbx-cell-truncate"
                          style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}
                        >
                          <HoverCard>
                            <HoverCardTrigger
                              render={
                                <button
                                  type="button"
                                  className="sbx-m2a-inline-trigger sbx-cell-truncate"
                                  style={{ width: '100%' }}
                                  aria-label={`${factorsText ? `${factorsText} — ` : ''}Inspect toxic scoring factors for ${tc.service}`}
                                >
                                  {factorsText}
                                </button>
                              }
                            />
                            <HoverCardContent side="top" align="end" className="sbx-m2a-card">
                              <HoverCardArrow />
                              <div className="sbx-m2a-card-head">
                                <span className="sbx-m2a-card-title">
                                  {tc.service} Risk Breakdown
                                </span>
                                <span className={`sbx-badge ${sevBadgeClass(tc.severity)} tabular`}>
                                  {tc.score}/100
                                </span>
                              </div>
                              <div className="sbx-m2a-factor-list">
                                {(tc.factors ?? []).map((f) => (
                                  <div key={`${tc.service}-${f.kind}-${f.label}`} className="sbx-m2a-factor-item">
                                    <div>
                                      <div style={{ fontWeight: 500 }}>{f.label}</div>
                                      {f.detail && (
                                        <div style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                                          {f.detail}
                                        </div>
                                      )}
                                    </div>
                                    <span className="mono tabular" style={{ color: 'var(--sev-critical-text)' }}>
                                      +{f.points}
                                    </span>
                                  </div>
                                ))}
                              </div>
                              <div className="sbx-m2a-card-actions">
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs sbx-btn-primary"
                                  onClick={() => selectAsset(`service:${tc.service}`)}
                                >
                                  Inspect Service
                                </button>
                              </div>
                            </HoverCardContent>
                          </HoverCard>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Baseline Trust & Destructive Action Confirmation AlertDialog (Agent Bridge Guarded) */}
      <AlertDialog
        open={Boolean(pendingConfirm)}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) setPendingConfirm(null);
        }}
      >
        <AlertDialogBackdrop />
        <AlertDialogContent>
          <AlertDialogTitle>
            {pendingConfirm?.kind === 'trust_all_anomalies'
              ? `Trust ${pendingConfirm.items.length} anomalous baselines?`
              : 'Delete asset mapping?'}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {pendingConfirm?.kind === 'trust_all_anomalies' ? (
              <>
                This marks all {pendingConfirm.items.length} anomalous runtime egress destinations and
                TLS issuers on <strong>{pendingConfirm.assetLabel}</strong> as trusted baseline
                entries and suppresses future anomaly alerts for them.
              </>
            ) : pendingConfirm?.kind === 'delete_mapping' ? (
              <>
                Remove mapping pattern <span className="mono">{pendingConfirm.pattern}</span>? Code
                and WAF telemetry will no longer correlate automatically via this rule.
              </>
            ) : null}
          </AlertDialogDescription>
          <div>
            <AlertDialogClose value="cancel">Cancel</AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              data-agent-confirm={
                pendingConfirm?.kind === 'trust_all_anomalies'
                  ? 'Trust all anomalous runtime baselines for this asset'
                  : 'Delete asset mapping rule'
              }
              onClick={() => {
                if (pendingConfirm) {
                  const action = pendingConfirm;
                  setPendingConfirm(null);
                  void executeConfirmedBaselineAction(action);
                }
              }}
            >
              Confirm
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>

      {/* Explicit Asset Mappings Modal */}
      <Modal
        open={mappingsOpen}
        onClose={() => setMappingsOpen(false)}
        ariaLabel="Asset Mappings"
        width="min(680px, 95vw)"
      >
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">Asset Mappings</span>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Close Asset Mappings"
            onClick={() => setMappingsOpen(false)}
          >
            <IconClose size={12} />
          </button>
        </div>
        <div className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
          {isDemo && (
            <div className="sbx-readonly-notice">
              Read-only demo mode: sign in with an operator or admin account to edit mappings.
            </div>
          )}

          <div className="sbx-table-wrap sbx-table-scroll-sm">
            <table className="sbx-table sbx-table-compact sbx-command-table">
              <colgroup>
                <col style={{ width: 124 }} />
                <col />
                <col style={{ width: 168 }} />
                <col style={{ width: 72 }} />
              </colgroup>
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Pattern</th>
                  <th>Target</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {mappingsLoading ? (
                  <TableSkeleton columns={4} rows={3} />
                ) : (mappings ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={4} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>
                      No explicit asset mappings configured.
                    </td>
                  </tr>
                ) : (
                  (mappings ?? []).map((m) => (
                    <tr key={m.id}>
                      <td className="mono sbx-cell-truncate" style={{ fontSize: 11 }}>
                        {m.match_kind}
                      </td>
                      <td className="mono sbx-cell-truncate" style={{ fontSize: 11.5 }}>
                        <HoverCard>
                          <HoverCardTrigger
                            render={
                              <button
                                type="button"
                                className="sbx-m2a-inline-trigger sbx-cell-truncate"
                                style={{ width: '100%' }}
                                aria-label={`Mapping pattern ${m.pattern}`}
                              >
                                {m.pattern}
                              </button>
                            }
                          />
                          <HoverCardContent side="top" align="start" className="sbx-m2a-card">
                            <HoverCardArrow />
                            <div className="sbx-m2a-card-head">
                              <span className="sbx-m2a-card-title">{m.match_kind}</span>
                            </div>
                            <dl className="sbx-m2a-kv-grid">
                              <div className="sbx-m2a-kv">
                                <dt className="sbx-m2a-kv-k">Pattern</dt>
                                <dd className="sbx-m2a-kv-v">{m.pattern}</dd>
                              </div>
                              <div className="sbx-m2a-kv">
                                <dt className="sbx-m2a-kv-k">Target Asset</dt>
                                <dd className="sbx-m2a-kv-v">
                                  {m.target_asset_type}:{m.target_asset_id}
                                </dd>
                              </div>
                            </dl>
                          </HoverCardContent>
                        </HoverCard>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        <ExpandableSegment align="right">
                          {m.target_asset_type}:{m.target_asset_id}
                        </ExpandableSegment>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          disabled={isDemo || mutating}
                          aria-label={`Delete mapping ${m.pattern}`}
                          onClick={() => void handleDeleteMapping(m.id)}
                        >
                          <IconTrash size={11} /> Delete
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <form
            onSubmit={(e) => void handleCreateMapping(e)}
            className="sbx-settings-grid-2"
            style={{
              borderTop: '1px solid var(--border-hairline)',
              paddingTop: 12,
            }}
          >
            <label style={{ display: 'grid', gap: 4 }}>
              <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Match Kind</span>
              <Select
                ariaLabel="Match Kind"
                value={newMatchKind}
                disabled={isDemo}
                options={MAPPING_KIND_OPTIONS}
                onChange={(v) => setNewMatchKind(v as MappingKind)}
              />
            </label>
            <label style={{ display: 'grid', gap: 4 }}>
              <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Match Pattern</span>
              <input
                aria-label="Match Pattern"
                className="sbx-input mono"
                required
                disabled={isDemo}
                placeholder="acme/commerce-mono or arn:aws:rds:..."
                value={newPattern}
                onChange={(e) => setNewPattern(e.target.value)}
              />
            </label>
            <label style={{ display: 'grid', gap: 4 }}>
              <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                Target Asset Type
              </span>
              <Select
                ariaLabel="Target Asset Type"
                value={newTargetType}
                disabled={isDemo}
                options={[
                  { value: 'service', label: 'service' },
                  { value: 'datastore', label: 'datastore' },
                ]}
                onChange={(v) => setNewTargetType(v as 'service' | 'datastore')}
              />
            </label>
            <label style={{ display: 'grid', gap: 4 }}>
              <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Target Asset ID</span>
              <input
                aria-label="Target Asset ID"
                className="sbx-input mono"
                required
                disabled={isDemo}
                placeholder="checkout-api or orders-db"
                value={newTargetId}
                onChange={(e) => setNewTargetId(e.target.value)}
              />
            </label>
            <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button
                type="button"
                className="sbx-btn"
                onClick={() => setMappingsOpen(false)}
              >
                Close
              </button>
              <button
                type="submit"
                className="sbx-btn sbx-btn-primary"
                disabled={isDemo || mutating}
              >
                Add Mapping
              </button>
            </div>
          </form>
        </div>
      </Modal>
    </div>
  );
}
