import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import { highlightCode } from '../utils/highlight';
import { IconClose, IconRefresh } from '../components/Icons';
import { Modal } from '../components/Dialog';
import { Select } from '../components/Select';
import {
  ChartSkeleton,
  CommandSitrepSkeleton,
  DossierSkeleton,
  SectionSpinner,
  TableSkeleton,
} from '../components/Skeleton';
import { TacticalGraph } from '../components/TacticalGraph';
import { toast } from '../components/ToastHost';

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

const POSTURE_PILLARS: Array<{ key: string; label: string }> = [
  { key: 'sast', label: 'SAST' },
  { key: 'dast', label: 'DAST' },
  { key: 'sca', label: 'SCA' },
  { key: 'secret', label: 'Secret' },
  { key: 'iac', label: 'IaC' },
  { key: 'misconfig', label: 'Misconfig' },
  { key: 'container', label: 'Container' },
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

interface InspectorCardProps {
  id: string;
  label: string;
  badge?: React.ReactNode;
  summary: React.ReactNode;
  expandedContent: React.ReactNode;
  actionLabel?: string;
  onAction?: () => void;
}

/**
 * Equal-height Asset Inspector card:
 * - Default collapsed state clamps summary cleanly to 2 lines so sibling grid cells keep identical height.
 * - Expand / Collapse toggle (`aria-expanded`) reveals full wrapped details strictly within card bounds.
 */
function InspectorCard({
  id,
  label,
  badge,
  summary,
  expandedContent,
  actionLabel,
  onAction,
}: InspectorCardProps) {
  const [expanded, setExpanded] = useState(false);

  return (
    <div
      data-testid={`inspector-card-${id}`}
      className="sbx-inspector-card"
      data-expanded={expanded ? 'true' : 'false'}
    >
      <div className="sbx-inspector-card-head">
        <span className="sbx-inspector-card-label">{label}</span>
        {badge}
      </div>

      <div className={`sbx-inspector-card-body ${expanded ? 'is-expanded' : 'sbx-clamp-2'}`}>
        {expanded ? expandedContent : summary}
      </div>

      <div className="sbx-inspector-card-foot">
        <button
          type="button"
          className="sbx-inspector-expand-btn"
          aria-expanded={expanded}
          aria-label={`${expanded ? 'Collapse' : 'Expand'} ${label}`}
          onClick={() => setExpanded((prev) => !prev)}
        >
          {expanded ? 'Collapse' : 'Expand'}
        </button>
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
    </div>
  );
}

function FindingLocCard({
  finding,
  defaultExpanded,
}: {
  finding: ScanFinding;
  defaultExpanded: boolean;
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
    <div className="sbx-dossier-finding">
      <button
        type="button"
        className="sbx-dossier-finding-head"
        onClick={() => setExpanded((prev) => !prev)}
        aria-expanded={expanded}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flex: 1 }}>
          <span className={`sbx-badge ${sevBadgeClass(finding.severity)}`}>
            {finding.severity.toUpperCase()}
          </span>
          <span className="sbx-badge sbx-badge-low">{finding.category.toUpperCase()}</span>
          <span className="sbx-dossier-finding-title" title={finding.title}>
            {finding.title}
          </span>
        </div>
        <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)', flexShrink: 0 }}>
          {finding.scanner}
        </span>
      </button>

      {expanded && (
        <div className="sbx-dossier-finding-body">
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
        </div>
      )}
    </div>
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
  const [selectedStoryId, setSelectedStoryId] = useState<string | null>(initialStoryId ?? null);
  const [focus, setFocus] = useState<CommandFocus | undefined>(initialFocus);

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

  // Asset Mappings modal state
  const [mappingsOpen, setMappingsOpen] = useState(false);
  const [mappings, setMappings] = useState<AssetMapping[] | null>(null);
  const [mappingsLoading, setMappingsLoading] = useState(false);
  const [newMatchKind, setNewMatchKind] = useState<MappingKind>('repo');
  const [newPattern, setNewPattern] = useState('');
  const [newTargetType, setNewTargetType] = useState<'service' | 'datastore'>('service');
  const [newTargetId, setNewTargetId] = useState('');
  const [mutating, setMutating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setRange(initialRange ?? '24h');
  }, [initialRange]);

  useEffect(() => {
    setSelectedAsset(initialAsset ?? null);
  }, [initialAsset]);

  useEffect(() => {
    setSelectedStoryId(initialStoryId ?? null);
  }, [initialStoryId]);

  useEffect(() => {
    setFocus(initialFocus);
  }, [initialFocus]);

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
      onSyncRoute?.({ asset: assetKey, storyId: null, replace: false });
    },
    [onSyncRoute]
  );

  const selectStory = useCallback(
    (storyId: string) => {
      setSelectedAsset(null);
      setSelectedStoryId(storyId);
      onSyncRoute?.({ storyId, asset: null, replace: false });
    },
    [onSyncRoute]
  );

  const clearSelection = useCallback(() => {
    setSelectedAsset(null);
    setSelectedStoryId(null);
    onSyncRoute?.({ asset: null, storyId: null, replace: false });
  }, [onSyncRoute]);

  const handleRangeChange = (nextRange: string) => {
    const r = (nextRange === '1h' || nextRange === '7d' ? nextRange : '24h') as CommandRange;
    setRange(r);
    onSyncRoute?.({ range: r, replace: true });
  };

  const handleTrustBaseline = async (scopeKey: string, kind: string, value: string) => {
    if (isDemo) {
      toast.info('Read-only demo mode: sign in as analyst or admin to update baselines.');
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
      void loadGraph(range);
      void loadSitrep(range);
      if (selectedAsset) void loadDossier(selectedAsset, range);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to trust baseline.');
    } finally {
      setMutating(false);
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
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to promote story.');
    } finally {
      setMutating(false);
    }
  };

  const openMappingsModal = async () => {
    setMappingsOpen(true);
    setMappingsLoading(true);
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
    const esc = (v: string) => v.replace(/"/g, '\\"');
    if (dossier.asset_type === 'actor') {
      if (rawId.startsWith('ip:')) {
        return `logs | where attrs.src_ip == "${esc(rawId.slice(3))}" | sort by timestamp desc | limit 200`;
      }
      if (rawId.startsWith('user:')) {
        return `logs | where attrs.user.name == "${esc(rawId.slice(5))}" | sort by timestamp desc | limit 200`;
      }
      return `logs | search "${esc(rawId)}" | sort by timestamp desc | limit 200`;
    }
    if (dossier.asset_type === 'egress') {
      return `logs | search "${esc(rawId)}" | sort by timestamp desc | limit 200`;
    }
    if (dossier.asset_type === 'datastore') {
      const target = dossierServiceScope || rawId;
      return `logs | search "${esc(target)}" | sort by timestamp desc | limit 200`;
    }
    return `logs | where service == "${esc(dossierServiceScope)}" | sort by timestamp desc | limit 200`;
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

  return (
    <div
      data-testid="command-center-root"
      style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 }}
    >
      {/* Top Toolbar */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexWrap: 'wrap',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <h1 style={{ margin: 0, fontSize: 16, fontWeight: 600, letterSpacing: '-0.02em' }}>
            Posture
          </h1>
          {(sitrepLoading || graphLoading) && (sitrep !== null || graph !== null) && (
            <SectionSpinner label="Syncing" />
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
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
          <button
            type="button"
            className="sbx-btn"
            onClick={() => void openMappingsModal()}
          >
            Asset Mappings
          </button>
          <button
            type="button"
            className="sbx-btn"
            disabled={sitrepLoading || graphLoading}
            onClick={() => {
              void loadSitrep(range);
              void loadGraph(range);
              if (selectedAsset) void loadDossier(selectedAsset, range);
            }}
          >
            <IconRefresh size={13} /> Refresh
          </button>
        </div>
      </div>

      {error && <div className="sbx-toast">{error}</div>}

      {/* Band 1: Asymmetric 4-Cell Posture Strip */}
      {sitrep === null && sitrepLoading ? (
        <CommandSitrepSkeleton />
      ) : (
        <div className="sbx-posture-strip" data-testid="command-sitrep-strip">
          {/* Focal Cell 1: Active Attack Stories */}
          <div className="sbx-posture-primary">
            <div className="sbx-posture-label">Active Attack Stories</div>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 10 }}>
              <span className="sbx-posture-hero tabular" data-testid="command-stories-hero">
                {formatCompactCount(summary?.active_stories ?? stories.length)}
              </span>
              {stories[0] && (
                <button
                  type="button"
                  className="sbx-link-btn"
                  style={{ fontSize: 11.5 }}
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
              {(summary?.active_stories ?? 0) === 0 && (
                <span className="sbx-badge sbx-badge-ok">No active kill chains</span>
              )}
            </div>
          </div>

          {/* Cell 2: Toxic Combinations */}
          <div className="sbx-posture-cell">
            <div className="sbx-posture-label">Toxic Combinations</div>
            <div className="sbx-posture-value tabular">
              {formatCompactCount(summary?.toxic_count ?? toxicList.length)}
            </div>
            {summary?.top_toxic_service ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="sbx-link-btn mono"
                  style={{ fontSize: 11.5 }}
                  onClick={() => selectAsset(`service:${summary.top_toxic_service}`)}
                >
                  {summary.top_toxic_service}
                </button>
                <span className="sbx-badge sbx-badge-critical tabular">
                  {summary.top_toxic_score}/100
                </span>
              </div>
            ) : (
              <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                No high-risk paths detected
              </div>
            )}
          </div>

          {/* Cell 3: Runtime Integrity & Behavioral Anomalies */}
          <div className="sbx-posture-cell">
            <div className="sbx-posture-label">Runtime Integrity</div>
            {(summary?.drifted_services ?? 0) === 0 &&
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
            <div className="sbx-posture-label">
              7-Pillar Posture
              {(summary?.posture?.waf_blocks ?? 0) > 0 && (
                <span className="mono" style={{ marginLeft: 8, color: 'var(--sev-high)' }}>
                  WAF {formatCompactCount(summary?.posture?.waf_blocks ?? 0)} blk
                </span>
              )}
            </div>
            <div className="sbx-posture-pillars">
              {POSTURE_PILLARS.map((pillar) => {
                const count = summary?.posture?.[pillar.key] ?? 0;
                return (
                  <button
                    key={pillar.key}
                    type="button"
                    className={`sbx-pillar-chip tabular ${count > 0 ? 'has-findings' : ''}`}
                    onClick={() => onJumpToScans({ tab: 'findings', category: pillar.key })}
                  >
                    <span>{pillar.label}</span>
                    <span className="mono">{formatCompactCount(count)}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Band 2: Interactive Service & Threat Map + Pinned Asset Inspector */}
      <div className="sbx-command-split">
        <div className="sbx-panel" style={{ minWidth: 0 }}>
          <div className="sbx-panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
              <span className="sbx-panel-title">Service &amp; Threat Map</span>
              {graph && (
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  {(graph.nodes ?? []).length} assets · {(graph.edges ?? []).length} paths
                </span>
              )}
            </div>
          </div>
          <div className="sbx-panel-body">
            {graph === null && graphLoading ? (
              <ChartSkeleton height={360} variant="topology" />
            ) : (
              <TacticalGraph
                nodes={graph?.nodes ?? []}
                edges={graph?.edges ?? []}
                selectedNodeId={selectedGraphNodeId}
                onSelectNode={handleGraphSelect}
              />
            )}
          </div>
        </div>

        {/* Right Pane: Pinned Asset Inspector OR Attack Story Kill-Chain Inspector */}
        <div className="sbx-panel sbx-command-dossier-panel" style={{ minWidth: 0 }}>
          {selectedAsset ? (
            <div data-testid="command-tactical-dossier" className="sbx-command-dossier">
              <div className="sbx-panel-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                  <span
                    className="sbx-panel-title"
                    style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                    title={dossier?.asset_id ?? splitAssetKey(selectedAsset).assetId}
                  >
                    Asset Inspector · {dossier?.asset_id ?? splitAssetKey(selectedAsset).assetId}
                  </span>
                  {driftBadge && (
                    <span className={`sbx-badge ${driftBadge.cls}`}>{driftBadge.label}</span>
                  )}
                </div>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  aria-label="Close inspector"
                  onClick={clearSelection}
                >
                  <IconClose size={12} />
                </button>
              </div>

              {dossierLoading && !dossier ? (
                <DossierSkeleton />
              ) : !dossier ? (
                <div className="sbx-panel-body" style={{ color: 'var(--text-muted)' }}>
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
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => onJumpToTracesByService(dossierServiceScope, 'waterfall')}
                      >
                        Traces
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => onPivotExplorer(dossierLogsSiql)}
                      >
                        Logs
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => onJumpToScans({ tab: 'findings' })}
                      >
                        Scans
                      </button>
                    </div>
                  </div>

                  {/* Equal-Height Expandable Asset Metadata Cards */}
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
                        <div className="mono tabular" style={{ display: 'grid', gap: 4 }}>
                          <div>
                            Calls: {formatCompactCount(Number(dossier.red?.calls ?? 0))} · Errors:{' '}
                            {formatCompactCount(Number(dossier.red?.errors ?? 0))} (
                            {Number(dossier.red?.error_rate ?? 0).toFixed(1)}%)
                          </div>
                          <div>
                            Latency: p95 {Number(dossier.red?.p95_ms ?? 0).toFixed(1)}ms · p99{' '}
                            {Number(dossier.red?.p99_ms ?? 0).toFixed(1)}ms
                          </div>
                          <div>
                            WAF: {formatCompactCount(Number(dossier.waf?.blocked_count ?? 0))}{' '}
                            blocked / {formatCompactCount(Number(dossier.waf?.allowed_count ?? 0))}{' '}
                            allowed
                          </div>
                          <div>Containers: {(dossier.containers ?? []).length}</div>
                        </div>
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
                      summary={
                        <span className="mono">
                          {dossier.drift?.reason
                            ? `${shortDigest(dossier.drift.running_digest) || 'no digest'} — ${dossier.drift.reason}`
                            : shortDigest(dossier.drift?.running_digest || dossier.asset?.image_digest) ||
                              'No container image digest observed.'}
                        </span>
                      }
                      expandedContent={
                        <div className="mono" style={{ display: 'grid', gap: 4 }}>
                          <div>
                            Running: {dossier.drift?.running_digest || dossier.asset?.image_digest || 'none'}
                          </div>
                          {dossier.drift?.expected_digest && (
                            <div style={{ color: 'var(--sev-ok)' }}>
                              Expected: {dossier.drift.expected_digest}
                            </div>
                          )}
                          {dossier.asset?.commit_sha && (
                            <div>Commit: {dossier.asset.commit_sha}</div>
                          )}
                          {dossier.drift?.reason && (
                            <div style={{ color: 'var(--text-secondary)' }}>
                              {dossier.drift.reason}
                            </div>
                          )}
                        </div>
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
                        summary={
                          <span>
                            {(dossier.toxic.factors ?? [])
                              .map((f) => `${f.label} +${f.points}`)
                              .join(' · ')}
                          </span>
                        }
                        expandedContent={
                          <div style={{ display: 'grid', gap: 6 }}>
                            <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                              {(dossier.toxic.factors ?? []).map((f) => (
                                <span
                                  key={`${f.kind}-${f.label}`}
                                  className={`sbx-badge ${
                                    f.points >= 20 ? 'sbx-badge-critical' : 'sbx-badge-high'
                                  } tabular`}
                                  title={f.detail ?? f.label}
                                >
                                  {f.label} +{f.points}
                                </span>
                              ))}
                            </div>
                            {(dossier.toxic.factors ?? []).some((f) => f.detail) && (
                              <div style={{ display: 'grid', gap: 3, fontSize: 11 }}>
                                {(dossier.toxic.factors ?? [])
                                  .filter((f) => f.detail)
                                  .map((f) => (
                                    <div key={`det-${f.kind}-${f.label}`}>
                                      {f.label}: {f.detail}
                                    </div>
                                  ))}
                              </div>
                            )}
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
                      summary={
                        <span className="mono">
                          {dossier.asset_type}:{dossier.asset_id}
                          {(dossier.mappings ?? []).length > 0
                            ? ` · ${(dossier.mappings ?? [])
                                .map((m) => `${m.match_kind}:${m.pattern}`)
                                .join(', ')}`
                            : ''}
                        </span>
                      }
                      expandedContent={
                        <div className="mono" style={{ display: 'grid', gap: 4 }}>
                          <div>
                            Asset: {dossier.asset_type}:{dossier.asset_id}
                          </div>
                          {dossier.resolved_target && (
                            <div>Resolved target: {dossier.resolved_target}</div>
                          )}
                          {dossier.asset?.region && <div>Region: {dossier.asset.region}</div>}
                          {(dossier.mappings ?? []).length > 0 ? (
                            (dossier.mappings ?? []).map((m) => (
                              <div key={m.id}>
                                {m.match_kind}: {m.pattern}
                              </div>
                            ))
                          ) : (
                            <div style={{ color: 'var(--text-muted)' }}>
                              No explicit asset mappings linked.
                            </div>
                          )}
                        </div>
                      }
                    />
                  </div>

                  {/* Code-to-Runtime Findings (7 Pillars + LoC Viewer) */}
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
                        {(dossier.findings ?? []).map((f, idx) => (
                          <FindingLocCard
                            key={f.id}
                            finding={f}
                            defaultExpanded={
                              idx < 2 || Boolean(f.code_snippet || f.endpoint_url || f.resource_id)
                            }
                          />
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Runtime Context: Egress & TLS Issuers with 1-Click Trust in Baseline */}
                  {((dossier.observed_egress ?? []).length > 0 ||
                    (dossier.observed_tls_issuers ?? []).length > 0) && (
                    <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
                      <div className="sbx-dossier-section-title">Runtime Egress &amp; TLS Issuers</div>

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
                              <span className="mono sbx-wrap-anywhere" style={{ fontSize: 11.5 }}>
                                {eg.host}
                              </span>
                              {eg.scope_key && dossier.asset_type === 'egress' && (
                                <span
                                  className="mono"
                                  style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                                >
                                  from {eg.scope_key}
                                </span>
                              )}
                              {eg.state === 'anomalous' && (
                                <span className="sbx-badge sbx-badge-critical">NEW</span>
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
                                aria-label={`Trust ${eg.host} in baseline`}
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
                              <span className="mono sbx-wrap-anywhere" style={{ fontSize: 11 }}>
                                {tls.issuer}
                              </span>
                              {tls.scope_key && dossier.asset_type === 'egress' && (
                                <span
                                  className="mono"
                                  style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                                >
                                  ({tls.scope_key})
                                </span>
                              )}
                              {tls.state === 'anomalous' && (
                                <span className="sbx-badge sbx-badge-critical">NEW TLS CA</span>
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
                                aria-label={`Trust ${tls.issuer} for ${tls.upstream_host} in baseline`}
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
                  )}

                  {/* Linked Attack Stories */}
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
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                            <span className={`sbx-badge ${sevBadgeClass(st.severity)}`}>
                              {st.severity.toUpperCase()}
                            </span>
                            <button
                              type="button"
                              className="sbx-link-btn sbx-cell-truncate-btn"
                              style={{ fontSize: 11.5 }}
                              title={st.title}
                              onClick={() => selectStory(st.id)}
                            >
                              {st.title}
                            </button>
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
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                            <span className={`sbx-badge ${sevBadgeClass(sig.severity)}`}>
                              {sig.severity.toUpperCase()}
                            </span>
                            <span
                              className="sbx-cell-truncate"
                              style={{ fontSize: 11.5 }}
                              title={sig.rule_title}
                            >
                              {sig.rule_title}
                            </span>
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
                          <button
                            type="button"
                            className="sbx-link-btn mono sbx-cell-truncate-btn"
                            style={{ fontSize: 11.5, textAlign: 'left' }}
                            title={tr.operation}
                            onClick={() => onJumpToTrace(tr.trace_id, tr.span_id)}
                          >
                            {tr.operation}
                          </button>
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
                </div>
              )}
            </div>
          ) : selectedStoryId ? (
            <div data-testid="command-story-inspector" className="sbx-command-dossier">
              <div className="sbx-panel-header">
                <span className="sbx-panel-title">Attack Story Kill Chain</span>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  aria-label="Close story inspector"
                  onClick={clearSelection}
                >
                  <IconClose size={12} />
                </button>
              </div>

              {storyLoading && !activeStory ? (
                <DossierSkeleton />
              ) : !activeStory ? (
                <div className="sbx-panel-body" style={{ color: 'var(--text-muted)' }}>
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
                        <span
                          className="mono sbx-wrap-anywhere"
                          style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}
                        >
                          Actor {activeStory.primary_actor}
                        </span>
                      )}
                    </div>
                    <h3 className="sbx-wrap-anywhere" style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>
                      {activeStory.title}
                    </h3>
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
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                    {(activeStory.mitre_tactics ?? []).map((tac) => (
                      <span key={tac} className="sbx-badge sbx-badge-high mono">
                        {tac}
                      </span>
                    ))}
                    {(activeStory.mitre_techniques ?? []).map((tech) => (
                      <button
                        key={tech}
                        type="button"
                        className="sbx-badge sbx-badge-low mono"
                        onClick={() => onJumpToSiem({ tab: 'mitre', technique: tech })}
                      >
                        {tech}
                      </button>
                    ))}
                    {(activeStory.affected_services ?? []).map((svc) => (
                      <button
                        key={svc}
                        type="button"
                        className="sbx-btn sbx-btn-xs mono"
                        onClick={() => selectAsset(`service:${svc}`)}
                      >
                        {svc}
                      </button>
                    ))}
                  </div>

                  {/* Chronological Kill-Chain Timeline */}
                  <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
                    <div className="sbx-dossier-section-title">
                      Kill-Chain Timeline ({(activeStory.timeline ?? []).length})
                    </div>
                    <div className="sbx-timeline">
                      {(activeStory.timeline ?? []).map((ev, idx) => (
                        <div key={`${ev.timestamp}-${idx}`} className="sbx-timeline-step">
                          <div
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              gap: 8,
                              alignItems: 'center',
                            }}
                          >
                            <span className="sbx-badge sbx-badge-low mono">
                              {ev.kind.toUpperCase()}
                            </span>
                            <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                              {formatNsTimestamp(ev.timestamp)}
                            </span>
                          </div>
                          <div className="sbx-wrap-anywhere" style={{ fontSize: 12, fontWeight: 500, marginTop: 4 }}>
                            {ev.label}
                          </div>
                          {ev.detail && (
                            <div
                              className="mono sbx-wrap-anywhere"
                              style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 2 }}
                            >
                              {ev.detail}
                            </div>
                          )}
                          {ev.file_path && (
                            <div
                              className="mono sbx-wrap-anywhere"
                              style={{ fontSize: 10.5, color: 'var(--accent-cyan)', marginTop: 2 }}
                            >
                              {ev.file_path}
                              {ev.start_line ? `:${ev.start_line}` : ''}
                            </div>
                          )}
                          <div style={{ display: 'flex', gap: 6, marginTop: 6, flexWrap: 'wrap' }}>
                            {ev.trace_id && (
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => onJumpToTrace(ev.trace_id!, ev.span_id)}
                              >
                                Open Trace
                              </button>
                            )}
                            {ev.service && (
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => selectAsset(`service:${ev.service}`)}
                              >
                                {ev.finding_id
                                  ? `Inspect LoC (${ev.service})`
                                  : `Inspect ${ev.service}`}
                              </button>
                            )}
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              onClick={() => {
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
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="sbx-command-dossier" data-testid="asset-inspector-overview">
              <div className="sbx-panel-header">
                <span className="sbx-panel-title">Asset Inspector</span>
              </div>
              <div
                className="sbx-panel-body"
                style={{ display: 'grid', gap: 10, alignContent: 'start' }}
              >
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
                      ) : (
                        <span className="sbx-badge sbx-badge-ok">CLEAR</span>
                      )
                    }
                    summary={
                      stories[0]
                        ? stories[0].title
                        : 'No active multi-stage kill chains detected in this window.'
                    }
                    expandedContent={
                      stories[0] ? (
                        <div style={{ display: 'grid', gap: 4 }}>
                          <div style={{ fontWeight: 500, color: 'var(--text-primary)' }}>
                            {stories[0].title}
                          </div>
                          <div className="mono" style={{ fontSize: 11 }}>
                            Actor: {stories[0].primary_actor || 'unknown'} ·{' '}
                            {stories[0].signal_count} correlated signals
                          </div>
                          {(stories[0].affected_services ?? []).length > 0 && (
                            <div className="mono" style={{ fontSize: 11 }}>
                              Services: {stories[0].affected_services.join(', ')}
                            </div>
                          )}
                        </div>
                      ) : (
                        <span>No active multi-stage kill chains detected in this window.</span>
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
                      ) : (
                        <span className="sbx-badge sbx-badge-ok">LOW</span>
                      )
                    }
                    summary={
                      toxicList[0] ? (
                        <span className="mono">
                          {toxicList[0].service} —{' '}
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
      </div>

      {/* Band 3: Live Attack Stories & Toxic Combinations Tables */}
      <div className="sbx-two-col sbx-two-col-dense">
        {/* Attack Stories Table */}
        <div
          className={`sbx-panel ${focus === 'stories' ? 'sbx-panel-focused' : ''}`}
          data-testid="command-stories-panel"
        >
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">Live Attack Stories</span>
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
          <div className="sbx-table-wrap">
            <table className="sbx-table sbx-table-compact sbx-command-table">
              <colgroup>
                <col style={{ width: 78 }} />
                <col />
                <col style={{ width: 118 }} />
                <col style={{ width: 48 }} />
                <col style={{ width: 64 }} />
              </colgroup>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Story</th>
                  <th>Actor</th>
                  <th style={{ textAlign: 'right' }}>Sig</th>
                  <th style={{ textAlign: 'right' }}>Age</th>
                </tr>
              </thead>
              <tbody>
                {sitrep === null && sitrepLoading ? (
                  <TableSkeleton columns={5} rows={4} />
                ) : stories.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}
                    >
                      No active attack stories in this window.
                    </td>
                  </tr>
                ) : (
                  stories.map((st) => (
                    <tr key={st.id} className={selectedStoryId === st.id ? 'selected' : ''}>
                      <td>
                        <span className={`sbx-badge ${sevBadgeClass(st.severity)}`}>
                          {st.severity.toUpperCase()}
                        </span>
                      </td>
                      <td className="sbx-cell-truncate">
                        <button
                          type="button"
                          className="sbx-link-btn sbx-cell-truncate-btn"
                          title={st.title}
                          onClick={() => selectStory(st.id)}
                        >
                          {st.title}
                        </button>
                      </td>
                      <td
                        className="mono sbx-cell-truncate"
                        style={{ fontSize: 11.5 }}
                        title={st.primary_actor || (st.affected_services[0] ?? '')}
                      >
                        {st.primary_actor || (st.affected_services[0] ?? '—')}
                      </td>
                      <td className="mono tabular" style={{ textAlign: 'right' }}>
                        {st.signal_count}
                      </td>
                      <td
                        className="mono"
                        style={{ fontSize: 11, color: 'var(--text-muted)', textAlign: 'right' }}
                      >
                        {formatRelativeAge(st.last_seen_ts)}
                      </td>
                    </tr>
                  ))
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
          <div className="sbx-table-wrap">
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
                    return (
                      <tr
                        key={tc.service}
                        className={selectedAsset === `service:${tc.service}` ? 'selected' : ''}
                      >
                        <td className="sbx-cell-truncate">
                          <button
                            type="button"
                            className="sbx-link-btn mono sbx-cell-truncate-btn"
                            title={tc.service}
                            onClick={() => selectAsset(`service:${tc.service}`)}
                          >
                            {tc.service}
                          </button>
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
                          title={factorsText}
                        >
                          {factorsText}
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

          <div className="sbx-table-wrap" style={{ maxHeight: 220, overflowY: 'auto' }}>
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
                      <td
                        className="mono sbx-cell-truncate"
                        style={{ fontSize: 11 }}
                        title={m.match_kind}
                      >
                        {m.match_kind}
                      </td>
                      <td
                        className="mono sbx-cell-truncate"
                        style={{ fontSize: 11.5 }}
                        title={m.pattern}
                      >
                        {m.pattern}
                      </td>
                      <td
                        className="mono sbx-cell-truncate"
                        style={{ fontSize: 11.5 }}
                        title={`${m.target_asset_type}:${m.target_asset_id}`}
                      >
                        {m.target_asset_type}:{m.target_asset_id}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          disabled={isDemo || mutating}
                          aria-label={`Delete mapping ${m.pattern}`}
                          onClick={() => void handleDeleteMapping(m.id)}
                        >
                          Delete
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
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
              gap: 10,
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
