import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  ChartSkeleton,
  Resizable,
  ResizableHandle,
  ResizablePanel,
  Select,
  TacticalGraph,
  toast,
} from '@siembox/ui/react';
import type { SiemboxApiClient } from '../api/client';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';
import { ViewHeader, resolveTimeRange, useTimeRange } from '../components/shared';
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
  ScansTabId,
  SiemTabId,
  StoryStatus,
  ToxicCombination,
} from '../types';
import { escapeSiqlString } from '../utils/format';
import { AssetInspector } from './posture/AssetInspector';
import { AssetMappingsModal } from './posture/AssetMappingsModal';
import { PostureSummaryStrip } from './posture/PostureSummaryStrip';
import { PostureTables } from './posture/PostureTables';
import { StoryInspector } from './posture/StoryInspector';
import {
  buildGraphNodeSiql,
  splitAssetKey,
  type DossierTabId,
  type PendingBaselineConfirm,
} from './posture/postureUtils';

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
  const timeCtx = useTimeRange();
  const prevCtxRangeRef = useRef(timeCtx.range);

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

  const [mappingsOpen, setMappingsOpen] = useState(false);
  const [mappings, setMappings] = useState<AssetMapping[] | null>(null);
  const [mappingsLoading, setMappingsLoading] = useState(false);
  const mappingsAbortRef = useRef<AbortController | null>(null);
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

  // Sync when global TimeRangeContext changes
  useEffect(() => {
    if (prevCtxRangeRef.current === timeCtx.range) return;
    prevCtxRangeRef.current = timeCtx.range;
    const mapped = resolveTimeRange(timeCtx.range).commandRange;
    setRange(mapped);
    onSyncRoute?.({ range: mapped, replace: true });
  }, [timeCtx.range, onSyncRoute]);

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

  useEffect(() => {
    return () => {
      mappingsAbortRef.current?.abort();
    };
  }, []);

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
        setError(err instanceof Error ? err.message : 'Failed to load posture summary.');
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

  const refreshAllInParallel = useCallback(
    (targetRange: CommandRange, assetKey: string | null) =>
      Promise.all([
        loadSitrep(targetRange),
        loadGraph(targetRange),
        ...(assetKey ? [loadDossier(assetKey, targetRange)] : []),
      ]),
    [loadSitrep, loadGraph, loadDossier]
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
        // Summary may still populate or story may not exist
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
    prevCtxRangeRef.current = r;
    timeCtx.setRange(r);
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

    const prevDossier = dossier;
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

    setMutating(true);
    try {
      await api.trustCommandBaseline({ scope_key: scopeKey, kind, value });
      toast.success('Baseline updated to trusted');
      recordAgentTelemetry({
        kind: 'action',
        name: 'posture.trust_baseline',
        detail: { scopeKey, kind, value },
      });
      void refreshAllInParallel(range, selectedAsset);
    } catch (err) {
      setDossier(prevDossier);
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

      const prevDossier = dossier;
      const egressValues = new Set(
        action.items.filter((i) => i.baselineKind === 'egress_dest').map((i) => i.value)
      );
      const tlsValues = new Set(
        action.items.filter((i) => i.baselineKind === 'tls_issuer').map((i) => i.value)
      );
      setDossier((prev) =>
        prev
          ? {
              ...prev,
              observed_egress: prev.observed_egress.map((eg) =>
                egressValues.has(eg.host) ? { ...eg, state: 'trusted' } : eg
              ),
              observed_tls_issuers: prev.observed_tls_issuers.map((tls) =>
                tlsValues.has(`${tls.upstream_host}|${tls.issuer}`)
                  ? { ...tls, state: 'trusted' }
                  : tls
              ),
            }
          : prev
      );

      setMutating(true);
      try {
        await Promise.all(
          action.items.map((item) =>
            api.trustCommandBaseline({
              scope_key: item.scopeKey,
              kind: item.baselineKind,
              value: item.value,
            })
          )
        );
        toast.success(`Trusted ${action.items.length} baseline entries`);
        recordAgentTelemetry({
          kind: 'action',
          name: 'posture.trust_all_anomalies',
          detail: { count: action.items.length, asset: action.assetLabel },
        });
        void refreshAllInParallel(range, selectedAsset);
      } catch (err) {
        setDossier(prevDossier);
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

    const prevFetchedStory = fetchedStory;
    const prevSitrep = sitrep;
    setFetchedStory((prev) => (prev && prev.id === storyId ? { ...prev, status } : prev));
    setSitrep((prev) =>
      prev
        ? {
            ...prev,
            stories: (prev.stories ?? []).map((s) => (s.id === storyId ? { ...s, status } : s)),
          }
        : prev
    );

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
      void refreshAllInParallel(range, selectedAsset);
    } catch (err) {
      setFetchedStory(prevFetchedStory);
      setSitrep(prevSitrep);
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

    const prevFetchedStory = fetchedStory;
    const prevSitrep = sitrep;
    const promoteStatus = (st: AttackStory): AttackStory =>
      st.status === 'open' ? { ...st, status: 'investigating' } : st;
    setFetchedStory((prev) => (prev && prev.id === storyId ? promoteStatus(prev) : prev));
    setSitrep((prev) =>
      prev
        ? {
            ...prev,
            stories: (prev.stories ?? []).map((s) => (s.id === storyId ? promoteStatus(s) : s)),
          }
        : prev
    );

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
      setFetchedStory(prevFetchedStory);
      setSitrep(prevSitrep);
      toast.error(err instanceof Error ? err.message : 'Failed to promote story.');
    } finally {
      setMutating(false);
    }
  };

  const openMappingsModal = async () => {
    mappingsAbortRef.current?.abort();
    const ctrl = new AbortController();
    mappingsAbortRef.current = ctrl;

    setMappingsOpen(true);
    setMappingsLoading(true);
    recordAgentTelemetry({
      kind: 'action',
      name: 'posture.open_mappings',
    });
    try {
      const res = await api.listCommandMappings({ signal: ctrl.signal });
      if (ctrl.signal.aborted) return;
      setMappings(res.mappings ?? []);
    } catch (err) {
      if (ctrl.signal.aborted) return;
      toast.error(err instanceof Error ? err.message : 'Failed to load asset mappings.');
      setMappings([]);
    } finally {
      if (!ctrl.signal.aborted) setMappingsLoading(false);
    }
  };

  const closeMappingsModal = () => {
    mappingsAbortRef.current?.abort();
    setMappingsOpen(false);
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
      void refreshAllInParallel(range, selectedAsset);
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
      void refreshAllInParallel(range, selectedAsset);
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

  const hasRuntimeTelemetry = Boolean(
    summary &&
      (summary.verified_services > 0 ||
        summary.drifted_services > 0 ||
        summary.unscanned_services > 0 ||
        summary.anomalies_24h > 0)
  );

  return (
    <div
      data-testid="command-center-root"
      style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}
    >
      <ViewHeader
        title="Posture"
        loading={sitrepLoading && graphLoading && sitrep === null && graph === null}
        refreshing={(sitrepLoading || graphLoading) && (sitrep !== null || graph !== null)}
        refreshingLabel="Syncing"
        onRefresh={() => {
          recordAgentTelemetry({
            kind: 'action',
            name: 'posture.refresh',
            detail: { range },
          });
          void refreshAllInParallel(range, selectedAsset);
        }}
        actions={
          <>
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
            <button type="button" className="sbx-btn" onClick={() => void openMappingsModal()}>
              Asset Mappings
            </button>
          </>
        }
      />

      {error && (
        <div className="sbx-toast" role="alert">
          {error}
        </div>
      )}

      <PostureSummaryStrip
        sitrep={sitrep}
        loading={sitrepLoading}
        hasRuntimeTelemetry={hasRuntimeTelemetry}
        onSelectStory={selectStory}
        onSelectAsset={selectAsset}
        onJumpToScans={onJumpToScans}
      />

      <Resizable
        autoSaveId="siembox:posture-split"
        orientation={isCompactSplit ? 'vertical' : 'horizontal'}
        className="sbx-command-split sbx-command-resizable"
      >
        <ResizablePanel id="posture-map" defaultSize={58} minSize={30}>
          <div className="sbx-panel sbx-command-map-panel">
            <div className="sbx-panel-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0, flexWrap: 'wrap' }}>
                <h2 className="sbx-panel-title">Service &amp; Threat Map</h2>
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

        <ResizablePanel id="posture-inspector" defaultSize={42} minSize={26}>
          <div className="sbx-panel sbx-command-dossier-panel">
            {selectedStoryId && !selectedAsset ? (
              <StoryInspector
                storyLoading={storyLoading}
                activeStory={activeStory}
                isDemo={isDemo}
                mutating={mutating}
                onClose={clearSelection}
                onUpdateStatus={(id, st) => void handleStoryStatus(id, st)}
                onPromoteStory={(id) => void handlePromoteStory(id)}
                onSelectAsset={selectAsset}
                onJumpToTrace={onJumpToTrace}
                onPivotExplorer={onPivotExplorer}
                onJumpToSiem={onJumpToSiem}
                onJumpToScans={onJumpToScans}
              />
            ) : (
              <AssetInspector
                dossierPanelRef={dossierPanelRef}
                selectedAsset={selectedAsset}
                dossier={dossier}
                dossierLoading={dossierLoading}
                dossierTab={dossierTab}
                onDossierTabChange={(val) => {
                  setDossierTab(val);
                  recordAgentTelemetry({
                    kind: 'action',
                    name: 'posture.dossier_tab',
                    detail: { tab: val, asset: selectedAsset },
                  });
                }}
                findingsLimit={findingsLimit}
                onShowMoreFindings={() => setFindingsLimit((n) => n + 25)}
                dossierServiceScope={dossierServiceScope}
                dossierLogsSiql={dossierLogsSiql}
                anomalousBaselineItems={anomalousBaselineItems}
                isDemo={isDemo}
                mutating={mutating}
                sitrepLoading={sitrepLoading}
                hasSitrep={sitrep !== null}
                stories={stories}
                toxicList={toxicList}
                onClearSelection={clearSelection}
                onSelectAsset={selectAsset}
                onSelectStory={selectStory}
                onTrustBaseline={(scope, kind, value) =>
                  void handleTrustBaseline(scope, kind, value)
                }
                onPendingConfirm={setPendingConfirm}
                onJumpToTrace={onJumpToTrace}
                onJumpToTracesByService={onJumpToTracesByService}
                onPivotExplorer={onPivotExplorer}
                onJumpToSiem={onJumpToSiem}
                onJumpToScans={onJumpToScans}
              />
            )}
          </div>
        </ResizablePanel>
      </Resizable>

      <PostureTables
        sitrepLoading={sitrepLoading}
        hasSitrep={sitrep !== null}
        stories={stories}
        toxicList={toxicList}
        focus={focus}
        selectedStoryId={selectedStoryId}
        selectedAsset={selectedAsset}
        onSelectStory={selectStory}
        onSelectAsset={selectAsset}
        onPivotExplorer={onPivotExplorer}
      />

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

      <AssetMappingsModal
        open={mappingsOpen}
        onClose={closeMappingsModal}
        isDemo={isDemo}
        mutating={mutating}
        mappings={mappings}
        mappingsLoading={mappingsLoading}
        newMatchKind={newMatchKind}
        onChangeMatchKind={setNewMatchKind}
        newPattern={newPattern}
        onChangePattern={setNewPattern}
        newTargetType={newTargetType}
        onChangeTargetType={setNewTargetType}
        newTargetId={newTargetId}
        onChangeTargetId={setNewTargetId}
        onCreateMapping={(e) => void handleCreateMapping(e)}
        onDeleteMapping={(id) => void handleDeleteMapping(id)}
      />
    </div>
  );
}
