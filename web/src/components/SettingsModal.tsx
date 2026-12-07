import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import type { SiemboxApiClient } from '../api/client';
import type {
  APIKeyRecord,
  AgentPermissions,
  AlertWebhook,
  AuditLogEntry,
  AuditVerifyResult,
  CleanupResult,
  DiscoveryResult,
  Integration,
  Principal,
  RoleType,
  SelectedResource,
  SettingsResponse,
  SettingsSectionId,
  UserRecord,
  WebhookProvider,
} from '../types';
import { formatBytes } from '../utils/format';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
  type GuardAgentChangeDetails,
} from '../agent/consoleAgent';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  IconClose,
  IconSettings,
  Modal,
  toast,
  useRovingFocus,
  useVirtualList,
} from '@siembox/ui/react';
import { AlertsSection } from './settings/AlertsSection';
import { ReposSection } from './settings/ReposSection';
import { CloudSection } from './settings/CloudSection';
import { StorageSection } from './settings/StorageSection';
import { UsersSection } from './settings/UsersSection';
import { AgentsSection } from './settings/AgentsSection';
import { KeysSection } from './settings/KeysSection';
import {
  GIB,
  MIB,
  SETTINGS_SECTIONS,
  canQueryAuditPrincipal,
  isAdminPrincipal,
  isOperatorPrincipal,
  isOwnerPrincipal,
  type PendingSettingsAction,
} from './settings/types';
import '../styles/views-m3b.css';

export interface SettingsModalProps {
  open: boolean;
  initialSection?: SettingsSectionId;
  api: SiemboxApiClient;
  principal: Principal | null;
  isDemo: boolean;
  onClose: () => void;
  onSectionChange?: (section: SettingsSectionId) => void;
  onOpenWizard?: () => void;
  onPivotExplorer?: (query: string) => void;
}

export function SettingsModal({
  open,
  initialSection = 'alerts',
  api,
  principal,
  isDemo,
  onClose,
  onSectionChange,
  onOpenWizard,
  onPivotExplorer,
}: SettingsModalProps) {
  const [section, setSection] = useState<SettingsSectionId>(initialSection);
  const tabRefs = useRef<Partial<Record<SettingsSectionId, HTMLButtonElement | null>>>({});
  const [pendingAction, setPendingAction] = useState<PendingSettingsAction | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const agentKeySourceRef = useRef<string | undefined>(undefined);
  const webhookSourceRef = useRef<string | undefined>(undefined);
  const userCreateSourceRef = useRef<string | undefined>(undefined);
  const repoIntegrationSourceRef = useRef<string | undefined>(undefined);
  const cloudIntegrationSourceRef = useRef<string | undefined>(undefined);
  const storageSaveSourceRef = useRef<string | undefined>(undefined);
  const [compactRail, setCompactRail] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mql = window.matchMedia('(max-width: 820px)');
    const sync = () => setCompactRail(mql.matches);
    sync();
    mql.addEventListener?.('change', sync);
    return () => mql.removeEventListener?.('change', sync);
  }, []);

  const railRoving = useRovingFocus({
    orientation: compactRail ? 'horizontal' : 'vertical',
    loop: true,
    defaultStop: initialSection,
  });

  const canAdmin = isAdminPrincipal(principal, isDemo);
  const canManageOwners = isOwnerPrincipal(principal, isDemo);
  const canOperate = isOperatorPrincipal(principal, isDemo);
  const canQueryAudit = canQueryAuditPrincipal(principal, isDemo);
  const canViewIntegrations = isDemo || canOperate;
  const canViewUsers = isDemo || canAdmin;
  const sessionKey = `${principal?.tenant_id ?? ''}:${principal?.user_id ?? principal?.key_id ?? principal?.scope ?? ''}:${isDemo ? '1' : '0'}`;

  useEffect(() => {
    if (open && initialSection) {
      setSection(initialSection);
    }
  }, [open, initialSection]);

  useEffect(() => {
    if (!open) return;
    tabRefs.current[section]?.scrollIntoView?.({ inline: 'nearest', block: 'nearest' });
    railRoving.remember(section);
    updateConsoleAgentContext({
      openModals: ['settings'],
      settingsSection: section,
      tenantId: principal?.tenant_id ?? 'demo',
      isDemo,
      role: principal?.role,
      scope: principal?.scope,
    });
    recordAgentTelemetry({
      kind: 'modal',
      name: 'settings.section',
      detail: { section, isDemo },
    });
  }, [open, section, railRoving.remember, principal?.tenant_id, principal?.role, principal?.scope, isDemo]);

  const selectSection = (next: SettingsSectionId) => {
    setSection(next);
    onSectionChange?.(next);
  };

  // --- 1. Alerts & Webhooks state ---
  const [webhooks, setWebhooks] = useState<AlertWebhook[] | null>(null);
  const [whLoading, setWhLoading] = useState(false);
  const [whBusy, setWhBusy] = useState(false);
  const [whError, setWhError] = useState<string | null>(null);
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
  const [whTestResult, setWhTestResult] = useState<Record<string, { ok: boolean; text: string }>>({});

  // --- 2 & 3. Integrations (Repos + Cloud & Edge) state ---
  const [integrations, setIntegrations] = useState<Integration[] | null>(null);
  const [intLoading, setIntLoading] = useState(false);
  const [intBusyId, setIntBusyId] = useState<string | null>(null);
  const [intError, setIntError] = useState<string | null>(null);
  const [discoveryById, setDiscoveryById] = useState<Record<string, DiscoveryResult>>({});
  const [targetByResKey, setTargetByResKey] = useState<Record<string, string>>({});

  const [repoProvider, setRepoProvider] = useState<'github' | 'gitlab'>('github');
  const [repoName, setRepoName] = useState('');
  const [repoOrgOrUrl, setRepoOrgOrUrl] = useState('');
  const [repoToken, setRepoToken] = useState('');

  const [cloudProvider, setCloudProvider] = useState<'aws' | 'cloudflare'>('aws');
  const [cloudName, setCloudName] = useState('');
  const [awsRegion, setAwsRegion] = useState('eu-west-1');
  const [awsAccountId, setAwsAccountId] = useState('');
  const [awsAccessKey, setAwsAccessKey] = useState('');
  const [awsSecretKey, setAwsSecretKey] = useState('');
  const [cfAccountId, setCfAccountId] = useState('');
  const [cfApiToken, setCfApiToken] = useState('');
  const [cfR2AccessKey, setCfR2AccessKey] = useState('');
  const [cfR2SecretKey, setCfR2SecretKey] = useState('');

  // --- 4. Storage & Retention state ---
  const [settingsData, setSettingsData] = useState<SettingsResponse | null>(null);
  const [settingsLoading, setSettingsLoading] = useState(false);
  const [settingsBusy, setSettingsBusy] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const preserveStorageDraftRef = useRef(false);
  const [workspaceName, setWorkspaceName] = useState('');
  const [storageBackend, setStorageBackend] = useState<'local' | 's3' | 'r2'>('local');
  const [s3Endpoint, setS3Endpoint] = useState('');
  const [s3Region, setS3Region] = useState('auto');
  const [s3Bucket, setS3Bucket] = useState('');
  const [s3Prefix, setS3Prefix] = useState('');
  const [s3AccessKey, setS3AccessKey] = useState('');
  const [s3SecretKey, setS3SecretKey] = useState('');
  const [s3PathStyle, setS3PathStyle] = useState(true);
  const [cacheMiB, setCacheMiB] = useState('1024');
  const [logsDays, setLogsDays] = useState('30');
  const [spansDays, setSpansDays] = useState('30');
  const [metricsDays, setMetricsDays] = useState('90');
  const [quotaGiB, setQuotaGiB] = useState('10');
  const [estDailyGb, setEstDailyGb] = useState('10');
  const [cleanupBusy, setCleanupBusy] = useState(false);
  const [cleanupDryRun, setCleanupDryRun] = useState<CleanupResult | null>(null);
  const [cleanupExecuted, setCleanupExecuted] = useState<CleanupResult | null>(null);

  // --- 5. Users & Permissions state ---
  const [users, setUsers] = useState<UserRecord[] | null>(null);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersBusy, setUsersBusy] = useState(false);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserRole, setNewUserRole] = useState<RoleType>('analyst');

  // --- 6 & 7. API Keys, AI Agent Keys & Audit Trail state ---
  const [keys, setKeys] = useState<APIKeyRecord[] | null>(null);
  const [keysLoading, setKeysLoading] = useState(false);
  const [keysBusy, setKeysBusy] = useState(false);
  const [keysError, setKeysError] = useState<string | null>(null);
  const [mintedAgentKey, setMintedAgentKey] = useState<string | null>(null);

  const [agentName, setAgentName] = useState('secops-triage-bot');
  const [agentPerm, setAgentPerm] = useState<AgentPermissions>('read');
  const [agentRpm, setAgentRpm] = useState('120');
  const [agentExpiryDays, setAgentExpiryDays] = useState('90');
  const [mcpSnippetTab, setMcpSnippetTab] = useState<'http' | 'stdio'>('http');

  const [auditEntries, setAuditEntries] = useState<AuditLogEntry[] | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditActorFilter, setAuditActorFilter] = useState('all');
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResult | null>(null);
  const [auditVerifying, setAuditVerifying] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  const auditRows = useMemo(() => auditEntries ?? [], [auditEntries]);
  const auditVirtual = useVirtualList({
    count: () => auditRows.length,
    estimate: () => 36,
    overscan: 8,
    key: (index) => auditRows[index]?.id ?? index,
  });

  useEffect(() => {
    auditVirtual.refresh();
  }, [auditRows, auditVirtual.refresh]);

  useEffect(() => {
    setWebhooks(null);
    setWhError(null);
    setWhTestResult({});
    setIntegrations(null);
    setIntError(null);
    setDiscoveryById({});
    setTargetByResKey({});
    setSettingsData(null);
    setSettingsError(null);
    setCleanupDryRun(null);
    setCleanupExecuted(null);
    setUsers(null);
    setUsersError(null);
    setKeys(null);
    setKeysError(null);
    setMintedAgentKey(null);
    setAuditEntries(null);
    setAuditVerify(null);
    setAuditError(null);
  }, [sessionKey]);

  // --- Section Loaders (all wired with AbortController) ---

  const loadWebhooks = useCallback(
    async (signal: AbortSignal) => {
      if (isDemo || !canAdmin) {
        setWebhooks([]);
        return;
      }
      setWhLoading(true);
      setWhError(null);
      try {
        const res = await api.listAlertWebhooks({ signal });
        if (signal.aborted) return;
        setWebhooks(res.webhooks ?? []);
      } catch (err) {
        if (signal.aborted) return;
        setWhError(err instanceof Error ? err.message : 'Failed to load webhooks.');
        setWebhooks([]);
      } finally {
        if (!signal.aborted) setWhLoading(false);
      }
    },
    [api, isDemo, canAdmin]
  );

  const loadIntegrations = useCallback(
    async (signal: AbortSignal) => {
      if (!canViewIntegrations) {
        setIntegrations([]);
        setIntError(null);
        return;
      }
      setIntLoading(true);
      setIntError(null);
      try {
        const res = await api.listIntegrations({ signal });
        if (signal.aborted) return;
        const list = res.integrations ?? [];
        setIntegrations(list);
        const nextTargets: Record<string, string> = {};
        for (const it of list) {
          for (const sel of it.selected ?? []) {
            if (sel.target_asset_id) {
              nextTargets[`${it.id}:${sel.id}`] = sel.target_asset_id;
            }
          }
        }
        setTargetByResKey((prev) => ({ ...nextTargets, ...prev }));
      } catch (err) {
        if (signal.aborted) return;
        setIntError(err instanceof Error ? err.message : 'Failed to load integrations.');
        setIntegrations([]);
      } finally {
        if (!signal.aborted) setIntLoading(false);
      }
    },
    [api, canViewIntegrations]
  );

  const applySettingsToForm = useCallback((res: SettingsResponse) => {
    setSettingsData(res);
    const ts = res.tenant_settings;
    const is = res.instance_settings;
    if (ts) {
      setWorkspaceName(ts.workspace_name ?? '');
      setLogsDays(String(ts.retention_logs_days ?? 30));
      setSpansDays(String(ts.retention_spans_days ?? 30));
      setMetricsDays(String(ts.retention_metrics_days ?? 90));
      setQuotaGiB(String(Math.max(1, Math.round((ts.quota_bytes || 10 * GIB) / GIB))));
    }
    if (is && !preserveStorageDraftRef.current) {
      const b = (is.storage_backend || res.active_backend || 'local').toLowerCase();
      setStorageBackend(b === 's3' || b === 'r2' ? b : 'local');
      setS3Endpoint(is.s3_endpoint ?? '');
      setS3Region(is.s3_region || 'auto');
      setS3Bucket(is.s3_bucket ?? '');
      setS3Prefix(is.s3_prefix ?? '');
      setS3PathStyle(is.s3_path_style ?? b !== 's3');
      setCacheMiB(String(Math.max(64, Math.round((is.object_cache_bytes || GIB) / MIB))));
    }
    preserveStorageDraftRef.current = false;
  }, []);

  const loadSettings = useCallback(
    async (signal: AbortSignal) => {
      setSettingsLoading(true);
      setSettingsError(null);
      try {
        const res = await api.getSettings({ signal });
        if (signal.aborted) return;
        applySettingsToForm(res);
      } catch (err) {
        if (signal.aborted) return;
        setSettingsError(err instanceof Error ? err.message : 'Failed to load settings.');
      } finally {
        if (!signal.aborted) setSettingsLoading(false);
      }
    },
    [api, applySettingsToForm]
  );

  const loadUsers = useCallback(
    async (signal: AbortSignal) => {
      if (!canViewUsers) {
        setUsers([]);
        setUsersError(null);
        return;
      }
      setUsersLoading(true);
      setUsersError(null);
      try {
        const res = await api.listUsers({ signal });
        if (signal.aborted) return;
        setUsers(res.users ?? []);
      } catch (err) {
        if (signal.aborted) return;
        setUsersError(err instanceof Error ? err.message : 'Failed to load users.');
        setUsers([]);
      } finally {
        if (!signal.aborted) setUsersLoading(false);
      }
    },
    [api, canViewUsers]
  );

  const loadKeys = useCallback(
    async (signal: AbortSignal) => {
      if (isDemo || !canAdmin) {
        setKeys([]);
        return;
      }
      setKeysLoading(true);
      setKeysError(null);
      try {
        const res = await api.listKeys({ signal });
        if (signal.aborted) return;
        setKeys(res.keys ?? []);
      } catch (err) {
        if (signal.aborted) return;
        setKeysError(err instanceof Error ? err.message : 'Failed to load API keys.');
        setKeys([]);
      } finally {
        if (!signal.aborted) setKeysLoading(false);
      }
    },
    [api, isDemo, canAdmin]
  );

  const loadAudit = useCallback(
    async (actorType: string, signal: AbortSignal) => {
      if (!canQueryAudit) {
        setAuditEntries([]);
        setAuditError(null);
        return;
      }
      setAuditLoading(true);
      setAuditError(null);
      try {
        const res = await api.listAuditLogs({
          actor_type: actorType === 'all' ? undefined : actorType,
          limit: 100,
          signal,
        });
        if (signal.aborted) return;
        setAuditEntries(res.entries ?? []);
      } catch (err) {
        if (signal.aborted) return;
        setAuditError(err instanceof Error ? err.message : 'Failed to load audit log.');
        setAuditEntries([]);
      } finally {
        if (!signal.aborted) setAuditLoading(false);
      }
    },
    [api, canQueryAudit]
  );

  useEffect(() => {
    if (!open) return undefined;
    const ctrl = new AbortController();
    if (section === 'alerts') {
      void loadWebhooks(ctrl.signal);
    } else if (section === 'repos' || section === 'cloud') {
      void loadIntegrations(ctrl.signal);
    } else if (section === 'storage') {
      void loadSettings(ctrl.signal);
    } else if (section === 'users') {
      void loadUsers(ctrl.signal);
    } else if (section === 'agents') {
      void loadAudit(auditActorFilter, ctrl.signal);
      if (!isDemo && canAdmin) void loadKeys(ctrl.signal);
    } else if (section === 'keys') {
      void loadKeys(ctrl.signal);
    }
    return () => ctrl.abort();
  }, [
    open,
    section,
    auditActorFilter,
    isDemo,
    canAdmin,
    loadWebhooks,
    loadIntegrations,
    loadSettings,
    loadUsers,
    loadKeys,
    loadAudit,
  ]);

  // --- Handlers ---

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    const source = webhookSourceRef.current;
    webhookSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'create_webhook' },
        { isDemo, requireConfirm: true, confirmed: false, label: 'Create alert webhook' }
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
      toast.success('Webhook added');
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Failed to create webhook.');
    } finally {
      setWhBusy(false);
    }
  };

  const handleTestWebhook = async (id: string) => {
    if (isDemo || !canAdmin) return;
    setWhBusy(true);
    try {
      const res = await api.testAlertWebhook(id);
      setWhTestResult((prev) => ({
        ...prev,
        [id]: {
          ok: res.ok,
          text: res.ok ? `HTTP ${res.status_code}` : res.error || `HTTP ${res.status_code}`,
        },
      }));
      if (res.ok) toast.success('Test sitrep delivered');
      else toast.error(res.error || 'Webhook test failed');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Webhook test failed.');
    } finally {
      setWhBusy(false);
    }
  };

  const executeDeleteWebhook = async (hook: AlertWebhook) => {
    if (isDemo || !canAdmin) return;
    setWhBusy(true);
    try {
      await api.deleteAlertWebhook(hook.id);
      setWebhooks((prev) => (prev ?? []).filter((w) => w.id !== hook.id));
      toast.info('Webhook deleted');
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Failed to delete webhook.');
    } finally {
      setWhBusy(false);
    }
  };

  const handleDeleteWebhook = async (
    hook: AlertWebhook,
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    if (isDemo || !canAdmin) return;
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'delete_webhook' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: `Delete alert webhook ${hook.name}`,
      })
    ) {
      setPendingAction({ kind: 'delete_webhook', hook });
      return;
    }
    await executeDeleteWebhook(hook);
  };

  const executeCreateRepoIntegration = async () => {
    if (isDemo || !canAdmin) return;
    setIntBusyId('create-repo');
    setIntError(null);
    try {
      const cfg: Record<string, unknown> =
        repoProvider === 'github'
          ? repoOrgOrUrl.trim().startsWith('http')
            ? { base_url: repoOrgOrUrl.trim() }
            : repoOrgOrUrl.trim()
            ? { org: repoOrgOrUrl.trim() }
            : {}
          : repoOrgOrUrl.trim()
          ? { base_url: repoOrgOrUrl.trim() }
          : {};
      const res = await api.createIntegration({
        provider: repoProvider,
        name: repoName.trim() || `${repoProvider.toUpperCase()} Integration`,
        config: cfg,
        secrets: repoToken.trim() ? { token: repoToken.trim() } : undefined,
      });
      setIntegrations((prev) => [res.integration, ...(prev ?? [])]);
      setRepoName('');
      setRepoOrgOrUrl('');
      setRepoToken('');
      toast.success(`Connected ${res.integration.name}`);
    } catch (err) {
      setIntError(err instanceof Error ? err.message : 'Failed to add integration.');
    } finally {
      setIntBusyId(null);
    }
  };

  const handleCreateRepoIntegration = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    const source = repoIntegrationSourceRef.current;
    repoIntegrationSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'create_repo_integration' },
        { isDemo, requireConfirm: true, confirmed: false, label: 'Connect repository provider' }
      )
    ) {
      setPendingAction({ kind: 'create_repo_integration' });
      return;
    }
    await executeCreateRepoIntegration();
  };

  const executeCreateCloudIntegration = async () => {
    if (isDemo || !canAdmin) return;
    setIntBusyId('create-cloud');
    setIntError(null);
    try {
      const isAws = cloudProvider === 'aws';
      const config: Record<string, unknown> = isAws
        ? {
            region: awsRegion.trim() || 'eu-west-1',
            ...(awsAccountId.trim() ? { account_id: awsAccountId.trim() } : {}),
          }
        : { account_id: cfAccountId.trim() };
      const secrets: Record<string, string> = isAws
        ? {
            ...(awsAccessKey.trim() ? { access_key_id: awsAccessKey.trim() } : {}),
            ...(awsSecretKey.trim() ? { secret_access_key: awsSecretKey.trim() } : {}),
          }
        : {
            ...(cfApiToken.trim() ? { api_token: cfApiToken.trim() } : {}),
            ...(cfR2AccessKey.trim() ? { r2_access_key: cfR2AccessKey.trim() } : {}),
            ...(cfR2SecretKey.trim() ? { r2_secret_key: cfR2SecretKey.trim() } : {}),
          };
      const res = await api.createIntegration({
        provider: cloudProvider,
        name: cloudName.trim() || (isAws ? `AWS (${awsRegion})` : 'Cloudflare Edge'),
        config,
        secrets: Object.keys(secrets).length > 0 ? secrets : undefined,
      });
      setIntegrations((prev) => [res.integration, ...(prev ?? [])]);
      setCloudName('');
      setAwsAccessKey('');
      setAwsSecretKey('');
      setCfApiToken('');
      setCfR2AccessKey('');
      setCfR2SecretKey('');
      toast.success(`Connected ${res.integration.name}`);
    } catch (err) {
      setIntError(err instanceof Error ? err.message : 'Failed to connect cloud integration.');
    } finally {
      setIntBusyId(null);
    }
  };

  const handleCreateCloudIntegration = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    const source = cloudIntegrationSourceRef.current;
    cloudIntegrationSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'create_cloud_integration' },
        { isDemo, requireConfirm: true, confirmed: false, label: 'Connect cloud provider' }
      )
    ) {
      setPendingAction({ kind: 'create_cloud_integration' });
      return;
    }
    await executeCreateCloudIntegration();
  };

  const handleDiscoverIntegration = async (id: string) => {
    if (isDemo || !canOperate) return;
    setIntBusyId(id);
    setIntError(null);
    try {
      const res = await api.discoverIntegration(id);
      const disc = res.discovery;
      const resources = disc?.resources ?? [];
      if (disc) {
        setDiscoveryById((prev) => ({ ...prev, [id]: disc }));
      }
      setIntegrations((prev) =>
        (prev ?? []).map((it) =>
          it.id === id
            ? {
                ...(res.integration ?? it),
                discovered:
                  resources.length > 0 ? resources : (res.integration ?? it).discovered,
              }
            : it
        )
      );
      toast.success(
        disc?.synthetic_preview
          ? `Previewed ${resources.length} demo resources`
          : `Discovered ${resources.length} resources`
      );
    } catch (err) {
      setIntError(err instanceof Error ? err.message : 'Discovery failed.');
    } finally {
      setIntBusyId(null);
    }
  };

  const handleLinkResource = async (
    integ: Integration,
    resId: string,
    kind: string,
    name: string
  ) => {
    if (isDemo || !canAdmin) return;
    const key = `${integ.id}:${resId}`;
    const targetId = (targetByResKey[key] ?? '').trim();
    if (!targetId) {
      toast.error('Enter a target service or datastore name first.');
      return;
    }
    setIntBusyId(key);
    try {
      const nextSelected: SelectedResource[] = [
        ...(integ.selected ?? []).filter((s) => s.id !== resId),
        {
          id: resId,
          kind,
          name,
          target_asset_type:
            kind === 'rds_instance' || kind === 'elasticache' ? 'datastore' : 'service',
          target_asset_id: targetId,
        },
      ];
      const res = await api.updateIntegration(integ.id, { selected: nextSelected });
      setIntegrations((prev) =>
        (prev ?? []).map((it) => (it.id === integ.id ? res.integration : it))
      );
      toast.success(`Linked ${name} -> ${targetId}`);
    } catch (err) {
      setIntError(err instanceof Error ? err.message : 'Failed to save link.');
    } finally {
      setIntBusyId(null);
    }
  };

  const executeDeleteIntegration = async (integration: Integration) => {
    if (isDemo || !canAdmin) return;
    setIntBusyId(integration.id);
    try {
      await api.deleteIntegration(integration.id);
      setIntegrations((prev) => (prev ?? []).filter((it) => it.id !== integration.id));
      toast.info('Integration removed');
    } catch (err) {
      setIntError(err instanceof Error ? err.message : 'Failed to delete integration.');
    } finally {
      setIntBusyId(null);
    }
  };

  const handleDeleteIntegration = async (
    integration: Integration,
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    if (isDemo || !canAdmin) return;
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'delete_integration' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: `Disconnect integration ${integration.name}`,
      })
    ) {
      setPendingAction({ kind: 'delete_integration', integration });
      return;
    }
    await executeDeleteIntegration(integration);
  };

  const handlePrefillR2 = (endpoint: string, bucket?: string) => {
    preserveStorageDraftRef.current = true;
    setStorageBackend('r2');
    if (endpoint) setS3Endpoint(endpoint);
    setS3Region('auto');
    if (bucket) setS3Bucket(bucket);
    setS3PathStyle(true);
    selectSection('storage');
    toast.info('Pre-filled Cloudflare R2 storage fields');
  };

  const handleSaveStorageSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    const source = storageSaveSourceRef.current;
    storageSaveSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'save_storage' },
        { isDemo, requireConfirm: true, confirmed: false, label: 'Save storage and retention settings' }
      )
    ) {
      return;
    }
    setSettingsBusy(true);
    setSettingsError(null);
    try {
      const canManageStorage = Boolean(settingsData?.can_manage_storage);
      const parsedLogs = Math.max(1, Number.parseInt(logsDays, 10) || 30);
      const parsedSpans = Math.max(1, Number.parseInt(spansDays, 10) || 30);
      const parsedMetrics = Math.max(1, Number.parseInt(metricsDays, 10) || 90);
      const parsedQuotaBytes = Math.max(1, Number.parseFloat(quotaGiB) || 10) * GIB;

      const res = await api.patchSettings({
        ...(workspaceName.trim() ? { workspace_name: workspaceName.trim() } : {}),
        retention_logs_days: parsedLogs,
        retention_spans_days: parsedSpans,
        retention_metrics_days: parsedMetrics,
        quota_bytes: Math.round(parsedQuotaBytes),
        ...(canManageStorage
          ? {
              storage_backend: storageBackend,
              ...(storageBackend !== 'local'
                ? {
                    s3_endpoint: s3Endpoint.trim(),
                    s3_region: s3Region.trim() || (storageBackend === 'r2' ? 'auto' : 'us-east-1'),
                    s3_bucket: s3Bucket.trim(),
                    s3_prefix: s3Prefix.trim(),
                    ...(s3AccessKey.trim() ? { s3_access_key: s3AccessKey.trim() } : {}),
                    ...(s3SecretKey.trim() ? { s3_secret_key: s3SecretKey.trim() } : {}),
                    s3_path_style: s3PathStyle,
                    object_cache_bytes: Math.max(64, Number.parseInt(cacheMiB, 10) || 1024) * MIB,
                  }
                : {}),
            }
          : {}),
      });
      applySettingsToForm({
        ...res,
        can_manage_storage: canManageStorage,
      });
      setS3AccessKey('');
      setS3SecretKey('');
      toast.success(
        res.quota_clamped
          ? 'Settings saved (quota clamped to platform ceiling)'
          : 'Storage & retention settings saved'
      );
    } catch (err) {
      setSettingsError(err instanceof Error ? err.message : 'Failed to save settings.');
    } finally {
      setSettingsBusy(false);
    }
  };

  const handleDryRunCleanup = async () => {
    if (isDemo || !canOperate) return;
    setCleanupBusy(true);
    setSettingsError(null);
    setCleanupExecuted(null);
    try {
      const res = await api.runCleanup({ dry_run: true });
      setCleanupDryRun(res);
      toast.info('Cleanup dry-run ready for confirmation');
    } catch (err) {
      setSettingsError(err instanceof Error ? err.message : 'Dry-run cleanup failed.');
    } finally {
      setCleanupBusy(false);
    }
  };

  const executeConfirmCleanup = async () => {
    if (isDemo || !canOperate || !cleanupDryRun?.plan.confirm_token) return;
    setCleanupBusy(true);
    setSettingsError(null);
    try {
      const res = await api.runCleanup({
        dry_run: false,
        confirm_token: cleanupDryRun.plan.confirm_token,
      });
      setCleanupExecuted(res);
      setCleanupDryRun(null);
      toast.success(`Cleanup freed ${formatBytes(res.freed_bytes)}`);
    } catch (err) {
      setSettingsError(err instanceof Error ? err.message : 'Cleanup execution failed.');
    } finally {
      setCleanupBusy(false);
    }
  };

  const handleConfirmCleanup = async (
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    if (isDemo || !canOperate || !cleanupDryRun?.plan.confirm_token) return;
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'confirm_cleanup' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: 'Execute storage retention cleanup',
      })
    ) {
      setPendingAction({ kind: 'cleanup' });
      return;
    }
    await executeConfirmCleanup();
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    const source = userCreateSourceRef.current;
    userCreateSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'create_user' },
        { isDemo, requireConfirm: true, confirmed: false, label: 'Create workspace user' }
      )
    ) {
      return;
    }
    setUsersBusy(true);
    setUsersError(null);
    try {
      const res = await api.createUser({
        email: newUserEmail.trim(),
        password: newUserPassword,
        role: newUserRole,
      });
      setUsers((prev) => [...(prev ?? []), res.user]);
      setNewUserEmail('');
      setNewUserPassword('');
      toast.success(`Created user ${res.user.email}`);
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : 'Failed to create user.');
    } finally {
      setUsersBusy(false);
    }
  };

  const executeUpdateUserRole = async (u: UserRecord, role: RoleType) => {
    if (isDemo || !canAdmin) return;
    setUsersBusy(true);
    setUsersError(null);
    try {
      const res = await api.updateUser(u.id, { role });
      setUsers((prev) => (prev ?? []).map((item) => (item.id === u.id ? res.user : item)));
      toast.success(`Updated ${u.email} to ${role}`);
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : 'Failed to update role.');
    } finally {
      setUsersBusy(false);
    }
  };

  const handleUpdateUserRole = async (
    u: UserRecord,
    role: RoleType,
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    if (isDemo || !canAdmin) return;
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'update_user_role' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: `Change RBAC role for ${u.email} to ${role}`,
      })
    ) {
      setPendingAction({ kind: 'update_user_role', user: u, role });
      return;
    }
    await executeUpdateUserRole(u, role);
  };

  const executeToggleUserDisabled = async (u: UserRecord, nextDisabled: boolean) => {
    if (isDemo || !canAdmin) return;
    setUsersBusy(true);
    setUsersError(null);
    try {
      const res = await api.updateUser(u.id, { disabled: nextDisabled });
      setUsers((prev) => (prev ?? []).map((item) => (item.id === u.id ? res.user : item)));
      toast.info(nextDisabled ? `Disabled ${u.email}` : `Re-enabled ${u.email}`);
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : 'Failed to update account status.');
    } finally {
      setUsersBusy(false);
    }
  };

  const handleToggleUserDisabled = async (
    u: UserRecord,
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    if (isDemo || !canAdmin) return;
    const nextDisabled = !u.disabled_at;
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'toggle_user_disabled' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: `${nextDisabled ? 'Disable' : 'Enable'} user ${u.email}`,
      })
    ) {
      setPendingAction({ kind: 'toggle_user_disabled', user: u, disabled: nextDisabled });
      return;
    }
    await executeToggleUserDisabled(u, nextDisabled);
  };

  const executeDeleteUser = async (u: UserRecord) => {
    if (isDemo || !canAdmin) return;
    setUsersBusy(true);
    setUsersError(null);
    try {
      await api.deleteUser(u.id);
      setUsers((prev) => (prev ?? []).filter((item) => item.id !== u.id));
      toast.info(`Removed ${u.email}`);
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : 'Failed to delete user.');
    } finally {
      setUsersBusy(false);
    }
  };

  const handleDeleteUser = async (
    u: UserRecord,
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    if (isDemo || !canAdmin) return;
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'delete_user' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: `Delete user ${u.email}`,
      })
    ) {
      setPendingAction({ kind: 'delete_user', user: u });
      return;
    }
    await executeDeleteUser(u);
  };

  const executeCreateAgentKey = async (
    name: string,
    perm: AgentPermissions,
    rpm: number,
    expiryDays?: number
  ) => {
    if (isDemo || !canAdmin) return;
    setKeysBusy(true);
    setKeysError(null);
    try {
      const res = await api.createKey(name, 'agent', {
        agent_name: name,
        agent_permissions: perm,
        rate_limit_rpm: rpm,
        expires_in_days: expiryDays,
      });
      setMintedAgentKey(res.plain_key);
      setKeys((prev) => [res.record, ...(prev ?? [])]);
      toast.success(`Minted agent key for ${name}`);
    } catch (err) {
      setKeysError(err instanceof Error ? err.message : 'Failed to mint agent key.');
    } finally {
      setKeysBusy(false);
    }
  };

  const executeRevokeKey = async (record: APIKeyRecord) => {
    if (isDemo || !canAdmin) return;
    setKeysBusy(true);
    setKeysError(null);
    try {
      await api.revokeKey(record.id);
      setKeys((prev) => (prev ?? []).filter((k) => k.id !== record.id));
      toast.info('Key revoked');
    } catch (err) {
      setKeysError(err instanceof Error ? err.message : 'Failed to revoke key.');
    } finally {
      setKeysBusy(false);
    }
  };

  const handleRevokeKey = async (
    record: APIKeyRecord,
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    if (isDemo || !canAdmin) return;
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'revoke_key' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: `Revoke API key ${record.name}`,
      })
    ) {
      setPendingAction({ kind: 'revoke_key', record });
      return;
    }
    await executeRevokeKey(record);
  };

  const handleCreateAgentKeySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    const name = agentName.trim() || 'ai-agent';
    const perm = agentPerm;
    const rpm = Math.max(10, Number.parseInt(agentRpm, 10) || 120);
    const expiryDays = Number.parseInt(agentExpiryDays, 10) || undefined;
    const source = agentKeySourceRef.current;
    agentKeySourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'create_agent_key' },
        {
          isDemo,
          requireConfirm: true,
          confirmed: false,
          label: `Mint AI agent key ${name} (${perm})`,
        }
      )
    ) {
      setPendingAction({ kind: 'create_agent_key', name, perm, rpm, expiryDays });
      return;
    }
    void executeCreateAgentKey(name, perm, rpm, expiryDays);
  };

  const handleVerifyAuditChain = async () => {
    if (!canQueryAudit) return;
    setAuditVerifying(true);
    setAuditError(null);
    try {
      const res = await api.verifyAuditChain();
      setAuditVerify(res);
      if (res.valid) {
        toast.success(`SHA-256 chain valid (${res.checked_entries} entries)`);
      } else {
        toast.error(`Chain mismatch at seq ${res.broken_at_seq}`);
      }
      recordAgentTelemetry({
        kind: 'action',
        name: 'settings.verify_audit_chain',
        detail: { valid: res.valid, checked: res.checked_entries },
      });
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : 'Chain verification failed.');
    } finally {
      setAuditVerifying(false);
    }
  };

  const repoIntegrations = useMemo(
    () => (integrations ?? []).filter((i) => i.provider === 'github' || i.provider === 'gitlab'),
    [integrations]
  );
  const cloudIntegrations = useMemo(
    () => (integrations ?? []).filter((i) => i.provider === 'aws' || i.provider === 'cloudflare'),
    [integrations]
  );
  const agentKeys = useMemo(
    () => (keys ?? []).filter((k) => k.scope === 'agent' && !k.revoked_at),
    [keys]
  );

  const costEstimate = useMemo(() => {
    const dailyGb = Math.max(0.1, Number.parseFloat(estDailyGb) || 10);
    const retention = Math.max(1, Number.parseInt(logsDays, 10) || 30);
    const rawGb = dailyGb * retention;
    const compressedGb = rawGb / 7.5;
    return {
      rawGb,
      compressedGb,
      s3MonthlyUsd: compressedGb * 0.023,
      r2MonthlyUsd: compressedGb * 0.015,
    };
  }, [estDailyGb, logsDays]);

  const baseOrigin =
    typeof window !== 'undefined' && window.location?.origin && window.location.origin !== 'null'
      ? window.location.origin
      : 'http://localhost:8080';
  const agentTokenDisplay = mintedAgentKey ?? 'sbx_agt_YOUR_SCOPED_AGENT_KEY';
  const mcpSnippets = useMemo(
    () => ({
      http: JSON.stringify(
        {
          mcpServers: {
            siembox: {
              url: `${baseOrigin}/mcp`,
              headers: { Authorization: `Bearer ${agentTokenDisplay}` },
            },
          },
        },
        null,
        2
      ),
      stdio: JSON.stringify(
        {
          mcpServers: {
            siembox: {
              command: 'siembox',
              args: ['mcp', '--url', baseOrigin, '--token', agentTokenDisplay],
            },
          },
        },
        null,
        2
      ),
    }),
    [baseOrigin, agentTokenDisplay]
  );

  const renderConfirmMeta = (action: PendingSettingsAction | null) => {
    if (!action) {
      return {
        title: 'Confirm Action',
        description: '',
        confirmText: 'Confirm action',
        buttonLabel: 'Confirm',
        danger: false,
      };
    }
    switch (action.kind) {
      case 'cleanup':
        return {
          title: 'Confirm Storage Retention Cleanup',
          description: `Delete ${cleanupDryRun?.plan.expired_segments ?? 0} expired segments and reclaim ${formatBytes(cleanupDryRun?.plan.reclaimable_bytes ?? 0)}. Immutable SHA-256 audit logs are always preserved.`,
          confirmText: 'Execute storage retention cleanup',
          buttonLabel: 'Execute Cleanup',
          danger: true,
        };
      case 'create_api_key':
        return {
          title: 'Generate Scoped API Key',
          description: `Mint a new "${action.scope}" API key named "${action.name}". The plain secret will be displayed once.`,
          confirmText: `Mint ${action.scope} API key ${action.name}`,
          buttonLabel: 'Confirm & Mint',
          danger: false,
        };
      case 'create_agent_key':
        return {
          title: 'Mint AI Agent MCP Key',
          description: `Mint an "sbx_agt_" token for "${action.name}" with "${action.perm}" tier at ${action.rpm} RPM.`,
          confirmText: `Mint AI agent key ${action.name} (${action.perm})`,
          buttonLabel: 'Confirm & Mint',
          danger: false,
        };
      case 'revoke_key':
        return {
          title: 'Revoke API Key',
          description: `Revoke "${action.record.name}" (${action.record.prefix}…)? Collectors or agents using this key will immediately receive HTTP 401.`,
          confirmText: `Revoke API key ${action.record.name}`,
          buttonLabel: 'Revoke Key',
          danger: true,
        };
      case 'delete_user':
        return {
          title: 'Delete Workspace User',
          description: `Permanently delete user "${action.user.email}" (${action.user.role})? Active sessions will be invalidated.`,
          confirmText: `Delete user ${action.user.email}`,
          buttonLabel: 'Delete User',
          danger: true,
        };
      case 'update_user_role':
        return {
          title: 'Change User RBAC Role',
          description: `Change role for "${action.user.email}" from "${action.user.role}" to "${action.role}"?`,
          confirmText: `Change RBAC role for ${action.user.email} to ${action.role}`,
          buttonLabel: 'Update Role',
          danger: false,
        };
      case 'toggle_user_disabled':
        return {
          title: action.disabled ? 'Disable User Account' : 'Enable User Account',
          description: action.disabled
            ? `Disable "${action.user.email}"? Active sessions will be blocked until re-enabled.`
            : `Re-enable workspace access for "${action.user.email}"?`,
          confirmText: `${action.disabled ? 'Disable' : 'Enable'} user ${action.user.email}`,
          buttonLabel: action.disabled ? 'Disable User' : 'Enable User',
          danger: action.disabled,
        };
      case 'delete_webhook':
        return {
          title: 'Delete Alert Webhook',
          description: `Delete webhook "${action.hook.name}" (${action.hook.provider.toUpperCase()})? Outbound alert notifications to this destination will stop.`,
          confirmText: `Delete alert webhook ${action.hook.name}`,
          buttonLabel: 'Delete Webhook',
          danger: true,
        };
      case 'create_repo_integration':
        return {
          title: 'Connect Repository Provider',
          description: `Connect ${repoProvider.toUpperCase()} integration "${repoName.trim() || `${repoProvider.toUpperCase()} Integration`}" to this workspace?`,
          confirmText: 'Connect repository provider',
          buttonLabel: 'Connect Repository',
          danger: false,
        };
      case 'create_cloud_integration':
        return {
          title: 'Connect Cloud Provider',
          description: `Connect ${cloudProvider.toUpperCase()} integration "${cloudName.trim() || (cloudProvider === 'aws' ? `AWS (${awsRegion})` : 'Cloudflare Edge')}" to this workspace?`,
          confirmText: 'Connect cloud provider',
          buttonLabel: 'Connect Cloud',
          danger: false,
        };
      case 'delete_integration':
        return {
          title: 'Disconnect Integration',
          description: `Disconnect "${action.integration.name}" (${action.integration.provider.toUpperCase()}) and remove its stored credentials and resource mappings?`,
          confirmText: `Disconnect integration ${action.integration.name}`,
          buttonLabel: 'Disconnect',
          danger: true,
        };
    }
  };

  const confirmMeta = renderConfirmMeta(pendingAction);

  return (
    <Modal
      open={open}
      onClose={onClose}
      ariaLabel="Workspace Settings"
      width="min(960px, 94vw)"
      className="sbx-modal-fixed-lg"
      initialFocus={() => tabRefs.current[section] ?? null}
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
          <IconSettings size={15} />
          <span className="sbx-panel-title">Settings</span>
          {isDemo && <span className="sbx-demo-banner">READ-ONLY DEMO</span>}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
          {onOpenWizard && (
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={onOpenWizard}
            >
              Guided Setup
            </button>
          )}
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Close Settings"
            onClick={onClose}
          >
            <IconClose size={12} />
          </button>
        </div>
      </div>

      <div className="sbx-settings-layout" data-testid="settings-modal-layout">
        <nav className="sbx-settings-rail" aria-label="Settings sections">
          {SETTINGS_SECTIONS.map((item) => {
            const rovingProps = railRoving.getItemProps<HTMLElement>(item.id, {
              preferred: section === item.id,
              props: {
                ref: (el: HTMLElement | null) => {
                  tabRefs.current[item.id] = el as HTMLButtonElement | null;
                },
                onClick: () => selectSection(item.id),
                onKeyDown: (e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    selectSection(item.id);
                  }
                },
              },
            });
            return (
              <Button
                key={item.id}
                {...rovingProps}
                type="button"
                data-testid={`settings-tab-${item.id}`}
                className={`sbx-settings-nav-btn ${section === item.id ? 'active' : ''}`}
                aria-current={section === item.id ? 'page' : undefined}
              >
                <span>{item.label}</span>
              </Button>
            );
          })}
        </nav>

        <div className="sbx-settings-pane" data-testid={`settings-pane-${section}`}>
          {section === 'alerts' && (
            <AlertsSection
              isDemo={isDemo}
              canAdmin={canAdmin}
              webhooks={webhooks}
              whLoading={whLoading}
              whBusy={whBusy}
              whError={whError}
              whName={whName}
              onWhNameChange={setWhName}
              whProvider={whProvider}
              onWhProviderChange={setWhProvider}
              whUrl={whUrl}
              onWhUrlChange={setWhUrl}
              whSecret={whSecret}
              onWhSecretChange={setWhSecret}
              whMinSev={whMinSev}
              onWhMinSevChange={setWhMinSev}
              whEvents={whEvents}
              onToggleWhEvent={(eventId) =>
                setWhEvents((prev) =>
                  prev.includes(eventId) ? prev.filter((x) => x !== eventId) : [...prev, eventId]
                )
              }
              whTestResult={whTestResult}
              onCreateWebhook={(e) => void handleCreateWebhook(e)}
              onTestWebhook={(id) => void handleTestWebhook(id)}
              onDeleteWebhook={(hook, details) => void handleDeleteWebhook(hook, details)}
              onWebhookButtonSource={(source) => {
                webhookSourceRef.current = source;
              }}
            />
          )}

          {section === 'repos' && (
            <ReposSection
              isDemo={isDemo}
              canAdmin={canAdmin}
              canOperate={canOperate}
              canViewIntegrations={canViewIntegrations}
              intLoading={intLoading}
              intBusyId={intBusyId}
              intError={intError}
              repoIntegrations={repoIntegrations}
              discoveryById={discoveryById}
              targetByResKey={targetByResKey}
              onTargetChange={(key, val) =>
                setTargetByResKey((prev) => ({ ...prev, [key]: val }))
              }
              onDiscoverIntegration={(id) => void handleDiscoverIntegration(id)}
              onDeleteIntegration={(it, details) => void handleDeleteIntegration(it, details)}
              onLinkResource={(it, resId, kind, name) =>
                void handleLinkResource(it, resId, kind, name)
              }
              repoProvider={repoProvider}
              onRepoProviderChange={setRepoProvider}
              repoName={repoName}
              onRepoNameChange={setRepoName}
              repoOrgOrUrl={repoOrgOrUrl}
              onRepoOrgOrUrlChange={setRepoOrgOrUrl}
              repoToken={repoToken}
              onRepoTokenChange={setRepoToken}
              onCreateRepoIntegration={(e) => void handleCreateRepoIntegration(e)}
              onRepoSubmitSource={(source) => {
                repoIntegrationSourceRef.current = source;
              }}
            />
          )}

          {section === 'cloud' && (
            <CloudSection
              isDemo={isDemo}
              canAdmin={canAdmin}
              canOperate={canOperate}
              canViewIntegrations={canViewIntegrations}
              intLoading={intLoading}
              intBusyId={intBusyId}
              intError={intError}
              cloudIntegrations={cloudIntegrations}
              discoveryById={discoveryById}
              targetByResKey={targetByResKey}
              onTargetChange={(key, val) =>
                setTargetByResKey((prev) => ({ ...prev, [key]: val }))
              }
              onDiscoverIntegration={(id) => void handleDiscoverIntegration(id)}
              onDeleteIntegration={(it, details) => void handleDeleteIntegration(it, details)}
              onLinkResource={(it, resId, kind, name) =>
                void handleLinkResource(it, resId, kind, name)
              }
              onPrefillR2={handlePrefillR2}
              cloudProvider={cloudProvider}
              onCloudProviderChange={setCloudProvider}
              cloudName={cloudName}
              onCloudNameChange={setCloudName}
              awsRegion={awsRegion}
              onAwsRegionChange={setAwsRegion}
              awsAccountId={awsAccountId}
              onAwsAccountIdChange={setAwsAccountId}
              awsAccessKey={awsAccessKey}
              onAwsAccessKeyChange={setAwsAccessKey}
              awsSecretKey={awsSecretKey}
              onAwsSecretKeyChange={setAwsSecretKey}
              cfAccountId={cfAccountId}
              onCfAccountIdChange={setCfAccountId}
              cfApiToken={cfApiToken}
              onCfApiTokenChange={setCfApiToken}
              cfR2AccessKey={cfR2AccessKey}
              onCfR2AccessKeyChange={setCfR2AccessKey}
              cfR2SecretKey={cfR2SecretKey}
              onCfR2SecretKeyChange={setCfR2SecretKey}
              onCreateCloudIntegration={(e) => void handleCreateCloudIntegration(e)}
              onCloudSubmitSource={(source) => {
                cloudIntegrationSourceRef.current = source;
              }}
            />
          )}

          {section === 'storage' && (
            <StorageSection
              isDemo={isDemo}
              canAdmin={canAdmin}
              canOperate={canOperate}
              settingsData={settingsData}
              settingsLoading={settingsLoading}
              settingsBusy={settingsBusy}
              settingsError={settingsError}
              workspaceName={workspaceName}
              onWorkspaceNameChange={setWorkspaceName}
              storageBackend={storageBackend}
              onStorageBackendChange={(next) => {
                setStorageBackend(next);
                if (next === 's3') {
                  if (!s3Region || s3Region.toLowerCase() === 'auto') setS3Region('us-east-1');
                  setS3PathStyle(false);
                } else if (next === 'r2') {
                  setS3Region('auto');
                  setS3PathStyle(true);
                }
              }}
              s3Endpoint={s3Endpoint}
              onS3EndpointChange={setS3Endpoint}
              s3Bucket={s3Bucket}
              onS3BucketChange={setS3Bucket}
              s3Region={s3Region}
              onS3RegionChange={setS3Region}
              s3Prefix={s3Prefix}
              onS3PrefixChange={setS3Prefix}
              cacheMiB={cacheMiB}
              onCacheMiBChange={setCacheMiB}
              s3AccessKey={s3AccessKey}
              onS3AccessKeyChange={setS3AccessKey}
              s3SecretKey={s3SecretKey}
              onS3SecretKeyChange={setS3SecretKey}
              s3PathStyle={s3PathStyle}
              onS3PathStyleChange={setS3PathStyle}
              logsDays={logsDays}
              onLogsDaysChange={setLogsDays}
              spansDays={spansDays}
              onSpansDaysChange={setSpansDays}
              metricsDays={metricsDays}
              onMetricsDaysChange={setMetricsDays}
              quotaGiB={quotaGiB}
              onQuotaGiBChange={setQuotaGiB}
              estDailyGb={estDailyGb}
              onEstDailyGbChange={setEstDailyGb}
              costEstimate={costEstimate}
              cleanupBusy={cleanupBusy}
              cleanupDryRun={cleanupDryRun}
              cleanupExecuted={cleanupExecuted}
              onClearDryRun={() => setCleanupDryRun(null)}
              onSaveStorageSettings={(e) => void handleSaveStorageSettings(e)}
              onStorageSubmitSource={(source) => {
                storageSaveSourceRef.current = source;
              }}
              onDryRunCleanup={() => void handleDryRunCleanup()}
              onConfirmCleanup={(details) => void handleConfirmCleanup(details)}
            />
          )}

          {section === 'users' && (
            <UsersSection
              isDemo={isDemo}
              canAdmin={canAdmin}
              canManageOwners={canManageOwners}
              canViewUsers={canViewUsers}
              principal={principal}
              users={users}
              usersLoading={usersLoading}
              usersBusy={usersBusy}
              usersError={usersError}
              newUserEmail={newUserEmail}
              onNewUserEmailChange={setNewUserEmail}
              newUserPassword={newUserPassword}
              onNewUserPasswordChange={setNewUserPassword}
              newUserRole={newUserRole}
              onNewUserRoleChange={setNewUserRole}
              onCreateUser={(e) => void handleCreateUser(e)}
              onUserCreateSource={(source) => {
                userCreateSourceRef.current = source;
              }}
              onUpdateUserRole={(u, role, details) =>
                void handleUpdateUserRole(u, role, details)
              }
              onToggleUserDisabled={(u, details) => void handleToggleUserDisabled(u, details)}
              onDeleteUser={(u, details) => void handleDeleteUser(u, details)}
            />
          )}

          {section === 'agents' && (
            <AgentsSection
              isDemo={isDemo}
              canAdmin={canAdmin}
              canQueryAudit={canQueryAudit}
              baseOrigin={baseOrigin}
              onPivotExplorer={onPivotExplorer}
              auditVerify={auditVerify}
              auditVerifying={auditVerifying}
              onVerifyAuditChain={() => void handleVerifyAuditChain()}
              keysLoading={keysLoading}
              keysBusy={keysBusy}
              keysError={keysError}
              agentName={agentName}
              onAgentNameChange={setAgentName}
              agentPerm={agentPerm}
              onAgentPermChange={setAgentPerm}
              agentRpm={agentRpm}
              onAgentRpmChange={setAgentRpm}
              agentExpiryDays={agentExpiryDays}
              onAgentExpiryDaysChange={setAgentExpiryDays}
              onCreateAgentKeySubmit={handleCreateAgentKeySubmit}
              onAgentKeySource={(source) => {
                agentKeySourceRef.current = source;
              }}
              mintedAgentKey={mintedAgentKey}
              agentKeys={agentKeys}
              onRevokeKey={(k, details) => void handleRevokeKey(k, details)}
              mcpSnippetTab={mcpSnippetTab}
              onMcpSnippetTabChange={setMcpSnippetTab}
              mcpSnippets={mcpSnippets}
              auditRows={auditRows}
              auditEntries={auditEntries}
              auditLoading={auditLoading}
              auditError={auditError}
              auditActorFilter={auditActorFilter}
              onAuditActorFilterChange={setAuditActorFilter}
              auditVirtual={auditVirtual}
            />
          )}

          {section === 'keys' && (
            <KeysSection
              api={api}
              isDemo={isDemo}
              canAdmin={canAdmin}
              canManageOwners={canManageOwners}
              keys={keys}
              keysLoading={keysLoading}
              onKeysChange={setKeys}
            />
          )}
        </div>
      </div>

      <AlertDialog
        open={Boolean(pendingAction)}
        container={typeof document !== 'undefined' ? document.body : undefined}
        onOpenChange={(nextOpen) => {
          if (!nextOpen && !confirmBusy) {
            setPendingAction(null);
          }
        }}
      >
        <AlertDialogBackdrop />
        <AlertDialogContent container={typeof document !== 'undefined' ? document.body : undefined}>
          <AlertDialogTitle>{confirmMeta.title}</AlertDialogTitle>
          <AlertDialogDescription>{confirmMeta.description}</AlertDialogDescription>
          <div className="sbx-m3b-alert-actions">
            <AlertDialogClose value="cancel" className="sbx-btn" disabled={confirmBusy}>
              Cancel
            </AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              className={confirmMeta.danger ? 'sbx-btn sbx-btn-danger' : 'sbx-btn sbx-btn-primary'}
              disabled={confirmBusy}
              data-agent-confirm={confirmMeta.confirmText}
              action={async (_event, details) => {
                if (!pendingAction) return;
                const allowed = guardAgentChange(
                  { source: details.source, reason: 'confirm' },
                  {
                    requireConfirm: true,
                    confirmed: true,
                    isDemo,
                    label: confirmMeta.confirmText,
                  }
                );
                if (!allowed) {
                  setPendingAction(null);
                  return;
                }
                setConfirmBusy(true);
                try {
                  switch (pendingAction.kind) {
                    case 'cleanup':
                      await executeConfirmCleanup();
                      break;
                    case 'create_agent_key':
                      await executeCreateAgentKey(
                        pendingAction.name,
                        pendingAction.perm,
                        pendingAction.rpm,
                        pendingAction.expiryDays
                      );
                      break;
                    case 'revoke_key':
                      await executeRevokeKey(pendingAction.record);
                      break;
                    case 'delete_user':
                      await executeDeleteUser(pendingAction.user);
                      break;
                    case 'update_user_role':
                      await executeUpdateUserRole(pendingAction.user, pendingAction.role);
                      break;
                    case 'toggle_user_disabled':
                      await executeToggleUserDisabled(pendingAction.user, pendingAction.disabled);
                      break;
                    case 'delete_webhook':
                      await executeDeleteWebhook(pendingAction.hook);
                      break;
                    case 'create_repo_integration':
                      await executeCreateRepoIntegration();
                      break;
                    case 'create_cloud_integration':
                      await executeCreateCloudIntegration();
                      break;
                    case 'delete_integration':
                      await executeDeleteIntegration(pendingAction.integration);
                      break;
                  }
                  recordAgentTelemetry({
                    kind: 'action',
                    name: `settings.${pendingAction.kind}`,
                    detail: { confirmed: true, source: details.source },
                  });
                } finally {
                  setConfirmBusy(false);
                  setPendingAction(null);
                }
              }}
            >
              {confirmMeta.buttonLabel}
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </Modal>
  );
}
