import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
  KeyScope,
  Principal,
  RoleType,
  SelectedResource,
  SettingsResponse,
  SettingsSectionId,
  UserRecord,
  WebhookProvider,
} from '../types';
import { formatBytes, formatNsTimestamp, formatRelativeAge } from '../utils/format';
import { highlightCode } from '../utils/highlight';
import {
  IconCheck,
  IconClose,
  IconCopy,
  IconRefresh,
  IconSettings,
  IconShieldCheck,
} from './Icons';
import { Modal } from './Dialog';
import { Select } from './Select';
import { Switch } from './Switch';
import { SectionSpinner, TableSkeleton } from './Skeleton';
import { toast } from './ToastHost';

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

const SECTIONS: Array<{ id: SettingsSectionId; label: string }> = [
  { id: 'alerts', label: 'Alerts & Webhooks' },
  { id: 'repos', label: 'Connected Repos' },
  { id: 'cloud', label: 'Cloud & Edge' },
  { id: 'storage', label: 'Storage & Retention' },
  { id: 'users', label: 'Users & Permissions' },
  { id: 'agents', label: 'AI Agents & Audit Trail' },
  { id: 'keys', label: 'API Keys' },
];

const ROLE_OPTIONS: Array<{ value: RoleType; label: string; hint: string }> = [
  { value: 'owner', label: 'owner', hint: 'full org + storage' },
  { value: 'admin', label: 'admin', hint: 'ops, rules, non-owners' },
  { value: 'operator', label: 'operator', hint: 'integrations & cleanup' },
  { value: 'analyst', label: 'analyst', hint: 'triage, cases & audit' },
  { value: 'viewer', label: 'viewer', hint: 'read-only telemetry' },
];

const NON_PRIVILEGED_ROLE_OPTIONS = ROLE_OPTIONS.filter(
  (r) => r.value !== 'owner' && r.value !== 'admin'
);

const AGENT_PERM_OPTIONS: Array<{ value: AgentPermissions; label: string; hint: string }> = [
  { value: 'read', label: 'read', hint: 'SiQL, posture, traces' },
  { value: 'triage', label: 'triage', hint: 'stories, findings, baselines' },
  { value: 'ops_admin', label: 'ops_admin', hint: 'mappings, retention, cleanup' },
];

const WEBHOOK_EVENTS = [
  { id: 'attack_story', label: 'Attack Stories' },
  { id: 'behavioral_anomaly', label: 'Behavioral Anomalies' },
  { id: 'ci_gate_failed', label: 'CI Gate Failures' },
  { id: 'signal', label: 'SIEM Signals' },
] as const;

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

function isOwnerPrincipal(p: Principal | null, isDemo: boolean): boolean {
  if (!p || isDemo) return false;
  const role = (p.role ?? '').toLowerCase();
  if (role === 'owner') return true;
  if (!p.user_id && p.scope === 'admin' && p.bootstrap_owner) return true;
  return false;
}

function isAdminPrincipal(p: Principal | null, isDemo: boolean): boolean {
  if (!p || isDemo) return false;
  const role = (p.role ?? '').toLowerCase();
  if (role === 'owner' || role === 'admin') return true;
  return !p.user_id && p.scope === 'admin';
}

function isOperatorPrincipal(p: Principal | null, isDemo: boolean): boolean {
  if (!p || isDemo) return false;
  const role = (p.role ?? '').toLowerCase();
  if (role === 'owner' || role === 'admin' || role === 'operator') return true;
  return !p.user_id && p.scope === 'admin';
}

function canQueryAuditPrincipal(p: Principal | null, isDemo: boolean): boolean {
  if (isDemo) return true;
  if (!p) return false;
  const role = (p.role ?? '').toLowerCase();
  if (role === 'owner' || role === 'admin' || role === 'analyst') return true;
  return !p.user_id && p.scope === 'admin';
}

function isPrivilegedRole(role: string): boolean {
  const r = role.toLowerCase();
  return r === 'owner' || r === 'admin';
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
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const tabRefs = useRef<Partial<Record<SettingsSectionId, HTMLButtonElement | null>>>({});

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
  }, [open, section]);

  const selectSection = (next: SettingsSectionId) => {
    setSection(next);
    onSectionChange?.(next);
  };

  const copyText = (id: string, text: string) => {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedId(id);
    toast.success('Copied to clipboard');
    window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1600);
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
  const [whTestResult, setWhTestResult] = useState<Record<string, { ok: boolean; text: string }>>(
    {}
  );

  // --- 2 & 3. Integrations (Repos + Cloud & Edge) state ---
  const [integrations, setIntegrations] = useState<Integration[] | null>(null);
  const [intLoading, setIntLoading] = useState(false);
  const [intBusyId, setIntBusyId] = useState<string | null>(null);
  const [intError, setIntError] = useState<string | null>(null);
  const [discoveryById, setDiscoveryById] = useState<Record<string, DiscoveryResult>>({});
  const [targetByResKey, setTargetByResKey] = useState<Record<string, string>>({});

  // New repo integration form
  const [repoProvider, setRepoProvider] = useState<'github' | 'gitlab'>('github');
  const [repoName, setRepoName] = useState('');
  const [repoOrgOrUrl, setRepoOrgOrUrl] = useState('');
  const [repoToken, setRepoToken] = useState('');

  // New cloud integration form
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
  const settingsLoadGenRef = useRef(0);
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
  const [k2ConsumeEnabled, setK2ConsumeEnabled] = useState(false);
  const [k2StreamId, setK2StreamId] = useState('');
  const [k2StartAt, setK2StartAt] = useState('latest');
  const [k2Token, setK2Token] = useState('');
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
  const [mintedApiKey, setMintedApiKey] = useState<string | null>(null);

  const [agentName, setAgentName] = useState('secops-triage-bot');
  const [agentPerm, setAgentPerm] = useState<AgentPermissions>('read');
  const [agentRpm, setAgentRpm] = useState('120');
  const [agentExpiryDays, setAgentExpiryDays] = useState('90');
  const [mcpSnippetTab, setMcpSnippetTab] = useState<'http' | 'stdio'>('http');

  const [apiKeyName, setApiKeyName] = useState('prod-otel-collector');
  const [apiKeyScope, setApiKeyScope] = useState<KeyScope>('ingest');

  const [auditEntries, setAuditEntries] = useState<AuditLogEntry[] | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditActorFilter, setAuditActorFilter] = useState('all');
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResult | null>(null);
  const [auditVerifying, setAuditVerifying] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  // Reset session-scoped cached secrets & results whenever principal/tenant/demo changes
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
    setMintedApiKey(null);
    setAuditEntries(null);
    setAuditVerify(null);
    setAuditError(null);
  }, [sessionKey]);

  // --- Section Loaders ---

  const loadWebhooks = useCallback(async () => {
    if (isDemo || !canAdmin) {
      setWebhooks([]);
      return;
    }
    setWhLoading(true);
    setWhError(null);
    try {
      const res = await api.listAlertWebhooks();
      setWebhooks(res.webhooks ?? []);
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Failed to load webhooks.');
      setWebhooks([]);
    } finally {
      setWhLoading(false);
    }
  }, [api, isDemo, canAdmin]);

  const loadIntegrations = useCallback(async () => {
    if (!canViewIntegrations) {
      setIntegrations([]);
      setIntError(null);
      return;
    }
    setIntLoading(true);
    setIntError(null);
    try {
      const res = await api.listIntegrations();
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
      setIntError(err instanceof Error ? err.message : 'Failed to load integrations.');
      setIntegrations([]);
    } finally {
      setIntLoading(false);
    }
  }, [api, canViewIntegrations]);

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
      setK2ConsumeEnabled(Boolean(ts.k2_consume_enabled));
      setK2StreamId(ts.k2_stream_id ?? '');
      setK2StartAt(ts.k2_start_at || 'latest');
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

  const loadSettings = useCallback(async () => {
    const gen = ++settingsLoadGenRef.current;
    setSettingsLoading(true);
    setSettingsError(null);
    try {
      const res = await api.getSettings();
      if (settingsLoadGenRef.current !== gen) return;
      applySettingsToForm(res);
    } catch (err) {
      if (settingsLoadGenRef.current !== gen) return;
      setSettingsError(err instanceof Error ? err.message : 'Failed to load settings.');
    } finally {
      if (settingsLoadGenRef.current === gen) {
        setSettingsLoading(false);
      }
    }
  }, [api, applySettingsToForm]);

  const loadUsers = useCallback(async () => {
    if (!canViewUsers) {
      setUsers([]);
      setUsersError(null);
      return;
    }
    setUsersLoading(true);
    setUsersError(null);
    try {
      const res = await api.listUsers();
      setUsers(res.users ?? []);
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : 'Failed to load users.');
      setUsers([]);
    } finally {
      setUsersLoading(false);
    }
  }, [api, canViewUsers]);

  const loadKeys = useCallback(async () => {
    if (isDemo || !canAdmin) {
      setKeys([]);
      return;
    }
    setKeysLoading(true);
    setKeysError(null);
    try {
      const res = await api.listKeys();
      setKeys(res.keys ?? []);
    } catch (err) {
      setKeysError(err instanceof Error ? err.message : 'Failed to load API keys.');
      setKeys([]);
    } finally {
      setKeysLoading(false);
    }
  }, [api, isDemo, canAdmin]);

  const loadAudit = useCallback(
    async (actorType: string) => {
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
        });
        setAuditEntries(res.entries ?? []);
      } catch (err) {
        setAuditError(err instanceof Error ? err.message : 'Failed to load audit log.');
        setAuditEntries([]);
      } finally {
        setAuditLoading(false);
      }
    },
    [api, canQueryAudit]
  );

  // Load section data lazily when modal opens or active section changes
  useEffect(() => {
    if (!open) return;
    if (section === 'alerts') {
      void loadWebhooks();
    } else if (section === 'repos') {
      void loadIntegrations();
    } else if (section === 'cloud') {
      void loadIntegrations();
    } else if (section === 'storage') {
      void loadSettings();
    } else if (section === 'users') {
      void loadUsers();
    } else if (section === 'agents') {
      void loadAudit(auditActorFilter);
      if (!isDemo && canAdmin) void loadKeys();
    } else if (section === 'keys') {
      void loadKeys();
    }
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

  const handleDeleteWebhook = async (id: string) => {
    if (isDemo || !canAdmin) return;
    setWhBusy(true);
    try {
      await api.deleteAlertWebhook(id);
      setWebhooks((prev) => (prev ?? []).filter((w) => w.id !== id));
      toast.info('Webhook deleted');
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Failed to delete webhook.');
    } finally {
      setWhBusy(false);
    }
  };

  const handleCreateRepoIntegration = async (e: React.FormEvent) => {
    e.preventDefault();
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

  const handleCreateCloudIntegration = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    setIntBusyId('create-cloud');
    setIntError(null);
    try {
      const isAws = cloudProvider === 'aws';
      const config: Record<string, unknown> = isAws
        ? { region: awsRegion.trim() || 'eu-west-1', ...(awsAccountId.trim() ? { account_id: awsAccountId.trim() } : {}) }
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

  const handleDiscoverIntegration = async (id: string) => {
    if (!canViewIntegrations) return;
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
                  resources.length > 0
                    ? resources
                    : (res.integration ?? it).discovered,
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
    name: string,
    opts?: { attachK2?: boolean }
  ) => {
    if (isDemo || !canAdmin) return;
    const key = `${integ.id}:${resId}`;
    const targetId = (targetByResKey[key] ?? '').trim();
    if (!opts?.attachK2 && !targetId) {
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
          ...(opts?.attachK2
            ? { attach_k2: true, k2_start_at: 'latest' }
            : {
                target_asset_type:
                  kind === 'rds_instance' || kind === 'elasticache' ? 'datastore' : 'service',
                target_asset_id: targetId,
              }),
        },
      ];
      const res = await api.updateIntegration(integ.id, { selected: nextSelected });
      setIntegrations((prev) => (prev ?? []).map((it) => (it.id === integ.id ? res.integration : it)));
      if (res.k2_attached) {
        toast.success(`Attached Cloudflare K2 stream ${name}`);
      } else {
        toast.success(`Linked ${name} -> ${targetId}`);
      }
    } catch (err) {
      setIntError(err instanceof Error ? err.message : 'Failed to save link.');
    } finally {
      setIntBusyId(null);
    }
  };

  const handleDeleteIntegration = async (id: string) => {
    if (isDemo || !canAdmin) return;
    setIntBusyId(id);
    try {
      await api.deleteIntegration(id);
      setIntegrations((prev) => (prev ?? []).filter((it) => it.id !== id));
      toast.info('Integration removed');
    } catch (err) {
      setIntError(err instanceof Error ? err.message : 'Failed to delete integration.');
    } finally {
      setIntBusyId(null);
    }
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
        k2_consume_enabled: k2ConsumeEnabled,
        ...(k2StreamId.trim() ? { k2_stream_id: k2StreamId.trim() } : {}),
        k2_start_at: k2StartAt,
        ...(k2Token.trim() ? { k2_token: k2Token.trim() } : {}),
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
      setK2Token('');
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

  const handleConfirmCleanup = async () => {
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

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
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

  const handleUpdateUserRole = async (u: UserRecord, role: RoleType) => {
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

  const handleToggleUserDisabled = async (u: UserRecord) => {
    if (isDemo || !canAdmin) return;
    setUsersBusy(true);
    setUsersError(null);
    const nextDisabled = !u.disabled_at;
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

  const handleDeleteUser = async (u: UserRecord) => {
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

  const handleCreateAgentKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    setKeysBusy(true);
    setKeysError(null);
    try {
      const cleanName = agentName.trim() || 'ai-agent';
      const res = await api.createKey(cleanName, 'agent', {
        agent_name: cleanName,
        agent_permissions: agentPerm,
        rate_limit_rpm: Math.max(10, Number.parseInt(agentRpm, 10) || 120),
        expires_in_days: Number.parseInt(agentExpiryDays, 10) || undefined,
      });
      setMintedAgentKey(res.plain_key);
      setKeys((prev) => [res.record, ...(prev ?? [])]);
      toast.success(`Minted agent key for ${cleanName}`);
    } catch (err) {
      setKeysError(err instanceof Error ? err.message : 'Failed to mint agent key.');
    } finally {
      setKeysBusy(false);
    }
  };

  const handleCreateApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    setKeysBusy(true);
    setKeysError(null);
    try {
      const res = await api.createKey(apiKeyName.trim() || 'api-key', apiKeyScope);
      setMintedApiKey(res.plain_key);
      setKeys((prev) => [res.record, ...(prev ?? [])]);
      toast.success(`Minted ${apiKeyScope} API key`);
    } catch (err) {
      setKeysError(err instanceof Error ? err.message : 'Failed to mint API key.');
    } finally {
      setKeysBusy(false);
    }
  };

  const handleRevokeKey = async (id: string) => {
    if (isDemo || !canAdmin) return;
    setKeysBusy(true);
    setKeysError(null);
    try {
      await api.revokeKey(id);
      setKeys((prev) => (prev ?? []).filter((k) => k.id !== id));
      toast.info('Key revoked');
    } catch (err) {
      setKeysError(err instanceof Error ? err.message : 'Failed to revoke key.');
    } finally {
      setKeysBusy(false);
    }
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
  const regularKeys = useMemo(
    () => (keys ?? []).filter((k) => k.scope !== 'agent' && !k.revoked_at),
    [keys]
  );

  // Live monthly storage cost estimate (Zstd ~7.5x compression ratio)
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

  const baseOrigin = typeof window !== 'undefined' ? window.location.origin : 'https://app.siembox.com';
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

  const apiKeyScopeOptions: Array<{ value: KeyScope; label: string; hint: string }> =
    canManageOwners
      ? [
          { value: 'ingest', label: 'ingest', hint: 'write-only OTLP/logs' },
          { value: 'query', label: 'query', hint: 'read & SiQL' },
          { value: 'admin', label: 'admin', hint: 'rules, integrations, keys' },
        ]
      : [
          { value: 'ingest', label: 'ingest', hint: 'write-only OTLP/logs' },
          { value: 'query', label: 'query', hint: 'read & SiQL' },
        ];

  return (
    <Modal
      open={open}
      onClose={onClose}
      ariaLabel="Workspace Settings"
      width="min(960px, 94vw)"
      className="sbx-modal-fixed-lg"
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
          <IconSettings size={15} />
          <span className="sbx-panel-title">Settings</span>
          <span className="sbx-kbd sbx-hide-mobile">Ctrl+,</span>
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
        {/* Left Category Rail */}
        <nav className="sbx-settings-rail" aria-label="Settings sections">
          {SECTIONS.map((item) => (
            <button
              key={item.id}
              ref={(el) => {
                tabRefs.current[item.id] = el;
              }}
              type="button"
              data-testid={`settings-tab-${item.id}`}
              className={`sbx-settings-nav-btn ${section === item.id ? 'active' : ''}`}
              aria-current={section === item.id ? 'page' : undefined}
              onClick={() => selectSection(item.id)}
            >
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        {/* Right Section Content Pane */}
        <div className="sbx-settings-pane" data-testid={`settings-pane-${section}`}>
          {/* 1. ALERTS & WEBHOOKS */}
          {section === 'alerts' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span className="sbx-panel-title">Alerts &amp; Webhooks</span>
                {whLoading && <SectionSpinner label="Loading" />}
              </div>

              {isDemo || !canAdmin ? (
                <div className="sbx-readonly-notice" data-testid="settings-alerts-readonly">
                  <strong>{isDemo ? 'Read-only demo.' : 'Admin access required.'}</strong> Outbound
                  webhook URLs and signing secrets require an authenticated admin or owner session.
                </div>
              ) : (
                <>
                  {whError && <div className="sbx-toast" role="alert">{whError}</div>}
                  <div className="sbx-table-wrap">
                    <table className="sbx-table sbx-table-compact">
                      <thead>
                        <tr>
                          <th>Name</th>
                          <th>Provider</th>
                          <th>Masked URL</th>
                          <th>Severity</th>
                          <th>Last Delivery</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        {webhooks === null && whLoading ? (
                          <TableSkeleton columns={6} rows={2} />
                        ) : (webhooks ?? []).length === 0 ? (
                          <tr>
                            <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}>
                              No outbound alert webhooks configured.
                            </td>
                          </tr>
                        ) : (
                          (webhooks ?? []).map((hook) => (
                            <tr key={hook.id}>
                              <td style={{ fontWeight: 500 }}>{hook.name}</td>
                              <td>
                                <span className="sbx-badge sbx-badge-low mono">
                                  {hook.provider.toUpperCase()}
                                </span>
                              </td>
                              <td className="mono sbx-cell-truncate" style={{ maxWidth: 210, fontSize: 11 }}>
                                {hook.url}
                              </td>
                              <td>
                                <span className="sbx-badge sbx-badge-high">
                                  {hook.min_severity.toUpperCase()}
                                </span>
                              </td>
                              <td className="mono" style={{ fontSize: 11 }}>
                                {whTestResult[hook.id]
                                  ? whTestResult[hook.id].text
                                  : hook.last_status_code
                                  ? `HTTP ${hook.last_status_code}`
                                  : 'Never sent'}
                              </td>
                              <td style={{ textAlign: 'right' }}>
                                <div style={{ display: 'inline-flex', gap: 4 }}>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={whBusy}
                                    onClick={() => void handleTestWebhook(hook.id)}
                                  >
                                    Test
                                  </button>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={whBusy}
                                    onClick={() => void handleDeleteWebhook(hook.id)}
                                  >
                                    Delete
                                  </button>
                                </div>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>

                  <form className="sbx-settings-card" onSubmit={(e) => void handleCreateWebhook(e)}>
                    <div className="sbx-settings-grid-2">
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span className="sbx-kpi-label">Webhook name</span>
                        <input
                          aria-label="Settings Webhook Name"
                          className="sbx-input"
                          required
                          placeholder="SOC Slack"
                          value={whName}
                          onChange={(e) => setWhName(e.target.value)}
                        />
                      </label>
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span className="sbx-kpi-label">Provider</span>
                        <Select
                          ariaLabel="Settings Webhook Provider"
                          value={whProvider}
                          options={[
                            { value: 'slack', label: 'Slack (Block Kit)' },
                            { value: 'discord', label: 'Discord (Embed)' },
                            { value: 'pagerduty', label: 'PagerDuty (Events v2)' },
                            { value: 'generic', label: 'Generic (HMAC-SHA256)' },
                          ]}
                          onChange={(v) => setWhProvider(v as WebhookProvider)}
                        />
                      </label>
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span className="sbx-kpi-label">Destination URL</span>
                        <input
                          aria-label="Settings Webhook URL"
                          className="sbx-input mono"
                          required
                          placeholder="https://hooks.slack.com/services/..."
                          value={whUrl}
                          onChange={(e) => setWhUrl(e.target.value)}
                        />
                      </label>
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span className="sbx-kpi-label">Min severity</span>
                        <Select
                          ariaLabel="Settings Webhook Severity"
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
                    </div>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Signing secret / routing key (optional)</span>
                      <input
                        aria-label="Settings Webhook Secret"
                        type="password"
                        className="sbx-input mono"
                        placeholder="Optional HMAC secret or PagerDuty key"
                        value={whSecret}
                        onChange={(e) => setWhSecret(e.target.value)}
                      />
                    </label>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                        {WEBHOOK_EVENTS.map((ev) => (
                          <label key={ev.id} className="sbx-checkbox-label">
                            <input
                              type="checkbox"
                              className="sbx-checkbox"
                              checked={whEvents.includes(ev.id)}
                              onChange={() =>
                                setWhEvents((prev) =>
                                  prev.includes(ev.id)
                                    ? prev.filter((x) => x !== ev.id)
                                    : [...prev, ev.id]
                                )
                              }
                            />
                            <span>{ev.label}</span>
                          </label>
                        ))}
                      </div>
                      <button type="submit" className="sbx-btn sbx-btn-primary" disabled={whBusy}>
                        Add Webhook
                      </button>
                    </div>
                  </form>
                </>
              )}
            </>
          )}

          {/* 2. CONNECTED REPOS (GitHub & GitLab) */}
          {section === 'repos' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span className="sbx-panel-title">Connected Repos</span>
                {intLoading && <SectionSpinner label="Loading" />}
              </div>

              {isDemo && (
                <div className="sbx-readonly-notice">
                  Read-only demo: run Discover for a zero-network repository preview. Saving links
                  requires an admin session.
                </div>
              )}
              {!isDemo && !canViewIntegrations ? (
                <div className="sbx-readonly-notice" data-testid="settings-repos-readonly">
                  <strong>Operator, admin, or owner role required.</strong> Viewing and syncing
                  connected repositories is restricted to SRE operators, admins, and owners.
                </div>
              ) : (
                <>
                  {intError && <div className="sbx-toast" role="alert">{intError}</div>}

              {repoIntegrations.length === 0 && !intLoading ? (
                <div className="sbx-settings-card" style={{ color: 'var(--text-muted)', fontSize: 12 }}>
                  No GitHub or GitLab integrations connected yet.
                </div>
              ) : (
                repoIntegrations.map((it) => {
                  const disc = discoveryById[it.id];
                  const resources = disc?.resources ?? it.discovered ?? [];
                  return (
                    <div key={it.id} className="sbx-settings-card" data-testid={`integration-card-${it.id}`}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 }}>
                          <span className="sbx-badge sbx-badge-low mono">{it.provider.toUpperCase()}</span>
                          <strong style={{ fontSize: 12.5 }}>{it.name}</strong>
                          <span className={`sbx-badge ${it.status === 'connected' ? 'sbx-badge-ok' : 'sbx-badge-high'}`}>
                            {it.status}
                          </span>
                          {disc?.synthetic_preview && (
                            <span className="sbx-badge sbx-badge-low">DEMO PREVIEW</span>
                          )}
                        </div>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            disabled={intBusyId === it.id}
                            onClick={() => void handleDiscoverIntegration(it.id)}
                          >
                            <IconRefresh size={11} /> Discover
                          </button>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            disabled={isDemo || !canAdmin || intBusyId === it.id}
                            title={isDemo ? 'Read-only demo' : undefined}
                            onClick={() => void handleDeleteIntegration(it.id)}
                          >
                            Delete
                          </button>
                        </div>
                      </div>

                      {resources.length > 0 && (
                        <div style={{ display: 'grid', gap: 6 }}>
                          {resources.map((r) => {
                            const key = `${it.id}:${r.id}`;
                            const existingLink = (it.selected ?? []).find((s) => s.id === r.id);
                            return (
                              <div key={r.id} className="sbx-dossier-baseline-row">
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flexWrap: 'wrap' }}>
                                  <span className="mono" style={{ fontSize: 11.5 }}>{r.name}</span>
                                  {r.language && (
                                    <span className="sbx-badge sbx-badge-low">{r.language}</span>
                                  )}
                                  {existingLink?.target_asset_id && (
                                    <span className="sbx-badge sbx-badge-ok mono">
                                      service:{existingLink.target_asset_id}
                                    </span>
                                  )}
                                </div>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', maxWidth: '100%' }}>
                                  <input
                                    aria-label={`Target service for ${r.name}`}
                                    className="sbx-input sbx-input-compact mono"
                                    style={{ width: 'min(136px, 100%)' }}
                                    disabled={isDemo || !canAdmin}
                                    placeholder="checkout-api"
                                    value={targetByResKey[key] ?? ''}
                                    onChange={(e) =>
                                      setTargetByResKey((prev) => ({
                                        ...prev,
                                        [key]: e.target.value,
                                      }))
                                    }
                                  />
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={isDemo || !canAdmin || intBusyId === key}
                                    onClick={() => void handleLinkResource(it, r.id, r.kind || 'repo', r.name)}
                                  >
                                    Link
                                  </button>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}

                      {disc?.ci_snippet && (
                        <div style={{ display: 'grid', gap: 4 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <span className="sbx-kpi-label">Generated CI Scan Snippet</span>
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              onClick={() => copyText(`ci-${it.id}`, disc.ci_snippet!)}
                            >
                              {copiedId === `ci-${it.id}` ? <IconCheck size={11} /> : <IconCopy size={11} />}
                              {copiedId === `ci-${it.id}` ? 'Copied' : 'Copy'}
                            </button>
                          </div>
                          <pre
                            className="sbx-pre"
                            style={{ maxHeight: 140 }}
                            dangerouslySetInnerHTML={{ __html: highlightCode('yaml', disc.ci_snippet) }}
                          />
                        </div>
                      )}
                    </div>
                  );
                })
              )}

              <form className="sbx-settings-card" onSubmit={(e) => void handleCreateRepoIntegration(e)}>
                <div className="sbx-panel-title">Connect GitHub or GitLab</div>
                <div className="sbx-settings-grid-2">
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Provider</span>
                    <Select
                      ariaLabel="Repo Integration Provider"
                      value={repoProvider}
                      disabled={isDemo || !canAdmin}
                      options={[
                        { value: 'github', label: 'GitHub' },
                        { value: 'gitlab', label: 'GitLab' },
                      ]}
                      onChange={(v) => setRepoProvider(v as 'github' | 'gitlab')}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Display name</span>
                    <input
                      aria-label="Repo Integration Name"
                      className="sbx-input"
                      required
                      disabled={isDemo || !canAdmin}
                      placeholder="Acme GitHub Org"
                      value={repoName}
                      onChange={(e) => setRepoName(e.target.value)}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">
                      {repoProvider === 'github' ? 'Org or Enterprise URL (optional)' : 'GitLab URL (optional)'}
                    </span>
                    <input
                      aria-label="Repo Org or Base URL"
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      placeholder={repoProvider === 'github' ? 'acme' : 'https://gitlab.com'}
                      value={repoOrgOrUrl}
                      onChange={(e) => setRepoOrgOrUrl(e.target.value)}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Access Token (encrypted at rest)</span>
                    <input
                      aria-label="Repo Access Token"
                      type="password"
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      placeholder={repoProvider === 'github' ? 'github_pat_...' : 'glpat-...'}
                      value={repoToken}
                      onChange={(e) => setRepoToken(e.target.value)}
                    />
                  </label>
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !canAdmin || intBusyId === 'create-repo'}
                  >
                    {isDemo ? 'Read-only demo' : 'Connect Repository Provider'}
                  </button>
                </div>
              </form>
                </>
              )}
            </>
          )}

          {/* 3. CLOUD & EDGE (AWS & Cloudflare) */}
          {section === 'cloud' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span className="sbx-panel-title">Cloud &amp; Edge</span>
                {intLoading && <SectionSpinner label="Loading" />}
              </div>

              {isDemo && (
                <div className="sbx-readonly-notice">
                  Read-only demo: Discover runs zero-network synthetic AWS &amp; Cloudflare resource
                  enumeration.
                </div>
              )}
              {!isDemo && !canViewIntegrations ? (
                <div className="sbx-readonly-notice" data-testid="settings-cloud-readonly">
                  <strong>Operator, admin, or owner role required.</strong> Viewing and discovering
                  AWS and Cloudflare resources is restricted to SRE operators, admins, and owners.
                </div>
              ) : (
                <>
                  {intError && <div className="sbx-toast" role="alert">{intError}</div>}

              {cloudIntegrations.length === 0 && !intLoading ? (
                <div className="sbx-settings-card" style={{ color: 'var(--text-muted)', fontSize: 12 }}>
                  No AWS or Cloudflare integrations connected yet.
                </div>
              ) : (
                cloudIntegrations.map((it) => {
                  const disc = discoveryById[it.id];
                  const resources = disc?.resources ?? it.discovered ?? [];
                  return (
                    <div key={it.id} className="sbx-settings-card" data-testid={`integration-card-${it.id}`}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 }}>
                          <span className="sbx-badge sbx-badge-low mono">{it.provider.toUpperCase()}</span>
                          <strong style={{ fontSize: 12.5 }}>{it.name}</strong>
                          <span className={`sbx-badge ${it.status === 'connected' ? 'sbx-badge-ok' : 'sbx-badge-high'}`}>
                            {it.status}
                          </span>
                          {it.has_r2_keys && <span className="sbx-badge sbx-badge-ok">R2 KEYS</span>}
                        </div>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            disabled={intBusyId === it.id}
                            onClick={() => void handleDiscoverIntegration(it.id)}
                          >
                            <IconRefresh size={11} /> Discover
                          </button>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            disabled={isDemo || !canAdmin || intBusyId === it.id}
                            onClick={() => void handleDeleteIntegration(it.id)}
                          >
                            Delete
                          </button>
                        </div>
                      </div>

                      {resources.length > 0 && (
                        <div style={{ display: 'grid', gap: 6 }}>
                          {resources.map((r) => {
                            const key = `${it.id}:${r.id}`;
                            return (
                              <div key={r.id} className="sbx-dossier-baseline-row">
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flexWrap: 'wrap' }}>
                                  <span className="sbx-badge sbx-badge-low mono">{r.kind}</span>
                                  <span className="mono sbx-wrap-anywhere" style={{ fontSize: 11.5 }}>{r.name}</span>
                                  {r.region && (
                                    <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                                      {r.region}
                                    </span>
                                  )}
                                </div>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', maxWidth: '100%' }}>
                                  {r.kind === 'cf_r2_bucket' && (
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      onClick={() =>
                                        handlePrefillR2(
                                          r.endpoint || disc?.suggested_r2?.endpoint || '',
                                          r.name
                                        )
                                      }
                                    >
                                      Use for R2
                                    </button>
                                  )}
                                  {r.kind === 'cf_k2_stream' && (
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      disabled={isDemo || !canAdmin || intBusyId === key}
                                      onClick={() =>
                                        void handleLinkResource(it, r.id, r.kind, r.name, {
                                          attachK2: true,
                                        })
                                      }
                                    >
                                      Attach K2
                                    </button>
                                  )}
                                  {(r.kind === 'ecs_service' ||
                                    r.kind === 'rds_instance' ||
                                    r.kind === 'elasticache' ||
                                    r.kind === 'waf_webacl') && (
                                    <>
                                      <input
                                        aria-label={`Target asset for ${r.name}`}
                                        className="sbx-input sbx-input-compact mono"
                                        style={{ width: 'min(128px, 100%)' }}
                                        disabled={isDemo || !canAdmin}
                                        placeholder="orders-db"
                                        value={targetByResKey[key] ?? ''}
                                        onChange={(e) =>
                                          setTargetByResKey((prev) => ({
                                            ...prev,
                                            [key]: e.target.value,
                                          }))
                                        }
                                      />
                                      <button
                                        type="button"
                                        className="sbx-btn sbx-btn-xs"
                                        disabled={isDemo || !canAdmin || intBusyId === key}
                                        onClick={() => void handleLinkResource(it, r.id, r.kind, r.name)}
                                      >
                                        Bind
                                      </button>
                                    </>
                                  )}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })
              )}

              <form className="sbx-settings-card" onSubmit={(e) => void handleCreateCloudIntegration(e)}>
                <div className="sbx-panel-title">Connect AWS or Cloudflare</div>
                <div className="sbx-settings-grid-2">
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Provider</span>
                    <Select
                      ariaLabel="Cloud Integration Provider"
                      value={cloudProvider}
                      disabled={isDemo || !canAdmin}
                      options={[
                        { value: 'aws', label: 'AWS (ECS, RDS, ElastiCache, WAFv2)' },
                        { value: 'cloudflare', label: 'Cloudflare (Zones, R2, K2 Streams)' },
                      ]}
                      onChange={(v) => setCloudProvider(v as 'aws' | 'cloudflare')}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Display name</span>
                    <input
                      aria-label="Cloud Integration Name"
                      className="sbx-input"
                      required
                      disabled={isDemo || !canAdmin}
                      placeholder={cloudProvider === 'aws' ? 'AWS Prod eu-west-1' : 'Cloudflare Edge'}
                      value={cloudName}
                      onChange={(e) => setCloudName(e.target.value)}
                    />
                  </label>
                </div>

                {cloudProvider === 'aws' ? (
                  <div className="sbx-settings-grid-2">
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">AWS Region</span>
                      <input
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={awsRegion}
                        onChange={(e) => setAwsRegion(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Account ID (optional)</span>
                      <input
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        placeholder="123456789012"
                        value={awsAccountId}
                        onChange={(e) => setAwsAccountId(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Access Key ID</span>
                      <input
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={awsAccessKey}
                        onChange={(e) => setAwsAccessKey(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Secret Access Key</span>
                      <input
                        type="password"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={awsSecretKey}
                        onChange={(e) => setAwsSecretKey(e.target.value)}
                      />
                    </label>
                  </div>
                ) : (
                  <div className="sbx-settings-grid-2">
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Cloudflare Account ID</span>
                      <input
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={cfAccountId}
                        onChange={(e) => setCfAccountId(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">API Token (Zones/R2/K2)</span>
                      <input
                        type="password"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={cfApiToken}
                        onChange={(e) => setCfApiToken(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">R2 S3 Access Key ID (optional)</span>
                      <input
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={cfR2AccessKey}
                        onChange={(e) => setCfR2AccessKey(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">R2 S3 Secret Key (optional)</span>
                      <input
                        type="password"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={cfR2SecretKey}
                        onChange={(e) => setCfR2SecretKey(e.target.value)}
                      />
                    </label>
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !canAdmin || intBusyId === 'create-cloud'}
                  >
                    {isDemo ? 'Read-only demo' : 'Connect Cloud Provider'}
                  </button>
                </div>
              </form>
                </>
              )}
            </>
          )}

          {/* 4. STORAGE & RETENTION */}
          {section === 'storage' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="sbx-panel-title">Storage &amp; Retention</span>
                  <span className="sbx-badge sbx-badge-ok mono">
                    {(settingsData?.active_backend || storageBackend).toUpperCase()}
                  </span>
                </div>
                {settingsLoading && <SectionSpinner label="Loading" />}
              </div>

              {isDemo && (
                <div className="sbx-readonly-notice">
                  Read-only demo: live storage configuration and cost estimator shown below. Writes
                  and cleanup require an authenticated workspace.
                </div>
              )}
              {settingsError && <div className="sbx-toast" role="alert">{settingsError}</div>}

              <form className="sbx-settings-card" onSubmit={(e) => void handleSaveStorageSettings(e)}>
                <div className="sbx-settings-grid-2">
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Workspace name</span>
                    <input
                      aria-label="Workspace Name"
                      className="sbx-input"
                      disabled={isDemo || !canAdmin}
                      value={workspaceName}
                      onChange={(e) => setWorkspaceName(e.target.value)}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Cold storage backend</span>
                    <Select
                      ariaLabel="Storage Backend"
                      value={storageBackend}
                      disabled={isDemo || !settingsData?.can_manage_storage}
                      options={[
                        { value: 'local', label: 'Local Disk (Parquet + Zstd)' },
                        { value: 's3', label: 'AWS S3 (+ LRU Range Cache)' },
                        { value: 'r2', label: 'Cloudflare R2 ($0 egress + LRU Cache)' },
                      ]}
                      onChange={(v) => {
                        const next = v as 'local' | 's3' | 'r2';
                        setStorageBackend(next);
                        if (next === 's3') {
                          if (!s3Region || s3Region.toLowerCase() === 'auto') setS3Region('us-east-1');
                          setS3PathStyle(false);
                        } else if (next === 'r2') {
                          setS3Region('auto');
                          setS3PathStyle(true);
                        }
                      }}
                    />
                  </label>
                </div>

                {storageBackend !== 'local' && (
                  <div className="sbx-settings-grid-2">
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">S3 / R2 Endpoint</span>
                      <input
                        aria-label="S3 Endpoint"
                        className="sbx-input mono"
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        placeholder={
                          storageBackend === 'r2'
                            ? 'https://<ACCOUNT_ID>.r2.cloudflarestorage.com'
                            : 'https://s3.eu-west-1.amazonaws.com'
                        }
                        value={s3Endpoint}
                        onChange={(e) => setS3Endpoint(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Bucket</span>
                      <input
                        aria-label="S3 Bucket"
                        className="sbx-input mono"
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        placeholder="siembox-cold"
                        value={s3Bucket}
                        onChange={(e) => setS3Bucket(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Region</span>
                      <input
                        aria-label="S3 Region"
                        className="sbx-input mono"
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        value={s3Region}
                        onChange={(e) => setS3Region(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Key Prefix (optional)</span>
                      <input
                        aria-label="S3 Prefix"
                        className="sbx-input mono"
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        placeholder="prod/v2"
                        value={s3Prefix}
                        onChange={(e) => setS3Prefix(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Local LRU Cache (MiB)</span>
                      <input
                        aria-label="LRU Cache MiB"
                        type="number"
                        min={64}
                        className="sbx-input mono"
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        value={cacheMiB}
                        onChange={(e) => setCacheMiB(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">
                        Access Key ID {settingsData?.instance_settings?.has_s3_credentials ? '(saved)' : ''}
                      </span>
                      <input
                        aria-label="S3 Access Key"
                        className="sbx-input mono"
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        placeholder="Leave blank to keep stored key"
                        value={s3AccessKey}
                        onChange={(e) => setS3AccessKey(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Secret Access Key</span>
                      <input
                        aria-label="S3 Secret Key"
                        type="password"
                        className="sbx-input mono"
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        placeholder="Leave blank to keep stored secret"
                        value={s3SecretKey}
                        onChange={(e) => setS3SecretKey(e.target.value)}
                      />
                    </label>
                    <div style={{ gridColumn: '1 / -1' }}>
                      <Switch
                        checked={s3PathStyle}
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        onChange={setS3PathStyle}
                        label="Use path-style bucket URLs (required for Cloudflare R2 & MinIO)"
                      />
                    </div>
                  </div>
                )}

                <div className="sbx-settings-grid-3">
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Logs retention (days)</span>
                    <input
                      aria-label="Logs Retention Days"
                      type="number"
                      min={1}
                      max={3650}
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      value={logsDays}
                      onChange={(e) => setLogsDays(e.target.value)}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Spans retention (days)</span>
                    <input
                      aria-label="Spans Retention Days"
                      type="number"
                      min={1}
                      max={3650}
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      value={spansDays}
                      onChange={(e) => setSpansDays(e.target.value)}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Metrics retention (days)</span>
                    <input
                      aria-label="Metrics Retention Days"
                      type="number"
                      min={1}
                      max={3650}
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      value={metricsDays}
                      onChange={(e) => setMetricsDays(e.target.value)}
                    />
                  </label>
                </div>

                <div className="sbx-settings-grid-2">
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">
                      Tenant quota (GiB · ceiling{' '}
                      {formatBytes(settingsData?.tenant_settings?.platform_quota_bytes || 10 * GIB)})
                    </span>
                    <input
                      aria-label="Tenant Quota GiB"
                      type="number"
                      min={1}
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      value={quotaGiB}
                      onChange={(e) => setQuotaGiB(e.target.value)}
                    />
                  </label>
                  <div style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Cloudflare K2 Streams</span>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <Switch
                        checked={k2ConsumeEnabled}
                        disabled={isDemo || !canAdmin}
                        onChange={setK2ConsumeEnabled}
                        label="Consume K2 stream"
                      />
                    </div>
                  </div>
                </div>

                {k2ConsumeEnabled && (
                  <div className="sbx-settings-grid-3">
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">K2 Stream ID</span>
                      <input
                        aria-label="K2 Stream ID"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={k2StreamId}
                        onChange={(e) => setK2StreamId(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Start offset</span>
                      <Select
                        ariaLabel="K2 Start At"
                        value={k2StartAt}
                        disabled={isDemo || !canAdmin}
                        options={[
                          { value: 'latest', label: 'latest' },
                          { value: 'earliest', label: 'earliest' },
                        ]}
                        onChange={setK2StartAt}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">K2 Bearer Token</span>
                      <input
                        aria-label="K2 Token"
                        type="password"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        placeholder={settingsData?.tenant_settings?.has_k2_token ? 'Stored' : 'cf_k2_...'}
                        value={k2Token}
                        onChange={(e) => setK2Token(e.target.value)}
                      />
                    </label>
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !canAdmin || settingsBusy}
                  >
                    {isDemo ? 'Read-only demo' : settingsBusy ? 'Saving…' : 'Save Storage & Retention'}
                  </button>
                </div>
              </form>

              {/* Live Cost Estimator */}
              <div className="sbx-settings-card" data-testid="storage-cost-estimator">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="sbx-panel-title">Monthly Object Storage Estimator (7.5x Zstd)</span>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11.5 }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Daily ingest (GB/day)</span>
                    <input
                      aria-label="Estimated Daily Ingest GB"
                      type="number"
                      min={1}
                      max={10000}
                      className="sbx-input sbx-input-compact mono"
                      style={{ width: 88 }}
                      value={estDailyGb}
                      onChange={(e) => setEstDailyGb(e.target.value)}
                    />
                  </label>
                </div>
                <div className="sbx-settings-grid-3 mono tabular" style={{ fontSize: 12 }}>
                  <div className="sbx-dossier-meta-card">
                    <span className="sbx-kpi-label">Compressed Footprint</span>
                    <strong>{costEstimate.compressedGb.toFixed(1)} GB</strong>
                    <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                      from {costEstimate.rawGb.toFixed(0)} GB raw
                    </span>
                  </div>
                  <div className="sbx-dossier-meta-card">
                    <span className="sbx-kpi-label">AWS S3 Standard</span>
                    <strong>${costEstimate.s3MonthlyUsd.toFixed(2)}/mo</strong>
                    <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>$0.023 / GB-mo</span>
                  </div>
                  <div className="sbx-dossier-meta-card">
                    <span className="sbx-kpi-label">Cloudflare R2</span>
                    <strong style={{ color: 'var(--sev-ok)' }}>
                      ${costEstimate.r2MonthlyUsd.toFixed(2)}/mo
                    </strong>
                    <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>$0.015 / GB · $0 egress</span>
                  </div>
                </div>
              </div>

              {/* Safe Manual Dry-Run -> Confirm Cleanup */}
              <div className="sbx-settings-card" data-testid="storage-cleanup-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div>
                    <div className="sbx-panel-title">Manual Retention &amp; Compaction Cleanup</div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                      Always previews expired segments before deletion. Immutable audit logs are never pruned.
                    </div>
                  </div>
                  <button
                    type="button"
                    className="sbx-btn"
                    disabled={isDemo || !canOperate || cleanupBusy}
                    onClick={() => void handleDryRunCleanup()}
                  >
                    {isDemo
                      ? 'Read-only demo'
                      : !canOperate
                      ? 'Operator role required'
                      : cleanupBusy
                      ? 'Scanning…'
                      : 'Dry-Run Cleanup'}
                  </button>
                </div>

                {cleanupDryRun && (
                  <div
                    data-testid="cleanup-dryrun-preview"
                    className="sbx-dossier-meta-card mono tabular"
                    style={{ gap: 8, borderColor: 'rgba(245, 158, 11, 0.45)' }}
                  >
                    <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', fontSize: 11.5 }}>
                      <span>Expired segments: {cleanupDryRun.plan.expired_segments}</span>
                      <span>Reclaimable: {formatBytes(cleanupDryRun.plan.reclaimable_bytes)}</span>
                      <span>L0 compactable: {cleanupDryRun.plan.l0_compactable_segments}</span>
                      <span>
                        Audit logs preserved:{' '}
                        {cleanupDryRun.plan.audit_logs_preserved ? 'Yes' : 'No'}
                      </span>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => setCleanupDryRun(null)}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-danger sbx-btn-xs"
                        disabled={cleanupBusy || !cleanupDryRun.plan.confirm_token}
                        onClick={() => void handleConfirmCleanup()}
                      >
                        Confirm Cleanup
                      </button>
                    </div>
                  </div>
                )}

                {cleanupExecuted && (
                  <div
                    data-testid="cleanup-executed-summary"
                    className="sbx-dossier-meta-card mono tabular"
                    style={{ borderColor: 'rgba(16, 185, 129, 0.45)', fontSize: 11.5 }}
                  >
                    Deleted {cleanupExecuted.deleted_segments} segments · Compacted{' '}
                    {cleanupExecuted.compacted_segments} · Freed{' '}
                    {formatBytes(cleanupExecuted.freed_bytes)} · Audit logs preserved
                  </div>
                )}
              </div>
            </>
          )}

          {/* 5. USERS & PERMISSIONS (5-Role RBAC) */}
          {section === 'users' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span className="sbx-panel-title">Users &amp; Permissions</span>
                {usersLoading && <SectionSpinner label="Loading" />}
              </div>

              {isDemo && (
                <div className="sbx-readonly-notice">
                  Read-only demo: seeded 5-role RBAC roster shown below. User mutations require an
                  authenticated admin or owner.
                </div>
              )}
              {!isDemo && !canViewUsers ? (
                <div className="sbx-readonly-notice" data-testid="settings-users-readonly">
                  <strong>Admin or owner role required.</strong> Viewing and managing workspace
                  accounts is restricted to admin and owner roles.
                </div>
              ) : (
                <>
                  {usersError && <div className="sbx-toast" role="alert">{usersError}</div>}

              <div className="sbx-table-wrap">
                <table className="sbx-table sbx-table-compact">
                  <thead>
                    <tr>
                      <th>Email</th>
                      <th>Role</th>
                      <th>Status</th>
                      <th>Last Login</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {users === null && usersLoading ? (
                      <TableSkeleton columns={5} rows={4} />
                    ) : (users ?? []).length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}>
                          No users registered in this workspace.
                        </td>
                      </tr>
                    ) : (
                      (users ?? []).map((u) => {
                        const rowLocked =
                          isDemo || !canAdmin || (isPrivilegedRole(u.role) && !canManageOwners);
                        return (
                          <tr key={u.id} data-testid={`user-row-${u.email}`}>
                            <td className="mono" style={{ fontSize: 11.5 }}>{u.email}</td>
                            <td>
                              {rowLocked ? (
                                <span className="sbx-badge sbx-badge-low mono">{u.role}</span>
                              ) : (
                                <Select
                                  ariaLabel={`Role for ${u.email}`}
                                  mono
                                  value={u.role}
                                  disabled={usersBusy}
                                  options={canManageOwners ? ROLE_OPTIONS : NON_PRIVILEGED_ROLE_OPTIONS}
                                  onChange={(v) => void handleUpdateUserRole(u, v as RoleType)}
                                />
                              )}
                            </td>
                            <td>
                              <span className={`sbx-badge ${u.disabled_at ? 'sbx-badge-critical' : 'sbx-badge-ok'}`}>
                                {u.disabled_at ? 'disabled' : 'active'}
                              </span>
                            </td>
                            <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                              {u.last_login_at ? formatRelativeAge(u.last_login_at) : '—'}
                            </td>
                            <td style={{ textAlign: 'right' }}>
                              <div style={{ display: 'inline-flex', gap: 4 }}>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  disabled={rowLocked || usersBusy}
                                  onClick={() => void handleToggleUserDisabled(u)}
                                >
                                  {u.disabled_at ? 'Enable' : 'Disable'}
                                </button>
                                <button
                                  type="button"
                                  className="sbx-btn sbx-btn-danger sbx-btn-xs"
                                  disabled={rowLocked || usersBusy}
                                  aria-label={`Delete user ${u.email}`}
                                  onClick={() => void handleDeleteUser(u)}
                                >
                                  Delete
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              <form className="sbx-settings-card" onSubmit={(e) => void handleCreateUser(e)}>
                <div className="sbx-panel-title">Add Workspace User</div>
                <div className="sbx-settings-grid-3">
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Email</span>
                    <input
                      aria-label="New User Email"
                      type="email"
                      required
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      placeholder="analyst@acme-shop.com"
                      value={newUserEmail}
                      onChange={(e) => setNewUserEmail(e.target.value)}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">Password</span>
                    <input
                      aria-label="New User Password"
                      type="password"
                      required
                      minLength={8}
                      className="sbx-input"
                      disabled={isDemo || !canAdmin}
                      placeholder="Min 8 chars"
                      value={newUserPassword}
                      onChange={(e) => setNewUserPassword(e.target.value)}
                    />
                  </label>
                  <label style={{ display: 'grid', gap: 4 }}>
                    <span className="sbx-kpi-label">RBAC Role</span>
                    <Select
                      ariaLabel="New User Role"
                      mono
                      value={newUserRole}
                      disabled={isDemo || !canAdmin}
                      options={canManageOwners ? ROLE_OPTIONS : NON_PRIVILEGED_ROLE_OPTIONS}
                      onChange={(v) => setNewUserRole(v as RoleType)}
                    />
                  </label>
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !canAdmin || usersBusy}
                  >
                    {isDemo ? 'Read-only demo' : 'Add User'}
                  </button>
                </div>
              </form>
                </>
              )}
            </>
          )}

          {/* 6. AI AGENTS & AUDIT TRAIL */}
          {section === 'agents' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                <span className="sbx-panel-title">AI Agents (MCP) &amp; Immutable Audit Trail</span>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {onPivotExplorer && canQueryAudit && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => onPivotExplorer('audit | sort by seq desc | limit 100')}
                    >
                      Query in Explorer
                    </button>
                  )}
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-primary sbx-btn-xs"
                    disabled={!canQueryAudit || auditVerifying}
                    onClick={() => void handleVerifyAuditChain()}
                  >
                    <IconShieldCheck size={12} />
                    {auditVerifying ? 'Verifying…' : 'Verify Chain Integrity'}
                  </button>
                </div>
              </div>

              {auditVerify && (
                <div
                  data-testid="audit-verify-result"
                  className="sbx-dossier-meta-card mono"
                  style={{
                    borderColor: auditVerify.valid
                      ? 'rgba(16, 185, 129, 0.45)'
                      : 'rgba(244, 63, 94, 0.5)',
                    color: auditVerify.valid ? 'var(--sev-ok)' : 'var(--sev-critical-text)',
                    fontSize: 11.5,
                  }}
                >
                  {auditVerify.valid
                    ? `SHA-256 hash chain verified · ${auditVerify.checked_entries} entries intact from genesis seq=1`
                    : `Hash chain broken at seq=${auditVerify.broken_at_seq}${auditVerify.reason ? ` (${auditVerify.reason})` : ''}`}
                </div>
              )}

              {/* Agent Keys & MCP Config */}
              <div className="sbx-settings-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="sbx-panel-title">Scoped AI Agent Keys (sbx_agt_)</span>
                  {keysLoading && <SectionSpinner label="Loading" />}
                </div>

                {isDemo || !canAdmin ? (
                  <div className="sbx-readonly-notice" data-testid="settings-agents-keys-readonly">
                    <strong>{isDemo ? 'Read-only demo:' : 'Admin access required:'}</strong> minting
                    or revoking <code className="mono">sbx_agt_</code> MCP keys requires an
                    authenticated admin or owner session.
                  </div>
                ) : (
                  <>
                    {keysError && <div className="sbx-toast" role="alert">{keysError}</div>}
                    <form onSubmit={(e) => void handleCreateAgentKey(e)} className="sbx-settings-grid-2">
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span className="sbx-kpi-label">Agent name</span>
                        <input
                          aria-label="Agent Key Name"
                          className="sbx-input mono"
                          required
                          value={agentName}
                          onChange={(e) => setAgentName(e.target.value)}
                        />
                      </label>
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span className="sbx-kpi-label">Permission tier</span>
                        <Select
                          ariaLabel="Agent Permission Tier"
                          mono
                          value={agentPerm}
                          options={AGENT_PERM_OPTIONS}
                          onChange={(v) => setAgentPerm(v as AgentPermissions)}
                        />
                      </label>
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span className="sbx-kpi-label">Rate limit (RPM)</span>
                        <input
                          aria-label="Agent Rate Limit RPM"
                          type="number"
                          min={10}
                          max={6000}
                          className="sbx-input mono"
                          value={agentRpm}
                          onChange={(e) => setAgentRpm(e.target.value)}
                        />
                      </label>
                      <label style={{ display: 'grid', gap: 4 }}>
                        <span className="sbx-kpi-label">Expires in (days)</span>
                        <input
                          aria-label="Agent Key Expiry Days"
                          type="number"
                          min={0}
                          className="sbx-input mono"
                          value={agentExpiryDays}
                          onChange={(e) => setAgentExpiryDays(e.target.value)}
                        />
                      </label>
                      <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end' }}>
                        <button type="submit" className="sbx-btn sbx-btn-primary" disabled={keysBusy}>
                          Mint AI Agent Key
                        </button>
                      </div>
                    </form>

                    {mintedAgentKey && (
                      <div
                        data-testid="minted-agent-key-banner"
                        className="sbx-dossier-meta-card mono"
                        style={{
                          borderColor: 'rgba(16, 185, 129, 0.45)',
                          background: 'var(--sev-ok-dim)',
                          fontSize: 11.5,
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span className="sbx-wrap-anywhere">
                            <strong>Shown once:</strong> {mintedAgentKey}
                          </span>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={() => copyText('agent-key', mintedAgentKey)}
                          >
                            {copiedId === 'agent-key' ? <IconCheck size={11} /> : <IconCopy size={11} />}
                            {copiedId === 'agent-key' ? 'Copied' : 'Copy'}
                          </button>
                        </div>
                      </div>
                    )}

                    {agentKeys.length > 0 && (
                      <div className="sbx-table-wrap">
                        <table className="sbx-table sbx-table-compact">
                          <thead>
                            <tr>
                              <th>Agent</th>
                              <th>Prefix</th>
                              <th>Tier</th>
                              <th>RPM</th>
                              <th />
                            </tr>
                          </thead>
                          <tbody>
                            {agentKeys.map((k) => (
                              <tr key={k.id}>
                                <td className="mono" style={{ fontWeight: 500 }}>
                                  {k.agent_name || k.name}
                                </td>
                                <td className="mono">{k.prefix}…</td>
                                <td>
                                  <span className="sbx-badge sbx-badge-low mono">
                                    {k.agent_permissions || 'read'}
                                  </span>
                                </td>
                                <td className="mono tabular">{k.rate_limit_rpm ?? 120}</td>
                                <td style={{ textAlign: 'right' }}>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-danger sbx-btn-xs"
                                    disabled={keysBusy}
                                    onClick={() => void handleRevokeKey(k.id)}
                                  >
                                    Revoke
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </>
                )}

                {/* Copyable MCP Config Snippets */}
                <div style={{ display: 'grid', gap: 6, paddingTop: 4 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <div className="sbx-tabs">
                      <button
                        type="button"
                        className={`sbx-tab ${mcpSnippetTab === 'http' ? 'active' : ''}`}
                        onClick={() => setMcpSnippetTab('http')}
                      >
                        Streamable HTTP (/mcp)
                      </button>
                      <button
                        type="button"
                        className={`sbx-tab ${mcpSnippetTab === 'stdio' ? 'active' : ''}`}
                        onClick={() => setMcpSnippetTab('stdio')}
                      >
                        CLI Stdio (siembox mcp)
                      </button>
                    </div>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => copyText(`mcp-${mcpSnippetTab}`, mcpSnippets[mcpSnippetTab])}
                    >
                      {copiedId === `mcp-${mcpSnippetTab}` ? <IconCheck size={11} /> : <IconCopy size={11} />}
                      {copiedId === `mcp-${mcpSnippetTab}` ? 'Copied' : 'Copy JSON'}
                    </button>
                  </div>
                  <pre
                    className="sbx-pre"
                    style={{ maxHeight: 150 }}
                    dangerouslySetInnerHTML={{
                      __html: highlightCode('json', mcpSnippets[mcpSnippetTab]),
                    }}
                  />
                </div>
              </div>

              {/* Live Audit Log Table */}
              <div className="sbx-settings-card" data-testid="settings-audit-table">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="sbx-panel-title">Immutable Audit Log</span>
                    {auditLoading && <SectionSpinner label="Loading" />}
                  </div>
                  {canQueryAudit && (
                    <Select
                      ariaLabel="Filter Audit Actor Type"
                      align="right"
                      value={auditActorFilter}
                      options={[
                        { value: 'all', label: 'All Actors' },
                        { value: 'agent', label: 'AI Agents' },
                        { value: 'user', label: 'Users' },
                        { value: 'api_key', label: 'API Keys' },
                      ]}
                      onChange={setAuditActorFilter}
                    />
                  )}
                </div>
                {!canQueryAudit ? (
                  <div className="sbx-readonly-notice" data-testid="settings-audit-readonly">
                    <strong>Analyst, admin, or owner role required.</strong> Inspecting and
                    verifying the SHA-256 governance audit log requires analyst, admin, or owner
                    access.
                  </div>
                ) : (
                  <>
                    {auditError && <div className="sbx-toast" role="alert">{auditError}</div>}
                <div className="sbx-table-wrap" style={{ maxHeight: 220, overflowY: 'auto' }}>
                  <table className="sbx-table sbx-table-compact">
                    <thead>
                      <tr>
                        <th>Seq</th>
                        <th>Actor</th>
                        <th>Action</th>
                        <th>Resource</th>
                        <th>Status</th>
                        <th>Hash</th>
                      </tr>
                    </thead>
                    <tbody>
                      {auditEntries === null && auditLoading ? (
                        <TableSkeleton columns={6} rows={3} />
                      ) : (auditEntries ?? []).length === 0 ? (
                        <tr>
                          <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 14 }}>
                            No audit records match this filter.
                          </td>
                        </tr>
                      ) : (
                        (auditEntries ?? []).map((ev) => (
                          <tr key={ev.id}>
                            <td className="mono tabular">#{ev.seq}</td>
                            <td
                              className="mono sbx-cell-truncate"
                              style={{ maxWidth: 165, fontSize: 11 }}
                              title={`${ev.actor_type} ${ev.actor_name || ev.actor_id}`}
                            >
                              <span className={`sbx-badge ${ev.actor_type === 'agent' ? 'sbx-badge-high' : 'sbx-badge-low'}`}>
                                {ev.actor_type}
                              </span>{' '}
                              {ev.actor_name || ev.actor_id}
                            </td>
                            <td
                              className="mono sbx-cell-truncate"
                              style={{ maxWidth: 175, fontSize: 11 }}
                              title={ev.action}
                            >
                              {ev.action}
                            </td>
                            <td
                              className="mono sbx-cell-truncate"
                              style={{ maxWidth: 145, fontSize: 11 }}
                              title={`${ev.resource_type}:${ev.resource_id}`}
                            >
                              {ev.resource_type}:{ev.resource_id}
                            </td>
                            <td>
                              <span className={`sbx-badge ${ev.status === 'ok' ? 'sbx-badge-ok' : 'sbx-badge-critical'}`}>
                                {ev.status}
                              </span>
                            </td>
                            <td className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }} title={ev.entry_hash}>
                              {ev.entry_hash ? `${ev.entry_hash.slice(0, 8)}…` : '—'}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                  </>
                )}
              </div>
            </>
          )}

          {/* 7. API KEYS */}
          {section === 'keys' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span className="sbx-panel-title">API Keys</span>
                {keysLoading && <SectionSpinner label="Loading" />}
              </div>

              {isDemo || !canAdmin ? (
                <div className="sbx-readonly-notice" data-testid="settings-keys-readonly">
                  <strong>{isDemo ? 'Read-only demo.' : 'Admin access required.'}</strong> Creating
                  or revoking ingest, query, and admin API keys requires an authenticated admin or
                  owner session.
                </div>
              ) : (
                <>
                  {keysError && <div className="sbx-toast" role="alert">{keysError}</div>}
                  <form className="sbx-settings-card" onSubmit={(e) => void handleCreateApiKey(e)}>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                      <input
                        aria-label="Settings API Key Name"
                        className="sbx-input mono"
                        style={{ flex: '1 1 160px', minWidth: 0 }}
                        placeholder="prod-otel-collector"
                        value={apiKeyName}
                        onChange={(e) => setApiKeyName(e.target.value)}
                      />
                      <Select
                        ariaLabel="Settings API Key Scope"
                        mono
                        value={apiKeyScope}
                        options={apiKeyScopeOptions}
                        onChange={(v) => setApiKeyScope(v as KeyScope)}
                      />
                      <button type="submit" className="sbx-btn sbx-btn-primary" disabled={keysBusy}>
                        Mint API Key
                      </button>
                    </div>
                  </form>

                  {mintedApiKey && (
                    <div
                      className="sbx-dossier-meta-card mono"
                      style={{
                        borderColor: 'rgba(16, 185, 129, 0.45)',
                        background: 'var(--sev-ok-dim)',
                        fontSize: 11.5,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span className="sbx-wrap-anywhere">
                          <strong>Shown once:</strong> {mintedApiKey}
                        </span>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => copyText('api-key', mintedApiKey)}
                        >
                          {copiedId === 'api-key' ? <IconCheck size={11} /> : <IconCopy size={11} />}
                          {copiedId === 'api-key' ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                    </div>
                  )}

                  <div className="sbx-table-wrap">
                    <table className="sbx-table sbx-table-compact">
                      <thead>
                        <tr>
                          <th>Name</th>
                          <th>Prefix</th>
                          <th>Scope</th>
                          <th>Created</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        {keys === null && keysLoading ? (
                          <TableSkeleton columns={5} rows={2} />
                        ) : regularKeys.length === 0 ? (
                          <tr>
                            <td colSpan={5} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 14 }}>
                              No API keys created yet.
                            </td>
                          </tr>
                        ) : (
                          regularKeys.map((k) => {
                            const revokeLocked = k.scope === 'admin' && !canManageOwners;
                            return (
                              <tr key={k.id}>
                                <td className="mono" style={{ fontWeight: 500 }}>{k.name}</td>
                                <td className="mono">{k.prefix}…</td>
                                <td>
                                  <span className="sbx-badge sbx-badge-low mono">{k.scope}</span>
                                </td>
                                <td className="mono" style={{ fontSize: 11 }}>
                                  {formatNsTimestamp(k.created_at)}
                                </td>
                                <td style={{ textAlign: 'right' }}>
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-danger sbx-btn-xs"
                                    disabled={keysBusy || revokeLocked}
                                    onClick={() => void handleRevokeKey(k.id)}
                                  >
                                    Revoke
                                  </button>
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </>
          )}
        </div>
      </div>
    </Modal>
  );
}
