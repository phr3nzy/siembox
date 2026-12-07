import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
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
import { highlightCode } from '@siembox/ui/dom';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
  type GuardAgentChangeDetails,
} from '../agent/consoleAgent';
import {
  IconCheck,
  IconClose,
  IconCopy,
  IconLock,
  IconArrowUpRight,
  IconRefresh,
  IconSettings,
  IconShieldCheck,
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
import { Switch } from '@siembox/ui/react';
import { Tooltip } from '@siembox/ui/react';
import { SectionSpinner, TableSkeleton } from '@siembox/ui/react';
import { toast } from '@siembox/ui/react';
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
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
  useRovingFocus,
  useVirtualList,
} from '@siembox/ui/react';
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

type PendingSettingsAction =
  | { kind: 'cleanup' }
  | { kind: 'create_api_key'; name: string; scope: KeyScope }
  | {
      kind: 'create_agent_key';
      name: string;
      perm: AgentPermissions;
      rpm: number;
      expiryDays?: number;
    }
  | { kind: 'revoke_key'; record: APIKeyRecord }
  | { kind: 'delete_user'; user: UserRecord }
  | { kind: 'update_user_role'; user: UserRecord; role: RoleType }
  | { kind: 'toggle_user_disabled'; user: UserRecord; disabled: boolean }
  | { kind: 'delete_webhook'; hook: AlertWebhook }
  | { kind: 'create_repo_integration' }
  | { kind: 'create_cloud_integration' }
  | { kind: 'delete_integration'; integration: Integration };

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

const ROLE_PERMISSIONS_MATRIX: Record<
  string,
  { summary: string; capabilities: string[] }
> = {
  owner: {
    summary: 'Unrestricted workspace authority including storage engine & privileged admin accounts.',
    capabilities: ['Storage S3/R2 & quota', 'Owner/admin RBAC', 'API/Agent keys', 'Cleanup & SIEM rules'],
  },
  admin: {
    summary: 'Full operational administration excluding storage engine swaps and owner accounts.',
    capabilities: ['Non-owner RBAC', 'Webhooks & SIEM rules', 'Ingest/query keys', 'Integrations'],
  },
  operator: {
    summary: 'Infrastructure & lifecycle operator for cloud/repo sync and retention cleanup.',
    capabilities: ['Cloud & Repo discovery', 'Dry-run & cleanup', 'Resource linking', 'Read telemetry'],
  },
  analyst: {
    summary: 'Security operations analyst with triage, case management, and audit verification.',
    capabilities: ['Triage stories & findings', 'Verify SHA-256 audit', 'SiQL & traces', 'Cases'],
  },
  viewer: {
    summary: 'Read-only access to dashboards, posture, traces, metrics, and explorer.',
    capabilities: ['View posture & overview', 'Read SiQL & traces', 'Read scans & SIEM'],
  },
};

const NON_PRIVILEGED_ROLE_OPTIONS = ROLE_OPTIONS.filter(
  (r) => r.value !== 'owner' && r.value !== 'admin'
);

const AGENT_PERM_OPTIONS: Array<{ value: AgentPermissions; label: string; hint: string }> = [
  { value: 'read', label: 'read', hint: 'SiQL, posture, traces' },
  { value: 'triage', label: 'triage', hint: 'stories, findings, baselines' },
  { value: 'ops_admin', label: 'ops_admin', hint: 'mappings, retention, cleanup' },
];

const WEBHOOK_PROVIDER_INFO: Record<WebhookProvider, { format: string; header: string }> = {
  slack: { format: 'Slack Block Kit JSON', header: 'Content-Type: application/json' },
  discord: { format: 'Discord Rich Embed', header: 'Content-Type: application/json' },
  pagerduty: { format: 'PagerDuty Events API v2', header: 'routing_key in payload' },
  generic: { format: 'Signed JSON Webhook', header: 'X-Siembox-Signature: sha256=...' },
};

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
  const [pendingAction, setPendingAction] = useState<PendingSettingsAction | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const agentKeySourceRef = useRef<string | undefined>(undefined);
  const apiKeySourceRef = useRef<string | undefined>(undefined);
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

  const executeCreateApiKey = async (name: string, scope: KeyScope) => {
    if (isDemo || !canAdmin) return;
    setKeysBusy(true);
    setKeysError(null);
    try {
      const res = await api.createKey(name, scope);
      setMintedApiKey(res.plain_key);
      setKeys((prev) => [res.record, ...(prev ?? [])]);
      toast.success(`Minted ${scope} API key`);
    } catch (err) {
      setKeysError(err instanceof Error ? err.message : 'Failed to mint API key.');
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
      setPendingAction({
        kind: 'create_agent_key',
        name,
        perm,
        rpm,
        expiryDays,
      });
      return;
    }
    void executeCreateAgentKey(name, perm, rpm, expiryDays);
  };

  const handleCreateApiKeySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
    const name = apiKeyName.trim() || 'api-key';
    const scope = apiKeyScope;
    const source = apiKeySourceRef.current;
    apiKeySourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'create_api_key' },
        {
          isDemo,
          requireConfirm: true,
          confirmed: false,
          label: `Mint ${scope} API key ${name}`,
        }
      )
    ) {
      setPendingAction({
        kind: 'create_api_key',
        name,
        scope,
      });
      return;
    }
    void executeCreateApiKey(name, scope);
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
        {/* Left Category Rail with Roving Focus */}
        <nav className="sbx-settings-rail" aria-label="Settings sections">
          {SECTIONS.map((item) => {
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
                    <table className="sbx-table sbx-table-compact sbx-settings-table" style={{ minWidth: 720 }}>
                      <colgroup>
                        <col style={{ width: 120 }} />
                        <col style={{ width: 88 }} />
                        <col />
                        <col style={{ width: 78 }} />
                        <col style={{ width: 108 }} />
                        <col style={{ width: 172 }} />
                      </colgroup>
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
                          (webhooks ?? []).map((hook) => {
                            const provMeta =
                              WEBHOOK_PROVIDER_INFO[hook.provider as WebhookProvider] ??
                              WEBHOOK_PROVIDER_INFO.generic;
                            const deliveryText = whTestResult[hook.id]
                              ? whTestResult[hook.id].text
                              : hook.last_status_code
                              ? `HTTP ${hook.last_status_code}`
                              : 'Never sent';
                            return (
                              <tr key={hook.id}>
                                <td style={{ fontWeight: 500 }}>{hook.name}</td>
                                <td>
                                  <HoverCard delay={250} closeDelay={120}>
                                    <HoverCardTrigger
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-badge sbx-badge-low mono"
                                          aria-label={`${hook.provider.toUpperCase()} — Webhook provider details for ${hook.name}`}
                                        >
                                          {hook.provider.toUpperCase()}
                                        </button>
                                      }
                                    />
                                    <HoverCardContent side="top" align="start">
                                      <HoverCardArrow />
                                      <div className="sbx-ui-card-meta">
                                        <div className="sbx-ui-card-title">{provMeta.format}</div>
                                        <div className="sbx-ui-card-row">
                                          <span>Signature</span>
                                          <span className="mono">{provMeta.header}</span>
                                        </div>
                                        <div className="sbx-ui-card-row">
                                          <span>Events</span>
                                          <span className="mono">{hook.events.join(', ')}</span>
                                        </div>
                                      </div>
                                    </HoverCardContent>
                                  </HoverCard>
                                </td>
                                <td className="mono" style={{ fontSize: 11 }}>
                                  <ExpandableSegment>{hook.url}</ExpandableSegment>
                                </td>
                                <td>
                                  <span className="sbx-badge sbx-badge-high">
                                    {hook.min_severity.toUpperCase()}
                                  </span>
                                </td>
                                <td>
                                  <Popover>
                                    <PopoverTrigger
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-m3b-hash-btn"
                                          aria-label={`${deliveryText} — Delivery telemetry for ${hook.name}`}
                                        >
                                          {deliveryText}
                                        </button>
                                      }
                                    />
                                    <PopoverContent side="top" align="end">
                                      <PopoverArrow />
                                      <div className="sbx-m3b-popover-meta">
                                        <div className="sbx-topbar-popover-head">
                                          <PopoverTitle>Webhook Delivery Status</PopoverTitle>
                                          <PopoverClose aria-label={`Close delivery status for ${hook.name}`}>
                                            <IconClose size={11} />
                                          </PopoverClose>
                                        </div>
                                        <div className="sbx-m3b-kv-list mono">
                                          <div className="sbx-m3b-kv-row">
                                            <span>Last status</span>
                                            <span>{deliveryText}</span>
                                          </div>
                                          <div className="sbx-m3b-kv-row">
                                            <span>Signing secret</span>
                                            <span>{hook.has_secret ? 'HMAC configured' : 'None'}</span>
                                          </div>
                                          <div className="sbx-m3b-kv-row">
                                            <span>Last sent</span>
                                            <span>
                                              {hook.last_sent_ts
                                                ? formatNsTimestamp(hook.last_sent_ts)
                                                : 'Never'}
                                            </span>
                                          </div>
                                          {hook.last_error && (
                                            <div className="sbx-m3b-kv-row">
                                              <span>Error</span>
                                              <span style={{ color: 'var(--sev-critical-text)' }}>
                                                {hook.last_error}
                                              </span>
                                            </div>
                                          )}
                                        </div>
                                      </div>
                                    </PopoverContent>
                                  </Popover>
                                </td>
                                <td style={{ textAlign: 'right' }}>
                                  <div style={{ display: 'inline-flex', gap: 4 }}>
                                    <button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      disabled={whBusy}
                                      aria-label={`Test webhook ${hook.name}`}
                                      onClick={() => void handleTestWebhook(hook.id)}
                                    >
                                      <IconArrowUpRight size={11} /> Test
                                    </button>
                                    <Button
                                      type="button"
                                      className="sbx-btn sbx-btn-xs"
                                      disabled={whBusy}
                                      aria-label={`Delete webhook ${hook.name}`}
                                      data-agent-confirm={`Delete alert webhook ${hook.name}`}
                                      onClick={(_e, details) => void handleDeleteWebhook(hook, details)}
                                    >
                                      <IconTrash size={11} /> Delete
                                    </Button>
                                  </div>
                                </td>
                              </tr>
                            );
                          })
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
                      <div className="sbx-m3b-field">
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
                      </div>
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
                      <div className="sbx-m3b-field">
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
                      </div>
                    </div>
                    <div className="sbx-m3b-field">
                      <label htmlFor="settings-wh-secret" className="sbx-kpi-label">
                        Signing secret / routing key (optional)
                      </label>
                      <PasswordInput
                        value={whSecret}
                        onValueChange={setWhSecret}
                        autoComplete="off"
                      >
                        <PasswordInputControl
                          id="settings-wh-secret"
                          aria-label="Settings Webhook Secret"
                          className="sbx-input mono"
                          placeholder="Optional HMAC secret or PagerDuty key"
                          data-agent-secret=""
                          onChange={(e) => setWhSecret(e.target.value)}
                        />
                        <PasswordInputToggle aria-label="Show / Hide masked field (settings-wh-cred)">
                          {(st) => (st.visible ? 'Hide' : 'Show')}
                        </PasswordInputToggle>
                      </PasswordInput>
                    </div>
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
                          <Tooltip content="Read-only demo" disabled={!isDemo}>
                            <Button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              disabled={isDemo || !canOperate || intBusyId === it.id}
                              focusableWhenDisabled
                              aria-label={`Discover resources for ${it.name}`}
                              onClick={() => {
                                if (isDemo || !canOperate || intBusyId === it.id) return;
                                void handleDiscoverIntegration(it.id);
                              }}
                            >
                              <IconRefresh size={11} /> Discover
                            </Button>
                          </Tooltip>
                          <Tooltip content="Read-only demo" disabled={!isDemo}>
                            <Button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              disabled={isDemo || !canAdmin || intBusyId === it.id}
                              focusableWhenDisabled
                              aria-label={`Delete repository integration ${it.name}`}
                              data-agent-confirm={`Disconnect integration ${it.name}`}
                              onClick={(_e, details) => {
                                if (isDemo || !canAdmin || intBusyId === it.id) return;
                                void handleDeleteIntegration(it, details);
                              }}
                            >
                              Delete
                            </Button>
                          </Tooltip>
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
                                  <label className="sbx-field-label" htmlFor={`sbx-repo-target-${key}`}>
                                    Service
                                  </label>
                                  <input
                                    id={`sbx-repo-target-${key}`}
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
                                    aria-label={`Link ${r.name} in ${it.name}`}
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
                              aria-label={`${copiedId === `ci-${it.id}` ? 'Copied' : 'Copy'} CI snippet for ${it.name}`}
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
                  <div className="sbx-m3b-field">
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
                  </div>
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
                  <div className="sbx-m3b-field">
                    <label htmlFor="settings-repo-token" className="sbx-kpi-label">
                      Access Token (encrypted at rest)
                    </label>
                    <PasswordInput
                      value={repoToken}
                      onValueChange={setRepoToken}
                      disabled={isDemo || !canAdmin}
                      autoComplete="off"
                    >
                      <PasswordInputControl
                        id="settings-repo-token"
                        aria-label="Repo Access Token"
                        className="sbx-input mono"
                        placeholder={repoProvider === 'github' ? 'github_pat_...' : 'glpat-...'}
                        data-agent-secret=""
                        onChange={(e) => setRepoToken(e.target.value)}
                      />
                      <PasswordInputToggle aria-label="Show / Hide masked field (settings-repo-cred)">
                        {(st) => (st.visible ? 'Hide' : 'Show')}
                      </PasswordInputToggle>
                    </PasswordInput>
                  </div>
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !canAdmin || intBusyId === 'create-repo'}
                    data-agent-confirm="Connect repository provider"
                    onClick={(_e, details) => {
                      repoIntegrationSourceRef.current = details.source;
                    }}
                  >
                    {isDemo ? 'Read-only demo' : 'Connect Repository Provider'}
                  </Button>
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
                          <Tooltip content="Read-only demo" disabled={!isDemo}>
                            <Button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              disabled={isDemo || !canOperate || intBusyId === it.id}
                              focusableWhenDisabled
                              aria-label={`Discover resources for ${it.name}`}
                              onClick={() => {
                                if (isDemo || !canOperate || intBusyId === it.id) return;
                                void handleDiscoverIntegration(it.id);
                              }}
                            >
                              <IconRefresh size={11} /> Discover
                            </Button>
                          </Tooltip>
                          <Button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            disabled={isDemo || !canAdmin || intBusyId === it.id}
                            aria-label={`Delete cloud integration ${it.name}`}
                            data-agent-confirm={`Disconnect integration ${it.name}`}
                            onClick={(_e, details) => void handleDeleteIntegration(it, details)}
                          >
                            Delete
                          </Button>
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
                                      aria-label={`Use for R2 (${r.name})`}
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
                                      aria-label={`Attach K2 stream ${r.name}`}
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
                                        aria-label={`Bind ${r.name} in ${it.name}`}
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
                  <div className="sbx-m3b-field">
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
                  </div>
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
                        aria-label="Settings AWS Region"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={awsRegion}
                        onChange={(e) => setAwsRegion(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Account ID (optional)</span>
                      <input
                        aria-label="Settings AWS Account ID"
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
                        aria-label="Settings AWS Access Key ID"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={awsAccessKey}
                        onChange={(e) => setAwsAccessKey(e.target.value)}
                      />
                    </label>
                    <div className="sbx-m3b-field">
                      <label htmlFor="settings-aws-secret" className="sbx-kpi-label">
                        Secret Access Key
                      </label>
                      <PasswordInput
                        value={awsSecretKey}
                        onValueChange={setAwsSecretKey}
                        disabled={isDemo || !canAdmin}
                        autoComplete="off"
                      >
                        <PasswordInputControl
                          id="settings-aws-secret"
                          aria-label="Settings AWS Secret Access Key"
                          className="sbx-input mono"
                          data-agent-secret=""
                          onChange={(e) => setAwsSecretKey(e.target.value)}
                        />
                        <PasswordInputToggle aria-label="Show / Hide masked field (settings-aws-cred)">
                          {(st) => (st.visible ? 'Hide' : 'Show')}
                        </PasswordInputToggle>
                      </PasswordInput>
                    </div>
                  </div>
                ) : (
                  <div className="sbx-settings-grid-2">
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">Cloudflare Account ID</span>
                      <input
                        aria-label="Settings Cloudflare Account ID"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={cfAccountId}
                        onChange={(e) => setCfAccountId(e.target.value)}
                      />
                    </label>
                    <div className="sbx-m3b-field">
                      <label htmlFor="settings-cf-token" className="sbx-kpi-label">
                        API Token (Zones/R2/K2)
                      </label>
                      <PasswordInput
                        value={cfApiToken}
                        onValueChange={setCfApiToken}
                        disabled={isDemo || !canAdmin}
                        autoComplete="off"
                      >
                        <PasswordInputControl
                          id="settings-cf-token"
                          aria-label="Settings Cloudflare API Token"
                          className="sbx-input mono"
                          data-agent-secret=""
                          onChange={(e) => setCfApiToken(e.target.value)}
                        />
                        <PasswordInputToggle aria-label="Show / Hide masked field (settings-cf-cred)">
                          {(st) => (st.visible ? 'Hide' : 'Show')}
                        </PasswordInputToggle>
                      </PasswordInput>
                    </div>
                    <label style={{ display: 'grid', gap: 4 }}>
                      <span className="sbx-kpi-label">R2 S3 Access Key ID (optional)</span>
                      <input
                        aria-label="Settings Cloudflare R2 Access Key ID"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={cfR2AccessKey}
                        onChange={(e) => setCfR2AccessKey(e.target.value)}
                      />
                    </label>
                    <div className="sbx-m3b-field">
                      <label htmlFor="settings-cf-r2-secret" className="sbx-kpi-label">
                        R2 S3 Secret Key (optional)
                      </label>
                      <PasswordInput
                        value={cfR2SecretKey}
                        onValueChange={setCfR2SecretKey}
                        disabled={isDemo || !canAdmin}
                        autoComplete="off"
                      >
                        <PasswordInputControl
                          id="settings-cf-r2-secret"
                          aria-label="Settings Cloudflare R2 Secret Key"
                          className="sbx-input mono"
                          data-agent-secret=""
                          onChange={(e) => setCfR2SecretKey(e.target.value)}
                        />
                        <PasswordInputToggle aria-label="Show / Hide masked field (settings-cf-obj-cred)">
                          {(st) => (st.visible ? 'Hide' : 'Show')}
                        </PasswordInputToggle>
                      </PasswordInput>
                    </div>
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !canAdmin || intBusyId === 'create-cloud'}
                    data-agent-confirm="Connect cloud provider"
                    onClick={(_e, details) => {
                      cloudIntegrationSourceRef.current = details.source;
                    }}
                  >
                    {isDemo ? 'Read-only demo' : 'Connect Cloud Provider'}
                  </Button>
                </div>
              </form>
                </>
              )}
            </>
          )}

          {/* 4. STORAGE & RETENTION */}
          {section === 'storage' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="sbx-panel-title">Storage &amp; Retention</span>
                  <HoverCard delay={250} closeDelay={120}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-badge sbx-badge-ok mono"
                          aria-label={`${(settingsData?.active_backend || storageBackend).toUpperCase()} — Active storage backend summary`}
                        >
                          {(settingsData?.active_backend || storageBackend).toUpperCase()}
                        </button>
                      }
                    />
                    <HoverCardContent side="bottom" align="start">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">Active Storage Architecture</div>
                        <div className="sbx-ui-card-row">
                          <span>Format</span>
                          <span className="mono">Apache Parquet + Zstd</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>LRU cache</span>
                          <span className="mono">{cacheMiB} MiB local NVMe</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Path style</span>
                          <span className="mono">{s3PathStyle ? 'Enabled' : 'Virtual-hosted'}</span>
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
                  <Popover>
                    <PopoverTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-m3b-info-btn"
                          aria-label="K2 & S3/R2 guide — Storage, K2 Streams, and quota guide"
                        >
                          K2 &amp; S3/R2 guide
                        </button>
                      }
                    />
                    <PopoverContent side="bottom" align="start">
                      <PopoverArrow />
                      <div className="sbx-m3b-popover-meta">
                        <div className="sbx-topbar-popover-head">
                          <PopoverTitle>Storage, Quota &amp; K2 Streams</PopoverTitle>
                          <PopoverClose aria-label="Close storage and K2 guide">
                            <IconClose size={11} />
                          </PopoverClose>
                        </div>
                        <PopoverDescription>
                          Cloudflare R2 requires path-style URLs and region <code className="mono">auto</code>. K2 Streams consume durable edge logs from <code className="mono">latest</code> or <code className="mono">earliest</code> offset.
                        </PopoverDescription>
                        <div className="sbx-m3b-kv-list mono">
                          <div className="sbx-m3b-kv-row">
                            <span>Quota ceiling</span>
                            <span>{formatBytes(settingsData?.tenant_settings?.platform_quota_bytes || 10 * GIB)}</span>
                          </div>
                          <div className="sbx-m3b-kv-row">
                            <span>Audit retention</span>
                            <span>Immutable (never pruned)</span>
                          </div>
                        </div>
                      </div>
                    </PopoverContent>
                  </Popover>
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
                  <div className="sbx-m3b-field">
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
                  </div>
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
                    <div className="sbx-m3b-field">
                      <label htmlFor="settings-s3-secret" className="sbx-kpi-label">
                        Secret Access Key
                      </label>
                      <PasswordInput
                        value={s3SecretKey}
                        onValueChange={setS3SecretKey}
                        disabled={isDemo || !settingsData?.can_manage_storage}
                        autoComplete="off"
                      >
                        <PasswordInputControl
                          id="settings-s3-secret"
                          aria-label="S3 Secret Key"
                          className="sbx-input mono"
                          placeholder="Leave blank to keep stored secret"
                          data-agent-secret=""
                          onChange={(e) => setS3SecretKey(e.target.value)}
                        />
                        <PasswordInputToggle aria-label="Show / Hide masked field (settings-s3-cred)">
                          {(st) => (st.visible ? 'Hide' : 'Show')}
                        </PasswordInputToggle>
                      </PasswordInput>
                    </div>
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
                    <div className="sbx-m3b-field">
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
                    </div>
                    <div className="sbx-m3b-field">
                      <label htmlFor="settings-k2-token" className="sbx-kpi-label">
                        K2 Bearer Token
                      </label>
                      <PasswordInput
                        value={k2Token}
                        onValueChange={setK2Token}
                        disabled={isDemo || !canAdmin}
                        autoComplete="off"
                      >
                        <PasswordInputControl
                          id="settings-k2-token"
                          aria-label="K2 Token"
                          className="sbx-input mono"
                          placeholder={settingsData?.tenant_settings?.has_k2_token ? 'Stored' : 'cf_k2_...'}
                          data-agent-secret=""
                          onChange={(e) => setK2Token(e.target.value)}
                        />
                        <PasswordInputToggle aria-label="Show / Hide masked field (settings-k2-cred)">
                          {(st) => (st.visible ? 'Hide' : 'Show')}
                        </PasswordInputToggle>
                      </PasswordInput>
                    </div>
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !canAdmin || settingsBusy}
                    data-agent-confirm="Save storage and retention settings"
                    onClick={(_e, details) => {
                      storageSaveSourceRef.current = details.source;
                    }}
                  >
                    {isDemo ? 'Read-only demo' : settingsBusy ? 'Saving…' : 'Save Storage & Retention'}
                  </Button>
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
                  <HoverCard delay={250} closeDelay={120}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-dossier-meta-card"
                          style={{ textAlign: 'left', cursor: 'pointer' }}
                          aria-label={`Compressed Footprint ${costEstimate.compressedGb.toFixed(1)} GB from ${costEstimate.rawGb.toFixed(0)} GB raw — calculation details`}
                        >
                          <span className="sbx-kpi-label">Compressed Footprint</span>
                          <strong>{costEstimate.compressedGb.toFixed(1)} GB</strong>
                          <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                            from {costEstimate.rawGb.toFixed(0)} GB raw
                          </span>
                        </button>
                      }
                    />
                    <HoverCardContent side="top" align="start">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">Parquet + Zstd Compression</div>
                        <div className="sbx-ui-card-row">
                          <span>Retention window</span>
                          <span className="mono">{logsDays} days</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Raw volume</span>
                          <span className="mono">{costEstimate.rawGb.toFixed(0)} GB</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Compression ratio</span>
                          <span className="mono">7.5x Zstd</span>
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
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

              {/* Safe Manual Dry-Run -> AlertDialog Confirm Cleanup */}
              <div className="sbx-settings-card" data-testid="storage-cleanup-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div>
                    <div className="sbx-panel-title">Manual Retention &amp; Compaction Cleanup</div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                      Always previews expired segments before deletion. Immutable audit logs are never pruned.
                    </div>
                  </div>
                  <Button
                    type="button"
                    className="sbx-btn"
                    disabled={isDemo || !canOperate || cleanupBusy}
                    data-agent-confirm="Run storage retention cleanup"
                    onClick={() => void handleDryRunCleanup()}
                  >
                    {isDemo
                      ? 'Read-only demo'
                      : !canOperate
                      ? 'Operator role required'
                      : cleanupBusy
                      ? 'Scanning…'
                      : 'Dry-Run Cleanup'}
                  </Button>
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
                      <Button
                        type="button"
                        className="sbx-btn sbx-btn-danger sbx-btn-xs"
                        disabled={cleanupBusy || !cleanupDryRun.plan.confirm_token}
                        data-agent-confirm="Execute storage retention cleanup"
                        onClick={(_e, details) => void handleConfirmCleanup(details)}
                      >
                        Confirm Cleanup
                      </Button>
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
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="sbx-panel-title">Users &amp; Permissions</span>
                  <Popover>
                    <PopoverTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-m3b-info-btn"
                          aria-label="RBAC matrix — Compare 5-role RBAC permissions"
                        >
                          RBAC matrix
                        </button>
                      }
                    />
                    <PopoverContent side="bottom" align="start">
                      <PopoverArrow />
                      <div className="sbx-m3b-popover-meta">
                        <div className="sbx-topbar-popover-head">
                          <PopoverTitle>5-Role Workspace RBAC</PopoverTitle>
                          <PopoverClose aria-label="Close RBAC matrix">
                            <IconClose size={11} />
                          </PopoverClose>
                        </div>
                        <div className="sbx-m3b-kv-list mono">
                          {ROLE_OPTIONS.map((r) => (
                            <div key={r.value} className="sbx-m3b-kv-row">
                              <span>{r.label}</span>
                              <span>{r.hint}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    </PopoverContent>
                  </Popover>
                </div>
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
                <table className="sbx-table sbx-table-compact sbx-settings-table" style={{ minWidth: 680 }}>
                  <colgroup>
                    <col />
                    <col style={{ width: 148 }} />
                    <col style={{ width: 84 }} />
                    <col style={{ width: 140 }} />
                    <col style={{ width: 164 }} />
                  </colgroup>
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
                        const roleInfo =
                          ROLE_PERMISSIONS_MATRIX[u.role.toLowerCase()] ??
                          ROLE_PERMISSIONS_MATRIX.viewer;
                        return (
                          <tr key={u.id} data-testid={`user-row-${u.email}`}>
                            <td className="mono" style={{ fontSize: 11.5 }}>
                              <ExpandableSegment>{u.email}</ExpandableSegment>
                            </td>
                            <td>
                              {rowLocked ? (
                                <HoverCard delay={250} closeDelay={120}>
                                  <HoverCardTrigger
                                    render={
                                      <button
                                        type="button"
                                        className="sbx-badge sbx-badge-low mono"
                                        aria-label={`RBAC permissions for ${u.email} (${u.role})`}
                                      >
                                        {u.role}
                                      </button>
                                    }
                                  />
                                  <HoverCardContent side="top" align="start">
                                    <HoverCardArrow />
                                    <div className="sbx-ui-card-meta">
                                      <div className="sbx-ui-card-title">
                                        Role: <span className="mono">{u.role}</span>
                                      </div>
                                      <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                        {roleInfo.summary}
                                      </p>
                                      <div className="sbx-m3b-perm-list">
                                        {roleInfo.capabilities.map((cap) => (
                                          <span key={cap} className="sbx-badge sbx-badge-low">
                                            {cap}
                                          </span>
                                        ))}
                                      </div>
                                    </div>
                                  </HoverCardContent>
                                </HoverCard>
                              ) : (
                                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                                  <Select
                                    ariaLabel={`Role for ${u.email}`}
                                    mono
                                    value={u.role}
                                    disabled={usersBusy}
                                    options={canManageOwners ? ROLE_OPTIONS : NON_PRIVILEGED_ROLE_OPTIONS}
                                    data-agent-confirm={`Change RBAC role for ${u.email}`}
                                    onChange={(v, details) => void handleUpdateUserRole(u, v as RoleType, details)}
                                  />
                                  <HoverCard delay={250} closeDelay={120}>
                                    <HoverCardTrigger
                                      render={
                                        <button
                                          type="button"
                                          className="sbx-m3b-info-btn"
                                          aria-label={`Inspect permissions for ${u.email}`}
                                        >
                                          ?
                                        </button>
                                      }
                                    />
                                    <HoverCardContent side="top" align="start">
                                      <HoverCardArrow />
                                      <div className="sbx-ui-card-meta">
                                        <div className="sbx-ui-card-title">
                                          Role: <span className="mono">{u.role}</span>
                                        </div>
                                        <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                          {roleInfo.summary}
                                        </p>
                                        <div className="sbx-m3b-perm-list">
                                          {roleInfo.capabilities.map((cap) => (
                                            <span key={cap} className="sbx-badge sbx-badge-low">
                                              {cap}
                                            </span>
                                          ))}
                                        </div>
                                      </div>
                                    </HoverCardContent>
                                  </HoverCard>
                                </div>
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
                                <Button
                                  type="button"
                                  className="sbx-btn sbx-btn-xs"
                                  disabled={rowLocked || usersBusy}
                                  aria-label={`${u.disabled_at ? 'Enable' : 'Disable'} user ${u.email}`}
                                  data-agent-confirm={`${u.disabled_at ? 'Enable' : 'Disable'} user ${u.email}`}
                                  onClick={(_e, details) => void handleToggleUserDisabled(u, details)}
                                >
                                  {u.disabled_at ? 'Enable' : 'Disable'}
                                </Button>
                                <Button
                                  type="button"
                                  className="sbx-btn sbx-btn-danger sbx-btn-xs"
                                  disabled={rowLocked || usersBusy}
                                  aria-label={`Delete user ${u.email}`}
                                  data-agent-confirm={`Delete user ${u.email}`}
                                  onClick={(_e, details) => void handleDeleteUser(u, details)}
                                >
                                  Delete
                                </Button>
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
                  <div className="sbx-m3b-field">
                    <label htmlFor="settings-new-user-pw" className="sbx-kpi-label">
                      Password
                    </label>
                    <PasswordInput
                      value={newUserPassword}
                      onValueChange={setNewUserPassword}
                      required
                      disabled={isDemo || !canAdmin}
                      autoComplete="new-password"
                    >
                      <PasswordInputControl
                        id="settings-new-user-pw"
                        aria-label="New User Password"
                        minLength={8}
                        className="sbx-input"
                        placeholder="Min 8 chars"
                        data-agent-secret=""
                        onChange={(e) => setNewUserPassword(e.target.value)}
                      />
                      <PasswordInputToggle aria-label="Show / Hide masked field (settings-user-pass)">
                        {(st) => (st.visible ? 'Hide' : 'Show')}
                      </PasswordInputToggle>
                    </PasswordInput>
                  </div>
                  <div className="sbx-m3b-field">
                    <span className="sbx-kpi-label">RBAC Role</span>
                    <Select
                      ariaLabel="New User Role"
                      mono
                      value={newUserRole}
                      disabled={isDemo || !canAdmin}
                      options={canManageOwners ? ROLE_OPTIONS : NON_PRIVILEGED_ROLE_OPTIONS}
                      onChange={(v) => setNewUserRole(v as RoleType)}
                    />
                  </div>
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !canAdmin || usersBusy}
                    data-agent-confirm="Create workspace user"
                    onClick={(_e, details) => {
                      userCreateSourceRef.current = details.source;
                    }}
                  >
                    {isDemo ? 'Read-only demo' : 'Add User'}
                  </Button>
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
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="sbx-panel-title">AI Agents (MCP) &amp; Immutable Audit Trail</span>
                  <Popover>
                    <PopoverTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-m3b-info-btn"
                          aria-label="MCP endpoints — endpoint and tool details"
                        >
                          MCP endpoints
                        </button>
                      }
                    />
                    <PopoverContent side="bottom" align="start">
                      <PopoverArrow />
                      <div className="sbx-m3b-popover-meta">
                        <div className="sbx-topbar-popover-head">
                          <PopoverTitle>Model Context Protocol (MCP)</PopoverTitle>
                          <PopoverClose aria-label="Close MCP endpoint details">
                            <IconClose size={11} />
                          </PopoverClose>
                        </div>
                        <PopoverDescription>
                          Expose SIEMbox telemetry tools over Streamable HTTP or CLI stdio with per-agent RPM rate limits.
                        </PopoverDescription>
                        <div className="sbx-m3b-kv-list mono">
                          <div className="sbx-m3b-kv-row">
                            <span>HTTP URL</span>
                            <span>{baseOrigin}/mcp</span>
                          </div>
                          <div className="sbx-m3b-kv-row">
                            <span>Tools</span>
                            <span>siql_query, posture, traces, triage</span>
                          </div>
                          <div className="sbx-m3b-kv-row">
                            <span>Audit</span>
                            <span>Every call SHA-256 chained</span>
                          </div>
                        </div>
                      </div>
                    </PopoverContent>
                  </Popover>
                </div>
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
                  <HoverCard delay={250} closeDelay={120}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-primary sbx-btn-xs"
                          disabled={!canQueryAudit || auditVerifying}
                          onClick={() => void handleVerifyAuditChain()}
                        >
                          <IconShieldCheck size={12} />
                          {auditVerifying ? 'Verifying…' : 'Verify Chain Integrity'}
                        </button>
                      }
                    />
                    <HoverCardContent side="bottom" align="end">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">SHA-256 Chain Verification</div>
                        <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                          Recomputes every entry hash from genesis <code className="mono">seq=1</code>{' '}
                          to detect out-of-band deletions or tampering.
                        </p>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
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
                    <form onSubmit={handleCreateAgentKeySubmit} className="sbx-settings-grid-2">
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
                      <div className="sbx-m3b-field">
                        <span className="sbx-kpi-label">Permission tier</span>
                        <Select
                          ariaLabel="Agent Permission Tier"
                          mono
                          value={agentPerm}
                          options={AGENT_PERM_OPTIONS}
                          onChange={(v) => setAgentPerm(v as AgentPermissions)}
                        />
                      </div>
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
                        <Button
                          type="submit"
                          className="sbx-btn sbx-btn-primary"
                          disabled={keysBusy}
                          data-agent-confirm="Mint AI agent MCP key"
                          onClick={(_e, details) => {
                            agentKeySourceRef.current = details.source;
                          }}
                        >
                          Mint AI Agent Key
                        </Button>
                      </div>
                    </form>

                    {mintedAgentKey && (
                      <div
                        data-testid="minted-agent-key-banner"
                        data-agent-secret=""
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
                        <table className="sbx-table sbx-table-compact sbx-settings-table" style={{ minWidth: 540 }}>
                          <colgroup>
                            <col />
                            <col style={{ width: 124 }} />
                            <col style={{ width: 78 }} />
                            <col style={{ width: 64 }} />
                            <col style={{ width: 108 }} />
                          </colgroup>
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
                                  <Button
                                    type="button"
                                    className="sbx-btn sbx-btn-danger sbx-btn-xs"
                                    disabled={keysBusy}
                                    aria-label={`Revoke API key ${k.agent_name || k.name}`}
                                    data-agent-confirm={`Revoke API key ${k.agent_name || k.name}`}
                                    onClick={(_e, details) => void handleRevokeKey(k, details)}
                                  >
                                    <IconTrash size={11} /> Revoke
                                  </Button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </>
                )}

                {/* Copyable MCP Config Snippets using Tabs */}
                <Tabs<'http' | 'stdio'>
                  value={mcpSnippetTab}
                  onValueChange={(next, details) => {
                    if (!next) return;
                    if (!guardAgentChange(details, { label: 'Switch MCP snippet tab' })) return;
                    setMcpSnippetTab(next);
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', paddingTop: 4 }}>
                    <TabsList aria-label="MCP transport snippets">
                      <TabsTab value="http">Streamable HTTP (/mcp)</TabsTab>
                      <TabsTab value="stdio">CLI Stdio (siembox mcp)</TabsTab>
                      <TabsIndicator />
                    </TabsList>
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => copyText(`mcp-${mcpSnippetTab}`, mcpSnippets[mcpSnippetTab])}
                    >
                      {copiedId === `mcp-${mcpSnippetTab}` ? <IconCheck size={11} /> : <IconCopy size={11} />}
                      {copiedId === `mcp-${mcpSnippetTab}` ? 'Copied' : 'Copy JSON'}
                    </button>
                  </div>
                  <TabsPanel value="http">
                    <pre
                      className="sbx-pre"
                      data-agent-secret={mintedAgentKey ? '' : undefined}
                      dangerouslySetInnerHTML={{
                        __html: highlightCode('json', mcpSnippets.http),
                      }}
                    />
                  </TabsPanel>
                  <TabsPanel value="stdio">
                    <pre
                      className="sbx-pre"
                      data-agent-secret={mintedAgentKey ? '' : undefined}
                      dangerouslySetInnerHTML={{
                        __html: highlightCode('json', mcpSnippets.stdio),
                      }}
                    />
                  </TabsPanel>
                </Tabs>
              </div>

              {/* Live Virtualized Audit Log Table inside ScrollArea */}
              <div className="sbx-settings-card" data-testid="settings-audit-table">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="sbx-panel-title">Immutable Audit Log</span>
                    <span className="sbx-badge sbx-badge-low mono tabular">{auditRows.length}</span>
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
                    <ScrollArea className="sbx-m3b-scroll-area" style={{ height: 224 }}>
                      <ScrollAreaViewport ref={auditVirtual.scrollerRef} style={{ height: 224 }}>
                        <ScrollAreaContent>
                          <div className="sbx-m3b-audit-header">
                            <span>Seq</span>
                            <span>Actor</span>
                            <span>Action</span>
                            <span>Resource</span>
                            <span>Status</span>
                            <span>Hash</span>
                          </div>
                          {auditEntries === null && auditLoading ? (
                            <div style={{ padding: 14, color: 'var(--text-muted)', fontSize: 12 }}>
                              Loading audit entries…
                            </div>
                          ) : auditRows.length === 0 ? (
                            <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 14, fontSize: 12 }}>
                              No audit records match this filter.
                            </div>
                          ) : (
                            <div
                              style={{
                                position: 'relative',
                                height: `${auditVirtual.totalSize}px`,
                                minWidth: 580,
                              }}
                            >
                              {auditVirtual.items.map((vItem) => {
                                const ev = auditRows[vItem.index];
                                if (!ev) return null;
                                return (
                                  <div
                                    key={vItem.key}
                                    ref={auditVirtual.measureRow(vItem.index)}
                                    className="sbx-m3b-audit-row"
                                    style={{
                                      position: 'absolute',
                                      top: 0,
                                      left: 0,
                                      width: '100%',
                                      transform: `translateY(${vItem.start}px)`,
                                    }}
                                  >
                                    <span className="mono tabular">#{ev.seq}</span>
                                    <span className="mono sbx-cell-truncate">
                                      <ExpandableSegment>
                                        <span className={`sbx-badge ${ev.actor_type === 'agent' ? 'sbx-badge-high' : 'sbx-badge-low'}`}>
                                          {ev.actor_type}
                                        </span>{' '}
                                        {ev.actor_name || ev.actor_id}
                                      </ExpandableSegment>
                                    </span>
                                    <span className="mono sbx-cell-truncate">
                                      <ExpandableSegment>{ev.action}</ExpandableSegment>
                                    </span>
                                    <span className="mono sbx-cell-truncate">
                                      <ExpandableSegment>{ev.resource_type}:{ev.resource_id}</ExpandableSegment>
                                    </span>
                                    <span>
                                      <span className={`sbx-badge ${ev.status === 'ok' ? 'sbx-badge-ok' : 'sbx-badge-critical'}`}>
                                        {ev.status}
                                      </span>
                                    </span>
                                    <span>
                                      <Popover>
                                        <PopoverTrigger
                                          render={
                                            <button
                                              type="button"
                                              className="sbx-m3b-hash-btn"
                                              aria-label={`${ev.entry_hash ? `${ev.entry_hash.slice(0, 8)}…` : '—'} — Audit hash proof for seq ${ev.seq}`}
                                            >
                                              {ev.entry_hash ? `${ev.entry_hash.slice(0, 8)}…` : '—'}
                                            </button>
                                          }
                                        />
                                        <PopoverContent side="left" align="center">
                                          <PopoverArrow />
                                          <div className="sbx-m3b-popover-meta">
                                            <div className="sbx-topbar-popover-head">
                                              <PopoverTitle>Audit Entry #{ev.seq} Hash Proof</PopoverTitle>
                                              <PopoverClose aria-label={`Close audit proof #${ev.seq}`}>
                                                <IconClose size={11} />
                                              </PopoverClose>
                                            </div>
                                            <PopoverDescription>
                                              Chained SHA-256 digest linking previous sequence into tamper-evident log.
                                            </PopoverDescription>
                                            <div className="sbx-m3b-kv-list mono">
                                              <div className="sbx-m3b-kv-row">
                                                <span>Timestamp</span>
                                                <span>{formatNsTimestamp(ev.timestamp)}</span>
                                              </div>
                                              <div className="sbx-m3b-kv-row">
                                                <span>Actor</span>
                                                <span>{ev.actor_type}:{ev.actor_name || ev.actor_id}</span>
                                              </div>
                                              <div className="sbx-m3b-kv-row">
                                                <span>Prev hash</span>
                                                <span>{ev.prev_hash || 'genesis (0000…)'}</span>
                                              </div>
                                              <div className="sbx-m3b-kv-row">
                                                <span>Entry hash</span>
                                                <span>{ev.entry_hash || '—'}</span>
                                              </div>
                                            </div>
                                          </div>
                                        </PopoverContent>
                                      </Popover>
                                    </span>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </ScrollAreaContent>
                      </ScrollAreaViewport>
                      <ScrollAreaScrollbar orientation="vertical">
                        <ScrollAreaThumb />
                      </ScrollAreaScrollbar>
                      <ScrollAreaScrollbar orientation="horizontal">
                        <ScrollAreaThumb />
                      </ScrollAreaScrollbar>
                    </ScrollArea>
                  </>
                )}
              </div>
            </>
          )}

          {/* 7. API KEYS */}
          {section === 'keys' && (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="sbx-panel-title">API Keys</span>
                  <Tooltip content="Minted secrets are hashed at rest and shown only once">
                    <button
                      type="button"
                      className="sbx-m3b-info-btn"
                      aria-label="One-time secret — API key secret policy"
                    >
                      <IconLock size={10} /> One-time secret
                    </button>
                  </Tooltip>
                </div>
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
                  <form className="sbx-settings-card" onSubmit={handleCreateApiKeySubmit}>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
                      <label className="sbx-field" htmlFor="sbx-settings-apikey-name" style={{ flex: '1 1 160px', minWidth: 0 }}>
                        <span className="sbx-field-label">Key name</span>
                        <input
                          id="sbx-settings-apikey-name"
                          aria-label="Settings API Key Name"
                          className="sbx-input mono"
                          placeholder="prod-otel-collector"
                          value={apiKeyName}
                          onChange={(e) => setApiKeyName(e.target.value)}
                        />
                      </label>
                      <div className="sbx-field">
                        <span className="sbx-field-label">Scope</span>
                        <Select
                          ariaLabel="Settings API Key Scope"
                          mono
                          value={apiKeyScope}
                          options={apiKeyScopeOptions}
                          onChange={(v) => setApiKeyScope(v as KeyScope)}
                        />
                      </div>
                      <Button
                        type="submit"
                        className="sbx-btn sbx-btn-primary"
                        disabled={keysBusy}
                        data-agent-confirm="Mint scoped API key"
                        onClick={(_e, details) => {
                          apiKeySourceRef.current = details.source;
                        }}
                      >
                        Mint API Key
                      </Button>
                    </div>
                  </form>

                  {mintedApiKey && (
                    <div
                      data-agent-secret=""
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
                    <table className="sbx-table sbx-table-compact sbx-settings-table" style={{ minWidth: 590 }}>
                      <colgroup>
                        <col />
                        <col style={{ width: 118 }} />
                        <col style={{ width: 78 }} />
                        <col style={{ width: 178 }} />
                        <col style={{ width: 108 }} />
                      </colgroup>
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
                                <td className="mono" style={{ fontWeight: 500 }}>
                                  <ExpandableSegment>{k.name}</ExpandableSegment>
                                </td>
                                <td className="mono">{k.prefix}…</td>
                                <td>
                                  <span className="sbx-badge sbx-badge-low mono">{k.scope}</span>
                                </td>
                                <td className="mono" style={{ fontSize: 11 }}>
                                  {formatNsTimestamp(k.created_at)}
                                </td>
                                <td style={{ textAlign: 'right' }}>
                                  <Button
                                    type="button"
                                    className="sbx-btn sbx-btn-danger sbx-btn-xs"
                                    disabled={keysBusy || revokeLocked}
                                    aria-label={`Revoke API key ${k.name}`}
                                    data-agent-confirm={`Revoke API key ${k.name}`}
                                    onClick={(_e, details) => void handleRevokeKey(k, details)}
                                  >
                                    <IconTrash size={11} /> Revoke
                                  </Button>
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

      {/* Strict Guarded AlertDialog for all destructive/admin Settings mutations */}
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
                    case 'create_api_key':
                      await executeCreateApiKey(pendingAction.name, pendingAction.scope);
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
