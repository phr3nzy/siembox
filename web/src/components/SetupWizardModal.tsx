import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import type { SiemboxApiClient } from '../api/client';
import type {
  AgentPermissions,
  AuditVerifyResult,
  Integration,
  IntegrationProvider,
  Principal,
  RoleType,
  SettingsResponse,
  UserRecord,
} from '../types';
import { pluralize } from '../utils/format';
import { highlightCode } from '@siembox/ui/dom';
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
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconCheck,
  IconClose,
  IconCopy,
  IconRefresh,
  Modal,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  Select,
  SiemboxLogo,
  Tabs,
  TabsList,
  TabsPanel,
  TabsTab,
  Tooltip,
  toast,
} from '@siembox/ui/react';
import { useCopyFeedback } from './shared';
import '../styles/views-m3b.css';

export interface SetupWizardModalProps {
  open: boolean;
  api: SiemboxApiClient;
  principal: Principal | null;
  isDemo: boolean;
  onClose: () => void;
  onComplete: () => void;
}

const WIZARD_STEPS = [
  { id: 1, title: 'Workspace & Storage' },
  { id: 2, title: 'Connect Stack' },
  { id: 3, title: 'Team & AI Agents' },
  { id: 4, title: 'Verify & Launch' },
] as const;

type PendingWizardAction =
  | { kind: 'save_storage' }
  | { kind: 'add_integration' }
  | { kind: 'add_user' }
  | { kind: 'mint_agent_key' };

export function SetupWizardModal({
  open,
  api,
  principal,
  isDemo,
  onClose,
  onComplete,
}: SetupWizardModalProps) {
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { isCopied, copy } = useCopyFeedback({ successMessage: 'Copied MCP config' });
  const [pendingAction, setPendingAction] = useState<PendingWizardAction | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const addIntegrationSourceRef = useRef<string | undefined>(undefined);
  const addUserSourceRef = useRef<string | undefined>(undefined);
  const stepRefs = useRef<Partial<Record<1 | 2 | 3 | 4, HTMLButtonElement | null>>>({});

  useEffect(() => {
    if (!open) return;
    stepRefs.current[step]?.scrollIntoView?.({ inline: 'nearest', block: 'nearest' });
  }, [open, step]);

  // Fallback Escape listener after document popup layers so Escape always closes Guided Setup
  useEffect(() => {
    if (!open || pendingAction) return undefined;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !e.defaultPrevented) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, pendingAction, onClose]);

  const isOwner =
    !isDemo &&
    Boolean(
      (principal?.role ?? '').toLowerCase() === 'owner' ||
        (!principal?.user_id && principal?.scope === 'admin' && principal?.bootstrap_owner)
    );
  const canAdmin =
    !isDemo &&
    Boolean(
      isOwner ||
        (principal?.role ?? '').toLowerCase() === 'admin' ||
        (!principal?.user_id && principal?.scope === 'admin')
    );
  const canOperate =
    !isDemo &&
    Boolean(canAdmin || (principal?.role ?? '').toLowerCase() === 'operator');
  const canQueryAudit =
    isDemo ||
    Boolean(canAdmin || (principal?.role ?? '').toLowerCase() === 'analyst');
  const sessionKey = `${principal?.tenant_id ?? ''}:${principal?.user_id ?? principal?.key_id ?? principal?.scope ?? ''}:${isDemo ? '1' : '0'}`;

  // Step 1: Workspace & Storage
  const [settingsResp, setSettingsResp] = useState<SettingsResponse | null>(null);
  const [workspaceName, setWorkspaceName] = useState('');
  const [storageBackend, setStorageBackend] = useState<'local' | 's3' | 'r2'>('local');
  const [s3Endpoint, setS3Endpoint] = useState('');
  const [s3Bucket, setS3Bucket] = useState('');
  const [s3Region, setS3Region] = useState('auto');
  const [s3AccessKey, setS3AccessKey] = useState('');
  const [s3SecretKey, setS3SecretKey] = useState('');
  const [logsDays, setLogsDays] = useState('30');
  const [spansDays, setSpansDays] = useState('30');
  const [metricsDays, setMetricsDays] = useState('90');

  // Step 2: Integrations & Discovery
  const [integrations, setIntegrations] = useState<Integration[]>([]);
  const [newProv, setNewProv] = useState<IntegrationProvider>('github');
  const [newIntName, setNewIntName] = useState('');
  const [newIntToken, setNewIntToken] = useState('');
  const [newIntSecret, setNewIntSecret] = useState('');
  const [newIntRegionOrOrg, setNewIntRegionOrOrg] = useState('');
  const [linkTargets, setLinkTargets] = useState<Record<string, string>>({});

  // Step 3: Team Users & Optional AI Agent MCP Key
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<RoleType>('analyst');
  const [agentName, setAgentName] = useState('secops-triage-bot');
  const [agentPerm, setAgentPerm] = useState<AgentPermissions>('read');
  const [mintedAgentKey, setMintedAgentKey] = useState<string | null>(null);

  // Step 4: Verification
  const [verifyAudit, setVerifyAudit] = useState<AuditVerifyResult | null>(null);

  useEffect(() => {
    setSettingsResp(null);
    setIntegrations([]);
    setLinkTargets({});
    setUsers([]);
    setMintedAgentKey(null);
    setVerifyAudit(null);
    setError(null);
  }, [sessionKey]);

  useEffect(() => {
    if (!open) return;
    updateConsoleAgentContext({
      openModals: ['wizard'],
      tenantId: principal?.tenant_id ?? 'demo',
      isDemo,
    });
    recordAgentTelemetry({
      kind: 'modal',
      name: 'wizard.step',
      detail: { step, isDemo },
    });
  }, [open, step, principal?.tenant_id, isDemo]);

  const loadWizardData = useCallback(
    async (signal: AbortSignal) => {
      setError(null);
      const [setRes, intRes, usrRes] = await Promise.allSettled([
        api.getSettings({ signal }),
        isDemo || canOperate
          ? api.listIntegrations({ signal })
          : Promise.resolve({ integrations: [] }),
        isDemo || canAdmin ? api.listUsers({ signal }) : Promise.resolve({ users: [] }),
      ]);
      if (signal.aborted) return;
      if (setRes.status === 'fulfilled') {
        const s = setRes.value;
        setSettingsResp(s);
        setWorkspaceName(
          s.tenant_settings?.workspace_name ??
            s.tenant_settings?.tenant_id ??
            principal?.tenant_id ??
            ''
        );
        const b = (s.instance_settings?.storage_backend || s.active_backend || 'local').toLowerCase();
        setStorageBackend(b === 's3' || b === 'r2' ? b : 'local');
        setS3Endpoint(s.instance_settings?.s3_endpoint ?? '');
        setS3Bucket(s.instance_settings?.s3_bucket ?? '');
        setS3Region(s.instance_settings?.s3_region || 'auto');
        setLogsDays(String(s.tenant_settings?.retention_logs_days ?? 30));
        setSpansDays(String(s.tenant_settings?.retention_spans_days ?? 30));
        setMetricsDays(String(s.tenant_settings?.retention_metrics_days ?? 90));
      }
      if (intRes.status === 'fulfilled') {
        const list = intRes.value.integrations ?? [];
        setIntegrations(list);
        const nextLinks: Record<string, string> = {};
        for (const it of list) {
          for (const sel of it.selected ?? []) {
            if (sel.target_asset_id) {
              nextLinks[`${it.id}:${sel.id}`] = sel.target_asset_id;
            }
          }
        }
        setLinkTargets((prev) => ({ ...nextLinks, ...prev }));
      }
      if (usrRes.status === 'fulfilled') {
        setUsers(usrRes.value.users ?? []);
      }
    },
    [api, principal?.tenant_id, isDemo, canOperate, canAdmin]
  );

  useEffect(() => {
    if (!open) return undefined;
    setStep(1);
    setVerifyAudit(null);
    const ctrl = new AbortController();
    void loadWizardData(ctrl.signal);
    return () => ctrl.abort();
  }, [open, loadWizardData]);

  useEffect(() => {
    if (!open || step !== 4 || !canQueryAudit) return undefined;
    const ctrl = new AbortController();
    api
      .verifyAuditChain({ signal: ctrl.signal })
      .then((res) => {
        if (!ctrl.signal.aborted) setVerifyAudit(res);
      })
      .catch(() => {
        if (!ctrl.signal.aborted) setVerifyAudit(null);
      });
    return () => ctrl.abort();
  }, [open, step, api, canQueryAudit]);

  const workspaceSlug =
    settingsResp?.tenant_settings?.tenant_id || principal?.tenant_id || 'demo';

  const handleSaveStep1 = async (details?: GuardAgentChangeDetails, confirmed = false) => {
    if (isDemo || !canAdmin) {
      setStep(2);
      return;
    }
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'save_storage' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: 'Save workspace and storage settings',
      })
    ) {
      setPendingAction({ kind: 'save_storage' });
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.patchSettings({
        ...(workspaceName.trim() ? { workspace_name: workspaceName.trim() } : {}),
        retention_logs_days: Math.max(1, Number.parseInt(logsDays, 10) || 30),
        retention_spans_days: Math.max(1, Number.parseInt(spansDays, 10) || 30),
        retention_metrics_days: Math.max(1, Number.parseInt(metricsDays, 10) || 90),
        ...(settingsResp?.can_manage_storage
          ? {
              storage_backend: storageBackend,
              ...(storageBackend !== 'local'
                ? {
                    s3_endpoint: s3Endpoint.trim(),
                    s3_bucket: s3Bucket.trim(),
                    s3_region: s3Region.trim() || 'auto',
                    ...(s3AccessKey.trim() ? { s3_access_key: s3AccessKey.trim() } : {}),
                    ...(s3SecretKey.trim() ? { s3_secret_key: s3SecretKey.trim() } : {}),
                  }
                : {}),
            }
          : {}),
      });
      toast.success('Workspace & storage saved');
      recordAgentTelemetry({
        kind: 'action',
        name: 'wizard.save_step1',
        detail: { storageBackend },
      });
      setStep(2);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save workspace settings.');
    } finally {
      setBusy(false);
    }
  };

  const handleAddIntegration = async (
    e?: React.FormEvent,
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    e?.preventDefault();
    if (isDemo || !canAdmin) return;
    const source = details?.source ?? addIntegrationSourceRef.current;
    addIntegrationSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: details?.reason ?? 'add_integration' },
        {
          isDemo,
          requireConfirm: true,
          confirmed,
          label: 'Add workspace integration',
        }
      )
    ) {
      setPendingAction({ kind: 'add_integration' });
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const rawCfg = newIntRegionOrOrg.trim();
      const cfg: Record<string, unknown> =
        newProv === 'aws'
          ? { region: rawCfg || 'eu-west-1' }
          : newProv === 'cloudflare'
          ? { account_id: rawCfg }
          : newProv === 'github'
          ? rawCfg.startsWith('http')
            ? { base_url: rawCfg }
            : rawCfg
            ? { org: rawCfg }
            : {}
          : rawCfg
          ? { base_url: rawCfg }
          : {};
      const secrets: Record<string, string> =
        newProv === 'cloudflare'
          ? {
              ...(newIntToken.trim() ? { api_token: newIntToken.trim() } : {}),
            }
          : newProv === 'aws'
          ? {
              ...(newIntToken.trim() ? { access_key_id: newIntToken.trim() } : {}),
              ...(newIntSecret.trim() ? { secret_access_key: newIntSecret.trim() } : {}),
            }
          : {
              ...(newIntToken.trim() ? { token: newIntToken.trim() } : {}),
            };
      const res = await api.createIntegration({
        provider: newProv,
        name: newIntName.trim() || `${newProv.toUpperCase()} Workspace`,
        config: cfg,
        secrets: Object.keys(secrets).length > 0 ? secrets : undefined,
      });
      setIntegrations((prev) => [res.integration, ...prev]);
      setNewIntName('');
      setNewIntToken('');
      setNewIntSecret('');
      setNewIntRegionOrOrg('');
      toast.success(`Connected ${res.integration.name}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'wizard.add_integration',
        detail: { provider: newProv },
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to connect integration.');
    } finally {
      setBusy(false);
    }
  };

  const handleDiscover = async (id: string) => {
    if (isDemo || !canOperate) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.discoverIntegration(id);
      setIntegrations((prev) =>
        prev.map((it) =>
          it.id === id
            ? {
                ...res.integration,
                discovered: res.discovery.resources ?? res.integration.discovered,
              }
            : it
        )
      );
      toast.success(`Discovered ${(res.discovery.resources ?? []).length} resources`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Discovery failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleLinkRepo = async (
    integ: Integration,
    resId: string,
    kind: string,
    name: string
  ) => {
    if (isDemo || !canAdmin) return;
    const key = `${integ.id}:${resId}`;
    const target = (linkTargets[key] ?? '').trim();
    if (!target) return;
    setBusy(true);
    try {
      const nextSelected = [
        ...(integ.selected ?? []).filter((s) => s.id !== resId),
        {
          id: resId,
          kind,
          name,
          target_asset_type:
            kind === 'rds_instance' || kind === 'elasticache' ? 'datastore' : 'service',
          target_asset_id: target,
        },
      ];
      const res = await api.updateIntegration(integ.id, { selected: nextSelected });
      setIntegrations((prev) => prev.map((it) => (it.id === integ.id ? res.integration : it)));
      toast.success(`Linked ${name} -> ${target}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to link resource.');
    } finally {
      setBusy(false);
    }
  };

  const handleAddUser = async (
    e?: React.FormEvent,
    details?: GuardAgentChangeDetails,
    confirmed = false
  ) => {
    e?.preventDefault();
    if (isDemo || !canAdmin) return;
    const source = details?.source ?? addUserSourceRef.current;
    addUserSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: details?.reason ?? 'add_user' },
        {
          isDemo,
          requireConfirm: true,
          confirmed,
          label: 'Create workspace user',
        }
      )
    ) {
      setPendingAction({ kind: 'add_user' });
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api.createUser({
        email: newEmail.trim(),
        password: newPassword,
        role: newRole,
      });
      setUsers((prev) => [...prev, res.user]);
      setNewEmail('');
      setNewPassword('');
      toast.success(`Invited ${res.user.email}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add user.');
    } finally {
      setBusy(false);
    }
  };

  const handleMintAgentKey = async (details?: GuardAgentChangeDetails, confirmed = false) => {
    if (isDemo || !canAdmin) return;
    if (
      !guardAgentChange(details ?? { source: 'pointer', reason: 'mint_agent_key' }, {
        isDemo,
        requireConfirm: true,
        confirmed,
        label: 'Mint scoped AI agent MCP key',
      })
    ) {
      setPendingAction({ kind: 'mint_agent_key' });
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const name = agentName.trim() || 'secops-triage-bot';
      const res = await api.createKey(name, 'agent', {
        agent_name: name,
        agent_permissions: agentPerm,
        rate_limit_rpm: 120,
      });
      setMintedAgentKey(res.plain_key);
      toast.success(`Minted MCP agent key for ${name}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'wizard.mint_agent_key',
        detail: { agentName: name, agentPerm },
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to mint agent key.');
    } finally {
      setBusy(false);
    }
  };

  const handleFinish = async () => {
    if (!isDemo && canAdmin) {
      setBusy(true);
      setError(null);
      try {
        await api.patchSettings({ onboarding_completed: true });
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to complete onboarding.');
        setBusy(false);
        return;
      } finally {
        setBusy(false);
      }
    }
    toast.success('Workspace ready');
    recordAgentTelemetry({
      kind: 'action',
      name: 'wizard.complete',
      detail: { storageBackend, integrations: integrations.length },
    });
    onComplete();
    onClose();
  };

  const mcpSnippet = useMemo(() => {
    const origin =
      typeof window !== 'undefined' && window.location?.origin && window.location.origin !== 'null'
        ? window.location.origin
        : 'http://localhost:8080';
    const tok = mintedAgentKey ?? 'sbx_agt_YOUR_AGENT_KEY';
    return JSON.stringify(
      {
        mcpServers: {
          siembox: {
            command: 'siembox',
            args: ['mcp', '--url', origin, '--token', tok],
          },
        },
      },
      null,
      2
    );
  }, [mintedAgentKey]);

  const roleOptions: Array<{ value: RoleType; label: string }> = isOwner
    ? [
        { value: 'owner', label: 'owner' },
        { value: 'admin', label: 'admin' },
        { value: 'operator', label: 'operator' },
        { value: 'analyst', label: 'analyst' },
        { value: 'viewer', label: 'viewer' },
      ]
    : [
        { value: 'operator', label: 'operator' },
        { value: 'analyst', label: 'analyst' },
        { value: 'viewer', label: 'viewer' },
      ];

  return (
    <Modal
      open={open}
      onClose={onClose}
      ariaLabel="Guided Setup Wizard"
      width="min(780px, 94vw)"
      className="sbx-modal-fixed-md"
      initialFocus={() => stepRefs.current[step] ?? null}
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
          <SiemboxLogo size={22} alt="" />
          <span className="sbx-panel-title">Guided Setup</span>
          <span className="sbx-badge sbx-badge-low mono">{workspaceSlug}</span>
          {isDemo && <span className="sbx-demo-banner">READ-ONLY DEMO</span>}
        </div>
        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          aria-label="Close Guided Setup"
          onClick={onClose}
        >
          <IconClose size={12} />
        </button>
      </div>

      <Tabs<'1' | '2' | '3' | '4'>
        value={String(step) as '1' | '2' | '3' | '4'}
        onValueChange={(next) => {
          if (!next) return;
          setStep(Number(next) as 1 | 2 | 3 | 4);
        }}
        style={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}
      >
        <TabsList
          className="sbx-wizard-steps"
          aria-label="Setup steps"
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
            borderRadius: 0,
            borderLeft: 'none',
            borderRight: 'none',
            borderTop: 'none',
            padding: '10px 14px',
          }}
        >
          {WIZARD_STEPS.map((st) => (
            <TabsTab
              key={st.id}
              value={String(st.id) as '1' | '2' | '3' | '4'}
              ref={(el) => {
                stepRefs.current[st.id] = el;
              }}
              data-testid={`wizard-step-tab-${st.id}`}
              className={`sbx-wizard-step-pill ${step === st.id ? 'active' : step > st.id ? 'done' : ''}`}
            >
              <span className="mono">{st.id}.</span>
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {st.title}
              </span>
            </TabsTab>
          ))}
        </TabsList>

        <TabsPanel
          value="1"
          style={{
            flex: 1,
            minHeight: 0,
            display: step === 1 ? 'flex' : 'none',
            flexDirection: 'column',
          }}
        >
          {step === 1 && (
            <div className="sbx-wizard-body" data-testid="wizard-step-1">
              {error && <div className="sbx-toast" role="alert">{error}</div>}

              <div className="sbx-settings-grid-2">
                <div className="sbx-m3b-field">
                  <label htmlFor="wizard-workspace-name" className="sbx-field-label">
                    Workspace name
                  </label>
                  <input
                    id="wizard-workspace-name"
                    aria-label="Wizard Workspace Name"
                    className="sbx-input"
                    disabled={isDemo || !canAdmin}
                    value={workspaceName}
                    onChange={(e) => setWorkspaceName(e.target.value)}
                  />
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    Slug: {workspaceSlug}
                  </span>
                </div>
                <div className="sbx-m3b-field">
                  <span className="sbx-field-label">Cold storage engine</span>
                  <Select
                    ariaLabel="Wizard Storage Engine"
                    value={storageBackend}
                    disabled={isDemo || !settingsResp?.can_manage_storage}
                    options={[
                      { value: 'local', label: 'Local Disk (default)' },
                      { value: 's3', label: 'AWS S3' },
                      { value: 'r2', label: 'Cloudflare R2' },
                    ]}
                    onChange={(v) => {
                      const next = v as 'local' | 's3' | 'r2';
                      setStorageBackend(next);
                      if (next === 's3' && (!s3Region || s3Region.toLowerCase() === 'auto')) {
                        setS3Region('us-east-1');
                      } else if (next === 'r2') {
                        setS3Region('auto');
                      }
                    }}
                  />
                  <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    Compressed columnar segments (~7.5:1): Local NVMe, AWS S3 ($0.023/GB), or
                    Cloudflare R2 ($0.015/GB, $0 egress).
                  </span>
                </div>
              </div>

              {storageBackend !== 'local' && (
                <div className="sbx-settings-grid-2">
                  <div className="sbx-m3b-field">
                    <label htmlFor="wizard-s3-endpoint" className="sbx-field-label">
                      Endpoint
                    </label>
                    <input
                      id="wizard-s3-endpoint"
                      aria-label="Wizard Storage Endpoint"
                      className="sbx-input mono"
                      disabled={isDemo || !settingsResp?.can_manage_storage}
                      placeholder={
                        storageBackend === 'r2'
                          ? 'https://<account>.r2.cloudflarestorage.com'
                          : 'https://s3.eu-west-1.amazonaws.com (optional)'
                      }
                      value={s3Endpoint}
                      onChange={(e) => setS3Endpoint(e.target.value)}
                    />
                  </div>
                  <div className="sbx-m3b-field">
                    <label htmlFor="wizard-s3-region" className="sbx-field-label">
                      Region
                    </label>
                    <input
                      id="wizard-s3-region"
                      aria-label="Wizard Storage Region"
                      className="sbx-input mono"
                      disabled={isDemo || !settingsResp?.can_manage_storage}
                      placeholder={storageBackend === 'r2' ? 'auto' : 'eu-west-1'}
                      value={s3Region}
                      onChange={(e) => setS3Region(e.target.value)}
                    />
                  </div>
                  <div className="sbx-m3b-field">
                    <label htmlFor="wizard-s3-bucket" className="sbx-field-label">
                      Bucket
                    </label>
                    <input
                      id="wizard-s3-bucket"
                      aria-label="Wizard Storage Bucket"
                      className="sbx-input mono"
                      disabled={isDemo || !settingsResp?.can_manage_storage}
                      placeholder="siembox-cold"
                      value={s3Bucket}
                      onChange={(e) => setS3Bucket(e.target.value)}
                    />
                  </div>
                  <div className="sbx-m3b-field">
                    <label htmlFor="wizard-s3-access-key" className="sbx-field-label">
                      Access Key ID
                    </label>
                    <input
                      id="wizard-s3-access-key"
                      aria-label="Wizard Storage Access Key"
                      className="sbx-input mono"
                      disabled={isDemo || !settingsResp?.can_manage_storage}
                      value={s3AccessKey}
                      onChange={(e) => setS3AccessKey(e.target.value)}
                    />
                  </div>
                  <div className="sbx-m3b-field">
                    <label htmlFor="wizard-s3-secret" className="sbx-field-label">
                      Secret Access Key
                    </label>
                    <PasswordInput
                      value={s3SecretKey}
                      onValueChange={setS3SecretKey}
                      disabled={isDemo || !settingsResp?.can_manage_storage}
                      autoComplete="off"
                    >
                      <PasswordInputControl
                        id="wizard-s3-secret"
                        className="sbx-input mono"
                        data-agent-secret=""
                        onChange={(e) => setS3SecretKey(e.target.value)}
                      />
                      <PasswordInputToggle aria-label="Show or hide storage credential">
                        {(st) => (st.visible ? 'Hide' : 'Show')}
                      </PasswordInputToggle>
                    </PasswordInput>
                  </div>
                </div>
              )}

              <div className="sbx-settings-grid-3">
                <div className="sbx-m3b-field">
                  <label htmlFor="wizard-logs-days" className="sbx-field-label">
                    Logs retention (days)
                  </label>
                  <input
                    id="wizard-logs-days"
                    aria-label="Wizard Logs Retention"
                    type="number"
                    min={1}
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    value={logsDays}
                    onChange={(e) => setLogsDays(e.target.value)}
                  />
                </div>
                <div className="sbx-m3b-field">
                  <label htmlFor="wizard-spans-days" className="sbx-field-label">
                    Spans retention (days)
                  </label>
                  <input
                    id="wizard-spans-days"
                    aria-label="Wizard Spans Retention"
                    type="number"
                    min={1}
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    value={spansDays}
                    onChange={(e) => setSpansDays(e.target.value)}
                  />
                </div>
                <div className="sbx-m3b-field">
                  <label htmlFor="wizard-metrics-days" className="sbx-field-label">
                    Metrics retention (days)
                  </label>
                  <input
                    id="wizard-metrics-days"
                    aria-label="Wizard Metrics Retention"
                    type="number"
                    min={1}
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    value={metricsDays}
                    onChange={(e) => setMetricsDays(e.target.value)}
                  />
                </div>
              </div>
            </div>
          )}
        </TabsPanel>

        <TabsPanel
          value="2"
          style={{
            flex: 1,
            minHeight: 0,
            display: step === 2 ? 'flex' : 'none',
            flexDirection: 'column',
          }}
        >
          {step === 2 && (
            <div className="sbx-wizard-body" data-testid="wizard-step-2">
              {error && <div className="sbx-toast" role="alert">{error}</div>}

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                  Connect GitHub, GitLab, AWS, or Cloudflare to map repositories and cloud assets.
                </span>
                <Popover>
                  <PopoverTrigger
                    render={
                      <button
                        type="button"
                        className="sbx-m3b-info-btn"
                        aria-label="IAM & token guidance — Least-privilege scopes"
                      >
                        IAM &amp; token guidance
                      </button>
                    }
                  />
                  <PopoverContent side="bottom" align="end">
                    <PopoverArrow />
                    <div className="sbx-m3b-popover-meta">
                      <div className="sbx-topbar-popover-head">
                        <PopoverTitle>Least-Privilege Integration Scopes</PopoverTitle>
                        <PopoverClose aria-label="Close IAM and token guidance">
                          <IconClose size={11} />
                        </PopoverClose>
                      </div>
                      <PopoverDescription>
                        SIEMbox only requires read/discovery permissions to map cloud services, R2
                        buckets, and CI repos.
                      </PopoverDescription>
                      <div className="sbx-m3b-kv-list mono">
                        <div className="sbx-m3b-kv-row">
                          <span>AWS IAM</span>
                          <span>ecs:Describe*, rds:Describe*, wafv2:List*</span>
                        </div>
                        <div className="sbx-m3b-kv-row">
                          <span>Cloudflare</span>
                          <span>Zone:Read, R2:Read</span>
                        </div>
                        <div className="sbx-m3b-kv-row">
                          <span>GitHub / GitLab</span>
                          <span>repo / read_api (metadata only)</span>
                        </div>
                      </div>
                    </div>
                  </PopoverContent>
                </Popover>
              </div>

              <form className="sbx-settings-card" onSubmit={(e) => void handleAddIntegration(e)}>
                <div className="sbx-settings-grid-2">
                  <div className="sbx-m3b-field">
                    <span className="sbx-field-label">Provider</span>
                    <Select
                      ariaLabel="Wizard Integration Provider"
                      value={newProv}
                      disabled={isDemo || !canAdmin}
                      options={[
                        { value: 'github', label: 'GitHub' },
                        { value: 'gitlab', label: 'GitLab' },
                        { value: 'aws', label: 'AWS' },
                        { value: 'cloudflare', label: 'Cloudflare' },
                      ]}
                      onChange={(v) => setNewProv(v as IntegrationProvider)}
                    />
                  </div>
                  <div className="sbx-m3b-field">
                    <label htmlFor="wizard-int-name" className="sbx-field-label">
                      Connection name
                    </label>
                    <input
                      id="wizard-int-name"
                      aria-label="Wizard Integration Name"
                      className="sbx-input"
                      required
                      disabled={isDemo || !canAdmin}
                      placeholder="Production GitHub"
                      value={newIntName}
                      onChange={(e) => setNewIntName(e.target.value)}
                    />
                  </div>
                  <div className="sbx-m3b-field">
                    <label htmlFor="wizard-int-scope" className="sbx-field-label">
                      {newProv === 'aws'
                        ? 'AWS Region'
                        : newProv === 'cloudflare'
                        ? 'Cloudflare Account ID'
                        : newProv === 'gitlab'
                        ? 'GitLab URL (optional)'
                        : 'GitHub Org or Enterprise URL (optional)'}
                    </label>
                    <input
                      id="wizard-int-scope"
                      aria-label="Wizard Integration Scope"
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      placeholder={
                        newProv === 'aws'
                          ? 'eu-west-1'
                          : newProv === 'cloudflare'
                          ? 'cf-account-id'
                          : newProv === 'gitlab'
                          ? 'https://gitlab.com'
                          : 'acme'
                      }
                      value={newIntRegionOrOrg}
                      onChange={(e) => setNewIntRegionOrOrg(e.target.value)}
                    />
                  </div>
                  <div className="sbx-m3b-field">
                    <label htmlFor="wizard-int-token" className="sbx-field-label">
                      {newProv === 'aws'
                        ? 'AWS Access Key ID'
                        : newProv === 'cloudflare'
                        ? 'Cloudflare API Token'
                        : 'Personal / Project Access Token'}
                    </label>
                    {newProv === 'aws' ? (
                      <input
                        id="wizard-int-token"
                        aria-label="Wizard Integration Token"
                        type="text"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={newIntToken}
                        onChange={(e) => setNewIntToken(e.target.value)}
                      />
                    ) : (
                      <PasswordInput
                        value={newIntToken}
                        onValueChange={setNewIntToken}
                        disabled={isDemo || !canAdmin}
                        autoComplete="off"
                      >
                        <PasswordInputControl
                          id="wizard-int-token"
                          aria-label="Wizard Integration Token"
                          className="sbx-input mono"
                          data-agent-secret=""
                          onChange={(e) => setNewIntToken(e.target.value)}
                        />
                        <PasswordInputToggle aria-label="Show or hide integration credential">
                          {(st) => (st.visible ? 'Hide' : 'Show')}
                        </PasswordInputToggle>
                      </PasswordInput>
                    )}
                  </div>
                  {newProv === 'aws' && (
                    <div className="sbx-m3b-field" style={{ gridColumn: '1 / -1' }}>
                      <label htmlFor="wizard-aws-secret" className="sbx-field-label">
                        AWS Secret Access Key
                      </label>
                      <PasswordInput
                        value={newIntSecret}
                        onValueChange={setNewIntSecret}
                        disabled={isDemo || !canAdmin}
                        autoComplete="off"
                      >
                        <PasswordInputControl
                          id="wizard-aws-secret"
                          aria-label="Wizard AWS Secret Access Key"
                          className="sbx-input mono"
                          data-agent-secret=""
                          onChange={(e) => setNewIntSecret(e.target.value)}
                        />
                        <PasswordInputToggle aria-label="Show or hide AWS credential">
                          {(st) => (st.visible ? 'Hide' : 'Show')}
                        </PasswordInputToggle>
                      </PasswordInput>
                    </div>
                  )}
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Button
                    type="submit"
                    className="sbx-btn sbx-btn-primary sbx-btn-xs"
                    disabled={isDemo || !canAdmin || busy}
                    onClick={(_e, details) => {
                      addIntegrationSourceRef.current = details.source;
                    }}
                  >
                    {isDemo ? 'Read-only demo' : 'Add Connection'}
                  </Button>
                </div>
              </form>

              {integrations.map((it) => (
                <div key={it.id} className="sbx-settings-card">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0 }}>
                      <span className="sbx-badge sbx-badge-low mono">{it.provider.toUpperCase()}</span>
                      <strong className="sbx-wrap-anywhere">{it.name}</strong>
                      <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        {(it.discovered ?? []).length} {pluralize((it.discovered ?? []).length, 'resource')}
                      </span>
                    </div>
                    <Tooltip content="Read-only demo" disabled={!isDemo}>
                      <Button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        aria-label={`Discover ${it.name}`}
                        disabled={isDemo || !canOperate || busy}
                        focusableWhenDisabled
                        onClick={() => {
                          if (isDemo || !canOperate || busy) return;
                          void handleDiscover(it.id);
                        }}
                      >
                        <IconRefresh size={11} /> Discover
                      </Button>
                    </Tooltip>
                  </div>

                  {(it.discovered ?? []).slice(0, 3).map((r) => {
                    const key = `${it.id}:${r.id}`;
                    const kind = r.kind || 'repo';
                    const isLinkable =
                      kind === 'repo' ||
                      kind === 'ecs_service' ||
                      kind === 'rds_instance' ||
                      kind === 'elasticache' ||
                      kind === 'waf_webacl';
                    return (
                      <div key={r.id} className="sbx-dossier-baseline-row">
                        <span className="mono sbx-wrap-anywhere" style={{ fontSize: 11.5 }}>{r.name}</span>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', maxWidth: '100%', alignItems: 'center' }}>
                          {isLinkable ? (
                            <>
                              <input
                                aria-label={`Wizard link ${r.name}`}
                                className="sbx-input sbx-input-compact mono"
                                style={{ width: 'min(132px, 100%)' }}
                                disabled={isDemo || !canAdmin}
                                placeholder={
                                  kind === 'rds_instance' || kind === 'elasticache'
                                    ? 'orders-db'
                                    : 'checkout-api'
                                }
                                value={linkTargets[key] ?? ''}
                                onChange={(e) =>
                                  setLinkTargets((prev) => ({ ...prev, [key]: e.target.value }))
                                }
                              />
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                aria-label={`Link ${r.name} in ${it.name}`}
                                disabled={isDemo || !canAdmin || busy}
                                onClick={() => void handleLinkRepo(it, r.id, kind, r.name)}
                              >
                                Link
                              </button>
                            </>
                          ) : (
                            <span className="sbx-badge sbx-badge-low mono">{kind}</span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          )}
        </TabsPanel>

        <TabsPanel
          value="3"
          style={{
            flex: 1,
            minHeight: 0,
            display: step === 3 ? 'flex' : 'none',
            flexDirection: 'column',
          }}
        >
          {step === 3 && (
            <div className="sbx-wizard-body" data-testid="wizard-step-3">
              {error && <div className="sbx-toast" role="alert">{error}</div>}

              <form className="sbx-settings-card" onSubmit={(e) => void handleAddUser(e)}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="sbx-field-label">
                    Team roster ({users.length} {pluralize(users.length, 'account')})
                  </span>
                  <HoverCard delay={250} closeDelay={120}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className="sbx-m3b-info-btn"
                          aria-label="5-Role RBAC — Team RBAC role permissions matrix"
                        >
                          5-Role RBAC
                        </button>
                      }
                    />
                    <HoverCardContent side="bottom" align="end">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">Workspace RBAC Tiers</div>
                        <div className="sbx-ui-card-row">
                          <span>owner</span>
                          <span className="mono">Storage + billing + all admins</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>admin</span>
                          <span className="mono">Users, keys, SIEM rules</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>operator</span>
                          <span className="mono">Integrations &amp; cleanup</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>analyst</span>
                          <span className="mono">Triage, cases &amp; audit verify</span>
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>viewer</span>
                          <span className="mono">Read-only telemetry</span>
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
                </div>
                <div className="sbx-settings-grid-3">
                  <div className="sbx-field">
                    <label className="sbx-field-label" htmlFor="sbx-wizard-user-email">
                      Email
                    </label>
                    <input
                      id="sbx-wizard-user-email"
                      aria-label="Wizard User Email"
                      type="email"
                      required
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      placeholder="sre@acme-shop.com"
                      value={newEmail}
                      onChange={(e) => setNewEmail(e.target.value)}
                    />
                  </div>
                  <div className="sbx-field">
                    <label className="sbx-field-label" htmlFor="sbx-wizard-user-password">
                      Password
                    </label>
                    <PasswordInput
                      value={newPassword}
                      onValueChange={setNewPassword}
                      required
                      disabled={isDemo || !canAdmin}
                      autoComplete="new-password"
                    >
                      <PasswordInputControl
                        id="sbx-wizard-user-password"
                        aria-label="Wizard User Password"
                        minLength={8}
                        className="sbx-input"
                        placeholder="Min 8 chars"
                        data-agent-secret=""
                        onChange={(e) => setNewPassword(e.target.value)}
                      />
                      <PasswordInputToggle aria-label="Show or hide user credential">
                        {(st) => (st.visible ? 'Hide' : 'Show')}
                      </PasswordInputToggle>
                    </PasswordInput>
                  </div>
                  <div className="sbx-field">
                    <span className="sbx-field-label">Role</span>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      <Select
                        ariaLabel="Wizard User Role"
                        mono
                        value={newRole}
                        disabled={isDemo || !canAdmin}
                        options={roleOptions}
                        onChange={(v) => setNewRole(v as RoleType)}
                      />
                      <Button
                        type="submit"
                        className="sbx-btn sbx-btn-xs"
                        disabled={isDemo || !canAdmin || busy}
                        data-agent-confirm="Create workspace user"
                        onClick={(_e, details) => {
                          addUserSourceRef.current = details.source;
                        }}
                      >
                        Add
                      </Button>
                    </div>
                  </div>
                </div>
              </form>

              <div className="sbx-settings-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span className="sbx-field-label">Optional AI Agent MCP Key (sbx_agt_)</span>
                    <Popover>
                      <PopoverTrigger
                        render={
                          <button
                            type="button"
                            className="sbx-m3b-info-btn"
                            aria-label="MCP setup — AI Agent MCP setup guide"
                          >
                            MCP setup
                          </button>
                        }
                      />
                      <PopoverContent side="top" align="start">
                        <PopoverArrow />
                        <div className="sbx-m3b-popover-meta">
                          <div className="sbx-topbar-popover-head">
                            <PopoverTitle>MCP Server Tiers &amp; Guardrails</PopoverTitle>
                            <PopoverClose aria-label="Close MCP setup guide">
                              <IconClose size={11} />
                            </PopoverClose>
                          </div>
                          <PopoverDescription>
                            Bind <code className="mono">sbx_agt_</code> tokens to Claude, Cursor, or
                            Codex via <code className="mono">.mcp.json</code>. All calls are
                            rate-limited and recorded in the SHA-256 audit trail.
                          </PopoverDescription>
                          <div className="sbx-m3b-kv-list mono">
                            <div className="sbx-m3b-kv-row">
                              <span>read</span>
                              <span>SiQL, posture, traces</span>
                            </div>
                            <div className="sbx-m3b-kv-row">
                              <span>triage</span>
                              <span>Cases, baselines, signals</span>
                            </div>
                            <div className="sbx-m3b-kv-row">
                              <span>ops_admin</span>
                              <span>Mappings, retention, cleanup</span>
                            </div>
                          </div>
                        </div>
                      </PopoverContent>
                    </Popover>
                  </div>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap', maxWidth: '100%' }}>
                    <div className="sbx-field" style={{ flex: '1 1 140px', minWidth: 120, maxWidth: 180 }}>
                      <label className="sbx-field-label" htmlFor="sbx-wizard-agent-name">
                        Agent name
                      </label>
                      <input
                        id="sbx-wizard-agent-name"
                        aria-label="Wizard Agent Name"
                        className="sbx-input mono"
                        disabled={isDemo || !canAdmin}
                        value={agentName}
                        onChange={(e) => setAgentName(e.target.value)}
                      />
                    </div>
                    <div className="sbx-field">
                      <span className="sbx-field-label">Permission</span>
                      <Select
                        ariaLabel="Wizard Agent Permission"
                        mono
                        value={agentPerm}
                        disabled={isDemo || !canAdmin}
                        options={[
                          { value: 'read', label: 'read' },
                          { value: 'triage', label: 'triage' },
                          { value: 'ops_admin', label: 'ops_admin' },
                        ]}
                        onChange={(v) => setAgentPerm(v as AgentPermissions)}
                      />
                    </div>
                    <Button
                      type="button"
                      className="sbx-btn sbx-btn-primary sbx-btn-xs"
                      disabled={isDemo || !canAdmin || busy}
                      data-agent-confirm="Mint scoped AI agent MCP key"
                      onClick={(_e, details) => void handleMintAgentKey(details)}
                    >
                      {isDemo ? 'Read-only demo' : 'Mint Key'}
                    </Button>
                  </div>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    .mcp.json (Claude / Cursor / Codex)
                  </span>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => void copy(mcpSnippet, 'mcp-json')}
                  >
                    {isCopied('mcp-json') ? <IconCheck size={11} /> : <IconCopy size={11} />}
                    {isCopied('mcp-json') ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre
                  className="sbx-pre"
                  data-agent-secret={mintedAgentKey ? '' : undefined}
                  dangerouslySetInnerHTML={{ __html: highlightCode('json', mcpSnippet) }}
                />
              </div>
            </div>
          )}
        </TabsPanel>

        <TabsPanel
          value="4"
          style={{
            flex: 1,
            minHeight: 0,
            display: step === 4 ? 'flex' : 'none',
            flexDirection: 'column',
          }}
        >
          {step === 4 && (
            <div className="sbx-wizard-body" data-testid="wizard-step-4">
              {error && <div className="sbx-toast" role="alert">{error}</div>}

              <div className="sbx-settings-grid-2">
                <div className="sbx-dossier-meta-card">
                  <span className="sbx-kpi-label">Workspace &amp; Storage</span>
                  <strong className="mono">
                    {workspaceName || workspaceSlug} · {storageBackend.toUpperCase()}
                  </strong>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    Slug: {workspaceSlug} · Logs {logsDays}d · Spans {spansDays}d · Metrics{' '}
                    {metricsDays}d
                  </span>
                </div>
                <div className="sbx-dossier-meta-card">
                  <span className="sbx-kpi-label">Connected Integrations</span>
                  <strong className="mono tabular">{integrations.length}</strong>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    GitHub, GitLab, AWS, Cloudflare
                  </span>
                </div>
                <div className="sbx-dossier-meta-card">
                  <span className="sbx-kpi-label">Team Accounts</span>
                  <strong className="mono tabular">{users.length}</strong>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    {users.length} {pluralize(users.length, 'account')} · 5-role RBAC
                  </span>
                </div>
                <div className="sbx-dossier-meta-card">
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                    <span className="sbx-kpi-label">SHA-256 Audit Chain</span>
                    <HoverCard delay={250} closeDelay={120}>
                      <HoverCardTrigger
                        render={
                          <button
                            type="button"
                            className="sbx-m3b-info-btn"
                            aria-label="Audit hash-chain proof details"
                          >
                            Proof
                          </button>
                        }
                      />
                      <HoverCardContent side="top" align="end">
                        <HoverCardArrow />
                        <div className="sbx-ui-card-meta">
                          <div className="sbx-ui-card-title">Tamper-Evident Audit Chain</div>
                          <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                            Every audit action links <code className="mono">prev_hash</code> to{' '}
                            <code className="mono">entry_hash</code> from genesis{' '}
                            <code className="mono">seq=1</code>.
                          </p>
                        </div>
                      </HoverCardContent>
                    </HoverCard>
                  </div>
                  <strong
                    className="mono"
                    style={{ color: verifyAudit?.valid ? 'var(--sev-ok)' : 'var(--text-primary)' }}
                  >
                    {verifyAudit
                      ? verifyAudit.valid
                        ? `Valid (${verifyAudit.checked_entries} entries)`
                        : `Broken at seq ${verifyAudit.broken_at_seq}`
                      : 'Unverified'}
                  </strong>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    Append-only governance trail
                  </span>
                </div>
              </div>
            </div>
          )}
        </TabsPanel>
      </Tabs>

      <div className="sbx-wizard-footer">
        <button
          type="button"
          className="sbx-btn"
          disabled={step === 1 || busy}
          onClick={() => setStep((prev) => (prev > 1 ? ((prev - 1) as 1 | 2 | 3 | 4) : 1))}
        >
          Back
        </button>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button type="button" className="sbx-btn" onClick={onClose}>
            Skip for now
          </button>
          {step === 1 && (
            <Button
              type="button"
              className="sbx-btn sbx-btn-primary"
              disabled={busy}
              onClick={(_e, details) => void handleSaveStep1(details)}
            >
              {busy ? 'Saving…' : 'Next'}
            </Button>
          )}
          {(step === 2 || step === 3) && (
            <button
              type="button"
              className="sbx-btn sbx-btn-primary"
              disabled={busy}
              onClick={() => setStep((prev) => ((prev + 1) as 1 | 2 | 3 | 4))}
            >
              Next
            </button>
          )}
          {step === 4 && (
            <button
              type="button"
              className="sbx-btn sbx-btn-primary"
              disabled={busy}
              onClick={() => void handleFinish()}
            >
              {busy ? 'Finishing…' : 'Launch Posture'}
            </button>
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
          <AlertDialogTitle>
            {pendingAction?.kind === 'save_storage'
              ? 'Save Workspace & Storage Settings'
              : pendingAction?.kind === 'add_integration'
              ? 'Connect Stack Integration'
              : pendingAction?.kind === 'add_user'
              ? 'Create Workspace User'
              : 'Mint AI Agent MCP Key'}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {pendingAction?.kind === 'save_storage'
              ? `Save retention and ${storageBackend.toUpperCase()} cold storage configuration for this workspace?`
              : pendingAction?.kind === 'add_integration'
              ? `Create a ${newProv.toUpperCase()} integration connection in this workspace?`
              : pendingAction?.kind === 'add_user'
              ? `Create workspace user "${newEmail.trim() || 'new user'}" with role "${newRole}"?`
              : `Mint an sbx_agt_ MCP token for "${agentName.trim() || 'secops-triage-bot'}" (${agentPerm})?`}
          </AlertDialogDescription>
          <div className="sbx-m3b-alert-actions">
            <AlertDialogClose value="cancel" className="sbx-btn" disabled={confirmBusy}>
              Cancel
            </AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              className="sbx-btn sbx-btn-primary"
              disabled={confirmBusy}
              data-agent-confirm={
                pendingAction?.kind === 'save_storage'
                  ? 'Confirm save workspace and storage settings'
                  : pendingAction?.kind === 'add_integration'
                  ? 'Confirm add workspace integration'
                  : pendingAction?.kind === 'add_user'
                  ? 'Confirm create workspace user'
                  : 'Confirm mint scoped AI agent MCP key'
              }
              action={async (_event, details) => {
                if (!pendingAction) return;
                const actionLabel =
                  pendingAction.kind === 'save_storage'
                    ? 'Save workspace and storage settings'
                    : pendingAction.kind === 'add_integration'
                    ? 'Add workspace integration'
                    : pendingAction.kind === 'add_user'
                    ? 'Create workspace user'
                    : 'Mint scoped AI agent MCP key';
                const allowed = guardAgentChange(
                  { source: details.source, reason: 'confirm' },
                  {
                    requireConfirm: true,
                    confirmed: true,
                    isDemo,
                    label: actionLabel,
                  }
                );
                if (!allowed) {
                  setPendingAction(null);
                  return;
                }
                setConfirmBusy(true);
                try {
                  if (pendingAction.kind === 'save_storage') {
                    await handleSaveStep1({ source: details.source, reason: 'confirm' }, true);
                  } else if (pendingAction.kind === 'add_integration') {
                    await handleAddIntegration(
                      undefined,
                      { source: details.source, reason: 'confirm' },
                      true
                    );
                  } else if (pendingAction.kind === 'add_user') {
                    await handleAddUser(
                      undefined,
                      { source: details.source, reason: 'confirm' },
                      true
                    );
                  } else {
                    await handleMintAgentKey({ source: details.source, reason: 'confirm' }, true);
                  }
                } finally {
                  setConfirmBusy(false);
                  setPendingAction(null);
                }
              }}
            >
              Confirm
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </Modal>
  );
}
