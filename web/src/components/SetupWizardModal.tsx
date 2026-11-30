import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import { highlightCode } from '../utils/highlight';
import { IconCheck, IconClose, IconCopy, IconRefresh, SiemboxLogo } from './Icons';
import { Modal } from './Dialog';
import { Select } from './Select';
import { toast } from './ToastHost';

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
  const [copied, setCopied] = useState(false);
  const stepRefs = useRef<Partial<Record<1 | 2 | 3 | 4, HTMLButtonElement | null>>>({});

  useEffect(() => {
    if (!open) return;
    stepRefs.current[step]?.scrollIntoView?.({ inline: 'nearest', block: 'nearest' });
  }, [open, step]);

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

  const loadWizardData = useCallback(async () => {
    setError(null);
    const [setRes, intRes, usrRes] = await Promise.allSettled([
      api.getSettings(),
      isDemo || canOperate ? api.listIntegrations() : Promise.resolve({ integrations: [] }),
      isDemo || canAdmin ? api.listUsers() : Promise.resolve({ users: [] }),
    ]);
    if (setRes.status === 'fulfilled') {
      const s = setRes.value;
      setSettingsResp(s);
      setWorkspaceName(s.tenant_settings?.workspace_name ?? principal?.tenant_id ?? '');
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
  }, [api, principal?.tenant_id, isDemo, canOperate, canAdmin]);

  useEffect(() => {
    if (!open) return;
    setStep(1);
    setVerifyAudit(null);
    void loadWizardData();
  }, [open, loadWizardData]);

  useEffect(() => {
    if (!open || step !== 4 || !canQueryAudit) return;
    api
      .verifyAuditChain()
      .then((res) => setVerifyAudit(res))
      .catch(() => setVerifyAudit(null));
  }, [open, step, api, canQueryAudit]);

  const handleSaveStep1 = async () => {
    if (isDemo || !canAdmin) {
      setStep(2);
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
      setStep(2);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save workspace settings.');
    } finally {
      setBusy(false);
    }
  };

  const handleAddIntegration = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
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
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to connect integration.');
    } finally {
      setBusy(false);
    }
  };

  const handleDiscover = async (id: string) => {
    if (!isDemo && !canOperate) return;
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
    name: string,
    opts?: { attachK2?: boolean }
  ) => {
    if (isDemo || !canAdmin) return;
    const key = `${integ.id}:${resId}`;
    const target = (linkTargets[key] ?? '').trim();
    if (!opts?.attachK2 && !target) return;
    setBusy(true);
    try {
      const nextSelected = [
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
                target_asset_id: target,
              }),
        },
      ];
      const res = await api.updateIntegration(integ.id, { selected: nextSelected });
      setIntegrations((prev) => prev.map((it) => (it.id === integ.id ? res.integration : it)));
      toast.success(
        res.k2_attached ? `Attached Cloudflare K2 stream ${name}` : `Linked ${name} -> ${target}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to link resource.');
    } finally {
      setBusy(false);
    }
  };

  const handleAddUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo || !canAdmin) return;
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

  const handleMintAgentKey = async () => {
    if (isDemo || !canAdmin) return;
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
    onComplete();
    onClose();
  };

  const mcpSnippet = useMemo(() => {
    const origin = typeof window !== 'undefined' ? window.location.origin : 'https://app.siembox.com';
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
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
          <SiemboxLogo size={22} alt="" />
          <span className="sbx-panel-title">Guided Setup</span>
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

      {/* 4-Step Real Sequential Progress Bar */}
      <div className="sbx-wizard-steps" role="tablist" aria-label="Setup steps">
        {WIZARD_STEPS.map((st) => (
          <button
            key={st.id}
            ref={(el) => {
              stepRefs.current[st.id] = el;
            }}
            type="button"
            role="tab"
            aria-selected={step === st.id}
            data-testid={`wizard-step-tab-${st.id}`}
            className={`sbx-wizard-step-pill ${step === st.id ? 'active' : step > st.id ? 'done' : ''}`}
            onClick={() => setStep(st.id)}
          >
            <span className="mono">{st.id}.</span>
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {st.title}
            </span>
          </button>
        ))}
      </div>

      <div className="sbx-wizard-body" data-testid={`wizard-step-${step}`}>
        {error && <div className="sbx-toast" role="alert">{error}</div>}

        {/* STEP 1: Workspace & Storage */}
        {step === 1 && (
          <>
            <div className="sbx-panel-title">1. Workspace &amp; Storage</div>
            <div className="sbx-settings-grid-2">
              <label style={{ display: 'grid', gap: 4 }}>
                <span className="sbx-kpi-label">Workspace name</span>
                <input
                  aria-label="Wizard Workspace Name"
                  className="sbx-input"
                  disabled={isDemo || !canAdmin}
                  value={workspaceName}
                  onChange={(e) => setWorkspaceName(e.target.value)}
                />
              </label>
              <label style={{ display: 'grid', gap: 4 }}>
                <span className="sbx-kpi-label">Cold storage engine</span>
                <Select
                  ariaLabel="Wizard Storage Engine"
                  value={storageBackend}
                  disabled={isDemo || !settingsResp?.can_manage_storage}
                  options={[
                    { value: 'local', label: 'Local Disk (Parquet + Zstd)' },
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
              </label>
            </div>

            {storageBackend !== 'local' && (
              <div className="sbx-settings-grid-2">
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">Endpoint</span>
                  <input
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
                </label>
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">Region</span>
                  <input
                    aria-label="Wizard Storage Region"
                    className="sbx-input mono"
                    disabled={isDemo || !settingsResp?.can_manage_storage}
                    placeholder={storageBackend === 'r2' ? 'auto' : 'eu-west-1'}
                    value={s3Region}
                    onChange={(e) => setS3Region(e.target.value)}
                  />
                </label>
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">Bucket</span>
                  <input
                    aria-label="Wizard Storage Bucket"
                    className="sbx-input mono"
                    disabled={isDemo || !settingsResp?.can_manage_storage}
                    placeholder="siembox-cold"
                    value={s3Bucket}
                    onChange={(e) => setS3Bucket(e.target.value)}
                  />
                </label>
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">Access Key ID</span>
                  <input
                    aria-label="Wizard Storage Access Key"
                    className="sbx-input mono"
                    disabled={isDemo || !settingsResp?.can_manage_storage}
                    value={s3AccessKey}
                    onChange={(e) => setS3AccessKey(e.target.value)}
                  />
                </label>
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">Secret Access Key</span>
                  <input
                    aria-label="Wizard Storage Secret Key"
                    type="password"
                    className="sbx-input mono"
                    disabled={isDemo || !settingsResp?.can_manage_storage}
                    value={s3SecretKey}
                    onChange={(e) => setS3SecretKey(e.target.value)}
                  />
                </label>
              </div>
            )}

            <div className="sbx-settings-grid-3">
              <label style={{ display: 'grid', gap: 4 }}>
                <span className="sbx-kpi-label">Logs retention (days)</span>
                <input
                  aria-label="Wizard Logs Retention"
                  type="number"
                  min={1}
                  className="sbx-input mono"
                  disabled={isDemo || !canAdmin}
                  value={logsDays}
                  onChange={(e) => setLogsDays(e.target.value)}
                />
              </label>
              <label style={{ display: 'grid', gap: 4 }}>
                <span className="sbx-kpi-label">Spans retention (days)</span>
                <input
                  aria-label="Wizard Spans Retention"
                  type="number"
                  min={1}
                  className="sbx-input mono"
                  disabled={isDemo || !canAdmin}
                  value={spansDays}
                  onChange={(e) => setSpansDays(e.target.value)}
                />
              </label>
              <label style={{ display: 'grid', gap: 4 }}>
                <span className="sbx-kpi-label">Metrics retention (days)</span>
                <input
                  aria-label="Wizard Metrics Retention"
                  type="number"
                  min={1}
                  className="sbx-input mono"
                  disabled={isDemo || !canAdmin}
                  value={metricsDays}
                  onChange={(e) => setMetricsDays(e.target.value)}
                />
              </label>
            </div>
          </>
        )}

        {/* STEP 2: Connect Stack */}
        {step === 2 && (
          <>
            <div className="sbx-panel-title">2. Connect GitHub, GitLab, AWS &amp; Cloudflare</div>
            <form className="sbx-settings-card" onSubmit={(e) => void handleAddIntegration(e)}>
              <div className="sbx-settings-grid-2">
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">Provider</span>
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
                </label>
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">Connection name</span>
                  <input
                    aria-label="Wizard Integration Name"
                    className="sbx-input"
                    required
                    disabled={isDemo || !canAdmin}
                    placeholder="Production GitHub"
                    value={newIntName}
                    onChange={(e) => setNewIntName(e.target.value)}
                  />
                </label>
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">
                    {newProv === 'aws'
                      ? 'AWS Region'
                      : newProv === 'cloudflare'
                      ? 'Cloudflare Account ID'
                      : newProv === 'gitlab'
                      ? 'GitLab URL (optional)'
                      : 'GitHub Org or Enterprise URL (optional)'}
                  </span>
                  <input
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
                </label>
                <label style={{ display: 'grid', gap: 4 }}>
                  <span className="sbx-kpi-label">
                    {newProv === 'aws'
                      ? 'AWS Access Key ID'
                      : newProv === 'cloudflare'
                      ? 'Cloudflare API Token'
                      : 'Personal / Project Access Token'}
                  </span>
                  <input
                    aria-label="Wizard Integration Token"
                    type={newProv === 'aws' ? 'text' : 'password'}
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    value={newIntToken}
                    onChange={(e) => setNewIntToken(e.target.value)}
                  />
                </label>
                {newProv === 'aws' && (
                  <label style={{ display: 'grid', gap: 4, gridColumn: '1 / -1' }}>
                    <span className="sbx-kpi-label">AWS Secret Access Key</span>
                    <input
                      aria-label="Wizard AWS Secret Access Key"
                      type="password"
                      className="sbx-input mono"
                      disabled={isDemo || !canAdmin}
                      value={newIntSecret}
                      onChange={(e) => setNewIntSecret(e.target.value)}
                    />
                  </label>
                )}
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button
                  type="submit"
                  className="sbx-btn sbx-btn-primary sbx-btn-xs"
                  disabled={isDemo || !canAdmin || busy}
                >
                  {isDemo ? 'Read-only demo' : 'Add Connection'}
                </button>
              </div>
            </form>

            {integrations.map((it) => (
              <div key={it.id} className="sbx-settings-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0 }}>
                    <span className="sbx-badge sbx-badge-low mono">{it.provider.toUpperCase()}</span>
                    <strong className="sbx-wrap-anywhere">{it.name}</strong>
                    <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {(it.discovered ?? []).length} resources
                    </span>
                  </div>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    disabled={(!isDemo && !canOperate) || busy}
                    onClick={() => void handleDiscover(it.id)}
                  >
                    <IconRefresh size={11} /> Discover
                  </button>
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
                        {kind === 'cf_k2_stream' ? (
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            disabled={isDemo || !canAdmin || busy}
                            onClick={() =>
                              void handleLinkRepo(it, r.id, kind, r.name, { attachK2: true })
                            }
                          >
                            Attach K2
                          </button>
                        ) : isLinkable ? (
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
          </>
        )}

        {/* STEP 3: Team Users & AI Agents */}
        {step === 3 && (
          <>
            <div className="sbx-panel-title">3. Team RBAC &amp; AI Agent MCP Key</div>
            <form className="sbx-settings-card" onSubmit={(e) => void handleAddUser(e)}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="sbx-kpi-label">Team roster ({users.length} accounts)</span>
              </div>
              <div className="sbx-settings-grid-3">
                <input
                  aria-label="Wizard User Email"
                  type="email"
                  required
                  className="sbx-input mono"
                  disabled={isDemo || !canAdmin}
                  placeholder="sre@acme-shop.com"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                />
                <input
                  aria-label="Wizard User Password"
                  type="password"
                  required
                  minLength={8}
                  className="sbx-input"
                  disabled={isDemo || !canAdmin}
                  placeholder="Password (8+ chars)"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                />
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  <Select
                    ariaLabel="Wizard User Role"
                    mono
                    value={newRole}
                    disabled={isDemo || !canAdmin}
                    options={roleOptions}
                    onChange={(v) => setNewRole(v as RoleType)}
                  />
                  <button
                    type="submit"
                    className="sbx-btn sbx-btn-xs"
                    disabled={isDemo || !canAdmin || busy}
                  >
                    Add
                  </button>
                </div>
              </div>
            </form>

            <div className="sbx-settings-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="sbx-kpi-label">Optional AI Agent MCP Key (sbx_agt_)</span>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', maxWidth: '100%' }}>
                  <input
                    aria-label="Wizard Agent Name"
                    className="sbx-input mono"
                    style={{ flex: '1 1 140px', minWidth: 120, maxWidth: 180 }}
                    disabled={isDemo || !canAdmin}
                    value={agentName}
                    onChange={(e) => setAgentName(e.target.value)}
                  />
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
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-primary sbx-btn-xs"
                    disabled={isDemo || !canAdmin || busy}
                    onClick={() => void handleMintAgentKey()}
                  >
                    {isDemo ? 'Read-only demo' : 'Mint Key'}
                  </button>
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  .mcp.json (Claude / Cursor / Codex)
                </span>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => {
                    if (navigator.clipboard?.writeText) {
                      void navigator.clipboard.writeText(mcpSnippet);
                    }
                    setCopied(true);
                    toast.success('Copied MCP config');
                    window.setTimeout(() => setCopied(false), 1500);
                  }}
                >
                  {copied ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre
                className="sbx-pre"
                style={{ maxHeight: 140 }}
                dangerouslySetInnerHTML={{ __html: highlightCode('json', mcpSnippet) }}
              />
            </div>
          </>
        )}

        {/* STEP 4: Verify & Launch */}
        {step === 4 && (
          <>
            <div className="sbx-panel-title">4. Verify &amp; Launch</div>
            <div className="sbx-settings-grid-2">
              <div className="sbx-dossier-meta-card">
                <span className="sbx-kpi-label">Storage Engine</span>
                <strong className="mono">{storageBackend.toUpperCase()}</strong>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  Logs {logsDays}d · Spans {spansDays}d · Metrics {metricsDays}d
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
                  5-role RBAC active
                </span>
              </div>
              <div className="sbx-dossier-meta-card">
                <span className="sbx-kpi-label">SHA-256 Audit Chain</span>
                <strong
                  className="mono"
                  style={{ color: verifyAudit?.valid ? 'var(--sev-ok)' : 'var(--text-primary)' }}
                >
                  {verifyAudit
                    ? verifyAudit.valid
                      ? `Valid (${verifyAudit.checked_entries} entries)`
                      : `Broken at seq ${verifyAudit.broken_at_seq}`
                    : 'Ready'}
                </strong>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  Append-only governance trail
                </span>
              </div>
            </div>
          </>
        )}
      </div>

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
            <button
              type="button"
              className="sbx-btn sbx-btn-primary"
              disabled={busy}
              onClick={() => void handleSaveStep1()}
            >
              {busy ? 'Saving…' : 'Next'}
            </button>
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
    </Modal>
  );
}
