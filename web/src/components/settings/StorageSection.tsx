import React from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconClose,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  SectionSpinner,
  Select,
  Switch,
} from '@siembox/ui/react';
import type { GuardAgentChangeDetails } from '../../agent/consoleAgent';
import type { CleanupResult, SettingsResponse } from '../../types';
import { formatBytes } from '../../utils/format';
import { GIB } from './types';

export interface StorageSectionProps {
  isDemo: boolean;
  canAdmin: boolean;
  canOperate: boolean;
  settingsData: SettingsResponse | null;
  settingsLoading: boolean;
  settingsBusy: boolean;
  settingsError: string | null;
  workspaceName: string;
  onWorkspaceNameChange: (val: string) => void;
  storageBackend: 'local' | 's3' | 'r2';
  onStorageBackendChange: (next: 'local' | 's3' | 'r2') => void;
  s3Endpoint: string;
  onS3EndpointChange: (val: string) => void;
  s3Bucket: string;
  onS3BucketChange: (val: string) => void;
  s3Region: string;
  onS3RegionChange: (val: string) => void;
  s3Prefix: string;
  onS3PrefixChange: (val: string) => void;
  cacheMiB: string;
  onCacheMiBChange: (val: string) => void;
  s3AccessKey: string;
  onS3AccessKeyChange: (val: string) => void;
  s3SecretKey: string;
  onS3SecretKeyChange: (val: string) => void;
  s3PathStyle: boolean;
  onS3PathStyleChange: (val: boolean) => void;
  logsDays: string;
  onLogsDaysChange: (val: string) => void;
  spansDays: string;
  onSpansDaysChange: (val: string) => void;
  metricsDays: string;
  onMetricsDaysChange: (val: string) => void;
  quotaGiB: string;
  onQuotaGiBChange: (val: string) => void;
  estDailyGb: string;
  onEstDailyGbChange: (val: string) => void;
  costEstimate: {
    rawGb: number;
    compressedGb: number;
    s3MonthlyUsd: number;
    r2MonthlyUsd: number;
  };
  cleanupBusy: boolean;
  cleanupDryRun: CleanupResult | null;
  cleanupExecuted: CleanupResult | null;
  onClearDryRun: () => void;
  onSaveStorageSettings: (e: React.FormEvent) => void;
  onStorageSubmitSource: (source: string | undefined) => void;
  onDryRunCleanup: () => void;
  onConfirmCleanup: (details?: GuardAgentChangeDetails) => void;
}

export function StorageSection({
  isDemo,
  canAdmin,
  canOperate,
  settingsData,
  settingsLoading,
  settingsBusy,
  settingsError,
  workspaceName,
  onWorkspaceNameChange,
  storageBackend,
  onStorageBackendChange,
  s3Endpoint,
  onS3EndpointChange,
  s3Bucket,
  onS3BucketChange,
  s3Region,
  onS3RegionChange,
  s3Prefix,
  onS3PrefixChange,
  cacheMiB,
  onCacheMiBChange,
  s3AccessKey,
  onS3AccessKeyChange,
  s3SecretKey,
  onS3SecretKeyChange,
  s3PathStyle,
  onS3PathStyleChange,
  logsDays,
  onLogsDaysChange,
  spansDays,
  onSpansDaysChange,
  metricsDays,
  onMetricsDaysChange,
  quotaGiB,
  onQuotaGiBChange,
  estDailyGb,
  onEstDailyGbChange,
  costEstimate,
  cleanupBusy,
  cleanupDryRun,
  cleanupExecuted,
  onClearDryRun,
  onSaveStorageSettings,
  onStorageSubmitSource,
  onDryRunCleanup,
  onConfirmCleanup,
}: StorageSectionProps): React.JSX.Element {
  const activeBackendLabel = (settingsData?.active_backend || storageBackend).toUpperCase();
  const quotaCeilingGiB =
    Math.round(((settingsData?.tenant_settings?.platform_quota_bytes || 10 * GIB) / GIB) * 10) / 10;

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className="sbx-panel-title">Storage &amp; Retention</span>
          <span className="sbx-badge sbx-badge-low mono">{activeBackendLabel}</span>
          <Popover>
            <PopoverTrigger
              render={
                <button
                  type="button"
                  className="sbx-m3b-info-btn"
                  aria-label="S3/R2 guide: Storage and quota guide"
                >
                  S3/R2 guide
                </button>
              }
            />
            <PopoverContent side="bottom" align="start">
              <PopoverArrow />
              <div className="sbx-m3b-popover-meta">
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle>Storage &amp; Quota</PopoverTitle>
                  <PopoverClose aria-label="Close storage guide">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <PopoverDescription>
                  Local disk is the default backend. AWS S3 and Cloudflare R2 add tiered cold storage
                  with a {cacheMiB} MiB local read cache; Cloudflare R2 requires path-style URLs and
                  region <code className="mono">auto</code>.
                </PopoverDescription>
                <div className="sbx-m3b-kv-list mono">
                  <div className="sbx-m3b-kv-row">
                    <span>Quota ceiling</span>
                    <span>{quotaCeilingGiB} GiB</span>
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
          Read-only demo: live storage configuration and cost estimator shown below. Writes and
          cleanup require an authenticated workspace.
        </div>
      )}
      {settingsError && (
        <div className="sbx-toast" role="alert">
          {settingsError}
        </div>
      )}

      <form className="sbx-settings-card" onSubmit={onSaveStorageSettings}>
        <div className="sbx-settings-grid-2">
          <div className="sbx-m3b-field">
            <label htmlFor="settings-workspace-name" className="sbx-field-label">
              Workspace name
            </label>
            <input
              id="settings-workspace-name"
              aria-label="Workspace Name"
              className="sbx-input"
              disabled={isDemo || !canAdmin}
              value={workspaceName}
              onChange={(e) => onWorkspaceNameChange(e.target.value)}
            />
          </div>
          <div className="sbx-m3b-field">
            <span className="sbx-field-label">Cold storage backend</span>
            <Select
              ariaLabel="Storage Backend"
              value={storageBackend}
              disabled={isDemo || !settingsData?.can_manage_storage}
              options={[
                { value: 'local', label: 'Local Disk (default)' },
                { value: 's3', label: 'AWS S3 (object storage)' },
                { value: 'r2', label: 'Cloudflare R2 ($0 egress)' },
              ]}
              onChange={(v) => onStorageBackendChange(v as 'local' | 's3' | 'r2')}
            />
          </div>
        </div>

        {storageBackend !== 'local' && (
          <div className="sbx-settings-grid-2">
            <div className="sbx-m3b-field">
              <label htmlFor="settings-s3-endpoint" className="sbx-field-label">
                S3 / R2 Endpoint
              </label>
              <input
                id="settings-s3-endpoint"
                aria-label="S3 Endpoint"
                className="sbx-input mono"
                disabled={isDemo || !settingsData?.can_manage_storage}
                placeholder={
                  storageBackend === 'r2'
                    ? 'https://<ACCOUNT_ID>.r2.cloudflarestorage.com'
                    : 'https://s3.eu-west-1.amazonaws.com'
                }
                value={s3Endpoint}
                onChange={(e) => onS3EndpointChange(e.target.value)}
              />
            </div>
            <div className="sbx-m3b-field">
              <label htmlFor="settings-s3-bucket" className="sbx-field-label">
                Bucket
              </label>
              <input
                id="settings-s3-bucket"
                aria-label="S3 Bucket"
                className="sbx-input mono"
                disabled={isDemo || !settingsData?.can_manage_storage}
                placeholder="siembox-cold"
                value={s3Bucket}
                onChange={(e) => onS3BucketChange(e.target.value)}
              />
            </div>
            <div className="sbx-m3b-field">
              <label htmlFor="settings-s3-region" className="sbx-field-label">
                Region
              </label>
              <input
                id="settings-s3-region"
                aria-label="S3 Region"
                className="sbx-input mono"
                disabled={isDemo || !settingsData?.can_manage_storage}
                value={s3Region}
                onChange={(e) => onS3RegionChange(e.target.value)}
              />
            </div>
            <div className="sbx-m3b-field">
              <label htmlFor="settings-s3-prefix" className="sbx-field-label">
                Key Prefix (optional)
              </label>
              <input
                id="settings-s3-prefix"
                aria-label="S3 Prefix"
                className="sbx-input mono"
                disabled={isDemo || !settingsData?.can_manage_storage}
                placeholder="prod/v2"
                value={s3Prefix}
                onChange={(e) => onS3PrefixChange(e.target.value)}
              />
            </div>
            <div className="sbx-m3b-field">
              <label htmlFor="settings-cache-mib" className="sbx-field-label">
                Local Read Cache (MiB)
              </label>
              <input
                id="settings-cache-mib"
                aria-label="Read Cache MiB"
                type="number"
                min={64}
                className="sbx-input mono"
                disabled={isDemo || !settingsData?.can_manage_storage}
                value={cacheMiB}
                onChange={(e) => onCacheMiBChange(e.target.value)}
              />
            </div>
            <div className="sbx-m3b-field">
              <label htmlFor="settings-s3-access-key" className="sbx-field-label">
                Access Key ID {settingsData?.instance_settings?.has_s3_credentials ? '(saved)' : ''}
              </label>
              <input
                id="settings-s3-access-key"
                aria-label="S3 Access Key"
                className="sbx-input mono"
                disabled={isDemo || !settingsData?.can_manage_storage}
                placeholder="Leave blank to keep stored key"
                value={s3AccessKey}
                onChange={(e) => onS3AccessKeyChange(e.target.value)}
              />
            </div>
            <div className="sbx-m3b-field">
              <label htmlFor="settings-s3-secret" className="sbx-field-label">
                Secret Access Key
              </label>
              <PasswordInput
                value={s3SecretKey}
                onValueChange={onS3SecretKeyChange}
                disabled={isDemo || !settingsData?.can_manage_storage}
                autoComplete="off"
              >
                <PasswordInputControl
                  id="settings-s3-secret"
                  aria-label="S3 Secret Key"
                  className="sbx-input mono"
                  placeholder="Leave blank to keep stored secret"
                  data-agent-secret=""
                  onChange={(e) => onS3SecretKeyChange(e.target.value)}
                />
                <PasswordInputToggle aria-label="Show or hide storage credential">
                  {(st) => (st.visible ? 'Hide' : 'Show')}
                </PasswordInputToggle>
              </PasswordInput>
            </div>
            <div style={{ gridColumn: '1 / -1' }}>
              <Switch
                checked={s3PathStyle}
                disabled={isDemo || !settingsData?.can_manage_storage}
                onChange={onS3PathStyleChange}
                label="Use path-style bucket URLs (required for Cloudflare R2 & MinIO)"
              />
            </div>
          </div>
        )}

        <div className="sbx-settings-grid-3">
          <div className="sbx-m3b-field">
            <label htmlFor="settings-logs-days" className="sbx-field-label">
              Logs retention (days)
            </label>
            <input
              id="settings-logs-days"
              aria-label="Logs Retention Days"
              type="number"
              min={1}
              max={3650}
              className="sbx-input mono"
              disabled={isDemo || !canAdmin}
              value={logsDays}
              onChange={(e) => onLogsDaysChange(e.target.value)}
            />
          </div>
          <div className="sbx-m3b-field">
            <label htmlFor="settings-spans-days" className="sbx-field-label">
              Spans retention (days)
            </label>
            <input
              id="settings-spans-days"
              aria-label="Spans Retention Days"
              type="number"
              min={1}
              max={3650}
              className="sbx-input mono"
              disabled={isDemo || !canAdmin}
              value={spansDays}
              onChange={(e) => onSpansDaysChange(e.target.value)}
            />
          </div>
          <div className="sbx-m3b-field">
            <label htmlFor="settings-metrics-days" className="sbx-field-label">
              Metrics retention (days)
            </label>
            <input
              id="settings-metrics-days"
              aria-label="Metrics Retention Days"
              type="number"
              min={1}
              max={3650}
              className="sbx-input mono"
              disabled={isDemo || !canAdmin}
              value={metricsDays}
              onChange={(e) => onMetricsDaysChange(e.target.value)}
            />
          </div>
        </div>

        <div className="sbx-settings-grid-2">
          <div className="sbx-m3b-field">
            <label htmlFor="settings-quota-gib" className="sbx-field-label">
              Tenant quota (GiB · ceiling {quotaCeilingGiB} GiB)
            </label>
            <input
              id="settings-quota-gib"
              aria-label="Tenant Quota GiB"
              type="number"
              min={1}
              className="sbx-input mono"
              disabled={isDemo || !canAdmin}
              value={quotaGiB}
              onChange={(e) => onQuotaGiBChange(e.target.value)}
            />
          </div>
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <Button
            type="submit"
            className="sbx-btn sbx-btn-primary"
            disabled={isDemo || !canAdmin || settingsBusy}
            data-agent-confirm="Save storage and retention settings"
            onClick={(_e, details) => onStorageSubmitSource(details.source)}
          >
            {isDemo ? 'Read-only demo' : settingsBusy ? 'Saving…' : 'Save Storage & Retention'}
          </Button>
        </div>
      </form>

      <div className="sbx-settings-card" data-testid="storage-cost-estimator">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className="sbx-panel-title">Monthly Object Storage Estimator</span>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11.5 }}>
            <label htmlFor="settings-est-daily-gb" style={{ color: 'var(--text-secondary)' }}>
              Daily ingest (GB/day)
            </label>
            <input
              id="settings-est-daily-gb"
              aria-label="Estimated Daily Ingest GB"
              type="number"
              min={1}
              max={10000}
              className="sbx-input sbx-input-compact mono"
              style={{ width: 88 }}
              value={estDailyGb}
              onChange={(e) => onEstDailyGbChange(e.target.value)}
            />
          </div>
        </div>
        <div className="sbx-settings-grid-3 mono tabular" style={{ fontSize: 12 }}>
          <HoverCard delay={250} closeDelay={120}>
            <HoverCardTrigger
              render={
                <button
                  type="button"
                  className="sbx-dossier-meta-card"
                  style={{ textAlign: 'left', cursor: 'pointer' }}
                  aria-label={`Compressed Footprint ${costEstimate.compressedGb.toFixed(1)} GB from ${costEstimate.rawGb.toFixed(0)} GB raw: calculation details`}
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
                <div className="sbx-ui-card-title">Compression Estimate</div>
                <div className="sbx-ui-card-row">
                  <span>Retention window</span>
                  <span className="mono">{logsDays} days</span>
                </div>
                <div className="sbx-ui-card-row">
                  <span>Raw volume</span>
                  <span className="mono">{costEstimate.rawGb.toFixed(0)} GB</span>
                </div>
                <div className="sbx-ui-card-row">
                  <span>Estimated ratio</span>
                  <span className="mono">~7.5:1 compressed</span>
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
            onClick={onDryRunCleanup}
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
                onClick={onClearDryRun}
              >
                Cancel
              </button>
              <Button
                type="button"
                className="sbx-btn sbx-btn-danger sbx-btn-xs"
                disabled={cleanupBusy || !cleanupDryRun.plan.confirm_token}
                data-agent-confirm="Execute storage retention cleanup"
                onClick={(_e, details) => onConfirmCleanup(details)}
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
  );
}
