import React from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import {
  IconRefresh,
  SectionSpinner,
  Select,
  Tooltip,
} from '@siembox/ui/react';
import type { GuardAgentChangeDetails } from '../../agent/consoleAgent';
import type { DiscoveryResult, Integration } from '../../types';
import { getIntegrationErrorBadge } from './types';

export interface CloudSectionProps {
  isDemo: boolean;
  canAdmin: boolean;
  canOperate: boolean;
  canViewIntegrations: boolean;
  intLoading: boolean;
  intBusyId: string | null;
  intError: string | null;
  cloudIntegrations: Integration[];
  discoveryById: Record<string, DiscoveryResult>;
  targetByResKey: Record<string, string>;
  onTargetChange: (key: string, val: string) => void;
  onDiscoverIntegration: (id: string) => void;
  onDeleteIntegration: (integration: Integration, details?: GuardAgentChangeDetails) => void;
  onLinkResource: (integ: Integration, resId: string, kind: string, name: string) => void;
  onPrefillR2: (endpoint: string, bucket?: string) => void;
  cloudProvider: 'aws' | 'cloudflare';
  onCloudProviderChange: (val: 'aws' | 'cloudflare') => void;
  cloudName: string;
  onCloudNameChange: (val: string) => void;
  awsRegion: string;
  onAwsRegionChange: (val: string) => void;
  awsAccountId: string;
  onAwsAccountIdChange: (val: string) => void;
  awsAccessKey: string;
  onAwsAccessKeyChange: (val: string) => void;
  awsSecretKey: string;
  onAwsSecretKeyChange: (val: string) => void;
  cfAccountId: string;
  onCfAccountIdChange: (val: string) => void;
  cfApiToken: string;
  onCfApiTokenChange: (val: string) => void;
  cfR2AccessKey: string;
  onCfR2AccessKeyChange: (val: string) => void;
  cfR2SecretKey: string;
  onCfR2SecretKeyChange: (val: string) => void;
  onCreateCloudIntegration: (e: React.FormEvent) => void;
  onCloudSubmitSource: (source: string | undefined) => void;
}

export function CloudSection({
  isDemo,
  canAdmin,
  canOperate,
  canViewIntegrations,
  intLoading,
  intBusyId,
  intError,
  cloudIntegrations,
  discoveryById,
  targetByResKey,
  onTargetChange,
  onDiscoverIntegration,
  onDeleteIntegration,
  onLinkResource,
  onPrefillR2,
  cloudProvider,
  onCloudProviderChange,
  cloudName,
  onCloudNameChange,
  awsRegion,
  onAwsRegionChange,
  awsAccountId,
  onAwsAccountIdChange,
  awsAccessKey,
  onAwsAccessKeyChange,
  awsSecretKey,
  onAwsSecretKeyChange,
  cfAccountId,
  onCfAccountIdChange,
  cfApiToken,
  onCfApiTokenChange,
  cfR2AccessKey,
  onCfR2AccessKeyChange,
  cfR2SecretKey,
  onCfR2SecretKeyChange,
  onCreateCloudIntegration,
  onCloudSubmitSource,
}: CloudSectionProps): React.JSX.Element {
  return (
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
          <strong>Operator, admin, or owner role required.</strong> Viewing and discovering AWS and
          Cloudflare resources is restricted to SRE operators, admins, and owners.
        </div>
      ) : (
        <>
          {intError && (
            <div className="sbx-toast" role="alert">
              {intError}
            </div>
          )}

          {cloudIntegrations.length === 0 && !intLoading ? (
            <div className="sbx-settings-card" style={{ color: 'var(--text-muted)', fontSize: 12 }}>
              No AWS or Cloudflare integrations connected yet.
            </div>
          ) : (
            cloudIntegrations.map((it) => {
              const disc = discoveryById[it.id];
              const resources = disc?.resources ?? it.discovered ?? [];
              const statusBadge = getIntegrationErrorBadge(it, resources.length);
              return (
                <div key={it.id} className="sbx-settings-card" data-testid={`integration-card-${it.id}`}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 }}>
                      <span className="sbx-badge sbx-badge-low mono">{it.provider.toUpperCase()}</span>
                      <strong style={{ fontSize: 12.5 }}>{it.name}</strong>
                      {statusBadge && (
                        <span
                          className={`sbx-badge ${it.last_error ? 'sbx-badge-critical' : 'sbx-badge-high'}`}
                          title={it.last_error}
                        >
                          {statusBadge}
                        </span>
                      )}
                      {it.has_r2_keys && <span className="sbx-badge sbx-badge-low">R2 KEYS</span>}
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
                            onDiscoverIntegration(it.id);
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
                        onClick={(_e, details) => onDeleteIntegration(it, details)}
                      >
                        Delete
                      </Button>
                    </div>
                  </div>

                  {resources.length > 0 && (
                    <div style={{ display: 'grid', gap: 6, maxHeight: 220, overflowY: 'auto' }}>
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
                                    onPrefillR2(
                                      r.endpoint || disc?.suggested_r2?.endpoint || '',
                                      r.name
                                    )
                                  }
                                >
                                  Use for R2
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
                                    onChange={(e) => onTargetChange(key, e.target.value)}
                                  />
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={isDemo || !canAdmin || intBusyId === key}
                                    aria-label={`Bind ${r.name} in ${it.name}`}
                                    onClick={() => onLinkResource(it, r.id, r.kind, r.name)}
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

          <form className="sbx-settings-card" onSubmit={onCreateCloudIntegration}>
            <div className="sbx-panel-title">Connect AWS or Cloudflare</div>
            <div className="sbx-settings-grid-2">
              <div className="sbx-m3b-field">
                <span className="sbx-field-label">Provider</span>
                <Select
                  ariaLabel="Cloud Integration Provider"
                  value={cloudProvider}
                  disabled={isDemo || !canAdmin}
                  options={[
                    { value: 'aws', label: 'AWS (ECS, RDS, ElastiCache, WAFv2)' },
                    { value: 'cloudflare', label: 'Cloudflare (Zones, R2)' },
                  ]}
                  onChange={(v) => onCloudProviderChange(v as 'aws' | 'cloudflare')}
                />
              </div>
              <div className="sbx-m3b-field">
                <label htmlFor="settings-cloud-name" className="sbx-field-label">
                  Display name
                </label>
                <input
                  id="settings-cloud-name"
                  aria-label="Cloud Integration Name"
                  className="sbx-input"
                  required
                  disabled={isDemo || !canAdmin}
                  placeholder={cloudProvider === 'aws' ? 'AWS Prod eu-west-1' : 'Cloudflare Edge'}
                  value={cloudName}
                  onChange={(e) => onCloudNameChange(e.target.value)}
                />
              </div>
            </div>

            {cloudProvider === 'aws' ? (
              <div className="sbx-settings-grid-2">
                <div className="sbx-m3b-field">
                  <label htmlFor="settings-aws-region" className="sbx-field-label">
                    AWS Region
                  </label>
                  <input
                    id="settings-aws-region"
                    aria-label="Settings AWS Region"
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    value={awsRegion}
                    onChange={(e) => onAwsRegionChange(e.target.value)}
                  />
                </div>
                <div className="sbx-m3b-field">
                  <label htmlFor="settings-aws-account" className="sbx-field-label">
                    Account ID (optional)
                  </label>
                  <input
                    id="settings-aws-account"
                    aria-label="Settings AWS Account ID"
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    placeholder="123456789012"
                    value={awsAccountId}
                    onChange={(e) => onAwsAccountIdChange(e.target.value)}
                  />
                </div>
                <div className="sbx-m3b-field">
                  <label htmlFor="settings-aws-access-key" className="sbx-field-label">
                    Access Key ID
                  </label>
                  <input
                    id="settings-aws-access-key"
                    aria-label="Settings AWS Access Key ID"
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    value={awsAccessKey}
                    onChange={(e) => onAwsAccessKeyChange(e.target.value)}
                  />
                </div>
                <div className="sbx-m3b-field">
                  <label htmlFor="settings-aws-secret" className="sbx-field-label">
                    Secret Access Key
                  </label>
                  <PasswordInput
                    value={awsSecretKey}
                    onValueChange={onAwsSecretKeyChange}
                    disabled={isDemo || !canAdmin}
                    autoComplete="off"
                  >
                    <PasswordInputControl
                      id="settings-aws-secret"
                      aria-label="Settings AWS Secret Access Key"
                      className="sbx-input mono"
                      data-agent-secret=""
                      onChange={(e) => onAwsSecretKeyChange(e.target.value)}
                    />
                    <PasswordInputToggle aria-label="Show or hide AWS credential">
                      {(st) => (st.visible ? 'Hide' : 'Show')}
                    </PasswordInputToggle>
                  </PasswordInput>
                </div>
              </div>
            ) : (
              <div className="sbx-settings-grid-2">
                <div className="sbx-m3b-field">
                  <label htmlFor="settings-cf-account" className="sbx-field-label">
                    Cloudflare Account ID
                  </label>
                  <input
                    id="settings-cf-account"
                    aria-label="Settings Cloudflare Account ID"
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    placeholder="cf-account-id"
                    value={cfAccountId}
                    onChange={(e) => onCfAccountIdChange(e.target.value)}
                  />
                </div>
                <div className="sbx-m3b-field">
                  <label htmlFor="settings-cf-token" className="sbx-field-label">
                    API Token (Zones/R2)
                  </label>
                  <PasswordInput
                    value={cfApiToken}
                    onValueChange={onCfApiTokenChange}
                    disabled={isDemo || !canAdmin}
                    autoComplete="off"
                  >
                    <PasswordInputControl
                      id="settings-cf-token"
                      aria-label="Settings Cloudflare API Token"
                      className="sbx-input mono"
                      data-agent-secret=""
                      onChange={(e) => onCfApiTokenChange(e.target.value)}
                    />
                    <PasswordInputToggle aria-label="Show or hide Cloudflare credential">
                      {(st) => (st.visible ? 'Hide' : 'Show')}
                    </PasswordInputToggle>
                  </PasswordInput>
                </div>
                <div className="sbx-m3b-field">
                  <label htmlFor="settings-cf-r2-access" className="sbx-field-label">
                    R2 S3 Access Key ID (optional)
                  </label>
                  <input
                    id="settings-cf-r2-access"
                    aria-label="Settings Cloudflare R2 Access Key ID"
                    className="sbx-input mono"
                    disabled={isDemo || !canAdmin}
                    value={cfR2AccessKey}
                    onChange={(e) => onCfR2AccessKeyChange(e.target.value)}
                  />
                </div>
                <div className="sbx-m3b-field">
                  <label htmlFor="settings-cf-r2-secret" className="sbx-field-label">
                    R2 S3 Secret Key (optional)
                  </label>
                  <PasswordInput
                    value={cfR2SecretKey}
                    onValueChange={onCfR2SecretKeyChange}
                    disabled={isDemo || !canAdmin}
                    autoComplete="off"
                  >
                    <PasswordInputControl
                      id="settings-cf-r2-secret"
                      aria-label="Settings Cloudflare R2 Secret Key"
                      className="sbx-input mono"
                      data-agent-secret=""
                      onChange={(e) => onCfR2SecretKeyChange(e.target.value)}
                    />
                    <PasswordInputToggle aria-label="Show or hide R2 credential">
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
                onClick={(_e, details) => onCloudSubmitSource(details.source)}
              >
                {isDemo ? 'Read-only demo' : 'Connect Cloud Provider'}
              </Button>
            </div>
          </form>
        </>
      )}
    </>
  );
}
