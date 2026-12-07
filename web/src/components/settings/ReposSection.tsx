import React, { useMemo, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import {
  IconCheck,
  IconCopy,
  IconRefresh,
  SectionSpinner,
  Select,
  Tooltip,
} from '@siembox/ui/react';
import { highlightCode } from '@siembox/ui/dom';
import type { GuardAgentChangeDetails } from '../../agent/consoleAgent';
import type { DiscoveryResult, Integration } from '../../types';
import { pluralize } from '../../utils/format';
import { useCopyFeedback } from '../shared';
import { getIntegrationErrorBadge } from './types';

export interface ReposSectionProps {
  isDemo: boolean;
  canAdmin: boolean;
  canOperate: boolean;
  canViewIntegrations: boolean;
  intLoading: boolean;
  intBusyId: string | null;
  intError: string | null;
  repoIntegrations: Integration[];
  discoveryById: Record<string, DiscoveryResult>;
  targetByResKey: Record<string, string>;
  onTargetChange: (key: string, val: string) => void;
  onDiscoverIntegration: (id: string) => void;
  onDeleteIntegration: (integration: Integration, details?: GuardAgentChangeDetails) => void;
  onLinkResource: (integ: Integration, resId: string, kind: string, name: string) => void;
  repoProvider: 'github' | 'gitlab';
  onRepoProviderChange: (val: 'github' | 'gitlab') => void;
  repoName: string;
  onRepoNameChange: (val: string) => void;
  repoOrgOrUrl: string;
  onRepoOrgOrUrlChange: (val: string) => void;
  repoToken: string;
  onRepoTokenChange: (val: string) => void;
  onCreateRepoIntegration: (e: React.FormEvent) => void;
  onRepoSubmitSource: (source: string | undefined) => void;
}

export function ReposSection({
  isDemo,
  canAdmin,
  canOperate,
  canViewIntegrations,
  intLoading,
  intBusyId,
  intError,
  repoIntegrations,
  discoveryById,
  targetByResKey,
  onTargetChange,
  onDiscoverIntegration,
  onDeleteIntegration,
  onLinkResource,
  repoProvider,
  onRepoProviderChange,
  repoName,
  onRepoNameChange,
  repoOrgOrUrl,
  onRepoOrgOrUrlChange,
  repoToken,
  onRepoTokenChange,
  onCreateRepoIntegration,
  onRepoSubmitSource,
}: ReposSectionProps): React.JSX.Element {
  const [repoSearch, setRepoSearch] = useState('');
  const { isCopied, copy } = useCopyFeedback();

  const totalDiscoveredCount = useMemo(
    () =>
      repoIntegrations.reduce(
        (acc, it) => acc + (discoveryById[it.id]?.resources ?? it.discovered ?? []).length,
        0
      ),
    [repoIntegrations, discoveryById]
  );

  const normalizedSearch = repoSearch.trim().toLowerCase();

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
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
          <strong>Operator, admin, or owner role required.</strong> Viewing and syncing connected
          repositories is restricted to SRE operators, admins, and owners.
        </div>
      ) : (
        <>
          {intError && (
            <div className="sbx-toast" role="alert">
              {intError}
            </div>
          )}

          {totalDiscoveredCount > 0 && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <label htmlFor="settings-repo-filter" className="sr-only">
                Filter discovered repositories
              </label>
              <input
                id="settings-repo-filter"
                type="search"
                className="sbx-input sbx-input-compact"
                style={{ flex: '1 1 220px', minWidth: 0 }}
                placeholder={`Filter ${totalDiscoveredCount} connected ${pluralize(totalDiscoveredCount, 'repository', 'repositories')}…`}
                value={repoSearch}
                onChange={(e) => setRepoSearch(e.target.value)}
              />
              {normalizedSearch && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => setRepoSearch('')}
                >
                  Clear
                </button>
              )}
            </div>
          )}

          {repoIntegrations.length === 0 && !intLoading ? (
            <div className="sbx-settings-card" style={{ color: 'var(--text-muted)', fontSize: 12 }}>
              No GitHub or GitLab integrations connected yet.
            </div>
          ) : (
            <div style={{ display: 'grid', gap: 10 }}>
              {repoIntegrations.map((it) => {
                const disc = discoveryById[it.id];
                const allResources = disc?.resources ?? it.discovered ?? [];
                const filteredResources = normalizedSearch
                  ? allResources.filter((r) => {
                      const key = `${it.id}:${r.id}`;
                      const existingTarget =
                        (it.selected ?? []).find((s) => s.id === r.id)?.target_asset_id ?? '';
                      const draftTarget = targetByResKey[key] ?? '';
                      return (
                        r.name.toLowerCase().includes(normalizedSearch) ||
                        (r.language ?? '').toLowerCase().includes(normalizedSearch) ||
                        existingTarget.toLowerCase().includes(normalizedSearch) ||
                        draftTarget.toLowerCase().includes(normalizedSearch)
                      );
                    })
                  : allResources;
                const statusBadge = getIntegrationErrorBadge(it, allResources.length);

                return (
                  <div key={it.id} className="sbx-settings-card" data-testid={`integration-card-${it.id}`}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 }}>
                        <span className="sbx-badge sbx-badge-low mono">{it.provider.toUpperCase()}</span>
                        <strong style={{ fontSize: 12.5 }}>{it.name}</strong>
                        <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          {allResources.length} {pluralize(allResources.length, 'repo')}
                        </span>
                        {statusBadge && (
                          <span
                            className={`sbx-badge ${it.last_error ? 'sbx-badge-critical' : 'sbx-badge-high'}`}
                            title={it.last_error}
                          >
                            {statusBadge}
                          </span>
                        )}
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
                              onDiscoverIntegration(it.id);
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
                              onDeleteIntegration(it, details);
                            }}
                          >
                            Delete
                          </Button>
                        </Tooltip>
                      </div>
                    </div>

                    {allResources.length > 0 && (
                      <div
                        style={{
                          display: 'grid',
                          gap: 6,
                          maxHeight: 220,
                          overflowY: 'auto',
                          paddingRight: 2,
                        }}
                      >
                        {filteredResources.length === 0 ? (
                          <div style={{ fontSize: 12, color: 'var(--text-muted)', padding: '6px 0' }}>
                            No repositories match &ldquo;{repoSearch}&rdquo;.
                          </div>
                        ) : (
                          filteredResources.map((r) => {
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
                                    <span className="sbx-badge sbx-badge-low mono">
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
                                    onChange={(e) => onTargetChange(key, e.target.value)}
                                  />
                                  <button
                                    type="button"
                                    className="sbx-btn sbx-btn-xs"
                                    disabled={isDemo || !canAdmin || intBusyId === key}
                                    aria-label={`Link ${r.name} in ${it.name}`}
                                    onClick={() => onLinkResource(it, r.id, r.kind || 'repo', r.name)}
                                  >
                                    Link
                                  </button>
                                </div>
                              </div>
                            );
                          })
                        )}
                      </div>
                    )}

                    {disc?.ci_snippet && (
                      <div style={{ display: 'grid', gap: 4 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span className="sbx-field-label">Generated CI Scan Snippet</span>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            aria-label={`${isCopied(`ci-${it.id}`) ? 'Copied' : 'Copy'} CI snippet for ${it.name}`}
                            onClick={() => void copy(disc.ci_snippet!, `ci-${it.id}`)}
                          >
                            {isCopied(`ci-${it.id}`) ? <IconCheck size={11} /> : <IconCopy size={11} />}
                            {isCopied(`ci-${it.id}`) ? 'Copied' : 'Copy'}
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
              })}
            </div>
          )}

          <form className="sbx-settings-card" onSubmit={onCreateRepoIntegration}>
            <div className="sbx-panel-title">Connect GitHub or GitLab</div>
            <div className="sbx-settings-grid-2">
              <div className="sbx-m3b-field">
                <span className="sbx-field-label">Provider</span>
                <Select
                  ariaLabel="Repo Integration Provider"
                  value={repoProvider}
                  disabled={isDemo || !canAdmin}
                  options={[
                    { value: 'github', label: 'GitHub' },
                    { value: 'gitlab', label: 'GitLab' },
                  ]}
                  onChange={(v) => onRepoProviderChange(v as 'github' | 'gitlab')}
                />
              </div>
              <div className="sbx-m3b-field">
                <label htmlFor="settings-repo-name" className="sbx-field-label">
                  Display name
                </label>
                <input
                  id="settings-repo-name"
                  aria-label="Repo Integration Name"
                  className="sbx-input"
                  required
                  disabled={isDemo || !canAdmin}
                  placeholder="Acme GitHub Org"
                  value={repoName}
                  onChange={(e) => onRepoNameChange(e.target.value)}
                />
              </div>
              <div className="sbx-m3b-field">
                <label htmlFor="settings-repo-org" className="sbx-field-label">
                  {repoProvider === 'github' ? 'Org or Enterprise URL (optional)' : 'GitLab URL (optional)'}
                </label>
                <input
                  id="settings-repo-org"
                  aria-label="Repo Org or Base URL"
                  className="sbx-input mono"
                  disabled={isDemo || !canAdmin}
                  placeholder={repoProvider === 'github' ? 'acme' : 'https://gitlab.com'}
                  value={repoOrgOrUrl}
                  onChange={(e) => onRepoOrgOrUrlChange(e.target.value)}
                />
              </div>
              <div className="sbx-m3b-field">
                <label htmlFor="settings-repo-token" className="sbx-field-label">
                  Access Token (encrypted at rest)
                </label>
                <PasswordInput
                  value={repoToken}
                  onValueChange={onRepoTokenChange}
                  disabled={isDemo || !canAdmin}
                  autoComplete="off"
                >
                  <PasswordInputControl
                    id="settings-repo-token"
                    aria-label="Repo Access Token"
                    className="sbx-input mono"
                    placeholder={repoProvider === 'github' ? 'github_pat_...' : 'glpat-...'}
                    data-agent-secret=""
                    onChange={(e) => onRepoTokenChange(e.target.value)}
                  />
                  <PasswordInputToggle aria-label="Show or hide repository credential">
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
                onClick={(_e, details) => onRepoSubmitSource(details.source)}
              >
                {isDemo ? 'Read-only demo' : 'Connect Repository Provider'}
              </Button>
            </div>
          </form>
        </>
      )}
    </>
  );
}
