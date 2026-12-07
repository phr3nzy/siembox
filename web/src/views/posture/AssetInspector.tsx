import React from 'react';
import {
  DossierSkeleton,
  IconClose,
  IconExplorer,
  IconScans,
  IconTraces,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
} from '@siembox/ui/react';
import { EmptyState, InspectorPanel } from '../../components/shared';
import type {
  AttackStory,
  CommandAssetDossier,
  ScansTabId,
  SiemTabId,
  ToxicCombination,
} from '../../types';
import { formatCompactCount, formatRelativeAge } from '../../utils/format';
import { FindingLocCard } from './FindingLocCard';
import { InspectorCard } from './InspectorCard';
import {
  driftBadgeProps,
  sevBadgeClass,
  shortDigest,
  splitAssetKey,
  type DossierTabId,
  type PendingBaselineConfirm,
} from './postureUtils';

export interface AssetInspectorProps {
  dossierPanelRef: React.RefObject<HTMLDivElement | null>;
  selectedAsset: string | null;
  dossier: CommandAssetDossier | null;
  dossierLoading: boolean;
  dossierTab: DossierTabId;
  onDossierTabChange: (tab: DossierTabId) => void;
  findingsLimit: number;
  onShowMoreFindings: () => void;
  dossierServiceScope: string;
  dossierLogsSiql: string;
  anomalousBaselineItems: Array<{
    scopeKey: string;
    baselineKind: string;
    value: string;
    display: string;
  }>;
  isDemo: boolean;
  mutating: boolean;
  sitrepLoading: boolean;
  hasSitrep: boolean;
  stories: AttackStory[];
  toxicList: ToxicCombination[];
  onClearSelection: () => void;
  onSelectAsset: (assetKey: string) => void;
  onSelectStory: (storyId: string) => void;
  onTrustBaseline: (scopeKey: string, kind: string, value: string) => void;
  onPendingConfirm: (confirm: PendingBaselineConfirm) => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onJumpToTracesByService: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onPivotExplorer: (query: string) => void;
  onJumpToSiem: (opts: { tab: SiemTabId; filter?: string }) => void;
  onJumpToScans: (opts?: {
    tab?: ScansTabId;
    category?: string;
    scanner?: string;
  }) => void;
}

export function AssetInspector({
  dossierPanelRef,
  selectedAsset,
  dossier,
  dossierLoading,
  dossierTab,
  onDossierTabChange,
  findingsLimit,
  onShowMoreFindings,
  dossierServiceScope,
  dossierLogsSiql,
  anomalousBaselineItems,
  isDemo,
  mutating,
  sitrepLoading,
  hasSitrep,
  stories,
  toxicList,
  onClearSelection,
  onSelectAsset,
  onSelectStory,
  onTrustBaseline,
  onPendingConfirm,
  onJumpToTrace,
  onJumpToTracesByService,
  onPivotExplorer,
  onJumpToSiem,
  onJumpToScans,
}: AssetInspectorProps) {
  // Idle state (no asset or story selected): show skeleton while initial summary loads, never fake-zero copy.
  if (!selectedAsset) {
    if (sitrepLoading && !hasSitrep) {
      return (
        <div className="sbx-command-dossier" data-testid="asset-inspector-overview">
          <div className="sbx-panel-header">
            <h2 className="sbx-panel-title">Asset Inspector</h2>
          </div>
          <DossierSkeleton />
        </div>
      );
    }

    const leadStory = stories[0];
    const topToxic = toxicList[0];

    return (
      <div className="sbx-command-dossier" data-testid="asset-inspector-overview">
        <div className="sbx-panel-header">
          <h2 className="sbx-panel-title">Asset Inspector</h2>
        </div>
        <div className="sbx-panel-body sbx-dossier-body">
          {!leadStory && !topToxic ? (
            <EmptyState
              title="No active attack stories or elevated-risk assets."
              detail="Select a node on the map to inspect findings, container integrity, and traces."
            />
          ) : (
            <>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Priority triage targets in the current window. Select any map node to inspect full
                findings and traces.
              </div>
              <div className="sbx-inspector-card-grid" data-testid="asset-inspector-cards">
                {leadStory && (
                  <InspectorCard
                    id="lead-story"
                    label="Lead Attack Story"
                    badge={
                      <span className={`sbx-badge ${sevBadgeClass(leadStory.severity)}`}>
                        {leadStory.severity.toUpperCase()}
                      </span>
                    }
                    summary={leadStory.title}
                    expandedContent={
                      <dl className="sbx-m2a-kv-grid">
                        <div className="sbx-m2a-kv" style={{ gridColumn: '1 / -1' }}>
                          <dt className="sbx-m2a-kv-k">Story</dt>
                          <dd className="sbx-m2a-kv-v">{leadStory.title}</dd>
                        </div>
                        <div className="sbx-m2a-kv">
                          <dt className="sbx-m2a-kv-k">Primary Actor</dt>
                          <dd className="sbx-m2a-kv-v">
                            {leadStory.primary_actor || 'unknown'}
                          </dd>
                        </div>
                        <div className="sbx-m2a-kv">
                          <dt className="sbx-m2a-kv-k">Signals</dt>
                          <dd className="sbx-m2a-kv-v tabular">{leadStory.signal_count}</dd>
                        </div>
                        {(leadStory.affected_services ?? []).length > 0 && (
                          <div className="sbx-m2a-kv" style={{ gridColumn: '1 / -1' }}>
                            <dt className="sbx-m2a-kv-k">Affected Services</dt>
                            <dd className="sbx-m2a-kv-v">
                              {leadStory.affected_services.join(', ')}
                            </dd>
                          </div>
                        )}
                      </dl>
                    }
                    actionLabel="Open story"
                    onAction={() => onSelectStory(leadStory.id)}
                  />
                )}

                {topToxic && (
                  <InspectorCard
                    id="top-toxic"
                    label="Top Toxic Service"
                    badge={
                      <span className={`sbx-badge ${sevBadgeClass(topToxic.severity)} tabular`}>
                        {topToxic.score}/100
                      </span>
                    }
                    summary={
                      <span className="mono">
                        {topToxic.service}:{' '}
                        {(topToxic.factors ?? [])
                          .map((f) => `${f.label} +${f.points}`)
                          .join(' · ')}
                      </span>
                    }
                    expandedContent={
                      <div style={{ display: 'grid', gap: 4 }}>
                        <div className="mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                          {topToxic.service} ({topToxic.environment || 'prod'})
                        </div>
                        <div style={{ fontSize: 12 }}>
                          {(topToxic.factors ?? [])
                            .map((f) => `${f.label} (+${f.points})`)
                            .join(' · ')}
                        </div>
                        <div className="mono" style={{ fontSize: 11 }}>
                          Open findings: {topToxic.open_findings} ({topToxic.critical_findings}{' '}
                          critical) · Drift: {topToxic.drift_status}
                        </div>
                      </div>
                    }
                    actionLabel="Inspect service"
                    onAction={() => onSelectAsset(`service:${topToxic.service}`)}
                  />
                )}
              </div>
            </>
          )}
        </div>
      </div>
    );
  }

  if (dossierLoading && !dossier) {
    return (
      <div
        ref={dossierPanelRef}
        data-testid="command-tactical-dossier"
        className="sbx-command-dossier"
      >
        <div className="sbx-panel-header">
          <h2 className="sbx-panel-title sbx-cell-truncate">
            Asset details · {splitAssetKey(selectedAsset).assetId}
          </h2>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Close inspector"
            onClick={onClearSelection}
          >
            <IconClose size={12} />
          </button>
        </div>
        <DossierSkeleton />
      </div>
    );
  }

  if (!dossier) {
    return (
      <div
        ref={dossierPanelRef}
        data-testid="command-tactical-dossier"
        className="sbx-command-dossier"
      >
        <div className="sbx-panel-header">
          <h2 className="sbx-panel-title sbx-cell-truncate">
            Asset details · {splitAssetKey(selectedAsset).assetId}
          </h2>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Close inspector"
            onClick={onClearSelection}
          >
            <IconClose size={12} />
          </button>
        </div>
        <EmptyState title={`No telemetry or asset details found for ${selectedAsset}.`} />
      </div>
    );
  }

  const driftBadge = driftBadgeProps(dossier.drift?.status);
  const dossierRuntimeCount =
    (dossier.observed_egress ?? []).length + (dossier.observed_tls_issuers ?? []).length;
  const dossierActivityCount =
    (dossier.stories ?? []).length +
    (dossier.recent_signals ?? []).length +
    (dossier.recent_traces ?? []).length;

  const overviewCardsBlock = (
    <div className="sbx-inspector-card-grid" data-testid="asset-inspector-cards">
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
          <dl className="sbx-m2a-kv-grid">
            <div className="sbx-m2a-kv">
              <dt className="sbx-m2a-kv-k">Requests</dt>
              <dd className="sbx-m2a-kv-v tabular">
                {formatCompactCount(Number(dossier.red?.calls ?? 0))}
              </dd>
            </div>
            <div className="sbx-m2a-kv">
              <dt className="sbx-m2a-kv-k">Errors</dt>
              <dd className="sbx-m2a-kv-v tabular">
                {formatCompactCount(Number(dossier.red?.errors ?? 0))} (
                {Number(dossier.red?.error_rate ?? 0).toFixed(1)}%)
              </dd>
            </div>
            <div className="sbx-m2a-kv">
              <dt className="sbx-m2a-kv-k">Latency (p95 / p99)</dt>
              <dd className="sbx-m2a-kv-v tabular">
                {Number(dossier.red?.p95_ms ?? 0).toFixed(1)}ms /{' '}
                {Number(dossier.red?.p99_ms ?? 0).toFixed(1)}ms
              </dd>
            </div>
            <div className="sbx-m2a-kv">
              <dt className="sbx-m2a-kv-k">WAF (Blocked / Allowed)</dt>
              <dd className="sbx-m2a-kv-v tabular">
                {formatCompactCount(Number(dossier.waf?.blocked_count ?? 0))} /{' '}
                {formatCompactCount(Number(dossier.waf?.allowed_count ?? 0))}
              </dd>
            </div>
            <div className="sbx-m2a-kv">
              <dt className="sbx-m2a-kv-k">Containers</dt>
              <dd className="sbx-m2a-kv-v tabular">{(dossier.containers ?? []).length}</dd>
            </div>
          </dl>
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
              ? `${shortDigest(dossier.drift.running_digest) || 'no digest'} · ${dossier.drift.reason}`
              : shortDigest(dossier.drift?.running_digest || dossier.asset?.image_digest) ||
                'No container image digest observed.'}
          </span>
        }
        expandedContent={
          <dl className="sbx-m2a-kv-grid">
            <div className="sbx-m2a-kv">
              <dt className="sbx-m2a-kv-k">Running Digest</dt>
              <dd className="sbx-m2a-kv-v">
                {dossier.drift?.running_digest || dossier.asset?.image_digest || '—'}
              </dd>
            </div>
            {dossier.drift?.expected_digest && (
              <div className="sbx-m2a-kv">
                <dt className="sbx-m2a-kv-k">Expected Digest</dt>
                <dd className="sbx-m2a-kv-v">{dossier.drift.expected_digest}</dd>
              </div>
            )}
            {dossier.asset?.commit_sha && (
              <div className="sbx-m2a-kv">
                <dt className="sbx-m2a-kv-k">Commit SHA</dt>
                <dd className="sbx-m2a-kv-v">{dossier.asset.commit_sha}</dd>
              </div>
            )}
            {dossier.drift?.reason && (
              <div className="sbx-m2a-kv">
                <dt className="sbx-m2a-kv-k">Verification Status</dt>
                <dd className="sbx-m2a-kv-v" style={{ color: 'var(--text-secondary)' }}>
                  {dossier.drift.reason}
                </dd>
              </div>
            )}
          </dl>
        }
      />

      {dossier.toxic && (dossier.toxic.factors ?? []).length > 0 && (
        <InspectorCard
          id="toxic-risk"
          label="Toxic Risk Score"
          badge={
            <span className={`sbx-badge ${sevBadgeClass(dossier.toxic.severity)} tabular`}>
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
            <div className="sbx-m2a-factor-list">
              {(dossier.toxic.factors ?? []).map((f) => (
                <div key={`det-${f.kind}-${f.label}`} className="sbx-m2a-factor-item">
                  <div>
                    <div style={{ fontWeight: 500, color: 'var(--text-primary)' }}>{f.label}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {f.detail ?? f.kind}
                    </div>
                  </div>
                  <span
                    className={`sbx-badge ${
                      f.points >= 20 ? 'sbx-badge-critical' : 'sbx-badge-high'
                    } tabular`}
                  >
                    +{f.points}
                  </span>
                </div>
              ))}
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
                  .map((m) => `${m.match_kind} ${m.pattern}`)
                  .join(', ')}`
              : ''}
          </span>
        }
        expandedContent={
          <dl className="sbx-m2a-kv-grid">
            <div className="sbx-m2a-kv">
              <dt className="sbx-m2a-kv-k">Asset</dt>
              <dd className="sbx-m2a-kv-v">
                {dossier.asset_type}:{dossier.asset_id}
              </dd>
            </div>
            {dossier.resolved_target && (
              <div className="sbx-m2a-kv">
                <dt className="sbx-m2a-kv-k">Resolved Target</dt>
                <dd className="sbx-m2a-kv-v">{dossier.resolved_target}</dd>
              </div>
            )}
            {dossier.asset?.region && (
              <div className="sbx-m2a-kv">
                <dt className="sbx-m2a-kv-k">Region</dt>
                <dd className="sbx-m2a-kv-v">{dossier.asset.region}</dd>
              </div>
            )}
            {(dossier.mappings ?? []).length > 0 ? (
              (dossier.mappings ?? []).map((m) => (
                <div key={m.id} className="sbx-m2a-kv">
                  <dt className="sbx-m2a-kv-k">{m.match_kind}</dt>
                  <dd className="sbx-m2a-kv-v">{m.pattern}</dd>
                </div>
              ))
            ) : (
              <div className="sbx-m2a-kv">
                <dt className="sbx-m2a-kv-k">Mappings</dt>
                <dd className="sbx-m2a-kv-v" style={{ color: 'var(--text-muted)' }}>
                  None linked
                </dd>
              </div>
            )}
          </dl>
        }
      />
    </div>
  );

  const findingsBlock = (
    <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
      <div className="sbx-dossier-section-title">
        Findings ({(dossier.findings ?? []).length})
      </div>
      {(dossier.findings ?? []).length === 0 ? (
        <EmptyState title="No open findings linked to this asset." />
      ) : (
        <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
          {(dossier.findings ?? []).slice(0, findingsLimit).map((f, idx) => (
            <FindingLocCard
              key={f.id}
              finding={f}
              defaultExpanded={idx < 2}
              onOpenScans={() =>
                onJumpToScans({
                  tab: 'findings',
                  category: f.category,
                  scanner: f.scanner,
                })
              }
            />
          ))}
          {(dossier.findings ?? []).length > findingsLimit && (
            <div className="sbx-dossier-findings-more">
              <span className="mono tabular" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Showing {Math.min(findingsLimit, (dossier.findings ?? []).length)} of{' '}
                {(dossier.findings ?? []).length} findings
              </span>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={onShowMoreFindings}
                >
                  Show {Math.min(25, (dossier.findings ?? []).length - findingsLimit)} more
                </button>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => onJumpToScans({ tab: 'findings' })}
                >
                  <IconScans size={11} /> View in Scans
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );

  const runtimeBlock =
    (dossier.observed_egress ?? []).length > 0 ||
    (dossier.observed_tls_issuers ?? []).length > 0 ? (
      <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 8,
          }}
        >
          <div className="sbx-dossier-section-title">Runtime Egress &amp; TLS Issuers</div>
          {anomalousBaselineItems.length > 0 && (
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              disabled={isDemo || mutating}
              aria-label={`Trust All Anomalies (${anomalousBaselineItems.length}) — for ${dossier.asset_id}`}
              onClick={() =>
                onPendingConfirm({
                  kind: 'trust_all_anomalies',
                  assetLabel: dossier.asset_id,
                  items: anomalousBaselineItems,
                })
              }
            >
              Trust All Anomalies ({anomalousBaselineItems.length})
            </button>
          )}
        </div>

        {(dossier.observed_egress ?? []).map((eg, idx) => {
          const scope = eg.scope_key || dossierServiceScope;
          return (
            <div key={`eg-${scope}-${eg.host}-${idx}`} className="sbx-dossier-baseline-row">
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flexWrap: 'wrap' }}>
                <span className="mono sbx-wrap-anywhere" style={{ fontSize: 12 }}>
                  {eg.host}
                </span>
                {eg.scope_key && dossier.asset_type === 'egress' && (
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    from {eg.scope_key}
                  </span>
                )}
                {eg.state === 'anomalous' && (
                  <span className="sbx-badge sbx-badge-critical">Anomalous</span>
                )}
                {eg.state === 'trusted' && (
                  <span className="sbx-badge sbx-badge-low">Trusted</span>
                )}
              </div>
              {eg.state === 'anomalous' && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  style={{ flexShrink: 0 }}
                  disabled={isDemo || mutating}
                  aria-label={`Trust in Baseline — ${eg.host}`}
                  onClick={() => onTrustBaseline(scope, 'egress_dest', eg.host)}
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
            <div key={`tls-${scope}-${keyVal}-${idx}`} className="sbx-dossier-baseline-row">
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flexWrap: 'wrap' }}>
                <span className="mono sbx-wrap-anywhere" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                  {tls.upstream_host}
                </span>
                <span className="mono sbx-wrap-anywhere" style={{ fontSize: 11 }}>
                  {tls.issuer}
                </span>
                {tls.scope_key && dossier.asset_type === 'egress' && (
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    ({tls.scope_key})
                  </span>
                )}
                {tls.state === 'anomalous' && (
                  <span className="sbx-badge sbx-badge-critical">Anomalous TLS CA</span>
                )}
                {tls.state === 'trusted' && (
                  <span className="sbx-badge sbx-badge-low">Trusted</span>
                )}
              </div>
              {tls.state === 'anomalous' && (
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  style={{ flexShrink: 0 }}
                  disabled={isDemo || mutating}
                  aria-label={`Trust in Baseline — ${tls.issuer} for ${tls.upstream_host}`}
                  onClick={() => onTrustBaseline(scope, 'tls_issuer', keyVal)}
                >
                  Trust in Baseline
                </button>
              )}
            </div>
          );
        })}
      </div>
    ) : null;

  const hasActivity =
    (dossier.stories ?? []).length > 0 ||
    (dossier.recent_signals ?? []).length > 0 ||
    (dossier.recent_traces ?? []).length > 0;

  const activityBlock = hasActivity ? (
    <>
      {(dossier.stories ?? []).length > 0 && (
        <div style={{ display: 'grid', gap: 6, minWidth: 0 }} data-testid="dossier-linked-stories">
          <div className="sbx-dossier-section-title">
            Linked Attack Stories ({(dossier.stories ?? []).length})
          </div>
          {(dossier.stories ?? []).map((st) => (
            <div key={st.id} className="sbx-dossier-baseline-row">
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flex: 1 }}>
                <span className={`sbx-badge ${sevBadgeClass(st.severity)}`}>
                  {st.severity.toUpperCase()}
                </span>
                <button
                  type="button"
                  className="sbx-link-btn sbx-cell-truncate-btn"
                  style={{ fontSize: 12 }}
                  onClick={() => onSelectStory(st.id)}
                >
                  {st.title}
                </button>
              </div>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)', flexShrink: 0 }}>
                {formatRelativeAge(st.last_seen_ts)}
              </span>
            </div>
          ))}
        </div>
      )}

      {(dossier.recent_signals ?? []).length > 0 && (
        <div style={{ display: 'grid', gap: 6, minWidth: 0 }}>
          <div className="sbx-dossier-section-title">
            Recent Signals ({(dossier.recent_signals ?? []).length})
          </div>
          {(dossier.recent_signals ?? []).slice(0, 5).map((sig) => (
            <div key={sig.id} className="sbx-dossier-baseline-row">
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flex: 1 }}>
                <span className={`sbx-badge ${sevBadgeClass(sig.severity)}`}>
                  {sig.severity.toUpperCase()}
                </span>
                <button
                  type="button"
                  className="sbx-link-btn sbx-cell-truncate-btn"
                  style={{ fontSize: 12 }}
                  onClick={() =>
                    onJumpToSiem({
                      tab: 'signals',
                      filter: `rule_id == "${sig.rule_id}"`,
                    })
                  }
                >
                  {sig.rule_title}
                </button>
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

      {(dossier.recent_traces ?? []).length > 0 && (
        <div style={{ display: 'grid', gap: 6, minWidth: 0 }}>
          <div className="sbx-dossier-section-title">Recent Traces</div>
          {(dossier.recent_traces ?? []).slice(0, 5).map((tr) => (
            <div key={`${tr.trace_id}-${tr.span_id}`} className="sbx-dossier-baseline-row">
              <button
                type="button"
                className="sbx-link-btn mono sbx-cell-truncate-btn"
                style={{ fontSize: 12, textAlign: 'left', flex: 1 }}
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
    </>
  ) : null;

  return (
    <div ref={dossierPanelRef} className="sbx-command-dossier">
      <InspectorPanel
        testId="command-tactical-dossier"
        title={`Asset details · ${dossier.asset_id}`}
        subtitle={[
          dossier.asset_type.toUpperCase(),
          dossier.resolved_target ? `Mapped to ${dossier.resolved_target}` : null,
          dossier.asset?.environment ?? null,
        ]
          .filter(Boolean)
          .join(' · ')}
        data={{
          asset: `${dossier.asset_type}:${dossier.asset_id}`,
          resolved_target: dossier.resolved_target ?? null,
          environment: dossier.asset?.environment ?? null,
          region: dossier.asset?.region ?? null,
          host: dossier.asset?.host ?? null,
          last_seen_ts: dossier.asset?.last_seen_ts ?? null,
        }}
        fields={[
          { key: 'asset', label: 'Asset', value: `${dossier.asset_type}:${dossier.asset_id}` },
          ...(dossier.resolved_target
            ? [{ key: 'resolved_target', label: 'Mapped target', value: dossier.resolved_target }]
            : []),
          ...(dossier.asset?.environment
            ? [{ key: 'environment', label: 'Environment', value: dossier.asset.environment }]
            : []),
          ...(dossier.asset?.last_seen_ts
            ? [{ key: 'last_seen_ts', label: 'Last seen', value: dossier.asset.last_seen_ts }]
            : []),
        ]}
        onClose={onClearSelection}
        actions={
          <>
            {driftBadge && (
              <span className={`sbx-badge ${driftBadge.cls}`}>{driftBadge.label}</span>
            )}
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToTracesByService(dossierServiceScope, 'waterfall')}
            >
              <IconTraces size={11} /> Traces
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onPivotExplorer(dossierLogsSiql)}
            >
              <IconExplorer size={11} /> Logs
            </button>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onJumpToScans({ tab: 'findings' })}
            >
              <IconScans size={11} /> Scans
            </button>
          </>
        }
      >
        <Tabs<DossierTabId>
          value={dossierTab}
          onValueChange={(val) => {
            if (!val) return;
            onDossierTabChange(val);
          }}
        >
          <TabsList aria-label="Asset details sections" className="sbx-m2a-tabs-list">
            <TabsTab value="all">Overview</TabsTab>
            <TabsTab value="findings">Findings ({(dossier.findings ?? []).length})</TabsTab>
            <TabsTab value="runtime">Runtime ({dossierRuntimeCount})</TabsTab>
            <TabsTab value="activity">Activity ({dossierActivityCount})</TabsTab>
            <TabsIndicator />
          </TabsList>
          <TabsPanel value="all" className="sbx-m2a-tabs-panel">
            {dossierTab === 'all' && (
              <>
                {overviewCardsBlock}
                {findingsBlock}
                {runtimeBlock}
                {activityBlock}
              </>
            )}
          </TabsPanel>
          <TabsPanel value="findings" className="sbx-m2a-tabs-panel">
            {dossierTab === 'findings' && findingsBlock}
          </TabsPanel>
          <TabsPanel value="runtime" className="sbx-m2a-tabs-panel">
            {dossierTab === 'runtime' &&
              (runtimeBlock ?? (
                <EmptyState title="No runtime drift or anomaly baselines recorded for this asset." />
              ))}
          </TabsPanel>
          <TabsPanel value="activity" className="sbx-m2a-tabs-panel">
            {dossierTab === 'activity' &&
              (activityBlock ?? (
                <EmptyState title="No recent stories, signals, or traces recorded for this asset." />
              ))}
          </TabsPanel>
        </Tabs>
      </InspectorPanel>
    </div>
  );
}
