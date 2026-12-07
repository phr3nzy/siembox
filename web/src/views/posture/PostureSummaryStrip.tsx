import { CommandSitrepSkeleton } from '@siembox/ui/react';
import { FocalStrip } from '../../components/shared';
import type { CommandSitrepResponse, ScansTabId } from '../../types';
import { formatCompactCount, pluralize } from '../../utils/format';
import { SCAN_CATEGORIES } from './postureUtils';

export interface PostureSummaryStripProps {
  sitrep: CommandSitrepResponse | null;
  loading: boolean;
  hasRuntimeTelemetry: boolean;
  onSelectStory: (storyId: string) => void;
  onSelectAsset: (assetKey: string) => void;
  onJumpToScans: (opts?: { tab?: ScansTabId; category?: string }) => void;
}

export function PostureSummaryStrip({
  sitrep,
  loading,
  hasRuntimeTelemetry,
  onSelectStory,
  onSelectAsset,
  onJumpToScans,
}: PostureSummaryStripProps) {
  if (sitrep === null && loading) {
    return <CommandSitrepSkeleton />;
  }

  const stories = sitrep?.stories ?? [];
  const toxicList = sitrep?.toxic_combinations ?? [];
  const summary = sitrep?.summary;
  const activeCount = summary?.active_stories ?? stories.length;

  return (
    <FocalStrip
      testId="command-sitrep-strip"
      refreshing={loading && sitrep !== null}
      primary={{
        id: 'stories',
        label: 'Active attack stories',
        testId: 'command-stories-hero',
        value: formatCompactCount(activeCount),
        tone: (summary?.critical_stories ?? 0) > 0 ? 'critical' : activeCount > 0 ? 'high' : 'default',
        sub: (
          <div style={{ display: 'grid', gap: 4 }}>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              {(summary?.critical_stories ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-critical">
                  {summary?.critical_stories} critical
                </span>
              )}
              {(summary?.high_stories ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-high">{summary?.high_stories} high</span>
              )}
              {stories[0] && (
                <button
                  type="button"
                  className="sbx-link-btn"
                  style={{ fontSize: 12 }}
                  onClick={() => onSelectStory(stories[0].id)}
                >
                  Inspect lead story
                </button>
              )}
              {activeCount === 0 && !hasRuntimeTelemetry && (
                <span className="sbx-badge sbx-badge-low">Unknown</span>
              )}
            </div>
          </div>
        ),
      }}
      cells={[
        {
          id: 'toxic',
          label: 'Toxic combinations',
          value: formatCompactCount(summary?.toxic_count ?? toxicList.length),
          sub: summary?.top_toxic_service ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="sbx-link-btn mono"
                style={{ fontSize: 12 }}
                aria-label={`${summary.top_toxic_service} — Top toxic service`}
                onClick={() => onSelectAsset(`service:${summary.top_toxic_service}`)}
              >
                {summary.top_toxic_service}
              </button>
              <span className="sbx-badge sbx-badge-critical tabular">
                {summary.top_toxic_score}/100
              </span>
            </div>
          ) : (
            <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              {hasRuntimeTelemetry ? 'No high-risk paths detected' : 'Telemetry uninstrumented'}
            </span>
          ),
        },
        {
          id: 'integrity',
          label: 'Runtime integrity',
          value: !hasRuntimeTelemetry ? (
            <span className="sbx-badge sbx-badge-low" style={{ width: 'fit-content' }}>
              Uninstrumented
            </span>
          ) : (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              {(summary?.drifted_services ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-critical tabular">
                  {summary?.drifted_services} drifted
                </span>
              )}
              {(summary?.unscanned_services ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-high tabular">
                  {summary?.unscanned_services} unscanned
                </span>
              )}
              {(summary?.anomalies_24h ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-high tabular">
                  {summary?.anomalies_24h} anomalies
                </span>
              )}
              {(summary?.drifted_services ?? 0) === 0 &&
                (summary?.unscanned_services ?? 0) === 0 &&
                (summary?.anomalies_24h ?? 0) === 0 && (
                  <span className="sbx-badge sbx-badge-low">0 drifted</span>
                )}
            </div>
          ),
          sub: (
            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              {summary?.verified_services ?? 0}{' '}
              {pluralize(summary?.verified_services ?? 0, 'verified service')}
            </span>
          ),
        },
        {
          id: 'categories',
          label: (
            <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6, width: '100%' }}>
              <span>Scan categories</span>
              {(summary?.posture?.waf_blocks ?? 0) > 0 && (
                <span className="sbx-badge sbx-badge-high mono tabular">
                  WAF {formatCompactCount(summary?.posture?.waf_blocks ?? 0)} blk
                </span>
              )}
            </span>
          ),
          value: (
            <div className="sbx-posture-pillars">
              {SCAN_CATEGORIES.map((cat) => {
                const count = summary?.posture?.[cat.key] ?? 0;
                return (
                  <button
                    key={cat.key}
                    type="button"
                    className={`sbx-pillar-chip tabular ${count > 0 ? 'has-findings' : ''}`}
                    onClick={() => onJumpToScans({ tab: 'findings', category: cat.key })}
                  >
                    <span>{cat.label}</span>
                    <span className="mono">{formatCompactCount(count)}</span>
                  </button>
                );
              })}
            </div>
          ),
        },
      ]}
    />
  );
}
