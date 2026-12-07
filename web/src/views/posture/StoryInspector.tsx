import {
  Timeline,
  TimelineConnector,
  TimelineDescription,
  TimelineItem,
  TimelineMarker,
  TimelineTime,
  TimelineTitle,
} from '@ui-sdk/react/timeline';
import { DossierSkeleton, IconClose, IconExplorer, IconScans } from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { AttackStory, ScansTabId, SiemTabId, StoryStatus } from '../../types';
import { formatNsTimestamp } from '../../utils/format';
import { STORY_STATUS_OPTIONS, sevBadgeClass } from './postureUtils';

export interface StoryInspectorProps {
  storyLoading: boolean;
  activeStory: AttackStory | null;
  isDemo: boolean;
  mutating: boolean;
  onClose: () => void;
  onUpdateStatus: (storyId: string, status: StoryStatus) => void;
  onPromoteStory: (storyId: string) => void;
  onSelectAsset: (assetKey: string) => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onPivotExplorer: (query: string) => void;
  onJumpToSiem: (opts: { tab: SiemTabId; technique?: string; caseId?: string }) => void;
  onJumpToScans: (opts?: { tab?: ScansTabId }) => void;
}

export function StoryInspector({
  storyLoading,
  activeStory,
  isDemo,
  mutating,
  onClose,
  onUpdateStatus,
  onPromoteStory,
  onSelectAsset,
  onJumpToTrace,
  onPivotExplorer,
  onJumpToSiem,
  onJumpToScans,
}: StoryInspectorProps) {
  return (
    <div data-testid="command-story-inspector" className="sbx-command-dossier">
      <div className="sbx-panel-header">
        <h2 className="sbx-panel-title">Attack Story Kill Chain</h2>
        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          aria-label="Close story inspector"
          onClick={onClose}
        >
          <IconClose size={12} />
        </button>
      </div>

      {storyLoading && !activeStory ? (
        <DossierSkeleton />
      ) : !activeStory ? (
        <EmptyState title="Attack story not found." />
      ) : (
        <div className="sbx-panel-body sbx-dossier-body">
          <div style={{ display: 'grid', gap: 6, minWidth: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span className={`sbx-badge ${sevBadgeClass(activeStory.severity)}`}>
                {activeStory.severity.toUpperCase()}
              </span>
              <span className="sbx-badge sbx-badge-low">{activeStory.status}</span>
              {activeStory.primary_actor && (
                <button
                  type="button"
                  className="sbx-link-btn mono sbx-wrap-anywhere"
                  style={{ fontSize: 12 }}
                  onClick={() => onPivotExplorer(`logs | search "${activeStory.primary_actor}"`)}
                >
                  <IconExplorer size={11} /> {activeStory.primary_actor}
                </button>
              )}
            </div>
            <h3 className="sbx-wrap-anywhere" style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>
              {activeStory.title.replace(/->/g, '›')}
            </h3>
          </div>

          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
            {STORY_STATUS_OPTIONS.map((st) => (
              <button
                key={st.id}
                type="button"
                disabled={isDemo || mutating}
                className={`sbx-btn sbx-btn-xs ${
                  activeStory.status === st.id ? 'sbx-btn-primary' : ''
                }`}
                onClick={() => onUpdateStatus(activeStory.id, st.id)}
              >
                {st.label}
              </button>
            ))}
            {activeStory.case_id ? (
              <button
                type="button"
                className="sbx-btn sbx-btn-xs sbx-btn-primary"
                onClick={() => onJumpToSiem({ tab: 'cases', caseId: activeStory.case_id })}
              >
                Open Case
              </button>
            ) : (
              <button
                type="button"
                className="sbx-btn sbx-btn-xs sbx-btn-primary"
                disabled={isDemo || mutating}
                onClick={() => onPromoteStory(activeStory.id)}
              >
                Promote to Case
              </button>
            )}
          </div>

          <dl className="sbx-m2a-meta-rows">
            {(activeStory.mitre_tactics ?? []).length > 0 && (
              <div className="sbx-m2a-meta-row">
                <dt className="sbx-m2a-meta-k">Tactics</dt>
                <dd className="sbx-m2a-meta-v">
                  {(activeStory.mitre_tactics ?? []).map((tac) => (
                    <button
                      key={tac}
                      type="button"
                      className="sbx-badge sbx-badge-high mono"
                      onClick={() => onJumpToSiem({ tab: 'mitre' })}
                    >
                      {tac}
                    </button>
                  ))}
                </dd>
              </div>
            )}
            {(activeStory.mitre_techniques ?? []).length > 0 && (
              <div className="sbx-m2a-meta-row">
                <dt className="sbx-m2a-meta-k">Techniques</dt>
                <dd className="sbx-m2a-meta-v">
                  {(activeStory.mitre_techniques ?? []).map((tech) => (
                    <button
                      key={tech}
                      type="button"
                      className="sbx-badge sbx-badge-low mono"
                      onClick={() => onJumpToSiem({ tab: 'mitre', technique: tech })}
                    >
                      {tech}
                    </button>
                  ))}
                </dd>
              </div>
            )}
            {(activeStory.affected_services ?? []).length > 0 && (
              <div className="sbx-m2a-meta-row">
                <dt className="sbx-m2a-meta-k">Services</dt>
                <dd className="sbx-m2a-meta-v">
                  {(activeStory.affected_services ?? []).map((svc) => (
                    <button
                      key={svc}
                      type="button"
                      className="sbx-m2a-info-chip"
                      onClick={() => onSelectAsset(`service:${svc}`)}
                    >
                      {svc}
                    </button>
                  ))}
                </dd>
              </div>
            )}
          </dl>

          <div style={{ display: 'grid', gap: 8, minWidth: 0 }}>
            <div className="sbx-dossier-section-title">
              Kill-Chain Timeline ({(activeStory.timeline ?? []).length})
            </div>
            <Timeline aria-label="Attack story kill-chain timeline" orientation="vertical">
              {(activeStory.timeline ?? []).map((ev, idx) => {
                const iso = Number.isFinite(ev.timestamp)
                  ? new Date(Math.floor(ev.timestamp / 1e6)).toISOString()
                  : undefined;
                return (
                  <TimelineItem
                    key={`${ev.timestamp}-${idx}`}
                    value={`${ev.timestamp}-${idx}`}
                    status="complete"
                  >
                    <TimelineMarker />
                    <TimelineConnector />
                    <TimelineTime dateTime={iso}>
                      <div className="sbx-m2a-timeline-step-head">
                        <span className="sbx-badge sbx-badge-low mono">
                          {ev.kind.toUpperCase()}
                        </span>
                        <span>{formatNsTimestamp(ev.timestamp)}</span>
                      </div>
                    </TimelineTime>
                    <TimelineTitle className="sbx-wrap-anywhere">{ev.label}</TimelineTitle>
                    <TimelineDescription>
                      {ev.detail && (
                        <div
                          className="mono sbx-wrap-anywhere"
                          style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 2 }}
                        >
                          {ev.detail}
                        </div>
                      )}
                      {ev.file_path && (
                        <button
                          type="button"
                          className="sbx-link-btn mono sbx-wrap-anywhere"
                          style={{ fontSize: 11, marginTop: 4 }}
                          onClick={(e) => {
                            e.stopPropagation();
                            onJumpToScans({ tab: 'findings' });
                          }}
                        >
                          <IconScans size={10} /> {ev.file_path}
                          {ev.start_line ? `:${ev.start_line}` : ''}
                        </button>
                      )}
                      <div className="sbx-m2a-timeline-actions">
                        {ev.trace_id && (
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              onJumpToTrace(ev.trace_id!, ev.span_id);
                            }}
                          >
                            Open Trace
                          </button>
                        )}
                        {ev.service && (
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectAsset(`service:${ev.service}`);
                            }}
                          >
                            {ev.finding_id
                              ? `Inspect LoC (${ev.service})`
                              : `Inspect ${ev.service}`}
                          </button>
                        )}
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={(e) => {
                            e.stopPropagation();
                            if (ev.trace_id) {
                              onPivotExplorer(
                                `logs | where trace_id == "${ev.trace_id}" | sort by timestamp asc | limit 200`
                              );
                            } else if (ev.service) {
                              onPivotExplorer(
                                `logs | where service == "${ev.service}" | sort by timestamp desc | limit 200`
                              );
                            } else if (ev.entity) {
                              const rawEnt = ev.entity.replace(/^ip:|^user:/, '');
                              onPivotExplorer(
                                `logs | search "${rawEnt}" | sort by timestamp desc | limit 200`
                              );
                            } else {
                              onPivotExplorer(`stories | where id == "${activeStory.id}"`);
                            }
                          }}
                        >
                          Explorer
                        </button>
                      </div>
                    </TimelineDescription>
                  </TimelineItem>
                );
              })}
            </Timeline>
          </div>
        </div>
      )}
    </div>
  );
}
