import React, { useMemo } from 'react';
import {
  Timeline,
  TimelineConnector,
  TimelineDescription,
  TimelineItem,
  TimelineMarker,
  TimelineTime,
  TimelineTitle,
} from '@ui-sdk/react/timeline';
import { EmptyState } from '../../components/shared';
import type { CaseComment, CaseRecord, CaseStatus } from '../../types';
import { formatNsTimestamp, pluralize, severityRank } from '../../utils/format';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconClose,
  ListSkeleton,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  Resizable,
  ResizableHandle,
  ResizablePanel,
  SkeletonBar,
  useRovingFocus,
} from '@siembox/ui/react';

const MARKDOWN_LINK_RE = /\[([^\]]+)\]\(([^)\s]+)\)/g;
const PROVENANCE_PREFIX_RE = /^(scanner|service|repo|branch|commit|environment|category):/i;

/**
 * Safely splits plain text and `[label](url)` Markdown links into React JSX nodes,
 * permitting ONLY `http:` and `https:` URLs without `dangerouslySetInnerHTML`.
 */
export function renderSafeMarkdownText(text: string): React.ReactNode {
  if (!text) return null;
  const nodes: React.ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  MARKDOWN_LINK_RE.lastIndex = 0;

  while ((match = MARKDOWN_LINK_RE.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const [fullMatch, label, rawUrl] = match;
    let safeHref: string | null = null;
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        safeHref = parsed.href;
      }
    } catch {
      safeHref = null;
    }

    if (safeHref) {
      nodes.push(
        <a
          key={`${match.index}-${safeHref}`}
          href={safeHref}
          target="_blank"
          rel="noopener noreferrer"
          style={{ color: 'var(--accent-cyan)', textDecoration: 'underline' }}
        >
          {label}
        </a>
      );
    } else {
      nodes.push(fullMatch);
    }
    lastIndex = match.index + fullMatch.length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes.length > 0 ? nodes : text;
}

function partitionCaseTags(tags: string[]): { iocs: string[]; provenance: string[] } {
  const iocs: string[] = [];
  const provenance: string[] = [];
  for (const tag of tags) {
    if (PROVENANCE_PREFIX_RE.test(tag)) {
      provenance.push(tag);
    } else {
      iocs.push(tag);
    }
  }
  return { iocs, provenance };
}

export interface CasesTabProps {
  cases: CaseRecord[] | null;
  casesLoading: boolean;
  selectedCaseId: string | null;
  caseDetail: { case: CaseRecord; comments: CaseComment[] } | null;
  caseDetailLoading: boolean;
  commentText: string;
  isDemo: boolean;
  isCompactSplit: boolean;
  tabInstant: boolean;
  onSelectCase: (caseId: string) => void;
  onCaseStatus: (id: string, status: CaseStatus) => Promise<void>;
  onCommentTextChange: (next: string) => void;
  onAddComment: (e: React.FormEvent) => Promise<void>;
  onJumpToSignals: () => void;
  onJumpToTrace: (traceId: string) => void;
  onPivotExplorer: (query: string) => void;
  onCopyIoc: (ioc: string) => void;
}

export function CasesTab({
  cases,
  casesLoading,
  selectedCaseId,
  caseDetail,
  caseDetailLoading,
  commentText,
  isDemo,
  isCompactSplit,
  tabInstant,
  onSelectCase,
  onCaseStatus,
  onCommentTextChange,
  onAddComment,
  onJumpToSignals,
  onJumpToTrace,
  onPivotExplorer,
  onCopyIoc,
}: CasesTabProps): React.JSX.Element {
  const caseList = cases ?? [];
  const caseRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: selectedCaseId ?? caseList[0]?.id ?? null,
  });

  const { iocs, provenance } = useMemo(
    () => partitionCaseTags(caseDetail?.case.ioc_tags ?? []),
    [caseDetail?.case.ioc_tags]
  );

  return (
    <Resizable
      key="cases"
      orientation={isCompactSplit ? 'vertical' : 'horizontal'}
      autoSaveId="siembox:siem-cases-split"
      className="sbx-traces-split sbx-m3a-resizable-split sbx-tab-stage"
      data-instant={tabInstant ? 'true' : 'false'}
    >
      <ResizablePanel id="siem-cases-list" defaultSize={30} minSize={18} maxSize={48} collapsible>
        <div
          className="sbx-panel sbx-split-pane sbx-section-dim"
          data-refreshing={casesLoading && cases !== null ? 'true' : 'false'}
        >
          <div className="sbx-panel-header">
            <span className="sbx-panel-title">
              {cases === null ? 'Incident cases' : `Incident cases (${caseList.length})`}
            </span>
          </div>
          <div className="sbx-split-scroll" style={{ minHeight: 180 }}>
            {cases === null && casesLoading ? (
              <ListSkeleton rows={4} />
            ) : caseList.length === 0 ? (
              <EmptyState
                title="No incident cases open."
                detail="Promote signals or scan findings to track an investigation."
                actionLabel="Triage signals"
                onAction={onJumpToSignals}
              />
            ) : (
              caseList.map((c) => {
                const isCaseSelected = selectedCaseId === c.id;
                const cProps = caseRoving.getItemProps<HTMLButtonElement>(c.id, {
                  preferred: isCaseSelected,
                  props: {
                    onClick: () => {
                      caseRoving.remember(c.id);
                      onSelectCase(c.id);
                    },
                  },
                });
                return (
                  <HoverCard key={c.id}>
                    <HoverCardTrigger
                      render={
                        <button
                          type="button"
                          className={`sbx-list-item ${isCaseSelected ? 'active' : ''}`}
                          {...cProps}
                        />
                      }
                    >
                      <div style={{ fontWeight: 600 }}>{c.title}</div>
                      <div style={{ display: 'flex', gap: 6, marginTop: 5 }}>
                        <span className={`sbx-badge sbx-badge-${severityRank(c.severity)}`}>
                          {c.severity}
                        </span>
                        <span className="sbx-badge sbx-badge-low">{c.status}</span>
                      </div>
                    </HoverCardTrigger>
                    <HoverCardContent side="right" align="start">
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title">{c.title}</div>
                        <div className="sbx-m3a-kv-grid">
                          <span className="sbx-m3a-kv-key">Assignee</span>
                          <span className="sbx-m3a-kv-val">{c.assignee || 'unassigned'}</span>
                          <span className="sbx-m3a-kv-key">Signals</span>
                          <span className="sbx-m3a-kv-val">{(c.signal_ids ?? []).length}</span>
                          <span className="sbx-m3a-kv-key">Traces</span>
                          <span className="sbx-m3a-kv-val">{(c.trace_ids ?? []).length}</span>
                          <span className="sbx-m3a-kv-key">Updated</span>
                          <span className="sbx-m3a-kv-val">{formatNsTimestamp(c.updated_at)}</span>
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
                );
              })
            )}
          </div>
        </div>
      </ResizablePanel>

      <ResizableHandle aria-label="Resize incident cases list and case inspector" />

      <ResizablePanel id="siem-cases-detail" defaultSize={70} minSize={40}>
        <div
          className="sbx-panel sbx-split-pane sbx-section-dim"
          data-refreshing={caseDetailLoading && caseDetail !== null ? 'true' : 'false'}
        >
          {(caseDetailLoading || casesLoading) && !caseDetail ? (
            <div
              className="sbx-panel-body sbx-split-scroll"
              style={{ display: 'grid', alignContent: 'start', gap: 12 }}
            >
              <SkeletonBar width="55%" height={18} />
              <SkeletonBar width="80%" height={13} />
              <SkeletonBar width="100%" height={72} radius={6} />
            </div>
          ) : !caseDetail ? (
            <div className="sbx-split-scroll">
              <EmptyState
                title="No case selected."
                detail="Select an investigation case to inspect linked signals, traces, IOCs, and analyst timeline."
              />
            </div>
          ) : (
            <div
              key={caseDetail.case.id}
              className="sbx-panel-body sbx-split-scroll"
              style={{ display: 'grid', alignContent: 'start', gap: 12 }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  gap: 10,
                  flexWrap: 'wrap',
                }}
              >
                <div>
                  <h2 style={{ margin: 0, fontSize: 15 }}>{caseDetail.case.title}</h2>
                  {caseDetail.case.description && (
                    <div
                      style={{
                        fontSize: 12,
                        color: 'var(--text-secondary)',
                        marginTop: 4,
                        whiteSpace: 'pre-wrap',
                      }}
                    >
                      {renderSafeMarkdownText(caseDetail.case.description)}
                    </div>
                  )}
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {(
                    [
                      { id: 'open', label: 'Open' },
                      { id: 'investigating', label: 'Investigating' },
                      { id: 'resolved', label: 'Resolved' },
                      { id: 'false_positive', label: 'False positive' },
                    ] as Array<{ id: CaseStatus; label: string }>
                  ).map((st) => (
                    <button
                      key={st.id}
                      type="button"
                      disabled={isDemo}
                      title={
                        isDemo
                          ? 'Read-only demo: sign in as admin to update case status'
                          : undefined
                      }
                      className={`sbx-btn sbx-btn-xs ${
                        caseDetail.case.status === st.id ? 'sbx-btn-primary' : ''
                      }`}
                      onClick={() => void onCaseStatus(caseDetail.case.id, st.id)}
                    >
                      {st.label}
                    </button>
                  ))}
                </div>
              </div>

              {(iocs.length > 0 ||
                provenance.length > 0 ||
                (caseDetail.case.trace_ids ?? []).length > 0) && (
                <div style={{ display: 'grid', gap: 8 }}>
                  {iocs.length > 0 && (
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                      {iocs.map((ioc) => (
                        <Popover key={ioc}>
                          <PopoverTrigger
                            render={
                              <button
                                type="button"
                                className="sbx-badge sbx-badge-critical"
                                style={{ cursor: 'pointer' }}
                                aria-label={`Inspect IOC ${ioc}`}
                              />
                            }
                          >
                            IOC {ioc}
                          </PopoverTrigger>
                          <PopoverContent side="bottom" align="start">
                            <PopoverArrow />
                            <div className="sbx-m3a-popup-head">
                              <PopoverTitle>IOC Tag: {ioc}</PopoverTitle>
                              <PopoverClose aria-label={`Close IOC ${ioc}`}>
                                <IconClose size={11} />
                              </PopoverClose>
                            </div>
                            <PopoverDescription>
                              Pivot to telemetry Explorer or copy IOC identifier.
                            </PopoverDescription>
                            <div className="sbx-m3a-popup-actions">
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-primary sbx-btn-xs"
                                onClick={() =>
                                  onPivotExplorer(
                                    `logs | search "${ioc.split(':').slice(1).join(':') || ioc}" | sort by timestamp desc | limit 200`
                                  )
                                }
                              >
                                Search in Explorer
                              </button>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => onCopyIoc(ioc)}
                              >
                                Copy IOC
                              </button>
                            </div>
                          </PopoverContent>
                        </Popover>
                      ))}
                    </div>
                  )}

                  {(provenance.length > 0 || (caseDetail.case.trace_ids ?? []).length > 0) && (
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                      {provenance.map((chip) => (
                        <span key={chip} className="sbx-chip mono">
                          {chip}
                        </span>
                      ))}
                      {(caseDetail.case.trace_ids ?? []).map((tid) => (
                        <button
                          key={tid}
                          type="button"
                          className="sbx-btn sbx-btn-xs mono"
                          onClick={() => onJumpToTrace(tid)}
                        >
                          Linked Trace {tid.slice(0, 10)}…
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div
                style={{
                  borderTop: '1px solid var(--border-hairline)',
                  paddingTop: 10,
                  display: 'grid',
                  gap: 8,
                }}
              >
                <div className="sbx-panel-title">Analyst timeline</div>
                <Timeline aria-label="Case analyst timeline" orientation="vertical">
                  <TimelineItem value={`opened-${caseDetail.case.id}`} status="complete">
                    <TimelineMarker />
                    <TimelineConnector />
                    <TimelineTime title={formatNsTimestamp(caseDetail.case.created_at)}>
                      {formatNsTimestamp(caseDetail.case.created_at).slice(0, 19)} UTC
                    </TimelineTime>
                    <TimelineTitle>
                      Case opened · {caseDetail.case.assignee || 'unassigned'}
                    </TimelineTitle>
                    <TimelineDescription>
                      {(() => {
                        const sigCount = (caseDetail.case.signal_ids ?? []).length;
                        const trCount = (caseDetail.case.trace_ids ?? []).length;
                        return `Severity ${caseDetail.case.severity}, ${sigCount} ${pluralize(sigCount, 'signal')}, ${trCount} ${pluralize(trCount, 'trace')}`;
                      })()}
                    </TimelineDescription>
                  </TimelineItem>
                  {caseDetail.comments.map((cmt) => (
                    <TimelineItem key={cmt.id} value={cmt.id} status="complete">
                      <TimelineMarker />
                      <TimelineConnector />
                      <TimelineTime title={formatNsTimestamp(cmt.created_at)}>
                        {formatNsTimestamp(cmt.created_at).slice(0, 19)} UTC
                      </TimelineTime>
                      <TimelineTitle>{cmt.author}</TimelineTitle>
                      <TimelineDescription>
                        {renderSafeMarkdownText(cmt.body)}
                      </TimelineDescription>
                    </TimelineItem>
                  ))}
                </Timeline>

                <form
                  onSubmit={(e) => void onAddComment(e)}
                  style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}
                >
                  <label htmlFor="sbx-case-note-input" className="sr-only">
                    Add case note
                  </label>
                  <input
                    id="sbx-case-note-input"
                    aria-label="Add case note"
                    className="sbx-input"
                    style={{ flex: '1 1 180px' }}
                    placeholder={isDemo ? 'Sign in as admin to add case notes' : 'Add case note...'}
                    disabled={isDemo}
                    value={commentText}
                    onChange={(e) => onCommentTextChange(e.target.value)}
                  />
                  <button
                    type="submit"
                    className="sbx-btn sbx-btn-primary"
                    disabled={isDemo || !commentText.trim()}
                    title={
                      isDemo ? 'Read-only demo: sign in as admin to add case notes' : undefined
                    }
                  >
                    Add case note
                  </button>
                </form>
              </div>
            </div>
          )}
        </div>
      </ResizablePanel>
    </Resizable>
  );
}
