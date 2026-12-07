import React, { useMemo, useState } from 'react';
import { EmptyState } from '../../components/shared';
import type { ScanRun } from '../../types';
import { formatNsTimestamp } from '../../utils/format';
import {
  ExpandableSegment,
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  ListSkeleton,
} from '@siembox/ui/react';

interface PipelineGroup {
  key: string;
  timestamp: number;
  repo: string;
  branch: string;
  commit_sha: string;
  pipeline_id: string;
  runs: ScanRun[];
  scannerBadges: Array<{
    scanner: string;
    count: number;
    gate_failed: boolean;
    total_findings: number;
  }>;
  new_findings: number;
  resolved_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  gate_failed: boolean;
}

export interface RunsTabProps {
  runs: ScanRun[] | null;
  runsLoading: boolean;
  runsError: string | null;
  tabInstant: boolean;
  onRetryRuns: () => void;
  onOpenCiTab: () => void;
}

export function RunsTab({
  runs,
  runsLoading,
  runsError,
  tabInstant,
  onRetryRuns,
  onOpenCiTab,
}: RunsTabProps): React.JSX.Element {
  const [runsGrouped, setRunsGrouped] = useState(true);
  const [expandedRunGroups, setExpandedRunGroups] = useState<Record<string, boolean>>({});
  const runList = runs ?? [];

  const groupedRunPipelines = useMemo(() => {
    const groups: PipelineGroup[] = [];
    const byKey = new Map<string, PipelineGroup>();
    for (const r of runList) {
      const bucket = r.pipeline_id
        ? `pid:${r.pipeline_id}`
        : r.commit_sha
        ? `sha:${r.commit_sha}`
        : `ts:${Math.floor(r.timestamp / (5 * 60 * 1e9))}`;
      const key = `${r.repo || r.target || ''}|${r.branch || ''}|${bucket}`;
      let grp = byKey.get(key);
      if (!grp) {
        grp = {
          key,
          timestamp: r.timestamp,
          repo: r.repo || r.target || '',
          branch: r.branch || '',
          commit_sha: r.commit_sha || '',
          pipeline_id: r.pipeline_id || '',
          runs: [],
          scannerBadges: [],
          new_findings: 0,
          resolved_findings: 0,
          critical_count: 0,
          high_count: 0,
          medium_count: 0,
          low_count: 0,
          gate_failed: false,
        };
        byKey.set(key, grp);
        groups.push(grp);
      }
      grp.runs.push(r);
      if (r.timestamp > grp.timestamp) grp.timestamp = r.timestamp;
      grp.new_findings += r.new_findings;
      grp.resolved_findings += r.resolved_findings;
      grp.critical_count += r.critical_count;
      grp.high_count += r.high_count;
      grp.medium_count += r.medium_count;
      grp.low_count += r.low_count;
      if (r.gate_failed) grp.gate_failed = true;
    }

    // Deduplicate scanner badges within each pipeline group (no duplicate "trivy trivy")
    for (const grp of groups) {
      const byScanner = new Map<string, PipelineGroup['scannerBadges'][number]>();
      for (const r of grp.runs) {
        const sc = r.scanner || 'unknown';
        const existing = byScanner.get(sc);
        if (!existing) {
          byScanner.set(sc, {
            scanner: sc,
            count: 1,
            gate_failed: r.gate_failed,
            total_findings: r.total_findings,
          });
        } else {
          existing.count += 1;
          existing.gate_failed = existing.gate_failed || r.gate_failed;
          existing.total_findings += r.total_findings;
        }
      }
      grp.scannerBadges = Array.from(byScanner.values());
    }
    return groups;
  }, [runList]);

  return (
    <div
      key="runs"
      className="sbx-panel sbx-tab-stage sbx-section-dim"
      data-instant={tabInstant ? 'true' : 'false'}
      data-refreshing={runsLoading && runs !== null ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <span className="sbx-panel-title">
          {runsGrouped
            ? `Pipelines (${groupedRunPipelines.length})`
            : `Scan runs (${runList.length})`}
        </span>
        <div style={{ display: 'inline-flex', gap: 6 }}>
          <button
            type="button"
            className={`sbx-chip ${runsGrouped ? 'active' : ''}`}
            onClick={() => setRunsGrouped(true)}
          >
            Grouped
          </button>
          <button
            type="button"
            className={`sbx-chip ${!runsGrouped ? 'active' : ''}`}
            onClick={() => setRunsGrouped(false)}
          >
            Individual runs
          </button>
        </div>
      </div>
      <div className="sbx-table-wrap sbx-table-scroll" style={{ minHeight: 180 }}>
        <table className="sbx-table" style={{ minWidth: 920 }}>
          <colgroup>
            <col style={{ width: 164 }} />
            <col style={{ width: 180 }} />
            <col style={{ width: 190 }} />
            <col style={{ width: 80 }} />
            <col style={{ width: 112 }} />
            <col style={{ width: 112 }} />
            <col style={{ width: 80 }} />
          </colgroup>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>{runsGrouped ? 'Scanners' : 'Scanner / Format'}</th>
              <th>Repository / Branch</th>
              <th>Commit</th>
              <th>Delta</th>
              <th>C / H / M / L</th>
              <th>Gate</th>
            </tr>
          </thead>
          <tbody>
            {runs === null && runsLoading ? (
              <tr>
                <td colSpan={7}>
                  <ListSkeleton rows={4} />
                </td>
              </tr>
            ) : runsError && runList.length === 0 ? (
              <tr>
                <td colSpan={7}>
                  <EmptyState title={runsError} actionLabel="Retry" onAction={onRetryRuns} />
                </td>
              </tr>
            ) : runList.length === 0 ? (
              <tr>
                <td colSpan={7}>
                  <EmptyState
                    title="No CI scan runs ingested yet."
                    detail="Connect your CI pipeline to track scan runs and gate status."
                    actionLabel="Open CI integration"
                    onAction={onOpenCiTab}
                  />
                </td>
              </tr>
            ) : runsGrouped ? (
              groupedRunPipelines.map((grp) => {
                const isExpanded = Boolean(expandedRunGroups[grp.key]);
                return (
                  <React.Fragment key={grp.key}>
                    <tr
                      className="clickable"
                      onClick={() =>
                        setExpandedRunGroups((prev) => ({
                          ...prev,
                          [grp.key]: !prev[grp.key],
                        }))
                      }
                    >
                      <td
                        className="mono"
                        style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}
                        title={formatNsTimestamp(grp.timestamp)}
                      >
                        <button
                          type="button"
                          className="sbx-m3a-title-btn mono"
                          aria-expanded={isExpanded}
                          style={{ fontSize: 11.5 }}
                          onClick={(e) => {
                            e.stopPropagation();
                            setExpandedRunGroups((prev) => ({
                              ...prev,
                              [grp.key]: !prev[grp.key],
                            }));
                          }}
                        >
                          {isExpanded ? '▾ ' : '▸ '}
                          {formatNsTimestamp(grp.timestamp).slice(0, 19)} UTC
                        </button>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                          {grp.scannerBadges.map((badge) => (
                            <span
                              key={badge.scanner}
                              className={`sbx-badge ${
                                badge.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                              }`}
                              title={`${badge.scanner}: ${badge.total_findings} findings`}
                            >
                              {badge.scanner}
                              {badge.count > 1 ? ` ×${badge.count}` : ''}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        <ExpandableSegment>
                          {grp.repo || '—'}
                          {grp.branch ? (
                            <span style={{ color: 'var(--text-muted)' }}> ({grp.branch})</span>
                          ) : null}
                        </ExpandableSegment>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {grp.commit_sha ? grp.commit_sha.slice(0, 8) : '—'}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                        <span
                          style={{
                            color: grp.new_findings > 0 ? 'var(--sev-high)' : 'var(--text-muted)',
                          }}
                        >
                          +{grp.new_findings} new
                        </span>
                        {grp.resolved_findings > 0 && (
                          <>
                            {' '}
                            /{' '}
                            <span style={{ color: 'var(--sev-ok)' }}>
                              -{grp.resolved_findings} fixed
                            </span>
                          </>
                        )}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                        {grp.critical_count} / {grp.high_count} / {grp.medium_count} /{' '}
                        {grp.low_count}
                      </td>
                      <td>
                        <span
                          className={`sbx-badge ${
                            grp.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                          }`}
                        >
                          {grp.gate_failed ? 'FAILED' : 'PASSED'}
                        </span>
                      </td>
                    </tr>
                    {isExpanded &&
                      grp.runs.map((r) => {
                        const showDistinctFormat =
                          Boolean(r.format) && r.format.toLowerCase() !== r.scanner.toLowerCase();
                        return (
                          <tr key={r.id} style={{ background: 'var(--bg-canvas)' }}>
                            <td
                              className="mono"
                              style={{ fontSize: 11, paddingLeft: 24, color: 'var(--text-muted)' }}
                            >
                              {r.service || r.target || '—'}
                            </td>
                            <td className="mono" style={{ fontSize: 11.5 }}>
                              <span style={{ fontWeight: 600 }}>{r.scanner}</span>
                              {showDistinctFormat && (
                                <>
                                  {' '}
                                  <span className="sbx-badge sbx-badge-low">{r.format}</span>
                                </>
                              )}
                            </td>
                            <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                              {r.total_findings} total ({r.secret_count} secrets)
                            </td>
                            <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                              {r.environment || '—'}
                            </td>
                            <td className="mono" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                              +{r.new_findings} new
                              {r.resolved_findings > 0 ? ` / -${r.resolved_findings} fixed` : ''}
                            </td>
                            <td className="mono" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                              {r.critical_count} / {r.high_count} / {r.medium_count} /{' '}
                              {r.low_count}
                            </td>
                            <td>
                              <span
                                className={`sbx-badge ${
                                  r.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                                }`}
                              >
                                {r.gate_failed ? 'FAILED' : 'PASSED'}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                  </React.Fragment>
                );
              })
            ) : (
              runList.map((r) => (
                <tr key={r.id}>
                  <td
                    className="mono"
                    style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}
                    title={formatNsTimestamp(r.timestamp)}
                  >
                    <ExpandableSegment>
                      {formatNsTimestamp(r.timestamp).slice(0, 19)} UTC
                    </ExpandableSegment>
                  </td>
                  <td className="mono" style={{ fontWeight: 600 }}>
                    <HoverCard>
                      <HoverCardTrigger
                        render={
                          <button
                            type="button"
                            className="sbx-m3a-title-btn"
                            aria-label={`${r.scanner} — Scan run ${r.id} summary`}
                          />
                        }
                      >
                        {r.scanner}
                        {r.service || r.target
                          ? ` (${r.service || r.target})`
                          : r.format && r.format.toLowerCase() !== r.scanner.toLowerCase()
                          ? ` (${r.format})`
                          : ''}
                      </HoverCardTrigger>
                      <HoverCardContent side="bottom" align="start">
                        <HoverCardArrow />
                        <div className="sbx-ui-card-meta">
                          <div className="sbx-ui-card-title">Run {r.id}</div>
                          <div className="sbx-m3a-kv-grid">
                            <span className="sbx-m3a-kv-key">Format</span>
                            <span className="sbx-m3a-kv-val">{r.format}</span>
                            <span className="sbx-m3a-kv-key">Pipeline</span>
                            <span className="sbx-m3a-kv-val">{r.pipeline_id || '—'}</span>
                            <span className="sbx-m3a-kv-key">Environment</span>
                            <span className="sbx-m3a-kv-val">{r.environment || '—'}</span>
                            <span className="sbx-m3a-kv-key">Secrets</span>
                            <span className="sbx-m3a-kv-val">{r.secret_count}</span>
                            <span className="sbx-m3a-kv-key">Total</span>
                            <span className="sbx-m3a-kv-val">{r.total_findings}</span>
                          </div>
                        </div>
                      </HoverCardContent>
                    </HoverCard>
                  </td>
                  <td className="mono" style={{ fontSize: 11.5 }}>
                    <ExpandableSegment>
                      {r.repo || '—'}
                      {r.branch ? (
                        <span style={{ color: 'var(--text-muted)' }}> ({r.branch})</span>
                      ) : null}
                    </ExpandableSegment>
                  </td>
                  <td className="mono" style={{ fontSize: 11.5 }}>
                    {r.commit_sha ? r.commit_sha.slice(0, 8) : '—'}
                  </td>
                  <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                    <span
                      style={{
                        color: r.new_findings > 0 ? 'var(--sev-high)' : 'var(--text-muted)',
                      }}
                    >
                      +{r.new_findings} new
                    </span>
                    {r.resolved_findings > 0 && (
                      <>
                        {' '}
                        /{' '}
                        <span style={{ color: 'var(--sev-ok)' }}>-{r.resolved_findings} fixed</span>
                      </>
                    )}
                  </td>
                  <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                    {r.critical_count} / {r.high_count} / {r.medium_count} / {r.low_count}
                  </td>
                  <td>
                    <span
                      className={`sbx-badge ${
                        r.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                      }`}
                    >
                      {r.gate_failed ? 'FAILED' : 'PASSED'}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
