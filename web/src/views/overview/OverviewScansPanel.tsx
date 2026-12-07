import { useMemo } from 'react';
import { SectionSpinner, SkeletonBar, TableSkeleton } from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { ScanSummaryResponse, ScansTabId } from '../../types';
import { formatCompactCount } from '../../utils/format';

export interface OverviewScansPanelProps {
  scans: ScanSummaryResponse | null;
  loading: boolean;
  onJumpToScans?: (opts?: {
    tab?: ScansTabId;
    severity?: string;
    category?: string;
    scanner?: string;
    runtime?: boolean;
  }) => void;
  onPivotExplorer: (query: string) => void;
}

export function OverviewScansPanel({
  scans,
  loading,
  onJumpToScans,
  onPivotExplorer,
}: OverviewScansPanelProps) {
  const scanRecentRuns = useMemo(() => {
    const seen = new Set<string>();
    const deduped: ScanSummaryResponse['recent_runs'] = [];
    for (const run of scans?.recent_runs ?? []) {
      const key = `${run.repo || run.target || ''}:${run.scanner}`;
      if (seen.has(key)) continue;
      seen.add(key);
      deduped.push(run);
      if (deduped.length >= 6) break;
    }
    return deduped;
  }, [scans?.recent_runs]);

  const scannerEntries = Object.entries(scans?.by_scanner ?? {}).sort((a, b) => b[1] - a[1]);

  return (
    <div
      className="sbx-panel sbx-section-dim"
      data-testid="overview-scans-panel"
      data-refreshing={loading && scans !== null ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <h2 className="sbx-panel-title">CI scan posture</h2>
          {loading && <SectionSpinner label="Loading" />}
        </div>
        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          onClick={() =>
            onJumpToScans
              ? onJumpToScans({ tab: 'findings' })
              : onPivotExplorer('findings | sort by last_seen_ts desc | limit 200')
          }
        >
          Scans
        </button>
      </div>

      {scans === null && loading ? (
        <div style={{ minHeight: 220, display: 'flex', flexDirection: 'column' }}>
          <div
            style={{
              padding: '9px 12px',
              borderBottom: '1px solid var(--border-hairline)',
              display: 'flex',
              justifyContent: 'space-between',
              gap: 8,
            }}
          >
            <div style={{ display: 'flex', gap: 6 }}>
              <SkeletonBar width={48} height={18} radius={4} />
              <SkeletonBar width={36} height={18} radius={4} />
              <SkeletonBar width={36} height={18} radius={4} />
              <SkeletonBar width={36} height={18} radius={4} />
            </div>
            <SkeletonBar width={110} height={16} radius={4} />
          </div>
          <div className="sbx-table-wrap">
            <table className="sbx-table sbx-table-compact">
              <tbody>
                <TableSkeleton columns={4} rows={4} />
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div style={{ minHeight: 220, display: 'flex', flexDirection: 'column' }}>
          <div className="sbx-m2b-scan-summary">
            <div className="sbx-pill-row">
              <button
                type="button"
                className="sbx-m2b-inline-btn mono"
                style={{ fontSize: 12, fontWeight: 600 }}
                aria-label={`${formatCompactCount(scans?.open_findings ?? 0)} open findings`}
                onClick={() => onJumpToScans?.({ tab: 'findings' })}
              >
                {formatCompactCount(scans?.open_findings ?? 0)} open
              </button>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                {(scans?.critical_open ?? 0) > 0 && (
                  <span style={{ color: 'var(--sev-critical-text)', marginRight: 6 }}>
                    C {formatCompactCount(scans?.critical_open ?? 0)}
                  </span>
                )}
                {(scans?.high_open ?? 0) > 0 && (
                  <span style={{ color: 'var(--sev-high)', marginRight: 6 }}>
                    H {formatCompactCount(scans?.high_open ?? 0)}
                  </span>
                )}
                <span style={{ color: 'var(--text-muted)' }}>
                  M {formatCompactCount(scans?.medium_open ?? 0)} · L{' '}
                  {formatCompactCount(scans?.low_open ?? 0)}
                </span>
              </span>
              {(scans?.runtime_exposed_count ?? 0) > 0 && (
                <button
                  type="button"
                  className="sbx-badge sbx-badge-critical"
                  onClick={() => onJumpToScans?.({ tab: 'findings', runtime: true })}
                >
                  {formatCompactCount(scans?.runtime_exposed_count ?? 0)} runtime
                </button>
              )}
              {(scans?.secrets_open ?? 0) > 0 && (
                <button
                  type="button"
                  className="sbx-badge sbx-badge-high"
                  aria-label={`${formatCompactCount(scans?.secrets_open ?? 0)} ${(scans?.secrets_open ?? 0) === 1 ? 'secret' : 'secrets'}`}
                  onClick={() => onJumpToScans?.({ tab: 'findings', category: 'secret' })}
                >
                  {formatCompactCount(scans?.secrets_open ?? 0)}{' '}
                  {(scans?.secrets_open ?? 0) === 1 ? 'secret' : 'secrets'}
                </button>
              )}
            </div>

            <div className="sbx-pill-row" data-testid="overview-scanner-pills">
              {scannerEntries.map(([scanner, cnt]) => (
                <button
                  key={scanner}
                  type="button"
                  className="sbx-m2b-inline-btn mono"
                  style={{ fontSize: 11, color: 'var(--text-secondary)' }}
                  onClick={() => onJumpToScans?.({ tab: 'findings', scanner })}
                >
                  {scanner} {formatCompactCount(cnt)}
                </button>
              ))}
              <button
                type="button"
                className="sbx-link-btn"
                style={{ fontSize: 11 }}
                onClick={() => onJumpToScans?.({ tab: 'runs' })}
              >
                Scan runs
              </button>
            </div>
          </div>

          {scanRecentRuns.length > 0 ? (
            <div className="sbx-table-wrap sbx-table-scroll-sm">
              <table className="sbx-table sbx-table-compact sbx-m2b-scans-table" style={{ minWidth: 460 }}>
                <colgroup>
                  <col />
                  <col style={{ width: 116 }} />
                  <col style={{ width: 104 }} />
                  <col style={{ width: 80 }} />
                </colgroup>
                <thead>
                  <tr>
                    <th>Repo</th>
                    <th>Scanner</th>
                    <th>Findings</th>
                    <th>Gate</th>
                  </tr>
                </thead>
                <tbody>
                  {scanRecentRuns.map((run) => {
                    const repoLabel = run.repo || run.target || 'scan';
                    return (
                      <tr key={run.id}>
                        <td
                          className="mono"
                          style={{
                            fontSize: 12,
                            maxWidth: 190,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                        >
                          <button
                            type="button"
                            className="sbx-m2b-inline-btn"
                            style={{ maxWidth: '100%' }}
                            aria-label={`${repoLabel}${run.commit_sha ? ` ${run.commit_sha.slice(0, 7)}` : ''} (${run.scanner})`}
                            onClick={() =>
                              onJumpToScans?.({ tab: 'runs', scanner: run.scanner })
                            }
                          >
                            <span
                              style={{
                                minWidth: 0,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {repoLabel}
                            </span>
                            {run.commit_sha && (
                              <>
                                {' '}
                                <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                                  {run.commit_sha.slice(0, 7)}
                                </span>
                              </>
                            )}
                          </button>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="sbx-badge sbx-badge-low"
                            aria-label={`${run.scanner} scan run ${run.id}`}
                            onClick={() =>
                              onJumpToScans?.({ tab: 'findings', scanner: run.scanner })
                            }
                          >
                            {run.scanner}
                          </button>
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          <span>{formatCompactCount(run.total_findings)}</span>
                          {(run.new_findings > 0 || run.resolved_findings > 0) && (
                            <span style={{ color: 'var(--text-muted)', marginLeft: 5 }}>
                              {run.new_findings > 0 ? `+${run.new_findings}` : ''}
                              {run.new_findings > 0 && run.resolved_findings > 0 ? ' / ' : ''}
                              {run.resolved_findings > 0 ? `-${run.resolved_findings}` : ''}
                            </span>
                          )}
                        </td>
                        <td>
                          <button
                            type="button"
                            className={`sbx-badge ${
                              run.gate_failed ? 'sbx-badge-critical' : 'sbx-badge-ok'
                            }`}
                            aria-label={`${run.gate_failed ? 'FAILED' : 'PASS'} gate for ${repoLabel} (${run.scanner}, ${run.id})`}
                            onClick={() => onJumpToScans?.({ tab: 'runs', scanner: run.scanner })}
                          >
                            {run.gate_failed ? 'FAILED' : 'PASS'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState
              title={
                scannerEntries.length > 0
                  ? 'Open findings reconciled; no recent CI gate runs in window.'
                  : 'No CI scan reports ingested yet.'
              }
              actionLabel={scannerEntries.length > 0 ? 'Scan runs' : 'CI setup'}
              onAction={() => onJumpToScans?.({ tab: scannerEntries.length > 0 ? 'runs' : 'ci' })}
            />
          )}
        </div>
      )}
    </div>
  );
}
