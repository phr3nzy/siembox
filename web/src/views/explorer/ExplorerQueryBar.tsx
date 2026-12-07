import { Button } from '@ui-sdk/react/button';
import { IconPause, IconPlay, Select, SiqlEditor, SkeletonBar, Tooltip } from '@siembox/ui/react';
import type { QueryResult, SignalType } from '../../types';
import { formatNumber, formatPlatformShortcut } from '../../utils/format';
import { DEFAULT_SIQL_QUERY, SIQL_PRESETS } from './explorerUtils';

export interface ExplorerQueryBarProps {
  tailActive: boolean;
  tailConnected: boolean;
  tailSignal: SignalType;
  tailFilter: string;
  tailPaused: boolean;
  tailRowCount: number;
  query: string;
  loading: boolean;
  isInitialLoading: boolean;
  result: QueryResult | null;
  displayedCount: number;
  observedFields: string[];
  observedValues: Record<string, string[]>;
  onQueryChange: (next: string) => void;
  onRunQuery: (overrideQuery?: string) => void;
  onSelectPreset: (presetQuery: string) => void;
  onTailSignalChange: (sig: SignalType) => void;
  onTailFilterChange: (filter: string) => void;
  onToggleTailPause: () => void;
  onClearTail: () => void;
}

export function ExplorerQueryBar({
  tailActive,
  tailConnected,
  tailSignal,
  tailFilter,
  tailPaused,
  tailRowCount,
  query,
  loading,
  isInitialLoading,
  result,
  displayedCount,
  observedFields,
  observedValues,
  onQueryChange,
  onRunQuery,
  onSelectPreset,
  onTailSignalChange,
  onTailFilterChange,
  onToggleTailPause,
  onClearTail,
}: ExplorerQueryBarProps) {
  return (
    <div className="sbx-panel">
      <div className="sbx-panel-body" style={{ display: 'grid', gap: 8 }}>
        {!tailActive ? (
          <>
            {/* Row 1: SiQL Editor + Run */}
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <SiqlEditor
                ariaLabel="SiQL Query"
                mode="query"
                value={query}
                onChange={onQueryChange}
                onSubmit={() => onRunQuery()}
                observedFields={observedFields}
                observedValues={observedValues}
                placeholder={DEFAULT_SIQL_QUERY}
              />
              <Button
                type="button"
                className="sbx-btn sbx-btn-primary sbx-explorer-run-btn"
                aria-label={`Run Query (${formatPlatformShortcut('Mod+Enter')})`}
                onClick={() => onRunQuery()}
                disabled={loading}
              >
                <IconPlay size={13} /> {loading ? 'Running…' : 'Run'}
              </Button>
            </div>

            {/* Row 2: Compact Presets + Subtle Inline Metadata */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                flexWrap: 'wrap',
              }}
            >
              <div className="sbx-pill-row">
                {SIQL_PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    className={`sbx-chip ${query.trim() === p.query ? 'active' : ''}`}
                    onClick={() => onSelectPreset(p.query)}
                  >
                    {p.label}
                  </button>
                ))}
              </div>

              {isInitialLoading ? (
                <SkeletonBar width={110} height={12} />
              ) : result?.stats ? (
                <Tooltip
                  side="bottom"
                  align="right"
                  content={`${formatNumber(result.stats.rows_scanned, 0)} rows scanned (${formatNumber(result.stats.hot_rows_scanned, 0)} in memory) · ${result.stats.segments_evaluated} segments evaluated, ${result.stats.segments_pruned} pruned`}
                >
                  <span
                    className="mono"
                    tabIndex={0}
                    aria-label={`${result.stats.duration_ms.toFixed(1)} ms, ${displayedCount} rows — scan details`}
                    style={{ fontSize: 11, color: 'var(--text-muted)', cursor: 'default' }}
                  >
                    {result.stats.duration_ms.toFixed(1)} ms · {displayedCount} rows
                  </span>
                </Tooltip>
              ) : null}
            </div>
          </>
        ) : (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span className={`sbx-badge ${tailConnected ? 'sbx-badge-ok' : 'sbx-badge-medium'}`}>
              {tailConnected ? 'WS STREAMING' : 'CONNECTING / IDLE'}
            </span>
            <Select
              ariaLabel="Live Tail Signal"
              mono
              value={tailSignal}
              options={[
                { value: 'logs', label: 'logs' },
                { value: 'spans', label: 'spans' },
                { value: 'signals', label: 'signals' },
                { value: 'findings', label: 'findings' },
              ]}
              onChange={onTailSignalChange}
            />
            <SiqlEditor
              ariaLabel="Live Tail Filter"
              mode="filter"
              compact
              defaultSignal={tailSignal}
              observedFields={observedFields}
              observedValues={observedValues}
              placeholder='Optional pushdown filter, e.g. severity == "ERROR"'
              value={tailFilter}
              onChange={onTailFilterChange}
            />
            <button type="button" className="sbx-btn" onClick={onToggleTailPause}>
              {tailPaused ? <IconPlay size={12} /> : <IconPause size={12} />}
              {tailPaused ? 'Resume' : 'Pause'}
            </button>
            <button type="button" className="sbx-btn" onClick={onClearTail}>
              Clear ({tailRowCount})
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
