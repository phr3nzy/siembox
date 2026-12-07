import { useMemo } from 'react';
import { TableSkeleton, useRovingFocus, useSelection } from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { AttackStory, CommandFocus, ToxicCombination } from '../../types';
import { escapeSiqlString, formatRelativeAge } from '../../utils/format';
import { driftBadgeProps, sevBadgeClass } from './postureUtils';

export interface PostureTablesProps {
  sitrepLoading: boolean;
  hasSitrep: boolean;
  stories: AttackStory[];
  toxicList: ToxicCombination[];
  focus?: CommandFocus;
  selectedStoryId: string | null;
  selectedAsset: string | null;
  onSelectStory: (storyId: string) => void;
  onSelectAsset: (assetKey: string) => void;
  onPivotExplorer: (query: string) => void;
}

export function PostureTables({
  sitrepLoading,
  hasSitrep,
  stories,
  toxicList,
  focus,
  selectedStoryId,
  selectedAsset,
  onSelectStory,
  onSelectAsset,
  onPivotExplorer,
}: PostureTablesProps) {
  const storyOrder = useMemo(() => stories.map((s) => s.id), [stories]);
  const storySelection = useSelection({
    order: storyOrder,
    multiple: true,
  });
  const storiesRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: selectedStoryId ?? stories[0]?.id ?? null,
  });
  const toxicRoving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: toxicList[0]?.service ?? null,
  });

  return (
    <div className="sbx-two-col sbx-two-col-dense">
      <div
        className={`sbx-panel ${focus === 'stories' ? 'sbx-panel-focused' : ''}`}
        data-testid="command-stories-panel"
      >
        <div className="sbx-panel-header">
          <h2 className="sbx-panel-title">Live Attack Stories</h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {storySelection.selected.length > 0 && (
              <>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs sbx-btn-primary"
                  onClick={() => {
                    const quoted = storySelection.selected
                      .map((id) => `"${escapeSiqlString(id)}"`)
                      .join(', ');
                    onPivotExplorer(`stories | where id in (${quoted})`);
                  }}
                >
                  Query {storySelection.selected.length} Selected
                </button>
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  onClick={() => storySelection.setSelected([])}
                >
                  Clear
                </button>
              </>
            )}
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onPivotExplorer('stories | sort by last_seen_ts desc | limit 100')}
            >
              Query SiQL
            </button>
          </div>
        </div>
        <div className="sbx-table-wrap sbx-table-scroll-sm">
          <table className="sbx-table sbx-table-compact sbx-command-table">
            <colgroup>
              <col style={{ width: 44 }} />
              <col style={{ width: 78 }} />
              <col />
              <col style={{ width: 118 }} />
              <col style={{ width: 58 }} />
              <col style={{ width: 64 }} />
            </colgroup>
            <thead>
              <tr>
                <th className="sbx-m2a-select-cell">
                  <input
                    type="checkbox"
                    className="sbx-checkbox"
                    aria-label="Select all attack stories"
                    checked={stories.length > 0 && storySelection.selected.length === stories.length}
                    onChange={() => storySelection.toggleAll()}
                  />
                </th>
                <th>Severity</th>
                <th>Story</th>
                <th>Actor</th>
                <th style={{ textAlign: 'right' }}>Signals</th>
                <th style={{ textAlign: 'right' }}>Age</th>
              </tr>
            </thead>
            <tbody>
              {!hasSitrep && sitrepLoading ? (
                <TableSkeleton columns={6} rows={4} />
              ) : stories.length === 0 ? (
                <tr>
                  <td colSpan={6}>
                    <EmptyState title="No active attack stories in this window." />
                  </td>
                </tr>
              ) : (
                stories.map((st, idx) => {
                  const isChecked = storySelection.isSelected(st.id);
                  const rowItemProps = storiesRoving.getItemProps<HTMLButtonElement>(st.id, {
                    preferred: selectedStoryId === st.id,
                    props: {
                      onClick: () => {
                        storiesRoving.remember(st.id);
                        onSelectStory(st.id);
                      },
                    },
                  });
                  return (
                    <tr
                      key={st.id}
                      className={selectedStoryId === st.id ? 'selected' : ''}
                      data-selected={isChecked ? 'true' : undefined}
                    >
                      <td className="sbx-m2a-select-cell">
                        <input
                          type="checkbox"
                          className="sbx-checkbox"
                          aria-label={`Select story ${st.title}`}
                          checked={isChecked}
                          onChange={(e) => {
                            e.stopPropagation();
                            storySelection.toggle(st.id);
                          }}
                        />
                      </td>
                      <td>
                        <span className={`sbx-badge ${sevBadgeClass(st.severity)}`}>
                          {st.severity.toUpperCase()}
                        </span>
                      </td>
                      <td className="sbx-cell-truncate">
                        <button
                          type="button"
                          className="sbx-link-btn sbx-cell-truncate-btn"
                          style={{ fontSize: 12 }}
                          {...rowItemProps}
                        >
                          {st.title}
                        </button>
                      </td>
                      <td className="mono sbx-cell-truncate" style={{ fontSize: 12 }}>
                        <button
                          type="button"
                          className="sbx-link-btn sbx-cell-truncate-btn"
                          style={{ width: '100%' }}
                          aria-label={`${st.primary_actor || st.affected_services[0] || st.title} (story ${idx + 1})`}
                          onClick={(e) => {
                            e.stopPropagation();
                            if (st.primary_actor) {
                              onPivotExplorer(`logs | search "${st.primary_actor}"`);
                            } else if (st.affected_services[0]) {
                              onSelectAsset(`service:${st.affected_services[0]}`);
                            }
                          }}
                        >
                          {st.primary_actor || (st.affected_services[0] ?? '—')}
                        </button>
                      </td>
                      <td className="mono tabular" style={{ textAlign: 'right' }}>
                        {st.signal_count}
                      </td>
                      <td
                        className="mono"
                        style={{ fontSize: 11, color: 'var(--text-muted)', textAlign: 'right' }}
                      >
                        {formatRelativeAge(st.last_seen_ts)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div
        className={`sbx-panel ${focus === 'toxic' ? 'sbx-panel-focused' : ''}`}
        data-testid="command-toxic-panel"
      >
        <div className="sbx-panel-header">
          <h2 className="sbx-panel-title">Toxic Combinations</h2>
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
            Code-to-runtime risk
          </span>
        </div>
        <div className="sbx-table-wrap sbx-table-scroll-sm">
          <table className="sbx-table sbx-table-compact sbx-command-table">
            <colgroup>
              <col style={{ width: 146 }} />
              <col style={{ width: 68 }} />
              <col style={{ width: 92 }} />
              <col />
            </colgroup>
            <thead>
              <tr>
                <th>Service</th>
                <th>Score</th>
                <th>Integrity</th>
                <th>Factors</th>
              </tr>
            </thead>
            <tbody>
              {!hasSitrep && sitrepLoading ? (
                <TableSkeleton columns={4} rows={4} />
              ) : toxicList.length === 0 ? (
                <tr>
                  <td colSpan={4}>
                    <EmptyState title="No services exceed the toxic risk threshold." />
                  </td>
                </tr>
              ) : (
                toxicList.map((tc) => {
                  const db = driftBadgeProps(tc.drift_status);
                  const factorsText = (tc.factors ?? [])
                    .slice(0, 3)
                    .map((f) => `${f.label} +${f.points}`)
                    .join(' · ');
                  const toxicRowProps = toxicRoving.getItemProps<HTMLButtonElement>(tc.service, {
                    preferred: selectedAsset === `service:${tc.service}`,
                    props: {
                      onClick: () => {
                        toxicRoving.remember(tc.service);
                        onSelectAsset(`service:${tc.service}`);
                      },
                    },
                  });
                  return (
                    <tr
                      key={tc.service}
                      className={selectedAsset === `service:${tc.service}` ? 'selected' : ''}
                    >
                      <td className="sbx-cell-truncate">
                        <button
                          type="button"
                          className="sbx-link-btn mono sbx-cell-truncate-btn"
                          aria-label={`${tc.service} — Toxic combination service`}
                          {...toxicRowProps}
                        >
                          {tc.service}
                        </button>
                      </td>
                      <td>
                        <span className={`sbx-badge ${sevBadgeClass(tc.severity)} tabular`}>
                          {tc.score}/100
                        </span>
                      </td>
                      <td>
                        {db ? (
                          <span className={`sbx-badge ${db.cls}`}>{db.label}</span>
                        ) : (
                          <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                            {tc.drift_status || 'unknown'}
                          </span>
                        )}
                      </td>
                      <td
                        className="sbx-cell-truncate"
                        style={{ fontSize: 12, color: 'var(--text-secondary)' }}
                        title={factorsText}
                      >
                        {factorsText || '—'}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
