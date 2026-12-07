import { useMemo } from 'react';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  IconClose,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  SkeletonBar,
  useRovingFocus,
  useTypeahead,
} from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import { DEFAULT_SIQL_QUERY } from './explorerUtils';

export interface FacetGroup {
  field: string;
  totalCardinality: number;
  allValues: Array<{ val: string; count: number }>;
  values: Array<{ val: string; count: number }>;
}

export interface ExplorerFacetsProps {
  facets: FacetGroup[];
  facetSearch: string;
  onFacetSearchChange: (val: string) => void;
  displayedRowCount: number;
  isInitialLoading: boolean;
  loading: boolean;
  hasResult: boolean;
  timeWindow: string;
  query: string;
  onApplyFilter: (field: string, value: string, op: 'eq' | 'neq' | 'contains') => void;
  onResetToAllLogs: () => void;
  resolvedContainer?: Element | DocumentFragment;
}

export function ExplorerFacets({
  facets,
  facetSearch,
  onFacetSearchChange,
  displayedRowCount,
  isInitialLoading,
  loading,
  hasResult,
  timeWindow,
  query,
  onApplyFilter,
  onResetToAllLogs,
  resolvedContainer,
}: ExplorerFacetsProps) {
  const facetRoving = useRovingFocus({ orientation: 'vertical', loop: true });
  const facetTypeahead = useTypeahead(500);

  const flatFacetItems = useMemo(() => {
    const list: Array<{ key: string; field: string; val: string; label: string }> = [];
    for (const grp of facets) {
      for (const item of grp.values) {
        list.push({
          key: `${grp.field}::${item.val}`,
          field: grp.field,
          val: item.val,
          label: `${item.val} ${grp.field}`,
        });
      }
    }
    return list;
  }, [facets]);

  const canResetQuery = query.trim() !== DEFAULT_SIQL_QUERY || timeWindow !== 'all';

  return (
    <div
      className="sbx-panel sbx-facets-panel sbx-section-dim"
      data-refreshing={loading && hasResult ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <h2 className="sbx-panel-title">Field facets</h2>
      </div>
      <div
        className="sbx-panel-body sbx-facets-body"
        style={{ minHeight: 180 }}
        onKeyDown={(e) => {
          if ((e.target as HTMLElement)?.tagName === 'INPUT') return;
          const activeIdx = flatFacetItems.findIndex((item) => item.key === facetRoving.activeKey);
          facetTypeahead.handleKeyDown(
            e,
            flatFacetItems.map((i) => i.label),
            activeIdx,
            (matchIdx) => {
              const matched = flatFacetItems[matchIdx];
              if (matched) facetRoving.focus(matched.key);
            }
          );
        }}
      >
        <input
          type="search"
          aria-label="Filter facets"
          className="sbx-input sbx-input-compact mono"
          placeholder="Type or filter facets…"
          value={facetSearch}
          onChange={(e) => onFacetSearchChange(e.target.value)}
        />
        {isInitialLoading ? (
          Array.from({ length: 3 }, (_, gIdx) => (
            <div key={gIdx} style={{ display: 'grid', gap: 5 }}>
              <SkeletonBar width={74} height={11} />
              <SkeletonBar width="100%" height={24} radius={5} />
              <SkeletonBar width="100%" height={24} radius={5} />
            </div>
          ))
        ) : facets.length === 0 ? (
          <EmptyState
            title="No facetable fields in current result set."
            actionLabel={canResetQuery ? 'Reset query' : undefined}
            onAction={canResetQuery ? onResetToAllLogs : undefined}
          />
        ) : (
          facets.map((grp) => (
            <div key={grp.field} style={{ display: 'grid', gap: 4 }}>
              <div className="sbx-facet-group-head">
                <span
                  className="mono"
                  style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)' }}
                >
                  {grp.field}
                </span>
                <Popover container={resolvedContainer}>
                  <PopoverTrigger
                    aria-label={`${grp.totalCardinality} values — Inspect ${grp.field} cardinality`}
                    className="sbx-facet-group-trigger"
                  >
                    {grp.totalCardinality} values
                  </PopoverTrigger>
                  <PopoverContent
                    side="right"
                    align="start"
                    container={resolvedContainer}
                    style={{ width: 'min(300px, calc(100vw - 24px))' }}
                  >
                    <PopoverArrow />
                    <div className="sbx-topbar-popover-head">
                      <PopoverTitle className="mono">{grp.field}</PopoverTitle>
                      <PopoverClose aria-label={`Close ${grp.field} facet popover`}>
                        <IconClose size={11} />
                      </PopoverClose>
                    </div>
                    <PopoverDescription>
                      {grp.totalCardinality} unique values across {displayedRowCount} rows
                    </PopoverDescription>
                    <div className="sbx-col-manager-list">
                      {grp.allValues.slice(0, 12).map((item) => {
                        const pct =
                          displayedRowCount > 0
                            ? Math.round((item.count / displayedRowCount) * 100)
                            : 0;
                        return (
                          <div
                            key={item.val}
                            style={{
                              display: 'grid',
                              gap: 4,
                              padding: '5px 7px',
                              borderRadius: 'var(--radius-sm)',
                              background: 'var(--bg-canvas)',
                              border: '1px solid var(--border-hairline)',
                            }}
                          >
                            <div
                              className="mono"
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                gap: 6,
                                fontSize: 11,
                              }}
                            >
                              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                {item.val}
                              </span>
                              <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                                {item.count} ({pct}%)
                              </span>
                            </div>
                            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => onApplyFilter(grp.field, item.val, 'eq')}
                              >
                                = Include
                              </button>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => onApplyFilter(grp.field, item.val, 'neq')}
                              >
                                != Exclude
                              </button>
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => onApplyFilter(grp.field, item.val, 'contains')}
                              >
                                contains
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </PopoverContent>
                </Popover>
              </div>
              {grp.values.map((item) => {
                const itemKey = `${grp.field}::${item.val}`;
                const pct =
                  displayedRowCount > 0
                    ? ((item.count / displayedRowCount) * 100).toFixed(1)
                    : '0.0';
                const rovingProps = facetRoving.getItemProps<HTMLButtonElement>(itemKey, {
                  props: {
                    className: 'sbx-facet-btn',
                    onClick: () => onApplyFilter(grp.field, item.val, 'eq'),
                  },
                });
                return (
                  <HoverCard
                    key={item.val}
                    delay={400}
                    closeDelay={120}
                    container={resolvedContainer}
                  >
                    <HoverCardTrigger
                      render={
                        <button type="button" {...rovingProps}>
                          <span
                            className="mono"
                            style={{
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              minWidth: 0,
                              flex: 1,
                              textAlign: 'left',
                            }}
                          >
                            {item.val}
                          </span>
                          <span className="mono" style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                            {item.count}
                          </span>
                        </button>
                      }
                    />
                    <HoverCardContent side="right" align="start" container={resolvedContainer}>
                      <HoverCardArrow />
                      <div className="sbx-ui-card-meta">
                        <div className="sbx-ui-card-title mono">
                          {grp.field} = {item.val}
                        </div>
                        <div className="sbx-ui-card-row">
                          <span>Occurrences</span>
                          <span className="mono">
                            {item.count} ({pct}%)
                          </span>
                        </div>
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs sbx-btn-primary"
                            onClick={(e) => {
                              e.stopPropagation();
                              onApplyFilter(grp.field, item.val, 'eq');
                            }}
                          >
                            == Include
                          </button>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              onApplyFilter(grp.field, item.val, 'neq');
                            }}
                          >
                            != Exclude
                          </button>
                          <button
                            type="button"
                            className="sbx-btn sbx-btn-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              onApplyFilter(grp.field, item.val, 'contains');
                            }}
                          >
                            contains
                          </button>
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
                );
              })}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
