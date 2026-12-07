import {
  ListSkeleton,
  ResizablePanel,
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
  SectionSpinner,
  useRovingFocus,
  useTypeahead,
} from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { TraceSummary } from '../../types';
import { formatDurationMs } from '../../utils/format';

interface TraceListPaneProps {
  traces: TraceSummary[] | null;
  tracesLoading: boolean;
  selectedTraceId: string | null;
  hasActiveFilters: boolean;
  onSelectTrace: (traceId: string, replace?: boolean) => void;
  onClearFilters: () => void;
  onConfigureOtlp: () => void;
}

export function TraceListPane({
  traces,
  tracesLoading,
  selectedTraceId,
  hasActiveFilters,
  onSelectTrace,
  onClearFilters,
  onConfigureOtlp,
}: TraceListPaneProps) {
  const traceListRoving = useRovingFocus({ orientation: 'vertical', loop: false });
  const traceListTypeahead = useTypeahead(500);

  return (
    <ResizablePanel
      defaultSize={28}
      minSize={20}
      className="sbx-panel sbx-split-pane sbx-section-dim"
      data-refreshing={tracesLoading && traces !== null ? 'true' : 'false'}
    >
      <div className="sbx-panel-header">
        <h2 className="sbx-panel-title">
          Recent Traces ({traces === null && tracesLoading ? '…' : traces?.length ?? 0})
        </h2>
        {tracesLoading && traces !== null && <SectionSpinner label="Loading" />}
      </div>
      <ScrollArea className="sbx-traces-scroll" type="auto">
        <ScrollAreaViewport
          role="region"
          aria-label="Recent traces"
          onKeyDown={(e) => {
            const list = traces ?? [];
            if (list.length === 0) return;
            const curIdx = list.findIndex((t) => t.trace_id === selectedTraceId);
            traceListTypeahead.handleKeyDown(
              e,
              list.map((t) => `${t.root_service} ${t.root_operation}`),
              curIdx,
              (matchIdx) => {
                const matched = list[matchIdx];
                if (matched) {
                  onSelectTrace(matched.trace_id, false);
                  traceListRoving.focus(matched.trace_id);
                }
              },
            );
          }}
        >
          <ScrollAreaContent>
            {traces === null && tracesLoading ? (
              <ListSkeleton rows={6} />
            ) : (traces ?? []).length === 0 ? (
              hasActiveFilters ? (
                <EmptyState
                  title="No traces match current filters"
                  detail="Adjust or clear your active service, duration, or status filters."
                  actionLabel="Clear filters"
                  onAction={onClearFilters}
                />
              ) : (
                <EmptyState
                  title="No traces ingested yet"
                  detail="Send OpenTelemetry traces to the collector OTLP endpoint to inspect distributed spans."
                  actionLabel="Configure OTLP"
                  onAction={onConfigureOtlp}
                />
              )
            ) : (
              traces!.map((tr, tIdx) => {
                const itemProps = traceListRoving.getItemProps<HTMLButtonElement>(tr.trace_id, {
                  props: {
                    className: `sbx-list-item ${
                      selectedTraceId === tr.trace_id ? 'active' : ''
                    }`,
                    onClick: () => onSelectTrace(tr.trace_id, false),
                    onKeyDown: (e) => {
                      if (e.key === 'ArrowDown' && tIdx + 1 < traces!.length) {
                        onSelectTrace(traces![tIdx + 1].trace_id, true);
                      } else if (e.key === 'ArrowUp' && tIdx > 0) {
                        onSelectTrace(traces![tIdx - 1].trace_id, true);
                      }
                    },
                  },
                });
                return (
                  <button key={tr.trace_id} type="button" {...itemProps}>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 6,
                        width: '100%',
                      }}
                    >
                      <span className="mono" style={{ fontWeight: 600, fontSize: 12 }}>
                        {tr.root_service}
                      </span>
                      <span
                        className="mono"
                        style={{ color: 'var(--accent-cyan)', fontSize: 11.5 }}
                      >
                        {formatDurationMs(tr.duration_ms)}
                      </span>
                    </div>
                    <div
                      className="mono"
                      style={{
                        fontSize: 11.5,
                        color: 'var(--text-secondary)',
                        margin: '2px 0 5px',
                      }}
                    >
                      {tr.root_operation}
                    </div>
                    <div
                      style={{
                        display: 'flex',
                        gap: 6,
                        alignItems: 'center',
                        flexWrap: 'wrap',
                      }}
                    >
                      <span className="sbx-badge sbx-badge-low">{tr.span_count} spans</span>
                      {tr.error_count > 0 && (
                        <span className="sbx-badge sbx-badge-critical">
                          {tr.error_count === 1 ? '1 error' : `${tr.error_count} errors`}
                        </span>
                      )}
                      <span
                        className="mono"
                        style={{ fontSize: 10.5, color: 'var(--text-muted)' }}
                      >
                        {tr.trace_id.slice(0, 10)}…
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </ScrollAreaContent>
        </ScrollAreaViewport>
        <ScrollAreaScrollbar orientation="vertical">
          <ScrollAreaThumb />
        </ScrollAreaScrollbar>
      </ScrollArea>
    </ResizablePanel>
  );
}
