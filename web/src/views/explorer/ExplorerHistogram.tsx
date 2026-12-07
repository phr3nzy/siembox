import { useRef, useState } from 'react';
import {
  ChartSkeleton,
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
  createPopoverController,
  useRovingFocus,
} from '@siembox/ui/react';
import { useContainerWidth } from '../../utils/useContainerWidth';
import { crossesUtcDay, formatHistogramTick, type HistogramBin } from './explorerUtils';

export interface ExplorerHistogramProps {
  isInitialLoading: boolean;
  loading: boolean;
  hasResult: boolean;
  histogram: {
    bins: HistogramBin[];
    minTs: number;
    maxTs: number;
    step: number;
    maxCount: number;
  };
  brushStartBin: number | null;
  brushEndBin: number | null;
  isDraggingBrush: boolean;
  onBrushStart: (binIdx: number) => void;
  onBrushDrag: (binIdx: number) => void;
  onBrushEnd: () => void;
  onResetBrush: () => void;
  onSetBrushRange: (start: number | null, end: number | null) => void;
  onFilterBinErrors: (bin: HistogramBin) => void;
  resolvedContainer?: Element | DocumentFragment;
}

export function ExplorerHistogram({
  isInitialLoading,
  loading,
  hasResult,
  histogram,
  brushStartBin,
  brushEndBin,
  isDraggingBrush,
  onBrushStart,
  onBrushDrag,
  onBrushEnd,
  onResetBrush,
  onSetBrushRange,
  onFilterBinErrors,
  resolvedContainer,
}: ExplorerHistogramProps) {
  const [hoverBinIdx, setHoverBinIdx] = useState<number | null>(null);
  const didDragBrushRef = useRef(false);
  const histWrapRef = useRef<HTMLDivElement>(null);
  const histWidth = useContainerWidth(histWrapRef, 720);
  const [histBinPopover] = useState(() => createPopoverController<HistogramBin>());
  const histRoving = useRovingFocus({ orientation: 'horizontal', loop: false });

  if (!isInitialLoading && histogram.bins.length === 0) {
    return null;
  }

  const includeDate = crossesUtcDay(histogram.minTs, histogram.maxTs);

  const zoomToBin = (bin: HistogramBin) => {
    onSetBrushRange(bin.idx, bin.idx);
    histBinPopover.close();
  };

  return (
    <>
      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={loading && hasResult ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <h2 className="sbx-panel-title">Event volume</h2>
            {hoverBinIdx !== null && histogram.bins[hoverBinIdx] && (
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                {formatHistogramTick(histogram.bins[hoverBinIdx].startTs, includeDate)}{' '}
                <strong>{histogram.bins[hoverBinIdx].total}</strong> events
                {histogram.bins[hoverBinIdx].errors > 0 && (
                  <span style={{ color: 'var(--sev-critical-text)' }}>
                    {' '}
                    ({histogram.bins[hoverBinIdx].errors} err)
                  </span>
                )}
              </span>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {brushStartBin !== null && brushEndBin !== null && (
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onResetBrush}>
                Reset time brush
              </button>
            )}
          </div>
        </div>

        <div
          ref={histWrapRef}
          className="sbx-panel-body"
          style={{ padding: '12px 16px' }}
          onPointerUp={onBrushEnd}
          onMouseLeave={() => setHoverBinIdx(null)}
        >
          {isInitialLoading ? (
            <ChartSkeleton height={98} variant="bars" />
          ) : (
            <div className="sbx-hist-stage">
              <svg
                viewBox={`0 0 ${histWidth} 98`}
                style={{ width: '100%', height: 98, display: 'block', userSelect: 'none' }}
                role="img"
                aria-label="Event volume histogram"
              >
                {histogram.bins.map((b) => {
                  const slotW = histWidth / histogram.bins.length;
                  const barW = Math.max(3, slotW - 4);
                  const x = b.idx * slotW + 2;
                  const totalH = Math.max(b.total > 0 ? 4 : 1, (b.total / histogram.maxCount) * 60);
                  const errH = b.total > 0 ? (b.errors / histogram.maxCount) * 60 : 0;
                  const inBrush =
                    brushStartBin !== null &&
                    brushEndBin !== null &&
                    b.idx >= Math.min(brushStartBin, brushEndBin) &&
                    b.idx <= Math.max(brushStartBin, brushEndBin);
                  const isHovered = hoverBinIdx === b.idx;

                  return (
                    <g key={b.idx}>
                      <rect
                        x={x}
                        y={14}
                        width={barW}
                        height={64}
                        fill={
                          inBrush
                            ? 'rgba(56, 189, 248, 0.16)'
                            : isHovered
                            ? 'rgba(255, 255, 255, 0.04)'
                            : 'transparent'
                        }
                      />
                      <rect
                        x={x}
                        y={78 - totalH}
                        width={barW}
                        height={totalH}
                        rx={2}
                        fill={isHovered ? 'var(--accent-cyan)' : 'rgba(56, 189, 248, 0.65)'}
                      />
                      {errH > 0 && (
                        <rect
                          x={x}
                          y={78 - errH}
                          width={barW}
                          height={errH}
                          rx={2}
                          fill="var(--sev-critical)"
                        />
                      )}
                    </g>
                  );
                })}
                <line x1={0} y1={79} x2={histWidth} y2={79} stroke="var(--border-hairline)" />
                <text
                  x={4}
                  y={10}
                  fill="var(--text-muted)"
                  fontSize={10}
                  fontFamily="var(--font-mono)"
                >
                  {histogram.maxCount}
                </text>
                <text
                  x={4}
                  y={93}
                  fill="var(--text-muted)"
                  fontSize={10}
                  fontFamily="var(--font-mono)"
                >
                  {formatHistogramTick(histogram.minTs, includeDate)}
                </text>
                <text
                  x={histWidth - 4}
                  y={93}
                  textAnchor="end"
                  fill="var(--text-muted)"
                  fontSize={10}
                  fontFamily="var(--font-mono)"
                >
                  {formatHistogramTick(histogram.maxTs, includeDate)}
                </text>
              </svg>

              <div
                className="sbx-hist-hit-grid"
                style={{
                  gridTemplateColumns: `repeat(${Math.max(1, histogram.bins.length)}, minmax(0, 1fr))`,
                }}
                role="group"
                aria-label="Histogram time bins"
              >
                {histogram.bins.map((b) => {
                  const binKey = `bin-${b.idx}`;
                  const tickLabel = formatHistogramTick(b.startTs, includeDate);
                  const binLabel = `Histogram bin ${b.idx + 1} (${tickLabel}): ${b.total} events, ${b.errors} errors`;
                  const itemProps = histRoving.getItemProps<HTMLButtonElement>(binKey, {
                    props: {
                      className: 'sbx-hist-bar-btn',
                      'aria-label': binLabel,
                      onPointerDown: () => {
                        didDragBrushRef.current = false;
                        onBrushStart(b.idx);
                      },
                      onPointerEnter: () => {
                        setHoverBinIdx(b.idx);
                        if (isDraggingBrush) {
                          didDragBrushRef.current = true;
                          onBrushDrag(b.idx);
                        }
                      },
                      onClick: (e) => {
                        if (!didDragBrushRef.current) {
                          void histBinPopover.open({ payload: b, anchor: e.currentTarget });
                        }
                      },
                      onKeyDown: (e) => {
                        if (e.shiftKey && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
                          e.preventDefault();
                          const delta = e.key === 'ArrowRight' ? 1 : -1;
                          const nextEnd = Math.min(
                            histogram.bins.length - 1,
                            Math.max(0, (brushEndBin ?? b.idx) + delta)
                          );
                          onSetBrushRange(brushStartBin ?? b.idx, nextEnd);
                          histRoving.focus(`bin-${nextEnd}`);
                        } else if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          zoomToBin(b);
                        } else if (e.key === 'Backspace') {
                          e.preventDefault();
                          onResetBrush();
                        }
                      },
                    },
                  });
                  return (
                    <HoverCard key={b.idx} delay={250} closeDelay={120} container={resolvedContainer}>
                      <HoverCardTrigger
                        aria-label={binLabel}
                        render={<button type="button" {...itemProps} />}
                      />
                      <HoverCardContent side="bottom" align="center" container={resolvedContainer}>
                        <HoverCardArrow />
                        <div className="sbx-ui-card-meta">
                          <div className="sbx-ui-card-title mono">
                            {formatHistogramTick(b.startTs, includeDate)} –{' '}
                            {formatHistogramTick(b.endTs, includeDate)}
                          </div>
                          <div className="sbx-ui-card-row">
                            <span>Total events</span>
                            <strong className="mono">{b.total}</strong>
                          </div>
                          <div className="sbx-ui-card-row">
                            <span>Errors / Warn / Info</span>
                            <span className="mono">
                              <span style={{ color: 'var(--sev-critical-text)' }}>{b.errors}</span>
                              {' / '}
                              <span style={{ color: 'var(--sev-high)' }}>{b.warns}</span>
                              {' / '}
                              <span>{b.infos}</span>
                            </span>
                          </div>
                          <div style={{ display: 'flex', gap: 6, marginTop: 4 }}>
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-xs sbx-btn-primary"
                              onClick={() => zoomToBin(b)}
                            >
                              Zoom to bin
                            </button>
                            {b.errors > 0 && (
                              <button
                                type="button"
                                className="sbx-btn sbx-btn-xs"
                                onClick={() => {
                                  zoomToBin(b);
                                  onFilterBinErrors(b);
                                }}
                              >
                                Errors only
                              </button>
                            )}
                          </div>
                        </div>
                      </HoverCardContent>
                    </HoverCard>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      <Popover controller={histBinPopover} container={resolvedContainer}>
        <PopoverContent<HistogramBin>
          side="bottom"
          align="center"
          container={resolvedContainer}
        >
          {(state) => {
            const b = state.payload;
            if (!b) return null;
            return (
              <>
                <PopoverArrow />
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle className="mono">
                    Window {formatHistogramTick(b.startTs, includeDate)} –{' '}
                    {formatHistogramTick(b.endTs, includeDate)}
                  </PopoverTitle>
                  <PopoverClose aria-label="Close bin details">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <PopoverDescription>
                  {b.total} total events · {b.errors} errors · {b.warns} warnings · {b.infos} info
                </PopoverDescription>
                <div className="sbx-topbar-popover-actions">
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs sbx-btn-primary"
                    onClick={() => zoomToBin(b)}
                  >
                    Zoom to bin
                  </button>
                  {b.errors > 0 && (
                    <button
                      type="button"
                      className="sbx-btn sbx-btn-xs"
                      onClick={() => {
                        zoomToBin(b);
                        onFilterBinErrors(b);
                      }}
                    >
                      Filter errors
                    </button>
                  )}
                </div>
              </>
            );
          }}
        </PopoverContent>
      </Popover>
    </>
  );
}
