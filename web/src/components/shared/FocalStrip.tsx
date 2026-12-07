import React from 'react';
import { SkeletonBar } from '@siembox/ui/react';

export type FocalTone = 'default' | 'critical' | 'high' | 'ok';

export interface FocalStripCell {
  id: string;
  label: React.ReactNode;
  value: React.ReactNode;
  sub?: React.ReactNode;
  onClick?: () => void;
  ariaLabel?: string;
  tone?: FocalTone;
  testId?: string;
}

export interface FocalStripProps {
  primary: FocalStripCell;
  cells: FocalStripCell[];
  loading?: boolean;
  refreshing?: boolean;
  className?: string;
  testId?: string;
}

const TONE_COLOR: Record<FocalTone, string | undefined> = {
  default: undefined,
  critical: 'var(--sev-critical-text)',
  high: 'var(--sev-high)',
  ok: 'var(--sev-ok)',
};

function renderCellValue(cell: FocalStripCell, isPrimary: boolean): React.ReactNode {
  const cls = `${isPrimary ? 'sbx-kpi-hero-value' : 'sbx-kpi-value'} tabular`;
  const color = cell.tone ? TONE_COLOR[cell.tone] : undefined;
  if (cell.onClick) {
    return (
      <button
        type="button"
        className={cls}
        data-testid={cell.testId}
        aria-label={cell.ariaLabel}
        onClick={cell.onClick}
        style={{
          background: 'transparent',
          border: 'none',
          padding: 0,
          textAlign: 'left',
          width: 'fit-content',
          cursor: 'pointer',
          color,
        }}
      >
        {cell.value}
      </button>
    );
  }
  return (
    <div className={cls} data-testid={cell.testId} style={color ? { color } : undefined}>
      {cell.value}
    </div>
  );
}

/**
 * Asymmetric focal posture strip with a primary actionable anchor and 1px-hairline tabular-nums cells.
 */
export function FocalStrip({
  primary,
  cells,
  loading = false,
  refreshing = false,
  className,
  testId,
}: FocalStripProps): React.JSX.Element {
  return (
    <div
      className={['sbx-focal-strip', 'sbx-section-dim', className].filter(Boolean).join(' ')}
      data-refreshing={refreshing ? 'true' : 'false'}
      data-testid={testId}
    >
      <div className="sbx-focal-primary">
        <div className="sbx-kpi-head">
          <span className="sbx-kpi-label">{primary.label}</span>
        </div>
        {loading ? (
          <>
            <SkeletonBar width={64} height={30} radius={6} />
            <SkeletonBar width={132} height={18} radius={4} />
          </>
        ) : (
          <>
            {renderCellValue(primary, true)}
            {primary.sub && <div className="sbx-kpi-sub">{primary.sub}</div>}
          </>
        )}
      </div>

      {cells.map((cell) => (
        <div key={cell.id} className="sbx-focal-cell">
          <div className="sbx-kpi-head">
            <span className="sbx-kpi-label">{cell.label}</span>
          </div>
          {loading ? (
            <>
              <SkeletonBar width={48} height={22} radius={6} />
              <SkeletonBar width={116} height={18} radius={4} />
            </>
          ) : (
            <>
              {renderCellValue(cell, false)}
              {cell.sub && <div className="sbx-kpi-sub">{cell.sub}</div>}
            </>
          )}
        </div>
      ))}
    </div>
  );
}
