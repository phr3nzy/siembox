import React from 'react';

export interface EmptyStateProps {
  title: string;
  detail?: string;
  actionLabel?: string;
  onAction?: () => void;
  className?: string;
}

/**
 * Plain 1-sentence empty state with optional detail line and single action CTA.
 */
export function EmptyState({
  title,
  detail,
  actionLabel,
  onAction,
  className,
}: EmptyStateProps): React.JSX.Element {
  return (
    <div className={['sbx-empty-state', className].filter(Boolean).join(' ')}>
      <p className="sbx-empty-state-title">{title}</p>
      {detail && <p className="sbx-empty-state-detail">{detail}</p>}
      {actionLabel && onAction && (
        <button type="button" className="sbx-btn sbx-btn-xs" onClick={onAction}>
          {actionLabel}
        </button>
      )}
    </div>
  );
}
