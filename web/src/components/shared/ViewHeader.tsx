import React from 'react';
import { IconRefresh, SectionSpinner } from '@siembox/ui/react';

export interface ViewHeaderProps {
  title: string;
  meta?: React.ReactNode;
  loading?: boolean;
  refreshing?: boolean;
  refreshingLabel?: string;
  onRefresh?: () => void;
  refreshLabel?: string;
  actions?: React.ReactNode;
  children?: React.ReactNode;
  className?: string;
}

/**
 * Canonical console view header with semantic `<h1>`, compact metadata, and standardized Refresh action.
 */
export function ViewHeader({
  title,
  meta,
  loading = false,
  refreshing = false,
  refreshingLabel = 'Refreshing',
  onRefresh,
  refreshLabel = 'Refresh',
  actions,
  children,
  className,
}: ViewHeaderProps): React.JSX.Element {
  return (
    <header className={['sbx-view-header', className].filter(Boolean).join(' ')}>
      <div className="sbx-view-title-group">
        <h1 className="sbx-view-title">{title}</h1>
        {meta && <span className="sbx-view-meta">{meta}</span>}
        {refreshing && <SectionSpinner label={refreshingLabel} />}
      </div>
      {(actions || children || onRefresh) && (
        <div className="sbx-view-actions">
          {actions}
          {children}
          {onRefresh && (
            <button
              type="button"
              className="sbx-btn"
              onClick={onRefresh}
              disabled={loading || refreshing}
            >
              <IconRefresh size={12} /> {refreshLabel}
            </button>
          )}
        </div>
      )}
    </header>
  );
}
