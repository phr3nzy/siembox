import React from 'react';
import { Select } from '@siembox/ui/react';

export interface FilterBarSelect {
  id: string;
  ariaLabel: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; label: string; hint?: string }>;
  mono?: boolean;
  minMenuWidth?: number;
}

export interface FilterBarProps {
  searchValue?: string;
  onSearchChange?: (value: string) => void;
  searchPlaceholder?: string;
  searchAriaLabel?: string;
  selects?: FilterBarSelect[];
  onReset?: () => void;
  hasActiveFilters?: boolean;
  resetLabel?: string;
  children?: React.ReactNode;
  className?: string;
}

/**
 * Consistent 32px-height filter bar with sentence-case selects, search input (`data-view-search="true"`),
 * and an optional Reset action.
 */
export function FilterBar({
  searchValue,
  onSearchChange,
  searchPlaceholder = 'Search…',
  searchAriaLabel = 'Search',
  selects = [],
  onReset,
  hasActiveFilters = false,
  resetLabel = 'Reset',
  children,
  className,
}: FilterBarProps): React.JSX.Element {
  return (
    <div className={['sbx-filter-bar', className].filter(Boolean).join(' ')}>
      {onSearchChange !== undefined && (
        <input
          type="search"
          data-view-search="true"
          aria-label={searchAriaLabel}
          placeholder={searchPlaceholder}
          className="sbx-input sbx-input-compact"
          value={searchValue ?? ''}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      )}
      {selects.map((sel) => (
        <Select
          key={sel.id}
          ariaLabel={sel.ariaLabel}
          value={sel.value}
          onChange={sel.onChange}
          options={sel.options}
          mono={sel.mono}
          minMenuWidth={sel.minMenuWidth}
        />
      ))}
      {children}
      {onReset && hasActiveFilters && (
        <button type="button" className="sbx-btn sbx-btn-xs" onClick={onReset}>
          {resetLabel}
        </button>
      )}
    </div>
  );
}
