import React from 'react';
import { Select } from '@siembox/ui/react';
import {
  TIME_RANGE_OPTIONS,
  useTimeRange,
  type TimeRangePreset,
} from './TimeRangeContext';

export interface TimeRangePickerProps {
  value?: TimeRangePreset;
  onChange?: (next: TimeRangePreset) => void;
  presets?: TimeRangePreset[];
  ariaLabel?: string;
  className?: string;
}

/**
 * Shared time window selector bound to `TimeRangeContext` unless controlled via props.
 */
export function TimeRangePicker({
  value,
  onChange,
  presets,
  ariaLabel = 'Time range',
  className,
}: TimeRangePickerProps): React.JSX.Element {
  const ctx = useTimeRange();
  const activeValue = value ?? ctx.range;
  const handleChange = onChange ?? ctx.setRange;

  const options = presets
    ? TIME_RANGE_OPTIONS.filter((o) => presets.includes(o.value))
    : TIME_RANGE_OPTIONS;

  return (
    <Select<TimeRangePreset>
      ariaLabel={ariaLabel}
      value={activeValue}
      onChange={handleChange}
      className={className}
      options={options.map((o) => ({ value: o.value, label: o.label }))}
    />
  );
}
