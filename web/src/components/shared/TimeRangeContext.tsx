import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import type { CommandRange } from '../../types';

export type TimeRangePreset = '15m' | '1h' | '6h' | '24h' | '7d' | 'all';

export interface TimeRangeOption {
  value: TimeRangePreset;
  label: string;
  durationNs: number;
  commandRange: CommandRange;
}

export const TIME_RANGE_OPTIONS: readonly TimeRangeOption[] = [
  { value: '15m', label: 'Last 15m', durationNs: 15 * 60 * 1_000_000_000, commandRange: '1h' },
  { value: '1h', label: 'Last 1h', durationNs: 60 * 60 * 1_000_000_000, commandRange: '1h' },
  { value: '6h', label: 'Last 6h', durationNs: 6 * 60 * 60 * 1_000_000_000, commandRange: '24h' },
  { value: '24h', label: 'Last 24h', durationNs: 24 * 60 * 60 * 1_000_000_000, commandRange: '24h' },
  { value: '7d', label: 'Last 7d', durationNs: 7 * 24 * 60 * 60 * 1_000_000_000, commandRange: '7d' },
  { value: 'all', label: 'All time', durationNs: 0, commandRange: '7d' },
] as const;

export interface ResolvedTimeRange {
  start_ns: number;
  end_ns: number;
  commandRange: CommandRange;
}

/**
 * Converts a `TimeRangePreset` into nanosecond query bounds and the nearest `CommandRange`.
 */
export function resolveTimeRange(
  preset: TimeRangePreset,
  nowMs = Date.now(),
): ResolvedTimeRange {
  const option = TIME_RANGE_OPTIONS.find((o) => o.value === preset) ?? TIME_RANGE_OPTIONS[3];
  if (option.durationNs <= 0) {
    return {
      start_ns: 0,
      end_ns: 0,
      commandRange: option.commandRange,
    };
  }
  const endNs = Math.trunc(nowMs) * 1_000_000;
  return {
    start_ns: Math.max(0, endNs - option.durationNs),
    end_ns: endNs,
    commandRange: option.commandRange,
  };
}

export interface TimeRangeContextValue {
  range: TimeRangePreset;
  setRange: (next: TimeRangePreset) => void;
  getResolved: (nowMs?: number) => ResolvedTimeRange;
}

const DEFAULT_CONTEXT: TimeRangeContextValue = {
  range: '24h',
  setRange: () => undefined,
  getResolved: (nowMs) => resolveTimeRange('24h', nowMs),
};

const TimeRangeContext = createContext<TimeRangeContextValue>(DEFAULT_CONTEXT);

export interface TimeRangeProviderProps {
  initialRange?: TimeRangePreset;
  value?: TimeRangePreset;
  onRangeChange?: (next: TimeRangePreset) => void;
  children: React.ReactNode;
}

export function TimeRangeProvider({
  initialRange = '24h',
  value,
  onRangeChange,
  children,
}: TimeRangeProviderProps): React.JSX.Element {
  const [internalRange, setInternalRange] = useState<TimeRangePreset>(initialRange);
  const range = value ?? internalRange;

  const setRange = useCallback(
    (next: TimeRangePreset) => {
      if (value === undefined) {
        setInternalRange(next);
      }
      onRangeChange?.(next);
    },
    [onRangeChange, value],
  );

  const ctx = useMemo<TimeRangeContextValue>(
    () => ({
      range,
      setRange,
      getResolved: (nowMs) => resolveTimeRange(range, nowMs),
    }),
    [range, setRange],
  );

  return <TimeRangeContext.Provider value={ctx}>{children}</TimeRangeContext.Provider>;
}

export function useTimeRange(): TimeRangeContextValue {
  return useContext(TimeRangeContext);
}
