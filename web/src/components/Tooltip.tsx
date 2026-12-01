import React from 'react';
import {
  Tooltip as UiTooltip,
  TooltipArrow,
  TooltipContent,
  TooltipShortcut,
  TooltipTrigger,
  createTooltipController,
  type TooltipProps as UiTooltipProps,
} from '@ui-sdk/react/tooltip';

let warmUntil = -Infinity;
const COLD_DELAY_MS = 400;
const WARM_WINDOW_MS = 500;

/**
 * Legacy warm-open helper preserved for backward compatibility.
 * `@ui-sdk/react/tooltip` handles warm-open grouping automatically across tooltips.
 */
export function getTooltipOpenDelay(now = performance.now()): number {
  return now < warmUntil ? 0 : COLD_DELAY_MS;
}

export function markTooltipClosed(now = performance.now()): void {
  warmUntil = now + WARM_WINDOW_MS;
}

export function resetTooltipWarmState(): void {
  warmUntil = -Infinity;
}

export interface TooltipProps {
  content: React.ReactNode;
  shortcut?: string;
  side?: 'top' | 'bottom' | 'left' | 'right';
  align?: 'center' | 'right' | 'left' | 'start' | 'end';
  delay?: number;
  closeDelay?: number;
  toggleable?: boolean;
  type?: 'label' | 'description';
  disabled?: boolean;
  children: React.ReactNode;
}

export function Tooltip({
  content,
  shortcut,
  side = 'top',
  align = 'center',
  delay = COLD_DELAY_MS,
  closeDelay = 0,
  toggleable,
  type,
  disabled,
  children,
}: TooltipProps) {
  const mappedAlign =
    align === 'left' ? 'start' : align === 'right' ? 'end' : align;
  const resolvedContainer = typeof document !== 'undefined' ? document.body : undefined;

  return (
    <UiTooltip
      delay={delay}
      closeDelay={closeDelay}
      toggleable={toggleable}
      type={type}
      disabled={disabled}
      shortcut={shortcut}
      container={resolvedContainer}
    >
      {React.isValidElement(children) ? (
        <TooltipTrigger render={children} />
      ) : (
        <TooltipTrigger>{children}</TooltipTrigger>
      )}
      <TooltipContent
        side={side}
        align={mappedAlign}
        sideOffset={7}
        collisionPadding={12}
        container={resolvedContainer}
        className="sbx-tooltip"
      >
        <TooltipArrow />
        <span>{content}</span>
        {shortcut && <TooltipShortcut shortcut={shortcut} className="sbx-kbd" />}
      </TooltipContent>
    </UiTooltip>
  );
}

export {
  TooltipArrow,
  TooltipContent,
  TooltipShortcut,
  TooltipTrigger,
  createTooltipController,
  type UiTooltipProps,
};
