import type * as React from 'react';
import type { PartProps } from '@ui-sdk/react/primitive';
import {
  HoverCard as UiHoverCard,
  HoverCardArrow as UiHoverCardArrow,
  HoverCardContent as UiHoverCardContent,
  HoverCardTrigger as UiHoverCardTrigger,
  createHoverCardController,
  type HoverCardApi,
  type HoverCardArrowState,
  type HoverCardContentProps,
  type HoverCardContentState,
  type HoverCardController,
  type HoverCardOpenChangeReason,
  type HoverCardOptions,
  type HoverCardPayloadChangeReason,
  type HoverCardPrimitive,
  type HoverCardProps,
  type HoverCardTriggerProps,
  type HoverCardTriggerState,
} from '@ui-sdk/react/hover-card';
import { mergeSlotClass, stopPopupEvent } from './slotUtils';

export type {
  HoverCardApi,
  HoverCardArrowState,
  HoverCardContentProps,
  HoverCardContentState,
  HoverCardController,
  HoverCardOpenChangeReason,
  HoverCardOptions,
  HoverCardPayloadChangeReason,
  HoverCardPrimitive,
  HoverCardProps,
  HoverCardTriggerProps,
  HoverCardTriggerState,
};

export { createHoverCardController };

export function HoverCard({
  delay = 350,
  closeDelay = 150,
  ...props
}: HoverCardProps): React.JSX.Element {
  return <UiHoverCard delay={delay} closeDelay={closeDelay} {...props} />;
}

export type SiemboxHoverCardTriggerProps = React.ComponentProps<typeof UiHoverCardTrigger> & {
  stopPropagation?: boolean;
};

/**
 * Use `render={<button type="button" />}` or `render={<span tabIndex={0} />}` when
 * attaching a HoverCard to a non-navigation KPI, metric badge, or table cell.
 */
export function HoverCardTrigger({
  className,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxHoverCardTriggerProps): React.JSX.Element {
  return (
    <UiHoverCardTrigger
      {...props}
      className={mergeSlotClass('sbx-ui-hover-card-trigger', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export type SiemboxHoverCardContentProps<Payload = unknown> = PartProps<
  'div',
  HoverCardContentState<Payload>
> &
  HoverCardContentProps & {
    stopPropagation?: boolean;
  };

export function HoverCardContent<Payload = unknown>({
  className,
  sideOffset = 6,
  collisionPadding = 12,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxHoverCardContentProps<Payload>): React.JSX.Element | null {
  return (
    <UiHoverCardContent<Payload>
      {...props}
      sideOffset={sideOffset}
      collisionPadding={collisionPadding}
      className={mergeSlotClass<HoverCardContentState<Payload>>('sbx-ui-hover-card', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export function HoverCardArrow({
  className,
  ...props
}: React.ComponentProps<typeof UiHoverCardArrow>): React.ReactElement | null {
  return (
    <UiHoverCardArrow {...props} className={mergeSlotClass('sbx-ui-hover-card-arrow', className)} />
  );
}
