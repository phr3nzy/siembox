import type * as React from 'react';
import {
  ScrollArea as UiScrollArea,
  ScrollAreaContent as UiScrollAreaContent,
  ScrollAreaCorner as UiScrollAreaCorner,
  ScrollAreaScrollToEnd as UiScrollAreaScrollToEnd,
  ScrollAreaScrollbar as UiScrollAreaScrollbar,
  ScrollAreaThumb as UiScrollAreaThumb,
  ScrollAreaViewport as UiScrollAreaViewport,
  createScrollAreaController,
  type ScrollAreaController,
  type ScrollAreaOptions,
  type ScrollAreaPrimitive,
  type ScrollAreaScrollOptions,
  type ScrollAreaScrollToEndState,
  type ScrollAreaScrollbarProps,
  type ScrollAreaScrollbarState,
  type ScrollAreaState,
  type ScrollAreaThumbState,
  type ScrollAreaType,
} from '@ui-sdk/react/scroll-area';
import { mergeSlotClass } from './slotUtils';

export type {
  ScrollAreaController,
  ScrollAreaOptions,
  ScrollAreaPrimitive,
  ScrollAreaScrollOptions,
  ScrollAreaScrollToEndState,
  ScrollAreaScrollbarProps,
  ScrollAreaScrollbarState,
  ScrollAreaState,
  ScrollAreaThumbState,
  ScrollAreaType,
};

export { createScrollAreaController };

export function ScrollArea({
  className,
  type = 'hover',
  scrollHideDelay = 600,
  ...props
}: React.ComponentProps<typeof UiScrollArea>): React.ReactElement | null {
  return (
    <UiScrollArea
      type={type}
      scrollHideDelay={scrollHideDelay}
      {...props}
      className={mergeSlotClass('sbx-ui-scroll-area', className)}
    />
  );
}

export function ScrollAreaViewport({
  className,
  ...props
}: React.ComponentProps<typeof UiScrollAreaViewport>): React.ReactElement | null {
  return (
    <UiScrollAreaViewport
      {...props}
      className={mergeSlotClass('sbx-ui-scroll-area-viewport', className)}
    />
  );
}

export function ScrollAreaContent({
  className,
  ...props
}: React.ComponentProps<typeof UiScrollAreaContent>): React.ReactElement | null {
  return (
    <UiScrollAreaContent
      {...props}
      className={mergeSlotClass('sbx-ui-scroll-area-content', className)}
    />
  );
}

export function ScrollAreaScrollbar({
  className,
  ...props
}: React.ComponentProps<typeof UiScrollAreaScrollbar>): React.JSX.Element {
  return (
    <UiScrollAreaScrollbar
      {...props}
      className={mergeSlotClass('sbx-ui-scroll-area-scrollbar', className)}
    />
  );
}

export function ScrollAreaThumb({
  className,
  ...props
}: React.ComponentProps<typeof UiScrollAreaThumb>): React.JSX.Element | null {
  return (
    <UiScrollAreaThumb
      {...props}
      className={mergeSlotClass('sbx-ui-scroll-area-thumb', className)}
    />
  );
}

export function ScrollAreaCorner({
  className,
  ...props
}: React.ComponentProps<typeof UiScrollAreaCorner>): React.ReactElement | null {
  return (
    <UiScrollAreaCorner
      {...props}
      className={mergeSlotClass('sbx-ui-scroll-area-corner', className)}
    />
  );
}

export function ScrollAreaScrollToEnd({
  className,
  ...props
}: React.ComponentProps<typeof UiScrollAreaScrollToEnd>): React.ReactElement | null {
  return (
    <UiScrollAreaScrollToEnd
      {...props}
      className={mergeSlotClass('sbx-ui-scroll-area-scroll-to-end', className)}
    />
  );
}
