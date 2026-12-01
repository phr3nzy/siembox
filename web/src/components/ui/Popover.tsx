import * as React from 'react';
import type { PartProps } from '@ui-sdk/react/primitive';
import {
  Popover as UiPopover,
  PopoverArrow as UiPopoverArrow,
  PopoverClose as UiPopoverClose,
  PopoverContent as UiPopoverContent,
  PopoverDescription as UiPopoverDescription,
  PopoverShortcut as UiPopoverShortcut,
  PopoverTitle as UiPopoverTitle,
  PopoverTrigger as UiPopoverTrigger,
  createPopoverController,
  type PopoverApi,
  type PopoverArrowState,
  type PopoverContentProps,
  type PopoverContentState,
  type PopoverController,
  type PopoverDismissReason,
  type PopoverFinalFocus,
  type PopoverInitialFocus,
  type PopoverOpenChangeReason,
  type PopoverOptions,
  type PopoverPayloadChangeReason,
  type PopoverPrimitive,
  type PopoverProps,
  type PopoverShortcutProps,
  type PopoverShortcutState,
  type PopoverTriggerProps,
  type PopoverTriggerState,
} from '@ui-sdk/react/popover';
import { mergeSlotClass, stopPopupEvent } from './slotUtils';

export type {
  PopoverApi,
  PopoverArrowState,
  PopoverContentProps,
  PopoverContentState,
  PopoverController,
  PopoverDismissReason,
  PopoverFinalFocus,
  PopoverInitialFocus,
  PopoverOpenChangeReason,
  PopoverOptions,
  PopoverPayloadChangeReason,
  PopoverPrimitive,
  PopoverProps,
  PopoverShortcutProps,
  PopoverShortcutState,
  PopoverTriggerProps,
  PopoverTriggerState,
};

export { createPopoverController };

export function Popover(props: PopoverProps): React.JSX.Element {
  return <UiPopover {...props} />;
}

export type SiemboxPopoverTriggerProps = React.ComponentProps<typeof UiPopoverTrigger> & {
  stopPropagation?: boolean;
};

export function PopoverTrigger({
  className,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxPopoverTriggerProps): React.JSX.Element {
  return (
    <UiPopoverTrigger
      {...props}
      className={mergeSlotClass('sbx-ui-popover-trigger', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export type SiemboxPopoverContentProps<Payload = unknown> = PartProps<
  'div',
  PopoverContentState<Payload>
> &
  PopoverContentProps & {
    stopPropagation?: boolean;
  };

function splitPopoverArrow(
  node: React.ReactNode,
  arrows: React.ReactNode[],
  rest: React.ReactNode[],
): void {
  React.Children.forEach(node, (child) => {
    if (child === null || child === undefined || typeof child === 'boolean') return;
    if (React.isValidElement(child)) {
      if (child.type === React.Fragment) {
        const fragProps = child.props as { children?: React.ReactNode };
        splitPopoverArrow(fragProps.children, arrows, rest);
        return;
      }
      if (child.type === PopoverArrow) {
        arrows.push(child);
        return;
      }
    }
    rest.push(child);
  });
}

function wrapPopoverChildren(node: React.ReactNode): React.ReactNode {
  const arrows: React.ReactNode[] = [];
  const rest: React.ReactNode[] = [];
  splitPopoverArrow(node, arrows, rest);
  return (
    <>
      {arrows}
      <div className="sbx-popover-inner">{rest}</div>
    </>
  );
}

export function PopoverContent<Payload = unknown>({
  className,
  sideOffset = 8,
  collisionPadding = 12,
  stopPropagation,
  onClick,
  onPointerDown,
  children,
  ...props
}: SiemboxPopoverContentProps<Payload>): React.JSX.Element | null {
  const wrappedChildren: SiemboxPopoverContentProps<Payload>['children'] =
    typeof children === 'function'
      ? (payload) => wrapPopoverChildren(children(payload))
      : wrapPopoverChildren(children);

  return (
    <UiPopoverContent<Payload>
      {...props}
      sideOffset={sideOffset}
      collisionPadding={collisionPadding}
      className={mergeSlotClass<PopoverContentState<Payload>>('sbx-ui-popover', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    >
      {wrappedChildren}
    </UiPopoverContent>
  );
}

export function PopoverArrow({
  className,
  ...props
}: React.ComponentProps<typeof UiPopoverArrow>): React.ReactElement | null {
  return <UiPopoverArrow {...props} className={mergeSlotClass('sbx-ui-popover-arrow', className)} />;
}

export function PopoverClose({
  className,
  ...props
}: React.ComponentProps<typeof UiPopoverClose>): React.ReactElement | null {
  return <UiPopoverClose {...props} className={mergeSlotClass('sbx-ui-popover-close', className)} />;
}

export function PopoverTitle({
  className,
  ...props
}: React.ComponentProps<typeof UiPopoverTitle>): React.ReactElement | null {
  return <UiPopoverTitle {...props} className={mergeSlotClass('sbx-ui-popover-title', className)} />;
}

export function PopoverDescription({
  className,
  ...props
}: React.ComponentProps<typeof UiPopoverDescription>): React.ReactElement | null {
  return (
    <UiPopoverDescription
      {...props}
      className={mergeSlotClass('sbx-ui-popover-description', className)}
    />
  );
}

export function PopoverShortcut({
  className,
  ...props
}: React.ComponentProps<typeof UiPopoverShortcut>): React.JSX.Element | null {
  return (
    <UiPopoverShortcut
      {...props}
      className={mergeSlotClass('sbx-ui-popover-shortcut', className)}
    />
  );
}
