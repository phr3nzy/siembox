import type * as React from 'react';
import {
  Resizable as UiResizable,
  ResizableHandle as UiResizableHandle,
  ResizablePanel as UiResizablePanel,
  createResizableController,
  resizableStorageKey,
  type ResizableApi,
  type ResizableChangeOptions,
  type ResizableController,
  type ResizableHandleProps,
  type ResizableHandleState,
  type ResizableLayoutChangeDetails,
  type ResizableLayoutChangeReason,
  type ResizableLayoutCommitDetails,
  type ResizableOptions,
  type ResizablePanelProps,
  type ResizablePanelState,
  type ResizablePrimitive,
  type ResizableSize,
  type ResizableState,
  type ResizableStorage,
} from '@ui-sdk/react/resizable';
import { mergeSlotClass } from './slotUtils';

export type {
  ResizableApi,
  ResizableChangeOptions,
  ResizableController,
  ResizableHandleProps,
  ResizableHandleState,
  ResizableLayoutChangeDetails,
  ResizableLayoutChangeReason,
  ResizableLayoutCommitDetails,
  ResizableOptions,
  ResizablePanelProps,
  ResizablePanelState,
  ResizablePrimitive,
  ResizableSize,
  ResizableState,
  ResizableStorage,
};

export { createResizableController, resizableStorageKey };

export function Resizable({
  className,
  ...props
}: React.ComponentProps<typeof UiResizable>): React.ReactElement | null {
  return <UiResizable {...props} className={mergeSlotClass('sbx-ui-resizable', className)} />;
}

export function ResizablePanel({
  className,
  ...props
}: React.ComponentProps<typeof UiResizablePanel>): React.ReactElement | null {
  return (
    <UiResizablePanel {...props} className={mergeSlotClass('sbx-ui-resizable-panel', className)} />
  );
}

type AccessibleHandleNameProps =
  | { 'aria-label': string; 'aria-labelledby'?: string }
  | { 'aria-labelledby': string; 'aria-label'?: string };

export type SiemboxResizableHandleProps = Omit<
  React.ComponentProps<typeof UiResizableHandle>,
  'aria-label' | 'aria-labelledby'
> &
  AccessibleHandleNameProps;

export function ResizableHandle({
  className,
  ...props
}: SiemboxResizableHandleProps): React.ReactElement | null {
  return (
    <UiResizableHandle
      {...props}
      className={mergeSlotClass('sbx-ui-resizable-handle', className)}
    />
  );
}
