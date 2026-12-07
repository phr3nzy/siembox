import type * as React from 'react';
import type { BaseSlotProps } from '@ui-sdk/core';
import type { PartProps } from '@ui-sdk/react/primitive';
import {
  Tabs as UiTabs,
  TabsIndicator as UiTabsIndicator,
  TabsList as UiTabsList,
  TabsPanel as UiTabsPanel,
  TabsTab as UiTabsTab,
  TabsTabIcon as UiTabsTabIcon,
  createTabsController,
  type TabsApi,
  type TabsChangeOptions,
  type TabsController,
  type TabsDirection,
  type TabsIndicatorProps,
  type TabsIndicatorState,
  type TabsListState,
  type TabsOptions,
  type TabsOrientation,
  type TabsPanelProps,
  type TabsPanelState,
  type TabsPrimitive,
  type TabsState,
  type TabsTabIconProps,
  type TabsTabIconState,
  type TabsTabProps,
  type TabsTabState,
  type TabsValueChangeReason,
} from '@ui-sdk/react/tabs';
import { mergeSlotClass } from './slotUtils';

export type {
  TabsApi,
  TabsChangeOptions,
  TabsController,
  TabsDirection,
  TabsIndicatorProps,
  TabsIndicatorState,
  TabsListState,
  TabsOptions,
  TabsOrientation,
  TabsPanelProps,
  TabsPanelState,
  TabsPrimitive,
  TabsState,
  TabsTabIconProps,
  TabsTabIconState,
  TabsTabProps,
  TabsTabState,
  TabsValueChangeReason,
};

export { createTabsController };

export type SiemboxTabsProps<T extends string = string> = TabsOptions<T> &
  BaseSlotProps &
  Omit<PartProps<'div', TabsState<T>>, keyof TabsOptions<T> | keyof BaseSlotProps>;

export function Tabs<T extends string = string>({
  className,
  ...props
}: SiemboxTabsProps<T>): React.ReactElement | null {
  return (
    <UiTabs<T>
      {...(props as React.ComponentProps<typeof UiTabs<T>>)}
      className={mergeSlotClass<TabsState<T>>('sbx-ui-tabs', className)}
    />
  );
}

type AccessibleNameProps =
  | { 'aria-label': string; 'aria-labelledby'?: string }
  | { 'aria-labelledby': string; 'aria-label'?: string };

export type SiemboxTabsListProps = Omit<
  React.ComponentProps<typeof UiTabsList>,
  'aria-label' | 'aria-labelledby'
> &
  AccessibleNameProps;

export function TabsList({
  className,
  ...props
}: SiemboxTabsListProps): React.ReactElement | null {
  return <UiTabsList {...props} className={mergeSlotClass('sbx-ui-tabs-list', className)} />;
}

export function TabsTab({
  className,
  ...props
}: React.ComponentProps<typeof UiTabsTab>): React.ReactElement | null {
  return <UiTabsTab {...props} className={mergeSlotClass('sbx-ui-tabs-tab', className)} />;
}

export function TabsTabIcon({
  className,
  ...props
}: React.ComponentProps<typeof UiTabsTabIcon>): React.ReactElement | null {
  return <UiTabsTabIcon {...props} className={mergeSlotClass('sbx-ui-tabs-tab-icon', className)} />;
}

export function TabsIndicator({
  className,
  ...props
}: React.ComponentProps<typeof UiTabsIndicator>): React.ReactElement | null {
  return (
    <UiTabsIndicator {...props} className={mergeSlotClass('sbx-ui-tabs-indicator', className)} />
  );
}

export function TabsPanel({
  className,
  ...props
}: React.ComponentProps<typeof UiTabsPanel>): React.ReactElement | null {
  return <UiTabsPanel {...props} className={mergeSlotClass('sbx-ui-tabs-panel', className)} />;
}
