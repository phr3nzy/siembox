import type * as React from 'react';
import type { PartProps } from '@ui-sdk/react/primitive';
import {
  Menu as UiMenu,
  MenuCheckboxItem as UiMenuCheckboxItem,
  MenuContent as UiMenuContent,
  MenuContextTrigger as UiMenuContextTrigger,
  MenuGroup as UiMenuGroup,
  MenuGroupLabel as UiMenuGroupLabel,
  MenuItem as UiMenuItem,
  MenuItemIcon as UiMenuItemIcon,
  MenuItemIndicator as UiMenuItemIndicator,
  MenuItems,
  MenuRadioGroup as UiMenuRadioGroup,
  MenuRadioItem as UiMenuRadioItem,
  MenuSeparator as UiMenuSeparator,
  MenuShortcut as UiMenuShortcut,
  MenuSub as UiMenuSub,
  MenuSubContent as UiMenuSubContent,
  MenuSubTrigger as UiMenuSubTrigger,
  MenuTrigger as UiMenuTrigger,
  createMenuController,
  type MenuActionDetails,
  type MenuApi,
  type MenuCheckboxItemProps,
  type MenuCheckboxItemState,
  type MenuCheckedChangeDetails,
  type MenuCheckedChangeReason,
  type MenuContentProps,
  type MenuContentState,
  type MenuContextTriggerProps,
  type MenuContextTriggerState,
  type MenuController,
  type MenuData,
  type MenuDataItem,
  type MenuDismissReason,
  type MenuFinalFocus,
  type MenuItemIconProps,
  type MenuItemIconState,
  type MenuItemIndicatorProps,
  type MenuItemIndicatorState,
  type MenuItemProps,
  type MenuItemState,
  type MenuOpenChangeReason,
  type MenuOpenOptions,
  type MenuOptions,
  type MenuPayloadChangeReason,
  type MenuPrimitive,
  type MenuProps,
  type MenuRadioGroupProps,
  type MenuRadioGroupState,
  type MenuRadioItemProps,
  type MenuRadioItemState,
  type MenuSubProps,
  type MenuSubTriggerProps,
  type MenuTriggerProps,
  type MenuTriggerState,
  type MenuValueChangeDetails,
  type MenuValueChangeReason,
} from '@ui-sdk/react/menu';
import { mergeSlotClass, stopPopupEvent } from './slotUtils';

export type {
  MenuActionDetails,
  MenuApi,
  MenuCheckboxItemProps,
  MenuCheckboxItemState,
  MenuCheckedChangeDetails,
  MenuCheckedChangeReason,
  MenuContentProps,
  MenuContentState,
  MenuContextTriggerProps,
  MenuContextTriggerState,
  MenuController,
  MenuData,
  MenuDataItem,
  MenuDismissReason,
  MenuFinalFocus,
  MenuItemIconProps,
  MenuItemIconState,
  MenuItemIndicatorProps,
  MenuItemIndicatorState,
  MenuItemProps,
  MenuItemState,
  MenuOpenChangeReason,
  MenuOpenOptions,
  MenuOptions,
  MenuPayloadChangeReason,
  MenuPrimitive,
  MenuProps,
  MenuRadioGroupProps,
  MenuRadioGroupState,
  MenuRadioItemProps,
  MenuRadioItemState,
  MenuSubProps,
  MenuSubTriggerProps,
  MenuTriggerProps,
  MenuTriggerState,
  MenuValueChangeDetails,
  MenuValueChangeReason,
};

export { MenuItems, createMenuController };

type ClashingMenuAttr = 'value' | 'defaultValue' | 'onChange' | 'onSelect' | 'defaultChecked';

export function Menu(props: MenuProps): React.JSX.Element {
  return <UiMenu {...props} />;
}

export type SiemboxMenuTriggerProps = React.ComponentProps<typeof UiMenuTrigger> & {
  stopPropagation?: boolean;
};

export function MenuTrigger({
  className,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxMenuTriggerProps): React.JSX.Element {
  return (
    <UiMenuTrigger
      {...props}
      className={mergeSlotClass('sbx-ui-menu-trigger', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export type SiemboxMenuContextTriggerProps = React.ComponentProps<typeof UiMenuContextTrigger> & {
  stopPropagation?: boolean;
};

export function MenuContextTrigger({
  className,
  stopPropagation,
  onClick,
  onPointerDown,
  onContextMenu,
  ...props
}: SiemboxMenuContextTriggerProps): React.JSX.Element {
  return (
    <UiMenuContextTrigger
      {...props}
      className={mergeSlotClass('sbx-ui-menu-context-trigger', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
      onContextMenu={stopPopupEvent(stopPropagation, onContextMenu)}
    />
  );
}

export type SiemboxMenuContentProps<Payload = unknown> = PartProps<
  'div',
  MenuContentState<Payload>
> &
  MenuContentProps & {
    stopPropagation?: boolean;
  };

export function MenuContent<Payload = unknown>({
  className,
  sideOffset = 4,
  collisionPadding = 12,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxMenuContentProps<Payload>): React.JSX.Element | null {
  return (
    <UiMenuContent<Payload>
      {...props}
      sideOffset={sideOffset}
      collisionPadding={collisionPadding}
      className={mergeSlotClass<MenuContentState<Payload>>('sbx-ui-menu', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export type SiemboxMenuItemProps = React.ComponentProps<typeof UiMenuItem> & {
  stopPropagation?: boolean;
};

export function MenuItem({
  className,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxMenuItemProps): React.JSX.Element | null {
  return (
    <UiMenuItem
      {...props}
      className={mergeSlotClass('sbx-ui-menu-item', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export type SiemboxMenuCheckboxItemProps = React.ComponentProps<typeof UiMenuCheckboxItem> & {
  stopPropagation?: boolean;
};

export function MenuCheckboxItem({
  className,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxMenuCheckboxItemProps): React.JSX.Element {
  return (
    <UiMenuCheckboxItem
      {...props}
      className={mergeSlotClass('sbx-ui-menu-checkbox-item', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export type SiemboxMenuRadioGroupProps<T extends string = string> = Omit<
  PartProps<'div', MenuRadioGroupState>,
  ClashingMenuAttr
> &
  MenuRadioGroupProps<T>;

export function MenuRadioGroup<T extends string = string>({
  className,
  ...props
}: SiemboxMenuRadioGroupProps<T>): React.JSX.Element | null {
  return (
    <UiMenuRadioGroup<T>
      {...props}
      className={mergeSlotClass('sbx-ui-menu-radio-group', className)}
    />
  );
}

export type SiemboxMenuRadioItemProps = React.ComponentProps<typeof UiMenuRadioItem> & {
  stopPropagation?: boolean;
};

export function MenuRadioItem({
  className,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxMenuRadioItemProps): React.JSX.Element {
  return (
    <UiMenuRadioItem
      {...props}
      className={mergeSlotClass('sbx-ui-menu-radio-item', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export function MenuItemIndicator({
  className,
  ...props
}: React.ComponentProps<typeof UiMenuItemIndicator>): React.JSX.Element | null {
  return (
    <UiMenuItemIndicator
      {...props}
      className={mergeSlotClass('sbx-ui-menu-item-indicator', className)}
    />
  );
}

export function MenuItemIcon({
  className,
  ...props
}: React.ComponentProps<typeof UiMenuItemIcon>): React.JSX.Element | null {
  return (
    <UiMenuItemIcon {...props} className={mergeSlotClass('sbx-ui-menu-item-icon', className)} />
  );
}

export function MenuGroup({
  className,
  ...props
}: React.ComponentProps<typeof UiMenuGroup>): React.JSX.Element {
  return <UiMenuGroup {...props} className={mergeSlotClass('sbx-ui-menu-group', className)} />;
}

export function MenuGroupLabel({
  className,
  ...props
}: React.ComponentProps<typeof UiMenuGroupLabel>): React.JSX.Element | null {
  return (
    <UiMenuGroupLabel {...props} className={mergeSlotClass('sbx-ui-menu-group-label', className)} />
  );
}

export function MenuSeparator({
  className,
  ...props
}: React.ComponentProps<typeof UiMenuSeparator>): React.ReactElement | null {
  return (
    <UiMenuSeparator {...props} className={mergeSlotClass('sbx-ui-menu-separator', className)} />
  );
}

export function MenuShortcut({
  className,
  ...props
}: React.ComponentProps<typeof UiMenuShortcut>): React.ReactElement | null {
  return (
    <UiMenuShortcut {...props} className={mergeSlotClass('sbx-ui-menu-shortcut', className)} />
  );
}

export function MenuSub(props: MenuSubProps): React.JSX.Element {
  return <UiMenuSub {...props} />;
}

export type SiemboxMenuSubTriggerProps = React.ComponentProps<typeof UiMenuSubTrigger> & {
  stopPropagation?: boolean;
};

export function MenuSubTrigger({
  className,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxMenuSubTriggerProps): React.JSX.Element | null {
  return (
    <UiMenuSubTrigger
      {...props}
      className={mergeSlotClass('sbx-ui-menu-sub-trigger', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}

export function MenuSubContent<Payload = unknown>({
  className,
  sideOffset = 2,
  collisionPadding = 12,
  stopPropagation,
  onClick,
  onPointerDown,
  ...props
}: SiemboxMenuContentProps<Payload>): React.JSX.Element | null {
  return (
    <UiMenuSubContent<Payload>
      {...props}
      sideOffset={sideOffset}
      collisionPadding={collisionPadding}
      className={mergeSlotClass<MenuContentState<Payload>>('sbx-ui-menu', className)}
      onClick={stopPopupEvent(stopPropagation, onClick)}
      onPointerDown={stopPopupEvent(stopPropagation, onPointerDown)}
    />
  );
}
