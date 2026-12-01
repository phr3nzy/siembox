import * as React from 'react';
import {
  createChange,
  createReorder,
  createRovingFocus,
  createSelection,
  createTypeahead,
  createVirtualizer,
  definePrimitive,
  dispatch,
  isTypeaheadKey,
  labelOf,
  type ChangeDetails,
  type ReorderDraft,
  type ReorderOrientation,
  type ReorderReason,
  type RovingOrientation,
  type VirtualAlign,
  type VirtualItem,
  type Virtualizer,
  type VirtualizerOptions,
} from '@ui-sdk/core';
import { createParts, usePrimitive } from '@ui-sdk/react/primitive';
import { mergeSlotClass } from './slotUtils';

export type {
  ChangeDetails,
  ReorderDraft,
  ReorderOrientation,
  ReorderReason,
  RovingOrientation,
  VirtualAlign,
  VirtualItem,
  Virtualizer,
  VirtualizerOptions,
};

// ---------------------------------------------------------------------------
// 1. useVirtualList & VirtualList (wrapping @ui-sdk/core createVirtualizer)
// ---------------------------------------------------------------------------

export interface UseVirtualListOptions {
  count: () => number;
  estimate: (index: number) => number;
  key?: (index: number) => string | number;
  overscan?: number;
  horizontal?: boolean;
  scrollMargin?: number;
  keep?: () => number[];
  onEnd?: () => void;
  endThreshold?: number;
  findable?: (index: number) => string | readonly string[];
  enableFindable?: boolean;
}

export interface UseVirtualListResult {
  virtualizer: Virtualizer;
  items: VirtualItem[];
  totalSize: number;
  scrollerRef: (el: HTMLElement | null) => void;
  measureRow: (index: number) => (el: HTMLElement | null) => void;
  findableRef: (index: number, part?: number) => (el: HTMLElement | null) => void;
  scrollToIndex: (
    index: number,
    options?: { align?: VirtualAlign; behavior?: ScrollBehavior },
  ) => void;
  refresh: () => void;
  reset: () => void;
}

export function useVirtualList(options: UseVirtualListOptions): UseVirtualListResult {
  const countRef = React.useRef(options.count);
  const estimateRef = React.useRef(options.estimate);
  const keyRef = React.useRef(options.key);
  const keepRef = React.useRef(options.keep);
  const onEndRef = React.useRef(options.onEnd);
  const findableFnRef = React.useRef(options.findable);

  countRef.current = options.count;
  estimateRef.current = options.estimate;
  keyRef.current = options.key;
  keepRef.current = options.keep;
  onEndRef.current = options.onEnd;
  findableFnRef.current = options.findable;

  const virtualizer = React.useMemo(
    () =>
      createVirtualizer({
        count: () => countRef.current(),
        estimate: (index) => estimateRef.current(index),
        key: (index) => String(keyRef.current ? keyRef.current(index) : index),
        overscan: options.overscan,
        horizontal: options.horizontal,
        scrollMargin: options.scrollMargin,
        keep: () => (keepRef.current ? keepRef.current() : []),
        onEnd: () => onEndRef.current?.(),
        endThreshold: options.endThreshold,
        findable: options.findable
          ? (index) => (findableFnRef.current ? findableFnRef.current(index) : '')
          : undefined,
      }),
    [options.overscan, options.horizontal, options.scrollMargin, options.endThreshold, Boolean(options.findable)],
  );

  const items = React.useSyncExternalStore(
    virtualizer.subscribe,
    virtualizer.items,
    virtualizer.items,
  );

  const disconnectRef = React.useRef<(() => void) | null>(null);
  const connectedElRef = React.useRef<HTMLElement | null>(null);
  const rowCleanupsRef = React.useRef<Map<number, () => void>>(new Map());
  const rowRefCallbacksRef = React.useRef<Map<number, (el: HTMLElement | null) => void>>(new Map());
  const findableCleanupsRef = React.useRef<Map<string, () => void>>(new Map());

  React.useEffect(() => {
    return () => {
      disconnectRef.current?.();
      disconnectRef.current = null;
      connectedElRef.current = null;
      for (const cleanup of rowCleanupsRef.current.values()) cleanup();
      rowCleanupsRef.current.clear();
      for (const cleanup of findableCleanupsRef.current.values()) cleanup();
      findableCleanupsRef.current.clear();
    };
  }, [virtualizer]);

  const scrollerRef = React.useCallback(
    (el: HTMLElement | null) => {
      if (el === connectedElRef.current) return;
      disconnectRef.current?.();
      disconnectRef.current = null;
      connectedElRef.current = el;
      if (el) {
        disconnectRef.current = virtualizer.connect(el, {
          findable: Boolean(options.enableFindable && options.findable),
        });
      }
    },
    [virtualizer, options.enableFindable, Boolean(options.findable)],
  );

  const measureRow = React.useCallback(
    (index: number) => {
      let cb = rowRefCallbacksRef.current.get(index);
      if (!cb) {
        cb = (el: HTMLElement | null) => {
          rowCleanupsRef.current.get(index)?.();
          if (el) {
            rowCleanupsRef.current.set(index, virtualizer.measure(index, el));
          } else {
            rowCleanupsRef.current.delete(index);
          }
        };
        rowRefCallbacksRef.current.set(index, cb);
      }
      return cb;
    },
    [virtualizer],
  );

  const findableRef = React.useCallback(
    (index: number, part = 0) =>
      (el: HTMLElement | null) => {
        const mapKey = `${index}:${part}`;
        findableCleanupsRef.current.get(mapKey)?.();
        if (el) {
          findableCleanupsRef.current.set(mapKey, virtualizer.findableText(index, el, part));
        } else {
          findableCleanupsRef.current.delete(mapKey);
        }
      },
    [virtualizer],
  );

  const scrollToIndex = React.useCallback(
    (index: number, scrollOptions?: { align?: VirtualAlign; behavior?: ScrollBehavior }) => {
      virtualizer.scrollToIndex(index, scrollOptions);
    },
    [virtualizer],
  );

  const refresh = React.useCallback(() => {
    virtualizer.refresh();
  }, [virtualizer]);

  const reset = React.useCallback(() => {
    virtualizer.reset();
  }, [virtualizer]);

  return {
    virtualizer,
    items,
    totalSize: virtualizer.size(),
    scrollerRef,
    measureRow,
    findableRef,
    scrollToIndex,
    refresh,
    reset,
  };
}

export interface VirtualListProps<T> extends Omit<React.HTMLAttributes<HTMLDivElement>, 'children'> {
  rows: readonly T[];
  estimateSize: number | ((index: number, row: T) => number);
  getRowKey?: (index: number, row: T) => string | number;
  overscan?: number;
  endThreshold?: number;
  onEndReached?: () => void;
  findable?: (index: number, row: T) => string | readonly string[];
  enableFindable?: boolean;
  height?: number | string;
  renderRow: (row: T, item: VirtualItem) => React.ReactNode;
}

export function VirtualList<T>({
  rows,
  estimateSize,
  getRowKey,
  overscan = 4,
  endThreshold,
  onEndReached,
  findable,
  enableFindable = false,
  height = 360,
  className,
  style,
  renderRow,
  ...props
}: VirtualListProps<T>): React.JSX.Element {
  const { items, totalSize, scrollerRef, measureRow } = useVirtualList({
    count: () => rows.length,
    estimate: (index) =>
      typeof estimateSize === 'function' ? estimateSize(index, rows[index]) : estimateSize,
    key: getRowKey ? (index) => getRowKey(index, rows[index]) : undefined,
    overscan,
    endThreshold,
    onEnd: onEndReached,
    findable: findable ? (index) => findable(index, rows[index]) : undefined,
    enableFindable,
  });

  return (
    <div
      {...props}
      ref={scrollerRef}
      data-slot="virtual-list"
      className={className ? `sbx-ui-virtual-list ${className}` : 'sbx-ui-virtual-list'}
      style={{ position: 'relative', overflowY: 'auto', height, ...style }}
    >
      <div
        data-slot="virtual-list-inner"
        style={{ position: 'relative', height: `${totalSize}px`, width: '100%' }}
      >
        {items.map((item) => {
          const row = rows[item.index];
          if (row === undefined) return null;
          return (
            <div
              key={item.key}
              ref={measureRow(item.index)}
              data-slot="virtual-list-item"
              data-index={item.index}
              style={{
                position: 'absolute',
                top: 0,
                left: 0,
                width: '100%',
                transform: `translateY(${item.start}px)`,
              }}
            >
              {renderRow(row, item)}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. useTypeahead (wrapping @ui-sdk/core createTypeahead)
// ---------------------------------------------------------------------------

export interface UseTypeaheadResult {
  search: (key: string, labels: string[], current: number) => number;
  reset: () => void;
  active: () => boolean;
  isTypeaheadKey: typeof isTypeaheadKey;
  labelOf: typeof labelOf;
  handleKeyDown: (
    event: KeyboardEvent | React.KeyboardEvent,
    labels: string[],
    current: number,
    onMatch: (index: number) => void,
  ) => number;
}

export function useTypeahead(timeout = 500): UseTypeaheadResult {
  const search = React.useMemo(() => createTypeahead(timeout), [timeout]);

  const handleKeyDown = React.useCallback(
    (
      event: KeyboardEvent | React.KeyboardEvent,
      labels: string[],
      current: number,
      onMatch: (index: number) => void,
    ): number => {
      const nativeEvent = 'nativeEvent' in event ? event.nativeEvent : event;
      if (!isTypeaheadKey(nativeEvent)) return -1;
      const idx = search(nativeEvent.key, labels, current);
      if (idx !== -1) {
        onMatch(idx);
      }
      return idx;
    },
    [search],
  );

  return {
    search,
    reset: search.reset,
    active: search.active,
    isTypeaheadKey,
    labelOf,
    handleKeyDown,
  };
}

// ---------------------------------------------------------------------------
// 3. Shared ref-merge helper for hook-bound parts
// ---------------------------------------------------------------------------

function assignUserRef<T>(ref: React.Ref<T> | undefined, value: T | null): void {
  if (!ref) return;
  if (typeof ref === 'function') {
    ref(value);
  } else {
    (ref as React.MutableRefObject<T | null>).current = value;
  }
}

// ---------------------------------------------------------------------------
// 4. useRovingFocus (backed by definePrimitive + @ui-sdk/react/primitive)
// ---------------------------------------------------------------------------

interface RovingGroupOptions {
  orientation?: RovingOrientation;
  loop?: boolean;
  remember?: boolean;
  defaultStop?: string | null;
  onItemsChange?: () => void;
}

interface RovingGroupState {
  stop: string | null;
}

interface RovingGroupItemProps {
  value: string;
  disabled?: boolean;
  preferred?: boolean;
}

const rovingGroupPrimitive = definePrimitive({
  name: 'roving-group',
  options: {
    orientation: 'string',
    loop: 'boolean',
    remember: 'boolean',
    defaultStop: 'string',
    onItemsChange: 'callback',
  },
  state: (options: RovingGroupOptions): RovingGroupState => ({
    stop: options.defaultStop ?? null,
  }),
  agent: {
    shown: () => false,
  },
  api: (context) => {
    const roving = createRovingFocus<RovingGroupState, RovingGroupItemProps>(context, {
      slot: 'item',
      key: 'stop',
      orientation: () => context.options().orientation ?? 'vertical',
      loop: () => context.options().loop ?? true,
      remember: context.options().remember ?? true,
      disabled: (item) => Boolean(item.props?.disabled),
      focusable: (item) => !item.props?.disabled,
      preferred: (item) => Boolean(item.props?.preferred),
      onItemsChange: () => context.options().onItemsChange?.(),
    });
    return {
      roving,
    };
  },
  slots: (slot) => ({
    root: slot({}),
    item: slot<RovingGroupItemProps>({
      props: {
        value: 'key',
        disabled: 'boolean',
        preferred: 'boolean',
      },
      attrs: (state, { key, props, api }) => ({
        tabindex: api.roving.tabIndex(state, { key, props }),
        'aria-disabled': props.disabled ? 'true' : undefined,
        'data-disabled': props.disabled ? '' : undefined,
      }),
      on: {
        keydown: (event, { el, api }) => {
          if (el) {
            api.roving.keydown(event, el);
          }
        },
      },
      bind: (el, part) => part.api.roving.bind(el, part),
    }),
  }),
});

export interface UseRovingFocusOptions {
  orientation?: RovingOrientation;
  loop?: boolean;
  remember?: boolean;
  defaultStop?: string | null;
  onItemsChange?: () => void;
}

export interface RovingItemOptions<T extends HTMLElement = HTMLElement> {
  disabled?: boolean;
  preferred?: boolean;
  props?: React.HTMLAttributes<T> & { ref?: React.Ref<T> };
}

export function useRovingFocus(options: UseRovingFocusOptions = {}) {
  const handle = usePrimitive(rovingGroupPrimitive, options);
  const state = React.useSyncExternalStore(
    handle.instance.subscribe,
    handle.instance.get,
    handle.instance.get,
  ) as RovingGroupState;

  const boundCleanupsRef = React.useRef<Map<string, { el: HTMLElement; unbind: () => void }>>(
    new Map(),
  );
  const refCallbacksRef = React.useRef<Map<string, (el: HTMLElement | null) => void>>(new Map());
  const userRefsRef = React.useRef<Map<string, React.Ref<HTMLElement> | undefined>>(new Map());
  const handleRef = React.useRef(handle);
  handleRef.current = handle;
  const itemOptionsRef = React.useRef<Map<string, { disabled?: boolean; preferred?: boolean } | undefined>>(
    new Map(),
  );

  React.useEffect(() => {
    return () => {
      for (const entry of boundCleanupsRef.current.values()) {
        entry.unbind();
      }
      boundCleanupsRef.current.clear();
    };
  }, [handle]);

  const tabIndexFor = React.useCallback(
    (key: string, itemOptions?: { disabled?: boolean; preferred?: boolean }): 0 | -1 => {
      const part = handle.instance.part('item', {
        value: key,
        disabled: itemOptions?.disabled,
        preferred: itemOptions?.preferred,
      });
      return handle.api.roving.tabIndex(state, part) === '0' ? 0 : -1;
    },
    [handle, state],
  );

  const getItemProps = React.useCallback(
    <T extends HTMLElement = HTMLElement>(key: string, itemOptions?: RovingItemOptions<T>) => {
      const isDisabled = Boolean(itemOptions?.disabled);
      const part = handle.instance.part('item', {
        value: key,
        disabled: isDisabled,
        preferred: itemOptions?.preferred,
      });
      itemOptionsRef.current.set(key, {
        disabled: isDisabled,
        preferred: itemOptions?.preferred,
      });
      userRefsRef.current.set(key, itemOptions?.props?.ref as React.Ref<HTMLElement> | undefined);

      let refCb = refCallbacksRef.current.get(key);
      if (!refCb) {
        refCb = (el: HTMLElement | null) => {
          const currentHandle = handleRef.current;
          const latestOptions = itemOptionsRef.current.get(key);
          const prev = boundCleanupsRef.current.get(key);
          if (prev && prev.el !== el) {
            prev.unbind();
            boundCleanupsRef.current.delete(key);
          }
          if (el && (!prev || prev.el !== el)) {
            const currentPart = currentHandle.instance.part('item', {
              value: key,
              disabled: latestOptions?.disabled,
              preferred: latestOptions?.preferred,
            });
            currentPart.el = el;
            const unbind = currentHandle.api.roving.bind(el, currentPart);
            boundCleanupsRef.current.set(key, {
              el,
              unbind: () => {
                unbind();
                if (currentPart.el === el) currentPart.el = undefined;
              },
            });
          }
          assignUserRef(userRefsRef.current.get(key), el);
        };
        refCallbacksRef.current.set(key, refCb);
      }

      const tabIndex = handle.api.roving.tabIndex(state, part) === '0' ? 0 : -1;
      const userOnKeyDown = itemOptions?.props?.onKeyDown;

      const { ref: _ignoredRef, onKeyDown: _ignoredKd, ...restUserProps } = itemOptions?.props ?? {};

      return {
        ...restUserProps,
        ref: refCb as React.RefCallback<T>,
        tabIndex,
        ...(isDisabled ? { 'aria-disabled': true as const, 'data-disabled': '' } : {}),
        onKeyDown: (event: React.KeyboardEvent<T>) => {
          userOnKeyDown?.(event);
          if (!event.defaultPrevented && event.currentTarget) {
            handle.api.roving.keydown(event.nativeEvent, event.currentTarget);
          }
        },
      };
    },
    [handle, state],
  );

  const focus = React.useCallback(
    (key?: string) => {
      handle.api.roving.focus(key);
    },
    [handle],
  );

  const remember = React.useCallback(
    (key: string) => {
      handle.api.roving.remember(key);
    },
    [handle],
  );

  return {
    activeKey: state.stop,
    tabIndexFor,
    getItemProps,
    focus,
    remember,
    items: () => handle.api.roving.items(),
    handle,
  };
}

// ---------------------------------------------------------------------------
// 5. useSelection (backed by definePrimitive + @ui-sdk/react/primitive)
// ---------------------------------------------------------------------------

export type SelectionChangeReason =
  | 'choose'
  | 'toggle'
  | 'extend'
  | 'toggle-all'
  | 'imperative';

interface SelectionPrimitiveOptions {
  value?: string[];
  defaultValue?: string[];
  onValueChange?: (value: string[], details: ChangeDetails<SelectionChangeReason>) => void;
  multiple?: boolean;
  getOrder: () => readonly string[];
  isSelectable?: (key: string) => boolean;
}

interface SelectionPrimitiveState {
  value: string[];
}

const selectionModelPrimitive = definePrimitive({
  name: 'selection-model',
  controlled: ['value'],
  options: {
    value: 'value',
    defaultValue: 'value',
    onValueChange: 'callback',
    multiple: 'boolean',
    getOrder: 'callback',
    isSelectable: 'callback',
  },
  state: (options: SelectionPrimitiveOptions): SelectionPrimitiveState => ({
    value: options.value ?? options.defaultValue ?? [],
  }),
  sync: (options) => (options.value !== undefined ? { value: options.value } : {}),
  agent: {
    shown: () => false,
  },
  api: (context) => {
    const change = createChange(context);
    const selection = createSelection<
      SelectionPrimitiveOptions,
      SelectionPrimitiveState,
      'value',
      SelectionChangeReason
    >(context, {
      key: 'value',
      set: (value, details) => change('value', value, details),
      order: () => context.options().getOrder(),
      multiple: () => Boolean(context.options().multiple),
      selectable: (key) => context.options().isSelectable?.(key) ?? true,
    });
    return {
      selection,
      setValue: (value: string[], reason: SelectionChangeReason = 'imperative') =>
        change('value', value, { reason }),
    };
  },
  slots: (slot) => ({
    root: slot({}),
  }),
});

export interface UseSelectionOptions {
  value?: string[];
  defaultValue?: string[];
  onValueChange?: (value: string[], details: ChangeDetails<SelectionChangeReason>) => void;
  order: readonly string[] | (() => readonly string[]);
  multiple?: boolean;
  selectable?: (key: string) => boolean;
}

export function useSelection(options: UseSelectionOptions) {
  const orderRef = React.useRef(options.order);
  const selectableRef = React.useRef(options.selectable);
  orderRef.current = options.order;
  selectableRef.current = options.selectable;

  const getOrder = React.useCallback(
    () => (typeof orderRef.current === 'function' ? orderRef.current() : orderRef.current),
    [],
  );
  const isSelectable = React.useCallback(
    (key: string) => selectableRef.current?.(key) ?? true,
    [],
  );

  const handle = usePrimitive(selectionModelPrimitive, {
    value: options.value,
    defaultValue: options.defaultValue,
    onValueChange: options.onValueChange,
    multiple: options.multiple,
    getOrder,
    isSelectable,
  });

  const state = React.useSyncExternalStore(
    handle.instance.subscribe,
    handle.instance.get,
    handle.instance.get,
  ) as SelectionPrimitiveState;

  return {
    selected: state.value,
    isSelected: (key: string) => handle.api.selection.isSelected(key),
    choose: (key: string, event?: Event) =>
      handle.api.selection.choose(key, { reason: 'choose', event }),
    toggle: (key: string, event?: Event) =>
      handle.api.selection.toggle(key, { reason: 'toggle', event }),
    extend: (key: string, opts?: { from?: string | null; additive?: boolean; event?: Event }) =>
      handle.api.selection.extend(key, {
        reason: 'extend',
        from: opts?.from,
        additive: opts?.additive,
        event: opts?.event,
      }),
    toggleAll: (event?: Event) =>
      handle.api.selection.toggleAll({ reason: 'toggle-all', event }),
    anchor: () => handle.api.selection.anchor(),
    setAnchor: (key: string | null) => handle.api.selection.setAnchor(key),
    setSelected: (value: string[]) => handle.api.setValue(value, 'imperative'),
    handle,
  };
}

// ---------------------------------------------------------------------------
// 6. useReorder (backed by definePrimitive + @ui-sdk/react/primitive)
// ---------------------------------------------------------------------------

interface ReorderPrimitiveOptions {
  value?: string[];
  defaultValue?: string[];
  onValueChange?: (value: string[], details: ChangeDetails<ReorderReason | 'imperative'>) => void;
  orientation?: ReorderOrientation;
  preview?: boolean;
  getGroup?: (key: string) => string[];
  isDisabled?: (key: string) => boolean;
  getLabel?: (key: string) => string | undefined;
}

interface ReorderPrimitiveState {
  value: string[];
  draft: ReorderDraft | null;
}

interface ReorderItemSlotProps {
  value: string;
  disabled?: boolean;
}

const reorderListPrimitive = definePrimitive({
  name: 'reorder-list',
  controlled: ['value'],
  options: {
    value: 'value',
    defaultValue: 'value',
    onValueChange: 'callback',
    orientation: 'string',
    preview: 'boolean',
    getGroup: 'callback',
    isDisabled: 'callback',
    getLabel: 'callback',
  },
  state: (options: ReorderPrimitiveOptions): ReorderPrimitiveState => ({
    value: options.value ?? options.defaultValue ?? [],
    draft: null,
  }),
  sync: (options) => (options.value !== undefined ? { value: options.value } : {}),
  agent: {
    shown: () => false,
  },
  api: (context) => {
    const change = createChange(context);
    const reorder = createReorder<ReorderPrimitiveState, ReorderItemSlotProps>(context, {
      slot: 'item',
      key: 'value',
      draft: 'draft',
      set: (value, details) => change('value', value, details),
      orientation: () => context.options().orientation ?? 'vertical',
      preview: context.options().preview,
      group: (key) => context.options().getGroup?.(key) ?? [key],
      disabled: (item) =>
        Boolean(item.props?.disabled) || Boolean(context.options().isDisabled?.(item.key)),
      label: (key) => context.options().getLabel?.(key),
    });
    return {
      reorder,
    };
  },
  slots: (slot) => ({
    root: slot({}),
    item: slot<ReorderItemSlotProps>({
      props: {
        value: 'key',
        disabled: 'boolean',
      },
      attrs: (state, { key, props, api }) => ({
        'data-dragging': api.reorder.dragging(state, key) ? '' : undefined,
        'data-moving': api.reorder.moving(state, key) ? '' : undefined,
        'data-disabled': props.disabled ? '' : undefined,
      }),
      on: {
        keydown: (event, { key, api }) => api.reorder.keydown(event, key),
        pointerdown: (event, { key, props, api }) => {
          if (!props.disabled) {
            api.reorder.pointerdown(event, key);
          }
        },
      },
      bind: (el, part) => part.api.reorder.bind(el, part),
    }),
  }),
});

export interface UseReorderOptions {
  value?: string[];
  defaultValue?: string[];
  onValueChange?: (value: string[], details: ChangeDetails<ReorderReason | 'imperative'>) => void;
  orientation?: ReorderOrientation;
  preview?: boolean;
  group?: (key: string) => string[];
  disabled?: (key: string) => boolean;
  label?: (key: string) => string | undefined;
}

export function useReorder(options: UseReorderOptions = {}) {
  const groupRef = React.useRef(options.group);
  const disabledRef = React.useRef(options.disabled);
  const labelRef = React.useRef(options.label);
  groupRef.current = options.group;
  disabledRef.current = options.disabled;
  labelRef.current = options.label;

  const getGroup = React.useCallback(
    (key: string) => groupRef.current?.(key) ?? [key],
    [],
  );
  const isDisabled = React.useCallback(
    (key: string) => disabledRef.current?.(key) ?? false,
    [],
  );
  const getLabel = React.useCallback(
    (key: string) => labelRef.current?.(key),
    [],
  );

  const handle = usePrimitive(reorderListPrimitive, {
    value: options.value,
    defaultValue: options.defaultValue,
    onValueChange: options.onValueChange,
    orientation: options.orientation,
    preview: options.preview,
    getGroup,
    isDisabled,
    getLabel,
  });

  const state = React.useSyncExternalStore(
    handle.instance.subscribe,
    handle.instance.get,
    handle.instance.get,
  ) as ReorderPrimitiveState;

  const boundCleanupsRef = React.useRef<Map<string, { el: HTMLElement; unbind: () => void }>>(
    new Map(),
  );
  const refCallbacksRef = React.useRef<Map<string, (el: HTMLElement | null) => void>>(new Map());
  const userRefsRef = React.useRef<Map<string, React.Ref<HTMLElement> | undefined>>(new Map());
  const handleRef = React.useRef(handle);
  handleRef.current = handle;
  const itemOptionsRef = React.useRef<Map<string, { disabled?: boolean } | undefined>>(new Map());

  React.useEffect(() => {
    return () => {
      for (const entry of boundCleanupsRef.current.values()) {
        entry.unbind();
      }
      boundCleanupsRef.current.clear();
    };
  }, [handle]);

  const getItemProps = React.useCallback(
    <T extends HTMLElement = HTMLElement>(
      key: string,
      itemOptions?: { disabled?: boolean; props?: React.HTMLAttributes<T> & { ref?: React.Ref<T> } },
    ) => {
      handle.instance.part('item', {
        value: key,
        disabled: itemOptions?.disabled,
      });
      itemOptionsRef.current.set(key, { disabled: itemOptions?.disabled });
      userRefsRef.current.set(key, itemOptions?.props?.ref as React.Ref<HTMLElement> | undefined);

      let refCb = refCallbacksRef.current.get(key);
      if (!refCb) {
        refCb = (el: HTMLElement | null) => {
          const currentHandle = handleRef.current;
          const latestOptions = itemOptionsRef.current.get(key);
          const prev = boundCleanupsRef.current.get(key);
          if (prev && prev.el !== el) {
            prev.unbind();
            boundCleanupsRef.current.delete(key);
          }
          if (el && (!prev || prev.el !== el)) {
            const currentPart = currentHandle.instance.part('item', {
              value: key,
              disabled: latestOptions?.disabled,
            });
            currentPart.el = el;
            const unbind = currentHandle.api.reorder.bind(el, currentPart);
            boundCleanupsRef.current.set(key, {
              el,
              unbind: () => {
                unbind();
                if (currentPart.el === el) currentPart.el = undefined;
              },
            });
          }
          assignUserRef(userRefsRef.current.get(key), el);
        };
        refCallbacksRef.current.set(key, refCb);
      }

      const isDragging = handle.api.reorder.dragging(state, key);
      const isMoving = handle.api.reorder.moving(state, key);
      const {
        ref: _ignoredRef,
        onKeyDown: userOnKeyDown,
        onPointerDown: userOnPointerDown,
        ...restUserProps
      } = itemOptions?.props ?? {};

      return {
        ...restUserProps,
        ref: refCb as React.RefCallback<T>,
        'data-dragging': isDragging ? '' : undefined,
        'data-moving': isMoving ? '' : undefined,
        'data-disabled': itemOptions?.disabled ? '' : undefined,
        onKeyDown: (event: React.KeyboardEvent<T>) => {
          userOnKeyDown?.(event);
          if (!event.defaultPrevented) {
            handle.api.reorder.keydown(event.nativeEvent, key);
          }
        },
        onPointerDown: (event: React.PointerEvent<T>) => {
          userOnPointerDown?.(event);
          if (!event.defaultPrevented && !itemOptions?.disabled) {
            handle.api.reorder.pointerdown(event.nativeEvent, key);
          }
        },
      };
    },
    [handle, state],
  );

  return {
    order: handle.api.reorder.order(state),
    draft: state.draft,
    moving: (key: string) => handle.api.reorder.moving(state, key),
    dragging: (key: string) => handle.api.reorder.dragging(state, key),
    getItemProps,
    move: (key: string, index: number) => handle.api.reorder.move(key, index),
    grab: (key: string) => handle.api.reorder.grab(key),
    drop: () => handle.api.reorder.drop(),
    cancel: () => handle.api.reorder.cancel(),
    handle,
  };
}

// ---------------------------------------------------------------------------
// 7. Composable Dark-Themed DataGrid Primitive (definePrimitive + createParts)
// ---------------------------------------------------------------------------

export type DataGridSortDirection = 'none' | 'ascending' | 'descending';
export type DataGridChangeReason =
  | 'row-press'
  | 'checkbox-press'
  | 'select-all'
  | 'sort-press'
  | 'drag'
  | 'move-key'
  | 'imperative';

export interface DataGridOptions {
  value?: string[];
  defaultValue?: string[];
  onValueChange?: (value: string[], details: ChangeDetails<DataGridChangeReason>) => void;
  order?: string[];
  defaultOrder?: string[];
  onOrderChange?: (order: string[], details: ChangeDetails<ReorderReason | 'imperative'>) => void;
  sortKey?: string | null;
  defaultSortKey?: string | null;
  sortDir?: DataGridSortDirection;
  defaultSortDir?: DataGridSortDirection;
  onSortChange?: (
    sort: { key: string | null; direction: DataGridSortDirection },
    details: ChangeDetails<'sort-press' | 'imperative'>,
  ) => void;
  multiple?: boolean;
  reorderable?: boolean;
  orientation?: RovingOrientation;
}

export interface DataGridState {
  value: string[];
  order: string[];
  draft: ReorderDraft | null;
  stop: string | null;
  highlighted: string | null;
  sortKey: string | null;
  sortDir: DataGridSortDirection;
}

export interface DataGridColumnProps {
  value: string;
  sortable?: boolean;
}

export interface DataGridRowProps {
  value: string;
  disabled?: boolean;
  preferred?: boolean;
}

export interface DataGridCheckboxProps {
  value: string;
  disabled?: boolean;
}

export interface DataGridDragHandleProps {
  value: string;
  disabled?: boolean;
}

const dataGridPrimitive = definePrimitive({
  name: 'data-grid',
  controlled: ['value', 'order'],
  options: {
    value: 'value',
    defaultValue: 'value',
    onValueChange: 'callback',
    order: 'value',
    defaultOrder: 'value',
    onOrderChange: 'callback',
    sortKey: 'string',
    defaultSortKey: 'string',
    sortDir: 'string',
    defaultSortDir: 'string',
    onSortChange: 'callback',
    multiple: 'boolean',
    reorderable: 'boolean',
    orientation: 'string',
  },
  state: (options: DataGridOptions): DataGridState => ({
    value: options.value ?? options.defaultValue ?? [],
    order: options.order ?? options.defaultOrder ?? [],
    draft: null,
    stop: null,
    highlighted: null,
    sortKey: options.sortKey ?? options.defaultSortKey ?? null,
    sortDir: options.sortDir ?? options.defaultSortDir ?? 'none',
  }),
  sync: (options) => {
    const patch: Partial<DataGridState> = {};
    if (options.value !== undefined) patch.value = options.value;
    if (options.order !== undefined) patch.order = options.order;
    if (options.sortKey !== undefined) {
      patch.sortKey = options.sortKey;
    } else if (options.sortDir === 'none') {
      patch.sortKey = null;
    }
    if (options.sortDir !== undefined) patch.sortDir = options.sortDir;
    return patch;
  },
  agent: {
    actions: ['setValue', 'toggle', 'toggleAll', 'setOrder', 'setSort'],
  },
  api: (context) => {
    const change = createChange(context);
    const typeahead = createTypeahead();

    let wasControlledSortKey = context.options().sortKey !== undefined;
    let wasControlledSortDir = context.options().sortDir !== undefined;
    context.onOptions((next) => {
      const nextSortKeyControlled = next.sortKey !== undefined;
      const nextSortDirControlled = next.sortDir !== undefined;
      const patch: Partial<DataGridState> = {};
      if (wasControlledSortKey && !nextSortKeyControlled) {
        patch.sortKey = next.defaultSortKey ?? null;
      }
      if (wasControlledSortDir && !nextSortDirControlled) {
        patch.sortDir = next.defaultSortDir ?? 'none';
      }
      wasControlledSortKey = nextSortKeyControlled;
      wasControlledSortDir = nextSortDirControlled;
      if (Object.keys(patch).length > 0) {
        context.store.set(patch);
      }
    });

    const roving = createRovingFocus<DataGridState, DataGridRowProps>(context, {
      slot: 'row',
      key: 'stop',
      orientation: () => context.options().orientation ?? 'vertical',
      loop: () => true,
      remember: true,
      disabled: (item) => Boolean(item.props?.disabled),
      focusable: (item) => !item.props?.disabled,
      preferred: (item) => Boolean(item.props?.preferred),
    });

    const selection = createSelection<
      DataGridOptions,
      DataGridState,
      'value',
      DataGridChangeReason
    >(context, {
      key: 'value',
      set: (value, details) => change('value', value, details),
      order: () => {
        const stateOrder = context.store.get().order;
        if (stateOrder.length > 0) return stateOrder;
        return roving.items().map((item) => item.key);
      },
      multiple: () => Boolean(context.options().multiple),
      selectable: (key) => {
        const item = roving.items().find((entry) => entry.key === key);
        return !item?.props?.disabled;
      },
    });

    const reorder = createReorder<DataGridState, DataGridRowProps>(context, {
      slot: 'row',
      key: 'order',
      draft: 'draft',
      set: (order, details) => change('order', order, details),
      orientation: () => 'vertical',
      disabled: (item) => Boolean(item.props?.disabled) || !context.options().reorderable,
    });

    const setValue = (value: string[], reason: DataGridChangeReason = 'imperative') =>
      change('value', value, { reason });

    const toggle = (key: string) => {
      selection.toggle(key, { reason: 'imperative' });
      return true;
    };

    const toggleAll = () => {
      selection.toggleAll({ reason: 'select-all' });
      return true;
    };

    const setOrder = (order: string[]) =>
      change('order', order, { reason: 'imperative' });

    const setSort = (
      key: string | null | undefined,
      direction?: DataGridSortDirection,
      detailsOrReason:
        | 'sort-press'
        | 'imperative'
        | { reason?: 'sort-press' | 'imperative'; event?: Event } = 'imperative',
    ) => {
      const normalizedKey = key ?? null;
      const normalizedDir: DataGridSortDirection =
        normalizedKey === null ? 'none' : (direction ?? 'ascending');
      const finalKey = normalizedDir === 'none' ? null : normalizedKey;

      const reason =
        typeof detailsOrReason === 'string'
          ? detailsOrReason
          : (detailsOrReason?.reason ?? 'imperative');
      const event = typeof detailsOrReason === 'string' ? undefined : detailsOrReason?.event;

      const currentState = context.store.get();
      if (currentState.sortKey === finalKey && currentState.sortDir === normalizedDir) {
        return false;
      }

      const opts = context.options();
      const sortKeyControlled = opts.sortKey !== undefined;
      const sortDirControlled = opts.sortDir !== undefined;
      const hasLegacySortCallbacks =
        typeof (opts as Record<string, unknown>).onSortKeyChange === 'function' ||
        typeof (opts as Record<string, unknown>).onSortDirChange === 'function';

      if (hasLegacySortCallbacks) {
        const sortChanged = change('sortKey', finalKey, { reason, event } as never);
        const dirChanged = change('sortDir', normalizedDir, { reason, event } as never);
        if (sortChanged || dirChanged) {
          dispatch(
            context,
            'onSortChange',
            { key: finalKey, direction: normalizedDir },
            { reason, event },
          );
        }
        return sortChanged || dirChanged;
      }

      const canceled = dispatch(
        context,
        'onSortChange',
        { key: finalKey, direction: normalizedDir },
        { reason, event },
      );
      if (canceled) {
        return false;
      }

      const patch: Partial<DataGridState> = {};
      if (!sortKeyControlled) patch.sortKey = finalKey;
      if (!sortDirControlled) patch.sortDir = normalizedDir;
      if (Object.keys(patch).length > 0) {
        context.store.set(patch);
      }
      return true;
    };

    const cycleSort = (key: string, event?: Event) => {
      const current = context.store.get();
      const nextDir: DataGridSortDirection =
        current.sortKey !== key
          ? 'ascending'
          : current.sortDir === 'ascending'
            ? 'descending'
            : current.sortDir === 'descending'
              ? 'none'
              : 'ascending';
      const nextKey = nextDir === 'none' ? null : key;
      return setSort(nextKey, nextDir, { reason: 'sort-press', event });
    };

    return {
      roving,
      selection,
      reorder,
      typeahead,
      internal: {
        keyOf: (value: unknown) => (value == null ? '' : String(value)),
      },
      isMultiple: () => Boolean(context.options().multiple),
      setHighlighted: (key: string | null) => context.store.set({ highlighted: key }),
      setValue,
      toggle,
      toggleAll,
      setOrder,
      setSort,
      cycleSort,
    };
  },
  slots: (slot) => ({
    root: slot({
      role: 'grid',
      keys: ['ArrowUp', 'ArrowDown', 'Home', 'End', ' ', 'mod+a', 'typeahead'],
      attrs: (_state, { api }) => ({
        'aria-multiselectable': api.isMultiple() ? 'true' : undefined,
        'data-multiple': api.isMultiple() ? '' : undefined,
      }),
      on: {
        keydown: (event, { api }) => {
          if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'a') {
            if (api.isMultiple()) {
              event.preventDefault();
              api.selection.toggleAll({ reason: 'select-all', event });
            }
          }
        },
      },
    }),
    header: slot({
      role: 'rowgroup',
    }),
    'header-row': slot({
      role: 'row',
    }),
    column: slot<DataGridColumnProps>({
      role: 'columnheader',
      props: {
        value: 'key',
        sortable: 'boolean',
      },
      attrs: (state, { props }) => ({
        'aria-sort': props.sortable
          ? state.sortKey === props.value
            ? state.sortDir
            : 'none'
          : undefined,
        'data-sortable': props.sortable ? '' : undefined,
        'data-sorted':
          props.sortable && state.sortKey === props.value && state.sortDir !== 'none'
            ? state.sortDir
            : undefined,
      }),
      on: {
        click: (event, { props, api }) => {
          if (props.sortable) {
            api.cycleSort(props.value, event);
          }
        },
        keydown: (event, { el, props, api }) => {
          if (!props.sortable || event.defaultPrevented) return;
          if (el && event.target !== el) return;
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            api.cycleSort(props.value, event);
          }
        },
      },
    }),
    body: slot({
      role: 'rowgroup',
    }),
    row: slot<DataGridRowProps>({
      role: 'row',
      props: {
        value: 'key',
        disabled: 'boolean',
        preferred: 'boolean',
      },
      focus: 'roving',
      attrs: (state, { key, props, api }) => ({
        tabindex: api.roving.tabIndex(state, { key, props }),
        'aria-selected': api.selection.isSelected(key) ? 'true' : 'false',
        'aria-disabled': props.disabled ? 'true' : undefined,
        'data-selected': api.selection.isSelected(key) ? '' : undefined,
        'data-highlighted': state.highlighted === key ? '' : undefined,
        'data-dragging': api.reorder.dragging(state, key) ? '' : undefined,
        'data-moving': api.reorder.moving(state, key) ? '' : undefined,
        'data-disabled': props.disabled ? '' : undefined,
      }),
      on: {
        click: (event, { key, props, api }) => {
          if (props.disabled) return;
          if (event.shiftKey && api.isMultiple()) {
            api.selection.extend(key, { reason: 'row-press', event });
          } else if ((event.metaKey || event.ctrlKey) && api.isMultiple()) {
            api.selection.toggle(key, { reason: 'row-press', event });
          } else {
            api.selection.choose(key, { reason: 'row-press', event });
          }
        },
        keydown: (event, { el, key, props, api }) => {
          if (props.disabled) return;
          const targetEl = event.target as HTMLElement | null;
          if (targetEl && el && targetEl !== el && el.contains(targetEl)) {
            const interactive = targetEl.closest(
              'button, a[href], input, select, textarea, [role="button"], [role="checkbox"], [role="combobox"], [role="menuitem"], [role="switch"], [contenteditable="true"]',
            );
            if (interactive && interactive !== el && el.contains(interactive)) {
              return;
            }
          }
          if (api.reorder.keydown(event, key) || event.defaultPrevented) return;

          if (el) {
            const moved = api.roving.keydown(event, el);
            if (moved && moved.shift && api.isMultiple()) {
              api.selection.extend(moved.key, {
                from: moved.from,
                reason: 'row-press',
                event,
              });
              return;
            }
            if (moved) return;
          }

          if (event.key === ' ' && !api.typeahead.active()) {
            event.preventDefault();
            if (api.isMultiple()) {
              api.selection.toggle(key, { reason: 'row-press', event });
            } else {
              api.selection.choose(key, { reason: 'row-press', event });
            }
            return;
          }

          if (isTypeaheadKey(event)) {
            const items = api.roving.items();
            const labels = items.map((item) => labelOf(item.el));
            const current = items.findIndex((item) => item.key === key);
            const match = api.typeahead(event.key, labels, current);
            if (match !== -1 && items[match]) {
              api.roving.focus(items[match].key);
            }
          }
        },
        pointerenter: (_event, { key, api }) => {
          api.setHighlighted(key);
        },
        pointerleave: (_event, { key, store, api }) => {
          if (store.get().highlighted === key) {
            api.setHighlighted(null);
          }
        },
        focus: (_event, { key, api }) => {
          api.setHighlighted(key);
        },
        blur: (_event, { key, store, api }) => {
          if (store.get().highlighted === key) {
            api.setHighlighted(null);
          }
        },
      },
      bind: (el, part) => {
        const unbindRoving = part.api.roving.bind(el, part);
        const unbindReorder = part.api.reorder.bind(el, part);
        return () => {
          unbindReorder();
          unbindRoving();
        };
      },
    }),
    cell: slot({
      role: 'gridcell',
      focus: { none: 'DataGridRow owns roving focus for keyboard navigation.' },
    }),
    checkbox: slot<DataGridCheckboxProps>({
      role: 'checkbox',
      props: {
        value: 'key',
        disabled: 'boolean',
      },
      focus: 'native',
      press: ({ key, props, api }, event) => {
        if (props.disabled) return;
        api.selection.toggle(key, { reason: 'checkbox-press', event });
      },
      attrs: (_state, { key, props, api }) => {
        const checked = api.selection.isSelected(key);
        return {
          type: 'button',
          'aria-checked': checked ? 'true' : 'false',
          'data-checked': checked ? '' : undefined,
          disabled: props.disabled ? '' : undefined,
        };
      },
    }),
    'drag-handle': slot<DataGridDragHandleProps>({
      role: 'button',
      props: {
        value: 'key',
        disabled: 'boolean',
      },
      focus: 'native',
      press: ({ key, props, store, api }) => {
        if (props.disabled) return;
        if (api.reorder.moving(store.get(), key)) {
          api.reorder.drop();
        } else {
          api.reorder.grab(key);
        }
      },
      attrs: (state, { key, props, api }) => ({
        type: 'button',
        'aria-pressed': api.reorder.moving(state, key) ? 'true' : 'false',
        'data-dragging': api.reorder.dragging(state, key) ? '' : undefined,
        'data-moving': api.reorder.moving(state, key) ? '' : undefined,
        disabled: props.disabled ? '' : undefined,
      }),
      on: {
        pointerdown: (event, { key, props, api }) => {
          if (!props.disabled) {
            api.reorder.pointerdown(event, key);
          }
        },
      },
    }),
    empty: slot({
      role: 'status',
    }),
  }),
});

const parts = createParts(dataGridPrimitive, {
  root: 'div',
  header: 'div',
  'header-row': 'div',
  column: 'div',
  body: 'div',
  row: 'div',
  cell: 'div',
  checkbox: 'button',
  'drag-handle': 'button',
  empty: 'div',
});

const {
  Root: UiDataGrid,
  Header: UiDataGridHeader,
  HeaderRow: UiDataGridHeaderRow,
  Column: UiDataGridColumn,
  Body: UiDataGridBody,
  Row: UiDataGridRow,
  Cell: UiDataGridCell,
  Checkbox: UiDataGridCheckbox,
  DragHandle: UiDataGridDragHandle,
  Empty: UiDataGridEmpty,
} = parts;

export type DataGridProps = React.ComponentProps<typeof UiDataGrid>;
export type DataGridHeaderProps = React.ComponentProps<typeof UiDataGridHeader>;
export type DataGridHeaderRowProps = React.ComponentProps<typeof UiDataGridHeaderRow>;
export type DataGridColumnPartProps = React.ComponentProps<typeof UiDataGridColumn>;
export type DataGridBodyProps = React.ComponentProps<typeof UiDataGridBody>;
export type DataGridRowPartProps = React.ComponentProps<typeof UiDataGridRow>;
export type DataGridCellProps = React.ComponentProps<typeof UiDataGridCell>;
export type DataGridCheckboxPartProps = React.ComponentProps<typeof UiDataGridCheckbox>;
export type DataGridDragHandlePartProps = React.ComponentProps<typeof UiDataGridDragHandle>;
export type DataGridEmptyProps = React.ComponentProps<typeof UiDataGridEmpty>;

export function DataGrid({ className, ...props }: DataGridProps): React.ReactElement | null {
  return <UiDataGrid {...props} className={mergeSlotClass('sbx-ui-data-grid', className)} />;
}

export function DataGridHeader({
  className,
  ...props
}: DataGridHeaderProps): React.ReactElement | null {
  return (
    <UiDataGridHeader
      {...props}
      className={mergeSlotClass('sbx-ui-data-grid-header', className)}
    />
  );
}

export function DataGridHeaderRow({
  className,
  ...props
}: DataGridHeaderRowProps): React.ReactElement | null {
  return (
    <UiDataGridHeaderRow
      {...props}
      className={mergeSlotClass('sbx-ui-data-grid-header-row', className)}
    />
  );
}

function hasFocusableChildElement(node: unknown): boolean {
  if (typeof node === 'function' || node === null || node === undefined || typeof node === 'boolean') {
    return false;
  }
  let found = false;
  React.Children.forEach(node as React.ReactNode, (child) => {
    if (found || !React.isValidElement(child)) return;
    if (
      child.type === 'button' ||
      child.type === 'a' ||
      child.type === 'input' ||
      child.type === 'select' ||
      child.type === 'textarea'
    ) {
      found = true;
      return;
    }
    const childProps = child.props as {
      tabIndex?: number;
      role?: string;
      children?: React.ReactNode;
    };
    if (
      (childProps?.tabIndex !== undefined && childProps.tabIndex >= 0) ||
      childProps?.role === 'button' ||
      childProps?.role === 'checkbox'
    ) {
      found = true;
      return;
    }
    if (childProps?.children) {
      found = hasFocusableChildElement(childProps.children);
    }
  });
  return found;
}

export function DataGridColumn({
  className,
  tabIndex,
  children,
  ...props
}: DataGridColumnPartProps): React.ReactElement | null {
  const resolvedTabIndex =
    tabIndex !== undefined
      ? tabIndex
      : props.sortable && !hasFocusableChildElement(children)
        ? 0
        : undefined;
  return (
    <UiDataGridColumn
      {...props}
      tabIndex={resolvedTabIndex}
      className={mergeSlotClass('sbx-ui-data-grid-column', className)}
    >
      {children}
    </UiDataGridColumn>
  );
}

export function DataGridBody({
  className,
  ...props
}: DataGridBodyProps): React.ReactElement | null {
  return (
    <UiDataGridBody {...props} className={mergeSlotClass('sbx-ui-data-grid-body', className)} />
  );
}

export function DataGridRow({
  className,
  ...props
}: DataGridRowPartProps): React.ReactElement | null {
  return (
    <UiDataGridRow {...props} className={mergeSlotClass('sbx-ui-data-grid-row', className)} />
  );
}

export function DataGridCell({
  className,
  ...props
}: DataGridCellProps): React.ReactElement | null {
  return (
    <UiDataGridCell {...props} className={mergeSlotClass('sbx-ui-data-grid-cell', className)} />
  );
}

export function DataGridCheckbox({
  className,
  stopPropagation = true,
  onClick,
  onPointerDown,
  ...props
}: DataGridCheckboxPartProps & { stopPropagation?: boolean }): React.ReactElement | null {
  return (
    <UiDataGridCheckbox
      {...props}
      className={mergeSlotClass('sbx-ui-data-grid-checkbox', className)}
      onClick={(e) => {
        if (stopPropagation) e.stopPropagation();
        onClick?.(e);
      }}
      onPointerDown={(e) => {
        if (stopPropagation) e.stopPropagation();
        onPointerDown?.(e);
      }}
    />
  );
}

export function DataGridDragHandle({
  className,
  onClick,
  ...props
}: DataGridDragHandlePartProps): React.ReactElement | null {
  return (
    <UiDataGridDragHandle
      {...props}
      className={mergeSlotClass('sbx-ui-data-grid-drag-handle', className)}
      onClick={(e) => {
        e.stopPropagation();
        onClick?.(e);
      }}
    />
  );
}

export function DataGridEmpty({
  className,
  ...props
}: DataGridEmptyProps): React.ReactElement | null {
  return (
    <UiDataGridEmpty
      {...props}
      className={mergeSlotClass('sbx-ui-data-grid-empty', className)}
    />
  );
}
