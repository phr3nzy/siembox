import * as React from 'react';

export type SlotClassName<S> = string | ((state: S) => string | undefined);

export function mergeSlotClass<S>(
  base: string,
  className?: SlotClassName<S>,
): SlotClassName<S> | undefined {
  if (!base) return className;
  if (typeof className === 'function') {
    return (state: S) => {
      const extra = className(state);
      return extra ? `${base} ${extra}` : base;
    };
  }
  return className ? `${base} ${className}` : base;
}

export function stopPopupEvent<E extends { stopPropagation: () => void }>(
  stop: boolean | undefined,
  handler?: (event: E) => void,
): ((event: E) => void) | undefined {
  if (!stop) return handler;
  return (event: E) => {
    event.stopPropagation();
    handler?.(event);
  };
}

/**
 * Separates arrow slot elements from popup body children so arrows stay positioned
 * outside the scrollable `.sbx-popover-inner` container.
 */
export function splitPopupArrow(
  node: React.ReactNode,
  arrowType: React.ElementType,
  arrows: React.ReactNode[],
  rest: React.ReactNode[],
): void {
  React.Children.forEach(node, (child) => {
    if (child === null || child === undefined || typeof child === 'boolean') return;
    if (React.isValidElement(child)) {
      if (child.type === React.Fragment) {
        const fragProps = child.props as { children?: React.ReactNode };
        splitPopupArrow(fragProps.children, arrowType, arrows, rest);
        return;
      }
      if (child.type === arrowType) {
        arrows.push(child);
        return;
      }
    }
    rest.push(child);
  });
}

export function wrapPopupChildren(
  node: React.ReactNode,
  arrowType: React.ElementType,
  innerClassName = 'sbx-popover-inner',
): React.ReactNode {
  const arrows: React.ReactNode[] = [];
  const rest: React.ReactNode[] = [];
  splitPopupArrow(node, arrowType, arrows, rest);
  return React.createElement(
    React.Fragment,
    null,
    ...arrows,
    React.createElement('div', { className: innerClassName }, ...rest),
  );
}
