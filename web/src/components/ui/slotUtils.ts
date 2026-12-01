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
