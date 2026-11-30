import React, { useEffect, useId, useRef, useState } from 'react';

let warmUntil = -Infinity;
const COLD_DELAY_MS = 400;
const WARM_WINDOW_MS = 500;

export function getTooltipOpenDelay(now = performance.now()): number {
  return now < warmUntil ? 0 : COLD_DELAY_MS;
}

export function markTooltipClosed(now = performance.now()): void {
  warmUntil = now + WARM_WINDOW_MS;
}

export function resetTooltipWarmState(): void {
  warmUntil = -Infinity;
}

interface TooltipProps {
  content: React.ReactNode;
  shortcut?: string;
  side?: 'top' | 'bottom';
  align?: 'center' | 'right' | 'left';
  children: React.ReactNode;
}

export function Tooltip({ content, shortcut, side = 'top', align, children }: TooltipProps) {
  const [visible, setVisible] = useState(false);
  const [instant, setInstant] = useState(false);
  const [resolvedAlign, setResolvedAlign] = useState<'center' | 'right' | 'left'>(align ?? 'center');
  const timerRef = useRef<number | null>(null);
  const wrapRef = useRef<HTMLSpanElement>(null);
  const recentTouchRef = useRef(-Infinity);
  const id = useId();

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  };

  useEffect(() => () => clearTimer(), []);

  useEffect(() => {
    if (!visible) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        clearTimer();
        setVisible(false);
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [visible]);

  const computeAlign = () => {
    if (align) {
      setResolvedAlign(align);
      return;
    }
    const rect = wrapRef.current?.getBoundingClientRect();
    if (rect && typeof window !== 'undefined' && window.innerWidth > 0) {
      if (rect.right > window.innerWidth - 100) {
        setResolvedAlign('right');
        return;
      }
      if (rect.left < 100) {
        setResolvedAlign('left');
        return;
      }
    }
    setResolvedAlign('center');
  };

  const show = (viaFocus = false) => {
    if (performance.now() - recentTouchRef.current < 800) return;
    clearTimer();
    computeAlign();
    const delay = viaFocus ? 0 : getTooltipOpenDelay();
    if (delay === 0) {
      setInstant(true);
      setVisible(true);
    } else {
      setInstant(false);
      timerRef.current = window.setTimeout(() => {
        setVisible(true);
      }, delay);
    }
  };

  const hide = () => {
    clearTimer();
    if (visible) {
      markTooltipClosed();
    }
    setVisible(false);
  };

  const triggerNode = React.isValidElement<{ 'aria-describedby'?: string }>(children)
    ? React.cloneElement(children, {
        'aria-describedby': visible
          ? [children.props['aria-describedby'], id].filter(Boolean).join(' ')
          : children.props['aria-describedby'],
      })
    : children;

  return (
    <span
      ref={wrapRef}
      className="sbx-tooltip-wrap"
      onTouchStart={() => {
        recentTouchRef.current = performance.now();
        hide();
      }}
      onMouseEnter={() => show(false)}
      onMouseLeave={hide}
      onFocus={() => show(true)}
      onBlur={hide}
    >
      {triggerNode}
      <span
        id={id}
        role="tooltip"
        aria-hidden={!visible}
        data-open={visible ? 'true' : 'false'}
        data-side={side}
        data-align={resolvedAlign}
        data-instant={instant ? 'true' : 'false'}
        className="sbx-tooltip"
      >
        <span>{content}</span>
        {shortcut && <span className="sbx-kbd">{shortcut}</span>}
      </span>
    </span>
  );
}
