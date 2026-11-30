import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

const FOCUSABLE_SELECTOR =
  'input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled]), button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"]):not([disabled])';

// Track active dialog stack and original non-dialog focus so nested or chained modals
// (e.g. CommandPalette -> SettingsModal -> Close) always restore focus cleanly.
const openDialogStack: Array<React.RefObject<HTMLDivElement | null>> = [];
let rootPreDialogFocus: HTMLElement | null = null;

function isTopDialog(containerRef: React.RefObject<HTMLDivElement | null>): boolean {
  return (
    openDialogStack.length === 0 ||
    openDialogStack[openDialogStack.length - 1] === containerRef
  );
}

export function useDialogFocusTrap(
  open: boolean,
  containerRef: React.RefObject<HTMLDivElement | null>
): void {
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const fallbackFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  // Capture trigger focus before React commits any autofocus child inside the dialog.
  if (open && !wasOpenRef.current && typeof document !== 'undefined') {
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    prevFocusRef.current = active;
    if (active && active !== document.body && !active.closest('[role="dialog"]')) {
      rootPreDialogFocus = active;
    }
    fallbackFocusRef.current = rootPreDialogFocus;
  }
  wasOpenRef.current = open;

  useEffect(() => {
    if (!open) return;

    openDialogStack.push(containerRef);

    const raf = window.requestAnimationFrame(() => {
      const root = containerRef.current;
      if (!root) return;
      if (root.contains(document.activeElement)) return;
      const auto = root.querySelector<HTMLElement>('[autofocus]');
      const first = auto ?? root.querySelector<HTMLElement>(FOCUSABLE_SELECTOR) ?? root;
      first.focus({ preventScroll: true });
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Tab' || !containerRef.current || !isTopDialog(containerRef)) return;
      const focusables = Array.from(
        containerRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)
      ).filter((el) => {
        if (el.closest('[hidden], [inert], [aria-hidden="true"]')) return false;
        const style = window.getComputedStyle(el);
        return style.display !== 'none' && style.visibility !== 'hidden';
      });
      if (focusables.length === 0) {
        e.preventDefault();
        containerRef.current.focus();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (e.shiftKey) {
        if (active === first || !containerRef.current.contains(active)) {
          e.preventDefault();
          last.focus();
        }
      } else if (active === last || !containerRef.current.contains(active)) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener('keydown', onKeyDown);
      const stackIdx = openDialogStack.lastIndexOf(containerRef);
      if (stackIdx >= 0) {
        openDialogStack.splice(stackIdx, 1);
      }
      const prev = prevFocusRef.current;
      const fallback = fallbackFocusRef.current;
      const target =
        prev && document.contains(prev)
          ? prev
          : fallback && document.contains(fallback)
          ? fallback
          : null;
      if (openDialogStack.length === 0) {
        rootPreDialogFocus = null;
        target?.focus({ preventScroll: true });
      } else if (target && target.closest('[role="dialog"]')) {
        target.focus({ preventScroll: true });
      }
    };
  }, [open, containerRef]);
}

interface ModalProps {
  open: boolean;
  onClose: () => void;
  ariaLabel: string;
  required?: boolean;
  width?: string;
  className?: string;
  children: React.ReactNode;
}

/**
 * Centered dialog with interruptible CSS transition (`[data-open="true"]`, never `@keyframes`),
 * scale(0.95) -> scale(1) from 50% 50%, viewport portal, focus trap, and Escape dismissal.
 */
export function Modal({
  open,
  onClose,
  ariaLabel,
  required = false,
  width = 'min(520px, 94vw)',
  className = '',
  children,
}: ModalProps) {
  const [rendered, setRendered] = useState(open);
  const [visible, setVisible] = useState(false);
  const panelRef = useRef<HTMLDivElement>(null);

  useDialogFocusTrap(open, panelRef);

  useEffect(() => {
    if (open) {
      setRendered(true);
      let raf2 = 0;
      const raf1 = window.requestAnimationFrame(() => {
        raf2 = window.requestAnimationFrame(() => setVisible(true));
      });
      return () => {
        window.cancelAnimationFrame(raf1);
        window.cancelAnimationFrame(raf2);
      };
    }
    setVisible(false);
    const timer = window.setTimeout(() => setRendered(false), 180);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!open || required) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !e.defaultPrevented && isTopDialog(panelRef)) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, required, onClose]);

  if (!rendered) return null;

  const overlay = (
    <div
      className="sbx-backdrop sbx-modal-backdrop"
      data-open={visible ? 'true' : 'false'}
    >
      {!required && (
        <button
          type="button"
          tabIndex={-1}
          aria-label={`Close ${ariaLabel}`}
          className="sbx-backdrop-scrim"
          onClick={onClose}
        />
      )}
      <div
        ref={panelRef}
        tabIndex={-1}
        className={`sbx-modal sbx-modal-panel ${className}`.trim()}
        data-open={visible ? 'true' : 'false'}
        style={{ width }}
        role="dialog"
        aria-modal="true"
        aria-label={ariaLabel}
      >
        {children}
      </div>
    </div>
  );

  return typeof document !== 'undefined' ? createPortal(overlay, document.body) : overlay;
}

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  ariaLabel: string;
  side?: 'left' | 'bottom';
  children: React.ReactNode;
}

/**
 * Vaul-physics slide drawer:
 * - Single-pointer capture (`setPointerCapture`)
 * - Direct `el.style.transform = translate3d(...)` during drag (zero CSS variable style recalc)
 * - Logarithmic resistance past edge + `> 0.11` px/ms flick velocity dismissal
 */
export function Drawer({
  open,
  onClose,
  ariaLabel,
  side = 'left',
  children,
}: DrawerProps) {
  const [rendered, setRendered] = useState(open);
  const [visible, setVisible] = useState(false);
  const sheetRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<{
    pointerId: number | null;
    startCoord: number;
    lastCoord: number;
    lastTime: number;
    velocity: number;
    delta: number;
  }>({
    pointerId: null,
    startCoord: 0,
    lastCoord: 0,
    lastTime: 0,
    velocity: 0,
    delta: 0,
  });

  useDialogFocusTrap(open, sheetRef);

  useEffect(() => {
    if (open) {
      setRendered(true);
      if (sheetRef.current) {
        sheetRef.current.style.transition = '';
        sheetRef.current.style.transform = '';
      }
      let raf2 = 0;
      const raf1 = window.requestAnimationFrame(() => {
        raf2 = window.requestAnimationFrame(() => setVisible(true));
      });
      return () => {
        window.cancelAnimationFrame(raf1);
        window.cancelAnimationFrame(raf2);
      };
    }
    setVisible(false);
    const timer = window.setTimeout(() => {
      if (sheetRef.current) {
        sheetRef.current.style.transition = '';
        sheetRef.current.style.transform = '';
      }
      setRendered(false);
    }, 240);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !e.defaultPrevented && isTopDialog(sheetRef)) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!rendered) return null;

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (dragRef.current.pointerId !== null) return;
    const target = e.target as HTMLElement;
    if (target.closest('button, a, input, [role="combobox"]')) return;
    const el = sheetRef.current;
    if (!el) return;
    dragRef.current = {
      pointerId: e.pointerId,
      startCoord: side === 'left' ? e.clientX : e.clientY,
      lastCoord: side === 'left' ? e.clientX : e.clientY,
      lastTime: performance.now(),
      velocity: 0,
      delta: 0,
    };
    el.style.transition = 'none';
    el.setPointerCapture?.(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const d = dragRef.current;
    if (d.pointerId !== e.pointerId || !sheetRef.current) return;
    const coord = side === 'left' ? e.clientX : e.clientY;
    const now = performance.now();
    const dt = Math.max(1, now - d.lastTime);
    const rawDelta = coord - d.startCoord;
    const stepDelta = coord - d.lastCoord;
    d.velocity = stepDelta / dt;
    d.lastCoord = coord;
    d.lastTime = now;

    if (side === 'left') {
      const tx = rawDelta <= 0 ? rawDelta : Math.log10(1 + rawDelta) * 12;
      d.delta = tx;
      sheetRef.current.style.transform = `translate3d(${tx}px, 0, 0)`;
    } else {
      const ty = rawDelta >= 0 ? rawDelta : -Math.log10(1 + Math.abs(rawDelta)) * 12;
      d.delta = ty;
      sheetRef.current.style.transform = `translate3d(0, ${ty}px, 0)`;
    }
  };

  const finishDrag = (e: React.PointerEvent<HTMLDivElement>) => {
    const d = dragRef.current;
    if (d.pointerId !== e.pointerId || !sheetRef.current) return;
    const el = sheetRef.current;
    if (el.hasPointerCapture?.(e.pointerId)) {
      el.releasePointerCapture(e.pointerId);
    }
    d.pointerId = null;

    const shouldDismiss =
      e.type !== 'pointercancel' &&
      (side === 'left'
        ? d.velocity < -0.11 || d.delta < -(el.offsetWidth || 240) * 0.35
        : d.velocity > 0.11 || d.delta > (el.offsetHeight || 300) * 0.35);

    el.style.transition = '';
    if (shouldDismiss) {
      el.style.transform =
        side === 'left' ? 'translate3d(-100%, 0, 0)' : 'translate3d(0, 100%, 0)';
      onClose();
    } else {
      el.style.transform = '';
    }
  };

  const drawerOverlay = (
    <div
      className="sbx-backdrop sbx-drawer-backdrop"
      data-open={visible ? 'true' : 'false'}
    >
      <button
        type="button"
        tabIndex={-1}
        aria-label={`Close ${ariaLabel}`}
        className="sbx-backdrop-scrim"
        onClick={onClose}
      />
      <div
        ref={sheetRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={ariaLabel}
        className={`sbx-drawer sbx-drawer-${side}`}
        data-open={visible ? 'true' : 'false'}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={finishDrag}
        onPointerCancel={finishDrag}
      >
        {children}
      </div>
    </div>
  );

  return typeof document !== 'undefined' ? createPortal(drawerOverlay, document.body) : drawerOverlay;
}
