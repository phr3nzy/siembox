import React, { useEffect, useRef, useState } from 'react';
import { IconAlert, IconCheck, IconClose } from './Icons';

export type ToastKind = 'info' | 'success' | 'error';

export interface ToastItem {
  id: string;
  kind: ToastKind;
  message: string;
  durationMs: number;
}

type ToastListener = (item: ToastItem) => void;
const listeners = new Set<ToastListener>();
let seq = 0;

function emit(kind: ToastKind, message: string, durationMs = 3600): void {
  seq += 1;
  const item: ToastItem = {
    id: `t-${seq}`,
    kind,
    message,
    durationMs,
  };
  listeners.forEach((fn) => fn(item));
}

export const toast = {
  info: (msg: string, durationMs?: number) => emit('info', msg, durationMs),
  success: (msg: string, durationMs?: number) => emit('success', msg, durationMs),
  error: (msg: string, durationMs = 5000) => emit('error', msg, durationMs),
};

interface ActiveToast extends ToastItem {
  remainingMs: number;
  startedAt: number;
  mounted: boolean;
}

function ToastCard({
  item,
  onDismiss,
}: {
  item: ActiveToast;
  onDismiss: (id: string) => void;
}) {
  const cardRef = useRef<HTMLDivElement>(null);
  const swipeRef = useRef<{
    pointerId: number | null;
    startX: number;
    lastX: number;
    lastTime: number;
    velocity: number;
    dx: number;
  }>({ pointerId: null, startX: 0, lastX: 0, lastTime: 0, velocity: 0, dx: 0 });

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if ((e.target as HTMLElement).closest('button')) return;
    if (swipeRef.current.pointerId !== null || !cardRef.current) return;
    swipeRef.current = {
      pointerId: e.pointerId,
      startX: e.clientX,
      lastX: e.clientX,
      lastTime: performance.now(),
      velocity: 0,
      dx: 0,
    };
    cardRef.current.style.transition = 'none';
    cardRef.current.setPointerCapture?.(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const s = swipeRef.current;
    if (s.pointerId !== e.pointerId || !cardRef.current) return;
    const now = performance.now();
    const dt = Math.max(1, now - s.lastTime);
    const rawDx = e.clientX - s.startX;
    s.velocity = (e.clientX - s.lastX) / dt;
    s.lastX = e.clientX;
    s.lastTime = now;
    // Allow right swipe freely; damp left swipe logarithmically
    const dx = rawDx >= 0 ? rawDx : -Math.log10(1 + Math.abs(rawDx)) * 10;
    s.dx = dx;
    cardRef.current.style.transform = `translate3d(${dx}px, 0, 0)`;
    cardRef.current.style.opacity = String(Math.max(0.25, 1 - Math.max(0, dx) / 220));
  };

  const finishSwipe = (e: React.PointerEvent<HTMLDivElement>) => {
    const s = swipeRef.current;
    if (s.pointerId !== e.pointerId || !cardRef.current) return;
    const el = cardRef.current;
    if (el.hasPointerCapture?.(e.pointerId)) {
      el.releasePointerCapture(e.pointerId);
    }
    el.style.transition = '';
    el.style.transform = '';
    el.style.opacity = '';
    s.pointerId = null;

    if (e.type !== 'pointercancel' && (s.velocity > 0.11 || s.dx > 96)) {
      onDismiss(item.id);
    }
  };

  return (
    <div
      ref={cardRef}
      role={item.kind === 'error' ? 'alert' : 'status'}
      className={`sbx-toast-card sbx-toast-${item.kind}`}
      data-mounted={item.mounted ? 'true' : 'false'}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={finishSwipe}
      onPointerCancel={finishSwipe}
    >
      <span className="sbx-toast-body">
        <span className="sbx-toast-icon" aria-hidden="true">
          {item.kind === 'success' ? <IconCheck size={13} /> : <IconAlert size={13} />}
        </span>
        <span>{item.message}</span>
      </span>
      <button
        type="button"
        className="sbx-btn sbx-btn-xs"
        aria-label="Dismiss notification"
        onClick={() => onDismiss(item.id)}
      >
        <IconClose size={11} />
      </button>
    </div>
  );
}

/**
 * Sonner-inspired zero-friction toast stack:
 * - Imperative `toast.*()` anywhere without hooks
 * - Pauses timers when browser tab is hidden (`document.hidden`) or stack is hovered
 * - Bridges 8px hover gaps between stacked items via CSS `::after`
 * - Pointer swipe-to-dismiss with `0.11` px/ms flick velocity
 */
export function ToastHost() {
  const [items, setItems] = useState<ActiveToast[]>([]);
  const hoveredRef = useRef(false);
  const hiddenRef = useRef(typeof document !== 'undefined' ? document.hidden : false);
  const pausedRef = useRef(hiddenRef.current);

  const syncPaused = () => {
    const next = hoveredRef.current || hiddenRef.current;
    if (pausedRef.current === next) return;
    pausedRef.current = next;
    const now = performance.now();
    setItems((prev) =>
      prev.map((it) =>
        next
          ? { ...it, remainingMs: Math.max(400, it.remainingMs - (now - it.startedAt)) }
          : { ...it, startedAt: now }
      )
    );
  };

  useEffect(() => {
    const rafs = new Set<number>();
    const onToast: ToastListener = (t) => {
      const now = performance.now();
      setItems((prev) => [
        ...prev.slice(-3),
        { ...t, remainingMs: t.durationMs, startedAt: now, mounted: false },
      ]);
      const raf = window.requestAnimationFrame(() => {
        rafs.delete(raf);
        setItems((prev) =>
          prev.map((it) => (it.id === t.id ? { ...it, mounted: true } : it))
        );
      });
      rafs.add(raf);
    };
    listeners.add(onToast);
    return () => {
      listeners.delete(onToast);
      rafs.forEach((id) => window.cancelAnimationFrame(id));
    };
  }, []);

  useEffect(() => {
    const onVisChange = () => {
      hiddenRef.current = document.hidden;
      syncPaused();
    };
    document.addEventListener('visibilitychange', onVisChange);
    return () => document.removeEventListener('visibilitychange', onVisChange);
  }, []);

  useEffect(() => {
    if (items.length === 0) return;
    const interval = window.setInterval(() => {
      if (pausedRef.current || document.hidden) return;
      const now = performance.now();
      setItems((prev) => prev.filter((it) => now - it.startedAt < it.remainingMs));
    }, 150);
    return () => window.clearInterval(interval);
  }, [items.length]);

  const dismiss = (id: string) => {
    setItems((prev) => prev.filter((it) => it.id !== id));
  };

  if (items.length === 0) return null;

  return (
    <div
      className="sbx-toaster"
      role="region"
      aria-label="Notifications"
      onMouseEnter={() => {
        hoveredRef.current = true;
        syncPaused();
      }}
      onMouseLeave={() => {
        hoveredRef.current = false;
        syncPaused();
      }}
    >
      {items.map((it) => (
        <ToastCard key={it.id} item={it} onDismiss={dismiss} />
      ))}
    </div>
  );
}
