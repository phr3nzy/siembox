import { useEffect, useRef, useState } from 'react';
import { IconClose } from './Icons';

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
}

/**
 * Sonner-inspired zero-friction toast stack:
 * - Imperative `toast.*()` anywhere without hooks
 * - Pauses timers when browser tab is hidden (`document.hidden`) or stack is hovered
 * - Bridges 8px hover gaps between stacked items via CSS `::after`
 */
export function ToastHost() {
  const [items, setItems] = useState<ActiveToast[]>([]);
  const pausedRef = useRef(false);

  useEffect(() => {
    const onToast: ToastListener = (t) => {
      const now = performance.now();
      setItems((prev) => [
        ...prev.slice(-3),
        { ...t, remainingMs: t.durationMs, startedAt: now },
      ]);
    };
    listeners.add(onToast);
    return () => {
      listeners.delete(onToast);
    };
  }, []);

  useEffect(() => {
    const setPaused = (next: boolean) => {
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

    const onVisChange = () => setPaused(document.hidden);
    document.addEventListener('visibilitychange', onVisChange);
    return () => document.removeEventListener('visibilitychange', onVisChange);
  }, []);

  useEffect(() => {
    if (items.length === 0) return;
    const interval = window.setInterval(() => {
      if (pausedRef.current || document.hidden) return;
      const now = performance.now();
      setItems((prev) =>
        prev.filter((it) => now - it.startedAt < it.remainingMs)
      );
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
        const now = performance.now();
        pausedRef.current = true;
        setItems((prev) =>
          prev.map((it) => ({
            ...it,
            remainingMs: Math.max(400, it.remainingMs - (now - it.startedAt)),
          }))
        );
      }}
      onMouseLeave={() => {
        const now = performance.now();
        pausedRef.current = false;
        setItems((prev) => prev.map((it) => ({ ...it, startedAt: now })));
      }}
    >
      {items.map((it) => (
        <div
          key={it.id}
          role={it.kind === 'error' ? 'alert' : 'status'}
          className={`sbx-toast-card sbx-toast-${it.kind}`}
        >
          <span>{it.message}</span>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-label="Dismiss notification"
            onClick={() => dismiss(it.id)}
          >
            <IconClose size={11} />
          </button>
        </div>
      ))}
    </div>
  );
}
