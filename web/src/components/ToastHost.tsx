import React from 'react';
import {
  Toast,
  ToastAction,
  ToastClose,
  ToastDescription,
  ToastRegion,
  ToastTitle,
  createToaster,
  toast as uiToast,
  type ToastOptions as UiToastOptions,
} from '@ui-sdk/react/toast';
import { IconAlert, IconCheck, IconClose } from './Icons';

export type ToastKind = 'info' | 'success' | 'error';

export interface ToastItem {
  id: string;
  kind: ToastKind;
  message: string;
  durationMs: number;
}

type ToastSecondArg = number | UiToastOptions<React.ReactNode>;

function normalizeToastOptions(
  second?: ToastSecondArg,
  defaultDuration?: number,
): UiToastOptions<React.ReactNode> | undefined {
  if (typeof second === 'number') {
    return { duration: second };
  }
  if (second) {
    if (defaultDuration !== undefined && second.duration === undefined) {
      return { ...second, duration: defaultDuration };
    }
    return second;
  }
  return defaultDuration !== undefined ? { duration: defaultDuration } : undefined;
}

function showBaseToast(
  message: React.ReactNode | UiToastOptions<React.ReactNode>,
  options?: ToastSecondArg,
): string {
  return uiToast(message, normalizeToastOptions(options));
}

export const toast = Object.assign(showBaseToast, {
  info: (msg: React.ReactNode | UiToastOptions<React.ReactNode>, durationMsOrOpts?: ToastSecondArg) =>
    uiToast.info(msg, normalizeToastOptions(durationMsOrOpts, 3600)),
  success: (msg: React.ReactNode | UiToastOptions<React.ReactNode>, durationMsOrOpts?: ToastSecondArg) =>
    uiToast.success(msg, normalizeToastOptions(durationMsOrOpts, 3600)),
  error: (msg: React.ReactNode | UiToastOptions<React.ReactNode>, durationMsOrOpts: ToastSecondArg = 5000) =>
    uiToast.error(msg, normalizeToastOptions(durationMsOrOpts, 5000)),
  warning: (msg: React.ReactNode | UiToastOptions<React.ReactNode>, durationMsOrOpts?: ToastSecondArg) =>
    uiToast.warning(msg, normalizeToastOptions(durationMsOrOpts)),
  loading: (msg: React.ReactNode | UiToastOptions<React.ReactNode>, durationMsOrOpts?: ToastSecondArg) =>
    uiToast.loading(msg, normalizeToastOptions(durationMsOrOpts)),
  promise: uiToast.promise,
  update: uiToast.update,
  dismiss: uiToast.dismiss,
  toasts: uiToast.toasts,
  subscribe: uiToast.subscribe,
});

function resolveToastKind(type: string): ToastKind {
  if (type === 'success') return 'success';
  if (type === 'error') return 'error';
  return 'info';
}

/**
 * Placed toast region backed by `@ui-sdk/react/toast`.
 * Coordinates with `<OverlayHost />` so `OverlayHost` yields toast rendering without duplicating regions.
 */
export function ToastHost() {
  const resolvedContainer = typeof document !== 'undefined' ? document.body : undefined;

  React.useEffect(() => {
    return () => {
      uiToast.dismiss();
    };
  }, []);

  return (
    <ToastRegion
      toaster={uiToast}
      side="bottom"
      align="end"
      maxVisible={4}
      aria-label="Notifications"
      container={resolvedContainer}
      className="sbx-toaster"
    >
      {(t) => {
        const kind = resolveToastKind(t.type);
        return (
          <Toast
            key={t.id}
            className={`sbx-toast-card sbx-toast-${kind}`}
          >
            <div
              className="sbx-toast-body"
              role={kind === 'error' ? 'alert' : 'status'}
            >
              <span className="sbx-toast-icon" aria-hidden="true">
                {kind === 'success' ? <IconCheck size={13} /> : <IconAlert size={13} />}
              </span>
              <div className="sbx-toast-text">
                {t.title != null && <ToastTitle />}
                {t.description != null && <ToastDescription />}
              </div>
            </div>
            {t.action && <ToastAction className="sbx-btn sbx-btn-xs" />}
            <ToastClose
              className="sbx-btn sbx-btn-xs"
              aria-label="Dismiss notification"
            >
              <IconClose size={11} />
            </ToastClose>
          </Toast>
        );
      }}
    </ToastRegion>
  );
}

export {
  Toast,
  ToastAction,
  ToastClose,
  ToastDescription,
  ToastRegion,
  ToastTitle,
  createToaster,
};
