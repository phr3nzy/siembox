import { useCallback, useEffect, useRef, useState } from 'react';
import { copyToClipboard } from '@siembox/ui/dom';
import { toast } from '@siembox/ui/react';

export interface UseCopyFeedbackOptions {
  resetMs?: number;
  successMessage?: string | null;
  errorMessage?: string;
}

export interface UseCopyFeedbackResult {
  copiedId: string | null;
  isCopied: (id?: string) => boolean;
  copy: (text: string, id?: string) => Promise<boolean>;
  reset: () => void;
}

/**
 * Wraps `@siembox/ui/dom`'s `copyToClipboard` with awaited status, error toast feedback,
 * and automatic timer cleanup on unmount.
 */
export function useCopyFeedback(options: UseCopyFeedbackOptions = {}): UseCopyFeedbackResult {
  const {
    resetMs = 1800,
    successMessage = 'Copied to clipboard',
    errorMessage = 'Unable to copy to clipboard.',
  } = options;

  const [copiedId, setCopiedId] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  const reset = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (mountedRef.current) {
      setCopiedId(null);
    }
  }, []);

  const copy = useCallback(
    async (text: string, id = 'default'): Promise<boolean> => {
      const ok = await copyToClipboard(text);
      if (!mountedRef.current) return ok;
      if (!ok) {
        toast.error(errorMessage);
        return false;
      }
      setCopiedId(id);
      if (successMessage) {
        toast.success(successMessage);
      }
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        if (mountedRef.current) {
          setCopiedId((prev) => (prev === id ? null : prev));
        }
      }, resetMs);
      return true;
    },
    [errorMessage, resetMs, successMessage],
  );

  const isCopied = useCallback(
    (id = 'default') => copiedId === id,
    [copiedId],
  );

  return { copiedId, isCopied, copy, reset };
}
