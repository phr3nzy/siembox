const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute('disabled') && el.getAttribute('aria-hidden') !== 'true' && el.offsetParent !== null,
  );
}

/**
 * Traps keyboard Tab navigation inside `container` and invokes `onEscape` on Escape.
 * Returns a cleanup function that removes the listener and restores focus to the prior element.
 */
export function trapFocus(container: HTMLElement, onEscape?: () => void): () => void {
  const previousActive = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  const focusable = getFocusableElements(container);
  if (focusable.length > 0 && !container.contains(document.activeElement)) {
    focusable[0].focus();
  } else if (focusable.length === 0 && !container.hasAttribute('tabindex')) {
    container.setAttribute('tabindex', '-1');
    container.focus();
  }

  const handleKeyDown = (event: KeyboardEvent) => {
    if (event.key === 'Escape' && onEscape) {
      event.stopPropagation();
      onEscape();
      return;
    }

    if (event.key !== 'Tab') return;

    const elements = getFocusableElements(container);
    if (elements.length === 0) {
      event.preventDefault();
      return;
    }

    const first = elements[0];
    const last = elements[elements.length - 1];
    const active = document.activeElement;

    if (event.shiftKey) {
      if (active === first || !container.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || !container.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  };

  container.addEventListener('keydown', handleKeyDown);
  return () => {
    container.removeEventListener('keydown', handleKeyDown);
    if (previousActive && document.contains(previousActive)) {
      previousActive.focus();
    }
  };
}

/**
 * Binds WAI-ARIA arrow/Home/End keyboard navigation to a `role="tablist"` container.
 * Returns a cleanup function.
 */
export function bindTablistKeyboard(
  tablist: HTMLElement,
  onActivate?: (tab: HTMLElement) => void,
): () => void {
  const handleKeyDown = (event: KeyboardEvent) => {
    const tabs = Array.from(tablist.querySelectorAll<HTMLElement>('[role="tab"]:not([disabled])'));
    if (tabs.length === 0) return;

    const currentIndex = tabs.findIndex((tab) => tab === document.activeElement || tab.contains(document.activeElement));
    if (currentIndex === -1) return;

    const orientation = tablist.getAttribute('aria-orientation') === 'vertical' ? 'vertical' : 'horizontal';
    const nextKey = orientation === 'vertical' ? 'ArrowDown' : 'ArrowRight';
    const prevKey = orientation === 'vertical' ? 'ArrowUp' : 'ArrowLeft';

    let nextIndex = -1;
    if (event.key === nextKey) {
      nextIndex = (currentIndex + 1) % tabs.length;
    } else if (event.key === prevKey) {
      nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = tabs.length - 1;
    } else {
      return;
    }

    event.preventDefault();
    const target = tabs[nextIndex];
    target.focus();
    if (onActivate) {
      onActivate(target);
    } else {
      target.click();
    }
  };

  tablist.addEventListener('keydown', handleKeyDown);
  return () => {
    tablist.removeEventListener('keydown', handleKeyDown);
  };
}

/**
 * Copies text to the system clipboard with an execCommand fallback for non-secure contexts.
 * Returns `true` only if the copy actually succeeded.
 */
export async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) return false;
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback in restricted/non-secure contexts.
    }
  }
  if (typeof document === 'undefined') return false;
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.pointerEvents = 'none';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}
