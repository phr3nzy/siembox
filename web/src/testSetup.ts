import '@testing-library/jest-dom/vitest';
import { configure } from '@testing-library/react';
import { beforeEach } from 'vitest';

configure({ asyncUtilTimeout: 5000 });

declare global {
  var __UI_SDK_STRICT__: boolean | undefined;
}
globalThis.__UI_SDK_STRICT__ = true;

if (typeof HTMLElement !== 'undefined') {
  HTMLElement.prototype.showPopover = function () {};
  HTMLElement.prototype.hidePopover = function () {};
}
if (typeof Element !== 'undefined') {
  Element.prototype.getAnimations = () => [];
  if (typeof Element.prototype.animate !== 'function') {
    Element.prototype.animate = function (_keyframes, options) {
      let canceled = false;
      const duration = typeof options === 'number' ? options : Number(options?.duration ?? 0);
      const anim: Record<string, unknown> = {
        startTime: 0,
        currentTime: 0,
        playState: 'running',
        onfinish: null as ((ev: Event) => void) | null,
        cancel() {
          canceled = true;
          anim.playState = 'idle';
        },
        finish() {
          if (!canceled) {
            anim.playState = 'finished';
            if (typeof anim.onfinish === 'function') {
              (anim.onfinish as (ev: Event) => void)(new Event('finish'));
            }
          }
        },
        play() {},
        pause() {},
        reverse() {},
        addEventListener() {},
        removeEventListener() {},
        finished: Promise.resolve(),
      };
      setTimeout(() => {
        if (!canceled && anim.playState === 'running') {
          anim.playState = 'finished';
          if (typeof anim.onfinish === 'function') {
            (anim.onfinish as (ev: Event) => void)(new Event('finish'));
          }
        }
      }, Math.max(0, Math.min(duration, 50)));
      return anim as unknown as Animation;
    };
  }
  Element.prototype.scrollIntoView = function () {};
  Element.prototype.checkVisibility = () => true;
  Element.prototype.getClientRects = () => [] as unknown as DOMRectList;
}
if (typeof document !== 'undefined') {
  document.elementFromPoint = () => null;
  document.elementsFromPoint = () => [];
  document.head.append(
    Object.assign(document.createElement('style'), {
      textContent: '[popover] { display: block !important }',
    }),
  );
}
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

beforeEach(() => {
  if (typeof window !== 'undefined' && window.history?.replaceState) {
    window.history.replaceState(null, '', '/');
  }
});

