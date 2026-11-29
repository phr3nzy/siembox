import { useEffect, useState, type RefObject } from 'react';

/**
 * Observes a container's pixel width so SVG viewBoxes match rendered width 1:1
 * without horizontal letterboxing or aspect-ratio pointer drift.
 */
export function useContainerWidth(
  ref: RefObject<HTMLElement | SVGElement | null>,
  fallbackWidth = 760
): number {
  const [width, setWidth] = useState<number>(fallbackWidth);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;

    const measure = () => {
      const rect = el.getBoundingClientRect();
      let padX = 0;
      if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
        const st = window.getComputedStyle(el);
        padX = (parseFloat(st.paddingLeft) || 0) + (parseFloat(st.paddingRight) || 0);
      }
      const rawW = el instanceof HTMLElement && el.clientWidth > 0 ? el.clientWidth : rect.width;
      const contentW = rawW - padX;
      if (contentW >= 240) {
        setWidth(Math.round(contentW));
      }
    };

    measure();

    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', measure);
      return () => window.removeEventListener('resize', measure);
    }

    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect?.width;
      if (typeof w === 'number' && w >= 240) {
        setWidth(Math.round(w));
      } else {
        measure();
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref, fallbackWidth]);

  return width;
}
