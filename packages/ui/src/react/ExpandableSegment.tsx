import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

export interface ExpandableSegmentProps {
  children: React.ReactNode;
  className?: string;
  align?: 'left' | 'right';
}

interface SegmentAnchor {
  top: number;
  left: number;
  right: number;
  minWidth: number;
  maxWidth: number;
  fontFamily: string;
  fontSize: string;
}

export function ExpandableSegment({
  children,
  className = '',
  align = 'left',
}: ExpandableSegmentProps): React.ReactElement {
  const probeRef = useRef<HTMLSpanElement | null>(null);
  const [anchor, setAnchor] = useState<SegmentAnchor | null>(null);
  const [isTruncated, setIsTruncated] = useState(false);
  const [isNestedInteractive, setIsNestedInteractive] = useState(false);

  useLayoutEffect(() => {
    const el = probeRef.current;
    if (!el) return undefined;
    const nested = Boolean(el.parentElement?.closest('button, a[href], [role="button"]'));
    setIsNestedInteractive(nested);
    const syncTruncated = () => {
      setIsTruncated(el.scrollWidth > el.clientWidth + 1);
    };
    syncTruncated();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(syncTruncated);
    ro.observe(el);
    return () => ro.disconnect();
  }, [children]);

  useEffect(() => {
    if (!anchor) return undefined;
    const dismiss = () => setAnchor(null);
    const onPointerDown = (e: PointerEvent) => {
      if (probeRef.current && probeRef.current.parentElement?.contains(e.target as Node)) {
        return;
      }
      dismiss();
    };
    window.addEventListener('scroll', dismiss, true);
    window.addEventListener('resize', dismiss);
    window.addEventListener('blur', dismiss);
    window.addEventListener('pointerdown', onPointerDown, true);
    return () => {
      window.removeEventListener('scroll', dismiss, true);
      window.removeEventListener('resize', dismiss);
      window.removeEventListener('blur', dismiss);
      window.removeEventListener('pointerdown', onPointerDown, true);
    };
  }, [anchor]);

  const checkTruncated = () => {
    const el = probeRef.current;
    if (!el) return;
    const truncated = el.scrollWidth > el.clientWidth + 1;
    setIsTruncated(truncated);
    if (!truncated) {
      setAnchor(null);
      return;
    }
    const rect = el.getBoundingClientRect();
    const cs = window.getComputedStyle(el);
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 720;
    const maxCap = Math.min(460, Math.max(180, vw - 24));
    const minWidth = Math.min(maxCap, Math.max(rect.width + 22, 120));
    const top = Math.min(Math.max(12, rect.top - 7), Math.max(12, vh - 120));

    if (align === 'right') {
      const rightEdge = Math.min(vw - 12, Math.max(minWidth + 12, rect.right + 11));
      const right = Math.max(12, vw - rightEdge);
      const maxWidth = Math.min(maxCap, Math.max(minWidth, vw - right - 12));
      setAnchor({
        top,
        left: 12,
        right,
        minWidth,
        maxWidth,
        fontFamily: cs.fontFamily,
        fontSize: cs.fontSize,
      });
      return;
    }

    const preferredLeft = rect.left - 11;
    const maxLeft = Math.max(12, vw - Math.min(maxCap, Math.max(minWidth, 260)) - 12);
    const left = Math.min(Math.max(12, preferredLeft), maxLeft);
    const maxWidth = Math.min(maxCap, Math.max(minWidth, vw - left - 12));
    setAnchor({
      top,
      left,
      right: 12,
      minWidth,
      maxWidth,
      fontFamily: cs.fontFamily,
      fontSize: cs.fontSize,
    });
  };

  const interactive = !isNestedInteractive && (isTruncated || Boolean(anchor));

  return (
    <span
      className={`sbx-seg-wrap ${align === 'right' ? 'is-end' : ''} ${className}`.trim()}
      data-truncated={anchor ? 'true' : undefined}
      role={interactive ? 'button' : undefined}
      tabIndex={interactive ? 0 : undefined}
      aria-expanded={interactive ? Boolean(anchor) : undefined}
      onMouseEnter={checkTruncated}
      onMouseLeave={() => setAnchor(null)}
      onFocus={isNestedInteractive ? undefined : checkTruncated}
      onBlur={isNestedInteractive ? undefined : () => setAnchor(null)}
      onKeyDown={
        isNestedInteractive
          ? undefined
          : (e) => {
              if (e.key === 'Escape' && anchor) {
                e.preventDefault();
                e.stopPropagation();
                setAnchor(null);
              } else if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                if (anchor) {
                  e.stopPropagation();
                  setAnchor(null);
                } else {
                  checkTruncated();
                }
              }
            }
      }
      onClick={(e) => {
        if (anchor) {
          e.stopPropagation();
          setAnchor(null);
        } else {
          checkTruncated();
        }
      }}
    >
      <span ref={probeRef} className="sbx-seg-ellipsis">
        {children}
      </span>
      {anchor &&
        typeof document !== 'undefined' &&
        createPortal(
          <span
            className="sbx-seg-expanded"
            aria-hidden="true"
            style={{
              top: `${anchor.top}px`,
              ...(align === 'right' ? { right: `${anchor.right}px` } : { left: `${anchor.left}px` }),
              minWidth: `${anchor.minWidth}px`,
              maxWidth: `${anchor.maxWidth}px`,
              fontFamily: anchor.fontFamily || undefined,
              fontSize: anchor.fontSize || undefined,
            }}
          >
            {children}
          </span>,
          document.body,
        )}
    </span>
  );
}
