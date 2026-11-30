import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { IconCheck, IconChevronDown } from './Icons';

export interface SelectOption<T extends string | number = string> {
  value: T;
  label: string;
  hint?: string;
}

interface SelectProps<T extends string | number = string> {
  value: T;
  options: Array<SelectOption<T>>;
  onChange: (value: T) => void;
  ariaLabel: string;
  align?: 'left' | 'right';
  mono?: boolean;
  disabled?: boolean;
  className?: string;
  minMenuWidth?: number;
}

interface MenuCoords {
  top?: number;
  bottom?: number;
  left?: number;
  right?: number;
  maxHeight: number;
  minWidth: number;
}

export function Select<T extends string | number = string>({
  value,
  options,
  onChange,
  ariaLabel,
  align = 'left',
  mono = false,
  disabled = false,
  className = '',
  minMenuWidth = 176,
}: SelectProps<T>) {
  const [open, setOpen] = useState(false);
  const [instant, setInstant] = useState(false);
  const [menuSide, setMenuSide] = useState<'bottom' | 'top'>('bottom');
  const [menuAlign, setMenuAlign] = useState<'left' | 'right'>(align);
  const [menuCoords, setMenuCoords] = useState<MenuCoords | null>(null);
  const [activeIndex, setActiveIndex] = useState(() =>
    Math.max(
      0,
      options.findIndex((o) => o.value === value)
    )
  );
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const listboxId = useId();
  const typeAheadRef = useRef<{ buf: string; timer: number | null }>({ buf: '', timer: null });

  const selectedOption = options.find((o) => o.value === value) ?? options[0];

  const updateMenuLayout = useCallback(() => {
    const rect = rootRef.current?.getBoundingClientRect();
    if (!rect || typeof window === 'undefined' || window.innerHeight <= 0) {
      setMenuSide('bottom');
      setMenuAlign(align);
      setMenuCoords(null);
      return true;
    }

    const vw = window.innerWidth || 1024;
    const vh = window.innerHeight || 768;
    const margin = 12;

    if (rect.width > 0 && rect.height > 0 && (rect.bottom < 0 || rect.top > vh)) {
      return false;
    }

    const spaceBelow = vh - rect.bottom;
    const spaceAbove = rect.top;
    const nextSide: 'bottom' | 'top' =
      spaceBelow < 220 && spaceAbove > spaceBelow ? 'top' : 'bottom';
    const estW = Math.min(Math.max(minMenuWidth, rect.width), Math.max(120, vw - margin * 2));

    let nextAlign: 'left' | 'right' = align;
    if (align === 'left' && rect.left + estW > vw - margin && rect.right - estW >= margin) {
      nextAlign = 'right';
    } else if (align === 'right' && rect.right - estW < margin && rect.left + estW <= vw - margin) {
      nextAlign = 'left';
    }

    const coords: MenuCoords = {
      minWidth: Math.round(estW),
      maxHeight:
        nextSide === 'bottom'
          ? Math.max(120, Math.min(240, Math.floor(spaceBelow - 16)))
          : Math.max(120, Math.min(240, Math.floor(spaceAbove - 16))),
    };

    if (nextSide === 'bottom') {
      coords.top = Math.max(margin, Math.round(rect.bottom + 4));
    } else {
      coords.bottom = Math.max(margin, Math.round(vh - rect.top + 4));
    }

    if (nextAlign === 'right') {
      const rawRight = Math.round(vw - rect.right);
      coords.right = Math.max(margin, Math.min(rawRight, Math.max(margin, vw - estW - margin)));
    } else {
      coords.left = Math.max(margin, Math.min(Math.round(rect.left), Math.max(margin, vw - estW - margin)));
    }

    setMenuSide(nextSide);
    setMenuAlign(nextAlign);
    setMenuCoords(coords);
    return true;
  }, [align, minMenuWidth]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (rootRef.current?.contains(target) || menuRef.current?.contains(target)) {
        return;
      }
      setOpen(false);
    };
    const onScroll = (e: Event) => {
      if (menuRef.current?.contains(e.target as Node)) return;
      if (!updateMenuLayout()) {
        setOpen(false);
      }
    };
    const onResize = () => {
      updateMenuLayout();
    };
    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('scroll', onScroll, true);
    window.addEventListener('resize', onResize);
    window.addEventListener('keydown', onWindowKeyDown, true);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('scroll', onScroll, true);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('keydown', onWindowKeyDown, true);
    };
  }, [open, updateMenuLayout]);

  useLayoutEffect(() => {
    if (open) {
      updateMenuLayout();
    }
  }, [open, updateMenuLayout]);

  useEffect(() => {
    const idx = options.findIndex((o) => o.value === value);
    if (idx >= 0) setActiveIndex(idx);
  }, [value, options]);

  useEffect(() => {
    if (!open) return;
    optionRefs.current[activeIndex]?.scrollIntoView?.({ block: 'nearest' });
  }, [open, activeIndex]);

  useEffect(() => {
    return () => {
      if (typeAheadRef.current.timer !== null) {
        window.clearTimeout(typeAheadRef.current.timer);
      }
    };
  }, []);

  const commit = (idx: number, returnFocus = true) => {
    const opt = options[idx];
    if (!opt) return;
    onChange(opt.value);
    setOpen(false);
    if (returnFocus) triggerRef.current?.focus();
  };

  const openMenu = (viaKeyboard: boolean, initialIndex?: number) => {
    if (disabled || options.length === 0) return;
    updateMenuLayout();
    setInstant(viaKeyboard);
    const currentIdx = Math.max(
      0,
      options.findIndex((o) => o.value === value)
    );
    setActiveIndex(initialIndex ?? currentIdx);
    setOpen(true);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (disabled) return;

    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openMenu(true);
      }
      return;
    }

    if (e.key === 'Escape' || e.key === 'Tab') {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        e.nativeEvent?.stopImmediatePropagation?.();
      }
      setOpen(false);
      if (e.key === 'Escape') triggerRef.current?.focus();
      return;
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % options.length);
      return;
    }

    if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + options.length) % options.length);
      return;
    }

    if (e.key === 'Home') {
      e.preventDefault();
      setActiveIndex(0);
      return;
    }

    if (e.key === 'End') {
      e.preventDefault();
      setActiveIndex(options.length - 1);
      return;
    }

    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      commit(activeIndex, true);
      return;
    }

    if (e.key.length === 1 && !e.metaKey && !e.ctrlKey && !e.altKey) {
      e.preventDefault();
      const ta = typeAheadRef.current;
      const ch = e.key.toLowerCase();
      ta.buf += ch;
      if (ta.timer !== null) window.clearTimeout(ta.timer);
      ta.timer = window.setTimeout(() => {
        ta.buf = '';
      }, 450);
      let matchIdx = options.findIndex((o) => o.label.toLowerCase().startsWith(ta.buf));
      if (matchIdx < 0 && ta.buf.split('').every((c) => c === ch)) {
        for (let step = 1; step <= options.length; step++) {
          const cand = (activeIndex + step) % options.length;
          if (options[cand].label.toLowerCase().startsWith(ch)) {
            matchIdx = cand;
            break;
          }
        }
      }
      if (matchIdx >= 0) setActiveIndex(matchIdx);
    }
  };

  const menuStyle: React.CSSProperties = menuCoords
    ? {
        top: menuCoords.top,
        bottom: menuCoords.bottom,
        left: menuCoords.left,
        right: menuCoords.right,
        minWidth: `min(${menuCoords.minWidth}px, calc(100vw - 24px))`,
        maxHeight: menuCoords.maxHeight,
      }
    : {
        top: 0,
        left: 0,
        minWidth: `min(${minMenuWidth}px, calc(100vw - 24px))`,
      };

  const menuNode = (
    <div
      ref={menuRef}
      id={listboxId}
      role="listbox"
      aria-label={ariaLabel}
      aria-hidden={!open}
      data-open={open ? 'true' : 'false'}
      data-align={menuAlign}
      data-side={menuSide}
      data-instant={instant ? 'true' : 'false'}
      className={`sbx-select-menu ${mono ? 'mono' : ''}`}
      style={menuStyle}
    >
      {options.map((opt, idx) => {
        const selected = opt.value === value;
        const active = idx === activeIndex;
        return (
          <button
            key={String(opt.value)}
            ref={(el) => {
              optionRefs.current[idx] = el;
            }}
            id={`${listboxId}-opt-${idx}`}
            type="button"
            role="option"
            tabIndex={-1}
            aria-selected={selected}
            className={`sbx-select-option ${active ? 'active' : ''} ${selected ? 'selected' : ''}`}
            onMouseEnter={() => setActiveIndex(idx)}
            onClick={() => commit(idx, true)}
          >
            <span className="sbx-select-option-label">{opt.label}</span>
            <span className="sbx-select-option-meta">
              {opt.hint && <span className="sbx-select-option-hint">{opt.hint}</span>}
              <span className="sbx-select-check" aria-hidden="true">
                {selected && <IconCheck size={12} />}
              </span>
            </span>
          </button>
        );
      })}
    </div>
  );

  return (
    <div
      ref={rootRef}
      className={`sbx-select-root ${className}`}
      onKeyDown={handleKeyDown}
    >
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        aria-label={ariaLabel}
        aria-activedescendant={open && options[activeIndex] ? `${listboxId}-opt-${activeIndex}` : undefined}
        disabled={disabled}
        className={`sbx-select-trigger ${mono ? 'mono' : ''}`}
        data-open={open ? 'true' : 'false'}
        onClick={() => (open ? setOpen(false) : openMenu(false))}
      >
        <span className="sbx-select-value">{selectedOption?.label ?? ''}</span>
        <span className="sbx-select-chevron" aria-hidden="true">
          <IconChevronDown size={12} />
        </span>
      </button>

      {typeof document !== 'undefined' ? createPortal(menuNode, document.body) : menuNode}
    </div>
  );
}
