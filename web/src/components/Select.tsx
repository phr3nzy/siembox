import React, { useEffect, useId, useRef, useState } from 'react';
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
  const [activeIndex, setActiveIndex] = useState(() =>
    Math.max(
      0,
      options.findIndex((o) => o.value === value)
    )
  );
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const listboxId = useId();
  const typeAheadRef = useRef<{ buf: string; timer: number | null }>({ buf: '', timer: null });

  const selectedOption = options.find((o) => o.value === value) ?? options[0];

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, [open]);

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
    const rect = rootRef.current?.getBoundingClientRect();
    if (rect && typeof window !== 'undefined' && window.innerHeight > 0) {
      const spaceBelow = window.innerHeight - rect.bottom;
      const spaceAbove = rect.top;
      setMenuSide(spaceBelow < 220 && spaceAbove > spaceBelow ? 'top' : 'bottom');
      const estW = Math.max(minMenuWidth, rect.width);
      if (align === 'left' && rect.left + estW > window.innerWidth - 12 && rect.right - estW >= 12) {
        setMenuAlign('right');
      } else if (align === 'right' && rect.right - estW < 12 && rect.left + estW <= window.innerWidth - 12) {
        setMenuAlign('left');
      } else {
        setMenuAlign(align);
      }
    } else {
      setMenuSide('bottom');
      setMenuAlign(align);
    }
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
      if (e.key === 'Escape') e.preventDefault();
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

      <div
        id={listboxId}
        role="listbox"
        aria-label={ariaLabel}
        aria-hidden={!open}
        data-open={open ? 'true' : 'false'}
        data-align={menuAlign}
        data-side={menuSide}
        data-instant={instant ? 'true' : 'false'}
        className={`sbx-select-menu ${mono ? 'mono' : ''}`}
        style={{ minWidth: `min(${minMenuWidth}px, calc(100vw - 24px))` }}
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
    </div>
  );
}
