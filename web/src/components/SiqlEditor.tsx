import React, { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { SignalType } from '../types';
import {
  getSiqlCompletions,
  highlightSiql,
  type SiqlSuggestion,
  type SiqlSuggestionKind,
} from '../utils/siql';

export interface SiqlEditorProps {
  value: string;
  onChange: (next: string) => void;
  onSubmit?: () => void;
  ariaLabel: string;
  placeholder?: string;
  mode?: 'query' | 'filter';
  defaultSignal?: SignalType | 'findings';
  enableFindingsSource?: boolean;
  enableCompletions?: boolean;
  observedFields?: string[];
  observedValues?: Record<string, string[]>;
  compact?: boolean;
  bare?: boolean;
  autoFocus?: boolean;
  externalActiveDescendant?: string;
  invalid?: boolean;
  style?: React.CSSProperties;
}

const KIND_BADGE_LABEL: Record<SiqlSuggestionKind, string> = {
  source: 'src',
  stage: 'pipe',
  field: 'field',
  operator: 'op',
  function: 'fn',
  value: 'val',
  keyword: 'kw',
};

export function SiqlEditor({
  value,
  onChange,
  onSubmit,
  ariaLabel,
  placeholder,
  mode = 'query',
  defaultSignal = 'logs',
  enableFindingsSource = true,
  enableCompletions = true,
  observedFields,
  observedValues,
  compact = false,
  bare = false,
  autoFocus = false,
  externalActiveDescendant,
  invalid = false,
  style,
}: SiqlEditorProps) {
  const listboxId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const mirrorRef = useRef<HTMLPreElement>(null);
  const optionRefs = useRef<Array<HTMLDivElement | null>>([]);
  const pendingCaretRef = useRef<number | null>(null);

  const [cursor, setCursor] = useState(value.length);
  const [popupOpen, setPopupOpen] = useState(false);
  const [forcedOpen, setForcedOpen] = useState(false);
  const [navigatedByArrow, setNavigatedByArrow] = useState(false);
  const [activeIdx, setActiveIdx] = useState(0);
  const [popupSide, setPopupSide] = useState<'bottom' | 'top'>('bottom');
  const [instantOpen, setInstantOpen] = useState(false);

  const highlightedHtml = useMemo(() => highlightSiql(value), [value]);

  const completions = useMemo(
    () =>
      getSiqlCompletions(value, cursor, {
        mode,
        defaultSignal,
        enableFindingsSource,
        observedFields,
        observedValues,
        force: forcedOpen,
      }),
    [value, cursor, mode, defaultSignal, enableFindingsSource, observedFields, observedValues, forcedOpen]
  );

  const visibleItems = popupOpen && (enableCompletions || forcedOpen) ? completions.items : [];

  const syncScroll = useCallback(() => {
    if (inputRef.current && mirrorRef.current) {
      mirrorRef.current.scrollLeft = inputRef.current.scrollLeft;
    }
  }, []);

  useLayoutEffect(() => {
    if (pendingCaretRef.current !== null && inputRef.current) {
      const pos = pendingCaretRef.current;
      pendingCaretRef.current = null;
      inputRef.current.focus();
      inputRef.current.setSelectionRange(pos, pos);
      setCursor(pos);
    }
    syncScroll();
  }, [value, syncScroll]);

  useEffect(() => {
    if (!popupOpen) return;
    const el = rootRef.current;
    if (el) {
      const rect = el.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom;
      const spaceAbove = rect.top;
      setPopupSide(spaceBelow < 220 && spaceAbove > spaceBelow ? 'top' : 'bottom');
    }
  }, [popupOpen]);

  useEffect(() => {
    if (!popupOpen) return;
    optionRefs.current[activeIdx]?.scrollIntoView?.({ block: 'nearest' });
  }, [popupOpen, activeIdx]);

  useEffect(() => {
    if (activeIdx >= completions.items.length && completions.items.length > 0) {
      setActiveIdx(0);
    }
  }, [activeIdx, completions.items.length]);

  const applySuggestion = useCallback(
    (item: SiqlSuggestion) => {
      const { replaceStart, replaceEnd } = completions;
      const nextVal =
        value.slice(0, replaceStart) + item.insertText + value.slice(replaceEnd);
      const nextCaret =
        replaceStart + (item.cursorOffset !== undefined ? item.cursorOffset : item.insertText.length);
      pendingCaretRef.current = nextCaret;
      onChange(nextVal);

      // Keep autocomplete warm if the inserted snippet placed the caret inside quotes or parens,
      // or added a trailing space ready for the next clause; otherwise close cleanly.
      const keepWarm =
        item.cursorOffset !== undefined || item.insertText.endsWith(' ');
      setPopupOpen(keepWarm);
      setForcedOpen(false);
      setNavigatedByArrow(false);
      setActiveIdx(0);
    },
    [completions, onChange, value]
  );

  useEffect(() => {
    if (autoFocus) {
      inputRef.current?.focus();
    }
  }, [autoFocus]);

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const next = e.target.value;
    const nextPos = e.target.selectionStart ?? next.length;
    setCursor(nextPos);
    setForcedOpen(false);
    setNavigatedByArrow(false);
    setInstantOpen(false);
    setActiveIdx(0);
    setPopupOpen(true);
    onChange(next);
    syncScroll();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    // Ctrl+Space explicitly opens context completions with 0ms snap
    if ((e.ctrlKey || e.metaKey) && (e.key === ' ' || e.code === 'Space')) {
      e.preventDefault();
      const cur = e.currentTarget.selectionStart ?? value.length;
      setCursor(cur);
      setForcedOpen(true);
      setNavigatedByArrow(true);
      setInstantOpen(true);
      setActiveIdx(0);
      setPopupOpen(true);
      return;
    }

    if (e.key === 'Escape' && visibleItems.length > 0) {
      e.preventDefault();
      e.stopPropagation();
      e.nativeEvent?.stopImmediatePropagation?.();
      setPopupOpen(false);
      setForcedOpen(false);
      setNavigatedByArrow(false);
      return;
    }

    if (visibleItems.length > 0) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        e.stopPropagation();
        setInstantOpen(true);
        setNavigatedByArrow(true);
        setActiveIdx((prev) => (prev + 1) % visibleItems.length);
        return;
      }
      if (e.key === 'ArrowUp') {
        e.preventDefault();
        e.stopPropagation();
        setInstantOpen(true);
        setNavigatedByArrow(true);
        setActiveIdx((prev) => (prev - 1 + visibleItems.length) % visibleItems.length);
        return;
      }
      if (e.key === 'Tab' && !e.shiftKey) {
        e.preventDefault();
        e.stopPropagation();
        const chosen = visibleItems[activeIdx] ?? visibleItems[0];
        if (chosen) applySuggestion(chosen);
        return;
      }
      if (e.key === 'Enter' && !(e.ctrlKey || e.metaKey) && (navigatedByArrow || forcedOpen)) {
        e.preventDefault();
        e.stopPropagation();
        const chosen = visibleItems[activeIdx] ?? visibleItems[0];
        if (chosen) applySuggestion(chosen);
        return;
      }
    }

    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey || !e.shiftKey)) {
      if (popupOpen) {
        setPopupOpen(false);
        setForcedOpen(false);
        setNavigatedByArrow(false);
      }
      if (onSubmit) {
        e.preventDefault();
        onSubmit();
      }
    }
  };

  const isMenuVisible = visibleItems.length > 0;
  const activeOptionId =
    isMenuVisible && visibleItems[activeIdx]
      ? `${listboxId}-opt-${activeIdx}`
      : externalActiveDescendant;

  return (
    <div
      ref={rootRef}
      className={`sbx-siql-editor ${compact ? 'sbx-siql-editor-compact' : ''} ${
        bare ? 'sbx-siql-editor-bare' : ''
      } ${invalid ? 'sbx-siql-editor-invalid' : ''}`}
      style={style}
    >
      <pre
        ref={mirrorRef}
        aria-hidden="true"
        data-testid="siql-highlight-mirror"
        className="sbx-siql-mirror"
        dangerouslySetInnerHTML={{ __html: highlightedHtml || '' }}
      />
      <input
        ref={inputRef}
        type="text"
        aria-label={ariaLabel}
        aria-autocomplete="list"
        aria-expanded={isMenuVisible}
        aria-controls={isMenuVisible ? listboxId : undefined}
        aria-activedescendant={activeOptionId}
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        className="sbx-siql-input"
        placeholder={placeholder}
        value={value}
        onChange={handleInputChange}
        onKeyDown={handleKeyDown}
        onScroll={syncScroll}
        onSelect={(e) => {
          setCursor(e.currentTarget.selectionStart ?? value.length);
          syncScroll();
        }}
        onClick={(e) => {
          setCursor(e.currentTarget.selectionStart ?? value.length);
          syncScroll();
        }}
        onKeyUp={(e) => {
          if (
            e.key === 'ArrowLeft' ||
            e.key === 'ArrowRight' ||
            e.key === 'Home' ||
            e.key === 'End'
          ) {
            setCursor(e.currentTarget.selectionStart ?? value.length);
            syncScroll();
          }
        }}
        onBlur={() => {
          setPopupOpen(false);
          setForcedOpen(false);
          setNavigatedByArrow(false);
        }}
      />

      <div
        className="sbx-siql-popup"
        aria-hidden={!isMenuVisible}
        data-open={isMenuVisible ? 'true' : 'false'}
        data-side={popupSide}
        data-instant={instantOpen ? 'true' : 'false'}
      >
        <div
          id={listboxId}
          role="listbox"
          aria-label="Autocomplete suggestions"
          aria-hidden={!isMenuVisible}
          data-open={isMenuVisible ? 'true' : 'false'}
          data-instant={instantOpen ? 'true' : 'false'}
          className="sbx-siql-options"
        >
          {visibleItems.map((item, idx) => (
            <div
              key={`${item.kind}:${item.label}:${idx}`}
              id={`${listboxId}-opt-${idx}`}
              ref={(el) => {
                optionRefs.current[idx] = el;
              }}
              role="option"
              aria-selected={idx === activeIdx}
              className={`sbx-siql-option ${idx === activeIdx ? 'active' : ''}`}
              onMouseEnter={() => setActiveIdx(idx)}
              onPointerDown={(e) => {
                // Prevent input blur before selection applies on both mouse and touch
                e.preventDefault();
                applySuggestion(item);
              }}
              onMouseDown={(e) => {
                e.preventDefault();
              }}
            >
              <div className="sbx-siql-option-main">
                <span className={`sbx-siql-kind sbx-siql-kind-${item.kind}`}>
                  {KIND_BADGE_LABEL[item.kind]}
                </span>
                <span className="sbx-siql-option-label mono">{item.label}</span>
              </div>
              <span className="sbx-siql-option-detail">{item.detail}</span>
            </div>
          ))}
        </div>
        {isMenuVisible && (
          <div className="sbx-siql-popup-footer" aria-hidden="true">
            <span>
              <span className="sbx-kbd">Tab</span> accept
            </span>
            <span>
              <span className="sbx-kbd">↑↓</span> select
            </span>
            {onSubmit && (
              <span>
                <span className="sbx-kbd">Ctrl+Enter</span> run
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
