import React, {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import {
  createChange,
  createInputHistory,
  definePrimitive,
  isComposing,
  position,
} from '@ui-sdk/core';
import { usePart, usePrimitive } from '@ui-sdk/react/primitive';
import type { SignalType } from '../dom/brand';
import {
  getSiqlCompletions,
  highlightSiql,
  type SiqlSuggestion,
  type SiqlSuggestionKind,
} from '../dom/siql';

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
  inputProps?: React.InputHTMLAttributes<HTMLInputElement> & {
    ref?: React.Ref<HTMLInputElement>;
  };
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

interface SiqlEditorPrimitiveOptions {
  value?: string;
  onValueChange?: (value: string) => void;
  onSubmit?: () => void;
  history?: readonly string[];
  atHistoryEdge?: (direction: 'up' | 'down', event: KeyboardEvent) => boolean;
}

interface SiqlEditorPrimitiveState {
  value: string;
}

const siqlEditorPrimitive = definePrimitive({
  name: 'siql-editor',
  controlled: ['value'],
  options: {
    value: 'string',
    onValueChange: 'callback',
    onSubmit: 'callback',
    history: 'value',
    atHistoryEdge: 'callback',
  },
  state: (options: SiqlEditorPrimitiveOptions): SiqlEditorPrimitiveState => ({
    value: options.value ?? '',
  }),
  sync: (options: SiqlEditorPrimitiveOptions): Partial<SiqlEditorPrimitiveState> =>
    options.value !== undefined ? { value: options.value } : {},
  api: (context) => {
    const change = createChange(context);
    const history = createInputHistory<string>({
      entries: () => context.options().history ?? [],
      read: () => context.store.get().value,
      write: (next) => change('value', next, { reason: 'imperative' }),
      atEdge: (direction, event) =>
        context.options().atHistoryEdge?.(direction, event) ?? true,
    });
    return {
      setValue: (next: string) => change('value', next, { reason: 'imperative' }),
      submit: () => {
        context.options().onSubmit?.();
        return true;
      },
      clear: () => change('value', '', { reason: 'imperative' }),
      history,
    };
  },
  slots: (slot) => ({
    root: slot({}),
    input: slot({}),
  }),
  agent: {
    actions: ['setValue', 'submit', 'clear'],
  },
});

function assignInputRef(
  ref: React.Ref<HTMLInputElement> | undefined,
  el: HTMLInputElement | null,
): void {
  if (!ref) return;
  if (typeof ref === 'function') {
    ref(el);
  } else {
    (ref as React.MutableRefObject<HTMLInputElement | null>).current = el;
  }
}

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
  inputProps,
}: SiqlEditorProps) {
  const listboxId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const mirrorRef = useRef<HTMLPreElement>(null);
  const popupRef = useRef<HTMLDivElement>(null);
  const optionRefs = useRef<Array<HTMLDivElement | null>>([]);
  const pendingCaretRef = useRef<number | null>(null);
  const historyRef = useRef<string[]>([]);

  const [cursor, setCursor] = useState(value.length);
  const [popupOpen, setPopupOpen] = useState(false);
  const [forcedOpen, setForcedOpen] = useState(false);
  const [navigatedByArrow, setNavigatedByArrow] = useState(false);
  const [activeIdx, setActiveIdx] = useState(0);
  const [popupSide, setPopupSide] = useState<'bottom' | 'top'>('bottom');
  const [instantOpen, setInstantOpen] = useState(false);

  const handleSubmit = useCallback(() => {
    const trimmed = value.trim();
    if (trimmed && historyRef.current[historyRef.current.length - 1] !== trimmed) {
      historyRef.current = [...historyRef.current.slice(-29), trimmed];
    }
    onSubmit?.();
  }, [onSubmit, value]);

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
    [
      value,
      cursor,
      mode,
      defaultSignal,
      enableFindingsSource,
      observedFields,
      observedValues,
      forcedOpen,
    ],
  );

  const visibleItems =
    popupOpen && (enableCompletions || forcedOpen) ? completions.items : [];
  const isMenuVisible = visibleItems.length > 0;

  const primitiveHandle = usePrimitive(siqlEditorPrimitive, {
    value,
    onValueChange: (next) => {
      if (next !== value) {
        onChange(next);
      }
    },
    onSubmit: handleSubmit,
    history: historyRef.current,
    atHistoryEdge: () => !isMenuVisible && !inputProps,
  });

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
    if (!isMenuVisible) return;
    const anchorEl = rootRef.current;
    const popupEl = popupRef.current;
    if (anchorEl) {
      const rect = anchorEl.getBoundingClientRect();
      if (rect.width > 0 || rect.height > 0) {
        const spaceBelow = window.innerHeight - rect.bottom;
        const spaceAbove = rect.top;
        setPopupSide(spaceBelow < 220 && spaceAbove > spaceBelow ? 'top' : 'bottom');
        if (popupEl) {
          const stopPosition = position(anchorEl, popupEl, {
            side: 'bottom',
            align: 'start',
            sideOffset: 5,
            collisionPadding: 12,
          });
          return () => stopPosition();
        }
      }
    }
    return undefined;
  }, [isMenuVisible]);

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
        replaceStart +
        (item.cursorOffset !== undefined ? item.cursorOffset : item.insertText.length);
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
    [completions, onChange, value],
  );

  useEffect(() => {
    if (autoFocus) {
      inputRef.current?.focus();
    }
  }, [autoFocus]);

  // Keep refs fresh for capture-phase keydown coordination with CommandInput when embedded
  const keyStateRef = useRef({
    value,
    visibleItems,
    activeIdx,
    navigatedByArrow,
    forcedOpen,
    popupOpen,
    hasInputProps: Boolean(inputProps),
    hasOnSubmit: Boolean(onSubmit),
    applySuggestion,
    handleSubmit,
    historyApi: primitiveHandle.api.history,
  });
  keyStateRef.current = {
    value,
    visibleItems,
    activeIdx,
    navigatedByArrow,
    forcedOpen,
    popupOpen,
    hasInputProps: Boolean(inputProps),
    hasOnSubmit: Boolean(onSubmit),
    applySuggestion,
    handleSubmit,
    historyApi: primitiveHandle.api.history,
  };

  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;

    const onCaptureKeyDown = (e: KeyboardEvent) => {
      if (isComposing(e)) return;
      const st = keyStateRef.current;

      if ((e.ctrlKey || e.metaKey) && (e.key === ' ' || e.code === 'Space')) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        const cur = el.selectionStart ?? st.value.length;
        setCursor(cur);
        setForcedOpen(true);
        setNavigatedByArrow(true);
        setInstantOpen(true);
        setActiveIdx(0);
        setPopupOpen(true);
        return;
      }

      if (st.visibleItems.length > 0) {
        if (e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setPopupOpen(false);
          setForcedOpen(false);
          setNavigatedByArrow(false);
          return;
        }
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setInstantOpen(true);
          setNavigatedByArrow(true);
          setActiveIdx((prev) => (prev + 1) % st.visibleItems.length);
          return;
        }
        if (e.key === 'ArrowUp') {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setInstantOpen(true);
          setNavigatedByArrow(true);
          setActiveIdx((prev) => (prev - 1 + st.visibleItems.length) % st.visibleItems.length);
          return;
        }
        if (e.key === 'Tab' && !e.shiftKey) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          const chosen = st.visibleItems[st.activeIdx] ?? st.visibleItems[0];
          if (chosen) st.applySuggestion(chosen);
          return;
        }
        if (
          e.key === 'Enter' &&
          !(e.ctrlKey || e.metaKey) &&
          (st.navigatedByArrow || st.forcedOpen)
        ) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          const chosen = st.visibleItems[st.activeIdx] ?? st.visibleItems[0];
          if (chosen) st.applySuggestion(chosen);
          return;
        }
      }

      if (st.hasInputProps && e.key === 'Enter' && !(e.ctrlKey || e.metaKey) && st.hasOnSubmit) {
        st.handleSubmit();
      }

      if (!st.hasInputProps) {
        if (
          (e.key === 'ArrowUp' || e.key === 'ArrowDown') &&
          !e.altKey &&
          !e.ctrlKey &&
          !e.metaKey
        ) {
          if (st.historyApi.keydown(e)) {
            e.preventDefault();
            return;
          }
        }
        if (e.key === 'Enter' && (e.ctrlKey || e.metaKey || !e.shiftKey)) {
          if (st.popupOpen) {
            setPopupOpen(false);
            setForcedOpen(false);
            setNavigatedByArrow(false);
          }
          if (st.hasOnSubmit) {
            e.preventDefault();
            st.handleSubmit();
          }
        }
      }
    };

    el.addEventListener('keydown', onCaptureKeyDown, { capture: true });
    return () => el.removeEventListener('keydown', onCaptureKeyDown, { capture: true });
  }, []);

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const next = e.target.value;
    const nextPos = e.target.selectionStart ?? next.length;
    setCursor(nextPos);
    if (!isComposing(e)) {
      setForcedOpen(false);
      setNavigatedByArrow(false);
      setInstantOpen(false);
      setActiveIdx(0);
      setPopupOpen(true);
    }
    onChange(next);
    syncScroll();
  };

  const activeOptionId =
    isMenuVisible && visibleItems[activeIdx]
      ? `${listboxId}-opt-${activeIdx}`
      : externalActiveDescendant;

  const mergedInputRef = useCallback(
    (el: HTMLInputElement | null) => {
      inputRef.current = el;
      assignInputRef(inputProps?.ref, el);
    },
    [inputProps?.ref],
  );

  const rootClassName = `sbx-siql-editor ${compact ? 'sbx-siql-editor-compact' : ''} ${
    bare ? 'sbx-siql-editor-bare' : ''
  } ${invalid ? 'sbx-siql-editor-invalid' : ''}`;

  const inputElementProps: React.InputHTMLAttributes<HTMLInputElement> & {
    ref?: React.Ref<HTMLInputElement>;
  } = inputProps
    ? {
        ...inputProps,
        ref: mergedInputRef,
        type: 'text',
        'aria-label': ariaLabel,
        'aria-autocomplete': 'list',
        ...(isMenuVisible
          ? {
              'aria-expanded': true,
              'aria-controls': listboxId,
              'aria-activedescendant': activeOptionId,
            }
          : externalActiveDescendant !== undefined
          ? {
              'aria-activedescendant': externalActiveDescendant,
            }
          : {}),
        spellCheck: false,
        autoComplete: 'off',
        autoCorrect: 'off',
        autoCapitalize: 'off',
        className: [inputProps.className, 'sbx-siql-input'].filter(Boolean).join(' '),
        placeholder,
        value,
        onChange: (e) => {
          handleInputChange(e);
          inputProps.onChange?.(e);
        },
        onScroll: (e) => {
          syncScroll();
          inputProps.onScroll?.(e);
        },
        onSelect: (e) => {
          setCursor(e.currentTarget.selectionStart ?? value.length);
          syncScroll();
          inputProps.onSelect?.(e);
        },
        onClick: (e) => {
          setCursor(e.currentTarget.selectionStart ?? value.length);
          syncScroll();
          inputProps.onClick?.(e);
        },
        onKeyUp: (e) => {
          if (
            e.key === 'ArrowLeft' ||
            e.key === 'ArrowRight' ||
            e.key === 'Home' ||
            e.key === 'End'
          ) {
            setCursor(e.currentTarget.selectionStart ?? value.length);
            syncScroll();
          }
          inputProps.onKeyUp?.(e);
        },
        onBlur: (e) => {
          setPopupOpen(false);
          setForcedOpen(false);
          setNavigatedByArrow(false);
          inputProps.onBlur?.(e);
        },
      }
    : {
        ref: inputRef,
        type: 'text',
        'aria-label': ariaLabel,
        'aria-autocomplete': 'list',
        'aria-expanded': isMenuVisible,
        'aria-controls': isMenuVisible ? listboxId : undefined,
        'aria-activedescendant': activeOptionId,
        spellCheck: false,
        autoComplete: 'off',
        autoCorrect: 'off',
        autoCapitalize: 'off',
        className: 'sbx-siql-input',
        placeholder,
        value,
        onChange: handleInputChange,
        onScroll: syncScroll,
        onSelect: (e) => {
          setCursor(e.currentTarget.selectionStart ?? value.length);
          syncScroll();
        },
        onClick: (e) => {
          setCursor(e.currentTarget.selectionStart ?? value.length);
          syncScroll();
        },
        onKeyUp: (e) => {
          if (
            e.key === 'ArrowLeft' ||
            e.key === 'ArrowRight' ||
            e.key === 'Home' ||
            e.key === 'End'
          ) {
            setCursor(e.currentTarget.selectionStart ?? value.length);
            syncScroll();
          }
        },
        onBlur: () => {
          setPopupOpen(false);
          setForcedOpen(false);
          setNavigatedByArrow(false);
        },
      };

  const editorContent = (
    <>
      <pre
        ref={mirrorRef}
        aria-hidden="true"
        data-testid="siql-highlight-mirror"
        className="sbx-siql-mirror"
        dangerouslySetInnerHTML={{ __html: highlightedHtml || '' }}
      />
      {inputProps ? (
        <input {...inputElementProps} />
      ) : (
        usePart(primitiveHandle, 'input', {}, inputElementProps, 'input')
      )}

      <div
        ref={popupRef}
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
    </>
  );

  return usePart(
    primitiveHandle,
    'root',
    {},
    {
      ref: rootRef,
      className: rootClassName,
      style,
      children: editorContent,
    },
    'div',
  );
}
