import React, { useLayoutEffect, useMemo, useRef } from 'react';
import { highlightCode } from '../dom/highlight';

export interface CodeEditorProps {
  ariaLabel: string;
  language: 'yaml' | 'json';
  value: string;
  onChange: (value: string) => void;
  rows?: number;
  placeholder?: string;
  disabled?: boolean;
  readOnly?: boolean;
  className?: string;
}

export function CodeEditor({
  ariaLabel,
  language,
  value,
  onChange,
  rows = 8,
  placeholder,
  disabled = false,
  readOnly = false,
  className = '',
}: CodeEditorProps): React.ReactElement {
  const mirrorRef = useRef<HTMLPreElement | null>(null);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);

  const lineCount = useMemo(() => (value ? value.split('\n').length : 1), [value]);

  const jsonState = useMemo(() => {
    if (language !== 'json') return null;
    const trimmed = value.trim();
    if (!trimmed) return null;
    try {
      JSON.parse(trimmed);
      return { valid: true as const };
    } catch {
      return { valid: false as const };
    }
  }, [language, value]);

  const highlightedHtml = useMemo(() => {
    // Trailing space prevents collapsed final empty lines when value ends with '\n'.
    const mirrorSource = value.endsWith('\n') ? `${value} ` : value || ' ';
    return highlightCode(language, mirrorSource);
  }, [language, value]);

  const syncScroll = () => {
    const ta = inputRef.current;
    const pre = mirrorRef.current;
    if (!ta || !pre) return;
    pre.scrollTop = ta.scrollTop;
    pre.scrollLeft = ta.scrollLeft;
  };

  useLayoutEffect(() => {
    syncScroll();
  }, [value]);

  return (
    <div
      className={`sbx-code-editor ${disabled ? 'is-disabled' : ''} ${className}`.trim()}
      data-lang={language}
      style={{ '--code-rows': rows } as React.CSSProperties}
    >
      <div className="sbx-code-editor-bar">
        <span className="sbx-code-editor-lang mono">{language.toUpperCase()}</span>
        <div className="sbx-code-editor-meta mono tabular">
          {jsonState !== null && (
            <span
              className={`sbx-code-editor-status ${jsonState.valid ? 'is-valid' : 'is-invalid'}`}
            >
              {jsonState.valid ? 'Valid JSON' : 'Invalid JSON'}
            </span>
          )}
          <span>
            {lineCount} {lineCount === 1 ? 'line' : 'lines'}
          </span>
        </div>
      </div>

      <div className="sbx-code-editor-body">
        <pre
          ref={mirrorRef}
          aria-hidden="true"
          data-testid="code-editor-mirror"
          className="sbx-code-editor-mirror"
          dangerouslySetInnerHTML={{ __html: highlightedHtml }}
        />
        <textarea
          ref={inputRef}
          aria-label={ariaLabel}
          className="sbx-code-editor-input"
          rows={rows}
          value={value}
          placeholder={placeholder}
          disabled={disabled}
          readOnly={readOnly}
          spellCheck={false}
          autoCapitalize="off"
          autoComplete="off"
          autoCorrect="off"
          wrap="off"
          onScroll={syncScroll}
          onChange={(e) => {
            if (disabled || readOnly) return;
            onChange(e.target.value);
          }}
        />
      </div>
    </div>
  );
}
