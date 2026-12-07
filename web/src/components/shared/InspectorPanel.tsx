import React, { useMemo, useState } from 'react';
import { highlightCode } from '@siembox/ui/dom';
import { IconCheck, IconClose, IconCode, IconCopy } from '@siembox/ui/react';
import { formatNsTimestamp } from '../../utils/format';
import { useCopyFeedback } from './useCopyFeedback';

export interface InspectorField {
  key: string;
  label?: string;
  value?: unknown;
}

export interface InspectorPanelProps {
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  data: Record<string, unknown> | null;
  fields?: InspectorField[];
  onClose?: () => void;
  closeAriaLabel?: string;
  actions?: React.ReactNode;
  children?: React.ReactNode;
  defaultRaw?: boolean;
  className?: string;
  testId?: string;
}

const TIMESTAMP_KEY_RE =
  /(_ts|^timestamp$|^created_at$|^updated_at$|^resolved_at$|^revoked_at$|^expires_at$|^last_used_at$)$/i;

function formatInspectorValue(key: string, value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (TIMESTAMP_KEY_RE.test(key) && value > 0) {
      return formatNsTimestamp(value);
    }
    return String(value);
  }
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/**
 * Canonical right-side detail inspector with structured `<dl>` rows (auto-formatting nanosecond
 * timestamps into UTC strings), `Copy JSON`, and a `Raw JSON` toggle.
 */
export function InspectorPanel({
  title,
  subtitle,
  data,
  fields,
  onClose,
  closeAriaLabel = 'Close inspector',
  actions,
  children,
  defaultRaw = false,
  className,
  testId,
}: InspectorPanelProps): React.JSX.Element {
  const [showRaw, setShowRaw] = useState(defaultRaw);
  const { isCopied, copy } = useCopyFeedback();

  const jsonText = useMemo(() => JSON.stringify(data ?? {}, null, 2), [data]);
  const highlightedJson = useMemo(
    () => (showRaw ? highlightCode('json', jsonText) : ''),
    [jsonText, showRaw],
  );

  const rows: InspectorField[] = useMemo(() => {
    if (fields) return fields;
    if (!data) return [];
    return Object.entries(data).map(([key, value]) => ({ key, value }));
  }, [data, fields]);

  return (
    <aside
      className={['sbx-inspector-panel', className].filter(Boolean).join(' ')}
      data-testid={testId}
    >
      <div className="sbx-panel-header">
        <div style={{ minWidth: 0 }}>
          <div className="sbx-panel-title sbx-cell-truncate">{title}</div>
          {subtitle && (
            <div className="mono sbx-cell-truncate" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              {subtitle}
            </div>
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => void copy(jsonText, 'json')}
          >
            {isCopied('json') ? <IconCheck size={11} /> : <IconCopy size={11} />}
            {isCopied('json') ? 'Copied' : 'Copy JSON'}
          </button>
          <button
            type="button"
            className={`sbx-btn sbx-btn-xs ${showRaw ? 'sbx-btn-primary' : ''}`}
            aria-pressed={showRaw}
            onClick={() => setShowRaw((prev) => !prev)}
          >
            <IconCode size={11} /> Raw JSON
          </button>
          {onClose && (
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              aria-label={closeAriaLabel}
              onClick={onClose}
            >
              <IconClose size={12} />
            </button>
          )}
        </div>
      </div>

      <div className="sbx-panel-body" style={{ display: 'grid', gap: 10 }}>
        {actions && (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
            {actions}
          </div>
        )}

        {showRaw ? (
          <pre
            className="sbx-pre"
            dangerouslySetInnerHTML={{ __html: highlightedJson }}
          />
        ) : (
          <dl className="sbx-inspector-dl">
            {rows.map((row) => (
              <div key={row.key} className="sbx-inspector-dl-row">
                <dt className="sbx-inspector-dl-key">{row.label ?? row.key}</dt>
                <dd className="sbx-inspector-dl-val">
                  {formatInspectorValue(row.key, row.value)}
                </dd>
              </div>
            ))}
          </dl>
        )}

        {children}
      </div>
    </aside>
  );
}
