import { useState } from 'react';
import { highlightCode } from '@siembox/ui/dom';
import { IconCopy, Tooltip } from '@siembox/ui/react';
import { useCopyFeedback } from '../../components/shared';
import type { SpanRecord } from '../../types';
import { formatDurationNs, formatNsTimestamp } from '../../utils/format';
import type { SpanMeta } from './tracesUtils';

interface SpanInspectorProps {
  activeSpan: SpanRecord;
  activeSpanMeta?: SpanMeta;
  onFilterService: (service: string) => void;
  onPivotExplorer: (query: string) => void;
}

export function SpanInspector({
  activeSpan,
  activeSpanMeta,
  onFilterService,
  onPivotExplorer,
}: SpanInspectorProps) {
  const [showRawSpanJson, setShowRawSpanJson] = useState(false);
  const { isCopied, copy } = useCopyFeedback();

  const entries: Array<[string, string]> = [
    ['service', activeSpan.service],
    ['trace_id', activeSpan.trace_id],
    ['span_id', activeSpan.span_id],
    ...(activeSpan.parent_span_id
      ? ([['parent_span_id', activeSpan.parent_span_id]] as Array<[string, string]>)
      : []),
    ['duration', formatDurationNs(activeSpan.duration_ns)],
    ...(activeSpan.timestamp
      ? ([['started', formatNsTimestamp(activeSpan.timestamp)]] as Array<[string, string]>)
      : []),
    ['status', activeSpan.status_code || '—'],
    ...Object.entries(activeSpan.attrs ?? {}).map(([k, v]) => [k, String(v ?? '')] as [string, string]),
  ];

  return (
    <div
      key={activeSpan.span_id}
      data-testid="active-span-inspector"
      className="sbx-inspector-enter sbx-traces-inspector"
    >
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 8,
          flexWrap: 'wrap',
        }}
      >
        <span className="mono sbx-wrap-anywhere" style={{ fontWeight: 600 }}>
          {activeSpan.service} :: {activeSpan.operation} ({activeSpan.span_id})
        </span>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          {activeSpanMeta && (
            <Tooltip content="Exclusive self-time excluding child spans">
              <span
                className="sbx-badge sbx-badge-low"
                tabIndex={0}
                aria-label={`Self ${formatDurationNs(activeSpanMeta.selfTimeNs)} — Exclusive self-time`}
              >
                Self {formatDurationNs(activeSpanMeta.selfTimeNs)}
              </span>
            </Tooltip>
          )}
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            aria-pressed={showRawSpanJson}
            onClick={() => setShowRawSpanJson((prev) => !prev)}
          >
            {showRawSpanJson ? 'Structured' : 'Raw JSON'}
          </button>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() =>
              onPivotExplorer(`logs | where trace_id == "${activeSpan.trace_id}" | limit 200`)
            }
          >
            Query Trace Logs in Explorer
          </button>
        </div>
      </div>

      {activeSpan.status_msg && (
        <div className="mono" style={{ color: 'var(--sev-critical-text)', fontSize: 12 }}>
          Status: {activeSpan.status_msg}
        </div>
      )}

      {showRawSpanJson ? (
        <pre
          className="sbx-pre"
          dangerouslySetInnerHTML={{
            __html: highlightCode(
              'json',
              JSON.stringify(
                {
                  span_id: activeSpan.span_id,
                  trace_id: activeSpan.trace_id,
                  parent_span_id: activeSpan.parent_span_id ?? null,
                  service: activeSpan.service,
                  operation: activeSpan.operation,
                  status_code: activeSpan.status_code,
                  duration_ns: activeSpan.duration_ns,
                  attrs: activeSpan.attrs ?? {},
                },
                null,
                2,
              ),
            ),
          }}
        />
      ) : (
        <>
          <dl className="sbx-traces-attr-dl">
            {entries.map(([k, v]) => {
              const lowerKey = k.toLowerCase();
              const isService = lowerKey === 'service';
              const isHost = lowerKey === 'host' || lowerKey === 'host.name';
              const isIp =
                lowerKey === 'src_ip' ||
                lowerKey === 'client.address' ||
                lowerKey === 'net.peer.ip';
              const isUrl =
                lowerKey === 'http.target' || lowerKey === 'url' || lowerKey === 'http.url';
              const isTrace = lowerKey === 'trace_id';
              const isSpan = lowerKey === 'span_id';

              return (
                <div key={k} className="sbx-traces-attr-row">
                  <dt className="sbx-traces-attr-key" title={k}>
                    {k}
                  </dt>
                  <dd className="sbx-traces-attr-val">{v || '—'}</dd>
                  <div className="sbx-traces-attr-actions">
                    {v && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        aria-label={`Copy ${k}`}
                        onClick={() => void copy(v, k)}
                      >
                        <IconCopy size={11} /> {isCopied(k) ? 'Copied' : 'Copy'}
                      </button>
                    )}
                    {v && isService && (
                      <>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          onClick={() => onFilterService(v)}
                        >
                          Filter Traces
                        </button>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-xs"
                          aria-label={`Explorer — filter ${k}`}
                          onClick={() =>
                            onPivotExplorer(`logs | where service == "${v}" | limit 200`)
                          }
                        >
                          Explorer
                        </button>
                      </>
                    )}
                    {v && isHost && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        aria-label={`Explorer — filter ${k}`}
                        onClick={() => onPivotExplorer(`logs | where host == "${v}" | limit 200`)}
                      >
                        Explorer
                      </button>
                    )}
                    {v && isIp && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        aria-label={`Explorer — filter ${k}`}
                        onClick={() =>
                          onPivotExplorer(
                            `logs | where attrs.src_ip == "${v}" or message contains "${v}" | limit 200`,
                          )
                        }
                      >
                        Explorer
                      </button>
                    )}
                    {v && isUrl && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        aria-label={`Explorer — filter ${k}`}
                        onClick={() => onPivotExplorer(`logs | search "${v}" | limit 200`)}
                      >
                        Explorer
                      </button>
                    )}
                    {v && isTrace && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        aria-label={`Explorer — filter ${k}`}
                        onClick={() =>
                          onPivotExplorer(`logs | where trace_id == "${v}" | limit 200`)
                        }
                      >
                        Explorer
                      </button>
                    )}
                    {v && isSpan && (
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        aria-label={`Explorer — filter ${k}`}
                        onClick={() =>
                          onPivotExplorer(
                            `logs | where trace_id == "${activeSpan.trace_id}" and span_id == "${v}" | limit 200`,
                          )
                        }
                      >
                        Explorer
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </dl>
          {Object.keys(activeSpan.attrs ?? {}).length === 0 && (
            <div className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              No span attributes recorded for this span.
            </div>
          )}
        </>
      )}
    </div>
  );
}
