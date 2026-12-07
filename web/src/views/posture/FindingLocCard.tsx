import { useMemo, useState } from 'react';
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from '@ui-sdk/react/collapsible';
import { highlightCode } from '@siembox/ui/dom';
import { IconScans } from '@siembox/ui/react';
import type { ScanFinding } from '../../types';
import { detectSnippetLang, sevBadgeClass } from './postureUtils';

export interface FindingLocCardProps {
  finding: ScanFinding;
  defaultExpanded: boolean;
  onOpenScans?: () => void;
}

export function FindingLocCard({ finding, defaultExpanded, onOpenScans }: FindingLocCardProps) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const lang = useMemo(() => detectSnippetLang(finding.file_path), [finding.file_path]);
  const snippetLines = useMemo(
    () => (finding.code_snippet ? finding.code_snippet.split('\n') : []),
    [finding.code_snippet]
  );
  const startLineNum =
    finding.snippet_start_line && finding.snippet_start_line > 0
      ? finding.snippet_start_line
      : finding.start_line && finding.start_line > 0
      ? finding.start_line
      : 1;

  return (
    <Collapsible
      open={expanded}
      onOpenChange={(next) => setExpanded(next)}
      className="sbx-dossier-finding"
    >
      <CollapsibleTrigger type="button" className="sbx-dossier-finding-head" style={{ width: '100%' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flex: 1 }}>
          <span className={`sbx-badge ${sevBadgeClass(finding.severity)}`}>
            {finding.severity.toUpperCase()}
          </span>
          <span className="sbx-badge sbx-badge-low">{finding.category.toUpperCase()}</span>
          <span className="sbx-dossier-finding-title">{finding.title}</span>
        </div>
        <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)', flexShrink: 0 }}>
          {finding.scanner}
        </span>
      </CollapsibleTrigger>

      <CollapsiblePanel className="sbx-dossier-finding-body">
        {finding.file_path && (
          <div
            className="mono sbx-wrap-anywhere"
            style={{
              fontSize: 11,
              color: 'var(--text-secondary)',
              display: 'flex',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap',
            }}
          >
            <span>
              {finding.file_path}
              {finding.start_line ? `:${finding.start_line}` : ''}
            </span>
            {finding.commit_sha && (
              <span style={{ color: 'var(--text-muted)' }}>
                commit {finding.commit_sha.slice(0, 10)}
              </span>
            )}
          </div>
        )}

        {finding.code_snippet && snippetLines.length > 0 && (
          <div className="sbx-loc-block mono" data-testid={`dossier-loc-${finding.id}`}>
            {snippetLines.map((line, idx) => {
              const lineNum = startLineNum + idx;
              const isOffending = Boolean(finding.start_line && lineNum === finding.start_line);
              return (
                <div
                  key={lineNum}
                  data-testid={`loc-line-${lineNum}`}
                  data-highlighted={isOffending ? 'true' : 'false'}
                  className="sbx-loc-line"
                >
                  <span className="sbx-loc-gutter">{lineNum}</span>
                  <span
                    className="sbx-loc-code"
                    dangerouslySetInnerHTML={{
                      __html: line ? highlightCode(lang, line) : '&nbsp;',
                    }}
                  />
                </div>
              );
            })}
          </div>
        )}

        {finding.endpoint_url && (
          <div className="sbx-dossier-proof mono">
            <span className="sbx-dossier-proof-label">DAST Endpoint</span>
            <span>{finding.endpoint_url}</span>
          </div>
        )}

        {finding.resource_id && (
          <div className="sbx-dossier-proof mono">
            <span className="sbx-dossier-proof-label">Cloud Resource</span>
            <span>{finding.resource_id}</span>
          </div>
        )}

        {finding.package && (
          <div className="mono sbx-wrap-anywhere" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
            {finding.package} {finding.installed_version ?? ''}
            {finding.fixed_version ? ` -> fix ${finding.fixed_version}` : ''}
            {finding.cve ? ` (${finding.cve})` : ''}
          </div>
        )}

        {finding.remediation && (
          <div className="sbx-wrap-anywhere" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            <strong style={{ color: 'var(--text-primary)' }}>Remediation: </strong>
            {finding.remediation}
          </div>
        )}

        <div
          className="mono"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 8,
            fontSize: 11,
            color: 'var(--text-muted)',
          }}
        >
          <span>
            {[finding.rule_id, finding.cwe, finding.cve, finding.cvss_score ? `CVSS ${finding.cvss_score}` : '']
              .filter(Boolean)
              .join(' · ')}
            {finding.runtime_exposed
              ? ` · Runtime exposed (${finding.runtime_signal_count ?? 0} sig)`
              : ''}
          </span>
          {onOpenScans && (
            <button type="button" className="sbx-btn sbx-btn-xs" onClick={onOpenScans}>
              <IconScans size={11} /> Inspect in Scans
            </button>
          )}
        </div>
      </CollapsiblePanel>
    </Collapsible>
  );
}
