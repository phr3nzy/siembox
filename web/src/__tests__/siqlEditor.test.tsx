import { useState } from 'react';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { SiqlEditor } from '../components/SiqlEditor';
import { CommandPalette } from '../components/CommandPalette';
import {
  collectObservedSchema,
  evaluateSiqlFilter,
  getSiqlCompletions,
  highlightSiql,
} from '../utils/siql';

function Harness({
  initial = '',
  mode = 'query',
  onSubmit,
  observedValues,
}: {
  initial?: string;
  mode?: 'query' | 'filter';
  onSubmit?: () => void;
  observedValues?: Record<string, string[]>;
}) {
  const [val, setVal] = useState(initial);
  return (
    <SiqlEditor
      ariaLabel="Test SiQL"
      mode={mode}
      value={val}
      onChange={setVal}
      onSubmit={onSubmit}
      observedValues={observedValues}
    />
  );
}

describe('SiQL Highlighting & Context-Aware Autocomplete Engine', () => {
  it('highlights sources, stages, fields, functions, durations, strings, comments, and escapes HTML', () => {
    const html = highlightSiql(
      'logs | where severity == "ERROR" and body contains "<script>" | stats p95(duration_ns) by bin(timestamp, 5m) # check'
    );
    expect(html).toContain('<span class="tok-source">logs</span>');
    expect(html).toContain('<span class="tok-keyword">where</span>');
    expect(html).toContain('<span class="tok-field">severity</span>');
    expect(html).toContain('<span class="tok-string">"ERROR"</span>');
    expect(html).toContain('&lt;script&gt;');
    expect(html).not.toContain('<script>');
    expect(html).toContain('<span class="tok-func">p95</span>');
    expect(html).toContain('<span class="tok-number">5m</span>');
    expect(html).toContain('<span class="tok-comment"># check</span>');

    // Unclosed string mid-typing stays highlighted without breaking
    const partial = highlightSiql('logs | where severity == "ERR');
    expect(partial).toContain('<span class="tok-string">"ERR</span>');
  });

  it('provides context-aware completions across sources, stages, fields, operators, values, and stats aliases', () => {
    // 1. Source completion at query start
    const srcComp = getSiqlCompletions('sp', 2, { mode: 'query' });
    expect(srcComp.items[0]?.label).toBe('spans');

    // 2. Stage completion after pipe
    const stageComp = getSiqlCompletions('logs | st', 9, { mode: 'query' });
    expect(stageComp.items.some((i) => i.label === 'stats')).toBe(true);

    // 3. Signal-specific fields inside spans where clause
    const spanFields = getSiqlCompletions('spans | where dur', 17, { mode: 'query' });
    expect(spanFields.items[0]?.label).toBe('duration_ns');

    // 4. Operators after field
    const ops = getSiqlCompletions('logs | where severity ', 22, { mode: 'query' });
    expect(ops.items.map((i) => i.label)).toContain('==');
    expect(ops.items.map((i) => i.label)).toContain('contains');

    // 5. Enum + observed values inside open string literal
    const strComp = getSiqlCompletions('logs | where service == "check', 30, {
      mode: 'query',
      observedValues: { service: ['checkout-api', 'auth-service'] },
    });
    expect(strComp.items[0]?.insertText).toBe('checkout-api"');

    // 6. Stats computed alias propagated into downstream sort by
    const aliasQuery = 'logs | stats count() as total_hits by service | sort by tot';
    const sortComp = getSiqlCompletions(aliasQuery, aliasQuery.length, { mode: 'query' });
    expect(sortComp.items[0]?.label).toBe('total_hits');

    // 7. Findings source & vulnerability/secret fields
    const findSrc = getSiqlCompletions('fi', 2, { mode: 'query' });
    expect(findSrc.items[0]?.label).toBe('findings');
    const findFields = getSiqlCompletions('findings | where fixed_', 23, { mode: 'query' });
    expect(findFields.items[0]?.label).toBe('fixed_version');

    // 8. Pipe inside string/regex literal must NOT confuse downstream stage completions
    const regexPipe = 'logs | where body matches "(sql|xss)" and sev';
    const afterRegexPipe = getSiqlCompletions(regexPipe, regexPipe.length, { mode: 'query' });
    expect(afterRegexPipe.items[0]?.label).toBe('severity');

    // 9. Boolean field value completion (unquoted true/false for runtime_exposed)
    const boolVals = getSiqlCompletions('findings | where runtime_exposed == ', 36, {
      mode: 'query',
    });
    expect(boolVals.items[0]?.insertText).toBe('true');

    // 10. Stories source & fields + v1.6.0 findings fields (endpoint_url, resource_id, has_snippet)
    const storySrc = getSiqlCompletions('sto', 3, { mode: 'query' });
    expect(storySrc.items[0]?.label).toBe('stories');
    const storyFields = getSiqlCompletions('stories | where primary_', 24, { mode: 'query' });
    expect(storyFields.items[0]?.label).toBe('primary_actor');
    const storyAff = getSiqlCompletions('stories | where affected_', 25, { mode: 'query' });
    expect(storyAff.items[0]?.label).toBe('affected_services');
    const storyCount = getSiqlCompletions('stories | where signal_', 23, { mode: 'query' });
    expect(storyCount.items[0]?.label).toBe('signal_count');
    const findEndpoint = getSiqlCompletions('findings | where endpoint_', 26, { mode: 'query' });
    expect(findEndpoint.items[0]?.label).toBe('endpoint_url');
    const findHasSnip = getSiqlCompletions('findings | where has_snippet == ', 32, { mode: 'query' });
    expect(findHasSnip.items[0]?.insertText).toBe('true');
    expect(highlightSiql('stories | where status == "open"')).toContain(
      '<span class="tok-source">stories</span>'
    );

    // 11. v2.0.0 immutable audit log source & fields
    const auditSrc = getSiqlCompletions('au', 2, { mode: 'query' });
    expect(auditSrc.items[0]?.label).toBe('audit');
    const auditActor = getSiqlCompletions('audit | where actor_', 20, { mode: 'query' });
    expect(auditActor.items.map((i) => i.label)).toContain('actor_type');
    expect(auditActor.items.map((i) => i.label)).toContain('actor_name');
    const auditHash = getSiqlCompletions('audit | where entry_', 20, { mode: 'query' });
    expect(auditHash.items[0]?.label).toBe('entry_hash');
    const auditActorVal = getSiqlCompletions('audit | where actor_type == "ag', 31, { mode: 'query' });
    expect(auditActorVal.items[0]?.insertText).toBe('agent"');
    expect(highlightSiql('audit | where actor_type == "agent"')).toContain(
      '<span class="tok-source">audit</span>'
    );
  });

  it('supports Tab completion, ArrowDown+Enter selection, plain Enter submit, Ctrl+Space snap, and Escape dismiss', () => {
    const onSubmit = vi.fn();
    render(<Harness initial="" onSubmit={onSubmit} />);

    const input = screen.getByLabelText('Test SiQL') as HTMLInputElement;

    // Type 'lo' -> popup offers 'logs'; Tab accepts it
    fireEvent.change(input, { target: { value: 'lo', selectionStart: 2 } });
    expect(screen.getByRole('option', { name: /logs/i })).toBeInTheDocument();
    fireEvent.keyDown(input, { key: 'Tab' });
    expect(input.value).toBe('logs ');

    // Plain Enter when typing a full query without arrowing into popup runs onSubmit immediately
    fireEvent.change(input, {
      target: { value: 'logs | where severity == "ERROR"', selectionStart: 32 },
    });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(onSubmit).toHaveBeenCalledTimes(1);

    // Ctrl+Space opens popup with 0ms instant snap; ArrowDown + Enter accepts suggestion instead of submitting
    fireEvent.change(input, { target: { value: 'logs | ', selectionStart: 7 } });
    fireEvent.keyDown(input, { key: ' ', code: 'Space', ctrlKey: true });
    const listbox = screen.getByRole('listbox', { name: /Autocomplete suggestions/i });
    expect(listbox).toHaveAttribute('data-open', 'true');
    expect(listbox).toHaveAttribute('data-instant', 'true');

    fireEvent.keyDown(input, { key: 'ArrowDown' }); // moves from 'where' (0) to 'search' (1)
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(input.value).toContain('logs | search ""');
    expect(onSubmit).toHaveBeenCalledTimes(1);

    // Escape dismisses open popup without blurring input
    input.focus();
    fireEvent.keyDown(input, { key: ' ', code: 'Space', ctrlKey: true });
    expect(listbox).toHaveAttribute('data-open', 'true');
    fireEvent.keyDown(input, { key: 'Escape' });
    expect(listbox).toHaveAttribute('data-open', 'false');
    expect(document.activeElement).toBe(input);
  });

  it('evaluates standalone SiQL filter expressions and extracts observed row schemas', () => {
    const row = {
      severity: 'critical',
      entity_type: 'ip',
      summary: 'AWS WAF BLOCK burst from 198.51.100.77',
      attrs: { src_ip: '198.51.100.77', attempts: '14' },
    };

    expect(
      evaluateSiqlFilter('severity == "critical" and summary contains "WAF"', row)
    ).toEqual({ ok: true, valid: true });
    expect(
      evaluateSiqlFilter('entity_type in ("user", "service")', row)
    ).toEqual({ ok: false, valid: true });
    expect(evaluateSiqlFilter('attrs.attempts >= 10', row)).toEqual({
      ok: true,
      valid: true,
    });
    // Incomplete mid-typing expression keeps row visible while flagging valid=false
    expect(evaluateSiqlFilter('severity == "crit', row)).toEqual({
      ok: true,
      valid: false,
    });

    const schema = collectObservedSchema([row]);
    expect(schema.fields).toContain('attrs.src_ip');
    expect(schema.values['attrs.src_ip']).toContain('198.51.100.77');
  });

  it('supports cidr(), now() duration math, ts alias, boolean fields, and rejects single = in evaluateSiqlFilter', () => {
    const nowNs = Date.now() * 1_000_000;
    const row = {
      timestamp: nowNs - 2 * 60 * 1_000_000_000, // 2 minutes ago
      runtime_exposed: true,
      cvss_score: 9.1,
      scanner: 'trivy',
      attrs: { src_ip: '::ffff:198.51.100.42' },
    };

    expect(evaluateSiqlFilter('cidr(attrs.src_ip, "198.51.100.0/24")', row)).toEqual({
      ok: true,
      valid: true,
    });
    expect(evaluateSiqlFilter('cidr(attrs.src_ip, "10.0.0.0/8")', row)).toEqual({
      ok: false,
      valid: true,
    });
    expect(evaluateSiqlFilter('cidr(attrs.src_ip, "198.51.100.0/99")', row)).toEqual({
      ok: true,
      valid: false,
    });
    expect(evaluateSiqlFilter('timestamp > now() - 15m and ts > now() - 1w', row)).toEqual({
      ok: true,
      valid: true,
    });
    expect(evaluateSiqlFilter('timestamp > now() - 30s', row)).toEqual({
      ok: false,
      valid: true,
    });
    expect(evaluateSiqlFilter('runtime_exposed == true and cvss_score > -1', row)).toEqual({
      ok: true,
      valid: true,
    });
    // Single '=' is invalid in server-side Go SiQL and must be flagged invalid inline
    expect(evaluateSiqlFilter('scanner = "trivy"', row)).toEqual({
      ok: true,
      valid: false,
    });
  });

  it('highlights and autocompletes ad-hoc SiQL directly inside CommandPalette input', () => {
    const onRunSiql = vi.fn();
    const onClose = vi.fn();
    render(
      <CommandPalette
        open
        onClose={onClose}
        onNavigate={() => undefined}
        onNavigateSiem={() => undefined}
        onRunSiqlPreset={onRunSiql}
        onOpenAuthModal={() => undefined}
      />
    );

    const input = screen.getByLabelText('Command Palette Search') as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'findings | where sev', selectionStart: 20 } });

    const mirror = screen.getByTestId('siql-highlight-mirror');
    expect(mirror.innerHTML).toContain('tok-source');
    expect(mirror.innerHTML).toContain('findings');

    // Tab completes 'sev' -> 'severity' inside CommandPalette without closing the dialog
    fireEvent.keyDown(input, { key: 'Tab' });
    expect(input.value).toBe('findings | where severity');
    expect(onClose).not.toHaveBeenCalled();

    // Plain Enter executes the ad-hoc SiQL query via onRunSiqlPreset
    fireEvent.change(input, {
      target: { value: 'findings | where severity == "critical"', selectionStart: 39 },
    });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(onRunSiql).toHaveBeenCalledWith('findings | where severity == "critical"');
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
