import { useState } from 'react';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { SiqlEditor } from '../components/SiqlEditor';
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
    const strComp = getSiqlCompletions('logs | where service == "increo', 31, {
      mode: 'query',
      observedValues: { service: ['increo-prod-api', 'auth-service'] },
    });
    expect(strComp.items[0]?.insertText).toBe('increo-prod-api"');

    // 6. Stats computed alias propagated into downstream sort by
    const aliasQuery = 'logs | stats count() as total_hits by service | sort by tot';
    const sortComp = getSiqlCompletions(aliasQuery, aliasQuery.length, { mode: 'query' });
    expect(sortComp.items[0]?.label).toBe('total_hits');

    // 7. Findings source & vulnerability/secret fields
    const findSrc = getSiqlCompletions('fi', 2, { mode: 'query' });
    expect(findSrc.items[0]?.label).toBe('findings');
    const findFields = getSiqlCompletions('findings | where fixed_', 23, { mode: 'query' });
    expect(findFields.items[0]?.label).toBe('fixed_version');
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
});
