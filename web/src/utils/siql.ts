import type { SignalType } from '../types';

export type SiqlTokenClass =
  | 'plain'
  | 'comment'
  | 'string'
  | 'source'
  | 'keyword'
  | 'bool'
  | 'func'
  | 'field'
  | 'duration'
  | 'number'
  | 'op';

export interface SiqlToken {
  cls: SiqlTokenClass;
  text: string;
  start: number;
  end: number;
  unclosed?: boolean;
}

export type SiqlSuggestionKind =
  | 'source'
  | 'stage'
  | 'field'
  | 'operator'
  | 'function'
  | 'value'
  | 'keyword';

export interface SiqlSuggestion {
  label: string;
  insertText: string;
  cursorOffset?: number;
  kind: SiqlSuggestionKind;
  detail: string;
}

export interface SiqlCompletionOptions {
  mode?: 'query' | 'filter';
  defaultSignal?: SignalType | 'findings';
  enableFindingsSource?: boolean;
  observedFields?: string[];
  observedValues?: Record<string, string[]>;
  force?: boolean;
}

export interface SiqlCompletionResult {
  items: SiqlSuggestion[];
  replaceStart: number;
  replaceEnd: number;
}

const SOURCES = new Set([
  'logs',
  'log',
  'spans',
  'span',
  'traces',
  'trace',
  'metrics',
  'metric',
  'signals',
  'signal',
  'findings',
  'finding',
  'scans',
  'scan',
  'stories',
  'story',
  'audit',
  'audit_log',
  'audit_logs',
]);

const STAGE_KEYWORDS = new Set([
  'where',
  'search',
  'parse',
  'json',
  'stats',
  'sort',
  'limit',
  'fields',
]);

const OTHER_KEYWORDS = new Set([
  'by',
  'as',
  'and',
  'or',
  'not',
  'in',
  'asc',
  'desc',
  'contains',
  'startswith',
  'endswith',
  'matches',
]);

const BOOLS = new Set(['true', 'false', 'null']);

const KNOWN_FUNCS = new Set([
  'count',
  'sum',
  'avg',
  'min',
  'max',
  'dc',
  'p50',
  'p95',
  'p99',
  'rate',
  'bin',
  'cidr',
  'now',
]);

export const SIGNAL_FIELDS: Record<string, Array<{ name: string; detail: string }>> = {
  logs: [
    { name: 'severity', detail: 'ERROR | WARN | INFO | FATAL' },
    { name: 'service', detail: 'Originating service name' },
    { name: 'body', detail: 'Log message text' },
    { name: 'host', detail: 'Host or container node' },
    { name: 'trace_id', detail: 'Correlated trace ID' },
    { name: 'span_id', detail: 'Correlated span ID' },
    { name: 'timestamp', detail: 'Event epoch nanoseconds' },
    { name: 'attrs.src_ip', detail: 'Client / source IP' },
    { name: 'attrs.user.name', detail: 'Actor or principal' },
    { name: 'attrs.http.target', detail: 'HTTP request URI path' },
    { name: 'attrs.http.status_code', detail: 'HTTP status code' },
    { name: 'attrs.http.method', detail: 'HTTP verb' },
    { name: 'attrs.activity_name', detail: 'Security audit activity' },
    { name: 'attrs.aws.waf.action', detail: 'AWS WAF action (ALLOW/BLOCK)' },
    { name: 'attrs.aws.waf.rule_id', detail: 'AWS WAF terminating rule' },
    { name: 'attrs.cloud.event_name', detail: 'CloudTrail API event' },
    { name: 'attrs.ecs.stop_code', detail: 'ECS task stop code' },
  ],
  spans: [
    { name: 'service', detail: 'Span service name' },
    { name: 'operation', detail: 'Span operation / route' },
    { name: 'status_code', detail: 'OK | ERROR | UNSET' },
    { name: 'duration_ns', detail: 'Span duration (ns)' },
    { name: 'kind', detail: 'SERVER | CLIENT | INTERNAL' },
    { name: 'trace_id', detail: 'Distributed trace ID' },
    { name: 'span_id', detail: 'Span ID' },
    { name: 'parent_span_id', detail: 'Parent span ID' },
    { name: 'status_msg', detail: 'Error or status message' },
    { name: 'host', detail: 'Host or container node' },
    { name: 'timestamp', detail: 'Start epoch nanoseconds' },
    { name: 'attrs.http.target', detail: 'HTTP route / URI' },
    { name: 'attrs.http.status_code', detail: 'HTTP response status' },
    { name: 'attrs.db.system', detail: 'Database engine' },
    { name: 'attrs.db.statement', detail: 'Database query statement' },
    { name: 'attrs.src_ip', detail: 'Client IP address' },
  ],
  metrics: [
    { name: 'name', detail: 'Metric series name' },
    { name: 'value', detail: 'Sample value' },
    { name: 'service', detail: 'Service dimension' },
    { name: 'kind', detail: 'gauge | counter | histogram' },
    { name: 'host', detail: 'Host dimension' },
    { name: 'count', detail: 'Sample count' },
    { name: 'sum', detail: 'Sample sum' },
    { name: 'exemplar_trace_id', detail: 'Linked trace exemplar' },
    { name: 'timestamp', detail: 'Sample epoch nanoseconds' },
  ],
  signals: [
    { name: 'severity', detail: 'critical | high | medium | low' },
    { name: 'status', detail: 'open | triaging | escalated | benign' },
    { name: 'rule_id', detail: 'Detection rule ID' },
    { name: 'rule_title', detail: 'Detection rule title' },
    { name: 'entity_type', detail: 'ip | user | host | service' },
    { name: 'entity_id', detail: 'Entity identifier' },
    { name: 'summary', detail: 'Signal match summary' },
    { name: 'dedup_key', detail: 'Deduplication group key' },
    { name: 'timestamp', detail: 'Signal epoch nanoseconds' },
  ],
  findings: [
    { name: 'severity', detail: 'critical | high | medium | low' },
    { name: 'status', detail: 'open | triaging | resolved | accepted_risk | false_positive' },
    { name: 'scanner', detail: 'trivy | semgrep | gitleaks | nuclei | zap | checkov | prowler' },
    { name: 'category', detail: 'sca | sast | dast | secret | iac | misconfig | container' },
    { name: 'rule_id', detail: 'Rule ID or CVE identifier' },
    { name: 'cve', detail: 'CVE identifier' },
    { name: 'cwe', detail: 'CWE weakness ID' },
    { name: 'package', detail: 'Affected dependency package' },
    { name: 'installed_version', detail: 'Installed package version' },
    { name: 'fixed_version', detail: 'Patched package version' },
    { name: 'file_path', detail: 'Source file or artifact target' },
    { name: 'endpoint_url', detail: 'DAST tested HTTP endpoint URL' },
    { name: 'resource_id', detail: 'Cloud ARN or infrastructure resource ID' },
    { name: 'remediation', detail: 'Remediation guidance text' },
    { name: 'has_snippet', detail: 'true | false (source LoC snippet attached)' },
    { name: 'repo', detail: 'Repository slug' },
    { name: 'branch', detail: 'Git branch ref' },
    { name: 'commit_sha', detail: 'Git commit SHA' },
    { name: 'service', detail: 'Mapped runtime service' },
    { name: 'runtime_exposed', detail: 'true | false (live active service)' },
    { name: 'runtime_signal_count', detail: 'Active SIEM signals on service' },
    { name: 'title', detail: 'Finding title' },
    { name: 'timestamp', detail: 'Last seen timestamp (ns)' },
  ],
  stories: [
    { name: 'status', detail: 'open | investigating | contained | false_positive' },
    { name: 'severity', detail: 'critical | high | medium | low' },
    { name: 'primary_actor', detail: 'Primary attacker IP or principal' },
    { name: 'signal_count', detail: 'Correlated signal count in story' },
    { name: 'affected_services', detail: 'Comma-joined impacted runtime services' },
    { name: 'affected_assets', detail: 'Comma-joined impacted asset IDs' },
    { name: 'mitre_tactics', detail: 'Kill-chain MITRE ATT&CK tactics' },
    { name: 'mitre_techniques', detail: 'Kill-chain MITRE ATT&CK techniques' },
    { name: 'title', detail: 'Attack story narrative title' },
    { name: 'case_id', detail: 'Promoted case ID (if escalated)' },
    { name: 'first_seen_ts', detail: 'Story first event timestamp (ns)' },
    { name: 'last_seen_ts', detail: 'Story latest event timestamp (ns)' },
    { name: 'timestamp', detail: 'Story last seen timestamp (ns)' },
  ],
  audit: [
    { name: 'seq', detail: 'Monotonic tenant audit sequence number' },
    { name: 'timestamp', detail: 'Audit event epoch nanoseconds' },
    { name: 'actor_type', detail: 'agent | user | api_key | system' },
    { name: 'actor_id', detail: 'Actor user ID or key ID' },
    { name: 'actor_name', detail: 'Actor email or agent name' },
    { name: 'role', detail: 'owner | admin | operator | analyst | viewer | read | triage | ops_admin' },
    { name: 'action', detail: 'Audited operation or MCP tool call' },
    { name: 'resource_type', detail: 'Target resource kind' },
    { name: 'resource_id', detail: 'Target resource identifier' },
    { name: 'status', detail: 'ok | denied | error' },
    { name: 'ip', detail: 'Client IP address' },
    { name: 'before_json', detail: 'Redacted pre-change state JSON' },
    { name: 'after_json', detail: 'Redacted post-change state JSON' },
    { name: 'prev_hash', detail: 'SHA-256 link to previous entry' },
    { name: 'entry_hash', detail: 'SHA-256 tamper-evident entry digest' },
  ],
};

const ALL_KNOWN_FIELDS = new Set<string>(
  Object.values(SIGNAL_FIELDS)
    .flat()
    .map((f) => f.name)
    .concat([
      'ts',
      'seq',
      'ingest_ts',
      'severity_num',
      'end_timestamp',
      'exemplar_span_id',
      'first_seen_ts',
      'last_seen_ts',
      'resolved_at',
      'fingerprint',
      'target',
      'image_digest',
      'runtime_exposed',
      'runtime_signal_count',
      'endpoint_url',
      'resource_id',
      'remediation',
      'has_snippet',
      'primary_actor',
      'signal_count',
      'affected_services',
      'affected_assets',
      'mitre_tactics',
      'mitre_techniques',
      'case_id',
    ])
);

const BOOLEAN_FIELDS = new Set(['runtime_exposed', 'has_snippet']);

const ENUM_VALUES_BY_FIELD: Record<string, string[]> = {
  severity: ['ERROR', 'WARN', 'INFO', 'FATAL', 'DEBUG', 'critical', 'high', 'medium', 'low'],
  status_code: ['ERROR', 'OK', 'UNSET'],
  kind: ['SERVER', 'CLIENT', 'INTERNAL', 'PRODUCER', 'CONSUMER', 'gauge', 'counter', 'histogram'],
  status: [
    'open',
    'investigating',
    'contained',
    'triaging',
    'escalated',
    'benign',
    'resolved',
    'accepted_risk',
    'false_positive',
    'ok',
    'denied',
    'error',
  ],
  actor_type: ['agent', 'user', 'api_key', 'system'],
  role: ['owner', 'admin', 'operator', 'analyst', 'viewer', 'read', 'triage', 'ops_admin'],
  entity_type: ['ip', 'user', 'host', 'service'],
  scanner: [
    'trivy',
    'semgrep',
    'gitleaks',
    'sarif',
    'nuclei',
    'zap',
    'checkov',
    'prowler',
    'aws-security-hub',
  ],
  category: ['sca', 'sast', 'dast', 'secret', 'iac', 'misconfig', 'container', 'license'],
  runtime_exposed: ['true', 'false'],
  has_snippet: ['true', 'false'],
  'attrs.aws.waf.action': ['BLOCK', 'ALLOW', 'COUNT', 'CHALLENGE', 'CAPTCHA'],
  'attrs.cf.waf_action': ['block', 'managed_challenge', 'challenge', 'allow'],
};

const DURATION_UNITS = new Set(['ns', 'us', 'µs', 'μs', 'ms', 's', 'm', 'h', 'd', 'w']);

function isIdentStart(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '@';
}

function isIdentChar(ch: string): boolean {
  return isIdentStart(ch) || (ch >= '0' && ch <= '9');
}

function isDigit(ch: string): boolean {
  return ch >= '0' && ch <= '9';
}

export function normalizeSignalSource(raw: string): string | null {
  switch (raw.trim().toLowerCase()) {
    case 'logs':
    case 'log':
      return 'logs';
    case 'spans':
    case 'span':
    case 'traces':
    case 'trace':
      return 'spans';
    case 'metrics':
    case 'metric':
      return 'metrics';
    case 'signals':
    case 'signal':
      return 'signals';
    case 'findings':
    case 'finding':
    case 'scans':
    case 'scan':
      return 'findings';
    case 'stories':
    case 'story':
      return 'stories';
    case 'audit':
    case 'audit_log':
    case 'audit_logs':
      return 'audit';
    default:
      return null;
  }
}

export function tokenizeSiql(input: string): SiqlToken[] {
  const tokens: SiqlToken[] = [];
  const n = input.length;
  let i = 0;
  let seenNonTrivia = false;
  let seenPipe = false;

  while (i < n) {
    const ch = input[i];

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      const start = i;
      while (
        i < n &&
        (input[i] === ' ' || input[i] === '\t' || input[i] === '\n' || input[i] === '\r')
      ) {
        i++;
      }
      tokens.push({ cls: 'plain', text: input.slice(start, i), start, end: i });
      continue;
    }

    // Comment (# to end of line)
    if (ch === '#') {
      const start = i;
      while (i < n && input[i] !== '\n') i++;
      tokens.push({ cls: 'comment', text: input.slice(start, i), start, end: i });
      continue;
    }

    // String literal ("..." or '...')
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i;
      i++;
      let closed = false;
      while (i < n && input[i] !== '\n') {
        if (input[i] === '\\') {
          i = Math.min(n, i + 2);
          continue;
        }
        if (input[i] === quote) {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      tokens.push({
        cls: 'string',
        text: input.slice(start, i),
        start,
        end: i,
        unclosed: !closed,
      });
      seenNonTrivia = true;
      continue;
    }

    // Pipe
    if (ch === '|') {
      tokens.push({ cls: 'op', text: '|', start: i, end: i + 1 });
      i++;
      seenNonTrivia = true;
      seenPipe = true;
      continue;
    }

    // Two-character comparison operators
    const two = input.slice(i, i + 2);
    if (two === '==' || two === '!=' || two === '<=' || two === '>=') {
      tokens.push({ cls: 'op', text: two, start: i, end: i + 2 });
      i += 2;
      seenNonTrivia = true;
      continue;
    }

    // Single-character punctuation / operators
    if (
      ch === '(' ||
      ch === ')' ||
      ch === ',' ||
      ch === '<' ||
      ch === '>' ||
      ch === '=' ||
      ch === '+' ||
      ch === '-'
    ) {
      tokens.push({ cls: 'op', text: ch, start: i, end: i + 1 });
      i++;
      seenNonTrivia = true;
      continue;
    }

    // Number or Duration
    if (isDigit(ch)) {
      const start = i;
      while (i < n && isDigit(input[i])) i++;
      if (i + 1 < n && input[i] === '.' && isDigit(input[i + 1])) {
        i++;
        while (i < n && isDigit(input[i])) i++;
      }
      if (
        i < n &&
        (input[i] === 'e' || input[i] === 'E') &&
        i + 1 < n &&
        (input[i + 1] === '+' || input[i + 1] === '-' || isDigit(input[i + 1]))
      ) {
        i++;
        if (input[i] === '+' || input[i] === '-') i++;
        while (i < n && isDigit(input[i])) i++;
      }
      const unitStart = i;
      while (i < n && (isIdentChar(input[i]) || input[i] === 'µ' || input[i] === 'μ')) i++;
      const unit = input.slice(unitStart, i).toLowerCase();
      const cls: SiqlTokenClass =
        unit.length > 0 && DURATION_UNITS.has(unit) ? 'duration' : 'number';
      tokens.push({ cls, text: input.slice(start, i), start, end: i });
      seenNonTrivia = true;
      continue;
    }

    // Identifier or dotted field path (e.g. attrs.src_ip, http.status_code)
    if (isIdentStart(ch)) {
      const start = i;
      while (i < n && (isIdentChar(input[i]) || input[i] === '.')) {
        i++;
      }
      const raw = input.slice(start, i);
      const lower = raw.toLowerCase();

      // Peek past spaces for '(' to detect function calls
      let k = i;
      while (k < n && (input[k] === ' ' || input[k] === '\t')) k++;
      const nextIsParen = k < n && input[k] === '(';

      let cls: SiqlTokenClass = 'plain';
      if (!seenNonTrivia && !seenPipe && SOURCES.has(lower)) {
        cls = 'source';
      } else if (STAGE_KEYWORDS.has(lower) || OTHER_KEYWORDS.has(lower)) {
        cls = 'keyword';
      } else if (BOOLS.has(lower)) {
        cls = 'bool';
      } else if (nextIsParen && KNOWN_FUNCS.has(lower)) {
        cls = 'func';
      } else if (
        raw.includes('.') ||
        ALL_KNOWN_FIELDS.has(lower)
      ) {
        cls = 'field';
      }

      tokens.push({ cls, text: raw, start, end: i });
      seenNonTrivia = true;
      continue;
    }

    // Fallback single character
    tokens.push({ cls: 'plain', text: ch, start: i, end: i + 1 });
    i++;
    seenNonTrivia = true;
  }

  return tokens;
}

function escapeHtml(raw: string): string {
  return raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function highlightSiql(code: string): string {
  if (!code) return '';
  const tokens = tokenizeSiql(code);
  let html = '';
  for (const tok of tokens) {
    if (tok.cls === 'plain') {
      html += escapeHtml(tok.text);
    } else {
      const tokClass = tok.cls === 'duration' ? 'number' : tok.cls;
      html += `<span class="tok-${tokClass}">${escapeHtml(tok.text)}</span>`;
    }
  }
  return html;
}

function extractStageAliases(beforePipeText: string): string[] {
  const aliases = new Set<string>();
  const re = /\bas\s+([A-Za-z_][A-Za-z0-9_.]*)/gi;
  for (const m of beforePipeText.matchAll(re)) {
    if (m[1]) aliases.add(m[1]);
  }
  // Also extract stats group-by fields: `by field1, bin(...) as bucket`
  const statsByRe = /\|\s*stats\b[^|]*?\bby\s+([^|]+)/gi;
  for (const m of beforePipeText.matchAll(statsByRe)) {
    const parts = m[1].split(',');
    for (const part of parts) {
      const clean = part.trim();
      if (/^[A-Za-z_][A-Za-z0-9_.]*$/.test(clean)) {
        aliases.add(clean);
      }
    }
  }
  return Array.from(aliases);
}

function buildFieldSuggestions(
  signal: string,
  aliases: string[],
  observedFields?: string[]
): SiqlSuggestion[] {
  const seen = new Set<string>();
  const out: SiqlSuggestion[] = [];

  for (const alias of aliases) {
    if (!seen.has(alias)) {
      seen.add(alias);
      out.push({
        label: alias,
        insertText: alias,
        kind: 'field',
        detail: 'Computed stage column',
      });
    }
  }

  const base = SIGNAL_FIELDS[signal] ?? SIGNAL_FIELDS.logs;
  for (const f of base) {
    if (!seen.has(f.name)) {
      seen.add(f.name);
      out.push({
        label: f.name,
        insertText: f.name,
        kind: 'field',
        detail: f.detail,
      });
    }
  }

  for (const obs of observedFields ?? []) {
    const clean = obs.trim();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push({
        label: clean,
        insertText: clean,
        kind: 'field',
        detail: 'Observed field',
      });
    }
  }

  return out;
}

function buildValueSuggestionsForField(
  field: string,
  observedValues?: Record<string, string[]>,
  quoteChar: '"' | "'" = '"',
  includeQuotes = true
): SiqlSuggestion[] {
  const seen = new Set<string>();
  const values: Array<{ val: string; source: string }> = [];

  for (const obs of observedValues?.[field] ?? []) {
    if (obs && !seen.has(obs)) {
      seen.add(obs);
      values.push({ val: obs, source: `Observed ${field}` });
    }
  }

  const enums = ENUM_VALUES_BY_FIELD[field] ?? ENUM_VALUES_BY_FIELD[field.replace(/^attrs\./, '')] ?? [];
  for (const ev of enums) {
    if (!seen.has(ev)) {
      seen.add(ev);
      values.push({ val: ev, source: `${field} value` });
    }
  }

  const isBoolField = BOOLEAN_FIELDS.has(field);
  return values.map(({ val, source }) => {
    if (isBoolField && (val === 'true' || val === 'false')) {
      return {
        label: val,
        insertText: val,
        kind: 'keyword',
        detail: source,
      };
    }
    const wrapped = includeQuotes ? `${quoteChar}${val}${quoteChar}` : val;
    return {
      label: `${quoteChar}${val}${quoteChar}`,
      insertText: wrapped,
      kind: 'value',
      detail: source,
    };
  });
}

function filterAndRankSuggestions(
  candidates: SiqlSuggestion[],
  prefix: string,
  force = false
): SiqlSuggestion[] {
  const cleanPrefix = prefix.trim().toLowerCase();
  if (!cleanPrefix) {
    return candidates.slice(0, 10);
  }

  const starts: SiqlSuggestion[] = [];
  const contains: SiqlSuggestion[] = [];

  for (const item of candidates) {
    const labelLower = item.label.toLowerCase();
    const insertTrimLower = item.insertText.trim().toLowerCase();
    // Avoid noisy single-item popup when the user already typed the exact token
    if (!force && (labelLower === cleanPrefix || insertTrimLower === cleanPrefix)) {
      continue;
    }
    if (labelLower.startsWith(cleanPrefix) || insertTrimLower.startsWith(cleanPrefix)) {
      starts.push(item);
    } else if (labelLower.includes(cleanPrefix)) {
      contains.push(item);
    }
  }

  return [...starts, ...contains].slice(0, 10);
}

export function getSiqlCompletions(
  text: string,
  cursor: number,
  opts: SiqlCompletionOptions = {}
): SiqlCompletionResult {
  const mode = opts.mode ?? 'query';
  const clampedCursor = Math.max(0, Math.min(text.length, cursor));
  const tokens = tokenizeSiql(text);

  // 1. Check if cursor is inside a comment or string token
  for (let idx = 0; idx < tokens.length; idx++) {
    const tok = tokens[idx];
    if (tok.cls === 'comment' && clampedCursor > tok.start && clampedCursor <= tok.end) {
      return { items: [], replaceStart: clampedCursor, replaceEnd: clampedCursor };
    }
    if (tok.cls === 'string' && clampedCursor > tok.start && (tok.unclosed ? clampedCursor <= tok.end : clampedCursor < tok.end)) {
      const quoteChar = (tok.text[0] === "'" ? "'" : '"') as '"' | "'";
      const innerPrefix = text.slice(tok.start + 1, clampedCursor);
      // Look backward for `<field> <op>` before this string
      const prevNonTrivia: SiqlToken[] = [];
      for (let p = idx - 1; p >= 0 && prevNonTrivia.length < 4; p--) {
        if (tokens[p].cls !== 'plain' || tokens[p].text.trim() !== '') {
          prevNonTrivia.unshift(tokens[p]);
        }
      }
      let targetField = '';
      for (let p = prevNonTrivia.length - 1; p >= 0; p--) {
        const pt = prevNonTrivia[p];
        if (pt.cls === 'field' || (pt.cls === 'plain' && /^[A-Za-z_][\w.]*$/.test(pt.text))) {
          targetField = pt.text;
          break;
        }
      }
      if (!targetField) {
        if (prevNonTrivia[prevNonTrivia.length - 1]?.text.toLowerCase() === 'search') {
          const replaceStart = tok.start + 1;
          const replaceEnd = tok.unclosed ? tok.end : tok.end - 1;
          const searchHints: SiqlSuggestion[] = [
            'error',
            'timeout',
            'unauthorized',
            'failed',
            'denied',
          ].map((term) => ({
            label: `${quoteChar}${term}${quoteChar}`,
            insertText: tok.unclosed ? `${term}${quoteChar}` : term,
            kind: 'value',
            detail: 'Search term',
          }));
          return {
            items: filterAndRankSuggestions(searchHints, innerPrefix, opts.force),
            replaceStart,
            replaceEnd,
          };
        }
        return { items: [], replaceStart: clampedCursor, replaceEnd: clampedCursor };
      }
      const rawVals = buildValueSuggestionsForField(targetField, opts.observedValues, quoteChar, false);
      const replaceStart = tok.start + 1;
      const replaceEnd = tok.unclosed ? tok.end : tok.end - 1;
      const mapped = rawVals.map((v) => ({
        ...v,
        insertText: tok.unclosed ? `${v.insertText}${quoteChar}` : v.insertText,
      }));
      return {
        items: filterAndRankSuggestions(mapped, innerPrefix, opts.force),
        replaceStart,
        replaceEnd,
      };
    }
  }

  // 2. Determine word/path prefix immediately before cursor
  let replaceStart = clampedCursor;
  while (replaceStart > 0 && /[A-Za-z0-9_.*]/.test(text[replaceStart - 1])) {
    replaceStart--;
  }
  let replaceEnd = clampedCursor;
  while (replaceEnd < text.length && /[A-Za-z0-9_.]/.test(text[replaceEnd])) {
    replaceEnd++;
  }
  const prefix = text.slice(replaceStart, clampedCursor);

  // 3. Determine active source signal & pipeline context up to replaceStart
  const textBefore = text.slice(0, replaceStart);
  const nonTriviaAll = tokens.filter((t) => t.cls !== 'plain' || t.text.trim() !== '');
  let activeSignal = opts.defaultSignal ?? 'logs';
  if (mode === 'query' && nonTriviaAll.length > 0) {
    const norm = normalizeSignalSource(nonTriviaAll[0].text);
    if (norm) activeSignal = norm as SignalType | 'findings';
  }

  let lastPipeTok: SiqlToken | undefined;
  if (mode === 'query') {
    for (let idx = tokens.length - 1; idx >= 0; idx--) {
      const t = tokens[idx];
      if (t.cls === 'op' && t.text === '|' && t.end <= replaceStart) {
        lastPipeTok = t;
        break;
      }
    }
  }
  const lastPipeIdx = lastPipeTok ? lastPipeTok.start : -1;
  const aliases = lastPipeIdx > 0 ? extractStageAliases(textBefore.slice(0, lastPipeIdx)) : [];

  // 4. Before first '|' in full piped query mode
  if (mode === 'query' && lastPipeIdx === -1) {
    const beforeTrim = textBefore.trim();
    if (!beforeTrim) {
      const sourceItems: SiqlSuggestion[] = [
        { label: 'logs', insertText: 'logs ', kind: 'source', detail: 'Normalized log events' },
        { label: 'spans', insertText: 'spans ', kind: 'source', detail: 'Distributed trace spans' },
        { label: 'metrics', insertText: 'metrics ', kind: 'source', detail: 'Time-series metrics' },
        { label: 'signals', insertText: 'signals ', kind: 'source', detail: 'SIEM detection signals' },
      ];
      if (opts.enableFindingsSource !== false) {
        sourceItems.push({
          label: 'findings',
          insertText: 'findings ',
          kind: 'source',
          detail: 'CI & code security findings',
        });
      }
      sourceItems.push({
        label: 'stories',
        insertText: 'stories ',
        kind: 'source',
        detail: 'Correlated kill-chain attack stories',
      });
      sourceItems.push({
        label: 'audit',
        insertText: 'audit ',
        kind: 'source',
        detail: 'Immutable SHA-256 governance & AI agent audit log',
      });
      return {
        items: filterAndRankSuggestions(sourceItems, prefix, opts.force),
        replaceStart,
        replaceEnd,
      };
    }

    // Source already typed (e.g. `logs ‸`) -> suggest piped stages
    const pipeStarters: SiqlSuggestion[] = [
      { label: '| where', insertText: '| where ', kind: 'stage', detail: 'Filter matching rows' },
      { label: '| search', insertText: '| search ""', cursorOffset: 10, kind: 'stage', detail: 'Full-text term/phrase search' },
      { label: '| stats', insertText: '| stats count() by service', kind: 'stage', detail: 'Aggregate metrics by group' },
      { label: '| sort by', insertText: '| sort by timestamp desc', kind: 'stage', detail: 'Order output rows' },
      { label: '| limit', insertText: '| limit 200', kind: 'stage', detail: 'Cap returned rows' },
      { label: '| fields', insertText: '| fields ', kind: 'stage', detail: 'Project specific columns' },
      { label: '| parse', insertText: '| parse body "" as ', cursorOffset: 14, kind: 'stage', detail: 'Extract pattern fields' },
      { label: '| json', insertText: '| json body', kind: 'stage', detail: 'Unpack JSON object column' },
    ];
    return {
      items: filterAndRankSuggestions(pipeStarters, prefix, opts.force),
      replaceStart,
      replaceEnd,
    };
  }

  // 5. Determine current stage name and tokens within current stage
  const stageSegment = mode === 'query' ? textBefore.slice(lastPipeIdx + 1) : textBefore;
  const stageTokens = tokenizeSiql(stageSegment).filter(
    (t) => t.cls !== 'plain' || t.text.trim() !== ''
  );

  if (mode === 'query' && stageTokens.length === 0) {
    const stages: SiqlSuggestion[] = [
      { label: 'where', insertText: 'where ', kind: 'stage', detail: 'Boolean predicate filter' },
      { label: 'search', insertText: 'search ""', cursorOffset: 8, kind: 'stage', detail: 'Case-insensitive text search' },
      { label: 'stats', insertText: 'stats ', kind: 'stage', detail: 'Group & rollup aggregations' },
      { label: 'sort by', insertText: 'sort by ', kind: 'stage', detail: 'Sort rows asc/desc' },
      { label: 'limit', insertText: 'limit 200', kind: 'stage', detail: 'Cap output row count' },
      { label: 'fields', insertText: 'fields ', kind: 'stage', detail: 'Select output columns' },
      { label: 'parse', insertText: 'parse body "" as ', cursorOffset: 12, kind: 'stage', detail: 'Wildcard pattern extraction' },
      { label: 'json', insertText: 'json body', kind: 'stage', detail: 'Extract JSON fields' },
    ];
    return {
      items: filterAndRankSuggestions(stages, prefix, opts.force),
      replaceStart,
      replaceEnd,
    };
  }

  const stageName = mode === 'filter' ? 'where' : stageTokens[0].text.toLowerCase();
  const bodyTokens = mode === 'filter' ? stageTokens : stageTokens.slice(1);
  const lastTok = bodyTokens[bodyTokens.length - 1];
  const prevTok = bodyTokens[bodyTokens.length - 2];
  const fields = buildFieldSuggestions(activeSignal, aliases, opts.observedFields);

  if (stageName === 'limit') {
    const limits: SiqlSuggestion[] = ['50', '100', '200', '500', '1000'].map((n) => ({
      label: n,
      insertText: n,
      kind: 'value',
      detail: `Return up to ${n} rows`,
    }));
    return { items: filterAndRankSuggestions(limits, prefix, opts.force), replaceStart, replaceEnd };
  }

  if (stageName === 'json') {
    return { items: filterAndRankSuggestions(fields, prefix, opts.force), replaceStart, replaceEnd };
  }

  if (stageName === 'parse') {
    if (lastTok?.cls === 'string') {
      return {
        items: filterAndRankSuggestions(
          [{ label: 'as', insertText: 'as ', kind: 'keyword', detail: 'Name extracted fields' }],
          prefix,
          opts.force
        ),
        replaceStart,
        replaceEnd,
      };
    }
    return { items: filterAndRankSuggestions(fields, prefix, opts.force), replaceStart, replaceEnd };
  }

  if (stageName === 'fields') {
    return { items: filterAndRankSuggestions(fields, prefix, opts.force), replaceStart, replaceEnd };
  }

  if (stageName === 'sort') {
    if (!lastTok) {
      return {
        items: filterAndRankSuggestions(
          [{ label: 'by', insertText: 'by ', kind: 'keyword', detail: 'Specify sort columns' }, ...fields],
          prefix,
          opts.force
        ),
        replaceStart,
        replaceEnd,
      };
    }
    const lt = lastTok.text.toLowerCase();
    if (lt === 'by' || lt === ',') {
      return { items: filterAndRankSuggestions(fields, prefix, opts.force), replaceStart, replaceEnd };
    }
    if (lt === 'asc' || lt === 'desc') {
      const post: SiqlSuggestion[] = [
        { label: '| limit', insertText: '| limit 200', kind: 'stage', detail: 'Cap sorted rows' },
        { label: '| fields', insertText: '| fields ', kind: 'stage', detail: 'Select columns' },
      ];
      return { items: filterAndRankSuggestions(post, prefix, opts.force), replaceStart, replaceEnd };
    }
    return {
      items: filterAndRankSuggestions(
        [
          { label: 'desc', insertText: 'desc', kind: 'keyword', detail: 'Descending order' },
          { label: 'asc', insertText: 'asc', kind: 'keyword', detail: 'Ascending order' },
        ],
        prefix,
        opts.force
      ),
      replaceStart,
      replaceEnd,
    };
  }

  if (stageName === 'stats') {
    const hasBy = bodyTokens.some((t) => t.text.toLowerCase() === 'by');
    // Check if inside unmatched '('
    let parenDepth = 0;
    let openFunc = '';
    for (let i = 0; i < bodyTokens.length; i++) {
      if (bodyTokens[i].text === '(') {
        parenDepth++;
        if (i > 0) openFunc = bodyTokens[i - 1].text.toLowerCase();
      } else if (bodyTokens[i].text === ')') {
        parenDepth = Math.max(0, parenDepth - 1);
      }
    }

    if (parenDepth > 0) {
      if (openFunc === 'bin') {
        const bins: SiqlSuggestion[] = [
          { label: 'timestamp, 1m', insertText: 'timestamp, 1m)', kind: 'function', detail: '1-minute time buckets' },
          { label: 'timestamp, 5m', insertText: 'timestamp, 5m)', kind: 'function', detail: '5-minute time buckets' },
          { label: 'timestamp, 1h', insertText: 'timestamp, 1h)', kind: 'function', detail: '1-hour time buckets' },
        ];
        return { items: filterAndRankSuggestions(bins, prefix, opts.force), replaceStart, replaceEnd };
      }
      return { items: filterAndRankSuggestions(fields, prefix, opts.force), replaceStart, replaceEnd };
    }

    if (hasBy) {
      if (!lastTok || lastTok.text.toLowerCase() === 'by' || lastTok.text === ',') {
        const groupTargets: SiqlSuggestion[] = [
          {
            label: 'bin(timestamp, 1m)',
            insertText: 'bin(timestamp, 1m)',
            kind: 'function',
            detail: 'Bucket timestamps by interval',
          },
          ...fields,
        ];
        return {
          items: filterAndRankSuggestions(groupTargets, prefix, opts.force),
          replaceStart,
          replaceEnd,
        };
      }
      const afterGroup: SiqlSuggestion[] = [
        { label: '| sort by', insertText: '| sort by ', kind: 'stage', detail: 'Sort aggregated groups' },
        { label: '| limit', insertText: '| limit 100', kind: 'stage', detail: 'Cap output rows' },
      ];
      return { items: filterAndRankSuggestions(afterGroup, prefix, opts.force), replaceStart, replaceEnd };
    }

    if (lastTok?.text === ')') {
      const afterAgg: SiqlSuggestion[] = [
        { label: 'by', insertText: 'by ', kind: 'keyword', detail: 'Group aggregations by field/bin' },
        { label: 'as', insertText: 'as ', kind: 'keyword', detail: 'Alias aggregation column' },
      ];
      return { items: filterAndRankSuggestions(afterAgg, prefix, opts.force), replaceStart, replaceEnd };
    }

    const aggs: SiqlSuggestion[] = [
      { label: 'count()', insertText: 'count()', kind: 'function', detail: 'Count matching rows' },
      { label: 'dc()', insertText: 'dc()', cursorOffset: 3, kind: 'function', detail: 'Distinct count of field' },
      { label: 'avg()', insertText: 'avg()', cursorOffset: 4, kind: 'function', detail: 'Arithmetic mean' },
      { label: 'p95()', insertText: 'p95()', cursorOffset: 4, kind: 'function', detail: '95th percentile' },
      { label: 'p99()', insertText: 'p99()', cursorOffset: 4, kind: 'function', detail: '99th percentile' },
      { label: 'p50()', insertText: 'p50()', cursorOffset: 4, kind: 'function', detail: 'Median (50th percentile)' },
      { label: 'sum()', insertText: 'sum()', cursorOffset: 4, kind: 'function', detail: 'Sum numeric field' },
      { label: 'max()', insertText: 'max()', cursorOffset: 4, kind: 'function', detail: 'Maximum value' },
      { label: 'min()', insertText: 'min()', cursorOffset: 4, kind: 'function', detail: 'Minimum value' },
      { label: 'rate()', insertText: 'rate()', cursorOffset: 5, kind: 'function', detail: 'Per-second event/sum rate' },
    ];
    return { items: filterAndRankSuggestions(aggs, prefix, opts.force), replaceStart, replaceEnd };
  }

  if (stageName === 'search') {
    if (!lastTok || ['and', 'or', 'not', '('].includes(lastTok.text.toLowerCase())) {
      return {
        items: filterAndRankSuggestions(
          [{ label: 'not', insertText: 'not ', kind: 'keyword', detail: 'Exclude term or phrase' }],
          prefix,
          opts.force
        ),
        replaceStart,
        replaceEnd,
      };
    }
    const connectors: SiqlSuggestion[] = [
      { label: 'and', insertText: 'and ', kind: 'keyword', detail: 'Require both search terms' },
      { label: 'or', insertText: 'or ', kind: 'keyword', detail: 'Match either search term' },
    ];
    if (mode === 'query') {
      connectors.push(
        { label: '| where', insertText: '| where ', kind: 'stage', detail: 'Filter on structured fields' },
        { label: '| stats', insertText: '| stats count() by service', kind: 'stage', detail: 'Aggregate matches' }
      );
    }
    return { items: filterAndRankSuggestions(connectors, prefix, opts.force), replaceStart, replaceEnd };
  }

  // Default: `where` stage (or standalone `filter` mode)
  const lastLower = lastTok?.text.toLowerCase() ?? '';

  // Inside cidr(‸
  if (lastTok?.text === '(' && prevTok?.text.toLowerCase() === 'cidr') {
    const ipFields: SiqlSuggestion[] = [
      { label: 'attrs.src_ip', insertText: 'attrs.src_ip, "10.0.0.0/8")', cursorOffset: 15, kind: 'field', detail: 'Source IP CIDR match' },
      { label: 'attrs.dst_ip', insertText: 'attrs.dst_ip, "10.0.0.0/8")', cursorOffset: 15, kind: 'field', detail: 'Destination IP CIDR match' },
    ];
    return { items: filterAndRankSuggestions(ipFields, prefix, opts.force), replaceStart, replaceEnd };
  }

  // Expecting field / expression start
  if (!lastTok || ['and', 'or', 'not', '('].includes(lastLower)) {
    const exprStarters: SiqlSuggestion[] = [
      ...fields,
      {
        label: 'cidr(field, "subnet")',
        insertText: 'cidr(attrs.src_ip, "10.0.0.0/8")',
        cursorOffset: 20,
        kind: 'function',
        detail: 'IPv4/IPv6 CIDR containment predicate',
      },
      {
        label: 'not',
        insertText: 'not ',
        kind: 'keyword',
        detail: 'Negate boolean predicate',
      },
    ];
    return { items: filterAndRankSuggestions(exprStarters, prefix, opts.force), replaceStart, replaceEnd };
  }

  // Expecting operator after a field
  if (
    lastTok.cls === 'field' ||
    (lastTok.cls === 'plain' && /^[A-Za-z_][\w.]*$/.test(lastTok.text) && !OTHER_KEYWORDS.has(lastLower))
  ) {
    const ops: SiqlSuggestion[] = [
      { label: '==', insertText: '== ', kind: 'operator', detail: 'Exact equality' },
      { label: '!=', insertText: '!= ', kind: 'operator', detail: 'Inequality' },
      { label: 'contains', insertText: 'contains ""', cursorOffset: 10, kind: 'operator', detail: 'Substring match' },
      { label: 'startswith', insertText: 'startswith ""', cursorOffset: 12, kind: 'operator', detail: 'Prefix match' },
      { label: 'endswith', insertText: 'endswith ""', cursorOffset: 10, kind: 'operator', detail: 'Suffix match' },
      { label: 'matches', insertText: 'matches ""', cursorOffset: 9, kind: 'operator', detail: 'RE2 regular expression' },
      { label: 'in (...)', insertText: 'in ()', cursorOffset: 4, kind: 'operator', detail: 'Match any value in set' },
      { label: 'not in (...)', insertText: 'not in ()', cursorOffset: 8, kind: 'operator', detail: 'Exclude values in set' },
      { label: '>', insertText: '> ', kind: 'operator', detail: 'Greater than' },
      { label: '>=', insertText: '>= ', kind: 'operator', detail: 'Greater than or equal' },
      { label: '<', insertText: '< ', kind: 'operator', detail: 'Less than' },
      { label: '<=', insertText: '<= ', kind: 'operator', detail: 'Less than or equal' },
    ];
    return { items: filterAndRankSuggestions(ops, prefix, opts.force), replaceStart, replaceEnd };
  }

  // Expecting value after comparison operator (`==`, `!=`, `contains`, `>`, `in (`)
  if (
    ['==', '!=', 'contains', 'startswith', 'endswith', 'matches', '>', '>=', '<', '<='].includes(
      lastLower
    ) ||
    (lastTok.text === '(' && prevTok?.text.toLowerCase() === 'in') ||
    lastTok.text === ','
  ) {
    let fieldName = prevTok?.text ?? '';
    if (lastTok.text === '(' && bodyTokens.length >= 3) {
      const beforeIn = bodyTokens[bodyTokens.length - 3];
      fieldName =
        beforeIn?.text.toLowerCase() === 'not' && bodyTokens.length >= 4
          ? bodyTokens[bodyTokens.length - 4].text
          : beforeIn?.text ?? '';
    }

    const valSuggestions: SiqlSuggestion[] = buildValueSuggestionsForField(
      fieldName,
      opts.observedValues,
      '"',
      true
    );

    if (fieldName === 'timestamp' || fieldName.endsWith('_ts')) {
      valSuggestions.unshift(
        { label: 'now() - 15m', insertText: 'now() - 15m', kind: 'function', detail: 'Last 15 minutes' },
        { label: 'now() - 1h', insertText: 'now() - 1h', kind: 'function', detail: 'Last 1 hour' },
        { label: 'now() - 24h', insertText: 'now() - 24h', kind: 'function', detail: 'Last 24 hours' }
      );
    } else if (fieldName === 'duration_ns') {
      valSuggestions.unshift(
        { label: '100000000', insertText: '100000000', kind: 'value', detail: '100 ms in nanoseconds' },
        { label: '500000000', insertText: '500000000', kind: 'value', detail: '500 ms in nanoseconds' },
        { label: '1000000000', insertText: '1000000000', kind: 'value', detail: '1 second in nanoseconds' }
      );
    }

    return { items: filterAndRankSuggestions(valSuggestions, prefix, opts.force), replaceStart, replaceEnd };
  }

  // After a complete predicate value -> suggest boolean connectors or next pipeline stage
  const connectors: SiqlSuggestion[] = [
    { label: 'and', insertText: 'and ', kind: 'keyword', detail: 'Logical AND' },
    { label: 'or', insertText: 'or ', kind: 'keyword', detail: 'Logical OR' },
  ];
  if (mode === 'query') {
    connectors.push(
      { label: '| stats', insertText: '| stats count() by service', kind: 'stage', detail: 'Aggregate filtered rows' },
      { label: '| sort by', insertText: '| sort by timestamp desc', kind: 'stage', detail: 'Order filtered rows' },
      { label: '| limit', insertText: '| limit 200', kind: 'stage', detail: 'Cap returned rows' },
      { label: '| fields', insertText: '| fields ', kind: 'stage', detail: 'Project columns' }
    );
  }
  return { items: filterAndRankSuggestions(connectors, prefix, opts.force), replaceStart, replaceEnd };
}

/**
 * Extracts observed field paths and top distinct values from loaded telemetry rows
 * so SiQL autocomplete offers live service names, hosts, IPs, repos, and attributes.
 */
export function collectObservedSchema(
  rows: Array<Record<string, unknown>>,
  maxValuesPerField = 8
): { fields: string[]; values: Record<string, string[]> } {
  const fieldSet = new Set<string>();
  const valueCounts = new Map<string, Map<string, number>>();

  const recordVal = (field: string, raw: unknown) => {
    if (raw === null || raw === undefined) return;
    fieldSet.add(field);
    if (typeof raw !== 'string' && typeof raw !== 'number' && typeof raw !== 'boolean') return;
    const str = String(raw).trim();
    if (!str || str.length > 96) return;
    let bucket = valueCounts.get(field);
    if (!bucket) {
      bucket = new Map<string, number>();
      valueCounts.set(field, bucket);
    }
    bucket.set(str, (bucket.get(str) ?? 0) + 1);
  };

  for (const row of rows.slice(0, 250)) {
    for (const [k, v] of Object.entries(row)) {
      if (k === 'attrs' && typeof v === 'object' && v !== null) {
        for (const [ak, av] of Object.entries(v as Record<string, unknown>)) {
          recordVal(`attrs.${ak}`, av);
        }
      } else if (k !== 'body' && k !== 'summary' && k !== 'description' && k !== 'yaml_body') {
        recordVal(k, v);
      } else if (typeof v === 'string') {
        fieldSet.add(k);
      }
    }
  }

  const values: Record<string, string[]> = {};
  for (const [field, counts] of valueCounts.entries()) {
    values[field] = Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, maxValuesPerField)
      .map(([val]) => val);
  }

  return { fields: Array.from(fieldSet).sort(), values };
}

function parseDurationNs(raw: string): number | null {
  const m = /^(\d+(?:\.\d+)?)(ns|us|µs|μs|ms|s|m|h|d|w)$/i.exec(raw.trim());
  if (!m) return null;
  const num = Number(m[1]);
  if (Number.isNaN(num)) return null;
  const unit = m[2].toLowerCase();
  switch (unit) {
    case 'ns':
      return num;
    case 'us':
    case 'µs':
    case 'μs':
      return num * 1_000;
    case 'ms':
      return num * 1_000_000;
    case 's':
      return num * 1_000_000_000;
    case 'm':
      return num * 60 * 1_000_000_000;
    case 'h':
      return num * 3600 * 1_000_000_000;
    case 'd':
      return num * 86400 * 1_000_000_000;
    case 'w':
      return num * 7 * 86400 * 1_000_000_000;
    default:
      return null;
  }
}

function parseIpv4Int(ip: string): number | null {
  const clean = ip.trim().replace(/^::ffff:/i, '');
  const parts = clean.split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc;
}

function matchCidrOrThrow(ipRaw: string, cidrRaw: string): boolean {
  const slash = cidrRaw.indexOf('/');
  if (slash <= 0 || slash === cidrRaw.length - 1) {
    throw new Error(`invalid CIDR ${cidrRaw}`);
  }
  const baseStr = cidrRaw.slice(0, slash).trim();
  const bitsStr = cidrRaw.slice(slash + 1).trim();
  if (!/^\d+$/.test(bitsStr)) {
    throw new Error(`invalid CIDR prefix ${cidrRaw}`);
  }
  const bits = Number(bitsStr);
  const baseV4 = parseIpv4Int(baseStr);
  if (baseV4 !== null) {
    if (bits < 0 || bits > 32) throw new Error(`invalid IPv4 CIDR mask ${cidrRaw}`);
    const ipV4 = parseIpv4Int(ipRaw);
    if (ipV4 === null) return false;
    if (bits === 0) return true;
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    return (ipV4 & mask) >>> 0 === (baseV4 & mask) >>> 0;
  }
  if (!baseStr.includes(':')) {
    throw new Error(`invalid CIDR address ${cidrRaw}`);
  }
  if (bits < 0 || bits > 128) {
    throw new Error(`invalid IPv6 CIDR mask ${cidrRaw}`);
  }
  const cleanIp = ipRaw.trim().toLowerCase();
  const cleanBase = baseStr.toLowerCase();
  if (!cleanIp.includes(':')) return false;
  if (bits === 0) return true;
  if (bits === 128) return cleanIp === cleanBase;
  const prefixRoot = cleanBase.replace(/::$/, '');
  return cleanIp.startsWith(prefixRoot);
}

/**
 * Client-side evaluator for standalone SiQL `where` filter expressions
 * (used for instant <1ms filtering in SIEM Signals & Scans queues, with strict Go SiQL syntax parity).
 */
export function evaluateSiqlFilter(
  expr: string,
  row: Record<string, unknown>
): { ok: boolean; valid: boolean } {
  const trimmed = expr.trim();
  if (!trimmed) return { ok: true, valid: true };

  const toks = tokenizeSiql(trimmed).filter((t) => t.cls !== 'plain' || t.text.trim() !== '');
  if (toks.length === 0) return { ok: true, valid: true };
  if (toks.some((t) => t.unclosed)) return { ok: true, valid: false };

  const nowNs = Date.now() * 1_000_000;
  let pos = 0;
  const peek = () => toks[pos];
  const next = () => toks[pos++];

  const lookupField = (path: string): unknown => {
    if (path === 'ts' || path === 'timestamp') {
      if ('timestamp' in row) return row.timestamp;
      if ('ts' in row) return row.ts;
    }
    if (path in row) return row[path];
    if (path.startsWith('attrs.')) {
      const sub = path.slice(6);
      const attrs = row.attrs as Record<string, unknown> | undefined;
      if (attrs && sub in attrs) return attrs[sub];
    }
    const attrs = row.attrs as Record<string, unknown> | undefined;
    if (attrs && path in attrs) return attrs[path];
    return undefined;
  };

  const unquote = (t: SiqlToken): string => {
    if (t.cls === 'string' && t.text.length >= 2) {
      return t.text.slice(1, -1).replace(/\\(["'\\])/g, '$1');
    }
    return t.text;
  };

  const toScalarStr = (val: unknown): string => {
    if (val === undefined || val === null) return '';
    if (Array.isArray(val)) return val.join(',');
    return String(val);
  };

  const parsePrimaryValue = (): unknown => {
    const t = peek();
    if (!t) throw new Error('unexpected EOF in value');
    if (t.text === '-') {
      next();
      const inner = parsePrimaryValue();
      const num = Number(inner);
      if (Number.isNaN(num)) throw new Error('invalid unary minus');
      return -num;
    }
    if (t.text === '(') {
      next();
      const inner = parseAdditiveValue();
      if (peek()?.text !== ')') throw new Error('expected )');
      next();
      return inner;
    }
    if (t.cls === 'string') {
      next();
      return unquote(t);
    }
    if (t.cls === 'duration') {
      next();
      const ns = parseDurationNs(t.text);
      if (ns === null) throw new Error(`invalid duration ${t.text}`);
      return ns;
    }
    if (t.cls === 'number') {
      next();
      const n = Number(t.text);
      if (Number.isNaN(n)) throw new Error(`invalid number ${t.text}`);
      return n;
    }
    const low = t.text.toLowerCase();
    if (low === 'now' && toks[pos + 1]?.text === '(') {
      next();
      next();
      if (peek()?.text !== ')') throw new Error('expected ) after now(');
      next();
      return nowNs;
    }
    if (low === 'true') {
      next();
      return true;
    }
    if (low === 'false') {
      next();
      return false;
    }
    if (low === 'null') {
      next();
      return null;
    }
    if (/^[A-Za-z_@][\w.]*$/.test(t.text)) {
      next();
      return lookupField(t.text);
    }
    throw new Error(`unexpected token ${t.text}`);
  };

  const parseAdditiveValue = (): unknown => {
    let left = parsePrimaryValue();
    while (peek()?.text === '+' || peek()?.text === '-') {
      const op = next().text;
      const right = parsePrimaryValue();
      const ln = Number(left);
      const rn = Number(right);
      if (Number.isNaN(ln) || Number.isNaN(rn)) {
        left = NaN;
      } else {
        left = op === '+' ? ln + rn : ln - rn;
      }
    }
    return left;
  };

  const parseOr = (): boolean => {
    let left = parseAnd();
    while (peek()?.text.toLowerCase() === 'or') {
      next();
      const right = parseAnd();
      left = left || right;
    }
    return left;
  };

  const parseAnd = (): boolean => {
    let left = parseNot();
    while (peek()?.text.toLowerCase() === 'and') {
      next();
      const right = parseNot();
      left = left && right;
    }
    return left;
  };

  const parseNot = (): boolean => {
    if (peek()?.text.toLowerCase() === 'not') {
      next();
      return !parseNot();
    }
    return parseAtom();
  };

  const parseAtom = (): boolean => {
    const t = peek();
    if (!t) throw new Error('unexpected EOF');

    if (t.text === '(') {
      next();
      const val = parseOr();
      if (peek()?.text !== ')') throw new Error('unclosed (');
      next();
      return val;
    }

    if (t.text.toLowerCase() === 'cidr' && toks[pos + 1]?.text === '(') {
      next();
      next();
      const fieldVal = parseAdditiveValue();
      if (peek()?.text !== ',') throw new Error('expected , in cidr()');
      next();
      const prefixTok = next();
      if (!prefixTok || prefixTok.cls !== 'string') throw new Error('expected CIDR string');
      if (peek()?.text !== ')') throw new Error('expected ) after cidr()');
      next();
      const prefixStr = unquote(prefixTok);
      return matchCidrOrThrow(toScalarStr(fieldVal), prefixStr);
    }

    const lhsVal = parseAdditiveValue();
    const actualStr = toScalarStr(lhsVal);

    let opTok = peek();
    if (!opTok) throw new Error('missing operator');

    let negateIn = false;
    if (opTok.text.toLowerCase() === 'not' && toks[pos + 1]?.text.toLowerCase() === 'in') {
      next();
      opTok = peek()!;
      negateIn = true;
    }

    const op = next().text.toLowerCase();
    if (op === '=') {
      throw new Error('single = is invalid in SiQL; use ==');
    }
    if (op === 'in') {
      if (peek()?.text !== '(') throw new Error('expected ( after in');
      next();
      const setVals: string[] = [];
      while (peek() && peek()!.text !== ')') {
        if (peek()!.text === ',') {
          next();
          continue;
        }
        const sv = parseAdditiveValue();
        setVals.push(toScalarStr(sv).toLowerCase());
      }
      if (peek()?.text !== ')') throw new Error('expected )');
      next();
      const hit = setVals.includes(actualStr.toLowerCase());
      return negateIn ? !hit : hit;
    }

    const rhsVal = parseAdditiveValue();
    const targetStr = toScalarStr(rhsVal);

    switch (op) {
      case '==':
        return actualStr.toLowerCase() === targetStr.toLowerCase();
      case '!=':
        return actualStr.toLowerCase() !== targetStr.toLowerCase();
      case 'contains':
        return actualStr.toLowerCase().includes(targetStr.toLowerCase());
      case 'startswith':
        return actualStr.toLowerCase().startsWith(targetStr.toLowerCase());
      case 'endswith':
        return actualStr.toLowerCase().endsWith(targetStr.toLowerCase());
      case 'matches': {
        const re = new RegExp(targetStr, 'i');
        return re.test(actualStr);
      }
      case '>':
      case '>=':
      case '<':
      case '<=': {
        const a = typeof lhsVal === 'number' ? lhsVal : Number(actualStr);
        const b = typeof rhsVal === 'number' ? rhsVal : Number(targetStr);
        if (Number.isNaN(a) || Number.isNaN(b) || actualStr === '' || targetStr === '') return false;
        if (op === '>') return a > b;
        if (op === '>=') return a >= b;
        if (op === '<') return a < b;
        return a <= b;
      }
      default:
        throw new Error(`unsupported operator ${op}`);
    }
  };

  try {
    const result = parseOr();
    if (pos < toks.length) return { ok: true, valid: false };
    return { ok: result, valid: true };
  } catch {
    return { ok: true, valid: false };
  }
}
