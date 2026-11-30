import {
  asNum,
  asStr,
  safeJsonParse,
  type QueryRequest,
  type QueryResult,
  type SignalType,
  type SqlAdapter,
} from './types';

// --- SiQL AST ---

type TokenKind =
  | 'ident'
  | 'string'
  | 'number'
  | 'pipe'
  | 'lparen'
  | 'rparen'
  | 'comma'
  | 'op'
  | 'eof';

interface Token {
  kind: TokenKind;
  val: string;
}

type Expr =
  | { type: 'logic'; op: 'and' | 'or'; left: Expr; right: Expr }
  | { type: 'not'; expr: Expr }
  | { type: 'cmp'; field: string; op: string; value: unknown }
  | { type: 'in'; field: string; values: unknown[] };

interface StatsAgg {
  fn: 'count' | 'sum' | 'avg' | 'min' | 'max';
  field?: string;
  alias: string;
}

type Stage =
  | { kind: 'where'; expr: Expr }
  | { kind: 'search'; term: string }
  | { kind: 'stats'; aggs: StatsAgg[]; by: string[] }
  | { kind: 'sort'; fields: Array<{ field: string; desc: boolean }> }
  | { kind: 'limit'; count: number }
  | { kind: 'fields'; cols: string[] };

export interface ParsedSiQL {
  source: SignalType;
  stages: Stage[];
}

// --- Lexer ---

function lexSiQL(input: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  const n = input.length;

  while (i < n) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '|') {
      tokens.push({ kind: 'pipe', val: '|' });
      i++;
      continue;
    }
    if (ch === '(') {
      tokens.push({ kind: 'lparen', val: '(' });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ kind: 'rparen', val: ')' });
      i++;
      continue;
    }
    if (ch === ',') {
      tokens.push({ kind: 'comma', val: ',' });
      i++;
      continue;
    }
    if (ch === '=' || ch === '!' || ch === '<' || ch === '>') {
      const two = input.slice(i, i + 2);
      if (two === '==' || two === '!=' || two === '<=' || two === '>=') {
        tokens.push({ kind: 'op', val: two });
        i += 2;
      } else if (ch === '=' || ch === '<' || ch === '>') {
        tokens.push({ kind: 'op', val: ch });
        i++;
      } else {
        throw new Error(`siql: unexpected operator "${ch}" at offset ${i}`);
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      let val = '';
      while (i < n && input[i] !== quote) {
        if (input[i] === '\\' && i + 1 < n) {
          i++;
          val += input[i];
        } else {
          val += input[i];
        }
        i++;
      }
      if (i >= n) throw new Error('siql: unterminated string literal');
      i++;
      tokens.push({ kind: 'string', val });
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === '-' && i + 1 < n && /[0-9]/.test(input[i + 1]))) {
      const start = i;
      if (ch === '-') i++;
      while (i < n && /[0-9.]/.test(input[i])) i++;
      tokens.push({ kind: 'number', val: input.slice(start, i) });
      continue;
    }
    if (/[A-Za-z_@]/.test(ch)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_.:/-]/.test(input[i])) i++;
      tokens.push({ kind: 'ident', val: input.slice(start, i) });
      continue;
    }
    throw new Error(`siql: unexpected character "${ch}" at offset ${i}`);
  }
  tokens.push({ kind: 'eof', val: '' });
  return tokens;
}

// --- Parser ---

export function parseSourceType(raw: string): SignalType {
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
      throw new Error(
        `siql: unknown source "${raw}" (expected logs, spans, traces, metrics, signals, scans, findings, stories, or audit)`
      );
  }
}

class SiQLParser {
  private readonly tokens: Token[];
  private pos = 0;

  constructor(tokens: Token[]) {
    this.tokens = tokens;
  }

  private peek(): Token {
    return this.tokens[this.pos] ?? { kind: 'eof', val: '' };
  }

  private next(): Token {
    const t = this.peek();
    if (this.pos < this.tokens.length) this.pos++;
    return t;
  }

  private matchKw(kw: string): boolean {
    const t = this.peek();
    return t.kind === 'ident' && t.val.toLowerCase() === kw;
  }

  private consumeKw(kw: string): boolean {
    if (this.matchKw(kw)) {
      this.next();
      return true;
    }
    return false;
  }

  parseQuery(): ParsedSiQL {
    const srcTok = this.peek();
    if (srcTok.kind !== 'ident') {
      throw new Error(`siql: expected source name, got "${srcTok.val}"`);
    }
    this.next();
    const source = parseSourceType(srcTok.val);
    const stages: Stage[] = [];

    while (this.peek().kind === 'pipe') {
      this.next();
      const stTok = this.peek();
      if (stTok.kind !== 'ident') {
        throw new Error(`siql: expected stage name after '|', got "${stTok.val}"`);
      }
      this.next();
      const st = stTok.val.toLowerCase();
      if (st === 'where') {
        stages.push({ kind: 'where', expr: this.parseOr() });
      } else if (st === 'search') {
        const termTok = this.next();
        if (termTok.kind !== 'string' && termTok.kind !== 'ident') {
          throw new Error('siql: search requires a term');
        }
        stages.push({ kind: 'search', term: termTok.val });
      } else if (st === 'stats') {
        stages.push(this.parseStats());
      } else if (st === 'sort') {
        stages.push(this.parseSort());
      } else if (st === 'limit') {
        const numTok = this.next();
        const cnt = Number.parseInt(numTok.val, 10);
        if (!Number.isFinite(cnt) || cnt < 0) throw new Error('siql: limit expects positive integer');
        stages.push({ kind: 'limit', count: cnt });
      } else if (st === 'fields') {
        const cols: string[] = [];
        while (this.peek().kind === 'ident') {
          cols.push(this.next().val);
          if (this.peek().kind === 'comma') this.next();
          else break;
        }
        stages.push({ kind: 'fields', cols });
      } else {
        throw new Error(`siql: unsupported stage "${stTok.val}"`);
      }
    }

    if (this.peek().kind !== 'eof') {
      throw new Error(`siql: unexpected token "${this.peek().val}"`);
    }
    return { source, stages };
  }

  parseOr(): Expr {
    let left = this.parseAnd();
    while (this.consumeKw('or')) {
      const right = this.parseAnd();
      left = { type: 'logic', op: 'or', left, right };
    }
    return left;
  }

  private parseAnd(): Expr {
    let left = this.parseNot();
    while (this.consumeKw('and')) {
      const right = this.parseNot();
      left = { type: 'logic', op: 'and', left, right };
    }
    return left;
  }

  private parseNot(): Expr {
    if (this.consumeKw('not')) {
      return { type: 'not', expr: this.parseNot() };
    }
    return this.parsePrimary();
  }

  private parsePrimary(): Expr {
    if (this.peek().kind === 'lparen') {
      this.next();
      const inner = this.parseOr();
      if (this.peek().kind !== 'rparen') throw new Error('siql: expected ")"');
      this.next();
      return inner;
    }

    const fieldTok = this.next();
    if (fieldTok.kind !== 'ident') {
      throw new Error(`siql: expected field name in where clause, got "${fieldTok.val}"`);
    }
    const field = fieldTok.val;

    if (this.consumeKw('in')) {
      if (this.peek().kind !== 'lparen') throw new Error('siql: expected "(" after in');
      this.next();
      const values: unknown[] = [];
      while (this.peek().kind !== 'rparen' && this.peek().kind !== 'eof') {
        values.push(this.parseLiteral());
        if (this.peek().kind === 'comma') this.next();
        else break;
      }
      if (this.peek().kind !== 'rparen') throw new Error('siql: expected ")" in list');
      this.next();
      return { type: 'in', field, values };
    }

    const opTok = this.next();
    let op = opTok.val.toLowerCase();
    if (opTok.kind === 'op') {
      if (op === '=') op = '==';
    } else if (
      opTok.kind === 'ident' &&
      ['contains', 'startswith', 'endswith', 'matches'].includes(op)
    ) {
      // valid string/regex operator
    } else {
      throw new Error(`siql: expected comparison operator after "${field}", got "${opTok.val}"`);
    }

    const value = this.parseLiteral();
    return { type: 'cmp', field, op, value };
  }

  private parseLiteral(): unknown {
    const t = this.next();
    if (t.kind === 'string') return t.val;
    if (t.kind === 'number') return Number(t.val);
    if (t.kind === 'ident') {
      if (t.val.toLowerCase() === 'true') return true;
      if (t.val.toLowerCase() === 'false') return false;
      if (t.val.toLowerCase() === 'null') return null;
      return t.val;
    }
    throw new Error(`siql: expected literal value, got "${t.val}"`);
  }

  private parseStats(): Stage {
    const aggs: StatsAgg[] = [];
    while (this.peek().kind === 'ident' && !this.matchKw('by')) {
      const fnName = this.next().val.toLowerCase();
      if (!['count', 'sum', 'avg', 'min', 'max'].includes(fnName)) {
        throw new Error(`siql: unsupported stats function "${fnName}"`);
      }
      if (this.peek().kind !== 'lparen') throw new Error(`siql: expected "(" after ${fnName}`);
      this.next();
      let field: string | undefined;
      if (this.peek().kind === 'ident') {
        field = this.next().val;
      }
      if (this.peek().kind !== 'rparen') throw new Error(`siql: expected ")" in ${fnName}()`);
      this.next();

      let alias = field ? `${fnName}_${field}` : fnName;
      if (this.consumeKw('as')) {
        const aliasTok = this.next();
        if (aliasTok.kind !== 'ident') throw new Error('siql: expected alias after "as"');
        alias = aliasTok.val;
      }
      aggs.push({
        fn: fnName as StatsAgg['fn'],
        field,
        alias,
      });
      if (this.peek().kind === 'comma') this.next();
      else break;
    }

    const by: string[] = [];
    if (this.consumeKw('by')) {
      while (this.peek().kind === 'ident') {
        by.push(this.next().val);
        if (this.peek().kind === 'comma') this.next();
        else break;
      }
    }
    return { kind: 'stats', aggs, by };
  }

  private parseSort(): Stage {
    const fields: Array<{ field: string; desc: boolean }> = [];
    while (this.peek().kind === 'ident') {
      const field = this.next().val;
      let desc = false;
      if (this.consumeKw('desc')) desc = true;
      else this.consumeKw('asc');
      fields.push({ field, desc });
      if (this.peek().kind === 'comma') this.next();
      else break;
    }
    return { kind: 'sort', fields };
  }
}

export function parseSiQL(query: string): ParsedSiQL {
  const trimmed = query.trim();
  if (!trimmed) throw new Error('siql: query must not be empty');
  const tokens = lexSiQL(trimmed);
  return new SiQLParser(tokens).parseQuery();
}

export function compileWhereFilter(exprStr: string): (row: Record<string, unknown>) => boolean {
  const trimmed = exprStr.trim();
  if (!trimmed) return () => true;
  const tokens = lexSiQL(trimmed);
  const expr = new SiQLParser(tokens).parseOr();
  return (row) => evalExpr(expr, row);
}

// --- Evaluator ---

function getField(row: Record<string, unknown>, field: string): unknown {
  if (field in row) return row[field];
  if (field.startsWith('attrs.')) {
    const sub = field.slice('attrs.'.length);
    const attrs = row.attrs as Record<string, unknown> | undefined;
    if (attrs && typeof attrs === 'object' && sub in attrs) return attrs[sub];
  }
  const attrs = row.attrs as Record<string, unknown> | undefined;
  if (attrs && typeof attrs === 'object' && field in attrs) return attrs[field];
  return undefined;
}

function safeRegexTest(pattern: string, input: string): boolean {
  if (pattern.length > 256) return false;
  try {
    return new RegExp(pattern, 'i').test(input);
  } catch {
    return false;
  }
}

function evalExpr(expr: Expr, row: Record<string, unknown>): boolean {
  if (expr.type === 'logic') {
    return expr.op === 'and'
      ? evalExpr(expr.left, row) && evalExpr(expr.right, row)
      : evalExpr(expr.left, row) || evalExpr(expr.right, row);
  }
  if (expr.type === 'not') return !evalExpr(expr.expr, row);

  const actual = getField(row, expr.field);
  if (expr.type === 'in') {
    const actualStr = asStr(actual).toLowerCase();
    return expr.values.some(
      (v) => v === actual || asStr(v).toLowerCase() === actualStr
    );
  }

  const target = expr.value;
  switch (expr.op) {
    case '==':
      if (typeof target === 'number') return asNum(actual, NaN) === target;
      if (typeof target === 'boolean') return Boolean(actual) === target;
      return asStr(actual).toLowerCase() === asStr(target).toLowerCase();
    case '!=':
      if (typeof target === 'number') return asNum(actual, NaN) !== target;
      if (typeof target === 'boolean') return Boolean(actual) !== target;
      return asStr(actual).toLowerCase() !== asStr(target).toLowerCase();
    case '<':
      return asNum(actual, NaN) < asNum(target, NaN);
    case '<=':
      return asNum(actual, NaN) <= asNum(target, NaN);
    case '>':
      return asNum(actual, NaN) > asNum(target, NaN);
    case '>=':
      return asNum(actual, NaN) >= asNum(target, NaN);
    case 'contains':
      return asStr(actual).toLowerCase().includes(asStr(target).toLowerCase());
    case 'startswith':
      return asStr(actual).toLowerCase().startsWith(asStr(target).toLowerCase());
    case 'endswith':
      return asStr(actual).toLowerCase().endsWith(asStr(target).toLowerCase());
    case 'matches':
      return safeRegexTest(asStr(target), asStr(actual));
    default:
      return false;
  }
}

function loadSourceRows(
  sql: SqlAdapter,
  tenantId: string,
  source: SignalType,
  startNs: number,
  endNs: number,
  auditActorId?: string
): { rows: Array<Record<string, unknown>>; defaultCols: string[] } {
  const timeClause = (col: string): { clause: string; params: unknown[] } => {
    const parts: string[] = [];
    const params: unknown[] = [];
    if (startNs > 0) {
      parts.push(`${col} >= ?`);
      params.push(startNs);
    }
    if (endNs > 0) {
      parts.push(`${col} <= ?`);
      params.push(endNs);
    }
    return { clause: parts.length ? ` AND ${parts.join(' AND ')}` : '', params };
  };

  switch (source) {
    case 'logs': {
      const tc = timeClause('timestamp');
      const raw = sql.exec(
        `SELECT seq, timestamp, ingest_ts, trace_id, span_id, severity, severity_num, service, host, body, attrs
         FROM logs WHERE tenant_id = ?${tc.clause} ORDER BY timestamp DESC LIMIT 5000`,
        tenantId,
        ...tc.params
      );
      return {
        defaultCols: ['timestamp', 'severity', 'service', 'host', 'body', 'trace_id'],
        rows: raw.map((r) => ({
          seq: asNum(r.seq),
          timestamp: asNum(r.timestamp),
          ingest_ts: asNum(r.ingest_ts),
          trace_id: asStr(r.trace_id),
          span_id: asStr(r.span_id),
          severity: asStr(r.severity),
          severity_num: asNum(r.severity_num),
          service: asStr(r.service),
          host: asStr(r.host),
          body: asStr(r.body),
          attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
        })),
      };
    }

    case 'spans': {
      const tc = timeClause('timestamp');
      const raw = sql.exec(
        `SELECT seq, timestamp, end_timestamp, duration_ns, trace_id, span_id, parent_span_id,
                service, operation, kind, status_code, status_msg, host, attrs
         FROM spans WHERE tenant_id = ?${tc.clause} ORDER BY timestamp DESC LIMIT 5000`,
        tenantId,
        ...tc.params
      );
      return {
        defaultCols: ['timestamp', 'service', 'operation', 'status_code', 'duration_ns', 'trace_id'],
        rows: raw.map((r) => ({
          seq: asNum(r.seq),
          timestamp: asNum(r.timestamp),
          end_timestamp: asNum(r.end_timestamp),
          duration_ns: asNum(r.duration_ns),
          duration_ms: asNum(r.duration_ns) / 1e6,
          trace_id: asStr(r.trace_id),
          span_id: asStr(r.span_id),
          parent_span_id: asStr(r.parent_span_id),
          service: asStr(r.service),
          operation: asStr(r.operation),
          kind: asStr(r.kind),
          status_code: asStr(r.status_code),
          status_msg: asStr(r.status_msg),
          host: asStr(r.host),
          attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
        })),
      };
    }

    case 'metrics': {
      const tc = timeClause('timestamp');
      const raw = sql.exec(
        `SELECT timestamp, name, kind, service, host, value, exemplar_trace_id, attrs
         FROM metrics WHERE tenant_id = ?${tc.clause} ORDER BY timestamp DESC LIMIT 5000`,
        tenantId,
        ...tc.params
      );
      return {
        defaultCols: ['timestamp', 'name', 'service', 'value', 'kind'],
        rows: raw.map((r) => ({
          timestamp: asNum(r.timestamp),
          name: asStr(r.name),
          kind: asStr(r.kind),
          service: asStr(r.service),
          host: asStr(r.host),
          value: asNum(r.value),
          exemplar_trace_id: asStr(r.exemplar_trace_id),
          attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
        })),
      };
    }

    case 'signals': {
      const tc = timeClause('timestamp');
      const raw = sql.exec(
        `SELECT id, timestamp, rule_id, rule_title, severity, status, entity_type, entity_id, summary, attrs
         FROM security_signals WHERE tenant_id = ?${tc.clause} ORDER BY timestamp DESC LIMIT 5000`,
        tenantId,
        ...tc.params
      );
      return {
        defaultCols: ['timestamp', 'severity', 'status', 'rule_id', 'rule_title', 'entity_id', 'summary'],
        rows: raw.map((r) => ({
          id: asStr(r.id),
          timestamp: asNum(r.timestamp),
          rule_id: asStr(r.rule_id),
          rule_title: asStr(r.rule_title),
          severity: asStr(r.severity),
          status: asStr(r.status),
          entity_type: asStr(r.entity_type),
          entity_id: asStr(r.entity_id),
          summary: asStr(r.summary),
          attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
        })),
      };
    }

    case 'findings': {
      const raw = sql.exec(
        `SELECT id, scanner, category, rule_id, title, severity, status, cve, cwe, package,
                file_path, start_line, repo, branch, service, environment, occurrences,
                first_seen_ts, last_seen_ts, attrs
         FROM scan_findings WHERE tenant_id = ? ORDER BY last_seen_ts DESC LIMIT 5000`,
        tenantId
      );
      return {
        defaultCols: ['severity', 'status', 'scanner', 'category', 'rule_id', 'title', 'service', 'repo', 'file_path'],
        rows: raw.map((r) => ({
          id: asStr(r.id),
          scanner: asStr(r.scanner),
          category: asStr(r.category),
          rule_id: asStr(r.rule_id),
          title: asStr(r.title),
          severity: asStr(r.severity),
          status: asStr(r.status),
          cve: asStr(r.cve),
          cwe: asStr(r.cwe),
          package: asStr(r.package),
          file_path: asStr(r.file_path),
          start_line: asNum(r.start_line),
          repo: asStr(r.repo),
          branch: asStr(r.branch),
          service: asStr(r.service),
          environment: asStr(r.environment),
          occurrences: asNum(r.occurrences),
          first_seen_ts: asNum(r.first_seen_ts),
          last_seen_ts: asNum(r.last_seen_ts),
          timestamp: asNum(r.last_seen_ts),
          attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
        })),
      };
    }

    case 'stories': {
      const raw = sql.exec(
        `SELECT id, title, severity, status, primary_actor, affected_services, signal_count,
                first_seen_ts, last_seen_ts, case_id
         FROM attack_stories WHERE tenant_id = ? ORDER BY last_seen_ts DESC LIMIT 1000`,
        tenantId
      );
      return {
        defaultCols: ['severity', 'status', 'title', 'primary_actor', 'signal_count', 'last_seen_ts'],
        rows: raw.map((r) => ({
          id: asStr(r.id),
          title: asStr(r.title),
          severity: asStr(r.severity),
          status: asStr(r.status),
          primary_actor: asStr(r.primary_actor),
          affected_services: safeJsonParse<string[]>(r.affected_services, []).join(','),
          signal_count: asNum(r.signal_count),
          first_seen_ts: asNum(r.first_seen_ts),
          last_seen_ts: asNum(r.last_seen_ts),
          timestamp: asNum(r.last_seen_ts),
          case_id: asStr(r.case_id),
        })),
      };
    }

    case 'audit': {
      const clauses = ['tenant_id = ?'];
      const params: unknown[] = [tenantId];
      if (auditActorId) {
        clauses.push('actor_id = ?');
        params.push(auditActorId);
      }
      if (startNs > 0) {
        clauses.push('timestamp >= ?');
        params.push(startNs);
      }
      if (endNs > 0) {
        clauses.push('timestamp <= ?');
        params.push(endNs);
      }
      const raw = sql.exec(
        `SELECT id, seq, timestamp, actor_type, actor_id, actor_name, role, action,
                resource_type, resource_id, status, ip, entry_hash
         FROM audit_logs WHERE ${clauses.join(' AND ')} ORDER BY seq DESC LIMIT 5000`,
        ...params
      );
      return {
        defaultCols: ['seq', 'timestamp', 'actor_type', 'actor_name', 'role', 'action', 'resource_type', 'resource_id', 'status'],
        rows: raw.map((r) => ({
          id: asStr(r.id),
          seq: asNum(r.seq),
          timestamp: asNum(r.timestamp),
          actor_type: asStr(r.actor_type),
          actor_id: asStr(r.actor_id),
          actor_name: asStr(r.actor_name),
          role: asStr(r.role),
          action: asStr(r.action),
          resource_type: asStr(r.resource_type),
          resource_id: asStr(r.resource_id),
          status: asStr(r.status),
          ip: asStr(r.ip),
          entry_hash: asStr(r.entry_hash),
        })),
      };
    }
  }
}

export function executeSiQL(
  sql: SqlAdapter,
  tenantId: string,
  req: QueryRequest,
  opts?: { auditActorId?: string }
): QueryResult {
  const t0 = Date.now();
  const ast = parseSiQL(req.query);
  const { rows: initialRows, defaultCols } = loadSourceRows(
    sql,
    tenantId,
    ast.source,
    req.start_ns ?? 0,
    req.end_ns ?? 0,
    opts?.auditActorId
  );

  let rows = initialRows;
  let columns = defaultCols;
  const rowsScanned = initialRows.length;

  for (const stage of ast.stages) {
    if (stage.kind === 'where') {
      rows = rows.filter((r) => evalExpr(stage.expr, r));
    } else if (stage.kind === 'search') {
      const needle = stage.term.toLowerCase();
      rows = rows.filter((r) => JSON.stringify(r).toLowerCase().includes(needle));
    } else if (stage.kind === 'stats') {
      const groups = new Map<string, { keyObj: Record<string, unknown>; items: Record<string, unknown>[] }>();
      for (const r of rows) {
        const keyVals: Record<string, unknown> = {};
        const keyParts: string[] = [];
        for (const b of stage.by) {
          const val = getField(r, b) ?? '';
          keyVals[b] = val;
          keyParts.push(asStr(val));
        }
        const gKey = keyParts.join('\0');
        let grp = groups.get(gKey);
        if (!grp) {
          grp = { keyObj: keyVals, items: [] };
          groups.set(gKey, grp);
        }
        grp.items.push(r);
      }

      if (groups.size === 0 && stage.by.length === 0) {
        groups.set('', { keyObj: {}, items: [] });
      }

      const aggRows: Array<Record<string, unknown>> = [];
      for (const grp of groups.values()) {
        const out: Record<string, unknown> = { ...grp.keyObj };
        for (const agg of stage.aggs) {
          if (agg.fn === 'count') {
            out[agg.alias] = grp.items.length;
          } else {
            const nums = grp.items
              .map((it) => asNum(agg.field ? getField(it, agg.field) : undefined, NaN))
              .filter((x) => Number.isFinite(x));
            if (agg.fn === 'sum') {
              out[agg.alias] = nums.reduce((a, b) => a + b, 0);
            } else if (agg.fn === 'avg') {
              out[agg.alias] = nums.length ? nums.reduce((a, b) => a + b, 0) / nums.length : 0;
            } else if (agg.fn === 'min') {
              out[agg.alias] = nums.length ? Math.min(...nums) : 0;
            } else if (agg.fn === 'max') {
              out[agg.alias] = nums.length ? Math.max(...nums) : 0;
            }
          }
        }
        aggRows.push(out);
      }
      rows = aggRows;
      columns = [...stage.by, ...stage.aggs.map((a) => a.alias)];
    } else if (stage.kind === 'sort') {
      rows = [...rows].sort((a, b) => {
        for (const sf of stage.fields) {
          const av = getField(a, sf.field);
          const bv = getField(b, sf.field);
          let cmp = 0;
          if (typeof av === 'number' && typeof bv === 'number') {
            cmp = av - bv;
          } else {
            cmp = asStr(av).localeCompare(asStr(bv));
          }
          if (cmp !== 0) return sf.desc ? -cmp : cmp;
        }
        return 0;
      });
    } else if (stage.kind === 'limit') {
      rows = rows.slice(0, stage.count);
    } else if (stage.kind === 'fields') {
      columns = stage.cols;
      rows = rows.map((r) => {
        const projected: Record<string, unknown> = {};
        for (const c of stage.cols) projected[c] = getField(r, c);
        return projected;
      });
    }
  }

  const maxLimit = req.limit && req.limit > 0 ? Math.min(req.limit, 5000) : 500;
  if (rows.length > maxLimit) {
    rows = rows.slice(0, maxLimit);
  }

  return {
    signal: ast.source,
    columns,
    rows,
    stats: {
      segments_evaluated: 1,
      segments_pruned: 0,
      rows_scanned: rowsScanned,
      hot_rows_scanned: rowsScanned,
      duration_ms: Math.max(1, Date.now() - t0),
    },
  };
}
