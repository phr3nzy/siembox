import { buildRuntimeExposureIndex, resolveFindingRuntimeTarget } from './scans';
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
  | 'duration'
  | 'pipe'
  | 'lparen'
  | 'rparen'
  | 'comma'
  | 'star'
  | 'op'
  | 'eof';

interface Token {
  kind: TokenKind;
  val: string;
  durNs?: number;
}

type Expr =
  | { type: 'logic'; op: 'and' | 'or'; left: Expr; right: Expr }
  | { type: 'not'; expr: Expr }
  | { type: 'cmp'; field: string; op: string; value: unknown; regex?: RegExp }
  | { type: 'in'; field: string; values: unknown[]; negate?: boolean };

type SearchExpr =
  | { type: 'logic'; op: 'and' | 'or'; left: SearchExpr; right: SearchExpr }
  | { type: 'not'; expr: SearchExpr }
  | { type: 'term'; term: string };

type AggFn = 'count' | 'sum' | 'avg' | 'min' | 'max' | 'dc' | 'p50' | 'p95' | 'p99' | 'rate';

interface StatsAgg {
  fn: AggFn;
  field?: string;
  alias: string;
}

interface GroupBySpec {
  field: string;
  isBin: boolean;
  binDurNs?: number;
  colName: string;
}

type Stage =
  | { kind: 'where'; expr: Expr }
  | { kind: 'search'; expr: SearchExpr }
  | { kind: 'parse'; field: string; regex: RegExp; fields: string[] }
  | { kind: 'json'; field: string }
  | { kind: 'stats'; aggs: StatsAgg[]; by: GroupBySpec[] }
  | { kind: 'sort'; fields: Array<{ field: string; desc: boolean }> }
  | { kind: 'limit'; count: number }
  | { kind: 'fields'; cols: string[] };

export interface ParsedSiQL {
  source: SignalType;
  stages: Stage[];
}

// --- Duration & Regex Safety Helpers ---

function parseDurationNs(numStr: string, unit: string): number {
  const v = Number(numStr);
  if (!Number.isFinite(v) || v <= 0) {
    throw new Error(`siql: invalid duration "${numStr}${unit}"`);
  }
  switch (unit) {
    case 'ns':
      return Math.trunc(v);
    case 'us':
    case 'µs':
    case 'μs':
      return Math.trunc(v * 1e3);
    case 'ms':
      return Math.trunc(v * 1e6);
    case 's':
      return Math.trunc(v * 1e9);
    case 'm':
      return Math.trunc(v * 60 * 1e9);
    case 'h':
      return Math.trunc(v * 3600 * 1e9);
    case 'd':
      return Math.trunc(v * 86_400 * 1e9);
    case 'w':
      return Math.trunc(v * 7 * 86_400 * 1e9);
    default:
      throw new Error(`siql: invalid duration unit "${unit}" in "${numStr}${unit}"`);
  }
}

const MAX_QUERY_BYTES = 16 * 1024;
const MAX_EXPR_DEPTH = 64;
const MAX_PARSE_CAPTURES = 12;

// Reject nested quantifiers, quantified alternations, backreferences, and wildcard-explosion patterns to prevent ReDoS.
export function isReDoSProne(pattern: string): boolean {
  if (/\\[1-9]/.test(pattern)) return true; // Backreferences
  let depth = 0;
  let quantCount = 0;
  let wildcardCount = 0;
  const groupHasQuantifier: boolean[] = [false];
  const groupHasAlternation: boolean[] = [false];

  const isQuantStart = (ch: string | undefined) => ch === '+' || ch === '*' || ch === '{';

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === '[') {
      i++;
      while (i < pattern.length && pattern[i] !== ']') {
        if (pattern[i] === '\\') i++;
        i++;
      }
      continue;
    }
    if (ch === '.' && (pattern[i + 1] === '*' || pattern[i + 1] === '+')) {
      wildcardCount++;
      if (wildcardCount > 3) return true;
    }
    if (ch === '(') {
      depth++;
      if (depth > 4) return true;
      groupHasQuantifier[depth] = false;
      groupHasAlternation[depth] = false;
      continue;
    }
    if (ch === '|') {
      if (depth > 0) groupHasAlternation[depth] = true;
      continue;
    }
    if (ch === ')') {
      const innerHadQuant = groupHasQuantifier[depth] ?? false;
      const innerHadAlt = groupHasAlternation[depth] ?? false;
      depth = Math.max(0, depth - 1);
      const next = pattern[i + 1];
      if (isQuantStart(next)) {
        if (innerHadQuant || innerHadAlt) return true;
        groupHasQuantifier[depth] = true;
      }
      continue;
    }
    if (isQuantStart(ch)) {
      quantCount++;
      if (quantCount > 10) return true;
      if (ch === '{') {
        const closeBrace = pattern.indexOf('}', i + 1);
        if (closeBrace > i) {
          const after = pattern[closeBrace + 1];
          if (after === '+' || after === '*' || after === '{') return true;
          i = closeBrace;
        }
      } else {
        const next = pattern[i + 1];
        if (next === '+' || next === '*' || next === '{') return true;
      }
      if (depth > 0) groupHasQuantifier[depth] = true;
    }
  }
  return false;
}

function compileSafeRegex(pattern: string, flags = 'i'): RegExp {
  if (pattern.length > 256) {
    throw new Error('siql: regex pattern exceeds 256 character limit');
  }
  if (isReDoSProne(pattern)) {
    throw new Error('siql: regex pattern rejected (nested quantifiers not allowed)');
  }
  try {
    return new RegExp(pattern, flags);
  } catch (e) {
    throw new Error(`siql: invalid regex "${pattern}": ${(e as Error).message}`);
  }
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileParsePattern(
  pattern: string,
  aliases: string[]
): { regex: RegExp; fields: string[] } {
  if (pattern.length > 256) {
    throw new Error('siql: parse pattern exceeds 256 character limit');
  }

  type Seg = { isCapture?: boolean; isWild?: boolean; fieldName?: string; literal?: string };
  const segs: Seg[] = [];
  let lit = '';
  let namedCount = 0;
  let wildCount = 0;

  const flushLit = () => {
    if (lit) {
      segs.push({ literal: lit });
      lit = '';
    }
  };

  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === '<') {
      const close = pattern.indexOf('>', i + 1);
      if (close < 0) throw new Error('siql: unclosed "<" placeholder in parse pattern');
      const name = pattern.slice(i + 1, close);
      if (!/^[A-Za-z_][A-Za-z0-9_.]*$/.test(name)) {
        throw new Error(`siql: invalid placeholder name "${name}" in parse pattern`);
      }
      flushLit();
      segs.push({ isCapture: true, fieldName: name });
      namedCount++;
      i = close + 1;
    } else if (ch === '*') {
      const kvMatch = /([A-Za-z_][A-Za-z0-9_.]*)=$/.exec(lit);
      if (kvMatch) {
        flushLit();
        segs.push({ isCapture: true, fieldName: kvMatch[1] });
        namedCount++;
      } else {
        flushLit();
        // Collapse consecutive bare wildcards without a literal separator to prevent catastrophic backtracking.
        if (!segs[segs.length - 1]?.isWild) {
          segs.push({ isWild: true });
          wildCount++;
        }
      }
      i++;
    } else {
      lit += ch;
      i++;
    }
  }
  flushLit();

  if (namedCount + wildCount > MAX_PARSE_CAPTURES) {
    throw new Error(`siql: parse pattern exceeds ${MAX_PARSE_CAPTURES} capture/wildcard limit`);
  }

  let captureBareWildcards = false;
  if (aliases.length > 0) {
    if (aliases.length === namedCount + wildCount) {
      captureBareWildcards = true;
    } else if (aliases.length !== namedCount) {
      throw new Error(
        `siql: parse pattern has ${namedCount + wildCount} capture(s) but "as" specifies ${aliases.length}`
      );
    }
  }

  const fields: string[] = [];
  let reSrc = '';
  let aliasIdx = 0;
  for (let idx = 0; idx < segs.length; idx++) {
    const s = segs[idx];
    const isLast = idx === segs.length - 1;
    if (s.isCapture) {
      const name = aliases.length > 0 ? aliases[aliasIdx++] : s.fieldName!;
      fields.push(name);
      reSrc += isLast ? '(.*)' : '(.*?)';
    } else if (s.isWild) {
      if (captureBareWildcards) {
        fields.push(aliases[aliasIdx++]);
        reSrc += isLast ? '(.*)' : '(.*?)';
      } else {
        reSrc += isLast ? '(?:.*)' : '(?:.*?)';
      }
    } else {
      reSrc += escapeRegExp(s.literal ?? '');
    }
  }

  if (fields.length === 0) {
    throw new Error('siql: parse pattern must define at least one capture (<name> or key=*)');
  }
  return { regex: new RegExp(reSrc, 's'), fields };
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
    // Line comment starting with '#' (matches Go internal/siql/lexer.go)
    if (ch === '#') {
      while (i < n && input[i] !== '\n') i++;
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
    if (ch === '*') {
      tokens.push({ kind: 'star', val: '*' });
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
          const esc = input[i];
          if (esc === 'n') val += '\n';
          else if (esc === 't') val += '\t';
          else if (esc === 'r') val += '\r';
          else if (esc === '\\' || esc === '"' || esc === "'") val += esc;
          else val += '\\' + esc; // Preserve regex escapes like \d, \s, \w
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
      const numStr = input.slice(start, i);
      if (i < n && /[A-Za-zµμ]/.test(input[i])) {
        const unitStart = i;
        while (i < n && /[A-Za-z0-9_µμ]/.test(input[i])) i++;
        const unit = input.slice(unitStart, i);
        const durNs = parseDurationNs(numStr, unit);
        tokens.push({ kind: 'duration', val: input.slice(start, i), durNs });
      } else {
        tokens.push({ kind: 'number', val: numStr });
      }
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
  private depth = 0;

  constructor(tokens: Token[]) {
    this.tokens = tokens;
  }

  private enterDepth(): void {
    this.depth++;
    if (this.depth > MAX_EXPR_DEPTH) {
      throw new Error(`siql: expression nesting exceeds max depth of ${MAX_EXPR_DEPTH}`);
    }
  }

  private leaveDepth(): void {
    this.depth = Math.max(0, this.depth - 1);
  }

  peek(offset = 0): Token {
    return this.tokens[this.pos + offset] ?? { kind: 'eof', val: '' };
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
        stages.push({ kind: 'search', expr: this.parseSearchOr() });
      } else if (st === 'parse') {
        stages.push(this.parseParseStage());
      } else if (st === 'json') {
        if (this.peek().kind === 'pipe' || this.peek().kind === 'eof') {
          stages.push({ kind: 'json', field: 'body' });
        } else {
          const ft = this.next();
          if (ft.kind !== 'ident') throw new Error(`siql: expected field name after json, got "${ft.val}"`);
          stages.push({ kind: 'json', field: ft.val });
        }
      } else if (st === 'stats') {
        stages.push(this.parseStats());
      } else if (st === 'sort') {
        stages.push(this.parseSort());
      } else if (st === 'limit') {
        const numTok = this.next();
        const cnt = Number.parseInt(numTok.val, 10);
        if (numTok.kind !== 'number' || !Number.isFinite(cnt) || cnt <= 0) {
          throw new Error('siql: limit expects positive integer');
        }
        stages.push({ kind: 'limit', count: cnt });
      } else if (st === 'fields') {
        const cols: string[] = [];
        while (this.peek().kind === 'ident') {
          cols.push(this.next().val);
          if (this.peek().kind === 'comma') this.next();
          else break;
        }
        if (cols.length === 0) throw new Error('siql: fields requires at least one column');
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

  private parseSearchOr(): SearchExpr {
    let left = this.parseSearchAnd();
    while (this.consumeKw('or')) {
      left = { type: 'logic', op: 'or', left, right: this.parseSearchAnd() };
    }
    return left;
  }

  private parseSearchAnd(): SearchExpr {
    let left = this.parseSearchNot();
    while (this.consumeKw('and')) {
      left = { type: 'logic', op: 'and', left, right: this.parseSearchNot() };
    }
    return left;
  }

  private parseSearchNot(): SearchExpr {
    this.enterDepth();
    try {
      if (this.consumeKw('not')) {
        return { type: 'not', expr: this.parseSearchNot() };
      }
      if (this.peek().kind === 'lparen') {
        this.next();
        const inner = this.parseSearchOr();
        if (this.peek().kind !== 'rparen') throw new Error('siql: expected ")" in search expression');
        this.next();
        return inner;
      }
      const tok = this.next();
      if (tok.kind !== 'string' && tok.kind !== 'ident') {
        throw new Error('siql: search requires a term');
      }
      return { type: 'term', term: tok.val };
    } finally {
      this.leaveDepth();
    }
  }

  private parseParseStage(): Stage {
    const fieldTok = this.next();
    if (fieldTok.kind !== 'ident') {
      throw new Error(`siql: expected field name after parse, got "${fieldTok.val}"`);
    }
    const patTok = this.next();
    if (patTok.kind !== 'string') {
      throw new Error(`siql: expected parse pattern string, got "${patTok.val}"`);
    }
    const aliases: string[] = [];
    if (this.consumeKw('as')) {
      while (this.peek().kind === 'ident') {
        aliases.push(this.next().val);
        if (this.peek().kind === 'comma') this.next();
        else break;
      }
    }
    const { regex, fields } = compileParsePattern(patTok.val, aliases);
    return { kind: 'parse', field: fieldTok.val, regex, fields };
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
    this.enterDepth();
    try {
      if (this.consumeKw('not')) {
        return { type: 'not', expr: this.parseNot() };
      }
      return this.parsePrimary();
    } finally {
      this.leaveDepth();
    }
  }

  private parseInList(): unknown[] {
    if (this.peek().kind !== 'lparen') throw new Error('siql: expected "(" after in');
    this.next();
    const values: unknown[] = [];
    while (this.peek().kind !== 'rparen' && this.peek().kind !== 'eof') {
      values.push(this.parseLiteral());
      if (this.peek().kind === 'comma') this.next();
      else break;
    }
    if (this.peek().kind !== 'rparen') throw new Error('siql: expected ")" in list');
    if (values.length === 0) throw new Error('siql: empty "in ()" list is not allowed');
    this.next();
    return values;
  }

  private parsePrimary(): Expr {
    this.enterDepth();
    try {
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

      // Support `field not in (...)`
      if (this.matchKw('not') && this.peek(1).kind === 'ident' && this.peek(1).val.toLowerCase() === 'in') {
        this.next();
        this.next();
        return { type: 'in', field, values: this.parseInList(), negate: true };
      }

      if (this.consumeKw('in')) {
        return { type: 'in', field, values: this.parseInList() };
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
      if (op === 'matches') {
        const regex = compileSafeRegex(asStr(value), 'i');
        return { type: 'cmp', field, op, value, regex };
      }
      return { type: 'cmp', field, op, value };
    } finally {
      this.leaveDepth();
    }
  }

  private parseLiteral(): unknown {
    const t = this.next();
    if (t.kind === 'string') return t.val;
    if (t.kind === 'number') return Number(t.val);
    if (t.kind === 'duration') return t.durNs ?? 0;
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
    const allowedFns = new Set<string>([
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
    ]);
    while (this.peek().kind === 'ident' && !this.matchKw('by')) {
      const fnName = this.next().val.toLowerCase();
      if (!allowedFns.has(fnName)) {
        throw new Error(`siql: unsupported stats function "${fnName}"`);
      }
      if (this.peek().kind !== 'lparen') throw new Error(`siql: expected "(" after ${fnName}`);
      this.next();
      let field: string | undefined;
      if (this.peek().kind === 'star') {
        this.next();
      } else if (this.peek().kind === 'ident') {
        field = this.next().val;
      }
      if (this.peek().kind !== 'rparen') throw new Error(`siql: expected ")" in ${fnName}()`);
      this.next();

      if (!field && !['count', 'rate'].includes(fnName)) {
        throw new Error(`siql: aggregation ${fnName}() requires a field argument`);
      }

      let alias =
        fnName === 'count' && !field
          ? 'count'
          : field
            ? `${fnName}(${field})`
            : fnName;
      if (this.consumeKw('as')) {
        const aliasTok = this.next();
        if (aliasTok.kind !== 'ident') throw new Error('siql: expected alias after "as"');
        alias = aliasTok.val;
      }
      aggs.push({
        fn: fnName as AggFn,
        field,
        alias,
      });
      if (this.peek().kind === 'comma') this.next();
      else break;
    }
    if (aggs.length === 0) {
      throw new Error('siql: stats requires at least one aggregation function');
    }

    const by: GroupBySpec[] = [];
    if (this.consumeKw('by')) {
      while (this.peek().kind === 'ident') {
        if (this.matchKw('bin') && this.peek(1).kind === 'lparen') {
          this.next(); // bin
          this.next(); // (
          const tsTok = this.next();
          if (tsTok.kind !== 'ident' || !['ts', 'timestamp'].includes(tsTok.val.toLowerCase())) {
            throw new Error(`siql: bin() first argument must be ts or timestamp, got "${tsTok.val}"`);
          }
          if (this.peek().kind !== 'comma') {
            throw new Error('siql: expected "," inside bin(timestamp, <duration>)');
          }
          this.next();
          const durTok = this.next();
          if (durTok.kind !== 'duration' || !durTok.durNs || durTok.durNs <= 0) {
            throw new Error(`siql: expected positive duration in bin(), got "${durTok.val}"`);
          }
          if (this.peek().kind !== 'rparen') {
            throw new Error('siql: expected ")" after bin duration');
          }
          this.next();
          let colName = tsTok.val;
          if (this.consumeKw('as')) {
            const al = this.next();
            if (al.kind !== 'ident') throw new Error('siql: expected alias after "as"');
            colName = al.val;
          }
          by.push({ field: tsTok.val, isBin: true, binDurNs: durTok.durNs, colName });
        } else {
          const f = this.next().val;
          let colName = f;
          if (this.consumeKw('as')) {
            const al = this.next();
            if (al.kind !== 'ident') throw new Error('siql: expected alias after "as"');
            colName = al.val;
          }
          by.push({ field: f, isBin: false, colName });
        }
        if (this.peek().kind === 'comma') this.next();
        else break;
      }
    }
    return { kind: 'stats', aggs, by };
  }

  private parseSort(): Stage {
    // Accept both `sort by <field> [asc|desc]` (used across React Console) and `sort <field> [asc|desc]`.
    this.consumeKw('by');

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
    if (fields.length === 0) {
      throw new Error('siql: sort expects at least one field');
    }
    return { kind: 'sort', fields };
  }
}

export function parseSiQL(query: string): ParsedSiQL {
  const trimmed = query.trim();
  if (!trimmed) throw new Error('siql: query must not be empty');
  if (trimmed.length > MAX_QUERY_BYTES) {
    throw new Error(`siql: query exceeds ${MAX_QUERY_BYTES} byte limit`);
  }
  const tokens = lexSiQL(trimmed);
  return new SiQLParser(tokens).parseQuery();
}

export function compileWhereFilter(exprStr: string): (row: Record<string, unknown>) => boolean {
  const trimmed = exprStr.trim();
  if (!trimmed) return () => true;
  if (trimmed.length > MAX_QUERY_BYTES) {
    throw new Error(`siql: filter expression exceeds ${MAX_QUERY_BYTES} byte limit`);
  }
  const tokens = lexSiQL(trimmed);
  const parser = new SiQLParser(tokens);
  const expr = parser.parseOr();
  if (parser.peek().kind !== 'eof') {
    throw new Error(`siql: unexpected token "${parser.peek().val}" in filter expression`);
  }
  return (row) => evalExpr(expr, row);
}

// --- Evaluator ---

function getField(row: Record<string, unknown>, field: string): unknown {
  if (field in row) return row[field];
  if (field === 'ts' && 'timestamp' in row) return row.timestamp;
  if (field.startsWith('attrs.')) {
    const sub = field.slice('attrs.'.length);
    const attrs = row.attrs as Record<string, unknown> | undefined;
    if (attrs && typeof attrs === 'object' && sub in attrs) return attrs[sub];
  }
  const attrs = row.attrs as Record<string, unknown> | undefined;
  if (attrs && typeof attrs === 'object' && field in attrs) return attrs[field];
  return undefined;
}

function evalSearchExpr(expr: SearchExpr, serializedLower: string): boolean {
  if (expr.type === 'logic') {
    return expr.op === 'and'
      ? evalSearchExpr(expr.left, serializedLower) && evalSearchExpr(expr.right, serializedLower)
      : evalSearchExpr(expr.left, serializedLower) || evalSearchExpr(expr.right, serializedLower);
  }
  if (expr.type === 'not') return !evalSearchExpr(expr.expr, serializedLower);
  return serializedLower.includes(expr.term.toLowerCase());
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
    const matched = expr.values.some(
      (v) => v === actual || asStr(v).toLowerCase() === actualStr
    );
    return expr.negate ? !matched : matched;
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
      return expr.regex ? expr.regex.test(asStr(actual)) : false;
    default:
      return false;
  }
}

function quantile(nums: number[], p: number): number {
  if (nums.length === 0) return 0;
  const sorted = [...nums].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 1000) / 1000;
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
      const tc = timeClause('last_seen_ts');
      const raw = sql.exec(
        `SELECT id, scanner, category, rule_id, title, severity, status, cve, cwe, package,
                file_path, start_line, endpoint_url, resource_id, repo, branch, service, environment, occurrences,
                first_seen_ts, last_seen_ts, attrs
         FROM scan_findings WHERE tenant_id = ?${tc.clause} ORDER BY last_seen_ts DESC LIMIT 5000`,
        tenantId,
        ...tc.params
      );
      const exposureIndex = buildRuntimeExposureIndex(sql, tenantId);
      return {
        defaultCols: ['severity', 'status', 'scanner', 'category', 'rule_id', 'title', 'service', 'repo', 'file_path'],
        rows: raw.map((r) => {
          const service = asStr(r.service);
          const repo = asStr(r.repo);
          const endpoint_url = asStr(r.endpoint_url);
          const resource_id = asStr(r.resource_id);
          const resolved = resolveFindingRuntimeTarget({ service, repo, endpoint_url, resource_id }, exposureIndex);
          return {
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
            endpoint_url,
            resource_id,
            repo,
            branch: asStr(r.branch),
            service,
            environment: asStr(r.environment),
            occurrences: asNum(r.occurrences),
            runtime_exposed: Boolean(resolved),
            runtime_signal_count: resolved ? exposureIndex.signalsByService.get(resolved) ?? 0 : 0,
            first_seen_ts: asNum(r.first_seen_ts),
            last_seen_ts: asNum(r.last_seen_ts),
            timestamp: asNum(r.last_seen_ts),
            attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
          };
        }),
      };
    }

    case 'stories': {
      const tc = timeClause('last_seen_ts');
      const raw = sql.exec(
        `SELECT id, title, severity, status, primary_actor, affected_services, signal_count,
                first_seen_ts, last_seen_ts, case_id
         FROM attack_stories WHERE tenant_id = ?${tc.clause} ORDER BY last_seen_ts DESC LIMIT 1000`,
        tenantId,
        ...tc.params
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
  let columns = [...defaultCols];
  const rowsScanned = initialRows.length;
  let hasExplicitLimit = false;

  for (const stage of ast.stages) {
    if (stage.kind === 'where') {
      rows = rows.filter((r) => evalExpr(stage.expr, r));
    } else if (stage.kind === 'search') {
      rows = rows.filter((r) => evalSearchExpr(stage.expr, JSON.stringify(r).toLowerCase()));
    } else if (stage.kind === 'parse') {
      for (const f of stage.fields) {
        if (!columns.includes(f)) columns.push(f);
      }
      rows = rows.map((r) => {
        const src = asStr(getField(r, stage.field)).slice(0, 16384);
        const m = stage.regex.exec(src);
        if (!m) return r;
        const next = { ...r };
        for (let idx = 0; idx < stage.fields.length; idx++) {
          next[stage.fields[idx]] = m[idx + 1] ?? '';
        }
        return next;
      });
    } else if (stage.kind === 'json') {
      rows = rows.map((r) => {
        const raw = asStr(getField(r, stage.field)).trim();
        if (!raw.startsWith('{')) return r;
        try {
          const parsed = JSON.parse(raw) as unknown;
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return r;
          const next = { ...r };
          for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
            if (!(k in next)) next[k] = v;
            if (!columns.includes(k)) columns.push(k);
          }
          return next;
        } catch {
          return r;
        }
      });
    } else if (stage.kind === 'stats') {
      const groups = new Map<
        string,
        { keyObj: Record<string, unknown>; items: Record<string, unknown>[] }
      >();
      for (const r of rows) {
        const keyVals: Record<string, unknown> = {};
        const keyParts: string[] = [];
        for (const b of stage.by) {
          let val: unknown;
          if (b.isBin && b.binDurNs) {
            const rawTs = asNum(getField(r, b.field), 0);
            val = Math.floor(rawTs / b.binDurNs) * b.binDurNs;
          } else {
            val = getField(r, b.field) ?? '';
          }
          keyVals[b.colName] = val;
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

      const binSpec = stage.by.find((b) => b.isBin && b.binDurNs);
      const rateDivSec = binSpec?.binDurNs
        ? Math.max(1, binSpec.binDurNs / 1e9)
        : req.start_ns && req.end_ns && req.end_ns > req.start_ns
          ? Math.max(1, (req.end_ns - req.start_ns) / 1e9)
          : 60;

      const aggRows: Array<Record<string, unknown>> = [];
      for (const grp of groups.values()) {
        const out: Record<string, unknown> = { ...grp.keyObj };
        for (const agg of stage.aggs) {
          if (agg.fn === 'count') {
            out[agg.alias] = grp.items.length;
          } else if (agg.fn === 'rate') {
            out[agg.alias] = Math.round((grp.items.length / rateDivSec) * 1000) / 1000;
          } else if (agg.fn === 'dc') {
            const uniq = new Set<string>();
            for (const it of grp.items) {
              const v = agg.field ? getField(it, agg.field) : undefined;
              if (v !== undefined && v !== null && v !== '') uniq.add(asStr(v));
            }
            out[agg.alias] = uniq.size;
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
            } else if (agg.fn === 'p50') {
              out[agg.alias] = quantile(nums, 50);
            } else if (agg.fn === 'p95') {
              out[agg.alias] = quantile(nums, 95);
            } else if (agg.fn === 'p99') {
              out[agg.alias] = quantile(nums, 99);
            }
          }
        }
        aggRows.push(out);
      }
      rows = aggRows;
      columns = [...stage.by.map((b) => b.colName), ...stage.aggs.map((a) => a.alias)];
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
      hasExplicitLimit = true;
      rows = rows.slice(0, Math.min(stage.count, 5000));
    } else if (stage.kind === 'fields') {
      columns = stage.cols;
      rows = rows.map((r) => {
        const projected: Record<string, unknown> = {};
        for (const c of stage.cols) projected[c] = getField(r, c);
        return projected;
      });
    }
  }

  const maxLimit =
    req.limit && req.limit > 0
      ? Math.min(req.limit, 5000)
      : hasExplicitLimit
        ? 5000
        : 500;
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
