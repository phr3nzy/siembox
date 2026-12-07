import type { SignalType } from '../../types';
import { escapeSiqlString, formatShortTime } from '../../utils/format';

export interface HistogramBin {
  idx: number;
  startTs: number;
  endTs: number;
  total: number;
  errors: number;
  warns: number;
  infos: number;
}

export interface RowMenuPayload {
  row: Record<string, unknown>;
  idx: number;
}

export const DEFAULT_SIQL_QUERY = 'logs | sort by timestamp desc | limit 200';

export const SIQL_PRESETS: Array<{ label: string; signal: SignalType; query: string }> = [
  {
    label: 'Errors only',
    signal: 'logs',
    query: 'logs | where severity == "ERROR" | sort by timestamp desc | limit 200',
  },
  {
    label: 'Slow spans',
    signal: 'spans',
    query: 'spans | where status_code == "ERROR" or duration_ns > 100000000 | limit 200',
  },
  {
    label: 'Metrics',
    signal: 'metrics',
    query: 'metrics | stats avg(value), p95(value) by service, bin(timestamp, 1m)',
  },
  {
    label: 'Signals',
    signal: 'signals',
    query: 'signals | where severity == "critical" or severity == "high" | limit 100',
  },
  {
    label: 'Findings',
    signal: 'findings',
    query: 'findings | where status == "open" | sort by timestamp desc | limit 200',
  },
];

export const TIME_WINDOWS: Array<{ id: string; label: string; durationNs: number }> = [
  { id: '15m', label: 'Last 15m', durationNs: 15 * 60 * 1_000_000_000 },
  { id: '1h', label: 'Last 1h', durationNs: 60 * 60 * 1_000_000_000 },
  { id: '6h', label: 'Last 6h', durationNs: 6 * 60 * 60 * 1_000_000_000 },
  { id: '24h', label: 'Last 24h', durationNs: 24 * 60 * 60 * 1_000_000_000 },
  { id: '7d', label: 'Last 7d', durationNs: 7 * 24 * 60 * 60 * 1_000_000_000 },
  { id: 'all', label: 'All Time', durationNs: 0 },
];

const SHORT_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function isTimestampField(col: string): boolean {
  return /(_ts|^timestamp$|^ingest_ts$|^created_at$|^updated_at$|^first_seen_ts$|^last_seen_ts$)$/i.test(
    col
  );
}

function nsToDate(ns: number): Date {
  const ms = ns > 1e15 ? Math.floor(ns / 1_000_000) : ns > 1e12 ? ns : ns * 1000;
  return new Date(ms);
}

export function crossesUtcDay(minTs: number, maxTs: number): boolean {
  if (!minTs || !maxTs) return false;
  const d1 = nsToDate(minTs);
  const d2 = nsToDate(maxTs);
  if (Number.isNaN(d1.getTime()) || Number.isNaN(d2.getTime())) return false;
  return (
    d1.getUTCFullYear() !== d2.getUTCFullYear() ||
    d1.getUTCMonth() !== d2.getUTCMonth() ||
    d1.getUTCDate() !== d2.getUTCDate()
  );
}

export function formatHistogramTick(ns: number, includeDate: boolean): string {
  if (!ns || Number.isNaN(ns)) return '—';
  if (!includeDate) return formatShortTime(ns);
  const d = nsToDate(ns);
  if (Number.isNaN(d.getTime())) return '—';
  const mon = SHORT_MONTHS[d.getUTCMonth()];
  const day = d.getUTCDate();
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  return `${mon} ${day} ${hh}:${mm}`;
}

export function getExplorerColumnWidth(col: string): number {
  switch (col) {
    case 'timestamp':
    case 'ingest_ts':
      return 204;
    case 'severity':
      return 86;
    case 'service':
      return 122;
    case 'host':
      return 116;
    case 'trace_id':
      return 130;
    case 'body':
      return 390;
    default:
      return 140;
  }
}

export function appendSiqlContainsFilter(currentQuery: string, field: string, value: string): string {
  const clause = `where ${field} contains "${escapeSiqlString(value)}"`;
  const parts = currentQuery
    .split('|')
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    return `logs | ${clause} | limit 200`;
  }
  const tailIdx = parts.findIndex(
    (stage, idx) => idx > 0 && /^(sort\b|limit\b|fields\b)/i.test(stage)
  );
  if (tailIdx === -1) {
    parts.push(clause);
  } else {
    parts.splice(tailIdx, 0, clause);
  }
  return parts.join(' | ');
}

export function getStableRowKey(row: Record<string, unknown>, idx: number): string {
  if (row.seq !== undefined && row.seq !== null) {
    return `seq:${String(row.seq)}:${idx}`;
  }
  const trace = typeof row.trace_id === 'string' ? row.trace_id : '';
  const span = typeof row.span_id === 'string' ? row.span_id : '';
  const ts = row.timestamp !== undefined ? String(row.timestamp) : '';
  if (trace || span || ts) {
    return `${ts}:${trace}:${span}:${idx}`;
  }
  return `row:${idx}`;
}

export function compareValues(a: unknown, b: unknown): number {
  if (a === b) return 0;
  if (a === undefined || a === null || a === '') return 1;
  if (b === undefined || b === null || b === '') return -1;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  const numA = Number(a);
  const numB = Number(b);
  if (
    typeof a !== 'boolean' &&
    typeof b !== 'boolean' &&
    Number.isFinite(numA) &&
    Number.isFinite(numB) &&
    String(a).trim() !== '' &&
    String(b).trim() !== ''
  ) {
    return numA - numB;
  }
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function formatCellSummary(val: unknown): string {
  if (val === null || val === undefined || val === '') return '—';
  if (Array.isArray(val)) {
    if (val.length === 0) return '[]';
    const preview = val.slice(0, 2).map((item) => (typeof item === 'object' ? '…' : String(item))).join(', ');
    return val.length > 2 ? `[${preview}, +${val.length - 2}]` : `[${preview}]`;
  }
  if (isPlainObject(val)) {
    const entries = Object.entries(val).filter(([, v]) => v !== undefined && v !== null && v !== '');
    if (entries.length === 0) return '{}';
    const preview = entries
      .slice(0, 2)
      .map(([k, v]) => `${k}=${typeof v === 'object' ? '…' : String(v)}`)
      .join(', ');
    return entries.length > 2 ? `${preview} (+${entries.length - 2})` : preview;
  }
  return String(val);
}

export function summarizeRecord(rec: Record<string, unknown>): string {
  const preferred = [
    rec.body,
    rec.title,
    rec.message,
    rec.operation,
    rec.http_path,
    rec.rule_id,
    rec.cve,
  ].find((v) => typeof v === 'string' && v.trim() !== '');
  if (typeof preferred === 'string') return preferred;
  const parts: string[] = [];
  for (const [k, v] of Object.entries(rec)) {
    if (k === 'attrs' || v === null || v === undefined || v === '' || typeof v === 'object') continue;
    parts.push(`${k}=${String(v)}`);
    if (parts.length >= 4) break;
  }
  return parts.length > 0 ? parts.join(' · ') : 'Event record';
}
