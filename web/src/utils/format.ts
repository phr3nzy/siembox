export function formatNsTimestamp(ns: number | undefined | null): string {
  if (!ns || Number.isNaN(ns)) return '—';
  const ms = ns > 1e15 ? Math.floor(ns / 1_000_000) : ns > 1e12 ? ns : ns * 1000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return String(ns);
  return d.toISOString().replace('T', ' ').replace('Z', ' UTC');
}

export function formatShortTime(ns: number | undefined | null): string {
  if (!ns || Number.isNaN(ns)) return '—';
  const ms = ns > 1e15 ? Math.floor(ns / 1_000_000) : ns > 1e12 ? ns : ns * 1000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toISOString().slice(11, 23);
}

export function formatBytes(bytes: number | undefined | null): string {
  if (bytes === undefined || bytes === null || Number.isNaN(bytes)) return '0 B';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(Math.abs(bytes)) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function formatNumber(n: number | undefined | null, decimals = 1): string {
  if (n === undefined || n === null || Number.isNaN(n)) return '0';
  return new Intl.NumberFormat('en-US', {
    minimumFractionDigits: Number.isInteger(n) ? 0 : decimals,
    maximumFractionDigits: decimals,
  }).format(n);
}

export function formatDurationMs(ms: number | undefined | null): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) return '0 ms';
  if (ms < 1) return `${(ms * 1000).toFixed(0)} µs`;
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${ms.toFixed(1)} ms`;
}

export function formatDurationNs(ns: number | undefined | null): string {
  if (!ns || Number.isNaN(ns)) return '0 ms';
  return formatDurationMs(ns / 1_000_000);
}

export function escapeSiqlString(raw: string): string {
  return raw.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

/**
 * Inserts `| where field == "value"` cleanly before trailing `sort` / `limit` stages
 * so SiQL queries remain syntactically idiomatic and runnable immediately.
 */
export function appendSiqlFilter(
  currentQuery: string,
  field: string,
  value: string,
  negate = false
): string {
  const op = negate ? '!=' : '==';
  const clause = `where ${field} ${op} "${escapeSiqlString(value)}"`;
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

export function severityRank(sev: string | undefined): 'critical' | 'high' | 'medium' | 'low' | 'ok' {
  const norm = (sev ?? '').toLowerCase();
  if (norm === 'critical' || norm === 'fatal' || norm === 'error') return 'critical';
  if (norm === 'high' || norm === 'warn' || norm === 'warning') return 'high';
  if (norm === 'medium') return 'medium';
  if (norm === 'ok' || norm === 'healthy' || norm === 'resolved') return 'ok';
  return 'low';
}
