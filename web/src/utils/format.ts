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

/**
 * Formats integer counts into compact, layout-safe signifiers (e.g. `1449` -> `"1.4k"`,
 * `1298570` -> `"1.29m"`, `2450000000` -> `"2.45b"`) using floor truncation so counts
 * never round prematurely across tier boundaries (`999` stays `"999"`, `999_999` stays `"999k"`).
 */
export function formatCompactCount(n: number | undefined | null): string {
  if (n === undefined || n === null || Number.isNaN(n)) return '0';
  const sign = n < 0 ? '-' : '';
  const abs = Math.abs(Math.trunc(n));
  if (abs < 1_000) return `${sign}${abs}`;

  const formatScaled = (scaled: number, maxDecimals: number, suffix: string): string => {
    if (maxDecimals === 0) {
      return `${sign}${Math.floor(scaled + 1e-9)}${suffix}`;
    }
    const factor = Math.pow(10, maxDecimals);
    const truncated = Math.floor(scaled * factor + 1e-9) / factor;
    const text = truncated
      .toFixed(maxDecimals)
      .replace(/\.0+$|(\.\d*[1-9])0+$/, '$1');
    return `${sign}${text}${suffix}`;
  };

  if (abs < 1_000_000) {
    return formatScaled(abs / 1_000, abs < 100_000 ? 1 : 0, 'k');
  }
  if (abs < 1_000_000_000) {
    const decimals = abs < 10_000_000 ? 2 : abs < 100_000_000 ? 1 : 0;
    return formatScaled(abs / 1_000_000, decimals, 'm');
  }
  const decimals = abs < 10_000_000_000 ? 2 : abs < 100_000_000_000 ? 1 : 0;
  return formatScaled(abs / 1_000_000_000, decimals, 'b');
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

export function formatRelativeAge(ns: number | undefined | null, nowMs = Date.now()): string {
  if (!ns || Number.isNaN(ns) || ns <= 0) return '—';
  const eventMs = ns > 1e15 ? Math.floor(ns / 1_000_000) : ns > 1e12 ? ns : ns * 1000;
  if (!Number.isFinite(eventMs) || eventMs <= 0) return '—';
  const diffSec = Math.max(0, Math.floor((nowMs - eventMs) / 1_000));
  if (diffSec < 5) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  const diffDays = Math.floor(diffHr / 24);
  return `${diffDays}d ago`;
}

export interface CompressionDisplay {
  ratioText: string;
  savedPctText: string | null;
  savedBytes: number;
  isCompressing: boolean;
}

/**
 * Computes human-scannable Zstd Parquet compression metrics (e.g. `7.6x`, `87% saved`)
 * without dividing by zero, reporting negative savings on tiny 1-row L0 headers,
 * or rounding 99.97% prematurely to `"100% saved"` when storedBytes > 0.
 */
export function formatCompressionRatio(
  rawBytes: number | undefined | null,
  storedBytes: number | undefined | null
): CompressionDisplay | null {
  if (
    rawBytes === undefined ||
    rawBytes === null ||
    storedBytes === undefined ||
    storedBytes === null ||
    !Number.isFinite(rawBytes) ||
    !Number.isFinite(storedBytes) ||
    rawBytes <= 0 ||
    storedBytes <= 0
  ) {
    return null;
  }

  const ratio = rawBytes / storedBytes;
  const ratioText =
    ratio >= 100 ? `${Math.floor(ratio)}x` : `${ratio.toFixed(1)}x`;

  if (rawBytes <= storedBytes) {
    return {
      ratioText,
      savedPctText: null,
      savedBytes: 0,
      isCompressing: false,
    };
  }

  const savedBytes = rawBytes - storedBytes;
  const rawPct = (savedBytes / rawBytes) * 100;
  let savedPctText: string;
  if (rawPct >= 99.5) {
    const clamped = Math.min(99.9, Math.floor(rawPct * 10) / 10);
    savedPctText = `${clamped.toFixed(1)}% saved`;
  } else if (rawPct < 0.5) {
    savedPctText = '<1% saved';
  } else {
    savedPctText = `${Math.round(rawPct)}% saved`;
  }

  return {
    ratioText,
    savedPctText,
    savedBytes,
    isCompressing: ratio >= 1.05,
  };
}

/**
 * Strips the redundant `siembox-builtin-` prefix from built-in Sigma rule IDs
 * so compact overview badges show the distinguishing rule number and slug immediately.
 */
export function formatCompactRuleLabel(raw: string): string {
  return raw.replace(/^siembox-builtin-/i, '');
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
