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
