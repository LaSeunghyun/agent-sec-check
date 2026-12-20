/**
 * Secret masking helpers. Every match surfaced in terminal or JSON output must
 * go through one of these functions — the raw value never leaves the scanner.
 */

const KNOWN_PREFIXES = [
  'github_pat_',
  'sk-ant-',
  'sk-proj-',
  'sk-svcacct-',
  'sk-admin-',
  'sk_live_',
  'rk_live_',
  'xoxb-',
  'xoxp-',
  'xoxa-',
  'xoxr-',
  'xoxs-',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'AKIA',
  'ASIA',
  'AIza',
  'sk-',
  'eyJ',
].sort((a, b) => b.length - a.length);

/**
 * Mask a secret so that only a short provider prefix and the last 4 characters
 * remain, e.g. `sk-ant-***...ab12`.
 */
export function maskSecret(raw: string): string {
  const value = raw.trim();
  if (value.length === 0) return '';
  if (value.length <= 8) return '***';
  const prefix = KNOWN_PREFIXES.find((candidate) => value.startsWith(candidate));
  const head = prefix ?? value.slice(0, 2);
  const tail = value.slice(-4);
  return `${head}***...${tail}`;
}

export function maskPrivateKeyHeader(): string {
  return '-----BEGIN ***PRIVATE KEY-----';
}
