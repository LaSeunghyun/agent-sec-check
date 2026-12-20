import { createFinding } from '../rules/finding.ts';
import type { Finding } from '../types.ts';
import { maskPrivateKeyHeader, maskSecret } from '../utils/mask.ts';
import { shannonEntropy } from '../utils/text.ts';

interface ProviderPattern {
  ruleId: string;
  source: string;
  flags: string;
  /** Optional resolver that may override the rule id (e.g. Supabase service_role JWT). */
  resolveRuleId?: (raw: string) => string;
}

/**
 * Provider-specific credential patterns. Order matters only for overlap
 * resolution: earlier entries win over later ones.
 */
const PROVIDER_PATTERNS: readonly ProviderPattern[] = [
  {
    ruleId: 'SEC-001',
    source: '(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}',
    flags: 'g',
  },
  {
    ruleId: 'SEC-002',
    source: '(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}',
    flags: 'g',
  },
  {
    ruleId: 'SEC-003',
    source: '\\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\\b',
    flags: 'g',
  },
  {
    ruleId: 'SEC-004',
    source: '\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b',
    flags: 'g',
  },
  {
    ruleId: 'SEC-005',
    source: '\\bAIza[0-9A-Za-z_-]{35}\\b',
    flags: 'g',
  },
  {
    ruleId: 'SEC-006',
    source: '\\bxox[baprs]-[0-9A-Za-z-]{10,}\\b',
    flags: 'g',
  },
  {
    ruleId: 'SEC-007',
    source: '\\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\\b',
    flags: 'g',
  },
  {
    ruleId: 'SEC-008',
    source: '-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----',
    flags: 'g',
  },
  {
    ruleId: 'SEC-009',
    source: '\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b',
    flags: 'g',
    resolveRuleId: (raw) => (jwtRole(raw) === 'service_role' ? 'SEC-010' : 'SEC-009'),
  },
];

const GENERIC_PATTERN_SOURCE =
  '(?:^|[^A-Za-z0-9_])(?:["\'`]?)([A-Za-z0-9_.-]*(?:api[_-]?key|apikey|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|token|secret))(?:["\'`]?)\\s*[:=]\\s*(?:["\'`])?(?:Bearer\\s+)?([A-Za-z0-9_\\-./+=]{16,})(?:["\'`])?';

interface Candidate {
  start: number;
  end: number;
  ruleId: string;
  raw: string;
  order: number;
}

function jwtRole(token: string): string | undefined {
  const parts = token.split('.');
  const payloadPart = parts[1];
  if (parts.length !== 3 || !payloadPart) return undefined;
  try {
    const json = Buffer.from(payloadPart, 'base64url').toString('utf8');
    const payload: unknown = JSON.parse(json);
    if (typeof payload === 'object' && payload !== null && 'role' in payload) {
      const role = (payload as { role?: unknown }).role;
      return typeof role === 'string' ? role : undefined;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function isLikelySecretValue(value: string): boolean {
  const v = value.trim();
  if (v.length < 16) return false;
  const lower = v.toLowerCase();
  if (
    /^(?:\$\{|\$[A-Za-z_]|<|\{\{|%\(|your[_-]|my[_-]|example|sample|dummy|fake|placeholder|changeme|change_me|todo|none|null|true|false|undefined|redacted|test[_-]?)/.test(
      lower,
    )
  ) {
    return false;
  }
  if (/^x+$/.test(lower) || /^\*+$/.test(v) || /^\.+$/.test(v)) return false;
  if (/^https?:\/\//i.test(v) || /^data:/i.test(v)) return false;
  if (/^(?:\.{0,2}\/)/.test(v)) return false;
  if (!/[A-Za-z]/.test(v) || !/\d/.test(v)) return false;
  if (shannonEntropy(v) < 3.5) return false;
  return true;
}

function spansOverlap(aStart: number, aEnd: number, bStart: number, bEnd: number): boolean {
  return aStart < bEnd && bStart < aEnd;
}

function scanLine(line: string, file: string, lineNo: number, findings: Finding[]): void {
  const candidates: Candidate[] = [];
  let order = 0;

  for (const pattern of PROVIDER_PATTERNS) {
    const regex = new RegExp(pattern.source, pattern.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(line)) !== null) {
      const raw = match[0];
      if (raw.length === 0) {
        regex.lastIndex += 1;
        continue;
      }
      const ruleId = pattern.resolveRuleId ? pattern.resolveRuleId(raw) : pattern.ruleId;
      candidates.push({ start: match.index, end: match.index + raw.length, ruleId, raw, order });
      order += 1;
    }
  }

  const providerCandidates = [...candidates];

  const genericRegex = new RegExp(GENERIC_PATTERN_SOURCE, 'gi');
  let genericMatch: RegExpExecArray | null;
  while ((genericMatch = genericRegex.exec(line)) !== null) {
    const value = genericMatch[2];
    if (!value) continue;
    const valueOffset = genericMatch[0].lastIndexOf(value);
    const valueStart = genericMatch.index + Math.max(0, valueOffset);
    const valueEnd = valueStart + value.length;
    if (!isLikelySecretValue(value)) continue;
    const overlaps = providerCandidates.some((c) => spansOverlap(valueStart, valueEnd, c.start, c.end));
    if (overlaps) continue;
    candidates.push({ start: valueStart, end: valueEnd, ruleId: 'SEC-011', raw: value, order });
    order += 1;
  }

  candidates.sort((a, b) => a.start - b.start || a.order - b.order);

  for (const candidate of candidates) {
    const masked =
      candidate.ruleId === 'SEC-008' ? maskPrivateKeyHeader() : maskSecret(candidate.raw);
    let message: string | undefined;
    if (candidate.ruleId === 'SEC-010') {
      message = 'JWT payload declares role=service_role (Supabase admin key). It bypasses row-level security.';
    }
    findings.push(
      createFinding(candidate.ruleId, {
        file,
        line: lineNo,
        match: masked,
        ...(message !== undefined ? { message } : {}),
      }),
    );
  }
}

/**
 * Scan a text blob for provider-specific and generic secret patterns.
 * Every finding stores only a masked `match` — the raw value is discarded.
 */
export function scanTextForSecrets(text: string, file: string, findings: Finding[]): void {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line || line.length < 12) continue;
    scanLine(line, file, i + 1, findings);
  }
}
