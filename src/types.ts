export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type Category = 'agent-config' | 'secrets' | 'env-files' | 'dev-server';

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: Category;
  /** Project-relative path (posix separators) or `~/...` for home config files. */
  file: string;
  line: number;
  /** Masked evidence only — never the raw secret. */
  match?: string;
  message: string;
  remediation: string;
}

export interface RuleDefinition {
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  description: string;
  remediation: string;
}

export interface ScanOptions {
  projectDir: string;
  /**
   * Directory treated as the user's home when looking for user-level agent
   * configs (`~/.claude`, `~/.codex`, ...). `null` skips home scanning.
   * Defaults to `os.homedir()`.
   */
  homeDir?: string | null;
}

export interface ScanSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ScanResult {
  tool: 'agent-sec-check';
  version: string;
  project: string;
  home: string | null;
  scannedAt: string;
  summary: ScanSummary;
  findings: Finding[];
}

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low'] as const;

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

export function meetsThreshold(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

export function summarize(findings: readonly Finding[]): ScanSummary {
  const summary: ScanSummary = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) {
    summary[finding.severity] += 1;
  }
  return summary;
}
