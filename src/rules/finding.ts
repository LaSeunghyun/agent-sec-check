import type { Finding, Severity } from '../types.ts';
import { getRule } from './catalog.ts';

export interface FindingDetail {
  file: string;
  line: number;
  match?: string;
  message?: string;
  severity?: Severity;
}

export function createFinding(ruleId: string, detail: FindingDetail): Finding {
  const rule = getRule(ruleId);
  const finding: Finding = {
    ruleId,
    title: rule.title,
    severity: detail.severity ?? rule.severity,
    category: rule.category,
    file: detail.file,
    line: detail.line > 0 ? detail.line : 1,
    message: detail.message ?? rule.description,
    remediation: rule.remediation,
  };
  if (detail.match !== undefined) {
    finding.match = detail.match;
  }
  return finding;
}
