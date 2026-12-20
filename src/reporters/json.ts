import type { ScanResult, Severity } from '../types.ts';

export interface JsonReportOptions {
  failOn: Severity | null;
  passed: boolean;
}

export function formatJsonReport(result: ScanResult, options: JsonReportOptions): string {
  const payload = {
    tool: result.tool,
    version: result.version,
    project: result.project,
    home: result.home,
    scannedAt: result.scannedAt,
    threshold: options.failOn,
    passed: options.passed,
    summary: result.summary,
    findings: result.findings,
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}
