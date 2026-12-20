import type { ScanResult, Severity } from '../types.ts';

const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const GREEN = '\x1b[32m';

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: '\x1b[1;31m',
  high: '\x1b[31m',
  medium: '\x1b[33m',
  low: '\x1b[36m',
};

export interface TerminalReportOptions {
  color: boolean;
  failOn: Severity | null;
  passed: boolean;
}

export function formatTerminalReport(result: ScanResult, options: TerminalReportOptions): string {
  const paint = (text: string, code: string): string => (options.color ? `${code}${text}${RESET}` : text);
  const lines: string[] = [];

  lines.push(`${paint(`agent-sec-check v${result.version}`, BOLD)} — local security scan`);
  lines.push(`  ${paint('project', DIM)}  ${result.project}`);
  lines.push(`  ${paint('home', DIM)}     ${result.home ?? '(skipped)'}`);
  lines.push('');

  if (result.findings.length === 0) {
    lines.push(paint('✔ No issues found.', GREEN));
    lines.push('');
    lines.push('Summary: 0 findings (critical 0, high 0, medium 0, low 0)');
    if (options.failOn) {
      lines.push(paint(`✔ PASS (threshold: ${options.failOn})`, GREEN));
    }
    return `${lines.join('\n')}\n`;
  }

  lines.push(paint(`Findings (${result.findings.length})`, BOLD));
  lines.push('');

  for (const finding of result.findings) {
    const label = finding.severity.toUpperCase().padEnd(8);
    lines.push(
      `  ${paint(label, SEVERITY_COLOR[finding.severity])}  ${paint(finding.ruleId, BOLD)}  ${finding.title}`,
    );
    const locationParts = [`${finding.file}:${finding.line}`];
    if (finding.match !== undefined) locationParts.push(`match: ${finding.match}`);
    lines.push(`    ${paint(locationParts.join('  ·  '), DIM)}`);
    lines.push(`    ${finding.message}`);
    lines.push(`    ${paint(`fix: ${finding.remediation}`, DIM)}`);
    lines.push('');
  }

  const s = result.summary;
  lines.push(
    `${paint('Summary', BOLD)}: ${s.total} finding${s.total === 1 ? '' : 's'} — ` +
      `${paint(`critical ${s.critical}`, SEVERITY_COLOR.critical)}, ` +
      `${paint(`high ${s.high}`, SEVERITY_COLOR.high)}, ` +
      `${paint(`medium ${s.medium}`, SEVERITY_COLOR.medium)}, ` +
      `${paint(`low ${s.low}`, SEVERITY_COLOR.low)}`,
  );

  if (options.failOn) {
    lines.push(
      options.passed
        ? paint(`✔ PASS (threshold: ${options.failOn})`, GREEN)
        : paint(`✖ FAIL (threshold: ${options.failOn})`, SEVERITY_COLOR.high),
    );
  } else {
    lines.push(paint('Tip: add --fail-on high to fail CI when high or critical findings appear.', DIM));
  }

  return `${lines.join('\n')}\n`;
}
