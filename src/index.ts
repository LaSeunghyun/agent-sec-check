export { VERSION, TOOL_NAME } from './version.ts';
export { scanProject } from './scanner.ts';
export { parseArgs, USAGE } from './args.ts';
export type { CliOptions, ParseResult } from './args.ts';
export { formatTerminalReport } from './reporters/terminal.ts';
export { formatJsonReport } from './reporters/json.ts';
export { RULES, RULE_LIST_FROZEN, getRule } from './rules/catalog.ts';
export { maskSecret } from './utils/mask.ts';
export type {
  Category,
  Finding,
  RuleDefinition,
  ScanOptions,
  ScanResult,
  ScanSummary,
  Severity,
} from './types.ts';
export { SEVERITIES, SEVERITY_RANK, isSeverity, meetsThreshold, summarize } from './types.ts';
