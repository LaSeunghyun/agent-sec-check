import type { Severity } from './types.ts';
import { isSeverity } from './types.ts';

export interface CliOptions {
  command: 'scan' | 'help' | 'version';
  dir: string;
  /** undefined = default home directory, null = --no-home, string = custom path */
  home: string | null | undefined;
  json: boolean;
  failOn: Severity | null;
  noColor: boolean;
}

export type ParseResult = { ok: true; options: CliOptions } | { ok: false; error: string };

export const USAGE = `agent-sec-check — offline security scanner for AI coding agent setups

Usage:
  agent-sec-check scan [dir] [options]
  agent-sec-check --help
  agent-sec-check --version

Options:
  --home <path>       Home directory scanned for ~/.claude, ~/.codex and
                      desktop MCP configs (default: current home)
  --no-home           Skip home-directory agent configs
  --json              Print machine-readable JSON
  --fail-on <level>   Exit 1 when a finding at or above this severity is
                      found: critical | high | medium | low
  --no-color          Disable ANSI colors
  -h, --help          Show this help
  -v, --version       Show version

Exit codes:
  0  scan completed and no finding met the --fail-on threshold
  1  at least one finding met the --fail-on threshold
  2  invalid usage or runtime error

Examples:
  agent-sec-check scan .
  agent-sec-check scan ~/projects/app --home ~ --fail-on high
  agent-sec-check scan . --json | jq '.findings[] | {ruleId, file, line, match}'
`;

export function parseArgs(argv: readonly string[]): ParseResult {
  const options: CliOptions = {
    command: 'help',
    dir: '.',
    home: undefined,
    json: false,
    failOn: null,
    noColor: false,
  };

  if (argv.length === 0) return { ok: true, options };

  for (const arg of argv) {
    if (arg === '--help' || arg === '-h') return { ok: true, options: { ...options, command: 'help' } };
    if (arg === '--version' || arg === '-v') {
      return { ok: true, options: { ...options, command: 'version' } };
    }
  }

  const first = argv[0];
  if (first === 'scan') {
    options.command = 'scan';
  } else if (first === 'help') {
    return { ok: true, options: { ...options, command: 'help' } };
  } else if (first === 'version') {
    return { ok: true, options: { ...options, command: 'version' } };
  } else if (first !== undefined && first.startsWith('-')) {
    return { ok: false, error: `Unknown option: ${first}` };
  } else {
    return {
      ok: false,
      error: `Unknown command: ${first ?? ''}. Did you mean "agent-sec-check scan ${first ?? ''}"?`,
    };
  }

  let positional: string | undefined;

  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) break;

    if (arg === '--json') {
      options.json = true;
      continue;
    }
    if (arg === '--no-color') {
      options.noColor = true;
      continue;
    }
    if (arg === '--color') {
      options.noColor = false;
      continue;
    }
    if (arg === '--no-home') {
      options.home = null;
      continue;
    }
    if (arg === '--home' || arg.startsWith('--home=')) {
      const value = arg === '--home' ? argv[i + 1] : arg.slice('--home='.length);
      if (arg === '--home') i += 1;
      if (value === undefined || value.length === 0 || value.startsWith('-')) {
        return { ok: false, error: 'Option --home requires a directory path.' };
      }
      options.home = value;
      continue;
    }
    if (arg === '--fail-on' || arg.startsWith('--fail-on=')) {
      const value = arg === '--fail-on' ? argv[i + 1] : arg.slice('--fail-on='.length);
      if (arg === '--fail-on') i += 1;
      if (value === undefined || value.length === 0) {
        return { ok: false, error: 'Option --fail-on requires a severity level.' };
      }
      if (!isSeverity(value)) {
        return {
          ok: false,
          error: `Invalid --fail-on value "${value}". Use critical, high, medium, or low.`,
        };
      }
      options.failOn = value;
      continue;
    }
    if (arg === '--') {
      const next = argv[i + 1];
      if (next !== undefined) {
        if (positional !== undefined) {
          return { ok: false, error: `Unexpected argument: ${next}` };
        }
        positional = next;
      }
      break;
    }
    if (arg.startsWith('-')) {
      return { ok: false, error: `Unknown option: ${arg}` };
    }
    if (positional !== undefined) {
      return { ok: false, error: `Unexpected argument: ${arg}` };
    }
    positional = arg;
  }

  if (positional !== undefined) options.dir = positional;
  return { ok: true, options };
}
