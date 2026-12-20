import { parseArgs, USAGE } from './args.ts';
import { formatJsonReport } from './reporters/json.ts';
import { formatTerminalReport } from './reporters/terminal.ts';
import { scanProject } from './scanner.ts';
import { meetsThreshold } from './types.ts';
import { VERSION } from './version.ts';

export interface RunIo {
  stdout(text: string): void;
  stderr(text: string): void;
  isTTY: boolean;
  env: Record<string, string | undefined>;
}

export function runCli(argv: readonly string[], io: RunIo): number {
  const parsed = parseArgs(argv);
  if (!parsed.ok) {
    io.stderr(`error: ${parsed.error}\n\n${USAGE}`);
    return 2;
  }

  const options = parsed.options;
  if (options.command === 'help') {
    io.stdout(USAGE);
    return 0;
  }
  if (options.command === 'version') {
    io.stdout(`${VERSION}\n`);
    return 0;
  }

  let result;
  try {
    result = scanProject({
      projectDir: options.dir,
      ...(options.home !== undefined ? { homeDir: options.home } : {}),
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    io.stderr(`error: ${message}\n`);
    return 2;
  }

  const failOn = options.failOn;
  const failed =
    failOn !== null && result.findings.some((finding) => meetsThreshold(finding.severity, failOn));
  const passed = !failed;

  if (options.json) {
    io.stdout(formatJsonReport(result, { failOn, passed }));
  } else {
    const color = !options.noColor && io.env['NO_COLOR'] === undefined && io.isTTY;
    io.stdout(formatTerminalReport(result, { color, failOn, passed }));
  }

  return failed ? 1 : 0;
}
