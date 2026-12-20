import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createFixture } from './helpers.ts';
import { fakeAnthropicKey, fakeGithubPat, fakeMcpCredential } from './helpers.ts';

const CLI_PATH = fileURLToPath(new URL('../src/cli.ts', import.meta.url));

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(args: string[]): CliRun {
  const result = spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1' },
  });
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
  };
}

function cleanProjectFiles(): Record<string, string> {
  return {
    'README.md': '# Clean demo project\n',
    'CLAUDE.md': 'Prefer small commits and run the test suite before pushing.\n',
    'AGENTS.md': 'Answer in Korean. Use TypeScript strict mode.\n',
    '.gitignore': '.env*\n!.env.example\n',
    '.env.example': 'APP_MODE=development\nAPI_URL=https://api.example.com\n',
    '.claude/settings.json': JSON.stringify(
      {
        permissions: {
          defaultMode: 'default',
          allow: ['Read', 'Edit', 'Bash(npm test)', 'Bash(git status)'],
        },
      },
      null,
      2,
    ),
    '.mcp.json': JSON.stringify(
      {
        mcpServers: {
          github: {
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-github@1.2.3'],
            env: { GITHUB_TOKEN: '${GITHUB_TOKEN}' },
          },
        },
      },
      null,
      2,
    ),
    'vite.config.ts': "export default { server: { host: 'localhost' } };\n",
    'src/index.ts': "export const hello = (name: string): string => `hello ${name}`;\n",
  };
}

test('--version prints the version and exits 0', () => {
  const run = runCli(['--version']);
  assert.equal(run.status, 0);
  assert.equal(run.stdout.trim(), '0.1.0');
});

test('--help prints usage and exits 0', () => {
  const run = runCli(['--help']);
  assert.equal(run.status, 0);
  assert.match(run.stdout, /Usage:/);
  assert.match(run.stdout, /agent-sec-check scan \[dir\]/);
  assert.match(run.stdout, /--fail-on/);
});

test('clean project reports no issues and produces valid clean JSON', () => {
  const fixture = createFixture(cleanProjectFiles());
  try {
    const text = runCli(['scan', fixture.dir, '--no-home', '--no-color']);
    assert.equal(text.status, 0);
    assert.match(text.stdout, /No issues found\./);
    assert.equal(text.stdout.includes('\x1b['), false, '--no-color output must not contain ANSI codes');

    const json = runCli(['scan', fixture.dir, '--no-home', '--json', '--fail-on', 'high']);
    assert.equal(json.status, 0);
    const payload = JSON.parse(json.stdout) as {
      tool: string;
      summary: { total: number };
      findings: unknown[];
      threshold: string;
      passed: boolean;
    };
    assert.equal(payload.tool, 'agent-sec-check');
    assert.equal(payload.summary.total, 0);
    assert.deepEqual(payload.findings, []);
    assert.equal(payload.threshold, 'high');
    assert.equal(payload.passed, true);
  } finally {
    fixture.cleanup();
  }
});

test('scans home configs via --home and skips them with --no-home', () => {
  const fixture = createFixture(cleanProjectFiles(), {
    '.claude/settings.json': JSON.stringify(
      { permissions: { defaultMode: 'bypassPermissions' } },
      null,
      2,
    ),
  });
  try {
    const withHome = runCli(['scan', fixture.dir, '--home', fixture.home, '--json']);
    assert.equal(withHome.status, 0); // no --fail-on => exit 0 even with findings
    const payload = JSON.parse(withHome.stdout) as {
      home: string;
      findings: Array<{ ruleId: string; file: string; severity: string }>;
    };
    assert.equal(payload.home, fixture.home);
    assert.ok(payload.findings.some((f) => f.ruleId === 'AGENT-001' && f.file === '~/.claude/settings.json'));

    const noHome = runCli(['scan', fixture.dir, '--no-home', '--json']);
    assert.equal(noHome.status, 0);
    const noHomePayload = JSON.parse(noHome.stdout) as { home: string | null; findings: unknown[] };
    assert.equal(noHomePayload.home, null);
    assert.equal(noHomePayload.findings.length, 0);
  } finally {
    fixture.cleanup();
  }
});

test('--fail-on exits 1 at or above the threshold and 0 below it', () => {
  const fixture = createFixture({
    'src/leak.ts': `const key = "${fakeAnthropicKey()}";\n`,
    '.mcp.json': JSON.stringify(
      {
        mcpServers: {
          unpinned: { command: 'npx', args: ['-y', 'unpinned-mcp-server'] },
        },
      },
      null,
      2,
    ),
  });
  try {
    // Findings: SEC-001 (critical) + AGENT-007 (medium)
    const noThreshold = runCli(['scan', fixture.dir, '--no-home', '--no-color']);
    assert.equal(noThreshold.status, 0);
    assert.match(noThreshold.stdout, /CRITICAL/);
    assert.match(noThreshold.stdout, /AGENT-001|SEC-001/);

    assert.equal(runCli(['scan', fixture.dir, '--no-home', '--fail-on', 'critical']).status, 1);
    assert.equal(runCli(['scan', fixture.dir, '--no-home', '--fail-on', 'high']).status, 1);
    assert.equal(runCli(['scan', fixture.dir, '--no-home', '--fail-on', 'medium']).status, 1);
    assert.equal(runCli(['scan', fixture.dir, '--no-home', '--fail-on', 'low']).status, 1);
  } finally {
    fixture.cleanup();
  }

  // Medium-only fixture: --fail-on high must pass, --fail-on medium must fail
  const mediumFixture = createFixture({
    '.mcp.json': JSON.stringify(
      {
        mcpServers: {
          unpinned: { command: 'npx', args: ['-y', 'unpinned-mcp-server'] },
        },
      },
      null,
      2,
    ),
  });
  try {
    const high = runCli(['scan', mediumFixture.dir, '--no-home', '--fail-on', 'high', '--json']);
    assert.equal(high.status, 0);
    const highPayload = JSON.parse(high.stdout) as { passed: boolean; summary: { medium: number } };
    assert.equal(highPayload.passed, true);
    assert.equal(highPayload.summary.medium, 1);

    const medium = runCli(['scan', mediumFixture.dir, '--no-home', '--fail-on', 'medium', '--json']);
    assert.equal(medium.status, 1);
    const mediumPayload = JSON.parse(medium.stdout) as { passed: boolean };
    assert.equal(mediumPayload.passed, false);
  } finally {
    mediumFixture.cleanup();
  }
});

test('JSON and terminal output never contain raw secrets', () => {
  const anthropic = fakeAnthropicKey();
  const github = fakeGithubPat();
  const mcpCred = fakeMcpCredential();
  const fixture = createFixture({
    'src/config.ts': `export const a = "${anthropic}";\nexport const g = "${github}";\n`,
    '.mcp.json': JSON.stringify(
      {
        mcpServers: {
          svc: {
            command: 'npx',
            args: ['-y', 'pinned-server@1.0.0'],
            env: { CUSTOM_API_TOKEN: mcpCred },
          },
        },
      },
      null,
      2,
    ),
  });
  try {
    const json = runCli(['scan', fixture.dir, '--no-home', '--json', '--fail-on', 'critical']);
    assert.equal(json.status, 1);
    for (const raw of [anthropic, github, mcpCred]) {
      assert.equal(json.stdout.includes(raw), false, 'raw secret leaked in JSON output');
    }
    const payload = JSON.parse(json.stdout) as {
      findings: Array<{ ruleId: string; match?: string }>;
    };
    const anthropicFinding = payload.findings.find((f) => f.ruleId === 'SEC-001');
    assert.equal(anthropicFinding?.match, `sk-ant-***...${anthropic.slice(-4)}`);

    const text = runCli(['scan', fixture.dir, '--no-home', '--no-color', '--fail-on', 'critical']);
    assert.equal(text.status, 1);
    for (const raw of [anthropic, github, mcpCred]) {
      assert.equal(text.stdout.includes(raw), false, 'raw secret leaked in terminal output');
    }
    assert.match(text.stdout, /match: sk-ant-\*\*\*\.\.\./);
    assert.match(text.stdout, /FAIL \(threshold: critical\)/);
  } finally {
    fixture.cleanup();
  }
});

test('invalid usage and missing directories exit 2 with a helpful error', () => {
  const unknownOption = runCli(['scan', '--bogus']);
  assert.equal(unknownOption.status, 2);
  assert.match(unknownOption.stderr, /Unknown option: --bogus/);

  const badSeverity = runCli(['scan', '--fail-on', 'severe']);
  assert.equal(badSeverity.status, 2);
  assert.match(badSeverity.stderr, /Invalid --fail-on/);

  const badCommand = runCli(['scna']);
  assert.equal(badCommand.status, 2);
  assert.match(badCommand.stderr, /Unknown command: scna/);

  const missingDir = runCli(['scan', '/definitely/not/a/real/directory-xyz', '--no-home']);
  assert.equal(missingDir.status, 2);
  assert.match(missingDir.stderr, /Project directory not found/);
});
