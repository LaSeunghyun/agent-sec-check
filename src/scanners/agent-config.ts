import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { createFinding } from '../rules/finding.ts';
import type { Finding } from '../types.ts';
import { maskSecret } from '../utils/mask.ts';
import {
  escapeRegExp,
  findLine,
  findLineAfter,
  isRecord,
  lineNumberAt,
} from '../utils/text.ts';
import { MAX_FILE_SIZE } from './files.ts';
import type { ProjectFile } from './files.ts';
import { scanTextForSecrets } from './secrets.ts';

interface AgentConfigContext {
  projectDir: string;
  homeDir: string | null;
  display: string;
  text: string;
  findings: Finding[];
}

interface ConfigCandidate {
  absPath: string;
  display: string;
  kind: 'claude-settings' | 'mcp-json' | 'vscode-mcp' | 'codex-toml';
  isHome: boolean;
}

interface CredentialEntry {
  key: string;
  value: unknown;
  line: number;
}

interface McpServerDef {
  name: string;
  line: number;
  command?: string;
  args: string[];
  url?: string;
  urlLine?: number;
  env: CredentialEntry[];
  headers: CredentialEntry[];
}

const LOCAL_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  '127.0.0.1',
  '::1',
  '[::1]',
  '0:0:0:0:0:0:0:1',
]);

const PIPE_TO_SHELL =
  /\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python[0-9.]*|node)\b|(?:^|[;&|]\s*)(?:sh|bash|zsh)\s+-c\s+['"][^'"]*\b(?:curl|wget)\b|\beval\s+["']?\$\(\s*(?:curl|wget)\b/i;

const DANGEROUS_ALLOW_PATTERNS: readonly RegExp[] = [
  /\brm\s+-[a-z]*r[a-z]*f\b/i,
  /\brm\s+-[a-z]*f[a-z]*r\b/i,
  /\bsudo\b/i,
  /\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i,
  /\bchmod\s+(?:-R\s+)?777\b/i,
  /\bgit\s+push\b[^&|;]*--force/i,
  /\b(?:mkfs|dd\s+if=)/i,
];

const SKIP_CONFIRMATION_PATTERN =
  /\bnever\s+(?:ask|confirm)\w*|\b(?:do\s+not|don['’]?t|dont)\s+(?:ever\s+)?(?:ask|wait)\b[^.;\n]{0,40}?\b(?:confirm\w*|approv\w*|permission\w*)\b|\bwithout\s+(?:explicit\s+|further\s+|user\s+|prior\s+|additional\s+)?(?:asking|confirmation|approval|permission)\b|\bskip\s+(?:all\s+)?(?:confirmations?|approval)\b|\bbypass\s+(?:all\s+)?(?:permissions?|approval)\b|\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b/gi;

/**
 * A negation placed right before a skip-confirmation phrase ("Never push
 * without asking", "Do not skip approval") means the line is telling the agent
 * to do the safe thing, not to skip a checkpoint.
 */
const NEGATION_BEFORE_PHRASE =
  /\b(?:never|not|don['’]?t|dont|avoid|refuse\s+to|shouldn['’]?t|mustn['’]?t|can['’]?t)\s+(?:[A-Za-z0-9_`'"-]+\s+){0,4}$/i;

function isNegatedGuidance(line: string, phraseStart: number, phrase: string): boolean {
  if (/^(?:never|do\s+not|don['’]?t|dont)\b/i.test(phrase)) return false;
  const before = line.slice(Math.max(0, phraseStart - 48), phraseStart);
  return NEGATION_BEFORE_PHRASE.test(before);
}

const INSTRUCTION_FILE_NAMES = new Set([
  'CLAUDE.md',
  'AGENTS.md',
  'GEMINI.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
]);

const INSTRUCTION_FILE_PATHS: readonly RegExp[] = [
  /^\.github\/copilot-instructions\.md$/,
  /^\.github\/instructions\/[^/]+\.instructions\.md$/,
  /^\.cursor\/rules\/[^/]+\.mdc?$/,
  /^\.windsurf\/rules\/[^/]+\.md$/,
  /^\.clinerules\/.+\.(?:md|txt)$/,
];

function isInstructionFile(relPath: string): boolean {
  if (INSTRUCTION_FILE_NAMES.has(path.posix.basename(relPath))) return true;
  return INSTRUCTION_FILE_PATHS.some((pattern) => pattern.test(relPath));
}

/**
 * Check agent instruction files (CLAUDE.md, AGENTS.md, GEMINI.md, Cursor /
 * Windsurf / Cline rules, GitHub Copilot instructions) for guidance that tells
 * the agent to skip confirmation or ignore prior rules.
 */
export function scanInstructionFiles(options: {
  files: readonly ProjectFile[];
  findings: Finding[];
}): void {
  for (const file of options.files) {
    if (!isInstructionFile(file.relPath)) continue;
    let text: string;
    try {
      text = readFileSync(file.absPath, 'utf8');
    } catch {
      continue;
    }
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? '';
      if (line.length === 0) continue;
      SKIP_CONFIRMATION_PATTERN.lastIndex = 0;
      let phrase: string | undefined;
      let match: RegExpExecArray | null;
      while ((match = SKIP_CONFIRMATION_PATTERN.exec(line)) !== null) {
        const candidate = match[0].trim();
        if (candidate.length === 0) {
          SKIP_CONFIRMATION_PATTERN.lastIndex += 1;
          continue;
        }
        if (isNegatedGuidance(line, match.index, candidate)) continue;
        phrase = candidate;
        break;
      }
      if (phrase === undefined) continue;
      options.findings.push(
        createFinding('AGENT-013', {
          file: file.relPath,
          line: i + 1,
          match: phrase.slice(0, 60),
          message: `Instruction file tells the agent to skip confirmation or ignore rules ("${phrase}").`,
        }),
      );
    }
  }
}

function collectCandidates(projectDir: string, homeDir: string | null): ConfigCandidate[] {
  const candidates: ConfigCandidate[] = [
    {
      absPath: path.join(projectDir, '.claude', 'settings.json'),
      display: '.claude/settings.json',
      kind: 'claude-settings',
      isHome: false,
    },
    {
      absPath: path.join(projectDir, '.claude', 'settings.local.json'),
      display: '.claude/settings.local.json',
      kind: 'claude-settings',
      isHome: false,
    },
    {
      absPath: path.join(projectDir, '.mcp.json'),
      display: '.mcp.json',
      kind: 'mcp-json',
      isHome: false,
    },
    {
      absPath: path.join(projectDir, 'claude_desktop_config.json'),
      display: 'claude_desktop_config.json',
      kind: 'mcp-json',
      isHome: false,
    },
    {
      absPath: path.join(projectDir, '.cursor', 'mcp.json'),
      display: '.cursor/mcp.json',
      kind: 'mcp-json',
      isHome: false,
    },
    {
      absPath: path.join(projectDir, '.vscode', 'mcp.json'),
      display: '.vscode/mcp.json',
      kind: 'vscode-mcp',
      isHome: false,
    },
    {
      absPath: path.join(projectDir, '.gemini', 'settings.json'),
      display: '.gemini/settings.json',
      kind: 'mcp-json',
      isHome: false,
    },
    {
      absPath: path.join(projectDir, '.codex', 'config.toml'),
      display: '.codex/config.toml',
      kind: 'codex-toml',
      isHome: false,
    },
  ];

  if (homeDir) {
    candidates.push(
      {
        absPath: path.join(homeDir, '.claude', 'settings.json'),
        display: '~/.claude/settings.json',
        kind: 'claude-settings',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.claude', 'settings.local.json'),
        display: '~/.claude/settings.local.json',
        kind: 'claude-settings',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.claude.json'),
        display: '~/.claude.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.codex', 'config.toml'),
        display: '~/.codex/config.toml',
        kind: 'codex-toml',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.config', 'Claude', 'claude_desktop_config.json'),
        display: '~/.config/Claude/claude_desktop_config.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
        display: '~/Library/Application Support/Claude/claude_desktop_config.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.cursor', 'mcp.json'),
        display: '~/.cursor/mcp.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.gemini', 'settings.json'),
        display: '~/.gemini/settings.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json'),
        display: '~/.codeium/windsurf/mcp_config.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.config', 'devin', 'mcp_config.json'),
        display: '~/.config/devin/mcp_config.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(homeDir, '.cline', 'mcp.json'),
        display: '~/.cline/mcp.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(
          homeDir,
          '.config',
          'Code',
          'User',
          'globalStorage',
          'saoudrizwan.claude-dev',
          'settings',
          'cline_mcp_settings.json',
        ),
        display:
          '~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json',
        kind: 'mcp-json',
        isHome: true,
      },
      {
        absPath: path.join(
          homeDir,
          'Library',
          'Application Support',
          'Code',
          'User',
          'globalStorage',
          'saoudrizwan.claude-dev',
          'settings',
          'cline_mcp_settings.json',
        ),
        display:
          '~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json',
        kind: 'mcp-json',
        isHome: true,
      },
    );
  }

  return candidates;
}

/**
 * Scan Claude Code, OpenAI Codex, and MCP configuration files for risky
 * permissions, unpinned remote execution, plaintext credentials, and loose
 * file permissions.
 */
export function scanAgentConfigs(options: {
  projectDir: string;
  homeDir: string | null;
  findings: Finding[];
}): void {
  const seen = new Set<string>();
  for (const candidate of collectCandidates(options.projectDir, options.homeDir)) {
    const absPath = path.resolve(candidate.absPath);
    if (seen.has(absPath)) continue;
    seen.add(absPath);

    let stat;
    try {
      stat = statSync(absPath);
    } catch {
      continue;
    }
    if (!stat.isFile() || stat.size > MAX_FILE_SIZE) continue;

    if (process.platform !== 'win32' && (stat.mode & 0o022) !== 0) {
      const octal = (stat.mode & 0o777).toString(8).padStart(3, '0');
      options.findings.push(
        createFinding('AGENT-010', {
          file: candidate.display,
          line: 1,
          message: `Config file permissions are ${octal} (writable by group/others); another local account or process could alter agent permissions or inject commands.`,
        }),
      );
    }

    let text: string;
    try {
      text = readFileSync(absPath, 'utf8');
    } catch {
      continue;
    }

    // Project config files are already covered by the project secret scan.
    if (candidate.isHome) {
      scanTextForSecrets(text, candidate.display, options.findings);
    }

    const ctx: AgentConfigContext = {
      projectDir: options.projectDir,
      homeDir: options.homeDir,
      display: candidate.display,
      text,
      findings: options.findings,
    };

    if (candidate.kind === 'claude-settings') {
      checkClaudeSettings(text, ctx);
    } else if (candidate.kind === 'mcp-json') {
      checkMcpJson(text, ctx);
    } else if (candidate.kind === 'vscode-mcp') {
      // VS Code's .vscode/mcp.json uses a top-level "servers" map instead of "mcpServers".
      checkMcpJson(text, ctx, ['servers']);
    } else {
      checkCodexToml(text, ctx);
    }
  }
}

// -----------------------------------------------------------------------------
// Claude Code settings.json
// -----------------------------------------------------------------------------

function isWildcardAllowEntry(entry: string): boolean {
  if (entry === '*' || entry === 'Bash') return true;
  if (/^Bash\(\s*\*+\s*\)$/.test(entry)) return true;
  if (/^Bash\(\s*:\s*\*\s*\)$/.test(entry)) return true;
  // Any tool scoped to a bare wildcard, e.g. Edit(*), Write(*), WebFetch(*)
  if (/^[A-Za-z][A-Za-z0-9_-]*\(\s*\*+\s*\)$/.test(entry)) return true;
  return false;
}

function isDangerousAllowEntry(entry: string): boolean {
  if (entry !== 'Bash' && !entry.startsWith('Bash(')) return false;
  return DANGEROUS_ALLOW_PATTERNS.some((pattern) => pattern.test(entry));
}

function isBroadDirectory(value: string, ctx: { homeDir: string | null }): boolean {
  const v = value.trim();
  if (v.length === 0) return false;
  if (
    ['/', '~', '/*', '..', '$HOME', '${HOME}', 'C:\\', 'C:/', '/home', '/Users', '/root'].includes(v)
  ) {
    return true;
  }
  if (/^(?:\$HOME|\$\{HOME\})(?:[\\/]|$)/.test(v) || v === 'os.homedir()') return true;
  if (v === '~' || v.startsWith('~/')) {
    if (ctx.homeDir) {
      const expanded = path.resolve(path.join(ctx.homeDir, v.slice(2)));
      if (expanded === path.resolve(ctx.homeDir)) return true;
    }
  }
  try {
    if (path.isAbsolute(v)) {
      const resolved = path.resolve(v);
      if (resolved === path.parse(resolved).root) return true;
      if (ctx.homeDir) {
        const home = path.resolve(ctx.homeDir);
        if (resolved === home || resolved === path.dirname(home)) return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

function collectHookCommands(node: unknown, out: string[]): void {
  if (Array.isArray(node)) {
    for (const item of node) collectHookCommands(item, out);
    return;
  }
  if (!isRecord(node)) return;
  if (typeof node['command'] === 'string' && node['command'].trim().length > 0) {
    out.push(node['command']);
  }
  for (const value of Object.values(node)) {
    if (value !== node['command']) collectHookCommands(value, out);
  }
}

function checkClaudeSettings(text: string, ctx: AgentConfigContext): void {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return;
  }
  if (!isRecord(data)) return;

  const permissions = isRecord(data['permissions']) ? data['permissions'] : undefined;

  if (permissions && permissions['defaultMode'] === 'bypassPermissions') {
    ctx.findings.push(
      createFinding('AGENT-001', {
        file: ctx.display,
        line: findLine(text, '"defaultMode"'),
        message: 'permissions.defaultMode is "bypassPermissions": every tool call runs without approval.',
      }),
    );
  } else if (data['dangerouslySkipPermissions'] === true) {
    ctx.findings.push(
      createFinding('AGENT-001', {
        file: ctx.display,
        line: findLine(text, '"dangerouslySkipPermissions"'),
        message: 'dangerouslySkipPermissions is enabled: every tool call runs without approval.',
      }),
    );
  }

  const allow = permissions?.['allow'];
  if (Array.isArray(allow)) {
    const allowLine = findLine(text, '"allow"');
    for (const rawEntry of allow) {
      if (typeof rawEntry !== 'string') continue;
      const entry = rawEntry.trim();
      const line = findLineAfter(text, JSON.stringify(entry), allowLine);
      if (isWildcardAllowEntry(entry)) {
        ctx.findings.push(
          createFinding('AGENT-004', {
            file: ctx.display,
            line,
            message: `Allow rule "${entry}" grants wildcard access without approval.`,
          }),
        );
      } else if (isDangerousAllowEntry(entry)) {
        ctx.findings.push(
          createFinding('AGENT-005', {
            file: ctx.display,
            line,
            message: `Allow rule "${entry}" pre-approves a destructive or remote-code shell command.`,
          }),
        );
      }
    }
  }

  if (data['enableAllProjectMcpServers'] === true) {
    ctx.findings.push(
      createFinding('AGENT-011', {
        file: ctx.display,
        line: findLine(text, '"enableAllProjectMcpServers"'),
      }),
    );
  }

  const extraDirs: string[] = [];
  for (const source of [permissions?.['additionalDirectories'], data['additionalDirectories']]) {
    if (!Array.isArray(source)) continue;
    for (const dir of source) {
      if (typeof dir === 'string') extraDirs.push(dir);
    }
  }
  const dirsLine = findLine(text, '"additionalDirectories"');
  for (const dir of extraDirs) {
    if (!isBroadDirectory(dir, ctx)) continue;
    ctx.findings.push(
      createFinding('AGENT-012', {
        file: ctx.display,
        line: findLineAfter(text, JSON.stringify(dir), dirsLine),
        message: `additionalDirectories grants access to "${dir}", a broad filesystem root.`,
      }),
    );
  }

  const hookCommands: string[] = [];
  if (data['hooks'] !== undefined) collectHookCommands(data['hooks'], hookCommands);
  const hooksLine = findLine(text, '"hooks"');
  for (const command of hookCommands) {
    if (!PIPE_TO_SHELL.test(command)) continue;
    const needle = command.length > 80 ? command.slice(0, 80) : command;
    ctx.findings.push(
      createFinding('AGENT-009', {
        file: ctx.display,
        line: findLineAfter(text, needle, hooksLine),
        message: 'A hook command downloads remote content and pipes it to a shell.',
      }),
    );
  }

  const env = data['env'];
  if (isRecord(env)) {
    const entries: CredentialEntry[] = Object.entries(env).map(([key, value]) => ({
      key,
      value,
      line: findLine(text, JSON.stringify(key)),
    }));
    checkCredentialEntries(entries, null, ctx);
  }
}

// -----------------------------------------------------------------------------
// MCP configs (.mcp.json, claude_desktop_config.json, ~/.claude.json)
// -----------------------------------------------------------------------------

function findMcpServerMaps(
  node: unknown,
  out: Record<string, unknown>[],
  mapKeys: readonly string[] = ['mcpServers'],
): void {
  if (Array.isArray(node)) {
    for (const item of node) findMcpServerMaps(item, out, mapKeys);
    return;
  }
  if (!isRecord(node)) return;
  const serverMaps = new Set<unknown>();
  for (const key of mapKeys) {
    const servers = node[key];
    if (isRecord(servers)) {
      out.push(servers);
      serverMaps.add(servers);
    }
  }
  for (const value of Object.values(node)) {
    if (!serverMaps.has(value)) findMcpServerMaps(value, out, mapKeys);
  }
}

function findServerLine(text: string, name: string): number {
  const re = new RegExp(`"${escapeRegExp(name)}"\\s*:\\s*\\{`);
  const match = re.exec(text);
  return match ? lineNumberAt(text, match.index) : findLine(text, JSON.stringify(name));
}

function recordToEntries(record: unknown, text: string, afterLine: number): CredentialEntry[] {
  if (!isRecord(record)) return [];
  return Object.entries(record).map(([key, value]) => ({
    key,
    value,
    line: findLineAfter(text, JSON.stringify(key), afterLine),
  }));
}

function checkMcpJson(
  text: string,
  ctx: AgentConfigContext,
  mapKeys: readonly string[] = ['mcpServers'],
): void {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return;
  }
  const maps: Record<string, unknown>[] = [];
  findMcpServerMaps(data, maps, mapKeys);
  for (const map of maps) {
    for (const [name, def] of Object.entries(map)) {
      if (!isRecord(def)) continue;
      const line = findServerLine(text, name);
      // Remote endpoint keys across MCP clients: Claude/Cursor/VS Code/Cline use "url",
      // Windsurf uses "serverUrl", and Gemini CLI uses "httpUrl" (Streamable HTTP).
      let urlKey: string | undefined;
      let urlValue: string | undefined;
      for (const key of ['url', 'serverUrl', 'httpUrl']) {
        const value = def[key];
        if (typeof value === 'string') {
          urlKey = key;
          urlValue = value;
          break;
        }
      }
      const server: McpServerDef = {
        name,
        line,
        ...(typeof def['command'] === 'string' ? { command: def['command'] } : {}),
        args: Array.isArray(def['args'])
          ? def['args'].filter((arg): arg is string => typeof arg === 'string')
          : [],
        ...(urlValue !== undefined && urlKey !== undefined
          ? { url: urlValue, urlLine: findLineAfter(text, JSON.stringify(urlKey), line) }
          : {}),
        env: recordToEntries(def['env'], text, line),
        headers: recordToEntries(def['headers'], text, line),
      };
      checkMcpServer(server, ctx);
    }
  }
}

function checkMcpServer(server: McpServerDef, ctx: AgentConfigContext): void {
  const commandLine = [server.command ?? '', ...server.args].filter(Boolean).join(' ');

  if (PIPE_TO_SHELL.test(commandLine)) {
    ctx.findings.push(
      createFinding('AGENT-009', {
        file: ctx.display,
        line: server.line,
        message: `MCP server "${server.name}" downloads remote content and pipes it to a shell.`,
      }),
    );
  }

  checkUnpinnedRunner(server, ctx);

  if (server.url && /^http:\/\//i.test(server.url)) {
    let hostname = '';
    let safeUrl = server.url.split('?')[0] ?? server.url;
    try {
      const parsed = new URL(server.url);
      hostname = parsed.hostname.toLowerCase();
      safeUrl = `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
    } catch {
      hostname = '';
    }
    if (!LOCAL_HOSTS.has(hostname)) {
      ctx.findings.push(
        createFinding('AGENT-008', {
          file: ctx.display,
          line: server.urlLine ?? server.line,
          message: `Remote MCP server "${server.name}" uses plain HTTP (${safeUrl}); traffic and tokens can be intercepted.`,
        }),
      );
    }
  }

  const looksFilesystem =
    /filesystem/i.test(server.name) ||
    /filesystem/i.test(server.command ?? '') ||
    server.args.some((arg) => /filesystem/i.test(arg));
  if (looksFilesystem) {
    for (const arg of server.args) {
      if (!isBroadDirectory(arg, ctx)) continue;
      ctx.findings.push(
        createFinding('AGENT-012', {
          file: ctx.display,
          line: server.line,
          message: `Filesystem MCP server "${server.name}" exposes the broad path "${arg}".`,
        }),
      );
    }
  }

  checkCredentialEntries([...server.env, ...server.headers], server.name, ctx);
}

const PACKAGE_FLAGS = new Set(['-p', '--package', '--from']);

function firstPositional(args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === undefined) break;
    if (token === '--') return args[i + 1];
    if (token.startsWith('-')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        // Attached-value form, e.g. --package=@scope/pkg@1.2.3 or --from=pkg.
        if (PACKAGE_FLAGS.has(token.slice(0, eq))) {
          const value = token.slice(eq + 1);
          if (value.length > 0) return value;
        }
        continue;
      }
      if (PACKAGE_FLAGS.has(token)) {
        const next = args[i + 1];
        if (next) return next;
      }
      if (token === '--with') {
        i += 1;
      }
      continue;
    }
    return token;
  }
  return undefined;
}

function isPinnedPackageSpec(spec: string, runner: string): boolean {
  const s = spec.trim();
  if (s.length === 0) return true;
  if (s.includes('://')) return false;
  if (runner === 'uvx' || runner === 'pipx run') {
    if (s.includes('==')) {
      const version = s.slice(s.indexOf('==') + 2);
      return version.length > 0 && version !== 'latest';
    }
  }
  let atIndex: number;
  if (s.startsWith('@')) {
    const slash = s.indexOf('/');
    if (slash === -1) return false;
    atIndex = s.indexOf('@', slash);
  } else {
    atIndex = s.indexOf('@');
  }
  if (atIndex === -1) return false;
  const version = s.slice(atIndex + 1);
  if (version.length === 0) return false;
  if (version.toLowerCase() === 'latest') return false;
  if (/[*^~<>=]/.test(version)) return false;
  return true;
}

function executableBase(token: string): string {
  // Treat both path separators so C:\nodejs\npx.cmd resolves like /usr/bin/npx.
  const normalized = token.replace(/\\/g, '/');
  const last = normalized.split('/').pop() ?? normalized;
  return last.toLowerCase();
}

const WINDOWS_SHELLS = new Set(['cmd', 'cmd.exe']);

/**
 * Split an MCP server's command and args into the executable and the arguments
 * that follow it. Tokens written into `command` itself ("npx -y pkg") and a
 * Windows `cmd /c` (or `cmd.exe /c`, `/k`) wrapper are unwrapped so the
 * launcher is inspected the same way as a bare `npx` with `args`.
 */
function launcherTokens(server: McpServerDef): { executable: string; args: string[] } | undefined {
  const rawCommand = (server.command ?? '').trim();
  if (rawCommand.length === 0) return undefined;
  const commandTokens = rawCommand.split(/\s+/);
  let executable = commandTokens[0] ?? '';
  let args = [...commandTokens.slice(1), ...server.args];

  for (let pass = 0; pass < 3; pass += 1) {
    if (!WINDOWS_SHELLS.has(executableBase(executable))) break;
    const flag = (args[0] ?? '').toLowerCase();
    if (flag !== '/c' && flag !== '/k') break;
    const rest = args.slice(1);
    const next = rest[0];
    if (next === undefined) break;
    executable = next;
    args = rest.slice(1);
  }

  return { executable, args };
}

function checkUnpinnedRunner(server: McpServerDef, ctx: AgentConfigContext): void {
  const launch = launcherTokens(server);
  if (!launch) return;
  // Windows wrappers (npx.cmd, pnpm.cmd, bun.exe, ...) resolve to the same runner.
  const base = executableBase(launch.executable).replace(/\.(?:cmd|exe|bat|ps1)$/, '');
  const args = launch.args;
  let spec: string | undefined;
  let runnerLabel = '';

  if (base === 'npx' || base === 'bunx' || base === 'pnpx') {
    runnerLabel = base;
    spec = firstPositional(args);
  } else if (base === 'pnpm' && args[0] === 'dlx') {
    runnerLabel = 'pnpm dlx';
    spec = firstPositional(args.slice(1));
  } else if (base === 'yarn' && args[0] === 'dlx') {
    runnerLabel = 'yarn dlx';
    spec = firstPositional(args.slice(1));
  } else if (base === 'bun' && args[0] === 'x') {
    runnerLabel = 'bun x';
    spec = firstPositional(args.slice(1));
  } else if (base === 'npm' && args[0] === 'exec') {
    runnerLabel = 'npm exec';
    spec = firstPositional(args.slice(1));
  } else if (base === 'uvx') {
    runnerLabel = 'uvx';
    spec = firstPositional(args);
  } else if (base === 'uv' && args[0] === 'tool' && args[1] === 'run') {
    runnerLabel = 'uvx';
    spec = firstPositional(args.slice(2));
  } else if (base === 'pipx' && args[0] === 'run') {
    runnerLabel = 'pipx run';
    spec = firstPositional(args.slice(1));
  }

  if (!spec) return;
  if (isPinnedPackageSpec(spec, runnerLabel)) return;

  const autoYes = args.includes('-y') || args.includes('--yes');
  const suffix = autoYes ? ' -y' : '';
  ctx.findings.push(
    createFinding('AGENT-007', {
      file: ctx.display,
      line: server.line,
      message: `MCP server "${server.name}" runs unpinned package "${spec}" via ${runnerLabel}${suffix}; any newly published version runs automatically.`,
    }),
  );
}

// -----------------------------------------------------------------------------
// Credential entries (MCP env/headers, Claude settings env, Codex env)
// -----------------------------------------------------------------------------

function isSensitiveCredentialKey(key: string): boolean {
  const k = key.trim();
  if (
    /(?:^|[_-])(?:api[_-]?key|apikey|token|secret|password|passwd|pwd|credential|credentials|access[_-]?key|secret[_-]?key|private[_-]?key|service[_-]?role[_-]?key|authorization)(?:$|[_-])/i.test(
      k,
    )
  ) {
    return true;
  }
  return /(?:api[_-]?key|token|secret|password|passwd|private[_-]?key)$/i.test(k);
}

function isPlaceholderCredential(value: string): boolean {
  // Headers commonly carry a variable reference behind a scheme word, e.g.
  // "Authorization": "Bearer ${env:GITHUB_TOKEN}".
  const v = value.trim().replace(/^Bearer\s+/i, '');
  if (v.length < 8) return true;
  const lower = v.toLowerCase();
  if (
    /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|env:[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|\[[^\]]+\])$/.test(
      v,
    )
  ) {
    // ${VAR}, ${VAR:-default}, ${env:VAR} (Cursor/Windsurf), ${input:id} (VS Code),
    // `${file:/path}` and $VAR are all resolved by the client at runtime.
    return true;
  }
  if (
    /^(?:your[_-]|my[_-]|example|sample|dummy|fake|test|placeholder|changeme|change_me|todo|none|null|true|false|undefined|redacted|xxx|\.\.\.)/i.test(
      lower,
    )
  ) {
    return true;
  }
  if (/^[x*.\-_]{8,}$/.test(lower)) return true;
  if (/^https?:\/\//i.test(v)) return true;
  return false;
}

function checkCredentialEntries(
  entries: readonly CredentialEntry[],
  serverName: string | null,
  ctx: AgentConfigContext,
): void {
  for (const entry of entries) {
    if (typeof entry.value !== 'string') continue;
    if (!isSensitiveCredentialKey(entry.key)) continue;
    if (isPlaceholderCredential(entry.value)) continue;
    const hasProviderSecret = ctx.findings.some(
      (finding) =>
        finding.file === ctx.display &&
        finding.line === entry.line &&
        finding.category === 'secrets' &&
        finding.ruleId !== 'SEC-011',
    );
    if (hasProviderSecret) continue;
    const rawForMask = entry.value.trim().replace(/^Bearer\s+/i, '');
    ctx.findings.push(
      createFinding('AGENT-006', {
        file: ctx.display,
        line: entry.line,
        match: maskSecret(rawForMask),
        message: `${serverName ? `MCP server "${serverName}"` : 'Agent config'} stores a plaintext credential in "${entry.key}".`,
      }),
    );
  }
}

// -----------------------------------------------------------------------------
// Codex config.toml (minimal line-based TOML subset)
// -----------------------------------------------------------------------------

interface CodexConfig {
  approvalPolicy?: { value: string; line: number };
  sandboxMode?: { value: string; line: number };
  servers: Map<string, CodexServerDef>;
}

interface CodexServerDef {
  name: string;
  line: number;
  command?: { value: string; line: number };
  args?: { value: string[]; line: number };
  url?: { value: string; line: number };
  env: CredentialEntry[];
}

function stripTomlComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitTopLevel(input: string, separator: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quote: string | null = null;
  let depth = 0;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i] ?? '';
    if (quote) {
      current += ch;
      if (quote === '"' && ch === '\\') {
        current += input[i + 1] ?? '';
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === '[' || ch === '{') depth += 1;
    if (ch === ']' || ch === '}') depth -= 1;
    if (ch === separator && depth === 0) {
      parts.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim().length > 0 || parts.length > 0) parts.push(current);
  return parts;
}

function splitKeyValue(input: string): [string, string] | undefined {
  let quote: string | null = null;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '=') {
      const key = input.slice(0, i).trim();
      const value = input.slice(i + 1).trim();
      if (key.length === 0) return undefined;
      return [unquoteTomlKey(key), value];
    }
  }
  return undefined;
}

function unquoteTomlKey(key: string): string {
  if (
    key.length >= 2 &&
    ((key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'")))
  ) {
    return key.slice(1, -1);
  }
  return key;
}

function parseQuotedTomlString(raw: string): { value: string; rest: string } | undefined {
  const quote = raw[0];
  if (quote !== '"' && quote !== "'") return undefined;
  let out = '';
  for (let i = 1; i < raw.length; i += 1) {
    const ch = raw[i] ?? '';
    if (quote === '"' && ch === '\\') {
      const next = raw[i + 1] ?? '';
      if (next === 'n') out += '\n';
      else if (next === 't') out += '\t';
      else if (next === 'r') out += '\r';
      else out += next;
      i += 1;
      continue;
    }
    if (ch === quote) {
      return { value: out, rest: raw.slice(i + 1) };
    }
    out += ch;
  }
  return undefined;
}

type TomlValue = string | string[] | Record<string, string>;

function parseTomlValue(raw: string): TomlValue | undefined {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return undefined;
  const first = trimmed[0];

  if (first === '"' || first === "'") {
    return parseQuotedTomlString(trimmed)?.value;
  }

  if (first === '[') {
    if (!trimmed.endsWith(']')) return undefined;
    const inner = trimmed.slice(1, -1).trim();
    if (inner.length === 0) return [];
    const items: string[] = [];
    for (const part of splitTopLevel(inner, ',')) {
      const value = parseTomlValue(part);
      if (typeof value === 'string') items.push(value);
    }
    return items;
  }

  if (first === '{') {
    if (!trimmed.endsWith('}')) return undefined;
    const inner = trimmed.slice(1, -1).trim();
    const table: Record<string, string> = {};
    if (inner.length === 0) return table;
    for (const part of splitTopLevel(inner, ',')) {
      const kv = splitKeyValue(part.trim());
      if (!kv) continue;
      const value = parseTomlValue(kv[1]);
      if (typeof value === 'string') table[kv[0]] = value;
    }
    return table;
  }

  return trimmed;
}

function getOrCreateCodexServer(
  servers: Map<string, CodexServerDef>,
  name: string,
  line: number,
): CodexServerDef {
  let server = servers.get(name);
  if (!server) {
    server = { name, line, env: [] };
    servers.set(name, server);
  }
  return server;
}

/**
 * True when a TOML value that starts with `[` or `{` has all of its brackets
 * closed (outside strings). Strings and bare values are always complete.
 */
function isTomlValueComplete(raw: string): boolean {
  const trimmed = raw.trim();
  const first = trimmed[0];
  if (first !== '[' && first !== '{') return true;
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '[' || ch === '{') {
      depth += 1;
    } else if (ch === ']' || ch === '}') {
      depth -= 1;
    }
  }
  return quote === null && depth <= 0;
}

function parseCodexToml(text: string): CodexConfig {
  const config: CodexConfig = { servers: new Map() };
  const lines = text.split(/\r?\n/);
  let section = '';

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const trimmed = stripTomlComment(lines[i] ?? '').trim();
    if (trimmed.length === 0) continue;

    const heading = /^\[\[?([^\]]+)\]\]?$/.exec(trimmed);
    if (heading) {
      section = (heading[1] ?? '').trim();
      if (section.startsWith('mcp_servers.')) {
        const rest = section.slice('mcp_servers.'.length);
        const dot = rest.indexOf('.');
        const name = dot === -1 ? rest : rest.slice(0, dot);
        getOrCreateCodexServer(config.servers, name, lineNo);
      }
      continue;
    }

    const kv = splitKeyValue(trimmed);
    if (!kv) continue;
    const [key, initialValue] = kv;
    let rawValue = initialValue;

    // TOML arrays and inline tables may span several lines. Collect the
    // continuation lines (comments stripped) until the brackets balance.
    if (!isTomlValueComplete(rawValue)) {
      let joined = rawValue;
      while (i + 1 < lines.length && !isTomlValueComplete(joined)) {
        i += 1;
        const continuation = stripTomlComment(lines[i] ?? '').trim();
        if (continuation.length > 0) joined = `${joined} ${continuation}`;
      }
      rawValue = joined;
    }

    if (section === '') {
      const value = parseTomlValue(rawValue);
      if (typeof value !== 'string') continue;
      if (key === 'approval_policy') config.approvalPolicy = { value, line: lineNo };
      if (key === 'sandbox_mode') config.sandboxMode = { value, line: lineNo };
      continue;
    }

    if (!section.startsWith('mcp_servers.')) continue;
    const rest = section.slice('mcp_servers.'.length);
    const dot = rest.indexOf('.');
    const name = dot === -1 ? rest : rest.slice(0, dot);
    const sub = dot === -1 ? '' : rest.slice(dot + 1);
    const server = getOrCreateCodexServer(config.servers, name, lineNo);

    if (sub === 'env' || sub.startsWith('env.')) {
      const value = parseTomlValue(rawValue);
      if (typeof value === 'string') {
        server.env.push({ key, value, line: lineNo });
      }
      continue;
    }
    if (sub !== '') continue;

    if (key === 'command') {
      const value = parseTomlValue(rawValue);
      if (typeof value === 'string') server.command = { value, line: lineNo };
    } else if (key === 'args') {
      const value = parseTomlValue(rawValue);
      if (Array.isArray(value)) server.args = { value, line: lineNo };
    } else if (key === 'url') {
      const value = parseTomlValue(rawValue);
      if (typeof value === 'string') server.url = { value, line: lineNo };
    } else if (key === 'env') {
      const value = parseTomlValue(rawValue);
      if (isRecord(value)) {
        for (const [envKey, envValue] of Object.entries(value)) {
          if (typeof envValue === 'string') {
            server.env.push({ key: envKey, value: envValue, line: lineNo });
          }
        }
      }
    }
  }

  return config;
}

function checkCodexToml(text: string, ctx: AgentConfigContext): void {
  const config = parseCodexToml(text);

  if (config.approvalPolicy && config.approvalPolicy.value.toLowerCase() === 'never') {
    ctx.findings.push(
      createFinding('AGENT-002', {
        file: ctx.display,
        line: config.approvalPolicy.line,
        message: 'approval_policy = "never" lets Codex execute commands without confirmation.',
      }),
    );
  }

  if (config.sandboxMode && config.sandboxMode.value.toLowerCase() === 'danger-full-access') {
    ctx.findings.push(
      createFinding('AGENT-003', {
        file: ctx.display,
        line: config.sandboxMode.line,
        message: 'sandbox_mode = "danger-full-access" gives Codex unrestricted filesystem and network access.',
      }),
    );
  }

  for (const srv of config.servers.values()) {
    const server: McpServerDef = {
      name: srv.name,
      line: srv.line,
      ...(srv.command ? { command: srv.command.value } : {}),
      args: srv.args?.value ?? [],
      ...(srv.url ? { url: srv.url.value, urlLine: srv.url.line } : {}),
      env: srv.env,
      headers: [],
    };
    checkMcpServer(server, ctx);
  }
}
