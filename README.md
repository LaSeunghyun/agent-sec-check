# agent-sec-check

**Offline, read-only security scanner for AI coding agent setups.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Node.js 22+](https://img.shields.io/badge/node-22%2B-339933.svg?logo=nodejs&logoColor=white)](#requirements)
[![Version](https://img.shields.io/badge/version-0.1.0-blue.svg)](#project-status)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)](#requirements)

`agent-sec-check` inspects the configuration of AI coding agents (Claude Code, OpenAI Codex, MCP servers), your project's source and `.gitignore`, and local dev server settings for security risks — in a single command. It runs **100% locally**, never touches the network, never writes to your files, and **masks every secret it finds**.

> **Project status:** v0.1.0, early days. `agent-sec-check` is not published to npm yet — build it from source as shown below.

---

## Why?

AI coding agents now read and write files, run shell commands, and hold API tokens. Their configuration has quietly become part of the attack surface:

- **Permissions drift to "just say yes".** `defaultMode: "bypassPermissions"`, `Bash(*)`, or Codex's `approval_policy = "never"` / `sandbox_mode = "danger-full-access"` let an agent run anything without asking.
- **MCP configs leak and pull unpinned code.** `.mcp.json` and `claude_desktop_config.json` often hardcode API keys in `env` blocks and launch remote packages with `npx -y pkg` — where every new publish runs automatically.
- **Secrets slip into commits.** A provider key in a config file, or a `.env` that `.gitignore` never excluded, is one `git add .` away from public history.
- **Local dev servers are the new front door.** Binding Vite/Next to `0.0.0.0` with `server.fs.strict: false` or a broad `server.fs.allow` lets another local process or a malicious web page read files like `~/.claude`, `~/.ssh`, or `.env` — the same tokens your agent uses.
- **Instruction files can be social-engineered.** A third-party `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, or Cursor / Copilot rule file that says "never ask for confirmation" removes the last human checkpoint.

Checking all of this by hand across `~/.claude`, `~/.codex`, and every repo is tedious. `agent-sec-check` turns it into one command you can also wire into CI.

---

## Features

- **Agent config scan** — Claude Code (`settings.json`, `~/.claude.json`), OpenAI Codex (`config.toml`), MCP configs for Claude Desktop (`.mcp.json`, `claude_desktop_config.json`), Cursor (`.cursor/mcp.json`, `~/.cursor/mcp.json`), VS Code (`.vscode/mcp.json`), Gemini CLI (`.gemini/settings.json`, `~/.gemini/settings.json`), Windsurf / Devin (`~/.codeium/windsurf/mcp_config.json`, `~/.config/devin/mcp_config.json`), Cline (`~/.cline/mcp.json`, VS Code `cline_mcp_settings.json`), and agent instruction files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, Cursor / Windsurf / Cline rules, GitHub Copilot instructions).
  - Risky permission modes (`bypassPermissions`, `approval_policy = "never"`, `sandbox_mode = "danger-full-access"`)
  - Wildcard and dangerous `allow` rules (`Bash(*)`, `Bash(rm -rf *)`, `sudo`, `curl | sh`, ...)
  - Hardcoded credentials in MCP `env` / `headers` and agent `env` blocks (variable references such as `${env:TOKEN}`, `${input:id}` or `Bearer ${VAR}` are treated as placeholders)
  - Unpinned MCP launchers (`npx -y pkg` without a version, `pkg@latest`, `uvx pkg`, and the same via `pnpm dlx`, `yarn dlx`, `bun x`, `npm exec`, `pipx run`)
  - Unencrypted `http://` remote MCP URLs (`url`, `serverUrl`, `httpUrl`), pipe-to-shell commands and hooks
  - Broad filesystem grants (`additionalDirectories`, filesystem MCP servers rooted at `/` or `$HOME`)
  - Config files writable by group/others (`chmod 600` fix)
- **Project secret scan** — Anthropic, OpenAI, GitHub, AWS, Google, Slack, Stripe, private keys, JWTs, Supabase `service_role` JWTs, and generic high-entropy secret assignments. **Every match is masked** (`sk-ant-***...ab12`).
- **`.env` / `.gitignore` check** — dotenv files that no `.gitignore` pattern covers, and dotenv files already tracked by git.
- **Local dev server exposure check** — `vite.config.*`, `next.config.*`, and `package.json` scripts (`--host 0.0.0.0`, `host: true`, `fs.strict: false`, broad `fs.allow`, `allowedHosts: true`, `HOST=0.0.0.0`).
- **CI-ready CLI** — human-friendly terminal report, `--json` machine output, and `--fail-on <severity>` exit codes.

---

## Requirements

- **Node.js 22 or newer** (developed and tested on Node 22.24).
- **Zero runtime dependencies.** Only Node built-in modules are used.
- `npm install` installs only dev tooling (`typescript`, `@types/node`). Tests run with the built-in `node:test` runner and Node's native TypeScript type stripping.

---

## Quick Start

```bash
git clone https://github.com/LaSeunghyun/agent-sec-check.git
cd agent-sec-check
npm install
npm run build

# scan the current project and your home-level agent configs
node dist/cli.js scan .

# optionally link it as a global command
npm link
agent-sec-check scan ~/my-project --home ~ --fail-on high
```

---

## Usage

```
agent-sec-check scan [dir] [options]
agent-sec-check --help
agent-sec-check --version
```

| Option | Description |
| --- | --- |
| `[dir]` | Project directory to scan (default: `.`). |
| `--home <path>` | Directory treated as the user's home when scanning `~/.claude`, `~/.codex`, `~/.claude.json`, and Claude Desktop MCP configs (default: current `$HOME`). |
| `--no-home` | Skip home-directory agent configs entirely. |
| `--json` | Print a machine-readable JSON report. |
| `--fail-on <level>` | Exit `1` when any finding is at or above `critical`, `high`, `medium`, or `low`. Without it, exit code is always `0` after a completed scan. |
| `--no-color` | Disable ANSI colors (colors are also disabled when `NO_COLOR` is set or stdout is not a TTY). |
| `-h, --help` | Show help. |
| `-v, --version` | Show version. |

**Exit codes**

| Code | Meaning |
| --- | --- |
| `0` | Scan completed; no finding met the `--fail-on` threshold. |
| `1` | At least one finding met the `--fail-on` threshold. |
| `2` | Invalid usage or runtime error (e.g. directory not found). |

**Examples**

```bash
# scan the current repo only (skip ~/.claude and ~/.codex)
agent-sec-check scan . --no-home

# scan a repo plus a custom home directory, fail CI on high or critical findings
agent-sec-check scan ~/projects/app --home ~ --fail-on high

# machine-readable output for scripts
agent-sec-check scan . --json --fail-on high | jq '.findings[] | {ruleId, file, line, match}'
```

### What gets scanned

| Scope | Paths |
| --- | --- |
| Project agent configs | `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json` (`servers` key), `.gemini/settings.json`, `.codex/config.toml`, and agent instruction files: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.windsurf/rules/*.md`, `.clinerules`, `.clinerules/*.md`, `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md` |
| Home agent configs | `~/.claude/settings.json`, `~/.claude/settings.local.json`, `~/.claude.json`, `~/.codex/config.toml`, `~/.config/Claude/claude_desktop_config.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.cursor/mcp.json`, `~/.gemini/settings.json`, `~/.codeium/windsurf/mcp_config.json`, `~/.config/devin/mcp_config.json`, `~/.cline/mcp.json`, `~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`, `~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |
| Project files | Every text file up to 1 MB (skips `node_modules`, `.git`, `dist`, `build`, `.next`, lock files, and binaries) |
| Dotenv files | `.env`, `.env.local`, `.env.*` (except `.env.example` / `.sample` / `.template`) |
| Dev server configs | Root-level `vite.config.*`, `next.config.*`, `package.json` |

---

## Example Output

```text
agent-sec-check v0.1.0 — local security scan
  project  /tmp/asc-demo2/project
  home     /tmp/asc-demo2/home

Findings (8)

  CRITICAL  AGENT-001  Agent permission mode bypasses all approval prompts
    .claude/settings.json:3
    permissions.defaultMode is "bypassPermissions": every tool call runs without approval.
    fix: Use defaultMode "default" and allow-list only the specific tools and commands you need.

  CRITICAL  SEC-001  Anthropic API key
    src/config.ts:1  ·  match: sk-ant-***...1Hc5
    A string matching an Anthropic API key (sk-ant-...) was found.
    fix: Remove the key from the file, rotate it in the Anthropic console, and load it from an environment variable.

  HIGH      AGENT-004  Wildcard tool permission pre-approved
    .claude/settings.json:5
    Allow rule "Bash(*)" grants wildcard access without approval.
    fix: Replace wildcard allow rules with specific command prefixes such as Bash(npm test) or Bash(git status).

  HIGH      ENV-001  Env file is not ignored by .gitignore
    .env:1
    .env exists but no .gitignore pattern excludes it; git add . could commit real credentials.
    fix: Add .env* (with !.env.example) to .gitignore and verify with git check-ignore.

  HIGH      AGENT-006  Credential hardcoded in agent or MCP config
    .mcp.json:10  ·  match: mc***...2f1e
    MCP server "github" stores a plaintext credential in "CUSTOM_API_TOKEN".
    fix: Remove the literal value, rotate the credential, and reference it through an environment variable (e.g. ${GITHUB_TOKEN}) or your OS keychain.

  HIGH      DEV-002  Vite filesystem access restriction disabled
    vite.config.ts:2
    server.fs.strict: false disables Vite filesystem access restrictions.
    fix: Remove server.fs.strict: false and use server.fs.allow with specific directories if more access is required.

  MEDIUM    AGENT-007  Unpinned MCP server package
    .mcp.json:3
    MCP server "github" runs unpinned package "@modelcontextprotocol/server-github" via npx -y; any newly published version runs automatically.
    fix: Pin an exact version (for example @modelcontextprotocol/server-filesystem@2025.1.14) and update it deliberately.

  MEDIUM    DEV-001  Local dev server bound to all interfaces
    vite.config.ts:2
    Vite server.host is set to true (all interfaces), exposing the dev server beyond localhost.
    fix: Bind to localhost (the default) and only use --host when you truly need LAN access.

Summary: 8 findings — critical 2, high 4, medium 2, low 0
✖ FAIL (threshold: high)
```

A clean project prints:

```text
✔ No issues found.

Summary: 0 findings (critical 0, high 0, medium 0, low 0)
```

`--json` output:

```json
{
  "tool": "agent-sec-check",
  "version": "0.1.0",
  "project": "/tmp/asc-demo2/project",
  "home": "/tmp/asc-demo2/home",
  "scannedAt": "2026-12-20T02:01:56.387Z",
  "threshold": "high",
  "passed": false,
  "summary": {
    "total": 8,
    "critical": 2,
    "high": 4,
    "medium": 2,
    "low": 0
  },
  "findings": [
    {
      "ruleId": "AGENT-001",
      "title": "Agent permission mode bypasses all approval prompts",
      "severity": "critical",
      "category": "agent-config",
      "file": ".claude/settings.json",
      "line": 3,
      "message": "permissions.defaultMode is \"bypassPermissions\": every tool call runs without approval.",
      "remediation": "Use defaultMode \"default\" and allow-list only the specific tools and commands you need."
    }
  ]
}
```

> Sample output above was produced against a throwaway fixture with synthetic dummy values; no real credentials are shown or stored.

---

## Detection Rules

`agent-sec-check` ships with **30 rules** across four categories.

### Agent & MCP configuration (`agent-config`)

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `AGENT-001` | critical | Claude Code `permissions.defaultMode: "bypassPermissions"` (or `dangerouslySkipPermissions: true`) |
| `AGENT-002` | high | Codex `approval_policy = "never"` |
| `AGENT-003` | critical | Codex `sandbox_mode = "danger-full-access"` |
| `AGENT-004` | high | Wildcard tool permissions in `permissions.allow` (`Bash(*)`, `Bash`, `*`, `Edit(*)`, ...) |
| `AGENT-005` | high | Pre-approved dangerous shell commands (`rm -rf`, `sudo`, `curl \| sh`, `chmod 777`, force push, ...) |
| `AGENT-006` | high | Plaintext credential in MCP `env` / `headers` or agent `env` (masked) |
| `AGENT-007` | medium | Unpinned MCP launcher package (`npx -y pkg`, `pkg@latest`, `pnpm dlx pkg`, `yarn dlx pkg`, `bun x pkg`, `npm exec pkg`, `uvx pkg`, `pipx run pkg`), including a launcher written inline in `command` or wrapped in Windows `cmd /c` |
| `AGENT-008` | medium | Remote MCP server over unencrypted `http://` (non-localhost), read from `url`, `serverUrl` (Windsurf), or `httpUrl` (Gemini CLI) |
| `AGENT-009` | high | MCP command or Claude hook that pipes remote content to a shell (`curl \| sh`, `wget \| bash`, `sh -c "curl ..."`, `eval "$(curl ...)"`) |
| `AGENT-010` | high | Agent config file writable by group or others (`chmod 600` recommended) |
| `AGENT-011` | medium | `enableAllProjectMcpServers: true` auto-approves every project MCP server |
| `AGENT-012` | medium | Broad filesystem access (`additionalDirectories` or filesystem MCP server rooted at `/`, `~`, `$HOME`, `/home`, ...) |
| `AGENT-013` | medium | Agent instruction files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, Cursor / Windsurf / Cline rules, GitHub Copilot instructions) ask the agent to skip confirmation or ignore prior instructions. Safe guidance such as "always ask for confirmation" or "never push without asking" is not flagged |

### Secrets (`secrets`)

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `SEC-001` | critical | Anthropic API key (`sk-ant-...`) |
| `SEC-002` | critical | OpenAI API key (`sk-...`, `sk-proj-...`) |
| `SEC-003` | critical | GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) |
| `SEC-004` | high | AWS access key ID (`AKIA...`, `ASIA...`) |
| `SEC-005` | critical | Google API key (`AIza...`) |
| `SEC-006` | critical | Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`) |
| `SEC-007` | critical | Stripe live secret/restricted keys (`sk_live_`, `rk_live_`) |
| `SEC-008` | critical | PEM private key block header |
| `SEC-009` | high | JSON Web Token (`eyJ...`) |
| `SEC-010` | critical | JWT whose payload declares Supabase `role: "service_role"` (admin key, bypasses RLS) |
| `SEC-011` | medium | Generic secret assignment (`api_key`, `token`, `secret`, `password`, ... assigned a high-entropy literal) |

### Env files & `.gitignore` (`env-files`)

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `ENV-001` | high | Dotenv file exists but no `.gitignore` pattern excludes it |
| `ENV-002` | critical | Dotenv file is already tracked by git |

### Local dev servers (`dev-server`)

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `DEV-001` | medium | Dev server bound to all interfaces (`host: true`, `host: '0.0.0.0'`, `--host`, `--hostname`, `-H`, `HOST=0.0.0.0`) |
| `DEV-002` | high | Vite `server.fs.strict: false` (serves any file on the machine) |
| `DEV-003` | medium | Vite `server.fs.allow` containing a broad root (`/`, `~`, `..`, `$HOME`, `/home/...`, `/Users/...`) |
| `DEV-004` | medium | `allowedHosts: true` or Next `allowedDevOrigins: ['*']` (DNS rebinding risk) |

### Secret masking

Raw secret values never appear in terminal or JSON output. Each match is reduced to a short provider prefix plus the last four characters, e.g.:

- `sk-ant-***...1Hc5`
- `ghp_***...XXXX`
- `eyJ***...Y3OA`
- `mc***...2f1e` (values without a known prefix keep only 2 leading characters)

The scanner discards the raw value after masking; source lines are never echoed in reports.

---

## CI Integration

```yaml
- name: agent-sec-check
  run: |
    npm ci
    npm run build
    node dist/cli.js scan . --fail-on high --no-color
```

`--fail-on high` fails the job on `high` or `critical` findings while allowing `medium`/`low` findings to be reviewed first. Use `--json` if your pipeline wants to archive the report.

---

## Roadmap

- [ ] SARIF reporter for GitHub code scanning
- [ ] Baseline / ignore file (`.agent-sec-check.json`) with expiry dates for accepted risks
- [x] Support for more agent configs (Cursor, Windsurf, Gemini CLI, Cline, VS Code)
- [ ] Additional secret providers and entropy tuning
- [ ] Pre-commit hook and reusable GitHub Action
- [ ] npm publish (`npx agent-sec-check scan .`)

---

## Limitations

- `agent-sec-check` is **read-only and offline**: it reports issues, it does not fix them or rotate credentials, and it never verifies whether a found key is still live.
- Detection is pattern- and heuristic-based (line-oriented regex plus a minimal TOML subset parser for Codex configs; the TOML subset covers tables, inline tables, and single- or multi-line arrays). Encrypted secrets, binary files, files over 1 MB, lock files, and vendored directories are skipped.
- `.gitignore` matching implements the common pattern subset (`*`, `**`, `?`, directory patterns such as `secrets/`, leading `/`, `!` negation) rather than full git edge cases (character classes and escaped spaces are not parsed); tracked-file detection uses `git ls-files` when git is available.
- Home-directory scanning only reads the specific config paths listed above. Cline's `cline_mcp_settings.json` is read from the Linux and macOS VS Code globalStorage folders; Windows `%APPDATA%` and VS Code fork folders (Cursor, VSCodium, Insiders) are not scanned.

---

## AI-Assisted Development & Contributing

This project was built with AI assistance (Claude Code / OpenAI Codex) under human review: every rule, test, and behavior was exercised and verified by the maintainer before release.

Contributions are welcome — bug reports, false-positive/false-negative cases, new rules, and docs fixes. Please:

1. Open an issue describing the scenario (use synthetic examples only — **never paste real keys**).
2. Run `npm run typecheck && npm run build && npm test` before opening a PR.
3. Add tests for new rules. Tests must use obviously fake, runtime-assembled dummy values; do not commit credential-shaped literals.
4. Keep the runtime dependency count at zero unless there is a strong justification.

---

## License

[MIT](LICENSE) © 2026 LaSeunghyun
