import type { RuleDefinition } from '../types.ts';

const RULE_LIST: RuleDefinition[] = [
  // ---------------------------------------------------------------------------
  // Agent & MCP configuration
  // ---------------------------------------------------------------------------
  {
    id: 'AGENT-001',
    title: 'Agent permission mode bypasses all approval prompts',
    severity: 'critical',
    category: 'agent-config',
    description:
      'Claude Code permissions.defaultMode is set to bypassPermissions (or dangerouslySkipPermissions is enabled). Every tool call runs without asking.',
    remediation: 'Use defaultMode "default" and allow-list only the specific tools and commands you need.',
  },
  {
    id: 'AGENT-002',
    title: 'Codex approval policy is set to never',
    severity: 'high',
    category: 'agent-config',
    description: 'Codex approval_policy = "never" lets the agent execute commands without confirmation.',
    remediation: 'Use approval_policy = "on-request" or "untrusted" and keep a workspace sandbox.',
  },
  {
    id: 'AGENT-003',
    title: 'Codex sandbox is disabled (danger-full-access)',
    severity: 'critical',
    category: 'agent-config',
    description:
      'Codex sandbox_mode = "danger-full-access" gives the agent unrestricted filesystem and network access.',
    remediation: 'Use sandbox_mode = "workspace-write" (or "read-only") and widen access only deliberately.',
  },
  {
    id: 'AGENT-004',
    title: 'Wildcard tool permission pre-approved',
    severity: 'high',
    category: 'agent-config',
    description:
      'A wildcard permission rule (for example Bash(*) or *) lets the agent run any command or tool without approval.',
    remediation:
      'Replace wildcard allow rules with specific command prefixes such as Bash(npm test) or Bash(git status).',
  },
  {
    id: 'AGENT-005',
    title: 'Dangerous shell command pre-approved',
    severity: 'high',
    category: 'agent-config',
    description:
      'An allow rule pre-approves a destructive or remote-code shell command (rm -rf, sudo, curl | sh, chmod 777, force push).',
    remediation: 'Remove the rule and approve destructive commands manually when needed.',
  },
  {
    id: 'AGENT-006',
    title: 'Credential hardcoded in agent or MCP config',
    severity: 'high',
    category: 'agent-config',
    description:
      'A token, API key, or password is stored in plaintext in an agent or MCP server configuration (env block or headers).',
    remediation:
      'Remove the literal value, rotate the credential, and reference it through an environment variable (e.g. ${GITHUB_TOKEN}) or your OS keychain.',
  },
  {
    id: 'AGENT-007',
    title: 'Unpinned MCP server package',
    severity: 'medium',
    category: 'agent-config',
    description:
      'An MCP server is launched with an unpinned package runner (npx, bunx, pnpm dlx, yarn dlx, bun x, npm exec, uvx, pipx run), so any newly published version runs automatically.',
    remediation:
      'Pin an exact version (for example @modelcontextprotocol/server-filesystem@2025.1.14) and update it deliberately.',
  },
  {
    id: 'AGENT-008',
    title: 'Remote MCP server uses unencrypted HTTP',
    severity: 'medium',
    category: 'agent-config',
    description:
      'An MCP server URL uses plain http:// for a non-local host; traffic, including tokens and tool results, can be intercepted.',
    remediation: 'Use an https:// endpoint.',
  },
  {
    id: 'AGENT-009',
    title: 'Remote content piped to a shell',
    severity: 'high',
    category: 'agent-config',
    description:
      'An MCP server command or hook downloads remote content and executes it in a shell without verification.',
    remediation: 'Install a pinned package instead of curl | sh, and review hook commands before enabling them.',
  },
  {
    id: 'AGENT-010',
    title: 'Agent config file is writable by other users',
    severity: 'high',
    category: 'agent-config',
    description:
      'The config file is writable by group or others (mode & 022), so another local account or process can alter agent permissions or inject commands.',
    remediation: 'Restrict the file to the owner: chmod 600 <file>.',
  },
  {
    id: 'AGENT-011',
    title: 'All project MCP servers auto-approved',
    severity: 'medium',
    category: 'agent-config',
    description:
      "enableAllProjectMcpServers: true trusts every MCP server defined in a repository's .mcp.json without review.",
    remediation: 'Set it to false and approve individual servers with enabledMcpjsonServers.',
  },
  {
    id: 'AGENT-012',
    title: 'Overly broad filesystem access granted to agent',
    severity: 'medium',
    category: 'agent-config',
    description:
      'The agent (additionalDirectories or a filesystem MCP server) is granted access to /, the home directory, or another broad root.',
    remediation: 'Grant the narrowest directory the task needs instead of / or $HOME.',
  },
  {
    id: 'AGENT-013',
    title: 'Instruction file asks the agent to skip confirmation',
    severity: 'medium',
    category: 'agent-config',
    description:
      'An agent instruction file (CLAUDE.md, AGENTS.md, GEMINI.md, Cursor / Windsurf / Cline rules, or GitHub Copilot instructions) tells the agent to run commands without asking, bypass permissions, or ignore prior instructions.',
    remediation:
      'Keep approval requirements in agent settings rather than instruction files, and review third-party CLAUDE.md/AGENTS.md before use.',
  },

  // ---------------------------------------------------------------------------
  // Secret patterns
  // ---------------------------------------------------------------------------
  {
    id: 'SEC-001',
    title: 'Anthropic API key',
    severity: 'critical',
    category: 'secrets',
    description: 'A string matching an Anthropic API key (sk-ant-...) was found.',
    remediation:
      'Remove the key from the file, rotate it in the Anthropic console, and load it from an environment variable.',
  },
  {
    id: 'SEC-002',
    title: 'OpenAI API key',
    severity: 'critical',
    category: 'secrets',
    description: 'A string matching an OpenAI API key (sk-...) was found.',
    remediation:
      'Remove the key from the file, revoke it in the OpenAI dashboard, and load it from an environment variable.',
  },
  {
    id: 'SEC-003',
    title: 'GitHub token',
    severity: 'critical',
    category: 'secrets',
    description: 'A string matching a GitHub token (ghp_/gho_/ghs_/github_pat_) was found.',
    remediation:
      'Revoke the token in GitHub settings, remove it from the file, and use a fine-grained token through an env variable or secret store.',
  },
  {
    id: 'SEC-004',
    title: 'AWS access key ID',
    severity: 'high',
    category: 'secrets',
    description: 'A string matching an AWS access key ID (AKIA.../ASIA...) was found.',
    remediation:
      'Deactivate the access key in IAM, remove it from the file, and use short-lived credentials or an env variable.',
  },
  {
    id: 'SEC-005',
    title: 'Google API key',
    severity: 'critical',
    category: 'secrets',
    description: 'A string matching a Google API key (AIza...) was found.',
    remediation:
      'Restrict and rotate the key in Google Cloud Console, and load it from an environment variable.',
  },
  {
    id: 'SEC-006',
    title: 'Slack token',
    severity: 'critical',
    category: 'secrets',
    description: 'A string matching a Slack token (xoxb-/xoxp-/...) was found.',
    remediation: 'Revoke the token in the Slack app settings and store it in a secret manager.',
  },
  {
    id: 'SEC-007',
    title: 'Stripe live secret key',
    severity: 'critical',
    category: 'secrets',
    description: 'A string matching a live Stripe secret key (sk_live_/rk_live_) was found.',
    remediation:
      'Roll the key in the Stripe dashboard immediately and load it from an environment variable.',
  },
  {
    id: 'SEC-008',
    title: 'Private key block',
    severity: 'critical',
    category: 'secrets',
    description: 'A PEM private key header was found in the file.',
    remediation:
      'Remove the key from the repository, rotate it, and store it in a secret manager or OS keychain.',
  },
  {
    id: 'SEC-009',
    title: 'JSON Web Token',
    severity: 'high',
    category: 'secrets',
    description: 'A JWT-shaped token (eyJ...) was found in the file.',
    remediation: 'Remove the token from source, shorten its lifetime, and fetch it at runtime from an auth flow.',
  },
  {
    id: 'SEC-010',
    title: 'Supabase service_role JWT',
    severity: 'critical',
    category: 'secrets',
    description:
      'A JWT whose payload declares role=service_role (Supabase admin key) was found. It bypasses row-level security.',
    remediation:
      'Rotate the service_role key in Supabase, keep it server-side only, and never commit it.',
  },
  {
    id: 'SEC-011',
    title: 'Generic secret assignment',
    severity: 'medium',
    category: 'secrets',
    description:
      'A sensitive-looking key (api_key, token, secret, password, ...) is assigned a high-entropy literal value.',
    remediation:
      'Move the value to an environment variable or secret manager and rotate it if it was committed.',
  },

  // ---------------------------------------------------------------------------
  // Env files and .gitignore
  // ---------------------------------------------------------------------------
  {
    id: 'ENV-001',
    title: 'Env file is not ignored by .gitignore',
    severity: 'high',
    category: 'env-files',
    description:
      'A dotenv file exists in the project but no .gitignore pattern excludes it, so git add . could commit real credentials.',
    remediation: 'Add .env* (with !.env.example) to .gitignore and verify with git check-ignore.',
  },
  {
    id: 'ENV-002',
    title: 'Env file is tracked by git',
    severity: 'critical',
    category: 'env-files',
    description:
      'A dotenv file is tracked in the git index; its values are likely already in repository history.',
    remediation:
      'Untrack it with git rm --cached, rotate every secret in it, and purge history if it was pushed.',
  },

  // ---------------------------------------------------------------------------
  // Local dev server exposure
  // ---------------------------------------------------------------------------
  {
    id: 'DEV-001',
    title: 'Local dev server bound to all interfaces',
    severity: 'medium',
    category: 'dev-server',
    description:
      'The Vite/Next/package.json dev configuration binds the dev server to 0.0.0.0, ::, true, or another non-local host, exposing it to the LAN.',
    remediation:
      'Bind to localhost (the default) and only use --host when you truly need LAN access.',
  },
  {
    id: 'DEV-002',
    title: 'Vite filesystem access restriction disabled',
    severity: 'high',
    category: 'dev-server',
    description:
      'server.fs.strict: false lets the dev server serve any file on the machine (for example ~/.ssh or ~/.claude credentials).',
    remediation:
      'Remove server.fs.strict: false and use server.fs.allow with specific directories if more access is required.',
  },
  {
    id: 'DEV-003',
    title: 'Overly broad Vite server.fs.allow path',
    severity: 'medium',
    category: 'dev-server',
    description:
      'server.fs.allow includes a broad root (/, ~, .., $HOME, /home, /Users), letting the dev server read files outside the project.',
    remediation: 'Allow only the specific workspace folders the app needs.',
  },
  {
    id: 'DEV-004',
    title: 'Dev server accepts arbitrary hosts',
    severity: 'medium',
    category: 'dev-server',
    description:
      "allowedHosts: true / allowedDevOrigins: ['*'] lets any Host header reach the dev server (DNS rebinding risk).",
    remediation: 'List explicit allowed hostnames, or leave the host check enabled.',
  },
];

export const RULES: Readonly<Record<string, RuleDefinition>> = Object.freeze(
  Object.fromEntries(RULE_LIST.map((rule) => [rule.id, rule])),
);

export const RULE_LIST_FROZEN: readonly RuleDefinition[] = Object.freeze([...RULE_LIST]);

export function getRule(id: string): RuleDefinition {
  const rule = RULES[id];
  if (!rule) {
    throw new Error(`Unknown rule id: ${id}`);
  }
  return rule;
}
