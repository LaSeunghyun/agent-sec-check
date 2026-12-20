import { existsSync, readFileSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { TOOL_NAME, VERSION } from './version.ts';
import type { Finding, ScanOptions, ScanResult } from './types.ts';
import { SEVERITY_RANK, summarize } from './types.ts';
import { scanAgentConfigs, scanInstructionFiles } from './scanners/agent-config.ts';
import { scanDevServer } from './scanners/dev-server.ts';
import { MAX_FILE_SIZE, SKIPPED_SECRET_FILE_NAMES, walkProject } from './scanners/files.ts';
import { scanEnvFiles } from './scanners/gitignore.ts';
import { scanTextForSecrets } from './scanners/secrets.ts';

function dedupeAndSort(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const unique: Finding[] = [];
  for (const finding of findings) {
    const key = `${finding.ruleId}|${finding.file}|${finding.line}|${finding.match ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(finding);
  }
  unique.sort((a, b) => {
    const severityDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (severityDiff !== 0) return severityDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });
  return unique;
}

/**
 * Run every offline, read-only check against a project directory (and,
 * optionally, a home directory holding user-level agent configs).
 */
export function scanProject(options: ScanOptions): ScanResult {
  const projectDir = path.resolve(options.projectDir);
  if (!existsSync(projectDir) || !statSync(projectDir).isDirectory()) {
    throw new Error(`Project directory not found: ${projectDir}`);
  }
  const homeDir =
    options.homeDir === null ? null : path.resolve(options.homeDir ?? os.homedir());

  const findings: Finding[] = [];
  const files = walkProject(projectDir);

  // 1. Secret patterns across project files.
  for (const file of files) {
    const basename = path.posix.basename(file.relPath).toLowerCase();
    if (SKIPPED_SECRET_FILE_NAMES.has(basename)) continue;
    if (file.size === 0 || file.size > MAX_FILE_SIZE) continue;
    let text: string;
    try {
      text = readFileSync(file.absPath, 'utf8');
    } catch {
      continue;
    }
    scanTextForSecrets(text, file.relPath, findings);
  }

  // 2. Agent / MCP config checks (project-level and home-level).
  scanAgentConfigs({ projectDir, homeDir, findings });
  scanInstructionFiles({ files, findings });

  // 3. Dotenv files vs .gitignore / git index.
  scanEnvFiles({ projectDir, files, findings });

  // 4. Local dev server exposure in vite / next configs and package.json scripts.
  scanDevServer({ projectDir, files, findings });

  // A generic SEC-011 on a line that also produced a structured AGENT-006
  // credential finding is redundant — keep the higher-priority AGENT-006.
  const agentCredentialLines = new Set(
    findings.filter((f) => f.ruleId === 'AGENT-006').map((f) => `${f.file}:${f.line}`),
  );
  const pruned = findings.filter(
    (f) => !(f.ruleId === 'SEC-011' && agentCredentialLines.has(`${f.file}:${f.line}`)),
  );

  const finalFindings = dedupeAndSort(pruned);

  return {
    tool: TOOL_NAME,
    version: VERSION,
    project: projectDir,
    home: homeDir,
    scannedAt: new Date().toISOString(),
    summary: summarize(finalFindings),
    findings: finalFindings,
  };
}
