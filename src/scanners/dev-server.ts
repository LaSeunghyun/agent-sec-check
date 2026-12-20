import { readFileSync } from 'node:fs';
import path from 'node:path';
import { createFinding } from '../rules/finding.ts';
import type { Finding } from '../types.ts';
import { findLine, isRecord, lineNumberAt } from '../utils/text.ts';
import type { ProjectFile } from './files.ts';

const VITE_CONFIG = /^vite\.config\.[cm]?[jt]sx?$/;
const NEXT_CONFIG = /^next\.config\.[cm]?[jt]s$/;

const LOCAL_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  '127.0.0.1',
  '::1',
  '[::1]',
  '0:0:0:0:0:0:0:1',
]);

const DEV_SERVER_TOOL =
  /\b(?:vite|next|nuxt|astro|webpack|remix|ng|parcel|storybook|svelte-kit)\b/i;

function isLocalHost(value: string): boolean {
  return LOCAL_HOSTS.has(value.trim().toLowerCase());
}

/**
 * Inspect vite.config.*, next.config.*, and root package.json scripts for
 * settings that expose a local dev server to the LAN or the whole filesystem.
 */
export function scanDevServer(options: {
  projectDir: string;
  files: readonly ProjectFile[];
  findings: Finding[];
}): void {
  const rootFiles = options.files.filter((file) => !file.relPath.includes('/'));

  for (const file of rootFiles) {
    const name = path.posix.basename(file.relPath);
    if (VITE_CONFIG.test(name) || NEXT_CONFIG.test(name)) {
      let text: string;
      try {
        text = readFileSync(file.absPath, 'utf8');
      } catch {
        continue;
      }
      if (VITE_CONFIG.test(name)) checkViteConfig(text, file.relPath, options.findings);
      if (NEXT_CONFIG.test(name)) checkNextConfig(text, file.relPath, options.findings);
    } else if (name === 'package.json') {
      let text: string;
      try {
        text = readFileSync(file.absPath, 'utf8');
      } catch {
        continue;
      }
      checkPackageJson(text, file.relPath, options.findings);
    }
  }
}

function checkViteConfig(text: string, file: string, findings: Finding[]): void {
  // DEV-001 — host: true or a non-local host string
  const hostRegex = /\bhost\s*:\s*(true\b|['"`]([^'"`\n]+)['"`])/g;
  const hostLines = new Set<number>();
  let hostMatch: RegExpExecArray | null;
  while ((hostMatch = hostRegex.exec(text)) !== null) {
    const isTrue = hostMatch[1] === 'true';
    const hostValue = hostMatch[2] ?? '';
    if (!isTrue && isLocalHost(hostValue)) continue;
    const line = lineNumberAt(text, hostMatch.index);
    if (hostLines.has(line)) continue;
    hostLines.add(line);
    findings.push(
      createFinding('DEV-001', {
        file,
        line,
        message: `Vite server.host is set to ${isTrue ? 'true (all interfaces)' : `"${hostValue}"`}, exposing the dev server beyond localhost.`,
      }),
    );
  }

  // DEV-002 — fs: { strict: false }
  const strictMatch = /\bfs\s*:\s*\{[\s\S]{0,160}?\bstrict\s*:\s*false\b/.exec(text);
  if (strictMatch) {
    const strictIdx = strictMatch.index + strictMatch[0].lastIndexOf('strict');
    findings.push(
      createFinding('DEV-002', {
        file,
        line: lineNumberAt(text, strictIdx),
        message: 'server.fs.strict: false disables Vite filesystem access restrictions.',
      }),
    );
  }

  // DEV-003 — overly broad fs.allow entries
  const allowRegex = /\ballow\s*:\s*\[([\s\S]{0,400}?)\]/g;
  let allowMatch: RegExpExecArray | null;
  const reportedAllowLines = new Set<number>();
  while ((allowMatch = allowRegex.exec(text)) !== null) {
    const block = allowMatch[1] ?? '';
    const blockOffset = allowMatch.index + allowMatch[0].indexOf(block);
    for (const rawEntry of block.split(',')) {
      const entry = rawEntry.trim();
      if (entry.length === 0) continue;
      const quoted = /^['"`](.*)['"`]$/.exec(entry);
      const value = quoted ? (quoted[1] ?? '') : entry;
      if (!isBroadAllowEntry(value, entry)) continue;
      const offsetInBlock = block.indexOf(rawEntry);
      const line = lineNumberAt(text, blockOffset + Math.max(0, offsetInBlock));
      if (reportedAllowLines.has(line)) continue;
      reportedAllowLines.add(line);
      findings.push(
        createFinding('DEV-003', {
          file,
          line,
          message: `server.fs.allow includes the broad path "${value}".`,
        }),
      );
    }
  }

  // DEV-004 — allowedHosts: true / ['*']
  const allowedHostsRegex = /\ballowedHosts\s*:\s*(true\b|\[[^\]]*['"]\*['"][^\]]*\])/g;
  let allowedMatch: RegExpExecArray | null;
  while ((allowedMatch = allowedHostsRegex.exec(text)) !== null) {
    findings.push(
      createFinding('DEV-004', {
        file,
        line: lineNumberAt(text, allowedMatch.index),
        message: 'server.allowedHosts accepts any host (DNS rebinding risk).',
      }),
    );
  }
}

function isBroadAllowEntry(value: string, rawEntry: string): boolean {
  if (/\bos\.homedir\s*\(\s*\)/.test(rawEntry)) return true;
  const v = value.trim();
  if (
    ['/', '~', '/*', '..', '$HOME', '${HOME}', 'C:\\', 'C:/', '/home', '/Users', '/root'].includes(v)
  ) {
    return true;
  }
  if (/^(?:\$HOME|\$\{HOME\})(?:[\\/]|$)/.test(v)) return true;
  if (v === '~' || v.startsWith('~/')) return true;
  if (/^\/(?:home|Users|root)(?:\/|$)/.test(v)) return true;
  return false;
}

function checkNextConfig(text: string, file: string, findings: Finding[]): void {
  const regex = /\ballowedDevOrigins\s*:\s*\[[^\]]*['"]\*['"][^\]]*\]/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text)) !== null) {
    findings.push(
      createFinding('DEV-004', {
        file,
        line: lineNumberAt(text, match.index),
        message: 'allowedDevOrigins includes "*", so any origin can reach the dev server.',
      }),
    );
  }
}

function findHostExposures(script: string): string[] {
  const exposures: string[] = [];
  const tokens = script.split(/\s+/).filter(Boolean);
  const usesDevServer = DEV_SERVER_TOOL.test(script);

  for (let i = 0; i < tokens.length; i += 1) {
    const token = (tokens[i] ?? '').replace(/^["']|["']$/g, '');

    const envMatch = /^(?:HOST|HOSTNAME)=(.*)$/.exec(token);
    if (envMatch) {
      const value = (envMatch[1] ?? '').replace(/^["']|["']$/g, '');
      if (value.length > 0 && !isLocalHost(value)) {
        exposures.push(`HOST=${value}`);
      }
      continue;
    }

    if (!usesDevServer) continue;

    for (const flag of ['--host', '--hostname', '-H']) {
      if (token === flag) {
        const next = (tokens[i + 1] ?? '').replace(/^["']|["']$/g, '');
        if (next.length === 0 || next.startsWith('-') || !isLocalHost(next)) {
          exposures.push(next.length > 0 && !next.startsWith('-') ? `${flag} ${next}` : `${flag} (all interfaces)`);
        }
      } else if (token.startsWith(`${flag}=`)) {
        const value = token.slice(flag.length + 1).replace(/^["']|["']$/g, '');
        if (!isLocalHost(value)) exposures.push(`${flag}=${value}`);
      }
    }
  }

  return exposures;
}

function checkPackageJson(text: string, file: string, findings: Finding[]): void {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return;
  }
  if (!isRecord(data)) return;
  const scripts = data['scripts'];
  if (!isRecord(scripts)) return;

  for (const [name, script] of Object.entries(scripts)) {
    if (typeof script !== 'string') continue;
    const exposures = findHostExposures(script);
    if (exposures.length === 0) continue;
    const unique = [...new Set(exposures)];
    findings.push(
      createFinding('DEV-001', {
        file,
        line: findLine(text, JSON.stringify(name)),
        message: `npm script "${name}" exposes the dev server (${unique.join(', ')}).`,
      }),
    );
  }
}
