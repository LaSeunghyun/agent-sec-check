import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { createFinding } from '../rules/finding.ts';
import type { Finding } from '../types.ts';
import type { ProjectFile } from './files.ts';

function isEnvFile(basename: string): boolean {
  if (!/^\.env(?:\..+)?$/.test(basename)) return false;
  return !/\.(?:example|sample|template|dist)$/i.test(basename);
}

function globToRegExp(glob: string): RegExp {
  let regex = '';
  for (let i = 0; i < glob.length; i += 1) {
    const ch = glob[i] ?? '';
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        regex += '.*';
        i += 1;
        if (glob[i + 1] === '/') i += 1;
      } else {
        regex += '[^/]*';
      }
    } else if (ch === '?') {
      regex += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      regex += `\\${ch}`;
    } else {
      regex += ch;
    }
  }
  return new RegExp(`^${regex}$`);
}

function matchesGitignorePattern(pattern: string, relPath: string): boolean {
  let p = pattern.trim();
  if (p.length === 0) return false;
  if (p.endsWith('/')) return false; // directory-only patterns never match a file

  const basename = relPath.split('/').pop() ?? relPath;

  // "**/foo" matches foo at any depth (including the root)
  if (p.startsWith('**/')) {
    p = p.slice(3);
  }

  const anchored = p.startsWith('/');
  if (anchored) p = p.slice(1);

  if (p.includes('/')) {
    return globToRegExp(p).test(relPath);
  }
  return globToRegExp(p).test(basename);
}

function isIgnoredByGitignore(
  projectDir: string,
  relPath: string,
  files: readonly ProjectFile[],
  gitignoreCache: Map<string, string | null>,
): boolean {
  const dirName = path.posix.dirname(relPath);
  const chain = [''];
  if (dirName !== '.') {
    const segments = dirName.split('/');
    let prefix = '';
    for (const segment of segments) {
      prefix = prefix ? `${prefix}/${segment}` : segment;
      chain.push(prefix);
    }
  }

  let ignored = false;
  for (const dir of chain) {
    const giRel = dir ? `${dir}/.gitignore` : '.gitignore';
    const giFile = files.find((file) => file.relPath === giRel);
    if (!giFile) continue;
    let text = gitignoreCache.get(giFile.absPath);
    if (text === undefined) {
      try {
        text = readFileSync(giFile.absPath, 'utf8');
      } catch {
        text = null;
      }
      gitignoreCache.set(giFile.absPath, text);
    }
    if (text === null) continue;

    const relFromDir = dir ? relPath.slice(dir.length + 1) : relPath;
    for (const rawLine of text.split(/\r?\n/)) {
      let pattern = rawLine.trim();
      if (pattern.length === 0 || pattern.startsWith('#')) continue;
      let negated = false;
      if (pattern.startsWith('!')) {
        negated = true;
        pattern = pattern.slice(1).trim();
      } else if (pattern.startsWith('\\#') || pattern.startsWith('\\!')) {
        pattern = pattern.slice(1);
      }
      if (matchesGitignorePattern(pattern, relFromDir)) {
        ignored = !negated;
      }
    }
  }
  return ignored;
}

function isTrackedByGit(projectDir: string, relPath: string): boolean {
  const result = spawnSync('git', ['-C', projectDir, 'ls-files', '--error-unmatch', '--', relPath], {
    stdio: 'ignore',
    timeout: 3000,
  });
  return result.status === 0;
}

/**
 * Flag dotenv files that exist in the project but are not excluded by
 * .gitignore, or that are already tracked by git.
 */
export function scanEnvFiles(options: {
  projectDir: string;
  files: readonly ProjectFile[];
  findings: Finding[];
}): void {
  const envFiles = options.files.filter((file) => isEnvFile(path.posix.basename(file.relPath)));
  if (envFiles.length === 0) return;

  const gitignoreCache = new Map<string, string | null>();

  for (const envFile of envFiles) {
    const ignored = isIgnoredByGitignore(options.projectDir, envFile.relPath, options.files, gitignoreCache);
    if (!ignored) {
      options.findings.push(
        createFinding('ENV-001', {
          file: envFile.relPath,
          line: 1,
          message: `${envFile.relPath} exists but no .gitignore pattern excludes it; git add . could commit real credentials.`,
        }),
      );
    }
    if (isTrackedByGit(options.projectDir, envFile.relPath)) {
      options.findings.push(
        createFinding('ENV-002', {
          file: envFile.relPath,
          line: 1,
          message: `${envFile.relPath} is tracked by git; its values are likely already in repository history.`,
        }),
      );
    }
  }
}
