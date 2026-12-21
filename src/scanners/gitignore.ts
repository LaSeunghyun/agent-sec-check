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
        if (glob[i + 2] === '/') {
          // "**/" matches zero or more directories (at the start or in the middle)
          regex += '(?:.*/)?';
          i += 2;
        } else {
          // A trailing "**" (or any other "**") matches everything inside
          regex += '.*';
          i += 1;
        }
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

interface GitignorePatternMatch {
  /** the pattern matches the file at relFromDir itself */
  file: boolean;
  /** the pattern matches one of the file's parent directories */
  dir: boolean;
}

/**
 * Match one .gitignore pattern against a file path (relative to the .gitignore
 * directory) the way git does: directory-only patterns (trailing "/") and
 * patterns naming a directory cover every file below it, a pattern with no
 * slash (other than a trailing one) matches at any depth, and any slash
 * (including a leading one) anchors the pattern to the .gitignore directory.
 */
function matchGitignorePattern(pattern: string, relFromDir: string): GitignorePatternMatch {
  const none: GitignorePatternMatch = { file: false, dir: false };
  const dirOnly = pattern.endsWith('/');
  let p = dirOnly ? pattern.replace(/\/+$/, '') : pattern;
  if (p.length === 0) return none;

  // A slash anywhere (leading or in the middle) anchors the pattern; strip the
  // leading one before building the regex but remember that it was anchored.
  const anchoredToRoot = p.includes('/');
  if (p.startsWith('/')) p = p.slice(1);
  if (p.length === 0) return none;
  const regex = globToRegExp(p);
  const matches = (candidate: string): boolean =>
    regex.test(anchoredToRoot ? candidate : (candidate.split('/').pop() ?? candidate));

  const parts = relFromDir.split('/');
  parts.pop();
  const dir = parts.some((_, index) => matches(parts.slice(0, index + 1).join('/')));
  return {
    file: !dirOnly && matches(relFromDir),
    dir,
  };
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

  let fileIgnored = false;
  let dirExcluded = false;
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
      if (pattern.length === 0) continue;

      const match = matchGitignorePattern(pattern, relFromDir);
      if (!match.file && !match.dir) continue;
      if (negated) {
        if (match.dir) dirExcluded = false;
        // git cannot re-include a file whose parent directory is excluded
        if (match.file && !dirExcluded) fileIgnored = false;
      } else {
        if (match.dir) dirExcluded = true;
        if (match.file) fileIgnored = true;
      }
    }
    // git never reads a .gitignore inside an excluded directory
    if (dirExcluded) break;
  }
  return dirExcluded || fileIgnored;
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
