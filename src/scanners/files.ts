import { readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { toPosix } from '../utils/text.ts';

export const MAX_FILE_SIZE = 1024 * 1024; // 1 MB

export const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.turbo',
  'coverage',
  '.cache',
  'out',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.idea',
  '.svelte-kit',
  '.nuxt',
  '.parcel-cache',
]);

export const SKIPPED_SECRET_FILE_NAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
]);

export const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.bmp',
  '.avif',
  '.pdf',
  '.zip',
  '.gz',
  '.tgz',
  '.tar',
  '.bz2',
  '.xz',
  '.7z',
  '.rar',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.mp3',
  '.mp4',
  '.mov',
  '.avi',
  '.mkv',
  '.wav',
  '.ogg',
  '.flac',
  '.class',
  '.jar',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.wasm',
  '.sqlite',
  '.sqlite3',
  '.db',
  '.bin',
  '.dat',
  '.pyc',
  '.o',
  '.a',
]);

export interface ProjectFile {
  absPath: string;
  /** Posix path relative to the project root. */
  relPath: string;
  size: number;
}

/** Recursively list project files, skipping dependency/build/binary blobs. */
export function walkProject(root: string): ProjectFile[] {
  const files: ProjectFile[] = [];

  const visit = (dir: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        visit(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      if (BINARY_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) continue;
      let size = 0;
      try {
        size = statSync(abs).size;
      } catch {
        continue;
      }
      if (size > MAX_FILE_SIZE) continue;
      files.push({ absPath: abs, relPath: toPosix(path.relative(root, abs)), size });
    }
  };

  visit(root);
  return files;
}
