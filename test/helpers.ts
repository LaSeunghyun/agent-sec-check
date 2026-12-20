import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanProject } from '../src/scanner.ts';
import type { Finding, ScanResult } from '../src/types.ts';

export interface Fixture {
  base: string;
  dir: string;
  home: string;
  cleanup(): void;
}

export function writeTree(root: string, files: Record<string, string>): void {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(root, relPath);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content, 'utf8');
  }
}

export function createFixture(
  files: Record<string, string>,
  homeFiles: Record<string, string> = {},
): Fixture {
  const base = mkdtempSync(path.join(os.tmpdir(), 'agent-sec-check-'));
  const dir = path.join(base, 'project');
  const home = path.join(base, 'home');
  mkdirSync(dir, { recursive: true });
  mkdirSync(home, { recursive: true });
  writeTree(dir, files);
  writeTree(home, homeFiles);
  return {
    base,
    dir,
    home,
    cleanup: () => rmSync(base, { recursive: true, force: true }),
  };
}

export function scanFixture(
  files: Record<string, string>,
  homeFiles: Record<string, string> = {},
  options: { homeDir?: string | null } = {},
): ScanResult {
  const fixture = createFixture(files, homeFiles);
  try {
    return scanProject({
      projectDir: fixture.dir,
      homeDir: options.homeDir === undefined ? fixture.home : options.homeDir,
    });
  } finally {
    fixture.cleanup();
  }
}

export function findingsByRule(result: ScanResult, ruleId: string): Finding[] {
  return result.findings.filter((finding) => finding.ruleId === ruleId);
}

export function ruleIds(result: ScanResult): string[] {
  return result.findings.map((finding) => finding.ruleId);
}

// -----------------------------------------------------------------------------
// Synthetic fake secret builders.
// Every token is assembled from fragments at runtime so no contiguous
// credential-shaped literal ever lives in the repository (which also keeps the
// scanner's own self-scan clean). None of these are real credentials.
// -----------------------------------------------------------------------------

export const fakeAnthropicKey = (): string =>
  ['sk', 'ant', 'api03', 'FakeKey' + 'A1b2C3d4E5f6G7h8I9j0K1l2'].join('-');

export const fakeOpenAiKey = (): string =>
  ['sk', 'proj', 'FakeOpenAiKey' + 'A1b2C3d4E5f6G7h8I9j0'].join('-');

export const fakeGithubPat = (): string => 'ghp_' + 'FAKE'.repeat(9);

export const fakeGithubFineGrained = (): string => 'github_pat_' + 'FAKE'.repeat(6) + '11';

export const fakeAwsKeyId = (): string => 'AKIA' + 'FAKE'.repeat(4);

export const fakeGoogleApiKey = (): string => 'AIza' + 'FAKE'.repeat(8) + 'Ab1';

export const fakeSlackToken = (): string => 'xoxb-' + '1234567890-' + 'FakeSlackToken';

export const fakeStripeKey = (): string => 'sk_live_' + 'FAKE'.repeat(6);

export const fakePrivateKeyHeader = (): string => '-----BEGIN ' + 'RSA ' + 'PRIVATE KEY-----';

export const genericSecretValue = (): string => ['Zx9K', 'm2Qp', '7Wv4', 'Tn8R'].join('');

export const fakeMcpCredential = (): string => ['mcp-token-', '9f8e7d6c', '5b4a2f1e'].join('');

export function makeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = Buffer.from('fake-signature-not-a-real-key-1234567890').toString('base64url');
  return `${header}.${body}.${signature}`;
}
