import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { scanProject } from '../src/scanner.ts';
import { createFixture, findingsByRule, scanFixture } from './helpers.ts';

test('flags .env when .gitignore is missing', () => {
  const result = scanFixture({ '.env': 'APP_MODE=development\n' });
  const findings = findingsByRule(result, 'ENV-001');
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.severity, 'high');
  assert.equal(findings[0]?.file, '.env');
});

test('requires an exact match: .env does not ignore .env.local', () => {
  const files = {
    '.gitignore': '.env\n',
    '.env': 'APP_MODE=development\n',
    '.env.local': 'APP_MODE=local\n',
  };
  const result = scanFixture(files);
  const findings = findingsByRule(result, 'ENV-001');
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.file, '.env.local');
});

test('accepts .env* and .env.* patterns', () => {
  for (const pattern of ['.env*', '.env\n.env.local\n', '**/.env*']) {
    const result = scanFixture({
      '.gitignore': `${pattern}\n!.env.example\n`,
      '.env': 'APP_MODE=development\n',
      '.env.local': 'APP_MODE=local\n',
    });
    assert.equal(
      findingsByRule(result, 'ENV-001').length,
      0,
      `pattern "${pattern}" should ignore env files`,
    );
  }

  // `.env.*` covers .env.local / .env.production but not the bare `.env`
  const dotted = scanFixture({
    '.gitignore': '.env.*\n',
    '.env': 'APP_MODE=development\n',
    '.env.local': 'APP_MODE=local\n',
    '.env.production': 'APP_MODE=production\n',
  });
  const dottedFindings = findingsByRule(dotted, 'ENV-001');
  assert.equal(dottedFindings.length, 1);
  assert.equal(dottedFindings[0]?.file, '.env');
});

test('handles anchored patterns, comments, and negation', () => {
  const anchored = scanFixture({
    '.gitignore': '/.env\n',
    '.env': 'APP_MODE=development\n',
    '.env.local': 'APP_MODE=local\n',
  });
  const anchoredFindings = findingsByRule(anchored, 'ENV-001');
  assert.equal(anchoredFindings.length, 1);
  assert.equal(anchoredFindings[0]?.file, '.env.local');

  const negated = scanFixture({
    '.gitignore': '# env files\n.env*\n!.env\n',
    '.env': 'APP_MODE=development\n',
  });
  const negatedFindings = findingsByRule(negated, 'ENV-001');
  assert.equal(negatedFindings.length, 1);
  assert.equal(negatedFindings[0]?.file, '.env');
});

test('handles nested .env files and nested .gitignore files', () => {
  const uncovered = scanFixture({
    'apps/web/.env': 'APP_MODE=web\n',
  });
  assert.equal(findingsByRule(uncovered, 'ENV-001').length, 1);

  const rootCovered = scanFixture({
    '.gitignore': '.env*\n',
    'apps/web/.env': 'APP_MODE=web\n',
  });
  assert.equal(findingsByRule(rootCovered, 'ENV-001').length, 0);

  const nestedCovered = scanFixture({
    'apps/web/.gitignore': '.env.local\n',
    'apps/web/.env.local': 'APP_MODE=web\n',
  });
  assert.equal(findingsByRule(nestedCovered, 'ENV-001').length, 0);
});

test('honors directory-only patterns and patterns naming a directory', () => {
  const cases: Array<[string, string]> = [
    ['secrets/\n', 'secrets/.env'],
    ['/secrets/\n', 'secrets/.env'],
    ['apps/web/\n', 'apps/web/.env'],
    ['web/\n', 'apps/web/.env'],
    ['secrets\n', 'secrets/.env'],
    ['apps/web\n', 'apps/web/.env'],
    ['**/secrets/\n', 'apps/secrets/.env'],
  ];
  for (const [gitignore, envFile] of cases) {
    const result = scanFixture({ '.gitignore': gitignore, [envFile]: 'APP_MODE=development\n' });
    assert.equal(
      findingsByRule(result, 'ENV-001').length,
      0,
      `pattern "${gitignore.trim()}" should ignore ${envFile}`,
    );
  }

  // An anchored directory pattern only covers the root directory.
  const anchored = scanFixture({
    '.gitignore': '/secrets/\n',
    'apps/secrets/.env': 'APP_MODE=development\n',
  });
  const anchoredFindings = findingsByRule(anchored, 'ENV-001');
  assert.equal(anchoredFindings.length, 1);
  assert.equal(anchoredFindings[0]?.file, 'apps/secrets/.env');
});

test('handles ** segments in the middle of a pattern', () => {
  const cases: Array<[string, string]> = [
    ['**/web/.env\n', 'apps/web/.env'],
    ['**/foo\n', 'app/foo/x/.env'],
    ['a/**/b.env\n', 'a/b.env'],
    ['a/**/b.env\n', 'a/x/y/b.env'],
    ['app/foo/**\n', 'app/foo/.env'],
  ];
  for (const [gitignore, envFile] of cases) {
    const result = scanFixture({ '.gitignore': gitignore, [envFile]: 'APP_MODE=development\n' });
    assert.equal(
      findingsByRule(result, 'ENV-001').length,
      0,
      `pattern "${gitignore.trim()}" should ignore ${envFile}`,
    );
  }
});

test('a leading slash anchors the pattern to the .gitignore directory', () => {
  const result = scanFixture({
    '.gitignore': '/.env\n',
    '.env': 'APP_MODE=root\n',
    'sub/.env': 'APP_MODE=sub\n',
  });
  const findings = findingsByRule(result, 'ENV-001');
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.file, 'sub/.env');
});

test('negation cannot re-include a file inside an excluded directory', () => {
  const excluded = scanFixture({
    '.gitignore': 'secrets/\n!secrets/.env\n',
    'secrets/.env': 'APP_MODE=development\n',
  });
  assert.equal(findingsByRule(excluded, 'ENV-001').length, 0);

  // Only the directory's contents are excluded here, so the negation works.
  const reIncluded = scanFixture({
    '.gitignore': 'secrets/*\n!secrets/.env\n',
    'secrets/.env': 'APP_MODE=development\n',
  });
  const reIncludedFindings = findingsByRule(reIncluded, 'ENV-001');
  assert.equal(reIncludedFindings.length, 1);
  assert.equal(reIncludedFindings[0]?.file, 'secrets/.env');
});

test('nested .gitignore directory patterns apply inside that directory', () => {
  const result = scanFixture({
    'sub/.gitignore': 'secrets/\n',
    'sub/secrets/.env': 'APP_MODE=development\n',
  });
  assert.equal(findingsByRule(result, 'ENV-001').length, 0);
});

test('ignores .env.example, .env.sample and .env.template', () => {
  const result = scanFixture({
    '.env.example': 'APP_MODE=development\n',
    '.env.sample': 'APP_MODE=development\n',
    '.env.template': 'APP_MODE=development\n',
  });
  assert.equal(result.findings.length, 0);
});

test('flags env files that are already tracked by git as critical (ENV-002)', () => {
  const fixture = createFixture({
    '.gitignore': '.env*\n',
    '.env': 'APP_MODE=development\n',
  });
  try {
    execFileSync('git', ['-C', fixture.dir, 'init', '-q']);
    execFileSync('git', ['-C', fixture.dir, 'add', '-f', '.env']);
    const result = scanProject({ projectDir: fixture.dir, homeDir: null });
    const tracked = findingsByRule(result, 'ENV-002');
    assert.equal(tracked.length, 1);
    assert.equal(tracked[0]?.severity, 'critical');
    assert.equal(tracked[0]?.file, '.env');
    // ignored by .gitignore, so ENV-001 must not also fire
    assert.equal(findingsByRule(result, 'ENV-001').length, 0);
  } finally {
    fixture.cleanup();
  }
});
