import assert from 'node:assert/strict';
import { test } from 'node:test';
import { findingsByRule, scanFixture } from './helpers.ts';

test('flags Vite server.host true and non-local host strings', () => {
  const all = scanFixture({
    'vite.config.ts': [
      'export default defineConfig({',
      '  server: {',
      '    host: true,',
      '  },',
      '});',
    ].join('\n'),
  });
  assert.equal(findingsByRule(all, 'DEV-001').length, 1);
  assert.equal(findingsByRule(all, 'DEV-001')[0]?.severity, 'medium');

  const external = scanFixture({
    'vite.config.mjs': "export default { server: { host: '0.0.0.0' } };\n",
  });
  assert.equal(findingsByRule(external, 'DEV-001').length, 1);
  assert.match(findingsByRule(external, 'DEV-001')[0]?.message ?? '', /0\.0\.0\.0/);

  const local = scanFixture({
    'vite.config.ts': "export default { server: { host: 'localhost' } };\n",
  });
  assert.equal(local.findings.length, 0);
});

test('flags Vite fs.strict false as high', () => {
  const result = scanFixture({
    'vite.config.ts': [
      'export default defineConfig({',
      '  server: {',
      '    fs: { strict: false },',
      '  },',
      '});',
    ].join('\n'),
  });
  const findings = findingsByRule(result, 'DEV-002');
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.severity, 'high');
  assert.equal(findings[0]?.line, 3);
});

test('flags broad Vite server.fs.allow entries but not scoped dirs', () => {
  const result = scanFixture({
    'vite.config.ts': [
      'export default defineConfig({',
      '  server: {',
      "    fs: { allow: ['/', '/tmp/project-docs', 'src'] },",
      "    preview: { fs: { allow: ['/home/user'] } },",
      '  },',
      '});',
    ].join('\n'),
  });
  const findings = findingsByRule(result, 'DEV-003');
  assert.equal(findings.length, 2);
  assert.ok(findings.every((f) => f.severity === 'medium'));
  const messages = findings.map((f) => f.message).join('\n');
  assert.match(messages, /"\/"/);
  assert.match(messages, /"\/home\/user"/);
  assert.equal(messages.includes('/tmp/project-docs'), false);
});

test('flags allowedHosts: true and Next allowedDevOrigins wildcard', () => {
  const vite = scanFixture({
    'vite.config.ts': 'export default { server: { allowedHosts: true } };\n',
  });
  assert.equal(findingsByRule(vite, 'DEV-004').length, 1);

  const next = scanFixture({
    'next.config.mjs': "export default { allowedDevOrigins: ['*'] };\n",
  });
  assert.equal(findingsByRule(next, 'DEV-004').length, 1);

  const safe = scanFixture({
    'vite.config.ts': "export default { server: { allowedHosts: ['app.example.com'] } };\n",
  });
  assert.equal(safe.findings.length, 0);
});

test('flags package.json dev scripts that bind all interfaces', () => {
  const pkg = {
    name: 'demo',
    scripts: {
      dev: 'vite --host 0.0.0.0',
      devAll: 'vite --host',
      devNext: 'next dev -H 0.0.0.0',
      devEnv: 'HOST=0.0.0.0 next dev',
      devNextLong: 'next dev --hostname 0.0.0.0',
      devLocal: 'vite --host localhost',
      devLocalEq: 'vite --host=127.0.0.1',
      devDefault: 'next dev',
      build: 'vite build',
    },
  };
  const result = scanFixture({ 'package.json': JSON.stringify(pkg, null, 2) });
  const findings = findingsByRule(result, 'DEV-001');
  assert.equal(findings.length, 5);
  assert.ok(findings.every((f) => f.file === 'package.json' && f.severity === 'medium'));
  const messages = findings.map((f) => f.message).join('\n');
  for (const name of ['dev', 'devAll', 'devNext', 'devEnv', 'devNextLong']) {
    assert.ok(messages.includes(`npm script "${name}"`), `expected finding for ${name}`);
  }
  for (const name of ['devLocal', 'devLocalEq', 'devDefault', 'build']) {
    assert.equal(messages.includes(`"${name}"`), false, `unexpected finding for ${name}`);
  }
});

test('a clean Vite + Next project produces no dev-server findings', () => {
  const result = scanFixture({
    'vite.config.ts': [
      'export default defineConfig({',
      '  server: {',
      '    host: false,',
      '    fs: { strict: true, allow: [searchForWorkspaceRoot(process.cwd())] },',
      '  },',
      '});',
    ].join('\n'),
    'next.config.js': "module.exports = { allowedDevOrigins: ['local.example.com'] };\n",
    'package.json': JSON.stringify({ scripts: { dev: 'vite', start: 'next start' } }, null, 2),
  });
  assert.equal(result.findings.length, 0);
});
