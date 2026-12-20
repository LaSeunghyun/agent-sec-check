import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanFixture, findingsByRule } from './helpers.ts';
import {
  fakeAnthropicKey,
  fakeAwsKeyId,
  fakeGithubFineGrained,
  fakeGithubPat,
  fakeGoogleApiKey,
  fakeOpenAiKey,
  fakePrivateKeyHeader,
  fakeSlackToken,
  fakeStripeKey,
  genericSecretValue,
  makeJwt,
} from './helpers.ts';

test('detects provider secret patterns with the expected rule ids and severities', () => {
  const files = {
    'src/secrets.ts': [
      `export const a = "${fakeAnthropicKey()}";`,
      `export const o = "${fakeOpenAiKey()}";`,
      `export const g = "${fakeGithubPat()}";`,
      `export const g2 = "${fakeGithubFineGrained()}";`,
      `export const w = "${fakeAwsKeyId()}";`,
      `export const go = "${fakeGoogleApiKey()}";`,
      `export const s = "${fakeSlackToken()}";`,
      `export const st = "${fakeStripeKey()}";`,
      `const pem = "\\n${fakePrivateKeyHeader()}\\nFAKEKEYBODYDATA\\n";`,
    ].join('\n'),
  };

  const result = scanFixture(files);

  const expectations: Array<[string, string]> = [
    ['SEC-001', 'critical'],
    ['SEC-002', 'critical'],
    ['SEC-003', 'critical'],
    ['SEC-004', 'high'],
    ['SEC-005', 'critical'],
    ['SEC-006', 'critical'],
    ['SEC-007', 'critical'],
    ['SEC-008', 'critical'],
  ];

  for (const [ruleId, severity] of expectations) {
    const matches = findingsByRule(result, ruleId);
    assert.ok(matches.length >= 1, `expected at least one ${ruleId} finding`);
    assert.equal(matches[0]?.severity, severity, `${ruleId} severity`);
    assert.equal(matches[0]?.file, 'src/secrets.ts');
    assert.ok((matches[0]?.line ?? 0) >= 1);
  }

  // SEC-003 fires for both ghp_ and github_pat_
  assert.equal(findingsByRule(result, 'SEC-003').length, 2);
  assert.equal(result.summary.total, result.findings.length);
});

test('masks every secret and never emits raw values', () => {
  const rawAnthropic = fakeAnthropicKey();
  const rawGithub = fakeGithubPat();
  const rawOpenAi = fakeOpenAiKey();

  const result = scanFixture({
    'src/config.ts': [
      `const a = "${rawAnthropic}";`,
      `const g = "${rawGithub}";`,
      `const o = "${rawOpenAi}";`,
    ].join('\n'),
  });

  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes(rawAnthropic), false, 'raw Anthropic key leaked');
  assert.equal(serialized.includes(rawGithub), false, 'raw GitHub token leaked');
  assert.equal(serialized.includes(rawOpenAi), false, 'raw OpenAI key leaked');

  const anthropic = findingsByRule(result, 'SEC-001')[0];
  assert.equal(anthropic?.match, `sk-ant-***...${rawAnthropic.slice(-4)}`);

  const github = findingsByRule(result, 'SEC-003')[0];
  assert.equal(github?.match, `ghp_***...${rawGithub.slice(-4)}`);

  const openai = findingsByRule(result, 'SEC-002')[0];
  assert.equal(openai?.match, `sk-proj-***...${rawOpenAi.slice(-4)}`);

  const privateKey = scanFixture({
    'keys/id_rsa': fakePrivateKeyHeader() + '\nFAKEKEYBODY\n',
  });
  const pemFinding = findingsByRule(privateKey, 'SEC-008')[0];
  assert.equal(pemFinding?.match, '-----BEGIN ***PRIVATE KEY-----');
});

test('classifies Supabase service_role JWTs as critical and other JWTs as high', () => {
  const serviceJwt = makeJwt({ role: 'service_role', iss: 'supabase' });
  const userJwt = makeJwt({ role: 'authenticated', sub: 'FAKEUSER' });

  const result = scanFixture({
    'src/supabase.ts': [
      `const admin = "${serviceJwt}";`,
      `const user = "${userJwt}";`,
    ].join('\n'),
  });

  const serviceFindings = findingsByRule(result, 'SEC-010');
  assert.equal(serviceFindings.length, 1);
  assert.equal(serviceFindings[0]?.severity, 'critical');
  assert.equal(serviceFindings[0]?.line, 1);
  assert.ok(serviceFindings[0]?.match?.startsWith('eyJ***...'));

  const jwts = findingsByRule(result, 'SEC-009');
  assert.equal(jwts.length, 1);
  assert.equal(jwts[0]?.severity, 'high');
  assert.equal(jwts[0]?.line, 2);

  // service_role token only appears as SEC-010, not also SEC-009
  assert.equal(
    result.findings.filter((f) => f.category === 'secrets').length,
    2,
  );

  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes(serviceJwt), false);
  assert.equal(serialized.includes(userJwt), false);
});

test('detects generic secret assignments but skips placeholders and low-entropy values', () => {
  const value = genericSecretValue();
  const files = {
    'src/db.ts': [
      `const api_key = "${value}";`,
      'const cfg = { API_KEY: "${process.env.API_KEY}" };',
      'const password = "your_password_goes_here_12345";',
      'const token = "aaaaaaaaaaaaaaaaaaaa";',
      'const apiKey = "https://example.com/some/long/path";',
      'const secret = "FAKE_PLACEHOLDER_VALUE_1234";',
    ].join('\n'),
  };

  const result = scanFixture(files);
  const generic = findingsByRule(result, 'SEC-011');
  assert.equal(generic.length, 1);
  assert.equal(generic[0]?.severity, 'medium');
  assert.equal(generic[0]?.line, 1);
  assert.ok(generic[0]?.match?.includes('***...'));
  assert.equal(JSON.stringify(result).includes(value), false);
});

test('does not double report generic assignments that overlap a provider pattern', () => {
  const raw = fakeGithubPat();
  const result = scanFixture({
    'src/a.ts': `const GITHUB_TOKEN = "${raw}";`,
  });
  assert.equal(findingsByRule(result, 'SEC-003').length, 1);
  assert.equal(findingsByRule(result, 'SEC-011').length, 0);
});

test('skips lock files, node_modules, .git, and binary files', () => {
  const raw = fakeGithubPat();
  const result = scanFixture({
    'package-lock.json': `{"token": "${raw}"}`,
    'node_modules/pkg/index.js': `const t = "${raw}";`,
    'assets/logo.png': raw,
    '.git/config': `token = "${raw}"`,
  });
  assert.equal(result.findings.length, 0);
});

test('skips files larger than 1 MB', () => {
  const raw = fakeGithubPat();
  const big = `${'// padding line\n'.repeat(80000)}const t = "${raw}";\n`;
  assert.ok(big.length > 1024 * 1024);
  const result = scanFixture({ 'src/big.ts': big });
  assert.equal(findingsByRule(result, 'SEC-003').length, 0);
});
