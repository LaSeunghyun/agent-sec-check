import assert from 'node:assert/strict';
import { test } from 'node:test';
import { maskSecret } from '../src/utils/mask.ts';

test('maskSecret keeps a provider prefix and the last 4 characters', () => {
  const anthropic = 'sk-ant-' + 'FAKE'.repeat(8) + 'WXYZ';
  assert.equal(maskSecret(anthropic), 'sk-ant-***...WXYZ');

  const openai = 'sk-proj-' + 'FAKE'.repeat(8) + 'abcd';
  assert.equal(maskSecret(openai), 'sk-proj-***...abcd');

  const github = 'ghp_' + 'FAKE'.repeat(9);
  assert.equal(maskSecret(github), 'ghp_***...FAKE');

  const fineGrained = 'github_pat_' + 'FAKE'.repeat(6) + '99';
  assert.equal(maskSecret(fineGrained), 'github_pat_***...KE99');

  const aws = 'AKIA' + 'FAKE'.repeat(4);
  assert.equal(maskSecret(aws), 'AKIA***...FAKE');

  const unknown = 'Zx9Km2Qp7Wv4Tn8R';
  assert.equal(maskSecret(unknown), 'Zx***...Tn8R');
});

test('maskSecret fully hides short values and never returns the raw input', () => {
  assert.equal(maskSecret('abc'), '***');
  assert.equal(maskSecret('12345678'), '***');
  assert.equal(maskSecret(''), '');

  const secret = 'sk-ant-' + 'FAKE'.repeat(8) + '1234';
  const masked = maskSecret(secret);
  assert.notEqual(masked, secret);
  assert.equal(masked.includes(secret), false);
  // Only the first 7 (prefix) and last 4 characters survive
  assert.equal(masked.includes('FAKE'), false);
});
