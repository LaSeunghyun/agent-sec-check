import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseArgs } from '../src/args.ts';

test('parses a basic scan invocation', () => {
  const parsed = parseArgs(['scan']);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  assert.equal(parsed.options.command, 'scan');
  assert.equal(parsed.options.dir, '.');
  assert.equal(parsed.options.home, undefined);
  assert.equal(parsed.options.json, false);
  assert.equal(parsed.options.failOn, null);
  assert.equal(parsed.options.noColor, false);
});

test('parses all scan options in both space and equals forms', () => {
  const parsed = parseArgs([
    'scan',
    'my-app',
    '--home',
    '/tmp/fake-home',
    '--json',
    '--fail-on',
    'high',
    '--no-color',
  ]);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  assert.equal(parsed.options.dir, 'my-app');
  assert.equal(parsed.options.home, '/tmp/fake-home');
  assert.equal(parsed.options.json, true);
  assert.equal(parsed.options.failOn, 'high');
  assert.equal(parsed.options.noColor, true);

  const equals = parseArgs(['scan', '--home=/tmp/h', '--fail-on=medium', '--no-home']);
  assert.equal(equals.ok, true);
  if (!equals.ok) return;
  assert.equal(equals.options.home, null);
  assert.equal(equals.options.failOn, 'medium');
});

test('handles help and version', () => {
  const help = parseArgs([]);
  assert.equal(help.ok, true);
  if (help.ok) assert.equal(help.options.command, 'help');

  const helpFlag = parseArgs(['scan', '--help']);
  assert.equal(helpFlag.ok, true);
  if (helpFlag.ok) assert.equal(helpFlag.options.command, 'help');

  const version = parseArgs(['--version']);
  assert.equal(version.ok, true);
  if (version.ok) assert.equal(version.options.command, 'version');
});

test('rejects invalid usage', () => {
  const unknownCommand = parseArgs(['scna']);
  assert.equal(unknownCommand.ok, false);
  if (!unknownCommand.ok) assert.match(unknownCommand.error, /Unknown command/);

  const unknownOption = parseArgs(['scan', '--bogus']);
  assert.equal(unknownOption.ok, false);

  const badSeverity = parseArgs(['scan', '--fail-on', 'severe']);
  assert.equal(badSeverity.ok, false);
  if (!badSeverity.ok) assert.match(badSeverity.error, /Invalid --fail-on/);

  const missingHome = parseArgs(['scan', '--home', '--json']);
  assert.equal(missingHome.ok, false);

  const missingSeverity = parseArgs(['scan', '--fail-on']);
  assert.equal(missingSeverity.ok, false);

  const twoDirs = parseArgs(['scan', 'a', 'b']);
  assert.equal(twoDirs.ok, false);
});
