import assert from 'node:assert/strict';
import test from 'node:test';
import { selectsRenewalPermissions } from './real-service-selection.mjs';

test('selects the renewal permissions test using Playwright grep expressions', () => {
  const cases = [
    [[], true],
    [['--grep', 'Standalone PKI console completes'], false],
    [['--grep=renewal'], true],
    [['--grep', 'renewal'], true],
    [['--grep=/RENEWAL/i'], true],
    [['--grep=^real-desktop private-ca-renewal-permissions'], true],
    [['--grep=^real-mobile private-ca-renewal-permissions'], true],
    [['--grep=renewal', '--grep-invert=permissions'], false],
    [['--grep=renewal', '--grep-invert='], true],
    [['--grep=renewal', '--grep-invert=/real-desktop/g'], true],
    [['--grep', 'renewal', '--grep-invert', 'console'], true],
    [['--grep=renewal', '--grep=certificate-state flow'], false],
    [['--grep-invert=renewal', '--grep-invert', 'console'], true]
  ];
  for (const [args, expected] of cases) {
    assert.equal(selectsRenewalPermissions(args), expected, JSON.stringify(args));
  }
});

test('rejects malformed expressions without granting database inputs', () => {
  assert.throws(() => selectsRenewalPermissions(['--grep=[']));
  assert.throws(() => selectsRenewalPermissions(['--grep-invert', '[']));
});
