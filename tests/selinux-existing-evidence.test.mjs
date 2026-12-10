import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

test('retained SELinux evidence projection authenticates transport and preserves complete bounded gap facts', () => {
  const result = spawnSync('python3', ['-I', '-B', fileURLToPath(new URL('./selinux-existing-evidence.test.py', import.meta.url))], {
    encoding: 'utf8', timeout: 60_000, maxBuffer: 128 * 1024,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stderr, /Ran \d+ tests/);
  assert.match(result.stderr, /\bOK\b/);
});
