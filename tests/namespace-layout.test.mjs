import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { prepareNamespaceDirectory } from '../scripts/namespace-layout.mjs';

test('isolated runtime omits donor bionic and framework logging, copies vendor files and rejects symlink sources', async () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vayu-namespace-test-'));
  try {
    const names = ['libc.so', 'libm.so', 'libdl.so', 'framework-liblog.so', 'liblog.so', 'libbinder_ndk.so'];
    for (const name of names) fs.writeFileSync(path.join(root, name), name);
    const isolated = await prepareNamespaceDirectory(root, names);
    assert.deepEqual(fs.readdirSync(isolated).sort(), ['libbinder_ndk.so', 'liblog.so']);
    assert.equal(fs.readFileSync(path.join(isolated, 'liblog.so'), 'utf8'), 'liblog.so');
    assert.equal(fs.statSync(path.join(root, 'liblog.so')).mode & 0o777, fs.statSync(path.join(root, 'libc.so')).mode & 0o777);
    const second = path.join(root, 'second');
    fs.mkdirSync(second);
    fs.symlinkSync(path.join(root, 'liblog.so'), path.join(second, 'liblog.so'));
    await assert.rejects(prepareNamespaceDirectory(second, ['liblog.so']), /regular files/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
