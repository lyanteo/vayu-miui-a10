import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { planFullOta, reconstructStream } from '../scripts/stream-ota.mjs';
import { parseReadelf, screenDependencies } from '../scripts/native-audit.mjs';

test('stream reconstruction handles fragmented chunks, sparse ranges and ordered overwrites', async () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vayu-stream-test-'));
  try {
    const image = path.join(root, 'system.img');
    const bytes = Buffer.concat([Buffer.alloc(4096, 0x41), Buffer.alloc(4096, 0x42)]);
    const plan = planFullOta('4\n4\n0\n0\nnew 4,1,2,3,4\nzero 2,1,2\n');
    await reconstructStream(plan, Readable.from([bytes.subarray(0, 13), bytes.subarray(13, 5000), bytes.subarray(5000)]), image);
    const result = fs.readFileSync(image);
    assert.deepEqual(result.subarray(0, 3 * 4096), Buffer.alloc(3 * 4096));
    assert.deepEqual(result.subarray(3 * 4096), Buffer.alloc(4096, 0x42));
    await assert.rejects(reconstructStream(plan, Readable.from([bytes.subarray(1)]), image), /truncated/);
    await assert.rejects(reconstructStream(plan, Readable.from([bytes, Buffer.from('excess')]), image), /excess/);
    assert.throws(() => planFullOta('4\n1\n0\n0\nmove 2,0,1\n'), /full OTA/);
    assert.throws(() => planFullOta('4\n1\n0\n0\nnew 2,0,999999999\n'), /12 GiB/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('readelf screening distinguishes required imports from optional weak symbols', () => {
  const parsed = parseReadelf(`
 0x0000000000000001 (NEEDED) Shared library: [libc.so]
 0x000000000000000e (SONAME) Library soname: [libfixture.so]
 Num: Value Size Type Bind Vis Ndx Name
 1: 00000000 0 FUNC GLOBAL DEFAULT UND required_symbol@LIBC (2)
 2: 00000000 0 FUNC WEAK DEFAULT UND optional_symbol
 3: 00000010 8 FUNC GLOBAL DEFAULT 8 exported_symbol@@LIBC
 4: 00000020 8 FUNC GLOBAL HIDDEN 8 hidden_symbol
`);
  assert.deepEqual(parsed.needed, ['libc.so']);
  assert.equal(parsed.soname, 'libfixture.so');
  assert.deepEqual(parsed.imports, ['required_symbol']);
  assert.deepEqual(parsed.exports, ['exported_symbol']);
  assert.deepEqual(parsed.versionedImports, [{ name: 'required_symbol', version: 'LIBC' }]);
  assert.deepEqual(parsed.versionedExports, [{ name: 'exported_symbol', version: 'LIBC', default: true }]);
});

test('library screening separates ABI matches and donor-only candidates', () => {
  const base = [{ path: '/vendor/bin/service', abi: 'arm64', imports: ['available', 'missing'],
    exports: [], needed: ['libc.so', 'libdonor.so', 'libwrongabi.so'] }];
  const system = [
    { path: '/system/lib64/libc.so', abi: 'arm64', exports: ['available'] },
    { path: '/system/lib/libwrongabi.so', abi: 'arm32', exports: ['missing'] },
  ];
  const donor = [{ path: '/donor-vendor/lib64/libdonor.so', abi: 'arm64', exports: ['missing'] }];
  const [result] = screenDependencies(base, system, donor);
  assert.deepEqual(result.dependencies.map(item => item.candidate), ['donor-system', 'donor-vendor-only', 'not-seen']);
  assert.deepEqual(result.unmatchedStrongImports, ['missing']);
});

test('ARM IFUNC exports survive readelf type descriptions containing whitespace', () => {
  const parsed = parseReadelf(`
  12: 00010201 48 <OS specific>: 10 GLOBAL DEFAULT 12 memcpy@@LIBC
  13: 00010401 32 <OS specific>: 10 GLOBAL DEFAULT 12 __memset_chk@@LIBC
  14: 00010501 24 IFUNC GLOBAL DEFAULT 12 strlen@@LIBC
  `);
  assert.deepEqual(parsed.exports, ['memcpy', '__memset_chk', 'strlen']);
  assert.equal(parsed.versionedExports.every(item => item.version === 'LIBC'), true);
});
