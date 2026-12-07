import assert from 'node:assert/strict';
import test from 'node:test';
import { validateMediaSource, validateMediaElfPatch } from '../scripts/media-overlay.mjs';

const constants = Array.from({ length: 10 }, (_, i) => ({ name: `_ZN7android24MEDIA_MIMETYPE_AUDIO_TEST${i}E`,
  value: `audio/test${i}`, pointerBytes: 4 }));
const roms = [{ role: 'base', version: 'R', md5: 'r' }, { role: 'donor', version: 'Q', md5: 'q' }];
const report = { schema: 1, source: Object.fromEntries(roms.map(item => [item.role, item])), constants,
  emulatorTestPassed: true, sourcePath: '/vayu/system/lib/libstagefright.so',
  sourceSha256: 'a'.repeat(64), librarySha256: 'b'.repeat(64) };

test('media overlay rejects untested inputs, source drift and invalid pointer inventories', () => {
  validateMediaSource(report, roms);
  assert.throws(() => validateMediaSource({ ...report, emulatorTestPassed: false }, roms), /Passing/);
  assert.throws(() => validateMediaSource(report, [{ ...roms[0], md5: 'other' }, roms[1]]), /source differs/);
  assert.throws(() => validateMediaSource({ ...report, constants: constants.slice(1) }, roms), /Ten checked/);
  assert.throws(() => validateMediaSource({ ...report, constants: constants.map(item => ({ ...item, pointerBytes: 8 })) }, roms), /Ten checked/);
});

test('media patch preserves every existing dependency and versioned symbol while adding a data-only bridge', () => {
  const bridge = { abi: 'ELF32-machine40', soname: 'libvayu_media_compat.so', needed: [], imports: [],
    exports: constants.map(item => item.name) };
  const before = { abi: bridge.abi, soname: 'libstagefright_omx.so', needed: ['libc.so', 'libutils.so'],
    imports: [...bridge.exports, 'existing'], exports: ['entry'],
    versionedImports: [{ name: 'existing', version: 'PRIVATE' }], versionedExports: [{ name: 'entry', version: null }] };
  const after = { ...before, needed: [bridge.soname, ...before.needed] };
  validateMediaElfPatch(before, after, bridge, constants);
  assert.throws(() => validateMediaElfPatch(before, { ...after, abi: 'ELF64-machine183' }, bridge, constants), /ABI mismatch/);
  assert.throws(() => validateMediaElfPatch(before, after, { ...bridge, needed: ['libc.so'] }, constants), /exports or target/);
  assert.throws(() => validateMediaElfPatch(before, { ...after, needed: [bridge.soname, 'libc.so'] }, bridge, constants), /dependency order/);
  assert.throws(() => validateMediaElfPatch(before, { ...after, versionedImports: [{ name: 'existing', version: 'OTHER' }] }, bridge, constants), /ABI symbols/);
});
