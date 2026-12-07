import assert from 'node:assert/strict';
import test from 'node:test';
import { applyGraphicsInventory, applyMediaInventory, reviewRuntimeScenario } from '../scripts/runtime-review.mjs';

const legacy = '_ZN7android13GraphicBuffer4lockEjPPv';
const modern = '_ZN7android13GraphicBuffer4lockEjPPvPiS3_';
const shim = 'libvayu_graphicbuffer_compat.so';
function elf(filename, abi, needed = [], imports = [], exports = []) {
  return { path: filename, soname: filename.split('/').pop(), abi, needed, imports, exports,
    versionedImports: imports.map(name => ({ name, version: null })),
    versionedExports: exports.map(name => ({ name, version: null, default: true })) };
}
function fixture() {
  const source = { base: 'R', donor: 'Q' };
  const libraries = [];
  const baseVendor = [];
  const changes = [];
  for (const [abi, folder] of [['ELF32-machine40', 'lib'], ['ELF64-machine183', 'lib64']]) {
    const wrapper = elf(`/vendor/${folder}/libalRnBRT_GL_GBWRAPPER.so`, abi, ['libui.so'], [legacy], ['entry']);
    baseVendor.push(wrapper);
    libraries.push({ ...wrapper, needed: [shim, ...wrapper.needed], sha256: `${folder}-wrapper` },
      { ...elf(`/vendor/${folder}/${shim}`, abi, ['libui.so'], [modern], [legacy]), sha256: `${folder}-bridge` });
  }
  for (const item of libraries) changes.push({ path: item.path.slice('/vendor/'.length), abi: item.abi, sha256: item.sha256 });
  return { native: { schema: 1, symbolParser: 2, source, baseVendor, donorSystem: [] }, libraries,
    manifest: { schema: 1, source: { base: { version: 'R' }, donor: { version: 'Q' } },
      status: 'graphics-overlay-tested-on-image-copy', filesystemCheck: 'passed', originalCacheUnchanged: true, changes } };
}

test('real overlay inventory preserves originals and rejects mismatched sources, file hashes and symbol versions', () => {
  const { native, manifest, libraries } = fixture();
  const result = applyGraphicsInventory(native, manifest, libraries);
  assert.equal(result.baseVendor.length, 4);
  assert.equal(native.baseVendor.length, 2);
  assert.equal(native.baseVendor[0].needed.includes(shim), false);
  assert.throws(() => applyGraphicsInventory(native, { ...manifest, filesystemCheck: 'failed' }, libraries), /successful/);
  assert.throws(() => applyGraphicsInventory(native, { ...manifest, source: { ...manifest.source, base: { version: 'other' } } }, libraries), /source differs/);
  assert.throws(() => applyGraphicsInventory(native, manifest, libraries.map((item, index) => index ? item : { ...item, sha256: 'wrong' })), /checksum/);
  assert.throws(() => applyGraphicsInventory(native, manifest, libraries.map((item, index) => index ? item
    : { ...item, versionedImports: [{ name: legacy, version: 'different' }] })), /versioned symbols/);
});

test('liblog override exposes its transitive runtime gaps instead of treating matching exports as a complete fix', () => {
  const abi = 'ELF64-machine183';
  const root = elf('/vendor/bin/service', abi, ['liblog.so'], ['new_log']);
  const oldLog = elf('/system/lib64/liblog.so', abi, [], [], ['old_log']);
  const newLog = elf('/vayu/system/lib64/liblog.so', abi, ['libc.so'], ['new_bionic'], ['new_log']);
  const oldLibc = elf('/system/lib64/libc.so', abi);
  const native = { schema: 1, symbolParser: 2, source: { base: 'R', donor: 'Q' }, baseVendor: [root], donorSystem: [oldLog, oldLibc] };
  const provider = { schema: 1, symbolParser: 2, source: { base: { version: 'R' }, donor: { version: 'Q' } }, vayuSystem: [newLog] };
  assert.deepEqual(reviewRuntimeScenario(native, provider, [], 'before').symbolGaps.map(item => item.name), ['new_log']);
  const result = reviewRuntimeScenario(native, provider, [newLog], 'after');
  assert.deepEqual(result.symbolGaps.map(item => item.name), ['new_bionic']);
  assert.deepEqual(result.symbolGaps[0].requesters, [newLog.path]);
  assert.equal(result.readyToPackage, false);
});

test('media inventory uses the actual two-file patch and adds its dependency closure without mutating the original', () => {
  const abi = 'ELF32-machine40';
  const constants = Array.from({ length: 10 }, (_, i) => ({ name: `_ZN7android24MEDIA_MIMETYPE_AUDIO_TEST${i}E`,
    value: `audio/test${i}`, pointerBytes: 4 }));
  const roms = [{ role: 'base', version: 'R', md5: 'r' }, { role: 'donor', version: 'Q', md5: 'q' }];
  const before = elf('/vendor/lib/vndk/libstagefright_omx.so', abi, [], constants.map(item => item.name), ['entry']);
  const bridge = { ...elf('/vendor/lib/vndk/libvayu_media_compat.so', abi, [], [], constants.map(item => item.name)), sha256: 'a'.repeat(64) };
  const after = { ...before, needed: [bridge.soname], sha256: 'b'.repeat(64) };
  const native = { schema: 1, symbolParser: 2, source: { base: 'R', donor: 'Q' }, baseVendor: [before], donorSystem: [] };
  const provider = { schema: 1, symbolParser: 2, source: Object.fromEntries(roms.map(item => [item.role, item])), vayuSystem: [] };
  const manifest = { schema: 1, source: provider.source, status: 'media-overlay-tested-on-image-copy',
    filesystemCheck: 'passed', originalCacheUnchanged: true, bridgeValuesVerified: true, dependencyPatchValidated: true,
    sourceLibrarySha256: 'c'.repeat(64), constants,
    changes: [after, bridge].map(item => ({ path: item.path.slice('/vendor/'.length), abi, sha256: item.sha256 })) };
  assert.equal(reviewRuntimeScenario(native, provider, [], 'before').symbolGaps.length, 10);
  const patched = applyMediaInventory(native, manifest, [after, bridge], roms);
  assert.equal(reviewRuntimeScenario(patched, provider, [], 'after').symbolGaps.length, 0);
  assert.deepEqual(native.baseVendor[0].needed, []);
  assert.throws(() => applyMediaInventory(native, { ...manifest, filesystemCheck: 'failed' }, [after, bridge], roms), /successful media/);
  assert.throws(() => applyMediaInventory(native, manifest, [{ ...after, sha256: 'd'.repeat(64) }, bridge], roms), /checksum or ABI/);
  assert.throws(() => applyMediaInventory(native, manifest, [after, bridge], [{ ...roms[0], version: 'other' }, roms[1]]), /source differs/);
});
