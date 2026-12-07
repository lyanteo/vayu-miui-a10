import assert from 'node:assert/strict';
import test from 'node:test';
import { createReviewer, providesSymbol, reviewCompatibility } from '../scripts/compatibility-review.mjs';

const abi = 'ELF64-machine183';
function elf(filename, needed = [], imports = [], exports = []) {
  return { path: filename, abi, soname: filename.split('/').pop(), needed,
    versionedImports: imports.map(name => ({ name, version: null })),
    versionedExports: exports.map(name => ({ name, version: null, default: true })) };
}

test('versioned imports require the matching version and unversioned imports need a default export', () => {
  assert.equal(providesSymbol({ name: 'api', version: 'LIBC_Q', default: true }, { name: 'api', version: 'LIBC_R' }), false);
  assert.equal(providesSymbol({ name: 'api', version: 'LIBC_R', default: false }, { name: 'api', version: null }), false);
  assert.equal(providesSymbol({ name: 'api', version: 'LIBC_R', default: false }, { name: 'api', version: 'LIBC_R' }), true);
  assert.equal(providesSymbol({ name: 'api', version: null, default: true }, { name: 'api', version: 'LIBC_R' }), true);
});

test('unrelated exports and the wrong ABI cannot satisfy a declared dependency closure', () => {
  const root = elf('/vendor/bin/service', ['libdep.so'], ['api']);
  const wrongAbi = { ...elf('/system/lib/libdep.so', [], [], ['api']), abi: 'ELF32-machine40' };
  const native = { baseVendor: [root], donorSystem: [wrongAbi, elf('/system/lib64/libunrelated.so', [], [], ['api'])] };
  const result = createReviewer(native, [])(root);
  assert.equal(result.missingDependencies.length, 1);
  assert.equal(result.failures[0].imports[0].name, 'api');
});

test('dependency review follows cycles, detects transitive gaps and proposes matching source providers', () => {
  const root = elf('/vendor/bin/service', ['libnew.so'], ['new_api']);
  const extra = elf('/vayu/system/lib64/libnew.so', ['libcycle.so'], ['runtime_api'], ['new_api']);
  const cycle = elf('/vayu/system/lib64/libcycle.so', ['libnew.so']);
  const runtime = elf('/vayu/system/lib64/libutils.so', [], [], ['runtime_api']);
  const result = createReviewer({ baseVendor: [root], donorSystem: [] }, [extra, cycle, runtime])(root);
  assert.equal(result.missingDependencies.length, 0);
  assert.deepEqual(result.failures.map(item => item.path), [extra.path]);
  assert.deepEqual(result.failures[0].imports[0].vayuProviders, [runtime.path]);
  assert.equal(result.addedVayuDependencies.length, 2);
});

test('compatibility review rejects mismatched ROM inputs', () => {
  assert.throws(() => reviewCompatibility({ schema: 1, source: { base: 'a', donor: 'b' } },
    { schema: 1, source: { base: { version: 'c' }, donor: { version: 'b' } } }, {}), /same ROM/);
});

test('a hypothetical vendor override takes precedence without merging older exports', () => {
  const root = elf('/vendor/bin/service', ['libdep.so'], ['old_api']);
  const donor = elf('/system/lib64/libdep.so', [], [], ['old_api']);
  const override = elf('/vayu/system/apex/com.android.vndk.current.apex!/lib64/libdep.so', [], [], ['new_api']);
  const native = { baseVendor: [root], donorSystem: [donor] };
  assert.equal(createReviewer(native, [override])(root).failures.length, 0);
  const result = createReviewer(native, [override], [override])(root);
  assert.equal(result.failures[0].imports[0].name, 'old_api');
});
