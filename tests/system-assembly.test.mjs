import assert from 'node:assert/strict';
import test from 'node:test';
import { systemRuntimePlan, vendorRuntimeConfig } from '../scripts/assemble-system.mjs';

const roms = ['base', 'donor'].map(role => ({ role, md5: role === 'base' ? 'a'.repeat(32) : 'b'.repeat(32), version: role }));
function fixtures() {
  const source = Object.fromEntries(roms.map(item => [item.role, item]));
  const file = path => ({ path, bytes: 10, sha256: 'c'.repeat(64) });
  const files = ['lib', 'lib64'].flatMap(dir => ['libc++.so', 'liblog.so', 'libbinder_ndk.so', 'libvayu_unwind_compat.so', 'libc.so', 'libvayu_throw_test.so']
    .map(name => file(`${dir}/${name}`)));
  return [{ schema: 1, source, files: ['lib', 'lib64'].flatMap(dir => ['libc++.so', 'android.frameworks.automotive.display@1.0.so', 'libc.so', 'libdl.so', 'libm.so', 'ld-android.so'].map(name => file(`vndk30/${dir}/${name}`))) },
    { schema: 1, source, files, cxxUnwindDependencyPatched: true,
      namespaceQemuResults: [{ passed: true, cxxNegativeControlPassed: true }, { passed: true, cxxNegativeControlPassed: true }],
      cxxPatches: ['ELF32-machine40', 'ELF64-machine183'].map(abi => ({ abi, patchedSha256: 'c'.repeat(64), bridgeSha256: 'c'.repeat(64), loadedDataPreserved: true, zeroFillPreserved: true })) }];
}

test('system runtime placement keeps bionic and diagnostic libraries out of private ROM providers', () => {
  const [runtime, bundle] = fixtures();
  const plan = systemRuntimePlan(runtime, bundle, roms);
  assert.equal(plan.length, 10);
  assert.ok(plan.every(item => item.destination.startsWith(`/system/${item.relative.split('/')[0]}/vayu-vendor-runtime/`)));
  assert.ok(plan.every(item => !/\/(?:libc\.so|libdl\.so|libm\.so|ld-android\.so|libvayu_throw_test\.so)$/.test(item.destination)));
  assert.equal(plan.filter(item => item.destination.endsWith('/android.frameworks.automotive.display@1.0.so')).length, 2);
  assert.ok(plan.filter(item => item.relative.endsWith('/libc++.so')).every(item => item.kind === 'verified-patched-bundle'));
});

test('system runtime placement rejects source drift, malformed paths and missing C++ patch preservation', () => {
  let [runtime, bundle] = fixtures();
  assert.throws(() => systemRuntimePlan(runtime, bundle, [{ ...roms[0], version: 'other' }, roms[1]]), /source ROM/);
  runtime.files[0].path = 'vndk30/lib/../libc++.so';
  assert.throws(() => systemRuntimePlan(runtime, bundle, roms), /Invalid runtime/);
  [runtime, bundle] = fixtures();
  bundle.cxxPatches[0].zeroFillPreserved = false;
  assert.throws(() => systemRuntimePlan(runtime, bundle, roms), /provenance/);
});

test('candidate config changes lookup only inside vendor section while retaining original framework section', () => {
  const original = '[system]\nnamespace.default.search.paths = /system/${LIB}\n[vendor]\nnamespace.default.search.paths = /vendor/${LIB}\nnamespace.vndk.search.paths = /system/${LIB}/vndk-29\nnamespace.system.search.paths = /system/${LIB}\n[other]\nnamespace.default.search.paths = /unchanged\n';
  const candidate = vendorRuntimeConfig(original);
  assert.equal(candidate.split('[vendor]')[0], original.split('[vendor]')[0]);
  assert.equal(candidate.split('[other]')[1], original.split('[other]')[1]);
  assert.equal(candidate.match(/vayu-vendor-runtime/g).length, 3);
  assert.match(candidate, /namespace.default.search.paths \+= \/vendor\/\$\{LIB\}/);
  assert.throws(() => vendorRuntimeConfig(candidate), /already adapted/);
  assert.throws(() => vendorRuntimeConfig('[system]\n'), /Exactly one/);
});
