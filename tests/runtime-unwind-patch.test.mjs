import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateCxxUnwindPatch } from '../scripts/runtime-unwind-patch.mjs';

test('C++ unwind attachment preserves versioned ABI and dependency order and requires the correct bridge exports', () => {
  const before = { abi: 'ELF32-machine40', soname: 'libc++.so', needed: ['libc.so', 'libdl.so'],
    versionedImports: [{ name: '_Unwind_Resume', version: 'LIBC_R' }], versionedExports: [{ name: '__cxa_throw', version: null, default: true }] };
  const after = { ...before, needed: ['libvayu_unwind_compat.so', ...before.needed] };
  const bridge = { abi: before.abi, soname: 'libvayu_unwind_compat.so', versionedExports: [{ name: '_Unwind_Resume', version: 'LIBC_R', default: true }] };
  assert.deepEqual(validateCxxUnwindPatch(before, after, bridge), before.versionedImports);
  assert.throws(() => validateCxxUnwindPatch(before, { ...after, needed: [...after.needed].reverse() }, bridge), /dependency/);
  assert.throws(() => validateCxxUnwindPatch(before, { ...after, versionedImports: [] }, bridge), /versionedImports/);
  assert.throws(() => validateCxxUnwindPatch(before, after, { ...bridge, abi: 'ELF64-machine183' }), /ABI/);
  assert.throws(() => validateCxxUnwindPatch(before, after, { ...bridge, versionedExports: [{ name: '_Unwind_Resume', version: 'LIBC' }] }), /exports/);
});
