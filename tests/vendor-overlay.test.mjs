import assert from 'node:assert/strict';
import test from 'node:test';
import { validateElfPatch, validateShimSource } from '../scripts/vendor-overlay.mjs';

const legacy = '_ZN7android13GraphicBuffer4lockEjPPv';
const modern = '_ZN7android13GraphicBuffer4lockEjPPvPiS3_';
const shim = 'libvayu_graphicbuffer_compat.so';

test('vendor dependency patch rejects ABI drift, removed dependencies and altered exports', () => {
  const before = { abi: 'ELF64-machine183', soname: 'wrapper.so', imports: [legacy], exports: ['entry'], needed: ['libui.so', 'libc.so'] };
  const bridge = { abi: before.abi, soname: shim, imports: [modern], exports: [legacy], needed: ['libui.so'] };
  const after = { ...before, needed: [shim, ...before.needed] };
  validateElfPatch(before, after, bridge);
  assert.throws(() => validateElfPatch(before, { ...after, abi: 'ELF32-machine40' }, bridge), /ABI mismatch/);
  assert.throws(() => validateElfPatch(before, { ...after, needed: [shim, 'libui.so'] }, bridge), /dependency order/);
  assert.throws(() => validateElfPatch(before, { ...after, exports: [] }, bridge), /ABI symbols/);
  assert.throws(() => validateElfPatch(before, { ...after, needed: [shim, shim, ...before.needed] }, bridge), /only the bridge/);
});

test('overlay source must match both ROM versions and contain two tested ABI builds', () => {
  const roms = [{ role: 'base', version: 'R' }, { role: 'donor', version: 'Q' }];
  const metadata = { source: { base: 'R', donor: 'Q' }, hostForwardingTest: 'passed',
    builds: ['ELF32-machine40', 'ELF64-machine183'].map(abi => ({ abi, offeredSymbol: legacy, requiredSymbol: modern })) };
  validateShimSource(metadata, roms);
  assert.throws(() => validateShimSource({ ...metadata, source: { ...metadata.source, base: 'other' } }, roms), /ROM version/);
  assert.throws(() => validateShimSource({ ...metadata, builds: metadata.builds.slice(0, 1) }, roms), /Exactly one/);
  assert.throws(() => validateShimSource({ ...metadata, hostForwardingTest: 'failed' }, roms), /test must pass/);
});
