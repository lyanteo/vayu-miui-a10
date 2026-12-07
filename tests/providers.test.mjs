import assert from 'node:assert/strict';
import test from 'node:test';
import { providerRequests, matchProviders } from '../scripts/provider-audit.mjs';

test('provider requests keep DSP dependencies out of the Android comparison', () => {
  const item = { path: '/vendor/lib64/libfixture.so', abi: 'ELF64-machine183',
    dependencies: [{ name: 'libnew.so', candidate: 'not-seen' }], unmatchedStrongImports: ['new_symbol'] };
  const requests = providerRequests([item, { ...item, abi: 'ELF32-machine164' }]);
  assert.equal(requests.androidFiles, 1);
  assert.equal(requests.otherArchitectureFiles, 1);
  assert.equal(requests.libraries.length, 1);
  assert.equal(requests.symbols.length, 1);
});

test('provider matches require the right ABI and retain dependency provenance', () => {
  const requests = { libraries: [{ abi: 'ELF64-machine183', name: 'libnew.so', requesters: ['/vendor/bin/service'] }],
    symbols: [{ abi: 'ELF64-machine183', name: 'new_symbol', requesters: ['/vendor/bin/service'] }] };
  const fixture = { path: '/vayu/system/lib64/libnew.so', abi: 'ELF64-machine183',
    soname: 'libnew.so', exports: ['new_symbol'], imports: ['libc_function'], needed: ['libc.so'] };
  const baseline = { baseVendor: [], donorSystem: [{ path: '/system/apex/runtime/lib64/libc.so',
    abi: 'ELF64-machine183', soname: 'libc.so' }] };
  const mismatch = matchProviders(requests, [{ ...fixture, abi: 'ELF32-machine40' }], baseline);
  assert.deepEqual(mismatch.libraryProviders[0].providers, []);
  assert.deepEqual(mismatch.symbolProviders[0].providers, []);
  const matched = matchProviders(requests, [fixture], baseline);
  assert.deepEqual(matched.libraryProviders[0].providers, [fixture.path]);
  assert.deepEqual(matched.symbolProviders[0].providers, [fixture.path]);
  assert.deepEqual(matched.candidateLibraries[0].dependencies[0].donorSystemPaths,
    ['/system/apex/runtime/lib64/libc.so']);
  assert.equal(matched.candidateLibraries[0].runtimeCore, false);
});
