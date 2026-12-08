import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { ABI_PINS, CLOSED_GATES, INPUT_PINS, SOURCE_PINS, STATIC_Q_API, assertArtifactMetadata,
  assertHistoricalReport, assertHosted, compareConsumers, evaluateIntegration, exactDefinition,
  validateNative, verifyBytes, verifySources } from '../scripts/vintf-q-integration.mjs';

const [arm32, arm64] = ABI_PINS.map(item => item.abi);
function elf(filename, { abi = arm64, soname = path.basename(filename), needed = [], imports = [], exports = [] } = {}) {
  return { path: filename, abi, soname, needed, sha256: 'a'.repeat(64),
    imports: [...new Set(imports.map(item => typeof item === 'string' ? item : item.name))],
    exports: [...new Set(exports.map(item => typeof item === 'string' ? item : item.name))],
    versionedImports: imports.map(item => typeof item === 'string' ? { name: item, version: null } : item),
    versionedExports: exports.map(item => typeof item === 'string' ? { name: item, version: null, default: true } : item) };
}
function comparison(imports = [STATIC_Q_API], exports = []) {
  const donor = elf('/system/lib64/libvintf.so', { exports: imports.map(item => typeof item === 'string' ? item : { ...item, default: true }) });
  const candidate = elf('/candidate/libvintf_backport_full.so', { exports });
  const consumer = elf('/system/lib64/libandroid_runtime.so', { needed: ['libvintf.so'], imports });
  return { native: { donorSystem: [donor, consumer], donorVendor: [], baseVendor: [] }, donor, candidate, consumer };
}

test('Q integration inspects real inputs only on this repository GitHub-hosted Linux x64 runner', () => {
  const env = { GITHUB_ACTIONS: 'true', GITHUB_RUN_ID: '123', GITHUB_REPOSITORY: INPUT_PINS.repository, RUNNER_ENVIRONMENT: 'github-hosted' };
  assert.doesNotThrow(() => assertHosted(env, 'linux', 'x64'));
  for (const change of [{ GITHUB_ACTIONS: 'false' }, { GITHUB_RUN_ID: '' }, { GITHUB_REPOSITORY: 'other/repo' }, { RUNNER_ENVIRONMENT: 'self-hosted' }]) {
    assert.throws(() => assertHosted({ ...env, ...change }, 'linux', 'x64'), /GitHub-hosted/);
  }
  assert.throws(() => assertHosted(env, 'android', 'arm64'), /GitHub-hosted/);
  assert.throws(() => assertHosted(env, 'linux', 'arm64'), /GitHub-hosted/);
});

test('an instance-method name or a successful dependency union cannot cover the actual static Q package API import', () => {
  const fixture = comparison();
  fixture.candidate = elf('/candidate/libvintf_backport_full.so', { exports: [STATIC_Q_API.replace('18CheckCompatibility', '18checkCompatibility')] });
  fixture.native.donorSystem.push(elf('/system/lib64/unrelated.so', { exports: [STATIC_Q_API] }));
  fixture.native.donorVendor.push(elf('/donor-vendor/lib/libvintf.so', { abi: arm32, exports: [STATIC_Q_API] }));
  const result = compareConsumers(fixture.native, fixture.donor, fixture.candidate);
  assert.equal(result.directStrongImportRetentionPassed, false);
  assert.equal(result.qStaticPackageApiExportPresent, false);
  assert.deepEqual(result.requiredMissingImports, [{ name: STATIC_Q_API, version: null, reason: 'candidate-export-absent',
    donorDirectConsumers: [fixture.consumer.path], donorOtherImporters: [], baseVendorDirectConsumers: [], baseVendorOtherImporters: [] }]);
  assert.equal(result.providerBindingValidated, false);
});

test('unused missing donor exports stay distinct from actual direct-consumer retention requirements', () => {
  const fixture = comparison(['used_q_method'], ['used_q_method']);
  fixture.donor.exports.push('unused_q_method');
  fixture.donor.versionedExports.push({ name: 'unused_q_method', version: null, default: true });
  const result = compareConsumers(fixture.native, fixture.donor, fixture.candidate);
  assert.deepEqual(result.allMissingDonorExportNames, ['unused_q_method']);
  assert.deepEqual(result.requiredMissingImports, []);
  assert.equal(result.directStrongImportRetentionPassed, true);
  assert.equal(result.qFrameworkAbiValidated, false);
});

test('indirect or undeclared importers and vayu consumers do not become confirmed Q framework consumers', () => {
  const fixture = comparison(['q_method'], ['q_method']);
  fixture.donor.exports.push('missing_method');
  fixture.donor.versionedExports.push({ name: 'missing_method', version: null, default: true });
  fixture.native.donorVendor.push(elf('/donor-vendor/lib64/indirect.so', { imports: ['missing_method'] }));
  fixture.native.baseVendor.push(elf('/vendor/lib64/base.so', { needed: ['libvintf.so'], imports: ['missing_method'] }));
  const result = compareConsumers(fixture.native, fixture.donor, fixture.candidate);
  assert.equal(result.directDonorConsumerCount, 1);
  assert.deepEqual(result.requiredMissingImports, []);
  assert.equal(result.otherMissingImports.length, 1);
  assert.deepEqual(result.otherMissingImports[0].donorOtherImporters, ['/donor-vendor/lib64/indirect.so']);
  assert.deepEqual(result.otherMissingImports[0].baseVendorDirectConsumers, ['/vendor/lib64/base.so']);
});

test('the comparison keeps ABI and symbol versions separate and leaves unversioned fallback unproven', () => {
  const request = { name: 'q_method', version: 'VINTF_Q' };
  const fixture = comparison([request]);
  fixture.candidate = elf('/candidate/libvintf_backport_full.so', { exports: ['q_method'] });
  fixture.native.donorSystem.push(elf('/system/lib/wrong_abi.so', { abi: arm32, needed: ['libvintf.so'], imports: ['q_method'] }));
  let result = compareConsumers(fixture.native, fixture.donor, fixture.candidate);
  assert.equal(result.directDonorConsumerCount, 1);
  assert.equal(result.requiredMissingImports[0].reason, 'candidate-version-or-default-unproven');
  fixture.candidate = elf('/candidate/libvintf_backport_full.so', { exports: [{ ...request, default: false }] });
  result = compareConsumers(fixture.native, fixture.donor, fixture.candidate);
  assert.equal(result.directStrongImportRetentionPassed, true);
  assert.equal(exactDefinition({ ...request, default: false }, { name: request.name, version: null }), false);
  assert.equal(exactDefinition({ ...request, default: true }, { name: request.name, version: null }), true);
  fixture.candidate.abi = arm32;
  assert.throws(() => compareConsumers(fixture.native, fixture.donor, fixture.candidate), /ABI/);
});

test('an original-provider version mismatch remains an unresolved baseline obligation', () => {
  const fixture = comparison(['q_method'], ['q_method']);
  fixture.consumer.versionedImports[0].version = 'UNKNOWN';
  const result = compareConsumers(fixture.native, fixture.donor, fixture.candidate);
  assert.equal(result.requiredMissingImports[0].reason, 'original-version-unproven');
  assert.equal(result.directStrongImportRetentionPassed, false);
});

test('repeated import rows are counted once per consumer and exports from the other ABI are not consumed', () => {
  const fixture = comparison(['q_method']);
  fixture.consumer.versionedImports.push({ name: 'q_method', version: null });
  fixture.native.donorSystem.push(elf('/system/lib/other.so', { abi: arm32, needed: ['libvintf.so'], imports: ['q_method'] }));
  const result = compareConsumers(fixture.native, fixture.donor, fixture.candidate);
  assert.equal(result.directDonorRequestCount, 1);
  assert.deepEqual(result.requiredMissingImports[0].donorDirectConsumers, [fixture.consumer.path]);
});

test('native source, parser version, full symbol rows and provider ABI are mandatory', () => {
  const native = { schema: 1, symbolParser: 2, source: { donor: 'V12.0.6.0.QFKMIXM', base: 'V12.0.6.0.RJUMIXM' },
    donorSystem: ABI_PINS.map(pin => elf(pin.donor, { abi: pin.abi, exports: [STATIC_Q_API] })),
    donorVendor: [elf('/donor-vendor/lib64/any.so')], baseVendor: [elf('/vendor/lib64/any.so')] };
  assert.equal(validateNative(native), native);
  for (const change of [{ symbolParser: 1 }, { source: { ...native.source, donor: 'other' } }, { donorSystem: [] }]) {
    assert.throws(() => validateNative({ ...native, ...change }));
  }
  const incomplete = structuredClone(native);
  delete incomplete.donorSystem[0].versionedExports;
  assert.throws(() => validateNative(incomplete), /Complete corrected ELF/);
  const inconsistent = structuredClone(native);
  inconsistent.donorSystem[0].exports = [];
  assert.throws(() => validateNative(inconsistent), /inconsistent exports/);
  const duplicate = structuredClone(native);
  duplicate.donorSystem.push(duplicate.donorSystem[0]);
  assert.throws(() => validateNative(duplicate), /Duplicate/);
  const wrongAbi = structuredClone(native);
  wrongAbi.donorSystem[0].abi = arm64;
  assert.throws(() => validateNative(wrongAbi), /wrong ABI/);
});

test('artifact input pinning rejects another run, commit, digest, size or expired artifact without fallback', () => {
  const pin = INPUT_PINS.native;
  const run = { id: pin.run, head_sha: pin.revision, path: pin.workflow, conclusion: 'success', status: 'completed',
    repository: { id: INPUT_PINS.repositoryId, full_name: INPUT_PINS.repository } };
  const artifact = { id: pin.artifact, name: pin.name, expired: false, size_in_bytes: pin.bytes, digest: `sha256:${pin.sha256}`,
    workflow_run: { id: pin.run, head_sha: pin.revision, repository_id: INPUT_PINS.repositoryId } };
  assert.doesNotThrow(() => assertArtifactMetadata(pin, run, artifact));
  for (const change of [{ id: pin.run + 1 }, { head_sha: '0'.repeat(40) }, { conclusion: 'failure' }, { path: 'another.yml' }]) {
    assert.throws(() => assertArtifactMetadata(pin, { ...run, ...change }, artifact), /metadata differs/);
  }
  for (const change of [{ expired: true }, { size_in_bytes: pin.bytes + 1 }, { digest: 'sha256:' + '0'.repeat(64) },
    { workflow_run: { ...artifact.workflow_run, head_sha: '0'.repeat(40) } }]) {
    assert.throws(() => assertArtifactMetadata(pin, run, { ...artifact, ...change }), /metadata differs/);
  }
  assert.throws(() => verifyBytes(Buffer.from('corrupted'), pin.sha256, 'archive'), /Pinned checksum differs/);
});

test('the successful parser report is evidence for full-R identity, not successful Q framework integration', () => {
  const report = { schema: 1, nativeRun: String(INPUT_PINS.native.run), parserBackportVerified: true,
    results: ABI_PINS.map(pin => ({ abi: pin.abi, donorLibrarySha256: pin.donorSha256,
      fullBuild: { built: true, abi: pin.abi, sha256: pin.fullSha256, originalStaticApiPresent: false,
        missingDonorExports: [STATIC_Q_API, ...Array.from({ length: pin.missingExports - 1 }, (_, i) => `missing_${i}`)] },
      fullDependencies: { symbolParser: 2, passed: true } })) };
  assert.doesNotThrow(() => assertHistoricalReport(report));
  for (const field of ['sha256', 'abi', 'originalStaticApiPresent']) {
    const changed = structuredClone(report);
    changed.results[0].fullBuild[field] = field === 'originalStaticApiPresent' ? true : 'changed';
    assert.throws(() => assertHistoricalReport(changed), /full-R result differs/);
  }
  const changed = structuredClone(report);
  changed.results[0].fullDependencies.passed = false;
  assert.throws(() => assertHistoricalReport(changed), /full-R result differs/);
});

test('successful observed import retention leaves layout, semantics, FCM5 and ROM gates closed', () => {
  const complete = ABI_PINS.map(pin => ({ abi: pin.abi, directDonorConsumerCount: 1, directDonorRequestCount: 3,
    directStrongImportRetentionPassed: true, qObjectLayoutValidated: true, qApiSemanticsValidated: true, readyToPackage: true }));
  const gate = evaluateIntegration(complete);
  assert.equal(gate.status, 'blocked-q-layout-semantics-and-consumer-coverage');
  assert.equal(gate.directStrongImportsRetained, true);
  for (const key of [...Object.keys(CLOSED_GATES), 'integrationGatePassed']) assert.equal(gate[key], false, key);
  assert.equal(evaluateIntegration([complete[0]]).status, 'blocked-incomplete-abi-evidence');
  assert.equal(evaluateIntegration([complete[0], complete[0]]).status, 'blocked-incomplete-abi-evidence');
  assert.equal(evaluateIntegration([{ ...complete[0], directDonorConsumerCount: 0 }, complete[1]]).status, 'blocked-incomplete-consumer-evidence');
  assert.equal(evaluateIntegration([{ ...complete[0], directStrongImportRetentionPassed: false }, complete[1]]).status, 'blocked-required-donor-imports');
});

test('pinned source verification stops at a corrupt cached source and never refetches it as an integrity fallback', async () => {
  const cacheRoot = fs.mkdtempSync(path.join(tmpdir(), 'vintf-q-integration-source-'));
  const calls = [];
  try {
    fs.mkdirSync(path.join(cacheRoot, 'q'), { recursive: true });
    fs.writeFileSync(path.join(cacheRoot, 'q/VintfObject.cpp'), 'corrupt source');
    await assert.rejects(verifySources({ cacheRoot, fetchBytes: async url => {
      calls.push(url);
      if (url.endsWith('?format=JSON')) {
        const pin = url.includes(SOURCE_PINS.q.revision) ? SOURCE_PINS.q : SOURCE_PINS.r;
        return Buffer.from(JSON.stringify({ commit: pin.revision, tree: pin.tree }));
      }
      return Buffer.from('Y29ycnVwdCBzb3VyY2U=');
    } }), /Pinned checksum differs/);
    assert.equal(calls.some(url => url.includes('/VintfObject.cpp?')), false);
  } finally { fs.rmSync(cacheRoot, { recursive: true, force: true }); }
});
