import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { REFERENCE_PROFILE, fetchReferenceSource, verifyReferenceSource, referenceExportEffects }
  from '../compat/vintf-q-platform-build/reference-profile.mjs';
import { ABI_PINS, CLOSED_GATES, Q_SOURCES, STATIC_Q_API, SOURCE_PINS, compileFlags,
  fullLibraryLinkArgs, compareExports, finalizeBaselineReport, verifyModuleHashes } from '../scripts/vintf-q-platform-build.mjs';

const definition = (name, change = {}) => ({ name, binding: 'GLOBAL', visibility: 'DEFAULT', type: 'FUNC', size: 123,
  versionIndex: 1, version: null, versionHidden: false, default: true, ...change });
const elf = (abi, exports) => ({ symbolParser: 2, abi, name: 'libvintf.so', soname: 'libvintf.so',
  needed: [], imports: [], exports });

test('Q reference flags are additive only in an isolated full-library build; original Q clients retain original flags', () => {
  const paths = { work: '/fixture/work', binaries: '/fixture/binaries', evidence: '/fixture/evidence' };
  for (const pin of ABI_PINS) {
    const baseline = compileFlags(paths, pin.target), reference = compileFlags(paths, pin.target, { referenceProfile: true });
    assert.ok(baseline.includes('-std=c++17'));
    assert.ok(!baseline.includes(REFERENCE_PROFILE.standard));
    assert.ok(reference.includes(REFERENCE_PROFILE.standard));
    assert.ok(!reference.includes('-std=c++17'));
    for (const flag of REFERENCE_PROFILE.compileFlags) {
      assert.ok(!baseline.includes(flag));
      assert.ok(reference.includes(flag));
    }
    assert.deepEqual(reference.filter(flag => flag !== REFERENCE_PROFILE.standard && !REFERENCE_PROFILE.compileFlags.includes(flag)),
      baseline.filter(flag => flag !== '-std=c++17'));
    assert.deepEqual(compileFlags({ ...paths, referenceProfile: true }, pin.target, { client: true }),
      compileFlags(paths, pin.target, { client: true }));
    assert.throws(() => compileFlags(paths, pin.target, { client: true, referenceProfile: true }), /original baseline compile flags/);
    const objects = Q_SOURCES.map(source => `/fixture/${source}.o`);
    const baseLink = fullLibraryLinkArgs(paths, pin, objects);
    const refPaths = { ...paths, referenceProfile: true, binaries: '/fixture/binaries/reference-profile', evidence: '/fixture/evidence/reference-profile' };
    const refLink = fullLibraryLinkArgs(refPaths, pin, objects);
    for (const flag of REFERENCE_PROFILE.linkFlags) {
      assert.ok(!baseLink.includes(flag));
      assert.ok(refLink.includes(flag));
    }
    assert.deepEqual(refLink.filter(arg => objects.includes(arg)), objects);
    for (const args of [baseLink, refLink]) {
      assert.ok(args.includes('-Wl,--no-undefined'));
      assert.ok(args.includes('-Wl,-z,defs'));
      assert.ok(args.includes('-Wl,-soname,libvintf.so'));
      assert.ok(args.includes('-Wl,--cref'));
      assert.ok(!args.some(arg => /version-script|undefined=|whole-archive/.test(arg)));
    }
    assert.ok(baseLink.includes('-Wl,-Map,/fixture/evidence/' + pin.directory + '-q-full-link.map'));
    assert.ok(refLink.includes('-Wl,-Map,/fixture/evidence/reference-profile/' + pin.directory + '-q-full-link.map'));
    assert.notEqual(baseLink.at(-1), refLink.at(-1));
  }
});

test('Q reference export effects preserve every donor row and expose regressions even when extra counts decrease', () => {
  for (const { abi } of ABI_PINS) {
    const donor = elf(abi, [definition(STATIC_Q_API), definition('required-weak', { binding: 'WEAK' }),
      definition('callback-vtable', { binding: 'WEAK', type: 'OBJECT', size: 40 }), definition('duplicated'), definition('duplicated')]);
    const baseline = elf(abi, [donor.exports[0], donor.exports[2], donor.exports[3], definition('extra-a'), definition('extra-b')]);
    const reference = elf(abi, [donor.exports[0], donor.exports[1], { ...donor.exports[2], size: 48 }, donor.exports[3]]);
    const before = compareExports(donor, baseline), after = compareExports(donor, reference);
    const effects = referenceExportEffects(before, after);
    assert.equal(effects.completeDonorExportRows, 5);
    assert.equal(effects.additionalRowsBefore, 2);
    assert.equal(effects.additionalRowsAfter, 1);
    assert.deepEqual(effects.restoredDonorRows.map(row => row.name), ['required-weak']);
    assert.deepEqual(effects.regressedDonorRows.map(row => [row.name, row.after]), [['callback-vtable', 'data-size-differs']]);
    assert.equal(effects.stillUnretainedDonorRows, 2);
    assert.equal(effects.exactReferenceSurface, false);
    assert.equal(effects.replacesOriginalBaseline, false);
    assert.equal(effects.namesClassifiedAsSafeToRemove, false);
    assert.equal(effects.donorCompilerEquivalenceProven, false);
    assert.throws(() => referenceExportEffects(before, { ...after, abi: 'wrong' }), /identical complete donor/);
    const changedDonor = structuredClone(after); changedDonor.rows[0].original.size++;
    assert.throws(() => referenceExportEffects(before, changedDonor), /identical complete donor/);
  }
});

function successfulAbi(abi) {
  return { abi, fullBuild: { built: true, sourceFiles: [...Q_SOURCES] },
    exportComparison: { donorExportsRetained: true, originalStaticPackageApiPresent: true, exactExportSurface: true },
    ...Object.fromEntries(['donorDependencies', 'libraryDependencies', 'clientDependencies', 'publicClientDependencies', 'donorClientDependencies', 'localeDependencies']
      .map(name => [name, { passed: true }])), qHeaderClient: { passed: true }, publicClient: { passed: true }, donorClient: { passed: true },
    publicDonorDiagnosticsMatch: true, localeControlPassed: true, platformCxxAbi: true, clientHeadersVerified: true, layoutEvidenceRecorded: true };
}

test('Even a hypothetical exact Q reference experiment cannot replace a failed original Q0 baseline or open an integration gate', () => {
  const report = { inputIntegrity: { passed: true }, referenceProfile: { requested: true, sourcesVerified: true },
    results: ABI_PINS.map(({ abi }) => ({ ...successfulAbi(abi),
      exportComparison: { donorExportsRetained: false, originalStaticPackageApiPresent: true, exactExportSurface: false },
      referenceProfile: successfulAbi(abi) })) };
  finalizeBaselineReport(report);
  assert.equal(report.baselinePassed, false);
  assert.equal(report.referenceProfile.exactExportSurface, true);
  assert.equal(report.referenceProfile.diagnosticCompleted, true);
  assert.equal(report.referenceProfile.replacesOriginalBaseline, false);
  assert.equal(report.referenceProfile.referenceClangUsed, false);
  assert.equal(report.referenceProfile.donorCompilerEquivalenceProven, false);
  for (const key of Object.keys(CLOSED_GATES)) {
    assert.equal(report[key], false);
    assert.equal(report.referenceProfile[key], false);
  }
  report.results[0].referenceProfile.qHeaderClient.passed = false;
  finalizeBaselineReport(report);
  assert.equal(report.referenceProfile.status, 'blocked-reference-profile');
  report.results.pop();
  finalizeBaselineReport(report);
  assert.equal(report.referenceProfile.completeAbis, false);
  assert.equal(report.referenceProfile.diagnosticCompleted, false);
});

test('Q reference source retrieval rejects unknown pins, failed responses, oversized streams and invalid or changed source bytes', async () => {
  const pin = REFERENCE_PROFILE.sources[0];
  await assert.rejects(fetchReferenceSource({ ...pin }, () => { throw new Error('must not fetch'); }), /Unknown Q Soong/);
  await assert.rejects(fetchReferenceSource(pin, async () => new Response('', { status: 404 })), /source fetch failed/);
  await assert.rejects(fetchReferenceSource(pin, async () => new Response('A'.repeat(128 * 1024 + 1))), /response cap/);
  await assert.rejects(fetchReferenceSource(pin, async () => new Response('invalid!')), /base64/);
  await assert.rejects(fetchReferenceSource(pin, async (url, options) => {
    assert.ok(url.includes(REFERENCE_PROFILE.revision));
    assert.equal(options.redirect, 'error');
    assert.ok(options.signal instanceof AbortSignal);
    return new Response(Buffer.from('different source').toString('base64'));
  }), /reference differs/);
  assert.throws(() => verifyReferenceSource(pin, Buffer.alloc(pin.bytes)), /reference differs/);
});

test('Exact small Q Soong references verify by hash and through the bounded retrieval path',
  { skip: !process.env.VINTF_Q_SOONG_SOURCE_DIR }, async () => {
    for (const pin of REFERENCE_PROFILE.sources) {
      const bytes = fs.readFileSync(path.join(process.env.VINTF_Q_SOONG_SOURCE_DIR, pin.member));
      assert.equal(verifyReferenceSource(pin, bytes).verified, true);
      const record = await fetchReferenceSource(pin, async () => new Response(bytes.toString('base64')));
      assert.deepEqual(record.content, bytes);
      assert.equal(record.sha256, pin.sha256);
      const corrupted = Buffer.from(bytes); corrupted[0] ^= 1;
      assert.throws(() => verifyReferenceSource(pin, corrupted), /reference differs/);
    }
  });

test('Q reference option preserves hosted refusal and the explicit reviewed-candidate pin without accepting historical parser bytes', () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'vintf-q-reference-guard-'));
  try {
    const run = spawnSync(process.execPath, [path.resolve('scripts/vintf-q-platform-build.mjs'), '--reference-profile'], {
      cwd: directory, env: { ...process.env, GITHUB_ACTIONS: 'false' }, encoding: 'utf8' });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /GitHub-hosted Linux x64/);
    assert.deepEqual(fs.readdirSync(directory), []);
  } finally { fs.rmdirSync(directory); }
  assert.equal(SOURCE_PINS.localModulePins.files['scripts/vintf-consumer-closure.mjs'],
    'ae5aa63877f0b0ec34d42e8ccf3bc602befc543fca6ec80be0ab3d9b9e90ca0e');
  assert.equal(SOURCE_PINS.localModulePins.selectionCandidate.replacesConsumerSha256, '305f253dc366f50777c42a614eb720c645c89011ddb3e3d8ca8abae87e763d3d');
  const records = Object.entries(SOURCE_PINS.localModulePins.files).map(([member, sha256]) => ({ member, sha256, error: null }));
  records.find(record => record.member === 'scripts/vintf-consumer-closure.mjs').sha256 =
    '305f253dc366f50777c42a614eb720c645c89011ddb3e3d8ca8abae87e763d3d';
  assert.throws(() => verifyModuleHashes(records), /explicit hash review required/);
});
