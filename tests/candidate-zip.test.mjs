import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { candidateZipPlan, candidateZipMembers } from '../scripts/build-candidate-zip.mjs';
import { recoveryPlan } from '../scripts/recovery-package.mjs';

function fixture() {
  const sha256 = 'a'.repeat(64);
  const roms = ['base', 'donor'].map(role => ({ role, device: role, android: role === 'base' ? '11' : '10', version: role, md5: role.repeat(8).slice(0, 32) }));
  const source = Object.fromEntries(roms.map(rom => [rom.role, { ...rom }]));
  const runs = { boot: '1', system: '2', vendor: '3' };
  const image = { bytes: 4096, sha256 };
  const gates = { schema: 1, readyToPackage: false, readyToFlash: false, deviceBootTested: false, avbReady: false, phonePartitionsWritten: false };
  const plan = { schema: 1, target: 'vayu', readyToPackage: false, deviceBootTested: false,
    experimentalProfile: { requestedByUser: true, dataEncryption: 'disabled', selinux: 'permissive', run: '4' },
    bootCandidate: { run: '1', ...image }, systemAssembly: { run: '2', ...image }, vendorAssembly: { run: '3', ...image },
    patchedNativeRuntime: { bundleRun: '5', bundleSha256: sha256 }, unresolved: ['unverified'],
    partitionLayout: { dynamic: true, group: 'qti_dynamic_partitions', superBytes: 24576, metadataReserveBytes: 4096, bootBytes: 4096 } };
  const reports = {
    boot: { ...gates, run: '1', source: source.base, boot: { ...image, header: { headerVersion: 2 } }, candidateBootImageBuilt: true,
      independentMkbootimg: { bytesMatched: true }, cmdlineAppliedToBootImage: true, candidateFstabEncryptionEntries: 0, profileRun: '4',
      components: ['kernel', 'dtb'].map(name => ({ name, stockBytesPreserved: true })) },
    system: { ...gates, run: '2', source, image, filesystemCheck: 'passed', originalZipCacheUnchanged: true,
      runtimeBundleRun: '5', runtimeBundleSha256: sha256, runtimeFilesInstalled: 2, completeRomAssembled: false,
      linkerConfig: { configSelectionAndExecutionValidated: false } },
    vendor: { ...gates, run: '3', source, image, status: 'combined-vendor-image-assembled-offline', filesystemCheck: 'passed', originalCacheUnchanged: true,
      overlayFiles: 7, experimentalProfile: { dataEncryption: 'disabled-in-vendor-fstab', existingEncryptedUserdataSupported: false },
      avb: { ready: false }, historicalNeverallow: { modifiedByAssembly: false } },
  };
  return { plan, roms, reports, runs };
}
const make = value => candidateZipPlan(value.plan, value.roms, value.reports, value.runs);

test('a diagnostic component ZIP retains missing images and cannot authorize the recovery installer', () => {
  const value = fixture();
  const result = make(value);
  assert.deepEqual(result.images.map(item => item.name), ['boot', 'system', 'vendor']);
  assert.deepEqual(result.missingFinalImages, ['product', 'odm', 'system_ext', 'dtbo', 'vbmeta', 'vbmeta_system']);
  for (const key of ['readyToPackage', 'readyToFlash', 'installable', 'installerIncluded', 'recoveryPatched', 'firmwareIncluded', 'deviceBootTested']) assert.equal(result[key], false);
  assert.throws(() => recoveryPlan(value.plan, result), /packaging gate is closed/);
  assert.ok(candidateZipMembers(result).every(member => !/META-INF|updat|firmware|operations/.test(member)));
});

test('diagnostic ZIP rejects component source, run, checksum and gate substitution', () => {
  const changes = [
    v => { v.reports.system.source.donor.version = 'wrong'; },
    v => { v.runs.boot = '9'; },
    v => { v.plan.vendorAssembly.sha256 = 'b'.repeat(64); },
    v => { v.reports.boot.readyToFlash = true; },
    v => { delete v.reports.vendor.phonePartitionsWritten; },
    v => { v.reports.boot.components[0].stockBytesPreserved = false; },
    v => { v.reports.vendor.experimentalProfile.existingEncryptedUserdataSupported = true; },
    v => { v.reports.system.runtimeBundleSha256 = 'b'.repeat(64); },
  ];
  for (const change of changes) { const value = fixture(); change(value); assert.throws(() => make(value)); }
});

test('component capacity checks do not silently authorize a final super allocation', () => {
  const value = fixture();
  value.plan.partitionLayout.superBytes = 8192;
  assert.throws(() => make(value), /device bounds/);
  value.plan.partitionLayout.superBytes = 24576;
  assert.equal(make(value).finalPartitionAllocationValidated, false);
  value.plan.partitionLayout.bootBytes = 0;
  assert.throws(() => make(value), /device bounds/);
});

test('diagnostic ZIP layout rejects alternate image paths, partitions and installer claims', () => {
  const original = make(fixture());
  for (const modify of [v => { v.images[0].member = '../boot.img'; }, v => { v.images[0].name = 'abl'; },
    v => { v.images.push(v.images[0]); }, v => { v.installerIncluded = true; }, v => { v.installable = true; }]) {
    const manifest = structuredClone(original); modify(manifest); assert.throws(() => candidateZipMembers(manifest));
  }
});

test('ZIP CLI rejects local execution before creating input or output directories', () => {
  const output = new URL('../candidate-zip-output/', import.meta.url);
  const before = fs.existsSync(output);
  assert.throws(() => execFileSync(process.execPath, ['scripts/build-candidate-zip.mjs'], {
    cwd: new URL('../', import.meta.url), env: { ...process.env, GITHUB_ACTIONS: 'false' }, stdio: 'pipe',
  }), /Command failed/);
  assert.equal(fs.existsSync(output), before);
});
