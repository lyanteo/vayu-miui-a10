import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { recoveryPlan } from '../scripts/recovery-package.mjs';

const layout = { dynamic: true, group: 'qti_dynamic_partitions', superBytes: 9126805504,
  metadataReserveBytes: 4194304, bootBytes: 134217728, dtboBytes: 33554432, vbmetaBytes: 131072, vbmetaSystemBytes: 131072 };
function fixture() {
  return { schema: 1, target: 'vayu', android: '10', experimental: true, deviceBootTested: false,
    recoveryImageSha256: 'b'.repeat(64),
    validation: { nativeDependenciesPassed: true, vendorNamespaceExecutionPassed: true,
      policyCompilationPassed: true, policyNeverallowPassed: true, vintfCompatibilityPassed: true,
      bootAdaptationChecked: true, recoveryCompatibilityPassed: true },
    images: ['system', 'vendor', 'product', 'odm', 'system_ext', 'boot', 'dtbo', 'vbmeta', 'vbmeta_system']
      .map(name => ({ name, bytes: 4096, sha256: 'a'.repeat(64) })) };
}

// Synthetic approval only: these hashes and reports are not device evidence.
function project() {
  return { schema: 1, target: 'vayu', status: 'ready-for-experimental-package', readyToPackage: true,
    unresolved: [], partitionLayout: { ...layout },
    recoveryCompatibility: { status: 'validated-android10-dynamic-partitions',
      recoveryBuildIdentified: true, android10Validated: true, dynamicPartitionUpdaterValidated: true,
      buildId: 'synthetic-test-only', imageSha256: 'b'.repeat(64), validationReport: 'synthetic-test-report' } };
}

test('recovery package restricts writes to vayu OS partitions and retains the super metadata reserve', () => {
  const result = recoveryPlan(project(), fixture());
  assert.equal(result.groupLimit, 9122611200);
  assert.match(result.script, /requires vayu/);
  assert.match(result.script, /map_partition\("system"\)/);
  assert.doesNotMatch(result.script, /firmware-update|userdata|persist|modem|format\(/);
  assert.match(result.dynamic, /resize system_ext 4096/);
});

test('packaging rejects unresolved compatibility, unknown images, and partition or super overflow', () => {
  const incomplete = fixture();
  incomplete.validation.vintfCompatibilityPassed = false;
  assert.throws(() => recoveryPlan(project(), incomplete), /checks incomplete/);
  const firmware = fixture();
  firmware.images[0].name = 'modem';
  assert.throws(() => recoveryPlan(project(), firmware), /OS images/);
  const boot = fixture();
  boot.images.find(item => item.name === 'boot').bytes = layout.bootBytes + 4096;
  assert.throws(() => recoveryPlan(project(), boot), /exceeds partition/);
  const system = fixture();
  system.images[0].bytes = layout.superBytes;
  assert.throws(() => recoveryPlan(project(), system), /super allocation/);
});

test('packaging fails closed for the real project even if assembly validation flags claim success', () => {
  const real = JSON.parse(fs.readFileSync(new URL('../port-plan.json', import.meta.url)));
  assert.equal(real.readyToPackage, false);
  assert.equal(real.deviceBootTested, false);
  assert.throws(() => recoveryPlan(real, fixture()), /packaging gate is closed/);
  const disabled = project();
  delete disabled.readyToPackage;
  assert.throws(() => recoveryPlan(disabled, fixture()), /packaging gate is closed/);
  const blocked = project();
  blocked.unresolved.push('A verified assembly blocker remains');
  assert.throws(() => recoveryPlan(blocked, fixture()), /packaging gate is closed/);
  const wrongState = project();
  wrongState.status = 'source-adaptation-required';
  assert.throws(() => recoveryPlan(wrongState, fixture()), /packaging gate is closed/);
});

test('packaging requires compatible recovery evidence and rejects a different recovery image', () => {
  for (const name of ['recoveryBuildIdentified', 'android10Validated', 'dynamicPartitionUpdaterValidated',
    'buildId', 'imageSha256', 'validationReport', 'status']) {
    const plan = project();
    delete plan.recoveryCompatibility[name];
    assert.throws(() => recoveryPlan(plan, fixture()), /recovery.*evidence required/);
  }
  const assembly = fixture();
  assembly.recoveryImageSha256 = 'c'.repeat(64);
  assert.throws(() => recoveryPlan(project(), assembly), /recovery.*evidence required/);
  for (const name of ['policyNeverallowPassed', 'recoveryCompatibilityPassed']) {
    const incomplete = fixture();
    incomplete.validation[name] = false;
    assert.throws(() => recoveryPlan(project(), incomplete), /checks incomplete/);
  }
});
