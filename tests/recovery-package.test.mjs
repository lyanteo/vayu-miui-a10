import assert from 'node:assert/strict';
import test from 'node:test';
import { recoveryPlan } from '../scripts/recovery-package.mjs';

const layout = { dynamic: true, group: 'qti_dynamic_partitions', superBytes: 9126805504,
  metadataReserveBytes: 4194304, bootBytes: 134217728, dtboBytes: 33554432, vbmetaBytes: 131072, vbmetaSystemBytes: 131072 };
function fixture() {
  return { schema: 1, target: 'vayu', android: '10', experimental: true, deviceBootTested: false,
    validation: { nativeDependenciesPassed: true, vendorNamespaceExecutionPassed: true,
      policyCompilationPassed: true, vintfCompatibilityPassed: true, bootAdaptationChecked: true },
    images: ['system', 'vendor', 'product', 'odm', 'system_ext', 'boot', 'dtbo', 'vbmeta', 'vbmeta_system']
      .map(name => ({ name, bytes: 4096, sha256: 'a'.repeat(64) })) };
}

test('recovery package restricts writes to vayu OS partitions and retains the super metadata reserve', () => {
  const result = recoveryPlan(layout, fixture());
  assert.equal(result.groupLimit, 9122611200);
  assert.match(result.script, /requires vayu/);
  assert.match(result.script, /map_partition\("system"\)/);
  assert.doesNotMatch(result.script, /firmware-update|userdata|persist|modem|format\(/);
  assert.match(result.dynamic, /resize system_ext 4096/);
});

test('packaging rejects unresolved compatibility, unknown images, and partition or super overflow', () => {
  const incomplete = fixture();
  incomplete.validation.vintfCompatibilityPassed = false;
  assert.throws(() => recoveryPlan(layout, incomplete), /checks incomplete/);
  const firmware = fixture();
  firmware.images[0].name = 'modem';
  assert.throws(() => recoveryPlan(layout, firmware), /OS images/);
  const boot = fixture();
  boot.images.find(item => item.name === 'boot').bytes = layout.bootBytes + 4096;
  assert.throws(() => recoveryPlan(layout, boot), /exceeds partition/);
  const system = fixture();
  system.images[0].bytes = layout.superBytes;
  assert.throws(() => recoveryPlan(layout, system), /super allocation/);
});
