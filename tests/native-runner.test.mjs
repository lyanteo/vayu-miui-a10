import assert from 'node:assert/strict';
import test from 'node:test';
import { kernelConfigOptions, assessRunner } from '../scripts/inspect-native-runner.mjs';

test('runner capability inspection preserves unknown kernel options instead of inferring support', () => {
  const config = kernelConfigOptions('CONFIG_KVM=m\n# CONFIG_VIRTUALIZATION is not set\nCONFIG_ANDROID_BINDERFS=y\n');
  assert.equal(config.CONFIG_KVM, 'm');
  assert.equal(config.CONFIG_VIRTUALIZATION, 'n');
  assert.equal(config.CONFIG_ANDROID_BINDERFS, 'y');
  assert.equal(config.CONFIG_PID_NS, 'unknown');
  const report = assessRunner({ '/dev/kvm': { error: 'ENOENT' } }, config);
  assert.equal(report.hardwareVmPrerequisitesObserved, false);
  assert.equal(report.userAndPidNamespacePrerequisitesObserved, false);
  assert.equal(report.fullRomBootValidated, false);
});

test('accessible KVM and enabled namespaces are prerequisites, never proof of VM isolation or ROM boot', () => {
  const devices = { '/dev/kvm': { character: true, canRead: true, canWrite: true } };
  const config = kernelConfigOptions('CONFIG_VIRTUALIZATION=y\nCONFIG_USER_NS=y\nCONFIG_PID_NS=y');
  const report = assessRunner(devices, config);
  assert.equal(report.hardwareVmPrerequisitesObserved, true);
  assert.equal(report.userAndPidNamespacePrerequisitesObserved, true);
  assert.equal(report.vmExecutionTested, false);
  assert.equal(report.containerIsolationValidated, false);
  assert.equal(report.nativeUserspaceExecutionProvesRomBoot, false);
  assert.equal(report.fullRomBootValidated, false);
  devices['/dev/kvm'].canWrite = false;
  assert.equal(assessRunner(devices, config).hardwareVmPrerequisitesObserved, false);
});
