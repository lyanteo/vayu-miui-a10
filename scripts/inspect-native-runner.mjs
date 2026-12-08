import * as fs from 'node:fs';
import * as path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

const OPTIONS = ['CONFIG_VIRTUALIZATION', 'CONFIG_KVM', 'CONFIG_KVM_ARM_HOST', 'CONFIG_ANDROID_BINDERFS',
  'CONFIG_NAMESPACES', 'CONFIG_USER_NS', 'CONFIG_PID_NS', 'CONFIG_BLK_DEV_LOOP'];

export function kernelConfigOptions(text) {
  const lines = new Set(text.split(/\r?\n/));
  return Object.fromEntries(OPTIONS.map(name => [name, lines.has(`${name}=y`) ? 'y'
    : lines.has(`${name}=m`) ? 'm' : lines.has(`# ${name} is not set`) ? 'n' : 'unknown']));
}

export function assessRunner(devices, config) {
  const kvm = devices['/dev/kvm'];
  // Device/config presence is only a prerequisite. Do not open KVM, issue ioctls,
  // load modules, mount filesystems or execute any guest to discover capabilities.
  const kvmDeviceAccessible = kvm?.character === true && kvm.canRead === true && kvm.canWrite === true;
  const blockers = [];
  if (!kvmDeviceAccessible) blockers.push('No accessible KVM character device in this execution context');
  if (config.CONFIG_VIRTUALIZATION === 'n') blockers.push('Running kernel configuration disables virtualization');
  if (config.CONFIG_USER_NS === 'n') blockers.push('Running kernel configuration disables user namespaces');
  if (config.CONFIG_PID_NS === 'n') blockers.push('Running kernel configuration disables PID namespaces');
  return { kvmDeviceAccessible,
    hardwareVmPrerequisitesObserved: kvmDeviceAccessible && config.CONFIG_VIRTUALIZATION !== 'n',
    userAndPidNamespacePrerequisitesObserved: config.CONFIG_USER_NS === 'y' && config.CONFIG_PID_NS === 'y',
    blockers, vmExecutionTested: false, containerIsolationValidated: false,
    nativeUserspaceExecutionProvesRomBoot: false, fullRomBootValidated: false,
    conclusion: 'Userspace diagnostics only; neither device presence nor an emulator/container can prove target vayu ROM boot' };
}

export function inspectRunner() {
  const devices = {};
  for (const filename of ['/dev/kvm', '/dev/vhost-vsock', '/dev/binderfs', '/dev/binder', '/dev/vndbinder']) {
    try {
      const stat = fs.statSync(filename);
      const accessible = mode => { try { fs.accessSync(filename, mode); return true; } catch { return false; } };
      devices[filename] = { character: stat.isCharacterDevice(), directory: stat.isDirectory(),
        mode: (stat.mode & 0o777).toString(8), canRead: accessible(fs.constants.R_OK), canWrite: accessible(fs.constants.W_OK) };
    } catch (error) { devices[filename] = { error: error.code }; }
  }
  let config = kernelConfigOptions('');
  let kernelConfigError = null;
  try {
    config = kernelConfigOptions(gunzipSync(fs.readFileSync('/proc/config.gz'), { maxOutputLength: 4 * 1024 * 1024 }).toString());
  } catch (error) { kernelConfigError = error.code ?? error.message; }
  let kernelRelease = null;
  try { kernelRelease = fs.readFileSync('/proc/sys/kernel/osrelease', 'utf8').trim(); } catch { /* optional */ }
  return { schema: 1, scope: 'Read-only file metadata and running kernel configuration; no driver opened or guest executed',
    kernelRelease, devices, kernelConfig: config, kernelConfigError, assessment: assessRunner(devices, config),
    phonePartitionsWritten: false, vmStarted: false, romInitExecuted: false, deviceBootTested: false };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  console.log(JSON.stringify(inspectRunner(), null, 2));
}
