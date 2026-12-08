import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { availableParallelism } from 'node:os';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import { parseReadelf } from './native-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const hashFile = filename => sha256(fs.readFileSync(filename));
const safeName = /^[A-Za-z0-9+_.-]+$/;
const serviceName = 'vayu.compat.ipc/diagnostic';
export const runtimePin = Object.freeze({
  repository: 'lyanteo/vayu-miui-a10', run: '47976240956',
  artifact: 'vayu-a10-native-runtime-diagnostics', filename: 'native-runtime.tar.gz',
  bytes: 4369484, sha256: '14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb', files: 52,
});
export const kernelPin = Object.freeze({
  repository: 'https://android.googlesource.com/kernel/common', branch: 'android12-5.10',
  commit: '30491c3dba33d744b0890e4ca5b967c36c01d575', tree: 'e9e4c9b516fbe4b54b517172bb6535faea30baca',
  baseRelease: '5.10.272', localVersion: '-binder-ipc-diag',
  sourcePinKind: 'git-sha1-commit-and-tree-with-critical-source-sha256',
  files: {
    'Makefile': '1a193a7d5b2e1f6c1c20dbafe6542c1581156e7c0e46462cfe9bae8ddf0fef87',
    'scripts/setlocalversion': '89a988f91efc2aa987707963363df680e249970c8965f836a1d17f538994920a',
    'drivers/android/binder.c': '1c9c7dbe1dcfd3cc7654e8333b95de725cab85cca439fe2a63126627cf125bbc',
    'drivers/android/binder_alloc.c': 'a1cab0dce740cbe581ebbebb821f955aa197a8fdcc5aa71fac49749f783233d5',
    'drivers/android/binderfs.c': '457ba4ac2e38d04088a6a3494645782ee38491d5de5a5b0083c86f7cf5c11d82',
    'include/uapi/linux/android/binder.h': '8727561af69913e6da45b7f5c80bf86f60baf408ec37def70054dc3e70bfe95d',
    'include/uapi/linux/android/binderfs.h': '7c467a4a4c8d9b7a0946f670d68899e9ed31ba6ec2e26cb52a16cf4afbda3351',
    'drivers/android/Kconfig': 'b34f80d6ef8dce94f1839051febd4ba41e321d5e5cba0c4bcd46295c88235d18',
    'arch/arm64/configs/defconfig': '38b3e141c7369acb3bee841589f0787143130ae3ed986db9b2ccc872d7d58bae',
  },
});
const abis = [
  { directory: 'lib', abi: 'ELF32-machine40', target: 'armv7a-linux-androideabi29', linker: 'linker', binder: '226d303392fbbe92812af19b3f7bfd05d8d0b1e55b1cd4c5e969acc3bfaaffe7' },
  { directory: 'lib64', abi: 'ELF64-machine183', target: 'aarch64-linux-android29', linker: 'linker64', binder: '0cc7a65ba916d9c8b474bfbcdb4ccaaad36fbfdbb87e925c35d95e98d247f9b7' },
];
const ndkVersion = '27.2.12479018';
const maximumTarBytes = 64 * 1024 * 1024;

function linkerSelfNames(directory) {
  const name = directory === 'lib64' ? 'linker64' : 'linker';
  // Q linker_main initializes its own link_map using a compiled-in path, even
  // when the verified executable was invoked directly from /runtime. These
  // names are not evidence of another file loaded from an Android root.
  return [`/system/bin/${name}`, `/apex/com.android.runtime/bin/${name}`, `/apex/com.android.runtime.release/bin/${name}`];
}

export function closedGates() {
  return { fullRomNamespaceValidated: false, namespaceValidated: false, frameworkHalTested: false,
    stockVayuBinderDriverValidated: false, crossAbiIpcTested: false, vintfCompatibilityValidated: false, selinuxPolicyValidated: false,
    installerIncluded: false, installable: false, readyToPackage: false, readyToFlash: false,
    bootValidated: false, deviceBootTested: false, phonePartitionsWritten: false, installedInRom: false };
}

function relativeName(name) {
  return typeof name === 'string' && name.length > 0 && name.length < 256 && !name.startsWith('/')
    && name.split('/').every(part => safeName.test(part) && part !== '.' && part !== '..');
}

// Reject all links, devices, extensions and ambiguous names BEFORE staging any
// archive content. The original bundle uses ordinary GNU tar regular entries.
export function readStrictTar(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > maximumTarBytes || bytes.length % 512) throw new Error('Invalid tar size');
  const files = new Map(), seen = new Set();
  let position = 0, ended = false;
  const field = (header, start, length) => {
    const raw = header.subarray(start, start + length);
    const zero = raw.indexOf(0);
    if (raw.some(byte => byte > 127) || (zero >= 0 && raw.subarray(zero).some(byte => byte !== 0))) throw new Error('Ambiguous tar field');
    return raw.subarray(0, zero < 0 ? undefined : zero).toString('ascii');
  };
  while (position + 512 <= bytes.length) {
    const header = bytes.subarray(position, position + 512);
    if (header.every(byte => byte === 0)) {
      if (position + 1024 > bytes.length || bytes.subarray(position).some(byte => byte !== 0)) throw new Error('Invalid tar trailer');
      ended = true;
      break;
    }
    const octal = (start, length) => {
      const text = header.subarray(start, start + length).toString('ascii').replaceAll('\0', '').trim();
      if (!/^[0-7]+$/.test(text)) throw new Error('Invalid tar numeric field');
      return Number.parseInt(text, 8);
    };
    const expected = octal(148, 8);
    const checksum = header.reduce((sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte), 0);
    if (expected !== checksum) throw new Error('Tar header checksum differs');
    const prefix = field(header, 345, 155);
    const name = `${prefix ? `${prefix}/` : ''}${field(header, 0, 100)}`.replace(/\/$/, '');
    const size = octal(124, 12);
    const type = String.fromCharCode(header[156]);
    if (!relativeName(name) || !(name === 'native-runtime' || name.startsWith('native-runtime/')) || seen.has(name)
        || !['0', '\0', '5'].includes(type) || field(header, 157, 100)
        || (name === 'native-runtime' && type !== '5')
        || (type === '5' && size !== 0) || size > maximumTarBytes || position + 512 + size > bytes.length) throw new Error('Unsafe or duplicate tar entry');
    seen.add(name);
    if (type !== '5') files.set(name.slice('native-runtime/'.length), Buffer.from(bytes.subarray(position + 512, position + 512 + size)));
    position += 512 + Math.ceil(size / 512) * 512;
  }
  if (!ended || !files.has('manifest.json')) throw new Error('Incomplete runtime tar');
  return files;
}

export function verifyRuntimeManifest(manifest, roms) {
  if (manifest.schema !== 1 || manifest.files?.length !== runtimePin.files || manifest.tests?.length !== 2
      || manifest.binderTestsIncluded !== true || manifest.namespaceTestsIncluded !== true
      || manifest.cxxUnwindDependencyPatched !== true || manifest.cxxPatches?.length !== 2
      || manifest.namespaceQemuResults?.length !== 2) throw new Error('Tested patched runtime manifest required');
  for (const role of ['base', 'donor']) {
    const rom = roms.find(item => item.role === role);
    if (!rom || manifest.source?.[role]?.md5 !== rom.md5 || manifest.source[role].version !== rom.version) throw new Error('Selected ROM identity differs');
  }
  const names = new Set();
  for (const file of manifest.files) {
    const parts = file.path?.split('/') ?? [];
    const identity = abis.find(item => item.directory === parts[0]);
    if (!relativeName(file.path) || names.has(file.path) || !identity || file.abi !== identity.abi
        || ![2, 3].includes(parts.length) || (parts.length === 3 && parts[1] !== 'framework')
        || !Number.isSafeInteger(file.bytes) || file.bytes < 20 || !/^[a-f0-9]{64}$/.test(file.sha256 ?? '')) throw new Error('Invalid runtime file identity');
    names.add(file.path);
  }
  for (const identity of abis) {
    const entry = name => manifest.files.find(item => item.path === `${identity.directory}/${name}`);
    const patch = manifest.cxxPatches.filter(item => item.abi === identity.abi);
    const tests = manifest.tests.filter(item => item.abi === identity.abi);
    const controls = manifest.namespaceQemuResults.filter(item => item.abi === identity.abi);
    if (entry('libbinder_ndk.so')?.sha256 !== identity.binder || !entry(identity.linker)
        || tests.length !== 1 || tests[0].directory !== identity.directory || tests[0].linker !== `${identity.directory}/${identity.linker}`
        || controls.length !== 1 || controls[0].passed !== true || controls[0].cxxNegativeControlPassed !== true
        || patch.length !== 1 || patch[0].originalCacheUnchanged !== true || patch[0].versionedSymbolsPreserved !== true
        || patch[0].loadedDataPreserved !== true || patch[0].zeroFillPreserved !== true
        || patch[0].addedDependency !== 'libvayu_unwind_compat.so'
        || entry('libc++.so')?.sha256 !== patch[0].patchedSha256
        || entry('libvayu_unwind_compat.so')?.sha256 !== patch[0].bridgeSha256) throw new Error(`Patched Binder provenance differs: ${identity.abi}`);
  }
  return manifest;
}

function verifyElf(bytes, identity) {
  const wide = identity.directory === 'lib64';
  if (bytes.length < 20 || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[5] !== 1
      || bytes[4] !== (wide ? 2 : 1) || bytes.readUInt16LE(18) !== (wide ? 183 : 40)) throw new Error(`ELF ABI differs: ${identity.abi}`);
}

function loadBundle(directory, roms) {
  const archive = path.join(directory, runtimePin.filename);
  if (!fs.lstatSync(archive).isFile() || fs.statSync(archive).size !== runtimePin.bytes || hashFile(archive) !== runtimePin.sha256) throw new Error('Runtime archive differs from pinned run 47976240956');
  const metadata = JSON.parse(fs.readFileSync(path.join(directory, 'bundle.json')));
  if (metadata.schema !== 1 || metadata.bytes !== runtimePin.bytes || metadata.sha256 !== runtimePin.sha256 || metadata.filename !== runtimePin.filename) throw new Error('Runtime archive metadata differs');
  const files = readStrictTar(gunzipSync(fs.readFileSync(archive), { maxOutputLength: maximumTarBytes }));
  const manifest = verifyRuntimeManifest(JSON.parse(files.get('manifest.json').toString()), roms);
  if (files.size !== manifest.files.length + 1) throw new Error('Unlisted runtime archive file');
  for (const entry of manifest.files) {
    const bytes = files.get(entry.path);
    if (!bytes || bytes.length !== entry.bytes || sha256(bytes) !== entry.sha256) throw new Error(`Runtime checksum differs: ${entry.path}`);
    verifyElf(bytes, abis.find(item => item.abi === entry.abi));
  }
  return { manifest, files };
}

// Generate cpio bytes without mknod, mount, a shell, or extraction on the host.
// The only device member is the explicitly authored guest console (5:1).
export function newcArchive(entries) {
  const chunks = [], seen = new Set();
  let inode = 1;
  const append = (name, data, mode, rmajor = 0, rminor = 0) => {
    const nameBytes = Buffer.from(`${name}\0`);
    const fields = [inode++, mode, 0, 0, mode === 0o040755 ? 2 : 1, 0, data.length, 0, 0, rmajor, rminor, nameBytes.length, 0];
    const header = Buffer.from(`070701${fields.map(value => value.toString(16).padStart(8, '0')).join('')}`);
    chunks.push(header, nameBytes, Buffer.alloc((4 - (header.length + nameBytes.length) % 4) % 4), data, Buffer.alloc((4 - data.length % 4) % 4));
  };
  for (const entry of entries) {
    if (!relativeName(entry.name) || seen.has(entry.name) || !['directory', 'file', 'console'].includes(entry.type)
        || (entry.type === 'console' && entry.name !== 'dev/console')) throw new Error('Unsafe initramfs entry');
    seen.add(entry.name);
    if (entry.type === 'directory') append(entry.name, Buffer.alloc(0), 0o040755);
    else if (entry.type === 'console') append(entry.name, Buffer.alloc(0), 0o020600, 5, 1);
    else {
      if (!Buffer.isBuffer(entry.data)) throw new Error('Initramfs data must be bytes');
      append(entry.name, entry.data, entry.executable ? 0o100755 : 0o100644);
    }
  }
  append('TRAILER!!!', Buffer.alloc(0), 0);
  return Buffer.concat(chunks);
}

export function qemuArguments(kernel, initramfs) {
  if (![kernel, initramfs].every(value => path.isAbsolute(value))) throw new Error('Absolute guest input paths required');
  return ['-machine', 'virt,gic-version=3', '-cpu', 'max', '-accel', 'tcg,thread=multi', '-smp', '2', '-m', '768M',
    '-nodefaults', '-nographic', '-monitor', 'none', '-serial', 'stdio', '-nic', 'none', '-no-reboot',
    '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
    '-kernel', kernel, '-initrd', initramfs, '-append', 'console=ttyAMA0 rdinit=/init panic=-1 oops=panic nokaslr'];
}

function allowedKernelRelease(release) {
  const base = `${kernelPin.baseRelease}${kernelPin.localVersion}`;
  return release === base || release === `${base}+`;
}

export function kernelBuildIdentity(utsHeader, releaseFile) {
  // At this source revision setlocalversion can append '+' even with
  // CONFIG_LOCALVERSION_AUTO=n when LOCALVERSION is unset and no annotated
  // tag describes HEAD. Preserve it; bind uname to the actual compiled value.
  const release = typeof utsHeader === 'string' ? /^#define UTS_RELEASE "([^"\r\n]+)"\n$/.exec(utsHeader)?.[1] : null;
  if (!allowedKernelRelease(release) || releaseFile !== `${release}\n`) throw new Error('Generated kernel release identity differs from pinned diagnostic build');
  return { release, utsReleaseHeaderSha256: sha256(utsHeader), kernelReleaseFileSha256: sha256(releaseFile) };
}

export function evaluateGuestEvidence(log, { directory, nonce, kernelRelease, exit = null, signal = null, timedOut = false }) {
  const reasons = [], events = [], lineNumbers = [];
  const lines = log.split(/\r?\n/);
  if (!['lib', 'lib64'].includes(directory) || !/^[a-f0-9]{32}$/.test(nonce)) throw new Error('Guest evidence identity required');
  for (const [lineNumber, line] of lines.entries()) {
    if (!line.startsWith('BINDER_IPC_EVENT ')) continue;
    try {
      const item = JSON.parse(line.slice('BINDER_IPC_EVENT '.length));
      if (item.abi !== directory || item.nonce !== nonce || !Number.isSafeInteger(item.pid) || item.pid < 1
          || !['supervisor', 'broker', 'negative', 'server', 'client'].includes(item.role)) throw new Error('identity');
      events.push(item);
      lineNumbers.push(lineNumber);
    } catch { reasons.push('malformed-or-foreign-event'); }
  }
  const matching = (role, event) => events.filter(item => item.role === role && item.event === event);
  const one = (role, event, predicate = () => true) => {
    const matches = matching(role, event);
    if (matches.length !== 1 || !predicate(matches[0])) reasons.push(`${role}-${event}`);
    return matches[0];
  };
  if (exit !== 0 || signal || timedOut) reasons.push('guest-process-exit');
  if (events.some(item => item.event === 'failure')) reasons.push('guest-reported-failure');
  if (!allowedKernelRelease(kernelRelease)) reasons.push('kernel-build-release-identity');
  const boot = one('supervisor', 'boot', item => item.pid === 1 && item.diagnostic === true && typeof kernelRelease === 'string' && item.kernel === kernelRelease);
  const processes = one('supervisor', 'processes', item => item.pid === 1 && [item.server, item.client, item.broker].every(pid => Number.isSafeInteger(pid) && pid > 1)
    && new Set([item.server, item.client, item.broker]).size === 3);
  const server = processes?.server, client = processes?.client, broker = processes?.broker;
  const drivers = matching('supervisor', 'driver');
  if (drivers.length !== 2 || !['initial', 'restored'].every(phase => drivers.some(item => item.phase === phase && item.pid === 1
      && item.device === '/dev/binderfs/vayu-ipc' && item.character === true && item.version === 8 && item.mapped === true
      && Number.isInteger(item.major) && item.major > 0 && Number.isInteger(item.minor) && item.minor >= 0))
      || drivers[0]?.major !== drivers[1]?.major || drivers[0]?.minor !== drivers[1]?.minor) reasons.push('real-driver-probe');
  one('supervisor', 'driver-hidden', item => item.pid === 1 && item.binderMissing === true && item.vndbinderMissing === true);
  const negative = one('supervisor', 'negative-result', item => item.pid === 1 && item.passed === true && item.entered === true && item.timedOut === false);
  one('negative', 'entered', item => item.pid === negative?.child && item.pid > 1 && ![server, client, broker].includes(item.pid));
  one('negative', 'driver-absence', item => item.pid === negative?.child && item.operation === 'open' && item.binderErrno === 2 && item.vndbinderErrno === 2);
  const lookup = one('negative', 'lookup-started', item => item.pid === negative?.child && item.api === 'AServiceManager_checkService');
  const captures = matching('supervisor', 'negative-driver-fatal');
  const rejected = matching('negative', 'driver-rejected');
  if (negative?.exit === -1 && negative?.signal === 6) {
    const capture = one('supervisor', 'negative-driver-fatal', item => item.pid === 1 && item.child === negative.child
      && item.capture === 'exclusive-negative-child-pipe' && ['/dev/binder', '/dev/vndbinder'].includes(item.device)
      && item.message === `Binder driver '${item.device}' could not be opened.  Terminating.`);
    const lookupIndex = events.indexOf(lookup), captureIndex = events.indexOf(capture), resultIndex = events.indexOf(negative);
    const rawStart = lookupIndex >= 0 ? lineNumbers[lookupIndex] + 1 : lines.length;
    const rawEnd = captureIndex >= 0 ? lineNumbers[captureIndex] : 0;
    if (rejected.length || !(lookupIndex < captureIndex && captureIndex < resultIndex)
        || lines.slice(rawStart, rawEnd).filter(line => line === capture?.message).length !== 1) reasons.push('negative-driver-fatal-cause');
  } else if (negative?.exit === 77 && negative?.signal === 0) {
    const rejection = one('negative', 'driver-rejected', item => item.pid === negative.child && item.reason === 'null-after-enoent');
    if (captures.length || !(events.indexOf(lookup) < events.indexOf(rejection) && events.indexOf(rejection) < events.indexOf(negative))) reasons.push('negative-null-rejection-cause');
  } else reasons.push('negative-exit-without-driver-rejection');
  const processIds = { supervisor: 1, server, client, broker, negative: negative?.child };
  if (events.some(item => item.pid !== processIds[item.role])) reasons.push('role-pid-identity');
  if (events.some(item => item.role === 'negative' && ['proxy', 'roundtrip', 'complete'].includes(item.event))) reasons.push('negative-transport-succeeded');
  one('broker', 'ready', item => item.pid === broker && item.driver === '/dev/binderfs/vayu-ipc');
  const registered = one('broker', 'registered', item => item.pid === broker && item.senderPid === server && item.stability === 63 && item.handle > 0 && item.name === serviceName);
  one('broker', 'discovered', item => item.pid === broker && item.senderPid === client && item.stability === 63 && item.handle === registered?.handle && item.name === serviceName);
  one('server', 'ready', item => item.pid === server && item.local === true && item.markedVintf === true);
  one('client', 'proxy', item => item.pid === client && item.server === server && item.remote === true);
  for (const [role, pid] of [['negative', negative?.child], ['server', server], ['client', client]]) {
    one(role, 'entered', item => item.pid === pid);
    const loaded = matching(role, 'loaded');
    const required = ['libc.so', 'libdl.so', 'libbinder_ndk.so', 'libbinder.so', 'libc++.so', 'liblog.so', 'libvayu_unwind_compat.so'];
    if (loaded.some(item => item.pid !== pid || !(['[vdso]', 'linux-vdso.so.1', 'linux-gate.so.1', ...linkerSelfNames(directory)].includes(item.path)
        || new RegExp(`^/runtime/${directory}/[A-Za-z0-9+_.-]+$`).test(item.path ?? '')))
        || !required.every(name => loaded.some(item => item.path === `/runtime/${directory}/${name}`))) reasons.push(`${role}-loaded-runtime`);
  }
  const calls = matching('server', 'transaction'), replies = matching('client', 'roundtrip');
  if (calls.length !== 16 || replies.length !== 16) reasons.push('roundtrip-count');
  for (let index = 0; index < 16; ++index) {
    const call = calls.filter(item => item.index === index), reply = replies.filter(item => item.index === index);
    if (call.length !== 1 || call[0].pid !== server || call[0].caller !== client || call[0].valid !== true
        || reply.length !== 1 || reply[0].pid !== client || reply[0].server !== server || reply[0].caller !== client
        || !['ints', 'bool', 'string', 'fdToServer', 'fdToClient'].every(key => reply[0][key] === true)) reasons.push(`roundtrip-${index}`);
  }
  for (const [role, pid] of [['server', server], ['client', client]]) {
    const malformed = matching(role, 'malformed');
    if (malformed.length !== 2 || ![0, 1].every(variant => malformed.some(item => item.variant === variant && item.pid === pid
        && Number.isInteger(item.status) && item.status < 0 && item.status !== -74 && (role !== 'server' || item.caller === client)))) reasons.push(`${role}-malformed`);
    one(role, 'unknown', item => item.pid === pid && item.code === 99 && item.status === -74 && (role !== 'server' || item.caller === client));
  }
  for (const variant of [0, 1]) {
    const rejected = matching('server', 'malformed').find(item => item.variant === variant);
    const received = matching('client', 'malformed').find(item => item.variant === variant);
    if (!rejected || !received || rejected.status !== received.status) reasons.push(`malformed-status-transport-${variant}`);
  }
  one('client', 'stats', item => item.pid === client && item.server === server && item.caller === client && item.accepted === 16 && item.rejected === 2 && item.unknown === 1);
  one('client', 'lifetime', item => item.pid === client && item.remoteWeakPromoted === true && item.localDestroyed === true);
  one('client', 'death', item => item.pid === client && item.server === server && item.callback === true && item.pingStatus === -32);
  one('client', 'complete', item => item.pid === client && item.passed === true && item.roundTrips === 16);
  one('supervisor', 'complete', item => item.pid === 1 && item.passed === true && item.clientExit === 0 && item.serverSignal === 9 && item.negativePassed === true);
  const indexOf = (role, event) => events.findIndex(item => item.role === role && item.event === event);
  const initialDriver = events.findIndex(item => item.role === 'supervisor' && item.event === 'driver' && item.phase === 'initial');
  const restoredDriver = events.findIndex(item => item.role === 'supervisor' && item.event === 'driver' && item.phase === 'restored');
  if (!(initialDriver >= 0 && initialDriver < indexOf('supervisor', 'driver-hidden')
      && indexOf('supervisor', 'driver-hidden') < indexOf('negative', 'entered')
      && indexOf('negative', 'entered') < indexOf('negative', 'driver-absence')
      && matching('negative', 'loaded').every(item => events.indexOf(item) < indexOf('negative', 'driver-absence'))
      && indexOf('negative', 'driver-absence') < indexOf('negative', 'lookup-started')
      && indexOf('negative', 'lookup-started') < indexOf('supervisor', 'negative-result')
      && indexOf('supervisor', 'negative-result') < restoredDriver && restoredDriver < indexOf('broker', 'ready')
      && indexOf('broker', 'registered') < indexOf('broker', 'discovered')
      && indexOf('server', 'ready') < indexOf('broker', 'discovered')
      && indexOf('client', 'stats') < indexOf('client', 'death')
      && indexOf('client', 'death') < indexOf('client', 'complete')
      && indexOf('client', 'complete') < indexOf('supervisor', 'complete'))) reasons.push('event-order');
  return { directory, abi: abis.find(item => item.directory === directory).abi, nonce, passed: reasons.length === 0,
    expectedKernelRelease: kernelRelease ?? null, observedKernelRelease: boot?.kernel ?? null,
    reasons: [...new Set(reasons)], eventCount: events.length, processes: processes ? { server, client, broker } : null,
    roundTrips: replies.length, driverNegativeControlPassed: !reasons.some(reason => /negative|driver-hidden|real-driver/.test(reason)),
    exit, signal, timedOut, ...closedGates() };
}

export function requireHostedRunner(platform, environment) {
  if (platform !== 'linux' || environment.GITHUB_ACTIONS !== 'true'
      || environment.RUNNER_ENVIRONMENT !== 'github-hosted' || environment.RUNNER_OS !== 'Linux'
      || environment.GITHUB_REPOSITORY !== runtimePin.repository) {
    throw new Error('Binder IPC build/guest execution requires a GitHub-hosted Linux runner; never run it on the phone');
  }
}

function commandText(command, arguments_, options = {}) {
  return execFileSync(command, arguments_, { encoding: 'utf8', timeout: 60000, maxBuffer: 8 * 1024 * 1024, ...options }).trim();
}

function buildCommand(command, arguments_, work, timeout = 120000, environment = process.env) {
  const filename = path.join(work, 'build.log');
  const fd = fs.openSync(filename, 'a');
  let result;
  try {
    fs.writeSync(fd, `${JSON.stringify([command, ...arguments_])}\n`);
    result = spawnSync(command, arguments_, { env: environment, timeout, stdio: ['ignore', fd, fd] });
  } finally { fs.closeSync(fd); }
  if (result.error || result.status !== 0 || result.signal) {
    throw new Error(`${path.basename(command)} failed (exit ${result.status}, signal ${result.signal}, error ${result.error?.code ?? 'none'}); inspect build-error-tail.txt`);
  }
}

function stageRuntime(bundle, work) {
  const results = [];
  const root = path.join(work, 'runtime');
  fs.mkdirSync(root);
  for (const identity of abis) {
    const directory = path.join(root, identity.directory);
    fs.mkdirSync(directory);
    const providers = bundle.manifest.files.filter(item => item.path.startsWith(`${identity.directory}/`)
      && item.path.split('/').length === 2 && (item.path.endsWith('.so') || path.basename(item.path) === identity.linker));
    for (const entry of providers) {
      const filename = path.join(directory, path.basename(entry.path));
      fs.writeFileSync(filename, bundle.files.get(entry.path), { flag: 'wx', mode: path.basename(entry.path) === identity.linker ? 0o755 : 0o644 });
    }
    const inspected = providers.map(entry => {
      const filename = path.join(directory, path.basename(entry.path));
      const elf = parseReadelf(commandText('readelf', ['--wide', '--dynamic', '--dyn-syms', filename]));
      if (entry.path.endsWith('.so') && elf.soname !== path.basename(entry.path)) throw new Error('Provider SONAME differs');
      return { ...entry, name: path.basename(entry.path), needed: elf.needed,
        symbolVersions: { defined: [...new Set(elf.versionedExports.map(item => item.version).filter(Boolean))].sort(),
          required: [...new Set(elf.versionedImports.map(item => item.version).filter(Boolean))].sort() },
        binderApiVersions: entry.path.endsWith('/libbinder_ndk.so') ? elf.versionedExports.filter(item =>
          ['AIBinder_markVintfStability', 'AServiceManager_addService', 'AServiceManager_checkService',
            'ABinderProcess_startThreadPool', 'AIBinder_linkToDeath', 'AParcel_readParcelFileDescriptor'].includes(item.name)) : undefined };
    });
    const byName = new Map(inspected.map(item => [item.name, item]));
    const closure = new Set(), edges = [], queue = ['libbinder_ndk.so'];
    while (queue.length) {
      const name = queue.shift();
      if (closure.has(name)) continue;
      closure.add(name);
      if (name === 'ld-android.so') continue; // Special provider: the verified donor linker itself.
      const provider = byName.get(name);
      if (!provider) throw new Error(`Missing ${identity.abi} transitive provider: ${name}`);
      for (const needed of provider.needed) {
        if (!safeName.test(needed)) throw new Error('Invalid transitive SONAME');
        edges.push({ from: name, needed, provider: needed === 'ld-android.so' ? '<donor-linker>' : `${identity.directory}/${needed}` });
        queue.push(needed);
      }
    }
    const cxx = byName.get('libc++.so');
    const binder = byName.get('libbinder_ndk.so');
    if (!cxx?.needed.includes('libvayu_unwind_compat.so')
        || !binder.binderApiVersions.some(item => item.name === 'AIBinder_markVintfStability' && item.version === 'LIBBINDER_NDK30')) throw new Error('Required R stability API or patched C++ dependency absent');
    results.push({ abi: identity.abi, directory: identity.directory, providers: inspected,
      transitiveNeededEdges: edges, linkerSpecialProvider: { name: 'ld-android.so', path: `${identity.directory}/${identity.linker}`,
        reportedSelfNameMayBeCompiledLiteral: true, allowedReportedSelfNames: linkerSelfNames(identity.directory) },
      dependencyGraphIsStaticLookupModel: true, runtimeMappingVerifiedByGuestSeparately: true });
  }
  return { root, results };
}

function buildKernel(work) {
  const source = path.join(work, 'kernel-source');
  const output = path.join(work, 'kernel-build');
  fs.mkdirSync(source);
  fs.mkdirSync(output);
  buildCommand('git', ['init', '-q', source], work);
  buildCommand('git', ['-C', source, '-c', 'fetch.fsckObjects=true', 'fetch', '--depth=1', '--no-tags', kernelPin.repository, kernelPin.commit], work, 600000);
  buildCommand('git', ['-C', source, 'checkout', '--detach', 'FETCH_HEAD'], work);
  if (commandText('git', ['-C', source, 'rev-parse', 'HEAD']) !== kernelPin.commit
      || commandText('git', ['-C', source, 'rev-parse', 'HEAD^{tree}']) !== kernelPin.tree) throw new Error('Android common commit/tree pin differs');
  buildCommand('git', ['-C', source, 'fsck', '--full', '--strict', '--no-reflogs'], work);
  for (const [name, expected] of Object.entries(kernelPin.files)) {
    if (hashFile(path.join(source, name)) !== expected) throw new Error(`Pinned Android common source SHA-256 differs: ${name}`);
  }
  const environment = { ...process.env, KBUILD_BUILD_USER: 'binder-ipc', KBUILD_BUILD_HOST: 'github-actions',
    KBUILD_BUILD_VERSION: '1', KBUILD_BUILD_TIMESTAMP: commandText('git', ['-C', source, 'show', '-s', '--format=%cD', 'HEAD']) };
  const make = ['-C', source, `O=${output}`, 'ARCH=arm64', 'CROSS_COMPILE=aarch64-linux-gnu-', 'KCFLAGS=-Wno-error'];
  buildCommand('make', [...make, 'defconfig'], work, 120000, environment);
  const config = path.join(output, '.config');
  const enable = ['ANDROID', 'ANDROID_BINDER_IPC', 'ANDROID_BINDERFS', 'COMPAT', 'BLK_DEV_INITRD', 'RD_GZIP',
    'DEVTMPFS', 'DEVTMPFS_MOUNT', 'PROC_FS', 'TMPFS', 'BINFMT_ELF', 'FUTEX', 'EPOLL', 'EVENTFD', 'SIGNALFD',
    'TIMERFD', 'POSIX_TIMERS', 'UNIX', 'SERIAL_AMBA_PL011', 'SERIAL_AMBA_PL011_CONSOLE', 'IKCONFIG', 'IKCONFIG_PROC'];
  const disable = ['ANDROID_BINDER_IPC_32BIT', 'MODULES', 'DEBUG_INFO', 'DEBUG_INFO_BTF', 'WERROR', 'GCC_PLUGINS',
    'LOCALVERSION_AUTO', 'BLOCK', 'PCI', 'USB_SUPPORT', 'DRM', 'SOUND', 'MEDIA_SUPPORT', 'MTD', 'I2C', 'SPI'];
  buildCommand(path.join(source, 'scripts/config'), ['--file', config, ...enable.flatMap(name => ['--enable', name]),
    ...disable.flatMap(name => ['--disable', name]), '--set-str', 'ANDROID_BINDER_DEVICES', '', '--set-str', 'LOCALVERSION', kernelPin.localVersion], work);
  buildCommand('make', [...make, 'olddefconfig'], work, 120000, environment);
  const configText = fs.readFileSync(config, 'utf8');
  for (const name of enable.filter(name => name !== 'ANDROID')) {
    if (!configText.split('\n').includes(`CONFIG_${name}=y`)) throw new Error(`Diagnostic kernel config is missing ${name}`);
  }
  if (!configText.includes('CONFIG_ANDROID_BINDER_DEVICES=""') || configText.includes('CONFIG_ANDROID_BINDER_IPC_32BIT=y')
      || configText.includes('CONFIG_MODULES=y')) throw new Error('Unexpected Binder/kernel module configuration');
  buildCommand('make', [...make, `-j${Math.min(4, availableParallelism())}`, 'Image'], work, 45 * 60 * 1000, environment);
  const image = path.join(output, 'arch/arm64/boot/Image');
  const bytes = fs.readFileSync(image);
  if (bytes.length < 64 || bytes.readUInt32LE(56) !== 0x644d5241) throw new Error('Kernel is not an ARM64 Image');
  const identity = kernelBuildIdentity(fs.readFileSync(path.join(output, 'include/generated/utsrelease.h'), 'utf8'),
    fs.readFileSync(path.join(output, 'include/config/kernel.release'), 'utf8'));
  return { image, source, report: { ...kernelPin, ...identity, configSha256: hashFile(config), imageSha256: sha256(bytes), imageBytes: bytes.length,
    compiler: commandText('aarch64-linux-gnu-gcc', ['--version']).split('\n')[0],
    moduleLoadingUsed: false, hostBinderOpened: false, stockVayuKernel: false } };
}

function buildEndpoints(runtime, kernel, work) {
  const sdk = process.env.ANDROID_HOME ?? process.env.ANDROID_SDK_ROOT ?? '/usr/local/lib/android/sdk';
  if (!path.isAbsolute(sdk) || !fs.statSync(sdk).isDirectory()) throw new Error('Android SDK root is missing or not absolute');
  const ndk = path.join(sdk, 'ndk', ndkVersion);
  const properties = fs.readFileSync(path.join(ndk, 'source.properties'), 'utf8');
  if (!new RegExp(`^Pkg.Revision\\s*=\\s*${ndkVersion.replaceAll('.', '\\.')}\\s*$`, 'm').test(properties)) throw new Error('Pinned NDK revision unavailable');
  const compiler = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++');
  const builds = [];
  for (const identity of abis) {
    const directory = path.join(runtime.root, identity.directory);
    const executable = path.join(directory, 'binder-ipc-test');
    buildCommand(compiler, ['-target', identity.target, '-std=c++17', '-Wall', '-Wextra', '-Werror',
      '-fno-exceptions', '-fno-rtti', '-funwind-tables', '-nostdlib++', '-unwindlib=none',
      path.join(project, 'tests/binder-ipc-test.cpp'), `-L${directory}`, `-Wl,-rpath-link,${directory}`,
      '-Wl,--no-as-needed', '-l:libbinder_ndk.so', '-ldl', '-Wl,-z,now', '-o', executable], work);
    verifyElf(fs.readFileSync(executable), identity);
    const elf = parseReadelf(commandText('readelf', ['--wide', '--dynamic', '--dyn-syms', executable]));
    if (!elf.needed.includes('libbinder_ndk.so') || !elf.versionedImports.some(item =>
      item.name === 'AIBinder_markVintfStability' && item.version === 'LIBBINDER_NDK30')) throw new Error('Endpoint did not link the selected R stability API');
    builds.push({ abi: identity.abi, target: identity.target, sha256: hashFile(executable),
      needed: elf.needed, binderImports: elf.versionedImports.filter(item => /^(AIBinder|AParcel|AServiceManager|ABinderProcess)/.test(item.name)) });
  }
  const init = path.join(work, 'binder-ipc-guest-init');
  // Use the pinned kernel's Binder UAPI rather than a changing host header.
  const headers = path.join(work, 'kernel-uapi');
  fs.mkdirSync(path.join(headers, 'linux/android'), { recursive: true });
  for (const name of ['binder.h', 'binderfs.h']) fs.copyFileSync(path.join(kernel.source, 'include/uapi/linux/android', name), path.join(headers, 'linux/android', name));
  buildCommand('aarch64-linux-gnu-gcc', ['-std=c11', '-O2', '-static', '-Wall', '-Wextra', '-Werror', `-I${headers}`,
    path.join(project, 'tests/binder-ipc-guest.c'), '-o', init], work);
  verifyElf(fs.readFileSync(init), abis[1]);
  const elf = commandText('readelf', ['--wide', '--program-headers', '--dynamic', init]);
  if (/\bINTERP\b|\(NEEDED\)/.test(elf)) throw new Error('Guest init must be a static diagnostic executable');
  return { init, report: { ndkVersion, compilerSha256: hashFile(compiler),
    endpointSourceSha256: hashFile(path.join(project, 'tests/binder-ipc-test.cpp')),
    guestSourceSha256: hashFile(path.join(project, 'tests/binder-ipc-guest.c')), guestInitSha256: hashFile(init), endpoints: builds } };
}

function guestArchive(runtime, init, identity, nonce) {
  const entries = ['dev', 'proc', 'tmp', 'etc', 'runtime', `runtime/${identity.directory}`]
    .map(name => ({ name, type: 'directory' }));
  entries.push({ name: 'dev/console', type: 'console' },
    { name: 'init', type: 'file', data: fs.readFileSync(init), executable: true },
    { name: 'etc/vayu-binder-ipc-guest', type: 'file', data: Buffer.from('RAM-only Binder IPC diagnostic guest\n') },
    { name: 'etc/binder-ipc-config', type: 'file', data: Buffer.from(`${identity.directory} ${nonce}\n`) });
  const directory = path.join(runtime.root, identity.directory);
  for (const name of fs.readdirSync(directory).sort()) {
    const file = path.join(directory, name);
    if (!fs.lstatSync(file).isFile()) throw new Error('Regular guest runtime file required');
    entries.push({ name: `runtime/${identity.directory}/${name}`, type: 'file', data: fs.readFileSync(file),
      executable: name === identity.linker || name === 'binder-ipc-test' });
  }
  return gzipSync(newcArchive(entries), { level: 6 });
}

async function main() {
  const output = path.join(project, 'binder-ipc-reports');
  const work = path.join(project, 'binder-ipc-work');
  const report = { schema: 1, status: 'blocked-before-execution', stage: 'runner-guard', runtimePin,
    kernelSourcePin: kernelPin,
    binderDriverIpcTested: false, guestKernelExecutionTested: false, hostBinderOpened: false,
    source: null, runtime: null, kernel: null, build: null, results: [], ...closedGates() };
  fs.mkdirSync(output, { recursive: true });
  const save = () => fs.writeFileSync(path.join(output, 'binder-ipc.json'), `${JSON.stringify(report, null, 2)}\n`);
  const stage = name => { report.stage = name; save(); console.log(`Binder IPC diagnostic stage: ${name}`); };
  try {
    requireHostedRunner(process.platform, process.env);
    if (process.env.RUNTIME_BUNDLE_RUN_ID !== runtimePin.run) throw new Error('Workflow runtime run must match the immutable runtime pin');
    if (fs.existsSync(work)) throw new Error('Use a fresh runner/work directory; existing work is preserved');
    fs.mkdirSync(work);
    stage('runner-diagnosis');
    report.runner = { kernel: commandText('uname', ['-r']), arch: process.arch,
      qemu: commandText('qemu-system-aarch64', ['--version']).split('\n')[0],
      binderNodes: ['/dev/binder', '/dev/vndbinder', '/dev/binderfs/binder-control'].map(name => {
        const metadata = fs.lstatSync(name, { throwIfNoEntry: false });
        return { path: name, present: Boolean(metadata), character: metadata?.isCharacterDevice() ?? false };
      }), hostBinderOpened: false, execution: 'qemu-system-aarch64-tcg-ram-only-no-host-disk-or-network' };
    stage('runtime-verification');
    const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
    const bundle = loadBundle(path.join(project, 'binder-ipc-input'), roms);
    report.source = bundle.manifest.source;
    const runtime = stageRuntime(bundle, work);
    report.runtime = runtime.results;
    stage('android-common-kernel-build');
    const kernel = buildKernel(work);
    report.kernel = kernel.report;
    fs.copyFileSync(path.join(work, 'kernel-build/.config'), path.join(output, 'guest-kernel.config'));
    stage('diagnostic-endpoint-build');
    const build = buildEndpoints(runtime, kernel, work);
    report.build = build.report;
    for (const identity of abis) {
      stage(`guest-${identity.directory}`);
      const nonce = randomBytes(16).toString('hex');
      const initramfs = path.join(work, `${identity.directory}-initramfs.cpio.gz`);
      fs.writeFileSync(initramfs, guestArchive(runtime, build.init, identity, nonce), { flag: 'wx' });
      const arguments_ = qemuArguments(kernel.image, initramfs);
      const result = spawnSync('qemu-system-aarch64', arguments_, { encoding: 'utf8', timeout: 180000, killSignal: 'SIGKILL', maxBuffer: 2 * 1024 * 1024 });
      const log = `${result.stdout ?? ''}${result.stderr ?? ''}`;
      const filename = `${identity.directory}-guest-serial.txt`;
      fs.writeFileSync(path.join(output, filename), log);
      const evidence = evaluateGuestEvidence(log, { directory: identity.directory, nonce, exit: result.status,
        kernelRelease: kernel.report.release, signal: result.signal, timedOut: result.error?.code === 'ETIMEDOUT' });
      report.results.push({ ...evidence, log: filename, errorCode: result.error?.code ?? null,
        initramfsSha256: hashFile(initramfs), initramfsBytes: fs.statSync(initramfs).size, qemuArguments: arguments_ });
      if (result.error && result.error.code !== 'ETIMEDOUT') report.results.at(-1).passed = false;
      save();
    }
    report.guestKernelExecutionTested = report.results.length === 2 && report.results.every(item => item.eventCount > 0);
    report.binderDriverIpcTested = report.results.length === 2 && report.results.every(item => item.passed);
    report.status = report.binderDriverIpcTested ? 'guest-binder-driver-ipc-passed' : 'guest-binder-driver-ipc-failed';
    stage('complete');
    if (!report.binderDriverIpcTested) process.exitCode = 1;
  } catch (error) {
    report.status = `blocked-${report.stage}`;
    report.error = error.stack ?? error.message;
    const log = path.join(work, 'build.log');
    if (fs.existsSync(log)) {
      const fd = fs.openSync(log, 'r');
      try {
        const size = fs.fstatSync(fd).size;
        const bytes = Buffer.alloc(Math.min(size, 65536));
        fs.readSync(fd, bytes, 0, bytes.length, size - bytes.length);
        fs.writeFileSync(path.join(output, 'build-error-tail.txt'), bytes);
      } finally { fs.closeSync(fd); }
    }
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    save();
    const text = `# Binder IPC diagnostic guest\n\nStatus: **${report.status}**.\n\n`
      + (report.binderDriverIpcTested ? 'Both ABIs passed the checked two-process transport, FD, failure and death controls in the diagnostic guest.\n\n'
        : `No Binder IPC compatibility result is established. Last stage: ${report.stage}. Read binder-ipc.json and the available failure/serial reports.\n\n`)
      + 'Runtime: fixed bundle run 47976240956, original R Binder NDK with donor Q bionic and patched C++ runtime. '
      + 'The guest uses Android common 5.10, not the stock vayu kernel. The one-name diagnostic broker is not the ROM servicemanager. '
      + 'ROM namespace, Q framework/R service interoperability, VINTF acceptance, SELinux, HAL, boot, installer and packaging gates remain false. '
      + 'No phone driver was opened and no phone partition was written. Large inputs and generated kernel/initramfs remain on the runner.\n';
    fs.writeFileSync(path.join(output, 'summary.md'), text);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
