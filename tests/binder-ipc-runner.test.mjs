import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { closedGates, evaluateGuestEvidence, newcArchive, qemuArguments, readStrictTar,
  requireHostedRunner, runtimePin, verifyRuntimeManifest } from '../scripts/binder-ipc-runner.mjs';

const roms = JSON.parse(fs.readFileSync(new URL('../roms.json', import.meta.url)));
const nonce = '0123456789abcdef0123456789abcdef';
const wideBinder = '0cc7a65ba916d9c8b474bfbcdb4ccaaad36fbfdbb87e925c35d95e98d247f9b7';
const narrowBinder = '226d303392fbbe92812af19b3f7bfd05d8d0b1e55b1cd4c5e969acc3bfaaffe7';

test('static guest defines uid_t through sys/types.h before the pinned Binder UAPI headers', () => {
  // Run 48029532974: pinned binder.h uses uid_t in sender_euid and does not
  // provide the userspace typedef. Check source only; never execute guest init.
  const source = fs.readFileSync(new URL('./binder-ipc-guest.c', import.meta.url), 'utf8');
  const includes = [...source.matchAll(/^#\s*include\s*<([^>]+)>\s*$/gm)].map(match => match[1]);
  const types = includes.indexOf('sys/types.h');
  assert.ok(types >= 0, 'Static guest must explicitly include sys/types.h');
  for (const name of ['linux/android/binder.h', 'linux/android/binderfs.h']) {
    assert.ok(includes.indexOf(name) > types, `sys/types.h must precede ${name} so uid_t is declared`);
  }
});

function manifestFixture() {
  const manifest = { schema: 1, files: [], tests: [], source: Object.fromEntries(roms.map(rom => [rom.role, rom])),
    binderTestsIncluded: true, namespaceTestsIncluded: true, cxxUnwindDependencyPatched: true, cxxPatches: [], namespaceQemuResults: [] };
  for (const [directory, abi, linker, binder] of [['lib', 'ELF32-machine40', 'linker', narrowBinder], ['lib64', 'ELF64-machine183', 'linker64', wideBinder]]) {
    const identities = [[linker, '1'], ['libbinder_ndk.so', binder], ['libc++.so', '2'], ['libvayu_unwind_compat.so', '3']];
    for (let index = 0; identities.length < 26; ++index) identities.push([`fixture-${index}.so`, '4']);
    for (const [name, hash] of identities) manifest.files.push({ path: `${directory}/${name}`, abi, bytes: 20, sha256: hash.length === 64 ? hash : hash.repeat(64) });
    manifest.tests.push({ abi, directory, linker: `${directory}/${linker}` });
    manifest.cxxPatches.push({ abi, originalCacheUnchanged: true, versionedSymbolsPreserved: true,
      loadedDataPreserved: true, zeroFillPreserved: true, addedDependency: 'libvayu_unwind_compat.so',
      patchedSha256: '2'.repeat(64), bridgeSha256: '3'.repeat(64) });
    manifest.namespaceQemuResults.push({ abi, passed: true, cxxNegativeControlPassed: true });
  }
  return manifest;
}

test('runtime identity keeps both ABIs, R stability provider and tested C++ patch provenance separate', () => {
  const manifest = manifestFixture();
  assert.equal(verifyRuntimeManifest(manifest, roms), manifest);
  assert.equal(manifest.files.length, runtimePin.files);
  for (const mutate of [
    item => { item.source.donor = { ...item.source.donor, version: 'different-Q' }; },
    item => { item.files.find(file => file.path === 'lib/libbinder_ndk.so').sha256 = wideBinder; },
    item => { item.files[0].abi = 'ELF64-machine183'; },
    item => { item.cxxPatches[0].zeroFillPreserved = false; },
    item => { item.cxxPatches[1].loadedDataPreserved = false; },
    item => { item.cxxPatches[1].patchedSha256 = 'f'.repeat(64); },
    item => { item.namespaceQemuResults[0].cxxNegativeControlPassed = false; },
    item => { item.tests[0].directory = 'lib64'; },
    item => { item.files[0].path = 'lib/../linker'; },
    item => { item.files[1] = item.files[0]; },
  ]) {
    const candidate = structuredClone(manifest);
    mutate(candidate);
    assert.throws(() => verifyRuntimeManifest(candidate, roms));
  }
});

// Independent tar fixture writer: no system tar or external program is run.
function tar(entries) {
  const chunks = [];
  for (const { name, data = Buffer.alloc(0), type = '0', link = '', prefix = '' } of entries) {
    const header = Buffer.alloc(512);
    const text = (value, position, size) => header.write(value, position, size, 'ascii');
    text(name, 0, 100);
    text('0000644\0', 100, 8); text('0000000\0', 108, 8); text('0000000\0', 116, 8);
    text(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 12);
    text('00000000000\0', 136, 12);
    header.fill(32, 148, 156);
    text(type, 156, 1); text(link, 157, 100); text('ustar\0', 257, 6); text('00', 263, 2); text(prefix, 345, 155);
    const checksum = header.reduce((sum, byte) => sum + byte, 0);
    text(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8);
    chunks.push(header, data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  return Buffer.concat([...chunks, Buffer.alloc(1024)]);
}
const manifestTarEntry = { name: 'native-runtime/manifest.json', data: Buffer.from('{}') };

test('runtime tar parsing rejects traversal, links, devices, extensions and duplicate names before staging', () => {
  const valid = tar([{ name: 'native-runtime/', type: '5' }, manifestTarEntry, { name: 'native-runtime/lib/libbinder_ndk.so', data: Buffer.from('ELF input') }]);
  assert.equal(readStrictTar(valid).get('lib/libbinder_ndk.so').toString(), 'ELF input');
  for (const bad of [
    { name: 'native-runtime/../outside' }, { name: '/native-runtime/file' },
    { name: 'native-runtime/lib/link', type: '2', link: '/host/file' },
    { name: 'native-runtime/lib/hardlink', type: '1', link: 'native-runtime/manifest.json' },
    { name: 'native-runtime/dev/binder', type: '3' }, { name: 'native-runtime/pax', type: 'x' },
    { name: 'native-runtime' },
    { name: 'native-runtime/longname', type: 'L' }, { name: 'native-runtime/lib', type: '5', data: Buffer.from('not-empty') },
    { ...manifestTarEntry }, { name: 'file', prefix: '../native-runtime' },
  ]) assert.throws(() => readStrictTar(tar([manifestTarEntry, bad])), /Unsafe|duplicate/);
});

test('tar checksum, truncation and nonzero trailer corruption fail closed', () => {
  const valid = tar([manifestTarEntry]);
  const badHeader = Buffer.from(valid); badHeader[0] ^= 1;
  const badTrailer = Buffer.from(valid); badTrailer[badTrailer.length - 1] = 1;
  assert.throws(() => readStrictTar(badHeader), /checksum/);
  assert.throws(() => readStrictTar(valid.subarray(0, valid.length - 512)), /trailer/);
  assert.throws(() => readStrictTar(badTrailer), /trailer/);
  assert.throws(() => readStrictTar(valid.subarray(0, valid.length - 1)), /size/);
  assert.throws(() => readStrictTar(tar([{ name: 'native-runtime/unlisted' }])), /Incomplete/);
});

function decodeNewc(bytes) {
  let cursor = 0;
  const entries = [];
  while (cursor < bytes.length) {
    assert.equal(bytes.subarray(cursor, cursor + 6).toString(), '070701');
    const fields = Array.from({ length: 13 }, (_, index) => Number.parseInt(bytes.subarray(cursor + 6 + index * 8, cursor + 14 + index * 8).toString(), 16));
    const name = bytes.subarray(cursor + 110, cursor + 110 + fields[11] - 1).toString();
    assert.equal(bytes[cursor + 110 + fields[11] - 1], 0);
    cursor = (cursor + 110 + fields[11] + 3) & ~3;
    const data = bytes.subarray(cursor, cursor + fields[6]);
    cursor = (cursor + fields[6] + 3) & ~3;
    if (name === 'TRAILER!!!') { assert.equal(cursor, bytes.length); return entries; }
    entries.push({ name, mode: fields[1], uid: fields[2], gid: fields[3], major: fields[9], minor: fields[10], data });
  }
  assert.fail('newc trailer missing');
}

test('diagnostic initramfs encodes exact bytes, root ownership, executable mode and guest-only console without host mounts', () => {
  const entries = decodeNewc(newcArchive([
    { name: 'dev', type: 'directory' }, { name: 'dev/console', type: 'console' },
    { name: 'init', type: 'file', executable: true, data: Buffer.from([0, 1, 2, 255, 3]) },
    { name: 'config', type: 'file', data: Buffer.from('lib ' + nonce + '\n') },
  ]));
  assert.deepEqual(entries.map(item => [item.name, item.mode]), [['dev', 0o040755], ['dev/console', 0o020600], ['init', 0o100755], ['config', 0o100644]]);
  assert.ok(entries.every(item => item.uid === 0 && item.gid === 0));
  assert.deepEqual([entries[1].major, entries[1].minor], [5, 1]);
  assert.deepEqual(entries[2].data, Buffer.from([0, 1, 2, 255, 3]));
  assert.equal(entries[3].data.toString(), 'lib ' + nonce + '\n');
  for (const entry of [{ name: '../outside', type: 'file', data: Buffer.alloc(0) },
    { name: '/init', type: 'file', data: Buffer.alloc(0) }, { name: 'dev/binder', type: 'console' },
    { name: 'link', type: 'symlink' }]) assert.throws(() => newcArchive([entry]), /Unsafe/);
  assert.throws(() => newcArchive([{ name: 'init', type: 'directory' }, { name: 'init', type: 'file', data: Buffer.alloc(0) }]), /Unsafe/);
});

function evidenceFixture(directory = 'lib') {
  const events = [];
  const pids = { supervisor: 1, negative: 3, broker: 4, server: 5, client: 8 };
  const add = (role, event, extra = {}) => events.push({ role, event, abi: directory, nonce, pid: pids[role], ...extra });
  const loaded = role => {
    for (const name of ['libc.so', 'libdl.so', 'libbinder_ndk.so', 'libbinder.so', 'libc++.so', 'liblog.so', 'libvayu_unwind_compat.so']) add(role, 'loaded', { path: `/runtime/${directory}/${name}` });
  };
  add('supervisor', 'boot', { diagnostic: true, kernel: '5.10.999-binder-ipc-diag' });
  const driver = { device: '/dev/binderfs/vayu-ipc', character: true, version: 8, mapped: true, major: 243, minor: 1 };
  add('supervisor', 'driver', { ...driver, phase: 'initial' });
  add('supervisor', 'driver-hidden', { binderMissing: true, vndbinderMissing: true });
  add('negative', 'entered');
  loaded('negative');
  add('negative', 'driver-absence', { operation: 'open', binderErrno: 2, vndbinderErrno: 2 });
  add('negative', 'lookup-started', { api: 'AServiceManager_checkService' });
  const message = "Binder driver '/dev/vndbinder' could not be opened.  Terminating.";
  events.push(message);
  add('supervisor', 'negative-driver-fatal', { child: 3, capture: 'exclusive-negative-child-pipe', device: '/dev/vndbinder', message });
  add('supervisor', 'negative-result', { child: 3, entered: true, passed: true, exit: -1, signal: 6, timedOut: false });
  add('supervisor', 'driver', { ...driver, phase: 'restored' });
  add('broker', 'ready', { driver: '/dev/binderfs/vayu-ipc' });
  add('server', 'entered');
  loaded('server');
  add('broker', 'registered', { handle: 1, stability: 63, senderPid: 5, name: 'vayu.compat.ipc/diagnostic' });
  add('server', 'ready', { local: true, markedVintf: true });
  add('supervisor', 'processes', { broker: 4, server: 5, client: 8 });
  add('client', 'entered');
  loaded('client');
  add('broker', 'discovered', { handle: 1, stability: 63, senderPid: 8, name: 'vayu.compat.ipc/diagnostic' });
  add('client', 'proxy', { remote: true, server: 5 });
  for (let index = 0; index < 16; ++index) {
    add('server', 'transaction', { index, caller: 8, valid: true });
    add('client', 'roundtrip', { index, server: 5, caller: 8, ints: true, bool: true, string: true, fdToServer: true, fdToClient: true });
  }
  for (const variant of [0, 1]) {
    add('server', 'malformed', { variant, status: -61, caller: 8 });
    add('client', 'malformed', { variant, status: -61 });
  }
  add('server', 'unknown', { code: 99, status: -74, caller: 8 });
  add('client', 'unknown', { code: 99, status: -74 });
  add('client', 'stats', { accepted: 16, rejected: 2, unknown: 1, server: 5, caller: 8 });
  add('client', 'lifetime', { remoteWeakPromoted: true, localDestroyed: true });
  add('client', 'death', { server: 5, callback: true, pingStatus: -32 });
  add('client', 'complete', { roundTrips: 16, passed: true });
  add('supervisor', 'complete', { passed: true, clientExit: 0, serverSignal: 9, negativePassed: true });
  return events;
}
const serialize = events => 'Linux diagnostic guest\n' + events.map(item => typeof item === 'string' ? item : 'BINDER_IPC_EVENT ' + JSON.stringify(item)).join('\n') + '\n';
const evaluate = (events, options = {}) => evaluateGuestEvidence(serialize(events), { directory: 'lib', nonce, exit: 0, ...options });

test('both ABI evidence sets require real driver, remote PID/FD transport, VINTF wire stability, rejection and death controls', () => {
  for (const directory of ['lib', 'lib64']) {
    const result = evaluate(evidenceFixture(directory), { directory });
    assert.equal(result.passed, true, JSON.stringify(result.reasons));
    assert.equal(result.roundTrips, 16);
    assert.equal(result.driverNegativeControlPassed, true);
    assert.ok(Object.keys(closedGates()).every(key => result[key] === false));
  }
});

test('Q bootstrap linker self names and kernel vDSO are distinct from files loaded outside the verified runtime', () => {
  for (const directory of ['lib', 'lib64']) {
    const events = evidenceFixture(directory);
    const endpoint = events.find(item => item.role === 'server' && item.event === 'loaded');
    const position = events.findIndex(item => item.role === 'broker' && item.event === 'registered');
    events.splice(position, 0, { ...endpoint, path: directory === 'lib64' ? '/system/bin/linker64' : '/system/bin/linker' },
      { ...endpoint, path: '[vdso]' });
    assert.equal(evaluate(events, { directory }).passed, true);
    events[position].path = directory === 'lib64' ? '/system/bin/linker' : '/system/bin/linker64';
    assert.equal(evaluate(events, { directory }).passed, false);
    events[position].path = `/system/${directory}/libc.so`;
    assert.equal(evaluate(events, { directory }).passed, false);
  }
});

test('local Parcel success markers and terminal success events cannot establish driver IPC', () => {
  const oldLog = '16 local Parcel round trips, malformed/unknown transactions and weak lifetime passed\n';
  assert.equal(evaluateGuestEvidence(oldLog, { directory: 'lib', nonce, exit: 0 }).passed, false);
  assert.equal(evaluate(evidenceFixture().filter(item => item.event === 'complete')).passed, false);
  assert.equal(evaluate(evidenceFixture(), { exit: null, signal: 'SIGKILL', timedOut: true }).passed, false);
});

test('replayed nonce, mixed ABI, same-process proxy, missing roundtrip and fabricated FD data are rejected', () => {
  for (const mutate of [
    events => { events.find(item => item.event === 'roundtrip').nonce = 'f'.repeat(32); },
    events => { events.find(item => item.event === 'roundtrip').abi = 'lib64'; },
    events => { events.find(item => item.event === 'proxy').remote = false; },
    events => { events.find(item => item.event === 'processes').server = 8; },
    events => { events.find(item => item.event === 'transaction').caller = 5; },
    events => { events.find(item => item.event === 'roundtrip').server = 8; },
    events => { events.find(item => item.event === 'roundtrip').fdToServer = false; },
    events => { events.find(item => item.event === 'roundtrip').fdToClient = false; },
    events => { events.splice(events.findIndex(item => item.event === 'roundtrip'), 1); },
    events => { events.push({ ...events.find(item => item.event === 'roundtrip') }); },
  ]) {
    const events = evidenceFixture(); mutate(events);
    assert.equal(evaluate(events).passed, false);
  }
});

test('null/missing driver and arbitrary crashes never substitute for real driver and matching failure control', () => {
  for (const mutate of [
    events => { events.find(item => item.event === 'driver').device = '/dev/null'; },
    events => { events.find(item => item.event === 'driver').version = 7; },
    events => { events.find(item => item.event === 'driver').character = false; },
    events => { events.find(item => item.event === 'driver').mapped = false; },
    events => { events.find(item => item.event === 'driver-hidden').vndbinderMissing = false; },
    events => { events.find(item => item.event === 'negative-result').signal = 11; },
    events => { events.find(item => item.event === 'negative-result').timedOut = true; },
    events => { events.find(item => item.role === 'negative').pid = 99; },
    events => { events.splice(events.findIndex(item => item.role === 'negative'), 1); },
  ]) {
    const events = evidenceFixture(); mutate(events);
    assert.equal(evaluate(events).passed, false);
  }
  const nullRejection = evidenceFixture();
  const result = nullRejection.find(item => item.event === 'negative-result');
  result.exit = 77; result.signal = 0;
  nullRejection.splice(nullRejection.findIndex(item => typeof item === 'string'), 1);
  nullRejection.splice(nullRejection.findIndex(item => item.event === 'negative-driver-fatal'), 1);
  assert.equal(evaluate(nullRejection).passed, false);
  const rejectionIndex = nullRejection.indexOf(result);
  nullRejection.splice(rejectionIndex, 0, { ...nullRejection.find(item => item.role === 'negative'), event: 'driver-rejected', reason: 'null-after-enoent' });
  assert.equal(evaluate(nullRejection).passed, true);
  nullRejection[rejectionIndex].pid = 999;
  assert.equal(evaluate(nullRejection).passed, false);
});

test('entered plus SIGABRT without the exact driver-open cause is rejected, including unrelated fatal messages', () => {
  const bareAbort = evidenceFixture().filter(item => !(item.role === 'supervisor' && item.event === 'negative-driver-fatal') && typeof item !== 'string');
  assert.equal(evaluate(bareAbort).passed, false);
  assert.equal(evaluate(bareAbort).driverNegativeControlPassed, false);
  const enteredOnly = bareAbort.filter(item => item.role !== 'negative' || item.event === 'entered');
  assert.equal(evaluate(enteredOnly).passed, false);
  for (const mutate of [
    events => { events.splice(events.findIndex(item => typeof item === 'string'), 1); },
    events => { events[events.findIndex(item => typeof item === 'string')] = 'Unspecified assertion failed'; },
    events => { events.find(item => item.event === 'negative-driver-fatal').child = 99; },
    events => { events.find(item => item.event === 'negative-driver-fatal').capture = 'shared-child-pipe'; },
    events => { events.find(item => item.event === 'negative-driver-fatal').message = 'generic abort'; },
    events => { events.find(item => item.event === 'driver-absence').binderErrno = 13; },
    events => { events.find(item => item.event === 'driver-absence').vndbinderErrno = 0; },
    events => { events.splice(events.findIndex(item => item.event === 'lookup-started'), 1); },
    events => { const index = events.findIndex(item => item.event === 'lookup-started'); events.push(events.splice(index, 1)[0]); },
    events => { const index = events.findIndex(item => typeof item === 'string'); events.unshift(events.splice(index, 1)[0]); },
    events => { events.splice(events.findIndex(item => item.event === 'negative-driver-fatal'), 0, "Binder driver '/dev/vndbinder' could not be opened.  Terminating."); },
  ]) {
    const events = evidenceFixture(); mutate(events);
    assert.equal(evaluate(events).passed, false);
  }
  const otherAlias = evidenceFixture();
  const capture = otherAlias.find(item => item.event === 'negative-driver-fatal');
  capture.device = '/dev/binder';
  capture.message = "Binder driver '/dev/binder' could not be opened.  Terminating.";
  otherAlias[otherAlias.findIndex(item => typeof item === 'string')] = capture.message;
  assert.equal(evaluate(otherAlias).passed, true);
});

test('stability metadata, provider mapping, malformed responses, death and event order are mandatory', () => {
  for (const mutate of [
    events => { events.find(item => item.event === 'registered').stability = 12; },
    events => { events.find(item => item.event === 'discovered').handle = 8; },
    events => { events.find(item => item.event === 'loaded').path = '/system/lib/libc.so'; },
    events => { events.splice(events.findIndex(item => item.event === 'loaded'), 1); },
    events => { events.find(item => item.event === 'malformed').status = 0; },
    events => { events.find(item => item.role === 'client' && item.event === 'malformed').status = -22; },
    events => { events.find(item => item.event === 'unknown').status = -1; },
    events => { events.find(item => item.event === 'stats').accepted = 15; },
    events => { events.find(item => item.event === 'death').callback = false; },
    events => { events.find(item => item.event === 'death').pingStatus = 0; },
    events => { const index = events.findIndex(item => item.event === 'death'); events.unshift(events.splice(index, 1)[0]); },
    events => { const index = events.findIndex(item => item.event === 'driver' && item.phase === 'restored'); events.push(events.splice(index, 1)[0]); },
    events => { events.push({ ...events[0], event: 'failure', stage: 'driver' }); },
  ]) {
    const events = evidenceFixture(); mutate(events);
    assert.equal(evaluate(events).passed, false);
  }
});

test('QEMU command fixes TCG and contains no host storage, sharing, KVM or networking path', () => {
  const args = qemuArguments('/runner/kernel/Image', '/runner/guest.cpio.gz');
  assert.equal(args[args.indexOf('-accel') + 1], 'tcg,thread=multi');
  assert.equal(args[args.indexOf('-nic') + 1], 'none');
  assert.ok(args.includes('-nodefaults'));
  assert.ok(args.includes('-no-reboot'));
  assert.ok(!args.some(item => /^(?:-drive|-blockdev|-hda|-hdb|-sd|-virtfs|-fsdev|-netdev|-enable-kvm)$/.test(item)));
  assert.throws(() => qemuArguments('Image', '/runner/guest.cpio.gz'), /Absolute/);
});

test('execution guard refuses Android, ordinary Linux and self-hosted runners before opening any driver', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_OS: 'Linux', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10' };
  assert.doesNotThrow(() => requireHostedRunner('linux', env));
  assert.throws(() => requireHostedRunner('android', env), /never run it on the phone/);
  assert.throws(() => requireHostedRunner('linux', {}), /GitHub-hosted/);
  assert.throws(() => requireHostedRunner('linux', { ...env, RUNNER_ENVIRONMENT: 'self-hosted' }), /GitHub-hosted/);
  assert.throws(() => requireHostedRunner('linux', { ...env, GITHUB_REPOSITORY: 'different/repository' }), /GitHub-hosted/);
});

const ndkSetup = fs.readFileSync(new URL('../.github/workflows/binder-ipc-runner.yml', import.meta.url), 'utf8')
  .match(/      - name: Ensure the fixed Android NDK revision is complete\n        shell: bash\n        run: \|\n([\s\S]*?)(?=      - name:)/)?.[1]
  .split('\n').map(line => line.startsWith('          ') ? line.slice(10) : line).join('\n');
assert.ok(ndkSetup, 'Workflow must expose the reviewed NDK setup shell block');

const ndkFixtureFiles = [
  'source.properties', 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++',
  'toolchains/llvm/prebuilt/linux-x86_64/bin/ld.lld',
  'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/android/binder_ibinder.h',
  'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/android/binder_parcel.h',
  'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/arm-linux-androideabi/29/crtbegin_dynamic.o',
  'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/29/crtbegin_dynamic.o',
];
function writeNdkFixture(root, revision = '27.2.12479018', files = ndkFixtureFiles) {
  for (const name of files) {
    const filename = path.join(root, 'ndk/27.2.12479018', name);
    fs.mkdirSync(path.dirname(filename), { recursive: true });
    fs.writeFileSync(filename, name === 'source.properties' ? `Pkg.Revision = ${revision}\n` : 'Source-only setup fixture; never compiled or executed\n', { mode: /\/(clang\+\+|ld\.lld)$/.test(name) ? 0o755 : 0o644 });
  }
}
function sdkSetupFixture(run) {
  const work = fs.mkdtempSync(path.join(tmpdir(), 'binder-ipc-ndk-setup-'));
  const root = path.join(work, 'selected sdk');
  fs.mkdirSync(root);
  const log = path.join(work, 'sdkmanager-invocation.json');
  const env = { ...process.env, ANDROID_HOME: root, ANDROID_SDK_ROOT: path.join(work, 'wrong sdk'), BINDER_IPC_SETUP_LOG: log };
  const execute = (extra = {}) => spawnSync('bash', ['-c', ndkSetup], { env: { ...env, ...extra }, encoding: 'utf8', timeout: 10000 });
  const manager = (relative = 'cmdline-tools/latest/bin/sdkmanager', { complete = true, revision = '27.2.12479018', exit = 0 } = {}) => {
    const filename = path.join(root, relative);
    fs.mkdirSync(path.dirname(filename), { recursive: true });
    // This fixture records/creates plain source files only. It never invokes
    // SDK Manager, a compiler, a ROM executable, a guest or any Binder API.
    const source = `#!${process.execPath}\nconst fs = require('node:fs'), path = require('node:path');\n`
      + `fs.writeFileSync(process.env.BINDER_IPC_SETUP_LOG, JSON.stringify({ executable: process.argv[1], args: process.argv.slice(2) }));\n`
      + `if (${exit}) process.exit(${exit});\nconst root = process.argv.slice(2).find(arg => arg.startsWith('--sdk_root=')).slice('--sdk_root='.length);\n`
      + `const files = ${JSON.stringify(complete ? ndkFixtureFiles : ['source.properties', ndkFixtureFiles[1]])};\n`
      + `for (const name of files) { const file = path.join(root, 'ndk/27.2.12479018', name); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, name === 'source.properties' ? ${JSON.stringify(`Pkg.Revision = ${revision}\n`)} : 'Source-only fixture\\n', { mode: name.endsWith('/clang++') || name.endsWith('/ld.lld') ? 0o755 : 0o644 }); }\n`;
    fs.writeFileSync(filename, source, { mode: 0o755 });
    return filename;
  };
  try { run({ root, log, execute, manager }); }
  finally { fs.rmSync(work, { recursive: true, force: true }); }
}

test('NDK workflow reuses the exact complete installed revision without requiring or invoking SDK Manager', () => {
  sdkSetupFixture(({ root, log, execute, manager }) => {
    writeNdkFixture(root);
    manager();
    const result = execute();
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Using installed NDK 27\.2\.12479018/);
    assert.equal(fs.existsSync(log), false);
  });
});

test('NDK workflow resolves an absolute SDK Manager under the selected SDK root and uses that same install root', () => {
  sdkSetupFixture(({ root, log, execute, manager }) => {
    const filename = manager('cmdline-tools/17.0/bin/sdkmanager');
    const result = execute();
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(fs.readFileSync(log)), { executable: filename,
      args: [`--sdk_root=${root}`, '--install', 'ndk;27.2.12479018'] });
  });
  sdkSetupFixture(({ root, log, execute, manager }) => {
    const filename = manager('tools/bin/sdkmanager');
    const result = execute({ ANDROID_HOME: undefined, ANDROID_SDK_ROOT: root });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(JSON.parse(fs.readFileSync(log)).executable, filename);
  });
});

test('NDK workflow fails on incomplete installs, wrong revisions, failed managers and invalid SDK roots', () => {
  for (const setup of [
    ({ root }) => writeNdkFixture(root, '27.2.12479018', ['source.properties']),
    ({ root }) => writeNdkFixture(root, '30.0.16248370'),
    ({ manager }) => manager('cmdline-tools/latest/bin/sdkmanager', { complete: false }),
    ({ manager }) => manager('cmdline-tools/latest/bin/sdkmanager', { revision: '30.0.16248370' }),
    ({ manager }) => manager('cmdline-tools/latest/bin/sdkmanager', { exit: 3 }),
  ]) sdkSetupFixture(fixture => {
    setup(fixture);
    const result = fixture.execute();
    assert.notEqual(result.status, 0, result.stdout);
    assert.match(result.stderr, /incomplete or missing|without installing the required NDK|failed to install NDK/);
  });
  sdkSetupFixture(({ execute }) => {
    assert.notEqual(execute({ ANDROID_HOME: 'relative/sdk' }).status, 0);
    assert.notEqual(execute({ ANDROID_HOME: '/nonexistent/binder-ipc-sdk' }).status, 0);
  });
});
