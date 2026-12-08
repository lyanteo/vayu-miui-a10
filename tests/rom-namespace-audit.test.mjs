import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { auditHostPrerequisites, compileLdSection, configRoutingAudit, executionEvidence, finishStagedSymlinks,
  fixtureProperties, hypotheticalPropertyBranches, qExpandPropertyPath,
  namespaceAccessible, namespaceClosure, negativeExecutionPassed, parseLdConfig, propertyArea, RomTree,
  probeCommand, propertyScenarios, qPropertyProvenance, readRomProperty, requireRunner, resolutionEvidence, resolveHostTool, RomResolutionError,
  selectLdConfig, selectLdSection, stageFile, validateInstalledProvider, validateOdmZipSource,
  validateHypotheticalSku, writeCliFailureReport } from '../scripts/rom-namespace-audit.mjs';
import { createHash } from 'node:crypto';

const configText = `dir.system = /system/bin/
dir.vendor = /vendor/bin/
dir.vendor = /odm/bin/
[system]
additional.namespaces = sphal,vndk
namespace.default.isolated = true
namespace.default.search.paths = /system/\${LIB}
namespace.default.permitted.paths = /system/\${LIB}/bootstrap
namespace.sphal.isolated = true
namespace.sphal.search.paths = /vendor/\${LIB}
namespace.sphal.links = vndk
namespace.sphal.link.vndk.shared_libs = libc++.so
namespace.vndk.isolated = true
namespace.vndk.search.paths = /system/\${LIB}/vndk-sp-29
[vendor]
additional.namespaces = vndk,system
namespace.default.isolated = true
namespace.default.search.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.default.search.paths += /vendor/\${LIB}
namespace.default.permitted.paths = /vendor
namespace.default.links = system
namespace.default.links += vndk
namespace.default.link.system.shared_libs = libc.so
namespace.default.link.system.shared_libs += libdl.so
namespace.default.link.vndk.shared_libs = libc++.so
namespace.vndk.search.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.vndk.search.paths += /system/\${LIB}/vndk\${VNDK_VER}
namespace.vndk.links = system
namespace.vndk.link.system.shared_libs = libc.so
namespace.system.search.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.system.search.paths += /system/\${LIB}
`;

const allowedRunner = Object.freeze({ env: Object.freeze({ GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10',
  RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_OS: 'Linux', GITHUB_RUN_ID: '48041634171' }), platform: 'linux', arch: 'x64', uid: 0 });

function rejectedRunnerContexts() {
  const changedEnv = (name, value) => ({ ...allowedRunner, env: { ...allowedRunner.env, [name]: value } });
  return [
    { ...allowedRunner, platform: 'android' }, { ...allowedRunner, platform: 'darwin' },
    { ...allowedRunner, arch: 'arm64' }, { ...allowedRunner, uid: 1000 }, { ...allowedRunner, uid: undefined },
    changedEnv('GITHUB_ACTIONS', 'false'), changedEnv('GITHUB_ACTIONS', undefined),
    changedEnv('GITHUB_REPOSITORY', 'someone/another-repo'), changedEnv('GITHUB_REPOSITORY', undefined),
    changedEnv('RUNNER_ENVIRONMENT', 'self-hosted'), changedEnv('RUNNER_ENVIRONMENT', undefined),
    changedEnv('RUNNER_OS', 'Windows'), changedEnv('RUNNER_OS', undefined),
    ...[undefined, '', 'run-42', '-1', '1.5', '1e3', ' 42', '42\n', '42\r', 42].map(value => changedEnv('GITHUB_RUN_ID', value)),
  ];
}

test('pure runner guard requires the exact hosted repository, Linux x86_64 root and a complete numeric run ID', () => {
  assert.equal(requireRunner(allowedRunner.env, allowedRunner.platform, allowedRunner.arch, allowedRunner.uid), true);
  for (const context of rejectedRunnerContexts()) {
    assert.throws(() => requireRunner(context.env, context.platform, context.arch, context.uid),
      { code: 'ROM_NAMESPACE_RUNNER_REQUIRED' }, JSON.stringify(context));
  }
});

test('CLI failure reporting applies the same runner guard before any report creation', () => {
  const error = new Error('source-only failure fixture');
  const writes = [];
  const write = text => writes.push(text);
  for (const context of rejectedRunnerContexts()) {
    assert.equal(writeCliFailureReport(error, context, write), false, JSON.stringify(context));
    assert.equal(writes.length, 0, 'rejected contexts must not invoke the output writer');
  }
  assert.equal(writeCliFailureReport(error, { ...allowedRunner, mode: '--config-only' }, write), false);
  assert.equal(writes.length, 0);
  assert.equal(writeCliFailureReport(error, allowedRunner, write), true);
  assert.deepEqual(writes, [error.stack]); // memory only, no filesystem or host process calls
});

// Entirely in-memory host-tool fixtures: no scripts, chroot, namespaces, QEMU,
// ROM linker, init or diagnostic program are created or executed by these tests.
function hostToolFixture() {
  const versions = {
    unshare: 'unshare from util-linux 2.39.3', chroot: 'chroot (GNU coreutils) 9.4',
    mount: 'mount from util-linux 2.39.3', umount: 'umount from util-linux 2.39.3',
    readelf: 'GNU readelf (GNU Binutils for Ubuntu) 2.42', strings: 'GNU strings (GNU Binutils for Ubuntu) 2.42',
    unzip: 'UnZip 6.00 of 20 April 2009, by Debian. Original by Info-ZIP.',
    'qemu-arm-static': 'qemu-arm version 8.2.2', 'qemu-aarch64-static': 'qemu-aarch64 version 8.2.2',
    'clang++': 'Android (fixture) clang version 20.0.0',
  };
  const compiler = '/fixture-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang++';
  const header = Buffer.alloc(20);
  header.write('7f454c460201', 'hex');
  header.writeUInt16LE(62, 18);
  const entries = new Map(Object.keys(versions).map(name => [name === 'chroot' ? '/usr/sbin/chroot'
    : name === 'clang++' ? compiler : `/usr/bin/${name}`, { name, header,
    regularFile: true, bytes: 1024, mode: 0o100755, sha256: 'a'.repeat(64) }]));
  const calls = [];
  const inspect = filename => {
    const entry = entries.get(filename);
    if (!entry) throw Object.assign(new Error('source-only fixture has no such file'), { code: 'ENOENT' });
    return { realPath: filename, ...entry };
  };
  const run = (filename, args, options) => {
    calls.push({ filename, args, options });
    const entry = entries.get(filename);
    assert.ok(entry, 'only fixture identities may be requested');
    const stdout = args[0] === '--help' ? '--mount --propagation --net --pid --fork --kill-child --mount-proc --userspec'
      : versions[entry.name];
    return { status: 0, signal: null, error: null, stdout: `${stdout}\n`, stderr: '' };
  };
  return { entries, versions, calls, options: { inspect, run, compiler, inputPath: '/usr/bin:/bin' } };
}

test('Ubuntu chroot outside the inherited PATH resolves absolutely and preserves every probe isolation argument', async () => {
  const fixture = hostToolFixture();
  const prerequisites = await auditHostPrerequisites(fixture.options);
  assert.equal(prerequisites.ready, true);
  assert.equal(prerequisites.inputPath, '/usr/bin:/bin');
  const chroot = prerequisites.tools.chroot;
  assert.equal(chroot.path, '/usr/sbin/chroot');
  assert.equal(chroot.realPath, '/usr/sbin/chroot');
  assert.deepEqual(chroot.searchedPaths, ['/usr/bin/chroot', '/bin/chroot', '/usr/sbin/chroot']);
  assert.equal(chroot.status, 'verified');
  assert.equal(chroot.sha256, 'a'.repeat(64));
  assert.equal(chroot.version, 'chroot (GNU coreutils) 9.4');
  assert.deepEqual(chroot.requiredOptions, ['--userspec']);
  assert.ok(fixture.calls.every(call => path.isAbsolute(call.filename)
    && ['--version', '--help', '-v'].includes(call.args[0]) && call.args.length === 1));
  for (const gate of ['namespaceIsolationExecuted', 'romProbeExecuted', 'namespaceValidated', 'readyToPackage', 'readyToFlash', 'deviceBootTested']) assert.equal(prerequisites[gate], false);
  const scenario = { properties: { 'ro.vndk.version': '30', 'ro.vndk.lite': 'false', 'ro.build.version.sdk': '29' } };
  const expectation = { cxx: '/system/lib64/vayu-vendor-runtime/libc++.so', log: '/system/lib64/vayu-vendor-runtime/liblog.so', bridge: true };
  const callsBeforeConstruction = fixture.calls.length;
  const command = probeCommand({ root: '/runner/private-root', abi: { linker: 'linker64', directory: 'lib64' },
    role: 'vendor', scenario, expectation, hostTools: prerequisites.tools });
  assert.equal(command.file, '/usr/bin/unshare');
  assert.deepEqual(command.args, ['--mount', '--propagation', 'private', '--net', '--pid', '--fork', '--kill-child', '--mount-proc=/runner/private-root/proc',
    '/usr/sbin/chroot', '--userspec=65534:65534', '/runner/private-root', '/audit-qemu', '-strace', '-E', 'LD_DEBUG=1',
    '/system/bin/linker64', '/vendor/bin/vayu-rom-namespace-probe', 'vendor', 'lib64', '30', 'false', '29', expectation.cxx, expectation.log, 'bridge']);
  assert.deepEqual(command.env, { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C' });
  assert.equal(fixture.calls.length, callsBeforeConstruction, 'constructing the probe command executes nothing');
});

test('a missing chroot blocks prerequisites with exact searched paths and cannot enter a probe command', async () => {
  const fixture = hostToolFixture();
  fixture.entries.delete('/usr/sbin/chroot');
  const prerequisites = await auditHostPrerequisites(fixture.options);
  assert.equal(prerequisites.ready, false);
  assert.equal(prerequisites.blockers.length, 1);
  assert.equal(prerequisites.blockers[0].tool, 'chroot');
  assert.equal(prerequisites.blockers[0].code, 'HOST_TOOL_MISSING');
  for (const filename of ['/usr/bin/chroot', '/bin/chroot', '/usr/sbin/chroot', '/sbin/chroot']) assert.ok(prerequisites.blockers[0].message.includes(filename));
  assert.ok(fixture.calls.every(call => !call.filename.endsWith('/chroot')));
  assert.throws(() => probeCommand({ root: '/runner/private-root', abi: { linker: 'linker', directory: 'lib' }, role: 'framework',
    scenario: { properties: {} }, expectation: {}, hostTools: prerequisites.tools }), /Verified absolute host tool.*chroot/);
});

test('wrong host tool identity fails closed at the selected path instead of falling through to a later chroot', async () => {
  const fixture = hostToolFixture();
  fixture.entries.set('/usr/bin/chroot', { ...fixture.entries.get('/usr/sbin/chroot'), name: 'unshare' });
  const result = await resolveHostTool('chroot', fixture.options);
  assert.equal(result.status, 'invalid');
  assert.equal(result.blocker.code, 'HOST_TOOL_IDENTITY_MISMATCH');
  assert.match(result.blocker.message, /Wrong host tool chroot at \/usr\/bin\/chroot.*unshare/);
  assert.deepEqual(result.searchedPaths, ['/usr/bin/chroot']);
  assert.equal(fixture.calls.length, 1);
});

test('script substitutes, non-executables, directories and the wrong host ELF ABI are rejected without execution', async () => {
  for (const kind of ['script', 'no-execute-bit', 'directory', 'wrong-abi']) {
    const fixture = hostToolFixture();
    const entry = fixture.entries.get('/usr/sbin/chroot');
    if (kind === 'script') entry.header = Buffer.from('#!/bin/sh\nexit 0\n'.padEnd(20));
    if (kind === 'no-execute-bit') entry.mode = 0o100644;
    if (kind === 'directory') entry.regularFile = false;
    if (kind === 'wrong-abi') { entry.header = Buffer.from(entry.header); entry.header.writeUInt16LE(183, 18); }
    const result = await resolveHostTool('chroot', fixture.options);
    assert.equal(result.status, 'invalid', kind);
    assert.equal(result.blocker.code, 'HOST_TOOL_EXECUTABLE_INVALID', kind);
    assert.equal(fixture.calls.length, 0, kind);
  }
});

test('unusable version requests and tools lacking the mandatory isolation options remain blockers', async () => {
  const fixture = hostToolFixture();
  const noUserspec = await resolveHostTool('chroot', { ...fixture.options,
    run: (filename, args, options) => args[0] === '--help' ? { status: 0, stdout: '--help --version' } : fixture.options.run(filename, args, options) });
  assert.equal(noUserspec.blocker.code, 'HOST_TOOL_OPTIONS_MISSING');
  assert.match(noUserspec.blocker.message, /\/usr\/sbin\/chroot.*--userspec/);
  for (const failure of [{ status: 127, stderr: 'missing host loader' }, { status: null, signal: 'SIGSEGV' },
    { status: null, error: { code: 'ETIMEDOUT' } }]) {
    const result = await resolveHostTool('chroot', { ...fixture.options, run: () => failure });
    assert.equal(result.status, 'invalid');
    assert.equal(result.blocker.code, 'HOST_TOOL_CHECK_FAILED');
    assert.match(result.blocker.message, /Host tool chroot at \/usr\/sbin\/chroot: version check failed/);
  }
  const noPrivateMounts = await resolveHostTool('unshare', { ...fixture.options,
    run: (filename, args, options) => args[0] === '--help' ? { status: 0, stdout: '--mount --net --pid --fork --kill-child --mount-proc' }
      : fixture.options.run(filename, args, options) });
  assert.equal(noPrivateMounts.blocker.code, 'HOST_TOOL_OPTIONS_MISSING');
  assert.match(noPrivateMounts.blocker.message, /--propagation/);
});

test('workflow checks host prerequisites before any large image download or cache restore', () => {
  const workflow = fs.readFileSync(new URL('../.github/workflows/rom-namespace-audit.yml', import.meta.url), 'utf8');
  const preflight = workflow.indexOf('node scripts/rom-namespace-audit.mjs --host-prerequisites-only');
  assert.ok(preflight > workflow.indexOf('sudo apt-get install'));
  assert.ok(preflight < workflow.indexOf('uses: actions/download-artifact@v4'));
  assert.ok(preflight < workflow.indexOf('uses: actions/cache/restore@v4'));
  assert.ok(workflow.includes('if: always()\n        with:\n          name: vayu-a10-rom-namespace-audit-reports'));
  const sudoBlocks = [...workflow.matchAll(/sudo env[\s\S]*?node scripts\/rom-namespace-audit\.mjs(?: --host-prerequisites-only)?/g)];
  assert.equal(sudoBlocks.length, 2);
  for (const [block] of sudoBlocks) for (const name of ['GITHUB_ACTIONS', 'GITHUB_REPOSITORY', 'RUNNER_ENVIRONMENT', 'RUNNER_OS', 'GITHUB_RUN_ID']) {
    assert.ok(block.includes(`"${name}=$${name}"`), `both sudo invocations must explicitly pass ${name}`);
  }
});

test('installed provider identity accepts versioned HIDL filenames and rejects bionic, ABI and path drift', () => {
  const item = { path: '/system/lib/vayu-vendor-runtime/android.hardware.graphics.mapper@4.0.so',
    soname: 'android.hardware.graphics.mapper@4.0.so', abi: 'ELF32-machine40', bytes: 1234, sha256: 'a'.repeat(64), needed: ['libhidlbase.so', 'libc.so'] };
  assert.equal(validateInstalledProvider(item), item);
  assert.throws(() => validateInstalledProvider({ ...item, abi: 'ELF64-machine183' }), /Invalid assembled/);
  assert.throws(() => validateInstalledProvider({ ...item, path: '/system/lib/vayu-vendor-runtime/../libc.so' }), /Invalid assembled/);
  assert.throws(() => validateInstalledProvider({ ...item, path: '/system/lib/vayu-vendor-runtime/libc.so', soname: 'libc.so' }), /Invalid assembled/);
  assert.throws(() => validateInstalledProvider({ ...item, needed: ['../untrusted.so'] }), /Invalid assembled/);
});

test('linker config parser preserves directory order and applies the real append delimiters', () => {
  const config = parseLdConfig(configText);
  assert.deepEqual(config.directories.map(item => [item.section, item.path]), [
    ['system', '/system/bin'], ['vendor', '/vendor/bin'], ['vendor', '/odm/bin'],
  ]);
  assert.equal(selectLdSection(config, '/vendor/bin/hw/example'), 'vendor');
  assert.equal(selectLdSection(config, '/vendor/binary'), null);
  assert.equal(selectLdSection(config, '/vendor/bin/probe', directory => directory === '/vendor/bin' ? null : directory), null);
  assert.equal(config.sections.vendor['namespace.default.links'], 'system,vndk');
  assert.equal(config.sections.vendor['namespace.default.link.system.shared_libs'], 'libc.so:libdl.so');
  assert.equal(config.sections.vendor['namespace.default.search.paths'], '/system/${LIB}/vayu-vendor-runtime:/vendor/${LIB}');
  const earlier = parseLdConfig('dir.unrestricted = /vendor\ndir.vendor = /vendor/bin\n[unrestricted]\n[vendor]\n');
  assert.equal(selectLdSection(earlier, '/vendor/bin/probe'), 'unrestricted');
});

test('config selection models APEX and architecture precedence, VNDK lite, current and real fallback', () => {
  const input = { binary: '/vendor/bin/probe', arch: 'arm64', vndkVersion: '30' };
  const available = new Set(['/system/etc/ld.config.30.txt', '/system/etc/ld.config.txt']);
  assert.equal(selectLdConfig(input, name => available.has(name)).path, '/system/etc/ld.config.30.txt');
  available.add('/system/etc/ld.config.arm64.txt');
  assert.equal(selectLdConfig(input, name => available.has(name)).path, '/system/etc/ld.config.arm64.txt');
  available.add('/apex/example/etc/ld.config.txt');
  assert.equal(selectLdConfig({ ...input, binary: '/apex/example/bin/probe' }, name => available.has(name)).path, '/apex/example/etc/ld.config.txt');
  assert.equal(selectLdConfig({ ...input, binary: '/apex/example/bin/nested/probe' }, name => available.has(name)).path, '/system/etc/ld.config.arm64.txt');
  assert.equal(selectLdConfig({ ...input, vndkLite: true }, name => name.endsWith('.vndk_lite.txt')).path, '/system/etc/ld.config.vndk_lite.txt');
  assert.equal(selectLdConfig({ ...input, vndkVersion: 'current' }, name => name.endsWith('/ld.config.txt')).path, '/system/etc/ld.config.txt');
  assert.equal(selectLdConfig(input, () => false).path, '/system/etc/ld.config.txt');
});

test('section compiler expands ABI paths and rejects missing or ambiguous namespace links', () => {
  const config = parseLdConfig(configText);
  const vendor = compileLdSection(config, 'vendor', 'lib64', '30');
  assert.deepEqual(vendor.namespaces.default.search, ['/system/lib64/vayu-vendor-runtime', '/vendor/lib64']);
  assert.deepEqual(vendor.namespaces.vndk.search, ['/system/lib64/vayu-vendor-runtime', '/system/lib64/vndk-30']);
  assert.equal(vendor.namespaces.system.isolated, false);
  config.sections.vendor['namespace.default.links'] = 'missing';
  assert.throws(() => compileLdSection(config, 'vendor', 'lib', '30'), /Undefined namespace/);
  config.sections.vendor['namespace.default.links'] = 'system';
  config.sections.vendor['namespace.default.link.system.allow_all_shared_libs'] = 'true';
  assert.throws(() => compileLdSection(config, 'vendor', 'lib', '30'), /Invalid shared library list/);
  assert.throws(() => parseLdConfig('[vendor]\n[vendor]\n'), /Duplicate section/);
});

test('search paths allow immediate children while permitted paths allow descendants', () => {
  const namespace = { isolated: true, whitelisted: [], search: ['/system/lib64'], permitted: ['/vendor/lib64'] };
  assert.equal(namespaceAccessible(namespace, '/system/lib64/libc++.so'), true);
  assert.equal(namespaceAccessible(namespace, '/system/lib64/vayu-vendor-runtime/libc++.so'), false);
  assert.equal(namespaceAccessible(namespace, '/vendor/lib64/hw/example.so'), true);
  assert.equal(namespaceAccessible(namespace, '/vendor/lib64-escape/example.so'), false);
  assert.equal(namespaceAccessible({ ...namespace, whitelisted: ['allowed.so'] }, '/system/lib64/libc++.so'), false);
  assert.equal(namespaceAccessible({ ...namespace, isolated: false }, '/outside/anything.so'), true);
});

function closureFixture() {
  const model = compileLdSection(parseLdConfig(configText), 'vendor', 'lib64', '30');
  const entries = new Map([
    ['/system/lib64/vayu-vendor-runtime/libc++.so', ['libvayu_unwind_compat.so', 'libc.so']],
    ['/system/lib64/vayu-vendor-runtime/libvayu_unwind_compat.so', ['libc.so', 'ld-android.so']],
    ['/system/lib64/vayu-vendor-runtime/liblog.so', ['libc.so']],
    ['/system/lib64/liblog.so', ['libc.so']],
    ['/system/lib64/libc.so', []],
    ['/system/lib64/vndk-sp-29/libc++.so', ['libc.so']],
  ].map(([filename, needed]) => [filename, { path: filename, abi: 'ELF64-machine183', needed, soname: path.posix.basename(filename) }]));
  return { model, entries, inspect: filename => entries.get(filename) ?? null,
    resolveFile: filename => entries.has(filename) ? filename : null };
}

test('closure picks one ABI-specific provider in order and follows the private C++ bridge dependency', () => {
  const { model, inspect, resolveFile } = closureFixture();
  const result = namespaceClosure({ section: model, abi: 'ELF64-machine183', roots: [{ name: 'libc++.so' }, { name: 'liblog.so' }], inspect, resolveFile });
  assert.equal(result.missing.length, 0);
  assert.equal(result.nodes.filter(item => item.soname === 'liblog.so').length, 1);
  assert.equal(result.nodes.find(item => item.soname === 'liblog.so').path, '/system/lib64/vayu-vendor-runtime/liblog.so');
  assert.equal(result.nodes.find(item => item.soname === 'libc.so').namespace, 'system');
  assert.ok(result.edges.some(item => item.needed === 'libvayu_unwind_compat.so' && item.namespace === 'default'));
  assert.ok(result.edges.some(item => item.to === '<donor-linker:ld-android.so>'));
  assert.equal(result.relocationValidated, false);
});

test('a transitive provider and another ABI never satisfy an inaccessible namespace edge', () => {
  const { model, entries, inspect, resolveFile } = closureFixture();
  const bridge = '/system/lib64/vayu-vendor-runtime/libvayu_unwind_compat.so';
  entries.set(bridge, { ...entries.get(bridge), abi: 'ELF32-machine40' });
  let result = namespaceClosure({ section: model, abi: 'ELF64-machine183', roots: [{ name: 'libc++.so' }], inspect, resolveFile });
  assert.ok(result.missing.some(item => item.needed === 'libvayu_unwind_compat.so'));
  entries.delete(bridge);
  entries.set('/system/lib64/libvayu_unwind_compat.so', { path: '/system/lib64/libvayu_unwind_compat.so', abi: 'ELF64-machine183', needed: [], soname: 'libvayu_unwind_compat.so' });
  result = namespaceClosure({ section: model, abi: 'ELF64-machine183', roots: [{ name: 'libc++.so' }], inspect, resolveFile });
  assert.ok(result.missing.some(item => item.needed === 'libvayu_unwind_compat.so'));
});

test('namespace links do not recursively delegate the same library lookup through another link', () => {
  const config = parseLdConfig(`[x]
additional.namespaces = middle,provider
namespace.default.links = middle
namespace.default.link.middle.shared_libs = example.so
namespace.middle.links = provider
namespace.middle.link.provider.shared_libs = example.so
namespace.provider.search.paths = /actual
`);
  const model = compileLdSection(config, 'x', 'lib', '30');
  const item = { path: '/actual/example.so', abi: 'ELF32-machine40', needed: [], soname: 'example.so' };
  const result = namespaceClosure({ section: model, abi: item.abi, roots: [{ name: 'example.so' }],
    inspect: name => name === item.path ? item : null, resolveFile: name => name === item.path ? name : null });
  assert.equal(result.nodes.length, 0);
  assert.equal(result.missing[0].reason, 'root-not-reachable');
});

test('framework SP-HAL routing to donor VNDK stays distinct from private vendor placement', () => {
  const audit = configRoutingAudit(configText);
  const framework = audit.routes.find(item => item.section === 'system' && item.abi === 'ELF64-machine183');
  const vendor = audit.routes.find(item => item.section === 'vendor' && item.abi === 'ELF64-machine183');
  assert.ok(framework.namespaces.every(item => !item.privateRuntimeInSearch));
  assert.ok(vendor.namespaces.filter(item => ['default', 'system', 'vndk'].includes(item.name)).every(item => item.privateRuntimeInSearch));
  assert.equal(audit.fullRomNamespaceValidated, false);
  assert.equal(audit.configSelectionAndExecutionValidated, false);
});

test('property area encodes the Android 10 header, ordered trie and short read-only property records', () => {
  const area = propertyArea({ 'ro.vndk.version': '30', 'ro.vndk.lite': 'false', 'ro.build.version.sdk': '29' });
  assert.equal(area.length, 128 * 1024);
  assert.equal(area.readUInt32LE(8), 0x504f5250);
  assert.equal(area.readUInt32LE(12), 0xfc6ed0ab);
  assert.equal(area.readUInt32LE(4), 0);
  // Inspect the wire layout independently, beginning at data_ + root.children.
  const rootChild = 128 + area.readUInt32LE(128 + 16);
  assert.equal(area.subarray(rootChild + 20, rootChild + 22).toString(), 'ro');
  const vndk = 128 + area.readUInt32LE(rootChild + 16);
  const version = 128 + area.readUInt32LE(vndk + 16);
  const info = 128 + area.readUInt32LE(version + 4);
  assert.equal(area.readUInt32LE(info), 2 * 2 ** 24);
  assert.equal(area.subarray(info + 4, info + 7).toString(), '30\0');
  assert.equal(area.subarray(info + 96, info + 96 + 16).toString(), 'ro.vndk.version\0');
  assert.throws(() => propertyArea({ 'bad..name': '30' }), /Invalid short property/);
  assert.throws(() => propertyArea({ 'ro.vndk.version': 'x'.repeat(92) }), /Invalid short property/);
});

test('ROM symlinks resolve inside the modeled Android root and are installed only after regular files', () => {
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-rom-namespace-tree-'));
  try {
    const system = path.join(work, 'source-system');
    const apex = path.join(work, 'source-apex');
    const staging = path.join(work, 'staging');
    fs.mkdirSync(path.join(system, 'lib'), { recursive: true });
    fs.mkdirSync(path.join(apex, 'lib/bionic'), { recursive: true });
    fs.mkdirSync(staging);
    fs.writeFileSync(path.join(apex, 'lib/bionic/libc.so'), 'donor libc');
    fs.symlinkSync('/apex/com.android.runtime/lib/bionic/libc.so', path.join(system, 'lib/libc.so'));
    fs.symlinkSync(path.join(work, 'host-only-canary'), path.join(system, 'lib/escape.so'));
    fs.writeFileSync(path.join(work, 'host-only-canary'), 'never read as Android');
    const tree = new RomTree({ '/system': system, '/apex/com.android.runtime': apex });
    assert.equal(tree.file('/system/lib/libc.so').logical, '/apex/com.android.runtime/lib/bionic/libc.so');
    assert.throws(() => tree.file('/system/lib/escape.so'), error => error.code === 'ROM_MISSING_PROJECTION');
    const staged = new Set();
    const links = new Map();
    stageFile(tree, staging, '/system/lib/libc.so', staged, links);
    assert.equal(fs.readFileSync(path.join(staging, 'apex/com.android.runtime/lib/bionic/libc.so'), 'utf8'), 'donor libc');
    assert.equal(fs.lstatSync(path.join(staging, 'system/lib/libc.so'), { throwIfNoEntry: false }), undefined);
    finishStagedSymlinks(staging, links);
    assert.equal(fs.readlinkSync(path.join(staging, 'system/lib/libc.so')), '/apex/com.android.runtime/lib/bionic/libc.so');
    assert.equal(fs.readFileSync(path.join(work, 'host-only-canary'), 'utf8'), 'never read as Android');
    assert.throws(() => tree.resolve('/system/lib/../escape'), /Invalid logical path/);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

function romLayout() {
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-rom-resolution-'));
  const root = path.join(work, 'donor-root');
  const vendor = path.join(work, 'vayu-vendor');
  const odm = path.join(work, 'vayu-odm');
  for (const directory of [path.join(root, 'odm'), path.join(root, 'system'), vendor, path.join(odm, 'etc')]) fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(root, 'system/build.prop'), 'ro.build.version.sdk=29\n');
  fs.writeFileSync(path.join(vendor, 'default.prop'), 'ro.vndk.version=30\n');
  return { work, root, vendor, odm, mounts: { '/': root, '/system': path.join(root, 'system'), '/vendor': vendor } };
}

test('ODM projection source requires the selected vayu ROM and both reviewed ZIP digests', () => {
  const rom = { role: 'base', device: 'vayu', version: 'V12.0.6.0.RJUMIXM', md5: 'eccd7da42b35f027c314b508d4675e31' };
  const checksum = { md5: rom.md5, sha256: 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339' };
  const result = validateOdmZipSource(rom, checksum);
  assert.equal(result.transferMember, 'odm.transfer.list');
  assert.equal(result.dataMember, 'odm.new.dat.br');
  assert.equal(result.frameworkCompatibilityValidated, false);
  assert.equal(result.imageModified, false);
  assert.throws(() => validateOdmZipSource({ ...rom, device: 'raphael' }, checksum), /ODM ZIP source differs/);
  assert.throws(() => validateOdmZipSource({ ...rom, version: 'different' }, checksum), /ODM ZIP source differs/);
  assert.throws(() => validateOdmZipSource(rom, { ...checksum, sha256: 'f'.repeat(64) }), /ODM ZIP source differs/);
  assert.throws(() => validateOdmZipSource(rom, { ...checksum, md5: 'e'.repeat(32) }), /ODM ZIP source differs/);
});

test('repeated rewritten path is a real cycle and records both logical symlinks without host paths', () => {
  const layout = romLayout();
  try {
    fs.symlinkSync('/vendor/odm/etc', path.join(layout.root, 'odm/etc'));
    fs.symlinkSync('/odm', path.join(layout.vendor, 'odm'));
    const tree = new RomTree(layout.mounts);
    const result = tree.inspect('/odm/etc/build.prop');
    assert.equal(result.status, 'symlink-cycle');
    assert.equal(result.linksFollowed, 2);
    assert.equal(result.logical, '/odm/etc/build.prop');
    assert.deepEqual(result.chain.filter(item => item.kind === 'symlink').map(({ path, target, rewritten }) => ({ path, target, rewritten })), [
      { path: '/odm/etc', target: '/vendor/odm/etc', rewritten: '/vendor/odm/etc/build.prop' },
      { path: '/vendor/odm', target: '/odm', rewritten: '/odm/etc/build.prop' },
    ]);
    assert.equal(result.chain.at(-1).kind, 'repeated-resolution-state');
    assert.ok(result.chain.filter(item => item.kind === 'symlink').every(item => /^[a-f0-9]{64}$/.test(item.targetSha256)));
    assert.throws(() => tree.resolve('/odm/etc/build.prop'), error => error instanceof RomResolutionError
      && error.code === 'ROM_SYMLINK_CYCLE' && error.resolution.linksFollowed === 2);
    assert.equal(JSON.stringify(resolutionEvidence(result)).includes(layout.work), false);
    const provenance = qPropertyProvenance(filename => tree.file(filename)
      ? { data: fs.readFileSync(tree.file(filename).physical) } : null, { vendorAndroidVersion: 30 });
    assert.equal(provenance.fileReplayComplete, false);
    assert.equal(provenance.effective['ro.vndk.version'], '30');
    assert.equal(provenance.unresolved.find(item => item.path === '/odm/etc/build.prop').resolution.status, 'symlink-cycle');
  } finally { fs.rmSync(layout.work, { recursive: true, force: true }); }
});

test('missing ODM projection is a separate blocker and preserves a cyclic unprojected metadata view', () => {
  const layout = romLayout();
  try {
    fs.symlinkSync('/vendor/odm/etc', path.join(layout.root, 'odm/etc'));
    fs.symlinkSync('/odm', path.join(layout.vendor, 'odm'));
    const tree = new RomTree(layout.mounts, { missingProjections: [{ path: '/odm', reason: 'No selected ODM image supplied' }] });
    const result = tree.inspect('/odm/etc/build.prop');
    assert.equal(result.status, 'missing-projection');
    assert.equal(result.projection, '/odm');
    assert.equal(result.unprojectedLayout.status, 'symlink-cycle');
    assert.equal(result.unprojectedLayout.linksFollowed, 2);
    assert.equal(result.unprojectedLayout.metadataOnly, true);
    assert.equal(result.unprojectedLayout.acceptedAsInput, false);
    assert.throws(() => tree.file('/odm/etc/build.prop'), error => error.code === 'ROM_MISSING_PROJECTION');
    const viaVendor = tree.inspect('/vendor/odm/etc/build.prop');
    assert.equal(viaVendor.status, 'missing-projection');
    assert.equal(viaVendor.chain.find(item => item.kind === 'symlink').path, '/vendor/odm');
    const input = readRomProperty(tree, '/odm/etc/build.prop');
    assert.equal(input.available, false);
    assert.equal(Object.hasOwn(input, 'data'), false);
    const provenance = qPropertyProvenance(filename => readRomProperty(tree, filename, 'unit-image-projection'), { vendorAndroidVersion: 30 });
    assert.equal(provenance.fileReplayComplete, false);
    assert.equal(provenance.effective['ro.vndk.version'], '30');
    assert.equal(provenance.origins['ro.vndk.version'].path, '/vendor/default.prop');
    assert.equal(provenance.files.find(item => item.path === '/odm/etc/build.prop').resolution.status, 'missing-projection');
    assert.ok(provenance.unresolved.some(item => item.kind === 'property-path-resolution-blocked' && item.path === '/odm/etc/build.prop'));
    assert.ok(propertyScenarios(provenance).every(item => item.propertyFileReplayComplete === false
      && item.configSelectionAndSubsetExecutionValidated === false && item.readyToPackage === false));
    assert.equal(JSON.stringify(provenance).includes(layout.work), false);
  } finally { fs.rmSync(layout.work, { recursive: true, force: true }); }
});

test('an ordinary absent file, a missing image projection and a supplied ODM mount remain distinct', () => {
  const layout = romLayout();
  try {
    const raw = new RomTree(layout.mounts);
    assert.equal(raw.inspect('/odm/etc/build.prop').status, 'missing-entry');
    assert.equal(raw.file('/odm/etc/build.prop'), null);
    const incomplete = new RomTree(layout.mounts, { missingProjections: ['/odm'] });
    assert.equal(incomplete.inspect('/odm/etc/build.prop').status, 'missing-projection');
    assert.equal(incomplete.inspect('/odm/etc/build.prop').unprojectedLayout.status, 'missing-entry');
    assert.equal(qPropertyProvenance(filename => readRomProperty(incomplete, filename), { vendorAndroidVersion: 30 }).fileReplayComplete, false);
    fs.symlinkSync('/vendor/odm/etc', path.join(layout.root, 'odm/etc'));
    fs.symlinkSync('/odm', path.join(layout.vendor, 'odm'));
    fs.writeFileSync(path.join(layout.odm, 'etc/build.prop'), 'ro.vndk.version=29\n');
    const complete = new RomTree({ ...layout.mounts, '/odm': layout.odm });
    assert.equal(complete.inspect('/odm/etc/build.prop').status, 'resolved');
    assert.equal(complete.inspect('/vendor/odm/etc/build.prop').status, 'resolved');
    const provenance = qPropertyProvenance(filename => readRomProperty(complete, filename), { vendorAndroidVersion: 30 });
    assert.equal(provenance.fileReplayComplete, true);
    assert.equal(provenance.effective['ro.vndk.version'], '29');
    assert.equal(provenance.origins['ro.vndk.version'].path, '/odm/etc/build.prop');
    assert.throws(() => new RomTree({ ...layout.mounts, '/odm': layout.odm }, { missingProjections: ['/odm'] }), /both present and missing/);
  } finally { fs.rmSync(layout.work, { recursive: true, force: true }); }
});

test('normal relative rewrites can revisit one symlink with a shrinking suffix and never become a false cycle', () => {
  const layout = romLayout();
  try {
    fs.symlinkSync('.', path.join(layout.root, 'system/parent'));
    fs.mkdirSync(path.join(layout.root, 'system/sub'));
    fs.mkdirSync(path.join(layout.root, 'system/target'));
    fs.writeFileSync(path.join(layout.root, 'system/target/known.prop'), 'ro.vndk.version=30\n');
    fs.symlinkSync('../target', path.join(layout.root, 'system/sub/alias'));
    const tree = new RomTree(layout.mounts);
    const repeatedLink = tree.inspect('/system/parent/parent/build.prop');
    assert.equal(repeatedLink.status, 'resolved');
    assert.equal(repeatedLink.logical, '/system/build.prop');
    assert.equal(repeatedLink.linksFollowed, 2);
    assert.equal(tree.inspect('/system/sub/alias/known.prop').logical, '/system/target/known.prop');
  } finally { fs.rmSync(layout.work, { recursive: true, force: true }); }
});

test('40 symlink hops resolve while an acyclic 41st hop and an expanding self-link report a bounded hop limit', () => {
  const layout = romLayout();
  try {
    for (let index = 0; index < 40; index++) fs.symlinkSync(`step${index + 1}`, path.join(layout.root, `system/step${index}`));
    fs.writeFileSync(path.join(layout.root, 'system/step40'), 'ro.vndk.version=30\n');
    fs.symlinkSync('step0', path.join(layout.root, 'system/extra'));
    fs.symlinkSync('grow/child', path.join(layout.root, 'system/grow'));
    const tree = new RomTree(layout.mounts);
    const allowed = tree.inspect('/system/step0');
    assert.equal(allowed.status, 'resolved');
    assert.equal(allowed.linksFollowed, 40);
    const tooMany = tree.inspect('/system/extra');
    assert.equal(tooMany.status, 'symlink-limit');
    assert.equal(tooMany.linksFollowed, 40);
    assert.ok(tooMany.chain.length <= 48);
    assert.equal(tooMany.chainTruncated, true);
    assert.throws(() => tree.resolve('/system/extra'), error => error.code === 'ROM_SYMLINK_LIMIT');
    const expanding = tree.inspect('/system/grow/file.prop');
    assert.equal(expanding.status, 'symlink-limit');
    assert.equal(expanding.linksFollowed, 40);
    assert.equal(expanding.chainTruncated, true);
  } finally { fs.rmSync(layout.work, { recursive: true, force: true }); }
});

test('absolute Android links cannot fall through to an existing phone or runner file even with a root projection', () => {
  const layout = romLayout();
  try {
    const outside = path.join(layout.work, 'outside-host.prop');
    fs.writeFileSync(outside, 'ro.vndk.version=99\n');
    fs.symlinkSync(outside, path.join(layout.root, 'system/host-link.prop'));
    const tree = new RomTree(layout.mounts);
    const input = readRomProperty(tree, '/system/host-link.prop');
    assert.equal(input.available, false);
    assert.equal(input.resolution.status, 'missing-entry');
    assert.equal(Object.hasOwn(input, 'data'), false);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'ro.vndk.version=99\n');
  } finally { fs.rmSync(layout.work, { recursive: true, force: true }); }
});

test('execution evidence requires a successful config read, property echo and namespace denial', () => {
  const properties = { 'ro.vndk.version': '30', 'ro.build.version.sdk': '29' };
  const stdout = 'ROM_NAMESPACE_PROPERTY ro.vndk.version=30\nROM_NAMESPACE_PROPERTY_PRESENT ro.vndk.version=1\n'
    + 'ROM_NAMESPACE_PROPERTY ro.vndk.lite=\nROM_NAMESPACE_PROPERTY_PRESENT ro.vndk.lite=0\n'
    + 'ROM_NAMESPACE_PROPERTY ro.build.version.sdk=29\nROM_NAMESPACE_PROPERTY_PRESENT ro.build.version.sdk=1\n'
    + 'ROM_NAMESPACE_DENIAL outside-file namespace-accessibility\nROM_NAMESPACE_SUBSET_PASS\n';
  const stderr = '27 openat(AT_FDCWD,"/system/etc/ld.config.30.txt",O_RDONLY|O_CLOEXEC) = 3\n';
  const options = { properties, expectedConfig: '/system/etc/ld.config.30.txt' };
  const evidence = executionEvidence(stdout, stderr, options);
  assert.equal(evidence.selectedConfigRead, true);
  assert.equal(evidence.propertyObserved, true);
  assert.equal(evidence.namespaceDenialObserved, true);
  assert.equal(evidence.providerAssertionsPassed, true);
  assert.equal(executionEvidence(stdout, stderr.replace('= 3', '= -1 errno=2'), options).selectedConfigRead, false);
  assert.equal(executionEvidence(stdout, `${stderr}Warning: couldn't read x (using default configuration instead)`, options).fallbackWarning, true);
  assert.equal(executionEvidence(stdout.replace('=30', '=29'), stderr, options).propertyObserved, false);
  assert.equal(executionEvidence(stdout.replace('PRESENT ro.vndk.lite=0', 'PRESENT ro.vndk.lite=1'), stderr, options).propertyObserved, false);
  assert.equal(executionEvidence(stdout, stderr.replace('ld.config.30', 'ld.config.29'), options).selectedConfigRead, false);
  assert.equal(executionEvidence(stdout, stderr).propertyObserved, false); // no implicit stock value of 30
});

function propertyFixture(values) {
  const inputs = new Map(Object.entries(values).map(([filename, text]) => [filename, { text, resolved: filename, source: 'unit-fixture' }]));
  return filename => inputs.get(filename) ?? null;
}

test('Q file replay finds VNDK30 in vendor/default.prop even when vendor/build.prop has only an SDK', () => {
  const vendorDefault = '# ADDITIONAL VENDOR DEFAULT PROPERTIES\nro.vndk.version=30\n';
  const provenance = qPropertyProvenance(propertyFixture({
    '/system/etc/prop.default': 'ro.vndk.version=29\nro.debuggable=0\n',
    '/system/build.prop': 'ro.build.version.sdk=29\n',
    '/vendor/default.prop': vendorDefault,
    '/vendor/build.prop': 'ro.vendor.build.version.sdk=30\n',
    '/vendor/prop.default': 'ro.vndk.version=123\n',
  }), { vendorAndroidVersion: 30 });
  assert.equal(provenance.effective['ro.vndk.version'], '30');
  assert.equal(provenance.effective['ro.build.version.sdk'], '29');
  assert.equal(provenance.origins['ro.vndk.version'].path, '/vendor/default.prop');
  assert.equal(provenance.origins['ro.vndk.version'].line, 2);
  assert.equal(provenance.origins['ro.vndk.version'].sha256, createHash('sha256').update(vendorDefault).digest('hex'));
  assert.deepEqual(provenance.origins['ro.vndk.version'].replaces, { value: '29', path: '/system/etc/prop.default', line: 1 });
  assert.equal(provenance.files.find(item => item.path === '/vendor/prop.default').loaded, false);
  assert.equal(provenance.fileReplayComplete, true);
  assert.equal(provenance.runtimePropertyStateObserved, false);
  assert.equal(provenance.donorInitLoadOrderControlFlowVerified, false);
});

test('Q file-map precedence allows later ro.* assignments before property-area write-once semantics apply', () => {
  const inputs = propertyFixture({
    '/system/etc/prop.default': 'ro.vndk.version=29\n',
    '/system/build.prop': 'ro.vndk.version=28\nro.build.version.sdk=29\n',
    '/vendor/default.prop': 'ro.vndk.version=30\n',
    '/vendor/build.prop': 'ro.vndk.version=31\n',
    '/odm/etc/build.prop': 'ro.vndk.version=32\n',
    '/odm/default.prop': 'ro.vndk.version=legacy-odm\n',
    '/odm/build.prop': 'ro.vndk.version=legacy-odm-build\n',
    '/product/build.prop': 'ro.vndk.version=33\n',
    '/product_services/build.prop': 'ro.vndk.version=34\n',
    '/factory/factory.prop': 'ro.vndk.version=35\npersist.vendor.ignored=1\n',
  });
  const result = qPropertyProvenance(inputs, { vendorAndroidVersion: 30 });
  assert.equal(result.effective['ro.vndk.version'], '35');
  assert.deepEqual(result.assignments.filter(item => item.name === 'ro.vndk.version').map(item => item.value), ['29', '28', '30', '31', '32', '33', '34', '35']);
  assert.equal(result.loadOrder.find(item => item.path === '/factory/factory.prop').filter, 'ro.*');
  assert.equal(result.files.find(item => item.path === '/odm/default.prop').loaded, false);
  const legacy = qPropertyProvenance(propertyFixture({ '/odm/default.prop': 'ro.vndk.version=27\n', '/odm/build.prop': 'ro.vndk.version=28\n',
    '/odm/etc/build.prop': 'ro.vndk.version=99\n' }), { vendorAndroidVersion: 28 });
  assert.equal(legacy.effective['ro.vndk.version'], '28');
  assert.equal(legacy.files.find(item => item.path === '/odm/etc/build.prop').loaded, false);
});

test('Q defaults fallback stops at the first readable file, including an empty file', () => {
  let result = qPropertyProvenance(propertyFixture({ '/system/etc/prop.default': '', '/prop.default': 'ro.vndk.version=30\n', '/default.prop': 'ro.vndk.version=31\n' }), { vendorAndroidVersion: 30 });
  assert.equal(Object.hasOwn(result.effective, 'ro.vndk.version'), false);
  assert.equal(result.files.find(item => item.path === '/prop.default').loaded, false);
  result = qPropertyProvenance(propertyFixture({ '/prop.default': 'ro.vndk.version=29\n', '/default.prop': 'ro.vndk.version=31\n' }), { vendorAndroidVersion: 30 });
  assert.equal(result.effective['ro.vndk.version'], '29');
  assert.equal(result.files.find(item => item.path === '/default.prop').loaded, false);
});

test('property imports respect filters and inline order while dynamic boot imports remain unresolved', () => {
  const result = qPropertyProvenance(propertyFixture({
    '/system/etc/prop.default': 'ro.vndk.version=28\nimport /system/imported.prop ro.vndk.*\nimport /vendor/${ro.boot.hardware}.prop\n',
    '/system/imported.prop': 'ro.vndk.version=29\nimport /system/not-loaded.prop\nro.build.version.sdk=99\n',
    '/system/not-loaded.prop': 'ro.vndk.version=60\n',
    '/vendor/default.prop': 'ro.vndk.version=30\n',
  }), { vendorAndroidVersion: 30 });
  assert.equal(result.effective['ro.vndk.version'], '30');
  assert.equal(Object.hasOwn(result.effective, 'ro.build.version.sdk'), false);
  assert.equal(result.files.some(item => item.path === '/system/not-loaded.prop'), false);
  assert.ok(result.unresolved.some(item => item.kind === 'unresolved-property-import'));
  assert.equal(result.fileReplayComplete, false);
  const unknownBranch = qPropertyProvenance(propertyFixture({ '/vendor/default.prop': 'ro.vndk.version=30\n' }));
  assert.equal(unknownBranch.fileReplayComplete, false);
  assert.ok(unknownBranch.unresolved.some(item => item.kind === 'vendor-android-version-unknown'));
});

const skuName = 'ro.boot.product.hardware.sku';
const skuImports = {
  '/system/etc/prop.default': 'ro.debuggable=0\n',
  '/system/build.prop': 'ro.build.version.sdk=29\n',
  '/vendor/default.prop': 'ro.vndk.version=30\n',
  '/vendor/build.prop': `ro.vendor.build.version.sdk=30\nimport /vendor/build_\${${skuName}}.prop\n`,
  '/odm/etc/build.prop': `ro.odm.build.version.sdk=30\nimport /odm/etc/build_\${${skuName}}.prop\n`,
};

test('Q import expansion preserves unknown versus absent and empty, including defaults, escapes and legacy syntax', () => {
  const raw = `/vendor/build_\${${skuName}}.prop`;
  const unknown = qExpandPropertyPath(raw);
  assert.equal(unknown.status, 'unknown');
  assert.equal(unknown.expanded, null);
  assert.equal(unknown.references[0].state, 'unknown');
  assert.equal(unknown.references[0].value, null);
  assert.equal(unknown.runtimeAction, 'undetermined-until-preexisting-boot-property-is-known');
  const absent = qExpandPropertyPath(raw, { [skuName]: { state: 'absent', hypothetical: true } });
  assert.equal(absent.status, 'rejected');
  assert.equal(absent.reason, 'property-absent-without-default');
  assert.equal(absent.runtimeAction, 'log-expansion-error-and-continue-without-import');
  const empty = qExpandPropertyPath(raw, { [skuName]: { state: 'value', value: '', hypothetical: true } });
  assert.equal(empty.reason, 'property-empty-without-default');
  assert.equal(qExpandPropertyPath(`/vendor/\${${skuName}:-fallback}.prop`).status, 'unknown');
  assert.equal(qExpandPropertyPath(`/vendor/\${${skuName}:-fallback}.prop`, { [skuName]: { state: 'absent' } }).expanded, '/vendor/fallback.prop');
  assert.equal(qExpandPropertyPath(`/vendor/\${${skuName}}.prop`, { [skuName]: { state: 'value', value: 'IN' } }).expanded, '/vendor/IN.prop');
  assert.equal(qExpandPropertyPath('/vendor/$$literal.prop').expanded, '/vendor/$literal.prop');
  assert.equal(qExpandPropertyPath('/vendor/trailing$').expanded, '/vendor/trailing');
  assert.equal(qExpandPropertyPath('/vendor/${broken').reason, 'missing-closing-brace');
  assert.equal(qExpandPropertyPath('/vendor/${}').reason, 'empty-property-name');
  const legacy = qExpandPropertyPath('/vendor/$ro.boot.sku', { 'ro.boot.sku': { state: 'value', value: 'IN' } });
  assert.equal(legacy.expanded, '/vendor/IN');
  assert.equal(legacy.references[0].syntax, 'deprecated-unbraced-consumes-rest');
  assert.equal(qExpandPropertyPath('/vendor/$ro.boot.sku.prop', { 'ro.boot.sku': { state: 'value', value: 'IN' } }).status, 'unknown');
});

test('unknown SKU import keeps file-derived replay incomplete and never opens a guessed build_.prop or joins defaults-map boot assignments', () => {
  const requested = [];
  const inputs = propertyFixture({ ...skuImports, '/vendor/build_.prop': 'ro.vndk.version=99\n',
    '/system/etc/prop.default': `ro.debuggable=0\n${skuName}=IN\n` });
  const provenance = qPropertyProvenance(filename => { requested.push(filename); return inputs(filename); }, { vendorAndroidVersion: 30 });
  assert.equal(provenance.fileReplayComplete, false);
  assert.equal(provenance.conditionalReplayComplete, false);
  assert.equal(provenance.bootPropertyStates[skuName].state, 'unknown');
  assert.equal(provenance.bootPropertyStates[skuName].value, null);
  assert.equal(provenance.effective['ro.vndk.version'], '30');
  assert.equal(provenance.effectiveValuesArePartialOrConditional, true);
  assert.equal(requested.includes('/vendor/build_.prop'), false);
  assert.equal(requested.includes('/vendor/build_IN.prop'), false);
  assert.equal(provenance.unresolved.filter(item => item.kind === 'unresolved-property-import').length, 2);
  assert.ok(provenance.importDecisions.every(item => item.action === 'unresolved-preexisting-property'));
  assert.ok(provenance.importDecisions.every(item => /^[a-f0-9]{64}$/.test(item.sha256)));
});

test('explicit absent SKU branch records Q errors and skips just those imports while strict completeness remains false', () => {
  const inputs = propertyFixture(skuImports);
  const provenance = qPropertyProvenance(inputs, { vendorAndroidVersion: 30 });
  const [absent] = hypotheticalPropertyBranches(inputs, provenance, { vendorAndroidVersion: 30 });
  assert.equal(absent.hypothetical, true);
  assert.equal(absent.assumption.state, 'absent');
  assert.equal(absent.replay.fileReplayComplete, false);
  assert.equal(absent.replay.conditionalReplayComplete, true);
  assert.equal(absent.replay.importDecisions.filter(item => item.action === 'q-expansion-error-import-not-opened').length, 2);
  assert.ok(absent.replay.importDecisions.every(item => item.expansion.reason === 'property-absent-without-default'));
  assert.equal(provenance.fileReplayComplete, false);
  assert.equal(provenance.bootPropertyStates[skuName].state, 'unknown');
  const scenarios = propertyScenarios(provenance, [absent]);
  assert.equal(scenarios.find(item => item.id === 'file-derived').diagnosticEligible, false);
  assert.equal(scenarios.find(item => item.id === 'hypothetical-vndk30').diagnosticEligible, true);
  const conditional = scenarios.find(item => item.id === absent.id);
  assert.equal(conditional.controlProfile, 'modeled-baseline');
  assert.equal(conditional.diagnosticEligible, true);
  assert.equal(Object.hasOwn(fixtureProperties(conditional), skuName), false);
  assert.ok(scenarios.every(item => item.propertyFileReplayComplete === false && item.configSelectionAndSubsetExecutionValidated === false && item.readyToPackage === false));
});

test('supplied hypothetical SKU reads real branch files in Q order, preserves hashes and cannot become actual property proof', () => {
  const vendor = 'ro.vndk.version=28\n';
  const odm = 'ro.vndk.version=29\n';
  const inputs = propertyFixture({ ...skuImports, '/vendor/build_IN.prop': vendor, '/odm/etc/build_IN.prop': odm });
  const provenance = qPropertyProvenance(inputs, { vendorAndroidVersion: 30 });
  const branches = hypotheticalPropertyBranches(inputs, provenance, { vendorAndroidVersion: 30, suppliedSku: 'IN' });
  const selected = branches.find(item => item.id === 'hypothetical-sku-value');
  assert.equal(selected.replay.effective['ro.vndk.version'], '29');
  assert.equal(selected.replay.fileReplayComplete, false);
  assert.equal(selected.replay.conditionalReplayComplete, true);
  assert.equal(selected.assumption.value, 'IN');
  assert.equal(selected.actualBootPropertyProven, false);
  assert.equal(selected.replay.origins['ro.vndk.version'].sha256, createHash('sha256').update(odm).digest('hex'));
  assert.equal(selected.replay.origins['ro.vndk.version'].path, '/odm/etc/build_IN.prop');
  assert.deepEqual(selected.replay.assignments.filter(item => item.name === 'ro.vndk.version').map(item => item.value), ['30', '28', '29']);
  const scenario = propertyScenarios(provenance, branches).find(item => item.id === selected.id);
  assert.equal(scenario.properties['ro.vndk.version'], '29');
  assert.equal(fixtureProperties(scenario)[skuName], 'IN');
  assert.equal(scenario.hypothetical, true);
  assert.equal(scenario.stockPropertyAreaVerified, false);
  assert.equal(scenario.configSelectionAndSubsetExecutionValidated, false);
  assert.equal(scenario.propertyFileReplayComplete, false);
  assert.equal(provenance.effective['ro.vndk.version'], '30');
  assert.equal(provenance.bootPropertyStates[skuName].state, 'unknown');
  const output = `ROM_NAMESPACE_BOOT_PROPERTY ${skuName}=IN\nROM_NAMESPACE_BOOT_PROPERTY_PRESENT ${skuName}=1\n`;
  assert.equal(executionEvidence(output, '', { bootAssumption: scenario.bootAssumption }).bootFixtureAssertionPassed, true);
  assert.equal(executionEvidence(output.replace('=IN', '=OTHER'), '', { bootAssumption: scenario.bootAssumption }).bootFixtureAssertionPassed, false);
});

test('SKU branch resolution cannot bypass other unknown imports, missing projections, real cycles or missing branch files', () => {
  const inputs = propertyFixture({ ...skuImports,
    '/vendor/build.prop': `${skuImports['/vendor/build.prop']}import /vendor/\${ro.boot.other}.prop\n` });
  const strict = qPropertyProvenance(inputs, { vendorAndroidVersion: 30 });
  const branches = hypotheticalPropertyBranches(inputs, strict, { vendorAndroidVersion: 30, suppliedSku: 'MISSING' });
  assert.ok(branches.every(branch => branch.replay.conditionalReplayComplete === false));
  assert.ok(branches[0].remainingUnknownProperties.includes('ro.boot.other'));
  assert.ok(branches[1].replay.unresolved.some(item => item.kind === 'unavailable-property-import' && item.target === '/vendor/build_MISSING.prop'));
  assert.ok(propertyScenarios(strict, branches).every(scenario => scenario.diagnosticEligible === false));
  const withMissingOdm = filename => filename === '/odm/etc/build.prop' ? { available: false,
    resolution: { status: 'missing-projection', requested: filename, logical: filename, chain: [] } } : propertyFixture(skuImports)(filename);
  const missing = qPropertyProvenance(withMissingOdm, { vendorAndroidVersion: 30 });
  const failed = hypotheticalPropertyBranches(withMissingOdm, missing, { vendorAndroidVersion: 30 });
  assert.equal(failed[0].replay.conditionalReplayComplete, false);
  assert.ok(failed[0].replay.unresolved.some(item => item.kind === 'property-path-resolution-blocked'));
  const cyclic = filename => {
    if (filename === '/odm/etc/build.prop') throw new RomResolutionError({ status: 'symlink-cycle', requested: filename,
      logical: filename, linksFollowed: 2, chain: [{ kind: 'repeated-resolution-state', path: filename }] });
    return propertyFixture(skuImports)(filename);
  };
  const cycleReplay = qPropertyProvenance(cyclic, { vendorAndroidVersion: 30 });
  const cycleBranches = hypotheticalPropertyBranches(cyclic, cycleReplay, { vendorAndroidVersion: 30 });
  assert.equal(cycleBranches[0].replay.conditionalReplayComplete, false);
  assert.equal(cycleBranches[0].replay.unresolved.find(item => item.path === '/odm/etc/build.prop').resolution.status, 'symlink-cycle');
});

test('hypothetical SKU inputs reject traversal, separators and fabricated actual-boot provenance', () => {
  for (const value of ['../IN', 'IN/OTHER', 'IN\\OTHER', 'IN..OTHER', 'a'.repeat(65), 'IN\n', '${ro.boot.sku}']) assert.throws(() => validateHypotheticalSku(value), /Hypothetical SKU/);
  assert.equal(validateHypotheticalSku(''), null);
  assert.equal(validateHypotheticalSku('IN_1'), 'IN_1');
  assert.throws(() => qPropertyProvenance(propertyFixture(skuImports), { vendorAndroidVersion: 30,
    hypotheticalBootProperties: { [skuName]: { state: 'proven-actual', value: 'IN' } } }), /explicitly hypothetical/);
  assert.throws(() => fixtureProperties({ hypothetical: false, properties: {}, bootAssumption: { property: skuName, state: 'value', value: 'IN' } }), /explicit hypothetical SKU/);
  assert.throws(() => fixtureProperties({ hypothetical: true, properties: {}, bootAssumption: { property: skuName, state: 'value', value: '' } }), /must be nonempty/);
});

test('file-derived VNDK29 and its selected config stay unchanged by the separate synthetic VNDK30 scenario', () => {
  const provenance = qPropertyProvenance(propertyFixture({ '/system/build.prop': 'ro.build.version.sdk=29\n',
    '/vendor/default.prop': 'ro.vndk.version=29\n' }), { vendorAndroidVersion: 30 });
  const [actual, hypothetical] = propertyScenarios(provenance);
  const exists = name => ['/system/etc/ld.config.29.txt', '/system/etc/ld.config.30.txt'].includes(name);
  const selected = scenario => selectLdConfig({ binary: '/vendor/bin/probe', arch: 'arm64', vndkVersion: scenario.properties['ro.vndk.version'] }, exists).path;
  assert.equal(selected(actual), '/system/etc/ld.config.29.txt');
  assert.equal(selected(hypothetical), '/system/etc/ld.config.30.txt');
  assert.equal(actual.properties['ro.vndk.version'], '29');
  assert.equal(provenance.effective['ro.vndk.version'], '29');
  assert.equal(Object.hasOwn(actual.properties, 'ro.vndk.lite'), false);
  assert.equal(hypothetical.properties['ro.vndk.lite'], 'false');
  assert.equal(actual.hypothetical, false);
  assert.equal(hypothetical.hypothetical, true);
  for (const scenario of [actual, hypothetical]) {
    assert.equal(scenario.propertyAreaIsFixture, true);
    assert.equal(scenario.stockPropertyAreaVerified, false);
    for (const gate of ['configSelectionAndSubsetExecutionValidated', 'namespaceValidated', 'fullRomNamespaceValidated', 'readyToPackage', 'readyToFlash', 'deviceBootTested']) assert.equal(scenario[gate], false);
  }
});

test('negative controls reject QEMU crash exit codes, signals, timeouts and unrelated startup errors', () => {
  const baseline = [{ passed: true }, { passed: true }];
  const result = { mode: 'config-path-drift', exit: 11, signal: null, error: null, propertyObserved: true,
    diagnostics: ['ROM_NAMESPACE_FAIL provider-cxx-path assertion failed'] };
  assert.equal(negativeExecutionPassed(result, baseline), true);
  assert.equal(negativeExecutionPassed({ ...result, exit: 139 }, baseline), false);
  assert.equal(negativeExecutionPassed({ ...result, exit: 127, propertyObserved: false, diagnostics: [] }, baseline,
    'unshare: failed to execute chroot: No such file or directory'), false);
  assert.equal(negativeExecutionPassed({ ...result, signal: 'SIGSEGV' }, baseline), false);
  assert.equal(negativeExecutionPassed({ ...result, error: 'ETIMEDOUT' }, baseline), false);
  assert.equal(negativeExecutionPassed({ ...result, bootFixtureAssertionPassed: false }, baseline), false);
  assert.equal(negativeExecutionPassed({ ...result, exit: 1 }, baseline), false);
  assert.equal(negativeExecutionPassed(result, [{ passed: true }, { passed: false }]), false);
  assert.equal(negativeExecutionPassed({ ...result, mode: 'stock-cxx', exit: 1, propertyObserved: false, diagnostics: [] }, baseline,
    'CANNOT LINK EXECUTABLE: cannot locate symbol "_Unwind_Resume" referenced by libc++.so'), true);
});
