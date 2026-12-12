import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { RomTree, parseLdConfig, compileLdSection, qPropertyProvenance } from '../scripts/rom-namespace-audit.mjs';
import { PINS, GATES, ABIS, project, digest, authenticateHistory, xmlTree, manifestDeclarations, publicLibraries, rootObligations,
  configCandidate, rootClosure, analyzeRoots, symbolObligations, fixtureEvidence, negativeFixturePassed, persistReports } from '../scripts/framework-sphal-routing.mjs';
import { requireSphalRunner, validateParserFunctions, stableMetadata, checkIndependentElf, isolatedCommand, evaluateFixtureRun } from '../scripts/framework-sphal-routing-runner.mjs';
import { OwnedOutputRoot } from '../scripts/framework-sphal-routing-output.mjs';
import { parseElf } from '../scripts/framework-sphal-routing-elf.mjs';

const original = `dir.system = /system/bin/
dir.vendor = /vendor/bin/
[system]
additional.namespaces = runtime,sphal,vndk,rs
namespace.default.isolated = true
namespace.default.search.paths = /system/\${LIB}
namespace.default.permitted.paths = /apex/com.android.runtime/\${LIB}/bionic
namespace.sphal.isolated = true
namespace.sphal.visible = true
namespace.sphal.search.paths = /vendor/\${LIB}
namespace.sphal.permitted.paths = /vendor/\${LIB}
namespace.sphal.links = rs,default,vndk
namespace.sphal.link.rs.shared_libs = libRS_internal.so
namespace.sphal.link.default.shared_libs = libc.so:libdl.so:libm.so:liblog.so
namespace.sphal.link.vndk.shared_libs = libc++.so:libutils.so
namespace.vndk.isolated = true
namespace.vndk.search.paths = /system/\${LIB}/vndk-sp-29
namespace.vndk.links = default
namespace.vndk.link.default.shared_libs = libc.so:libdl.so:libm.so:liblog.so
namespace.rs.search.paths = /system/\${LIB}/vndk-sp-29
namespace.runtime.search.paths = /apex/com.android.runtime/\${LIB}
[vendor]
additional.namespaces = system
namespace.default.isolated = true
namespace.default.search.paths = /system/\${LIB}/vayu-vendor-runtime:/vendor/\${LIB}
namespace.default.permitted.paths = /vendor/\${LIB}
namespace.default.links = system
namespace.default.link.system.shared_libs = libc.so:libdl.so:libm.so
namespace.system.search.paths = /system/\${LIB}
`;
const symbol = (name, version = null, binding = 'GLOBAL', index = 1) => ({ name, version, binding, index,
  versionIndex: version ? 2 : 1, default: true, type: 'FUNC', size: 0, versionProvider: null });

function fixture(abi = ABIS[0]) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'framework-sphal-test-')), records = new Map();
  for (const dir of ['system/bin', 'vendor/bin', `vendor/${abi.directory}/hw`, `system/${abi.directory}/vndk-sp-29`,
    `system_ext/${abi.directory}/vayu-vendor-runtime`, `apex/com.android.runtime/${abi.directory}`]) fs.mkdirSync(path.join(work, dir), { recursive: true });
  fs.symlinkSync(`/system_ext/${abi.directory}/vayu-vendor-runtime`, path.join(work, `system/${abi.directory}/vayu-vendor-runtime`));
  const tree = new RomTree(Object.fromEntries(['system', 'system_ext', 'vendor', 'apex'].map(name => [`/${name}`, path.join(work, name)])));
  const add = (filename, needed, imports = [], exports = []) => {
    fs.mkdirSync(path.dirname(path.join(work, filename)), { recursive: true }); fs.writeFileSync(path.join(work, filename), 'metadata-only text');
    const item = { path: filename, soname: path.posix.basename(filename), abi: abi.abi, needed, runpath: [], imports, exports };
    records.set(filename, item); return item;
  };
  const base = `/system_ext/${abi.directory}/vayu-vendor-runtime`;
  add(`/system/${abi.directory}/libc.so`, [], [], [symbol('malloc', 'LIBC')]);
  add(`/system/${abi.directory}/libdl.so`, [], [], []); add(`/system/${abi.directory}/libm.so`, [], [], []);
  add(`/system/${abi.directory}/liblog.so`, ['libc.so'], [], [symbol('__android_log_write', 'LIBLOG')]);
  add(`/system/${abi.directory}/vndk-sp-29/libc++.so`, ['libc.so'], [], [symbol('__cxa_throw', 'CXXABI')]);
  add(`/system/${abi.directory}/vndk-sp-29/libutils.so`, ['libc.so'], [], [symbol('qUtils')]);
  add(`${base}/libc++.so`, ['libc.so'], [], [symbol('__cxa_throw', 'CXXABI')]);
  add(`${base}/liblog.so`, ['libc.so'], [], [symbol('__android_log_write', 'LIBLOG'), symbol('rLog', 'LIBLOG_R')]);
  add(`${base}/libutils.so`, ['libhelper.so', 'libc.so'], [symbol('helper')], [symbol('rUtils', 'LIBUTILS_R')]);
  add(`${base}/libhelper.so`, ['libc.so'], [], [symbol('helper')]);
  const imports = [symbol('rLog', 'LIBLOG_R', 'GLOBAL', 1), symbol('rUtils', 'LIBUTILS_R', 'GLOBAL', 2),
    symbol('malloc', 'LIBC', 'GLOBAL', 3), symbol('optional_missing', null, 'WEAK', 4)];
  imports[0].versionProvider = 'liblog.so'; imports[1].versionProvider = 'libutils.so'; imports[2].versionProvider = 'libc.so';
  const root = add(`/vendor/${abi.directory}/hw/android.hardware.graphics.mapper@3.0-impl-qti.so`, ['libutils.so', 'libc++.so', 'liblog.so', 'libc.so'], imports,
    [symbol('HIDL_FETCH_IMapper')]);
  root.versionNeeds = [{ name: 'LIBLOG_R', provider: 'liblog.so', flags: 0 }, { name: 'LIBUTILS_R', provider: 'libutils.so', flags: 0 }, { name: 'LIBC', provider: 'libc.so', flags: 0 }];
  for (const item of records.values()) item.versionDefinitions = item.exports.filter(item => item.version).map(item => ({ name: item.version }));
  return { work, tree, records, root, abi, add, inspect: name => records.get(name) ?? null, resolveFile: name => tree.file(name)?.logical ?? null };
}

test('history is exact bytes and preserves conditional success separately from all direct routing gaps', { skip: !process.env.FRAMEWORK_SPHAL_HISTORY }, () => {
  const bytes = fs.readFileSync(process.env.FRAMEWORK_SPHAL_HISTORY), report = authenticateHistory(bytes);
  assert.equal(report.run, '48097663136');
  assert.equal(report.scenarios.reduce((n, item) => n + item.runtimeResults.length, 0), 28);
  assert.equal(report.scenarios.flatMap(item => item.findings.filter(f => f.kind === 'framework-direct-routing-gaps')).length, 8);
  assert.throws(() => authenticateHistory(Buffer.concat([bytes, Buffer.from(' ')])), /history bytes/);
  assert.equal(report.actualCandidateSkuKnown, false);
});

test('file property replay retains EGL and Vulkan provenance consumed by both ABI root collectors without runtime claims', () => {
  const sources = {
    '/system/etc/prop.default': 'ro.hardware.egl=old\nro.hardware.vulkan=old\n',
    '/vendor/build.prop': 'ro.hardware.egl=adreno\nro.hardware.vulkan=adreno\nro.hardware.egl.extra=ignored\npersist.vendor.secret=ignored\n',
  };
  const replay = qPropertyProvenance(filename => Object.hasOwn(sources, filename)
    ? { text: sources[filename], resolved: filename, source: 'unit-fixture' } : null, { vendorAndroidVersion: 30 });
  assert.equal(replay.effective['ro.hardware.egl'], 'adreno');
  assert.equal(replay.effective['ro.hardware.vulkan'], 'adreno');
  assert.equal(replay.origins['ro.hardware.egl'].path, '/vendor/build.prop');
  assert.equal(replay.origins['ro.hardware.egl'].replaces.value, 'old');
  assert.equal(Object.hasOwn(replay.effective, 'ro.hardware.egl.extra'), false);
  assert.equal(Object.hasOwn(replay.effective, 'persist.vendor.secret'), false);
  for (const abi of ABIS) {
    const implementationFiles = [`/vendor/${abi.directory}/egl/libEGL_adreno.so`, `/vendor/${abi.directory}/hw/vulkan.adreno.so`];
    const result = rootObligations({ declarations: [], properties: replay.effective, abi, implementationFiles,
      inspect: () => ({ abi: abi.abi, exports: [] }) });
    assert.deepEqual(result.roots.map(root => root.path), implementationFiles);
    assert.equal(result.unresolved.some(row => row.kind === 'loader-property-unresolved'), false);
    assert.ok(result.roots.every(root => root.callerSelectionProven === false && root.requiredAtRuntimeProven === false));
    assert.equal(result.allCandidateRootsProvenRequired, false);
  }
  assert.equal(replay.runtimePropertyStateObserved, false);
  assert.equal(replay.initExecuted, false);
});

test('runner guard rejects local, self-hosted, wrong repository, uid and noncanonical workspace before writes', () => {
  const env = { GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_OS: 'Linux',
    GITHUB_RUN_ID: '48100000000', GITHUB_SHA: 'a'.repeat(40), GITHUB_WORKSPACE: project, RUNNER_TEMP: '/runner-temp' };
  assert.equal(requireSphalRunner(env, 'linux', 'x64', 0, name => name), true);
  for (const [changed, platform, arch, uid] of [[env, 'android', 'arm64', 0], [env, 'linux', 'x64', 1000],
    [{ ...env, RUNNER_ENVIRONMENT: 'self-hosted' }, 'linux', 'x64', 0], [{ ...env, GITHUB_REPOSITORY: 'other/repo' }, 'linux', 'x64', 0],
    [{ ...env, GITHUB_WORKSPACE: `${project}/..` }, 'linux', 'x64', 0]]) assert.throws(() => requireSphalRunner(changed, platform, arch, uid, name => name));
  assert.throws(() => requireSphalRunner(env, 'linux', 'x64', 0, () => '/different'), /Canonical/);
  const child = spawnSync(process.execPath, ['scripts/framework-sphal-routing-runner.mjs'], { encoding: 'utf8' });
  assert.equal(child.status, 1); assert.match(child.stderr, /requires a root GitHub-hosted/);
  assert.equal(fs.existsSync(path.join(project, 'framework-sphal-routing-reports')), false);
});

test('binary ELF parser function bodies are pinned independently of another owners unrelated reporting changes', () => {
  assert.equal(validateParserFunctions(), true);
  assert.throws(() => validateParserFunctions({ parseElf() {} }), /parser function differs/);
  const metadata = stableMetadata({ dev: 1, ino: 2, mode: 3, uid: 4, gid: 5, nlink: 1, size: 10, mtimeNs: 6n, ctimeNs: 7n, birthtimeNs: 8n, atimeNs: 9n });
  assert.equal(metadata.mtimeNs, '6'); assert.equal(Object.hasOwn(metadata, 'atimeNs'), false);
  for (const [member, expected] of Object.entries(PINS.fixtureSources)) assert.equal(digest(fs.readFileSync(path.join(project, member))), expected);
});

// Small binary tables exercise the production ELF parser, including the
// reserved GLOBAL versym 1 versus base VERDEF 1 distinction on both ABIs.
function binaryTables(wide) {
  const b = Buffer.alloc(2048), width = wide ? 8 : 4, shsize = wide ? 64 : 40, shoff = 1024;
  const word = (at, n) => wide ? b.writeBigUInt64LE(BigInt(n), at) : b.writeUInt32LE(n, at);
  b.write('\x7fELF', 0, 'latin1'); b[4] = wide ? 2 : 1; b[5] = b[6] = 1;
  b.writeUInt16LE(3, 16); b.writeUInt16LE(wide ? 183 : 40, 18); b.writeUInt32LE(1, 20);
  b.writeUInt16LE(wide ? 64 : 52, wide ? 52 : 40); b.writeUInt16LE(shsize, wide ? 58 : 46);
  b.writeUInt16LE(7, wide ? 60 : 48); word(wide ? 40 : 32, shoff);
  const strings = '\0libtest.so\0libc.so\0global_unversioned\0optional_versioned\0LIBC_R\0';
  b.write(strings, 128); const str = name => strings.indexOf(`${name}\0`);
  const syms = 256, symsize = wide ? 24 : 16;
  for (const [index, name, binding] of [[1, 'global_unversioned', 1], [2, 'optional_versioned', 2]]) {
    const at = syms + index * symsize; b.writeUInt32LE(str(name), at); b[at + (wide ? 4 : 12)] = (binding << 4) | 2;
  }
  [0, 1, 10].forEach((value, i) => b.writeUInt16LE(value, 384 + i * 2));
  b.writeUInt16LE(1, 416); b.writeUInt16LE(1, 418); b.writeUInt32LE(str('libc.so'), 420); b.writeUInt32LE(16, 424);
  b.writeUInt16LE(2, 436); b.writeUInt16LE(10, 438); b.writeUInt32LE(str('LIBC_R'), 440);
  b.writeUInt16LE(1, 480); b.writeUInt16LE(1, 482); b.writeUInt16LE(1, 484); b.writeUInt16LE(1, 486);
  b.writeUInt32LE(20, 492); b.writeUInt32LE(str('libtest.so'), 500);
  for (const [index, tag, value] of [[0, 1, str('libc.so')], [1, 14, str('libtest.so')]]) {
    word(544 + index * width * 2, tag); word(544 + index * width * 2 + width, value);
  }
  const section = (i, type, offset, size, link, info, entsize) => {
    const at = shoff + i * shsize;
    b.writeUInt32LE(type, at + 4); word(at + (wide ? 24 : 16), offset); word(at + (wide ? 32 : 20), size);
    b.writeUInt32LE(link, at + (wide ? 40 : 24)); b.writeUInt32LE(info, at + (wide ? 44 : 28)); word(at + (wide ? 56 : 36), entsize);
  };
  section(1, 3, 128, strings.length, 0, 0, 0); section(2, 11, syms, symsize * 3, 1, 1, symsize);
  section(3, 0x6fffffff, 384, 6, 2, 0, 2); section(4, 0x6ffffffe, 416, 32, 1, 1, 0);
  section(5, 0x6ffffffd, 480, 28, 1, 1, 0); section(6, 6, 544, width * 2 * 3, 1, 0, width * 2);
  return b.subarray(0, shoff + shsize * 7);
}
for (const wide of [false, true]) test(`binary ARM${wide ? '64' : '32'} table parser retains strong, weak, version-provider and reserved-global evidence`, () => {
  const bytes = binaryTables(wide), elf = parseElf(bytes);
  assert.equal(elf.abi, wide ? ABIS[1].abi : ABIS[0].abi); assert.deepEqual(elf.needed, ['libc.so']);
  assert.equal(elf.imports.length, 2); assert.equal(elf.imports[0].versionIndex, 1); assert.equal(elf.imports[0].version, null);
  assert.equal(elf.imports[0].binding, 'GLOBAL'); assert.equal(elf.imports[1].binding, 'WEAK');
  assert.equal(elf.imports[1].versionProvider, 'libc.so'); assert.equal(elf.imports[1].version, 'LIBC_R');
  assert.equal(elf.versionNeeds[0].flags, 2);
  const malformed = Buffer.from(bytes); malformed.writeUInt16LE(0, 438);
  assert.throws(() => parseElf(malformed), /reserved/);
  assert.throws(() => parseElf(bytes.subarray(0, 50)), /header|bounds/);
});

test('bounded XML parsing distinguishes passthrough ABI and binder/AIDL declarations without claiming manifest selection', () => {
  const text = `<manifest version="2.0" type="device"><hal format="hidl"><name>android.hardware.graphics.mapper</name><transport arch="32+64">passthrough</transport><version>3.0</version><interface><name>IMapper</name><instance>default</instance></interface><fqname>@3.0::IMapper/default</fqname></hal><hal format="aidl"><name>android.hardware.light</name><version>1</version><fqname>ILights/default</fqname></hal></manifest>`;
  const result = manifestDeclarations(text, '/vendor/etc/vintf/manifest.xml');
  assert.equal(result.length, 2); assert.equal(result[0].obligations.length, 1); assert.equal(result[0].arch, '32+64');
  assert.equal(result[0].actualFrameworkCallerProven, false); assert.equal(result[1].format, 'aidl');
  for (const invalid of ['<a><b></a>', '<!DOCTYPE a><a/>', '<a>&name;</a>', '<a same="1" same="2"/>', '<a/><b/>', '<a attr=bad/>']) assert.throws(() => xmlTree(invalid));
  assert.throws(() => manifestDeclarations('<manifest><hal><name>a.b</name><transport>passthrough</transport></hal></manifest>', 'bad'), /architecture/);
});

test('public-library membership and architecture qualifiers are recorded without becoming required HAL roots', () => {
  const entries = publicLibraries('libOpenCL.so\nlibfoo.so 64 nopreload # x\n', '/vendor/etc/public.libraries.txt');
  assert.equal(entries[1].arch, '64'); assert.equal(entries[1].nopreload, true);
  assert.ok(entries.every(item => item.membershipOnly && !item.actualHalRootProven));
  for (const text of ['../evil.so', '/vendor/libevil.so', 'foo.so 32 64', 'foo.so unknown']) assert.throws(() => publicLibraries(text, 'fixture'));
});

for (const abi of ABIS) test(`observed ${abi.directory} declaration/factory/property roots remain candidates and do not hide unknown callers`, () => {
  const f = fixture(abi);
  try {
    const declarations = manifestDeclarations('<manifest><hal format="hidl"><name>android.hardware.graphics.mapper</name><transport arch="32+64">passthrough</transport><fqname>@3.0::IMapper/default</fqname></hal></manifest>', 'fixture');
    const result = rootObligations({ declarations, properties: { 'ro.hardware.egl': 'adreno', 'ro.hardware.vulkan': 'adreno' }, abi,
      implementationFiles: [f.root.path], inspect: f.inspect });
    assert.equal(result.roots.length, 1); assert.equal(result.roots[0].observations[0].factoryExportObserved, true);
    assert.equal(result.roots[0].requiredAtRuntimeProven, false); assert.deepEqual(result.observedRequiredHalRoots, []);
    assert.ok(result.unresolved.some(item => item.kind === 'actual-caller-and-instance-selection-unproved'));
    const v4 = rootObligations({ declarations: [{ ...declarations[0], obligations: [{ version: '4.0', interface: 'IMapper', instance: 'default' }] }],
      properties: {}, abi, implementationFiles: [f.root.path], inspect: f.inspect });
    assert.ok(v4.unresolved.some(item => item.kind === 'q-mapper-2-or-3-declaration-not-observed'));
    assert.ok(v4.unresolved.some(item => item.kind === 'manifest-implementation-not-found'));
  } finally { fs.rmSync(f.work, { recursive: true, force: true }); }
});

test('explicit candidate prevents preloaded default reuse of private names and preserves other namespaces', () => {
  const candidate = configCandidate(original, ['libc++.so', 'liblog.so'], ['libc.so', 'libdl.so']);
  const before = parseLdConfig(original), after = parseLdConfig(candidate.text);
  assert.deepEqual(after.sections.vendor, before.sections.vendor);
  for (const key of Object.keys(before.sections.system).filter(key => !['additional.namespaces', 'namespace.sphal.links', 'namespace.sphal.link.default.shared_libs'].includes(key))) assert.equal(after.sections.system[key], before.sections.system[key]);
  assert.equal(after.sections.system['namespace.vayu_sphal30.search.paths'], '/system_ext/${LIB}/vayu-vendor-runtime');
  assert.equal(after.sections.system['namespace.vayu_sphal30.whitelisted'], 'libc++.so:liblog.so');
  assert.equal(after.sections.system['namespace.sphal.links'], 'vayu_sphal30,rs,default,vndk');
  assert.deepEqual(candidate.removedSphalDefaultNames, ['liblog.so']);
  assert.equal(after.sections.system['namespace.sphal.link.default.shared_libs'], 'libc.so:libdl.so:libm.so');
  assert.equal(after.sections.system['namespace.vndk.link.default.shared_libs'], before.sections.system['namespace.vndk.link.default.shared_libs']);
  assert.equal(candidate.appliedToStagedFixture, false); assert.equal(candidate.appliedToImage, false);
  assert.doesNotMatch(candidate.text, /allow_all_shared_libs/);
  for (const [names, external] of [[[], []], [['libc.so'], []], [['liblog.so'], ['liblog.so']], [['liblog.so'], ['libvendor-private.so']], [['bad/path.so'], []]]) assert.throws(() => configCandidate(original, names, external));
});

for (const abi of ABIS) test(`production per-root ${abi.directory} analysis records version/provider improvements while retaining weak and actual-binding obligations`, () => {
  const f = fixture(abi);
  try {
    const result = analyzeRoots({ text: original, roots: [{ path: f.root.path }], abi, properties: { 'ro.vndk.version': '30' }, ...f });
    assert.equal(result.results.length, 1);
    assert.deepEqual(result.candidate.privateNames, ['libc++.so', 'libhelper.so', 'liblog.so', 'libutils.so']);
    const root = result.results[0];
    assert.equal(root.summary.before.strongMissing, 2); assert.equal(root.summary.candidate.strongMissing, 0);
    assert.equal(root.summary.candidate.weakMissing, 1); assert.equal(root.summary.privateNameOrVersionGapResolutions, 2);
    assert.ok(root.privateJustifications.some(item => item.name === 'rLog' && item.version === 'LIBLOG_R' && item.privateRequiredByObservedNameOrVersionGap));
    assert.equal(result.candidateCompatible, false); assert.equal(result.actualHalCallersResolved, false);
    assert.ok(root.after.edges.some(item => item.needed === 'libhelper.so' && item.to.includes('/system_ext/')));
  } finally { fs.rmSync(f.work, { recursive: true, force: true }); }
});

test('one roots providers cannot satisfy another roots missing symbols or wrong provider/version/ABI', () => {
  const f = fixture();
  try {
    const model = compileLdSection(parseLdConfig(original), 'system', 'lib', '30');
    const closure = { nodes: [{ ...f.root, namespace: 'sphal', imports: [symbol('elsewhere', 'R')] }], edges: [], missing: [] };
    assert.equal(symbolObligations(closure, model).strongMissing, 1);
    closure.nodes.push({ path: '/foreign/lib.so', soname: 'foreign.so', namespace: 'runtime', abi: f.abi.abi, exports: [symbol('elsewhere', 'R')] });
    assert.equal(symbolObligations(closure, model).strongMissing, 1);
    closure.nodes[1].namespace = 'sphal'; closure.nodes[1].abi = ABIS[1].abi;
    assert.equal(symbolObligations(closure, model).strongMissing, 1);
    closure.nodes[1].abi = f.abi.abi; closure.nodes[0].imports[0].versionProvider = 'other.so';
    assert.equal(symbolObligations(closure, model).strongMissing, 1);
    closure.nodes[0].imports[0].versionProvider = 'foreign.so'; closure.nodes[1].exports[0].version = 'Q';
    assert.equal(symbolObligations(closure, model).strongMissing, 1);
    const denied = rootClosure(model, '/system_ext/lib/vayu-vendor-runtime/libc++.so', f.abi.abi, f.inspect, f.resolveFile);
    assert.equal(denied.missing[0].reason, 'root-not-accessible');
    fs.symlinkSync('/system_ext/lib/vayu-vendor-runtime/libc++.so', path.join(f.work, 'vendor/lib/hw/redirect.so'));
    const redirected = rootClosure(model, '/vendor/lib/hw/redirect.so', f.abi.abi, f.inspect, f.resolveFile);
    assert.equal(redirected.missing[0].canonical, '/system_ext/lib/vayu-vendor-runtime/libc++.so');
    assert.equal(redirected.missing[0].reason, 'root-not-accessible');
  } finally { fs.rmSync(f.work, { recursive: true, force: true }); }
});

test('version-provider rows without symbol references still retain strong and weak missing-definition obligations', () => {
  const model = compileLdSection(parseLdConfig(original), 'system', 'lib', '30');
  const consumer = { path: '/vendor/lib/hw/root.so', soname: 'root.so', namespace: 'sphal', abi: ABIS[0].abi,
    imports: [], needed: ['libc.so'], versionNeeds: [{ name: 'LIBC_PRESENT', provider: 'libc.so', flags: 0 },
      { name: 'LIBC_MISSING_STRONG', provider: 'libc.so', flags: 0 }, { name: 'LIBC_MISSING_WEAK', provider: 'libc.so', flags: 2 }] };
  const provider = { path: '/system/lib/libc.so', soname: 'libc.so', namespace: 'default', abi: ABIS[0].abi,
    exports: [], imports: [], needed: [], versionDefinitions: [{ name: 'LIBC_PRESENT' }] };
  const result = symbolObligations({ nodes: [consumer, provider], missing: [], edges: [{ from: consumer.path, namespace: 'sphal', needed: 'libc.so', to: provider.path, providerNamespace: 'default' }] }, model);
  assert.equal(result.requests.length, 0); assert.equal(result.versionNeeds.length, 3);
  assert.equal(result.strongMissingVersions, 1); assert.equal(result.weakMissingVersions, 1);
  assert.equal(result.versionNeeds[0].selectedProvider, '/system/lib/libc.so');
});

test('pinned small Q loader sources retain the exact reviewed anchors', { skip: !process.env.FRAMEWORK_SPHAL_SOURCE }, () => {
  for (const source of PINS.sources) {
    const bytes = fs.readFileSync(path.join(process.env.FRAMEWORK_SPHAL_SOURCE, `${source.id}.txt`));
    assert.equal(digest(bytes), source.sha256, source.id);
    for (const anchor of source.anchors) assert.ok(bytes.toString().includes(anchor), `${source.id}: ${anchor}`);
  }
});

test('GNU cross-check includes undefined weak version rows and never erases a strong/version mismatch', () => {
  const elf = { soname: 'libone.so', needed: [], exports: [], imports: [{ ...symbol('weak_one', 'LIBC', 'WEAK', 3) }] };
  const text = ' 0x000000000000000e (SONAME) Library soname: [libone.so]\n     3: 00000000 0 FUNC WEAK DEFAULT UND weak_one@LIBC (2)\n';
  assert.equal(checkIndependentElf(elf, text), true);
  assert.throws(() => checkIndependentElf(elf, text.replace('@LIBC', '@LIBC_R')), /weak import/);
  assert.throws(() => checkIndependentElf({ ...elf, imports: [{ ...elf.imports[0], binding: 'GLOBAL' }] }, text), /disagree/);
  assert.throws(() => checkIndependentElf(elf, text.replace('0 FUNC WEAK', '16 OBJECT WEAK')), /kind\/binding/);
});

test('isolated fixture command fixes private proc, uid, network and PID namespace and has no host devices or LD overrides', () => {
  const host = { tools: Object.fromEntries(['unshare', 'chroot'].map(name => [name, { status: 'verified', realPath: `/usr/bin/${name}` }])) };
  const command = isolatedCommand('/private/root', ABIS[0], host, ['synthetic']);
  for (const flag of ['--net', '--pid', '--fork', '--kill-child', '--propagation', 'private', '--userspec=65534:65534', '--mount-proc=/private/root/proc']) assert.ok(command.args.includes(flag));
  assert.doesNotMatch(command.args.join(' '), /LD_LIBRARY_PATH|LD_CONFIG_FILE|\/dev\//);
  assert.equal(command.env.LANG, 'C');
});

test('runtime success requires all donor/private identities and negative controls reject only explicit bounded failures', () => {
  const expected = { 'framework-cxx': '/system/lib/libc++.so', 'framework-log': '/system/lib/liblog.so',
    'sphal-cxx': '/system_ext/lib/vndk/libc++.so', 'sphal-log': '/system_ext/lib/vndk/liblog.so', bionic: '/apex/libc.so' };
  const stdout = Object.entries(expected).map(([label, value]) => `SPHAL_ROUTING_IDENTITY ${label} ${value}`).join('\n')
    + '\nSPHAL_ROUTING_DENIAL framework-private\nSPHAL_ROUTING_PASS synthetic-root-only\n';
  const run = { status: 0, signal: null, stdout, stderr: 'openat(AT_FDCWD,"/system/etc/ld.config.30.txt",O_RDONLY) = 3\n' };
  assert.equal(fixtureEvidence(run, expected).passed, true);
  for (const label of Object.keys(expected)) assert.equal(fixtureEvidence({ ...run, stdout: stdout.replace(expected[label], '/wrong') }, expected).passed, false);
  assert.equal(fixtureEvidence({ ...run, stderr: run.stderr.replace('= 3', '= -1') }, expected).passed, false);
  assert.equal(negativeFixturePassed({ status: 12, stdout: 'SPHAL_ROUTING_FAIL synthetic-open' }), false);
  for (const invalid of [{ status: 1, stdout: 'SPHAL_ROUTING_FAIL args' }, { status: 12, stdout: '' }, { status: null, signal: 'SIGSEGV', stdout: 'SPHAL_ROUTING_FAIL load' }]) assert.equal(negativeFixturePassed(invalid), false);
});

test('finalization preserves blocked compatibility and retries summary write-then-throw without stale success', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'sphal-final-'));
  try {
    const report = { candidateCompatible: true, readyToPackage: true, scenarios: [], collectionPrerequisites: { inputs: true, filesystems: true, cleanup: true, providers: true, fixtures: true } }, outputs = { reportPath: path.join(work, 'report.json'), summaryPath: path.join(work, 'summary.md') };
    let first = true;
    const output = new OwnedOutputRoot(work, { hooks: { afterWrite: ({ name }) => {
      if (name === 'summary.md' && first) { first = false; throw new Error('write-then-throw'); }
    } } });
    const failures = persistReports(report, [], { ...outputs, output, diagnostic() {} }); output.close();
    assert.ok(failures.length >= 1);
    const saved = JSON.parse(fs.readFileSync(outputs.reportPath));
    assert.equal(saved.status, 'blocked-audit-incomplete'); assert.equal(saved.auditCompleted, false);
    for (const [gate, value] of Object.entries(GATES)) assert.equal(saved[gate], value);
    assert.match(fs.readFileSync(outputs.summaryPath, 'utf8'), /Blocked: Final summary attempt/);
    assert.match(fs.readFileSync(outputs.summaryPath, 'utf8'), /258\/293.*293\/293/);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('report write-then-throw retries both outputs as blocked and exhaustion discards unconfirmed outputs', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'sphal-final-pair-'));
  try {
    const paths = { reportPath: path.join(work, 'report.json'), summaryPath: path.join(work, 'summary.md') };
    const report = {}, first = { value: true };
    const output = new OwnedOutputRoot(work, { hooks: { afterCommit: ({ name }) => {
      if (name === 'report.json' && first.value) { first.value = false; throw new Error('report-write-then-throw'); }
    } } });
    const failures = persistReports(report, [], { ...paths, output, diagnostic() {} });
    assert.ok(failures.length >= 1); assert.equal(JSON.parse(fs.readFileSync(paths.reportPath)).auditCompleted, false);
    assert.match(fs.readFileSync(paths.summaryPath, 'utf8'), /Blocked: Final report attempt/);
    output.hooks.afterCommit = () => { throw new Error('all storage unavailable'); };
    const exhausted = persistReports(report, [], { ...paths, output, diagnostic() {} }); output.close();
    assert.ok(exhausted.length >= 2); assert.equal(fs.existsSync(paths.reportPath), false); assert.equal(fs.existsSync(paths.summaryPath), false);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('oversized small report fails closed without leaving a downloadable full inventory', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'sphal-large-report-'));
  try {
    const paths = { reportPath: path.join(work, 'report.json'), summaryPath: path.join(work, 'summary.md') };
    const result = persistReports({ oversized: 'x'.repeat(2 * 1024 * 1024) }, [], { ...paths, diagnostic() {} });
    assert.ok(result.length >= 2); assert.match(result[0].message, /bounded bytes/);
    assert.equal(fs.existsSync(paths.reportPath), false); assert.equal(fs.existsSync(paths.summaryPath), false);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('new workflow authenticates exact historical artifacts, uses only existing images and always uploads small and full evidence separately', () => {
  const workflow = fs.readFileSync(path.join(project, '.github/workflows/framework-sphal-routing.yml'), 'utf8');
  assert.ok(workflow.indexOf('Guard exact hosted runner') < workflow.indexOf('sudo apt-get install'));
  assert.ok(workflow.indexOf('--host-prerequisites-only') < workflow.indexOf('actions/download-artifact@v4'));
  for (const value of [PINS.history.run, PINS.history.commit, '48045738217', 'vayu-a10-partition-components-not-flashable']) assert.ok(workflow.includes(value));
  assert.equal(workflow.includes('actions/cache/save'), false);
  assert.equal(workflow.includes('gh workflow run'), false);
  assert.match(workflow, /if: always\(\)[\s\S]*vayu-a10-framework-sphal-routing-reports/);
  assert.match(workflow, /if: always\(\)[\s\S]*vayu-a10-framework-sphal-routing-evidence/);
});
