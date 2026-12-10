import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { ABI_PINS, CLOSED_GATES, SOURCE_PINS, STATIC_Q_API, Q_SOURCES, Q_DEPENDENCIES, PACKAGE_CONTROLS, PUBLIC_CONTROLS, CONTROL_SUBCASES,
  assertHostedWorkspace, auditClosure, compareExports, compareIntegrity, compileFlags, evaluateBaseline, parseClientRun,
  snapshotFiles, verifyBlueprint, finishBaseline, exportDifferenceDetails, verifyModuleHashes } from '../scripts/vintf-q-platform-build.mjs';

const hosted = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
const env = { GITHUB_ACTIONS: 'true', GITHUB_RUN_ID: '1234', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_REPOSITORY_ID: '1486848241',
  RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_OS: 'Linux', GITHUB_WORKSPACE: hosted, RUNNER_TEMP: '/home/runner/work/_temp',
  GITHUB_WORKFLOW_REF: 'lyanteo/vayu-miui-a10/.github/workflows/vintf-q-platform-build.yml@refs/heads/main' };
const definition = (name, change = {}) => ({ name, binding: 'GLOBAL', visibility: 'DEFAULT', type: 'FUNC', size: 123,
  versionIndex: 1, version: null, versionHidden: false, default: true, ...change });
const elf = (name = 'libvintf.so', change = {}) => ({ symbolParser: 2, abi: ABI_PINS[1].abi, name, soname: name,
  path: `/fixture/${name}`, sha256: 'a'.repeat(64), needed: [], imports: [], exports: [definition(STATIC_Q_API)], ...change });

test('Q0 enforces hosted Linux, exact repository/workspace and canonical paths before side effects', () => {
  const check = (change = {}, platform = 'linux', arch = 'x64', root = hosted, cwd = hosted, realpath = value => value) =>
    assertHostedWorkspace({ ...env, ...change }, platform, arch, root, cwd, realpath);
  assert.doesNotThrow(() => check());
  for (const change of [{ GITHUB_ACTIONS: 'false' }, { GITHUB_RUN_ID: '0' }, { GITHUB_REPOSITORY: 'other/repo' },
    { GITHUB_REPOSITORY_ID: '2' }, { RUNNER_ENVIRONMENT: 'self-hosted' }, { RUNNER_OS: 'Windows' },
    { GITHUB_WORKSPACE: '/tmp/work' }, { RUNNER_TEMP: '/tmp' }, { GITHUB_WORKFLOW_REF: 'other.yml@refs/heads/main' }]) {
    assert.throws(() => check(change), /exact repository\/workspace/);
  }
  assert.throws(() => check({}, 'android', 'arm64'), /GitHub-hosted/);
  assert.throws(() => check({}, 'linux', 'arm64'), /GitHub-hosted/);
  assert.throws(() => check({}, 'linux', 'x64', '/tmp/work'), /workspace/);
  assert.throws(() => check({}, 'linux', 'x64', hosted, '/tmp/work'), /workspace/);
  assert.throws(() => check({}, 'linux', 'x64', hosted, hosted, () => '/symlink-target'), /canonical/);
});

test('Q0 CLI refuses a local run before creating diagnostic output directories', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-q-platform-guard-test-'));
  try {
    const run = spawnSync(process.execPath, [path.resolve('scripts/vintf-q-platform-build.mjs')], {
      cwd: root, env: { ...process.env, GITHUB_ACTIONS: 'false' }, encoding: 'utf8' });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /GitHub-hosted Linux x64/);
    assert.deepEqual(fs.readdirSync(root), []);
  } finally { fs.rmdirSync(root); }
});

test('Q0 pins all original target sources and headers and selects only Q dependencies', () => {
  const q = SOURCE_PINS.sources.find(source => source.id === 'vintf-q');
  assert.equal(q.revision, 'b97e5e203e886abdad78f6589943262a3a4aa94a');
  assert.equal(Object.keys(q.files).length, 68);
  assert.equal(Q_SOURCES.length, 22);
  assert.equal(new Set(Q_SOURCES).size, 22);
  for (const member of [...Q_SOURCES, 'VintfObjectAfterUpdate.h', 'include/vintf/VintfObject.h', 'include/vintf/HalGroup.h',
    'include/vintf/MatrixInstance.h', 'include/vintf/RuntimeInfo.h', 'include/vintf/parse_xml.h']) {
    assert.match(q.files[member], /^[0-9a-f]{64}$/);
  }
  assert.equal(q.files['RuntimeInfo-target.cpp'], 'ec48739aedcae379129c195aed0b1b0e168dd9d967fbaaa1f2ad736b8032bb2a');
  assert.deepEqual(SOURCE_PINS.semanticAdaptations, []);
  assert.deepEqual(SOURCE_PINS.sources.map(source => source.id), ['vintf-q', 'core-q', 'hidl-q', 'tinyxml2-q', 'selinux-q', 'libcxx-q']);
  for (const pin of SOURCE_PINS.sources) {
    assert.match(pin.revision, /^[0-9a-f]{40}$/);
    assert.match(pin.tree, /^[0-9a-f]{40}$/);
  }
  const flags = compileFlags({ work: '/fixture/work' }, ABI_PINS[0].target, { client: true });
  assert.ok(flags.includes('-fno-lto'));
  assert.ok(flags.includes('-nostdinc++'));
  assert.ok(flags.includes('-nostdlib++'));
  assert.ok(flags.includes('-D_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H=1'));
  assert.ok(flags.some(value => value.includes('original-q-client-headers/include')));
  assert.ok(!flags.some(value => value.includes('sources/vintf-q')));
  assert.ok(!flags.some(value => /sources\/.+-r\b|__ndk1|backport/.test(value)));
});

function blueprint() {
  return 'cc_library {\n    name: "libvintf",\n srcs: ["parse_string.cpp", "parse_xml.cpp", "CompatibilityMatrix.cpp",'
    + '"FileSystem.cpp", "HalManifest.cpp", "HalInterface.cpp", "KernelConfigTypedValue.cpp", "KernelConfigParser.cpp",'
    + '"KernelInfo.cpp", "RuntimeInfo.cpp", "ManifestHal.cpp", "ManifestInstance.cpp", "MatrixHal.cpp", "MatrixInstance.cpp",'
    + '"MatrixKernel.cpp", "PropertyFetcher.cpp", "Regex.cpp", "SystemSdk.cpp", "TransportArch.cpp", "VintfObject.cpp", "XmlFile.cpp"],'
    + 'shared_libs: ["libbase", "libhidl-gen-utils", "liblog", "libselinux", "libtinyxml2", "libz"],'
    + 'target: {host: {srcs: ["RuntimeInfo-host.cpp"]}, android: {srcs: ["RuntimeInfo-target.cpp"]}}\n}\ncc_binary {';
}

test('Q0 refuses dropping RuntimeInfo, package implementation or any actual Android.bp library source/dependency', () => {
  assert.deepEqual(verifyBlueprint(blueprint()).sharedLibraries, Q_DEPENDENCIES);
  assert.equal(verifyBlueprint(blueprint()).commonSourceCount, 21);
  for (const name of ['RuntimeInfo.cpp', 'VintfObject.cpp', 'FileSystem.cpp', 'RuntimeInfo-target.cpp', 'libselinux', 'libhidl-gen-utils']) {
    assert.throws(() => verifyBlueprint(blueprint().replace(`"${name}"`, '')), /all 21 Q library sources/);
  }
});

test('Q0 compares the complete donor export surface, including unused and weak exports and data sizes', () => {
  const donor = elf('libvintf.so', { exports: [definition(STATIC_Q_API), definition('unused'), definition('weak', { binding: 'WEAK' }),
    definition('_ZTVModel', { type: 'OBJECT', size: 40 }), definition('tls', { type: 'TLS', size: 8 })] });
  const rebuilt = elf('libvintf.so', { exports: structuredClone(donor.exports) });
  rebuilt.exports[0].size = 99999; // Different generated code size is evidence, not an ABI mismatch.
  assert.equal(compareExports(donor, rebuilt).exactExportSurface, true);
  rebuilt.exports = rebuilt.exports.filter(symbol => symbol.name !== 'unused');
  assert.deepEqual(compareExports(donor, rebuilt).missingDonorExportNames, ['unused']);
  rebuilt.exports.push(definition('unused'));
  rebuilt.exports.find(symbol => symbol.name === '_ZTVModel').size = 48;
  assert.equal(compareExports(donor, rebuilt).mismatchCounts['data-size-differs'], 1);
  assert.equal(compareExports(donor, rebuilt).donorExportsRetained, false);
  rebuilt.exports.find(symbol => symbol.name === '_ZTVModel').size = 40;
  rebuilt.exports.find(symbol => symbol.name === 'weak').binding = 'GLOBAL';
  assert.equal(compareExports(donor, rebuilt).mismatchCounts['binding-differs'], 1);
});

test('Q0 keeps version/default/hidden state, symbol kinds, visibility, ABI and additional exports distinct', () => {
  const donor = elf(), rebuilt = elf();
  for (const [change, reason] of [[{ version: 'VINTF_Q', versionIndex: 2 }, 'version-or-default-differs'],
    [{ default: false }, 'version-or-default-differs'], [{ versionHidden: true }, 'version-or-default-differs'],
    [{ type: 'OBJECT' }, 'kind-differs'], [{ visibility: 'PROTECTED' }, 'visibility-differs']]) {
    rebuilt.exports = [definition(STATIC_Q_API, change)];
    assert.equal(compareExports(donor, rebuilt).rows[0].reason, reason);
  }
  rebuilt.exports = [...donor.exports, definition('new-public-helper')];
  assert.equal(compareExports(donor, rebuilt).donorExportsRetained, true);
  assert.equal(compareExports(donor, rebuilt).additionalExportRows, 1);
  assert.equal(compareExports(donor, rebuilt).exactExportSurface, false);
  assert.throws(() => compareExports(donor, { ...rebuilt, abi: ABI_PINS[0].abi }), /ABI/);
  assert.throws(() => compareExports(donor, { ...rebuilt, soname: 'libvintf_backport_full.so' }), /SONAME/);
  assert.throws(() => compareExports(donor, { ...rebuilt, exports: [] }), /Complete/);
});

test('Q0 consumes each export row once on both ABIs, including duplicates on either side and every sized data kind', () => {
  for (const { abi } of ABI_PINS) for (const type of ['FUNC', 'OBJECT', 'TLS', 'COMMON']) {
    const one = [definition(STATIC_Q_API), definition('repeated', { type, size: 40 })];
    const two = [...structuredClone(one), { ...one[1], index: 99, size: type === 'FUNC' ? 9999 : 40 }];
    for (const side of ['donor', 'rebuilt']) {
      const donor = elf('libvintf.so', { abi, exports: structuredClone(side === 'donor' ? two : one) });
      const rebuilt = elf('libvintf.so', { abi, exports: structuredClone(side === 'rebuilt' ? two : one) });
      const before = structuredClone({ donor, rebuilt });
      const comparison = compareExports(donor, rebuilt), details = exportDifferenceDetails(comparison);
      assert.equal(comparison.comparisonMethod, 'strict-export-row-multiset');
      assert.equal(comparison.exactExportSurface, false, `${abi} ${type} ${side}`);
      assert.equal(comparison.completeDonorExportRows, donor.exports.length);
      assert.equal(comparison.rebuiltExportRows, rebuilt.exports.length);
      assert.deepEqual(comparison.rows.map(row => row.original), donor.exports);
      assert.deepEqual(comparison.rows[1].definitions, rebuilt.exports.filter(row => row.name === 'repeated'));
      assert.deepEqual({ donor, rebuilt }, before);
      assert.equal(comparison.mismatchCounts['export-row-multiplicity-differs'], side === 'donor' ? 1 : 0);
      assert.equal(comparison.additionalExportRows, side === 'rebuilt' ? 1 : 0);
      const consumed = comparison.rows.map(row => row.matchedRebuiltExportIndex).filter(index => index !== null);
      assert.equal(new Set(consumed).size, consumed.length);
      if (side === 'donor') {
        assert.equal(comparison.donorExportsRetained, false);
        assert.equal(details.missingOrMismatched[0].donorExportIndex, 2);
        assert.deepEqual(details.missingOrMismatched[0].definitions.map(row => row.size), [40]);
        assert.equal(details.missingOrMismatched[0].original.size, type === 'FUNC' ? 9999 : 40);
      } else {
        assert.equal(comparison.donorExportsRetained, true);
        assert.strictEqual(comparison.additional[0], rebuilt.exports[2]);
        assert.equal(comparison.additional[0].index, 99);
      }
      const results = passingResults();
      results.find(row => row.abi === abi).exportComparison = comparison;
      assert.equal(evaluateBaseline(results, { passed: true }).baselinePassed, false);
    }
  }
});

test('Q0 rejects balanced-count export substitutions and matches reordered equal multisets without comparing function code sizes', () => {
  for (const { abi } of ABI_PINS) for (const type of ['FUNC', 'OBJECT', 'TLS', 'COMMON']) {
    const first = definition('first', { type, size: 40 }), second = definition('second', { type, size: 40 });
    const left = [definition(STATIC_Q_API), first, { ...first }, second];
    const right = [definition(STATIC_Q_API), first, second, { ...second }];
    for (const [original, candidate] of [[left, right], [right, left]]) {
      const donor = elf('libvintf.so', { abi, exports: structuredClone(original) });
      const rebuilt = elf('libvintf.so', { abi, exports: structuredClone(candidate) });
      const comparison = compareExports(donor, rebuilt);
      assert.equal(comparison.completeDonorExportRows, comparison.rebuiltExportRows);
      assert.equal(comparison.exactExportSurface, false);
      assert.equal(comparison.mismatchCounts['export-row-multiplicity-differs'], 1);
      assert.equal(comparison.additionalExportRows, 1);
      assert.deepEqual(comparison.rows.map(row => row.original), donor.exports);
    }
    const donor = elf('libvintf.so', { abi, exports: structuredClone(left) });
    const rebuilt = elf('libvintf.so', { abi, exports: structuredClone(left).reverse() });
    if (type === 'FUNC') for (const row of rebuilt.exports) row.size += 777;
    const comparison = compareExports(donor, rebuilt);
    assert.equal(comparison.exactExportSurface, true);
    assert.equal(comparison.additionalExportRows, 0);
    assert.deepEqual([...comparison.rows.map(row => row.matchedRebuiltExportIndex)].sort(), [0, 1, 2, 3]);
  }
});

test('Q0 multiplicity identity retains version, binding, visibility, kind and applicable sizes on both ABIs', () => {
  const variants = [[{ version: 'Q_TAG', versionIndex: 2 }, 'version-or-default-differs'],
    [{ default: false }, 'version-or-default-differs'], [{ versionHidden: true }, 'version-or-default-differs'],
    [{ versionIndex: 0 }, 'version-or-default-differs'], [{ binding: 'WEAK' }, 'binding-differs'],
    [{ visibility: 'PROTECTED' }, 'visibility-differs'], [{ type: 'TLS' }, 'kind-differs'], [{ size: 41 }, 'data-size-differs']];
  for (const { abi } of ABI_PINS) for (const [change, reason] of variants) {
    const original = definition('sized', { type: 'OBJECT', size: 40 });
    const donor = elf('libvintf.so', { abi, exports: [definition(STATIC_Q_API), original, { ...original }] });
    const rebuilt = elf('libvintf.so', { abi, exports: [definition(STATIC_Q_API), { ...original, ...change }, { ...original, ...change }] });
    const comparison = compareExports(donor, rebuilt), details = exportDifferenceDetails(comparison);
    assert.equal(comparison.exactExportSurface, false);
    assert.equal(comparison.mismatchCounts[reason], 2);
    assert.equal(comparison.additionalExportRows, 2);
    assert.equal(details.missingOrMismatched.length, 2);
    assert.deepEqual(details.missingOrMismatched[0].definitions, details.missingOrMismatched[1].definitions);
    assert.equal(details.missingOrMismatched[0].definitions.length, 2);
  }
  for (const { abi } of ABI_PINS) {
    const donor = elf('libvintf.so', { abi }), rebuilt = elf('libvintf.so', { abi, exports: [definition(STATIC_Q_API), definition(STATIC_Q_API)] });
    assert.equal(compareExports(donor, rebuilt).exactExportSurface, false);
    assert.equal(compareExports(rebuilt, donor).mismatchCounts['export-row-multiplicity-differs'], 1);
    for (const type of ['TLS', 'COMMON']) {
      const original = definition('sized', { type, size: 40 });
      const a = elf('libvintf.so', { abi, exports: [definition(STATIC_Q_API), original, { ...original }] });
      const b = elf('libvintf.so', { abi, exports: [definition(STATIC_Q_API), { ...original, size: 48 }, { ...original, size: 48 }] });
      const comparison = compareExports(a, b);
      assert.equal(comparison.exactExportSurface, false);
      assert.equal(comparison.mismatchCounts['data-size-differs'], 2);
      assert.equal(comparison.additionalExportRows, 2);
    }
  }
});

test('Q0 dependency checks require actual transitive providers and exact versions without unrelated sibling credit', () => {
  const request = { name: 'needed_symbol', version: 'LIBC_Q', type: 'FUNC', binding: 'GLOBAL', versionProvider: 'libb.so' };
  const root = elf('client', { needed: ['liba.so', 'libb.so'], imports: [] });
  const a = elf('liba.so', { needed: [], imports: [request] });
  const b = elf('libb.so', { exports: [definition(request.name, { version: request.version, versionIndex: 2 })] });
  assert.equal(auditClosure(root, [a, b]).passed, false); // b is not reachable from requester a.
  a.needed = ['libb.so'];
  assert.equal(auditClosure(root, [a, b]).passed, true);
  b.exports[0].type = 'IFUNC'; // A real IFUNC provider resolves a function request.
  assert.equal(auditClosure(root, [a, b]).passed, true);
  b.exports[0].type = 'OBJECT';
  assert.equal(auditClosure(root, [a, b]).passed, false);
  b.exports[0].type = 'FUNC';
  b.exports[0].version = null;
  assert.equal(auditClosure(root, [a, b]).strongSymbolGaps.length, 1);
  b.exports[0].version = 'LIBC_Q';
  b.exports[0].versionIndex = 0;
  assert.equal(auditClosure(root, [a, b]).passed, false);
  assert.throws(() => auditClosure(root, [a, { ...b, abi: ABI_PINS[0].abi }]), /mixes ELF ABIs/);
  assert.throws(() => auditClosure(root, [a, b, b]), /Ambiguous/);
});

test('Q0 closure reports absent DT_NEEDED and unresolved weak imports honestly', () => {
  const root = elf('client', { needed: ['absent.so'], imports: [{ name: 'weak_optional', version: null, type: 'NOTYPE', binding: 'WEAK', versionProvider: null }] });
  const result = auditClosure(root, []);
  assert.equal(result.passed, false);
  assert.equal(result.missingDependencies.length, 1);
  assert.equal(result.unresolvedWeakImports.length, 1);
  assert.equal(result.namespaceValidated, false);
  root.needed = [];
  assert.equal(auditClosure(root, []).passed, true);
});

function clientRun(names = PUBLIC_CONTROLS) {
  const status = name => name.startsWith('duplicate-') || name === 'prefilled-error' ? -17
    : ['malformed-first', 'malformed-later', 'wrong-schema', 'wrong-type'].includes(name) ? -22
      : ['missing-files', 'runtime-fetch-failure'].includes(name) ? -19
        : ['incompatible-device-hal', 'incompatible-framework-hal', 'bad-avb', 'bad-kernel', 'bad-policy'].includes(name) ? 1 : 0;
  const observation = { schema: 2, headers: 'original-aosp-q', controls: names.map(name => ({ name, passed: true, status: status(name),
    error: '', reads: [], properties: [], runtimeFlags: [], runtimeFactories: 0,
    subcases: (CONTROL_SUBCASES[name] ?? []).map(subcase => ({ name: subcase, passed: true, detail: '' })) })) };
  return { status: 0, signal: null, stdout: `VINTF_Q_PLATFORM_BUILD_CONTROLS=${JSON.stringify(observation)}\n`, stderr: '' };
}

test('Q0 requires independent Q client completion, every expected case, actual statuses and nonduplicated markers', () => {
  assert.equal(parseClientRun(clientRun(), PUBLIC_CONTROLS).passed, true);
  assert.equal(parseClientRun(clientRun()).passed, false); // Public smoke alone cannot cover injection semantics.
  for (const change of [{ status: 1 }, { signal: 'SIGSEGV' }, { error: new Error('timeout') }, { stdout: '' },
    { stdout: clientRun().stdout.repeat(2) }, { stdout: clientRun().stdout.replace('"status":-17', '"status":0') },
    { stdout: clientRun().stdout.replace('"passed":true', '"passed":false') },
    { stdout: clientRun().stdout.replace('"headers":"original-aosp-q"', '"headers":"r"') }]) {
    assert.equal(parseClientRun({ ...clientRun(), ...change }, PUBLIC_CONTROLS).passed, false);
  }
  assert.equal(PACKAGE_CONTROLS.length, 33);
});

test('Q0 detailed native controls cannot hide a failed, missing or duplicate role/model subcase under a passing composite', () => {
  const run = clientRun(PACKAGE_CONTROLS);
  assert.equal(parseClientRun(run).passed, true);
  const observation = JSON.parse(run.stdout.split('=')[1]);
  const mutated = change => {
    const copy = structuredClone(observation); change(copy);
    return parseClientRun({ ...run, stdout: `VINTF_Q_PLATFORM_BUILD_CONTROLS=${JSON.stringify(copy)}\n` });
  };
  assert.equal(mutated(o => { o.schema = 1; }).passed, false); // Historical opaque result is not new evidence.
  assert.equal(mutated(o => { o.controls.find(c => c.name === 'models-converters-halgroup').subcases[0].passed = false; }).passed, false);
  assert.equal(mutated(o => { o.controls.find(c => c.name === 'models-converters-halgroup').subcases.pop(); }).passed, false);
  assert.equal(mutated(o => { const c = o.controls.find(c => c.name === 'replace-framework-manifest'); c.subcases[1] = c.subcases[0]; }).passed, false);
  assert.equal(mutated(o => { o.controls.find(c => c.name === 'replace-framework-manifest').status = 1; }).passed, false);
  const failed = mutated(o => { o.controls.find(c => c.name === 'replace-framework-manifest').subcases[3].passed = false; });
  assert.equal(failed.passed, false);
  assert.equal(failed.observation.controls.find(c => c.name === 'replace-framework-manifest').subcases[3].passed, false);
  assert.equal(CONTROL_SUBCASES['models-converters-halgroup'].length, 21);
});

test('Q0 native parser/module inputs require explicitly reviewed hashes rather than concurrent draft bytes', () => {
  const records = Object.entries(SOURCE_PINS.localModulePins.files).map(([member, sha256]) => ({ member, sha256, error: null }));
  assert.equal(verifyModuleHashes(records).verified, true);
  assert.equal(SOURCE_PINS.localModulePins.files['scripts/vintf-consumer-closure.mjs'],
    'ae5aa63877f0b0ec34d42e8ccf3bc602befc543fca6ec80be0ab3d9b9e90ca0e');
  assert.equal(SOURCE_PINS.localModulePins.selectionCandidate.replacesConsumerSha256, '305f253dc366f50777c42a614eb720c645c89011ddb3e3d8ca8abae87e763d3d');
  const changed = structuredClone(records); changed[0].sha256 = '0'.repeat(64);
  assert.throws(() => verifyModuleHashes(changed), /explicit hash review required/);
  assert.throws(() => verifyModuleHashes(records.slice(1)), /explicit hash review required/);
});

test('Q0 export provenance keeps all missing weak/runtime names and additional data rows blocking', () => {
  const donor = elf('libvintf.so', { exports: [definition(STATIC_Q_API), definition('weak-template', { binding: 'WEAK' }),
    definition('__aeabi_memcpy')] });
  const rebuilt = elf('libvintf.so', { exports: [definition(STATIC_Q_API), definition('new-template', { binding: 'WEAK' }),
    definition('_ZTVExtra', { binding: 'WEAK', type: 'OBJECT', size: 72 })] });
  const comparison = compareExports(donor, rebuilt);
  const details = exportDifferenceDetails(comparison);
  assert.equal(comparison.exactExportSurface, false);
  assert.deepEqual(details.missingOrMismatched.map(row => row.original.name), ['weak-template', '__aeabi_memcpy']);
  assert.equal(details.additionalDataRows[0].size, 72);
  assert.equal(details.additionalGroups.find(group => group.type === 'OBJECT').rows, 1);
  assert.equal(details.namesClassifiedAsCompilerIncidentalOrSafeToRemove, false);
  assert.equal(details.donorSourceCompilerAndLayoutEquivalenceProven, false);
});

test('Q0 mismatch details retain competing definitions and distinct version/default/hidden/data groups', () => {
  const object = definition('_ZTVModel', { type: 'OBJECT', size: 40 });
  const donor = elf('libvintf.so', { exports: [definition(STATIC_Q_API), object] });
  const rebuilt = elf('libvintf.so', { exports: [definition(STATIC_Q_API), { ...object, size: 48 },
    definition('new-versioned-template', { binding: 'WEAK', version: 'Q_TAG', versionIndex: 2 }),
    definition('new-versioned-template', { binding: 'WEAK', version: 'Q_TAG', versionIndex: 2, default: false, versionHidden: true })] });
  const comparison = compareExports(donor, rebuilt), details = exportDifferenceDetails(comparison);
  assert.equal(comparison.exactExportSurface, false);
  assert.equal(details.missingOrMismatched[0].reason, 'data-size-differs');
  assert.equal(details.missingOrMismatched[0].original.size, 40);
  assert.deepEqual(details.missingOrMismatched[0].definitions.map(row => row.size), [48]);
  assert.equal(details.additionalGroups.length, 3);
  assert.deepEqual(details.additionalGroups.filter(row => row.version === 'Q_TAG').map(row => [row.versionIndex, row.default, row.versionHidden, row.rows]),
    [[2, true, false, 1], [2, false, true, 1]]);
  assert.equal(details.additionalDataRows[0].size, 48);
});

test('Q0 actual first-run report stays blocked after harness corrections and cannot become schema-2 evidence',
  { skip: !process.env.VINTF_Q0_ACTUAL_REPORT }, () => {
    const filename = process.env.VINTF_Q0_ACTUAL_REPORT;
    assert.equal(fs.statSync(filename).size, 98442);
    const bytes = fs.readFileSync(filename);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), SOURCE_PINS.localModulePins.sourceReportSha256);
    const report = JSON.parse(bytes);
    assert.equal(report.run, '48097756829');
    assert.equal(report.revision, SOURCE_PINS.localModulePins.revision);
    assert.equal(report.baselinePassed, false);
    assert.equal(report.inputIntegrity.files, 768);
    assert.equal(report.inputIntegrity.passed, true);
    assert.equal(report.sourceIntegrity.passed, true);
    assert.deepEqual(report.results.map(row => row.exportComparison.completeDonorExportRows), [730, 711]);
    assert.deepEqual(report.results.map(row => row.exportComparison.rebuiltExportRows), [1333, 1327]);
    assert.deepEqual(report.results.map(row => row.exportComparison.missingDonorExportNames.length), [24, 11]);
    for (const row of report.results) {
      assert.deepEqual(row.fullBuild.sourceFiles, Q_SOURCES);
      assert.equal(row.fullBuild.compileResults.filter(unit => unit.passed).length, 22);
      assert.equal(row.exportComparison.additionalExportRows, 627);
      assert.equal(row.exportComparison.originalStaticPackageApiPresent, true);
      assert.deepEqual(row.controlErrors, []);
      const controls = row.qHeaderClient.observation.controls;
      assert.equal(controls.filter(control => control.passed).length, 31);
      assert.deepEqual(controls.filter(control => !control.passed).map(({ name, status }) => ({ name, status })),
        [{ name: 'replace-framework-manifest', status: 0 }, { name: 'models-converters-halgroup', status: 1 }]);
      for (const key of ['publicClient', 'donorClient']) {
        assert.equal(row[key].passed, true);
        assert.equal(row[key].observation.controls.length, 13);
      }
      const diagnostics = key => row[key].observation.controls.map(({ name, status, error }) => ({ name, status, error }));
      assert.deepEqual(diagnostics('publicClient'), diagnostics('donorClient'));
      const historical = { status: 0, signal: null, stdout: `VINTF_Q_PLATFORM_BUILD_CONTROLS=${JSON.stringify(row.qHeaderClient.observation)}\n` };
      assert.equal(parseClientRun(historical).passed, false);
    }
    const gates = evaluateBaseline(report.results, report.inputIntegrity, report);
    assert.equal(gates.fullBuildPassed, true);
    assert.equal(gates.dependenciesPassed, true);
    assert.equal(gates.controlsPassed, false);
    assert.equal(gates.exactExportSurface, false);
    assert.equal(gates.baselinePassed, false);
    for (const key of Object.keys(CLOSED_GATES)) assert.equal(gates[key], false);
  });

test('Q0 integrity rechecks original bytes and expected checksums even after failure', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'vintf-q-platform-integrity-test-'));
  const filename = path.join(directory, 'small-source.txt');
  try {
    fs.writeFileSync(filename, 'unchanged source');
    const entries = [{ path: filename }];
    const before = await snapshotFiles(entries);
    assert.equal(compareIntegrity(before, await snapshotFiles(entries)).passed, true);
    fs.writeFileSync(filename, 'changed source');
    assert.equal(compareIntegrity(before, await snapshotFiles(entries)).passed, false);
    assert.equal(compareIntegrity([{ ...before[0], expectedSha256: 'b'.repeat(64) }], before).passed, false);
    assert.equal(compareIntegrity(before, []).passed, false);
    const absent = await snapshotFiles([{ path: path.join(directory, 'missing') }]);
    assert.equal(compareIntegrity(absent, absent).passed, false);
  } finally { fs.unlinkSync(filename); fs.rmdirSync(directory); }
});

function passingResults() {
  return ABI_PINS.map(({ abi }) => ({ abi, fullBuild: { built: true, sourceFiles: [...Q_SOURCES] },
    exportComparison: { donorExportsRetained: true, originalStaticPackageApiPresent: true, exactExportSurface: true },
    ...Object.fromEntries(['donorDependencies', 'libraryDependencies', 'clientDependencies', 'publicClientDependencies', 'donorClientDependencies', 'localeDependencies']
      .map(name => [name, { passed: true }])), qHeaderClient: { passed: true }, publicClient: { passed: true }, donorClient: { passed: true },
    publicDonorDiagnosticsMatch: true, localeControlPassed: true, platformCxxAbi: true, clientHeadersVerified: true, layoutEvidenceRecorded: true }));
}

test('Q0 full baseline failures block and even a clean baseline leaves every ROM/integration gate false', () => {
  const good = passingResults();
  assert.equal(evaluateBaseline(good, { passed: true }).baselinePassed, true);
  assert.equal(evaluateBaseline(good.slice(0, 1), { passed: true }).baselinePassed, false);
  assert.equal(evaluateBaseline(good, { passed: false }).baselinePassed, false);
  assert.equal(evaluateBaseline(good, { passed: true }, { error: 'Required progress output failed' }).baselinePassed, false);
  for (const mutate of [r => { r.fullBuild.built = false; }, r => { r.fullBuild.sourceFiles.pop(); },
    r => { r.fullBuild.sourceFiles[0] = r.fullBuild.sourceFiles[1]; },
    r => { r.exportComparison.exactExportSurface = false; }, r => { r.exportComparison.donorExportsRetained = false; },
    r => { r.exportComparison.originalStaticPackageApiPresent = false; }, r => { r.libraryDependencies.passed = false; },
    r => { r.clientDependencies.passed = false; }, r => { r.qHeaderClient.passed = false; }, r => { r.publicDonorDiagnosticsMatch = false; },
    r => { r.clientHeadersVerified = false; }, r => { r.layoutEvidenceRecorded = false; },
    r => { r.error = 'Late ABI orchestration failure'; }, r => { r.controlErrors = [{ error: 'Late control output failure' }]; }]) {
    const changed = passingResults(); mutate(changed[0]);
    assert.equal(evaluateBaseline(changed, { passed: true }).baselinePassed, false);
  }
  const result = evaluateBaseline(good, { passed: true });
  for (const key of Object.keys(CLOSED_GATES)) assert.equal(result[key], false);
  assert.equal(result.sourceAdaptationAuthorizedByReport, false);
  assert.deepEqual(ABI_PINS.map(pin => pin.historicalFullRMissingExportNames), [57, 44]);
});

function finalizationFixture() {
  const files = new Map(), writes = [];
  const report = { schema: 1, results: passingResults(), sources: SOURCE_PINS.sources.map(pin => ({ ...pin, verified: true })) };
  const before = [{ path: '/fixture/small-source.txt', sha256: 'a'.repeat(64), bytes: 4, error: null }];
  const context = { paths: { reports: '/fixture/reports', evidence: '/fixture/evidence' }, commands: [], before,
    tracked: [{ path: before[0].path }], sourceStates: report.sources };
  const reportPath = '/fixture/reports/vintf-q-platform-build.json', summaryPath = '/fixture/reports/summary.md';
  const write = (filename, bytes) => { files.set(filename, Buffer.from(bytes)); writes.push(filename); };
  const operations = { snapshotInputs: async () => structuredClone(before), verifySource: () => {}, writeFileSync: write,
    removeFileSync: filename => files.delete(filename), diagnostic: () => {} };
  const retainedReport = () => JSON.parse(files.get(reportPath));
  const retainedSummary = () => files.get(summaryPath)?.toString();
  return { report, context, files, writes, write, operations, reportPath, summaryPath, retainedReport, retainedSummary };
}

function assertFinalBlocked(report) {
  assert.equal(report.baselinePassed, false);
  assert.equal(report.operationalChecksPassed, false);
  assert.equal(report.status, 'blocked-q0-baseline');
  for (const key of Object.keys(CLOSED_GATES)) assert.equal(report[key], false);
}

test('Q0 production finalizer retains a late progress/orchestration error despite both complete successful ABI rows', async () => {
  const fixture = finalizationFixture();
  fixture.report.error = 'lib64-progress.json write failed after both ABI rows completed';
  const result = await finishBaseline(fixture.report, fixture.context, fixture.operations);
  assert.equal(result.fullBuildPassed, true);
  assert.equal(result.controlsPassed, true);
  assert.equal(result.inputIntegrityPassed, true);
  assertFinalBlocked(result);
  assertFinalBlocked(fixture.retainedReport());
  assert.match(fixture.retainedSummary(), /Baseline passed: false/);
  assert.match(fixture.retainedSummary(), /lib64-progress\.json write failed/);
});

test('Q0 production finalizer replaces report or summary success bytes after write-then-throw with one blocked pair retry', async () => {
  for (const target of ['reportPath', 'summaryPath']) {
    const fixture = finalizationFixture();
    let failed = false, firstBytes;
    const result = await finishBaseline(fixture.report, fixture.context, { ...fixture.operations,
      writeFileSync: (filename, bytes) => {
        fixture.write(filename, bytes);
        if (filename === fixture[target] && !failed) {
          failed = true; firstBytes = String(bytes);
          throw new Error('injected write-then-throw after persistence');
        }
      } });
    assert.match(firstBytes, target === 'reportPath' ? /"baselinePassed": true/ : /Baseline passed: true/);
    assert.equal(fixture.writes.filter(filename => filename === fixture.reportPath).length, 2);
    assert.equal(fixture.writes.filter(filename => filename === fixture.summaryPath).length, 2);
    assertFinalBlocked(result);
    assertFinalBlocked(fixture.retainedReport());
    assert.match(fixture.retainedSummary(), /Baseline passed: false/);
    assert.equal(result.finalOutputFailures.length, 1);
    assert.match(result.error, /write-then-throw/);
  }
});

test('Q0 production finalizer attempts remaining checks and blocked outputs after integrity/source/evidence failures', async () => {
  const fixture = finalizationFixture(), verified = [];
  const result = await finishBaseline(fixture.report, fixture.context, { ...fixture.operations,
    snapshotInputs: async () => { throw new Error('injected final integrity read failure'); },
    verifySource: pin => {
      verified.push(pin.id);
      if (pin.id === 'vintf-q') throw new Error('injected final source check failure');
    },
    writeFileSync: (filename, bytes) => {
      fixture.writes.push(filename);
      if (filename.endsWith('complete-input-integrity.json.gz') || filename.endsWith('commands.json')) throw new Error('injected evidence output failure');
      fixture.files.set(filename, Buffer.from(bytes));
    } });
  assert.deepEqual(verified, SOURCE_PINS.sources.map(pin => pin.id));
  assert.ok(fixture.files.has('/fixture/reports/input-integrity.json'));
  assert.equal(fixture.writes.filter(filename => filename.startsWith('/fixture/evidence/')).length, 2);
  assert.deepEqual(result.operationalFailures.map(item => item.phase), [
    'final input integrity', 'final source verification vintf-q', 'integrity evidence', 'command evidence']);
  assertFinalBlocked(result);
  assertFinalBlocked(fixture.retainedReport());
  assert.match(fixture.retainedSummary(), /Baseline passed: false/);
});

test('Q0 exhausted final writes remove stale success or retain bounded removal diagnostics without suppressing the other output', async () => {
  for (const [target, cleanupFails] of [['reportPath', false], ['summaryPath', true]]) {
    const fixture = finalizationFixture(), diagnostics = [], removed = [];
    let attempts = 0;
    const result = await finishBaseline(fixture.report, fixture.context, { ...fixture.operations,
      writeFileSync: (filename, bytes) => {
        if (filename === fixture[target]) {
          attempts++;
          if (attempts === 1) fixture.write(filename, bytes); // Store success before throwing once.
          throw new Error('injected persistent output failure'); // Second attempt fails before replacing it.
        }
        fixture.write(filename, bytes);
      },
      removeFileSync: filename => {
        removed.push(filename);
        if (cleanupFails) throw new Error('injected removal failure');
        fixture.files.delete(filename);
      },
      diagnostic: message => {
        diagnostics.push(message);
        if (cleanupFails) throw new Error('injected diagnostic failure');
      } });
    assert.equal(attempts, 2);
    assert.deepEqual(removed, [fixture[target]]);
    assert.equal(diagnostics.length, 1);
    assert.ok(diagnostics[0].length <= 600);
    assertFinalBlocked(result);
    if (cleanupFails) {
      assertFinalBlocked(fixture.retainedReport());
      assert.ok(result.finalOutputFailures.some(item => item.output === 'summary removal'));
      assert.ok(result.finalOutputFailures.some(item => item.output === 'summary diagnostic'));
      assert.match(diagnostics[0], /stale file may remain because removal failed/);
    } else {
      assert.equal(fixture.files.has(fixture.reportPath), false);
      assert.match(fixture.retainedSummary(), /Baseline passed: false/);
      assert.match(diagnostics[0], /stale file was removed/);
    }
  }
});
