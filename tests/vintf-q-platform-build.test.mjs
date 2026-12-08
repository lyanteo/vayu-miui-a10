import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { ABI_PINS, CLOSED_GATES, SOURCE_PINS, STATIC_Q_API, Q_SOURCES, Q_DEPENDENCIES, PACKAGE_CONTROLS, PUBLIC_CONTROLS,
  assertHostedWorkspace, auditClosure, compareExports, compareIntegrity, compileFlags, evaluateBaseline, parseClientRun,
  snapshotFiles, verifyBlueprint, finishBaseline } from '../scripts/vintf-q-platform-build.mjs';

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
      : ['incompatible-device-hal', 'incompatible-framework-hal'].includes(name) ? 1 : 0;
  const observation = { schema: 1, headers: 'original-aosp-q', controls: names.map(name => ({ name, passed: true, status: status(name),
    error: '', reads: [], properties: [], runtimeFlags: [], runtimeFactories: 0 })) };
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
