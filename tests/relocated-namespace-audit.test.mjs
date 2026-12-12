import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { ALLOCATION_PINS } from '../scripts/logical-avb-allocation.mjs';
import { parseLdConfig, namespaceAccessible, namespaceClosure, RomTree } from '../scripts/rom-namespace-audit.mjs';
import { CLOSED_GATES, OVERLAY_HASHES, RELOCATED_PINS, canonicalModel, compareProvider, conditionalScenarios,
  confinedInput, decodeSourceReports, diagnoseConditionalScenario, finalizeRelocatedReport, fixturePassed, historicalExpectation, initialRelocatedReport, inputSpecs, mutationPath,
  probeNamespaceClosures,
  readOnlyMountEvidence, relocatedPath, requireRelocatedRunner, validateIdenticalManifest, validatePinnedReportBytes,
  validateControlManifestPaths, validateSources, writeFinalRelocatedOutputs } from '../scripts/relocated-namespace-audit.mjs';

const sku = 'ro.boot.product.hardware.sku';

test('relocated audit pins the exact property replay helper consumed by framework routing', () => {
  const source = fs.readFileSync(new URL('../scripts/rom-namespace-audit.mjs', import.meta.url));
  assert.equal(createHash('sha256').update(source).digest('hex'), RELOCATED_PINS.helperSha256);
});
const workspace = path.resolve('.');
const runner = { env: { GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_ENVIRONMENT: 'github-hosted',
  RUNNER_OS: 'Linux', GITHUB_RUN_ID: '48052000000', GITHUB_WORKSPACE: workspace, GITHUB_SHA: 'a'.repeat(40), RUNNER_TEMP: '/tmp' },
platform: 'linux', arch: 'x64', uid: 0 };

function sourceFixture() {
  const contract = { schema: 1, run: RELOCATED_PINS.allocationRun, commit: RELOCATED_PINS.allocationCommit, target: 'vayu', android: '10',
    status: 'five-image-diagnostic-assembly-numeric-avb-reserves-verified-geometry-unproved', optionSelected: false,
    logicalImageAssemblyComplete: true, sourceCachesAndArtifactsUnchanged: true, numericReserveOnly: true, outputImageHashesEqualSource: true,
    ...CLOSED_GATES, images: Object.entries(ALLOCATION_PINS.images).map(([name, item]) => ({ name, bytes: item.bytes, sha256: item.sha256,
      entireSourceImageByteIdentical: true, numericReserveOnly: true, liblpGeometryValidated: false, avbReady: false })),
    allocation: { logicalPartitionBytes: 7488376832, groupLimitBytes: 9122611200, liblpGeometryValidated: false, finalPartitionAllocationValidated: false } };
  const integrityExpected = { 'partitions/partition-assembly.json': ALLOCATION_PINS.partition.reportSha256,
    'partitions/partition-manifest.json': ALLOCATION_PINS.partition.reportSha256,
    'partitions/source-integrity.json': ALLOCATION_PINS.partition.integritySha256,
    'relocation/system-ext-runtime-relocation.json': ALLOCATION_PINS.relocation.reportSha256,
    'relocation/relocation-manifest.json': ALLOCATION_PINS.relocation.reportSha256,
    'relocation/source-integrity.json': ALLOCATION_PINS.relocation.integritySha256,
    ...Object.fromEntries(Object.entries(ALLOCATION_PINS.images).map(([name, item]) => [`${item.directory}/${name}.img`, item.sha256])) };
  const integrity = { unchanged: true, checkedAfterFailure: false,
    files: Object.entries(integrityExpected).map(([input, hash]) => ({ input: `logical-avb-allocation-input/${input}`,
      expectedSha256: hash, sha256: hash, unchanged: true })) };
  const relocation = { run: ALLOCATION_PINS.relocation.run, commit: RELOCATED_PINS.relocationCommit, schema: 1, target: 'vayu', android: '10',
    status: 'provisional-runtime-relocation-built-content-verified-compatibility-unproved', optionSelected: false, realRuntimeProviders: 586,
    providersPerAbi: { 'ELF32-machine40': 293, 'ELF64-machine183': 293 }, originalLinkerConfigBytesPreserved: true,
    mountCleanupPassed: true, filesystemCheck: 'passed', productVendorOdmModified: false };
  const changes = [];
  for (const [abi, directory] of [['ELF32-machine40', 'lib'], ['ELF64-machine183', 'lib64']]) for (let index = 0; index < 293; index++) {
    const name = `provider-${String(index).padStart(3, '0')}.so`;
    changes.push({ path: `/system/${directory}/vayu-vendor-runtime/${name}`, abi, soname: name, bytes: 1024 + index,
      sha256: (abi === 'ELF32-machine40' ? 'a' : 'b').repeat(64), needed: [] });
  }
  const system = { run: '48008314146', runtimeFilesInstalled: 586, changes,
    linkerConfig: { sha256: RELOCATED_PINS.configSha256 } };
  const vendor = { run: RELOCATED_PINS.vendorRun, commit: RELOCATED_PINS.vendorCommit,
    candidateVendorImageBuilt: true, appliedToVendorImage: true, installedInRom: false, overlayFiles: 7,
    image: { bytes: ALLOCATION_PINS.images.vendor.bytes, sha256: ALLOCATION_PINS.images.vendor.sha256 },
    changes: Object.entries(OVERLAY_HASHES).map(([filename, sha256]) => ({ path: filename.replace(/^\/vendor\//, ''), sha256 })) };
  const baseline = { run: RELOCATED_PINS.baselineRun, hypotheticalDiagnosticsCompleted: true, diagnosticsCompleted: false,
    propertyProvenance: { fileReplayComplete: false, bootPropertyStates: { [sku]: { state: 'unknown', value: null } } },
    ...Object.fromEntries(['namespaceValidated', 'actualInitPropertySelectionValidated', 'readyToPackage', 'readyToFlash', 'deviceBootTested'].map(key => [key, false])),
    scenarios: [{ id: 'hypothetical-sku-absent', fixtureDiagnosticsPassed: true }] };
  return { contract, integrity, relocation, system, vendor, baseline };
}

function propertyReader(values) {
  const files = new Map(Object.entries(values).map(([filename, text]) => [filename, { text, resolved: filename, source: 'source-fixture' }]));
  return filename => files.get(filename) ?? null;
}

test('host guard pins GitHub hosted Linux x86_64 root, repository, workspace, commit and normalized temp', () => {
  assert.equal(requireRelocatedRunner(runner.env, runner.platform, runner.arch, runner.uid), true);
  for (const context of [
    { ...runner, platform: 'android' }, { ...runner, arch: 'arm64' }, { ...runner, uid: 1000 },
    { ...runner, env: { ...runner.env, RUNNER_ENVIRONMENT: 'self-hosted' } },
    { ...runner, env: { ...runner.env, GITHUB_REPOSITORY: 'other/repo' } },
    { ...runner, env: { ...runner.env, GITHUB_WORKSPACE: `${workspace}/other` } },
    { ...runner, env: { ...runner.env, GITHUB_SHA: 'g'.repeat(40) } },
    { ...runner, env: { ...runner.env, RUNNER_TEMP: '/tmp/../tmp' } },
  ]) assert.throws(() => requireRelocatedRunner(context.env, context.platform, context.arch, context.uid));
});

test('production report initializes all exact workflow identities before the host-only preflight', () => {
  const report = initialRelocatedReport(runner.env);
  assert.equal(report.run, runner.env.GITHUB_RUN_ID);
  assert.equal(report.commit, runner.env.GITHUB_SHA);
  assert.deepEqual(report.sourceWorkflowProvenance.relocation, {
    run: ALLOCATION_PINS.relocation.run, commit: RELOCATED_PINS.relocationCommit, conclusion: 'success',
  });
  for (const source of Object.values(report.sourceWorkflowProvenance)) {
    assert.match(source.run, /^\d+$/);
    assert.match(source.commit, /^[a-f0-9]{40}$/);
  }
  assert.equal(report.historicalResult.historicalFailurePreserved, true);
  assert.equal(report.optionSelected, false);
  assert.equal(report.limitedRelocatedSubsetDiagnosticsCompleted, false);
});

test('host input confinement rejects traversal, symlink roots, symlink parents, symlink files and hardlinks', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'relocated-input-'));
  try {
    const root = path.join(work, 'root'); fs.mkdirSync(path.join(root, 'nested'), { recursive: true });
    fs.writeFileSync(path.join(root, 'nested/report.json'), '{}');
    assert.equal(confinedInput(root, 'nested/report.json'), path.join(root, 'nested/report.json'));
    assert.throws(() => confinedInput(root, '../report.json'));
    const linked = path.join(work, 'linked'); fs.symlinkSync(root, linked);
    assert.throws(() => confinedInput(linked, 'nested/report.json'));
    fs.renameSync(path.join(root, 'nested'), path.join(root, 'ordinary'));
    fs.symlinkSync(path.join(root, 'ordinary'), path.join(root, 'nested'));
    assert.throws(() => confinedInput(root, 'nested/report.json'));
    fs.unlinkSync(path.join(root, 'nested')); fs.linkSync(path.join(root, 'ordinary/report.json'), path.join(root, 'ordinary/second.json'));
    assert.throws(() => confinedInput(root, 'ordinary/report.json'), /regular input/);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('all five image identities and the allocation evidence pin eleven distinct upstream inputs', () => {
  const sources = sourceFixture();
  assert.equal(validateSources(sources).length, 586);
  assert.equal(inputSpecs()['components/partition-manifest.json'], RELOCATED_PINS.contractSha256);
  assert.equal(Object.keys(inputSpecs()).length, 12); // The allocation contract itself separately authenticates eleven upstream inputs.
  for (const mutate of [
    s => { s.contract.images[0].sha256 = 'f'.repeat(64); },
    s => { s.contract.allocation.logicalPartitionBytes++; },
    s => { s.integrity.files[4].input = s.integrity.files[3].input; },
    s => { s.integrity.files[0].sha256 = 'f'.repeat(64); },
    s => { s.relocation.optionSelected = true; },
    s => { s.system.changes.pop(); },
    s => { s.vendor.changes[0].sha256 = 'f'.repeat(64); },
    s => { s.baseline.propertyProvenance.bootPropertyStates[sku].state = 'value'; },
  ]) {
    const changed = structuredClone(sources); mutate(changed);
    assert.throws(() => validateSources(changed));
  }
});

test('production stock-control path validation accepts HIDL names on both ABIs and still rejects unsafe or linked inputs', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'relocated-hidl-control-'));
  try {
    const members = ['lib', 'lib64'].map(abi => `vndk30/${abi}/android.frameworks.automotive.display@1.0.so`);
    for (const member of members) {
      fs.mkdirSync(path.dirname(path.join(work, member)), { recursive: true });
      fs.writeFileSync(path.join(work, member), 'ordinary text fixture');
    }
    const manifest = { files: members.map(member => ({ path: member })) };
    assert.equal(validateControlManifestPaths(work, manifest), manifest);
    for (const member of ['../outside@1.0.so', '/absolute@1.0.so', 'vndk30/lib/../outside@1.0.so',
      'vndk30//lib/file@1.0.so', 'vndk30/lib/./file@1.0.so', 'vndk30/lib/file@1.0.so\n',
      'vndk30/lib/file@1.0.so\\escape', 'vndk30/lib/file@1.0.so:stream']) {
      assert.throws(() => validateControlManifestPaths(work, { files: [{ path: member }] }), /Unsafe confined input path:/);
    }
    assert.throws(() => validateControlManifestPaths(work, { files: [{}] }), /<non-string>/);
    assert.throws(() => validateControlManifestPaths(work, { files: Array(2001).fill({ path: members[0] }) }), /Bounded stock-control inventory/);
    const linked = 'vndk30/lib/linked@1.0.so';
    fs.symlinkSync(path.basename(members[0]), path.join(work, linked));
    assert.throws(() => validateControlManifestPaths(work, { files: [{ path: linked }] }), /Independent regular input/);
    fs.unlinkSync(path.join(work, linked));
    fs.linkSync(path.join(work, members[0]), path.join(work, linked));
    assert.throws(() => validateControlManifestPaths(work, manifest), /Independent regular input/);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('pinned JSON bytes are bounded, manifests must be byte-identical and report drift fails closed', () => {
  const bytes = Buffer.from('{"fixture":true}\n');
  const digest = '218589323cbe80b7ed077e3ee36f1663e7cb5f8f4e4ad02c938ad8a5c2c5a6b9';
  assert.equal(validatePinnedReportBytes({ 'fixture.json': bytes }, { 'fixture.json': digest }), true);
  assert.throws(() => validatePinnedReportBytes({ 'fixture.json': Buffer.from('changed') }, { 'fixture.json': digest }), /Pinned report bytes differ/);
  assert.throws(() => validatePinnedReportBytes({ 'fixture.json': Buffer.alloc(1024 * 1024 + 1) }, { 'fixture.json': '0'.repeat(64) }), /Pinned report bytes differ/);
  assert.equal(validateIdenticalManifest(bytes, Buffer.from(bytes)), true);
  assert.throws(() => validateIdenticalManifest(bytes, Buffer.from('{"fixture":true}')));
  const loaded = Object.fromEntries(Object.entries(inputSpecs()).filter(([name]) => name.endsWith('.json')).map(([name]) => [name, Buffer.from('{}')]));
  assert.throws(() => decodeSourceReports(loaded), /Pinned report bytes differ/);
});

test('all relocated providers retain content and ABI while only their canonical path changes', () => {
  const prior = { path: '/system/lib64/vayu-vendor-runtime/libexample.so', soname: 'libexample.so', abi: 'ELF64-machine183', bytes: 900,
    sha256: 'a'.repeat(64), needed: ['libc.so'] };
  assert.equal(relocatedPath(prior.path), '/system_ext/lib64/vayu-vendor-runtime/libexample.so');
  const evidence = compareProvider(prior, { canonical: '/system_ext/lib64/vayu-vendor-runtime/libexample.so',
    abi: prior.abi, bytes: prior.bytes, sha256: prior.sha256 });
  assert.equal(evidence.contentPreserved, true);
  assert.equal(evidence.canonicalPathChanged, true);
  assert.throws(() => relocatedPath('/system/lib64/libexample.so'));
  assert.throws(() => compareProvider(prior, { canonical: prior.path, abi: prior.abi, bytes: prior.bytes, sha256: prior.sha256 }));
});

test('linker search paths canonicalize through relocated aliases while permitted paths remain literal', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'relocated-model-'));
  try {
    const root = path.join(work, 'root'), system = path.join(root, 'system'), extension = path.join(root, 'system_ext');
    fs.mkdirSync(path.join(system, 'lib64'), { recursive: true }); fs.mkdirSync(path.join(extension, 'lib64/vayu-vendor-runtime'), { recursive: true });
    fs.symlinkSync('/system_ext/lib64/vayu-vendor-runtime', path.join(system, 'lib64/vayu-vendor-runtime'));
    const tree = new RomTree({ '/system': system, '/system_ext': extension });
    const text = `dir.vendor = /vendor/bin/\n[vendor]\nnamespace.default.isolated = true\nnamespace.default.search.paths = /system/lib64/vayu-vendor-runtime\nnamespace.default.permitted.paths = /system/lib64/vayu-vendor-runtime\n`;
    const model = canonicalModel(parseLdConfig(text), 'vendor', 'lib64', '30', tree).namespaces.default;
    assert.deepEqual(model.declaredSearch, ['/system/lib64/vayu-vendor-runtime']);
    assert.deepEqual(model.search, ['/system_ext/lib64/vayu-vendor-runtime']);
    assert.deepEqual(model.permitted, ['/system/lib64/vayu-vendor-runtime']);
    assert.equal(namespaceAccessible(model, '/system_ext/lib64/vayu-vendor-runtime/libc++.so'), true);
    assert.equal(namespaceAccessible(model, '/system/lib64/vayu-vendor-runtime/libc++.so'), true);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

function namespaceProbeFixture() {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'relocated-startup-'));
  const projections = Object.fromEntries(['system', 'system_ext', 'vendor', 'product', 'odm', 'apex/com.android.runtime']
    .map(name => [`/${name}`, path.join(work, name)]));
  for (const directory of [...Object.values(projections), path.join(work, 'system/bin'), path.join(work, 'vendor/bin')]) fs.mkdirSync(directory, { recursive: true });
  // These are the relevant declarations of the pinned config: vendor libc is
  // delegated to system, but libnetd_client is not exported to vendor default.
  const text = `dir.system = /system/bin/
dir.vendor = /vendor/bin/
[system]
additional.namespaces = sphal,vndk
namespace.default.isolated = true
namespace.default.search.paths = /system/\${LIB}
namespace.default.permitted.paths = /apex/com.android.runtime/\${LIB}/bionic
namespace.sphal.isolated = true
namespace.sphal.search.paths = /vendor/\${LIB}
namespace.sphal.links = default
namespace.sphal.link.default.shared_libs = libc++.so:liblog.so:libc.so:libdl.so:libm.so
namespace.vndk.isolated = true
namespace.vndk.search.paths = /system/\${LIB}/vndk-sp-29
namespace.vndk.links = default
namespace.vndk.link.default.shared_libs = libc++.so:liblog.so:libc.so:libdl.so:libm.so
[vendor]
additional.namespaces = system,vndk
namespace.default.isolated = true
namespace.default.search.paths = /system/\${LIB}/vayu-vendor-runtime:/vendor/\${LIB}
namespace.default.links = system,vndk
namespace.default.link.system.shared_libs = libc.so:libdl.so:libm.so:liblog.so
namespace.default.link.vndk.shared_libs = libc++.so
namespace.system.isolated = false
namespace.system.search.paths = /system/\${LIB}/vayu-vendor-runtime:/system/\${LIB}
namespace.vndk.isolated = false
namespace.vndk.search.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.vndk.links = system
namespace.vndk.link.system.shared_libs = libc.so:libdl.so:libm.so
`;
  const tree = new RomTree(projections), files = new Map(), providers = [];
  const add = (filename, abi, needed = []) => {
    const physical = path.join(work, filename);
    fs.mkdirSync(path.dirname(physical), { recursive: true }); fs.writeFileSync(physical, 'text-only ELF metadata fixture');
    const item = { path: filename, abi, soname: path.posix.basename(filename), needed, runpath: [] };
    files.set(filename, item); return item;
  };
  const historical = [];
  for (const [directory, abi] of [['lib', 'ELF32-machine40'], ['lib64', 'ELF64-machine183']]) {
    fs.mkdirSync(path.join(work, `system/${directory}/vndk-sp-29`), { recursive: true });
    const privatePath = `/system_ext/${directory}/vayu-vendor-runtime`;
    fs.mkdirSync(path.join(work, privatePath), { recursive: true });
    fs.symlinkSync(privatePath, path.join(work, `system/${directory}/vayu-vendor-runtime`));
    for (const name of ['libc.so', 'libdl.so', 'libm.so']) {
      const target = `/apex/com.android.runtime/${directory}/bionic/${name}`;
      add(target, abi, name === 'libc.so' ? ['libdl.so'] : []);
      fs.symlinkSync(target, path.join(work, `system/${directory}/${name}`));
    }
    add(`/system/${directory}/libc++.so`, abi, ['libc.so', 'libdl.so', 'libm.so']);
    add(`/system/${directory}/liblog.so`, abi, ['libc.so']);
    add(`/system/${directory}/libnetd_client.so`, abi, ['libc.so', 'libnetd_dependency.so']);
    add(`/system/${directory}/libnetd_dependency.so`, abi, ['libc.so']);
    for (const [name, needed] of [['libc++.so', ['libc.so', 'libdl.so', 'libm.so', 'libvayu_unwind_compat.so']],
      ['liblog.so', ['libc.so']], ['libvayu_unwind_compat.so', ['libc.so']], ['libprivate-only.so', ['libc.so']]]) {
      add(`${privatePath}/${name}`, abi, needed);
      providers.push({ path: `/system/${directory}/vayu-vendor-runtime/${name}`, soname: name, abi });
    }
    for (const role of ['framework', 'vendor']) historical.push({ abi, role, mode: 'baseline', passed: true,
      expected: { config: '/system/etc/ld.config.30.txt', cxx: `/system/${directory}/${role === 'vendor' ? 'vayu-vendor-runtime/' : ''}libc++.so`,
        log: `/system/${directory}/${role === 'vendor' ? 'vayu-vendor-runtime/' : ''}liblog.so`, bridge: role === 'vendor' } });
  }
  fs.mkdirSync(path.join(work, 'system/etc')); fs.writeFileSync(path.join(work, 'system/etc/ld.config.30.txt'), text);
  const scenario = { id: 'hypothetical-sku-absent', properties: { 'ro.vndk.version': '30', 'ro.build.version.sdk': '29' },
    selections: [], models: [], closures: [], findings: [], runtimeResults: [] };
  const options = { tree, inspect: filename => files.get(filename) ?? null, stagePaths: new Set(),
    parsed: new Map([['/system/etc/ld.config.30.txt', parseLdConfig(text)]]), scenario, providers,
    baseline: { scenarios: [{ id: scenario.id, runtimeResults: historical }] }, fullClosures: [] };
  const remove = filename => { fs.unlinkSync(path.join(work, filename)); files.delete(filename); };
  return { work, options, files, remove };
}

test('production scenario uses the libc caller namespace for netd and retains both-ABI direct routing failures', async () => {
  const fixture = namespaceProbeFixture();
  try {
    const calls = [];
    await diagnoseConditionalScenario({ ...fixture.options, prepareAndRun: async (abi, expectations) => calls.push({ abi, expectations }) });
    const { scenario, stagePaths, fullClosures } = fixture.options;
    assert.equal(calls.length, 2);
    assert.deepEqual(scenario.runtimeBlockers, []);
    assert.equal(scenario.closures.length, 4);
    assert.ok(scenario.closures.every(item => item.missingEdges === 0));
    for (const { abi, expectations } of calls) {
      assert.deepEqual(Object.keys(expectations), ['framework', 'vendor']);
      for (const role of ['framework', 'vendor']) {
        const finding = scenario.findings.find(item => item.kind === 'libc-optional-startup' && item.abi === abi.abi && item.role === role);
        assert.equal(finding.caller.namespace, role === 'vendor' ? 'system' : 'default');
        assert.equal(finding.callerClosure.missingEdges, 0);
        assert.equal(finding.executableDefaultRequest.missingEdges, role === 'vendor' ? 1 : 0);
        assert.equal(finding.requiredByLibc, false);
        assert.equal(expectations[role].netd, `/system/${abi.directory}/libnetd_client.so`);
        assert.equal(expectations[role].bionic, `/apex/com.android.runtime/${abi.directory}/bionic/libc.so`);
      }
      assert.ok(stagePaths.has(`/system/${abi.directory}/libnetd_dependency.so`));
      const evidence = fullClosures.find(item => item.scope === 'libc-optional-startup' && item.abi === abi.abi && item.role === 'vendor');
      assert.ok(evidence.closure.edges.some(item => item.needed === 'libnetd_dependency.so' && item.to));
      assert.deepEqual(evidence.executableRequest.missing, [{ root: 'libnetd_client.so', namespace: 'default', reason: 'root-not-reachable' }]);
    }
    const direct = scenario.findings.filter(item => item.kind === 'framework-direct-routing-gaps');
    assert.equal(direct.length, 4);
    assert.ok(direct.every(item => item.status === 'blocked-direct-root-closure' && item.rootsWithGaps === 2 && item.missingEdges === 2
      && item.rootsSelectingRelocatedProvider === 0 && item.providerSelectionMismatches === 4 && item.relocatedPrivateProvidersNotUnioned));
    // The injected boundary ran no linker and returned no observations.
    assert.equal(scenario.fixtureDiagnosticsPassed, false);
    const vendor = scenario.models.find(item => item.role === 'vendor').model;
    const old = namespaceClosure({ section: vendor, abi: 'ELF32-machine40',
      roots: ['libc++.so', 'liblog.so', 'libc.so', 'libdl.so', 'libm.so', 'libnetd_client.so'].map(name => ({ name })),
      inspect: fixture.options.inspect, resolveFile: name => fixture.options.tree.file(name)?.logical ?? null });
    assert.equal(old.missing.length, 1);
    assert.equal(old.missing[0].root, 'libnetd_client.so');
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('a required ARM32 vendor gap keeps framework probing and all ARM64 diagnostics available', async () => {
  const fixture = namespaceProbeFixture();
  try {
    fixture.remove('/system_ext/lib/vayu-vendor-runtime/libvayu_unwind_compat.so');
    const calls = [];
    await diagnoseConditionalScenario({ ...fixture.options, prepareAndRun: async (abi, expectations) => calls.push([abi.abi, Object.keys(expectations)]) });
    const { scenario } = fixture.options;
    assert.deepEqual(calls, [['ELF32-machine40', ['framework']], ['ELF64-machine183', ['framework', 'vendor']]]);
    assert.equal(scenario.closures.length, 4);
    assert.equal(scenario.runtimeBlockers.length, 1);
    assert.equal(scenario.runtimeBlockers[0].abi, 'ELF32-machine40');
    assert.equal(scenario.runtimeBlockers[0].role, 'vendor');
    const missing = scenario.closures.find(item => item.abi === 'ELF32-machine40' && item.role === 'vendor').missingExamples;
    assert.equal(missing[0].needed, 'libvayu_unwind_compat.so');
    assert.equal(scenario.findings.filter(item => item.kind === 'framework-direct-routing-gaps').length, 4);
    assert.equal(scenario.fixtureDiagnosticsPassed, false);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('an ARM32 compile or staged execution error retains its failure and does not suppress ARM64', async () => {
  const fixture = namespaceProbeFixture();
  try {
    const calls = [];
    await diagnoseConditionalScenario({ ...fixture.options, prepareAndRun: async abi => {
      calls.push(abi.abi);
      if (abi.directory === 'lib') throw new Error('injected ARM32 build failure');
    } });
    const { scenario } = fixture.options;
    assert.deepEqual(calls, ['ELF32-machine40', 'ELF64-machine183']);
    assert.equal(scenario.closures.length, 4);
    assert.deepEqual(scenario.runtimeBlockers, [{ abi: 'ELF32-machine40', role: null, phase: 'fixture', message: 'injected ARM32 build failure' }]);
    assert.match(scenario.runtimeBlocker, /injected ARM32 build failure/);
    assert.equal(scenario.fixtureDiagnosticsPassed, false);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('a real DT_NEEDED netd request stays required even when libc startup can reach its provider', async () => {
  const fixture = namespaceProbeFixture();
  try {
    for (const directory of ['lib', 'lib64']) fixture.files.get(`/system_ext/${directory}/vayu-vendor-runtime/libc++.so`).needed.push('libnetd_client.so');
    const calls = [];
    await diagnoseConditionalScenario({ ...fixture.options, prepareAndRun: async (abi, expectations) => calls.push(Object.keys(expectations)) });
    const { scenario } = fixture.options;
    assert.deepEqual(calls, [['framework'], ['framework']]);
    assert.equal(scenario.runtimeBlockers.length, 2);
    for (const closure of scenario.closures.filter(item => item.role === 'vendor')) {
      assert.equal(closure.missingEdges, 1);
      assert.equal(closure.missingExamples[0].needed, 'libnetd_client.so');
      assert.equal(closure.missingExamples[0].namespace, 'default');
    }
    assert.ok(scenario.findings.filter(item => item.kind === 'libc-optional-startup').every(item => item.callerClosure.missingEdges === 0));
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('missing startup dependencies and an unresolved libc caller remain explicit and block a representative fixture', async () => {
  const fixture = namespaceProbeFixture();
  try {
    fixture.remove('/system/lib/libnetd_dependency.so');
    fixture.remove('/system/lib64/libnetd_dependency.so');
    const calls = [];
    await diagnoseConditionalScenario({ ...fixture.options, prepareAndRun: async abi => calls.push(abi.abi) });
    const { scenario } = fixture.options;
    assert.deepEqual(calls, []);
    assert.equal(scenario.runtimeBlockers.length, 4);
    assert.ok(scenario.closures.every(item => item.missingEdges === 0));
    assert.ok(scenario.findings.filter(item => item.kind === 'libc-optional-startup').every(item => item.callerClosure.missingExamples[0].needed === 'libnetd_dependency.so'));
    const unresolved = probeNamespaceClosures({ section: scenario.models[0].model, abi: 'ELF32-machine40',
      inspect: filename => filename.endsWith('/libc.so') ? null : fixture.options.inspect(filename),
      resolveFile: name => fixture.options.tree.file(name)?.logical ?? null });
    assert.equal(unresolved.startup.caller, null);
    assert.equal(unresolved.startup.closure, null);
    assert.match(unresolved.startup.callerResolutionBlocker, /Unique required libc/);
    assert.ok(unresolved.required.missing.length > 0);
    const ns = (name, search, links = []) => ({ name, search: [search], permitted: [], whitelisted: [], links, isolated: false });
    const ambiguousFiles = new Map([
      ['/default/libc++.so', ['libc.so']], ['/default/libc.so', []], ['/default/libdl.so', []], ['/default/libm.so', []],
      ['/other/liblog.so', ['libc.so']], ['/other/libc.so', []],
    ].map(([filename, needed]) => [filename, { path: filename, abi: 'ELF32-machine40', soname: path.posix.basename(filename), needed }]));
    const ambiguous = probeNamespaceClosures({ abi: 'ELF32-machine40', section: { namespaces: {
      default: ns('default', '/default', [{ target: 'other', all: false, shared: ['liblog.so'] }]), other: ns('other', '/other'),
    } }, inspect: filename => ambiguousFiles.get(filename), resolveFile: filename => ambiguousFiles.has(filename) ? filename : null });
    assert.equal(ambiguous.required.missing.length, 0);
    assert.equal(ambiguous.required.nodes.filter(item => item.soname === 'libc.so').length, 2);
    assert.equal(ambiguous.startup.caller, null);
    assert.equal(ambiguous.startup.closure, null);
    assert.equal(scenario.fixtureDiagnosticsPassed, false);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('Q SKU replay keeps actual unknown separate from absent and a value branch reads image files in order', () => {
  const vendorBranch = 'ro.vendor.build.version.sdk=30\n';
  const odmBranch = 'ro.vndk.version=29\n';
  const read = propertyReader({ '/system/etc/prop.default': 'ro.debuggable=0\n', '/system/build.prop': 'ro.build.version.sdk=29\n',
    '/vendor/default.prop': 'ro.vndk.version=30\n', '/vendor/build.prop': `import /vendor/build_\${${sku}}.prop\n`,
    '/vendor/build_vayu.prop': vendorBranch, '/odm/etc/build.prop': `import /odm/etc/build_\${${sku}}.prop\n`,
    '/odm/etc/build_vayu.prop': odmBranch });
  const result = conditionalScenarios(read, 30, 'vayu');
  assert.equal(result.actual.bootPropertyStates[sku].state, 'unknown');
  assert.deepEqual(result.scenarios.map(item => item.id), ['hypothetical-sku-absent', 'hypothetical-sku-value']);
  const absent = result.scenarios[0], value = result.scenarios[1];
  assert.equal(absent.bootAssumption.state, 'absent');
  assert.equal(absent.diagnosticEligible, true);
  assert.equal(absent.properties[sku], undefined);
  assert.equal(absent.properties[sku], undefined);
  assert.equal(value.bootAssumption.value, 'vayu');
  assert.equal(value.assumptionOrigin.candidateCarryoverIsAssumption, true);
  assert.equal(value.assumptionOrigin.currentPhoneObservedSku, 'vayu');
  assert.equal(value.assumptionOrigin.currentPhoneObservationIsCandidateProof, false);
  assert.equal(value.properties['ro.vndk.version'], '29');
  assert.deepEqual(value.propertyOrigins['ro.vndk.version'].path, '/odm/etc/build_vayu.prop');
  assert.equal(value.propertyOrigins['ro.vndk.version'].sha256, '4b1f8d0354a2c4cc76d98d1cc3b181f1d25b5fc213aee982b8c34b359c2f9639');
  const vayuDecisions = result.branches.find(item => item.id === 'hypothetical-sku-value').replay.importDecisions;
  assert.deepEqual(vayuDecisions.filter(item => item.action === 'load-expanded-file').map(item => item.target), ['/vendor/build_vayu.prop', '/odm/etc/build_vayu.prop']);
  assert.deepEqual(result.branches.find(item => item.id === 'hypothetical-sku-absent').replay.importDecisions
    .filter(item => item.action === 'q-expansion-error-import-not-opened').map(item => item.expansion.reason),
  ['property-absent-without-default', 'property-absent-without-default']);
});

test('missing supplied SKU files stay blocked and no empty or guessed import path is opened', () => {
  const requested = [];
  const source = propertyReader({ '/system/etc/prop.default': 'ro.debuggable=0\n', '/vendor/default.prop': 'ro.vndk.version=30\n',
    '/vendor/build.prop': `import /vendor/build_\${${sku}}.prop\n`, '/odm/etc/build.prop': `import /odm/etc/build_\${${sku}}.prop\n` });
  const result = conditionalScenarios(filename => { requested.push(filename); return source(filename); }, 30, 'vayu');
  assert.equal(result.actual.bootPropertyStates[sku].state, 'unknown');
  const value = result.scenarios.find(item => item.id === 'hypothetical-sku-value');
  assert.equal(value.diagnosticEligible, false);
  assert.equal(value.conditionalReplayComplete, false);
  assert.equal(requested.includes('/vendor/build_.prop'), false);
  assert.equal(requested.includes('/odm/etc/build_.prop'), false);
  assert.ok(result.branches.find(item => item.id === value.id).replay.unresolved.some(item => item.kind === 'unavailable-property-import'));
});

test('actual pinned small reports pass complete validation without opening any image', { skip: !process.env.RELOCATED_NAMESPACE_AUDIT_INPUT }, () => {
  const root = process.env.RELOCATED_NAMESPACE_AUDIT_INPUT;
  const members = ['allocation/partition-assembly.json', 'allocation/source-integrity.json',
    'relocation/system-ext-runtime-relocation.json', 'system/system-assembly.json', 'vendor/vendor-assembly.json', 'baseline/rom-namespace-audit.json'];
  const loaded = Object.fromEntries(members.map(member => [member, fs.readFileSync(path.join(root, member))]));
  const contract = loaded['allocation/partition-assembly.json'];
  const manifestPath = path.join(root, 'components/partition-manifest.json');
  loaded['components/partition-manifest.json'] = fs.existsSync(manifestPath) ? fs.readFileSync(manifestPath) : contract;
  const sources = decodeSourceReports(loaded);
  assert.equal(sources.system.changes.length, 586);
  assert.equal(validateSources(sources).length, 586);
  const historical = sources.baseline.scenarios.find(item => item.id === 'hypothetical-sku-absent').runtimeResults.filter(item => item.mode === 'baseline');
  assert.equal(historical.length, 4);
  for (const observation of historical) {
    const directory = observation.abi === 'ELF32-machine40' ? 'lib' : 'lib64';
    assert.equal(observation.passed, true);
    assert.ok(observation.diagnostics.includes(`ROM_NAMESPACE_LOADED /system/${directory}/libnetd_client.so`));
    const identity = sources.baseline.donorRuntimeIdentities.find(item => item.requested === `/system/${directory}/libc.so`);
    assert.match(identity.sha256, /^[a-f0-9]{64}$/);
    assert.ok(observation.diagnostics.includes(`ROM_NAMESPACE_PROVIDER shared-bionic ${identity.resolved}`));
  }
  for (const mutate of [
    vendor => { vendor.run = '48000000000'; },
    vendor => { vendor.commit = '0'.repeat(40); },
    vendor => { vendor.changes[0].sha256 = 'f'.repeat(64); },
  ]) {
    const changed = decodeSourceReports(loaded);
    mutate(changed.vendor);
    assert.throws(() => validateSources(changed));
  }
});

test('fixture success requires donor libc and startup netd identities as well as canonical providers and controls', () => {
  const scenario = { id: 'hypothetical-sku-value', hypothetical: true,
    properties: { 'ro.vndk.version': '30', 'ro.vndk.lite': 'false', 'ro.build.version.sdk': '29' },
    bootAssumption: { property: sku, state: 'value', value: 'vayu' } };
  const expectation = { config: '/system/etc/ld.config.30.txt', cxx: '/system_ext/lib64/vayu-vendor-runtime/libc++.so',
    log: '/system_ext/lib64/vayu-vendor-runtime/liblog.so', bridge: true,
    bionic: '/apex/com.android.runtime/lib64/bionic/libc.so', netd: '/system/lib64/libnetd_client.so' };
  const stdout = [
    'ROM_NAMESPACE_PROPERTY ro.vndk.version=30', 'ROM_NAMESPACE_PROPERTY_PRESENT ro.vndk.version=1',
    'ROM_NAMESPACE_PROPERTY ro.vndk.lite=false', 'ROM_NAMESPACE_PROPERTY_PRESENT ro.vndk.lite=1',
    'ROM_NAMESPACE_PROPERTY ro.build.version.sdk=29', 'ROM_NAMESPACE_PROPERTY_PRESENT ro.build.version.sdk=1',
    `ROM_NAMESPACE_BOOT_PROPERTY ${sku}=vayu`, `ROM_NAMESPACE_BOOT_PROPERTY_PRESENT ${sku}=1`,
    `ROM_NAMESPACE_PROVIDER cxx ${expectation.cxx}`, `ROM_NAMESPACE_PROVIDER log ${expectation.log}`,
    `ROM_NAMESPACE_PROVIDER shared-bionic ${expectation.bionic}`, `ROM_NAMESPACE_LOADED ${expectation.netd}`,
    'ROM_NAMESPACE_TRANSITIVE unwind-bridge-already-loaded', 'ROM_NAMESPACE_DENIAL outside-file namespace-accessibility',
    'ROM_NAMESPACE_DENIAL private-cxx namespace-accessibility', 'ROM_NAMESPACE_SUBSET_PASS', '',
  ].join('\n');
  const stderr = `openat(AT_FDCWD,"${expectation.config}",O_RDONLY|O_CLOEXEC) = 3\n`;
  const run = { status: 0, stdout, stderr, properties: { ...scenario.properties, [sku]: 'vayu' } };
  const success = fixturePassed(run, scenario, expectation, 'vendor');
  assert.equal(success.passed, true);
  assert.equal(success.providerPathsObserved, true);
  assert.equal(success.bridgeObserved, true);
  assert.equal(success.donorBionicObserved, true);
  assert.equal(success.startupAutoLoadObserved, true);
  assert.equal(fixturePassed({ ...run, stdout: stdout.replace(expectation.cxx, '/system/lib64/libc++.so') }, scenario, expectation, 'vendor').passed, false);
  assert.equal(fixturePassed({ ...run, stdout: stdout.replace('TRANSITIVE unwind-bridge-already-loaded', 'TRANSITIVE absent') }, scenario, expectation, 'vendor').passed, false);
  assert.equal(fixturePassed({ ...run, stderr: stderr.replace('= 3', '= -1 errno=2') }, scenario, expectation, 'vendor').selectedConfigRead, false);
  assert.equal(fixturePassed({ ...run, stdout: stdout.replace(expectation.netd, '/system_ext/lib64/libnetd_client.so') }, scenario, expectation, 'vendor').passed, false);
  assert.equal(fixturePassed({ ...run, stdout: stdout.replace(expectation.bionic, '/system_ext/lib64/libc.so') }, scenario, expectation, 'vendor').passed, false);
  assert.equal(fixturePassed(run, scenario, { ...expectation, netd: undefined }, 'vendor').passed, false);
  assert.equal(fixturePassed(run, scenario, { ...expectation, bionic: undefined }, 'vendor').passed, false);
});

test('historical expectations preserve before paths and convert only private provider paths', () => {
  const baseline = { scenarios: [{ id: 'hypothetical-sku-absent', runtimeResults: [
    { abi: 'ELF64-machine183', role: 'vendor', mode: 'baseline', passed: true,
      expected: { config: '/system/etc/ld.config.30.txt', cxx: '/system/lib64/vayu-vendor-runtime/libc++.so',
        log: '/system/lib64/vayu-vendor-runtime/liblog.so', bridge: true } },
  ] }] };
  const result = historicalExpectation(baseline, 'ELF64-machine183', 'vendor');
  assert.equal(result.before.cxx, '/system/lib64/vayu-vendor-runtime/libc++.so');
  assert.equal(result.after.cxx, '/system_ext/lib64/vayu-vendor-runtime/libc++.so');
  assert.equal(result.after.bridge, true);
  assert.throws(() => historicalExpectation({ scenarios: [] }, 'ELF64-machine183', 'vendor'));
});

test('post-probe integrity, fsck, cache or cleanup failure prevents a successful report', () => {
  for (const boundary of ['input hash', 'read-only fsck', 'stock control cache', 'unmount cleanup']) {
    const report = { status: 'conditional-relocated-subsets-passed-option-unselected-rom-unvalidated',
      limitedRelocatedSubsetDiagnosticsCompleted: true, readyToPackage: true, namespaceValidated: true };
    finalizeRelocatedReport(report, new Error(`${boundary} failed after probes passed`));
    assert.equal(report.status, 'conditional-relocated-subsets-blocked-rom-unvalidated');
    assert.equal(report.limitedRelocatedSubsetDiagnosticsCompleted, false);
    assert.equal(report.failure.message, `${boundary} failed after probes passed`);
    assert.equal(report.readyToPackage, false);
    assert.equal(report.namespaceValidated, false);
  }
});

function finalOutputFixture() {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'relocated-final-output-'));
  const report = initialRelocatedReport(runner.env);
  report.status = 'conditional-relocated-subsets-passed-option-unselected-rom-unvalidated';
  report.limitedRelocatedSubsetDiagnosticsCompleted = true;
  report.scenarios = [{ id: 'fixture-diagnostic', fixtureDiagnosticsPassed: true }];
  report.partialDiagnostic = { providersChecked: 586 };
  return { work, report, reportPath: path.join(work, 'relocated-namespace-audit.json'), summaryPath: path.join(work, 'summary.md') };
}

function assertBlockedOutputReport(fixture) {
  const persisted = JSON.parse(fs.readFileSync(fixture.reportPath, 'utf8'));
  assert.equal(persisted.status, 'conditional-relocated-subsets-blocked-rom-unvalidated');
  assert.equal(persisted.limitedRelocatedSubsetDiagnosticsCompleted, false);
  for (const [gate, closed] of Object.entries(CLOSED_GATES)) assert.equal(persisted[gate], closed, gate);
  assert.deepEqual(persisted.scenarios, fixture.report.scenarios);
  assert.deepEqual(persisted.partialDiagnostic, { providersChecked: 586 });
  return persisted;
}

function assertBlockedOutputSummary(fixture) {
  const summary = fs.readFileSync(fixture.summaryPath, 'utf8');
  assert.match(summary, /completed=false/);
  assert.match(summary, /Blocked:/);
  assert.doesNotMatch(summary, /completed=true/);
  return summary;
}

test('successful final output preserves limited diagnostics with all ROM gates closed', () => {
  const fixture = finalOutputFixture();
  try {
    fixture.report.scenarios[0].findings = [{ kind: 'framework-direct-routing-gaps', abi: 'ELF32-machine40', namespace: 'sphal',
      roots: 293, rootsWithGaps: 258, providerSelectionMismatches: 293, status: 'blocked-direct-root-closure' }];
    assert.equal(writeFinalRelocatedOutputs(fixture.report, undefined, fixture), undefined);
    const persisted = JSON.parse(fs.readFileSync(fixture.reportPath, 'utf8'));
    assert.equal(persisted.status, fixture.report.status);
    assert.equal(persisted.limitedRelocatedSubsetDiagnosticsCompleted, true);
    for (const [gate, closed] of Object.entries(CLOSED_GATES)) assert.equal(persisted[gate], closed, gate);
    assert.match(fs.readFileSync(fixture.summaryPath, 'utf8'), /completed=true/);
    assert.match(fs.readFileSync(fixture.summaryPath, 'utf8'), /258\/293 roots with closure gaps.*293 relocated-provider selection mismatches \(blocked-direct-root-closure\)/);
    assert.equal(persisted.finalOutputFailures, undefined);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('existing post-probe failure closes state before the first summary, including host-only reporting', () => {
  for (const hostPrerequisitesOnly of [false, true]) {
    const fixture = finalOutputFixture();
    try {
      fixture.report.hostPrerequisites = { ready: true };
      const failure = new Error('post-probe input hash failed');
      const writeFileSync = (filename, contents) => {
        assert.equal(fixture.report.limitedRelocatedSubsetDiagnosticsCompleted, false);
        assert.doesNotMatch(contents, /completed=true/);
        fs.writeFileSync(filename, contents);
      };
      assert.equal(writeFinalRelocatedOutputs(fixture.report, failure, { ...fixture, writeFileSync, hostPrerequisitesOnly }), failure);
      assert.equal(assertBlockedOutputReport(fixture).failure.message, failure.message);
      const summary = fs.readFileSync(fixture.summaryPath, 'utf8');
      assert.match(summary, /Blocked: post-probe input hash failed/);
      if (!hostPrerequisitesOnly) assertBlockedOutputSummary(fixture);
    } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
  }
});

for (const boundary of ['before write', 'partial write', 'write then throw']) test(`summary ${boundary} failure replaces stale success even when JSON writes succeed`, () => {
  const fixture = finalOutputFixture();
  try {
    fs.writeFileSync(fixture.summaryPath, 'stale completed=true\n');
    let summaryAttempts = 0, reportAttempts = 0;
    const diagnostics = [];
    const writeFileSync = (filename, contents) => {
      if (filename === fixture.summaryPath && ++summaryAttempts === 1) {
        if (boundary === 'partial write') fs.writeFileSync(filename, contents.slice(0, 150));
        if (boundary === 'write then throw') fs.writeFileSync(filename, contents);
        throw new Error('injected summary write failure');
      }
      if (filename === fixture.reportPath) reportAttempts++;
      fs.writeFileSync(filename, contents);
    };

    const failure = writeFinalRelocatedOutputs(fixture.report, undefined, { ...fixture, writeFileSync, diagnostic: message => diagnostics.push(message) });
    const persisted = assertBlockedOutputReport(fixture);
    assert.equal(failure.message, 'Final summary write failed: injected summary write failure');
    assert.deepEqual(persisted.finalOutputFailures, [{ output: 'summary', attempt: 1, message: 'injected summary write failure' }]);
    assertBlockedOutputSummary(fixture);
    assert.equal(summaryAttempts, 2);
    assert.equal(reportAttempts, 2);
    assert.deepEqual(diagnostics, []);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('report write then throw refreshes both outputs as blocked on retry', () => {
  const fixture = finalOutputFixture();
  try {
    let reportAttempts = 0;
    const writeFileSync = (filename, contents) => {
      fs.writeFileSync(filename, contents);
      if (filename === fixture.reportPath && ++reportAttempts === 1) throw new Error('injected report write failure');
    };
    const failure = writeFinalRelocatedOutputs(fixture.report, undefined, { ...fixture, writeFileSync });
    assert.equal(failure.message, 'Final report write failed: injected report write failure');
    const persisted = assertBlockedOutputReport(fixture);
    assert.deepEqual(persisted.finalOutputFailures, [{ output: 'report', attempt: 1, message: 'injected report write failure' }]);
    assertBlockedOutputSummary(fixture);
    assert.equal(reportAttempts, 2);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('summary retry exhaustion removes success contents while JSON records the blocked result', () => {
  const fixture = finalOutputFixture();
  try {
    const diagnostics = [];
    let summaryAttempts = 0;
    const writeFileSync = (filename, contents) => {
      if (filename === fixture.summaryPath) {
        if (++summaryAttempts === 1) fs.writeFileSync(filename, contents);
        throw new Error('summary storage unavailable');
      }
      fs.writeFileSync(filename, contents);
    };
    assert.ok(writeFinalRelocatedOutputs(fixture.report, undefined, { ...fixture, writeFileSync, diagnostic: message => diagnostics.push(message) }));
    const persisted = assertBlockedOutputReport(fixture);
    assert.deepEqual(persisted.finalOutputFailures.map(item => [item.output, item.attempt]), [['summary', 1], ['summary', 2]]);
    assert.equal(fs.existsSync(fixture.summaryPath), false);
    assert.equal(summaryAttempts, 2);
    assert.equal(diagnostics.length, 1);
    assert.match(diagnostics[0], /summary output was not confirmed.*partial or stale file was removed/);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('failed stale-summary removal is explicit and bounded, with a blocked JSON report', () => {
  const fixture = finalOutputFixture();
  try {
    fs.writeFileSync(fixture.summaryPath, 'stale completed=true\n');
    const diagnostics = [];
    const writeFileSync = (filename, contents) => {
      if (filename === fixture.summaryPath) throw new Error('summary storage unavailable');
      fs.writeFileSync(filename, contents);
    };
    const removeFileSync = () => { throw new Error('removal denied'.repeat(1000)); };
    assert.ok(writeFinalRelocatedOutputs(fixture.report, undefined, { ...fixture, writeFileSync, removeFileSync, diagnostic: message => diagnostics.push(message) }));
    const persisted = assertBlockedOutputReport(fixture);
    assert.equal(persisted.finalOutputFailures.at(-1).output, 'summary removal');
    assert.ok(persisted.finalOutputFailures.every(item => item.message.length <= 300));
    assert.match(fs.readFileSync(fixture.summaryPath, 'utf8'), /completed=true/);
    assert.equal(diagnostics.length, 1);
    assert.ok(diagnostics[0].length <= 600);
    assert.match(diagnostics[0], /partial or stale file may remain because removal failed/);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('report retry exhaustion discards stale or partial JSON and emits bounded diagnostics', () => {
  const fixture = finalOutputFixture();
  try {
    fs.writeFileSync(fixture.reportPath, JSON.stringify(fixture.report));
    const diagnostics = [];
    let reportAttempts = 0;
    const writeFileSync = (filename, contents) => {
      if (filename === fixture.reportPath) {
        reportAttempts++;
        fs.writeFileSync(filename, '{"partial":');
        throw new Error('report storage unavailable '.repeat(1000));
      }
      fs.writeFileSync(filename, contents);
    };
    assert.ok(writeFinalRelocatedOutputs(fixture.report, undefined, { ...fixture, writeFileSync, diagnostic: message => diagnostics.push(message) }));
    assert.equal(fs.existsSync(fixture.reportPath), false);
    assert.equal(fixture.report.limitedRelocatedSubsetDiagnosticsCompleted, false);
    assert.deepEqual(fixture.report.finalOutputFailures.map(item => [item.output, item.attempt]), [['report', 1], ['report', 2]]);
    assert.ok(fixture.report.finalOutputFailures.every(item => item.message.length <= 300));
    assertBlockedOutputSummary(fixture);
    assert.equal(reportAttempts, 2);
    assert.equal(diagnostics.length, 1);
    assert.ok(diagnostics[0].length <= 600);
    assert.match(diagnostics[0], /report output was not confirmed.*partial or stale file was removed/);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('production finalization routes temporary-directory cleanup errors into blocked outputs and a failed exit', () => {
  const fixture = finalOutputFixture();
  try {
    const auditWork = path.join(fixture.work, 'audit-work'); fs.mkdirSync(auditWork);
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import { finishRelocatedAudit } from ${JSON.stringify(new URL('../scripts/relocated-namespace-audit.mjs', import.meta.url).href)};
      finishRelocatedAudit(${JSON.stringify(fixture.report)}, undefined, {
        work: ${JSON.stringify(auditWork)}, mounted: [],
        removeWork() { throw new Error('injected temporary-directory cleanup failure'); },
        reportPath: ${JSON.stringify(fixture.reportPath)}, summaryPath: ${JSON.stringify(fixture.summaryPath)},
      });
    `], { encoding: 'utf8', timeout: 10000 });
    assert.equal(child.error, undefined);
    assert.equal(child.signal, null);
    assert.equal(child.status, 1, child.stderr);
    const persisted = assertBlockedOutputReport(fixture);
    assert.equal(persisted.cleanup.temporaryDirectoryRemoved, false);
    assert.deepEqual(persisted.cleanup.errors, ['Temporary audit directory removal failed: injected temporary-directory cleanup failure']);
    assert.equal(persisted.failure.message, 'Temporary audit directory cleanup failed');
    assertBlockedOutputSummary(fixture);
    assert.equal(fs.existsSync(auditWork), true);
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('production finalization keeps a failed exit when report storage is exhausted and claims no confirmed report', () => {
  const fixture = finalOutputFixture();
  try {
    const auditWork = path.join(fixture.work, 'audit-work'); fs.mkdirSync(auditWork);
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import * as fs from 'node:fs';
      import { finishRelocatedAudit } from ${JSON.stringify(new URL('../scripts/relocated-namespace-audit.mjs', import.meta.url).href)};
      finishRelocatedAudit(${JSON.stringify(fixture.report)}, undefined, {
        work: ${JSON.stringify(auditWork)}, mounted: [],
        reportPath: ${JSON.stringify(fixture.reportPath)}, summaryPath: ${JSON.stringify(fixture.summaryPath)},
        writeFileSync(filename, contents) {
          if (filename === ${JSON.stringify(fixture.reportPath)}) throw new Error('injected unavailable report storage '.repeat(1000));
          fs.writeFileSync(filename, contents);
        },
      });
    `], { encoding: 'utf8', timeout: 10000 });
    assert.equal(child.error, undefined);
    assert.equal(child.signal, null);
    assert.equal(child.status, 1);
    assert.equal(fs.existsSync(auditWork), false);
    assert.equal(fs.existsSync(fixture.reportPath), false);
    assertBlockedOutputSummary(fixture);
    assert.match(child.stderr, /report output was not confirmed/);
    assert.ok(child.stderr.length <= 601, child.stderr.length);
    assert.equal(child.stdout, '');
  } finally { fs.rmSync(fixture.work, { recursive: true, force: true }); }
});

test('read-only mount report requires the pinned loop backing image and read-only ext4 flags', () => {
  const mountinfo = '40 30 7:4 / /runner/view-system ro,nosuid,nodev,noexec,relatime - ext4 /dev/loop4 ro\n';
  const evidence = readOnlyMountEvidence(mountinfo, { system: '/runner/view-system' }, { system: '/runner/input/system.img' }, () => '/runner/input/system.img');
  assert.equal(evidence[0].backingFile, '/runner/input/system.img');
  assert.equal(evidence[0].noloadRequested, true);
  assert.throws(() => readOnlyMountEvidence(mountinfo.replace(' ro,nosuid', ' rw,nosuid'), { system: '/runner/view-system' },
    { system: '/runner/input/system.img' }, () => '/runner/input/system.img'));
  assert.throws(() => readOnlyMountEvidence(mountinfo, { system: '/runner/view-system' }, { system: '/runner/input/other.img' },
    () => '/runner/input/system.img'));
});

test('staged mutation paths reject symlink traversal and remain inside the runner root', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'relocated-mutation-'));
  try {
    fs.mkdirSync(path.join(work, 'root/system/etc'), { recursive: true });
    fs.writeFileSync(path.join(work, 'root/system/etc/config'), 'config');
    assert.equal(mutationPath(path.join(work, 'root'), '/system/etc/config'), path.join(work, 'root/system/etc/config'));
    fs.symlinkSync('/tmp', path.join(work, 'root/host-link'));
    assert.throws(() => mutationPath(path.join(work, 'root'), '/host-link/config'), /cannot follow/);
    assert.throws(() => mutationPath(path.join(work, 'root'), '/../outside'));
    assert.throws(() => mutationPath(path.join(work, 'root'), '/'));
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('workflow preflights runner before apt and large inputs, pins provenance, restores only controls and always uploads reports', () => {
  const workflow = fs.readFileSync(new URL('../.github/workflows/relocated-namespace-audit.yml', import.meta.url), 'utf8');
  const preguard = workflow.indexOf('name: Guard the selected hosted runner');
  const install = workflow.indexOf('sudo apt-get install');
  const host = workflow.indexOf('node scripts/relocated-namespace-audit.mjs --host-prerequisites-only');
  const firstDownload = workflow.indexOf('uses: actions/download-artifact@v4');
  const cache = workflow.indexOf('uses: actions/cache/restore@v4');
  assert.ok(preguard >= 0 && preguard < install);
  assert.ok(install < host && host < firstDownload && host < cache);
  for (const pin of [RELOCATED_PINS.allocationRun, RELOCATED_PINS.relocationCommit, RELOCATED_PINS.systemCommit,
    RELOCATED_PINS.vendorRun, RELOCATED_PINS.baselineCommit, 'vayu-a10-partition-components-not-flashable',
    'vayu-a10-system-ext-runtime-relocation-components-not-flashable', 'vayu-a10-vendor-assembly-reports']) assert.ok(workflow.includes(pin), pin);
  assert.ok(workflow.includes('HYPOTHETICAL_BOOT_SKU: vayu'));
  assert.match(workflow, /if: always\(\)[\s\S]*?name: vayu-a10-relocated-namespace-reports/);
  assert.match(workflow, /if: always\(\)[\s\S]*?name: vayu-a10-relocated-namespace-evidence/);
  assert.equal(workflow.includes('gh workflow run'), false);
  assert.equal(workflow.includes('phone'), false);
});
