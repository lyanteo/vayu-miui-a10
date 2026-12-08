import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { auditDependencyClosure, evaluateParserResults, findCompiler, HIDL_HELPER_EXPORTS, HIDL_HELPER_SONAME,
  NDK_REVISION, PARSER_RUNTIME_INFO_SYMBOLS, parseExecution, parseHidlHelperControls, parseModelControls, projectParserScope, projectParserSource,
  syntheticFixtures, validateHidlHelper, validateParserScope } from '../scripts/build-vintf-backport.mjs';

const arm64 = 'ELF64-machine183';
const arm32 = 'ELF32-machine40';

test('VINTF toolchain selection requires the pinned NDK and rejects missing, mislabeled or ambiguous revisions', () => {
  const sdk = fs.mkdtempSync(path.join(tmpdir(), 'vintf-ndk-selection-'));
  const prepare = (name, properties) => {
    const ndk = path.join(sdk, 'ndk', name);
    const compiler = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++');
    fs.mkdirSync(path.dirname(compiler), { recursive: true });
    fs.writeFileSync(compiler, 'test placeholder; never executed');
    fs.writeFileSync(path.join(ndk, 'source.properties'), properties);
    return { ndk, compiler };
  };
  try {
    prepare('99.0.0', 'Pkg.Revision = 99.0.0\n');
    assert.throws(() => findCompiler({ sdk, ndkHome: null }), /Pinned Android NDK .* not found/);
    const selected = prepare(NDK_REVISION, `Pkg.Desc = Android NDK\nPkg.Revision = ${NDK_REVISION}\n`);
    assert.equal(findCompiler({ sdk, ndkHome: null }).compiler, selected.compiler);
    assert.equal(findCompiler({ sdk, ndkHome: selected.ndk }).revision, NDK_REVISION);
    for (const properties of ['Pkg.Revision = 99.0.0\n', 'Pkg.Desc = Android NDK\n',
      `Pkg.Revision = ${NDK_REVISION}\nPkg.Revision = ${NDK_REVISION}\n`]) {
      fs.writeFileSync(path.join(selected.ndk, 'source.properties'), properties);
      assert.throws(() => findCompiler({ sdk, ndkHome: selected.ndk }), /revision differs/);
    }
  } finally { fs.rmSync(sdk, { recursive: true, force: true }); }
});

function elf(name, needed = [], imports = [], exports = [], abi = arm64) {
  return { path: `/fixture/${name}`, name, soname: name, abi, needed,
    imports: imports.map(item => typeof item === 'string' ? item : item.name),
    exports: exports.map(item => typeof item === 'string' ? item : item.name),
    versionedImports: imports.map(item => typeof item === 'string' ? { name: item, version: null } : item),
    versionedExports: exports.map(item => typeof item === 'string' ? { name: item, version: null, default: true } : item),
    sha256: 'a'.repeat(64) };
}

test('VINTF backport audit checks donor transitives and cannot borrow unrelated or other-ABI exports', () => {
  const root = elf('parser.so', ['libbase.so'], ['base_api']);
  const base = elf('libbase.so', ['libc.so'], ['bionic_r_api'], ['base_api']);
  const libc = elf('libc.so');
  const unrelated = elf('unrelated.so', [], [], ['bionic_r_api']);
  const wrongAbi = elf('libc.so', [], [], ['bionic_r_api'], arm32);
  const result = auditDependencyClosure(root, [base, libc, unrelated, wrongAbi]);
  assert.equal(result.passed, false);
  assert.deepEqual(result.symbolGaps, [{ requester: '/fixture/libbase.so', name: 'bionic_r_api', version: null }]);
  assert.deepEqual(result.libraries.map(item => item.name), ['parser.so', 'libbase.so', 'libc.so']);
  assert.equal(auditDependencyClosure(root, [base, elf('libc.so', [], [], ['bionic_r_api'])]).passed, true);
  assert.equal(result.namespaceValidated, false);
  assert.equal(result.abiLayoutValidated, false);
});

test('VINTF backport dependency versions, missing SONAMEs and ambiguous providers remain separate failures', () => {
  const root = elf('parser.so', ['libbase.so'], [{ name: 'base_api', version: 'LIBBASE_R' }]);
  assert.equal(auditDependencyClosure(root, [elf('libbase.so', [], [], [{ name: 'base_api', version: 'LIBBASE_Q', default: true }])]).passed, false);
  // Preserve the Android-linker rule used by the corrected inventory parser.
  assert.equal(auditDependencyClosure(root, [elf('libbase.so', [], [], ['base_api'])]).passed, true);
  const missing = auditDependencyClosure(root, [elf('libbase.so', [], [], ['base_api'], arm32)]);
  assert.deepEqual(missing.missingDependencies, [{ requester: '/fixture/parser.so', name: 'libbase.so' }]);
  assert.throws(() => auditDependencyClosure(root, [elf('libbase.so'), elf('libbase.so')]), /Ambiguous/);
});

test('R FqInstance helper exports only the two additions and retains the original donor dependency closure', () => {
  const helper = elf(HIDL_HELPER_SONAME, ['libhidl-gen-utils.so'], ['fqname_api'], HIDL_HELPER_EXPORTS);
  const hidl = elf('libhidl-gen-utils.so', ['libbase.so'], ['base_api'], ['fqname_api']);
  assert.equal(validateHidlHelper(helper, arm64), true);
  for (const bad of [{ ...helper, abi: arm32 }, { ...helper, soname: 'libhidl-gen-utils.so' },
    { ...helper, needed: [] }, { ...helper, versionedImports: [{ name: '_ZNSt6__ndk1_fake', version: null }] },
    { ...helper, exports: [...helper.exports, '_ZN7android10FqInstance6stringEv'] },
    { ...helper, versionedExports: helper.versionedExports.slice(1) },
    { ...helper, versionedExports: [...helper.versionedExports, { name: '_ZN7android10FqInstance6stringEv', version: null }] },
    { ...helper, versionedExports: helper.versionedExports.map(item => ({ ...item, version: 'HIDL_R' })) },
  ]) assert.equal(validateHidlHelper(bad, arm64), false);
  const root = elf('parser.so', [HIDL_HELPER_SONAME], HIDL_HELPER_EXPORTS);
  const missingTransitive = auditDependencyClosure(root, [helper, hidl, elf('libbase.so')]);
  assert.deepEqual(missingTransitive.symbolGaps, [{ requester: '/fixture/libhidl-gen-utils.so', name: 'base_api', version: null }]);
  assert.equal(auditDependencyClosure(root, [helper, hidl, elf('libbase.so', [], [], ['base_api'])]).passed, true);
  assert.equal(auditDependencyClosure(root, [hidl, elf('libbase.so', [], [], ['base_api'])]).passed, false);
});

test('parser source projection removes only the bounded RuntimeInfo diagnostic formatter', () => {
  // Exact function from pinned R parse_string.cpp (AOSP, Apache-2.0).
  const removed = String.raw`std::string dump(const RuntimeInfo& ki, bool verbose) {
    std::ostringstream oss;

    oss << "kernel = " << ki.osName() << "/" << ki.nodeName() << "/" << ki.osRelease() << "/"
        << ki.osVersion() << "/" << ki.hardwareId() << ";" << ki.mBootAvbVersion << "/"
        << ki.mBootVbmetaAvbVersion << ";"
        << "kernelSepolicyVersion = " << ki.kernelSepolicyVersion() << ";";

    if (verbose) {
        oss << "\n\ncpu info:\n" << ki.cpuInfo();
    }

    oss << "\n#CONFIG's loaded = " << ki.kernelConfigs().size() << ";\n";

    if (verbose) {
        for (const auto& pair : ki.kernelConfigs()) {
            oss << pair.first << "=" << pair.second << "\n";
        }
    }

    return oss.str();
}`;
  const prefix = 'std::string dump(const HalManifest &vm) { return vm.string(); }\n\n';
  const suffix = '\n\nstd::string toFQNameString(const std::string& value) { return value; }\n'
    + 'bool parse(const std::string& s, FqInstance* fqInstance) { return fqInstance->setTo(s); }\n';
  const source = prefix + removed + suffix;
  const projection = projectParserScope(source);
  assert.equal(projection.removedFunction, 'dump(const RuntimeInfo&, bool)');
  assert.equal(projection.source.includes('RuntimeInfo'), false);
  assert.equal(projection.source.includes('dump(const HalManifest &vm)'), true);
  assert.equal(projection.source.includes('toFQNameString'), true);
  assert.notEqual(projection.originalSha256, projection.projectedSha256);
  assert.equal(projection.removedSha256.length, 64);
  assert.equal(projection.source, prefix + suffix);
  assert.equal(projection.removedSource, removed);
  assert.equal(projection.removedBytes, 712);
  assert.equal(projection.allOtherSourceBytesPreserved, true);
  assert.equal(source.slice(0, projection.start) + projection.removedSource + source.slice(projection.end), source);
  for (const invalid of [source.replace('ki.cpuInfo()', 'ki.notInPinnedSource()'),
    `${source}\n${source.slice(source.indexOf('std::string dump(const RuntimeInfo'))}`,
    source.replace('\n\nstd::string toFQNameString', '\n\nnamespace changed'),
    source.replace('std::string dump(const RuntimeInfo& ki, bool verbose) {', '')]) {
    assert.throws(() => projectParserScope(invalid), /RuntimeInfo|target|boundar|one pinned/);
  }
  // A valid tiny scope fixture cannot substitute for the complete pinned file.
  assert.throws(() => projectParserSource(source), /translation-unit source changed/);
  assert.throws(() => projectParserSource(null), /translation-unit source changed/);
});

test('parser ELF scope gate rejects any retained RuntimeInfo reference on imports or exports', () => {
  assert.equal(validateParserScope(elf('parser.so')), true);
  assert.equal(validateParserScope(elf('parser.so', [], [
    '_ZNK7android5vintf11RuntimeInfo6osNameEv',
  ])), false);
  assert.equal(validateParserScope(elf('parser.so', [], [], [
    '_ZNK7android5vintf11RuntimeInfo13kernelConfigsEv',
  ])), false);
  const parser = elf('parser.so');
  for (const symbol of [...PARSER_RUNTIME_INFO_SYMBOLS, '_ZN7android5vintf11RuntimeInfoUnreviewedEv']) {
    for (const item of [elf('parser.so', [], [symbol]), elf('parser.so', [], [], [symbol]),
      { ...parser, versionedImports: [{ name: symbol, version: 'VINTF_R' }] },
      { ...parser, versionedExports: [{ name: symbol, version: null }] }]) assert.equal(validateParserScope(item), false);
  }
  assert.equal(validateParserScope({}), false);
  assert.equal(validateParserScope(null), false);
});

test('Q/R FqInstance controls require matching layouts, every semantic check and one successful execution', () => {
  const value = { schema: 1, qLayout: [112, 8, 136, 8], rLayout: [112, 8, 136, 8], controls:
    ['layout', 'q-object-r-read', 'r-set-q-read', 'copy-round-trip', 'invalid-instance-pair', 'q-destroy']
      .map(name => ({ name, passed: true })) };
  const run = observation => ({ status: 0, signal: null, stdout: `VINTF_FQINSTANCE_CONTROL=${JSON.stringify(observation)}\n` });
  assert.equal(parseHidlHelperControls(run(value)).passed, true);
  for (const observation of [null, {}, { ...value, schema: 2 }, { ...value, qLayout: [112, 8, 136] },
    { ...value, qLayout: [112, 8, 144, 8] }, { ...value, qLayout: [112, 0, 136, 8] },
    { ...value, controls: [...value.controls.slice(0, 5), value.controls[0]] },
    { ...value, controls: value.controls.map(item => ({ ...item, passed: false })) },
  ]) assert.equal(parseHidlHelperControls(run(observation)).passed, false);
  const valid = run(value);
  for (const bad of [null, { ...valid, status: 1 }, { ...valid, signal: 'SIGSEGV' },
    { ...valid, error: new Error('ETIMEDOUT') }, { ...valid, stdout: valid.stdout + valid.stdout },
    { ...valid, stdout: 'VINTF_FQINSTANCE_CONTROL={bad}\n' },
  ]) assert.equal(parseHidlHelperControls(bad).passed, false);
});

test('VINTF result parser rejects absent, duplicate, malformed, crashed and timed-out observations', () => {
  const run = { status: 0, signal: null, stdout: 'VINTF_PARSER_RESULT=-17\n' };
  assert.equal(parseExecution(null, 'backport').executionPassed, false);
  assert.equal(parseExecution(undefined, 'donor').executionPassed, false);
  assert.equal(parseExecution(run, 'donor').parsed, true);
  assert.equal(parseExecution({ ...run, stdout: 'VINTF_PARSER_RESULT=-22\n' }, 'donor').parsed, false);
  assert.equal(parseExecution({ ...run, status: null, signal: 'SIGSEGV' }, 'donor').executionPassed, false);
  assert.equal(parseExecution({ ...run, stdout: run.stdout + run.stdout }, 'donor').executionPassed, false);
  const value = { schema: 1, parsed: true, typeMatches: true, instances: [
    { format: 'aidl', package: 'android.hardware.light', interface: 'ILights', instance: 'default' },
  ] };
  const backport = { status: 0, signal: null, stdout: `VINTF_BACKPORT_RESULT=${JSON.stringify(value)}\n` };
  assert.equal(parseExecution(backport, 'backport').executionPassed, true);
  for (const bad of [{ ...backport, status: null, error: new Error('ETIMEDOUT') },
    { ...backport, error: new Error('process error despite exit status') },
    { ...backport, stdout: backport.stdout + backport.stdout }, { ...backport, stdout: 'VINTF_BACKPORT_RESULT={bad}\n' },
    { ...backport, stdout: `VINTF_BACKPORT_RESULT=${JSON.stringify({ ...value, typeMatches: false })}\n` },
    { ...backport, stdout: `VINTF_BACKPORT_RESULT=${JSON.stringify({ ...value, instances: [null] })}\n` },
  ]) {
    assert.doesNotThrow(() => parseExecution(bad, 'backport'));
    assert.equal(parseExecution(bad, 'backport').executionPassed, false);
  }
});

test('synthetic AIDL model observations require the five named positive and negative outcomes', () => {
  const names = ['matching-aidl', 'different-instance', 'different-interface', 'missing-aidl', 'hidl-does-not-satisfy-aidl'];
  const controls = names.map(name => ({ name, passed: true, compatible: name === 'matching-aidl', instanceFound: name === 'matching-aidl' }));
  const run = values => ({ status: 0, stdout: `VINTF_AIDL_MODEL_CONTROLS=${JSON.stringify(values)}\n` });
  assert.equal(parseModelControls(run(controls)).passed, true);
  for (const values of [null, '12345', {}, [], [null, ...controls.slice(1)],
    [...controls.slice(0, 4), controls[0]], controls.map(item => ({ ...item, compatible: true }))]) {
    assert.equal(parseModelControls(run(values)).passed, false);
  }
  assert.equal(parseModelControls({ ...run(controls), signal: 'SIGSEGV' }).passed, false);
  assert.equal(parseModelControls(null).passed, false);
});

function resultsFor(fixtures) {
  return [arm32, arm64].map(abi => ({ abi, modelControlsPassed: true, parserScopePassed: true,
    parserSourceProjectionPassed: true,
    localeHeaderControlPassed: true, hidlHelperControlPassed: true,
    hidlHelperExportsPassed: true, hidlHelperDependencies: { passed: true }, hidlHelperControlDependencies: { passed: true }, platformCxxAbi: true,
    parserDependencies: { passed: true }, harnessDependencies: { passed: true }, localeHeaderDependencies: { passed: true },
    donor: fixtures.map(item => ({ fixture: item.name, executionPassed: true, parsed: item.expectedDonor ?? false })),
    backport: fixtures.map(item => ({ fixture: item.name, executionPassed: true, parsed: item.expectedBackport,
      instances: item.expectedAidl.map(identity => ({ ...identity, format: 'aidl' })) })),
  }));
}

test('backport verification requires both ABIs, donor control, rejection controls, AIDL model identities and dependency checks', () => {
  const fixtures = syntheticFixtures();
  const results = resultsFor(fixtures);
  const success = evaluateParserResults(fixtures, results);
  assert.equal(success.parserBackportVerified, true);
  for (const key of ['fullLibraryDropInReady', 'fullVintfCompatibilityValidated', 'frameworkHalTested',
    'installedInRom', 'readyToPackage', 'deviceBootTested', 'phonePartitionsWritten']) assert.equal(success[key], false);
  assert.equal(evaluateParserResults(fixtures, results.slice(0, 1)).parserBackportVerified, false);
  assert.equal(evaluateParserResults([], results).parserBackportVerified, false);
  const variants = [
    copy => { copy[0].donor.pop(); },
    copy => { copy[0].backport.push(copy[0].backport[0]); },
    copy => { copy[1].backport.find(item => item.fixture === 'control-malformed.xml').parsed = true; },
    copy => { copy[1].backport.find(item => item.instances.length).instances[0].interface = 'ILight'; },
    copy => { copy[0].modelControlsPassed = false; },
    copy => { copy[0].parserDependencies.passed = false; },
    copy => { copy[0].harnessDependencies.passed = false; },
    copy => { copy[0].localeHeaderControlPassed = false; },
    copy => { copy[0].localeHeaderDependencies.passed = false; },
    copy => { copy[0].hidlHelperControlPassed = false; },
    copy => { copy[0].hidlHelperExportsPassed = false; },
    copy => { copy[0].hidlHelperDependencies.passed = false; },
    copy => { copy[0].hidlHelperControlDependencies.passed = false; },
    copy => { copy[0].parserScopePassed = false; },
    copy => { copy[0].parserSourceProjectionPassed = false; },
    copy => { delete copy[1].parserSourceProjectionPassed; },
    copy => { copy[0].platformCxxAbi = false; },
  ];
  for (const change of variants) {
    const copy = structuredClone(results);
    change(copy);
    assert.equal(evaluateParserResults(fixtures, copy).parserBackportVerified, false);
  }
});
