import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { assertCrossBuildHost, inspectElfIdentity, targets, compileArguments, localeGuard,
  parseDepfile, auditSelectedClosure, manualLinkArguments, targetAtApi, platformCompileApi, historicalApi29,
  parsePlatformSymbols, verifyBinder30Exports, binder30Pins, auditQbionicImports, qBionicPins,
  collectIncludeRoots, evaluateApi29Control, selectRuntimeCandidates, verifyPrivateLoaderProxy, privateLoaderPins,
  parseDefinedSymbols, parseArchiveExtractions, explainStaticLinkGaps, compilerRt, ndkLinkPins,
  historicalApi30, atomicControlSource, evaluateAtomicCodegen, evaluateAtomicLinkPair } from '../scripts/hal-light-adapter-cross-build.mjs';
import { fetchSourceResponse } from '../scripts/hal-light-adapter-runner.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hash = value => createHash('sha256').update(value).digest('hex');
const read = name => fs.readFileSync(path.join(project, name), 'utf8');
const fixture = name => read(`tests/hal-light-adapter-fixtures/${name}`);

test('the light adapter pins both interface contracts and real generated headers', () => {
  const doc = read('docs/hal-light-adapter.md');
  for (const sha of ['d4ed2f0e14f9e914d0b1275d2e0363192fe30aca9059c84edb5fad15995f9ec4',
    'd9584bfcaedd6e62cf337881748246b23e36cbc2bc3aa84c01b6a1e622061400',
    'a5895a298c15daea6f64080432b903e8274f6935d3afa1816b7f101499ed6e05',
    '83ea88f6dddeffdd6140367c80c57943ef130a32fb052cbf41068d045379d002',
    '6f56a5f5b3755d5d10b8bc359efa5808cc2356d68f71bde5d195dec8c43e5f6e',
    '5bd34a9613e35db86e73d142079906aff73c40d9a18ab787391cda610bc12b95',
    'b70f1835609d5cb145ec63090e8fa14e0eca7d55855451d833cfcca96028c9e7',
    '4a094d2ec930cfc1d8cdabd3fe121136b2f9890518ccde183e48e2e279420518']) assert.ok(doc.includes(sha), `missing source checksum ${sha}`);
  assert.match(read('compat/hal-light-adapter/android.cpp'), /AIBinder_isRemote\(binder\.get\(\)\)/);
  assert.match(read('compat/hal-light-adapter/android.cpp'), /static_assert\(static_cast<int32_t>\(aidl::LightType::MICROPHONE\) == 8\)/);
  assert.match(read('compat/hal-light-adapter/android.cpp'), /EX_UNSUPPORTED_OPERATION/);
  assert.match(read('compat/hal-light-adapter/service.cpp'), /configureRpcThreadpool\(4, true\)/);
  assert.match(read('compat/hal-light-adapter/service.cpp'), /registerAsService\("default"\)/);
  assert.match(read('compat/hal-light-adapter/Android.bp'), /android\.hardware\.light@2\.0/);
  assert.match(read('compat/hal-light-adapter/Android.bp'), /android\.hardware\.light-V1-ndk_platform/);
});

test('the selected stock XMLs document opposite real provider interfaces', () => {
  const vendor = fixture('vayu-lights-aidl.xml');
  // XML files are newline terminated in git; the report excerpts are not.
  const donor = fixture('donor-light-hidl.xml').trimEnd();
  const matrix = fixture('donor-matrix-light-hidl.xml').trimEnd();
  assert.equal(hash(vendor), '570ac710477a2e70c8c983e4eea18ddd398907af0502ac95557f4293e9f85cc9');
  assert.equal(hash(donor), '09ffc1aed7a033c8e56afc3516a10094adb8f248b28bdeb999fdb92d38396520');
  assert.equal(hash(matrix), '0918ffd4f41fb94ce0c58c0e7affb4b027a268d89bf8aa03ec0a7c31a67cbb60');
  assert.match(vendor, /format="aidl"[\s\S]*<fqname>ILights\/default<\/fqname>/);
  assert.match(donor, /format="hidl"[\s\S]*?<name>ILight<\/name>[\s\S]*?<instance>default<\/instance>/);
  assert.match(matrix, /format="hidl" optional="true"[\s\S]*?<name>ILight<\/name>[\s\S]*?<instance>default<\/instance>/);
});

test('the small stock-ELF report pins the real provider and its direct dependency edge', () => {
  const elf = JSON.parse(read('tests/hal-light-adapter-fixtures/vayu-lights-elf.json'));
  assert.equal(elf.reportSha256, '7c21a6180ea4ffcc7d81eca00fcb3990f0b9ec5cb48b80f9e8d40106db32e2f3');
  assert.equal(elf.path, '/vendor/bin/hw/android.hardware.lights-service.qti');
  assert.equal(elf.abi, 'ELF64-machine183');
  assert.deepEqual(elf.needed, ['libbase.so', 'liblog.so', 'libhardware.so', 'libbinder_ndk.so',
    'android.hardware.light-V1-ndk_platform.so', 'libc++.so', 'libc.so', 'libm.so', 'libdl.so']);
  assert.equal(elf.aidlBinding.requiredImport, 'AIBinder_markVintfStability@LIBBINDER_NDK30');
  assert.equal(elf.aidlBinding.dependencyReviewRun, '47858948335');
});

test('host test uses stateful fake contract only and cannot open or register Binder', () => {
  const source = read('tests/hal-light-adapter.cpp');
  assert.match(source, /struct FakeConnector final : Connector/);
  assert.match(source, /struct FakeBackend final : Backend/);
  assert.doesNotMatch(source, /AServiceManager_|open\s*\(|registerAsService|\/dev\/.*binder/);
  assert.match(read('.github/workflows/hal-light-adapter.yml'), /node --test tests\/\*\.test\.mjs/);
  assert.match(read('compat/hal-light-adapter/Android.bp'), /android\.hardware\.light@2\.0/);
  assert.match(read('compat/hal-light-adapter/Android.bp'), /android\.hardware\.light-V1-ndk_platform/);
  assert.match(read('.github/workflows/hal-light-adapter.yml'), /No Binder proxy is opened/);
});

test('the platform cross-build rejects Android and ordinary/self-hosted Linux before any checkout', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_TEMP: '/runner/temp' };
  assert.doesNotThrow(() => assertCrossBuildHost({ platform: 'linux', env }));
  for (const platform of ['android', 'darwin']) assert.throws(() => assertCrossBuildHost({ platform, env }), /restricted/);
  for (const override of [{ RUNNER_ENVIRONMENT: 'self-hosted' }, { GITHUB_ACTIONS: '' },
    { GITHUB_REPOSITORY: 'another/repository' }, { RUNNER_TEMP: 'relative/temp' }]) {
    assert.throws(() => assertCrossBuildHost({ platform: 'linux', env: { ...env, ...override } }), /restricted/);
  }
});

test('relocatable Android object identity distinguishes class, machine and executable/shared types', () => {
  for (const target of targets) {
    const bytes = Buffer.alloc(64);
    bytes.write('\x7fELF'); bytes[4] = target.class; bytes[5] = 1;
    bytes.writeUInt16LE(1, 16); bytes.writeUInt16LE(target.machine, 18);
    assert.match(inspectElfIdentity(bytes, target, 1), /^ELF(?:32|64)-machine/);
    for (const expected of [2, 3]) assert.throws(() => inspectElfIdentity(bytes, target, expected), /ELF type\/ABI/);
    const other = targets.find(item => item.arch !== target.arch);
    assert.throws(() => inspectElfIdentity(bytes, other, 1), /ELF type\/ABI/);
    bytes[5] = 2;
    assert.throws(() => inspectElfIdentity(bytes, target, 1), /ELF type\/ABI/);
  }
});

test('manual Android compile uses Q headers, VINTF-stable real generated code and platform C++ ABI', () => {
  for (const target of targets) {
    const args = compileArguments(target, ['/pinned/Q/include', '/pinned/vndk/include']);
    assert.equal(args[args.indexOf('-target') + 1], target.target);
    assert.ok(args.includes('-nostdinc++'));
    assert.ok(args.includes('-DBINDER_STABILITY_SUPPORT=1'));
    assert.ok(args.includes('-D__ANDROID_VNDK__=1'));
    assert.ok(args.includes(`-D${localeGuard}=1`));
    assert.ok(!args.some(value => /__ndk1|--unresolved-symbols|--allow-multiple-definition/.test(value)));
  }
});

test('API30 platform diagnostics keep API29 controls and availability annotations fully active', () => {
  assert.equal(platformCompileApi, 30);
  assert.equal(historicalApi29.run, '48037580351');
  assert.equal(historicalApi29.reportSha256, '85d436e6d8a04c7000537a79304f764189948d599c3f613a8b5616289689aeb2');
  for (const target of targets) {
    const args = compileArguments(target, ['/Q/include'], { api: 30 });
    assert.equal(args[1], target.target.replace(/29$/, '30'));
    assert.equal(compileArguments(target, [])[1], target.target);
    assert.equal(manualLinkArguments(target)[1], target.target); // Q/29 CRT and runtime are retained.
    assert.ok(!args.some(arg => /Wno.*avail|ANDROID_API__|INTRODUCED_IN|fno.*avail/.test(arg)));
    assert.throws(() => targetAtApi(target, 31), /reviewed API29/);
  }
});

test('baseline atomics is an explicit ARM64 backend choice and never changes API availability or ARM32 flags', () => {
  const arm64 = targets[1];
  for (const api of [29, 30]) {
    const original = compileArguments(arm64, ['/Q/include'], { api });
    const baseline = compileArguments(arm64, ['/Q/include'], { api, atomics: 'armv8-baseline' });
    assert.deepEqual(baseline.filter(argument => !['-march=armv8-a', '-mno-outline-atomics'].includes(argument)), original);
    assert.ok(baseline.includes('-march=armv8-a'));
    assert.ok(baseline.includes('-mno-outline-atomics'));
    assert.equal(baseline[1], arm64.target.replace(/29$/, String(api)));
    assert.ok(!baseline.some(argument => /Wno.*avail|ANDROID_API__|INTRODUCED_IN|mno-fmv/.test(argument)));
  }
  assert.ok(!compileArguments(targets[0], []).some(argument => /outline-atomics|march=armv8-a/.test(argument)));
  assert.throws(() => compileArguments(targets[0], [], { atomics: 'armv8-baseline' }), /ARM64 only/);
  assert.throws(() => compileArguments(arm64, [], { atomics: 'ignore-weak-imports' }), /ARM64 only/);
  assert.match(atomicControlSource, /fetch_add\(value, std::memory_order_acq_rel\)/);
  assert.match(atomicControlSource, /compare_exchange_strong\(\*expected, value, std::memory_order_acq_rel, std::memory_order_acquire\)/);
});

const atomicCases = [
  ['vayu_atomic_add_acq_rel', 'atomicrmw add ptr %p, i64 %value acq_rel, align 8', 'ldaxr', 'stlxr', '__aarch64_ldadd8_acq_rel'],
  ['vayu_atomic_add_relaxed', 'atomicrmw add ptr %p, i64 %value monotonic, align 8', 'ldxr', 'stxr', '__aarch64_ldadd8_relax'],
  ['vayu_atomic_exchange_acq_rel', 'atomicrmw xchg ptr %p, i64 %value acq_rel, align 8', 'ldaxr', 'stlxr', '__aarch64_swp8_acq_rel'],
  ['vayu_atomic_compare_acq_rel', 'cmpxchg ptr %p, i64 %expected, i64 %value acq_rel acquire, align 8', 'ldaxr', 'stlxr', '__aarch64_cas8_acq_rel'],
];
const atomicIrFixture = atomicCases.map(([name, operation]) => `define i64 @${name}(ptr %p, i64 %value) {\n  %result = ${operation}\n  ret i64 0\n}`).join('\n');
const atomicDisassemblyFixture = atomicCases.map(([name, , load, store]) => `0000000000000000 <${name}>:\n  0: ${load} x8, [x0]\n  4: add x9, x8, x1\n  8: ${store} w10, x9, [x0]\n  c: cbnz w10, 0x0 <${name}>\n 10: ret\n`).join('\n');
const atomicEvidence = profile => ({ profile, ir: atomicIrFixture, disassembly: atomicDisassemblyFixture,
  symbols: { allVersionedImports: profile === 'armv8-baseline' ? [] : atomicCases.map(item => ({ name: item[4], version: null, weak: false })) },
  driver: `"-target-feature" "${profile === 'armv8-baseline' ? '-' : '+'}outline-atomics"` });

test('atomic codegen controls reject weakened ordering, missing instructions, helpers, ignored flags and wrong profiles', () => {
  for (const profile of ['toolchain-default', 'armv8-baseline']) {
    const evidence = atomicEvidence(profile);
    assert.equal(evaluateAtomicCodegen(evidence).passed, true);
    for (const ir of [atomicIrFixture.replace('acq_rel, align 8', 'monotonic, align 8'),
      atomicIrFixture.replace('acq_rel acquire', 'acq_rel monotonic'),
      atomicIrFixture.replace('cmpxchg ptr', 'cmpxchg weak ptr'),
      atomicIrFixture.replace('atomicrmw xchg', 'atomicrmw add'),
      atomicIrFixture.replace('vayu_atomic_add_relaxed', 'missing_operation')]) {
      assert.equal(evaluateAtomicCodegen({ ...evidence, ir }).passed, false);
    }
    assert.equal(evaluateAtomicCodegen({ ...evidence, driver: evidence.driver + '\nwarning: flag ignored' }).passed, false);
    assert.equal(evaluateAtomicCodegen({ ...evidence, driver: atomicEvidence(profile === 'armv8-baseline' ? 'toolchain-default' : 'armv8-baseline').driver }).passed, false);
  }
  const baseline = atomicEvidence('armv8-baseline');
  for (const disassembly of [atomicDisassemblyFixture.replace('ldaxr x8', 'ldxr x8'),
    atomicDisassemblyFixture.replace('stlxr w10', 'stxr w10'), atomicDisassemblyFixture.replace('cbnz w10', 'nop'),
    atomicDisassemblyFixture.replace('cbnz w10', 'cbnz w11'), atomicDisassemblyFixture.replace('cbnz w10, 0x0', 'cbnz w10, 0x4'),
    atomicDisassemblyFixture.replace('stlxr w10, x9, [x0]', 'stlxr w10, x9, [x2]'),
    atomicDisassemblyFixture.replace('10: ret', '10: bl 0x0'),
    atomicDisassemblyFixture.replace('4: add x9, x8, x1', '4: ldaddal x9, x8, [x0]'),
    atomicDisassemblyFixture.replace('4: add x9, x8, x1', '4: <unknown>')]) {
    assert.equal(evaluateAtomicCodegen({ ...baseline, disassembly }).passed, false);
  }
  for (const request of [{ name: '__aarch64_ldadd8_acq_rel', version: null, weak: false },
    { name: 'memfd_create', version: null, weak: true }]) {
    assert.equal(evaluateAtomicCodegen({ ...baseline, symbols: { allVersionedImports: [request] } }).passed, false);
  }
  const original = atomicEvidence('toolchain-default');
  assert.equal(evaluateAtomicCodegen({ ...original, symbols: { allVersionedImports: [] } }).passed, false);
  assert.equal(evaluateAtomicCodegen({ ...original, symbols: { allVersionedImports: original.symbols.allVersionedImports.map(request => ({ ...request, weak: true })) } }).passed, false);
});

test('actual link controls must retain default weak failures and prove removal of the helper-to-probe extraction', () => {
  const reference = '/ndk/builtins.a(outline_atomic_ldadd8_4.S.o)';
  const helper = { role: 'extracted-builtins', member: 'builtins.a(outline_atomic_ldadd8_4.S.o)',
    definitions: [{ name: '__aarch64_ldadd8_acq_rel' }], imports: [], references: [] };
  const probe = { role: 'extracted-builtins', member: 'builtins.a(cpu_model_aarch64.c.o)', sha256: 'verified-member-hash',
    definitions: [{ name: '__aarch64_have_lse_atomics' }], imports: [{ name: 'memfd_create', version: null, weak: true }],
    references: [{ reference, symbol: '__aarch64_have_lse_atomics' }] };
  const gaps = ['default-control.so', 'ndk:builtins.a(cpu_model_aarch64.c.o)'].map(requester => ({ requester, name: 'memfd_create', version: null, weak: true }));
  const original = { linked: true, path: 'default-control.so', staticLinkEvidence: { allInputsVerified: true, inputs: [helper, probe] },
    qBionicAudit: { completeQProviderSet: true, passed: false, gaps } };
  const baseline = { linked: true, staticLinkEvidence: { allInputsVerified: true, inputs: [] },
    executable: { allVersionedImports: [] }, qBionicAudit: { passed: true, gaps: [] } };
  assert.equal(evaluateAtomicLinkPair(original, baseline).passed, true);
  for (const override of [{ linked: false }, { staticLinkEvidence: { ...original.staticLinkEvidence, allInputsVerified: false } },
    { staticLinkEvidence: { ...original.staticLinkEvidence, inputs: [helper, { ...probe, references: [] }] } },
    { staticLinkEvidence: { ...original.staticLinkEvidence, inputs: [probe] } },
    { qBionicAudit: { ...original.qBionicAudit, passed: true } },
    { qBionicAudit: { ...original.qBionicAudit, gaps: [] } },
    { qBionicAudit: { ...original.qBionicAudit, gaps: gaps.map(gap => ({ ...gap, weak: false })) } },
    { qBionicAudit: { ...original.qBionicAudit, gaps: [...gaps, { ...gaps[0], name: 'new_api' }] } }]) {
    assert.equal(evaluateAtomicLinkPair({ ...original, ...override }, baseline).passed, false);
  }
  for (const override of [{ linked: false }, { qBionicAudit: { passed: false, gaps } },
    { staticLinkEvidence: { ...baseline.staticLinkEvidence, inputs: [helper] } },
    { executable: { allVersionedImports: [{ name: 'memfd_create', version: null, weak: true }] } }]) {
    assert.equal(evaluateAtomicLinkPair(original, { ...baseline, ...override }).passed, false);
  }
});

test('the real include_vndk logging tree participates without importing a different libc++', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'hal-light-adapter-includes-'));
  try {
    const logging = path.join(root, 'system/core/liblog/include_vndk');
    const binder = path.join(root, 'frameworks/native/libs/binder/ndk/include_platform');
    const cxx = path.join(root, 'external/libcxx/include');
    for (const directory of [logging, binder, cxx]) fs.mkdirSync(directory, { recursive: true });
    const result = collectIncludeRoots(root);
    assert.ok(result.includes(logging));
    assert.ok(result.includes(binder));
    assert.ok(!result.includes(cxx));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('R Binder API30 permission needs exact real provider hash, ABI and every versioned default export', () => {
  for (const target of targets) {
    const provider = { abi: `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`,
      path: '/verified/libbinder_ndk.so', sha256: binder30Pins[target.arch],
      versionedExports: [...historicalApi29.binderAvailabilitySymbols, 'AIBinder_markVintfStability']
        .map(name => ({ name, version: 'LIBBINDER_NDK30', default: true })) };
    assert.equal(verifyBinder30Exports(provider, target).passed, true);
    for (const override of [{ sha256: '0'.repeat(64) }, { abi: 'ELF64-machine62' },
      { versionedExports: provider.versionedExports.slice(1) },
      { versionedExports: provider.versionedExports.map(def => ({ ...def, version: 'LIBBINDER_NDK' })) },
      { versionedExports: provider.versionedExports.map(def => ({ ...def, default: false })) }]) {
      assert.equal(verifyBinder30Exports({ ...provider, ...override }, target).passed, false);
    }
    assert.equal(verifyBinder30Exports(null, target).passed, false);
  }
});

test('API29 rejection controls cannot pass on arbitrary compiler failures, crashes, or a missing expected error', () => {
  const log = historicalApi29.binderAvailabilitySymbols.map(name => `error: '${name}' is unavailable: introduced in Android 30`).join('\n');
  const exit = { exit: 1, signal: null, error: null };
  assert.equal(evaluateApi29Control(log, exit).passed, true);
  assert.equal(evaluateApi29Control('fatal error: log/log.h file not found', exit).passed, false);
  assert.equal(evaluateApi29Control(log.replace('AStatus_getDescription', 'other_symbol'), exit).passed, false);
  for (const override of [{ exit: 0 }, { signal: 'SIGSEGV' }, { error: 'timeout' }]) {
    assert.equal(evaluateApi29Control(log, { ...exit, ...override }).passed, false);
  }
});

test('platform ELF reads retain weak API30 imports separately from required symbols', () => {
  const text = `Symbol table '.dynsym' contains 4 entries:\n   1: 00000000 0 FUNC GLOBAL DEFAULT UND AStatus_getDescription@LIBBINDER_NDK30 (2)\n   2: 00000000 0 FUNC WEAK DEFAULT UND memfd_create@LIBC_R (3)\n   3: 00001000 8 FUNC GLOBAL DEFAULT 1 close@@LIBC\n`;
  const parsed = parsePlatformSymbols(text);
  assert.deepEqual(parsed.versionedImports, [{ name: 'AStatus_getDescription', version: 'LIBBINDER_NDK30' }]);
  assert.deepEqual(parsed.weakImports, [{ name: 'memfd_create', version: 'LIBC_R', weak: true }]);
  assert.equal(parsed.allVersionedImports.length, 2);
});

const privateApis = ['android_create_namespace', 'android_dlwarning', 'android_get_LD_LIBRARY_PATH',
  'android_update_LD_LIBRARY_PATH', 'android_get_exported_namespace', 'android_init_anonymous_namespace',
  'android_link_namespaces', 'android_set_application_target_sdk_version'];
const qProviders = (abi = 'ELF64-machine183') => ['libc.so', 'libm.so', 'libdl.so', 'ld-android.so'].map(name => ({ name, abi,
  sha256: qBionicPins[abi][name], source: `/system/lib64/bootstrap/${name}`, sourceRole: 'donor',
  sourceRomVersion: 'V12.0.6.0.QFKMIXM', versionedExports: name === 'libc.so'
    ? [{ name: 'close', version: 'LIBC', default: true }] : name === 'ld-android.so'
      ? privateApis.map(name => ({ name: `__loader_${name}`, version: 'PRIVATE', default: true })) : [] }));
test('all strong and weak API30 Bionic imports must match actual Q exports rather than SDK catalog names', () => {
  const catalogs = { api29: ['close'], api30: ['close', 'memfd_create'] };
  const object = { path: 'compiled-api30-object', abi: 'ELF64-machine183', allVersionedImports: [
    { name: 'close', version: null, weak: false }, { name: 'memfd_create', version: 'LIBC_R', weak: true }] };
  let result = auditQbionicImports([object], qProviders(), catalogs);
  assert.equal(result.passed, false);
  assert.equal(result.gaps.length, 1);
  assert.equal(result.gaps[0].name, 'memfd_create');
  assert.equal(result.gaps[0].weak, true);
  assert.equal(result.gaps[0].introducedAfter29InNdkCatalog, true);
  assert.equal(result.api30CatalogUsedAsRuntimeProvider, false);
  result = auditQbionicImports([{ ...object, allVersionedImports: object.allVersionedImports.slice(0, 1) }], qProviders(), catalogs);
  assert.equal(result.passed, true);
  for (const replace of [provider => ({ ...provider, sourceRole: 'base' }),
    provider => ({ ...provider, sha256: '0'.repeat(64) }), provider => ({ ...provider, abi: 'ELF32-machine40' })]) {
    assert.equal(auditQbionicImports([{ ...object, allVersionedImports: object.allVersionedImports.slice(0, 1) }], qProviders().map(replace), catalogs).passed, false);
  }
});

test('explicit R service provider selection cannot be overwritten by cached Q utilities or duplicate identities', () => {
  for (const target of targets) {
    const entry = path => ({ path, source: `source:${path}`, sha256: hash(path) });
    const directory = target.directory;
    const runtime = ['liblog.so', 'libbinder_ndk.so', 'libdl_android.so', 'libutils.so', 'libcutils.so']
      .flatMap(name => [entry(`vayu/${directory}/${name}`), entry(`vndk30/${directory}/${name}`), entry(`donor/${directory}/${name}`)]);
    runtime.push(...['libc.so', 'libm.so', 'libdl.so'].map(name => entry(`donor/${directory}/${name}`)), entry(`donor/bin/${target.linker}`));
    const donor = ['libc++.so', 'liblog.so', 'libutils.so', 'libcutils.so'].map(name => entry(`${directory}/${name}`));
    const result = selectRuntimeCandidates(runtime, donor, target);
    for (const name of ['liblog.so', 'libutils.so', 'libcutils.so', 'libdl_android.so', 'libbinder_ndk.so']) {
      assert.equal(result.selected.find(item => item.name === name).path, `vayu/${directory}/${name}`);
    }
    assert.equal(result.selected.find(item => item.name === 'libc++.so').cache, 'donor-vintf');
    assert.equal(result.selected.find(item => item.name === 'ld-android.so').path, `donor/bin/${target.linker}`);
    const missing = selectRuntimeCandidates(runtime.filter(item => item.path !== `vayu/${directory}/liblog.so`), donor, target);
    assert.ok(!missing.selected.some(item => item.name === 'liblog.so'));
    assert.deepEqual(missing.missing.find(item => item.name === 'liblog.so').requiredMembers, [`vayu/${directory}/liblog.so`]);
    assert.throws(() => selectRuntimeCandidates([...runtime, runtime[0]], donor, target), /Ambiguous runtime/);
    assert.throws(() => selectRuntimeCandidates(runtime, [...donor, donor[0]], target), /Ambiguous donor/);
  }
});

const privateProxy = target => ({ name: 'libdl_android.so', soname: 'libdl_android.so', path: '/verified/R/libdl_android.so',
  abi: `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`, sha256: privateLoaderPins[target.arch],
  source: '/vayu/system/bootstrap/libdl_android.so', sourceRole: 'base', sourceRomVersion: 'V12.0.6.0.RJUMIXM',
  needed: ['ld-android.so'], allVersionedImports: privateApis.map(name => ({ name: `__loader_${name}`, version: null, weak: true })),
  versionedExports: privateApis.map(name => ({ name, version: 'LIBDL_ANDROID', default: true })) });

test('the R private proxy requires its real identity and every weak loader reference to match the exact Q loader', () => {
  for (const target of targets) {
    const provider = privateProxy(target), loader = qProviders(provider.abi).find(item => item.name === 'ld-android.so');
    assert.equal(verifyPrivateLoaderProxy(provider, loader, target).passed, true);
    for (const override of [{ sha256: '0'.repeat(64) }, { abi: 'ELF64-machine62' }, { sourceRole: 'donor' },
      { needed: ['ld-android.so', 'libc.so'] }, { allVersionedImports: provider.allVersionedImports.slice(1) },
      { allVersionedImports: provider.allVersionedImports.map(request => ({ ...request, weak: false })) },
      { allVersionedImports: provider.allVersionedImports.map(request => ({ ...request, version: 'NEW_PRIVATE' })) },
      { versionedExports: provider.versionedExports.map(definition => ({ ...definition, version: 'LIBDL' })) }]) {
      assert.equal(verifyPrivateLoaderProxy({ ...provider, ...override }, loader, target).passed, false);
    }
    for (const override of [{ sha256: '0'.repeat(64) }, { sourceRomVersion: 'V12.0.6.0.RJUMIXM' },
      { versionedExports: loader.versionedExports.slice(1) }]) {
      assert.equal(verifyPrivateLoaderProxy(provider, { ...loader, ...override }, target).passed, false);
    }
  }
});

test('private Bionic imports only resolve through the verified actual dependency without relabeling R as Q', () => {
  const target = targets[1], proxy = privateProxy(target), providers = qProviders();
  const consumer = { path: '/verified/R/libvndksupport.so', abi: proxy.abi, needed: ['libdl_android.so'],
    allVersionedImports: [{ name: 'android_get_exported_namespace', version: 'LIBDL_ANDROID', weak: false }] };
  const catalogs = { api29: ['close'], api30: ['close', 'memfd_create'] };
  assert.equal(auditQbionicImports([consumer], providers, catalogs).passed, false);
  const result = auditQbionicImports([consumer], providers, catalogs, proxy);
  assert.equal(result.passed, true);
  assert.deepEqual(result.checks[0].qProviders, []);
  assert.equal(result.checks[0].selectedPrivateProxy.sha256, privateLoaderPins.arm64);
  assert.equal(auditQbionicImports([{ ...consumer, needed: ['libdl.so'] }], providers, catalogs, proxy).passed, false);
  const wrongVersion = { ...consumer, allVersionedImports: [{ ...consumer.allVersionedImports[0], version: 'LIBDL_ANDROID_NEW' }] };
  assert.equal(auditQbionicImports([wrongVersion], providers, catalogs, proxy).passed, false);
  // Even a verified private proxy cannot satisfy memfd_create or a newer libc.
  const newer = { ...consumer, allVersionedImports: [...consumer.allVersionedImports, { name: 'memfd_create', version: null, weak: true }] };
  assert.equal(auditQbionicImports([newer], providers, catalogs, proxy).gaps[0].name, 'memfd_create');
  assert.equal(auditQbionicImports([consumer], providers.filter(item => item.name !== 'ld-android.so'), catalogs, proxy).passed, false);
});

test('compiler depfiles preserve escaped paths and continuation boundaries for source hashing', () => {
  const text = 'test.o: /source/core.cpp /source/a\\ b.h \\\n /source/another.h /source/a\\ b.h\n';
  assert.deepEqual(parseDepfile(text), ['/source/core.cpp', '/source/a b.h', '/source/another.h']);
  assert.throws(() => parseDepfile('no-target'), /Invalid compiler/);
  assert.throws(() => parseDepfile('test.o: tail\\'), /Truncated/);
});

test('manual link disables implicit SDK libraries and keeps unresolved DSO checks distinct', () => {
  for (const target of targets) {
    const args = manualLinkArguments(target);
    assert.ok(args.includes('-nostdlib'));
    assert.ok(args.includes('-nodefaultlibs'));
    assert.ok(args.includes('-Wl,--no-undefined'));
    assert.ok(args.includes('-Wl,--allow-shlib-undefined'));
    assert.ok(args.includes(`-Wl,--dynamic-linker,/system/bin/${target.linker}`));
    assert.ok(!args.some(argument => /^-l(?:binder|c|m|dl|log|utils|hidl)/.test(argument)));
  }
});

const elf = (path, needed, imports = [], exports = [], abi = 'ELF64-machine183') => ({ path, name: path,
  abi, needed, versionedImports: imports, versionedExports: exports });
test('selected platform closure tracks transitive Binder version gaps and never borrows another ABI', () => {
  const request = { name: 'AIBinder_markVintfStability', version: 'LIBBINDER_NDK30' };
  const root = elf('service', ['light.so'], [request]);
  const light = elf('light.so', ['binder.so']);
  const wrongBinder = elf('binder.so', [], [], [{ ...request, default: true }], 'ELF32-machine40');
  let result = auditSelectedClosure([root], [light, wrongBinder]);
  assert.equal(result.passed, false);
  assert.deepEqual(result.missingDependencies, [{ requester: 'light.so', name: 'binder.so', abi: 'ELF64-machine183' }]);
  assert.equal(result.symbolGaps.length, 1);
  const binder = elf('binder.so', [], [], [{ ...request, default: true }]);
  result = auditSelectedClosure([root], [light, binder]);
  assert.equal(result.passed, true);
  assert.equal(result.namespaceValidated, false);
  assert.equal(result.symbolParser, 2);
  assert.equal(result.libraries.length, 3);
  assert.throws(() => auditSelectedClosure([root], [light, light]), /Ambiguous/);
});

test('a selected sibling root or an unversioned definition cannot repair a DSO versioned dependency', () => {
  const request = { name: '__android_log_call_aborter', version: 'LIBLOG_R' };
  const base = elf('libbase.so', ['liblog.so'], [request]);
  const qLog = elf('liblog.so', [], [], [{ name: request.name, version: null, default: true }]);
  const unrelated = elf('unrelated.so', [], [], [{ ...request, default: true }]);
  assert.equal(auditSelectedClosure([base, unrelated], [qLog]).passed, false);
  const rLog = elf('liblog.so', [], [], [{ ...request, default: true }]);
  const result = auditSelectedClosure([base], [rLog, unrelated]);
  assert.equal(result.passed, true);
  assert.equal(result.resolutions[0].provider, 'liblog.so');
  assert.ok(!result.libraries.some(item => item.path === 'unrelated.so'));
});

test('static link provenance parses exact LLD extraction records and includes hidden/local definitions', () => {
  const text = 'reference\textracted\tsymbol\n/build/core.o\t/ndk/builtins.a(outline_atomic_ldadd8_4.S.o)\t__aarch64_ldadd8_acq_rel\n';
  assert.deepEqual(parseArchiveExtractions(text), [{ reference: '/build/core.o', archive: '/ndk/builtins.a',
    member: 'outline_atomic_ldadd8_4.S.o', symbol: '__aarch64_ldadd8_acq_rel' }]);
  assert.deepEqual(parseArchiveExtractions('reference\textracted\tsymbol\n'), []);
  assert.throws(() => parseArchiveExtractions(text.replace('reference', 'wrong')), /Invalid LLD/);
  assert.throws(() => parseArchiveExtractions(text.replace('builtins.a(outline_atomic_ldadd8_4.S.o)', 'plain.o')), /archive member/);
  const symbols = parseDefinedSymbols(`Symbol table '.symtab' contains 4 entries:\n  1: 00001000 8 OBJECT LOCAL HIDDEN 2 __dso_handle\n  2: 00002000 4 FUNC GLOBAL HIDDEN 1 __aarch64_ldadd8_acq_rel\n  3: 00000000 0 FUNC GLOBAL DEFAULT UND close\n`);
  assert.deepEqual(symbols.map(definition => definition.name), ['__dso_handle', '__aarch64_ldadd8_acq_rel']);
  assert.equal(symbols[0].binding, 'LOCAL');
});

test('object-only gaps require actual final definitions and unique verified CRT/archive evidence', () => {
  const abi = 'ELF64-machine183', gap = { requester: 'object:android.cpp', abi, name: '__dso_handle', version: null };
  const audit = { missingDependencies: [], symbolGaps: [gap] };
  const definitions = [{ name: '__dso_handle', binding: 'GLOBAL', visibility: 'HIDDEN', section: '2' }];
  const inputs = [{ member: 'API29/crtbegin_dynamic.o', abi, sha256: ndkLinkPins.arm64.crtBegin, verified: true, definitions }];
  const evidence = { abi, linkPassed: true, inputs, finalDefinitions: [{ ...definitions[0], binding: 'LOCAL' }], finalImports: [] };
  const result = explainStaticLinkGaps(audit, evidence);
  assert.equal(result.passed, true);
  assert.equal(result.explained[0].sha256, ndkLinkPins.arm64.crtBegin);
  assert.deepEqual(audit.symbolGaps, [gap]); // Raw failure remains reviewable.
  for (const override of [{ linkPassed: false }, { finalDefinitions: [] }, { finalImports: [{ name: '__dso_handle', weak: true }] },
    { inputs: [{ ...inputs[0], verified: false }] }, { inputs: [{ ...inputs[0], abi: 'ELF32-machine40' }] }, { inputs: [...inputs, ...inputs] }]) {
    assert.equal(explainStaticLinkGaps(audit, { ...evidence, ...override }).passed, false);
  }
  for (const override of [{ requester: 'libbase.so' }, { version: 'LIBC_R' }, { abi: 'ELF32-machine40' }]) {
    assert.equal(explainStaticLinkGaps({ ...audit, symbolGaps: [{ ...gap, ...override }] }, evidence).passed, false);
  }
  assert.equal(explainStaticLinkGaps({ ...audit, missingDependencies: [{ name: 'missing.so' }] }, evidence).passed, false);
  assert.equal(historicalApi30.run, '48042683461');
  assert.equal(historicalApi30.transitiveAuditsPassed, false);
  assert.equal(compilerRt.anchors['compiler-rt/lib/builtins/cpu_model/aarch64/fmv/android.inc'], '99c4caf6f602aa55d082e4b0b835744e0d9f748df08ec67abebbee851dc6a349');
});

test('rate-limit retries preserve the same immutable URL and bound Retry-After without waiting in tests', async () => {
  const calls = [], waits = [];
  const url = 'https://android.googlesource.com/platform/hardware/interfaces/+/fixed/light/2.0/ILight.hal?format=TEXT';
  const responses = [new Response('', { status: 429, headers: { 'retry-after': '3600' } }),
    new Response('', { status: 503 }), new Response('pinned-text')];
  const response = await fetchSourceResponse(url, { fetcher: async requested => { calls.push(requested); return responses.shift(); },
    wait: async milliseconds => { waits.push(milliseconds); } });
  assert.equal(await response.text(), 'pinned-text');
  assert.deepEqual(calls, [url, url, url]);
  assert.deepEqual(waits, [8000, 2000]);
  let failures = 0;
  await assert.rejects(fetchSourceResponse(url, { fetcher: async () => { ++failures; return new Response('', { status: 429 }); }, wait: async () => {} }), /429/);
  assert.equal(failures, 4);
});
