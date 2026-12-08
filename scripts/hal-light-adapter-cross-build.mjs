import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { parseReadelf } from './native-audit.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { vintfRoot, verifiedVintfInputs } from './prepare-vintf-inputs.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const hashFile = name => sha256(fs.readFileSync(name));
export const ndkRevision = '27.2.12479018';
export const localeGuard = '_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H';
export const qCxx = Object.freeze({ repository: 'platform/external/libcxx',
  revision: 'ac104f5121944a74aa012b04a3c3085e5ecc8bbf', tree: '58d881cb3fb230b155147b28c9bc5433ddea988d',
  anchors: { 'include/__config': 'c018596a3ff290c79fd865a57d390c6712506bfab49cf7d21e2b3393d25d0699',
    'include/support/android/locale_bionic.h': 'cb911bbce0d3680fa32b73e9cb421aa31c7d0e9dc365735bb1010a0a668d5975',
    'include/support/xlocale/__posix_l_fallback.h': '9467cf0a2605bcec2d0db50b0580821ff8f35346fb36c7ec9aed11524192f481' } });
export const snapshotPin = Object.freeze({ repository: 'platform/prebuilts/vndk/v30',
  revision: '5f9884aa352825291757dfd6694b874ad8c1805e', tree: 'b4003df94aa31ffc53655ff075857b3486b9ff3d' });
export const platformCompileApi = 30;
export const historicalApi29 = Object.freeze({ run: '48037580351', commit: 'c63667a',
  reportSha256: '85d436e6d8a04c7000537a79304f764189948d599c3f613a8b5616289689aeb2',
  hostCoreControlsPassed: true, coreObjectsValidatedBothAbis: true,
  androidWrapperAndGeneratedAidlCompiled: false, serviceCompiled: false,
  binderAvailabilitySymbols: ['AStatus_getDescription', 'AStatus_deleteDescription', 'AIBinder_Class_setHandleShellCommand'],
  missingServiceHeader: 'log/log.h', installedInRom: false, frameworkHalTested: false });
export const binder30Pins = Object.freeze({
  arm: '226d303392fbbe92812af19b3f7bfd05d8d0b1e55b1cd4c5e969acc3bfaaffe7',
  arm64: '0cc7a65ba916d9c8b474bfbcdb4ccaaad36fbfdbb87e925c35d95e98d247f9b7',
});
export const qBionicPins = Object.freeze({
  'ELF32-machine40': { 'libc.so': '0b060a0860004daaf90b3dd475c8340c4cba746c8a4c6ad738c38a7da690cef6',
    'libm.so': '108665d9297508d1bdb4b5850a7a748391f7aac58cc09a2cea594a2c216e2e19',
    'libdl.so': 'ce2a191c190e858f6f8f3b5e05ae46d5ac9bac4d96af6febad3cee4507adcde8',
    'ld-android.so': 'd28c73a62362878d5695b4b4c70106ba303a4711f43e88f65eaff50b8b586e6b' },
  'ELF64-machine183': { 'libc.so': '8d7537eb652bbf5ec5e40b9016afe3651633fe497413f996291937340797df33',
    'libm.so': '6dda124742852e008b4fae9e0a3991d140ba1fd018c2f70fe57bf3774ac4a71b',
    'libdl.so': '930b1ce691555f088854c8c0615582434b30c234100ab6e09892b89035614206',
    'ld-android.so': '99d09bd04bd2badc99e4bc4664684468be4af8a4080391663c6c3eaeaaac263d' },
});
export const historicalApi30 = Object.freeze({ run: '48042683461', commit: 'cb74b322fd56482ee5c180d6dddb884d77ef7caa',
  reportSha256: '14d97c55bda5d16779bce66b705dc847d5634e9b62ed5e0e0dd137f66d54e91b',
  linkedBothAbis: true, transitiveAuditsPassed: false, serviceExecuted: false });
export const compilerRt = Object.freeze({ repository: 'toolchain/llvm-project',
  revision: 'd8003a456d14a3deb8054cdaa529ffbf02d9b262', tree: 'e4af973fdec66e0ca51072c68b1a85a1b24297e0',
  anchors: {
    'compiler-rt/lib/builtins/cpu_model/aarch64.c': 'e5c16b41ddbf8b0da87db3b82c115babc4fa7aff60b88f734a561b80f04cdf88',
    'compiler-rt/lib/builtins/cpu_model/aarch64/fmv/android.inc': '99c4caf6f602aa55d082e4b0b835744e0d9f748df08ec67abebbee851dc6a349',
    'compiler-rt/lib/builtins/cpu_model/aarch64/lse_atomics/android.inc': '2a1331aa0529019334f491bae7aaffffdc71cbfca2ce27c8185339516b4d370c',
    'compiler-rt/lib/builtins/aarch64/lse.S': '5fd4c206fae16dd1ffac0de729df51d02c5ba1b697188963f443cf2454b044da',
    'compiler-rt/lib/builtins/CMakeLists.txt': '53a6ca53bba4d0a2aa18939393b06a5d88d4c49a45934290ab91508cef5ec204',
    'clang/include/clang/Driver/Options.td': '44b2123a2c5fcf42e491cbfa89b30bf23f15af475158698e83671f522b86bf6d',
    'clang/lib/Driver/ToolChains/Clang.cpp': '5de0e5c41c061f5723d0eceb732616f00b578120772df990a8a70524494e1a5d',
    'clang/lib/Driver/ToolChains/Linux.cpp': 'e4ecb80f38ee708d6fb5bdd9b585efb7623a0ac5031ddbd039407ab276d7dadd',
    'llvm/test/CodeGen/AArch64/atomic-ops.ll': 'b026c532ba309701c37654c8e7608fdaa1d8e6112df49fb057e906200a1388b7',
  } });
export const qBuild = Object.freeze({ repository: 'platform/build/soong',
  revision: '8fa121dc8905d109dc9461c7810c8d70449132f8', tree: '1425a089580634b8285954733e7ea2bca06e3f4a',
  anchors: { 'cc/config/arm64_device.go': '6e9c128f1cfd626b04c8b56ada5ede6e52166feb7b803706ee4fa5ccf32b4ec1',
    'cc/config/global.go': 'c035c3dc82cb0a6a61e29bea926e96525ecff75bf972c8fa36208c42c0cf4fdf' } });
export const qCompiler = Object.freeze({ repository: 'platform/prebuilts/clang/host/linux-x86',
  revision: '3f889f9c9d42bae85728fa89ba5f92a01704fd83', tree: 'ca5954f99d1190635477ab4e6e1ba53e0387d23f',
  anchors: { 'clang-r353983c/AndroidVersion.txt': 'c57aaa46a777d7f6e449d89bc4ea3b71400f5f9336faee69e43c8e4111d8e4cc',
    'clang-r353983c/manifest_5484270.xml': 'f281a43f274f6ea51d9a5d2a7a1abb5c86d776f6e9b86fd3a32805b1ae4ff1b1' } });
export const qLlvm = Object.freeze({ repository: 'toolchain/llvm',
  revision: '60cf23e54e46c807513f7a36d0a7b777920b5881', tree: 'eda88d1a0bf00653c4b70b08383704fb980d1b9a',
  anchors: { 'test/CodeGen/AArch64/atomic-ops.ll': '0db996170c58b346d63c5bcd9cd0937be1690f00d35602f8d488ceafdc718c55' } });
export const privateLoaderSource = Object.freeze({ repository: 'platform/bionic',
  revision: '050b1b17b292418ca009ff0e07f25d1c036db246', tree: 'de02337da2f7c450ad3fa0de8f565a44458f901f',
  anchors: { 'libdl/libdl_android.cpp': '6df5e2d66d6592789c95bd4cfdb2b447bcee0fd7e03f2722716b6efffd59f5f6',
    'libdl/libdl_android.map.txt': '2b6b800363d2520469899a7e6fc67b7e493abc0725c97892f6f1ebe08ef249d9' } });
export const privateLoaderPins = Object.freeze({ arm: 'd855b6f865a0e8dde28d959f729d8f4471210523b1407f3f1912213696ef1ba0',
  arm64: '99a059bbb1a6abd1465a107e098069440011af254746a27fa44fd2c2b7496d51' });
export const qCxxProviderPins = Object.freeze({ arm: '6b101fe55c0cc0f18bca07824afebb9da905e4f192044a8470285fdb06b524f3',
  arm64: '2fa35a11734a5a66a83be4d2295a0bd3c1d18e3ac566e2515ec98389489f779c' });
// Real file hashes observed in run 48042683461. A different archive or CRT is
// not interchangeable merely because source.properties reports the same NDK.
export const ndkLinkPins = Object.freeze({
  arm: { crtBegin: '7a5e87c1b406af76c5e226808c347a1de4c168590a62c70fb4de9b833485e5e6',
    crtEnd: 'd161f2951569046a09fb534f80f7c532d583aab9228b5c9d2ccf6f8c8fd27ec3',
    builtins: '2975ec43e852d983982b3255b44c8a4bc463eabb3579f63812e1e2da519d8879' },
  arm64: { crtBegin: '6a75efa087a7ed88483bb6b194477ee0c655f1dafbfb89927ddfe1d45818c77a',
    crtEnd: '60ac71634f21a7b2ba70e0c60deaaeee2058f4aa06b7000dc63677771a87c3b6',
    builtins: '5f47ac8575739ab247c4e2f18baa337ede12e9ea0fa634dd2d1496a18f3af510' },
});
const privateLoaderNames = ['android_create_namespace', 'android_dlwarning', 'android_get_LD_LIBRARY_PATH',
  'android_update_LD_LIBRARY_PATH', 'android_get_exported_namespace', 'android_init_anonymous_namespace',
  'android_link_namespaces', 'android_set_application_target_sdk_version'];
const selectedProvidesSymbol = (definition, request) => definition.name === request.name
  && (request.version ? definition.version === request.version : !definition.version || definition.default === true);
export const snapshotHeaderAnchors = Object.freeze({
  'frameworks/native/libs/binder/ndk/include_ndk/android/binder_auto_utils.h': '2508e4bcbe1a40d3b047001f231da05dbc0e229a0562f774feacf3761a200da5',
  'frameworks/native/libs/binder/ndk/include_ndk/android/binder_interface_utils.h': 'c59bd65b997ec6a3a638c8daa2d82594920fc9e654a106c43daff0d38382ba45',
  'frameworks/native/libs/binder/ndk/include_ndk/android/binder_status.h': '6f56a5f5b3755d5d10b8bc359efa5808cc2356d68f71bde5d195dec8c43e5f6e',
  'frameworks/native/libs/binder/ndk/include_platform/android/binder_shell.h': '9ad33163a5849625869264748224c425980b96581346de55602f8b89733d8821',
  'system/core/liblog/include_vndk/log/log.h': '19dce25bd6f59b8daddccca29e77fdb19753866ffcf2a8db608c020a309fbb0d',
  'system/core/liblog/include_vndk/android/log.h': '6136262451a694b095dc652188a8e2b8f05d4815924b16c3fc1cbb0d956a9ae1',
});
const aidlPath = 'include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen';
export const generatedSources = Object.freeze({
  'ILights.cpp': '2e4f9f5c6f9c414cda19cc63e9e945bfeb8ace711c8f477709370c5baef1a29a',
  'HwLight.cpp': '8f3e9857825b2785324f9194a61aa7d209ebd48968318aa7bc1f15fa91dc4c22',
  'HwLightState.cpp': 'c797228728db2417224ded0869556b5d3c0e71fa1fbb00289a3299d866d74049',
});
export const targets = Object.freeze([
  { arch: 'arm', directory: 'lib', class: 1, machine: 40, target: 'armv7a-linux-androideabi29', linker: 'linker' },
  { arch: 'arm64', directory: 'lib64', class: 2, machine: 183, target: 'aarch64-linux-android29', linker: 'linker64' },
]);

export function assertCrossBuildHost({ platform = process.platform, env = process.env } = {}) {
  if (platform !== 'linux' || env.GITHUB_ACTIONS !== 'true' || env.RUNNER_ENVIRONMENT !== 'github-hosted'
      || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10' || !path.isAbsolute(env.RUNNER_TEMP ?? '')) {
    throw new Error('Android cross-build is restricted to the selected GitHub-hosted Linux repository runner');
  }
}

export function inspectElfIdentity(bytes, target, expectedType) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 20 || bytes.subarray(0, 4).toString('hex') !== '7f454c46'
      || bytes[5] !== 1 || bytes[4] !== target.class || bytes.readUInt16LE(18) !== target.machine
      || bytes.readUInt16LE(16) !== expectedType) throw new Error(`Unexpected ELF type/ABI for ${target.arch}`);
  return `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`;
}

export function targetAtApi(target, api) {
  if (![29, 30].includes(api) || !targets.some(item => item.target === target.target)) throw new Error('Only the reviewed API29 control and API30 mixed-runtime diagnostic targets are allowed');
  return target.target.replace(/29$/, String(api));
}

export function compileArguments(target, includes, { api = 29, atomics = 'toolchain-default' } = {}) {
  if (!['toolchain-default', 'armv8-baseline'].includes(atomics)
      || atomics === 'armv8-baseline' && target.arch !== 'arm64') throw new Error('The explicit baseline atomics profile is reviewed for ARM64 only');
  return ['-target', targetAtApi(target, api), '-std=c++17', '-nostdinc++', '-nostdlib++', '-fPIC',
    '-fno-exceptions', '-fno-rtti', '-D__ANDROID_VNDK__=1', '-DBINDER_STABILITY_SUPPORT=1',
    `-D${localeGuard}=1`, '-O2', '-g', '-Wall', '-Wextra',
    ...(atomics === 'armv8-baseline' ? ['-march=armv8-a', '-mno-outline-atomics'] : []),
    ...includes.flatMap(directory => ['-isystem', directory])];
}

// One source is compiled under both profiles and both API levels on Actions.
// The flag changes the backend's implementation, never C++ memory ordering.
export const atomicControlSource = `#include <atomic>
using Word = unsigned long long;
using Atomic = std::atomic<Word>;
static_assert(sizeof(Word) == 8 && alignof(Atomic) >= 8, "aligned 64-bit control");
static_assert(Atomic::is_always_lock_free, "native 64-bit atomics required");
extern "C" __attribute__((noinline)) Word vayu_atomic_add_acq_rel(Atomic* p, Word value) {
  return p->fetch_add(value, std::memory_order_acq_rel);
}
extern "C" __attribute__((noinline)) Word vayu_atomic_add_relaxed(Atomic* p, Word value) {
  return p->fetch_add(value, std::memory_order_relaxed);
}
extern "C" __attribute__((noinline)) Word vayu_atomic_exchange_acq_rel(Atomic* p, Word value) {
  return p->exchange(value, std::memory_order_acq_rel);
}
extern "C" __attribute__((noinline)) bool vayu_atomic_compare_acq_rel(Atomic* p, Word* expected, Word value) {
  return p->compare_exchange_strong(*expected, value, std::memory_order_acq_rel, std::memory_order_acquire);
}
`;
const atomicOperations = [
  { name: 'vayu_atomic_add_acq_rel', operation: 'atomicrmw add', ordering: 'acq_rel', load: 'ldaxr', store: 'stlxr', helper: '__aarch64_ldadd8_acq_rel' },
  { name: 'vayu_atomic_add_relaxed', operation: 'atomicrmw add', ordering: 'monotonic', load: 'ldxr', store: 'stxr', helper: '__aarch64_ldadd8_relax' },
  { name: 'vayu_atomic_exchange_acq_rel', operation: 'atomicrmw xchg', ordering: 'acq_rel', load: 'ldaxr', store: 'stlxr', helper: '__aarch64_swp8_acq_rel' },
  { name: 'vayu_atomic_compare_acq_rel', operation: 'cmpxchg', ordering: 'acq_rel acquire', load: 'ldaxr', store: 'stlxr', helper: '__aarch64_cas8_acq_rel' },
];
const outlineHelper = name => /^__aarch64_(?:cas|swp|ldadd|ldclr|ldeor|ldset)\d+_/.test(name);

export function evaluateAtomicCodegen({ profile, ir, disassembly, symbols, driver }) {
  if (!['toolchain-default', 'armv8-baseline'].includes(profile)) throw new Error('Unknown atomics control profile');
  const baseline = profile === 'armv8-baseline';
  const imports = symbols.allVersionedImports ?? [];
  const functions = new Map();
  let current;
  for (const line of disassembly.split('\n')) {
    const label = line.match(/^\s*[0-9a-f]+ <([^>]+)>:\s*$/);
    if (label) { current = label[1]; if (functions.has(current)) throw new Error('Duplicate atomic disassembly function'); functions.set(current, []); }
    else if (current) functions.get(current).push(line);
  }
  const operations = atomicOperations.map(operation => {
    const definitions = [...ir.matchAll(new RegExp(`^define\\b[^\\n]*@${operation.name}\\([^\\n]*\\)[^\\n]*\\{\\n([\\s\\S]*?)^\\}`, 'gm'))];
    const body = definitions[0]?.[1] ?? '';
    const atomicLines = body.split('\n').filter(line => /\b(?:atomicrmw|cmpxchg)\b/.test(line));
    const order = operation.ordering.replace(' ', '\\s+');
    const irPassed = definitions.length === 1 && atomicLines.length === 1
      && new RegExp(`\\b${operation.operation}\\b`).test(atomicLines[0])
      && /\bi64\b/.test(atomicLines[0]) && new RegExp(`\\b${order}\\b`).test(atomicLines[0])
      && !/\bweak\b/.test(atomicLines[0]);
    const assembly = (functions.get(operation.name) ?? []).join('\n');
    const instruction = mnemonic => new RegExp(`^\\s*[0-9a-f]+:\\s+${mnemonic}\\b`, 'm').test(assembly);
    const loadMatch = assembly.match(new RegExp(`^\\s*([0-9a-f]+):\\s+${operation.load}\\s+(x\\d+),\\s*\\[(x\\d+)\\]`, 'm'));
    const storeMatch = assembly.match(new RegExp(`^\\s*([0-9a-f]+):\\s+${operation.store}\\s+(w\\d+),\\s*(x\\d+),\\s*\\[(x\\d+)\\]`, 'm'));
    const retry = assembly.match(/^\s*([0-9a-f]+):\s+cbnz\s+(w\d+),\s*(?:0x)?([0-9a-f]+)\b/m);
    const load = !!loadMatch, store = !!storeMatch;
    const retryLoop = load && store && !!retry && loadMatch[3] === storeMatch[4]
      && retry[2] === storeMatch[2] && Number.parseInt(retry[3], 16) === Number.parseInt(loadMatch[1], 16)
      && Number.parseInt(loadMatch[1], 16) < Number.parseInt(storeMatch[1], 16)
      && Number.parseInt(storeMatch[1], 16) < Number.parseInt(retry[1], 16);
    const unexpected = /^\s*[0-9a-f]+:\s+(?:bl\b|blr\b|br\b|(?:ldadd|ldclr|ldeor|ldset|swp|cas)\w*\b|<unknown>)/m.test(assembly);
    const helper = imports.some(request => request.name === operation.helper && request.weak === false && !request.version);
    return { name: operation.name, operation: operation.operation, ordering: operation.ordering, irPassed,
      expectedHelper: operation.helper, helperImported: helper, load, store, retryLoop,
      disassemblyPassed: baseline ? retryLoop && instruction('ret') && !unexpected : helper,
      passed: irPassed && (baseline ? retryLoop && instruction('ret') && !unexpected : helper) };
  });
  const driverFeature = baseline ? '-outline-atomics' : '+outline-atomics';
  const featurePassed = driver.includes(`"-target-feature" "${driverFeature}"`)
    && !driver.includes(`"-target-feature" "${baseline ? '+' : '-'}outline-atomics"`)
    && !/warning:|error:/.test(driver);
  const importsPassed = baseline ? imports.length === 0
    : imports.length === atomicOperations.length && imports.every(request => atomicOperations.some(operation => operation.helper === request.name));
  return { passed: operations.every(operation => operation.passed) && featurePassed && importsPassed,
    profile, operations, featurePassed, importsPassed, imports,
    scope: 'Actual Q std::atomic source compiled to IR and ARM64 ELF; identical requested orders, profile-specific helper imports and per-function baseline instructions; no execution' };
}

// Keep the existing corrected symbol reader, adding optional/weak imports for
// the API-level audit. A weak Bionic reference is still audited against Q.
export function parsePlatformSymbols(text) {
  const parsed = parseReadelf(text), weakImports = [];
  for (const line of text.split('\n')) {
    const match = line.match(/^\s*\d+:\s+[0-9a-fA-F]+\s+\S+\s+.+?\s+WEAK\s+(?:DEFAULT|PROTECTED|HIDDEN|INTERNAL)\s+UND\s+(\S+)/);
    if (!match) continue;
    const raw = match[1];
    weakImports.push({ name: raw.split('@')[0], version: raw.includes('@') ? raw.replace(/^[^@]*@@?/, '') : null, weak: true });
  }
  return { ...parsed, weakImports, allVersionedImports: [...parsed.versionedImports.map(item => ({ ...item, weak: false })), ...weakImports] };
}

// Static link inputs and the final .symtab may contain hidden/local definitions
// which are intentionally absent from the dynamic export table. These are never
// offered as shared-library providers.
export function parseDefinedSymbols(text) {
  const definitions = [];
  for (const line of text.split('\n')) {
    const match = line.match(/^\s*\d+:\s+([0-9a-fA-F]+)\s+\S+\s+.+?\s+(LOCAL|GLOBAL|WEAK|UNIQUE)\s+(DEFAULT|PROTECTED|HIDDEN|INTERNAL)\s+(\S+)\s+(\S+)/);
    if (match && match[4] !== 'UND') definitions.push({ name: match[5], value: match[1], binding: match[2], visibility: match[3], section: match[4] });
  }
  return definitions;
}

export function selectRuntimeCandidates(runtimeFiles, donorFiles, target) {
  const index = (files, label) => {
    const result = new Map();
    for (const entry of files) {
      if (result.has(entry.path)) throw new Error(`Ambiguous ${label} cache member: ${entry.path}`);
      result.set(entry.path, entry);
    }
    return result;
  };
  const runtime = index(runtimeFiles, 'runtime'), donor = index(donorFiles, 'donor');
  const names = new Set(runtimeFiles.filter(entry => new RegExp(`^(?:vayu|vndk30)/${target.directory}/[^/]+\\.so$`).test(entry.path))
    .map(entry => path.posix.basename(entry.path)));
  for (const name of ['libc.so', 'libm.so', 'libdl.so', 'libc++.so', 'ld-android.so']) names.add(name);
  const selected = [], missing = [];
  for (const name of names) {
    // The R service closure has one explicit provider per name. Q contributes
    // core bionic/loader and the Q C++ ABI provider only. Q log/utils must never
    // overwrite R providers selected by a previous iteration.
    const core = ['libc.so', 'libm.so', 'libdl.so'].includes(name);
    const members = name === 'ld-android.so' ? [`donor/bin/${target.linker}`]
      : core ? [`donor/${target.directory}/${name}`]
        : name === 'libc++.so' ? [`${target.directory}/${name}`]
          : ['liblog.so', 'libbinder_ndk.so', 'libdl_android.so'].includes(name) ? [`vayu/${target.directory}/${name}`]
            : [`vayu/${target.directory}/${name}`, `vndk30/${target.directory}/${name}`];
    const cache = name === 'libc++.so' ? 'donor-vintf' : 'runtime';
    const entry = members.map(member => (cache === 'runtime' ? runtime : donor).get(member)).find(Boolean);
    if (!entry) { missing.push({ name, requiredMembers: members, cache }); continue; }
    selected.push({ ...entry, name, cache, sourceRole: core || ['libc++.so', 'ld-android.so'].includes(name) ? 'donor' : 'base',
      sourceRomVersion: core || ['libc++.so', 'ld-android.so'].includes(name) ? 'V12.0.6.0.QFKMIXM' : 'V12.0.6.0.RJUMIXM' });
  }
  return { selected, missing, policy: 'One real R service provider per SONAME, Q libc++ and Q core bionic/loader; no Q utility/logging fallback' };
}

export function verifyPrivateLoaderProxy(provider, loader, target) {
  const abi = `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`;
  const imports = provider?.allVersionedImports ?? [];
  const expected = privateLoaderNames.map(name => `__loader_${name}`);
  const loaderVerified = loader?.abi === abi && loader?.name === 'ld-android.so'
    && loader?.sourceRole === 'donor' && loader?.sourceRomVersion === 'V12.0.6.0.QFKMIXM'
    && loader?.sha256 === qBionicPins[abi]['ld-android.so'];
  const checks = imports.map(request => ({ ...request, passed: loaderVerified && request.weak === true
    && request.version === null && expected.includes(request.name)
    && loader.versionedExports.some(definition => selectedProvidesSymbol(definition, request)) }));
  const exports = privateLoaderNames.map(name => ({ name, version: 'LIBDL_ANDROID',
    found: provider?.versionedExports.some(definition => definition.name === name && definition.version === 'LIBDL_ANDROID' && definition.default === true) ?? false }));
  return { passed: provider?.name === 'libdl_android.so' && provider?.soname === 'libdl_android.so'
      && provider?.abi === abi && provider?.sha256 === privateLoaderPins[target.arch]
      && provider?.sourceRole === 'base' && provider?.sourceRomVersion === 'V12.0.6.0.RJUMIXM'
      && provider?.needed.length === 1 && provider.needed[0] === 'ld-android.so'
      && imports.length === expected.length && new Set(imports.map(request => request.name)).size === expected.length
      && checks.every(check => check.passed) && exports.every(definition => definition.found),
    provider: provider ? { path: provider.path, abi: provider.abi, sha256: provider.sha256, source: provider.source } : null,
    loaderVerified, checks, exports, source: privateLoaderSource,
    scope: 'Pinned R private API proxy to the pinned Q loader; not a Q libc/libm/libdl replacement or namespace execution proof' };
}

export function verifyBinder30Exports(provider, target) {
  const names = [...historicalApi29.binderAvailabilitySymbols, 'AIBinder_markVintfStability'];
  const symbols = names.map(name => ({ name, version: 'LIBBINDER_NDK30',
    found: (provider?.versionedExports ?? []).some(definition => definition.name === name
      && definition.version === 'LIBBINDER_NDK30' && definition.default === true) }));
  return { passed: provider?.abi === `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`
      && provider?.sha256 === binder30Pins[target.arch] && symbols.every(item => item.found),
    expectedProviderSha256: binder30Pins[target.arch], provider: provider ? {
      path: provider.path, source: provider.source, abi: provider.abi, sha256: provider.sha256, needed: provider.needed } : null,
    symbols, compileApi: platformCompileApi, runtimeBionicApi: 29, declarationsUnmodified: true };
}

export function evaluateApi29Control(log, outcome) {
  const unavailable = historicalApi29.binderAvailabilitySymbols.map(name => ({ name,
    found: log.includes(`'${name}' is unavailable: introduced in Android 30`) }));
  return { api: 29, passed: outcome.exit === 1 && !outcome.signal && !outcome.error && unavailable.every(item => item.found),
    unavailable, expectedFailure: true, historicalRun: historicalApi29.run };
}

export function auditQbionicImports(objects, qProviders, catalogs, privateProxy = null) {
  const names = new Set(['libc.so', 'libm.so', 'libdl.so', 'ld-android.so']);
  const providers = qProviders.filter(item => names.has(item.name));
  const catalog29 = new Set(catalogs.api29), catalog30 = new Set(catalogs.api30);
  const qNames = new Set(providers.flatMap(item => item.versionedExports.map(definition => definition.name)));
  const target = targets.find(target => privateProxy?.abi === `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`);
  const proxyAudit = target ? verifyPrivateLoaderProxy(privateProxy, providers.find(provider => provider.name === 'ld-android.so'), target) : null;
  const checks = [], gaps = [];
  for (const object of objects) for (const request of object.allVersionedImports ?? object.versionedImports) {
    const isBionic = catalog29.has(request.name) || catalog30.has(request.name) || qNames.has(request.name)
      || /^LIB(?:C|M|DL)(?:_|$)/.test(request.version ?? '') || request.name.startsWith('__loader_') || privateLoaderNames.includes(request.name);
    if (!isBionic) continue;
    const candidates = providers.filter(provider => provider.abi === object.abi
      && provider.versionedExports.some(definition => selectedProvidesSymbol(definition, request)));
    const proxyMatches = proxyAudit?.passed === true && privateProxy.abi === object.abi
      && object.needed?.includes('libdl_android.so') && request.version === 'LIBDL_ANDROID'
      && privateProxy.versionedExports.some(definition => selectedProvidesSymbol(definition, request));
    const check = { requester: object.path, abi: object.abi, ...request,
      introducedAfter29InNdkCatalog: catalog30.has(request.name) && !catalog29.has(request.name),
      qProviders: candidates.map(({ name, sha256, source }) => ({ name, sha256, source })),
      selectedPrivateProxy: proxyMatches ? { name: privateProxy.name, sha256: privateProxy.sha256, source: privateProxy.source } : null,
      passed: candidates.length > 0 || proxyMatches === true };
    checks.push(check);
    if (!check.passed) gaps.push(check);
  }
  const completeQ = [...names].every(name => providers.some(item => item.name === name))
    && new Set(providers.map(item => item.name)).size === providers.length
    && new Set(providers.map(item => item.abi)).size === 1 && objects.every(item => item.abi === providers[0]?.abi)
    && providers.every(item => item.sourceRole === 'donor' && item.sourceRomVersion === 'V12.0.6.0.QFKMIXM'
      && qBionicPins[item.abi]?.[item.name] === item.sha256);
  return { passed: completeQ && checks.length > 0 && gaps.length === 0,
    completeQProviderSet: completeQ, checks, gaps, weakImportsIncluded: true, api30CatalogUsedAsRuntimeProvider: false,
    selectedQProviders: providers.map(({ name, abi, sha256, source, sourceRole, sourceRomVersion }) => ({ name, abi, sha256, source, sourceRole, sourceRomVersion })),
    privateProxyAudit: proxyAudit,
    scope: 'Every strong/weak core Bionic import requires exact Q exports; private LIBDL_ANDROID requests additionally require a verified selected R proxy and all its Q loader edges; no execution' };
}

export function manualLinkArguments(target) {
  // CRT and compiler builtins are real object/archive inputs added explicitly.
  // -nostdlib prevents the driver from silently supplying SDK libbinder/libc
  // or other placeholder shared libraries when a selected ROM export is absent.
  return ['-target', target.target, '-nostdlib', '-nostartfiles', '-nodefaultlibs', '-unwindlib=none', '-pie',
    '-Wl,--no-as-needed', '-Wl,--no-undefined', '-Wl,--allow-shlib-undefined',
    '-Wl,-z,now', '-Wl,-z,relro', '-Wl,--build-id=sha1',
    `-Wl,--dynamic-linker,/system/bin/${target.linker}`];
}

export function parseDepfile(text) {
  const joined = text.replace(/\\\r?\n/g, '');
  const colon = joined.indexOf(':');
  if (colon < 1) throw new Error('Invalid compiler dependency file');
  const result = [];
  let value = '', escaped = false;
  for (const character of joined.slice(colon + 1)) {
    if (escaped) { value += character; escaped = false; }
    else if (character === '\\') escaped = true;
    else if (/\s/.test(character)) { if (value) result.push(value); value = ''; }
    else value += character;
  }
  if (escaped) throw new Error('Truncated compiler dependency escape');
  if (value) result.push(value);
  return [...new Set(result)];
}

function git(directory, args) {
  return execFileSync('git', ['-C', directory, ...args], { encoding: 'utf8', timeout: 240000,
    maxBuffer: 16 * 1024 * 1024, env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' } }).trim();
}

function checkout(directory, pin, selected) {
  fs.mkdirSync(directory, { recursive: true });
  git(directory, ['init', '--quiet']);
  git(directory, ['remote', 'add', 'origin', `https://android.googlesource.com/${pin.repository}`]);
  git(directory, ['config', 'remote.origin.promisor', 'true']);
  git(directory, ['config', 'remote.origin.partialclonefilter', 'blob:none']);
  git(directory, ['sparse-checkout', 'init', '--cone']);
  git(directory, ['sparse-checkout', 'set', ...selected]);
  // Only selected include trees are checked out. Public source Git objects are
  // fetched at the immutable commit; no Android framework or image is copied.
  git(directory, ['-c', 'protocol.version=2', 'fetch', '--quiet', '--filter=blob:none', '--depth=1', 'origin', pin.revision]);
  git(directory, ['checkout', '--quiet', '--detach', 'FETCH_HEAD']);
  if (git(directory, ['rev-parse', 'HEAD']) !== pin.revision || git(directory, ['rev-parse', 'HEAD^{tree}']) !== pin.tree
      || git(directory, ['status', '--porcelain', '--untracked-files=all'])) throw new Error(`Pinned checkout differs: ${pin.repository}`);
  for (const [member, expected] of Object.entries(pin.anchors ?? {})) {
    if (hashFile(path.join(directory, member)) !== expected) throw new Error(`Pinned source SHA-256 differs: ${member}`);
  }
  const raw = execFileSync('git', ['-C', directory, 'ls-tree', '-rz', '--full-tree', 'HEAD', ...selected], {
    encoding: 'utf8', timeout: 240000, maxBuffer: 32 * 1024 * 1024 });
  const blobs = new Map();
  for (const entry of raw.split('\0').filter(Boolean)) {
    const match = entry.match(/^(100644|100755) blob ([a-f0-9]{40})\t(.+)$/);
    if (match) blobs.set(match[3], match[2]);
  }
  return { directory, pin, blobs };
}

export function collectIncludeRoots(root) {
  const result = [];
  const visit = directory => {
    if (directory.includes('/external/libcxx')) return; // Always use the Q libc++ headers.
    if (['include', 'include_ndk', 'include_platform', 'include_vndk', 'gen'].includes(path.basename(directory))) result.push(directory);
    for (const item of fs.readdirSync(directory, { withFileTypes: true })) if (item.isDirectory()) visit(path.join(directory, item.name));
  };
  visit(root);
  return result.sort();
}

function sourceDependency(filename, trees, project, ndk) {
  const absolute = fs.realpathSync(filename);
  if (!fs.lstatSync(absolute).isFile()) throw new Error('A compiler dependency is not a regular file');
  for (const source of trees) {
    const member = path.relative(source.directory, absolute);
    if (member.startsWith('../') || path.isAbsolute(member)) continue;
    const expected = source.blobs.get(member);
    const bytes = fs.readFileSync(absolute);
    const gitHash = createHash('sha1').update(Buffer.from(`blob ${bytes.length}\0`)).update(bytes).digest('hex');
    if (!expected || expected !== gitHash) throw new Error(`Consumed source is outside the pinned Git tree: ${member}`);
    return { repository: source.pin.repository, revision: source.pin.revision, member, gitBlob: gitHash, sha256: sha256(bytes), bytes: bytes.length };
  }
  for (const [role, directory] of [['project', project], ['ndk', ndk]]) {
    const member = path.relative(directory, absolute);
    if (!member.startsWith('../') && !path.isAbsolute(member)) return { role, member, sha256: hashFile(absolute), bytes: fs.statSync(absolute).size };
  }
  throw new Error(`Compiler consumed a header outside the pinned/project/NDK roots: ${absolute}`);
}

function runCompiler(compiler, args, reports, name) {
  const result = spawnSync(compiler, args, { encoding: 'utf8', timeout: 240000, maxBuffer: 16 * 1024 * 1024 });
  const log = `${result.stdout ?? ''}${result.stderr ?? ''}${result.error ? `\n${result.error.message}` : ''}`;
  fs.writeFileSync(path.join(reports, `${name}.txt`), log.slice(-65536));
  return { passed: result.status === 0 && !result.signal && !result.error,
    exit: result.status, signal: result.signal, error: result.error?.message ?? null,
    diagnostic: `${name}.txt`, logTruncated: log.length > 65536 };
}

export function auditSelectedClosure(roots, providers) {
  const byName = new Map(providers.map(item => [item.name, item]));
  if (byName.size !== providers.length) throw new Error('Ambiguous selected provider SONAME');
  const queue = [...roots], selected = new Map(), missingDependencies = [];
  while (queue.length) {
    const item = queue.shift();
    if (selected.has(item.path)) continue;
    selected.set(item.path, item);
    for (const name of item.needed) {
      const provider = byName.get(name);
      if (!provider || provider.abi !== item.abi) missingDependencies.push({ requester: item.path, name, abi: item.abi });
      else queue.push(provider);
    }
  }
  const symbolGaps = [], resolutions = [];
  for (const item of selected.values()) {
    // Each requester must reach its provider through its own DT_NEEDED graph.
    // A sibling root's exports cannot fill a gap. This is a necessary static
    // check, not a model of preloads or proof of ROM namespace visibility.
    const scope = [], pending = item.path.startsWith('object:')
      ? roots.filter(root => root.path.startsWith('object:') && root.abi === item.abi) : [item], seen = new Set();
    while (pending.length) {
      const node = pending.shift();
      if (seen.has(node.path)) continue;
      seen.add(node.path); scope.push(node);
      for (const name of node.needed) {
        const provider = byName.get(name);
        if (provider?.abi === item.abi) pending.push(provider);
      }
    }
    for (const request of item.versionedImports) {
      const provider = scope.find(provider => provider.versionedExports.some(definition => selectedProvidesSymbol(definition, request)));
      if (!provider) symbolGaps.push({ requester: item.path, abi: item.abi, ...request });
      else resolutions.push({ requester: item.path, abi: item.abi, ...request, provider: provider.path });
    }
  }
  return { symbolParser: 2, libraries: [...selected.values()].map(({ path, name, abi, sha256, needed, source }) => ({ path, name, abi, sha256, needed, source })),
    missingDependencies, symbolGaps, resolutions, passed: !missingDependencies.length && !symbolGaps.length,
    method: 'Single selected provider per SONAME; each DSO requires its own DT_NEEDED reachability, exact version and ABI; actual static service objects form one link group', namespaceValidated: false };
}

export function parseArchiveExtractions(text) {
  const lines = text.trimEnd().split('\n');
  if (lines.shift()?.replace(/\r$/, '') !== 'reference\textracted\tsymbol') throw new Error('Invalid LLD archive extraction evidence');
  return lines.map(line => {
    const fields = line.replace(/\r$/, '').split('\t');
    if (fields.length !== 3 || fields.some(value => !value)) throw new Error('Invalid LLD extraction record');
    const member = fields[1].match(/^(.+)\(([^()]+)\)$/);
    if (!member) throw new Error('LLD extraction is not an archive member');
    return { reference: fields[0], archive: member[1], member: member[2], symbol: fields[2] };
  });
}

export function explainStaticLinkGaps(audit, { abi, linkPassed, inputs, finalDefinitions, finalImports }) {
  const explained = [], remaining = [];
  for (const gap of audit.symbolGaps) {
    const sources = inputs.filter(input => input.verified === true && input.abi === abi
      && input.definitions.some(definition => definition.name === gap.name && ['GLOBAL', 'WEAK'].includes(definition.binding)));
    // Only object references may resolve through static inputs. Never let an
    // executable's hidden symbol repair a DSO dependency or a versioned import.
    const resolved = linkPassed === true && gap.abi === abi && gap.requester.startsWith('object:') && !gap.version
      && sources.length === 1 && finalDefinitions.some(definition => definition.name === gap.name && definition.section !== 'UND')
      && !finalImports.some(request => request.name === gap.name);
    if (resolved) explained.push({ ...gap, staticInput: sources[0].member, sha256: sources[0].sha256 });
    else remaining.push(gap);
  }
  return { passed: linkPassed === true && !audit.missingDependencies.length && !remaining.length,
    explained, remainingGaps: remaining, missingDependencies: audit.missingDependencies,
    scope: 'Original object audit retained; exclusions require one verified extracted archive/CRT definition and the actual final ELF definition, with no remaining final import' };
}

function staticLinkEvidence({ compiler, tools, ndk, directory, reports, target, inputs, extractionFile, executable, label = target.arch }) {
  const abi = `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`;
  const records = parseArchiveExtractions(fs.readFileSync(extractionFile, 'utf8'));
  fs.copyFileSync(extractionFile, path.join(reports, `${label}-archive-extractions.txt`));
  const builtins = inputs.find(input => input.role === 'builtins');
  const members = execFileSync(path.join(tools, 'llvm-ar'), ['t', builtins.filename], { encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024 }).trimEnd().split('\n');
  const readSymbols = filename => execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--symbols', filename], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  const definitions = filename => parseDefinedSymbols(readSymbols(filename));
  const evidence = inputs.filter(input => input.role !== 'builtins').map(input => {
    const text = readSymbols(input.filename);
    return { member: path.relative(ndk, input.filename), role: input.role, abi, sha256: input.sha256, verified: input.verified,
      definitions: parseDefinedSymbols(text), imports: parsePlatformSymbols(text).allVersionedImports };
  });
  for (const [index, member] of [...new Set(records.map(record => record.member))].entries()) {
    const references = records.filter(record => record.member === member);
    if (references.some(record => path.resolve(record.archive) !== builtins.filename)
        || members.filter(name => name === member).length !== 1) throw new Error('Extraction evidence must identify a unique member of the pinned builtins archive');
    const bytes = execFileSync(path.join(tools, 'llvm-ar'), ['p', builtins.filename, member], { timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
    inspectElfIdentity(bytes, target, 1);
    const filename = path.join(directory, `${label}-extracted-builtins-${index}.o`);
    fs.writeFileSync(filename, bytes);
    const text = readSymbols(filename), symbols = parseDefinedSymbols(text);
    if (!references.every(record => symbols.some(definition => definition.name === record.symbol && ['GLOBAL', 'WEAK'].includes(definition.binding)))) throw new Error('Extracted archive member does not define the LLD extraction symbol');
    evidence.push({ role: 'extracted-builtins', member: `${path.relative(ndk, builtins.filename)}(${member})`,
      archiveSha256: builtins.sha256, sha256: sha256(bytes), abi, verified: builtins.verified, definitions: symbols,
      imports: parsePlatformSymbols(text).allVersionedImports, references });
  }
  return { compilerSha256: hashFile(compiler), extractionSha256: hashFile(extractionFile), inputs: evidence,
    finalDefinitions: definitions(executable), source: compilerRt, allInputsVerified: inputs.every(input => input.verified) };
}

function verifiedBuiltins({ compiler, ndk, target }) {
  const filename = execFileSync(compiler, ['-target', target.target, '--print-libgcc-file-name'], { encoding: 'utf8', timeout: 30000 }).trim();
  if (!path.isAbsolute(filename) || !fs.realpathSync(filename).startsWith(`${fs.realpathSync(ndk)}/`)
      || !fs.lstatSync(filename).isFile() || fs.readFileSync(filename).subarray(0, 8).toString() !== '!<arch>\n') throw new Error('NDK compiler builtins must be a real archive inside the pinned NDK');
  const digest = hashFile(filename);
  if (digest !== ndkLinkPins[target.arch].builtins) throw new Error('Compiler-builtins archive differs from the reviewed actual input');
  return { role: 'builtins', filename, sha256: digest, verified: true };
}

export function evaluateAtomicLinkPair(defaultControl, baselineControl) {
  const extracted = control => control.staticLinkEvidence?.inputs.filter(input => input.role === 'extracted-builtins') ?? [];
  const probes = extracted(defaultControl).filter(input => input.definitions.some(definition => definition.name === '__aarch64_have_lse_atomics')
    && input.imports.some(request => request.name === 'memfd_create' && request.weak === true && request.version === null));
  const helpers = extracted(defaultControl).filter(input => input.definitions.some(definition => outlineHelper(definition.name)));
  const helperChain = probes.length === 1 && probes[0].references.some(reference => reference.symbol === '__aarch64_have_lse_atomics'
    && helpers.some(helper => reference.reference.endsWith(`(${helper.member.match(/\(([^()]+)\)$/)?.[1]})`)));
  const defaultGaps = defaultControl.qBionicAudit?.gaps ?? [];
  const expectedRejection = defaultControl.qBionicAudit?.completeQProviderSet === true
    && defaultControl.qBionicAudit?.passed === false && defaultGaps.length >= 2
    && defaultGaps.some(gap => gap.requester === defaultControl.path)
    && defaultGaps.some(gap => gap.requester.startsWith('ndk:'))
    && defaultGaps.every(gap => gap.name === 'memfd_create' && gap.weak === true && gap.version === null);
  const baselineNoOutlineRuntime = extracted(baselineControl).every(input => !input.definitions.some(definition => outlineHelper(definition.name)
    || ['__aarch64_have_lse_atomics', '__aarch64_cpu_features'].includes(definition.name)))
    && !(baselineControl.executable?.allVersionedImports ?? []).some(request => request.name === 'memfd_create' || outlineHelper(request.name));
  return { passed: defaultControl.linked === true && baselineControl.linked === true
      && defaultControl.staticLinkEvidence?.allInputsVerified === true && baselineControl.staticLinkEvidence?.allInputsVerified === true
      && helperChain && expectedRejection && baselineNoOutlineRuntime && baselineControl.qBionicAudit?.passed === true,
    helperChain, expectedDefaultQRejection: expectedRejection, baselineNoOutlineRuntime,
    probeMembers: probes.map(({ member, sha256, references }) => ({ member, sha256, references })),
    scope: 'Default negative control retains all weak Q audit failures; baseline must remove the actual helper-to-CPU-probe extraction and pass the unchanged Q audit' };
}

function atomicCodegenControls({ compiler, tools, ndk, target, includes, directory, reports, commands, qProviders, catalogs, recordDependency }) {
  if (target.arch !== 'arm64') throw new Error('Atomics compiler control requires ARM64');
  const source = path.join(directory, 'atomic-control.cpp');
  fs.writeFileSync(source, atomicControlSource);
  const result = { sourceSha256: sha256(atomicControlSource), results: [], passed: false,
    source: compilerRt, qBuild, qCompiler, qLlvm, runtimeExecuted: false, apiDeclarationsChanged: false };
  const abi = 'ELF64-machine183', builtins = verifiedBuiltins({ compiler, ndk, target });
  try {
  for (const api of [29, 30]) {
    const pair = { api, profiles: [], passed: false };
    result.results.push(pair);
    for (const profile of ['toolchain-default', 'armv8-baseline']) {
      const name = `arm64-atomic-${api}-${profile}`, object = path.join(directory, `${name}.o`), depfile = `${object}.d`;
      const ir = path.join(directory, `${name}.ll`);
      // Only debug metadata is omitted. Both profiles consume the same pinned
      // Q <atomic> and NDK C headers; -g does not affect the requested ordering.
      const flags = compileArguments(target, [includes[0]], { api, atomics: profile }).filter(flag => flag !== '-g');
      const control = { profile, path: path.join(directory, `${name}.so`), linked: false, compileApi: api };
      pair.profiles.push(control);
      const attempts = [];
      for (const [role, suffix, args] of [
        ['atomic-object', 'compile', [...flags, '-MD', '-MF', depfile, '-c', source, '-o', object]],
        ['atomic-ordering-ir', 'ir', [...flags, '-S', '-emit-llvm', source, '-o', ir]],
        ['atomic-driver-features', 'driver', [...flags, '-###', '-c', source, '-o', object]],
      ]) {
        commands.push({ compiler, api, role, profile, args });
        attempts.push(runCompiler(compiler, args, reports, `${name}-${suffix}`));
      }
      control.compileAttempts = attempts;
      if (!attempts.every(attempt => attempt.passed && !attempt.logTruncated)) continue;
      inspectElfIdentity(fs.readFileSync(object), target, 1);
      control.objectSha256 = hashFile(object);
      control.symbols = parsePlatformSymbols(execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--symbols', object], { encoding: 'utf8' }));
      const disassembly = execFileSync(path.join(tools, 'llvm-objdump'), ['--disassemble', '--no-show-raw-insn', object], { encoding: 'utf8', timeout: 30000 });
      const irText = fs.readFileSync(ir, 'utf8');
      if (disassembly.length > 65536 || irText.length > 65536) throw new Error('Atomic control report exceeds its small-text bound');
      fs.writeFileSync(path.join(reports, `${name}-disassembly.txt`), disassembly);
      fs.writeFileSync(path.join(reports, `${name}.ll`), irText);
      control.disassemblySha256 = sha256(disassembly); control.irSha256 = sha256(irText);
      control.codegen = evaluateAtomicCodegen({ profile, ir: irText, disassembly, symbols: control.symbols,
        driver: fs.readFileSync(path.join(reports, `${name}-driver.txt`), 'utf8') });
      for (const dependency of parseDepfile(fs.readFileSync(depfile, 'utf8'))) {
        if (fs.realpathSync(dependency) !== source) recordDependency(dependency);
      }
      if (!control.codegen.passed) continue;
      const extractionFile = path.join(directory, `${name}-extractions.tsv`);
      const args = ['-target', target.target, '-nostdlib', '-nostartfiles', '-nodefaultlibs', '-unwindlib=none', '-shared',
        '-Wl,--no-as-needed', '-Wl,--no-undefined', '-Wl,--allow-shlib-undefined', '-Wl,-z,now',
        `-Wl,-soname,${name}.so`, object, ...qProviders.filter(provider => provider.name !== 'ld-android.so').map(provider => provider.path),
        builtins.filename, `-Wl,--why-extract=${extractionFile}`, '-o', control.path];
      commands.push({ compiler, api, role: 'atomic-control-real-Q-link', profile, args });
      control.linkAttempt = runCompiler(compiler, args, reports, `${name}-link`);
      if (!control.linkAttempt.passed) continue;
      inspectElfIdentity(fs.readFileSync(control.path), target, 3);
      control.linked = true; control.sha256 = hashFile(control.path);
      control.executable = parsePlatformSymbols(execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--dynamic', '--dyn-syms', control.path], { encoding: 'utf8' }));
      if (control.executable.soname !== `${name}.so`) throw new Error('Atomic control SONAME differs');
      control.staticLinkEvidence = staticLinkEvidence({ compiler, tools, ndk, directory, reports, target,
        inputs: [builtins], extractionFile, executable: control.path, label: name });
      control.qBionicAudit = auditQbionicImports([{ path: control.path, abi, ...control.executable },
        ...control.staticLinkEvidence.inputs.map(input => ({ path: `ndk:${input.member}`, abi, allVersionedImports: input.imports })),
        ...qProviders], qProviders, catalogs);
    }
    pair.linkProof = evaluateAtomicLinkPair(pair.profiles[0], pair.profiles[1]);
    pair.passed = pair.profiles.every(control => control.codegen?.passed === true) && pair.linkProof.passed;
  }
  result.passed = result.results.length === 2 && result.results.every(pair => pair.passed);
  } catch (error) { result.error = String(error.stack ?? error).slice(-65536); }
  return result;
}

export async function crossBuild({ project, reports }) {
  assertCrossBuildHost();
  fs.mkdirSync(reports, { recursive: true });
  const work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'hal-light-adapter-build-'));
  const result = { ndkRevision, api: platformCompileApi, runtimeBionicApi: 29, linkCrtApi: 29,
    profile: 'API30 platform headers, explicit ARM64 armv8-a inline atomics, selected R Binder above real Q bionic; mixed-runtime diagnostic only',
    historicalApi29, historicalApi30, cxxAbi: 'std::__1', localeGuard, sourcePatched: false,
    sourceDirectories: ['arm/include', 'arm64/include', 'Q-libcxx/include'], results: [],
    androidTranslationUnitsCompiled: false, actualGeneratedBindingsCompiled: false, serviceExecuted: false,
    binderDriverIpcTested: false, frameworkHalTested: false, readyToPackage: false, deviceBootTested: false };
  const commands = [], consumed = new Map();
  try {
    const sdk = process.env.ANDROID_HOME ?? process.env.ANDROID_SDK_ROOT ?? '/usr/local/lib/android/sdk';
    const ndk = path.join(sdk, 'ndk', ndkRevision);
    const tools = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin');
    const compiler = path.join(tools, 'clang++');
    const properties = fs.readFileSync(path.join(ndk, 'source.properties'), 'utf8');
    if (!new RegExp(`^Pkg\\.Revision\\s*=\\s*${ndkRevision.replaceAll('.', '\\.')}\\s*$`, 'm').test(properties)
        || !fs.statSync(compiler).isFile()) throw new Error('Exact Android NDK revision/compiler is missing');
    result.compiler = { sha256: hashFile(compiler), version: execFileSync(compiler, ['--version'], { encoding: 'utf8' }).trim(), sourcePropertiesSha256: sha256(properties) };
    if (result.compiler.sha256 !== 'a871130d810536f7bb924c8aeaff57c66de27bed9b13d0ccafba25fdcc8bd02d'
        || !result.compiler.version.includes('based on r522817c') || !result.compiler.version.includes(compilerRt.revision)) throw new Error('Compiler identity differs from the reviewed NDK27 toolchain');
    result.compilerRuntimeSource = { ...compilerRt, scope: 'Pinned compiler base source; actual shipped archive and extracted member hashes are checked independently' };
    const cxx = checkout(path.join(work, 'q-libcxx'), qCxx, ['include']);
    const snapshot = checkout(path.join(work, 'vndk30-headers'), snapshotPin, ['arm/include', 'arm64/include']);
    result.sources = [qCxx, snapshotPin];
    let inputs = null, donor = null;
    try { inputs = await verifiedRuntimeInputs(); result.runtimeManifestSha256 = hashFile(path.join(runtimeRoot, 'manifest.json')); }
    catch (error) { result.linkInputBlocker = `Selected ROM runtime cache unavailable/invalid: ${error.message}`; }
    try { donor = await verifiedVintfInputs(); result.donorManifestSha256 = hashFile(path.join(vintfRoot, 'manifest.json')); }
    catch (error) { result.donorInputBlocker = `Donor Q libc++ cache unavailable/invalid: ${error.message}`; }
    for (const target of targets) {
      const item = { arch: target.arch, abi: `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`,
        translationUnits: [], generatedBindings: [], linked: false, dependencyAudit: null,
        api29Controls: [], api29RejectionControlsPassed: false, compileApi: platformCompileApi, runtimeBionicApi: 29 };
      result.results.push(item);
      const directory = path.join(work, target.arch);
      fs.mkdirSync(directory);
      const includes = [path.join(cxx.directory, 'include'), ...collectIncludeRoots(path.join(snapshot.directory, target.arch, 'include'))];
      const atomicProfile = target.arch === 'arm64' ? 'armv8-baseline' : 'toolchain-default';
      const flags = compileArguments(target, includes, { api: platformCompileApi, atomics: atomicProfile });
      item.atomicProfile = atomicProfile;
      for (const [member, expected] of Object.entries(snapshotHeaderAnchors)) {
        const filename = path.join(snapshot.directory, target.arch, 'include', member);
        if (hashFile(filename) !== expected) throw new Error(`Real platform header checksum differs: ${target.arch}/${member}`);
      }
      item.loggingHeader = { root: `${target.arch}/include/system/core/liblog/include_vndk`,
        sha256: snapshotHeaderAnchors['system/core/liblog/include_vndk/log/log.h'], fabricated: false };
      for (const [member, expected] of Object.entries(generatedSources)) {
        const name = `${target.arch}/${aidlPath}/android/hardware/light/${member}`;
        if (hashFile(path.join(snapshot.directory, name)) !== expected) throw new Error(`Generated AIDL source SHA-256 differs: ${name}`);
      }
      const units = [
        ...['core.cpp', 'android.cpp', 'service.cpp'].map(name => ({ name, source: path.join(project, 'compat/hal-light-adapter', name), generated: false })),
        ...Object.keys(generatedSources).map(name => ({ name, source: path.join(snapshot.directory, target.arch, aidlPath, 'android/hardware/light', name), generated: true })),
      ];
      // Reproduce the original API29 declaration failure without suppressing
      // availability checks or changing any annotated upstream header.
      for (const unit of units.filter(unit => ['android.cpp', 'ILights.cpp'].includes(unit.name))) {
        const args = [...compileArguments(target, includes), '-c', unit.source, '-o', path.join(directory, `api29-control-${unit.name}.o`)];
        commands.push({ compiler, api: 29, role: 'original-availability-rejection-control', args });
        const name = `${target.arch}-api29-control-${unit.name}`;
        const attempt = runCompiler(compiler, args, reports, name);
        const evidence = evaluateApi29Control(fs.readFileSync(path.join(reports, attempt.diagnostic), 'utf8'), attempt);
        item.api29Controls.push({ name: unit.name, compilationSucceeded: attempt.passed, ...attempt, ...evidence });
      }
      item.api29RejectionControlsPassed = item.api29Controls.length === 2 && item.api29Controls.every(control => control.passed);
      const inspect = (filename, name, source, sourceRole = null, sourceRomVersion = null) => {
        const bytes = fs.readFileSync(filename);
        inspectElfIdentity(bytes, target, 3);
        const parsed = parsePlatformSymbols(execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }));
        if (name !== 'ld-android.so' && parsed.soname !== name) throw new Error(`Selected provider SONAME differs: ${name}`);
        return { path: filename, name, source, sourceRole, sourceRomVersion, abi: item.abi, sha256: sha256(bytes), ...parsed };
      };
      const binderEntry = inputs?.files.find(entry => entry.path === `vayu/${target.directory}/libbinder_ndk.so`);
      const binder = binderEntry ? inspect(path.join(runtimeRoot, binderEntry.path), 'libbinder_ndk.so', binderEntry.source, 'base', inputs.source.base.version) : null;
      item.binder30Preflight = verifyBinder30Exports(binder, target);
      if (!item.binder30Preflight.passed) {
        item.compileBlocker = 'API30 diagnostic requires the exact selected real R Binder provider and all four LIBBINDER_NDK30 exports; no availability suppression or SDK Binder fallback is allowed';
        continue;
      }
      const qProviders = [];
      for (const name of ['libc.so', 'libm.so', 'libdl.so']) {
        const entry = inputs.files.find(entry => entry.path === `donor/${target.directory}/${name}`);
        if (entry) {
          const provider = inspect(path.join(runtimeRoot, entry.path), name, entry.source, 'donor', inputs.source.donor.version);
          if (provider.sha256 !== qBionicPins[item.abi][name]) throw new Error(`Donor Q bionic differs from the reviewed provider: ${target.arch}/${name}`);
          qProviders.push(provider);
        }
      }
      const loader = inputs.files.find(entry => entry.path === `donor/bin/${target.linker}`);
      if (loader) qProviders.push(inspect(path.join(runtimeRoot, loader.path), 'ld-android.so', loader.source, 'donor', inputs.source.donor.version));
      const catalogs = { api29: [], api30: [], libraries: [], usedAsLinkInputs: false };
      const triple = target.arch === 'arm' ? 'arm-linux-androideabi' : 'aarch64-linux-android';
      for (const api of [29, 30]) for (const name of ['libc.so', 'libm.so', 'libdl.so']) {
        // SDK ELFs are read only as API export catalogs, never provided to the
        // linker or counted as runtime providers. Actual imports require Q ELF.
        const filename = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib', triple, String(api), name);
        const elf = inspect(filename, name, 'NDK API export catalog only');
        catalogs[`api${api}`].push(...elf.exports);
        catalogs.libraries.push({ member: path.relative(ndk, filename), api, sha256: elf.sha256, exportCount: elf.exports.length });
      }
      item.bionicApiCatalogs = { libraries: catalogs.libraries, usedAsLinkInputs: false };
      if (qProviders.filter(provider => ['libc.so', 'libm.so', 'libdl.so'].includes(provider.name)).length !== 3) {
        item.compileBlocker = 'API30 diagnostic has no complete verified donor Q bionic provider set';
        continue;
      }
      if (target.arch === 'arm64') {
        item.atomicCodegenControls = atomicCodegenControls({ compiler, tools, ndk, target, includes, directory, reports,
          commands, qProviders, catalogs, recordDependency: dependency => {
            const evidence = sourceDependency(dependency, [cxx, snapshot], project, ndk);
            consumed.set(`${evidence.repository ?? evidence.role}:${evidence.member}`, evidence);
          } });
        if (!item.atomicCodegenControls.passed) {
          item.compileBlocker = 'ARM64 baseline atomics requires actual API29/API30 IR, helper-import, baseline disassembly and default-negative/baseline-Q link controls; inspect atomicCodegenControls';
          continue;
        }
      }
      for (const unit of units) {
        const object = path.join(directory, `${unit.name}.o`), depfile = `${object}.d`;
        const args = [...flags, '-MD', '-MF', depfile, '-c', unit.source, '-o', object];
        commands.push({ compiler, api: platformCompileApi, role: 'mixed-runtime-platform-compile', args });
        const attempt = runCompiler(compiler, args, reports, `${target.arch}-${unit.name}-compile`);
        const compiled = { name: unit.name, compileApi: platformCompileApi, atomicProfile, sourceSha256: hashFile(unit.source), ...attempt };
        (unit.generated ? item.generatedBindings : item.translationUnits).push(compiled);
        if (!attempt.passed) continue;
        compiled.abi = inspectElfIdentity(fs.readFileSync(object), target, 1);
        compiled.sha256 = hashFile(object);
        compiled.symbols = parsePlatformSymbols(execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--symbols', object], { encoding: 'utf8' }));
        if ([...compiled.symbols.imports, ...compiled.symbols.exports].some(name => name.includes('__ndk1'))) throw new Error('An Android object used the NDK C++ ABI instead of Q platform libc++');
        if (target.arch === 'arm64' && compiled.symbols.allVersionedImports.some(request => outlineHelper(request.name))) throw new Error('A baseline ARM64 service/generated object retained an outlined atomics helper import');
        if (unit.generated && unit.name === 'ILights.cpp' && !compiled.symbols.imports.includes('AIBinder_markVintfStability')) throw new Error('The real generated binding did not retain its VINTF stability import');
        const dependencies = parseDepfile(fs.readFileSync(depfile, 'utf8'));
        compiled.dependencyCount = dependencies.length;
        for (const dependency of dependencies) {
          const evidence = sourceDependency(dependency, [cxx, snapshot], project, ndk);
          consumed.set(`${evidence.repository ?? evidence.role}:${evidence.member}`, evidence);
        }
        compiled.validated = true;
      }
      const unitsOk = item.translationUnits.length === 3 && item.translationUnits.every(unit => unit.passed && unit.validated);
      const bindingsOk = item.generatedBindings.length === 3 && item.generatedBindings.every(unit => unit.passed && unit.validated);
      item.translationUnitsCompiled = unitsOk;
      item.generatedBindingsCompiled = bindingsOk;
      item.platformCxxAbiObserved = [...item.translationUnits, ...item.generatedBindings]
        .some(unit => [...(unit.symbols?.imports ?? []), ...(unit.symbols?.exports ?? [])].some(name => name.includes('St3__1')));
      if ((unitsOk || bindingsOk) && !item.platformCxxAbiObserved) throw new Error('No std::__1 platform ABI reference was observed in the Android objects');
      const compiledObjects = [...item.translationUnits, ...item.generatedBindings].filter(unit => unit.validated)
        .map(unit => ({ path: `object:${unit.name}`, abi: item.abi, ...unit.symbols }));
      item.qBionicObjectAudit = auditQbionicImports(compiledObjects, qProviders, catalogs);
      if (!unitsOk || !inputs) continue;
      try {
      const abi = item.abi;
      const candidates = selectRuntimeCandidates(inputs.files, donor?.files ?? [], target);
      item.providerSelection = { policy: candidates.policy, selected: [], missing: [] };
      const providers = new Map(candidates.selected.map(entry => [entry.name, { ...entry,
        filename: path.join(entry.cache === 'runtime' ? runtimeRoot : vintfRoot, entry.path) }]));
      const roots = ['android.hardware.light@2.0.so', 'android.hardware.light-V1-ndk_platform.so',
        'libhidlbase.so', 'libbinder_ndk.so', 'libutils.so', 'libc++.so', 'libc.so', 'libm.so', 'libdl.so'];
      const selected = new Map();
      const queue = [...roots];
      while (queue.length) {
        const name = queue.shift();
        if (selected.has(name) || !providers.has(name)) continue;
        const provider = providers.get(name), elf = inspect(provider.filename, name, provider.source, provider.sourceRole, provider.sourceRomVersion);
        if (elf.sha256 !== provider.sha256) throw new Error(`Selected provider differs from the verified cache manifest: ${name}`);
        if (name === 'libc++.so' && elf.sha256 !== qCxxProviderPins[target.arch]) throw new Error('Q platform C++ provider differs from the reviewed identity');
        if (qBionicPins[abi][name] && elf.sha256 !== qBionicPins[abi][name]) throw new Error(`Core Q bionic/loader identity differs: ${name}`);
        selected.set(name, elf); queue.push(...elf.needed);
        item.providerSelection.selected.push({ name, member: provider.path, cache: provider.cache,
          sha256: elf.sha256, source: elf.source, sourceRole: elf.sourceRole, sourceRomVersion: elf.sourceRomVersion });
      }
      const required = new Set([...roots, ...[...selected.values()].flatMap(elf => elf.needed)]);
      item.providerSelection.missing = candidates.missing.filter(entry => required.has(entry.name));
      const missingRoots = roots.filter(name => !selected.has(name));
      if (missingRoots.length) { item.linkBlocker = `Real root providers missing: ${missingRoots.join(', ')}`; continue; }
      const privateProxy = selected.get('libdl_android.so');
      item.privateLoaderProxyAudit = verifyPrivateLoaderProxy(privateProxy, selected.get('ld-android.so'), target);
      const executable = path.join(directory, 'vayu.light-hidl-bridge');
      const crtDirectory = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib', triple, '29');
      const crtBegin = path.join(crtDirectory, 'crtbegin_dynamic.o');
      const crtEnd = path.join(crtDirectory, 'crtend_android.o');
      for (const name of [crtBegin, crtEnd]) inspectElfIdentity(fs.readFileSync(name), target, 1);
      const builtins = verifiedBuiltins({ compiler, ndk, target }).filename;
      const linkInputs = Object.entries({ crtBegin, crtEnd, builtins }).map(([role, filename]) => ({ role, filename,
        sha256: hashFile(filename), verified: hashFile(filename) === ndkLinkPins[target.arch][role] }));
      item.ndkLinkObjects = linkInputs.map(({ role, filename, sha256, verified }) => ({ role, member: path.relative(ndk, filename), sha256, verified }));
      if (!linkInputs.every(input => input.verified)) throw new Error('NDK API29 CRT or compiler-builtins archive differs from the reviewed actual input');
      const extractionFile = path.join(directory, 'archive-extractions.tsv');
      const args = [...manualLinkArguments(target), crtBegin,
        ...item.translationUnits.map(unit => path.join(directory, `${unit.name}.o`)),
        ...[...selected.values()].filter(elf => elf.name !== 'ld-android.so').map(elf => elf.path), builtins, crtEnd,
        `-Wl,--why-extract=${extractionFile}`, '-o', executable];
      commands.push({ compiler, args });
      item.linkAttempt = runCompiler(compiler, args, reports, `${target.arch}-service-link`);
      const objects = item.translationUnits.map(unit => ({ path: `object:${unit.name}`, abi,
        needed: roots, versionedImports: unit.symbols.versionedImports, versionedExports: unit.symbols.versionedExports }));
      item.dependencyAudit = auditSelectedClosure(objects, [...selected.values()]);
      item.qBionicTransitiveAudit = auditQbionicImports([...compiledObjects, ...selected.values()], qProviders, catalogs, privateProxy);
      if (item.linkAttempt.passed) {
        const bytes = fs.readFileSync(executable);
        inspectElfIdentity(bytes, target, 3);
        item.linked = true; item.executableSha256 = sha256(bytes); item.executableBytes = bytes.length;
        item.executable = parsePlatformSymbols(execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--dynamic', '--dyn-syms', executable], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }));
        // This executable is never executed or installed. Audit unresolved DSO
        // requirements separately despite allowing them through the linker.
        item.executableDependencyAudit = auditSelectedClosure([{ path: executable, abi, ...item.executable }], [...selected.values()]);
        item.qBionicExecutableAudit = auditQbionicImports([{ path: executable, abi, ...item.executable }, ...selected.values()], qProviders, catalogs, privateProxy);
        item.staticLinkEvidence = staticLinkEvidence({ compiler, tools, ndk, directory, reports, target, inputs: linkInputs, extractionFile, executable });
        item.qBionicStaticInputAudit = auditQbionicImports(item.staticLinkEvidence.inputs.map(input => ({
          path: `ndk:${input.member}`, abi, allVersionedImports: input.imports })), qProviders, catalogs);
        item.objectLinkResolution = explainStaticLinkGaps(item.dependencyAudit, { abi, linkPassed: item.linked,
          inputs: item.staticLinkEvidence.inputs, finalDefinitions: item.staticLinkEvidence.finalDefinitions, finalImports: item.executable.allVersionedImports });
        item.compilerRuntimeWeakImports = item.executable.weakImports.map(request => ({ ...request,
          extractedMembers: item.staticLinkEvidence.inputs.filter(input => input.role === 'extracted-builtins'
            && input.imports?.some(symbol => symbol.name === request.name))
            .map(input => ({ member: input.member, sha256: input.sha256 })),
          strictQAuditPassed: item.qBionicExecutableAudit.checks.find(check => check.requester === executable && check.name === request.name)?.passed ?? false }));
        if (target.arch === 'arm64') {
          const requests = [item.executable, ...item.staticLinkEvidence.inputs.map(input => ({ allVersionedImports: input.imports }))]
            .flatMap(elf => elf.allVersionedImports);
          const definitions = [...item.staticLinkEvidence.finalDefinitions, ...item.staticLinkEvidence.inputs.flatMap(input => input.definitions)];
          const forbiddenImports = requests.filter(request => request.name === 'memfd_create' || outlineHelper(request.name));
          const retainedCpuDetection = definitions.filter(definition => outlineHelper(definition.name)
            || ['__aarch64_have_lse_atomics', '__aarch64_cpu_features', '__init_cpu_features', '__init_cpu_features_resolver', 'init_have_lse_atomics'].includes(definition.name));
          item.baselineAtomicsFinalAudit = { passed: !forbiddenImports.length && !retainedCpuDetection.length,
            forbiddenImports, retainedCpuDetection, scope: 'Actual baseline service final ELF and extracted static inputs; no outlined helper, CPU probe or memfd import may remain' };
        }
      }
      } catch (error) { item.linkError = String(error.stack ?? error).slice(-65536); }
    }
  } catch (error) { result.error = String(error.stack ?? error).slice(-65536); }
  result.androidTranslationUnitsCompiled = result.results.length === 2 && result.results.every(item => item.translationUnitsCompiled);
  result.actualGeneratedBindingsCompiled = result.results.length === 2 && result.results.every(item => item.generatedBindingsCompiled);
  result.api29RejectionControlsPassed = result.results.length === 2 && result.results.every(item => item.api29RejectionControlsPassed);
  const arm64 = result.results.find(item => item.arch === 'arm64');
  result.arm64BaselineAtomicsValidated = arm64?.atomicCodegenControls?.passed === true && arm64?.baselineAtomicsFinalAudit?.passed === true;
  result.qBionicImportsValidated = result.results.length === 2 && result.results.every(item => item.qBionicObjectAudit?.passed === true
    && item.qBionicTransitiveAudit?.passed === true && item.qBionicExecutableAudit?.passed === true && item.qBionicStaticInputAudit?.passed === true);
  result.mixedRuntimeLinkAuditsPassed = result.results.length === 2 && result.results.every(item => item.binder30Preflight?.passed === true
    && item.linked === true && item.executableDependencyAudit?.passed === true && item.privateLoaderProxyAudit?.passed === true
    && item.staticLinkEvidence?.allInputsVerified === true && item.objectLinkResolution?.passed === true)
    && result.qBionicImportsValidated && result.arm64BaselineAtomicsValidated;
  result.consumedSourceFiles = [...consumed.values()];
  fs.writeFileSync(path.join(reports, 'android-compile-commands.json'), JSON.stringify(commands, null, 2));
  fs.writeFileSync(path.join(reports, 'android-cross-build.json'), JSON.stringify(result, null, 2));
  return result;
}
