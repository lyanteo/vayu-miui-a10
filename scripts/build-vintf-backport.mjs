import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileHash } from './cache.mjs';
import { files, parseReadelf } from './native-audit.mjs';
import { providesSymbol } from './compatibility-review.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { vintfRoot, verifiedVintfInputs } from './prepare-vintf-inputs.mjs';
import { executableLinkerCopy } from './runtime-linker.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = path.join(project, 'vintf-backport-reports');
const binaries = path.join(project, 'vintf-backport-binaries');
const work = path.join(project, '.vintf-backport-work');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

// This is the exact NDK observed in run 48010439368 and in Google's SDK
// repository metadata. Do not silently select the runner's newest NDK.
export const NDK_REVISION = '30.0.16248370';
export const LOCALE_FALLBACK_GUARD = '_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H';
export const HIDL_HELPER_SONAME = 'libvintf_fqinstance_backport.so';
export const HIDL_HELPER_EXPORTS = [
  '_ZNK7android10FqInstance9getFqNameEv',
  '_ZN7android10FqInstance5setToERKNS_6FQNameERKNSt3__112basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEE',
];
export const PARSER_RUNTIME_INFO_SCOPE = 'dump(const RuntimeInfo&, bool)';
export const PARSER_RUNTIME_INFO_SYMBOLS = [
  '_ZNK7android5vintf11RuntimeInfo6osNameEv',
  '_ZNK7android5vintf11RuntimeInfo8nodeNameEv',
  '_ZNK7android5vintf11RuntimeInfo9osReleaseEv',
  '_ZNK7android5vintf11RuntimeInfo9osVersionEv',
  '_ZNK7android5vintf11RuntimeInfo10hardwareIdEv',
  '_ZNK7android5vintf11RuntimeInfo21kernelSepolicyVersionEv',
  '_ZNK7android5vintf11RuntimeInfo7cpuInfoEv',
  '_ZNK7android5vintf11RuntimeInfo13kernelConfigsEv',
];
export const PARSER_SOURCE_PROJECTION = Object.freeze({
  originalSha256: '5fddf6c3318fd89c1bbe8286fc390fc554cde6650c8025632012c92194562ab1',
  removedSha256: 'b966b04322629b7b00ac596ed7082e4c8386a0588772f7e0a7768008f44f3770',
  projectedSha256: '54449fa683a8e17647cdd3d71a81f9fcaff01e2fcc313c889e2365545be2e0e7',
  removedBytes: 712,
});

// Revisions and trees resolved from the named AOSP release tags, not guessed.
// Anchor SHA-256 values were independently read from Gitiles at these commits.
export const SOURCES = [
  { id: 'vintf-r', repository: 'platform/system/libvintf', tag: 'android-11.0.0_r1',
    revision: '051c48ed6675fcc009bec5ae1d41108dbb4cf332', tree: '9b5c25ed92fb6ab85d6beac8deb536d06d61c458', anchors: {
      'Android.bp': '0730408e974e1cd5a3d7946dafef689ad041a552578e13c20ac217095c431a5a',
      'parse_xml.cpp': '4449393135087528fa2d199e9f9f1f659195a269c2693ce36ee2dbc0fba81fbd',
      'parse_string.cpp': '5fddf6c3318fd89c1bbe8286fc390fc554cde6650c8025632012c92194562ab1',
      'include/vintf/constants.h': 'd716b1c852f87e017db779a5a55742818a944c7077e4bc28980e03b7ad183369',
      'VintfObject.cpp': '1338adba710bc9c19b6f50b8746c838d534471c0770c45ace74c8fa66dc3f00a',
    } },
  { id: 'core-q', repository: 'platform/system/core', tag: 'android-10.0.0_r1',
    revision: '5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7', tree: '4c771c3635f08242bc49ac2b1381ec85eb0806bf', anchors: {
      'base/include/android-base/logging.h': 'e336198277b5d1966b8ed93aa9ef43b820abb7415d3ffc2bd6db460d911de199',
      'libutils/include/utils/Errors.h': '13f8a999d0838df8681813dee08b31f21178f453e397522e93289f47788e669b',
    } },
  { id: 'core-r', repository: 'platform/system/core', tag: 'android-11.0.0_r1',
    revision: '6072de17cd812daf238092695f26a552d3122f8c', tree: 'a8c5c6b5144cb27cd55cb602c231840dd3d1905e', anchors: {
      'base/include/android-base/result.h': '357b1957c502385861dff1ea3956ff63ae485e7cc617d00efd1a68179f1f6656',
      'base/include/android-base/expected.h': 'caed707b4f6309666700dcf9eb0e5f93b6f5d059356bd0888b08d71c660e90c5',
      'base/include/android-base/format.h': '85ec7c7e6373a4f8d09b1446eb33295fec18927fa0d700b3a587aec70308b1c0',
    } },
  { id: 'hidl-q', repository: 'platform/system/tools/hidl', tag: 'android-10.0.0_r1',
    revision: 'ddca27c5a2c9d82638f7b228af8cba126992712a', tree: '52cf8121a5f1ba7701f6bf7cbc827cdb8b51c5e7', anchors: {
      'utils/include/hidl-util/FqInstance.h': 'de3df57c08108844d51ec0ab9500267392223924d84e6818966385851458d276',
      'utils/include/hidl-util/FQName.h': 'b22f4299914d75939bab182dec58baed1281b8f1f47d297cb9fb2bbc9aa685e1',
      'utils/FqInstance.cpp': '119fde9550d6fe063a1370364738d8fa82606cfb4666a3f614885aa3e1a1c849',
    } },
  { id: 'hidl-r', repository: 'platform/system/tools/hidl', tag: 'android-11.0.0_r1',
    revision: '79de50713acfb1a76609a2edd1bf147a88ebcb2d', tree: 'b9bb1f6e0fb4b28df8caf75d0bcb60add04fad2e', anchors: {
      'utils/include/hidl-util/FqInstance.h': '84aa03e6a1267aca2f6b36b3ea279065e5ba45921e86a79a7c64e37e50632cca',
      'utils/include/hidl-util/FQName.h': 'd5dc9f3833bf313514b5fce901d85d5d33df744408258c79af256adad2a14027',
      'utils/FqInstance.cpp': 'b45297dc966ac8f68bae792e5427081682cc315e2a3a288e2f5119bda054016f',
      'utils/Android.bp': 'b3b27511552e1e5c44aaf08af4e32a249d56697d7fbe6e184671c9fc95808d25',
      'metadata/include/hidl/metadata.h': '0d35c81e55a77448221fb6ffd1ce7179f12cf62b4191eddd43835047f5dce98b',
    } },
  { id: 'tinyxml2-q', repository: 'platform/external/tinyxml2', tag: 'android-10.0.0_r1',
    revision: '4eb67394a8dc6169d7af7546ce5880b80c544084', tree: 'dca69ce04ab6e3aade602c286fbb2b360762daf2', anchors: {
      'tinyxml2.h': 'cf02086e7036e26b42b4343f5fc3d7404685ca0a4b08f47f3b3ec2fdc075c2d1',
    } },
  { id: 'selinux-q', repository: 'platform/external/selinux', tag: 'android-10.0.0_r1',
    revision: 'c4d3d93c335fbcd34b589b008ee27e5a2a590a43', tree: '2ecfaa19bf4dc146728098ded1660548910f9344', anchors: {
      'libselinux/include/selinux/selinux.h': '48f018f6aaca4ba8450d16f5614328bc841e1597a49ca9ec676bac99ffe51b07',
    } },
  { id: 'libcxx-q', repository: 'platform/external/libcxx', tag: 'android-10.0.0_r1',
    revision: 'ac104f5121944a74aa012b04a3c3085e5ecc8bbf', tree: '58d881cb3fb230b155147b28c9bc5433ddea988d', anchors: {
      'include/__config': 'c018596a3ff290c79fd865a57d390c6712506bfab49cf7d21e2b3393d25d0699',
      'include/support/android/locale_bionic.h': 'cb911bbce0d3680fa32b73e9cb421aa31c7d0e9dc365735bb1010a0a668d5975',
      'include/support/xlocale/__posix_l_fallback.h': '9467cf0a2605bcec2d0db50b0580821ff8f35346fb36c7ec9aed11524192f481',
    } },
  { id: 'fmt-r', repository: 'platform/external/fmtlib', tag: 'android-11.0.0_r1',
    revision: 'a46ac709e714389344613e6df54e60d7656a2804', tree: 'e1fd7ad0e6a928ed5514b4571494e7a9fb924d88', anchors: {
      'include/fmt/format.h': 'bf415210486c28992dd74ae0fd0122f0b76bf1778693acd3faac79813e3038f3',
    } },
];
export const PARSER_SOURCE_SHA256 = SOURCES.find(source => source.id === 'vintf-r').anchors['parse_string.cpp'];

// Exactly the libvintf Android.bp source list plus its Android target source.
export const FULL_SOURCES = ['parse_string.cpp', 'parse_xml.cpp', 'CompatibilityMatrix.cpp',
  'FileSystem.cpp', 'HalManifest.cpp', 'HalInterface.cpp', 'KernelConfigTypedValue.cpp',
  'KernelConfigParser.cpp', 'KernelInfo.cpp', 'RuntimeInfo.cpp', 'ManifestHal.cpp',
  'ManifestInstance.cpp', 'MatrixHal.cpp', 'MatrixInstance.cpp', 'MatrixKernel.cpp',
  'PropertyFetcher.cpp', 'Regex.cpp', 'SystemSdk.cpp', 'TransportArch.cpp', 'VintfObject.cpp',
  'XmlFile.cpp', 'RuntimeInfo-target.cpp'];
export const PARSER_SOURCES = FULL_SOURCES.filter(name => ![
  'KernelConfigParser.cpp', 'RuntimeInfo.cpp', 'PropertyFetcher.cpp', 'VintfObject.cpp',
  'RuntimeInfo-target.cpp',
].includes(name));

export function auditDependencyClosure(root, providers) {
  const indexed = new Map();
  for (const provider of [root, ...providers]) {
    if (provider.abi !== root.abi) continue;
    const name = provider.name ?? provider.soname ?? path.basename(provider.path);
    if (indexed.has(name)) throw new Error(`Ambiguous donor dependency: ${name}`);
    indexed.set(name, provider);
  }
  const queue = [root];
  const nodes = new Map();
  const missingDependencies = [];
  while (queue.length) {
    const item = queue.shift();
    if (nodes.has(item.path)) continue;
    nodes.set(item.path, item);
    for (const name of item.needed) {
      const provider = indexed.get(name);
      if (provider) queue.push(provider);
      else missingDependencies.push({ requester: item.path, name });
    }
  }
  const definitions = new Map();
  for (const item of nodes.values()) for (const definition of item.versionedExports) {
    if (!definitions.has(definition.name)) definitions.set(definition.name, []);
    definitions.get(definition.name).push(definition);
  }
  const symbolGaps = [];
  for (const item of nodes.values()) for (const request of item.versionedImports) {
    if (!(definitions.get(request.name) ?? []).some(definition => providesSymbol(definition, request))) {
      symbolGaps.push({ requester: item.path, ...request });
    }
  }
  return { abi: root.abi, symbolParser: 2, method: 'Single donor provider per SONAME; transitive DT_NEEDED union with symbol versions',
    libraries: [...nodes.values()].map(({ path, abi, soname, name, needed, sha256 }) => ({ path, abi, soname, name, needed, sha256 })),
    missingDependencies, symbolGaps, passed: !missingDependencies.length && !symbolGaps.length,
    namespaceValidated: false, abiLayoutValidated: false };
}

export function validateHidlHelper(elf, abi) {
  const definitions = elf.versionedExports ?? [];
  return elf.abi === abi && elf.soname === HIDL_HELPER_SONAME
    && (elf.exports ?? []).length === HIDL_HELPER_EXPORTS.length
    && HIDL_HELPER_EXPORTS.every(name => elf.exports.includes(name))
    && definitions.length === HIDL_HELPER_EXPORTS.length
    && HIDL_HELPER_EXPORTS.every(name => definitions.some(item => item.name === name && item.version === null))
    && !(elf.versionedImports ?? []).some(item => item.name.includes('__ndk1'))
    && elf.needed.includes('libhidl-gen-utils.so');
}

export function validateParserScope(elf) {
  if (!elf || !['imports', 'exports', 'versionedImports', 'versionedExports'].every(key => Array.isArray(elf[key]))) return false;
  const symbols = [...elf.imports, ...elf.exports,
    ...elf.versionedImports.map(item => item?.name), ...elf.versionedExports.map(item => item?.name)];
  if (symbols.some(name => typeof name !== 'string')) return false;
  return PARSER_RUNTIME_INFO_SYMBOLS.every(name => !symbols.includes(name))
    && !symbols.some(name => name.includes('RuntimeInfo'));
}

// Project only the parser-relevant portion of the exact pinned R source. The
// removed function is a diagnostic RuntimeInfo formatter, not parser logic;
// fail closed if its source boundaries drift instead of guessing a new scope.
export function projectParserScope(source) {
  if (typeof source !== 'string') throw new Error('Expected pinned parser source text');
  const signature = 'std::string dump(const RuntimeInfo& ki, bool verbose) {';
  const occurrences = [...source.matchAll(/std::string dump\(const RuntimeInfo& ki, bool verbose\) \{/g)].length;
  if (occurrences !== 1) throw new Error(`Expected one pinned RuntimeInfo formatter, found ${occurrences}`);
  const signatureStart = source.indexOf(signature);
  if (signatureStart < 0) throw new Error(`Parser source scope target missing: ${PARSER_RUNTIME_INFO_SCOPE}`);
  const start = source.lastIndexOf('\n', signatureStart) + 1;
  const bodyStart = source.indexOf('{', signatureStart + signature.length - 1);
  let depth = 0;
  let end = -1;
  let quoted = false;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let index = bodyStart; index < source.length; index += 1) {
    const character = source[index];
    const next = source[index + 1];
    if (lineComment) { if (character === '\n') lineComment = false; continue; }
    if (blockComment) { if (character === '*' && next === '/') { blockComment = false; index += 1; } continue; }
    if (quoted) {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === '"') quoted = false;
      continue;
    }
    if (character === '/' && next === '/') { lineComment = true; index += 1; continue; }
    if (character === '/' && next === '*') { blockComment = true; index += 1; continue; }
    if (character === '"') { quoted = true; continue; }
    if (character === '{') depth += 1;
    else if (character === '}' && --depth === 0) { end = index + 1; break; }
  }
  if (end < 0 || !source.slice(end).startsWith('\n\nstd::string toFQNameString')) {
    throw new Error('Parser source scope target has unexpected boundaries');
  }
  const removedSource = source.slice(start, end);
  const projectedSource = source.slice(0, start) + source.slice(end);
  if (Buffer.byteLength(removedSource) !== PARSER_SOURCE_PROJECTION.removedBytes
      || sha256(Buffer.from(removedSource)) !== PARSER_SOURCE_PROJECTION.removedSha256) {
    throw new Error('Pinned RuntimeInfo dump body changed');
  }
  const runtimeInfoCalls = ['osName', 'nodeName', 'osRelease', 'osVersion', 'hardwareId',
    'kernelSepolicyVersion', 'cpuInfo', 'kernelConfigs'];
  if (projectedSource.includes('RuntimeInfo') || !projectedSource.includes('std::string dump(const HalManifest &vm)')
    || runtimeInfoCalls.some(name => !removedSource.includes(`ki.${name}()`))) {
    throw new Error('Parser source scope projection did not remove only the RuntimeInfo dump');
  }
  return { source: projectedSource, removedSource, originalSha256: sha256(Buffer.from(source)),
    projectedSha256: sha256(Buffer.from(projectedSource)), removedSha256: sha256(Buffer.from(removedSource)),
    removedFunction: PARSER_RUNTIME_INFO_SCOPE, start, end, removedBytes: Buffer.byteLength(removedSource),
    originalBytes: Buffer.byteLength(source), projectedBytes: Buffer.byteLength(projectedSource),
    allOtherSourceBytesPreserved: true };
}

// Production validates the complete upstream file as well as the exact removed
// function and resulting output. Scope fixtures cannot substitute for that file.
export function projectParserSource(source) {
  if (typeof source !== 'string' || sha256(Buffer.from(source)) !== PARSER_SOURCE_PROJECTION.originalSha256) {
    throw new Error('Pinned parser translation-unit source changed');
  }
  const projection = projectParserScope(source);
  if (projection.projectedSha256 !== PARSER_SOURCE_PROJECTION.projectedSha256) throw new Error('Pinned parser projection changed');
  return { ...projection, pinnedSourceVerified: true };
}

export function parseHidlHelperControls(run) {
  const log = `${run?.stdout ?? ''}${run?.stderr ?? ''}${run?.error ? `\n${run.error.message}` : ''}`;
  const markers = [...log.matchAll(/^VINTF_FQINSTANCE_CONTROL=(.+)$/gm)];
  let value;
  try { if (markers.length === 1) value = JSON.parse(markers[0][1]); } catch { /* fail below */ }
  const names = ['layout', 'q-object-r-read', 'r-set-q-read', 'copy-round-trip', 'invalid-instance-pair', 'q-destroy'];
  const validLayout = layout => Array.isArray(layout) && layout.length === 4
    && layout.every(size => Number.isSafeInteger(size) && size > 0);
  const passed = run?.status === 0 && !run.signal && !run.error && value?.schema === 1
    && validLayout(value.qLayout) && validLayout(value.rLayout)
    && value.qLayout.every((size, index) => size === value.rLayout[index])
    && Array.isArray(value.controls) && value.controls.length === names.length
    && names.every(name => value.controls.filter(item => item?.name === name && item.passed === true).length === 1);
  return { passed: !!passed, observation: value, log };
}

export function syntheticFixtures() {
  const result = [];
  function add(name, xml, expectedDonor, expectedBackport, historical = false, expectedAidl = []) {
    result.push({ name: `${name}.xml`, bytes: Buffer.from(xml), source: 'synthetic parser control',
      expectedDonor: historical ? expectedDonor : null, expectedBackport, historical, expectedAidl });
  }
  const hidl = '<hal format="hidl"><name>android.hardware.light</name><transport>hwbinder</transport><version>2.0</version><interface><name>ILight</name><instance>default</instance></interface></hal>';
  add('control-hidl', `<manifest version="1.0" type="device">${hidl}</manifest>`, true, true, true);
  add('control-invalid-format', '<manifest version="1.0" type="device"><hal format="invalid"><name>android.hardware.light</name></hal></manifest>', false, false, true);
  add('control-malformed', '<manifest version="1.0" type="device"><hal>', false, false, true);
  for (const root of ['manifest', 'compatibility-matrix']) for (const type of ['device', 'framework']) {
    add(`control-empty-${root}-${type}`, `<${root} version="1.0" type="${type}"></${root}>`, true, true, true);
  }
  // Preserve the historical 62-fixture comparison byte-for-byte. In Android R,
  // AIDL is unversioned; this integer version is not a valid R VINTF <version>.
  add('probe-aidl-v1', '<manifest version="1.0" type="device"><hal format="aidl"><name>android.hardware.light</name><version>1</version><interface><name>ILights</name><instance>default</instance></interface></hal></manifest>', false, false, true);
  for (const root of ['manifest', 'compatibility-matrix']) {
    add(`probe-meta-v2-${root}`, `<${root} version="2.0" type="device"></${root}>`, false, true, true);
    add(`control-meta-v3-${root}`, `<${root} version="3.0" type="device"></${root}>`, false, false);
  }
  const identity = { package: 'android.hardware.light', interface: 'ILights', instance: 'default' };
  const aidl = '<hal format="aidl"><name>android.hardware.light</name><interface><name>ILights</name><instance>default</instance></interface></hal>';
  for (const version of ['1.0', '2.0']) for (const root of ['manifest', 'compatibility-matrix']) {
    add(`control-aidl-${version}-${root}`, `<${root} version="${version}" type="device">${aidl}</${root}>`, false, true, false, [identity]);
  }
  add('control-aidl-fqname', '<manifest version="2.0" type="device"><hal format="aidl"><name>android.hardware.light</name><fqname>ILights/default</fqname></hal></manifest>', false, true, false, [identity]);
  add('control-aidl-missing-name', '<manifest version="2.0" type="device"><hal format="aidl"><fqname>ILights/default</fqname></hal></manifest>', false, false);
  add('control-aidl-duplicate-instance', '<manifest version="2.0" type="device"><hal format="aidl"><name>android.hardware.light</name><interface><name>ILights</name><instance>default</instance><instance>default</instance></interface></hal></manifest>', false, false);
  return result;
}

export function parseExecution(run, kind) {
  if (!run || typeof run !== 'object') run = {};
  const log = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? `\n${run.error.message}` : ''}`;
  const exited = run.status === 0 && !run.signal && !run.error;
  if (kind === 'donor') {
    const codes = [...log.matchAll(/^VINTF_PARSER_RESULT=(-?\d+)\s*$/gm)].map(match => Number(match[1]));
    const code = codes.length === 1 ? codes[0] : null;
    return { executionPassed: exited && [-17, -22].includes(code),
      parsed: code === -17 ? true : code === -22 ? false : null, result: code, log };
  }
  const markers = [...log.matchAll(/^VINTF_BACKPORT_RESULT=(.+)$/gm)];
  let value;
  try { if (markers.length === 1) value = JSON.parse(markers[0][1]); } catch { /* retain failed execution */ }
  const valid = value?.schema === 1 && typeof value.parsed === 'boolean'
    && typeof value.typeMatches === 'boolean' && Array.isArray(value.instances)
    && value.instances.every(item => item && typeof item === 'object' && !Array.isArray(item)
      && ['aidl', 'hidl', 'native'].includes(item.format)
      && ['package', 'interface', 'instance'].every(key => typeof item[key] === 'string'));
  return { executionPassed: exited && !!valid && value.typeMatches,
    parsed: valid ? value.parsed : null, instances: valid ? value.instances : [], log };
}

export function evaluateParserResults(fixtures, results) {
  const completeAbis = results.length === 2 && new Set(results.map(item => item.abi)).size === 2
    && results.some(item => item.abi === 'ELF32-machine40') && results.some(item => item.abi === 'ELF64-machine183');
  const historical = fixtures.filter(item => item.historical);
  const matches = (result, kind) => (kind === 'donor' ? historical : fixtures).every(fixture => {
    const observations = (result[kind] ?? []).filter(item => item.fixture === fixture.name);
    return observations.length === 1 && observations[0].executionPassed === true
      && observations[0].parsed === fixture[kind === 'donor' ? 'expectedDonor' : 'expectedBackport'];
  });
  const donorExecutionsCompleted = fixtures.length > 0 && completeAbis && results.every(result => fixtures.every(fixture => {
    const observations = (result.donor ?? []).filter(item => item.fixture === fixture.name);
    return observations.length === 1 && observations[0].executionPassed === true;
  }));
  const donorControlPassed = historical.length > 0 && donorExecutionsCompleted && results.every(result => matches(result, 'donor'));
  const backportFixturesPassed = completeAbis && results.every(result => matches(result, 'backport'));
  const aidlIdentityPassed = fixtures.some(item => item.expectedAidl?.length)
    && completeAbis && results.every(result => fixtures.every(fixture => (fixture.expectedAidl ?? []).every(expected =>
      result.backport?.find(item => item.fixture === fixture.name)?.instances?.some(instance => instance.format === 'aidl'
        && ['package', 'interface', 'instance'].every(key => instance[key] === expected[key])))));
  const modelControlsPassed = completeAbis && results.every(result => result.modelControlsPassed === true);
  const localeHeaderControlsPassed = completeAbis && results.every(result => result.localeHeaderControlPassed === true);
  const hidlHelperControlsPassed = completeAbis && results.every(result => result.hidlHelperControlPassed === true);
  const parserSourceScopePassed = completeAbis && results.every(result => result.parserSourceProjectionPassed === true);
  const dependencyChecksPassed = completeAbis && results.every(result => result.parserDependencies?.passed === true
    && result.harnessDependencies?.passed === true && result.localeHeaderDependencies?.passed === true
    && result.hidlHelperDependencies?.passed === true && result.hidlHelperControlDependencies?.passed === true
    && result.hidlHelperExportsPassed === true && result.parserScopePassed === true
    && result.parserSourceProjectionPassed === true && result.platformCxxAbi === true);
  return { donorExecutionsCompleted, donorControlPassed, backportFixturesPassed, aidlIdentityPassed, modelControlsPassed,
    localeHeaderControlsPassed, hidlHelperControlsPassed, parserSourceScopePassed, dependencyChecksPassed,
    parserBackportVerified: donorControlPassed && backportFixturesPassed && aidlIdentityPassed && modelControlsPassed
      && localeHeaderControlsPassed && hidlHelperControlsPassed && parserSourceScopePassed && dependencyChecksPassed,
    fullLibraryDropInReady: false, fullVintfCompatibilityValidated: false, frameworkHalTested: false,
    installedInRom: false, readyToPackage: false, deviceBootTested: false, phonePartitionsWritten: false };
}

export function parseModelControls(run) {
  const log = `${run?.stdout ?? ''}${run?.stderr ?? ''}${run?.error ? `\n${run.error.message}` : ''}`;
  const matches = [...log.matchAll(/^VINTF_AIDL_MODEL_CONTROLS=(.+)$/gm)];
  let controls;
  try { if (matches.length === 1) controls = JSON.parse(matches[0][1]); } catch { /* fail below */ }
  const names = ['matching-aidl', 'different-instance', 'different-interface', 'missing-aidl', 'hidl-does-not-satisfy-aidl'];
  const passed = run?.status === 0 && !run.signal && !run.error && Array.isArray(controls) && controls.length === names.length
    && names.every(name => {
      const entries = controls.filter(item => item && item.name === name);
      return entries.length === 1 && entries[0].passed === true
        && entries[0].compatible === (name === 'matching-aidl')
        && entries[0].instanceFound === (name === 'matching-aidl');
    });
  return { passed, controls, log };
}

function command(executable, args, logName) {
  const run = spawnSync(executable, args, { encoding: 'utf8', timeout: 240000, maxBuffer: 16 * 1024 * 1024 });
  const text = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? `\n${run.error.message}` : ''}`;
  fs.writeFileSync(path.join(output, `${logName}.txt`), text);
  if (run.status !== 0 || run.signal || run.error) throw new Error(`${logName}: command failed; see ${logName}.txt`);
  return text;
}

async function checkoutSources() {
  const provenance = [];
  for (const source of SOURCES) {
    const directory = path.join(work, 'sources', source.id);
    fs.mkdirSync(directory, { recursive: true });
    const git = args => execFileSync('git', ['-C', directory, ...args], { encoding: 'utf8', timeout: 240000, maxBuffer: 1024 * 1024 }).trim();
    if (!fs.existsSync(path.join(directory, '.git'))) {
      git(['init', '--quiet']);
      git(['remote', 'add', 'origin', `https://android.googlesource.com/${source.repository}`]);
      git(['fetch', '--quiet', '--depth=1', 'origin', source.revision]);
      git(['checkout', '--quiet', '--detach', 'FETCH_HEAD']);
    }
    if (git(['rev-parse', 'HEAD']) !== source.revision || git(['rev-parse', 'HEAD^{tree}']) !== source.tree
      || git(['status', '--porcelain', '--untracked-files=all'])) throw new Error(`Source checkout differs: ${source.id}`);
    for (const [filename, expected] of Object.entries(source.anchors)) {
      if (await fileHash(path.join(directory, filename)) !== expected) throw new Error(`Pinned source checksum differs: ${source.id}/${filename}`);
    }
    provenance.push({ ...source, directory: path.relative(project, directory), anchorsVerified: true, sourcePatched: false });
    fs.writeFileSync(path.join(output, 'source-provenance.json'), JSON.stringify(provenance, null, 2));
  }
  return provenance;
}

function inspectElf(filename, name) {
  const buffer = fs.readFileSync(filename);
  if (buffer.length < 20 || buffer.subarray(0, 4).toString('hex') !== '7f454c46' || buffer[5] !== 1) throw new Error('Expected little-endian ELF');
  const abi = `ELF${buffer[4] === 1 ? '32' : '64'}-machine${buffer.readUInt16LE(18)}`;
  return { path: filename, name, abi, sha256: sha256(buffer),
    ...parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })) };
}

async function collectFixtures(config) {
  const result = syntheticFixtures();
  const identities = {
    'power.xml': { package: 'android.hardware.power', interface: 'IPower', instance: 'default' },
    'android.hardware.lights-qti.xml': { package: 'android.hardware.light', interface: 'ILights', instance: 'default' },
    'vendor.qti.hardware.vibrator.service.xml': { package: 'android.hardware.vibrator', interface: 'IVibrator', instance: 'default' },
  };
  let vendorAidl = 0;
  for (const role of ['donor-system', 'donor-vendor', 'base-vendor']) {
    const root = path.join(config, role, 'etc/vintf');
    for (const filename of files(root).filter(item => item.endsWith('.xml')).sort()) {
      const bytes = fs.readFileSync(filename);
      const text = bytes.toString('utf8');
      const aidl = /format=["']aidl["']/.test(text);
      const metadata2 = /<(?:manifest|compatibility-matrix)\b[^>]*\bversion=["']2\.0["']/.test(text);
      const expectedAidl = role === 'base-vendor' && aidl ? [identities[path.basename(filename)]] : [];
      if (expectedAidl.some(item => !item)) throw new Error(`Unreviewed actual AIDL fixture: ${filename}`);
      if (expectedAidl.length) vendorAidl++;
      result.push({ name: `${role}-${path.relative(root, filename).replaceAll('/', '__')}`, bytes,
        source: path.relative(config, filename), expectedDonor: !(aidl || metadata2), expectedBackport: true,
        historical: true, expectedAidl });
    }
  }
  if (vendorAidl !== 3 || result.filter(item => item.historical).length !== 62) throw new Error('Expected unchanged 62 historical fixtures, including three stock vendor AIDL fragments');
  const directory = path.join(output, 'fixtures');
  fs.mkdirSync(directory, { recursive: true });
  const names = new Set();
  return result.map(({ bytes, ...fixture }) => {
    const text = bytes.toString('utf8');
    const root = text.match(/<(manifest|compatibility-matrix)\b[^>]*\btype=["'](device|framework)["']/);
    if (!root || names.has(fixture.name)) throw new Error(`Invalid/duplicate fixture: ${fixture.name}`);
    names.add(fixture.name);
    fs.writeFileSync(path.join(directory, fixture.name), bytes);
    return { ...fixture, root: root[1], type: root[2], aidl: /format=["']aidl["']/.test(text), sha256: sha256(bytes) };
  });
}

export function findCompiler({ sdk = process.env.ANDROID_HOME ?? process.env.ANDROID_SDK_ROOT ?? '/usr/local/lib/android/sdk',
  ndkHome = process.env.VINTF_BACKPORT_NDK_HOME } = {}) {
  const ndk = path.resolve(ndkHome ?? path.join(sdk, 'ndk', NDK_REVISION));
  const compiler = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++');
  if (!fs.existsSync(compiler) || !fs.statSync(compiler).isFile()) throw new Error(`Pinned Android NDK ${NDK_REVISION} not found: ${ndk}`);
  const properties = fs.readFileSync(path.join(ndk, 'source.properties'), 'utf8');
  const revisions = [...properties.matchAll(/^\s*Pkg\.Revision\s*=\s*([^\r\n]+)$/gm)].map(match => match[1].trim());
  if (revisions.length !== 1 || revisions[0] !== NDK_REVISION) throw new Error(`Android NDK revision differs; expected ${NDK_REVISION}`);
  return { ndk, compiler, properties, revision: revisions[0] };
}

function sourceDirectory(id) { return path.join(work, 'sources', id); }

function includeFlags(hidl = 'q') {
  return [path.join(sourceDirectory('libcxx-q'), 'include'), path.join(sourceDirectory('vintf-r'), 'include'),
    path.join(sourceDirectory('vintf-r'), 'include/vintf'), sourceDirectory('vintf-r'),
    path.join(sourceDirectory('core-q'), 'base/include'), path.join(sourceDirectory('core-q'), 'libutils/include'),
    path.join(sourceDirectory(`hidl-${hidl}`), 'utils/include'),
    path.join(sourceDirectory('hidl-r'), 'metadata/include'), sourceDirectory('tinyxml2-q'),
    path.join(sourceDirectory('selinux-q'), 'libselinux/include'), path.join(sourceDirectory('core-r'), 'base/include'),
    path.join(sourceDirectory('fmt-r'), 'include')].map(directory => `-I${directory}`);
}

function commonFlags(target, hidl = 'q') {
  // API 29 bionic already supplies these POSIX locale functions. The pinned Q
  // header unconditionally redefines them, conflicting with modern NDK ctype
  // inlines. Skip only that fallback header, using real sysroot declarations
  // and the donor libc providers; do not change the libc++ namespace or source.
  return ['-target', target, '-std=c++17', '-nostdinc++', '-nostdlib++', '-unwindlib=none',
    '-fno-exceptions', '-fno-rtti', '-DLIBVINTF_TARGET', `-D${LOCALE_FALLBACK_GUARD}=1`, '-O2', '-g', ...includeFlags(hidl)];
}

function hidlHelperFlags(directory) {
  return [`-L${path.join(binaries, directory)}`, '-Wl,--no-as-needed', `-l:${HIDL_HELPER_SONAME}`];
}

function dependencyFlags(directory) {
  return [`-L${path.join(vintfRoot, directory)}`, `-L${path.join(runtimeRoot, 'donor', directory)}`,
    '-Wl,--no-as-needed', ...['libbase.so', 'libhidl-gen-utils.so', 'liblog.so', 'libselinux.so',
      'libtinyxml2.so', 'libz.so', 'libc++.so', 'libc.so', 'libm.so', 'libdl.so'].map(name => `-l:${name}`),
    '-Wl,--no-undefined', '-Wl,-z,now'];
}

function buildHidlHelper(compiler, target, directory, commands) {
  const versionScript = path.join(work, directory, 'fqinstance-exports.map');
  fs.mkdirSync(path.dirname(versionScript), { recursive: true });
  // Compile the complete, unmodified R implementation. Keep existing methods
  // local so Q consumers still bind those symbols to the original donor DSO.
  fs.writeFileSync(versionScript, `{\n  global:\n${HIDL_HELPER_EXPORTS.map(name => `    ${name};`).join('\n')}\n  local: *;\n};\n`);
  const filename = path.join(binaries, directory, HIDL_HELPER_SONAME);
  const args = [...commonFlags(target, 'r'), `-I${path.join(sourceDirectory('hidl-r'), 'utils/include/hidl-util')}`,
    '-fPIC', '-shared', path.join(sourceDirectory('hidl-r'), 'utils/FqInstance.cpp'),
    `-Wl,-soname,${HIDL_HELPER_SONAME}`, `-Wl,--version-script=${versionScript}`, '-Wl,--no-undefined-version',
    ...dependencyFlags(directory), '-o', filename];
  commands.push({ executable: compiler, args });
  command(compiler, args, `${directory}-fqinstance-helper-link`);
  return { built: true, filename, source: 'hidl-r/utils/FqInstance.cpp', sourcePatched: false,
    versionScriptSha256: sha256(fs.readFileSync(versionScript)), expectedExports: HIDL_HELPER_EXPORTS };
}

function buildLibrary(compiler, target, directory, full, commands) {
  const kind = full ? 'full' : 'parser';
  const objects = path.join(work, directory, kind);
  fs.mkdirSync(objects, { recursive: true });
  const filename = path.join(binaries, directory, `libvintf_backport_${kind}.so`);
  let parserSourceProjection = null;
  const projectionRecord = () => parserSourceProjection ? {
    removedFunction: parserSourceProjection.removedFunction,
    originalSha256: parserSourceProjection.originalSha256,
    projectedSha256: parserSourceProjection.projectedSha256,
    removedSha256: parserSourceProjection.removedSha256,
    pinnedSourceVerified: parserSourceProjection.pinnedSourceVerified,
    allOtherSourceBytesPreserved: parserSourceProjection.allOtherSourceBytesPreserved,
    originalBytes: parserSourceProjection.originalBytes,
    projectedBytes: parserSourceProjection.projectedBytes,
    removedBytes: parserSourceProjection.removedBytes,
  } : null;
  try {
    const objectFiles = [];
    for (const file of full ? FULL_SOURCES : PARSER_SOURCES) {
      const object = path.join(objects, `${file}.o`);
      let source = path.join(sourceDirectory('vintf-r'), file);
      if (!full && file === 'parse_string.cpp') {
        const original = fs.readFileSync(source, 'utf8');
        parserSourceProjection = projectParserSource(original);
        source = path.join(objects, 'projected-source', file);
        fs.mkdirSync(path.dirname(source), { recursive: true });
        fs.writeFileSync(source, parserSourceProjection.source, { flag: 'wx' });
        fs.writeFileSync(path.join(output, `${directory}-parser-source-projection.json`), JSON.stringify(projectionRecord(), null, 2));
      }
      const args = [...commonFlags(target, 'r'), '-fPIC', '-MMD', '-MF', `${object}.d`, '-c', source, '-o', object];
      commands.push({ executable: compiler, args });
      command(compiler, args, `${directory}-${kind}-${file}`);
      objectFiles.push(object);
    }
    // Object imports must resolve at link time; the separate ABI/version-aware
    // ELF closure audit still checks every selected DSO afterward.
    const args = [...commonFlags(target, 'r'), '-shared', ...objectFiles, `-Wl,-soname,${path.basename(filename)}`,
      ...hidlHelperFlags(directory), ...dependencyFlags(directory), '-o', filename];
    commands.push({ executable: compiler, args });
    command(compiler, args, `${directory}-${kind}-link`);
    return { built: true, filename, sourceFiles: full ? FULL_SOURCES : PARSER_SOURCES,
      ...(projectionRecord() ? { sourceProjection: projectionRecord() } : {}) };
  } catch (error) {
    return { built: false, error: error.message, sourceFiles: full ? FULL_SOURCES : PARSER_SOURCES,
      ...(projectionRecord() ? { sourceProjection: projectionRecord() } : {}) };
  }
}

function donorProviders(directory, linker) {
  const selected = new Map();
  for (const root of [path.join(vintfRoot, directory), path.join(runtimeRoot, 'donor', directory)]) {
    for (const filename of files(root).filter(item => item.endsWith('.so'))) {
      const name = path.basename(filename);
      const item = inspectElf(filename, name);
      if (item.soname !== name) throw new Error(`Donor dependency SONAME differs: ${filename}`);
      if (selected.has(name)) {
        if (selected.get(name).sha256 !== item.sha256) throw new Error(`Donor caches disagree: ${name}`);
      } else selected.set(name, item);
    }
  }
  // Android's dynamic linker supplies ld-android.so through its own image.
  selected.set('ld-android.so', inspectElf(path.join(runtimeRoot, 'donor/bin', linker), 'ld-android.so'));
  return [...selected.values()];
}

function executeFixtures(qemu, linker, executable, libraryPath, fixtures, kind, directory) {
  const result = [];
  for (const fixture of fixtures) {
    const run = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${libraryPath}`, '-E', 'LD_BIND_NOW=1', linker, executable,
      path.join(output, 'fixtures', fixture.name), fixture.root, fixture.type],
    { encoding: 'utf8', timeout: 15000, maxBuffer: 512 * 1024 });
    const { log, ...observation } = parseExecution(run, kind);
    fs.writeFileSync(path.join(output, `${directory}-${kind}-${fixture.name}.txt`), log);
    result.push({ fixture: fixture.name, ...observation, exit: run.status, signal: run.signal });
  }
  return result;
}

async function main() {
  // Actual source builds, original ELF inspection and QEMU run only on Actions.
  if (process.env.GITHUB_ACTIONS !== 'true' || process.platform !== 'linux' || process.arch !== 'x64') {
    throw new Error('Run this investigation on the GitHub Actions Linux x64 runner; no device execution is supported');
  }
  fs.mkdirSync(output, { recursive: true });
  fs.mkdirSync(binaries, { recursive: true });
  fs.mkdirSync(work, { recursive: true });
  const report = { schema: 1, status: 'incomplete', controlRun: '47925195621', nativeRun: process.env.NATIVE_RUN_ID,
    sources: [], fixtures: [], results: [], ...evaluateParserResults([], []) };
  const commands = [];
  try {
    const runtime = await verifiedRuntimeInputs();
    const vintf = await verifiedVintfInputs();
    report.source = runtime.source;
    report.donorDependencies = vintf.files;
    const inventory = JSON.parse(fs.readFileSync(path.join(project, 'native-input/inventory.json')));
    if (inventory.source?.donor !== runtime.source.donor.version || inventory.source?.base !== runtime.source.base.version) throw new Error('Native configuration source differs');
    report.fixtures = await collectFixtures(path.join(project, 'native-input/configuration'));
    report.sources = await checkoutSources();
    const { compiler, ndk, properties, revision } = findCompiler();
    const sysroot = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot');
    report.toolchain = { ndkRevision: revision, ndkProperties: properties, compilerSha256: await fileHash(compiler),
      sysrootHeaderSha256: Object.fromEntries(await Promise.all(['ctype.h', 'wctype.h', 'locale.h', 'xlocale.h',
        'string.h', 'wchar.h', 'time.h', 'android/ndk-version.h'].map(async filename =>
        [filename, await fileHash(path.join(sysroot, 'usr/include', filename))]))),
      localeHeaderConfiguration: { predefinedGuard: LOCALE_FALLBACK_GUARD,
        providers: 'NDK API 29 declarations/inlines and original donor libc.so', stubImplementationsAdded: false },
      clangVersion: command(compiler, ['--version'], 'clang-version'), api: 29, cxxAbi: 'std::__1', cxxRuntime: 'original donor libc++.so' };
    report.localSourceChecksums = Object.fromEntries(await Promise.all([
      'scripts/build-vintf-backport.mjs', 'tests/vintf-backport.cpp', 'tests/vintf-parser.cpp',
    ].map(async filename => [filename, await fileHash(path.join(project, filename))])));
    for (const [abi, directory, target, qemu, linkerName] of [
      ['ELF32-machine40', 'lib', 'armv7a-linux-androideabi29', 'qemu-arm', 'linker'],
      ['ELF64-machine183', 'lib64', 'aarch64-linux-android29', 'qemu-aarch64', 'linker64'],
    ]) {
      fs.mkdirSync(path.join(binaries, directory), { recursive: true });
      const result = { abi, donor: [], backport: [], modelControlsPassed: false, parserScopePassed: false,
        parserSourceProjectionPassed: false, localeHeaderControlPassed: false,
        hidlHelperControlPassed: false, hidlHelperExportsPassed: false, platformCxxAbi: false };
      report.results.push(result);
      try {
        const providers = donorProviders(directory, linkerName);
        const original = providers.find(item => item.name === 'libvintf.so');
        if (!original || providers.some(item => item.abi !== abi)) throw new Error('Original donor dependency ABI differs');
        result.donorLibrarySha256 = original.sha256;
        const api = original.exports.filter(name => name.includes('VintfObject18CheckCompatibility') && name.includes('CheckFlags4Type'));
        if (api.length !== 1 || !api[0].includes('St3__1')) throw new Error('Original donor static API or platform libc++ ABI absent');
        const donorExecutable = path.join(binaries, directory, 'original-vintf-control');
        const donorArgs = [...commonFlags(target), path.join(project, 'tests/vintf-parser.cpp'),
          `-L${path.join(vintfRoot, directory)}`, '-Wl,--no-as-needed', '-l:libvintf.so', '-l:libc++.so',
          '-Wl,--no-undefined', '-Wl,-z,now', '-o', donorExecutable];
        commands.push({ executable: compiler, args: donorArgs });
        command(compiler, donorArgs, `${directory}-donor-harness-link`);
        const donorHarness = inspectElf(donorExecutable);
        if (!donorHarness.imports.includes(api[0]) || donorHarness.abi !== abi) throw new Error('Original control harness ABI or static API differs');
        result.donorHarnessDependencies = auditDependencyClosure(donorHarness, providers);
        if (!result.donorHarnessDependencies.passed) throw new Error('Original donor harness has dependency gaps');
        const linker = await executableLinkerCopy(path.join(runtimeRoot, 'donor/bin', linkerName));
        const donorPath = `${path.join(vintfRoot, directory)}:${path.join(runtimeRoot, 'donor', directory)}`;
        result.donor = executeFixtures(qemu, linker, donorExecutable, donorPath, report.fixtures, 'donor', directory);
        const localeExecutable = path.join(binaries, directory, 'locale-header-control');
        const localeArgs = [...commonFlags(target), '-DVINTF_LOCALE_HEADER_CONTROL', path.join(project, 'tests/vintf-backport.cpp'),
          ...dependencyFlags(directory), '-o', localeExecutable];
        commands.push({ executable: compiler, args: localeArgs });
        command(compiler, localeArgs, `${directory}-locale-header-control-link`);
        const localeElf = inspectElf(localeExecutable);
        if (localeElf.abi !== abi || [...localeElf.imports, ...localeElf.exports].some(name => name.includes('__ndk1'))
          || !localeElf.imports.some(name => name.includes('St3__1'))) throw new Error('Locale header control platform libc++ ABI differs');
        result.localeHeaderSha256 = localeElf.sha256;
        result.localeHeaderDependencies = auditDependencyClosure(localeElf, providers.filter(item => item.name !== 'libvintf.so'));
        if (!result.localeHeaderDependencies.passed) throw new Error('Locale header control has donor dependency gaps');
        const localeRun = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${donorPath}`, '-E', 'LD_BIND_NOW=1', linker, localeExecutable],
          { encoding: 'utf8', timeout: 15000, maxBuffer: 256 * 1024 });
        const localeLog = `${localeRun.stdout ?? ''}${localeRun.stderr ?? ''}${localeRun.error ? `\n${localeRun.error.message}` : ''}`;
        fs.writeFileSync(path.join(output, `${directory}-locale-header-control.txt`), localeLog);
        result.localeHeaderControlPassed = localeRun.status === 0 && !localeRun.signal && !localeRun.error
          && [...localeLog.matchAll(/^VINTF_LOCALE_HEADER_CONTROL=ok$/gm)].length === 1;
        if (!result.localeHeaderControlPassed) throw new Error('Locale header control did not complete on donor runtime');
        result.hidlHelperBuild = buildHidlHelper(compiler, target, directory, commands);
        const hidlHelper = inspectElf(result.hidlHelperBuild.filename);
        result.hidlHelperBuild.sha256 = hidlHelper.sha256;
        result.hidlHelperBuild.abi = hidlHelper.abi;
        result.hidlHelperBuild.exports = hidlHelper.exports;
        result.hidlHelperExportsPassed = validateHidlHelper(hidlHelper, abi);
        const parserProviders = providers.filter(item => item.name !== 'libvintf.so');
        result.hidlHelperDependencies = auditDependencyClosure(hidlHelper, parserProviders);
        if (!result.hidlHelperExportsPassed || !result.hidlHelperDependencies.passed) throw new Error('R FqInstance helper has export, ABI or donor dependency gaps');
        const qObject = path.join(work, directory, 'fqinstance-q-control.o');
        const qArgs = [...commonFlags(target), '-DVINTF_FQINSTANCE_Q_CONTROL', '-c', path.join(project, 'tests/vintf-backport.cpp'), '-o', qObject];
        commands.push({ executable: compiler, args: qArgs });
        command(compiler, qArgs, `${directory}-fqinstance-q-control-compile`);
        const hidlExecutable = path.join(binaries, directory, 'fqinstance-header-control');
        const hidlArgs = [...commonFlags(target, 'r'), '-DVINTF_FQINSTANCE_R_CONTROL', path.join(project, 'tests/vintf-backport.cpp'),
          qObject, ...hidlHelperFlags(directory), ...dependencyFlags(directory), '-o', hidlExecutable];
        commands.push({ executable: compiler, args: hidlArgs });
        command(compiler, hidlArgs, `${directory}-fqinstance-header-control-link`);
        const hidlControl = inspectElf(hidlExecutable);
        result.hidlHelperControlSha256 = hidlControl.sha256;
        result.hidlHelperControlDependencies = auditDependencyClosure(hidlControl, [hidlHelper, ...parserProviders]);
        if (hidlControl.abi !== abi || hidlControl.imports.some(name => name.includes('__ndk1'))
          || !HIDL_HELPER_EXPORTS.every(name => hidlControl.imports.includes(name))
          || !result.hidlHelperControlDependencies.passed) throw new Error('Q/R FqInstance control has ABI, import or dependency gaps');
        const libraryPath = `${path.join(binaries, directory)}:${donorPath}`;
        const hidlRun = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${libraryPath}`, '-E', 'LD_BIND_NOW=1', linker, hidlExecutable],
          { encoding: 'utf8', timeout: 15000, maxBuffer: 256 * 1024 });
        const hidlObservation = parseHidlHelperControls(hidlRun);
        fs.writeFileSync(path.join(output, `${directory}-fqinstance-header-control.txt`), hidlObservation.log);
        result.hidlHelperControls = hidlObservation.observation;
        result.hidlHelperControlPassed = hidlObservation.passed;
        if (!result.hidlHelperControlPassed) throw new Error('Q/R FqInstance control did not complete on donor runtime');
        result.fullBuild = buildLibrary(compiler, target, directory, true, commands);
        if (result.fullBuild.built) {
          const full = inspectElf(result.fullBuild.filename);
          result.fullDependencies = auditDependencyClosure(full, [hidlHelper, ...parserProviders]);
          result.fullBuild.sha256 = full.sha256;
          result.fullBuild.abi = full.abi;
          result.fullBuild.missingDonorExports = original.exports.filter(name => !full.exports.includes(name));
          result.fullBuild.originalStaticApiPresent = full.exports.includes(api[0]);
          result.fullBuild.dropInReplacementValidated = false;
        }
        result.parserBuild = buildLibrary(compiler, target, directory, false, commands);
        if (!result.parserBuild.built) throw new Error(result.parserBuild.error);
        const projection = result.parserBuild.sourceProjection;
        result.parserSourceProjectionPassed = projection?.pinnedSourceVerified === true
          && projection.allOtherSourceBytesPreserved === true
          && projection.originalSha256 === PARSER_SOURCE_SHA256
          && projection.projectedSha256 === PARSER_SOURCE_PROJECTION.projectedSha256
          && projection.removedSha256 === PARSER_SOURCE_PROJECTION.removedSha256
          && projection.removedBytes === PARSER_SOURCE_PROJECTION.removedBytes;
        if (!result.parserSourceProjectionPassed) throw new Error('Parser source projection differs from pinned input, scope or output');
        const parser = inspectElf(result.parserBuild.filename);
        if (parser.abi !== abi || parser.soname !== 'libvintf_backport_parser.so'
          || !parser.exports.some(name => name.includes('gHalManifestConverter'))
          || !parser.exports.some(name => name.includes('gCompatibilityMatrixConverter'))
          || !parser.exports.some(name => name.includes('hasAidlInstance') && name.includes('St3__1'))) throw new Error('Backport parser export, SONAME or ABI differs');
        result.parserBuild.sha256 = parser.sha256;
        result.parserDependencies = auditDependencyClosure(parser, [hidlHelper, ...parserProviders]);
        result.parserScopePassed = result.parserBuild.sourceProjection?.pinnedSourceVerified === true && validateParserScope(parser);
        const executable = path.join(binaries, directory, 'backport-vintf-parser');
        const harnessArgs = [...commonFlags(target, 'r'), path.join(project, 'tests/vintf-backport.cpp'),
          `-L${path.join(binaries, directory)}`, '-Wl,--no-as-needed', '-l:libvintf_backport_parser.so',
          ...dependencyFlags(directory), '-o', executable];
        commands.push({ executable: compiler, args: harnessArgs });
        command(compiler, harnessArgs, `${directory}-backport-harness-link`);
        const harness = inspectElf(executable);
        result.parserScopePassed &&= validateParserScope(harness);
        result.harnessSha256 = harness.sha256;
        result.harnessDependencies = auditDependencyClosure(harness, [parser, hidlHelper, ...parserProviders]);
        result.platformCxxAbi = harness.abi === abi
          && [parser, harness].every(item => ![...item.imports, ...item.exports].some(name => name.includes('__ndk1')))
          && harness.imports.some(name => name.includes('St3__1'));
        // Do not run a parser against opportunistic Android 11 providers.
        if (!result.parserScopePassed || !result.parserDependencies.passed || !result.harnessDependencies.passed || !result.platformCxxAbi) {
          throw new Error('Backport parser retains out-of-scope RuntimeInfo references or has donor dependency/platform libc++ ABI gaps');
        }
        result.backport = executeFixtures(qemu, linker, executable, libraryPath, report.fixtures, 'backport', directory);
        const model = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${libraryPath}`, '-E', 'LD_BIND_NOW=1', linker, executable, '--model-controls'],
          { encoding: 'utf8', timeout: 15000, maxBuffer: 256 * 1024 });
        const modelResult = parseModelControls(model);
        fs.writeFileSync(path.join(output, `${directory}-aidl-model-controls.txt`), modelResult.log);
        result.modelControlsPassed = modelResult.passed;
        result.modelControls = modelResult.controls;
      } catch (error) { result.error = error.stack ?? error.message; }
    }
    Object.assign(report, evaluateParserResults(report.fixtures, report.results));
    report.status = report.parserBackportVerified ? 'parser-subset-verified-full-integration-required' : 'blocked';
  } catch (error) { report.error = error.stack ?? error.message; }
  finally {
    fs.writeFileSync(path.join(output, 'compile-commands.json'), JSON.stringify(commands, null, 2));
    fs.writeFileSync(path.join(output, 'vintf-backport.json'), JSON.stringify(report, null, 2));
    const summary = '# Android 11 VINTF backport investigation\n\n'
      + `Status: ${report.status}. Parser subset verified: ${report.parserBackportVerified}. Original donor control passed: ${report.donorControlPassed}.\n\n`
      + report.results.map(item => `- ${item.abi}: locale header control=${item.localeHeaderControlPassed}, Q/R FqInstance control=${item.hidlHelperControlPassed}; full library built=${item.fullBuild?.built ?? false}, full donor + source helper dependency check=${item.fullDependencies?.passed ?? false}; parser built=${item.parserBuild?.built ?? false}, pinned parser scope=${item.parserScopePassed}, parser fixtures=${item.backport.length}/${report.fixtures.length}, AIDL model controls=${item.modelControlsPassed}.`).join('\n')
      + '\n\nThe full R library and the parser subset are separate diagnostic binaries. XML parsing and synthetic AIDL identity/matching controls do not establish a drop-in framework ABI, full stock VINTF compatibility, HAL clients, IPC, hardware or boot support. Integer AIDL versions are not part of the R schema; the historical integer-version probe remains a negative control. Stock XML bytes and original caches are unchanged. No ROM image or phone partition is modified.\n';
    fs.writeFileSync(path.join(output, 'summary.md'), summary);
    fs.writeFileSync(path.join(binaries, 'diagnostic-only.json'), JSON.stringify({ schema: 1, status: report.status,
      localSourceChecksums: report.localSourceChecksums, sources: report.sources,
      ...evaluateParserResults(report.fixtures, report.results) }, null, 2));
    console.log(summary);
  }
  if (!report.parserBackportVerified) process.exitCode = 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.stack); process.exitCode = 1; });
}
