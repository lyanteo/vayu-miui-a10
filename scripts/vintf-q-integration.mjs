import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import { setTimeout as delay } from 'node:timers/promises';
import { parseReadelf } from './native-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
export const SOURCE_PINS = JSON.parse(fs.readFileSync(path.join(project, 'compat/vintf-q-integration/source-pins.json')));
export const STATIC_Q_API = '_ZN7android5vintf11VintfObject18CheckCompatibilityERKNSt3__16vectorINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEENS7_IS9_EEEEPS9_NS0_10CheckFlags4TypeE';
export const INPUT_PINS = {
  repository: 'lyanteo/vayu-miui-a10', repositoryId: 1486848241,
  native: {
    run: 47853570265, revision: '2beabcf23392bce091f8ba493909865d0f47efd0', workflow: '.github/workflows/native-audit.yml',
    artifact: 16073344807, name: 'vayu-a10-native-reports', bytes: 37631518,
    sha256: '5b597ad2e7fa96f3f5de3c90ec94d05bb751d40f47b659e33b9656a0aa1d09c0',
  },
  report: {
    run: 48041621348, revision: 'c0e74cb0019bc5a769514e787f1ba769be391eaa', workflow: '.github/workflows/vintf-backport.yml',
    artifact: 16159506024, name: 'vayu-a10-vintf-backport-reports', bytes: 245029,
    sha256: '463e7a0d26609af3f9b579b530d3f0a284106af640496965d5c9d57268d8ceea',
    memberSha256: '50ae29fc732506d008dbf2cbcc1a5cba083bf8f74e3a5c4394023fbdf05ec853',
  },
  binaries: {
    run: 48041621348, revision: 'c0e74cb0019bc5a769514e787f1ba769be391eaa', workflow: '.github/workflows/vintf-backport.yml',
    artifact: 16159257896, name: 'vayu-a10-vintf-backport-binaries', bytes: 9472469,
    sha256: '7a579e098955dbb1e14c3e4dba1fb9fc7f16355f29c7bc7f33c935a5989a6ab8',
  },
};
export const ABI_PINS = [
  { abi: 'ELF32-machine40', directory: 'lib', donor: '/system/lib/libvintf.so',
    donorSha256: 'c26113ba94cf1ed7b34ca585fc1b8356d43925cfc27cc265c010cf0eebc7785f',
    fullSha256: 'df67e4e892d7e8bd225ea2a0d7e52666f256aa780799a51b2459f152b6114077', missingExports: 57 },
  { abi: 'ELF64-machine183', directory: 'lib64', donor: '/system/lib64/libvintf.so',
    donorSha256: '45cb63d4c84fd48224b9f224d400c82703578563db2f1153f839533bd31298b8',
    fullSha256: '4a7be420b1df2280c48237639490e4298bd0d572a9348b230676d34ea0016ed7', missingExports: 44 },
];
export const CLOSED_GATES = Object.freeze({
  consumerCoverageComplete: false, providerBindingValidated: false, weakImportsValidated: false,
  qObjectLayoutValidated: false, qApiSemanticsValidated: false, qFrameworkAbiValidated: false,
  fullLibraryDropInReady: false, fcm5Validated: false, fullVintfCompatibilityValidated: false,
  frameworkHalTested: false, fullRomNamespaceValidated: false, installedInRom: false,
  readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false,
});

export function assertHosted(env = process.env, platform = process.platform, arch = process.arch) {
  if (env.GITHUB_ACTIONS !== 'true' || !/^\d+$/.test(env.GITHUB_RUN_ID ?? '')
      || env.GITHUB_REPOSITORY !== INPUT_PINS.repository || env.RUNNER_ENVIRONMENT !== 'github-hosted'
      || platform !== 'linux' || arch !== 'x64') {
    throw new Error('Actual inventories and ELF inspection require this repository on a GitHub-hosted Linux x64 runner');
  }
}

// Exact provider export evidence only. A requested named version must exist;
// Android's unversioned fallback would need an independent linker control.
export function exactDefinition(definition, request) {
  return definition.name === request.name && (request.version !== null
    ? definition.version === request.version
    : definition.version === null || definition.default === true);
}

function validateElf(item) {
  if (!item || typeof item.path !== 'string' || !item.path.startsWith('/') || item.path.includes('\0')
      || !Array.isArray(item.needed) || item.needed.some(name => typeof name !== 'string' || name.includes('/'))
      || !Array.isArray(item.imports) || !Array.isArray(item.exports)
      || !Array.isArray(item.versionedImports) || !Array.isArray(item.versionedExports)) {
    throw new Error('Complete corrected ELF symbol inventories are required');
  }
  for (const [kind, versioned] of [['imports', 'versionedImports'], ['exports', 'versionedExports']]) {
    const names = item[kind];
    if (names.some(name => typeof name !== 'string' || !name || /[\s@]/.test(name))
        || new Set(names).size !== names.length
        || item[versioned].some(symbol => !symbol || typeof symbol.name !== 'string'
          || !(symbol.version === null || typeof symbol.version === 'string' && symbol.version.length > 0)
          || kind === 'exports' && typeof symbol.default !== 'boolean')
        || !sameSet(names, item[versioned].map(symbol => symbol.name))) {
      throw new Error(`Incomplete or inconsistent ${kind}: ${item.path}`);
    }
  }
}

function sameSet(left, right) {
  const a = new Set(left), b = new Set(right);
  return a.size === b.size && [...a].every(value => b.has(value));
}

export function validateNative(native) {
  if (native?.schema !== 1 || native.symbolParser !== 2
      || native.source?.donor !== 'V12.0.6.0.QFKMIXM' || native.source?.base !== 'V12.0.6.0.RJUMIXM') {
    throw new Error('Expected symbolParser 2 inventories for the fixed Q donor and R vayu sources');
  }
  const seen = new Set();
  for (const role of ['donorSystem', 'donorVendor', 'baseVendor']) {
    if (!Array.isArray(native[role]) || !native[role].length) throw new Error(`Inventory role missing: ${role}`);
    for (const item of native[role]) {
      validateElf(item);
      if (seen.has(item.path)) throw new Error(`Duplicate inventory path: ${item.path}`);
      seen.add(item.path);
    }
  }
  for (const pin of ABI_PINS) {
    const donor = native.donorSystem.find(item => item.path === pin.donor);
    if (!donor || donor.abi !== pin.abi || donor.soname !== 'libvintf.so'
        || !donor.exports.includes(STATIC_Q_API)) throw new Error(`Original Q provider absent or wrong ABI: ${pin.donor}`);
  }
  return native;
}

function definitions(elf) {
  const result = new Map();
  for (const symbol of elf.versionedExports) {
    if (!result.has(symbol.name)) result.set(symbol.name, []);
    result.get(symbol.name).push(symbol);
  }
  return result;
}

function uniqueRequests(requests) {
  const seen = new Set();
  return requests.filter(request => {
    const key = JSON.stringify([request.name, request.version]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// Intersect observed imports with one exact original provider. Do not credit
// other libraries, another ABI, or a hypothetical replacement dependency union.
// DT_NEEDED establishes a direct consumer, not the runtime binding of a symbol.
export function compareConsumers(native, donor, candidate) {
  validateElf(donor);
  validateElf(candidate);
  if (donor.abi !== candidate.abi || donor.soname !== 'libvintf.so'
      || candidate.soname !== 'libvintf_backport_full.so') throw new Error('Q/R provider ABI or diagnostic SONAME differs');
  const original = definitions(donor), replacement = definitions(candidate);
  const consumers = [], missing = new Map();
  for (const role of ['donorSystem', 'donorVendor', 'baseVendor']) {
    for (const item of native[role] ?? []) {
      if (item.path === donor.path || item.abi !== donor.abi) continue;
      validateElf(item);
      const direct = item.needed.includes('libvintf.so');
      const requests = uniqueRequests(item.versionedImports).filter(request => original.has(request.name));
      if (!direct && !requests.length) continue;
      const imports = requests.map(request => {
        const baseline = original.get(request.name).some(definition => exactDefinition(definition, request));
        const covered = (replacement.get(request.name) ?? []).some(definition => exactDefinition(definition, request));
        const reason = !baseline ? 'original-version-unproven' : covered ? null
          : replacement.has(request.name) ? 'candidate-version-or-default-unproven' : 'candidate-export-absent';
        const result = { ...request, originalExactDefinition: baseline, candidateExactDefinition: covered, reason };
        if (reason) {
          const key = JSON.stringify([request.name, request.version, reason]);
          if (!missing.has(key)) missing.set(key, { ...request, reason,
            donorDirectConsumers: [], donorOtherImporters: [], baseVendorDirectConsumers: [], baseVendorOtherImporters: [] });
          const category = role === 'baseVendor'
            ? direct ? 'baseVendorDirectConsumers' : 'baseVendorOtherImporters'
            : direct ? 'donorDirectConsumers' : 'donorOtherImporters';
          missing.get(key)[category].push(item.path);
        }
        return result;
      });
      consumers.push({ role, path: item.path, abi: item.abi, direct, needed: item.needed,
        providerBindingValidated: false, imports });
    }
  }
  const gaps = [...missing.values()].sort((a, b) => `${a.name}@${a.version ?? ''}`.localeCompare(`${b.name}@${b.version ?? ''}`));
  const donorConsumers = consumers.filter(item => item.role !== 'baseVendor' && item.direct);
  return { abi: donor.abi, originalProvider: donor.path, candidateSha256: candidate.sha256,
    candidateSoname: candidate.soname, symbolParser: 2,
    method: 'Exact per-ABI original-provider/import intersection; candidate definitions only; no dependency-union credit',
    directDonorConsumerCount: donorConsumers.length,
    directDonorRequestCount: donorConsumers.reduce((sum, item) => sum + item.imports.length, 0),
    qStaticPackageApiExportPresent: candidate.exports.includes(STATIC_Q_API),
    requiredMissingImports: gaps.filter(item => item.donorDirectConsumers.length),
    otherMissingImports: gaps.filter(item => !item.donorDirectConsumers.length),
    allMissingDonorExportNames: donor.exports.filter(name => !candidate.exports.includes(name)).sort(),
    directStrongImportRetentionPassed: donorConsumers.some(item => item.imports.length > 0)
      && !gaps.some(item => item.donorDirectConsumers.length),
    consumers, ...CLOSED_GATES };
}

export function assertHistoricalReport(report, pins = ABI_PINS) {
  if (report?.schema !== 1 || report.nativeRun !== String(INPUT_PINS.native.run)
      || report.parserBackportVerified !== true || report.results?.length !== 2) throw new Error('Pinned successful parser report differs');
  for (const pin of pins) {
    const entries = report.results.filter(item => item.abi === pin.abi);
    const item = entries[0];
    if (entries.length !== 1 || item.donorLibrarySha256 !== pin.donorSha256
        || item.fullBuild?.built !== true || item.fullBuild.abi !== pin.abi || item.fullBuild.sha256 !== pin.fullSha256
        || item.fullDependencies?.symbolParser !== 2 || item.fullDependencies.passed !== true
        || !Array.isArray(item.fullBuild.missingDonorExports)
        || item.fullBuild.missingDonorExports.length !== pin.missingExports
        || !item.fullBuild.missingDonorExports.includes(STATIC_Q_API)
        || item.fullBuild.originalStaticApiPresent !== false) throw new Error(`Pinned full-R result differs: ${pin.abi}`);
  }
}

export function assertArtifactMetadata(pin, run, artifact) {
  if (run?.id !== pin.run || run.head_sha !== pin.revision || run.path !== pin.workflow
      || run.conclusion !== 'success' || run.status !== 'completed' || run.repository?.id !== INPUT_PINS.repositoryId
      || run.repository?.full_name !== INPUT_PINS.repository
      || artifact?.id !== pin.artifact || artifact.name !== pin.name || artifact.expired !== false
      || artifact.size_in_bytes !== pin.bytes || artifact.digest !== `sha256:${pin.sha256}`
      || artifact.workflow_run?.id !== pin.run || artifact.workflow_run.head_sha !== pin.revision
      || artifact.workflow_run.repository_id !== INPUT_PINS.repositoryId) throw new Error('Pinned Actions run or artifact metadata differs; no fallback run is allowed');
}

export function verifyBytes(bytes, expected, label) {
  if (hash(bytes) !== expected) throw new Error(`Pinned checksum differs: ${label}`);
  return bytes;
}

// Includes exact source evidence in the report. These are source findings, not
// computed offsets, a vtable-layout proof, or an implementation of the Q API.
export function inspectSourceChanges(source) {
  const text = (role, filename) => {
    const value = source[`${role}/${filename}`];
    if (typeof value !== 'string') throw new Error(`Pinned source missing: ${role}/${filename}`);
    return value;
  };
  const excerpt = (role, filename, needle) => {
    const value = text(role, filename), index = value.indexOf(needle);
    if (index < 0 || value.indexOf(needle, index + 1) >= 0) throw new Error(`Source evidence changed: ${role}/${filename}`);
    return { role, path: filename, line: value.slice(0, index).split('\n').length, excerpt: needle };
  };
  const absent = (role, filename, needle) => {
    if (text(role, filename).includes(needle)) throw new Error(`Unexpected source interface: ${role}/${filename}`);
  };
  absent('r', 'VintfObject.cpp', 'VintfObject::CheckCompatibility(');
  absent('r', 'VintfObject.cpp', 'const std::vector<std::string>& xmls');
  absent('r', 'include/vintf/HalManifest.h', 'Version mMetaVersion');
  absent('q', 'include/vintf/MatrixInstance.h', 'HalFormat mFormat');
  absent('q', 'include/vintf/KernelInfo.h', 'Level mLevel');
  const findings = [
    { id: 'q-package-xml-api', obligation: 'Preserve Q static vector<XML> API, replacement metadata overlay, duplicate/parse rejection, fallback metadata and runtime flags; an alias to R instance checkCompatibility discards package input.', evidence: [
      excerpt('q', 'include/vintf/VintfObject.h', 'static int32_t CheckCompatibility(const std::vector<std::string>& packageInfo,'),
      excerpt('q', 'VintfObject.cpp', 'VintfObjectAfterUpdate afterUpdate(this);'),
      excerpt('q', 'VintfObject.cpp', 'return afterUpdate.checkCompatibility(error, flags);'),
      excerpt('q', 'VintfObjectAfterUpdate.h', 'if (*dev != nullptr) return false;'),
      excerpt('q', 'VintfObjectAfterUpdate.h', 'if (mDeviceManifest != nullptr) return mDeviceManifest;'),
      excerpt('r', 'VintfObject.cpp', 'int32_t VintfObject::checkCompatibility(std::string* error, CheckFlags::Type flags) {'),
    ] },
    { id: 'halgroup-virtual-abi', obligation: 'Q virtual iteration signature and vtable slots require independent Q-compiled consumer controls on both ABIs; R adds a format argument and a virtual HIDL entry point.', evidence: [
      excerpt('q', 'include/vintf/HalGroup.h', 'virtual bool forEachInstanceOfVersion(\n        const std::string& package,'),
      excerpt('r', 'include/vintf/HalGroup.h', 'virtual bool forEachInstanceOfVersion(\n        HalFormat format,'),
      excerpt('r', 'include/vintf/HalGroup.h', 'virtual bool forEachHidlInstanceOfVersion('),
    ] },
    { id: 'matrixinstance-format-layout', obligation: 'R prepends mFormat to MatrixInstance. Preserve Q constructors, callbacks, copy and destruction without passing a Q object to R or an R object to Q.', evidence: [
      excerpt('q', 'include/vintf/MatrixInstance.h', 'private:\n    FqInstance mFqInstance;'),
      excerpt('r', 'include/vintf/MatrixInstance.h', 'HalFormat mFormat = HalFormat::HIDL;\n    FqInstance mFqInstance;'),
    ] },
    { id: 'manifest-kernel-runtime-layout', obligation: 'R removes manifest mMetaVersion and extends embedded KernelInfo with kernel FCM level, also affecting RuntimeInfo. Equal symbol names or total sizeof cannot prove field offsets, ownership or behavior.', evidence: [
      excerpt('q', 'include/vintf/HalManifest.h', 'Version mMetaVersion{1, 0};'),
      excerpt('r', 'include/vintf/KernelInfo.h', 'Level mLevel = Level::UNSPECIFIED;'),
      excerpt('r', 'include/vintf/RuntimeInfo.h', 'KernelInfo mKernel;'),
      excerpt('r', 'include/vintf/RuntimeInfo.h', 'KERNEL_FCM = 1 << 5,'),
    ] },
    { id: 'real-aidl-parser-and-fcm', obligation: 'Retain actual AIDL identities/format matching and metadata parsing; full FCM5, manifest/matrix inheritance and hardware compatibility remain untested.', evidence: [
      excerpt('q', 'include/vintf/constants.h', 'constexpr Version kMetaVersion{1, 0};'),
      excerpt('r', 'include/vintf/constants.h', 'constexpr Version kMetaVersion{2, 0};'),
      excerpt('r', 'include/vintf/HalFormat.h', '    AIDL,'),
      excerpt('r', 'parse_xml.cpp', 'case HalFormat::AIDL: {'),
      excerpt('r', 'parse_xml.cpp', '// Insert fake version for AIDL HALs so that forEachInstance works.'),
    ] },
    { id: 'native-inventory-coverage', obligation: 'The pinned inventory omits system/product executables, weak undefined imports, dlsym usage, symbol sizes/types and object layouts. Library import coverage cannot certify the full framework ABI.', evidence: [
      excerpt('nativeAudit', 'scripts/native-audit.mjs', "'lib', 'lib64', 'product/lib', 'product/lib64', 'system_ext/lib', 'system_ext/lib64',"),
      excerpt('nativeAudit', 'scripts/native-audit.mjs', "if (bind === 'GLOBAL') {"),
    ] },
  ];
  return { findings, sourcesInspected: true, actualLayoutControlsRun: false,
    qApiImplementationPresent: false, cBoundaryImplementationPresent: false };
}

async function boundedBytes(response, limit) {
  const chunks = [];
  let count = 0;
  for await (const chunk of response.body) {
    count += chunk.length;
    if (count > limit) throw new Error('Pinned response exceeds transfer limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function response(url, options = {}) {
  // Retry only transient transport/HTTP failures. Never retry an integrity failure.
  for (let attempt = 0; attempt < 3; ++attempt) {
    let result;
    try { result = await fetch(url, { signal: AbortSignal.timeout(90000), ...options }); }
    catch {
      if (attempt === 2) throw new Error('Pinned request transport failed');
      await delay((attempt + 1) * 1000);
      continue;
    }
    if (![429, 500, 502, 503, 504].includes(result.status) || attempt === 2) return result;
    const retry = result.headers.get('retry-after');
    await result.body?.cancel();
    await delay((/^\d+$/.test(retry ?? '') ? Math.min(8, Number(retry)) : attempt + 1) * 1000);
  }
}

async function publicBytes(url, limit) {
  const result = await response(url);
  if (!result.ok) throw new Error(`Pinned public source HTTP ${result.status}`);
  return boundedBytes(result, limit);
}

export async function verifySources({ cacheRoot, fetchBytes = publicBytes } = {}) {
  const sources = {}, provenance = [];
  const obtain = async (key, url, expected, base64) => {
    const filename = cacheRoot && path.join(cacheRoot, key);
    let bytes;
    if (filename && fs.existsSync(filename)) bytes = fs.readFileSync(filename);
    else {
      bytes = await fetchBytes(url, 256 * 1024);
      if (base64) {
        const encoded = bytes.toString('ascii');
        if (!/^[A-Za-z0-9+/]*={0,2}\s*$/.test(encoded)) throw new Error(`Invalid source encoding: ${key}`);
        bytes = Buffer.from(encoded.trim(), 'base64');
      }
    }
    verifyBytes(bytes, expected, key);
    if (filename) { fs.mkdirSync(path.dirname(filename), { recursive: true }); fs.writeFileSync(filename, bytes); }
    sources[key] = bytes.toString('utf8');
    provenance.push({ key, url, sha256: hash(bytes), bytes: bytes.length });
  };
  // Bounded batches avoid flooding Gitiles. Inspect every settled result.
  const tasks = [];
  for (const role of ['q', 'r']) {
    const pin = SOURCE_PINS[role];
    const metadata = await fetchBytes(`https://android.googlesource.com/${pin.repository}/+/${pin.revision}?format=JSON`, 32 * 1024);
    const value = JSON.parse(metadata.toString('utf8').replace(/^\)\]\}'\s*/, ''));
    if (value.commit !== pin.revision || value.tree !== pin.tree) throw new Error(`Pinned source commit/tree differs: ${role}`);
    for (const [filename, expected] of Object.entries(pin.files)) tasks.push(() => obtain(`${role}/${filename}`,
      `https://android.googlesource.com/${pin.repository}/+/${pin.revision}/${filename}?format=TEXT`, expected, true));
  }
  tasks.push(() => obtain('nativeAudit/scripts/native-audit.mjs', SOURCE_PINS.nativeAudit.url, SOURCE_PINS.nativeAudit.sha256, false));
  for (let index = 0; index < tasks.length; index += 3) {
    const results = await Promise.allSettled(tasks.slice(index, index + 3).map(task => task()));
    const failures = results.filter(item => item.status === 'rejected');
    if (failures.length) throw failures[0].reason;
  }
  return { pins: SOURCE_PINS, provenance: provenance.sort((a, b) => a.key.localeCompare(b.key)), ...inspectSourceChanges(sources) };
}

async function downloadArtifact(pin, work, token) {
  const api = async suffix => {
    const result = await response(`https://api.github.com/repos/${INPUT_PINS.repository}/${suffix}`, {
      headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}`, 'X-GitHub-Api-Version': '2022-11-28' }, redirect: 'manual',
    });
    return result;
  };
  const results = await Promise.allSettled([
    api(`actions/runs/${pin.run}`), api(`actions/artifacts/${pin.artifact}`),
  ]);
  const values = [];
  for (const result of results) {
    if (result.status === 'rejected') throw result.reason;
    if (!result.value.ok) throw new Error(`Pinned artifact metadata HTTP ${result.value.status}`);
    values.push(JSON.parse((await boundedBytes(result.value, 128 * 1024)).toString('utf8')));
  }
  assertArtifactMetadata(pin, values[0], values[1]);
  const archive = path.join(work, `${pin.artifact}.zip`);
  let bytes;
  if (fs.existsSync(archive)) bytes = fs.readFileSync(archive);
  else {
    const redirect = await api(`actions/artifacts/${pin.artifact}/zip`);
    if (redirect.status !== 302) throw new Error(`Pinned artifact archive HTTP ${redirect.status}`);
    let url;
    try { url = new URL(redirect.headers.get('location')); } catch { throw new Error('Invalid artifact archive redirect'); }
    if (url.protocol !== 'https:' || url.username || url.password
        || !/(?:\.blob\.core\.windows\.net|\.actions\.githubusercontent\.com)$/.test(url.hostname)) {
      throw new Error('Unexpected artifact archive redirect host');
    }
    // The signed redirect is never logged and receives no GitHub credential.
    const result = await response(url, { redirect: 'error' });
    if (!result.ok) throw new Error(`Pinned artifact transfer HTTP ${result.status}`);
    bytes = await boundedBytes(result, pin.bytes);
  }
  if (bytes.length !== pin.bytes) throw new Error('Pinned artifact archive length differs');
  verifyBytes(bytes, pin.sha256, pin.name);
  fs.writeFileSync(archive, bytes);
  return archive;
}

function member(archive, filename, limit) {
  const listing = execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8', maxBuffer: 1024 * 1024 }).trim().split('\n');
  if (listing.filter(name => name === filename).length !== 1) throw new Error(`Expected exactly one artifact member: ${filename}`);
  return execFileSync('unzip', ['-p', archive, filename], { maxBuffer: limit, timeout: 120000 });
}

function inspectElf(bytes, filename) {
  if (bytes.length < 20 || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[5] !== 1
      || ![1, 2].includes(bytes[4])) throw new Error('Pinned candidate is not a little-endian ELF');
  const output = execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  return { elf: { path: filename, abi: `ELF${bytes[4] === 1 ? '32' : '64'}-machine${bytes.readUInt16LE(18)}`,
    sha256: hash(bytes), ...parseReadelf(output) }, output };
}

export function evaluateIntegration(results) {
  const abisComplete = results.length === ABI_PINS.length && ABI_PINS.every(pin => results.filter(item => item.abi === pin.abi).length === 1);
  const consumerEvidencePresent = abisComplete && results.every(item => item.directDonorConsumerCount > 0 && item.directDonorRequestCount > 0);
  const strongImportsRetained = abisComplete && results.every(item => item.directStrongImportRetentionPassed === true);
  return { status: !abisComplete ? 'blocked-incomplete-abi-evidence'
    : !consumerEvidencePresent ? 'blocked-incomplete-consumer-evidence'
    : !strongImportsRetained ? 'blocked-required-donor-imports' : 'blocked-q-layout-semantics-and-consumer-coverage',
  abisComplete, consumerEvidencePresent, directStrongImportsRetained: strongImportsRetained, integrationGatePassed: false, ...CLOSED_GATES };
}

export async function run() {
  // Before runtime directory creation, inventory downloads or ELF inspection.
  assertHosted();
  const work = path.join(process.env.RUNNER_TEMP, 'vintf-q-integration-work');
  const reports = path.join(project, 'vintf-q-integration-reports');
  const evidence = path.join(project, 'vintf-q-integration-evidence');
  for (const directory of [work, reports, evidence]) fs.mkdirSync(directory, { recursive: true });
  const report = { schema: 1, status: 'blocked-prerequisite', inputPins: INPUT_PINS, abiPins: ABI_PINS,
    integrationGatePassed: false, ...CLOSED_GATES };
  try {
    report.source = await verifySources({ cacheRoot: path.join(work, 'sources') });
    const token = process.env.GITHUB_TOKEN;
    if (!token) throw new Error('Read-only GitHub artifact token is required');
    const archives = {};
    // Keep these archives and all full inventories on the hosted runner.
    for (const kind of ['native', 'report', 'binaries']) archives[kind] = await downloadArtifact(INPUT_PINS[kind], work, token);
    const oldBytes = member(archives.report, 'vintf-backport.json', 2 * 1024 * 1024);
    verifyBytes(oldBytes, INPUT_PINS.report.memberSha256, 'vintf-backport.json');
    const old = JSON.parse(oldBytes);
    assertHistoricalReport(old);
    const nativeGz = member(archives.native, 'linker-inventory.json.gz', 64 * 1024 * 1024);
    const native = validateNative(JSON.parse(gunzipSync(nativeGz, { maxOutputLength: 512 * 1024 * 1024 })));
    report.inventory = { schema: native.schema, symbolParser: native.symbolParser, source: native.source,
      memberSha256: hash(nativeGz), roles: Object.fromEntries(['donorSystem', 'donorVendor', 'baseVendor'].map(role => [role, native[role].length])),
      completeSystemExecutableCoverage: false, weakUndefinedSymbolsRecorded: false,
      symbolTypesSizesAndVersionProviderRecorded: false, dynamicLookupsRecorded: false };
    const results = [];
    report.results = results;
    for (const pin of ABI_PINS) {
      const bytes = member(archives.binaries, `${pin.directory}/libvintf_backport_full.so`, 32 * 1024 * 1024);
      verifyBytes(bytes, pin.fullSha256, `${pin.directory} full R ELF`);
      const filename = path.join(work, `${pin.directory}-libvintf_backport_full.so`);
      fs.writeFileSync(filename, bytes, { mode: 0o644 });
      const inspected = inspectElf(bytes, filename);
      fs.writeFileSync(path.join(evidence, `${pin.directory}-full-readelf.txt`), inspected.output);
      const result = compareConsumers(native, native.donorSystem.find(item => item.path === pin.donor), inspected.elf);
      const historical = old.results.find(item => item.abi === pin.abi).fullBuild.missingDonorExports;
      if (result.allMissingDonorExportNames.length !== pin.missingExports
          || !sameSet(result.allMissingDonorExportNames, historical)) throw new Error(`Recomputed missing export set differs: ${pin.abi}`);
      fs.writeFileSync(path.join(evidence, `${pin.directory}-consumer-imports.json.gz`), gzipSync(JSON.stringify(result), { level: 9 }));
      const { consumers, otherMissingImports, ...small } = result;
      if (small.requiredMissingImports.length) {
        const names = small.requiredMissingImports.map(item => item.name);
        const demangled = execFileSync('c++filt', [], { input: `${names.join('\n')}\n`, encoding: 'utf8', maxBuffer: 2 * 1024 * 1024 }).trimEnd().split('\n');
        if (demangled.length !== names.length) throw new Error('Demangled symbol report length differs');
        small.requiredMissingImports = small.requiredMissingImports.map((item, index) => ({ ...item, demangled: demangled[index] }));
      }
      results.push({ ...small, otherMissingImportCount: otherMissingImports.length,
        otherMissingImportsEvidence: `${pin.directory}-consumer-imports.json.gz` });
    }
    Object.assign(report, evaluateIntegration(results));
    report.explanation = 'Observed strong imports constrain the Q facade. No Q ABI wrapper or C boundary exists. R shared_ptr/model objects, changed virtual interfaces and source-only layout evidence cannot establish framework ABI compatibility.';
  } catch (error) {
    report.status = report.results?.length ? 'blocked-incomplete-abi-evidence' : 'blocked-prerequisite';
    report.error = String(error?.message ?? 'Integration prerequisite failed');
  } finally {
    fs.writeFileSync(path.join(reports, 'vintf-q-integration.json'), JSON.stringify(report, null, 2));
    const summary = '# Q framework VINTF integration gate\n\n'
      + `Status: ${report.status}. Integration gate passed: false.\n\n`
      + (report.results ?? []).map(item => `- ${item.abi}: direct donor consumers ${item.directDonorConsumerCount}; observed strong requests ${item.directDonorRequestCount}; required missing imports ${item.requiredMissingImports.length}; all missing donor export names ${item.allMissingDonorExportNames.length}.`).join('\n')
      + '\n\nPinned native import inventory and actual full-R ELF exports are compared per ABI, without credit from other providers. Exact consumer bindings, system/product executable coverage, weak imports, Q object ownership/layout/virtual calls and package-XML semantics remain unproven. FCM5, full VINTF/HAL/ROM/package/device gates remain false. No parser fixtures are repeated, binaries executed or ROM/cache/phone files changed.\n'
      + (report.error ? `\nPrerequisite error: ${report.error}\n` : '');
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
  }
  // A diagnostic report is not a successful integration. Remain red at real gaps.
  process.exitCode = 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  run().catch(error => { console.error(error.message); process.exitCode = 1; });
}
