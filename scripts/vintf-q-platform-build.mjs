import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { fileHash } from './cache.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { vintfRoot, verifiedVintfInputs } from './prepare-vintf-inputs.mjs';
import { executableLinkerCopy } from './runtime-linker.mjs';
import { REFERENCE_PROFILE, fetchReferenceSource, referenceExportEffects } from '../compat/vintf-q-platform-build/reference-profile.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const prefix = 'vintf-q-platform-build';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
export const SOURCE_PINS = JSON.parse(fs.readFileSync(path.join(project, `compat/${prefix}/source-pins.json`)));
let elfParser;
export const NDK_REVISION = '30.0.16248370';
export const LOCALE_FALLBACK_GUARD = '_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H';
export const STATIC_Q_API = '_ZN7android5vintf11VintfObject18CheckCompatibilityERKNSt3__16vectorINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEENS7_IS9_EEEEPS9_NS0_10CheckFlags4TypeE';
export const ABI_PINS = [
  { abi: 'ELF32-machine40', directory: 'lib', target: 'armv7a-linux-androideabi29', qemu: 'qemu-arm', linker: 'linker',
    donorSha256: 'c26113ba94cf1ed7b34ca585fc1b8356d43925cfc27cc265c010cf0eebc7785f', historicalFullRMissingExportNames: 57 },
  { abi: 'ELF64-machine183', directory: 'lib64', target: 'aarch64-linux-android29', qemu: 'qemu-aarch64', linker: 'linker64',
    donorSha256: '45cb63d4c84fd48224b9f224d400c82703578563db2f1153f839533bd31298b8', historicalFullRMissingExportNames: 44 },
];
export const Q_SOURCES = ['parse_string.cpp', 'parse_xml.cpp', 'CompatibilityMatrix.cpp', 'FileSystem.cpp',
  'HalManifest.cpp', 'HalInterface.cpp', 'KernelConfigTypedValue.cpp', 'KernelConfigParser.cpp', 'KernelInfo.cpp',
  'RuntimeInfo.cpp', 'ManifestHal.cpp', 'ManifestInstance.cpp', 'MatrixHal.cpp', 'MatrixInstance.cpp',
  'MatrixKernel.cpp', 'PropertyFetcher.cpp', 'Regex.cpp', 'SystemSdk.cpp', 'TransportArch.cpp', 'VintfObject.cpp',
  'XmlFile.cpp', 'RuntimeInfo-target.cpp'];
export const Q_DEPENDENCIES = ['libbase.so', 'libhidl-gen-utils.so', 'liblog.so', 'libselinux.so', 'libtinyxml2.so', 'libz.so'];
export const CLOSED_GATES = Object.freeze({
  aidlSemanticsAdapted: false, consumerCoverageComplete: false, donorObjectLayoutValidated: false,
  donorVtableLayoutValidated: false, qFrameworkAbiValidated: false, fullLibraryDropInReady: false,
  publicExtendedStateContractValidated: false, fcm5Validated: false, fullVintfCompatibilityValidated: false,
  fullRomNamespaceValidated: false, frameworkHalTested: false, installedInRom: false,
  readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false,
});

// This guard runs before mkdir, git, fetching, cache/ELF access or execution.
export function assertHostedWorkspace(env = process.env, platform = process.platform, arch = process.arch,
  root = project, cwd = process.cwd(), realpath = fs.realpathSync) {
  const expected = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
  if (env.GITHUB_ACTIONS !== 'true' || !/^[1-9]\d*$/.test(env.GITHUB_RUN_ID ?? '')
      || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10' || env.GITHUB_REPOSITORY_ID !== '1486848241'
      || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.RUNNER_OS !== 'Linux'
      || env.GITHUB_WORKSPACE !== expected || root !== expected || cwd !== expected
      || env.RUNNER_TEMP !== '/home/runner/work/_temp' || platform !== 'linux' || arch !== 'x64'
      || !env.GITHUB_WORKFLOW_REF?.startsWith(`lyanteo/vayu-miui-a10/.github/workflows/${prefix}.yml@refs/`)) {
    throw new Error('Q0 requires the exact repository/workspace on a GitHub-hosted Linux x64 runner');
  }
  if (realpath(root) !== expected || realpath(env.RUNNER_TEMP) !== env.RUNNER_TEMP) {
    throw new Error('Q0 hosted workspace/temp must be canonical directories');
  }
}

export function verifyBlueprint(text) {
  const start = text.indexOf('cc_library {\n    name: "libvintf",');
  const end = text.indexOf('\ncc_binary {', start);
  if (start < 0 || end < 0) throw new Error('Pinned Q libvintf Android.bp module missing');
  const module = text.slice(start, end);
  const list = key => {
    const value = module.match(new RegExp(`\\b${key}: \\[([\\s\\S]*?)\\]`));
    if (!value) throw new Error(`Pinned Q Android.bp ${key} absent`);
    return [...value[1].matchAll(/"([^"\n]+)"/g)].map(item => item[1]);
  };
  const sources = list('srcs');
  const target = module.match(/android:\s*\{\s*srcs:\s*\[\s*"(RuntimeInfo-target\.cpp)"\s*,?\s*\]/);
  if (JSON.stringify([...sources, target?.[1]]) !== JSON.stringify(Q_SOURCES)
      || JSON.stringify(list('shared_libs').map(name => `${name}.so`)) !== JSON.stringify(Q_DEPENDENCIES)) {
    throw new Error('Q0 must build all 21 Q library sources plus RuntimeInfo-target and actual Q dependencies');
  }
  return { passed: true, commonSourceCount: sources.length, targetSource: target[1], sourceFiles: Q_SOURCES,
    sharedLibraries: Q_DEPENDENCIES, sourcesRemoved: [], sourcePatched: false };
}

function checkSymbols(elf) {
  if (!elf || elf.symbolParser !== 2 || !Array.isArray(elf.exports) || !elf.exports.length
      || !Array.isArray(elf.imports) || !Array.isArray(elf.needed)
      || elf.exports.some(s => !s || typeof s.name !== 'string' || !s.name || !['GLOBAL', 'WEAK', 'UNIQUE'].includes(s.binding)
        || !['DEFAULT', 'PROTECTED'].includes(s.visibility) || typeof s.type !== 'string'
        || !Number.isSafeInteger(s.size) || s.size < 0 || typeof s.default !== 'boolean'
        || !Number.isSafeInteger(s.versionIndex) || s.versionIndex < 0
        || !(s.version === null || typeof s.version === 'string' && s.version.length))) {
    throw new Error('Complete per-ABI dynamic export rows with kind/binding/visibility/version/size are required');
  }
}

const symbolKey = s => JSON.stringify([s.name, s.version, s.default, s.versionHidden, s.versionIndex === 0]);
const dataSymbol = s => ['OBJECT', 'TLS', 'COMMON'].includes(s.type);
const exportKey = s => JSON.stringify([symbolKey(s), s.binding, s.visibility, s.type, dataSymbol(s) ? s.size : null]);

// Match each donor row to at most one rebuilt row. Keep all raw candidates;
// function code size is recorded, not part of the export identity.
export function compareExports(donor, rebuilt) {
  checkSymbols(donor); checkSymbols(rebuilt);
  if (donor.abi !== rebuilt.abi || donor.soname !== 'libvintf.so' || rebuilt.soname !== 'libvintf.so') {
    throw new Error('Q0 donor/rebuild ABI or SONAME differs');
  }
  const index = new Map(), available = new Map(), matched = new Set();
  for (const [rebuiltExportIndex, symbol] of rebuilt.exports.entries()) {
    if (!index.has(symbol.name)) index.set(symbol.name, []);
    index.get(symbol.name).push(symbol);
    const key = exportKey(symbol);
    if (!available.has(key)) available.set(key, { indices: [], next: 0 });
    available.get(key).indices.push(rebuiltExportIndex);
  }
  const rows = donor.exports.map((original, donorExportIndex) => {
    const names = index.get(original.name) ?? [];
    const versions = names.filter(s => symbolKey(s) === symbolKey(original));
    const binding = versions.filter(s => s.binding === original.binding);
    const visibility = binding.filter(s => s.visibility === original.visibility);
    const kind = visibility.filter(s => s.type === original.type);
    const sizes = kind.filter(s => !dataSymbol(original) || s.size === original.size);
    const candidates = available.get(exportKey(original));
    const matchedRebuiltExportIndex = candidates && candidates.next < candidates.indices.length
      ? candidates.indices[candidates.next++] : null;
    if (matchedRebuiltExportIndex !== null) matched.add(matchedRebuiltExportIndex);
    const reason = !names.length ? 'missing-name' : !versions.length ? 'version-or-default-differs'
      : !binding.length ? 'binding-differs' : !visibility.length ? 'visibility-differs'
        : !kind.length ? 'kind-differs' : !sizes.length ? 'data-size-differs'
          : matchedRebuiltExportIndex === null ? 'export-row-multiplicity-differs' : null;
    return { donorExportIndex, original, definitions: names, matchedRebuiltExportIndex, reason, passed: reason === null };
  });
  const additional = rebuilt.exports.filter((symbol, rebuiltExportIndex) => !matched.has(rebuiltExportIndex));
  const mismatches = rows.filter(row => !row.passed);
  return { abi: donor.abi, comparisonMethod: 'strict-export-row-multiset',
    completeDonorExportRows: rows.length, rebuiltExportRows: rebuilt.exports.length,
    missingDonorExportNames: [...new Set(rows.filter(row => row.reason === 'missing-name').map(row => row.original.name))].sort(),
    mismatchCounts: Object.fromEntries(['missing-name', 'version-or-default-differs', 'binding-differs', 'visibility-differs', 'kind-differs', 'data-size-differs',
      'export-row-multiplicity-differs']
      .map(reason => [reason, rows.filter(row => row.reason === reason).length])),
    donorExportsRetained: mismatches.length === 0, additionalExportRows: additional.length,
    exactExportSurface: mismatches.length === 0 && additional.length === 0,
    originalStaticPackageApiPresent: rebuilt.exports.some(s => s.name === STATIC_Q_API && s.type === 'FUNC' && s.versionIndex !== 0),
    rows, additional, abiLayoutValidated: false };
}

// Describe every mismatch without removing it from the exact-surface gate.
export function exportDifferenceDetails(comparison) {
  const describe = symbol => ({ name: symbol.name, version: symbol.version, default: symbol.default,
    versionIndex: symbol.versionIndex, versionHidden: symbol.versionHidden,
    binding: symbol.binding, visibility: symbol.visibility, type: symbol.type, size: symbol.size });
  const groups = new Map();
  for (const symbol of comparison.additional) {
    const dataSize = dataSymbol(symbol) ? symbol.size : null;
    const key = JSON.stringify([symbol.binding, symbol.type, symbol.visibility, symbol.version,
      symbol.versionIndex, symbol.default, symbol.versionHidden, dataSize]);
    if (!groups.has(key)) groups.set(key, { binding: symbol.binding, type: symbol.type, visibility: symbol.visibility,
      version: symbol.version, versionIndex: symbol.versionIndex, default: symbol.default,
      versionHidden: symbol.versionHidden, dataSize, rows: 0 });
    groups.get(key).rows++;
  }
  return { missingOrMismatched: comparison.rows.filter(row => !row.passed).map(row => ({ reason: row.reason, donorExportIndex: row.donorExportIndex,
    original: describe(row.original), definitions: row.definitions.map(describe) })),
    additionalGroups: [...groups.values()], additionalDataRows: comparison.additional.filter(dataSymbol).map(describe),
    additionalFunctionExamples: comparison.additional.filter(symbol => !dataSymbol(symbol)).slice(0, 12).map(describe),
    namesClassifiedAsCompilerIncidentalOrSafeToRemove: false, donorSourceCompilerAndLayoutEquivalenceProven: false };
}

const exactVersion = (definition, request) => definition.versionIndex !== 0 && (request.version !== null
  ? definition.version === request.version : definition.version === null || definition.default === true);

// Single actual donor provider per SONAME. Resolve every node against its own
// reachable closure, honoring named version providers; weak gaps stay visible.
export function auditClosure(root, providers) {
  const index = new Map();
  for (const provider of [root, ...providers]) {
    if (provider.abi !== root.abi) throw new Error('Q0 dependency closure mixes ELF ABIs');
    const name = provider.name ?? provider.soname;
    if (!name || index.has(name)) throw new Error(`Ambiguous Q0 dependency provider: ${name}`);
    index.set(name, provider);
  }
  const nodes = new Map(), missingDependencies = [], queue = [root];
  while (queue.length) {
    const item = queue.shift();
    if (nodes.has(item.path)) continue;
    nodes.set(item.path, item);
    for (const name of item.needed) {
      const provider = index.get(name);
      if (provider) queue.push(provider);
      else missingDependencies.push({ requester: item.path, name });
    }
  }
  const gaps = [], weakGaps = [];
  for (const item of nodes.values()) {
    const reachable = new Map([[item.path, item]]), todo = [...item.needed];
    while (todo.length) {
      const node = index.get(todo.shift());
      if (!node || reachable.has(node.path)) continue;
      reachable.set(node.path, node); todo.push(...node.needed);
    }
    for (const request of item.imports) {
      const candidates = [...reachable.values()].filter(provider => !request.versionProvider
        || item.needed.includes(request.versionProvider) && (provider.name ?? provider.soname) === request.versionProvider);
      const found = candidates.some(provider => provider.exports.some(definition => definition.name === request.name
        && exactVersion(definition, request) && (request.type === 'NOTYPE' || definition.type === request.type
          || request.type === 'FUNC' && definition.type === 'IFUNC')));
      if (!found) (request.binding === 'WEAK' ? weakGaps : gaps).push({ requester: item.path, ...request });
    }
  }
  return { passed: !missingDependencies.length && !gaps.length, symbolParser: 2, abi: root.abi,
    libraries: [...nodes.values()].map(({ path, sha256, abi, soname, name, needed }) => ({ path, sha256, abi, soname, name, needed })),
    missingDependencies, strongSymbolGaps: gaps, unresolvedWeakImports: weakGaps,
    method: 'Exact versions and declared version provider in each requester transitive DT_NEEDED closure; one actual provider per SONAME',
    namespaceValidated: false, abiLayoutValidated: false };
}

export const PACKAGE_CONTROLS = ['all-four-compatible', 'empty-vector-fallback', 'replace-device-manifest', 'replace-framework-manifest',
  'replace-device-matrix', 'replace-framework-matrix', 'duplicate-device-manifest', 'duplicate-framework-manifest',
  'duplicate-device-matrix', 'duplicate-framework-matrix', 'malformed-first', 'malformed-later', 'wrong-schema', 'wrong-type',
  'null-error', 'prefilled-error', 'missing-files', 'incompatible-device-hal', 'incompatible-framework-hal',
  'default-flags', 'all-flags', 'zero-flags', 'disabled-runtime', 'disabled-avb', 'bad-avb', 'bad-kernel', 'disabled-kernel',
  'bad-policy', 'runtime-fetch-failure', 'runtime-virtual-and-cache', 'snapshot-lifetime', 'models-converters-halgroup', 'fqinstance-size-max'];

export const CONTROL_SUBCASES = Object.freeze({
  'replace-device-manifest': ['fallback-reads-present', 'replaced-role-file-not-fetched'],
  'replace-framework-manifest': ['fallback-reads-present', 'matrix-enumeration-manifest-probe',
    'package-framework-overrides-conflicting-filesystem', 'omitted-framework-selects-conflicting-filesystem'],
  'replace-device-matrix': ['fallback-reads-present', 'replaced-role-file-not-fetched'],
  'replace-framework-matrix': ['fallback-reads-present', 'replaced-role-file-not-fetched'],
  'models-converters-halgroup': ['initial-manifest-parse', 'initial-matrix-parse', 'manifest-virtual-callback-copy-and-stop',
    'matrix-virtual-callback-copy-and-stop', 'manifest-instance-copy-move-assignment', 'legacy-fqinstance-without-package',
    'matrix-instance-copy-move-assignment', 'matrix-instance-satisfied-by', 'const-manifest-roundtrip', 'const-matrix-roundtrip',
    'manifest-metadata-retained', 'roundtrip-model-compatibility', 'nested-kernel-copy-and-roundtrip', 'legacy-transport-and-instances',
    'legacy-manifest-deserialize-fresh', 'mutable-manifest-parse-fresh', 'legacy-matrix-deserialize-fresh', 'mutable-matrix-parse-fresh',
    'populated-manifest-reparse-rejected', 'invalid-manifest-and-last-error', 'invalid-matrix-and-last-error'],
});

const incompatibleControls = new Set(['incompatible-device-hal', 'incompatible-framework-hal', 'bad-avb', 'bad-kernel', 'bad-policy']);
const malformedControls = new Set(['malformed-first', 'malformed-later', 'wrong-schema', 'wrong-type']);
const expectedStatus = name => name.startsWith('duplicate-') || name === 'prefilled-error' ? -17
  : malformedControls.has(name) ? -22 : ['missing-files', 'runtime-fetch-failure'].includes(name) ? -19
    : incompatibleControls.has(name) ? 1 : 0;

export function parseClientRun(run, expected = PACKAGE_CONTROLS) {
  const log = `${run?.stdout ?? ''}${run?.stderr ?? ''}${run?.error ? `\n${run.error.message}` : ''}`;
  const markers = [...log.matchAll(/^VINTF_Q_PLATFORM_BUILD_CONTROLS=(.+)$/gm)];
  let observation;
  try { if (markers.length === 1) observation = JSON.parse(markers[0][1]); } catch { /* fail closed */ }
  const validRow = c => c?.passed === true && c.status === expectedStatus(c.name) && typeof c.error === 'string'
    && ['reads', 'properties'].every(key => Array.isArray(c[key]) && c[key].every(value => typeof value === 'string'))
    && Array.isArray(c.runtimeFlags) && c.runtimeFlags.every(value => Number.isSafeInteger(value) && value >= 0 && value <= 0xffffffff)
    && Number.isSafeInteger(c.runtimeFactories) && c.runtimeFactories >= 0
    && Array.isArray(c.subcases) && c.subcases.length === (CONTROL_SUBCASES[c.name] ?? []).length
    && (CONTROL_SUBCASES[c.name] ?? []).every(name => c.subcases.filter(item => item?.name === name
      && item.passed === true && typeof item.detail === 'string').length === 1);
  const valid = observation?.schema === 2 && observation.headers === 'original-aosp-q' && Array.isArray(observation.controls)
    && observation.controls.length === expected.length && expected.every(name => observation.controls.filter(c => c?.name === name && validRow(c)).length === 1);
  return { passed: run?.status === 0 && !run.signal && !run.error && !!valid, observation, log };
}

export function evaluateBaseline(results, integrity, operation = {}) {
  const complete = results.length === 2 && ABI_PINS.every(pin => results.filter(r => r.abi === pin.abi).length === 1);
  const every = predicate => complete && results.every(predicate);
  const fullBuildPassed = every(r => r.fullBuild?.built === true && JSON.stringify(r.fullBuild.sourceFiles) === JSON.stringify(Q_SOURCES));
  const donorExportsRetained = every(r => r.exportComparison?.donorExportsRetained === true && r.exportComparison.originalStaticPackageApiPresent === true);
  const exactExportSurface = every(r => r.exportComparison?.exactExportSurface === true);
  const dependenciesPassed = every(r => ['donorDependencies', 'libraryDependencies', 'clientDependencies', 'publicClientDependencies', 'donorClientDependencies', 'localeDependencies']
    .every(key => r[key]?.passed === true));
  const controlsPassed = every(r => r.qHeaderClient?.passed === true && r.publicClient?.passed === true && r.donorClient?.passed === true
    && r.publicDonorDiagnosticsMatch === true && r.localeControlPassed === true && r.platformCxxAbi === true && r.clientHeadersVerified === true
    && r.layoutEvidenceRecorded === true);
  const inputIntegrityPassed = integrity?.passed === true;
  const operationalChecksPassed = !operation.error && !operation.operationalFailures?.length && !operation.finalOutputFailures?.length
    && results.every(result => !result.error && !result.controlErrors?.length);
  const baselinePassed = fullBuildPassed && donorExportsRetained && exactExportSurface && dependenciesPassed && controlsPassed
    && inputIntegrityPassed && operationalChecksPassed;
  return { status: baselinePassed ? 'q0-baseline-controls-passed-review-required' : 'blocked-q0-baseline',
    completeAbis: complete, fullBuildPassed, donorExportsRetained, exactExportSurface, dependenciesPassed, controlsPassed,
    inputIntegrityPassed, operationalChecksPassed, baselinePassed, sourceAdaptationAuthorizedByReport: false, ...CLOSED_GATES };
}

function writeJson(filename, value) { fs.writeFileSync(filename, `${JSON.stringify(value, null, 2)}\n`); }

function failureMessage(error) { return String(error?.message ?? error ?? 'Unknown Q0 failure').slice(0, 300); }

function recordFailure(report, phase, error) {
  const message = failureMessage(error);
  report.error ||= `${phase}: ${message}`;
  const failures = report.operationalFailures ??= [];
  if (failures.length < 32) failures.push({ phase, message });
  else report.additionalOperationalFailureCount = (report.additionalOperationalFailureCount ?? 0) + 1;
  // Failure is sticky before any rendering or further fallible finalization.
  Object.assign(report, { status: 'blocked-q0-baseline', baselinePassed: false, operationalChecksPassed: false }, CLOSED_GATES);
}

export function finalizeBaselineReport(report) {
  Object.assign(report, evaluateBaseline(report.results ?? [], report.inputIntegrity, report));
  if (report.referenceProfile?.requested) {
    const evaluation = evaluateBaseline((report.results ?? []).map(result => result.referenceProfile).filter(Boolean), report.inputIntegrity, report);
    const { baselinePassed, status, ...gates } = evaluation;
    const diagnosticCompleted = evaluation.operationalChecksPassed && evaluation.fullBuildPassed && evaluation.dependenciesPassed
      && evaluation.controlsPassed && evaluation.inputIntegrityPassed && report.referenceProfile.sourcesVerified === true;
    Object.assign(report.referenceProfile, gates, { diagnosticCompleted,
      status: diagnosticCompleted ? 'reference-profile-recorded-review-required' : 'blocked-reference-profile',
      referenceClangUsed: false, donorCompilerEquivalenceProven: false, replacesOriginalBaseline: false });
  }
  return report;
}

function baselineSummary(report) {
  return '# Q0 unchanged Q libvintf baseline\n\n'
    + `Status: ${report.status}. Baseline passed: ${report.baselinePassed}.\n\n`
    + (report.results ?? []).map(result => `- ${result.abi}: full 22-unit build ${result.fullBuild?.built === true}; complete donor exports retained ${result.exportComparison?.donorExportsRetained ?? false}; exact surface ${result.exportComparison?.exactExportSurface ?? false}; Q-header controls ${result.qHeaderClient?.passed ?? false}.`).join('\n')
    + `\n\nHistorical full-R missing donor export names: 57 ARM32 / 44 ARM64. The original libandroid_runtime static package API remains required.\n\nInput integrity: ${report.inputIntegrity?.passed === true}. No AIDL adaptation, ROM installation/output image or device operations. All ROM readiness gates remain false.\n`
    + (report.referenceProfile?.requested ? `\nQ Soong emission-flag experiment: ${report.referenceProfile.status}. Original Q0 baseline replaced: false. The established NDK compiler remains different from Q's reference clang.\n` : '')
    + (report.error ? `\nBlocked: ${report.error}\n` : '');
}

// Production and small regressions share these exact output boundaries. Retry
// both outputs once as blocked: a failing write may already have stored bytes.
export function writeFinalBaselineOutputs(report, { reportPath, summaryPath,
  writeFileSync = fs.writeFileSync, removeFileSync = filename => fs.rmSync(filename, { force: true }),
  diagnostic = message => console.error(message) } = {}) {
  const recordOutputFailure = (output, error, attempt) => {
    (report.finalOutputFailures ??= []).push({ output, attempt, message: failureMessage(error) });
    recordFailure(report, `final ${output}`, error);
  };
  const discard = (output, filename) => {
    let removed = false;
    try { removeFileSync(filename); removed = true; }
    catch (error) { recordOutputFailure(`${output} removal`, error, 2); }
    const message = `Final Q0 ${output} output was not confirmed after two write attempts; ${removed
      ? 'any partial or stale file was removed' : 'a partial or stale file may remain because removal failed'}. Blocked: ${report.error}`.slice(0, 600);
    try { diagnostic(message); }
    catch (error) { recordOutputFailure(`${output} diagnostic`, error, 2); }
  };
  for (let attempt = 1; attempt <= 2; ++attempt) {
    finalizeBaselineReport(report);
    let summaryWritten = false, reportWritten = false;
    try { writeFileSync(summaryPath, baselineSummary(report)); summaryWritten = true; }
    catch (error) {
      recordOutputFailure('summary', error, attempt);
      if (attempt === 2) discard('summary', summaryPath);
    }
    try { writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`); reportWritten = true; }
    catch (error) {
      recordOutputFailure('report', error, attempt);
      if (attempt === 2) discard('report', reportPath);
    }
    if (summaryWritten && reportWritten) break;
  }
  return finalizeBaselineReport(report);
}

function runnerPaths() {
  return { work: path.join(process.env.RUNNER_TEMP, `${prefix}-${process.env.GITHUB_RUN_ID}`),
    reports: path.join(project, `${prefix}-reports`), evidence: path.join(project, `${prefix}-evidence`),
    binaries: path.join(project, `${prefix}-binaries`) };
}

function command(paths, commands, name, executable, args, options = {}) {
  const log = path.join(paths.evidence, `${name}.txt`);
  const run = spawnSync(executable, args, { encoding: 'utf8', timeout: 240000, maxBuffer: 32 * 1024 * 1024, ...options });
  const text = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? `\n${run.error.message}` : ''}`;
  fs.writeFileSync(log, text);
  commands.push({ name, executable, args, cwd: options.cwd ?? project, status: run.status, signal: run.signal,
    error: run.error?.message, log: path.posix.join(paths.evidencePrefix ?? '', path.basename(log)), logSha256: hash(Buffer.from(text)) });
  if (run.status !== 0 || run.signal || run.error) throw new Error(`${name} failed; see ${path.basename(log)}`);
  return text;
}

export async function snapshotFiles(entries) {
  const records = [];
  for (const entry of entries) {
    try {
      const stat = fs.lstatSync(entry.path);
      if (!stat.isFile() || fs.realpathSync(entry.path) !== entry.path) throw new Error('Input must be a canonical regular file');
      records.push({ ...entry, bytes: stat.size, sha256: await fileHash(entry.path), error: null });
    } catch (error) { records.push({ ...entry, sha256: null, bytes: null, error: error.message }); }
  }
  return records;
}

export function verifyModuleHashes(records) {
  const pins = SOURCE_PINS.localModulePins;
  const files = Object.entries(pins.files).map(([member, expectedSha256]) => {
    const matches = records.filter(record => record.member === member);
    if (matches.length !== 1 || matches[0].error || matches[0].sha256 !== expectedSha256) {
      throw new Error(`Q0 imported module differs from reviewed run ${pins.run}: ${member}; explicit hash review required`);
    }
    return { member, sha256: expectedSha256 };
  });
  return { verified: true, revision: pins.revision, run: pins.run, files };
}

export function compareIntegrity(before, after) {
  const valid = Array.isArray(before) && before.length > 0 && Array.isArray(after) && after.length === before.length;
  const mismatches = valid ? before.flatMap((first, index) => {
    const last = after[index];
    return first.path !== last?.path || first.error || last.error || first.sha256 !== last.sha256 || first.bytes !== last.bytes
      || first.expectedSha256 && first.expectedSha256 !== first.sha256 || first.expectedBytes !== undefined && first.expectedBytes !== first.bytes
      ? [{ path: first.path, before: first, after: last }] : [];
  }) : [{ error: 'Incomplete before/after input integrity records' }];
  return { passed: valid && mismatches.length === 0, files: before?.length ?? 0, mismatches,
    beforeManifestSha256: hash(Buffer.from(JSON.stringify(before))), afterManifestSha256: hash(Buffer.from(JSON.stringify(after))) };
}

// Collect paths before validation, so corrupt or failed prerequisites still get
// before/after evidence. Never follow a manifest path outside its existing cache.
function inputEntries() {
  const entries = [{ path: path.join(project, 'roms.json') }];
  for (const root of [runtimeRoot, vintfRoot]) {
    const filename = path.join(root, 'manifest.json');
    entries.push({ path: filename });
    if (!fs.existsSync(filename)) continue;
    const manifest = JSON.parse(fs.readFileSync(filename, 'utf8'));
    if (!Array.isArray(manifest.files) || manifest.files.length > 4096) throw new Error('Invalid cached input manifest');
    for (const item of manifest.files) {
      if (typeof item.path !== 'string' || !/^[A-Za-z0-9_+@./-]+$/.test(item.path) || path.isAbsolute(item.path)
          || item.path.split('/').some(part => !part || part === '.' || part === '..')
          || !/^[0-9a-f]{64}$/.test(item.sha256) || !Number.isSafeInteger(item.bytes) || item.bytes <= 0) {
        throw new Error('Unsafe or incomplete cached input descriptor');
      }
      entries.push({ path: path.join(root, item.path), expectedSha256: item.sha256, expectedBytes: item.bytes });
    }
  }
  if (new Set(entries.map(item => item.path)).size !== entries.length) throw new Error('Duplicate cached input path');
  return entries;
}

async function checkoutSources(paths, commands, report, tracked) {
  for (const pin of SOURCE_PINS.sources) {
    const directory = path.join(paths.work, 'sources', pin.id);
    fs.mkdirSync(directory, { recursive: true });
    const git = (name, args) => command(paths, commands, `${pin.id}-${name}`, 'git', ['-C', directory, ...args]).trim();
    const provenance = { ...pin, directory, sourcePatched: false, verified: false };
    report.sources.push(provenance);
    git('init', ['init', '--quiet']);
    git('remote', ['remote', 'add', 'origin', `https://android.googlesource.com/${pin.repository}`]);
    git('fetch', ['fetch', '--quiet', '--depth=1', 'origin', pin.revision]);
    git('checkout', ['checkout', '--quiet', '--detach', 'FETCH_HEAD']);
    if (git('revision', ['rev-parse', 'HEAD']) !== pin.revision || git('tree', ['rev-parse', 'HEAD^{tree}']) !== pin.tree
        || git('clean', ['status', '--porcelain', '--untracked-files=all'])) throw new Error(`Pinned source checkout differs: ${pin.id}`);
    for (const [member, expectedSha256] of Object.entries(pin.files)) {
      const record = { path: path.join(directory, member), expectedSha256 };
      tracked.push(record);
      if (await fileHash(record.path) !== expectedSha256) throw new Error(`Pinned Q0 source checksum differs: ${pin.id}/${member}`);
    }
    provenance.verified = true;
  }
  const root = path.join(paths.work, 'sources/vintf-q');
  report.blueprint = verifyBlueprint(fs.readFileSync(path.join(root, 'Android.bp'), 'utf8'));
  const frozen = path.join(paths.work, 'original-q-client-headers');
  for (const member of Object.keys(SOURCE_PINS.sources[0].files).filter(name => name.endsWith('.h'))) {
    const target = path.join(frozen, member);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(path.join(root, member), target, fs.constants.COPYFILE_EXCL);
    tracked.push({ path: target, expectedSha256: SOURCE_PINS.sources[0].files[member] });
  }
  report.frozenClientHeaders = { directory: frozen, files: Object.keys(SOURCE_PINS.sources[0].files).filter(name => name.endsWith('.h')).length,
    sourceRevision: SOURCE_PINS.sources[0].revision, unchanged: true, candidateHeaderDirectoryUsed: false, lto: false };
}

function compilerInfo() {
  const sdk = process.env.ANDROID_HOME ?? process.env.ANDROID_SDK_ROOT ?? '/usr/local/lib/android/sdk';
  if (!path.isAbsolute(sdk)) throw new Error('Android SDK path must be absolute');
  const ndk = path.join(sdk, 'ndk', NDK_REVISION), bin = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin');
  const properties = fs.readFileSync(path.join(ndk, 'source.properties'), 'utf8');
  const versions = [...properties.matchAll(/^\s*Pkg\.Revision\s*=\s*([^\r\n]+)$/gm)];
  if (versions.length !== 1 || versions[0][1].trim() !== NDK_REVISION) throw new Error('Q0 requires the exact established NDK revision');
  return { ndk, compiler: path.join(bin, 'clang++'), properties,
    sysroot: path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot') };
}

export function compileFlags(paths, target, { client = false, referenceProfile = false } = {}) {
  if (client && referenceProfile) throw new Error('Independent Q-header clients must retain the original baseline compile flags');
  const source = id => path.join(paths.work, 'sources', id);
  const vintf = client ? path.join(paths.work, 'original-q-client-headers') : source('vintf-q');
  const includes = [path.join(source('libcxx-q'), 'include'), path.join(vintf, 'include'), path.join(vintf, 'include/vintf'), vintf,
    path.join(source('core-q'), 'base/include'), path.join(source('core-q'), 'libutils/include'),
    path.join(source('hidl-q'), 'utils/include'), source('tinyxml2-q'), path.join(source('selinux-q'), 'libselinux/include')];
  return ['-target', target, referenceProfile ? REFERENCE_PROFILE.standard : '-std=c++17', '-nostdinc++', '-nostdlib++', '-unwindlib=none', '-fno-exceptions', '-fno-rtti',
    '-fno-lto', '-DLIBVINTF_TARGET', `-D${LOCALE_FALLBACK_GUARD}=1`, '-O2', '-g',
    ...(referenceProfile ? REFERENCE_PROFILE.compileFlags : []), ...includes.map(dir => `-I${dir}`)];
}

function linkFlags(directory) {
  return [`-L${path.join(vintfRoot, directory)}`, `-L${path.join(runtimeRoot, 'donor', directory)}`, '-Wl,--no-as-needed',
    ...[...Q_DEPENDENCIES, 'libc++.so', 'libc.so', 'libm.so', 'libdl.so'].map(name => `-l:${name}`),
    '-Wl,--no-undefined', '-Wl,-z,defs', '-Wl,-z,now'];
}

function inspectElf(paths, commands, filename, name) {
  if (!elfParser) throw new Error('Reviewed Q0 ELF parser module has not been verified and loaded');
  const bytes = fs.readFileSync(filename), parsed = elfParser.parseElf(bytes);
  const output = command(paths, commands, `${name}-readelf`, 'readelf', ['--wide', '--dynamic', '--dyn-syms', '--version-info', filename]);
  elfParser.crossCheckReadelf(parsed, output);
  return { ...parsed, path: filename, name: path.basename(filename), sha256: hash(bytes), binaryReadelfCrossCheck: true };
}

function donorProviders(paths, commands, pin, manifests) {
  const providers = new Map();
  for (const [root, manifest, directory] of [[vintfRoot, manifests.vintf, pin.directory], [runtimeRoot, manifests.runtime, `donor/${pin.directory}`]]) {
    for (const file of manifest.files.filter(item => path.posix.dirname(item.path) === directory)) {
      const name = path.posix.basename(file.path);
      const elf = inspectElf(paths, commands, path.join(root, file.path), `${pin.directory}-donor-${name}`);
      if (elf.abi !== pin.abi || elf.soname !== name || elf.sha256 !== file.sha256) throw new Error('Donor dependency ABI/SONAME/checksum differs');
      if (providers.has(name) && providers.get(name).sha256 !== elf.sha256) throw new Error('Donor caches disagree on provider bytes');
      providers.set(name, { ...elf, name });
    }
  }
  const linker = inspectElf(paths, commands, path.join(runtimeRoot, 'donor/bin', pin.linker), `${pin.directory}-donor-linker`);
  if (linker.abi !== pin.abi) throw new Error('Donor linker ABI differs');
  providers.set('ld-android.so', { ...linker, name: 'ld-android.so' });
  const donor = providers.get('libvintf.so');
  if (!donor || donor.sha256 !== pin.donorSha256 || !donor.exports.some(s => s.name === STATIC_Q_API && s.type === 'FUNC')) {
    throw new Error('Pinned donor libvintf/static Q package API differs');
  }
  return [...providers.values()];
}

export function fullLibraryLinkArgs(paths, pin, objects) {
  const filename = path.join(paths.binaries, pin.directory, 'libvintf.so');
  const map = path.join(paths.evidence, `${pin.directory}-q-full-link.map`);
  return [...compileFlags(paths, pin.target, { referenceProfile: paths.referenceProfile === true }), '-shared', ...objects,
    '-Wl,-soname,libvintf.so', ...linkFlags(pin.directory),
    ...(paths.referenceProfile ? REFERENCE_PROFILE.linkFlags : []), `-Wl,-Map,${map}`, '-Wl,--cref', '-o', filename];
}

function buildFull(paths, commands, compiler, pin) {
  const directory = path.join(paths.work, pin.directory, paths.referenceProfile ? 'reference-profile-full' : 'full');
  fs.mkdirSync(directory, { recursive: true });
  const result = { built: false, sourceFiles: [...Q_SOURCES], sourcesPatched: [], compileResults: [],
    profile: paths.referenceProfile ? REFERENCE_PROFILE.id : 'original-q0' };
  for (const member of Q_SOURCES) {
    const object = path.join(directory, `${member}.o`);
    const layouts = ['HalManifest.cpp', 'CompatibilityMatrix.cpp', 'parse_xml.cpp', 'RuntimeInfo.cpp', 'RuntimeInfo-target.cpp', 'VintfObject.cpp'].includes(member)
      ? ['-Xclang', '-fdump-record-layouts', '-Xclang', '-fdump-vtable-layouts'] : [];
    const args = [...compileFlags(paths, pin.target, { referenceProfile: paths.referenceProfile === true }), ...layouts, '-fPIC', '-MMD', '-MF', `${object}.d`, '-c',
      path.join(paths.work, 'sources/vintf-q', member), '-o', object];
    try {
      if (member === 'VintfObject.cpp') command(paths, commands, `${pin.directory}-q-compile-driver`, compiler, [...args, '-###']);
      command(paths, commands, `${pin.directory}-q-${member}`, compiler, args);
      command(paths, commands, `${pin.directory}-q-${member}-object-symbols`, 'readelf', ['--wide', '--symbols', object]);
      result.compileResults.push({ source: member, passed: true, object, sha256: hash(fs.readFileSync(object)),
        symbolEvidence: `${pin.directory}-q-${member}-object-symbols.txt` });
    } catch (error) { result.compileResults.push({ source: member, passed: false, error: error.message }); }
  }
  if (result.compileResults.some(item => !item.passed)) return result;
  const filename = path.join(paths.binaries, pin.directory, 'libvintf.so');
  try {
    const args = fullLibraryLinkArgs(paths, pin, result.compileResults.map(item => item.object));
    // Record the actual driver's implicit CRT/builtins/visibility link options
    // for the next hosted review. This diagnostic does not change link flags.
    command(paths, commands, `${pin.directory}-q-full-link-driver`, compiler, [...args, '-###']);
    command(paths, commands, `${pin.directory}-q-full-link`, compiler, args);
    const map = path.join(paths.evidence, `${pin.directory}-q-full-link.map`);
    if (!fs.statSync(map).size) throw new Error('Complete Q link map and cross references were not recorded');
    Object.assign(result, { built: true, filename, sha256: hash(fs.readFileSync(filename)),
      linkMap: { evidence: path.basename(map), sha256: hash(fs.readFileSync(map)), bytes: fs.statSync(map).size } });
  } catch (error) { result.error = error.message; }
  return result;
}

export const PUBLIC_CONTROLS = ['all-four-compatible', 'duplicate-device-manifest', 'duplicate-framework-manifest',
  'duplicate-device-matrix', 'duplicate-framework-matrix', 'malformed-first', 'malformed-later', 'wrong-schema', 'wrong-type',
  'null-error', 'prefilled-error', 'incompatible-device-hal', 'incompatible-framework-hal'];

function compileClient(paths, commands, compiler, pin, publicOnly) {
  const filename = path.join(paths.work, pin.directory,
    `${paths.referenceProfile ? 'reference-profile-' : ''}${publicOnly ? 'original-q-public-client.o' : 'original-q-injected-client.o'}`);
  const args = [...compileFlags(paths, pin.target, { client: true }), '-Xclang', '-fdump-record-layouts', '-Xclang', '-fdump-vtable-layouts',
    ...(publicOnly ? ['-DVINTF_Q_PUBLIC_ONLY=1'] : []), '-MMD', '-MF', `${filename}.d`, '-c',
    path.join(project, `compat/${prefix}/q-header-client.cpp`), '-o', filename];
  const logName = `${pin.directory}-${publicOnly ? 'public' : 'injected'}-q-header-compile`;
  command(paths, commands, logName, compiler, args);
  return { filename, sha256: hash(fs.readFileSync(filename)), compileLog: `${logName}.txt`, sourceHeaders: 'original-aosp-q', lto: false };
}

function linkClient(paths, commands, compiler, pin, object, name, candidate) {
  const filename = path.join(paths.binaries, pin.directory, name);
  const args = [...compileFlags(paths, pin.target, { client: true }), object.filename,
    ...(candidate ? [`-L${path.join(paths.binaries, pin.directory)}`] : []), '-Wl,--no-as-needed', '-l:libvintf.so',
    ...linkFlags(pin.directory), '-o', filename];
  command(paths, commands, `${pin.directory}-${name}-link`, compiler, args);
  const elf = inspectElf(paths, commands, filename, `${pin.directory}-${name}`);
  if (elf.abi !== pin.abi || !elf.imports.some(s => s.name === STATIC_Q_API && s.type === 'FUNC')
      || !elf.needed.includes('libvintf.so')) throw new Error('Independent Q-header client lacks the original static package API import');
  return elf;
}

function executeControl(paths, commands, pin, linker, executable, libraryPath, name) {
  const args = ['-E', `LD_LIBRARY_PATH=${libraryPath}`, '-E', 'LD_BIND_NOW=1', linker, executable];
  const run = spawnSync(pin.qemu, args, { encoding: 'utf8', timeout: 30000, maxBuffer: 2 * 1024 * 1024 });
  const log = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? `\n${run.error.message}` : ''}`;
  fs.writeFileSync(path.join(paths.evidence, `${pin.directory}-${name}.txt`), log);
  commands.push({ name: `${pin.directory}-${name}`, executable: pin.qemu, args, status: run.status, signal: run.signal,
    error: run.error?.message, log: path.posix.join(paths.evidencePrefix ?? '', `${pin.directory}-${name}.txt`), logSha256: hash(Buffer.from(log)) });
  return run;
}

function publicDiagnostics(observation) {
  return observation?.controls?.map(({ name, status, error }) => ({ name, status, error }));
}

async function controlsForAbi(paths, commands, compiler, pin, result, providers, rebuilt) {
  const donorProvidersOnly = providers.filter(item => item.name !== 'libvintf.so');
  const candidateProviders = [rebuilt, ...donorProvidersOnly];
  const linker = await executableLinkerCopy(path.join(runtimeRoot, 'donor/bin', pin.linker));
  const donorPath = `${path.join(vintfRoot, pin.directory)}:${path.join(runtimeRoot, 'donor', pin.directory)}`;
  const candidatePath = `${path.join(paths.binaries, pin.directory)}:${donorPath}`;
  const recordClosure = (name, root, dependencies) => {
    const audit = auditClosure(root, dependencies);
    fs.writeFileSync(path.join(paths.evidence, `${pin.directory}-${name}.json.gz`), gzipSync(JSON.stringify(audit), { level: 9 }));
    result[name] = { passed: audit.passed, libraries: audit.libraries.length,
      missingDependencies: audit.missingDependencies.length, strongSymbolGaps: audit.strongSymbolGaps.length,
      unresolvedWeakImports: audit.unresolvedWeakImports.length, evidence: `${pin.directory}-${name}.json.gz` };
    return audit.passed;
  };
  const failures = [];
  const attempt = (name, operation) => {
    try { operation(); } catch (error) { failures.push({ phase: name, error: error.message }); }
  };
  attempt('locale-control', () => {
    const filename = path.join(paths.binaries, pin.directory, 'q-locale-control');
    command(paths, commands, `${pin.directory}-locale-link`, compiler, [...compileFlags(paths, pin.target, { client: true }),
      path.join(project, `compat/${prefix}/locale-control.cpp`), ...linkFlags(pin.directory), '-o', filename]);
    const locale = inspectElf(paths, commands, filename, `${pin.directory}-locale`);
    if (!recordClosure('localeDependencies', locale, donorProvidersOnly)) throw new Error('Locale control dependency gaps');
    const run = executeControl(paths, commands, pin, linker, filename, donorPath, 'locale-control');
    const log = `${run.stdout ?? ''}${run.stderr ?? ''}`;
    result.localeControlPassed = run.status === 0 && !run.signal && !run.error
      && [...log.matchAll(/^VINTF_Q_PLATFORM_LOCALE=ok$/gm)].length === 1;
    if (locale.abi !== pin.abi || [...locale.imports, ...locale.exports].some(s => s.name.includes('__ndk1'))
        || !locale.imports.some(s => s.name.includes('St3__1'))) throw new Error('Locale control platform libc++ ABI differs');
  });
  // Public-only object is compiled once and independently linked against donor
  // and rebuild. Never inject AOSP private objects into the unknown MIUI layout.
  attempt('public-static-api-controls', () => {
    result.publicClientObject = compileClient(paths, commands, compiler, pin, true);
    const qClient = linkClient(paths, commands, compiler, pin, result.publicClientObject, 'q-public-client', true);
    const donorClient = linkClient(paths, commands, compiler, pin, result.publicClientObject, 'donor-public-client', false);
    const qClosure = recordClosure('publicClientDependencies', qClient, candidateProviders);
    const donorClosure = recordClosure('donorClientDependencies', donorClient, providers);
    if (!qClosure || !donorClosure) throw new Error('Public static API client dependency gaps');
    for (const [field, elf, libraryPath] of [['publicClient', qClient, candidatePath], ['donorClient', donorClient, donorPath]]) {
      const { log, ...value } = parseClientRun(executeControl(paths, commands, pin, linker, elf.path, libraryPath, field), PUBLIC_CONTROLS);
      result[field] = { ...value, sha256: elf.sha256, log: `${pin.directory}-${field}.txt` };
    }
    result.publicDonorDiagnosticsMatch = result.publicClient.passed && result.donorClient.passed
      && JSON.stringify(publicDiagnostics(result.publicClient.observation)) === JSON.stringify(publicDiagnostics(result.donorClient.observation));
  });
  attempt('injected-q-header-controls', () => {
    result.qHeaderClientObject = compileClient(paths, commands, compiler, pin, false);
    const client = linkClient(paths, commands, compiler, pin, result.qHeaderClientObject, 'q-injected-client', true);
    if (!recordClosure('clientDependencies', client, candidateProviders)) throw new Error('Injected Q-header client dependency gaps');
    result.platformCxxAbi = [rebuilt, client].every(elf => elf.abi === pin.abi
      && ![...elf.imports, ...elf.exports].some(s => s.name.includes('__ndk1')))
      && client.imports.some(s => s.name.includes('St3__1'));
    const { log, ...value } = parseClientRun(executeControl(paths, commands, pin, linker, client.path, candidatePath, 'q-header-client'));
    result.qHeaderClient = { ...value, sha256: client.sha256, log: `${pin.directory}-q-header-client.txt` };
    const layoutLog = fs.readFileSync(path.join(paths.evidence, result.qHeaderClientObject.compileLog), 'utf8');
    const libraryVtables = ['HalManifest.cpp', 'CompatibilityMatrix.cpp', 'parse_xml.cpp', 'RuntimeInfo.cpp', 'RuntimeInfo-target.cpp', 'VintfObject.cpp']
      .map(member => fs.readFileSync(path.join(paths.evidence, `${pin.directory}-q-${member}.txt`), 'utf8')).join('\n');
    result.layoutEvidenceRecorded = ['HalManifest', 'CompatibilityMatrix', 'MatrixInstance', 'ManifestInstance', 'RuntimeInfo', 'KernelInfo', 'MatrixKernel', 'VintfObject']
      .every(name => layoutLog.includes(`android::vintf::${name}`))
      && libraryVtables.includes("Vtable for 'android::vintf::HalManifest'")
      && libraryVtables.includes("Vtable for 'android::vintf::CompatibilityMatrix'")
      && libraryVtables.includes("Vtable for 'android::vintf::RuntimeInfo'")
      && libraryVtables.includes("Vtable for 'android::vintf::VintfObject'");
    result.layoutEvidenceScope = 'AOSP Q compiler record offsets and emitted vtable slots; independent Q client behavior. MIUI layout/inline accesses remain unvalidated.';
    const dependencyText = fs.readFileSync(`${result.qHeaderClientObject.filename}.d`, 'utf8').replace(/\\\n/g, ' ');
    const forbidden = path.join(paths.work, 'sources/vintf-q');
    result.clientHeadersVerified = !dependencyText.includes(forbidden)
      && dependencyText.includes(path.join(paths.work, 'original-q-client-headers/include/vintf/VintfObject.h'));
  });
  result.controlErrors = failures;
}

async function runReferenceProfile(paths, commands, compiler, pin, providers, donor, baselineComparison) {
  const referencePaths = { ...paths, referenceProfile: true,
    evidence: path.join(paths.evidence, 'reference-profile'), evidencePrefix: 'reference-profile',
    binaries: path.join(paths.binaries, 'reference-profile') };
  fs.mkdirSync(referencePaths.evidence, { recursive: true });
  fs.mkdirSync(path.join(referencePaths.binaries, pin.directory), { recursive: true });
  const result = { abi: pin.abi, evidenceDirectory: 'reference-profile', controlErrors: [], ...CLOSED_GATES };
  try {
    result.fullBuild = buildFull(referencePaths, commands, compiler, pin);
    if (!result.fullBuild.built) throw new Error('Complete Q reference-profile compile/link failed');
    const rebuilt = inspectElf(referencePaths, commands, result.fullBuild.filename, `${pin.directory}-q-full`);
    if (rebuilt.abi !== pin.abi) throw new Error('Reference Q target ABI differs');
    const comparison = compareExports(donor, rebuilt), { rows, additional, ...smallComparison } = comparison;
    const evidence = `${pin.directory}-complete-export-comparison.json.gz`;
    fs.writeFileSync(path.join(referencePaths.evidence, evidence), gzipSync(JSON.stringify({ donor, rebuilt, comparison }), { level: 9 }));
    result.exportComparison = { ...smallComparison, evidence,
      differences: exportDifferenceDetails(comparison),
      mismatches: rows.filter(row => !row.passed).map(row => ({ name: row.original.name, version: row.original.version, reason: row.reason })) };
    result.exportEffects = referenceExportEffects(baselineComparison, comparison);
    const dependencies = auditClosure(rebuilt, providers.filter(item => item.name !== 'libvintf.so'));
    const dependencyEvidence = `${pin.directory}-library-dependencies.json.gz`;
    fs.writeFileSync(path.join(referencePaths.evidence, dependencyEvidence), gzipSync(JSON.stringify(dependencies), { level: 9 }));
    result.libraryDependencies = { passed: dependencies.passed, libraries: dependencies.libraries.length,
      strongSymbolGaps: dependencies.strongSymbolGaps.length, unresolvedWeakImports: dependencies.unresolvedWeakImports.length,
      evidence: dependencyEvidence };
    const donorDependencies = auditClosure(donor, providers.filter(item => item !== donor));
    result.donorDependencies = { passed: donorDependencies.passed };
    if (donorDependencies.passed && dependencies.passed) {
      await controlsForAbi(referencePaths, commands, compiler, pin, result, providers, rebuilt);
    } else result.controlErrors.push({ phase: 'dependency-gate', error: 'Reference profile dependency gaps; clients not executed' });
  } catch (error) { result.error = failureMessage(error); }
  return result;
}

export async function finishBaseline(report, { paths, commands, before, tracked, sourceStates }, {
  snapshotInputs = snapshotFiles, verifySource = pin => {
    const dirty = command(paths, commands, `${pin.id}-final-source-clean`, 'git', ['-C', pin.directory, 'status', '--porcelain', '--untracked-files=all']).trim();
    const revision = command(paths, commands, `${pin.id}-final-source-revision`, 'git', ['-C', pin.directory, 'rev-parse', 'HEAD']).trim();
    const tree = command(paths, commands, `${pin.id}-final-source-tree`, 'git', ['-C', pin.directory, 'rev-parse', 'HEAD^{tree}']).trim();
    if (dirty || revision !== pin.revision || tree !== pin.tree || pin.verified !== true) throw new Error('Pinned source state changed or checkout was incomplete');
  }, writeFileSync = fs.writeFileSync, removeFileSync, diagnostic,
} = {}) {
  let after = [];
  report.inputIntegrity = { passed: false, files: before.length, mismatches: [{ error: 'Final input integrity check incomplete' }] };
  try {
    after = await snapshotInputs(tracked);
    report.inputIntegrity = compareIntegrity(before, after);
  } catch (error) { recordFailure(report, 'final input integrity', error); }
  const sourceErrors = [];
  for (const pin of sourceStates) {
    try { await verifySource(pin); }
    catch (error) {
      sourceErrors.push({ source: pin.id, error: failureMessage(error) });
      recordFailure(report, `final source verification ${pin.id}`, error);
    }
  }
  report.sourceIntegrity = { passed: report.sources.length === SOURCE_PINS.sources.length
    && report.sources.every(pin => pin.verified) && sourceErrors.length === 0, errors: sourceErrors };
  if (!report.sourceIntegrity.passed) report.inputIntegrity.passed = false;
  // Keep each final check/output independent: a cleanup/check or evidence error
  // must not skip the other checks or the best-effort blocked report pair.
  for (const [phase, filename, bytes] of [
    ['integrity evidence', path.join(paths.evidence, 'complete-input-integrity.json.gz'),
      () => gzipSync(JSON.stringify({ before, after, sourceIntegrity: report.sourceIntegrity }), { level: 9 })],
    ['command evidence', path.join(paths.evidence, 'commands.json'), () => `${JSON.stringify(commands, null, 2)}\n`],
    ['integrity report', path.join(paths.reports, 'input-integrity.json'), () => `${JSON.stringify(report.inputIntegrity, null, 2)}\n`],
  ]) {
    try { writeFileSync(filename, bytes()); }
    catch (error) { recordFailure(report, phase, error); }
  }
  report.unresolvedObligations = ['Baseline results require parent review before any AIDL semantic source patch.',
    'AOSP Q is not assumed to reproduce Xiaomi MIUI export, object-layout, inline-access or vtable ABI.',
    'Expanded consumer coverage, real namespace/provider binding, kernel FCM5 and the public extended-state contract remain unresolved.',
    'No full ROM VINTF, framework/HAL, packaging, installation, device execution or boot is validated.'];
  return writeFinalBaselineOutputs(report, { reportPath: path.join(paths.reports, `${prefix}.json`),
    summaryPath: path.join(paths.reports, 'summary.md'), writeFileSync, removeFileSync, diagnostic });
}

export async function run({ setupFailure = false, referenceProfile = false } = {}) {
  assertHostedWorkspace();
  const paths = runnerPaths();
  // Existing outputs are never overwritten or reused as evidence for this run.
  for (const directory of Object.values(paths)) fs.mkdirSync(directory, { recursive: false });
  const commands = [], tracked = [], before = [], sourceStates = [];
  const report = { schema: 1, scope: 'Q0 unchanged AOSP Q full target library baseline only', status: 'blocked-q0-prerequisite',
    run: process.env.GITHUB_RUN_ID, revision: process.env.GITHUB_SHA, sources: [], semanticAdaptations: [], results: [],
    fullRHistoricalControl: { run: '48050021883', missingDonorExportNames: { 'ELF32-machine40': 57, 'ELF64-machine183': 44 },
      originalLibandroidRuntimeStaticApiRequired: true, countsRecomputedByThisDiagnostic: false },
    consumerCoverage: { latestParentReportedRun: '48439966900', revision: '413ab4eaf329f9139013449fe365f61721c94de3',
      status: 'bounded-static-audit-required-q-imports-missing', parsedArmElfFiles: 5983,
      countsRecomputedByThisDiagnostic: false, consumerCoverageComplete: false },
    referenceProfile: { requested: referenceProfile, id: REFERENCE_PROFILE.id, sourcesVerified: false,
      sourceRevision: REFERENCE_PROFILE.revision, referenceClang: REFERENCE_PROFILE.referenceClang,
      compileFlags: [REFERENCE_PROFILE.standard, ...REFERENCE_PROFILE.compileFlags], linkFlags: REFERENCE_PROFILE.linkFlags,
      sourceAdaptations: [], replacesOriginalBaseline: false, ...CLOSED_GATES },
    baselinePassed: false, ...CLOSED_GATES };
  const trackBefore = async entries => {
    tracked.push(...entries);
    before.push(...await snapshotFiles(entries));
  };
  try {
    await trackBefore(['scripts/vintf-q-platform-build.mjs', 'tests/vintf-q-platform-build.test.mjs', 'tests/vintf-q-platform-reference-profile.test.mjs',
      `.github/workflows/${prefix}.yml`, `compat/${prefix}/source-pins.json`, `compat/${prefix}/q-header-client.cpp`,
      `compat/${prefix}/locale-control.cpp`, `compat/${prefix}/reference-profile.mjs`, `docs/${prefix}.md`]
      .map(member => ({ path: path.join(project, member) })));
    const moduleEntries = Object.entries(SOURCE_PINS.localModulePins.files)
      .map(([member, expectedSha256]) => ({ member, path: path.join(project, member), expectedSha256 }));
    await trackBefore(moduleEntries);
    report.importedModules = verifyModuleHashes(before.filter(record => record.member));
    // Keep actual Q0 inputs fixed while the separately owned consumer audit is
    // being corrected. No native parser access precedes explicit hash review.
    elfParser = await import('./vintf-consumer-closure.mjs');
    // Record manifest bytes even if JSON/path validation fails during discovery.
    await trackBefore([runtimeRoot, vintfRoot].map(root => ({ path: path.join(root, 'manifest.json') })));
    const known = new Set(tracked.map(item => item.path));
    await trackBefore(inputEntries().filter(item => !known.has(item.path)));
    if (setupFailure) throw new Error('Workflow setup or required cache restore failed before Q0 build');
    if (referenceProfile) {
      const sources = [];
      for (const pin of REFERENCE_PROFILE.sources) {
        const { content, ...record } = await fetchReferenceSource(pin);
        const filename = path.join(paths.evidence, 'q-soong-sources', pin.member);
        fs.mkdirSync(path.dirname(filename), { recursive: true });
        fs.writeFileSync(filename, content, { flag: 'wx' });
        await trackBefore([{ path: filename, expectedSha256: pin.sha256, expectedBytes: pin.bytes }]);
        sources.push({ ...record, evidence: path.relative(paths.evidence, filename) });
      }
      report.referenceProfile.sources = sources;
      report.referenceProfile.sourcesVerified = sources.length === REFERENCE_PROFILE.sources.length;
    }
    const runtime = await verifiedRuntimeInputs(), vintf = await verifiedVintfInputs();
    report.cacheInputs = { runtimeManifestVerified: true, vintfManifestVerified: true, source: runtime.source,
      runtimeFiles: runtime.files.length, vintfFiles: vintf.files.length, noRomArchiveOrImageOpened: true };
    report.source = { donor: runtime.source.donor.version, base: runtime.source.base.version };
    const sourceEntries = [];
    try {
      await checkoutSources(paths, commands, report, sourceEntries);
    } finally {
      // checkoutSources tracks every attempted pinned member before checking it.
      await trackBefore(sourceEntries);
      for (const pin of report.sources) if (fs.existsSync(path.join(pin.directory, '.git'))) sourceStates.push(pin);
    }
    const toolchain = compilerInfo();
    await trackBefore([toolchain.compiler, path.join(toolchain.ndk, 'source.properties'), ...['ctype.h', 'wctype.h', 'locale.h',
      'xlocale.h', 'string.h', 'wchar.h', 'time.h', 'android/ndk-version.h'].map(member => path.join(toolchain.sysroot, 'usr/include', member))]
      .map(filename => ({ path: fs.realpathSync(filename) })));
    report.toolchain = { ndkRevision: NDK_REVISION, properties: toolchain.properties, api: 29,
      compilerSha256: await fileHash(toolchain.compiler), compilerVersion: command(paths, commands, 'clang-version', toolchain.compiler, ['--version']),
      cxxAbi: 'std::__1', cxxRuntime: 'actual donor libc++.so', localeFallbackGuard: LOCALE_FALLBACK_GUARD,
      localeProviders: 'API29 sysroot declarations/inlines and actual Q donor libc.so', sourceOrLocaleStubsAdded: false, lto: false };
    for (const pin of ABI_PINS) {
      const result = { abi: pin.abi, historicalFullRMissingExportNames: pin.historicalFullRMissingExportNames,
        fullBuild: { built: false, sourceFiles: [...Q_SOURCES] }, controlErrors: [] };
      report.results.push(result);
      fs.mkdirSync(path.join(paths.binaries, pin.directory));
      try {
        const providers = donorProviders(paths, commands, pin, { runtime, vintf });
        const donor = providers.find(item => item.name === 'libvintf.so');
        result.donorSha256 = donor.sha256;
        const donorDependencies = auditClosure(donor, providers.filter(item => item !== donor));
        fs.writeFileSync(path.join(paths.evidence, `${pin.directory}-donor-dependencies.json.gz`), gzipSync(JSON.stringify(donorDependencies), { level: 9 }));
        result.donorDependencies = { passed: donorDependencies.passed, libraries: donorDependencies.libraries.length,
          strongSymbolGaps: donorDependencies.strongSymbolGaps.length, unresolvedWeakImports: donorDependencies.unresolvedWeakImports.length,
          evidence: `${pin.directory}-donor-dependencies.json.gz` };
        // A failed donor control cannot turn a partial compile into a full build.
        result.fullBuild = buildFull(paths, commands, toolchain.compiler, pin);
        if (!result.fullBuild.built) throw new Error('Complete unchanged Q library compile/link failed');
        const rebuilt = inspectElf(paths, commands, result.fullBuild.filename, `${pin.directory}-q-full`);
        if (rebuilt.abi !== pin.abi) throw new Error('Rebuilt Q target ABI differs');
        const comparison = compareExports(donor, rebuilt);
        const { rows, additional, ...smallComparison } = comparison;
        fs.writeFileSync(path.join(paths.evidence, `${pin.directory}-complete-export-comparison.json.gz`), gzipSync(JSON.stringify({ donor, rebuilt, comparison }), { level: 9 }));
        result.exportComparison = { ...smallComparison, evidence: `${pin.directory}-complete-export-comparison.json.gz`,
          differences: exportDifferenceDetails(comparison),
          mismatches: rows.filter(row => !row.passed).map(row => ({ name: row.original.name, version: row.original.version, reason: row.reason })) };
        const dependencies = auditClosure(rebuilt, providers.filter(item => item.name !== 'libvintf.so'));
        fs.writeFileSync(path.join(paths.evidence, `${pin.directory}-library-dependencies.json.gz`), gzipSync(JSON.stringify(dependencies), { level: 9 }));
        result.libraryDependencies = { passed: dependencies.passed, libraries: dependencies.libraries.length,
          strongSymbolGaps: dependencies.strongSymbolGaps.length, unresolvedWeakImports: dependencies.unresolvedWeakImports.length,
          evidence: `${pin.directory}-library-dependencies.json.gz` };
        if (donorDependencies.passed && dependencies.passed) {
          // Export mismatches remain blocking while independent controls still run.
          await controlsForAbi(paths, commands, toolchain.compiler, pin, result, providers, rebuilt);
        } else result.controlErrors.push({ phase: 'dependency-gate', error: 'Actual donor/rebuild dependency closure failed; clients not executed' });
        if (referenceProfile) {
          result.referenceProfile = await runReferenceProfile(paths, commands, toolchain.compiler, pin, providers, donor, comparison);
          if (result.referenceProfile.error || result.referenceProfile.controlErrors.length) {
            recordFailure(report, `${pin.directory} reference profile`, result.referenceProfile.error ?? 'Reference native control setup failed');
          }
        }
      } catch (error) { result.error = error.message; }
      writeJson(path.join(paths.reports, `${pin.directory}-progress.json`), result);
    }
  } catch (error) { recordFailure(report, 'orchestration', error); }
  finally {
    await finishBaseline(report, { paths, commands, before, tracked, sourceStates });
  }
  process.exitCode = report.baselinePassed && (!referenceProfile || report.referenceProfile.diagnosticCompleted) ? 0 : 1;
  return report;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const args = process.argv.slice(2);
  if (new Set(args).size !== args.length || args.some(arg => !['--guard', '--setup-failure', '--reference-profile'].includes(arg))
      || args.includes('--guard') && args.length !== 1) {
    console.error('Usage: node scripts/vintf-q-platform-build.mjs [--guard | --setup-failure] [--reference-profile]');
    process.exitCode = 1;
  } else if (args[0] === '--guard') {
    try { assertHostedWorkspace(); } catch (error) { console.error(error.message); process.exitCode = 1; }
  } else run({ setupFailure: args.includes('--setup-failure'), referenceProfile: args.includes('--reference-profile') })
    .catch(error => { console.error(error.message); process.exitCode = 1; });
}
