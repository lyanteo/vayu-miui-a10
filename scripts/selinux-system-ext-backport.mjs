import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SOURCES, PATCHED_SHA256 } from '../compat/selinux-system-ext-backport/pins.mjs';
import { replacements } from '../compat/selinux-system-ext-backport/patches.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const compat = path.join(project, 'compat/selinux-system-ext-backport');
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const PATCH_IDS = Object.keys(PATCHED_SHA256);
export const NDK_REVISION = '27.2.12479018';
export const SELECTED_REPOSITORY = 'lyanteo/vayu-miui-a10';
export const LOCAL_SOURCE_TEMP = '/data/data/com.termux/files/usr/tmp/opencode';
export const AUDIT_BASIS = Object.freeze({ run: '48029499436', bytes: 706404,
  sha256: '6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938' });
export const CONTROL_CASES = ['precompiled-required-hashes', 'precompiled-odm-precedence',
  'cil-independent-optionals', 'cil-existing-vendor-branches', 'file', 'property', 'service', 'hwservice',
  'seapp', 'context-open-error', 'serialized-property-path-order', 'serialized-property-errors'];

export function replaceExactly(text, before, after, name) {
  if (!before || text.split(before).length !== 2) throw new Error(`Source anchor drift or ambiguity: ${name}`);
  return text.replace(before, () => after);
}

export function patchSource(id, bytes) {
  const pin = SOURCES.find(item => item.id === id);
  if (!pin || sha256(bytes) !== pin.sha256) throw new Error(`Source checksum drift: ${id}`);
  let text = bytes.toString('utf8');
  const edits = replacements(id);
  for (const edit of edits) text = replaceExactly(text, edit.before, edit.after, `${id}/${edit.name}`);
  const actual = verifyPatchedSource(id, text);
  return { bytes: Buffer.from(text), sha256: actual, edits: edits.map(({ before, after, ...edit }) => ({ ...edit,
    beforeSha256: sha256(before), afterSha256: sha256(after) })) };
}

export function verifyPatchedSource(id, bytes) {
  const actual = sha256(bytes);
  if (!PATCHED_SHA256[id] || actual !== PATCHED_SHA256[id]) throw new Error(`Patched checksum drift: ${id}: ${actual}`);
  return actual;
}

// Compare complete functions rather than inferring behavior from path strings.
// The retained Q property selabel reader has no R counterpart; its small path
// addition follows the Q selector structure and is covered by the host control.
export function referenceChecks(patched, sources) {
  const definitions = [
    ['q-init', 'r-init', 'bool FindPrecompiledSplitPolicy(std::string* file)'],
    ['q-property-service', 'r-property-service', 'void CreateSerializedPropertyInfo()'],
    ['q-platform', 'r-platform', 'struct selabel_handle* selinux_android_file_context_handle(void)'],
    ['q-services', 'r-services', 'struct selabel_handle* selinux_android_service_context_handle(void)'],
    ['q-services', 'r-services', 'struct selabel_handle* selinux_android_hw_service_context_handle(void)'],
  ];
  return definitions.map(([source, reference, signature]) => {
    const actual = sourceFunction(patched.get(source).toString('utf8'), signature);
    const expected = sourceFunction(sources.get(reference).toString('utf8'), signature);
    if (actual !== expected) throw new Error(`Pinned R function comparison differs: ${source}/${signature}`);
    return { source, reference, signature, exactFunctionSha256: sha256(actual), equal: true };
  });
}

export function section(text, start, end) {
  const begin = text.indexOf(start);
  const finish = text.indexOf(end, begin + start.length);
  if (begin < 0 || text.indexOf(start, begin + 1) !== -1 || finish < 0) throw new Error(`Source section drift: ${start}`);
  return text.slice(begin, finish);
}

// Extract complete real functions, tracking strings/comments while balancing
// braces. The resulting test units never replace or link into a ROM loader.
export function sourceFunction(text, signature) {
  const candidates = [];
  for (let index = text.indexOf(signature); index >= 0; index = text.indexOf(signature, index + 1)) {
    if (/^\s*\{/.test(text.slice(index + signature.length))) candidates.push(index);
  }
  if (candidates.length !== 1) throw new Error(`Function signature drift: ${signature}`);
  const begin = candidates[0];
  const open = text.indexOf('{', begin + signature.length);
  let depth = 0, state = 'code';
  for (let i = open; i < text.length; i++) {
    const c = text[i], n = text[i + 1];
    if (state === 'line') { if (c === '\n') state = 'code'; continue; }
    if (state === 'comment') { if (c === '*' && n === '/') { state = 'code'; i++; } continue; }
    if (state === 'string' || state === 'char') {
      if (c === '\\') { i++; continue; }
      if (c === (state === 'string' ? '"' : "'")) state = 'code';
      continue;
    }
    if (c === '/' && n === '/') { state = 'line'; i++; continue; }
    if (c === '/' && n === '*') { state = 'comment'; i++; continue; }
    if (c === '"' || c === "'") { state = c === '"' ? 'string' : 'char'; continue; }
    if (c === '{') depth++;
    if (c === '}' && --depth === 0) return text.slice(begin, i + 1);
  }
  throw new Error(`Unterminated source function: ${signature}`);
}

export function controlSlices(sources) {
  const get = id => {
    if (!sources.has(id)) throw new Error(`Missing control source: ${id}`);
    return sources.get(id).toString('utf8');
  };
  const init = get('q-init'), platform = get('q-platform'), services = get('q-services');
  const stripIncludes = text => text.replace(/^#include[^\n]*\n/gm, '');
  return {
    READ: sourceFunction(init, 'bool ReadFirstLine(const char* file, std::string* line)'),
    VERSION: sourceFunction(init, 'bool GetVendorMappingVersion(std::string* plat_vers)'),
    FIND: sourceFunction(init, 'bool FindPrecompiledSplitPolicy(std::string* file)'),
    CIL: section(init, '    // Determine which mapping file to include\n', '    if (!ForkExecveAndWaitForCompletion'),
    PLATFORM: stripIncludes(section(platform, '#include "android_common.h"', 'uint8_t fc_digest'))
      + sourceFunction(platform, 'struct selabel_handle* selinux_android_file_context_handle(void)') + '\n'
      + sourceFunction(platform, 'struct selabel_handle* selinux_android_prop_context_handle(void)'),
    SERVICES: stripIncludes(section(services, '#include "android_common.h"', 'struct selabel_handle* selinux_android_service_open_context_handle'))
      + sourceFunction(services, 'struct selabel_handle* selinux_android_service_context_handle(void)') + '\n'
      + sourceFunction(services, 'struct selabel_handle* selinux_android_hw_service_context_handle(void)'),
    SEAPP: section(platform, '\tconst char* seapp_contexts_files[MAX_FILE_CONTEXT_SIZE];', '\n\tfree_seapp_contexts();'),
    PROPERTY: sourceFunction(get('q-property-service'), 'void CreateSerializedPropertyInfo()'),
  };
}

export function renderControls(sources, template) {
  const slices = controlSlices(sources);
  let rendered = template;
  for (const [name, text] of Object.entries(slices)) rendered = replaceExactly(rendered, `@@${name}@@`, text, `host-control/${name}`);
  if (/@@[A-Z]+@@/.test(rendered)) throw new Error('Unfilled actual-source test slice');
  return { rendered, slices: Object.entries(slices).map(([name, text]) => ({ name, bytes: Buffer.byteLength(text), sha256: sha256(text) })) };
}

export function requireHosted(env = process.env, platform = process.platform) {
  if (platform !== 'linux' || env.RUNNER_OS !== 'Linux' || env.GITHUB_ACTIONS !== 'true'
      || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.GITHUB_REPOSITORY !== SELECTED_REPOSITORY) {
    throw new Error('Compiler execution requires GitHub-hosted Linux in lyanteo/vayu-miui-a10; use --prepare-only for small source preparation');
  }
}

export function parseOptions(args) {
  const result = { prepareOnly: false };
  const names = { '--out': 'out', '--source-dir': 'sourceDirectory', '--audit-report': 'auditReport' };
  const seen = new Set();
  for (let i = 0; i < args.length; i++) {
    const name = args[i];
    if (seen.has(name)) throw new Error(`Duplicate option: ${name}`);
    seen.add(name);
    if (name === '--prepare-only') { result.prepareOnly = true; continue; }
    if (!names[name]) throw new Error(`Unknown option: ${name}`);
    const value = args[++i];
    if (!value || value.startsWith('--')) throw new Error(`Missing value: ${name}`);
    result[names[name]] = path.resolve(value);
  }
  if (!result.out) throw new Error('--out is required (a fresh directory inside approved temporary storage)');
  return result;
}

// Validate all existing path components before any file creation. Outputs are
// fresh directories: neither a previous success report nor a user file is reused.
export function confinedPath(filename, root, { fresh = false } = {}) {
  if (!root || !path.isAbsolute(root)) throw new Error('An absolute approved temporary root is required');
  const base = path.resolve(root), target = path.resolve(filename);
  const relative = path.relative(base, target);
  if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    throw new Error('Path must be strictly inside approved temporary storage');
  }
  const parts = target.split(path.sep).filter(Boolean);
  let current = path.parse(target).root;
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    let stat;
    try { stat = fs.lstatSync(current); } catch (error) { if (error.code === 'ENOENT') break; throw error; }
    if (stat.isSymbolicLink()) throw new Error('Symlink component in source/report path');
    if (i < parts.length - 1 && !stat.isDirectory()) throw new Error('Non-directory path component');
    if (fresh && i === parts.length - 1) throw new Error('Output directory already exists; choose a fresh destination');
  }
  if (!fs.statSync(base).isDirectory()) throw new Error('Approved temporary root must exist');
  return target;
}

export function validatePaths(options, env = process.env, platform = process.platform) {
  const hosted = platform === 'linux' && env.RUNNER_OS === 'Linux' && env.GITHUB_ACTIONS === 'true'
    && env.RUNNER_ENVIRONMENT === 'github-hosted' && env.GITHUB_REPOSITORY === SELECTED_REPOSITORY;
  if (!options.prepareOnly) requireHosted(env, platform);
  // A hosted preparation step also stays under RUNNER_TEMP; a fork cannot use
  // the phone-only preparation exception to run compilers or write elsewhere.
  const root = hosted ? env.RUNNER_TEMP : LOCAL_SOURCE_TEMP;
  const out = confinedPath(options.out, root, { fresh: true });
  const sourceDirectory = options.sourceDirectory && confinedPath(options.sourceDirectory, root);
  const auditReport = options.auditReport && confinedPath(options.auditReport, root);
  return { root, out, sourceDirectory, auditReport };
}

export function readSmall(filename, limit) {
  const stat = fs.lstatSync(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > limit) throw new Error('Expected a bounded regular source/report file');
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const current = fs.fstatSync(fd);
    if (!current.isFile() || current.size > limit) throw new Error('Input file changed or exceeded limit');
    const bytes = Buffer.alloc(limit + 1);
    const count = fs.readSync(fd, bytes, 0, bytes.length, 0);
    if (count > limit || count !== current.size) throw new Error('Input file changed or exceeded limit');
    return bytes.subarray(0, count);
  } finally { fs.closeSync(fd); }
}

export function auditBasis(bytes) {
  if (bytes.length !== AUDIT_BASIS.bytes || sha256(bytes) !== AUDIT_BASIS.sha256) throw new Error('Completed audit checksum drift');
  const report = JSON.parse(bytes);
  if (report.run !== AUDIT_BASIS.run || report.mode !== 'hosted-static-rom-service-audit'
      || report.historical.neverallowStatementsInStock !== 5350 || report.historical.neverallowConflictChecks !== 16
      || report.historical.conflictingCandidateAllows !== 8 || report.strictControls.unchangedCandidate.compiled !== false
      || report.strictControls.unchangedCandidate.neverallowDisabled !== false) throw new Error('Completed audit facts differ');
  return { ...AUDIT_BASIS, checksumVerifiedThisRun: true,
    ignoredSystemExtContexts: report.android10ContextDiscovery.stockVayuFiles.ignoredSystemExtContexts,
    policySourceChecks: report.policySourceChecks.filter(item => item.path.startsWith('vayu/system_ext/')),
    actualMiuiControlFlowProven: false, newStrictPolicyGate: false };
}

export async function obtainSources(sourceDirectory) {
  const results = await Promise.allSettled(SOURCES.map(async pin => {
    let bytes;
    if (sourceDirectory) bytes = readSmall(path.join(sourceDirectory, `${pin.id}.txt`), 256 * 1024);
    else {
      const response = await fetch(`${pin.repository}/+/${pin.revision}/${pin.member}?format=TEXT`, { signal: AbortSignal.timeout(60000) });
      if (!response.ok) throw new Error(`Pinned source ${pin.id}: HTTP ${response.status}`);
      const parts = []; let count = 0;
      for await (const part of response.body) {
        count += part.length;
        if (count > 350 * 1024) throw new Error(`Oversize source response: ${pin.id}`);
        parts.push(Buffer.from(part));
      }
      bytes = Buffer.from(Buffer.concat(parts).toString('ascii'), 'base64');
    }
    if (bytes.length > 256 * 1024 || sha256(bytes) !== pin.sha256) throw new Error(`Pinned input differs: ${pin.id}`);
    return [pin.id, bytes];
  }));
  for (const result of results) if (result.status === 'rejected') throw result.reason;
  return new Map(results.map(result => result.value));
}

function command(executable, args, work, log) {
  requireHosted();
  const result = spawnSync(executable, args, { cwd: work, encoding: 'utf8', timeout: 120000, maxBuffer: 2 * 1024 * 1024 });
  const text = `${result.stdout ?? ''}${result.stderr ?? ''}`;
  fs.writeFileSync(log, text);
  return { executable: path.basename(executable), args, exit: result.status, signal: result.signal,
    error: result.error?.code ?? null, passed: result.status === 0 && !result.signal && !result.error,
    missingHeaders: [...new Set([...text.matchAll(/fatal error: ['<]([^'\n>]+)['>] file not found/g)].map(match => match[1]))],
    log: path.basename(log) };
}

export function buildBlockers(probes) {
  return probes.filter(item => !item.passed).map(item => ({ sourceID: item.sourceID, abi: item.abi,
    kind: item.error ? 'compiler-or-toolchain-unavailable' : item.missingHeaders.length ? 'missing-android-platform-headers' : 'actual-source-compile-failed',
    missingHeaders: item.missingHeaders, error: item.error, exit: item.exit, signal: item.signal, log: item.log }));
}

export function verifyControlOutput(text, expected) {
  const lines = text.trim().split(/\r?\n/);
  const wanted = [...CONTROL_CASES.map(name => `SOURCE_CONTROL_PASS ${name}`), `SOURCE_CONTROLS_COMPLETE ${expected}`];
  return JSON.stringify(lines) === JSON.stringify(wanted);
}

function compileControls(original, patched, out) {
  const controls = [], sourceControls = path.join(out, 'source-controls');
  fs.mkdirSync(sourceControls, { recursive: true });
  const template = fs.readFileSync(path.join(compat, 'source-controls.cpp.in'), 'utf8');
  for (const [name, inputs, define] of [['q-control', original, 0], ['patched', patched, 1]]) {
    const { rendered, slices } = renderControls(inputs, template);
    const cpp = path.join(sourceControls, `${name}.cpp`), binary = path.join(sourceControls, `${name}-host-test`);
    fs.writeFileSync(cpp, rendered);
    const build = command('g++', ['-std=c++17', '-Wall', '-Wextra', '-Werror', '-Wno-unused-variable', '-Wno-unused-function',
      '-UNDEBUG', '-fsanitize=address,undefined', '-fno-omit-frame-pointer', `-DEXPECT_SYSTEM_EXT=${define}`,
      '-I', path.join(out, 'patched/external/selinux/libselinux/include'), cpp, '-o', binary], out, path.join(out, `${name}-host-build.txt`));
    const run = build.passed ? command(binary, [], out, path.join(out, `${name}-host-run.txt`)) : null;
    if (run) run.controlsVerified = run.passed && verifyControlOutput(fs.readFileSync(path.join(out, run.log), 'utf8'), define);
    controls.push({ name, scope: 'exact-function-and-selector-slices-with-mocked-I/O', slices, build, run,
      fullTranslationUnitBuilt: false, romIntegrationArtifact: false });
  }
  return controls;
}

function compileActualSources(out) {
  const sdk = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT || '/usr/local/lib/android/sdk';
  const ndk = path.join(sdk, 'ndk', NDK_REVISION);
  const properties = readSmall(path.join(ndk, 'source.properties'), 16384).toString('utf8');
  if (!new RegExp(`^Pkg.Revision\\s*=\\s*${NDK_REVISION.replaceAll('.', '\\.')}\\s*$`, 'm').test(properties)) throw new Error('Exact NDK revision differs');
  const bin = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin');
  const sourceRoot = path.join(out, 'patched');
  const probes = [];
  for (const [abi, triple] of [['arm64-v8a', 'aarch64-linux-android29'], ['armeabi-v7a', 'armv7a-linux-androideabi29']]) {
    for (const pin of SOURCES.filter(pin => PATCH_IDS.includes(pin.id))) {
      const cpp = pin.target.endsWith('.cpp');
      const compiler = path.join(bin, `${triple}-clang${cpp ? '++' : ''}`);
      const result = command(compiler, ['-fsyntax-only', cpp ? '-std=c++17' : '-std=gnu11', '-Werror=implicit-function-declaration',
        '-I', path.join(sourceRoot, 'external/selinux/libselinux/include'), path.join(sourceRoot, pin.target)], out,
      path.join(out, `${pin.id}-${abi}-whole-source.txt`));
      probes.push({ sourceID: pin.id, abi, ...result, syntaxOnly: true, linkAttempted: false,
        generatedStubHeadersUsed: false, headersFromIncompletePinnedSourceTree: true });
    }
  }
  return { ndkRevision: NDK_REVISION, probes, blockers: buildBlockers(probes), fullQInitBuildDemonstrated: false,
    fullLibselinuxBuildDemonstrated: false, abiOrRelinkValidated: false,
    probeScope: 'first-diagnostic-from-incomplete-real-Q-source-tree; not a full dependency inventory' };
}

export function readiness() {
  return { readyToPackage: false, readyToFlash: false, deviceBootTested: false, policyLoadValidated: false,
    sourcePatchIntegratedInRom: false, fullQInitBuildValidated: false, libselinuxConsumersRelinked: false,
    fullLibselinuxBuildValidated: false, abiValidated: false, miuiEquivalenceValidated: false,
    strictPolicyGate: false, historicalNeverallowSolved: false, phonePartitionsWritten: false, currentPhoneSelinuxChanged: false };
}

async function main() {
  const options = parseOptions(process.argv.slice(2));
  const { out, sourceDirectory, auditReport } = validatePaths(options);
  const { prepareOnly } = options;
  // All errors before this point produce stderr only, including an invalid
  // destination. Only this newly reserved directory may receive diagnostics.
  fs.mkdirSync(out);
  let report = { schema: 1, run: process.env.GITHUB_RUN_ID ?? null, status: 'blocked-before-source-verification',
    basis: { ...AUDIT_BASIS, checksumVerifiedThisRun: false }, sourcesVerified: false, hostControlsPassed: false,
    hostControls: [], actualSource: null, ...readiness() };
  const save = () => fs.writeFileSync(path.join(out, 'selinux-system-ext-backport.json'), JSON.stringify(report, null, 2) + '\n');
  try {
  if (!prepareOnly && !auditReport) throw new Error('--audit-report from the completed pinned audit is required for hosted verification');
  report.basis = auditReport ? auditBasis(readSmall(auditReport, 1024 * 1024)) : report.basis;
  const inputs = await obtainSources(sourceDirectory);
  const patched = new Map(inputs), changes = [];
  for (const id of PATCH_IDS) {
    const result = patchSource(id, inputs.get(id));
    patched.set(id, result.bytes); changes.push({ id, sha256: result.sha256, edits: result.edits });
  }
  const upstreamFunctionChecks = referenceChecks(patched, inputs);
  for (const pin of SOURCES.filter(pin => pin.target)) for (const [name, data] of [['original', inputs], ['patched', patched]]) {
    const target = path.join(out, name, pin.target);
    fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, data.get(pin.id));
  }
  const inputOut = path.join(out, 'pinned-inputs'); fs.mkdirSync(inputOut);
  for (const [id, bytes] of inputs) fs.writeFileSync(path.join(inputOut, `${id}.txt`), bytes);
  const template = fs.readFileSync(path.join(compat, 'source-controls.cpp.in'), 'utf8');
  const preparedControls = [];
  for (const [name, sources] of [['q-control', inputs], ['patched', patched]]) {
    const { rendered, slices } = renderControls(sources, template);
    fs.writeFileSync(path.join(out, `${name}-control-source.cpp`), rendered);
    preparedControls.push({ name, sha256: sha256(rendered), slices, compiled: false });
  }
  report = { ...report, status: 'pinned-source-patch-prepared-controls-not-executed', sourcesVerified: true, sources: SOURCES,
    changes, upstreamFunctionChecks, preparedControls,
    historical: { neverallowStatementsInStock: 5350, neverallowConflictChecks: 16, conflictingCandidateAllows: 8, retained: true },
    runtimeSecilc: { inheritedNeverallowDisabledFlag: '-N', executed: false, strictlyValidated: false },
    limits: ['Host controls compile exact function/selector source slices and mock I/O; they are not full Android translation units or a ROM loader.',
      'Whole-source Android syntax probes use actual patched files and real NDK headers, with no generated platform-header stubs. Missing Q platform dependencies remain blockers.',
      'No policy is synthesized or compiled; existing Q runtime secilc flags are preserved, including its historical -N, and are not used as strict validation.',
      'Patched libselinux must be rebuilt and every static/dynamic consumer relinked or proven to use it; MIUI source identity, ABI, boot and labels remain unvalidated.'] };
  save();
  if (!prepareOnly) {
    requireHosted(); // Recheck immediately before invoking any compiler.
    report.hostControls = compileControls(inputs, patched, out);
    report.hostControlsPassed = report.hostControls.every(control => control.build.passed && control.run?.controlsVerified);
    report.status = report.hostControlsPassed ? 'isolated-source-controls-passed-android-probes-pending' : 'actual-source-host-controls-failed';
    save();
    report.actualSource = compileActualSources(out);
    report.status = report.hostControlsPassed ? 'isolated-source-controls-passed-rom-integration-unproved' : 'actual-source-host-controls-failed';
    if (!report.basis.checksumVerifiedThisRun) throw new Error('--audit-report from the completed pinned audit is required for hosted verification');
  }
  save();
  fs.writeFileSync(path.join(out, 'summary.md'), '# Android Q system_ext source backport\n\n'
    + `Status: ${report.status}. Pinned source patches: ${changes.length}. Host controls passed: ${report.hostControlsPassed}; real-source Android syntax probes: ${report.actualSource?.probes.length ?? 0}; reported build blockers: ${report.actualSource?.blockers.length ?? 0}.\n\n`
    + 'This is source preparation and isolated source testing. Full Q init/libselinux builds, consumer relinks and ROM integration are not demonstrated. Historical neverallow 5350/16/8 and all readiness gates remain unchanged/false.\n');
  if (!prepareOnly && !report.hostControlsPassed) throw new Error('Actual-source host controls failed; inspect logs');
  } catch (error) {
    report.status = 'blocked'; report.error = String(error.message).slice(0, 4096); save();
    fs.writeFileSync(path.join(out, 'error.txt'), String(error.stack).slice(0, 16384));
    throw error;
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) main().catch(error => {
  console.error(error.message); process.exitCode = 1;
});
