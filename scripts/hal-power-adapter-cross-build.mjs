import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { fileHash, extractorKey, readVendorCache, vendorCacheDirectory,
  runtimeRoot, verifiedRuntimeInputs, vintfRoot, verifiedVintfInputs,
  ndkRevision, targets, compileArguments, manualLinkArguments, inspectElfIdentity,
  collectIncludeRoots, parseDepfile, parseArchiveExtractions, selectRuntimeCandidates, verifyBinder30Exports,
  verifyPrivateLoaderProxy, auditQbionicImports, qBionicPins, qCxxProviderPins, ndkLinkPins,
  evaluateApi29Control, atomicControlSource, evaluateAtomicCodegen, evaluateAtomicLinkPair,
  captureReviewedHelpers } from './hal-power-adapter-reviewed-helpers.mjs';
import { pins, generatedFiles, aidlGeneratedRoot } from './hal-power-adapter-sources.mjs';
import { powerElfEvidence, strictPowerClosure, explainPowerStaticGaps, validPowerEvidence } from './hal-power-adapter-elf.mjs';

export const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const precedent = Object.freeze({ run: '48061397603',
  reportSha256: 'f3e23eb89766d26a24d3ec5ab94ef2c72a1e6c8e8989367dfad24573696f40f7',
  crossBuildSha256: 'cb3651f3d2c92cb603f889c557e5dd06747c9ee0fcb120f9540cd41e071f3e8b',
  scope: 'Lights actual provider/atomics build precedent only; no Power build result' });
// Actual small Power report 48338235315, SHA-256
// 02a21dfb6ce2f6ad9d3b7ecee055c87c214237e233b03019d93a9fc436c61503,
// retained this unchanged cache member in its input ledger. The reviewed
// collector identifies its fixed vayu VNDK30 source; Q donor VINTF contains
// libtinyxml2, not libxml2. Keep these distinct rather than inventing a donor DSO.
export const stockXmlProvider = Object.freeze({ arch: 'arm64', name: 'libxml2.so', cache: 'runtime',
  path: 'vndk30/lib64/libxml2.so', bytes: 1279512,
  sha256: 'a7a93d9315829167784f10ba43e119e54eda826e240bd99a7447ce220d1a8f58',
  source: '/vayu/system/apex/com.android.vndk.current.apex!/lib64/libxml2.so',
  sourceRole: 'base', sourceRomVersion: 'V12.0.6.0.RJUMIXM' });
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const localHash = filename => digest(fs.readFileSync(filename));
const contained = (root, filename) => filename.startsWith(`${root}/`) && filename !== root;

// Environment and lexical checks precede even lstat/realpath on operational
// paths. Pure tests supply fake realpath; CLI callers cannot override this.
export function assertHosted({ platform = process.platform, env = process.env, root = project,
  output = path.join(env.RUNNER_TEMP ?? '', 'hal-power-adapter-reports'), realpath = fs.realpathSync } = {}) {
  if (platform !== 'linux' || env.GITHUB_ACTIONS !== 'true' || env.RUNNER_ENVIRONMENT !== 'github-hosted'
      || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
      || !/^\/[A-Za-z0-9/_.-]+$/.test(env.RUNNER_TEMP ?? '') || path.resolve(env.RUNNER_TEMP) !== env.RUNNER_TEMP
      || !path.isAbsolute(env.GITHUB_WORKSPACE ?? '') || path.resolve(env.GITHUB_WORKSPACE) !== root
      || root !== path.resolve(root) || output !== path.join(env.RUNNER_TEMP, 'hal-power-adapter-reports')) {
    throw new Error('Power operations require the exact GitHub-hosted Linux repository/workspace and confined report directory');
  }
  if (realpath(root) !== root || realpath(env.RUNNER_TEMP) !== env.RUNNER_TEMP) throw new Error('Operational roots must not alias through symlinks');
  return { root, output, temporary: env.RUNNER_TEMP };
}

export class InputLedger {
  constructor() { this.files = new Map(); }
  async capture(filename, expected = null) {
    const stat = fs.lstatSync(filename);
    if (!stat.isFile() || fs.realpathSync(filename) !== filename) throw new Error(`Input must be an unaliased regular file: ${filename}`);
    const sha256 = await fileHash(filename);
    const previous = this.files.get(filename);
    if (previous && (previous.sha256 !== sha256 || previous.bytes !== stat.size)) throw new Error(`Input changed during use: ${filename}`);
    const evidence = { filename, sha256, bytes: stat.size };
    this.files.set(filename, evidence);
    if (expected && sha256 !== expected) throw new Error(`Input checksum mismatch: ${filename}`);
    return evidence;
  }
  async rehash() {
    const results = [];
    for (const original of this.files.values()) {
      try {
        const stat = fs.lstatSync(original.filename);
        const actual = stat.isFile() && fs.realpathSync(original.filename) === original.filename ? await fileHash(original.filename) : null;
        results.push({ ...original, actualSha256: actual, unchanged: original.sha256 === actual && original.bytes === stat.size });
      } catch (error) { results.push({ ...original, unchanged: false, error: String(error.message).slice(0, 1024) }); }
    }
    return { passed: results.length > 0 && results.every(item => item.unchanged), checked: results.length, results };
  }
}

export function assertWork(work, { env = process.env, realpath = fs.realpathSync } = {}) {
  if (!path.isAbsolute(work ?? '') || path.dirname(work) !== env.RUNNER_TEMP
      || !/^hal-power-adapter-work-[A-Za-z0-9]+$/.test(path.basename(work))) throw new Error('Power work must be its own confined runner temporary directory');
  if (realpath(work) !== work) throw new Error('Power work directory alias rejected');
}

export function cacheMember(root, member) {
  if (typeof member !== 'string' || member.length > 512 || !/^[A-Za-z0-9_.@+/-]+$/.test(member)
      || member.split('/').some(part => !part || part === '.' || part === '..')
      || !contained(root, path.resolve(root, member))) throw new Error('Unsafe Power cached input member');
  return path.join(root, member);
}
async function captureCache(root, ledger) {
  const manifestFile = path.join(root, 'manifest.json');
  await ledger.capture(manifestFile);
  if (fs.statSync(manifestFile).size > 4 * 1024 * 1024) throw new Error('Unbounded runtime manifest');
  const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
  if (!Array.isArray(manifest.files) || manifest.files.length === 0 || manifest.files.length > 4096) throw new Error('Invalid runtime manifest file count');
  for (const item of manifest.files) {
    if (!/^[a-f0-9]{64}$/.test(item.sha256 ?? '')) throw new Error('Invalid runtime manifest checksum');
    await ledger.capture(cacheMember(root, item.path), item.sha256);
  }
}

// The Power-owned gate requires sealed binary/GNU type/size/version-provider
// evidence at every stage; the reviewed Lights helpers remain supplementary.
export function strictClosure(roots, providers, options) {
  return strictPowerClosure(roots, providers, options);
}
export function bothAbiPassed(results) {
  return results.length === 2 && ['arm', 'arm64'].every(arch => results.filter(item => item.arch === arch).length === 1)
    && results.every(item => !item.error && item.translationUnitsCompiled && item.generatedBindingsCompiled
      && item.api29RejectionControlsPassed && item.linked && item.binder30Preflight?.passed
      && item.providerClosure?.passed && item.stockBindingClosure?.passed && item.objectLinkResolution?.passed
      && item.finalClosure?.passed && item.privateLoaderProxyAudit?.passed && item.staticLinkEvidence?.allInputsVerified
      && item.strictStaticClosure?.passed && item.objectClosure?.evidenceFailures?.length === 0
      && ['object', 'transitive', 'static', 'final'].every(role => item.qBionicAudits?.[role]?.passed)
      && (item.arch !== 'arm64' || item.atomics?.passed && item.baselineFinal?.passed));
}

// Repeated successful symbol resolutions are large and carry no new failure
// information. Keep counts and a digest of the exact checked rows; keep failed
// requests, selected library identities, ABIs/versions and provenance verbatim.
export function compactAuditEvidence(value, { partial = false } = {}) {
  if (partial) return partialCrossBuildEvidence(value);
  if (Array.isArray(value)) return value.map(item => compactAuditEvidence(item));
  if (!value || typeof value !== 'object') return value;
  const result = {};
  for (const [key, item] of Object.entries(value)) {
    if (value.strictEvidence?.passed && ['symbolRows', 'definitions', 'allVersionedImports', 'versionedImports', 'weakImports', 'versionedExports', 'imports', 'exports'].includes(key)
        && Array.isArray(item)) {
      result[`${key}Evidence`] = { count: item.length, sha256: digest(JSON.stringify(item)), successfulCatalogOmitted: true };
    } else if (key === 'resolutions' && Array.isArray(item)) {
      result.resolutionEvidence = { count: item.length, sha256: digest(JSON.stringify(item)), successfulRowsOmitted: true };
    } else if (key === 'checks' && Array.isArray(item) && item.every(row => typeof row.passed === 'boolean')) {
      const failed = item.filter(row => !row.passed);
      result.checkEvidence = { count: item.length, passed: item.length - failed.length, sha256: digest(JSON.stringify(item)) };
      result.checks = failed;
    } else result[key] = compactAuditEvidence(item);
  }
  return result;
}

// This is an explicitly partial failure report, never reusable ELF evidence.
// Fixed stages/ABIs, byte-bounded examples and stage budgets prevent nested
// candidate definitions or atomics diagnostics from growing the overflow pair.
const partialText = value => value.length > 512 ? `${value.slice(0, 512)} [truncated]` : value;
const exampleScalarKeys = ['type', 'size', 'binding', 'visibility', 'weak', 'version', 'versionProvider', 'name', 'abi',
  'requester', 'reason', 'filename', 'sha256', 'actualSha256', 'bytes', 'unchanged', 'error', 'path', 'soname',
  'source', 'sourceRole', 'sourceRomVersion', 'member', 'role', 'verified', 'passed', 'found', 'versionIndex',
  'versionSource', 'versionFlags', 'undefined', 'default', 'hidden', 'archiveSha256', 'binarySha256'];
const partialBytes = value => Buffer.byteLength(JSON.stringify(value, null, 2));
function partialExample(value) {
  let remaining = 48;
  const visit = (item, depth = 0) => {
    if (--remaining < 0 || depth > 4) return { omitted: true };
    if (typeof item === 'string') return partialText(item);
    if (!item || typeof item !== 'object') return item;
    if (Array.isArray(item)) return { count: item.length, partial: true, examples: item.slice(0, 2).map(row => visit(row, depth + 1)) };
    const keys = Object.keys(item);
    return { ...Object.fromEntries(keys.slice(0, 24).map(key => [partialText(key), visit(item[key], depth + 1)])),
      partial: true, ...(keys.length > 24 ? { keysOmitted: keys.length - 24 } : {}) };
  };
  const projected = visit(value);
  if (partialBytes(projected) <= 2048) return projected;
  // Preserve typed request/input identity fields before optional nested details
  // when a single example is itself large. Every accepted field fits the budget.
  const result = { partial: true, nestedDetailsOmitted: true };
  for (const key of exampleScalarKeys) {
    const item = value?.[key];
    if (item === undefined || item !== null && typeof item === 'object') continue;
    const next = { ...result, [key]: typeof item === 'string' ? partialText(item) : item };
    if (partialBytes(next) <= 2048) Object.assign(result, next);
  }
  return result;
}
export function boundedEvidenceRows(rows, limit = 3) {
  const examples = rows.slice(0, Math.max(0, Math.min(limit, 32))).map(partialExample);
  return { count: rows.length, partial: true, examples, examplesOmitted: rows.length - examples.length };
}
const partialScalarKeys = ['passed', 'allInputsVerified', 'translationUnitsCompiled', 'generatedBindingsCompiled',
  'api29RejectionControlsPassed', 'linked', 'stockBindingVintfImportRetained', 'loaderVerified', 'completeQProviderSet',
  'weakImportsIncluded', 'namespaceValidated', 'runtimeBindingValidated', 'runtimeExecuted', 'noServiceExecution',
  'arch', 'api', 'profile', 'error', 'exit', 'signal', 'diagnostic', 'logTruncated', 'expectedFailure',
  'symbolParser', 'powerStrictEvidence', 'sha256', 'bytes', 'abi', 'sourceSha256', 'extractionSha256',
  'expectedProviderSha256', 'vendorReadySha256', 'vendorImageSha256'];
const partialCollectionKeys = ['symbolGaps', 'remainingGaps', 'missingDependencies', 'evidenceFailures', 'gaps',
  'checks', 'references', 'libraries', 'inputs', 'symbols', 'exports', 'unavailable', 'probeMembers', 'operations',
  'translationUnits', 'generatedBindings', 'api29Controls', 'attempts'];
function partialStage(value) {
  const result = { partial: true };
  // Counts precede examples so a large early list cannot hide later gap counts.
  for (const key of partialCollectionKeys) if (Array.isArray(value[key])) {
    result[key] = { count: value[key].length, partial: true, examples: [], examplesOmitted: value[key].length };
  }
  const add = (key, item) => { if (partialBytes({ ...result, [key]: item }) <= 8192) result[key] = item; };
  // Reserve the bounded provider identity (at most 2 KiB) while only fixed
  // collection counts occupy the stage. Optional fields/examples must fit
  // around it, including when XML is beyond the first three input/library rows.
  if (value.provider !== undefined) add('provider', partialExample(value.provider));
  for (const key of partialScalarKeys) {
    const item = value[key];
    if (item === null || ['string', 'number', 'boolean'].includes(typeof item)) add(key, typeof item === 'string' ? partialText(item) : item);
  }
  for (const key of partialCollectionKeys) if (Array.isArray(value[key])) add(key, boundedEvidenceRows(value[key]));
  for (const key of ['service', 'checkEvidence', 'resolutionEvidence', 'codegen', 'linkProof',
    'rejectedElfDiagnostic', 'rejectedCompilerDependency', 'finalElf']) {
    if (value[key] !== undefined) add(key, partialExample(value[key]));
  }
  return result;
}
const partialStageKeys = ['binder30Preflight', 'privateLoaderProxyAudit', 'providerClosure', 'stockBindingClosure',
  'objectClosure', 'objectLinkResolution', 'finalClosure', 'staticLinkEvidence', 'strictStaticClosure', 'baselineFinal', 'link'];
function partialAbi(value) {
  const result = partialStage(value);
  for (const key of partialStageKeys) if (value[key]) result[key] = partialStage(value[key]);
  if (value.qBionicAudits) result.qBionicAudits = Object.fromEntries(['object', 'transitive', 'static', 'final']
    .filter(role => value.qBionicAudits[role]).map(role => [role, partialStage(value.qBionicAudits[role])]));
  if (value.atomics) {
    const rows = value.atomics.results ?? [];
    result.atomics = { ...partialStage(value.atomics), resultCount: rows.length, resultsOmitted: Math.max(0, rows.length - 2),
      results: rows.slice(0, 2).map(pair => {
        const profiles = pair.profiles ?? [];
        return { ...partialStage(pair), profileCount: profiles.length, profilesOmitted: Math.max(0, profiles.length - 2),
          profiles: profiles.slice(0, 2).map(control => ({ ...partialStage(control),
            ...Object.fromEntries(['qBionicAudit', 'strictFinalClosure', 'strictStaticClosure', 'staticLinkEvidence', 'link']
              .filter(key => control[key]).map(key => [key, partialStage(control[key])])) })) };
      }) };
  }
  return result;
}
function partialCrossBuildEvidence(value = {}) {
  const rows = value.results ?? [];
  const selected = ['arm', 'arm64'].flatMap(arch => rows.filter(item => item.arch === arch).slice(0, 1));
  const result = { partial: true, omittedOversizedDetails: true, checksPassed: false,
    ...(typeof value.checksPassed === 'boolean' ? { recordedChecksPassed: value.checksPassed } : {}),
    ...(typeof value.error === 'string' ? { error: partialText(value.error) } : {}),
    resultCount: rows.length, resultsOmitted: rows.length - selected.length, results: selected.map(partialAbi),
    ...(value.stockPowerService ? { stockPowerService: partialStage(value.stockPowerService) } : {}),
    scope: 'Partial recorded facts only; missing stages are unrecorded, strings/examples may be shortened; omitted checks cannot establish success' };
  // An aggregate bound also covers pretty-print indentation across all nested
  // stages. If needed, drop examples globally while retaining every count/fact.
  if (partialBytes(result) > 1024 * 1024) {
    const omitExamples = item => {
      if (!item || typeof item !== 'object') return;
      if (Array.isArray(item.examples)) { item.examples = []; item.examplesOmitted = item.count; }
      for (const child of Object.values(item)) omitExamples(child);
    };
    omitExamples(result); result.examplesOmittedForByteBound = true;
  }
  return result;
}

function command(executable, args, { timeout = 90000, maxBuffer = 16 * 1024 * 1024 } = {}) {
  return execFileSync(executable, args, { encoding: 'utf8', timeout, maxBuffer,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' } });
}
let gnuVersion;
function gnuReadelf(args) {
  gnuVersion ??= command('readelf', ['--version']);
  if (!/^GNU readelf\b/.test(gnuVersion)) throw new Error('Power independent symbol evidence requires actual GNU readelf');
  return command('readelf', args, { maxBuffer: 32 * 1024 * 1024 });
}
async function checkout(directory, pin, selected, ledger) {
  fs.mkdirSync(directory);
  const git = args => command('git', ['-C', directory, ...args]).trim();
  git(['init', '--quiet']);
  git(['remote', 'add', 'origin', `https://android.googlesource.com/${pin.repository}`]);
  git(['config', 'remote.origin.promisor', 'true']);
  git(['config', 'remote.origin.partialclonefilter', 'blob:none']);
  git(['sparse-checkout', 'init', '--cone']); git(['sparse-checkout', 'set', ...selected]);
  git(['-c', 'protocol.version=2', 'fetch', '--quiet', '--filter=blob:none', '--depth=1', 'origin', pin.revision]);
  git(['checkout', '--quiet', '--detach', 'FETCH_HEAD']);
  if (git(['rev-parse', 'HEAD']) !== pin.revision || git(['rev-parse', 'HEAD^{tree}']) !== pin.tree
      || git(['status', '--porcelain', '--untracked-files=all'])) throw new Error(`Pinned checkout differs: ${pin.repository}`);
  for (const [member, sha] of Object.entries(pin.anchors ?? {})) await ledger.capture(path.join(directory, member), sha);
  const blobs = new Map();
  for (const entry of command('git', ['-C', directory, 'ls-tree', '-rz', '--full-tree', 'HEAD', ...selected], { maxBuffer: 32 * 1024 * 1024 }).split('\0').filter(Boolean)) {
    const match = entry.match(/^(100644|100755) blob ([a-f0-9]{40})\t(.+)$/);
    if (match) blobs.set(match[3], match[2]);
  }
  return { directory, pin, blobs };
}
export async function consume(filename, trees, ndk, ledger) {
  const absolute = fs.realpathSync(filename);
  if (absolute !== filename) {
    const error = new Error('Compiler dependency alias rejected');
    error.compilerDependencyAlias = { requested:filename.slice(0,1024), canonical:absolute.slice(0,1024),
      requestedSha256:digest(filename), canonicalSha256:digest(absolute),
      requestedPathTruncated:filename.length>1024, canonicalPathTruncated:absolute.length>1024, accepted:false };
    throw error;
  }
  for (const tree of trees) if (contained(tree.directory, absolute)) {
    const member = path.relative(tree.directory, absolute), bytes = fs.readFileSync(absolute);
    const blob = createHash('sha1').update(Buffer.from(`blob ${bytes.length}\0`)).update(bytes).digest('hex');
    if (tree.blobs.get(member) !== blob) throw new Error(`Consumed file differs from pinned Git tree: ${member}`);
    return { ...await ledger.capture(absolute), repository: tree.pin.repository, revision: tree.pin.revision, member, gitBlob: blob };
  }
  if (!contained(project, absolute) && !contained(ndk, absolute)) throw new Error(`Unpinned compiler dependency: ${absolute}`);
  return ledger.capture(absolute);
}
export function powerCompileArguments(target, includes, { ndk, ...profile } = {}) {
  if (!path.isAbsolute(ndk ?? '') || path.resolve(ndk) !== ndk) throw new Error('Power compile requires a canonical absolute NDK root');
  // Generate canonical include paths instead of accepting bin/../sysroot depfile aliases.
  return [...compileArguments(target, includes, profile),
    `--sysroot=${path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot')}`];
}
function compile(compiler, args, reports, label, commands) {
  commands.push({ executable: compiler, args });
  const result = spawnSync(compiler, args, { encoding: 'utf8', timeout: 90000, maxBuffer: 2 * 1024 * 1024 });
  const bytes = Buffer.from(`${result.stdout ?? ''}${result.stderr ?? ''}${result.error ? `\n${result.error.message}` : ''}`);
  const filename = `${label}.txt`;
  fs.writeFileSync(path.join(reports, filename), bytes.subarray(-65536));
  return { passed: result.status === 0 && !result.signal && !result.error && bytes.length <= 65536,
    exit: result.status, signal: result.signal, error: result.error?.message ?? null, diagnostic: filename, logTruncated: bytes.length > 65536 };
}
function inspect(filename, target, name = null, source = {}) {
  const bytes = fs.readFileSync(filename);
  const abi = inspectElfIdentity(bytes, target, 3);
  let symbols;
  try { symbols = powerElfEvidence(bytes, gnuReadelf(['--wide', '--section-headers', '--dynamic', '--dyn-syms', '--version-info', filename])); }
  catch (error) {
    if (error.powerElfMismatch) error.powerElfMismatch.input = {filename,bytes:bytes.length,sha256:digest(bytes),abi,name};
    throw error;
  }
  if (name && name !== 'ld-android.so' && symbols.soname !== name) throw new Error(`Unexpected SONAME: ${name}`);
  const { toolsReadelf: _ignored, ...provenance } = source;
  return { path: filename, name, abi, sha256: digest(bytes), ...symbols, ...provenance };
}
function staticSymbols(filename) {
  return powerElfEvidence(fs.readFileSync(filename), gnuReadelf(['--wide', '--section-headers', '--dynamic', '--symbols', '--version-info', filename]), { table: '.symtab' });
}
async function staticEvidence({ tools, ndk, directory, target, linkInputs, extraction, executable, ledger, reports, label }) {
  const ar = path.join(tools, 'llvm-ar');
  const abi = `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`;
  const records = parseArchiveExtractions(fs.readFileSync(extraction, 'utf8'));
  if (fs.statSync(extraction).size > 65536) throw new Error('Unbounded archive extraction report');
  fs.copyFileSync(extraction, path.join(reports, `${label}-extractions.txt`));
  const builtins = linkInputs.find(item => item.role === 'builtins');
  const names = command(ar, ['t', builtins.filename]).trimEnd().split('\n');
  const inputs = linkInputs.filter(item => item.role !== 'builtins').map(item => {
    const symbols = staticSymbols(item.filename);
    return { ...item, abi, member: path.relative(ndk, item.filename), symbols,
      definitions: symbols.definitions, imports: symbols.allVersionedImports };
  });
  for (const [index, member] of [...new Set(records.map(item => item.member))].entries()) {
    const references = records.filter(item => item.member === member);
    if (references.some(item => path.resolve(item.archive) !== builtins.filename) || names.filter(name => name === member).length !== 1) throw new Error('Unverified archive extraction');
    const bytes = execFileSync(ar, ['p', builtins.filename, member], { timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
    inspectElfIdentity(bytes, target, 1);
    const filename = path.join(directory, `${label}-extracted-${index}.o`); fs.writeFileSync(filename, bytes);
    const symbols = staticSymbols(filename), definitions = symbols.definitions;
    if (!references.every(record => definitions.some(def => def.name === record.symbol && ['GLOBAL', 'WEAK'].includes(def.binding)))) throw new Error('Extracted member lacks its claimed definition');
    inputs.push({ role: 'extracted-builtins', member: `${path.relative(ndk, builtins.filename)}(${member})`,
      abi, sha256: digest(bytes), archiveSha256: builtins.sha256, verified: builtins.verified, references, definitions, symbols,
      imports: symbols.allVersionedImports });
  }
  for (const input of linkInputs) await ledger.capture(input.filename, input.sha256);
  const finalSymbols = staticSymbols(executable);
  return { inputs, finalSymbols, finalDefinitions: finalSymbols.definitions,
    allInputsVerified: linkInputs.every(item => item.verified) && inputs.every(item => validPowerEvidence(item.symbols))
      && validPowerEvidence(finalSymbols), extractionSha256: localHash(extraction) };
}
async function builtinsInput(compiler, ndk, target, ledger) {
  const filename = command(compiler, ['-target', target.target, '--print-libgcc-file-name']).trim();
  if (!contained(ndk, filename) || fs.readFileSync(filename).subarray(0, 8).toString() !== '!<arch>\n') throw new Error('Expected the actual pinned compiler archive');
  return { role: 'builtins', filename, ...await ledger.capture(filename, ndkLinkPins[target.arch].builtins), verified: true };
}
async function atomicsControl({ compiler, tools, ndk, target, includes, directory, reports, commands, providers, catalogs, consumeDependency, ledger }) {
  const source = path.join(directory, 'atomic-control.cpp'); fs.writeFileSync(source, atomicControlSource);
  const result = { sourceSha256: digest(atomicControlSource), results: [], passed: false, runtimeExecuted: false };
  const builtins = await builtinsInput(compiler, ndk, target, ledger);
  for (const api of [29, 30]) {
    const pair = { api, profiles: [], passed: false }; result.results.push(pair);
    for (const profile of ['toolchain-default', 'armv8-baseline']) {
      const label = `arm64-atomic-${api}-${profile}`, object = path.join(directory, `${label}.o`), ir = `${object}.ll`, depfile = `${object}.d`;
      const flags = powerCompileArguments(target, [includes[0]], { ndk, api, atomics: profile }).filter(flag => flag !== '-g');
      const control = { profile, path: path.join(directory, `${label}.so`), linked: false }; pair.profiles.push(control);
      control.attempts = [
        ['compile', [...flags, '-MD', '-MF', depfile, '-c', source, '-o', object]],
        ['ir', [...flags, '-S', '-emit-llvm', source, '-o', ir]],
        ['driver', [...flags, '-###', '-c', source, '-o', object]],
      ].map(([role, args]) => compile(compiler, args, reports, `${label}-${role}`, commands));
      if (!control.attempts.every(item => item.passed)) continue;
      inspectElfIdentity(fs.readFileSync(object), target, 1);
      for (const filename of parseDepfile(fs.readFileSync(depfile, 'utf8'))) if (filename !== source) await consumeDependency(filename);
      const symbols = staticSymbols(object);
      const disassembly = command(path.join(tools, 'llvm-objdump'), ['--disassemble', '--no-show-raw-insn', object]);
      const irText = fs.readFileSync(ir, 'utf8');
      if (disassembly.length > 65536 || irText.length > 65536) throw new Error('Unbounded atomics evidence');
      fs.writeFileSync(path.join(reports, `${label}-disassembly.txt`), disassembly); fs.writeFileSync(path.join(reports, `${label}.ll`), irText);
      control.codegen = evaluateAtomicCodegen({ profile, ir: irText, disassembly, symbols,
        driver: fs.readFileSync(path.join(reports, `${label}-driver.txt`), 'utf8') });
      if (!control.codegen.passed) continue;
      const extraction = path.join(directory, `${label}-extractions.tsv`);
      const args = ['-target', target.target, '-nostdlib', '-nostartfiles', '-nodefaultlibs', '-unwindlib=none', '-shared',
        '-Wl,--no-as-needed', '-Wl,--no-undefined', '-Wl,--allow-shlib-undefined', '-Wl,-z,now', `-Wl,-soname,${label}.so`,
        object, ...providers.filter(item => item.name !== 'ld-android.so').map(item => item.path), builtins.filename,
        `-Wl,--why-extract=${extraction}`, '-o', control.path];
      control.link = compile(compiler, args, reports, `${label}-link`, commands);
      if (!control.link.passed) continue;
      control.linked = true; control.executable = inspect(control.path, target, `${label}.so`);
      control.staticLinkEvidence = await staticEvidence({ tools, ndk, directory, target, linkInputs: [builtins], extraction,
        executable: control.path, ledger, reports, label });
      control.strictFinalClosure = strictClosure([control.executable], providers);
      control.strictStaticClosure = strictClosure([
        { path: `object:${label}.o`, ...symbols },
        ...control.staticLinkEvidence.inputs.map(input => ({ path: `object:ndk:${input.member}`, ...input.symbols })),
      ], providers, { linkNeeded: providers.filter(item => item.name !== 'ld-android.so').map(item => item.name) });
      control.qBionicAudit = auditQbionicImports([control.executable,
        ...control.staticLinkEvidence.inputs.map(input => ({ path: `ndk:${input.member}`, abi: control.executable.abi, allVersionedImports: input.imports })),
        ...providers], providers, catalogs);
    }
    pair.linkProof = evaluateAtomicLinkPair(pair.profiles[0], pair.profiles[1]);
    pair.passed = pair.profiles.every(item => item.codegen?.passed) && pair.linkProof.passed
      && pair.profiles[1]?.strictFinalClosure?.passed && pair.profiles[1]?.strictStaticClosure?.passed;
  }
  result.passed = result.results.length === 2 && result.results.every(item => item.passed);
  return result;
}

export function assertStockXmlProvider(entry, target) {
  if (target.arch === stockXmlProvider.arch && entry.name === stockXmlProvider.name
      && Object.entries(stockXmlProvider).some(([key, value]) => key !== 'arch' && entry[key] !== value)) {
    throw new Error('Stock Power libxml2 provider differs from the recorded fixed-ROM cache/source identity');
  }
}
async function cachedRuntimeProvider(entry, target, ledger) {
  assertStockXmlProvider(entry, target);
  const root = entry.cache === 'runtime' ? runtimeRoot : entry.cache === 'donor-vintf' ? vintfRoot : null;
  if (!root) throw new Error('Unknown Power runtime provider cache');
  const filename = cacheMember(root, entry.path);
  const input = await ledger.capture(filename, entry.sha256);
  if (input.bytes !== entry.bytes) throw new Error(`Provider size differs from verified manifest: ${entry.name}`);
  const provider = inspect(filename, target, entry.name, { source: entry.source, sourceRole: entry.sourceRole,
    sourceRomVersion: entry.sourceRomVersion, cache: entry.cache, member: entry.path, bytes: input.bytes });
  if (provider.sha256 !== input.sha256 || entry.name === 'libc++.so' && provider.sha256 !== qCxxProviderPins[target.arch]
      || qBionicPins[provider.abi][entry.name] && provider.sha256 !== qBionicPins[provider.abi][entry.name]) {
    throw new Error(`Provider identity mismatch: ${entry.name}`);
  }
  return provider;
}

// Pure orchestration seam: callbacks perform hosted-only inspection. A cached
// read/identity failure propagates; it must never trigger a different provider.
// The cache catalog is broader than the bridge's already selected closure.
export async function stockServiceClosure({ service, providers, candidates, loadCached, loadVendor }) {
  const index = (rows, label) => {
    const result = new Map();
    for (const item of rows) {
      if (!/^[A-Za-z0-9_.@+-]+\.so$/.test(item?.name ?? '') || result.has(item.name)) {
        throw new Error(`Invalid or ambiguous stock Power ${label} SONAME`);
      }
      result.set(item.name, item);
    }
    return result;
  };
  const selected = index(providers, 'selected provider'), cached = index(candidates, 'cached provider');
  if (!service.needed.includes('android.hardware.power-V1-ndk_platform.so')) throw new Error('Selected stock Power service lacks its expected real AIDL V1 provider');
  const pending = [service], seen = new Set();
  while (pending.length) {
    const elf = pending.shift(); if (seen.has(elf.path)) continue; seen.add(elf.path);
    for (const name of elf.needed) {
      if (!/^[A-Za-z0-9_.@+-]+\.so$/.test(name)) throw new Error('Invalid stock Power DT_NEEDED');
      if (!selected.has(name)) {
        const entry = cached.get(name);
        selected.set(name, entry ? await loadCached(entry) : await loadVendor(name));
      }
      const provider = selected.get(name);
      if (!provider || provider.name !== name || provider.abi !== service.abi
          || name !== 'ld-android.so' && provider.soname !== name) throw new Error(`Stock Power provider identity differs: ${name}`);
      pending.push(provider);
    }
  }
  const closure = strictClosure([service], [...selected.values()]);
  const used = new Set(closure.libraries.map(item => item.path));
  const inputs = [...selected.values()].filter(item => used.has(item.path)).map(item => ({
    name: item.name, filename: item.path, abi: item.abi, sha256: item.sha256, bytes: item.bytes,
    source: item.source, sourceRole: item.sourceRole, sourceRomVersion: item.sourceRomVersion,
    cache: item.cache ?? 'base-vendor-image', member: item.member,
  }));
  // The bounded projection already retains `provider`; identify this concrete
  // formerly missing input even when only three input/library examples fit.
  const xml = inputs.find(item => item.name === stockXmlProvider.name);
  return { ...closure, inputs, ...(xml ? { provider: { role: 'stock-libxml2-provider', ...xml } } : {}) };
}

// No mount, emulator or service execution. Use the same checksum-verified
// R runtime/Q donor selection as the bridge, including its unused candidates,
// before extracting any exact vendor-only dependency to the hosted workdir.
export async function stockServiceAudit({ work, providers, candidates, target, ledger }) {
  assertHosted(); assertWork(work);
  if (target.arch !== 'arm64') throw new Error('Only the observed stock ARM64 Power service is selected');
  const rom = JSON.parse(fs.readFileSync(path.join(project, 'roms.json'))).find(item => item.role === 'base');
  const key = extractorKey(), directory = vendorCacheDirectory(path.join(project, '.rom-cache'), rom, key);
  await ledger.capture(path.join(directory, 'ready.json'));
  const ready = JSON.parse(fs.readFileSync(path.join(directory, 'ready.json')));
  const imageEvidence = await ledger.capture(path.join(directory, 'vendor.img'), ready.sha256);
  const cached = await readVendorCache(directory, rom, key);
  if (!cached) throw new Error('The unchanged, checksum-verified fixed vayu vendor cache is required for the actual Power service audit');
  for (const member of ['source.json', 'zip-entries.txt', 'vendor.transfer.list']) await ledger.capture(path.join(directory, 'metadata', member));
  const extract = async (member, name) => {
    if (!/^\/(?:bin\/hw\/[A-Za-z0-9_.@+-]+|lib64\/[A-Za-z0-9_.@+-]+\.so)$/.test(member)) throw new Error('Unsafe stock vendor member');
    const filename = path.join(work, `stock-${name}`);
    command('debugfs', ['-R', `dump ${member} ${filename}`, cached.image]);
    const input = await ledger.capture(filename);
    const provider = inspect(filename, target, name.endsWith('.so') ? name : null,
      { source: `/vendor${member}`, sourceRole: 'base', sourceRomVersion: rom.version, member, bytes: input.bytes });
    if (provider.sha256 !== input.sha256) throw new Error(`Stock vendor member changed during inspection: ${member}`);
    return provider;
  };
  const service = await extract('/bin/hw/android.hardware.power-service', 'power-service');
  const closure = await stockServiceClosure({ service, providers, candidates,
    loadCached: entry => cachedRuntimeProvider(entry, target, ledger),
    loadVendor: name => extract(`/lib64/${name}`, name) });
  return { ...closure, service: { source: service.source, abi: service.abi, sha256: service.sha256, needed: service.needed },
    vendorReadySha256: localHash(path.join(directory, 'ready.json')),
    vendorImageSha256: imageEvidence.sha256, noServiceExecution: true };
}

export async function crossBuild({ reports, work, ledger }) {
  assertHosted({ output: reports }); assertWork(work);
  const result = { profile: 'API30 declaration diagnostic; API29 CRT/Q std::__1 and bionic; real R Binder/logging/private loader',
    precedent, ndkRevision, results: [], consumedSources: [], commands: [], checksPassed: false, serviceExecuted: false };
  try {
    result.reviewedHelpers = await captureReviewedHelpers(ledger);
    const sdk = process.env.ANDROID_HOME ?? process.env.ANDROID_SDK_ROOT ?? '/usr/local/lib/android/sdk';
    const ndk = path.join(sdk, 'ndk', ndkRevision), tools = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin'), compiler = path.join(tools, 'clang++');
    const properties = await ledger.capture(path.join(ndk, 'source.properties'));
    const text = fs.readFileSync(properties.filename, 'utf8');
    if (!/^Pkg\.Revision\s*=\s*27\.2\.12479018\s*$/m.test(text)) throw new Error('Exact NDK revision unavailable');
    const compilerHash = await fileHash(compiler);
    // The NDK compiler path is an official symlink in some SDK installations;
    // pin the canonical shipped ELF and retain its exact command spelling.
    await ledger.capture(fs.realpathSync(compiler), 'a871130d810536f7bb924c8aeaff57c66de27bed9b13d0ccafba25fdcc8bd02d');
    const version = command(compiler, ['--version']);
    if (compilerHash !== 'a871130d810536f7bb924c8aeaff57c66de27bed9b13d0ccafba25fdcc8bd02d'
        || !version.includes('based on r522817c') || !version.includes(pins.compilerRt.revision)) throw new Error('Reviewed compiler identity mismatch');
    result.compiler = { sha256: compilerHash, version: version.trim() };
    const cxx = await checkout(path.join(work, 'q-libcxx'), pins.libcxxQ, ['include'], ledger);
    const snapshot = await checkout(path.join(work, 'vndk30'), pins.snapshot, ['arm/include', 'arm64/include'], ledger);
    const consumeDependency = async filename => { const evidence = await consume(filename, [cxx, snapshot], ndk, ledger); result.consumedSources.push(evidence); };
    // Cache readers are called only after the host guard. Keep all original
    // files in the ledger, including manifests, before compile/link attempts.
    await captureCache(runtimeRoot, ledger); await captureCache(vintfRoot, ledger);
    const runtime = await verifiedRuntimeInputs(), donor = await verifiedVintfInputs();
    for (const target of targets) {
      const item = { arch: target.arch, translationUnits: [], generatedBindings: [], linked: false, api29Controls: [] }; result.results.push(item);
      try {
        const directory = path.join(work, target.arch); fs.mkdirSync(directory);
        const includes = [path.join(cxx.directory, 'include'), ...collectIncludeRoots(path.join(snapshot.directory, target.arch, 'include'))];
        const flags = powerCompileArguments(target, includes, { ndk, api: 30, atomics: target.arch === 'arm64' ? 'armv8-baseline' : 'toolchain-default' });
        for (const [member, sha] of Object.entries(generatedFiles)) await ledger.capture(path.join(snapshot.directory, target.arch, member), sha);
        const candidates = selectRuntimeCandidates(runtime.files, donor.files, target);
        const providers = new Map();
        const roots = ['android.hardware.power@1.0.so', 'android.hardware.power@1.1.so', 'android.hardware.power@1.2.so',
          'android.hardware.power@1.3.so', 'android.hardware.power-V1-ndk_platform.so', 'libbinder_ndk.so', 'libhidlbase.so',
          'libutils.so', 'liblog.so', 'libc++.so', 'libc.so', 'libm.so', 'libdl.so', 'ld-android.so'];
        const pending = [...roots];
        while (pending.length) {
          const name = pending.shift(); if (providers.has(name)) continue;
          const entry = candidates.selected.find(item => item.name === name);
          if (!entry) throw new Error(`Real runtime provider is unavailable: ${target.arch}/${name}`);
          const provider = await cachedRuntimeProvider(entry, target, ledger);
          providers.set(name, provider); pending.push(...provider.needed);
        }
        const all = [...providers.values()], qProviders = all.filter(item => ['libc.so', 'libm.so', 'libdl.so', 'ld-android.so'].includes(item.name));
        item.binder30Preflight = verifyBinder30Exports(providers.get('libbinder_ndk.so'), target);
        item.privateLoaderProxyAudit = verifyPrivateLoaderProxy(providers.get('libdl_android.so'), providers.get('ld-android.so'), target);
        item.providerClosure = strictClosure(roots.map(name => providers.get(name)), all);
        const binding = providers.get('android.hardware.power-V1-ndk_platform.so');
        item.stockBindingClosure = strictClosure([binding], all);
        item.stockBindingVintfImportRetained = binding.allVersionedImports.some(item => item.name === 'AIBinder_markVintfStability' && item.version === 'LIBBINDER_NDK30' && !item.weak);
        if (!item.binder30Preflight.passed || !item.stockBindingVintfImportRetained) throw new Error('Actual R Binder NDK30/AIDL VINTF preflight failed');
        const catalogs = { api29: [], api30: [] }, triple = target.arch === 'arm' ? 'arm-linux-androideabi' : 'aarch64-linux-android';
        for (const api of [29, 30]) for (const name of ['libc.so', 'libm.so', 'libdl.so']) {
          const filename = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib', triple, String(api), name);
          await ledger.capture(filename); catalogs[`api${api}`].push(...inspect(filename, target, name).exports);
        }
        const units = ['core.cpp', 'android.cpp', 'service.cpp'].map(name => ({ name, filename: path.join(project, 'compat/hal-power-adapter', name), generated: false }));
        units.push({ name: 'IPower.cpp', filename: path.join(snapshot.directory, target.arch, aidlGeneratedRoot, 'android/hardware/power/IPower.cpp'), generated: true });
        for (const unit of units.filter(item => ['android.cpp', 'IPower.cpp'].includes(item.name))) {
          const attempt = compile(compiler, [...powerCompileArguments(target, includes, { ndk }), '-c', unit.filename, '-o', path.join(directory, `api29-${unit.name}.o`)], reports, `${target.arch}-api29-${unit.name}`, result.commands);
          item.api29Controls.push({ ...attempt, ...evaluateApi29Control(fs.readFileSync(path.join(reports, attempt.diagnostic), 'utf8'), attempt) });
        }
        item.api29RejectionControlsPassed = item.api29Controls.length === 2 && item.api29Controls.every(item => item.passed);
        if (target.arch === 'arm64') {
          item.atomics = await atomicsControl({ compiler, tools, ndk, target, includes, directory, reports, commands: result.commands, providers: qProviders, catalogs, consumeDependency, ledger });
          if (!item.atomics.passed) throw new Error('ARM64 API29/API30 default-negative and baseline atomic controls failed');
        }
        for (const unit of units) {
          const object = path.join(directory, `${unit.name}.o`), depfile = `${object}.d`;
          const attempt = compile(compiler, [...flags, '-MD', '-MF', depfile, '-c', unit.filename, '-o', object], reports, `${target.arch}-${unit.name}`, result.commands);
          const evidence = { name: unit.name, sourceSha256: localHash(unit.filename), object, ...attempt };
          (unit.generated ? item.generatedBindings : item.translationUnits).push(evidence);
          if (!attempt.passed) continue;
          evidence.abi = inspectElfIdentity(fs.readFileSync(object), target, 1); evidence.sha256 = localHash(object);
          evidence.symbols = staticSymbols(object);
          if ([...evidence.symbols.imports, ...evidence.symbols.exports].some(name => name.includes('__ndk1'))) throw new Error('NDK C++ ABI alias is prohibited');
          if (unit.generated && !evidence.symbols.imports.includes('AIBinder_markVintfStability')) throw new Error('Official generated VINTF import was lost');
          for (const filename of parseDepfile(fs.readFileSync(depfile, 'utf8'))) await consumeDependency(filename);
          evidence.validated = true;
        }
        item.translationUnitsCompiled = item.translationUnits.length === 3 && item.translationUnits.every(item => item.passed && item.validated);
        item.generatedBindingsCompiled = item.generatedBindings.length === 1 && item.generatedBindings.every(item => item.passed && item.validated);
        const compiled = [...item.translationUnits, ...item.generatedBindings];
        if (!item.translationUnitsCompiled || !item.generatedBindingsCompiled) throw new Error('Actual Android translation-unit compile incomplete');
        if (!compiled.some(item => [...item.symbols.imports, ...item.symbols.exports].some(name => name.includes('St3__1')))) {
          throw new Error('Q std::__1 platform ABI was not observed');
        }
        const objects = compiled.map(unit => ({ path: `object:${unit.name}`, abi: unit.abi, ...unit.symbols }));
        const actualLinkProviders = all.filter(item => item.name !== 'ld-android.so' && item.name !== 'android.hardware.power-V1-ndk_platform.so');
        const linkNeeded = actualLinkProviders.map(item => item.name);
        const crtRoot = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib', triple, '29');
        const linkInputs = [await builtinsInput(compiler, ndk, target, ledger)];
        for (const [role, member] of [['crtBegin', 'crtbegin_dynamic.o'], ['crtEnd', 'crtend_android.o']]) {
          const filename = path.join(crtRoot, member); inspectElfIdentity(fs.readFileSync(filename), target, 1);
          linkInputs.push({ role, filename, ...await ledger.capture(filename, ndkLinkPins[target.arch][role]), verified: true });
        }
        const executable = path.join(directory, 'vayu.power-hidl-bridge'), extraction = `${executable}-extractions.tsv`;
        const args = [...manualLinkArguments(target), linkInputs.find(item => item.role === 'crtBegin').filename,
          ...compiled.map(item => item.object), ...actualLinkProviders.map(item => item.path),
          linkInputs.find(item => item.role === 'builtins').filename, linkInputs.find(item => item.role === 'crtEnd').filename,
          `-Wl,--why-extract=${extraction}`, '-o', executable];
        item.link = compile(compiler, args, reports, `${target.arch}-service-link`, result.commands);
        item.objectClosure = strictClosure(objects, all, { linkNeeded });
        const proxy = providers.get('libdl_android.so');
        item.qBionicAudits = { object: auditQbionicImports(objects, qProviders, catalogs), transitive: auditQbionicImports([...objects, ...all], qProviders, catalogs, proxy) };
        if (!item.link.passed) throw new Error('Real Power service link failed');
        item.linked = true; const final = inspect(executable, target);
        item.finalElf = { sha256: final.sha256, bytes: fs.statSync(executable).size, abi: final.abi, needed: final.needed };
        item.finalClosure = strictClosure([final], all);
        item.staticLinkEvidence = await staticEvidence({ tools, ndk, directory, target, linkInputs, extraction, executable, ledger, reports, label: target.arch });
        item.objectLinkResolution = explainPowerStaticGaps(item.objectClosure, { abi: final.abi, linkPassed: true, inputs: item.staticLinkEvidence.inputs,
          finalSymbols: item.staticLinkEvidence.finalSymbols, finalElf: final, finalImports: final.allVersionedImports });
        item.strictStaticClosure = strictClosure([...objects, ...item.staticLinkEvidence.inputs.map(input => ({
          path: `object:ndk:${input.member}`, ...input.symbols,
        }))], all, { linkNeeded });
        item.qBionicAudits.static = auditQbionicImports(item.staticLinkEvidence.inputs.map(input => ({ path: `ndk:${input.member}`, abi: final.abi, allVersionedImports: input.imports })), qProviders, catalogs);
        item.qBionicAudits.final = auditQbionicImports([final, ...all], qProviders, catalogs, proxy);
        if (target.arch === 'arm64') {
          const forbidden = name => /^__aarch64_(?:cas|swp|ldadd|ldclr|ldeor|ldset)\d+_/.test(name)
            || ['memfd_create', '__aarch64_have_lse_atomics', '__aarch64_cpu_features', '__init_cpu_features', '__init_cpu_features_resolver', 'init_have_lse_atomics'].includes(name);
          const references = [...final.allVersionedImports, ...item.staticLinkEvidence.finalDefinitions,
            ...compiled.flatMap(item => item.symbols.allVersionedImports), ...item.staticLinkEvidence.inputs.flatMap(item => [...item.definitions, ...item.imports])].filter(item => forbidden(item.name));
          item.baselineFinal = { passed: references.length === 0, references };
          result.stockPowerService = await stockServiceAudit({ work, providers: all, candidates: candidates.selected, target, ledger });
        }
      } catch (error) {
        item.error = String(error.stack ?? error).slice(-8192);
        if (error.powerElfMismatch) item.rejectedElfDiagnostic = error.powerElfMismatch;
        if (error.compilerDependencyAlias) item.rejectedCompilerDependency = error.compilerDependencyAlias;
      }
    }
    result.checksPassed = bothAbiPassed(result.results) && result.stockPowerService?.passed === true;
  } catch (error) { result.error = String(error.stack ?? error).slice(-8192); }
  result.consumedSources = [...new Map(result.consumedSources.map(item => [item.filename, item])).values()];
  result.gnuReadelfVersion = gnuVersion?.trim() ?? null;
  return compactAuditEvidence(result);
}
