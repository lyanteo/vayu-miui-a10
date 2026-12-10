import * as fs from 'node:fs';
import * as path from 'node:path';
import { createReadStream } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { parseReadelf } from './native-audit.mjs';
import { parseElf, classifyElfScope, elfHeaderEvidence } from './framework-sphal-routing-elf.mjs';
import { RomTree, auditHostPrerequisites, readRomProperty, parseLdConfig, selectLdConfig, stageFile, finishStagedSymlinks,
  namespaceClosure, propertyArea, fixtureProperties } from './rom-namespace-audit.mjs';
import { requireRelocatedRunner, inputSpecs, decodeSourceReports, readOnlyMountEvidence, confinedInput, mutationPath,
  conditionalScenarios, canonicalModel, RELOCATED_PINS } from './relocated-namespace-audit.mjs';
import { ALLOCATION_PINS } from './logical-avb-allocation.mjs';
import { PINS, GATES, ABIS, project, digest, safeFixtureNames, authenticateHistory, manifestDeclarations, publicLibraries,
  rootObligations, analyzeRoots, fixtureEvidence, fixtureRequestLabel, negativeFixturePassed, persistReports } from './framework-sphal-routing.mjs';
import { OwnedOutputRoot, OutputBudget, outputError, boundedEvidenceBytes, SELECTED_ELF_INVENTORY,
  persistSelectedElfInventory, verifySelectedElfInventory } from './framework-sphal-routing-output.mjs';

const prefix = 'framework-sphal-routing';
const input = path.join(project, `${prefix}-input`), reports = path.join(project, `${prefix}-reports`), evidence = path.join(project, `${prefix}-evidence`);
const MiB = 1024 * 1024;
const parserFunctions = { parseElf, classifyElfScope, elfHeaderEvidence };
const environment = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C' };
let outputContext;
function boundary(bytes = 0) {
  if (!outputContext) throw new Error('Guarded output/work context is required');
  if (process.cwd() !== project) throw new Error('Exact current working directory required at every hosted boundary');
  outputContext.report.assert(); outputContext.evidence.assert(); outputContext.temp.assert(); outputContext.work?.assert();
  outputContext.evidence.headroom(bytes);
}

export function requireSphalRunner(env = process.env, platform = process.platform, arch = process.arch, uid = process.geteuid?.(), realpath = fs.realpathSync) {
  requireRelocatedRunner(env, platform, arch, uid);
  if (realpath(project) !== project || realpath(env.GITHUB_WORKSPACE) !== project || realpath(env.RUNNER_TEMP) !== env.RUNNER_TEMP
    || env.RUNNER_TEMP === project || env.RUNNER_TEMP.startsWith(`${project}/`)) throw new Error('Canonical exact workspace and separate canonical private runner temp required');
  return true;
}
export function validateParserFunctions(functions = parserFunctions) {
  for (const [name, pin] of Object.entries(PINS.elfFunctionPins)) if (typeof functions[name] !== 'function' || digest(functions[name].toString()) !== pin) throw new Error(`Frozen ELF table parser function differs: ${name}`);
  return true;
}
export function stableMetadata(stat) {
  return Object.fromEntries(['dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtimeNs', 'ctimeNs', 'birthtimeNs'].map(key => [key, String(stat[key])]));
}
function readNoAtime(filename) {
  if (outputContext) { boundary(); outputContext.budget.beforeRead(fs.statSync(filename).size); }
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOATIME);
  try { return fs.readFileSync(fd); } finally { fs.closeSync(fd); }
}
async function hashNoAtime(filename) {
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOATIME), hash = createHash('sha256');
  try { for await (const chunk of createReadStream(filename, { fd, autoClose: false })) hash.update(chunk); }
  finally { fs.closeSync(fd); }
  return hash.digest('hex');
}
function tool(host, name) {
  if (outputContext) boundary();
  const entry = host.tools[name];
  if (entry?.status !== 'verified' || !path.isAbsolute(entry.realPath ?? '')) throw new Error(`Verified host tool required: ${name}`);
  return entry.realPath;
}
function saveEvidence(name, value, options = {}) {
  boundary();
  const bytes = boundedEvidenceBytes(value, outputContext.budget, outputContext.budget.limits.fileBytes, options);
  outputContext.budget.check(bytes.length + 1024); boundary(bytes.length + 1024);
  outputContext.evidence.write(`${name}.gz`, gzipSync(bytes), { maximum: 128 * MiB });
  return { filename: `${name}.gz`, bytes: bytes.length, sha256: digest(bytes), keptOnGitHub: true };
}
export function saveInventory(report, inventories, failures, output, { partialAfterFailure = false, boundary: outputBoundary = () => {} } = {}) {
  const saved = persistSelectedElfInventory(inventories, output, { boundary: outputBoundary });
  report.inventory = { symbolParser: 2, inspected: inventories.length, evidence: saved.evidence,
    ...(partialAfterFailure ? { partialAfterFailure: true, allElfCoverageComplete: false }
      : { abiCount: 2, entireNativeInventoryScanned: false, unobservedNativeFilesProvenUnused: false }) };
  failures.push(...saved.failures);
  return saved;
}
async function hostTools() {
  const host = await auditHostPrerequisites();
  const filename = ['/usr/sbin/e2fsck', '/sbin/e2fsck'].find(file => fs.existsSync(file));
  if (!filename) throw new Error('e2fsck missing');
  const realPath = fs.realpathSync(filename), stat = fs.statSync(realPath), bytes = readNoAtime(realPath);
  if (!stat.isFile() || !(stat.mode & 0o111) || bytes.subarray(0, 6).toString('hex') !== '7f454c460201' || bytes.readUInt16LE(18) !== 62) throw new Error('x86_64 ELF e2fsck required');
  const version = spawnSync(realPath, ['-V'], { env: environment, encoding: 'utf8', timeout: 10000 });
  if (version.error || version.signal || version.status || !/^e2fsck \d/.test(`${version.stderr}${version.stdout}`)) throw new Error('e2fsck identity failed');
  host.tools.e2fsck = { status: 'verified', realPath, sha256: digest(bytes), version: `${version.stderr}${version.stdout}`.trim() };
  if (!host.ready) throw new Error(`Hosted prerequisites blocked: ${host.blockers.map(item => item.message).join('; ')}`);
  return host;
}

export function checkIndependentElf(elf, text) {
  const parsed = parseReadelf(text), keys = rows => [...new Set(rows.map(item => JSON.stringify([item.name, item.version])))].sort();
  if (JSON.stringify(keys(elf.imports.filter(item => item.binding === 'GLOBAL'))) !== JSON.stringify(keys(parsed.versionedImports))
    || JSON.stringify(keys(elf.exports)) !== JSON.stringify(keys(parsed.versionedExports))
    || JSON.stringify(elf.needed) !== JSON.stringify(parsed.needed) || (elf.soname ?? undefined) !== parsed.soname) {
    throw new Error('Selected ARM ELF binary tables and GNU readelf disagree; no export-label exception or weak-row deletion');
  }
  // The independent text parser deliberately omits undefined WEAK imports.
  // Check every weak name/version row separately against its exact dynsym index.
  const lines = new Map(text.split('\n').flatMap(line => {
    const match = line.match(/^\s*(\d+):.*?\sWEAK\s+\S+\s+UND\s+(\S+)/);
    return match ? [[Number(match[1]), match[2]]] : [];
  }));
  for (const row of elf.imports.filter(item => item.binding === 'WEAK')) {
    const raw = lines.get(row.index);
    if (raw !== `${row.name}${row.version ? `@${row.version}` : ''}`) throw new Error('Independent GNU weak import row differs');
  }
  if (lines.size !== elf.imports.filter(item => item.binding === 'WEAK').length) throw new Error('GNU weak-import coverage differs');
  const rows = new Map(text.split('\n').flatMap(line => {
    const match = line.match(/^\s*(\d+):\s+[0-9a-fA-F]+\s+(\d+|0x[0-9a-fA-F]+)\s+(.+?)\s+(GLOBAL|WEAK|UNIQUE)\s+(DEFAULT|PROTECTED|HIDDEN|INTERNAL)\s+(\S+)\s+(\S+)/);
    if (!match) return [];
    return [[Number(match[1]), { size: Number(match[2]), type: /^<OS specific>:\s*10$/.test(match[3]) ? 'IFUNC' : match[3],
      binding: match[4], visibility: match[5], undefined: match[6] === 'UND', rawName: match[7] }]];
  }));
  for (const symbol of elf.symbols ?? [...elf.imports, ...elf.exports]) {
    const row = rows.get(symbol.index);
    const raw = `${symbol.name}${symbol.version ? `${symbol.undefined === false && symbol.default ? '@@' : '@'}${symbol.version}` : ''}`;
    if (!row || row.rawName !== raw || row.binding !== symbol.binding || row.type !== symbol.type || row.size !== symbol.size
      || row.visibility !== (symbol.visibility ?? 'DEFAULT') || row.undefined !== (symbol.undefined ?? elf.imports.includes(symbol))) throw new Error('Independent GNU symbol kind/binding/visibility/size/definition evidence differs');
  }
  if (elf.symbols && rows.size !== elf.symbols.length) throw new Error('Independent GNU external symbol count differs');
  return true;
}
function elfInspector(tree, host, inventory) {
  const cache = new Map();
  return filename => {
    boundary();
    const file = tree.file(filename); if (!file) return null;
    if (cache.has(file.logical)) return cache.get(file.logical);
    if (file.stat.size > 128 * MiB) throw new Error(`Selected ELF exceeds bound: ${filename}`);
    boundary(); outputContext.budget.beforeRead(file.stat.size);
    const bytes = fs.readFileSync(file.physical);
    if (bytes.subarray(0, 4).toString('hex') !== '7f454c46') return null;
    let elf, gnu;
    try {
      elf = parseElf(bytes);
      if (!elf.dynamicSymbolsAvailable || elf.elfType !== 'DYN') throw new Error(`Auditable shared ELF required: ${filename}`);
      outputContext.budget.check(32 * MiB); outputContext.budget.checkRaw(32 * MiB); boundary(32 * MiB);
      const output = execFileSync(tool(host, 'readelf'), ['--wide', '--dynamic', '--dyn-syms', '--version-info', file.physical], { env: environment, encoding: 'utf8', maxBuffer: 32 * MiB });
      gnu = saveEvidence(`selected-elf-${inventory.length}-readelf.txt`, output);
      checkIndependentElf(elf, output);
    } catch (error) {
      inventory.push({ path: file.logical, sha256: digest(bytes), bytes: bytes.length, header: elfHeaderEvidence(bytes),
        gnu, rejected: true, blocker: String(error.message).slice(0, 400), parsedTables: elf ?? null });
      throw error;
    }
    const item = { ...elf, path: file.logical, sha256: digest(bytes), bytes: bytes.length,
      gnu, runpath: elf.searchPaths.filter(item => item.kind === 'RUNPATH').flatMap(item => item.value.split(':')) };
    cache.set(file.logical, item); inventory.push(item);
    return item;
  };
}
function namesIn(tree, directory, matcher, recursive = false, depth = 0) {
  boundary();
  const resolved = tree.resolve(directory); if (!resolved) return [];
  if (!resolved.stat.isDirectory() || depth > 8) throw new Error('Bounded ROM directory traversal required');
  const result = [];
  for (const name of fs.readdirSync(resolved.physical).sort()) {
    if (!/^[A-Za-z0-9_.+@-]+$/.test(name)) throw new Error('Unsupported ROM directory entry');
    const filename = `${resolved.logical}/${name}`, item = tree.resolve(filename);
    if (!item) continue;
    if (recursive && item.stat.isDirectory()) result.push(...namesIn(tree, filename, matcher, true, depth + 1));
    else if (item.stat.isFile() && matcher.test(name)) result.push(filename);
    if (result.length > 10000) throw new Error('ROM directory inventory exceeds bound');
  }
  return result;
}
async function sources(report) {
  const records = [];
  for (const pin of PINS.sources) {
    boundary(MiB); outputContext.budget.check(MiB); outputContext.budget.checkRaw(MiB);
    const url = `https://android.googlesource.com/platform/${pin.repository}/+/refs/tags/${PINS.referenceRevision}/${pin.member}?format=TEXT`;
    const response = await fetch(url, { signal: AbortSignal.timeout(30000) });
    if (!response.ok) throw new Error(`Pinned caller source HTTP ${response.status}: ${pin.id}`);
    const encoded = await response.text(); if (encoded.length > MiB) throw new Error('Caller source exceeds bound');
    const bytes = Buffer.from(encoded, 'base64'), text = bytes.toString();
    if (digest(bytes) !== pin.sha256 || pin.anchors.some(anchor => !text.includes(anchor))) throw new Error(`Pinned caller source or anchors differ: ${pin.id}`);
    records.push({ ...pin, url, evidence: saveEvidence(`source-${pin.id}.txt`, text),
      anchorsObserved: pin.anchors.map(anchor => ({ text: anchor, lines: text.split('\n').flatMap((line, index) => line.includes(anchor) ? [index + 1] : []) })) });
  }
  report.sourceReferences = { revision: PINS.referenceRevision, matchesDonorBuild: false, records };
}

function callerEvidence(tree, inspect, directory) {
  const files = ['libEGL.so', 'libui.so', 'libhidltransport.so', 'libhidlbase.so', 'libvndksupport.so', 'libvulkan.so', 'libhardware.so'];
  return files.map(name => {
    boundary();
    const filename = `/system/${directory}/${name}`, elf = inspect(filename);
    if (!elf) return { path: filename, available: false, actualCallerProven: false };
    const file = tree.file(filename); boundary(); outputContext.budget.beforeRead(file.stat.size);
    const bytes = fs.readFileSync(file.physical);
    const imports = elf.imports.filter(item => /android_load_sphal_library|android_get_exported_namespace|android_dlopen_ext|hw_get_module/.test(item.name));
    const strings = ['ro.hardware.egl', 'ro.hardware.vulkan', 'HIDL_FETCH_', 'android.hardware.graphics.mapper@2.0', 'android.hardware.graphics.mapper@3.0', 'sphal']
      .map(value => ({ value, offset: bytes.indexOf(value) })).filter(item => item.offset >= 0);
    return { path: elf.path, sha256: elf.sha256, available: true, imports, strings,
      symbolAndStringPresenceOnly: true, callsiteReachabilityOrArgumentsProven: false, actualCallerProven: false };
  });
}

export function isolatedCommand(root, abi, host, args) {
  return { file: tool(host, 'unshare'), args: ['--mount', '--propagation', 'private', '--net', '--pid', '--fork', '--kill-child',
    `--mount-proc=${path.join(root, 'proc')}`, tool(host, 'chroot'), '--userspec=65534:65534', root, '/audit-qemu', '-strace',
    `/system/bin/${abi.linker}`, '/system/bin/framework-sphal-routing-probe', ...args], env: { ...environment } };
}
export function evaluateFixtureRun(run, { args, expected, scenario, mode, mutationSha256, originalSha256, candidateSha256, versionRequest, neededRequest }) {
  const observed = fixtureEvidence(run, expected);
  const props = { 'ro.vndk.version': '30', 'ro.build.version.sdk': '29', 'ro.boot.product.hardware.sku': scenario.bootAssumption.state === 'value' ? scenario.bootAssumption.value : '' };
  const propertyObserved = Object.entries(props).every(([name, value]) => (run.stdout ?? '').includes(`SPHAL_ROUTING_PROPERTY ${name}=${value}\n`)
    && (run.stdout ?? '').includes(`SPHAL_ROUTING_PRESENT ${name}=${name === 'ro.boot.product.hardware.sku' && scenario.bootAssumption.state === 'absent' ? 0 : 1}\n`));
  const shaObserved = (run.stdout ?? '').includes(`SPHAL_ROUTING_SYNTHETIC_SHA256 ${args[8]}\n`);
  const selectedVersionObserved = args[7] === 'none' || (run.stdout ?? '').includes(`SPHAL_ROUTING_IDENTITY observed-version-provider ${args[7]}\n`);
  const metadataObserved = (run.stdout ?? '').includes(`SPHAL_ROUTING_CONTROL ${mode} ${mutationSha256}\n`)
    && (run.stdout ?? '').includes(`SPHAL_ROUTING_REQUEST ${args[0]} ${fixtureRequestLabel({ versionRequest, neededRequest })}\n`);
  return { ...observed, propertyObserved, syntheticShaObserved: shaObserved, selectedVersionObserved, metadataObserved,
    passed: mode !== 'candidate' ? negativeFixturePassed(run, { mode, expected, object: args[0], mutationSha256, originalSha256, candidateSha256, versionRequest, neededRequest })
      && propertyObserved && observed.configObserved && (!neededRequest || shaObserved && args[8] === neededRequest.syntheticSha256)
      : observed.passed && propertyObserved && shaObserved && selectedVersionObserved && metadataObserved };
}
function runFixture(root, abi, host, baseArgs, expected, scenario, mode, report, control) {
  boundary(8 * MiB); outputContext.budget.check(8 * MiB); outputContext.budget.checkRaw(8 * MiB);
  if (digest(readNoAtime(mutationPath(root, baseArgs[0]))) !== baseArgs[8]) throw new Error('Staged synthetic object bytes changed before execution');
  const configPath = mutationPath(root, '/system/etc/ld.config.30.txt');
  if (digest(readNoAtime(configPath)) !== control.mutationSha256) throw new Error('Staged config bytes changed before execution');
  const args = [...baseArgs, mode, control.mutationSha256, fixtureRequestLabel(control)];
  const command = isolatedCommand(root, abi, host, args);
  const run = spawnSync(command.file, command.args, { env: command.env, encoding: 'utf8', timeout: 60000, maxBuffer: 8 * MiB });
  const stagedConfigSha256 = digest(readNoAtime(configPath));
  const evaluated = evaluateFixtureRun(run, { args: baseArgs, expected, scenario, mode, ...control });
  const result = { abi: abi.abi, scenario: scenario.id, mode, ...evaluated,
    stagedConfigUnchanged: stagedConfigSha256 === control.mutationSha256, passed: evaluated.passed && stagedConfigSha256 === control.mutationSha256,
    originalImagesModified: false, stagedConfigPatch: mode !== 'original', syntheticOnly: true,
    stagedConfigSha256,
    trace: saveEvidence(`${scenario.id}-${abi.directory}-${mode}.txt`, `${run.stdout ?? ''}\n${run.stderr ?? ''}`),
    excerpt: `${run.stdout ?? ''}`.split('\n').filter(line => line.startsWith('SPHAL_ROUTING_')).slice(0, 24) };
  report.fixtures.push(result); return result;
}

export function fixtureVariants(original, candidate) {
  if (digest(original) !== candidate.originalSha256 || digest(candidate.text) !== candidate.sha256 || candidate.sha256 === candidate.originalSha256) throw new Error('Exact original/candidate config bytes required');
  const variants = [
    ['original', original], ['candidate', candidate.text],
    ['private-search-missing', candidate.text.replace('namespace.vayu_sphal30.search.paths = /system_ext/${LIB}/vayu-vendor-runtime', 'namespace.vayu_sphal30.search.paths = /system_ext/${LIB}/framework-sphal-missing')],
    ['sphal-link-removed', candidate.text.replace('namespace.sphal.links = vayu_sphal30,rs,default,vndk', 'namespace.sphal.links = rs,default,vndk')],
    ['framework-mixing-canary', candidate.text.replace(/^(namespace.default.search.paths\s*=\s*)/m, '$1/system_ext/${LIB}/vayu-vendor-runtime:')],
  ];
  if (new Set(variants.map(([, text]) => digest(text))).size !== variants.length) throw new Error('Every exact fixture config control must change distinct bytes');
  return variants;
}
export function selectNeededFixtureControl({ original, analysis, abi, tree, inspect, resolveFile }) {
  const name = 'libvayu_unwind_compat.so', base = `/system_ext/${abi.directory}/vayu-vendor-runtime`, provider = `${base}/${name}`;
  if (!['libc++.so', 'liblog.so', name].every(item => analysis.candidate?.privateNames.includes(item))) throw new Error('Observed safe fixture provider allowlist incomplete');
  let observation;
  for (const result of analysis.results) {
    const callers = result.after.nodes.filter(item => item.path === `${base}/libc++.so` && item.namespace === 'vayu_sphal30'
      && item.abi === abi.abi && item.soname === 'libc++.so' && item.needed.filter(item => item === name).length === 1);
    const providers = result.after.nodes.filter(item => item.path === provider && item.namespace === 'vayu_sphal30' && item.abi === abi.abi && item.soname === name);
    const edges = result.after.edges.filter(item => item.from === `${base}/libc++.so` && item.namespace === 'vayu_sphal30'
      && item.needed === name && item.to === provider && item.providerNamespace === 'vayu_sphal30');
    if (callers.length === 1 && providers.length === 1 && edges.length === 1) {
      observation = { observedRoot: result.root.path, observedCaller: callers[0].path, observedCallerSha256: callers[0].sha256, providerSha256: providers[0].sha256 };
      break;
    }
  }
  const actual = inspect(provider);
  if (!observation || !/^[a-f0-9]{64}$/.test(observation.observedCallerSha256 ?? '') || !/^[a-f0-9]{64}$/.test(observation.providerSha256 ?? '')
    || actual?.abi !== abi.abi || actual.soname !== name || actual.sha256 !== observation.providerSha256) throw new Error('Actual private libc++ direct bridge dependency and exact provider identity required');
  const variants = fixtureVariants(original, analysis.candidate), routes = [];
  for (const [mode, text] of variants) {
    const model = canonicalModel(parseLdConfig(text), 'system', abi.directory, '30', tree);
    const closure = namespaceClosure({ section: model, abi: abi.abi, roots: [{ name }], initialNamespace: 'sphal', inspect, resolveFile });
    const reachable = ['candidate', 'framework-mixing-canary'].includes(mode);
    if (reachable ? closure.missing.length || closure.nodes[0]?.path !== provider || closure.nodes[0]?.namespace !== 'vayu_sphal30'
      : closure.nodes.length || closure.edges.length || closure.missing.length !== 1 || closure.missing[0].root !== name || closure.missing[0].reason !== 'root-not-reachable') throw new Error(`Direct bridge control route not established: ${mode}`);
    routes.push({ mode, configSha256: digest(text), reachable, selectedProvider: closure.nodes[0]?.path ?? null, providerNamespace: closure.nodes[0]?.namespace ?? null });
  }
  return { name, provider, namespace: 'sphal', ...observation, routes, syntheticDependencyOnly: true, provesActualHalSelection: false };
}
export function verifySyntheticNeededContract(elf, abi, neededRequest) {
  const required = [neededRequest.name, 'libc++.so', 'liblog.so', 'libc.so'];
  if (neededRequest.name !== 'libvayu_unwind_compat.so' || elf.abi !== abi.abi || JSON.stringify(elf.needed) !== JSON.stringify(required)
    || JSON.stringify(elf.imports.map(item => item.name).sort()) !== JSON.stringify(['__android_log_write', '__cxa_throw', 'malloc'])
    || elf.imports.some(item => item.binding !== 'GLOBAL' || item.type !== 'FUNC')) throw new Error('Synthetic ABI, first direct bridge dependency, exact dependency order or function import contract differs');
  return true;
}

async function stagedFixture({ tree, inspect, abi, scenario, analysis, configurations, host, work, report }) {
  const candidate = analysis.candidate;
  if (!candidate?.privateNames.includes('libc++.so') || !candidate.privateNames.includes('liblog.so')) {
    report.fixtureBlockers.push({ scenario: scenario.id, abi: abi.abi, reason: 'Observed candidate does not justify both fixture dependency identities' }); return;
  }
  boundary(); const root = path.join(work, `${scenario.id}-${abi.directory}-fixture`); fs.mkdirSync(root, { mode: 0o755 });
  const original = fs.readFileSync(tree.file('/system/etc/ld.config.30.txt').physical, 'utf8');
  const stageNames = new Set(), links = new Map(), staged = new Set();
  const resolveFile = name => { const file = tree.file(name); if (file) stageNames.add(name); return file?.logical ?? null; };
  const models = [original, candidate.text].map(text => canonicalModel(parseLdConfig(text), 'system', abi.directory, '30', tree));
  for (const model of models) for (const namespace of ['default', 'sphal']) {
    const closure = namespaceClosure({ section: model, abi: abi.abi, roots: ['libc++.so', 'liblog.so', 'libc.so', 'libdl.so', 'libm.so', ...(namespace === 'default' ? ['libnetd_client.so', 'libdl_android.so'] : [])].map(name => ({ name })),
      initialNamespace: namespace, inspect, resolveFile });
    if (closure.missing.length) throw new Error('Safe synthetic dependency closure incomplete');
    for (const node of closure.nodes) if (!safeFixtureNames.has(node.soname) || node.path.startsWith('/vendor/') || node.path.startsWith('/odm/')) throw new Error(`Unapproved executable fixture dependency: ${node.path}`);
  }
  const neededRequest = selectNeededFixtureControl({ original, analysis, abi, tree, inspect, resolveFile });
  const compiler = tool(host, 'clang++'), common = ['-target', abi.target, '-fno-exceptions', '-fno-rtti', '-nostdlib++', '-unwindlib=none'];
  const executable = path.join(work, `${scenario.id}-${abi.directory}-probe`), synthetic = path.join(work, `${scenario.id}-${abi.directory}-consumer.so`);
  const privateBase = `/system_ext/${abi.directory}/vayu-vendor-runtime`;
  boundary(8 * MiB);
  for (const filename of [executable, synthetic]) if (fs.lstatSync(filename, { throwIfNoEntry: false })) throw new Error('Compiler destination must be an absent private file');
  execFileSync(compiler, [...common, '-fPIE', '-pie', path.join(project, 'tests/framework-sphal-routing-probe.cpp'), '-ldl', '-Wl,-z,now', '-o', executable]);
  boundary(8 * MiB);
  execFileSync(compiler, [...common, '-nostdlib', '-fno-stack-protector', '-fPIC', '-shared', path.join(project, 'compat/framework-sphal-routing/consumer.cpp'),
    '-Wl,--no-as-needed', tree.file(neededRequest.provider).physical,
    tree.file(`${privateBase}/libc++.so`).physical, tree.file(`${privateBase}/liblog.so`).physical, tree.file(`/system/${abi.directory}/libc.so`).physical,
    '-Wl,-z,defs', '-Wl,-z,now', '-Wl,-soname,libframework_sphal_routing.so', '-o', synthetic]);
  const elf = parseElf(fs.readFileSync(synthetic));
  verifySyntheticNeededContract(elf, abi, neededRequest);
  const syntheticDynamic = execFileSync(tool(host, 'readelf'), ['--wide', '--dynamic', '--dyn-syms', '--version-info', synthetic], { env: environment, encoding: 'utf8', maxBuffer: MiB });
  checkIndependentElf(elf, syntheticDynamic);
  if (/\((?:INIT|PREINIT|INIT_ARRAY|PREINIT_ARRAY)\)/.test(syntheticDynamic)) throw new Error('Synthetic root unexpectedly contains an initializer');
  const syntheticSha = digest(fs.readFileSync(synthetic));
  const configFile = tree.file('/system/etc/ld.config.30.txt');
  for (const name of stageNames) {
    const elf = inspect(name);
    if (elf && !safeFixtureNames.has(elf.soname)) throw new Error('Only approved safe dependency DSOs may enter execution root');
    stageFile(tree, root, name, staged, links);
  }
  for (const name of configurations) if (name !== '/system/etc/ld.config.30.txt') { boundary(); stageFile(tree, root, name, staged, links); }
  stageFile(tree, root, `/system/bin/${abi.linker}`, staged, links);
  for (const model of models) for (const namespace of Object.values(model.namespaces)) for (const directory of [...namespace.declaredSearch, ...namespace.permitted]) {
    const resolved = tree.resolve(directory); if (!resolved?.stat.isDirectory()) continue;
    fs.mkdirSync(path.join(root, resolved.logical), { recursive: true });
    for (const link of resolved.symlinks) links.set(link.path, link.target);
  }
  for (const directory of ['system/bin', 'system/etc', `vendor/${abi.directory}/hw`, 'dev', 'proc']) fs.mkdirSync(path.join(root, directory), { recursive: true });
  const stagedConsumer = `/vendor/${abi.directory}/hw/libframework_sphal_routing.so`;
  Object.assign(neededRequest, { directNeededVerified: true, firstNeeded: elf.needed[0], object: stagedConsumer, syntheticSha256: syntheticSha });
  fs.copyFileSync(synthetic, path.join(root, stagedConsumer)); fs.chmodSync(path.join(root, stagedConsumer), 0o644);
  fs.copyFileSync(executable, path.join(root, 'system/bin/framework-sphal-routing-probe')); fs.chmodSync(path.join(root, 'system/bin/framework-sphal-routing-probe'), 0o755);
  fs.copyFileSync(tool(host, abi.qemu), path.join(root, 'audit-qemu')); fs.chmodSync(path.join(root, 'audit-qemu'), 0o755);
  finishStagedSymlinks(root, links);
  const config = mutationPath(root, '/system/etc/ld.config.30.txt'), prop = mutationPath(root, '/dev/__properties__');
  const configOutput = new OwnedOutputRoot(path.dirname(config), { budget: outputContext.budget });
  const propertyOutput = new OwnedOutputRoot(path.dirname(prop), { budget: outputContext.budget });
  propertyOutput.write(path.basename(prop), propertyArea(fixtureProperties(scenario)), { maximum: MiB }); propertyOutput.close();
  const bionic = tree.file(`/system/${abi.directory}/libc.so`).logical;
  const expected = { 'framework-cxx': `/system/${abi.directory}/libc++.so`, 'framework-log': `/system/${abi.directory}/liblog.so`,
    'sphal-cxx': `${privateBase}/libc++.so`, 'sphal-log': `${privateBase}/liblog.so`, bionic };
  const args = [stagedConsumer, expected['framework-cxx'], expected['framework-log'], expected['sphal-cxx'], expected['sphal-log'], bionic,
    `${privateBase}/libc++.so`, 'none', syntheticSha];
  const variants = fixtureVariants(original, candidate);
  try {
    for (const [mode, text] of variants) {
      if (mode !== 'original' && text === original) throw new Error('Negative config control did not change bytes');
      if (mode === 'sphal-link-removed' && text === candidate.text) throw new Error('Exact sphal link negative substitution unavailable');
      boundary(); configOutput.write(path.basename(config), text, { maximum: MiB });
      report.stagedPatches.push({ scenario: scenario.id, abi: abi.abi, mode, originalSha256: digest(original), stagedSha256: digest(fs.readFileSync(config)),
        candidateAppliedToStagedFixture: mode === 'candidate', imageModified: false });
      configOutput.verify(path.basename(config), text);
      const result = runFixture(root, abi, host, args, expected, scenario, mode, report,
        { mutationSha256: digest(text), originalSha256: digest(original), candidateSha256: candidate.sha256,
          neededRequest });
      if (!result.passed) report.fixtureBlockers.push({ scenario: scenario.id, abi: abi.abi, mode, reason: 'Strict synthetic routing observation failed' });
    }
  } finally {
    try { boundary(); configOutput.write(path.basename(config), original, { maximum: MiB }); configOutput.verify(path.basename(config), original); }
    finally { configOutput.close(); }
  }
  if (digest(fs.readFileSync(config)) !== digest(fs.readFileSync(configFile.physical))) throw new Error('Staged configuration restoration failed');
  report.fixtureBuilds.push({ scenario: scenario.id, abi: abi.abi, syntheticSha256: syntheticSha, needed: elf.needed,
    syntheticHasNoInitializers: true, syntheticDynamicEvidence: saveEvidence(`${scenario.id}-${abi.directory}-synthetic-dynamic.txt`, syntheticDynamic),
    linkerSha256: digest(fs.readFileSync(tree.file(`/system/bin/${abi.linker}`).physical)),
    neededRequest, versionedRequest: null, liblogVersionGapAssumed: false,
    probeSha256: digest(fs.readFileSync(executable)), safeDependencyNames: [...safeFixtureNames],
    stagedOriginalConfigRestored: true, candidateConfigAppliedOnlyToFixture: true,
    requestedIsolation: { uid: 65534, gid: 65534, networkNamespace: true, pidNamespace: true, privateMountNamespace: true, privateProc: true, devices: 0 },
    actualHalLibrariesStaged: 0, actualHalExecuted: false, donorSourceMatchProven: false });
  fs.rmSync(root, { recursive: true });
}

export async function main() {
  requireSphalRunner(); // Before output creation, host tools, images, mounts or compiler.
  if (process.cwd() !== project) throw new Error('Exact canonical CWD required before all hosted work');
  if (process.argv[2] === '--host-prerequisites-only' && process.argv.length === 3) {
    validateParserFunctions();
    const host = await hostTools();
    console.log(JSON.stringify({ ready: host.ready, imageInputsOpened: false, ...GATES })); return;
  }
  const failures = [], mounted = [], tracked = [], images = {}, inventories = [];
  let host, work;
  const budget = new OutputBudget();
  const reportOutput = new OwnedOutputRoot(reports, { create: true, budget });
  const evidenceOutput = new OwnedOutputRoot(evidence, { create: true, budget });
  // The hosted RUNNER_TEMP parent belongs to the runner account. It is only
  // identity-guarded here; generated work/output directories are owned by root.
  const tempOutput = new OwnedOutputRoot(process.env.RUNNER_TEMP, { budget, uid: fs.lstatSync(process.env.RUNNER_TEMP).uid });
  outputContext = { report: reportOutput, evidence: evidenceOutput, temp: tempOutput, budget };
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA, ...GATES,
    status: 'started', candidates: [], scenarios: [], fixtures: [], fixtureBuilds: [], fixtureBlockers: [], stagedPatches: [],
    collectionPrerequisites: { inputs: false, filesystems: false, cleanup: false, providers: false, fixtures: false },
    proofObligations: ['Actual Q caller reachability and dlopen arguments', 'Q/R mapper API, VINTF merge, SKU and instance selection',
      'Runtime symbol binding, C++ layout and behavior for each actual HAL', 'Public-library consumers and loaders outside the bounded references'] };
  try {
    if (process.argv.length > 2) throw new Error('No command options are accepted');
    validateParserFunctions();
    for (const [member, expected] of Object.entries({ ...PINS.helpers, ...PINS.fixtureSources })) if (digest(readNoAtime(confinedInput(project, member))) !== expected) throw new Error(`Approved helper or fixture source changed: ${member}`);
    host = await hostTools(); report.host = host;
    boundary();
    work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'framework-sphal-routing-')); fs.chmodSync(work, 0o755);
    if (fs.realpathSync(work) !== work || fs.statSync(work).uid !== 0) throw new Error('Canonical root-owned private work directory required');
    outputContext.work = new OwnedOutputRoot(work, { budget }); boundary();
    const specs = { ...inputSpecs(), 'history/relocated-namespace-audit.json': PINS.history.sha256 }, loaded = {};
    for (const [member, expectedSha256] of Object.entries(specs)) {
      boundary();
      const filename = confinedInput(input, member), stat = fs.statSync(filename, { bigint: true });
      const entry = { member, filename, expectedSha256, metadata: stableMetadata(stat), atimeNsBefore: String(stat.atimeNs) }; tracked.push(entry);
      if (await hashNoAtime(filename) !== expectedSha256) throw new Error(`Pinned input differs: ${member}`);
      if (member.endsWith('.json')) {
        if (stat.size > BigInt(2 * MiB)) throw new Error('Small report exceeds bound');
        loaded[member] = readNoAtime(filename);
      }
    }
    const upstream = decodeSourceReports(loaded), historical = authenticateHistory(loaded['history/relocated-namespace-audit.json']);
    report.historical = { run: historical.run, sha256: PINS.history.sha256, conditionalResultsPreserved: true,
      scenarios: historical.scenarios.map(scenario => ({ id: scenario.id, runtimeObservationsPassed: scenario.runtimeResults.filter(item => item.passed).length,
        direct: scenario.findings.filter(item => item.kind === 'framework-direct-routing-gaps') })) };
    await sources(report);
    const views = {};
    for (const [name, pin] of Object.entries(ALLOCATION_PINS.images)) {
      boundary();
      const filename = confinedInput(input, `components/${name}.img`); images[name] = filename;
      if (fs.statSync(filename).size !== pin.bytes) throw new Error(`Pinned image size differs: ${name}`);
      const target = path.join(work, `view-${name}`); fs.mkdirSync(target); mounted.push(target);
      execFileSync(tool(host, 'mount'), ['-t', 'ext4', '-o', 'ro,noload,loop,nosuid,nodev,noexec', filename, target]); views[name] = target;
    }
    report.mounts = readOnlyMountEvidence(fs.readFileSync('/proc/self/mountinfo', 'utf8'), views, images);
    const projections = { '/': views.system, '/system': path.join(views.system, 'system'),
      ...Object.fromEntries(['system_ext', 'product', 'vendor', 'odm'].map(name => [`/${name}`, views[name]])) };
    const initial = new RomTree(projections), apex = ['/system/apex/com.android.runtime.release', '/system/apex/com.android.runtime'].map(name => initial.resolve(name)).find(item => item?.stat.isDirectory());
    if (!apex) throw new Error('Exact donor runtime APEX projection missing');
    projections['/apex/com.android.runtime'] = apex.physical;
    const tree = new RomTree(projections), inspect = elfInspector(tree, host, inventories);
    report.donorRuntimeIdentities = [];
    for (const abi of ABIS) for (const requested of [`/system/bin/${abi.linker}`, `/system/${abi.directory}/libc.so`]) {
      const file = tree.file(requested), prior = historical.donorRuntimeIdentities.find(item => item.requested === requested);
      const sha256 = file && digest(fs.readFileSync(file.physical));
      if (!prior || sha256 !== prior.sha256) throw new Error(`Donor runtime identity differs from successful conditional evidence: ${requested}`);
      report.donorRuntimeIdentities.push({ abi: abi.abi, requested, canonical: file.logical, sha256, matchesPinnedHistory: true });
    }
    const read = name => { boundary(); const file = tree.file(name); if (!file || file.stat.size > 2 * MiB) throw new Error(`Bounded ROM text file missing: ${name}`);
      budget.beforeRead(file.stat.size); return fs.readFileSync(file.physical, 'utf8'); };
    const original = read('/system/etc/ld.config.30.txt');
    if (digest(original) !== RELOCATED_PINS.configSha256) throw new Error('Original linker config pin differs');
    const texts = [...new Set(['/vendor/etc/vintf/manifest.xml', '/odm/etc/vintf/manifest.xml'].filter(name => tree.file(name))
      .concat(...['/vendor/etc/vintf/manifest', '/odm/etc/vintf/manifest'].map(dir => namesIn(tree, dir, /\.xml$/, true))))];
    const declarations = [], publicSurface = [], inputTexts = [];
    for (const filename of texts) { const text = read(filename); declarations.push(...manifestDeclarations(text, filename)); inputTexts.push({ filename, sha256: digest(text), bytes: Buffer.byteLength(text) }); }
    for (const directory of ['/system/etc', '/vendor/etc', '/product/etc', '/odm/etc']) for (const filename of namesIn(tree, directory, /^public\.libraries.*\.txt$/)) {
      const text = read(filename); publicSurface.push(...publicLibraries(text, filename)); inputTexts.push({ filename, sha256: digest(text), bytes: Buffer.byteLength(text) });
    }
    report.configAndManifestInputs = inputTexts;
    report.declarationCounts = { total: declarations.length, passthrough: declarations.filter(item => item.transport === 'passthrough').length,
      hwbinder: declarations.filter(item => item.transport === 'hwbinder').length, manifestMergeExecuted: false };
    report.publicSurface = { entries: publicSurface.length, entriesAreNotHalInvocationProof: true, evidence: saveEvidence('public-surface.json', publicSurface) };
    saveEvidence('manifest-declarations.json', declarations);
    const version = Number(read('/vendor/etc/selinux/plat_sepolicy_vers.txt').trim().split('.')[0]);
    const conditional = conditionalScenarios(name => readRomProperty(tree, name, 'authenticated-five-image-projection'), version, 'vayu');
    report.actualPropertyReplay = conditional.actual;
    if (conditional.actual.bootPropertyStates['ro.boot.product.hardware.sku']?.state !== 'unknown') throw new Error('Actual SKU must remain unknown');
    const configurations = namesIn(tree, '/system/etc', /^ld\.config.*\.txt$/);
    for (const scenario of conditional.scenarios) {
      const row = { id: scenario.id, bootAssumption: scenario.bootAssumption, hypothetical: true, rootsByAbi: [], candidateCompatible: false }; report.scenarios.push(row);
      if (!scenario.diagnosticEligible) { row.blocker = 'Conditional property replay incomplete'; continue; }
      const replay = conditional.branches.find(branch => branch.id === scenario.id)?.replay;
      for (const abi of ABIS) {
        try {
          const selection = selectLdConfig({ binary: '/system/bin/framework-sphal-routing-probe', arch: abi.arch, vndkVersion: scenario.properties['ro.vndk.version'] }, filename => Boolean(tree.file(filename)));
          if (selection.path !== '/system/etc/ld.config.30.txt') throw new Error('This hypothesis requires the observed conditional config30 branch');
          const implementationFiles = [...new Set([`/vendor/${abi.directory}/hw`, `/odm/${abi.directory}/hw`, `/vendor/${abi.directory}/egl`, `/odm/${abi.directory}/egl`]
            .flatMap(dir => namesIn(tree, dir, /\.so$/)))];
          const obligations = rootObligations({ declarations, properties: replay.effective, abi, implementationFiles, inspect });
          const callers = callerEvidence(tree, inspect, abi.directory);
          const stagePaths = new Set(), resolveFile = name => { const file = tree.file(name); if (file) stagePaths.add(name); return file?.logical ?? null; };
          const analysis = analyzeRoots({ text: original, roots: obligations.roots, abi, properties: scenario.properties, tree, inspect, resolveFile });
           row.rootsByAbi.push({ abi: abi.abi, candidateRoots: obligations.roots.length, unresolvedObligations: obligations.unresolved.length,
             observedRequiredHalRoots: [], callersInspected: callers.length, rootsAudited: analysis.results.length,
             original293RootDiagnosticReinterpreted: false, providerPrerequisitePassed: analysis.providerPrerequisitePassed === true,
             unsupportedExternalDependencies: analysis.unsupported.slice(0, 8),
              evidence: saveEvidence(`${scenario.id}-${abi.directory}-actual-root-closures.json`, { analysis, obligations, callers },
                { elfTableReference: SELECTED_ELF_INVENTORY }),
             detailedRowsKeptOnGitHub: true, actualHalCallersResolved: false });
          if (!analysis.candidate) { report.fixtureBlockers.push({ scenario: scenario.id, abi: abi.abi, reason: analysis.reason }); continue; }
          const selectedIdentities = [];
          for (const name of analysis.candidate.privateNames) {
            const legacy = `/system/${abi.directory}/vayu-vendor-runtime/${name}`, canonical = `/system_ext/${abi.directory}/vayu-vendor-runtime/${name}`;
            const prior = upstream.system.changes.find(item => item.path === legacy), elf = inspect(canonical);
            if (!prior || !elf || elf.sha256 !== prior.sha256 || elf.bytes !== prior.bytes || elf.abi !== prior.abi
              || elf.soname !== prior.soname || JSON.stringify(elf.needed) !== JSON.stringify(prior.needed)) throw new Error(`Selected private provider identity differs: ${canonical}`);
            selectedIdentities.push({ legacy, canonical, sha256: elf.sha256, abi: elf.abi, bytes: elf.bytes, soname: elf.soname, matchesPinned586ProviderManifest: true });
          }
          const filename = `${scenario.id}-${abi.directory}-candidate.ld.config.30.txt`;
          boundary(); reportOutput.write(filename, analysis.candidate.text, { maximum: MiB });
          const { text, ...candidate } = analysis.candidate;
          const candidateRecord = { ...candidate, selectedIdentities, scenario: scenario.id, abi: abi.abi, filename, imagePatched: false,
            hypothesisOnly: true, staticRootGaps: analysis.results.reduce((n, item) => n + item.after.missing.length, 0),
            requiredStrongSymbolGaps: analysis.results.reduce((n, item) => n + item.candidateSymbols.strongMissing, 0),
            weakSymbolGaps: analysis.results.reduce((n, item) => n + item.candidateSymbols.weakMissing, 0), actualCallersResolved: false };
          candidateRecord.providerPrerequisitePassed = analysis.providerPrerequisitePassed;
          report.candidates.push(candidateRecord);
          if (!analysis.providerPrerequisitePassed) failures.push(new Error(`Provider prerequisites unresolved: ${scenario.id}/${abi.abi}; weak/strong/version/kind/size/ambiguity/unsupported edges remain substantive`));
          // Static gaps and unknown actual roots remain blockers for compatibility.
          // The safe synthetic diagnostic only exercises the explicit text patch.
          try { await stagedFixture({ tree, inspect, abi, scenario, analysis, configurations, host, work, report }); }
          finally { candidateRecord.appliedToStagedFixture = report.stagedPatches.some(item => item.scenario === scenario.id && item.abi === abi.abi
            && item.candidateAppliedToStagedFixture && item.stagedSha256 === candidate.sha256); }
        } catch (error) { row.rootsByAbi.push({ abi: abi.abi, blocker: String(error.message).slice(0, 500) }); failures.push(error); }
      }
    }
    const savedInventory = saveInventory(report, inventories, failures, evidenceOutput, { boundary });
    if (!savedInventory.failures.length) {
      report.collectionPrerequisites.providers = report.candidates.length === 4 && report.candidates.every(item => item.providerPrerequisitePassed);
      report.collectionPrerequisites.fixtures = report.fixtures.length === 20 && report.fixtures.every(item => item.passed) && !report.fixtureBlockers.length;
      if (report.fixtureBlockers.length) failures.push(new Error('At least one synthetic routing observation is incomplete; see fixtureBlockers'));
    }
  } catch (error) { failures.push(error); }
  finally {
    try {
      if (inventories.length && report.inventory?.evidence.status !== 'available') saveInventory(report, inventories, failures, evidenceOutput, { partialAfterFailure: true, boundary });
    } catch (error) { failures.push(error); }
    report.cleanup = { errors: [] };
    for (const target of [...mounted].reverse()) {
      try {
        const present = fs.readFileSync('/proc/self/mountinfo', 'utf8').split('\n').some(line => line.split(' - ')[0]?.split(' ')[4] === target);
        if (present) execFileSync(tool(host, 'umount'), [target]); mounted.splice(mounted.indexOf(target), 1);
      } catch (error) { report.cleanup.errors.push(error.message.slice(0, 300)); failures.push(error); }
    }
    report.cleanup.allImageMountsReleased = mounted.length === 0;
    report.filesystemChecks = [];
    for (const [name, filename] of Object.entries(images)) {
      try {
        if (mounted.length) throw new Error('Retained mounts block offline fsck');
        const result = spawnSync(tool(host, 'e2fsck'), ['-f', '-n', filename], { env: environment, encoding: 'utf8', timeout: 600000, maxBuffer: 8 * MiB });
        const passed = result.status === 0 && !result.error && !result.signal;
        report.filesystemChecks.push({ name, passed, exit: result.status, signal: result.signal, error: result.error?.message ?? null,
          evidence: saveEvidence(`${name}-readonly-fsck.txt`, `${result.stdout ?? ''}${result.stderr ?? ''}`) });
        if (!passed) failures.push(new Error(`Read-only fsck failed: ${name}`));
      } catch (error) { report.filesystemChecks.push({ name, passed: false, blocker: error.message }); failures.push(error); }
    }
    const checks = [];
    for (const entry of tracked) {
      try {
        const filename = confinedInput(input, entry.member), stat = fs.statSync(filename, { bigint: true });
        const sha256 = await hashNoAtime(filename), metadataUnchanged = JSON.stringify(stableMetadata(stat)) === JSON.stringify(entry.metadata);
        checks.push({ input: entry.member, sha256, expectedSha256: entry.expectedSha256, contentUnchanged: sha256 === entry.expectedSha256,
          metadataUnchanged, hostAtimeNsBefore: entry.atimeNsBefore, hostAtimeNsAfter: String(stat.atimeNs),
          hostAtimeExcludedFromPreservationAssertion: true, androidFilesystemMetadataCoveredByImageHash: entry.member.endsWith('.img') });
        if (sha256 !== entry.expectedSha256 || !metadataUnchanged) failures.push(new Error(`Post-audit input content or stable metadata differs: ${entry.member}`));
      } catch (error) { checks.push({ input: entry.member, unchanged: false, blocker: error.message }); failures.push(error); }
    }
    report.inputIntegrity = { checkedAfterFailure: failures.length > 0, files: checks, expectedInputs: 13,
      unchanged: checks.length === 13 && checks.every(item => item.contentUnchanged && item.metadataUnchanged) };
    report.collectionPrerequisites.inputs = report.inputIntegrity.unchanged;
    report.collectionPrerequisites.filesystems = report.filesystemChecks.length === 5 && report.filesystemChecks.every(item => item.passed);
    if (tracked.length && (!report.inputIntegrity.unchanged || report.filesystemChecks.length !== 5)) failures.push(new Error('Final thirteen-input/five-fsck acceptance incomplete'));
    if (work && !mounted.length) {
      try { outputContext.work.assert(); outputContext.work.close(); delete outputContext.work;
        fs.rmSync(work, { recursive: true }); report.cleanup.temporaryDirectoryRemoved = true; }
      catch (error) { report.cleanup.temporaryDirectoryRemoved = false; failures.push(error); }
    }
    report.collectionPrerequisites.cleanup = report.cleanup.allImageMountsReleased && report.cleanup.temporaryDirectoryRemoved === true && !report.cleanup.errors.length;
    report.outputBudget = { phase: 'before-final-reporting', ...budget.snapshot() };
    // Scenario details were projected when collected and retained in bounded
    // evidence above. Final JSON is visited only after persistReports reserves
    // each render; there is no full stringify used as a size preflight.
    try { reportOutput.verifyAll(); evidenceOutput.verifyAll(); }
    catch (error) { failures.push(new Error(`Pre-final candidate/evidence output integrity failed: ${outputError(error)}`)); }
    try {
      if (report.inventory?.evidence.status === 'available') verifySelectedElfInventory(evidenceOutput, report.inventory.evidence);
    } catch (error) { failures.push(new Error(`Pre-final selected ELF inventory integrity failed: ${outputError(error)}`)); }
    const finalFailures = persistReports(report, failures, { output: reportOutput, reportPath: path.join(reports, `${prefix}.json`), summaryPath: path.join(reports, 'summary.md') });
    if (finalFailures.length || !report.auditCompleted) process.exitCode = 1;
    for (const root of [reportOutput, evidenceOutput, tempOutput]) try { root.close(); } catch (error) { console.error(`Output descriptor cleanup failed: ${outputError(error)}`); process.exitCode = 1; }
    outputContext = undefined;
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main().catch(error => { console.error(error.message); process.exitCode = 1; });
