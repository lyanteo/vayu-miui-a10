import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { extractMember, files, parseReadelf } from './native-audit.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { vendorRuntimeConfig } from './assemble-system.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const reports = path.join(project, 'rom-namespace-audit-reports');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const privateName = 'vayu-vendor-runtime';
// Reviewed stock ZIP provenance from vendor assembly 48009325230. ODM is read
// from this exact selected stock archive, never guessed from donor placeholders.
const odmZipIdentity = { md5: 'eccd7da42b35f027c314b508d4675e31',
  sha256: 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339',
  version: 'V12.0.6.0.RJUMIXM', device: 'vayu', role: 'base' };

export function validateOdmZipSource(rom, checksum) {
  if (Object.entries(odmZipIdentity).some(([key, expected]) => key !== 'sha256' && rom?.[key] !== expected)
    || checksum?.md5 !== odmZipIdentity.md5 || checksum?.sha256 !== odmZipIdentity.sha256) throw new Error('ODM ZIP source differs from selected stock vayu and reviewed archive checksum');
  return { rom: { ...rom }, checksum: { ...checksum }, provenanceRun: '48009325230',
    transferMember: 'odm.transfer.list', dataMember: 'odm.new.dat.br', imageModified: false, frameworkCompatibilityValidated: false };
}
const abis = [
  { abi: 'ELF32-machine40', directory: 'lib', arch: 'arm', linker: 'linker', target: 'armv7a-linux-androideabi29', qemu: 'qemu-arm-static' },
  { abi: 'ELF64-machine183', directory: 'lib64', arch: 'arm64', linker: 'linker64', target: 'aarch64-linux-android29', qemu: 'qemu-aarch64-static' },
];

// Resolve host executables before entering any namespace. In particular, Ubuntu
// installs chroot in /usr/sbin, outside the old probe's /usr/bin:/bin PATH.
const hostEnvironment = Object.freeze({ PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C' });
const hostToolSpecs = {
  unshare: { version: /^unshare from util-linux \d/, help: ['--mount', '--propagation', '--net', '--pid', '--fork', '--kill-child', '--mount-proc'] },
  chroot: { version: /^chroot \(GNU coreutils\) \d/, help: ['--userspec'] },
  mount: { version: /^mount from util-linux \d/ },
  umount: { version: /^umount from util-linux \d/ },
  readelf: { version: /^GNU readelf \(GNU Binutils[^\n]*\) \d/ },
  strings: { version: /^GNU strings \(GNU Binutils[^\n]*\) \d/ },
  unzip: { version: /^UnZip \d/, versionArgs: ['-v'] },
  'qemu-arm-static': { version: /^qemu-arm version \d/ },
  'qemu-aarch64-static': { version: /^qemu-aarch64 version \d/ },
  'clang++': { version: /^(?:Android [^\n]* )?clang version \d/ },
};

async function inspectHostExecutable(filename) {
  const realPath = fs.realpathSync(filename);
  const stat = fs.statSync(realPath);
  const header = Buffer.alloc(20);
  if (stat.isFile()) {
    fs.accessSync(realPath, fs.constants.X_OK);
    const descriptor = fs.openSync(realPath, 'r');
    try { fs.readSync(descriptor, header, 0, header.length, 0); }
    finally { fs.closeSync(descriptor); }
  }
  return { realPath, bytes: stat.size, mode: stat.mode, regularFile: stat.isFile(), header,
    sha256: stat.isFile() ? await fileHash(realPath) : null };
}

// Injection is for source-only Node fixtures. Production inspects the real host
// ELF and runs only --version/--help here, never a surrogate chroot or ROM probe.
export async function resolveHostTool(name, { candidates = hostEnvironment.PATH.split(':').map(directory => `${directory}/${name}`),
  inspect = inspectHostExecutable, run = spawnSync } = {}) {
  const spec = hostToolSpecs[name];
  if (!spec) throw new Error(`Unknown host tool: ${name}`);
  const evidence = { name, status: 'missing', searchedPaths: [], path: null, realPath: null };
  const fail = (code, message) => ({ ...evidence, status: code === 'HOST_TOOL_MISSING' ? 'missing' : 'invalid', blocker: { code, message } });
  for (const candidate of candidates) {
    if (!path.isAbsolute(candidate) || path.normalize(candidate) !== candidate) return fail('HOST_TOOL_PATH_INVALID', `Host tool ${name} requires an absolute normalized path: ${candidate}`);
    evidence.searchedPaths.push(candidate);
    let item;
    try { item = await inspect(candidate); }
    catch (error) {
      if (error.code === 'ENOENT') continue;
      evidence.path = candidate;
      return fail('HOST_TOOL_INSPECTION_FAILED', `Cannot inspect host tool ${name} at ${candidate}: ${error.code ?? error.message}`);
    }
    Object.assign(evidence, { path: candidate, realPath: item.realPath, sha256: item.sha256, bytes: item.bytes });
    // This workflow is fixed to the Ubuntu x86_64 runner. Reject scripts, other
    // architectures and non-executables before executing even a version request.
    if (!item.regularFile || !(item.mode & 0o111) || !path.isAbsolute(item.realPath ?? '')
      || !Buffer.isBuffer(item.header) || item.header.length < 20 || item.header.subarray(0, 6).toString('hex') !== '7f454c460201'
      || item.header.readUInt16LE(18) !== 62 || !/^[a-f0-9]{64}$/.test(item.sha256 ?? '') || item.bytes < 20) {
      return fail('HOST_TOOL_EXECUTABLE_INVALID', `Host tool ${name} at ${candidate} must resolve to an executable x86_64 ELF regular file; scripts and wrong ABIs are rejected`);
    }
    evidence.elf = 'ELF64-machine62';
    const check = (args, purpose) => {
      const result = run(item.realPath, args, { encoding: 'utf8', timeout: 10000, maxBuffer: 128 * 1024, env: { ...hostEnvironment } });
      if (result.error || result.signal || result.status !== 0) throw new Error(`${purpose} failed (exit=${result.status}, signal=${result.signal ?? 'none'}, error=${result.error?.code ?? 'none'}): ${(result.stderr ?? '').trim().slice(0, 512)}`);
      return `${result.stdout ?? ''}\n${result.stderr ?? ''}`.trim();
    };
    try {
      evidence.versionArguments = spec.versionArgs ?? ['--version'];
      evidence.version = check(evidence.versionArguments, 'version check').split('\n')[0].slice(0, 512);
      if (!spec.version.test(evidence.version)) return fail('HOST_TOOL_IDENTITY_MISMATCH', `Wrong host tool ${name} at ${item.realPath}: unexpected version identity ${JSON.stringify(evidence.version)}`);
      if (spec.help) {
        const help = check(['--help'], 'required option check');
        const missing = spec.help.filter(option => !help.includes(option));
        if (missing.length) return fail('HOST_TOOL_OPTIONS_MISSING', `Host tool ${name} at ${item.realPath} lacks required options: ${missing.join(', ')}`);
        evidence.requiredOptions = spec.help;
      }
    } catch (error) {
      return fail('HOST_TOOL_CHECK_FAILED', `Host tool ${name} at ${item.realPath}: ${error.message}`);
    }
    return { ...evidence, status: 'verified' };
  }
  return fail('HOST_TOOL_MISSING', `Missing host tool ${name}; checked absolute paths ${evidence.searchedPaths.join(', ')}; inherited PATH is not used for resolution`);
}

export async function auditHostPrerequisites({ inputPath = process.env.PATH ?? '', compiler, inspect, run } = {}) {
  const tools = {};
  for (const name of Object.keys(hostToolSpecs).filter(name => name !== 'clang++')) tools[name] = await resolveHostTool(name, { inspect, run });
  try {
    tools['clang++'] = await resolveHostTool('clang++', { candidates: [compiler ?? compilerPath()], inspect, run });
  } catch (error) {
    tools['clang++'] = { name: 'clang++', status: 'missing', path: null, realPath: null,
      blocker: { code: 'HOST_NDK_COMPILER_MISSING', message: error.message } };
  }
  const blockers = Object.values(tools).filter(tool => tool.status !== 'verified').map(tool => ({ tool: tool.name, ...tool.blocker }));
  return { schema: 1, inputPath, executionEnvironment: { ...hostEnvironment }, tools, blockers, ready: blockers.length === 0,
    checkScope: 'host ELF identity, executable permissions, SHA-256, version and required launcher options only',
    namespaceIsolationExecuted: false, romProbeExecuted: false, namespaceValidated: false,
    readyToPackage: false, readyToFlash: false, deviceBootTested: false };
}

function hostToolPath(tools, name) {
  const tool = tools?.[name];
  if (tool?.status !== 'verified' || !path.isAbsolute(tool.realPath ?? '') || !/^[a-f0-9]{64}$/.test(tool.sha256 ?? '')) throw new Error(`Verified absolute host tool required before execution: ${name}`);
  return tool.realPath;
}

export function requireRunner(env, platform, arch, uid) {
  const runId = env?.GITHUB_RUN_ID;
  if (env?.GITHUB_ACTIONS !== 'true' || env?.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
    || env?.RUNNER_ENVIRONMENT !== 'github-hosted' || env?.RUNNER_OS !== 'Linux'
    || typeof runId !== 'string' || runId.length === 0 || /[^0-9]/.test(runId)
    || platform !== 'linux' || arch !== 'x64' || uid !== 0) {
    throw Object.assign(new Error('ROM namespace host/image audit requires a root GitHub-hosted Linux x86_64 runner in lyanteo/vayu-miui-a10 with a numeric GITHUB_RUN_ID'),
      { code: 'ROM_NAMESPACE_RUNNER_REQUIRED' });
  }
  return true;
}

export function writeCliFailureReport(error, context, write = text => {
  fs.mkdirSync(reports, { recursive: true });
  fs.writeFileSync(path.join(reports, 'error.txt'), text);
}) {
  if (context.mode === '--config-only') return false;
  try { requireRunner(context.env, context.platform, context.arch, context.uid); }
  catch { return false; }
  write(error.stack ?? error.message);
  return true;
}

async function prepareHostPrerequisites() {
  requireRunner(process.env, process.platform, process.arch, process.getuid?.());
  fs.mkdirSync(reports, { recursive: true });
  const prerequisites = await auditHostPrerequisites();
  fs.writeFileSync(path.join(reports, 'host-prerequisites.json'), JSON.stringify(prerequisites, null, 2));
  fs.writeFileSync(path.join(reports, 'summary.md'), '# ROM namespace host prerequisites\n\n'
    + `Host tools verified=${prerequisites.ready}. No image, ROM probe or namespace isolation was executed by this prerequisite check. All ROM gates remain false.\n\n`
    + prerequisites.blockers.map(item => `- ${item.tool}: ${item.code}: ${item.message}`).join('\n') + '\n');
  if (!prerequisites.ready) {
    const error = new Error(`ROM namespace audit blocked before image work: ${prerequisites.blockers.map(item => `${item.tool}: ${item.message}`).join('; ')}`);
    error.code = prerequisites.blockers[0].code;
    throw error;
  }
  // The unzip stream helper also launches a host process. Its inherited PATH is
  // fixed to the same system directories that were inspected above.
  process.env.PATH = hostEnvironment.PATH;
  return prerequisites;
}

// Source reference only: Xiaomi's unmodified donor linker, not a rebuilt AOSP
// linker, is executed below. Digests make the source audit reproducible.
const sourceDigests = {
  'linker/linker.cpp': 'd08cf923e13a0937d6218c1ba52287d9989df083401f9ba938ee87203d1fbcc5',
  'linker/linker_config.cpp': '5ddb1b321b8a21e90f818922ac0dcfd7a8738f53ff937ba87faa9fab76787941',
  'linker/linker_namespaces.cpp': 'aadbea27330a88cf8e6c8d4c921d781aca63a9e2f704424675ddcc28eb74bd28',
  'linker/linker_utils.cpp': '1092c58afb9b9bf6dd52cff8ec7d0b3d3dcc2d6313b49d0aa82680eb247b7786',
  'libc/system_properties/system_properties.cpp': '96fc4e927780fc78281c02b325eed930246bc01033f7e479c866fe1929fd6026',
  'libc/system_properties/prop_area.cpp': '0fe3756118ac6c7f0451de422ef818a6509164482e8995f3aebfa83ea7f2af1d',
  'libc/system_properties/include/system_properties/prop_area.h': '0c88563f2321e0cd7de0d96302c546155fbc2ccc2704e0feba92322b0128ce4e',
  'libc/system_properties/include/system_properties/prop_info.h': '957cf5e4b7d1d9ec231e5fb1b977f45b7b3a5cb26ad496d2d9c337487aa7621b',
};
const initSourceDigests = {
  'init/property_service.cpp': '76faf8a43782208858638eca7cfaa82f53af452ea5206484c0ae4300c6e0672d',
  'init/init.cpp': '6b63a57a736a6f586fbc990fc978b4e5156eddafeb2e7f73765cc9d4a9c264f8',
  'init/util.cpp': '3f8043b6ba6ba401b2d0e377505e8b3a95329f86a6cac419e8491ba22c3b9fe6',
};
const linkerProperties = ['ro.vndk.version', 'ro.vndk.lite', 'ro.build.version.sdk'];
const skuProperty = 'ro.boot.product.hardware.sku';
const relevantProperty = name => /^ro\.(?:vndk(?:\.|$)|hardware\.(?:egl|vulkan)$|(?:build|vendor\.build|system\.build|odm\.build|product\.build|product_services\.build|system_ext\.build)\.version\.|debuggable$|treble\.enabled$|product\.first_api_level$)/.test(name);

// Q init/util.cpp: expand_props reads the already initialized property area,
// never the defaults map under construction. Unknown does not mean absent.
export function qExpandPropertyPath(input, propertyStates = {}) {
  let expanded = '';
  let position = 0;
  const references = [];
  const finish = (status, reason = null) => ({ status, raw: input,
    expanded: status === 'expanded' ? expanded : null, references, reason,
    sourceFunction: 'Q init/util.cpp expand_props',
    runtimeAction: status === 'expanded' ? 'load-expanded-filename'
      : status === 'unknown' ? 'undetermined-until-preexisting-boot-property-is-known' : 'log-expansion-error-and-continue-without-import' });
  while (position < input.length) {
    const dollar = input.indexOf('$', position);
    if (dollar < 0) { expanded += input.slice(position); return finish('expanded'); }
    expanded += input.slice(position, dollar);
    position = dollar + 1;
    if (input[position] === '$') { expanded += '$'; position++; continue; }
    if (position === input.length) return finish('expanded'); // Q drops a trailing single '$'.
    let name;
    let fallback = '';
    let syntax;
    if (input[position] === '{') {
      const end = input.indexOf('}', position + 1);
      if (end < 0) return finish('rejected', 'missing-closing-brace');
      const expression = input.slice(position + 1, end);
      const separator = expression.indexOf(':-');
      name = separator < 0 ? expression : expression.slice(0, separator);
      fallback = separator < 0 ? '' : expression.slice(separator + 2);
      position = end + 1;
      syntax = 'braced';
    } else {
      name = input.slice(position);
      position = input.length;
      syntax = 'deprecated-unbraced-consumes-rest';
    }
    if (!name) return finish('rejected', 'empty-property-name');
    const supplied = Object.hasOwn(propertyStates, name) ? propertyStates[name] : null;
    const state = supplied?.state ?? 'unknown';
    if (!['unknown', 'absent', 'value'].includes(state) || state === 'value' && typeof supplied.value !== 'string') throw new Error('Invalid preexisting property state');
    const reference = { name, state, value: state === 'value' ? supplied.value : null, defaultValue: fallback,
      syntax, hypothetical: supplied?.hypothetical === true, evidence: supplied?.evidence ?? null };
    references.push(reference);
    if (state === 'unknown') return finish('unknown', 'preexisting-property-state-unknown');
    const value = state === 'value' ? supplied.value : '';
    if (!value && !fallback) return finish('rejected', state === 'absent' ? 'property-absent-without-default' : 'property-empty-without-default');
    expanded += value || fallback;
  }
  return finish('expanded');
}

export function validateHypotheticalSku(value) {
  if (value === undefined || value === '') return null;
  if (typeof value !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(value) || value.includes('..')) throw new Error('Hypothetical SKU must be a single safe filename token (1-64 characters); it is never actual boot evidence');
  return value;
}

// Q loads a whole map before calling PropertySet: later file assignments can
// replace ro.* entries here. This is distinct from writes to an already
// initialized property area, where ro.* is write-once. Do not apply R's paths.
export function qPropertyProvenance(readFile, { vendorAndroidVersion = null, hypotheticalBootProperties = {} } = {}) {
  const bootStates = {};
  for (const [name, item] of Object.entries(hypotheticalBootProperties)) {
    if (!/^ro\.boot\.[A-Za-z0-9_.-]+$/.test(name) || !['absent', 'value'].includes(item?.state)
      || item.state === 'value' && typeof item.value !== 'string') throw new Error('Boot property assumptions must be explicitly hypothetical absent/value states');
    bootStates[name] = { ...item, hypothetical: true, evidence: null };
  }
  const hypothetical = Object.keys(bootStates).length > 0;
  const inventory = new Map();
  const files = [];
  const loadOrder = [];
  const assignments = [];
  const unresolved = [];
  const importDecisions = [];
  const bootPropertyStates = { ...bootStates };
  const effective = new Map();
  function inspect(filename) {
    if (inventory.has(filename)) return inventory.get(filename);
    let supplied;
    try { supplied = readFile(filename); }
    catch (error) {
      if (!(error instanceof RomResolutionError)) throw error;
      supplied = { available: false, resolution: error.resolution };
    }
    const available = Boolean(supplied) && supplied.available !== false;
    const content = available ? supplied.data ?? Buffer.from(supplied.text) : null;
    const text = content?.toString('utf8');
    const item = available ? { path: filename, resolved: supplied.resolved ?? filename,
      source: supplied.source ?? 'supplied-image-projection', sha256: hash(content), bytes: content.length,
      available: true, symlinks: supplied.symlinks ?? [], resolution: supplied.resolution ?? null, values: [], imports: [], loaded: false }
      : { path: filename, available: false, resolution: supplied?.resolution ?? null, values: [], imports: [], loaded: false };
    if (available) for (const [index, raw] of text.split('\n').entries()) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      if (line.startsWith('import ')) item.imports.push({ line: index + 1, text: line });
      else {
        const match = line.match(/^([^=]+?)\s*=\s*(.*)$/);
        if (match && relevantProperty(match[1].trim())) item.values.push({ name: match[1].trim(), value: match[2].trim(), line: index + 1 });
      }
    }
    inventory.set(filename, { item, text });
    files.push(item);
    return inventory.get(filename);
  }
  function load(filename, filter = null, stack = [], importedBy = null) {
    const record = inspect(filename);
    const item = record.item ?? record;
    const entry = { order: loadOrder.length, path: filename, filter, importedBy, available: item.available,
      sha256: item.sha256 ?? null, resolved: item.resolved ?? null, resolution: item.resolution };
    loadOrder.push(entry);
    if (!item.available) {
      if (item.resolution && item.resolution.status !== 'missing-entry') {
        unresolved.push({ kind: 'property-path-resolution-blocked', path: filename, resolution: item.resolution });
      }
      return false;
    }
    if (stack.includes(filename) || stack.length >= 32) {
      unresolved.push({ kind: 'property-import-cycle-or-depth', path: filename, stack });
      return false;
    }
    item.loaded = true;
    for (const [index, raw] of record.text.split('\n').entries()) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      if (line.startsWith('import ')) {
        const decision = { path: filename, resolved: item.resolved, sha256: item.sha256, source: item.source,
          line: index + 1, text: line, loadOrder: entry.order, hypothetical };
        importDecisions.push(decision);
        if (filter) { decision.action = 'ignored-under-active-filter'; continue; }
        const match = line.match(/^import\s+(\S+)(?:\s+(\S+))?$/);
        if (!match) {
          decision.action = 'invalid-import-syntax';
          unresolved.push({ kind: 'unresolved-property-import', path: filename, line: index + 1, text: line, reason: decision.action });
          continue;
        }
        const expansion = qExpandPropertyPath(match[1], bootStates);
        decision.expansion = expansion;
        decision.filter = match[2] ?? null;
        for (const reference of expansion.references) bootPropertyStates[reference.name] = {
          state: reference.state, value: reference.value, hypothetical: reference.hypothetical, evidence: reference.evidence };
        if (expansion.status === 'unknown') {
          decision.action = 'unresolved-preexisting-property';
          unresolved.push({ kind: 'unresolved-property-import', path: filename, line: index + 1, text: line, expansion });
          continue;
        }
        if (expansion.status === 'rejected') {
          decision.action = 'q-expansion-error-import-not-opened';
          // Known absence/empty is a conditional Q error-and-continue outcome.
          // Unknown remains unresolved above, never silently assigned absence.
          continue;
        }
        if (!expansion.expanded.startsWith('/') || expansion.expanded.includes('\0')) {
          decision.action = 'unsupported-expanded-path';
          unresolved.push({ kind: 'unresolved-property-import', path: filename, line: index + 1, text: line, expansion });
          continue;
        }
        const target = path.posix.normalize(expansion.expanded);
        decision.target = target;
        decision.action = 'load-expanded-file';
        if (!load(target, match[2] ?? null, [...stack, filename], { path: filename, line: index + 1 })) {
          decision.action = 'expanded-file-unavailable';
          unresolved.push({ kind: 'unavailable-property-import', path: filename, line: index + 1, target });
        }
        continue;
      }
      const match = line.match(/^([^=]+?)\s*=\s*(.*)$/);
      if (!match) continue;
      const name = match[1].trim();
      const value = match[2].trim();
      if (filter && !(filter.endsWith('*') ? name.startsWith(filter.slice(0, -1)) : name === filter)) continue;
      if (!relevantProperty(name)) continue;
      const previous = effective.get(name);
      const assignment = { name, value, path: filename, resolved: item.resolved, sha256: item.sha256,
        source: item.source,
        line: index + 1, loadOrder: entry.order, assignmentOrder: assignments.length,
        replaces: previous ? { value: previous.value, path: previous.path, line: previous.line } : null,
        permissionAcceptanceTested: false };
      assignments.push(assignment);
      effective.set(name, assignment);
    }
    return true;
  }
  if (!load('/system/etc/prop.default') && !load('/prop.default')) load('/default.prop');
  for (const filename of ['/system/build.prop', '/vendor/default.prop', '/vendor/build.prop']) load(filename);
  if (Number.isInteger(vendorAndroidVersion)) {
    if (vendorAndroidVersion >= 29) load('/odm/etc/build.prop');
    else for (const filename of ['/odm/default.prop', '/odm/build.prop']) load(filename);
  } else unresolved.push({ kind: 'vendor-android-version-unknown', consequence: 'Q ODM load branch cannot be selected from the supplied vendor policy version' });
  for (const filename of ['/product/build.prop', '/product_services/build.prop']) load(filename);
  load('/factory/factory.prop', 'ro.*');
  // These paths are useful evidence but are not automatically loaded by Q.
  for (const filename of ['/vendor/prop.default', '/system/prop.default', '/system/default.prop',
    '/odm/default.prop', '/odm/build.prop', '/odm/etc/build.prop', '/product/etc/build.prop',
    '/system_ext/etc/build.prop', '/system/etc/prop.default', '/prop.default', '/default.prop']) inspect(filename);
  const origins = Object.fromEntries([...effective]);
  return { model: 'AOSP android-10.0.0_r47 property_load_boot_defaults file-map replay', vendorAndroidVersion,
    files, loadOrder, assignments, effective: Object.fromEntries([...effective].map(([name, item]) => [name, item.value])), origins,
    unresolved, importDecisions, bootPropertyStates, hypothetical,
    conditionalReplayComplete: unresolved.length === 0, fileReplayComplete: !hypothetical && unresolved.length === 0,
    effectiveValuesArePartialOrConditional: hypothetical || unresolved.length !== 0, runtimePropertyStateObserved: false,
    donorInitLoadOrderControlFlowVerified: false, propertyPermissionsValidated: false, initExecuted: false,
    assumptions: ['supplied system/root/vendor projection only; final partition mounts are not established',
      'no preexisting ro.vndk.* before file defaults; SELinux acceptance of each assignment is not executed',
      'debug ramdisk property override disabled; no debug ramdisk input is supplied',
      'AOSP source order is a reference; path strings in Xiaomi init cannot prove its control flow'] };
}

export function hypotheticalPropertyBranches(readFile, provenance, { vendorAndroidVersion = null, suppliedSku = null } = {}) {
  const unknowns = [...new Set((provenance.importDecisions ?? []).flatMap(item => item.expansion?.references
    .filter(reference => reference.state === 'unknown').map(reference => reference.name) ?? []))];
  if (!unknowns.includes(skuProperty)) return [];
  const assumptions = [{ id: 'hypothetical-sku-absent', state: { state: 'absent' },
    reason: 'Assume SKU is absent before defaults; Q logs expansion errors and does not open either import' }];
  const sku = validateHypotheticalSku(suppliedSku ?? '');
  if (sku !== null) assumptions.push({ id: 'hypothetical-sku-value', state: { state: 'value', value: sku },
    reason: 'Explicit workflow SKU string for conditional replay; no actual boot/SKU provenance is asserted' });
  return assumptions.map(({ id, state, reason }) => {
    const replay = qPropertyProvenance(readFile, { vendorAndroidVersion, hypotheticalBootProperties: { [skuProperty]: state } });
    return { id, hypothetical: true, reason, assumption: { property: skuProperty, ...state, hypothetical: true, evidence: null },
      remainingUnknownProperties: Object.entries(replay.bootPropertyStates).filter(([, value]) => value.state === 'unknown').map(([name]) => name),
      replay, actualBootPropertyProven: false, appliedToRomImage: false };
  });
}

export function propertyScenarios(provenance, branches = []) {
  const properties = Object.fromEntries(linkerProperties.filter(name => Object.hasOwn(provenance.effective, name)).map(name => [name, provenance.effective[name]]));
  const scenario = (id, hypothetical, values) => ({ id, hypothetical, properties: values,
    propertyFileReplayComplete: provenance.fileReplayComplete,
    propertyOrigins: hypothetical ? null : Object.fromEntries(linkerProperties.map(name => [name, provenance.origins[name] ?? null])),
    propertyInputKind: hypothetical ? 'synthetic-override-for-hypothesis' : 'reconstructed-from-supplied-image-files-under-Q-source-order',
    controlProfile: hypothetical ? 'private-vndk30' : 'modeled-baseline',
    diagnosticEligible: provenance.fileReplayComplete,
    propertyAreaIsFixture: true, stockPropertyAreaVerified: false, bootPropertySelectionValidated: false,
    selections: [], models: [], closures: [], runtimeResults: [], runtimeFixtures: [], findings: [],
    configSelectionAndSubsetExecutionValidated: false, fullRomNamespaceValidated: false, namespaceValidated: false,
    readyToPackage: false, readyToFlash: false, deviceBootTested: false });
  const base = branches.find(branch => branch.id === 'hypothetical-sku-absent');
  const controlBase = base?.replay ?? provenance;
  const controlProperties = Object.fromEntries(linkerProperties.filter(name => Object.hasOwn(controlBase.effective, name)).map(name => [name, controlBase.effective[name]]));
  const result = [scenario('file-derived', false, properties),
    { ...scenario('hypothetical-vndk30', true, { ...controlProperties, 'ro.vndk.version': '30', 'ro.vndk.lite': 'false' }),
      diagnosticEligible: base ? base.replay.conditionalReplayComplete : provenance.fileReplayComplete,
      bootBranch: base?.id ?? null, conditionalReplayComplete: controlBase.conditionalReplayComplete,
      bootAssumption: base?.assumption ?? null,
      hypotheticalChanges: [{ name: 'ro.vndk.version', fileDerivedValue: properties['ro.vndk.version'] ?? null, value: '30' },
        { name: 'ro.vndk.lite', fileDerivedValue: properties['ro.vndk.lite'] ?? null, value: 'false' }],
      appliedToRomImage: false }];
  for (const branch of branches) result.push({ ...scenario(branch.id, true,
    Object.fromEntries(linkerProperties.filter(name => Object.hasOwn(branch.replay.effective, name)).map(name => [name, branch.replay.effective[name]]))),
    controlProfile: 'modeled-baseline', diagnosticEligible: branch.replay.conditionalReplayComplete,
    conditionalReplayComplete: branch.replay.conditionalReplayComplete, propertyInputKind: 'conditional-image-file-replay-with-hypothetical-boot-property',
    bootBranch: branch.id, bootAssumption: branch.assumption, propertyOrigins: branch.replay.origins, appliedToRomImage: false });
  return result;
}

export function fixtureProperties(scenario) {
  const properties = { ...scenario.properties };
  const assumption = scenario.bootAssumption;
  if (assumption) {
    if (!scenario.hypothetical || assumption.property !== skuProperty || !['absent', 'value'].includes(assumption.state)) throw new Error('Only an explicit hypothetical SKU state can enter a fixture');
    if (assumption.state === 'value') {
      const sku = validateHypotheticalSku(assumption.value);
      if (sku === null) throw new Error('A hypothetical SKU value must be nonempty; absence is a separate explicit state');
      properties[skuProperty] = sku;
    }
    else delete properties[skuProperty];
  }
  return properties;
}

export function validateInstalledProvider(item) {
  const match = item.path?.match(/^\/system\/(lib|lib64)\/vayu-vendor-runtime\/([A-Za-z0-9+_.@-]+\.so)$/);
  const excluded = ['libc.so', 'libdl.so', 'libm.so', 'ld-android.so', 'libvayu_throw_test.so', 'libvayu_namespace_binder.so', 'libvayu_namespace_unwind.so'];
  if (!match || excluded.includes(match[2]) || item.soname !== match[2]
    || item.abi !== (match[1] === 'lib' ? 'ELF32-machine40' : 'ELF64-machine183')
    || !Number.isSafeInteger(item.bytes) || item.bytes <= 0 || !/^[a-f0-9]{64}$/.test(item.sha256 ?? '')
    || !Array.isArray(item.needed) || item.needed.some(name => !/^[A-Za-z0-9+_.@-]+\.so$/.test(name))) throw new Error('Invalid assembled runtime provider');
  return item;
}

export function parseLdConfig(text) {
  const directories = [];
  const sections = {};
  const warnings = [];
  let section = null;
  for (const [index, raw] of text.split('\n').entries()) {
    const line = raw.split('#')[0].trim();
    if (!line) continue;
    const heading = line.match(/^\[(.*)\]$/);
    if (heading) {
      section = heading[1];
      if (Object.hasOwn(sections, section)) throw new Error(`Duplicate section: ${section}`);
      sections[section] = {};
      continue;
    }
    const property = line.match(/^([^=]*?)(\+=|=)(.*)$/);
    if (!property) { warnings.push({ line: index + 1, kind: 'invalid-format' }); continue; }
    const [, rawKey, operator, rawValue] = property;
    const key = rawKey.trim();
    let value = rawValue.trim();
    if (section === null) {
      // The actual parser considers only assignments before the first section.
      if (operator !== '=' || !key.startsWith('dir.') || !value) {
        warnings.push({ line: index + 1, kind: 'invalid-directory-assignment' });
      } else directories.push({ section: key.slice(4), path: value.replace(/\/+$/, ''), line: index + 1 });
      continue;
    }
    const properties = sections[section];
    if (operator === '+=' && Object.hasOwn(properties, key)) {
      if (/\.(?:links|namespaces)$/.test(key)) value = `${properties[key]},${value}`;
      else if (/\.(?:paths|shared_libs)$/.test(key)) value = `${properties[key]}:${value}`;
      else { warnings.push({ line: index + 1, kind: 'unsupported-append', key }); continue; }
    }
    properties[key] = value;
  }
  return { directories, sections, warnings };
}

export function selectLdConfig({ binary, arch, vndkVersion, vndkLite = false }, exists) {
  const candidates = [];
  const apex = binary.match(/^\/apex\/([^/]+)\/bin\/[^/]+$/);
  if (apex) candidates.push(`/apex/${apex[1]}/etc/ld.config.txt`);
  candidates.push(`/system/etc/ld.config.${arch}.txt`);
  candidates.push(vndkLite ? '/system/etc/ld.config.vndk_lite.txt'
    : `/system/etc/ld.config${vndkVersion && vndkVersion !== 'current' ? `.${vndkVersion}` : ''}.txt`);
  for (const filename of candidates) if (exists(filename)) return { path: filename, candidates };
  return { path: '/system/etc/ld.config.txt', candidates };
}

export function selectLdSection(config, binary, resolveDirectory = directory => directory) {
  for (const item of config.directories) {
    const directory = resolveDirectory(item.path);
    if (directory && binary.startsWith(`${directory}/`)) return item.section;
  }
  return null;
}

export function compileLdSection(config, section, directory, vndkVersion) {
  const properties = config.sections[section];
  if (!properties) throw new Error(`Section not found: ${section}`);
  const list = (value, delimiter) => (value ?? '').split(delimiter).map(item => item.trim()).filter(Boolean);
  const expand = value => value.replace(/\$(?:\{(LIB|VNDK_VER|SDK_VER)\}|(LIB|VNDK_VER|SDK_VER))/g, (_, braces, bare) => ({
    LIB: directory, VNDK_VER: vndkVersion && vndkVersion !== 'current' ? `-${vndkVersion}` : '', SDK_VER: '29',
  })[braces ?? bare]);
  const names = ['default', ...list(properties['additional.namespaces'], ',')];
  if (new Set(names).size !== names.length) throw new Error('Duplicate namespace declaration');
  const namespaces = Object.fromEntries(names.map(name => {
    const prefix = `namespace.${name}.`;
    const links = list(properties[`${prefix}links`], ',').map(target => {
      if (!names.includes(target)) throw new Error(`Undefined namespace: ${target}`);
      const all = properties[`${prefix}link.${target}.allow_all_shared_libs`] === 'true';
      const shared = list(properties[`${prefix}link.${target}.shared_libs`], ':');
      if (all === Boolean(shared.length)) throw new Error(`Invalid shared library list: ${name}->${target}`);
      return { target, all, shared };
    });
    return [name, { name, isolated: properties[`${prefix}isolated`] === 'true',
      visible: properties[`${prefix}visible`] === 'true',
      search: list(expand(properties[`${prefix}search.paths`] ?? ''), ':'),
      permitted: list(expand(properties[`${prefix}permitted.paths`] ?? ''), ':'),
      whitelisted: list(properties[`${prefix}whitelisted`], ':'), links }];
  }));
  return { section, namespaces };
}

export function namespaceAccessible(namespace, filename) {
  if (!namespace.isolated) return true;
  if (namespace.whitelisted.length && !namespace.whitelisted.includes(path.posix.basename(filename))) return false;
  // Search paths allow immediate children; permitted paths also allow descendants.
  return namespace.search.includes(path.posix.dirname(filename))
    || namespace.permitted.some(directory => filename.startsWith(`${directory}/`));
}

export function configRoutingAudit(text, vndkVersion = '') {
  const config = parseLdConfig(text);
  return { sha256: hash(text), directories: config.directories, warnings: config.warnings,
    routes: abis.flatMap(abi => ['system', 'vendor'].map(section => {
      const model = compileLdSection(config, section, abi.directory, vndkVersion);
      return { abi: abi.abi, section, namespaces: Object.values(model.namespaces).map(ns => ({ name: ns.name,
        isolated: ns.isolated, visible: ns.visible, search: ns.search, permitted: ns.permitted,
        privateRuntimeInSearch: ns.search.includes(`/system/${abi.directory}/${privateName}`),
        linkedNamespaces: ns.links.map(link => ({ target: link.target, all: link.all, allowedLibraryNames: link.shared.length })) })) };
    })), propertyAssumption: vndkVersion, configSelectionAndExecutionValidated: false, fullRomNamespaceValidated: false, readyToPackage: false, deviceBootTested: false };
}

// This model chooses one provider per edge, in path/link order. A link can load
// in its target namespace, but cannot recursively delegate the same edge through
// another link. Its dependencies start a new search in the provider's namespace.
// Relocations, symbol scopes, IFUNCs and arbitrary preloaded state are not modeled.
export function namespaceClosure({ section, abi, roots, inspect, resolveFile, initialNamespace = 'default' }) {
  const loaded = new Map(Object.keys(section.namespaces).map(name => [name, new Map()]));
  const queue = [];
  const nodes = [];
  const edges = [];
  const missing = [];
  function remember(item, namespace) {
    const names = loaded.get(namespace);
    const key = item.soname ?? path.posix.basename(item.path);
    if (names.has(key)) return names.get(key);
    const node = { ...item, namespace };
    names.set(key, node);
    nodes.push(node);
    queue.push(node);
    return node;
  }
  function local(name, namespace, parent) {
    const ns = section.namespaces[namespace];
    const runpath = (parent?.runpath ?? []).map(item => item.replace(/\$\{?ORIGIN\}?/g, path.posix.dirname(parent.path))
      .replace(/\$\{?LIB\}?/g, abi.startsWith('ELF64') ? 'lib64' : 'lib'));
    const candidates = name.includes('/') ? [name] : [...runpath, ...ns.search].map(directory => `${directory}/${name}`);
    for (const rawCandidate of candidates) {
      if (!rawCandidate.startsWith('/')) continue;
      const candidate = path.posix.normalize(rawCandidate);
      const resolved = resolveFile(candidate);
      if (!resolved || !namespaceAccessible(ns, resolved)) continue;
      const item = inspect(resolved);
      if (item?.abi === abi) return remember(item, namespace);
      // Wrong ELF class/machine at an earlier path is a rejection, not a
      // successful lookup in another ABI's export pool.
      if (item) return null;
    }
    return null;
  }
  function find(name, namespace, parent) {
    if (name === 'ld-android.so') return { path: '<donor-linker:ld-android.so>', namespace, synthetic: true };
    const ns = section.namespaces[namespace];
    const links = ns.links.filter(link => link.all || link.shared.includes(path.posix.basename(name)));
    if (!name.includes('/')) {
      if (loaded.get(namespace).has(name)) return loaded.get(namespace).get(name);
      for (const link of links) if (loaded.get(link.target).has(name)) return loaded.get(link.target).get(name);
    }
    const own = local(name, namespace, parent);
    if (own) return own;
    for (const link of links) {
      const provider = local(name, link.target, parent);
      if (provider) return provider;
    }
    return null;
  }
  for (const root of roots) {
    if (typeof root === 'string') {
      const resolved = resolveFile(root);
      const item = resolved && inspect(resolved);
      if (!item || item.abi !== abi) missing.push({ root, reason: 'root-missing-or-wrong-abi' });
      else remember(item, initialNamespace);
    } else {
      const item = find(root.name, initialNamespace, null);
      if (!item) missing.push({ root: root.name, namespace: initialNamespace, reason: 'root-not-reachable' });
    }
  }
  while (queue.length) {
    const parent = queue.shift();
    for (const name of parent.needed) {
      const provider = find(name, parent.namespace, parent);
      const edge = { from: parent.path, namespace: parent.namespace, needed: name,
        to: provider?.path ?? null, providerNamespace: provider?.namespace ?? null };
      edges.push(edge);
      if (!provider) missing.push(edge);
    }
  }
  return { nodes, edges, missing, relocationValidated: false };
}

// Read-only pre-split property area accepted by Android 10. It is a fixture in
// the runner's private root, never an Android property service or a phone file.
export function propertyArea(properties) {
  const buffer = Buffer.alloc(128 * 1024);
  let used = 20; // prop_bt root, relative to the 128-byte header
  const allocate = size => { const offset = used; used += Math.ceil(size / 4) * 4; if (used + 128 > buffer.length) throw new Error('Property fixture too large'); return offset; };
  const field = (node, offset) => buffer.readUInt32LE(128 + node + offset);
  const set = (node, offset, value) => buffer.writeUInt32LE(value, 128 + node + offset);
  const nodeName = node => buffer.subarray(128 + node + 20, 128 + node + 20 + field(node, 0)).toString();
  function child(parent, token) {
    let pointerNode = parent;
    let pointerField = 16;
    let node = field(pointerNode, pointerField);
    while (node) {
      const current = nodeName(node);
      const comparison = token.length - current.length || Buffer.compare(Buffer.from(token), Buffer.from(current));
      if (!comparison) return node;
      pointerNode = node;
      pointerField = comparison < 0 ? 8 : 12;
      node = field(pointerNode, pointerField);
    }
    node = allocate(20 + token.length + 1);
    set(node, 0, token.length);
    buffer.write(token, 128 + node + 20);
    set(pointerNode, pointerField, node);
    return node;
  }
  for (const [name, value] of Object.entries(properties)) {
    if (!/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/.test(name) || !/^[\x20-\x7e]{0,91}$/.test(value)) throw new Error('Invalid short property fixture');
    let node = 0;
    for (const token of name.split('.')) node = child(node, token);
    const info = allocate(96 + name.length + 1);
    set(node, 4, info);
    buffer.writeUInt32LE(value.length * 2 ** 24, 128 + info);
    buffer.write(value, 128 + info + 4);
    buffer.write(name, 128 + info + 96);
  }
  buffer.writeUInt32LE(used, 0);
  buffer.writeUInt32LE(0x504f5250, 8);
  buffer.writeUInt32LE(0xfc6ed0ab, 12);
  return buffer;
}

function logicalPath(filename) {
  if (!filename.startsWith('/') || filename.includes('\0') || path.posix.normalize(filename) !== filename) throw new Error(`Invalid logical path: ${filename}`);
  return filename;
}

const symlinkHopLimit = 40;
const resolutionChainLimit = 48;

export class RomResolutionError extends Error {
  constructor(resolution) {
    super(`ROM path resolution ${resolution.status}: ${resolution.requested} (at ${resolution.logical})`);
    this.name = 'RomResolutionError';
    this.code = { 'symlink-cycle': 'ROM_SYMLINK_CYCLE', 'symlink-limit': 'ROM_SYMLINK_LIMIT',
      'missing-projection': 'ROM_MISSING_PROJECTION' }[resolution.status] ?? 'ROM_PATH_RESOLUTION';
    this.resolution = resolution;
  }
}

// Report logical Android paths only. Physical source paths/stat objects stay on
// the runner and cannot cause a consumer to read a path outside the image map.
export function resolutionEvidence(resolution) {
  const { physical, stat, symlinks, ...evidence } = resolution;
  return evidence;
}

export class RomTree {
  constructor(mounts, { missingProjections = [] } = {}) {
    this.mounts = Object.entries(mounts).sort(([a], [b]) => b.length - a.length);
    this.missingProjections = missingProjections.map(item => typeof item === 'string'
      ? { path: item, reason: 'No image projection supplied' } : item);
    for (const item of this.missingProjections) {
      logicalPath(item.path);
      if (this.mounts.some(([prefix]) => prefix === item.path)) throw new Error(`Projection both present and missing: ${item.path}`);
    }
  }
  inspect(filename) {
    return this.#inspect(filename, true);
  }
  #inspect(filename, checkMissingProjections) {
    logicalPath(filename);
    const requested = filename;
    const symlinks = [];
    const chain = [];
    const visited = new Map();
    let chainEvents = 0;
    const trace = entry => { chainEvents++; if (chain.length < resolutionChainLimit) chain.push(entry); };
    const result = (status, details = {}) => ({ status, requested, logical: filename, linksFollowed: symlinks.length,
      hopLimit: symlinkHopLimit, chain, chainEvents, chainTruncated: chainEvents > chain.length,
      symlinks, ...details });
    for (;;) {
      if (checkMissingProjections) {
        const missing = this.missingProjections.find(item => filename === item.path || filename.startsWith(`${item.path}/`));
        if (missing) {
          trace({ kind: 'missing-projection', path: missing.path, remaining: filename, reason: missing.reason });
          // Metadata-only diagnosis of the unmounted donor/vendor view. This is
          // never used as a property source, a provider, or a successful mount.
          const underlying = this.#inspect(filename, false);
          return result('missing-projection', { projection: missing.path, reason: missing.reason,
            unprojectedLayout: { ...resolutionEvidence(underlying), metadataOnly: true, acceptedAsInput: false } });
        }
      }
      if (visited.has(filename)) {
        trace({ kind: 'repeated-resolution-state', path: filename, firstHop: visited.get(filename) });
        return result('symlink-cycle', { firstHop: visited.get(filename) });
      }
      visited.set(filename, symlinks.length);
      const mapping = this.mounts.find(([prefix]) => prefix === '/' || filename === prefix || filename.startsWith(`${prefix}/`));
      if (!mapping) {
        trace({ kind: 'unmapped-path', path: filename });
        return result('missing-projection', { projection: null, reason: 'No containing image projection; host fallback forbidden' });
      }
      const [prefix, root] = mapping;
      const components = filename.slice(prefix.length).split('/').filter(Boolean);
      let physical = root;
      let logical = prefix === '/' ? '' : prefix;
      let redirected = false;
      trace({ kind: 'projection', path: filename, projection: prefix });
      for (const [index, component] of components.entries()) {
        physical = path.join(physical, component);
        logical += `/${component}`;
        let stat;
        try { stat = fs.lstatSync(physical); }
        catch (error) {
          if (!['ENOENT', 'ENOTDIR'].includes(error.code)) throw error;
          trace({ kind: error.code === 'ENOENT' ? 'missing-entry' : 'not-directory', path: logical, projection: prefix });
          return result(error.code === 'ENOENT' ? 'missing-entry' : 'not-directory', { failedPath: logical });
        }
        if (stat.isSymbolicLink()) {
          const target = fs.readlinkSync(physical);
          const rewritten = path.posix.resolve(path.posix.dirname(logical), target, ...components.slice(index + 1));
          trace({ kind: 'symlink', path: logical, target, targetSha256: hash(Buffer.from(target)), rewritten, projection: prefix });
          if (symlinks.length === symlinkHopLimit) return result('symlink-limit', { nextLink: logical });
          symlinks.push({ path: logical, target });
          filename = rewritten;
          redirected = true;
          break;
        }
      }
      if (!redirected) return result('resolved', { physical, stat: fs.lstatSync(physical) });
    }
  }
  resolve(filename) {
    const item = this.inspect(filename);
    if (item.status === 'resolved') return item;
    if (['missing-entry', 'not-directory'].includes(item.status)) return null;
    throw new RomResolutionError(resolutionEvidence(item));
  }
  file(filename) { const item = this.resolve(filename); return item?.stat.isFile() ? item : null; }
  directory(filename) { const item = this.resolve(filename); return item?.stat.isDirectory() ? item.logical : null; }
}

export function readRomProperty(tree, filename, source = 'supplied-image-projection') {
  const item = tree.inspect(filename);
  if (item.status !== 'resolved') return { available: false, resolution: resolutionEvidence(item) };
  if (!item.stat.isFile()) return { available: false, resolution: { ...resolutionEvidence(item), status: 'not-regular-file' } };
  return { data: fs.readFileSync(item.physical), resolved: item.logical, symlinks: item.symlinks,
    resolution: resolutionEvidence(item), source: typeof source === 'function' ? source(item.logical) : source };
}

function elfReader(tree, hostTools) {
  const cache = new Map();
  return filename => {
    if (cache.has(filename)) return cache.get(filename);
    const file = tree.file(filename);
    if (!file) return null;
    const descriptor = fs.openSync(file.physical, 'r');
    const header = Buffer.alloc(20);
    let size;
    try { size = fs.readSync(descriptor, header, 0, 20, 0); } finally { fs.closeSync(descriptor); }
    if (size !== 20 || header.subarray(0, 4).toString('hex') !== '7f454c46' || header[5] !== 1) { cache.set(filename, null); return null; }
    const text = execFileSync(hostToolPath(hostTools, 'readelf'), ['--wide', '--dynamic', file.physical], { encoding: 'utf8', maxBuffer: 1024 * 1024 });
    const dynamic = parseReadelf(text);
    const runpath = text.match(/\(RUNPATH\)\s+Library runpath: \[([^\]]*)\]/)?.[1].split(':') ?? [];
    const item = { path: filename, abi: `ELF${header[4] === 2 ? 64 : 32}-machine${header.readUInt16LE(18)}`,
      needed: dynamic.needed, soname: dynamic.soname, runpath };
    cache.set(filename, item);
    return item;
  };
}

async function sourceAudit() {
  const sources = [...Object.entries(sourceDigests).map(([name, sha256]) => ({ name, sha256, repository: 'platform_bionic' })),
    ...Object.entries(initSourceDigests).map(([name, sha256]) => ({ name, sha256, repository: 'platform_system_core' }))];
  const results = await Promise.allSettled(sources.map(async ({ name, sha256, repository }) => {
    const url = `https://raw.githubusercontent.com/aosp-mirror/${repository}/android-10.0.0_r47/${name}`;
    const response = await fetch(url, { signal: AbortSignal.timeout(30000) });
    if (!response.ok) throw new Error(`AOSP source HTTP ${response.status}: ${name}`);
    const text = await response.text();
    if (hash(text) !== sha256) throw new Error(`AOSP source digest changed: ${name}`);
    const relevant = /get_ld_config_file|kLdConfigArchFilePath|USE_LD_CONFIG_FILE|ro\.vndk|file_is_in_dir|file_is_under_dir|ContextsPreSplit|PROP_AREA_(MAGIC|VERSION)|sizeof\(prop_info\)|property_load_boot_defaults|load_properties_from_file\("\/(?:system|prop|default|vendor|odm|product|factory)|it->second = value|Read-only property|process_kernel_dt\(\)|process_kernel_cmdline\(\)|export_kernel_boot_props\(\)|expand_props\(|prop_val.empty\(|def_val.empty\(|GetProperty\(prop_name|Could not expand filename|load_properties_from_file\(expanded_filename/;
    return { name, url, sha256, lines: text.split('\n').length,
      evidence: text.split('\n').flatMap((line, index) => relevant.test(line) ? [{ line: index + 1, text: line.trim() }] : []) };
  }));
  return { revision: 'android-10.0.0_r47', matchesDonorBuildProvenance: false,
    references: results.filter(item => item.status === 'fulfilled').map(item => item.value),
    errors: results.filter(item => item.status === 'rejected').map(item => String(item.reason)),
    scope: 'AOSP source reference; donor init is never executed; real donor linker tested only with labeled reconstructed/synthetic fixtures' };
}

function compilerPath() {
  const sdk = process.env.ANDROID_HOME ?? '/usr/local/lib/android/sdk';
  const root = path.join(sdk, 'ndk');
  const ndks = [process.env.ANDROID_NDK_LATEST_HOME, process.env.ANDROID_NDK_HOME,
    ...(fs.existsSync(root) ? fs.readdirSync(root).sort((a, b) => b.localeCompare(a, undefined, { numeric: true })).map(name => path.join(root, name)) : [])].filter(Boolean);
  const candidates = ndks.map(ndk => path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++'));
  const compiler = candidates.find(filename => fs.existsSync(filename));
  if (!compiler) throw new Error(`Android NDK clang++ missing; checked ${candidates.join(', ') || `no configured NDK and no installed NDK under ${root}`}; actual linker execution blocked`);
  return compiler;
}

function compileDiagnostics(work, abi, hostTools) {
  const compiler = hostToolPath(hostTools, 'clang++');
  const probe = path.join(work, `${abi.directory}-probe`);
  const marker = path.join(work, `${abi.directory}-marker.so`);
  const common = ['-target', abi.target, '-fno-exceptions', '-fno-rtti', '-nostdlib++', '-unwindlib=none'];
  execFileSync(compiler, [...common, '-fPIE', '-pie', path.join(project, 'tests/rom-namespace-probe.cpp'), '-ldl', '-Wl,-z,now', '-o', probe]);
  execFileSync(compiler, [...common, '-nostdlib', '-fno-stack-protector', '-shared', '-fPIC',
    path.join(project, 'tests/rom-namespace-marker.cpp'), '-Wl,-soname,libvayu_namespace_marker.so', '-o', marker]);
  return { probe, marker };
}

function summarizeClosure(closure) {
  const distinct = new Map(closure.missing.map(item => [JSON.stringify(item), item]));
  const donorToPrivate = closure.edges.filter(item => item.from.startsWith('/system/') && !item.from.includes(`/${privateName}/`) && item.to?.includes(`/${privateName}/`));
  return { nodes: closure.nodes.length, edges: closure.edges.length, missingEdges: closure.missing.length,
    distinctMissingEdges: distinct.size, missingExamples: [...distinct.values()].slice(0, 24),
    privateProviders: closure.nodes.filter(item => item.path.includes(`/${privateName}/`)).length,
    donorSystemToPrivateRuntimeEdges: donorToPrivate.length, donorSystemToPrivateRuntimeExamples: donorToPrivate.slice(0, 6),
    relocationValidated: false };
}

export function stageFile(tree, root, filename, staged, pendingSymlinks) {
  const resolved = tree.file(filename);
  if (!resolved) throw new Error(`Cannot stage absent ROM file: ${filename}`);
  for (const symlink of resolved.symlinks) {
    if (pendingSymlinks.has(symlink.path) && pendingSymlinks.get(symlink.path) !== symlink.target) throw new Error('Conflicting staged symlink');
    pendingSymlinks.set(symlink.path, symlink.target);
  }
  const target = path.join(root, resolved.logical);
  // Every symlink is interpreted by RomTree in Android's root. Never follow
  // absolute Android symlinks using the runner's root while staging.
  if (staged.has(resolved.logical)) return;
  const parent = path.dirname(target);
  fs.mkdirSync(parent, { recursive: true });
  fs.copyFileSync(resolved.physical, target);
  fs.chmodSync(target, resolved.stat.mode & 0o111 ? 0o755 : 0o644);
  staged.add(resolved.logical);
}

export function finishStagedSymlinks(root, pendingSymlinks) {
  // Links are installed last, deepest first. No host-side copy/mkdir operation
  // may traverse Android's absolute symlinks after this point.
  const entries = [...pendingSymlinks].sort(([a], [b]) => b.split('/').length - a.split('/').length);
  for (const [filename, link] of entries) {
    const target = path.join(root, filename);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    if (fs.lstatSync(target, { throwIfNoEntry: false })) throw new Error(`Staged link conflicts with a file or directory: ${filename}`);
    fs.symlinkSync(link, target);
  }
}

function assertHostMutationPath(root, filename) {
  let current = root;
  for (const component of path.relative(root, filename).split(path.sep)) {
    if (component === '..') throw new Error('Mutation escaped private root');
    current = path.join(current, component);
    if (fs.lstatSync(current, { throwIfNoEntry: false })?.isSymbolicLink()) throw new Error(`Host mutation would follow an Android symlink: ${filename}`);
  }
}

export function executionEvidence(stdout, stderr, { properties = {}, expectedConfig = null, bootAssumption = null } = {}) {
  const lines = `${stdout}\n${stderr}`.split('\n');
  const configReads = lines.filter(line => /(?:open|openat)\(/.test(line) && /ld\.config[^"\s]*\.txt/.test(line) && /\)\s*=\s*[0-9]+\s*$/.test(line));
  return { propertyObserved: linkerProperties.every(name => stdout.includes(`ROM_NAMESPACE_PROPERTY ${name}=${properties[name] ?? ''}\n`)
      && stdout.includes(`ROM_NAMESPACE_PROPERTY_PRESENT ${name}=${Object.hasOwn(properties, name) ? 1 : 0}\n`)),
    selectedConfigRead: Boolean(expectedConfig) && configReads.some(line => line.includes(`"${expectedConfig}"`)),
    bootFixtureAssertionPassed: !bootAssumption || stdout.includes(`ROM_NAMESPACE_BOOT_PROPERTY ${skuProperty}=${bootAssumption.state === 'value' ? bootAssumption.value : ''}\n`)
      && stdout.includes(`ROM_NAMESPACE_BOOT_PROPERTY_PRESENT ${skuProperty}=${bootAssumption.state === 'value' ? 1 : 0}\n`),
    fallbackWarning: /couldn't read .*using default configuration|undefined namespace|list of shared_libs.*empty/.test(stderr),
    providerAssertionsPassed: stdout.includes('ROM_NAMESPACE_SUBSET_PASS\n'),
    namespaceDenialObserved: stdout.includes('ROM_NAMESPACE_DENIAL outside-file namespace-accessibility\n'),
    configReads, diagnostics: lines.filter(line => line.startsWith('ROM_NAMESPACE_')).slice(0, 50) };
}

export function negativeExecutionPassed(result, baseline, log = '') {
  const providerRejected = [10, 11, 12, 13, 14, 15].includes(result.exit) && result.propertyObserved
    && result.diagnostics?.some(line => line.startsWith('ROM_NAMESPACE_FAIL provider-'));
  const unwindRejected = result.mode === 'stock-cxx' && result.exit === 1 && /cannot locate symbol.*[Uu]nwind/.test(log);
  return Boolean(baseline.length === 2 && baseline.every(item => item.passed) && !result.error && !result.signal
    && result.bootFixtureAssertionPassed !== false
    && (providerRejected || unwindRejected));
}

// Constructing a command is safe for source-only fixtures; only executeProbe
// launches it, on the guarded Actions image-audit path.
export function probeCommand({ root, abi, role, scenario, expectation, properties = scenario.properties, hostTools }) {
  const executable = `/${role === 'framework' ? 'system' : 'vendor'}/bin/vayu-rom-namespace-probe`;
  return { file: hostToolPath(hostTools, 'unshare'), args: ['--mount', '--propagation', 'private', '--net', '--pid', '--fork', '--kill-child', `--mount-proc=${path.join(root, 'proc')}`,
    hostToolPath(hostTools, 'chroot'), '--userspec=65534:65534', root, '/audit-qemu', '-strace', '-E', 'LD_DEBUG=1',
    `/system/bin/${abi.linker}`, executable, role, abi.directory,
    ...linkerProperties.map(name => properties[name] ?? ''), expectation.cxx, expectation.log, expectation.bridge ? 'bridge' : 'no-bridge'],
  env: { ...hostEnvironment } };
}

function executeProbe(root, abi, role, mode, scenario, expectation, hostTools, properties = scenario.properties) {
  const command = probeCommand({ root, abi, role, scenario, expectation, properties, hostTools });
  const run = spawnSync(command.file, command.args,
    { encoding: 'utf8', timeout: 60000, maxBuffer: 8 * 1024 * 1024, env: command.env });
  const stdout = run.stdout ?? '';
  const stderr = run.stderr ?? '';
  const evidence = executionEvidence(stdout, stderr, { properties, expectedConfig: expectation.config, bootAssumption: scenario.bootAssumption });
  const passed = run.status === 0 && !run.error && evidence.propertyObserved && evidence.selectedConfigRead
    && evidence.bootFixtureAssertionPassed && !evidence.fallbackWarning && evidence.providerAssertionsPassed && evidence.namespaceDenialObserved;
  // QEMU's complete syscall trace remains on the runner. Only bounded diagnostic
  // excerpts and successful config reads go into the small report artifact.
  const log = [...evidence.diagnostics, ...evidence.configReads,
    ...stderr.split('\n').filter(line => /CANNOT LINK|cannot locate symbol|not accessible|couldn't read|Operation not permitted|No such file|unshare:|chroot:/.test(line)).slice(-24),
    ...(run.error ? [run.error.message] : [])].join('\n') + '\n';
  fs.writeFileSync(path.join(reports, `${scenario.id}-${abi.directory}-${role}-${mode}.txt`), log);
  fs.writeFileSync(path.join(path.dirname(root), `${abi.directory}-${role}-${mode}-syscalls.txt`), `${stdout}\n${stderr}`);
  return { abi: abi.abi, role, mode, scenario: scenario.id, hypothetical: scenario.hypothetical,
    hostExecution: { unshare: command.file, chroot: hostToolPath(hostTools, 'chroot'), environment: command.env },
    propertyInputKind: scenario.propertyInputKind, bootAssumption: scenario.bootAssumption ?? null,
    propertyAreaIsFixture: true, stockPropertyAreaVerified: false,
    properties, expected: expectation, exit: run.status, signal: run.signal, error: run.error?.message ?? null, passed, ...evidence };
}

async function runtimeAudit({ tree, work, report, configurations, stagePaths, runtime, inspect, hostTools }) {
  const builds = new Map();
  for (const scenario of report.scenarios) {
    if (!scenario.diagnosticEligible) {
      scenario.runtimeBlocker = 'This scenario has an unresolved property replay; unknown file-derived boot input is not executed as absence';
      continue;
    }
    try { await runtimeScenario({ tree, work, scenario, configurations, stagePaths, runtime, inspect, builds, hostTools }); }
    catch (error) { scenario.runtimeBlocker = error.stack ?? error.message; }
  }
}

async function runtimeScenario({ tree, work, scenario, configurations, stagePaths, runtime, inspect, builds, hostTools }) {
  const results = scenario.runtimeResults;
  const scenarioWork = path.join(work, scenario.id);
  fs.mkdirSync(scenarioWork, { mode: 0o755 });
  for (const abi of abis) {
    const root = path.join(scenarioWork, `${abi.directory}-root`);
    fs.mkdirSync(root, { mode: 0o755 });
    const staged = new Set();
    const pendingSymlinks = new Map();
    const build = builds.get(abi.abi) ?? compileDiagnostics(work, abi, hostTools);
    builds.set(abi.abi, build);
    for (const filename of stagePaths) {
      if (filename.includes('/bin/') || inspect(filename)?.abi !== abi.abi) continue;
      stageFile(tree, root, filename, staged, pendingSymlinks);
    }
    for (const filename of configurations) stageFile(tree, root, filename, staged, pendingSymlinks);
    stageFile(tree, root, `/system/bin/${abi.linker}`, staged, pendingSymlinks);
    // Preserve which directory entries the actual parser can canonicalize.
    for (const config of scenario.models.filter(item => item.abi === abi.abi)) for (const ns of Object.values(config.model.namespaces)) {
      for (const directory of [...(ns.declaredSearch ?? ns.search), ...ns.permitted]) if (tree.directory(directory)) {
        const resolved = tree.resolve(directory);
        fs.mkdirSync(path.join(root, resolved.logical), { recursive: true });
        for (const symlink of resolved.symlinks) pendingSymlinks.set(symlink.path, symlink.target);
      }
    }
    for (const directory of ['system/bin', 'vendor/bin', 'audit-outside', 'dev', 'proc']) fs.mkdirSync(path.join(root, directory), { recursive: true });
    for (const role of ['system', 'vendor']) {
      const target = path.join(root, role, 'bin/vayu-rom-namespace-probe');
      fs.copyFileSync(build.probe, target);
      fs.chmodSync(target, 0o755);
    }
    fs.copyFileSync(build.marker, path.join(root, 'audit-outside/libvayu_namespace_marker.so'));
    fs.chmodSync(path.join(root, 'audit-outside/libvayu_namespace_marker.so'), 0o644);
    const qemu = hostToolPath(hostTools, abi.qemu);
    fs.copyFileSync(qemu, path.join(root, 'audit-qemu'));
    fs.chmodSync(path.join(root, 'audit-qemu'), 0o755);
    finishStagedSymlinks(root, pendingSymlinks);
    const propertyFile = path.join(root, 'dev/__properties__');
    const candidateFile = path.join(root, 'system/etc/ld.config.30.txt');
    const privateCxx = path.join(root, `system/${abi.directory}/${privateName}/libc++.so`);
    for (const filename of [propertyFile, candidateFile, privateCxx]) assertHostMutationPath(root, filename);
    const setProperties = properties => {
      fs.writeFileSync(propertyFile, propertyArea(fixtureProperties({ ...scenario, properties })));
      fs.chownSync(propertyFile, 0, 0);
      fs.chmodSync(propertyFile, 0o444);
    };
    const expectations = Object.fromEntries(scenario.closures.filter(item => item.abi === abi.abi && ['framework-probe-runtime', 'vendor-probe-runtime'].includes(item.scope))
      .map(item => {
        const role = item.scope.split('-')[0];
        const cxx = item.providers.find(provider => provider.soname === 'libc++.so')?.path;
        const log = item.providers.find(provider => provider.soname === 'liblog.so')?.path;
        const config = scenario.selections.find(selection => selection.abi === abi.abi && selection.role === role)?.path;
        if (!cxx || !log || !config) throw new Error(`No modeled probe provider/config for ${scenario.id}/${abi.abi}/${role}`);
        return [role, { config, cxx, log, bridge: cxx.includes(`/${privateName}/`) }];
      }));
    if (!expectations.framework || !expectations.vendor) throw new Error(`Both role expectations required for ${scenario.id}/${abi.abi}`);
    setProperties(scenario.properties);
    const baseline = ['framework', 'vendor'].map(role => executeProbe(root, abi, role, 'baseline', scenario, expectations[role], hostTools));
    results.push(...baseline);
    const negatives = [];
    const candidateBytes = fs.readFileSync(candidateFile);
    const negative = (name, mutation, undo, controlProperties = scenario.properties) => {
      let result;
      try { mutation(); result = executeProbe(root, abi, 'vendor', name, scenario, expectations.vendor, hostTools, controlProperties); }
      finally { undo(); }
      // A crash, timeout or unrelated startup failure never passes a negative
      // control. The diagnostic must reach its explicit provider assertion or
      // the unpatched C++ control must fail on an unwind relocation.
      const log = fs.readFileSync(path.join(reports, `${scenario.id}-${abi.directory}-vendor-${name}.txt`), 'utf8');
      result.rejectedForExpectedReason = negativeExecutionPassed(result, [{ passed: true }, { passed: true }], log);
      result.passed = negativeExecutionPassed(result, baseline, log);
      negatives.push(result);
    };
    if (scenario.controlProfile === 'private-vndk30') {
      negative('config-path-drift', () => fs.writeFileSync(candidateFile, candidateBytes.toString().replaceAll(privateName, 'vayu-missing-runtime')),
        () => fs.writeFileSync(candidateFile, candidateBytes));
      const wrongSection = candidateBytes.toString().replace(/^(dir\.)vendor(\s*=\s*\/vendor\/bin\/?\s*)$/m, '$1system$2');
      if (wrongSection === candidateBytes.toString()) negatives.push({ abi: abi.abi, mode: 'section-drift', passed: false, reason: 'Exact /vendor/bin directory rule unavailable' });
      else negative('section-drift', () => fs.writeFileSync(candidateFile, wrongSection), () => fs.writeFileSync(candidateFile, candidateBytes));
      const controlProperties = { ...scenario.properties, 'ro.vndk.version': '29' };
      negative('vndk29-property', () => setProperties(controlProperties), () => setProperties(scenario.properties), controlProperties);
      // Missing config exercises the linker's real fallback; it must reach a
      // controlled mismatch, rather than being mistaken for a successful parser.
      negative('config-missing', () => fs.renameSync(candidateFile, `${candidateFile}.held`), () => fs.renameSync(`${candidateFile}.held`, candidateFile));
      const patched = fs.readFileSync(privateCxx);
      const stock = runtime.files.find(item => item.path === `vndk30/${abi.directory}/libc++.so`);
      if (!stock) throw new Error('Verified stock C++ negative control missing');
      negative('stock-cxx', () => fs.copyFileSync(path.join(runtimeRoot, stock.path), privateCxx), () => fs.writeFileSync(privateCxx, patched));
      for (const filename of [candidateFile, privateCxx]) {
        if (hash(fs.readFileSync(filename)) !== hash(filename === candidateFile ? candidateBytes : patched)) throw new Error('Diagnostic mutation was not restored');
      }
      results.push(...negatives);
    } else if (expectations.vendor.config !== '/system/etc/ld.config.30.txt') {
      let canary;
      try {
        fs.writeFileSync(candidateFile, candidateBytes.toString().replaceAll(privateName, 'vayu-unused-runtime-control'));
        canary = executeProbe(root, abi, 'vendor', 'unused-config30-canary', scenario, expectations.vendor, hostTools);
      } finally { fs.writeFileSync(candidateFile, candidateBytes); }
      canary.passed = baseline.every(item => item.passed) && canary.passed
        && !canary.configReads.some(line => line.includes('"/system/etc/ld.config.30.txt"'));
      results.push(canary);
    }
    scenario.runtimeFixtures.push({ abi: abi.abi, probeSha256: await fileHash(build.probe), markerSha256: await fileHash(build.marker),
      qemuSha256: await fileHash(qemu), qemuHostPath: qemu, compilerHostPath: hostToolPath(hostTools, 'clang++'),
      linkerSha256: await fileHash(tree.file(`/system/bin/${abi.linker}`).physical),
      stagedRegularFiles: staged.size, stagedVendorExecutables: 0, propertyAreaIsFixture: true,
      propertyInputKind: scenario.propertyInputKind, values: fixtureProperties(scenario), bootAssumption: scenario.bootAssumption ?? null,
      stockPropertyAreaVerified: false,
      propertyAreaSha256: await fileHash(propertyFile), sectionRules: parseLdConfig(candidateBytes.toString()).directories.filter(item => item.section === 'vendor'),
      isolation: { scope: 'requested launcher settings; successful host prerequisites alone do not prove isolation or linker execution',
        chroot: true, uid: 65534, gid: 65534, networkNamespace: true, pidNamespace: true, privateMountNamespace: true,
        deviceNodes: 0, procMounted: true, procScope: 'private runner PID namespace; required for linker realpath_fd canonicalization',
        ldLibraryPathUsed: false, ldConfigOverrideUsed: false, initExecuted: false } });
    fs.rmSync(root, { recursive: true }); // release this private ABI root before the next fixture
  }
}

async function main() {
  const hostPrerequisites = await prepareHostPrerequisites();
  const hostTools = hostPrerequisites.tools;
  const component = path.join(project, 'rom-namespace-system-input');
  const manifest = JSON.parse(fs.readFileSync(path.join(component, 'system-manifest.json')));
  const provenance = JSON.parse(fs.readFileSync(path.join(component, 'workflow-provenance.json')));
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  if (!/^\d+$/.test(process.env.SYSTEM_ASSEMBLY_RUN_ID ?? '') || !/^[a-f0-9]{40}$/.test(process.env.SYSTEM_ASSEMBLY_COMMIT ?? '')) throw new Error('Expected system assembly run and exact commit required');
  if (manifest.schema !== 1 || String(manifest.run) !== process.env.SYSTEM_ASSEMBLY_RUN_ID
    || provenance.id !== process.env.SYSTEM_ASSEMBLY_RUN_ID || provenance.headSha !== process.env.SYSTEM_ASSEMBLY_COMMIT
    || provenance.path !== '.github/workflows/system-assembly.yml' || provenance.conclusion !== 'success'
    || manifest.runtimeBundleRun !== plan.patchedNativeRuntime.bundleRun || manifest.runtimeBundleSha256 !== plan.patchedNativeRuntime.bundleSha256
    || manifest.readyToPackage !== false || manifest.deviceBootTested !== false) throw new Error('System component or workflow provenance differs');
  for (const role of ['base', 'donor']) {
    const selected = roms.find(item => item.role === role);
    if (manifest.source?.[role]?.md5 !== selected.md5 || manifest.source?.[role]?.version !== selected.version) throw new Error('System component ROM source differs');
  }
  const image = path.join(component, 'system.img');
  if (manifest.image?.name !== 'system' || fs.statSync(image).size !== manifest.image.bytes || await fileHash(image) !== manifest.image.sha256) throw new Error('System image checksum differs from assembly report');
  const runtime = await verifiedRuntimeInputs();
  const base = roms.find(item => item.role === 'base');
  const vendor = await readVendorCache(vendorCacheDirectory(path.join(project, '.rom-cache'), base, extractorKey()), base, extractorKey());
  if (!vendor) throw new Error('Checksum-verified stock vendor cache required');
  const source = await sourceAudit();
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-rom-namespace-audit-'));
  const mounts = [];
  const odmArchive = path.join(project, '.rom-cache/roms', `${base.md5}.zip`);
  const odmImage = path.join(work, 'stock-odm.img');
  let odmSource = null;
  const report = { schema: 3, run: process.env.GITHUB_RUN_ID, source: manifest.source, systemAssembly: provenance,
    hostPrerequisites,
    systemImage: manifest.image, runtimeBundleRun: manifest.runtimeBundleRun, runtimeBundleSha256: manifest.runtimeBundleSha256,
    sourceAudit: source, vendorScope: 'checksum-verified stock vayu vendor; no graphics/media/fstab overlays applied',
    configurations: [], scenarios: [], findings: [],
    previousBlocker: { run: '48012662439', commit: '38f264a',
      error: 'Actual stock vendor ro.vndk.version is not 30',
      cause: 'audit required the value in vendor/build.prop alone; that report only observed ro.vendor.build.version.sdk=30 and did not read vendor/default.prop',
      resolvedByNewRun: false },
    previousSymlinkFailure: { run: '48016451372', commit: 'd931ffe', path: '/odm/etc/build.prop',
      error: 'ROM symlink cycle: /odm/etc/build.prop',
      oldDiagnosticDistinguishedCycleFromHopLimit: false, oldReportContainedChain: false,
      exactOldChainEstablished: false, requiresNewRunnerEvidence: true },
    previousBootImportBlocker: { run: '48029486907', odmProjectionSucceeded: true,
      unknownBootProperty: skuProperty, imports: [{ path: '/vendor/build.prop', line: 573 }, { path: '/odm/etc/build.prop', line: 70 }],
      actualBootValueEstablished: false },
    previousHostExecutionFailure: { run: '48041634171', commit: 'c0e74cb', attempts: 18, exit: 127,
      error: 'unshare: failed to execute chroot: No such file or directory',
      cause: 'bare chroot was searched using PATH=/usr/bin:/bin, excluding Ubuntu /usr/sbin',
      hypotheticalClosureExecuted: true, donorLinkerExecuted: false, requiresNewRunnerEvidence: true },
    donorRuntimeIdentities: [],
    configSelectionAndSubsetExecutionValidated: false, fullRomNamespaceValidated: false, namespaceValidated: false,
    binderDriverIpcTested: false, frameworkHalTested: false, romInitExecuted: false, deviceBootTested: false,
    phonePartitionsWritten: false, readyToPackage: false, readyToFlash: false };
  const save = () => fs.writeFileSync(path.join(reports, 'rom-namespace-audit.json'), JSON.stringify(report, null, 2));
  const verifyInputImages = async () => {
    report.systemImageUnchanged = await fileHash(image) === manifest.image.sha256;
    report.stockVendorCacheUnchanged = Boolean(await readVendorCache(
      vendorCacheDirectory(path.join(project, '.rom-cache'), base, extractorKey()), base, extractorKey()));
    if (odmSource) {
      report.odmArchiveCacheUnchanged = await fileHash(odmArchive) === odmSource.checksum.sha256;
      if (report.odmSource?.image) report.stockOdmImageUnchanged = await fileHash(odmImage) === report.odmSource.image.sha256;
    }
    if (!report.systemImageUnchanged || !report.stockVendorCacheUnchanged
      || report.odmArchiveCacheUnchanged === false || report.stockOdmImageUnchanged === false) throw new Error('An input image changed');
  };
  function mount(filename, name) {
    const directory = path.join(work, name);
    fs.mkdirSync(directory, { mode: 0o755 });
    execFileSync(hostToolPath(hostTools, 'mount'), ['-t', 'ext4', '-o', 'ro,noload,loop', filename, directory]);
    mounts.push(directory);
    return directory;
  }
  try {
    const mounted = mount(image, 'system-image');
    const system = fs.existsSync(path.join(mounted, 'system/build.prop')) ? path.join(mounted, 'system') : mounted;
    const stockVendor = mount(vendor.image, 'stock-vendor');
    const projections = { '/': mounted, '/system': system, '/vendor': stockVendor };
    const flattened = ['apex/com.android.runtime.release', 'apex/com.android.runtime'].find(name => fs.lstatSync(path.join(system, name), { throwIfNoEntry: false })?.isDirectory());
    if (flattened) projections['/apex/com.android.runtime'] = path.join(system, flattened);
    report.apexProjection = flattened ? { source: `/system/${flattened}`, destination: '/apex/com.android.runtime',
      mode: 'flattened files copied into a private root; apex activation and boot not tested' } : null;
    const withoutOdm = new RomTree(projections);
    report.unprojectedOdmLayout = { metadataOnly: true, acceptedAsInput: false,
      checks: ['/odm/etc/build.prop', '/vendor/odm/etc/build.prop'].map(filename => resolutionEvidence(withoutOdm.inspect(filename))) };
    const missingProjections = [];
    try {
      if (!fs.lstatSync(odmArchive, { throwIfNoEntry: false })?.isFile()) throw new Error('Verified stock vayu ZIP cache not supplied for the separate ODM projection');
      odmSource = validateOdmZipSource(base, await checkChecksum(odmArchive, base.md5));
      report.odmSource = { ...odmSource, available: false, logicalProjection: '/odm', readOnly: true };
      const transfer = execFileSync(hostToolPath(hostTools, 'unzip'), ['-p', odmArchive, odmSource.transferMember], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 });
      report.odmSource.transferSha256 = hash(transfer);
      await extractMember(odmArchive, odmSource.dataMember, odmImage, transfer);
      report.odmSource.image = { bytes: fs.statSync(odmImage).size, sha256: await fileHash(odmImage) };
      projections['/odm'] = mount(odmImage, 'stock-odm');
      report.odmSource.available = true;
    } catch (error) {
      report.odmInputError = { message: error.message, code: error.code ?? null };
      missingProjections.push({ path: '/odm', reason: `Required stock ODM projection unavailable: ${error.message}` });
    }
    const tree = new RomTree(projections, { missingProjections });
    report.pathResolutionAudit = { projectedPrefixes: Object.keys(projections), missingProjections,
      projectionSources: Object.fromEntries(Object.keys(projections).map(prefix => [prefix,
        prefix === '/vendor' ? { source: 'verified-stock-vayu-vendor-cache', version: base.version }
          : prefix === '/odm' ? { source: 'verified-stock-vayu-odm-from-zip', version: base.version, sha256: report.odmSource.image.sha256 }
            : { source: 'verified-system-component', run: manifest.run, sha256: manifest.image.sha256 }])),
      checks: ['/odm', '/odm/etc/build.prop', '/vendor/odm', '/product/build.prop', '/product_services/build.prop']
        .map(filename => resolutionEvidence(tree.inspect(filename))),
      hostFallbackAllowed: false, unprojectedMetadataAcceptedAsPropertySource: false };
    const read = filename => { const item = tree.file(filename); if (!item) throw new Error(`Required ROM file missing: ${filename}`); return fs.readFileSync(item.physical, 'utf8'); };
    const policyVersion = tree.file('/vendor/etc/selinux/plat_sepolicy_vers.txt');
    const policyVersionText = policyVersion ? fs.readFileSync(policyVersion.physical, 'utf8').trim() : '';
    const vendorAndroidVersion = /^(\d+)\.\d+$/.test(policyVersionText) ? Number(policyVersionText.split('.')[0]) : null;
    report.vendorPolicyVersion = { path: '/vendor/etc/selinux/plat_sepolicy_vers.txt', available: Boolean(policyVersion),
      value: policyVersionText || null, sha256: policyVersion ? await fileHash(policyVersion.physical) : null,
      use: 'choose Q property loader ODM branch; never infer this from the unrelated vendor SDK property' };
    const propertyReader = filename => readRomProperty(tree, filename,
      logical => logical.startsWith('/vendor/') ? `verified-stock-vayu-vendor:${base.version}`
        : logical.startsWith('/odm/') ? `verified-stock-vayu-odm:${base.version}:${report.odmSource.image.sha256}`
          : `verified-system-component:${manifest.run}`);
    report.propertyProvenance = qPropertyProvenance(propertyReader, { vendorAndroidVersion });
    report.propertyProvenance.sourceReferences = source.references.filter(item => item.name.startsWith('init/'));
    report.propertyProvenance.sourceReferenceErrors = source.errors;
    const initFile = tree.file('/system/bin/init');
    const initStrings = execFileSync(hostToolPath(hostTools, 'strings'), [initFile.physical], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }).split('\n');
    report.propertyProvenance.donorInitEvidence = { path: '/system/bin/init', resolved: initFile.logical, sha256: await fileHash(initFile.physical),
      propertyFilePathStrings: report.propertyProvenance.files.filter(item => initStrings.includes(item.path)).map(item => item.path),
      stringPresenceProvesLoadOrder: false, actualInitLoadOrderExecuted: false };
    report.propertyProvenance.partitionProjection = Object.keys(projections);
    report.propertyProvenance.missingProjections = missingProjections;
    const suppliedSku = validateHypotheticalSku(process.env.HYPOTHETICAL_BOOT_SKU ?? '');
    report.hypotheticalSkuInput = { supplied: suppliedSku !== null, value: suppliedSku, hypothetical: true,
      source: 'explicit workflow input only; never read from current phone properties', actualBootEvidence: null };
    report.propertyBranches = hypotheticalPropertyBranches(propertyReader, report.propertyProvenance, { vendorAndroidVersion, suppliedSku });
    report.scenarios = propertyScenarios(report.propertyProvenance, report.propertyBranches);
    report.previousBlocker.resolvedByNewRun = report.propertyProvenance.files.some(item => item.path === '/vendor/default.prop' && item.available && item.loaded);
    if (!report.propertyProvenance.fileReplayComplete) report.findings.push({ kind: 'property-file-replay-incomplete', unresolved: report.propertyProvenance.unresolved });
    // Save provenance before ELF closure or a compiler/isolation blocker can fail.
    save();
    if (!report.propertyProvenance.fileReplayComplete && !report.scenarios.some(scenario => scenario.diagnosticEligible)) {
      report.status = 'property-provenance-incomplete-closure-and-runtime-not-executed';
      report.diagnosticsCompleted = false;
      report.actualInitPropertySelectionValidated = false;
      report.runtimeBlocker = 'Property provenance is incomplete and no fully resolved hypothetical branch is available; source/projection/import errors remain visible';
      for (const scenario of report.scenarios) scenario.runtimeBlocker = report.runtimeBlocker;
      const summary = '# ROM namespace audit blocked on property provenance\n\n'
        + `System run ${provenance.id}; previous namespace run 48016451372 reached the old symlink limit without saving its chain. The new report separates missing projection, repeated resolution state, symlink hop limit and ordinary missing files.\n\n`
        + `Property replay is incomplete (${report.propertyProvenance.unresolved.length} unresolved inputs); stock ODM projection available=${report.odmSource?.available === true}. Bounded logical path chains, source image identities, and metadata-only unprojected layout diagnostics are saved; none are substituted for ODM contents.\n\n`
        + 'Assignments and unknown boot property states remain visible with file hashes and source order. No file-derived or hypothetical branch has complete diagnostic inputs, so closure and QEMU do not run. All namespace/package/flash/device gates remain false. No ROM init, driver or phone partition was accessed.\n';
      fs.writeFileSync(path.join(reports, 'summary.md'), summary);
      process.exitCode = 1;
      return;
    }
    const original = read('/system/etc/ld.config.29.txt');
    const candidate = read('/system/etc/ld.config.30.txt');
    report.configRoutingAudit = configRoutingAudit(candidate, report.propertyProvenance.effective['ro.vndk.version'] ?? '');
    report.configRoutingAudit.scope = 'installed-config-text-only; version is a partial file-map value when provenance is incomplete';
    if (candidate !== vendorRuntimeConfig(original) || hash(candidate) !== manifest.linkerConfig?.sha256) throw new Error('Candidate linker config differs from the assembly transformation');
    for (const item of manifest.protectedFrameworkFiles ?? []) {
      if (hash(fs.readFileSync(tree.file(`/system/${item.name}`).physical)) !== item.sha256) throw new Error(`Protected framework input changed: ${item.name}`);
    }
    for (const item of manifest.changes ?? []) {
      validateInstalledProvider(item);
      const actual = tree.file(item.path);
      if (!actual || actual.stat.size !== item.bytes || await fileHash(actual.physical) !== item.sha256) throw new Error(`Installed runtime provider drift: ${item.path}`);
    }
    if (!manifest.changes?.length || manifest.changes.length !== manifest.runtimeFilesInstalled) throw new Error('Assembled provider inventory missing');
    report.verifiedInstalledProviders = manifest.changes.length;
    const configurations = fs.readdirSync(path.join(system, 'etc')).filter(name => /^ld\.config.*\.txt$/.test(name)).map(name => `/system/etc/${name}`);
    const parsed = new Map();
    for (const filename of configurations) {
      if (!tree.file(filename)) continue;
      const text = read(filename);
      parsed.set(filename, parseLdConfig(text));
      report.configurations.push({ path: filename, sha256: hash(text), symlinks: tree.file(filename).symlinks, warnings: parsed.get(filename).warnings });
    }
    const stagePaths = new Set(manifest.changes.map(item => item.path));
    const inspect = elfReader(tree, hostTools);
    const resolveFile = filename => {
      const item = tree.file(filename);
      if (!item) return null;
      stagePaths.add(filename); // retain aliases needed by the real search paths
      return item.logical;
    };
    const vendorRoots = files(stockVendor).filter(name => /^(?:lib(?:64)?|bin)\//.test(path.relative(stockVendor, name))).map(name => `/vendor/${path.relative(stockVendor, name)}`);
    const closureFile = path.join(work, 'full-namespace-closures.ndjson');
    let closureScenarios = 0;
    const recordClosure = value => { fs.appendFileSync(closureFile, `${JSON.stringify(value)}\n`); closureScenarios++; };
    for (const { scenario, abi } of report.scenarios.filter(scenario => scenario.diagnosticEligible).flatMap(scenario => abis.map(abi => ({ scenario, abi })))) {
      const vndkVersion = scenario.properties['ro.vndk.version'] ?? '';
      const vndkLite = ['1', 'true', 'y', 'yes', 'on'].includes(scenario.properties['ro.vndk.lite']);
      for (const role of ['framework', 'vendor']) {
        const binary = `/${role === 'framework' ? 'system' : 'vendor'}/bin/vayu-rom-namespace-probe`;
        const selection = selectLdConfig({ binary, arch: abi.arch, vndkVersion, vndkLite }, filename => Boolean(tree.file(filename)));
        const config = parsed.get(selection.path);
        const section = config && selectLdSection(config, binary, filename => tree.directory(filename));
        scenario.selections.push({ abi: abi.abi, role, binary, properties: scenario.properties, ...selection, section });
        if (selection.path !== '/system/etc/ld.config.30.txt') scenario.findings.push({ kind: 'candidate-config-not-selected', abi: abi.abi, role,
          selected: selection.path, fileDerived: !scenario.hypothetical, propertyOrigins: scenario.hypothetical ? null :
            Object.fromEntries(['ro.vndk.version', 'ro.vndk.lite'].map(name => [name, report.propertyProvenance.origins[name] ?? null])) });
        if (!section) { scenario.findings.push({ kind: 'no-matching-config-section', abi: abi.abi, role }); continue; }
        const model = compileLdSection(config, section, abi.directory, vndkVersion);
        for (const namespace of Object.values(model.namespaces)) {
          namespace.declaredSearch = namespace.search;
          namespace.search = namespace.search.map(directory => tree.directory(directory)).filter(Boolean);
        }
        scenario.models.push({ abi: abi.abi, role, config: selection.path, model });
        const closure = namespaceClosure({ section: model, abi: abi.abi, roots: [{ name: 'libc++.so' }, { name: 'liblog.so' }, { name: 'libc.so' }, { name: 'libdl.so' }], inspect, resolveFile });
        for (const node of closure.nodes) stagePaths.add(node.path);
        recordClosure({ scenario: scenario.id, abi: abi.abi, role, closure });
        scenario.closures.push({ abi: abi.abi, scope: `${role}-probe-runtime`, ...summarizeClosure(closure),
          providers: closure.nodes.filter(node => ['libc++.so', 'liblog.so', 'libc.so', 'libdl.so'].includes(node.soname)).map(({ path: filename, namespace, soname }) => ({ path: filename, namespace, soname })) });
        if (closure.missing.length) scenario.findings.push({ kind: 'probe-transitive-closure-gaps', abi: abi.abi, role, count: closure.missing.length });
        for (const name of role === 'framework' ? ['sphal', 'vndk'] : ['default', 'vndk', 'system']) {
          if (!model.namespaces[name]) continue;
          // Audit each private provider from a fresh load state. This avoids
          // making one root's SONAME selection silently stand in for all roots.
          const summaries = [];
          for (const item of manifest.changes.filter(item => item.abi === abi.abi)) {
            const individual = namespaceClosure({ section: model, abi: abi.abi, roots: [{ name: item.soname }], initialNamespace: name, inspect, resolveFile });
            for (const node of individual.nodes) stagePaths.add(node.path);
            const selectedRoot = individual.nodes.find(node => node.soname === item.soname);
            summaries.push({ root: item.path, selected: selectedRoot?.path ?? null, summary: summarizeClosure(individual) });
            recordClosure({ scenario: scenario.id, abi: abi.abi, role, namespace: name, root: item.path, closure: individual });
          }
          scenario.closures.push({ abi: abi.abi, scope: `${role}-${name}-private-provider-roots`, roots: summaries.length,
            rootsSelectingInstalledProvider: summaries.filter(item => item.root === item.selected).length,
            rootsWithMissingEdges: summaries.filter(item => item.summary.missingEdges).length,
            missingEdges: summaries.reduce((sum, item) => sum + item.summary.missingEdges, 0),
            selectionMismatchExamples: summaries.filter(item => item.root !== item.selected).slice(0, 12),
            missingExamples: summaries.filter(item => item.summary.missingEdges).slice(0, 6), relocationValidated: false });
          if (role === 'framework' && summaries.some(item => item.root !== item.selected)) scenario.findings.push({ kind: 'framework-vendor-namespace-does-not-select-private-runtime', abi: abi.abi, namespace: name,
            count: summaries.filter(item => item.root !== item.selected).length });
          if (role === 'vendor' && !model.namespaces[name].isolated) scenario.findings.push({ kind: 'vendor-namespace-not-isolated', abi: abi.abi, namespace: name });
        }
        if (role === 'vendor') {
          const roots = vendorRoots.filter(filename => inspect(filename)?.abi === abi.abi);
          const summaries = [];
          for (const filename of roots) {
            const individual = namespaceClosure({ section: model, abi: abi.abi, roots: [filename], inspect, resolveFile });
            for (const node of individual.nodes) if (!node.path.includes('/bin/')) stagePaths.add(node.path);
            summaries.push({ root: filename, ...summarizeClosure(individual) });
            recordClosure({ scenario: scenario.id, abi: abi.abi, role, root: filename, closure: individual });
          }
          scenario.closures.push({ abi: abi.abi, scope: 'stock-vendor-default-roots', roots: summaries.length,
            rootsWithMissingEdges: summaries.filter(item => item.missingEdges).length,
            missingEdges: summaries.reduce((sum, item) => sum + item.missingEdges, 0),
            missingExamples: summaries.filter(item => item.missingEdges).slice(0, 10),
            loadContextAssumption: 'each vendor ELF as a fresh default-namespace root; actual dlopen caller context is not established', relocationValidated: false });
        }
      }
    }
    for (const abi of abis) {
      for (const name of ['libc.so', 'libdl.so', 'libm.so']) {
        const file = tree.file(`/system/${abi.directory}/${name}`);
        const donor = runtime.files.find(item => item.path === `donor/${abi.directory}/${name}`);
        if (!file || !donor) throw new Error(`Donor bionic identity missing: ${abi.directory}/${name}`);
        const sha256 = await fileHash(file.physical);
        const identity = { abi: abi.abi, requested: `/system/${abi.directory}/${name}`, resolved: file.logical,
          sha256, priorHarnessSource: donor.source, priorHarnessSha256: donor.sha256, matchesPriorHarness: sha256 === donor.sha256 };
        report.donorRuntimeIdentities.push(identity);
        if (!identity.matchesPriorHarness) report.findings.push({ kind: 'actual-rom-bionic-differs-from-prior-harness', ...identity });
        stagePaths.add(`/system/${abi.directory}/${name}`);
      }
      const donorLinker = runtime.files.find(item => item.path === `donor/bin/${abi.linker}`);
      const actualLinker = tree.file(`/system/bin/${abi.linker}`);
      if (!donorLinker || !actualLinker) throw new Error('Stock donor linker identity missing');
      const linkerHash = await fileHash(actualLinker.physical);
      const identity = { abi: abi.abi, requested: `/system/bin/${abi.linker}`, resolved: actualLinker.logical,
        sha256: linkerHash, priorHarnessSource: donorLinker.source, priorHarnessSha256: donorLinker.sha256, matchesPriorHarness: linkerHash === donorLinker.sha256 };
      report.donorRuntimeIdentities.push(identity);
      if (!identity.matchesPriorHarness) report.findings.push({ kind: 'actual-rom-linker-differs-from-prior-harness', ...identity });
    }
    report.fullClosureReport = { location: 'runner temporary directory only; streamed NDJSON deliberately excluded from report artifact', scenarios: closureScenarios,
      symbolAnalysisPerformed: false, symbolUnionUsed: false, searchOrderModeled: true, relocationsModeled: false,
      limitation: 'not a complete bionic simulation; arbitrary prior loads, global symbol scopes, ASAN and actual process dlopen contexts remain untested' };
    save();
    try { await runtimeAudit({ tree, work, report, configurations: [...parsed.keys()], stagePaths, runtime, inspect, hostTools }); }
    catch (error) { report.runtimeBlocker = error.stack ?? error.message; }
    for (const scenario of report.scenarios) {
      const baseline = scenario.runtimeResults.filter(item => item.mode === 'baseline');
      const controls = scenario.runtimeResults.filter(item => item.mode !== 'baseline');
      scenario.fixtureBaselinePassed = baseline.length === 4 && baseline.every(item => item.passed);
      scenario.fixtureControlsPassed = scenario.controlProfile === 'private-vndk30'
        ? controls.length === 10 && controls.every(item => item.passed)
        : controls.length === scenario.selections.filter(item => item.role === 'vendor' && item.path !== '/system/etc/ld.config.30.txt').length
          && controls.every(item => item.passed);
      scenario.fixtureDiagnosticsPassed = scenario.fixtureBaselinePassed && scenario.fixtureControlsPassed;
      scenario.candidateConfigSelectedByModel = scenario.selections.length === 4 && scenario.selections.every(item => item.path === '/system/etc/ld.config.30.txt');
    }
    // No reconstructed or hypothetical property area can validate the actual
    // donor-init property load, even when every real linker probe passes.
    report.configSelectionAndSubsetExecutionValidated = false;
    report.actualInitPropertySelectionValidated = false;
    const hypotheses = report.scenarios.filter(scenario => scenario.hypothetical);
    const eligibleHypotheses = hypotheses.filter(scenario => scenario.diagnosticEligible);
    report.eligibleHypotheticalDiagnosticsCompleted = source.errors.length === 0 && eligibleHypotheses.length > 0
      && eligibleHypotheses.every(scenario => scenario.fixtureDiagnosticsPassed);
    report.hypotheticalDiagnosticsCompleted = source.errors.length === 0 && hypotheses.length > 0
      && hypotheses.every(scenario => scenario.diagnosticEligible && scenario.fixtureDiagnosticsPassed);
    report.diagnosticsCompleted = source.errors.length === 0 && report.propertyProvenance.fileReplayComplete
      && report.scenarios.every(scenario => scenario.diagnosticEligible && scenario.fixtureDiagnosticsPassed);
    report.status = report.diagnosticsCompleted ? 'file-property-replay-and-separated-fixture-probes-completed-rom-unvalidated'
      : !report.propertyProvenance.fileReplayComplete && report.hypotheticalDiagnosticsCompleted
        ? 'file-derived-incomplete-hypothetical-fixtures-completed-rom-unvalidated'
        : 'property-provenance-or-fixture-probe-blocked-rom-unvalidated';
    save();
    const summary = '# ROM linker configuration audit\n\n'
      + `System assembly run ${provenance.id}, commit ${provenance.headSha}. Checked ${report.verifiedInstalledProviders} installed providers. Earlier run 48012662439 read vendor/build.prop alone and failed before config execution; its blocker remains recorded.\n\n`
      + `Q source-order observed file-map value ro.vndk.version=${report.propertyProvenance.effective['ro.vndk.version'] ?? '<not observed>'}, from ${report.propertyProvenance.origins['ro.vndk.version']?.path ?? '<none>'}. File-derived replay complete: ${report.propertyProvenance.fileReplayComplete}; values remain partial when unknown imports can override them. Actual boot SKU is ${report.propertyProvenance.bootPropertyStates[skuProperty]?.state ?? 'unknown'}. File hashes, import decisions and override history are recorded. Actual donor-init property state has not been executed or observed.\n\n`
      + `Hypothetical fixture diagnostics completed=${report.hypotheticalDiagnosticsCompleted}. This does not resolve file-derived completeness, unknown boot SKU or any ROM gate.\n\n`
      + `Host executables were checked before image work; absolute paths, canonical targets, SHA-256, version identities and launcher options are recorded in hostPrerequisites. unshare=${hostToolPath(hostTools, 'unshare')}; chroot=${hostToolPath(hostTools, 'chroot')}. Earlier run 48041634171 attempted hypothetical probes but every launch exited 127 before chroot; it provided no donor-linker execution result.\n\n`
      + report.scenarios.map(scenario => `${scenario.id}: properties ${JSON.stringify(scenario.properties)}; fixture diagnostics passed=${scenario.fixtureDiagnosticsPassed}; model selects config30=${scenario.candidateConfigSelectedByModel}. Hypothetical=${scenario.hypothetical}.`).join('\n\n') + '\n\n'
      + 'File-derived and synthetic VNDK30 property fixtures have separate results. Neither fixture is labeled stock verified, and neither changes a ROM image. Probe commands request the real donor linker and image config in private, unprivileged QEMU chroots; only successful probe evidence can establish that execution reached the linker. No LD_LIBRARY_PATH, LD_CONFIG_FILE override, Android init, HAL/service, Binder driver, updater or guest kernel is run. Full inventories and syscall traces stay on the runner.\n\n'
      + 'The closure audit selects ordered namespace/ABI providers and reports missing edges; it does not prove relocation or all process load orders. Framework SP-HAL/VNDK routing, VINTF, SELinux, IPC, hardware and boot remain unvalidated. All ROM/package/flash/device gates remain false.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
    if (!report.diagnosticsCompleted) process.exitCode = 1;
  } catch (error) {
    report.status = 'audit-failed';
    report.failure = { message: error.message, code: error.code ?? null,
      resolution: error instanceof RomResolutionError ? error.resolution : null };
    throw error;
  } finally {
    for (const directory of [...mounts].reverse()) {
      try { execFileSync(hostToolPath(hostTools, 'umount'), [directory]); mounts.splice(mounts.indexOf(directory), 1); }
      catch {
        report.cleanupFailed = true;
        report.diagnosticsCompleted = false;
        process.exitCode = 1;
        console.error(`Read-only audit mount retained on runner: ${directory}`);
      }
    }
    try { await verifyInputImages(); }
    catch (error) {
      report.inputIntegrityError = error.message;
      report.diagnosticsCompleted = false;
      process.exitCode = 1;
    }
    save();
    if (!mounts.length) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const run = process.argv[2] === '--config-only'
    ? Promise.resolve().then(() => console.log(JSON.stringify(configRoutingAudit(fs.readFileSync(process.argv[3], 'utf8')), null, 2)))
    : process.argv[2] === '--host-prerequisites-only' ? prepareHostPrerequisites() : main();
  run.catch(error => {
    writeCliFailureReport(error, { env: process.env, platform: process.platform, arch: process.arch,
      uid: process.getuid?.(), mode: process.argv[2] });
    console.error(error.stack);
    process.exitCode = 1;
  });
}
