import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ELF_LIMIT, parseElf, compareExports, inspectDependencyClosure } from '../compat/selinux-q-platform-build/elf.mjs';
import { LOCAL_TEMP, Output, DiagnosticOutput, Integrity, confinedOutput, noSymlinks, inside, readBounded, parseDepfile, sha256, jsonBytes, sealOutput, runStagedCommand } from '../compat/selinux-q-platform-build/io.mjs';
import { frozenBackport, prepareSources, validateAndroidBp as validateBp } from '../compat/selinux-q-platform-build/sources.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pinPath = path.join(project, 'compat/selinux-q-platform-build/pins.json');
export const pins = JSON.parse(readBounded(pinPath, 64 * 1024));
export { compareExports, inspectDependencyClosure, confinedOutput, sha256, jsonBytes };
export const SELECTED_REPOSITORY = 'lyanteo/vayu-miui-a10';
export const NDK_REVISION = pins.ndkRevision;
export const API_LEVEL = pins.api;
export const ABIS = [
  { name: 'arm64-v8a', key: 'ELF64-machine183', directory: 'lib64', triple: 'aarch64-linux-android29' },
  { name: 'armeabi-v7a', key: 'ELF32-machine40', directory: 'lib', triple: 'armv7a-linux-androideabi29' },
];
export const VARIANTS = ['original', 'patched'];

export function requireHosted(env = process.env, platform = process.platform, arch = process.arch, workspace = project, cwd = process.cwd()) {
  if (platform !== 'linux' || arch !== 'x64' || env.RUNNER_OS !== 'Linux' || env.GITHUB_ACTIONS !== 'true'
      || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.GITHUB_REPOSITORY !== SELECTED_REPOSITORY
      || !env.GITHUB_WORKSPACE || env.GITHUB_WORKSPACE !== path.resolve(workspace) || path.resolve(cwd) !== path.resolve(workspace)) throw new Error('Compiler and real ELF inputs require the selected GitHub-hosted Linux x64 workspace');
  noSymlinks(path.resolve(workspace), { directory: true });
}

export function parseOptions(args) {
  const result = { prepareOnly: false, sourceDirectory: null, sourceTreeCache: null, vintfRoot: null, runtimeRoot: null, auditReport: null };
  const names = { '--out': 'out', '--source-dir': 'sourceDirectory', '--source-tree-cache': 'sourceTreeCache', '--vintf-root': 'vintfRoot', '--runtime-root': 'runtimeRoot', '--audit-report': 'auditReport' };
  const seen = new Set();
  for (let i = 0; i < args.length; i++) {
    const name = args[i];
    if (seen.has(name)) throw new Error(`Duplicate option: ${name}`); seen.add(name);
    if (name === '--prepare-only') { result.prepareOnly = true; continue; }
    if (!names[name]) throw new Error(`Unknown option: ${name}`);
    const value = args[++i];
    if (!value || value.startsWith('--') || !path.isAbsolute(value) || value !== path.resolve(value)) throw new Error(`Missing/noncanonical absolute path: ${name}`);
    result[names[name]] = value;
  }
  if (!result.out) throw new Error('--out is required');
  if (result.prepareOnly && (result.vintfRoot || result.runtimeRoot)) throw new Error('Source preparation cannot open runtime/ELF inputs');
  return result;
}

export const validateAndroidBp = text => validateBp(text, pins);
export function closedGates() {
  return { sourcePatchIntegratedInRom: false, fullQInitBuildValidated: false, fullAndroidPlatformConsumerBuild: false,
    consumersRelinked: false, consumerCoverageComplete: false, abiValidatedForRom: false, miuiEquivalenceValidated: false,
    androidElfExecution: false, romIntegrationValidated: false, romNamespaceValidated: false, policyLoadValidated: false,
    strictPolicyGate: false, historicalNeverallowSolved: false, readyToPackage: false, readyToFlash: false,
    safeBootPathValidated: false, deviceBootTested: false, phonePartitionsWritten: false, currentPhoneSelinuxChanged: false };
}

export function validateCacheManifest(manifest, kind) {
  const source = kind === 'runtime' ? manifest.source?.donor : manifest.source;
  if (manifest.schema !== 1 || source?.md5 !== pins.runtimeCache.source.md5 || source?.version !== pins.runtimeCache.source.version
      || !Array.isArray(manifest.files) || !manifest.files.length || manifest.files.length > 4000) throw new Error('Cache source/manifest differs from selected Q donor');
  const items = new Map();
  for (const [index, item] of manifest.files.entries()) {
    const reject = reason => {
      const member = typeof item?.path === 'string' ? JSON.stringify(item.path.slice(0, 120)) + (item.path.length > 120 ? '...' : '') : '<non-string>';
      throw new Error(`Unsafe/duplicate cache provider entry: ${kind === 'runtime' ? 'runtime' : 'vintf'} files[${index}]; ${reason}; path=${member}; bytes=${typeof item?.bytes === 'number' ? item.bytes : '<non-number>'}`);
    };
    if (!item || typeof item !== 'object' || Array.isArray(item)) reject('invalid-record');
    // The runtime producer also inventories versioned HIDL libraries from VNDK.
    if (typeof item.path !== 'string' || !/^[A-Za-z0-9_.+@/-]+$/.test(item.path) || item.path.split('/').some(s => !s || s === '.' || s === '..')) reject('invalid-path');
    if (items.has(item.path)) reject('duplicate-path');
    if (!Number.isSafeInteger(item.bytes) || item.bytes <= 0 || item.bytes > ELF_LIMIT) reject('invalid-bytes');
    if (typeof item.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(item.sha256)) reject('invalid-sha256');
    if (typeof item.source !== 'string') reject('invalid-source');
    items.set(item.path, item);
  }
  return items;
}

function verifyProviders(options, integrity, output) {
  requireHosted();
  const roots = { vintf: options.vintfRoot ?? path.join(project, '.vintf-input'), runtime: options.runtimeRoot ?? path.join(project, '.compat-input') };
  const manifests = {};
  for (const [kind, root] of Object.entries(roots)) {
    if (root !== path.join(project, kind === 'vintf' ? '.vintf-input' : '.compat-input')) throw new Error('Only the exact selected workspace cache paths are accepted');
    noSymlinks(root, { directory: true });
    const bytes = integrity.add(path.join(root, 'manifest.json'), 4 * 1024 * 1024);
    manifests[kind] = validateCacheManifest(JSON.parse(bytes), kind);
  }
  const result = {};
  for (const abi of ABIS) {
    const providers = [];
    for (const [kind, libraries] of [['vintf', pins.donorProviders[abi.key]], ['runtime', pins.runtimeCache[abi.key]]]) {
      for (const [name, expected] of Object.entries(libraries)) {
        const member = kind === 'vintf' ? `${abi.directory}/${name}` : expected.path;
        const item = manifests[kind].get(member);
        if (!item || item.sha256 !== expected.sha256 || expected.bytes !== undefined && item.bytes !== expected.bytes
            || expected.source && item.source !== expected.source || item.abi && item.abi !== abi.key
            || kind === 'vintf' && (item.source !== `/system/${member}` || item.abi !== abi.key)) throw new Error(`Donor provider manifest pin differs: ${kind}/${member}`);
        const filename = path.join(roots[kind], member), bytes = integrity.add(filename, ELF_LIMIT, { bytes: item.bytes, sha256: expected.sha256 });
        const elf = { ...parseElf(bytes, abi.key), path: filename, bytes: bytes.length, sha256: sha256(bytes), cache: kind, source: item.source };
        if (elf.soname !== name || expected.needed && JSON.stringify(elf.needed) !== JSON.stringify(expected.needed)) throw new Error(`Donor provider dynamic identity differs: ${member}`);
        providers.push(elf);
      }
    }
    const libselinux = providers.find(p => p.soname === 'libselinux.so'), closure = inspectDependencyClosure(libselinux, providers.filter(p => p !== libselinux));
    result[abi.key] = { providers, libselinux, closure };
    output.write(`elf-evidence/${abi.name}/donor.json`, jsonBytes(result[abi.key]));
  }
  return result;
}

export async function runCompiler(compiler, args, output, logMember, destinations = [], spawnImpl = null) {
  if (!spawnImpl) requireHosted(); output.scan();
  // Only NDK compiler wrappers are ever executed; no produced Android ELF is executable here.
  if (!/\/(aarch64-linux-android29|armv7a-linux-androideabi29)-clang(?:\+\+)?$/.test(compiler)) throw new Error('Unexpected compiler entry point');
  const written = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '-o' || args[i] === '-MF') written.push(args[++i]);
    else if (args[i].startsWith('-Wl,-Map=')) written.push(args[i].slice('-Wl,-Map='.length));
  }
  if (written.some(filename => typeof filename !== 'string' || !path.isAbsolute(filename) || filename !== path.resolve(filename))
      || new Set(written).size !== written.length || written.length !== destinations.length
      || written.some(filename => !destinations.includes(filename))) throw new Error('Compiler-written destinations must exactly match exclusive reservations');
  args = ['--no-default-config', ...args];
  let commandArgs = args;
  const describe = (result, validated) => {
    const headers = [...new Set([...(result?.text ?? '').matchAll(/fatal error: ['<]([^'\n>]+)['>] file not found/g)].map(m => m[1]))];
    return { executable: compiler, args: commandArgs, requestedArgs: args, outputStaging: result?.outputStaging ?? null,
      exit: result?.status ?? null, signal: result?.signal ?? null,
      error: result?.error ?? (result ? null : 'CHILD_RESULT_UNOBSERVED'), processGroupCleaned: result?.processGroupCleaned ?? false,
      timedOut: result?.timedOut ?? false, outputOwnershipValidated: validated,
      passed: validated && result?.status === 0 && !result.signal && !result.error,
      missingHeaders: headers.slice(0, 32).map(header => header.slice(0, 512)),
      missingHeadersTruncated: headers.length > 32 || headers.some(header => header.length > 512), log: logMember };
  };
  let result;
  try {
    result = await runStagedCommand(output, destinations, targets => {
      const staged = new Map(targets.map(target => [target.finalPath, target.path]));
      commandArgs = [...args];
      for (let i = 0; i < commandArgs.length; i++) {
        if (commandArgs[i] === '-o' || commandArgs[i] === '-MF') commandArgs[++i] = staged.get(commandArgs[i]);
        else if (commandArgs[i].startsWith('-Wl,-Map=')) commandArgs[i] = `-Wl,-Map=${staged.get(commandArgs[i].slice('-Wl,-Map='.length))}`;
      }
      return new Promise(resolve => {
      const chunks = []; let size = 0, error = null, cleanupError = null, timedOut = false, cleanupDone = false;
      const streams = { stdout: { chunks: [], bytes: 0, retained: 0 }, stderr: { chunks: [], bytes: 0, retained: 0 } };
      const child = (spawnImpl ?? spawn)(compiler, commandArgs, { cwd: project, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
        env: Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(?:LD_|CCC_|CLANG_)/.test(name)
          && !['CPATH', 'C_INCLUDE_PATH', 'CPLUS_INCLUDE_PATH', 'OBJC_INCLUDE_PATH', 'LIBRARY_PATH', 'COMPILER_PATH', 'GCC_EXEC_PREFIX'].includes(name))) });
      function terminateGroup() {
        if (!child.pid || cleanupDone) return;
        try { process.kill(-child.pid, 'SIGKILL'); cleanupDone = true; } catch (e) { if (e.code === 'ESRCH') cleanupDone = true; else cleanupError = e.code ?? 'GROUP_KILL_FAILED'; }
      }
      const collect = (name, chunk) => {
        const stream = streams[name], retained = Math.min(chunk.length, 64 * 1024 - stream.retained);
        stream.bytes += chunk.length;
        if (retained > 0) { stream.chunks.push(Buffer.from(chunk.subarray(0, retained))); stream.retained += retained; }
        const remaining = 2 * 1024 * 1024 - size;
        if (remaining > 0) { const kept = Math.min(remaining, chunk.length); chunks.push(Buffer.from(chunk.subarray(0, kept))); size += kept; }
        if (chunk.length > remaining) { error = 'COMPILER_OUTPUT_LIMIT'; terminateGroup(); }
      };
      child.stdout.on('data', chunk => collect('stdout', chunk)); child.stderr.on('data', chunk => collect('stderr', chunk));
      child.on('error', e => { error = e.code ?? 'SPAWN_ERROR'; terminateGroup(); });
      const timer = setTimeout(() => { timedOut = true; error = 'COMPILER_TIMEOUT'; terminateGroup(); }, 120000);
      child.on('exit', terminateGroup); // Kill descendants that survive the driver, including timeout paths.
      child.on('close', (status, signal) => {
        clearTimeout(timer); terminateGroup();
        const evidence = Object.fromEntries(Object.entries(streams).flatMap(([name, stream]) => [[name, Buffer.concat(stream.chunks).toString('utf8')],
          [`${name}Bytes`, stream.bytes], [`${name}Truncated`, stream.bytes > stream.retained]]));
        // Keep the child facts in this scope before reservation finalization can throw.
        result = { status, signal, error: cleanupError ?? error, timedOut, processGroupCleaned: !cleanupError, text: Buffer.concat(chunks).toString('utf8'), ...evidence };
        resolve(result);
      });
      });
    });
    output.scan();
    output.write(logMember, result.text);
    return describe(result, true);
  } catch (error) {
    const observed = result ?? error.commandResult;
    error.compilerResult = { ...describe(observed, false), logPersisted: false,
      stdout: observed?.stdout ?? '', stderr: observed?.stderr ?? '', stdoutBytes: observed?.stdoutBytes ?? null,
      stderrBytes: observed?.stderrBytes ?? null, stdoutTruncated: observed?.stdoutTruncated ?? false, stderrTruncated: observed?.stderrTruncated ?? false };
    throw error;
  }
}

async function findNdk(output, integrity) {
  requireHosted();
  const sdk = process.env.ANDROID_HOME ?? process.env.ANDROID_SDK_ROOT ?? '/usr/local/lib/android/sdk';
  if (!path.isAbsolute(sdk) || sdk !== path.resolve(sdk)) throw new Error('Canonical SDK root required');
  const root = path.join(sdk, 'ndk', NDK_REVISION), bin = path.join(root, 'toolchains/llvm/prebuilt/linux-x86_64/bin');
  const properties = integrity.add(path.join(root, 'source.properties'), 16384).toString('utf8');
  const revisions = [...properties.matchAll(/^\s*Pkg\.Revision\s*=\s*([^\r\n]+)$/gm)].map(m => m[1].trim());
  if (revisions.length !== 1 || revisions[0] !== NDK_REVISION) throw new Error('Exact NDK revision differs');
  const result = { root, bin, revision: NDK_REVISION, targets: {} };
  for (const name of ['clang', 'ld.lld']) {
    const filename = fs.realpathSync(path.join(bin, name)); inside(filename, root); integrity.add(filename, 256 * 1024 * 1024);
  }
  for (const abi of ABIS) {
    const compiler = path.join(bin, `${abi.triple}-clang`), cpp = `${compiler}++`;
    for (const file of [compiler, cpp]) integrity.add(file, 128 * 1024);
    const run = await runCompiler(compiler, ['-print-libgcc-file-name'], output, `logs/${abi.name}/builtins-path.txt`);
    const builtins = readBounded(output.filename(run.log), 16384).toString('utf8').trim();
    if (!run.passed || !path.isAbsolute(builtins) || !builtins.endsWith('.a')) throw new Error('NDK compiler builtins not identified');
    inside(builtins, root); integrity.add(builtins, 16 * 1024 * 1024);
    result.targets[abi.key] = { compiler, cpp, builtins };
  }
  return result;
}

export function buildFlags(target, roots) {
  const includes = [
    [roots.selinuxQ, 'libselinux/include'], [roots.selinuxQ, 'libselinux/src'], [roots.selinuxQ, 'libselinux/src/android'],
    [roots.selinuxQ, 'libsepol/include'], [roots.coreQ, 'libcutils/include'], [roots.coreQ, 'libpackagelistparser/include'],
    [roots.loggingQ, 'liblog/include'], [roots.boringsslQ, 'src/include'], [roots.pcreQ, 'include'],
    [roots.pcreQ, 'include_internal'], [roots.pcreQ, 'dist2/src'],
  ].map(([root, member]) => `-I${path.join(root, member)}`);
  // Soong android-10.0.0_r1 cc/config/global.go defines ANDROID in commonGlobalCflags.
  return ['-target', target, '-DANDROID', '-std=gnu11', '-fPIC', '-O2', '-g', '-fstack-protector-strong', ...pins.commonCflags, ...includes];
}

export function explicitLinkArgs(abi, objects, libraries, builtins, versionScript, target, map) {
  const needed = pins.donorProviders[abi.key]['libselinux.so'].needed;
  const selected = needed.map(name => {
    const candidates = libraries.filter(p => p.abi === abi.key && p.soname === name);
    if (candidates.length !== 1 || !path.isAbsolute(candidates[0].path) || !/^[0-9a-f]{64}$/.test(candidates[0].sha256)) throw new Error('Exact donor link provider absent/ambiguous');
    return candidates[0].path;
  });
  if (!path.isAbsolute(builtins) || !builtins.endsWith('.a')) throw new Error('Exact builtins archive required');
  return ['-target', abi.triple, '-shared', '-nostdlib', '-nostartfiles', '-nodefaultlibs', ...objects,
    '-Wl,-soname,libselinux.so', `-Wl,--version-script=${versionScript}`, '-Wl,--no-undefined', '-Wl,-z,now', '-Wl,-z,relro',
    '-Wl,--no-as-needed', ...selected, builtins, '-Wl,--trace', `-Wl,-Map=${map}`, '-o', target];
}

export function consumedHeaders(depfile, target, source, config, ndk, integrity, output) {
  const deps = parseDepfile(readBounded(depfile, 2 * 1024 * 1024).toString('utf8'), target);
  if (!deps.includes(source)) throw new Error('Depfile omits the actual translation unit');
  const evidence = [];
  const sources = new Map(config.manifest.files.map(f => [f.path, f]));
  for (const filename of deps) {
    if (!path.isAbsolute(filename)) throw new Error('Noncanonical consumed header path');
    const canonical = path.resolve(filename);
    // Preserve only spellings demonstrated by the pinned compiler/source inputs.
    if (filename !== canonical) {
      const prefix = `${ndk.root}/toolchains/llvm/prebuilt/linux-x86_64/bin/../sysroot/`;
      const suffix = filename.startsWith(prefix) ? filename.slice(prefix.length) : '';
      const ndkAlias = suffix && !suffix.split('/').some(part => !part || part === '.' || part === '..')
        && canonical === `${ndk.root}/toolchains/llvm/prebuilt/linux-x86_64/sysroot/${suffix}`;
      if (!ndkAlias) {
        // This exact relative include is in the authenticated Q PCRE wrapper.
        // Require that wrapper in the depfile, both pinned records and its bytes.
        const root = `${config.sourceRoot}/pcreQ`, pin = pins.providers.pcreQ;
        const wrapper = sources.get(`${root}/include/pcre2.h`), header = sources.get(canonical);
        const pinned = (record, member) => record?.key === 'pcreQ' && record.member === member
          && record.repository === pin.repository && record.revision === pin.revision
          && record.sha256 === pin.anchors[member] && !record.alias;
        if (filename !== `${root}/include/../dist2/src/pcre2.h.generic`
          || canonical !== `${root}/dist2/src/pcre2.h.generic`
          || !deps.includes(`${root}/include/pcre2.h`)
          || !pinned(wrapper, 'include/pcre2.h') || !pinned(header, 'dist2/src/pcre2.h.generic')) {
          throw new Error('Noncanonical consumed header path');
        }
        integrity.add(wrapper.path, 4 * 1024 * 1024, wrapper);
      }
    }
    const resolved = canonical;
    let provider = null;
    if (resolved.startsWith(`${config.sourceRoot}/`)) {
      const expected = sources.get(resolved); if (!expected) throw new Error('Consumed source/header is not in the verified provider tree');
      integrity.add(resolved, 4 * 1024 * 1024, expected); provider = { repository: expected.repository, revision: expected.revision, gitBlob: expected.gitBlob,
        contentGitBlob: expected.contentGitBlob ?? expected.gitBlob, sourceAlias: expected.alias ?? null };
    } else if (resolved.startsWith(`${ndk.root}/`)) {
      integrity.add(resolved, 4 * 1024 * 1024); provider = { ndkRevision: NDK_REVISION };
    } else if (resolved === source && resolved.startsWith(`${output.root}/work/`)) integrity.add(resolved, 4 * 1024 * 1024);
    else throw new Error('Consumed header outside verified Q sources/NDK');
    const bytes = readBounded(resolved, 4 * 1024 * 1024);
    evidence.push({ path: resolved, ...(filename === resolved ? {} : { depfilePath: filename }), bytes: bytes.length, sha256: sha256(bytes), provider, translationUnit: resolved === source });
  }
  if (!evidence.some(e => e.provider?.ndkRevision)) throw new Error('Depfile does not prove real NDK header consumption');
  return { passed: true, depfile: path.relative(output.root, depfile), includesSystemHeaders: true, dependencies: evidence };
}

export async function compileVariant(config, abi, variant, ndk, donor, integrity, output, runCommand = runCompiler) {
  const compiler = ndk.targets[abi.key].compiler, flags = buildFlags(abi.triple, config.roots), objects = [], units = [], blockers = [];
  for (const member of pins.androidBpSources) {
    const source = member === 'src/android/android_platform.c' ? config.variants[variant]['q-platform']
      : member === 'src/android/android.c' ? config.variants[variant]['q-services'] : path.join(config.roots.selinuxQ, 'libselinux', member);
    const object = output.filename(`objects/${abi.name}/${variant}/${member}.o`), depfile = output.filename(`depfiles/${abi.name}/${variant}/${member}.d`);
    output.mkdir(path.relative(output.root, path.dirname(object))); output.mkdir(path.relative(output.root, path.dirname(depfile)));
    const run = await runCommand(compiler, [...flags, '-MD', '-MF', depfile, '-MT', object, '-c', source, '-o', object], output, `logs/${abi.name}/${variant}/${member.replaceAll('/', '_')}.txt`, [object, depfile]);
    let depEvidence = null;
    if (run.passed) {
      integrity.add(object, 16 * 1024 * 1024); depEvidence = consumedHeaders(depfile, object, source, config, ndk, integrity, output); objects.push(object);
    } else blockers.push({ member, ...run });
    units.push({ member, source, object: path.relative(output.root, object), ...run, depEvidence });
  }
  const target = output.filename(`binaries/${abi.name}/${variant}/libselinux.so`), map = output.filename(`maps/${abi.name}/${variant}.map`);
  output.mkdir(path.relative(output.root, path.dirname(target))); output.mkdir(path.relative(output.root, path.dirname(map)));
  let link = null;
  if (!blockers.length) {
    const args = explicitLinkArgs(abi, objects, donor.providers, ndk.targets[abi.key].builtins,
      path.join(config.roots.selinuxQ, 'libselinux/exported.map'), target, map);
    link = await runCommand(compiler, args, output, `logs/${abi.name}/${variant}/link.txt`, [target, map]);
    if (!link.passed) blockers.push({ member: 'link', ...link });
    else {
      const expected = pins.donorProviders[abi.key]['libselinux.so'].needed.map(name => donor.providers.find(p => p.soname === name).path);
      const trace = readBounded(output.filename(link.log), 2 * 1024 * 1024).toString('utf8');
      const seen = trace.split(/\s+/).filter(token => token.includes('.so'));
      if (seen.length !== expected.length || seen.some(p => !expected.includes(p)) || expected.some(p => !seen.includes(p))) throw new Error('Link trace differs from exact donor DSO list; stub/default fallback rejected');
      integrity.add(target, ELF_LIMIT);
      link.exactDonorTraceVerified = true;
    }
  }
  const result = { abi: abi.name, abiKey: abi.key, variant, sourceCount: 44, compiledCount: objects.length, compiled: objects.length === 44,
    linked: link?.passed === true, target, link, blockers, units, consumedHeaderEvidenceComplete: units.length === 44 && units.every(u => u.depEvidence?.passed) };
  output.write(`compile-evidence/${abi.name}/${variant}.json`, jsonBytes(result)); return result;
}

export async function syntaxProbes(config, abi, variant, ndk, integrity, output, runCommand = runCompiler) {
  const probes = [], includes = ['init', 'base/include', 'libutils/include', 'property_service/libpropertyinfoparser/include', 'property_service/libpropertyinfoserializer/include']
    .map(member => `-I${path.join(config.roots.coreQ, member)}`);
  for (const id of ['q-init', 'q-property-service']) {
    const source = config.variants[variant][id], target = `${abi.name}-${variant}-${id}`;
    const depfile = output.filename(`probe-depfiles/${target}.d`); output.mkdir('probe-depfiles');
    const cflags = buildFlags(abi.triple, config.roots).filter(f => f !== '-std=gnu11');
    const run = await runCommand(ndk.targets[abi.key].cpp, [...cflags, '-std=c++17', ...includes, '-fsyntax-only', '-MD', '-MF', depfile, '-MT', target, source], output, `logs/probes/${target}.txt`, [depfile]);
    const depEvidence = run.passed ? consumedHeaders(depfile, target, source, config, ndk, integrity, output) : null;
    probes.push({ id, variant, abi: abi.name, source, ...run, depEvidence, fullInitBuild: false, linked: false, generatedHeaderStubs: false });
  }
  return probes;
}

function inspectBuild(build, donor, original, output) {
  if (!build.linked) return { inspected: false, passed: false, reason: 'link-not-complete' };
  const bytes = readBounded(build.target, ELF_LIMIT), elf = { ...parseElf(bytes, build.abiKey), path: build.target, bytes: bytes.length, sha256: sha256(bytes) };
  const closure = inspectDependencyClosure(elf, donor.providers.filter(p => p.soname !== 'libselinux.so'));
  const dynamicMatch = elf.soname === 'libselinux.so' && JSON.stringify(elf.needed) === JSON.stringify(donor.libselinux.needed);
  const exportMatch = compareExports(elf.exports, donor.libselinux.exports);
  const originalMatch = original ? { neededEqual: JSON.stringify(elf.needed) === JSON.stringify(original.needed), exportsEqual: compareExports(elf.exports, original.exports) } : null;
  output.write(`elf-evidence/${build.abi}/${build.variant}.json`, jsonBytes({ elf, closure, originalMatch }));
  return { inspected: true, abi: build.abi, variant: build.variant, sha256: elf.sha256, bytes: elf.bytes, elf,
    soname: elf.soname, needed: elf.needed, dynamicAbiMatchesDonor: dynamicMatch, exportsMatchDonor: exportMatch,
    dependencyClosure: { passed: closure.passed, checkedImports: closure.checkedImports, gapCount: closure.gaps.length,
      gaps: closure.gaps.slice(0, 32).map(({ requester, abi, reason, name, version, provider, binding, type, size, details }) => ({ requester, abi, reason, name, version, provider, binding, type, size, detailsCount: details?.length ?? 0 })) },
    originalPatchedAbi: originalMatch, passed: dynamicMatch && exportMatch && closure.passed && (build.variant !== 'patched' || originalMatch?.neededEqual && originalMatch?.exportsEqual) };
}

function auditReport(filename, integrity) {
  const bytes = integrity.add(filename, 1024 * 1024, { bytes: pins.sourceAudit.reportBytes, sha256: pins.sourceAudit.reportSha256 });
  const report = JSON.parse(bytes);
  if (report.run !== pins.sourceAudit.run || report.historical?.neverallowStatementsInStock !== 5350 || report.historical?.neverallowConflictChecks !== 16
      || report.historical?.conflictingCandidateAllows !== 8 || report.strictControls?.unchangedCandidate?.compiled !== false) throw new Error('Pinned policy audit facts differ');
  return { verified: true, run: report.run, sha256: sha256(bytes), consumerCoverageComplete: false,
    knownDynamicConsumers: report.binaries.filter(b => b.role === 'donor' && b.needed?.includes('libselinux.so')).map(b => ({ path: b.logicalPath, abi: b.abi, bytes: b.bytes, sha256: b.sha256 })),
    knownStaticConsumers: pins.knownStaticConsumers };
}

export function checkpointNativeBuild(report, diagnostics) {
  Object.assign(report, closedGates(), { nativeBuildExecuted: true, status: 'native-build-in-progress', completionState: 'incomplete-unsealed',
    libraryBuiltBothAbis: false, dynamicAbiChecksPassedBothAbis: false });
  diagnostics.write('selinux-q-platform-build.json', jsonBytes(report));
}

export function finalizeBuildReport(output, diagnostics, integrity, report, failure) {
  const finalIntegrity = integrity.check();
  report.inputIntegrity = { checked: finalIntegrity.checked, unchanged: finalIntegrity.unchanged, evidence: 'input-integrity.json' };
  if (failure) report.status = 'blocked';
  if (!finalIntegrity.unchanged) { report.status = 'blocked-input-drift'; failure ??= new Error('Final input integrity failed'); }
  const recordFailure = () => {
    if (!failure) return;
    Object.assign(report, closedGates(), { libraryBuiltBothAbis: false, dynamicAbiChecksPassedBothAbis: false });
    report.error = String(failure.message).slice(0, 4096);
    report.failure = { message: report.error, ...(failure.compilerResult ? { command: failure.compilerResult } : {}),
      ...(failure.invocationError ? { invocationError: String(failure.invocationError.message ?? failure.invocationError).slice(0, 4096) } : {}) };
  };
  const persist = () => {
    recordFailure();
    diagnostics.write('input-integrity.json', jsonBytes(finalIntegrity));
    if (failure) diagnostics.write('error.txt', String(failure.stack ?? failure).slice(0, 16384));
    diagnostics.write('selinux-q-platform-build.json', jsonBytes(report));
    diagnostics.write('summary.md', `# Android Q libselinux source build\n\nStatus: ${report.status}.\n\nCompletion: ${report.completionState}. A valid completion seal is required.\n\n`
      + `Complete source set: 44 C translation units; original and patched; ARM32 and ARM64. Built: ${report.libraryBuiltBothAbis}; strict diagnostic ABI checks: ${report.dynamicAbiChecksPassedBothAbis}.\n\n`
      + 'Native work runs only on the selected GitHub-hosted runner. No Android ELF is executed. Init results are syntax/header probes only. No consumer relink or policy integration is implemented.\n\n'
      + `Provider scope: ${pins.runtimeCache.scope}.\n\nHistorical neverallow 5350/16/8 remains unresolved. All ROM, policy, package, flash and device gates remain false.\n`);
  };
  try {
    output.scan(); diagnostics.scan();
    report.completionState = 'requires-valid-completion-seal';
    persist(); diagnostics.scan();
    sealOutput(output, { status: report.status, inputIntegrityUnchanged: finalIntegrity.unchanged,
      nativeBuildExecuted: report.nativeBuildExecuted, libraryBuiltBothAbis: report.libraryBuiltBothAbis,
      dynamicAbiChecksPassedBothAbis: report.dynamicAbiChecksPassedBothAbis });
  } catch (error) {
    failure ??= error;
    report.status = output.failed ? 'blocked-output-invalid-incomplete' : 'blocked-diagnostics-incomplete';
    report.completionState = 'incomplete-unsealed'; report.outputTreeValidated = false;
    try { persist(); } catch (diagnosticError) { failure.diagnosticError = diagnosticError; }
  }
  return failure;
}

async function main() {
  const options = parseOptions(process.argv.slice(2));
  const local = options.prepareOnly && process.platform === 'android';
  if (!local) requireHosted();
  const root = local ? LOCAL_TEMP : process.env.RUNNER_TEMP;
  const out = confinedOutput(options.out, { RUNNER_TEMP: root });
  if (options.sourceDirectory) noSymlinks(inside(options.sourceDirectory, root), { directory: true });
  if (options.sourceTreeCache) noSymlinks(inside(options.sourceTreeCache, root), { directory: true });
  if (options.auditReport) noSymlinks(inside(options.auditReport, root));
  if (!options.prepareOnly && !options.auditReport) throw new Error('--audit-report is required for hosted native work');
  fs.mkdirSync(out, { mode: 0o700 }); const diagnostics = new DiagnosticOutput(out), output = new Output(out), integrity = new Integrity();
  let report = { schema: 2, run: process.env.GITHUB_RUN_ID ?? null, status: 'blocked-before-source-preparation', completionState: 'incomplete-unsealed', ...closedGates(),
    libraryBuiltBothAbis: false, dynamicAbiChecksPassedBothAbis: false, nativeBuildExecuted: false,
    historical: { neverallowStatementsInStock: 5350, neverallowConflictChecks: 16, conflictingCandidateAllows: 8, unresolved: true },
    runtimeSecilc: { inheritedNeverallowDisabledFlag: '-N', executed: false, strictlyValidated: false },
    providerScope: pins.runtimeCache.scope, headers: 'Pinned Q provider sources plus NDK27 API29 declarations; not a complete Soong platform tree' };
  const save = () => diagnostics.write('selinux-q-platform-build.json', jsonBytes(report));
  let failure;
  try {
    integrity.add(pinPath, 64 * 1024);
    for (const member of ['scripts/selinux-q-platform-build.mjs', 'compat/selinux-q-platform-build/elf.mjs', 'compat/selinux-q-platform-build/io.mjs', 'compat/selinux-q-platform-build/sources.mjs', 'tests/selinux-q-platform-build.test.mjs', '.github/workflows/selinux-q-platform-build.yml', 'docs/selinux-q-platform-build.md']) integrity.add(path.join(project, member), 256 * 1024);
    integrity.add(path.join(project, 'roms.json'), 16384, { sha256: pins.romsSha256 });
    const backport = await frozenBackport(project, pins, integrity);
    report.audit = options.auditReport ? auditReport(options.auditReport, integrity) : null;
    const config = await prepareSources(output, pins, backport, options.sourceDirectory, integrity, options.sourceTreeCache);
    config.sourceRoot = output.filename('work/sources');
    report = { ...report, status: 'complete-pinned-q-source-prepared-native-work-not-executed', androidBp: config.manifest.bpControls,
      sourcePatches: config.manifest.changes, upstreamFunctionChecks: config.manifest.referenceChecks, sourceManifest: 'source-manifest.json' }; save();
    if (!options.prepareOnly) {
      const donor = verifyProviders(options, integrity, output), ndk = await findNdk(output, integrity);
      report.ndkRevision = ndk.revision;
      report.donor = Object.fromEntries(ABIS.map(abi => [abi.key, { providers: donor[abi.key].providers.map(({ soname, path, bytes, sha256, needed, cache, source }) => ({ soname, path, bytes, sha256, needed, cache, source })),
        closurePassed: donor[abi.key].closure.passed, closureGapCount: donor[abi.key].closure.gaps.length }]));
      const builds = [], inspected = [], probes = [];
      checkpointNativeBuild(report, diagnostics);
      for (const abi of ABIS) {
        let original = null;
        for (const variant of VARIANTS) {
          const build = await compileVariant(config, abi, variant, ndk, donor[abi.key], integrity, output); builds.push(build);
          const check = inspectBuild(build, donor[abi.key], original, output); if (variant === 'original') original = check.elf ?? null;
          inspected.push({ ...check, elf: undefined });
          const currentProbes = await syntaxProbes(config, abi, variant, ndk, integrity, output);
          output.write(`probe-evidence/${abi.name}/${variant}.json`, jsonBytes(currentProbes)); probes.push(...currentProbes);
          const brief = ({ executable, args, depEvidence, units, ...item }) => ({ ...item,
            ...(depEvidence ? { consumedHeaderCount: depEvidence.dependencies.length } : {}) });
          report.builds = builds.map(({ units, blockers, link, ...b }) => ({ ...b, blockers: blockers.map(brief), link: link ? brief(link) : null }));
          report.inspected = inspected; report.initSyntaxProbes = probes.map(brief); save();
        }
      }
      report.libraryBuiltBothAbis = builds.length === 4 && builds.every(b => b.compiled && b.linked && b.consumedHeaderEvidenceComplete);
      report.dynamicAbiChecksPassedBothAbis = inspected.length === 4 && inspected.every(i => i.passed) && Object.values(donor).every(d => d.closure.passed);
      report.status = report.libraryBuiltBothAbis && report.dynamicAbiChecksPassedBothAbis
        ? 'complete-q-libselinux-built-strict-diagnostic-provider-checks-passed-rom-integration-unproved'
        : 'complete-q-libselinux-lane-blocked';
    }
  } catch (error) { failure = error; }
  // Finally checks also run after failed source, compiler and ABI work. Never delete evidence or mutate an input cache.
  failure = finalizeBuildReport(output, diagnostics, integrity, report, failure);
  if (failure) throw failure;
  if (!options.prepareOnly && (!report.libraryBuiltBothAbis || !report.dynamicAbiChecksPassedBothAbis)) throw new Error('Complete Q libselinux build/provider checks blocked; read the report');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) main().catch(error => {
  console.error(error.message);
  if (error.diagnosticError) console.error(`Failure diagnostics could not be persisted: ${String(error.diagnosticError.message ?? error.diagnosticError).slice(0, 4096)}`);
  process.exitCode = 1;
});
