import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { parseReadelf } from './native-audit.mjs';
import { providesSymbol } from './compatibility-review.mjs';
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

export function compileArguments(target, includes) {
  return ['-target', target.target, '-std=c++17', '-nostdinc++', '-nostdlib++', '-fPIC',
    '-fno-exceptions', '-fno-rtti', '-D__ANDROID_VNDK__=1', '-DBINDER_STABILITY_SUPPORT=1',
    `-D${localeGuard}=1`, '-O2', '-g', '-Wall', '-Wextra',
    ...includes.flatMap(directory => ['-isystem', directory])];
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

function collectIncludeRoots(root) {
  const result = [];
  const visit = directory => {
    if (directory.includes('/external/libcxx')) return; // Always use the Q libc++ headers.
    if (['include', 'include_ndk', 'include_platform', 'gen'].includes(path.basename(directory))) result.push(directory);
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
  const exports = new Map();
  for (const item of selected.values()) for (const definition of item.versionedExports) {
    const key = `${item.abi}:${definition.name}`;
    if (!exports.has(key)) exports.set(key, []);
    exports.get(key).push(definition);
  }
  const symbolGaps = [];
  for (const item of selected.values()) for (const request of item.versionedImports) {
    if (!(exports.get(`${item.abi}:${request.name}`) ?? []).some(definition => providesSymbol(definition, request))) symbolGaps.push({ requester: item.path, abi: item.abi, ...request });
  }
  return { symbolParser: 2, libraries: [...selected.values()].map(({ path, name, abi, sha256, needed, source }) => ({ path, name, abi, sha256, needed, source })),
    missingDependencies, symbolGaps, passed: !missingDependencies.length && !symbolGaps.length,
    method: 'Single selected provider per SONAME; transitive DT_NEEDED union separated by ELF ABI and symbol versions', namespaceValidated: false };
}

export async function crossBuild({ project, reports }) {
  assertCrossBuildHost();
  fs.mkdirSync(reports, { recursive: true });
  const work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'hal-light-adapter-build-'));
  const result = { ndkRevision, api: 29, cxxAbi: 'std::__1', localeGuard, sourcePatched: false,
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
    const cxx = checkout(path.join(work, 'q-libcxx'), qCxx, ['include']);
    const snapshot = checkout(path.join(work, 'vndk30-headers'), snapshotPin, ['arm/include', 'arm64/include']);
    result.sources = [qCxx, snapshotPin];
    let inputs = null, donor = null;
    try { inputs = await verifiedRuntimeInputs(); result.runtimeManifestSha256 = hashFile(path.join(runtimeRoot, 'manifest.json')); }
    catch (error) { result.linkInputBlocker = `Selected ROM runtime cache unavailable/invalid: ${error.message}`; }
    try { donor = await verifiedVintfInputs(); result.donorManifestSha256 = hashFile(path.join(vintfRoot, 'manifest.json')); }
    catch (error) { result.donorInputBlocker = `Optional donor Q libc++/utility closure unavailable/invalid: ${error.message}`; }
    for (const target of targets) {
      const item = { arch: target.arch, abi: `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`,
        translationUnits: [], generatedBindings: [], linked: false, dependencyAudit: null };
      result.results.push(item);
      const directory = path.join(work, target.arch);
      fs.mkdirSync(directory);
      const includes = [path.join(cxx.directory, 'include'), ...collectIncludeRoots(path.join(snapshot.directory, target.arch, 'include'))];
      const flags = compileArguments(target, includes);
      for (const [member, expected] of Object.entries(generatedSources)) {
        const name = `${target.arch}/${aidlPath}/android/hardware/light/${member}`;
        if (hashFile(path.join(snapshot.directory, name)) !== expected) throw new Error(`Generated AIDL source SHA-256 differs: ${name}`);
      }
      const units = [
        ...['core.cpp', 'android.cpp', 'service.cpp'].map(name => ({ name, source: path.join(project, 'compat/hal-light-adapter', name), generated: false })),
        ...Object.keys(generatedSources).map(name => ({ name, source: path.join(snapshot.directory, target.arch, aidlPath, 'android/hardware/light', name), generated: true })),
      ];
      for (const unit of units) {
        const object = path.join(directory, `${unit.name}.o`), depfile = `${object}.d`;
        const args = [...flags, '-MD', '-MF', depfile, '-c', unit.source, '-o', object];
        commands.push({ compiler, args });
        const attempt = runCompiler(compiler, args, reports, `${target.arch}-${unit.name}-compile`);
        const compiled = { name: unit.name, sourceSha256: hashFile(unit.source), ...attempt };
        (unit.generated ? item.generatedBindings : item.translationUnits).push(compiled);
        if (!attempt.passed) continue;
        compiled.abi = inspectElfIdentity(fs.readFileSync(object), target, 1);
        compiled.sha256 = hashFile(object);
        compiled.symbols = parseReadelf(execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--symbols', object], { encoding: 'utf8' }));
        if ([...compiled.symbols.imports, ...compiled.symbols.exports].some(name => name.includes('__ndk1'))) throw new Error('An Android object used the NDK C++ ABI instead of Q platform libc++');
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
      if (!unitsOk || !inputs) continue;
      try {
      const abi = item.abi;
      const providers = new Map();
      const inspect = (filename, name, source) => {
        const bytes = fs.readFileSync(filename);
        inspectElfIdentity(bytes, target, 3);
        const parsed = parseReadelf(execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }));
        if (name !== 'ld-android.so' && parsed.soname !== name) throw new Error(`Selected provider SONAME differs: ${name}`);
        return { path: filename, name, source, abi, sha256: sha256(bytes), ...parsed };
      };
      // Explicit policy: real R VNDK/hardware bindings, real selected R Binder
      // closure, Q donor bionic and (when cached) Q libc++. Missing edges remain
      // findings. No anonymous stub, export fabrication or NDK Binder substitute.
      for (const role of ['vndk30', 'vayu', 'donor']) for (const entry of inputs.files) {
        const [entryRole, entryDir, name] = entry.path.split('/');
        if (entryRole !== role || entryDir !== target.directory || !name?.endsWith('.so')) continue;
        if (role === 'donor' && !['libc.so', 'libm.so', 'libdl.so', 'libdl_android.so'].includes(name)) continue;
        providers.set(name, { filename: path.join(runtimeRoot, entry.path), source: entry.source });
      }
      if (donor) for (const name of ['libc++.so', 'libutils.so', 'libcutils.so', 'liblog.so']) {
        const entry = donor.files.find(entry => entry.path === `${target.directory}/${name}`);
        if (entry) providers.set(name, { filename: path.join(vintfRoot, entry.path), source: entry.source });
      }
      const loader = inputs.files.find(entry => entry.path === `donor/bin/${target.linker}`);
      if (loader) providers.set('ld-android.so', { filename: path.join(runtimeRoot, loader.path), source: loader.source });
      const roots = ['android.hardware.light@2.0.so', 'android.hardware.light-V1-ndk_platform.so',
        'libhidlbase.so', 'libbinder_ndk.so', 'libutils.so', 'libc++.so', 'libc.so', 'libm.so', 'libdl.so'];
      const selected = new Map();
      const queue = [...roots];
      while (queue.length) {
        const name = queue.shift();
        if (selected.has(name) || !providers.has(name)) continue;
        const provider = providers.get(name), elf = inspect(provider.filename, name, provider.source);
        selected.set(name, elf); queue.push(...elf.needed);
      }
      const missingRoots = roots.filter(name => !selected.has(name));
      if (missingRoots.length) { item.linkBlocker = `Real root providers missing: ${missingRoots.join(', ')}`; continue; }
      const executable = path.join(directory, 'vayu.light-hidl-bridge');
      const triple = target.arch === 'arm' ? 'arm-linux-androideabi' : 'aarch64-linux-android';
      const crtDirectory = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib', triple, '29');
      const crtBegin = path.join(crtDirectory, 'crtbegin_dynamic.o');
      const crtEnd = path.join(crtDirectory, 'crtend_android.o');
      for (const name of [crtBegin, crtEnd]) inspectElfIdentity(fs.readFileSync(name), target, 1);
      const builtins = execFileSync(compiler, ['-target', target.target, '--print-libgcc-file-name'], { encoding: 'utf8', timeout: 30000 }).trim();
      if (!path.isAbsolute(builtins) || !fs.realpathSync(builtins).startsWith(`${fs.realpathSync(ndk)}/`)
          || !fs.lstatSync(builtins).isFile() || fs.readFileSync(builtins).subarray(0, 8).toString() !== '!<arch>\n') throw new Error('NDK compiler builtins must be a real archive inside the pinned NDK');
      item.ndkLinkObjects = [crtBegin, crtEnd, builtins].map(filename => ({ member: path.relative(ndk, filename), sha256: hashFile(filename) }));
      const args = [...manualLinkArguments(target), crtBegin,
        ...item.translationUnits.map(unit => path.join(directory, `${unit.name}.o`)),
        ...[...selected.values()].filter(elf => elf.name !== 'ld-android.so').map(elf => elf.path), builtins, crtEnd, '-o', executable];
      commands.push({ compiler, args });
      item.linkAttempt = runCompiler(compiler, args, reports, `${target.arch}-service-link`);
      const objects = item.translationUnits.map(unit => ({ path: `object:${unit.name}`, abi,
        needed: roots, versionedImports: unit.symbols.versionedImports, versionedExports: unit.symbols.versionedExports }));
      item.dependencyAudit = auditSelectedClosure(objects, [...selected.values()]);
      if (item.linkAttempt.passed) {
        const bytes = fs.readFileSync(executable);
        inspectElfIdentity(bytes, target, 3);
        item.linked = true; item.executableSha256 = sha256(bytes); item.executableBytes = bytes.length;
        item.executable = parseReadelf(execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--dynamic', '--dyn-syms', executable], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }));
        // This executable is never executed or installed. Audit unresolved DSO
        // requirements separately despite allowing them through the linker.
        item.executableDependencyAudit = auditSelectedClosure([{ path: executable, abi, ...item.executable }], [...selected.values()]);
      }
      } catch (error) { item.linkError = String(error.stack ?? error).slice(-65536); }
    }
  } catch (error) { result.error = String(error.stack ?? error).slice(-65536); }
  result.androidTranslationUnitsCompiled = result.results.length === 2 && result.results.every(item => item.translationUnitsCompiled);
  result.actualGeneratedBindingsCompiled = result.results.length === 2 && result.results.every(item => item.generatedBindingsCompiled);
  result.consumedSourceFiles = [...consumed.values()];
  fs.writeFileSync(path.join(reports, 'android-compile-commands.json'), JSON.stringify(commands, null, 2));
  fs.writeFileSync(path.join(reports, 'android-cross-build.json'), JSON.stringify(result, null, 2));
  return result;
}
