import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { fileHash, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { files, parseReadelf } from './native-audit.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { vendorRuntimeConfig } from './assemble-system.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const reports = path.join(project, 'rom-namespace-audit-reports');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const privateName = 'vayu-vendor-runtime';
const abis = [
  { abi: 'ELF32-machine40', directory: 'lib', arch: 'arm', linker: 'linker', target: 'armv7a-linux-androideabi29', qemu: '/usr/bin/qemu-arm-static' },
  { abi: 'ELF64-machine183', directory: 'lib64', arch: 'arm64', linker: 'linker64', target: 'aarch64-linux-android29', qemu: '/usr/bin/qemu-aarch64-static' },
];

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

export function configRoutingAudit(text) {
  const config = parseLdConfig(text);
  return { sha256: hash(text), directories: config.directories, warnings: config.warnings,
    routes: abis.flatMap(abi => ['system', 'vendor'].map(section => {
      const model = compileLdSection(config, section, abi.directory, '30');
      return { abi: abi.abi, section, namespaces: Object.values(model.namespaces).map(ns => ({ name: ns.name,
        isolated: ns.isolated, visible: ns.visible, search: ns.search, permitted: ns.permitted,
        privateRuntimeInSearch: ns.search.includes(`/system/${abi.directory}/${privateName}`),
        linkedNamespaces: ns.links.map(link => ({ target: link.target, all: link.all, allowedLibraryNames: link.shared.length })) })) };
    })), configSelectionAndExecutionValidated: false, fullRomNamespaceValidated: false, readyToPackage: false, deviceBootTested: false };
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

export class RomTree {
  constructor(mounts) { this.mounts = Object.entries(mounts).sort(([a], [b]) => b.length - a.length); }
  resolve(filename) {
    logicalPath(filename);
    const symlinks = [];
    for (let redirects = 0; redirects < 40; redirects++) {
      const mapping = this.mounts.find(([prefix]) => filename === prefix || filename.startsWith(`${prefix}/`));
      if (!mapping) return null;
      const [prefix, root] = mapping;
      const components = filename.slice(prefix.length).split('/').filter(Boolean);
      let physical = root;
      let logical = prefix;
      let redirected = false;
      for (const [index, component] of components.entries()) {
        physical = path.join(physical, component);
        logical += `/${component}`;
        let stat;
        try { stat = fs.lstatSync(physical); } catch (error) { if (['ENOENT', 'ENOTDIR'].includes(error.code)) return null; throw error; }
        if (stat.isSymbolicLink()) {
          const target = fs.readlinkSync(physical);
          symlinks.push({ path: logical, target });
          filename = path.posix.resolve(path.posix.dirname(logical), target, ...components.slice(index + 1));
          redirected = true;
          break;
        }
      }
      if (!redirected) return { physical, logical: filename, stat: fs.lstatSync(physical), symlinks };
    }
    throw new Error(`ROM symlink cycle: ${filename}`);
  }
  file(filename) { const item = this.resolve(filename); return item?.stat.isFile() ? item : null; }
  directory(filename) { const item = this.resolve(filename); return item?.stat.isDirectory() ? item.logical : null; }
}

function elfReader(tree) {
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
    const text = execFileSync('readelf', ['--wide', '--dynamic', file.physical], { encoding: 'utf8', maxBuffer: 1024 * 1024 });
    const dynamic = parseReadelf(text);
    const runpath = text.match(/\(RUNPATH\)\s+Library runpath: \[([^\]]*)\]/)?.[1].split(':') ?? [];
    const item = { path: filename, abi: `ELF${header[4] === 2 ? 64 : 32}-machine${header.readUInt16LE(18)}`,
      needed: dynamic.needed, soname: dynamic.soname, runpath };
    cache.set(filename, item);
    return item;
  };
}

async function sourceAudit() {
  const results = await Promise.allSettled(Object.entries(sourceDigests).map(async ([name, sha256]) => {
    const url = `https://raw.githubusercontent.com/aosp-mirror/platform_bionic/android-10.0.0_r47/${name}`;
    const response = await fetch(url, { signal: AbortSignal.timeout(30000) });
    if (!response.ok) throw new Error(`AOSP source HTTP ${response.status}: ${name}`);
    const text = await response.text();
    if (hash(text) !== sha256) throw new Error(`AOSP source digest changed: ${name}`);
    const relevant = /get_ld_config_file|kLdConfigArchFilePath|USE_LD_CONFIG_FILE|ro\.vndk|file_is_in_dir|file_is_under_dir|ContextsPreSplit|PROP_AREA_(MAGIC|VERSION)|sizeof\(prop_info\)/;
    return { name, url, sha256, lines: text.split('\n').length,
      evidence: text.split('\n').flatMap((line, index) => relevant.test(line) ? [{ line: index + 1, text: line.trim() }] : []) };
  }));
  return { revision: 'android-10.0.0_r47', matchesDonorBuildProvenance: false,
    references: results.filter(item => item.status === 'fulfilled').map(item => item.value),
    errors: results.filter(item => item.status === 'rejected').map(item => String(item.reason)),
    scope: 'AOSP source reference; actual stock MIUI donor linker tested separately' };
}

function readProperties(text) {
  const result = {};
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const index = line.indexOf('=');
    if (index > 0) result[line.slice(0, index)] = line.slice(index + 1).trim();
  }
  return result;
}

function compilerPath() {
  const sdk = process.env.ANDROID_HOME ?? '/usr/local/lib/android/sdk';
  const root = path.join(sdk, 'ndk');
  const ndks = [process.env.ANDROID_NDK_LATEST_HOME, process.env.ANDROID_NDK_HOME,
    ...(fs.existsSync(root) ? fs.readdirSync(root).sort((a, b) => b.localeCompare(a, undefined, { numeric: true })).map(name => path.join(root, name)) : [])].filter(Boolean);
  const compiler = ndks.map(ndk => path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++')).find(filename => fs.existsSync(filename));
  if (!compiler) throw new Error('Android NDK compiler missing; actual linker execution blocked');
  return compiler;
}

function compileDiagnostics(work, abi) {
  const compiler = compilerPath();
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

export function executionEvidence(stdout, stderr, { property = '30', expectedConfig = '/system/etc/ld.config.30.txt' } = {}) {
  const lines = `${stdout}\n${stderr}`.split('\n');
  const configReads = lines.filter(line => /(?:open|openat)\(/.test(line) && /ld\.config[^"\s]*\.txt/.test(line) && /\)\s*=\s*[0-9]+\s*$/.test(line));
  return { propertyObserved: stdout.includes(`ROM_NAMESPACE_PROPERTY ro.vndk.version=${property}\n`),
    selectedConfigRead: configReads.some(line => line.includes(`"${expectedConfig}"`)),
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
    && (providerRejected || unwindRejected));
}

function executeProbe(root, abi, role, mode, property = '30', expectedConfig = '/system/etc/ld.config.30.txt') {
  const executable = `/${role === 'framework' ? 'system' : 'vendor'}/bin/vayu-rom-namespace-probe`;
  const run = spawnSync('unshare', ['--mount', '--propagation', 'private', '--net', '--pid', '--fork', '--kill-child', `--mount-proc=${path.join(root, 'proc')}`,
    'chroot', '--userspec=65534:65534', root, '/audit-qemu', '-strace', '-E', 'LD_DEBUG=1',
    `/system/bin/${abi.linker}`, executable, role, abi.directory, property],
  { encoding: 'utf8', timeout: 60000, maxBuffer: 8 * 1024 * 1024, env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' } });
  const stdout = run.stdout ?? '';
  const stderr = run.stderr ?? '';
  const evidence = executionEvidence(stdout, stderr, { property, expectedConfig });
  const passed = run.status === 0 && !run.error && evidence.propertyObserved && evidence.selectedConfigRead
    && !evidence.fallbackWarning && evidence.providerAssertionsPassed && evidence.namespaceDenialObserved;
  // QEMU's complete syscall trace remains on the runner. Only bounded diagnostic
  // excerpts and successful config reads go into the small report artifact.
  const log = [...evidence.diagnostics, ...evidence.configReads,
    ...stderr.split('\n').filter(line => /CANNOT LINK|cannot locate symbol|not accessible|couldn't read|Operation not permitted|No such file|unshare:|chroot:/.test(line)).slice(-24),
    ...(run.error ? [run.error.message] : [])].join('\n') + '\n';
  fs.writeFileSync(path.join(reports, `${abi.directory}-${role}-${mode}.txt`), log);
  fs.writeFileSync(path.join(path.dirname(root), `${abi.directory}-${role}-${mode}-syscalls.txt`), `${stdout}\n${stderr}`);
  return { abi: abi.abi, role, mode, exit: run.status, signal: run.signal, error: run.error?.message ?? null, passed, ...evidence };
}

async function runtimeAudit({ tree, work, report, configurations, stagePaths, runtime, inspect }) {
  const results = report.runtimeResults;
  for (const abi of abis) {
    const root = path.join(work, `${abi.directory}-root`);
    fs.mkdirSync(root, { mode: 0o755 });
    const staged = new Set();
    const pendingSymlinks = new Map();
    const build = compileDiagnostics(work, abi);
    for (const filename of stagePaths) {
      if (filename.includes('/bin/') || inspect(filename)?.abi !== abi.abi) continue;
      stageFile(tree, root, filename, staged, pendingSymlinks);
    }
    for (const filename of configurations) stageFile(tree, root, filename, staged, pendingSymlinks);
    stageFile(tree, root, `/system/bin/${abi.linker}`, staged, pendingSymlinks);
    // Preserve which directory entries the actual parser can canonicalize.
    for (const config of report.models.filter(item => item.abi === abi.abi)) for (const ns of Object.values(config.model.namespaces)) {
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
    fs.copyFileSync(abi.qemu, path.join(root, 'audit-qemu'));
    fs.chmodSync(path.join(root, 'audit-qemu'), 0o755);
    finishStagedSymlinks(root, pendingSymlinks);
    const propertyFile = path.join(root, 'dev/__properties__');
    const candidateFile = path.join(root, 'system/etc/ld.config.30.txt');
    const privateCxx = path.join(root, `system/${abi.directory}/${privateName}/libc++.so`);
    for (const filename of [propertyFile, candidateFile, privateCxx]) assertHostMutationPath(root, filename);
    const setProperties = version => {
      fs.writeFileSync(propertyFile, propertyArea({ 'ro.vndk.version': version, 'ro.vndk.lite': report.vendorProperties['ro.vndk.lite'] ?? 'false', 'ro.build.version.sdk': '29' }));
      fs.chownSync(propertyFile, 0, 0);
      fs.chmodSync(propertyFile, 0o444);
    };
    setProperties('30');
    const baseline = ['framework', 'vendor'].map(role => executeProbe(root, abi, role, 'candidate'));
    results.push(...baseline);
    const negatives = [];
    const candidateBytes = fs.readFileSync(candidateFile);
    const negative = (name, mutation, undo, expectedProperty = '30') => {
      let result;
      try { mutation(); result = executeProbe(root, abi, 'vendor', name, expectedProperty); }
      finally { undo(); }
      // A crash, timeout or unrelated startup failure never passes a negative
      // control. The diagnostic must reach its explicit provider assertion or
      // the unpatched C++ control must fail on an unwind relocation.
      const log = fs.readFileSync(path.join(reports, `${abi.directory}-vendor-${name}.txt`), 'utf8');
      result.rejectedForExpectedReason = negativeExecutionPassed(result, [{ passed: true }, { passed: true }], log);
      result.passed = negativeExecutionPassed(result, baseline, log);
      negatives.push(result);
    };
    negative('config-path-drift', () => fs.writeFileSync(candidateFile, candidateBytes.toString().replaceAll(privateName, 'vayu-missing-runtime')),
      () => fs.writeFileSync(candidateFile, candidateBytes));
    const driftConfig = parseLdConfig(candidateBytes.toString());
    const wrongSection = candidateBytes.toString().replace(/^(dir\.)vendor(\s*=\s*\/vendor\/bin\/?\s*)$/m, '$1system$2');
    if (wrongSection === candidateBytes.toString()) negatives.push({ abi: abi.abi, mode: 'section-drift', passed: false, reason: 'Exact /vendor/bin directory rule unavailable' });
    else negative('section-drift', () => fs.writeFileSync(candidateFile, wrongSection), () => fs.writeFileSync(candidateFile, candidateBytes));
    negative('vndk29-property', () => setProperties('29'), () => setProperties('30'), '29');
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
    report.runtimeFixtures.push({ abi: abi.abi, probeSha256: await fileHash(build.probe), markerSha256: await fileHash(build.marker),
      qemuSha256: await fileHash(abi.qemu), linkerSha256: await fileHash(tree.file(`/system/bin/${abi.linker}`).physical),
      stagedRegularFiles: staged.size, stagedVendorExecutables: 0, properties: 'synthetic pre-split area; stock vendor VNDK value checked separately',
      sectionRules: driftConfig.directories.filter(item => item.section === 'vendor'),
      isolation: { chroot: true, uid: 65534, networkNamespace: true, pidNamespace: true, privateMountNamespace: true,
        deviceNodes: 0, procMounted: true, procScope: 'private runner PID namespace; required for linker realpath_fd canonicalization',
        ldLibraryPathUsed: false, ldConfigOverrideUsed: false, initExecuted: false } });
  }
  return results;
}

async function main() {
  if (process.env.GITHUB_ACTIONS !== 'true' || process.platform !== 'linux' || process.getuid?.() !== 0) throw new Error('ROM namespace image audit requires a root GitHub-hosted Linux runner');
  fs.mkdirSync(reports, { recursive: true });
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
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, source: manifest.source, systemAssembly: provenance,
    systemImage: manifest.image, runtimeBundleRun: manifest.runtimeBundleRun, runtimeBundleSha256: manifest.runtimeBundleSha256,
    sourceAudit: source, vendorScope: 'checksum-verified stock vayu vendor; no graphics/media/fstab overlays applied',
    vendorProperties: {}, configurations: [], selections: [], models: [], closures: [], findings: [], runtimeFixtures: [], runtimeResults: [],
    donorRuntimeIdentities: [],
    configSelectionAndSubsetExecutionValidated: false, fullRomNamespaceValidated: false, namespaceValidated: false,
    binderDriverIpcTested: false, frameworkHalTested: false, romInitExecuted: false, deviceBootTested: false,
    phonePartitionsWritten: false, readyToPackage: false, readyToFlash: false };
  const save = () => fs.writeFileSync(path.join(reports, 'rom-namespace-audit.json'), JSON.stringify(report, null, 2));
  function mount(filename, name) {
    const directory = path.join(work, name);
    fs.mkdirSync(directory, { mode: 0o755 });
    execFileSync('mount', ['-t', 'ext4', '-o', 'ro,noload,loop', filename, directory]);
    mounts.push(directory);
    return directory;
  }
  try {
    const mounted = mount(image, 'system-image');
    const system = fs.existsSync(path.join(mounted, 'system/build.prop')) ? path.join(mounted, 'system') : mounted;
    const stockVendor = mount(vendor.image, 'stock-vendor');
    const projections = { '/system': system, '/vendor': stockVendor };
    const flattened = ['apex/com.android.runtime.release', 'apex/com.android.runtime'].find(name => fs.lstatSync(path.join(system, name), { throwIfNoEntry: false })?.isDirectory());
    if (flattened) projections['/apex/com.android.runtime'] = path.join(system, flattened);
    report.apexProjection = flattened ? { source: `/system/${flattened}`, destination: '/apex/com.android.runtime',
      mode: 'flattened files copied into a private root; apex activation and boot not tested' } : null;
    const tree = new RomTree(projections);
    const read = filename => { const item = tree.file(filename); if (!item) throw new Error(`Required ROM file missing: ${filename}`); return fs.readFileSync(item.physical, 'utf8'); };
    const vendorProperties = readProperties(read('/vendor/build.prop'));
    report.vendorProperties = Object.fromEntries(['ro.vndk.version', 'ro.vndk.lite', 'ro.vendor.build.version.sdk'].filter(name => name in vendorProperties).map(name => [name, vendorProperties[name]]));
    if (vendorProperties['ro.vndk.version'] !== '30') throw new Error('Actual stock vendor ro.vndk.version is not 30');
    report.vendorBuildPropSha256 = hash(read('/vendor/build.prop'));
    const original = read('/system/etc/ld.config.29.txt');
    const candidate = read('/system/etc/ld.config.30.txt');
    report.configRoutingAudit = configRoutingAudit(candidate);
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
    const inspect = elfReader(tree);
    const resolveFile = filename => {
      const item = tree.file(filename);
      if (!item) return null;
      stagePaths.add(filename); // retain aliases needed by the real search paths
      return item.logical;
    };
    const vendorRoots = files(stockVendor).filter(name => /^(?:lib(?:64)?|bin)\//.test(path.relative(stockVendor, name))).map(name => `/vendor/${path.relative(stockVendor, name)}`);
    const fullClosures = [];
    for (const abi of abis) {
      for (const role of ['framework', 'vendor']) {
        const binary = `/${role === 'framework' ? 'system' : 'vendor'}/bin/vayu-rom-namespace-probe`;
        const selection = selectLdConfig({ binary, arch: abi.arch, vndkVersion: '30', vndkLite: ['1', 'true', 'y', 'yes', 'on'].includes(vendorProperties['ro.vndk.lite']) }, filename => Boolean(tree.file(filename)));
        const config = parsed.get(selection.path);
        const section = config && selectLdSection(config, binary, filename => tree.directory(filename));
        report.selections.push({ abi: abi.abi, role, binary, property: '30', ...selection, section });
        if (selection.path !== '/system/etc/ld.config.30.txt') report.findings.push({ kind: 'candidate-config-shadowed', abi: abi.abi, role, selected: selection.path });
        if (!section) { report.findings.push({ kind: 'no-matching-config-section', abi: abi.abi, role }); continue; }
        const model = compileLdSection(config, section, abi.directory, '30');
        for (const namespace of Object.values(model.namespaces)) {
          namespace.declaredSearch = namespace.search;
          namespace.search = namespace.search.map(directory => tree.directory(directory)).filter(Boolean);
        }
        report.models.push({ abi: abi.abi, role, config: selection.path, model });
        const closure = namespaceClosure({ section: model, abi: abi.abi, roots: [{ name: 'libc++.so' }, { name: 'liblog.so' }, { name: 'libc.so' }, { name: 'libdl.so' }], inspect, resolveFile });
        for (const node of closure.nodes) stagePaths.add(node.path);
        fullClosures.push({ abi: abi.abi, role, closure });
        report.closures.push({ abi: abi.abi, scope: `${role}-probe-runtime`, ...summarizeClosure(closure),
          providers: closure.nodes.filter(node => ['libc++.so', 'liblog.so', 'libc.so', 'libdl.so'].includes(node.soname)).map(({ path: filename, namespace, soname }) => ({ path: filename, namespace, soname })) });
        if (closure.missing.length) report.findings.push({ kind: 'probe-transitive-closure-gaps', abi: abi.abi, role, count: closure.missing.length });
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
            fullClosures.push({ abi: abi.abi, role, namespace: name, root: item.path, closure: individual });
          }
          report.closures.push({ abi: abi.abi, scope: `${role}-${name}-private-provider-roots`, roots: summaries.length,
            rootsSelectingInstalledProvider: summaries.filter(item => item.root === item.selected).length,
            rootsWithMissingEdges: summaries.filter(item => item.summary.missingEdges).length,
            missingEdges: summaries.reduce((sum, item) => sum + item.summary.missingEdges, 0),
            selectionMismatchExamples: summaries.filter(item => item.root !== item.selected).slice(0, 12),
            missingExamples: summaries.filter(item => item.summary.missingEdges).slice(0, 6), relocationValidated: false });
          if (role === 'framework' && summaries.some(item => item.root !== item.selected)) report.findings.push({ kind: 'framework-vendor-namespace-does-not-select-private-runtime', abi: abi.abi, namespace: name,
            count: summaries.filter(item => item.root !== item.selected).length });
          if (role === 'vendor' && !model.namespaces[name].isolated) report.findings.push({ kind: 'vendor-namespace-not-isolated', abi: abi.abi, namespace: name });
        }
        if (role === 'vendor') {
          const roots = vendorRoots.filter(filename => inspect(filename)?.abi === abi.abi);
          const summaries = [];
          for (const filename of roots) {
            const individual = namespaceClosure({ section: model, abi: abi.abi, roots: [filename], inspect, resolveFile });
            for (const node of individual.nodes) if (!node.path.includes('/bin/')) stagePaths.add(node.path);
            summaries.push({ root: filename, ...summarizeClosure(individual) });
            fullClosures.push({ abi: abi.abi, role, root: filename, closure: individual });
          }
          report.closures.push({ abi: abi.abi, scope: 'stock-vendor-default-roots', roots: summaries.length,
            rootsWithMissingEdges: summaries.filter(item => item.missingEdges).length,
            missingEdges: summaries.reduce((sum, item) => sum + item.missingEdges, 0),
            missingExamples: summaries.filter(item => item.missingEdges).slice(0, 10),
            loadContextAssumption: 'each vendor ELF as a fresh default-namespace root; actual dlopen caller context is not established', relocationValidated: false });
        }
      }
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
    fs.writeFileSync(path.join(work, 'full-namespace-closures.json'), JSON.stringify({ schema: 1, symbolParser: 2, closures: fullClosures }));
    report.fullClosureReport = { location: 'runner temporary directory only; deliberately excluded from report artifact', scenarios: fullClosures.length,
      symbolAnalysisPerformed: false, symbolUnionUsed: false, searchOrderModeled: true, relocationsModeled: false,
      limitation: 'not a complete bionic simulation; arbitrary prior loads, global symbol scopes, ASAN and actual process dlopen contexts remain untested' };
    save();
    try { await runtimeAudit({ tree, work, report, configurations: [...parsed.keys()], stagePaths, runtime, inspect }); }
    catch (error) { report.runtimeBlocker = error.stack ?? error.message; }
    report.configSelectionAndSubsetExecutionValidated = source.errors.length === 0 && report.runtimeResults.length === 14 && report.runtimeResults.every(item => item.passed);
    report.status = report.configSelectionAndSubsetExecutionValidated ? 'config-selection-and-probe-subset-passed-rom-gaps-remain' : 'source-and-closure-audited-runtime-not-validated';
    report.systemImageUnchanged = await fileHash(image) === manifest.image.sha256;
    const cached = await readVendorCache(vendorCacheDirectory(path.join(project, '.rom-cache'), base, extractorKey()), base, extractorKey());
    report.stockVendorCacheUnchanged = Boolean(cached);
    if (!report.systemImageUnchanged || !report.stockVendorCacheUnchanged) throw new Error('An input image changed');
    save();
    const positives = report.runtimeResults.filter(item => item.mode === 'candidate');
    const negatives = report.runtimeResults.filter(item => item.mode !== 'candidate');
    const summary = '# ROM linker configuration audit\n\n'
      + `System assembly run ${provenance.id}, commit ${provenance.headSha}. Checked ${report.verifiedInstalledProviders} installed providers and stock vendor ro.vndk.version=30.\n\n`
      + `Actual donor-linker subset: ${positives.filter(item => item.passed).length}/${positives.length} positive probes; ${negatives.filter(item => item.passed).length}/${negatives.length} negative controls. Selection and subset execution validated: ${report.configSelectionAndSubsetExecutionValidated}. Static findings: ${report.findings.length}.\n\n`
      + 'The probes use normal dlopen with the real image configuration in private, unprivileged QEMU chroots. No LD_LIBRARY_PATH, configuration override, Android init, HAL/service, Binder driver, updater or guest kernel is run. Full inventories and syscall traces stay on the runner.\n\n'
      + 'The closure audit selects ordered namespace/ABI providers and reports missing edges; it does not prove relocation or all process load orders. Framework SP-HAL/VNDK routing, VINTF, SELinux, IPC, hardware and boot remain unvalidated. All ROM/package/flash/device gates remain false.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
    if (!report.configSelectionAndSubsetExecutionValidated) process.exitCode = 1;
  } finally {
    for (const directory of [...mounts].reverse()) {
      try { execFileSync('umount', [directory]); mounts.splice(mounts.indexOf(directory), 1); }
      catch { console.error(`Read-only audit mount retained on runner: ${directory}`); }
    }
    save();
    if (!mounts.length) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const run = process.argv[2] === '--config-only'
    ? Promise.resolve().then(() => console.log(JSON.stringify(configRoutingAudit(fs.readFileSync(process.argv[3], 'utf8')), null, 2)))
    : main();
  run.catch(error => {
    if (process.env.GITHUB_ACTIONS === 'true' && process.platform === 'linux' && process.argv[2] !== '--config-only') {
      fs.mkdirSync(reports, { recursive: true });
      fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    }
    console.error(error.stack);
    process.exitCode = 1;
  });
}
