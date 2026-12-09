import * as path from 'node:path';
import * as fs from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { sha256, readBounded, jsonBytes, inside, noSymlinks } from './io.mjs';

export const MAX_SOURCE_BYTES = 16 * 1024 * 1024;
export const MAX_FILE_BYTES = 4 * 1024 * 1024;
export const MAX_TREE_ENTRIES = 4000;
export const gitHash = (type, bytes) => createHash('sha1').update(`${type} ${bytes.length}\0`).update(bytes).digest('hex');
export function safeMember(member) {
  if (typeof member !== 'string' || !/^[A-Za-z0-9_.+/-]+$/.test(member) || member.split('/').some(s => !s || s === '.' || s === '..')) throw new Error('Unsafe source member');
  return member;
}

export function aliasTarget(member, bytes) {
  const text = bytes.toString('utf8');
  if (!text || bytes.length > 4096 || path.posix.isAbsolute(text) || !/^[A-Za-z0-9_.+/-]+$/.test(text)) throw new Error('Unsafe upstream source alias');
  return safeMember(path.posix.normalize(path.posix.join(path.posix.dirname(member), text)));
}

export function verifyTree(tree, expected) {
  if (!/^[0-9a-f]{40}$/.test(expected) || tree.id !== expected || !Array.isArray(tree.entries) || tree.entries.length > MAX_TREE_ENTRIES) throw new Error('Pinned tree identity differs');
  const seen = new Set();
  for (const e of tree.entries) {
    if (!/^[0-9a-f]{40}$/.test(e.id) || !/^[A-Za-z0-9_.+-]+$/.test(e.name) || ['.', '..'].includes(e.name) || seen.has(e.name)
      || ![0o040000, 0o100644, 0o100755, 0o120000, 0o160000].includes(e.mode)
      || e.type !== (e.mode === 0o040000 ? 'tree' : e.mode === 0o160000 ? 'commit' : 'blob')) throw new Error('Invalid pinned tree entry');
    seen.add(e.name);
  }
  const sorted = [...tree.entries].sort((a, b) => Buffer.compare(Buffer.from(a.name + (a.type === 'tree' ? '/' : '')), Buffer.from(b.name + (b.type === 'tree' ? '/' : ''))));
  const bytes = Buffer.concat(sorted.map(e => Buffer.concat([Buffer.from(`${e.mode.toString(8)} ${e.name}\0`), Buffer.from(e.id, 'hex')])));
  if (gitHash('tree', bytes) !== expected) throw new Error('Pinned tree content differs');
  return tree;
}

export async function boundedFetch(url, limit, { fetchImpl = globalThis.fetch,
  wait = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds)) } = {}) {
  let response;
  for (let attempt = 0; attempt < 3; attempt++) {
    response = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(45000) });
    if (![429, 502, 503, 504].includes(response.status) || attempt === 2) break;
    await response.body?.cancel();
    const requested = Number(response.headers.get('retry-after'));
    const delay = Number.isFinite(requested) && requested > 0 ? Math.min(requested * 1000, 15000) : 5000 * (attempt + 1);
    await wait(delay);
  }
  if (!response.ok) throw new Error(`Pinned Gitiles input: HTTP ${response.status}: ${url}`);
  if (Number(response.headers.get('content-length')) > limit) throw new Error('Oversized Gitiles response');
  const parts = []; let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length; if (size > limit) throw new Error('Oversized Gitiles response stream'); parts.push(Buffer.from(chunk));
  }
  return Buffer.concat(parts);
}

export function sourceCachePaths(directory, approvedRoot) {
  const cacheDirectory = inside(directory, approvedRoot);
  if (directory !== cacheDirectory) throw new Error('Expected canonical source artifact root');
  noSymlinks(cacheDirectory, { directory: true });
  // upload-artifact uses the common ancestor of the workflow's source/tree/alias
  // paths. The bounded runner restore preserves those relative ZIP members here.
  // Never search for a plausible nested root or choose between competing roots.
  const allowed = ['work', 'tree-evidence', 'alias-evidence', 'binaries', 'objects', 'depfiles',
    'probe-depfiles', 'probe-evidence', 'maps', 'compile-evidence', 'elf-evidence', 'logs'];
  for (const name of fs.readdirSync(cacheDirectory)) {
    if (!allowed.includes(name)) throw new Error('Noncanonical or ambiguous source artifact root');
    noSymlinks(path.join(cacheDirectory, name), { directory: true });
  }
  const work = path.join(cacheDirectory, 'work');
  noSymlinks(work, { directory: true });
  for (const name of fs.readdirSync(work)) {
    if (!['sources', 'variants', 'frozen-inputs'].includes(name)) throw new Error('Noncanonical source artifact work directory');
    noSymlinks(path.join(work, name), { directory: true });
  }
  for (const member of ['work/sources', 'tree-evidence', 'alias-evidence', 'work/frozen-inputs']) noSymlinks(path.join(cacheDirectory, member), { directory: true });
  return { cacheDirectory, sourceDirectory: path.join(cacheDirectory, 'work/frozen-inputs') };
}

export class Gitiles {
  constructor(providers, output, { cacheDirectory = null, integrity = null, fetchBytes = boundedFetch } = {}) {
    this.providers = providers; this.output = output; this.trees = new Map(); this.total = 0; this.files = new Map();
    this.cacheDirectory = cacheDirectory; this.integrity = integrity; this.fetchBytes = fetchBytes;
  }
  cached(member, limit) {
    if (!this.cacheDirectory) return null;
    const filename = path.join(this.cacheDirectory, member);
    noSymlinks(filename, { missing: true });
    try { fs.lstatSync(filename); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    // Cached text is never evaluated; all trees/blobs are rechecked against the same upstream pins.
    return this.integrity ? this.integrity.add(filename, limit) : readBounded(filename, limit);
  }
  async tree(key, directory = '') {
    const cacheKey = `${key}/${directory}`;
    if (this.trees.has(cacheKey)) return this.trees.get(cacheKey);
    const p = this.providers[key]; if (!p) throw new Error('Unknown source provider');
    let expected = p.tree;
    if (directory) {
      safeMember(directory); const parent = directory.includes('/') ? directory.slice(0, directory.lastIndexOf('/')) : '';
      const tree = await this.tree(key, parent), entry = tree.entries.find(e => e.name === path.posix.basename(directory));
      if (!entry || entry.type !== 'tree') throw new Error(`Pinned subtree absent: ${key}/${directory}`);
      expected = entry.id;
    }
    const cached = this.cached(`tree-evidence/${key}/${directory || '_root'}.json`, 2 * 1024 * 1024);
    let data;
    if (cached) data = JSON.parse(cached);
    else {
      const text = (await this.fetchBytes(`https://android.googlesource.com/${p.repository}/+/${p.revision}/${directory}?format=JSON`, 2 * 1024 * 1024)).toString('utf8');
      if (!text.startsWith(")]}'\n")) throw new Error('Gitiles JSON prefix differs'); data = JSON.parse(text.slice(5));
    }
    const tree = verifyTree(data, expected); this.trees.set(cacheKey, tree);
    if (this.trees.size > 256) throw new Error('Source subtree count exceeds limit');
    this.output.write(`tree-evidence/${key}/${directory || '_root'}.json`, jsonBytes(tree)); return tree;
  }
  async file(key, member, ancestors = []) {
    safeMember(member); const id = `${key}/${member}`;
    if (this.files.has(id)) return this.files.get(id);
    if (ancestors.includes(id) || ancestors.length >= 16) throw new Error('Upstream source alias cycle/depth limit');
    const parent = member.includes('/') ? member.slice(0, member.lastIndexOf('/')) : '';
    const tree = await this.tree(key, parent), entry = tree.entries.find(e => e.name === path.posix.basename(member));
    if (!entry || entry.type !== 'blob' || ![0o100644, 0o100755, 0o120000].includes(entry.mode)) throw new Error(`Source is absent or unsupported submodule: ${id}`);
    const p = this.providers[key];
    let blob = this.cached(entry.mode === 0o120000 ? `alias-evidence/${id}.link` : `work/sources/${id}`, MAX_FILE_BYTES);
    if (!blob) {
      const encoded = (await this.fetchBytes(`https://android.googlesource.com/${p.repository}/+/${p.revision}/${member}?format=TEXT`, Math.ceil(MAX_FILE_BYTES / 3) * 4 + 4)).toString('ascii').trim();
      if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error('Gitiles source is not canonical base64');
      blob = Buffer.from(encoded, 'base64');
    }
    if (blob.length > MAX_FILE_BYTES || (this.total += blob.length) > MAX_SOURCE_BYTES || gitHash('blob', blob) !== entry.id) throw new Error(`Pinned source blob/size differs: ${id}`);
    const digest = sha256(blob), anchor = p.anchors?.[member];
    if (anchor && anchor !== digest) throw new Error(`Pinned source anchor differs: ${id}`);
    let bytes = blob, alias = null, contentGitBlob = entry.id;
    if (entry.mode === 0o120000) {
      const targetMember = aliasTarget(member, blob);
      const target = await this.file(key, targetMember, [...ancestors, id]);
      const linkPath = this.output.write(`alias-evidence/${id}.link`, blob);
      this.integrity?.add(linkPath, 4096, { bytes: blob.length, sha256: digest });
      bytes = readBounded(target.path, MAX_FILE_BYTES); contentGitBlob = target.contentGitBlob;
      if ((this.total += bytes.length) > MAX_SOURCE_BYTES) throw new Error('Materialized source aliases exceed aggregate source limit');
      alias = { text: blob.toString('utf8'), bytes: blob.length, sha256: digest, targetMember, contentGitBlob, evidence: linkPath };
    }
    const filename = this.output.write(`work/sources/${id}`, bytes);
    const result = { key, repository: p.repository, revision: p.revision, tree: p.tree, member, mode: entry.mode,
      gitBlob: entry.id, gitSha256: digest, contentGitBlob, alias, bytes: bytes.length, sha256: sha256(bytes), path: filename };
    this.files.set(id, result); return result;
  }
  async headers(key, directory, predicate = s => /\.h$/.test(s)) {
    const queue = [directory]; let entries = 0;
    while (queue.length) {
      const current = queue.shift(), tree = await this.tree(key, current);
      for (const entry of tree.entries) {
        if (++entries > MAX_TREE_ENTRIES) throw new Error('Source tree traversal exceeds limit');
        const member = `${current}/${entry.name}`;
        if (entry.type === 'tree') queue.push(member);
        else if (predicate(member)) await this.file(key, member);
      }
    }
  }
}

export async function frozenBackport(project, pins, integrity) {
  for (const [member, digest] of Object.entries(pins.frozenModules)) integrity.add(path.join(project, member), 128 * 1024, { sha256: digest });
  // Validate the entire three-module import closure before JavaScript evaluates it.
  const [backport, references] = await Promise.all([
    import(pathToFileURL(path.join(project, 'scripts/selinux-system-ext-backport.mjs')).href),
    import(pathToFileURL(path.join(project, 'compat/selinux-system-ext-backport/pins.mjs')).href),
  ]);
  return Object.freeze({ ...backport, sourcePins: references.SOURCES });
}

export async function downloadBackportInputs(output, sourcePins, fetchBytes = boundedFetch) {
  if (!Array.isArray(sourcePins) || sourcePins.length !== 18 || new Set(sourcePins.map(pin => pin.id)).size !== 18) throw new Error('Complete frozen backport source pins required');
  const directory = output.filename('work/backport-inputs');
  // The original helper fans out eighteen requests with no 429 retry. Obtain
  // the same exact bytes sequentially with the existing bounded Gitiles reader,
  // then give its unchanged file-based reader the authenticated local source.
  for (const pin of sourcePins) {
    if (!/^[a-z0-9-]+$/.test(pin.id) || !/^https:\/\/android\.googlesource\.com\/platform\/[a-z0-9_/-]+$/.test(pin.repository)
      || !/^[a-f0-9]{40}$/.test(pin.revision) || !/^[a-f0-9]{64}$/.test(pin.sha256)) throw new Error('Invalid frozen backport source identity');
    safeMember(pin.member);
    const encoded = (await fetchBytes(`${pin.repository}/+/${pin.revision}/${pin.member}?format=TEXT`, 350 * 1024)).toString('ascii').trim();
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error(`Noncanonical backport source base64: ${pin.id}`);
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.length > 256 * 1024 || sha256(bytes) !== pin.sha256) throw new Error(`Frozen backport source checksum/size differs: ${pin.id}`);
    output.write(`work/backport-inputs/${pin.id}.txt`, bytes);
  }
  return directory;
}

export function validateAndroidBp(text, pins) {
  if (sha256(Buffer.from(text)) !== pins.providers.selinuxQ.androidBpSha256) throw new Error('Pinned Android.bp checksum differs');
  // Parse this pinned file's small Blueprint grammar; host/vendor srcs must not leak into the platform target.
  const tokens = []; let offset = 0;
  while (offset < text.length) {
    const rest = text.slice(offset), skip = /^(?:\s+|\/\/[^\n]*(?:\n|$)|\/\*[\s\S]*?\*\/)/.exec(rest);
    if (skip) { offset += skip[0].length; continue; }
    const match = /^(?:"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*|[{}\[\]:,=])/.exec(rest);
    if (!match) throw new Error('Unsupported pinned Blueprint token');
    tokens.push(match[0]); offset += match[0].length;
  }
  let i = 0; const variables = new Map(), modules = [];
  const take = token => { if (tokens[i++] !== token) throw new Error('Pinned Blueprint grammar differs'); };
  function value() {
    const token = tokens[i++];
    if (token === '{') {
      const result = {};
      while (tokens[i] !== '}') {
        const key = tokens[i++]; if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || Object.hasOwn(result, key)) throw new Error('Ambiguous Blueprint field');
        take(':'); result[key] = value(); if (tokens[i] !== '}') take(',');
      }
      take('}'); return result;
    }
    if (token === '[') {
      const result = []; while (tokens[i] !== ']') { result.push(value()); if (tokens[i] !== ']') take(','); }
      take(']'); return result;
    }
    if (token?.startsWith('"')) return JSON.parse(token);
    if (token === 'true' || token === 'false') return token === 'true';
    if (variables.has(token)) return structuredClone(variables.get(token));
    throw new Error('Unknown Blueprint value');
  }
  while (i < tokens.length) {
    const type = tokens[i++];
    if (tokens[i] === '=') { i++; if (variables.has(type)) throw new Error('Duplicate Blueprint variable'); variables.set(type, value()); }
    else modules.push({ type, body: value() });
  }
  const named = (type, name) => {
    const found = modules.filter(m => m.type === type && m.body.name === name);
    if (found.length !== 1) throw new Error('Blueprint target is absent/ambiguous'); return found[0].body;
  };
  const defaults = named('cc_defaults', 'libselinux_defaults'), library = named('cc_library', 'libselinux');
  const sources = [...defaults.srcs, ...defaults.target.android.srcs, ...library.srcs, ...library.target.android.srcs];
  if (sources.length !== 44 || new Set(sources).size !== 44 || JSON.stringify(sources) !== JSON.stringify(pins.androidBpSources)) throw new Error('Android source expansion differs');
  const flags = [...defaults.cflags, ...defaults.target.android.cflags, ...library.cflags];
  if (JSON.stringify([...flags].sort()) !== JSON.stringify([...pins.commonCflags].sort()) || library.target.android.version_script !== 'exported.map'
      || JSON.stringify(library.defaults) !== '["libselinux_defaults"]'
      || JSON.stringify([...defaults.target.android.shared_libs, ...library.target.android.shared.shared_libs, ...library.shared.shared_libs]) !== '["libcrypto","liblog","libpackagelistparser","libpcre2"]') throw new Error('Android target flags/provider expansion differs');
  return { sourceCount: 44, scope: 'complete-Android-platform-shared-target', sourceSha256: pins.providers.selinuxQ.androidBpSha256,
    androidOnlyPatchSources: ['src/android/android_platform.c', 'src/android/android.c'], platformSoongBuild: false };
}

export async function prepareSources(output, pins, backport, sourceDirectory, integrity, cacheDirectory = null) {
  const gitiles = new Gitiles(pins.providers, output, { cacheDirectory, integrity });
  // Sequential downloads avoid unbounded fan-out and preserve source evidence on failure.
  const bp = await gitiles.file('selinuxQ', 'libselinux/Android.bp');
  const bpControls = validateAndroidBp(readBounded(bp.path, MAX_FILE_BYTES).toString('utf8'), pins);
  const map = await gitiles.file('selinuxQ', 'libselinux/exported.map');
  if (map.sha256 !== pins.providers.selinuxQ.exportedMapSha256) throw new Error('Pinned exported.map differs');
  for (const member of pins.androidBpSources) await gitiles.file('selinuxQ', `libselinux/${member}`);
  const requests = [
    ['selinuxQ', 'libselinux/include'], ['selinuxQ', 'libselinux/src'], ['selinuxQ', 'libsepol/include'],
    ['coreQ', 'libcutils/include'], ['coreQ', 'libpackagelistparser/include'], ['loggingQ', 'liblog/include'],
    ['boringsslQ', 'src/include/openssl'], ['pcreQ', 'include'], ['pcreQ', 'include_internal'], ['pcreQ', 'dist2/src'],
    ['coreQ', 'init'], ['coreQ', 'base/include'], ['coreQ', 'libutils/include'],
    ['coreQ', 'property_service/libpropertyinfoparser/include'], ['coreQ', 'property_service/libpropertyinfoserializer/include'],
  ];
  for (const [key, directory] of requests) await gitiles.headers(key, directory, member => /\.(h|inc|generic)$/.test(member));
  const inputDirectory = sourceDirectory ?? await downloadBackportInputs(output, backport.sourcePins);
  const original = await backport.obtainSources(inputDirectory), patched = new Map(original), changes = [];
  const frozenInputs = [];
  for (const [id, bytes] of original) {
    integrity.add(path.join(inputDirectory, `${id}.txt`), 256 * 1024, { bytes: bytes.length, sha256: sha256(bytes) });
    const filename = output.write(`work/frozen-inputs/${id}.txt`, bytes); integrity.add(filename, 256 * 1024);
    frozenInputs.push({ id, bytes: bytes.length, sha256: sha256(bytes), path: filename });
  }
  for (const id of ['q-init', 'q-property-service', 'q-platform', 'q-services']) {
    const result = backport.patchSource(id, original.get(id)); patched.set(id, result.bytes); changes.push({ id, sha256: result.sha256, edits: result.edits });
  }
  const referenceChecks = backport.referenceChecks(patched, original);
  const members = { 'q-init': ['coreQ', 'init/selinux.cpp'], 'q-property-service': ['coreQ', 'init/property_service.cpp'],
    'q-platform': ['selinuxQ', 'libselinux/src/android/android_platform.c'], 'q-services': ['selinuxQ', 'libselinux/src/android/android.c'] };
  const variants = {};
  for (const [variant, inputs] of [['original', original], ['patched', patched]]) {
    variants[variant] = {};
    for (const [id, [key, member]] of Object.entries(members)) {
      const source = inputs.get(id);
      // Verify init TUs against the same exact provider tree as their headers.
      const upstream = await gitiles.file(key, member);
      if (upstream.sha256 !== sha256(original.get(id))) throw new Error('Frozen patch/tree source differs');
      variants[variant][id] = output.write(`work/variants/${variant}/${key}/${member}`, source);
    }
  }
  for (const [key, p] of Object.entries(pins.providers)) for (const [member, digest] of Object.entries(p.anchors ?? {})) {
    const item = gitiles.files.get(`${key}/${member}`); if (!item || item.gitSha256 !== digest) throw new Error('Required consumed-header anchor absent');
  }
  for (const item of gitiles.files.values()) integrity.add(item.path, MAX_FILE_BYTES, item);
  for (const entries of Object.values(variants)) for (const filename of Object.values(entries)) integrity.add(filename, MAX_FILE_BYTES);
  const manifest = { schema: 2, providers: pins.providers, totalBytes: gitiles.total, bpControls,
    files: [...gitiles.files.values()].sort((a, b) => a.path.localeCompare(b.path)), frozenInputs, treeEvidence: [...gitiles.trees.keys()].sort(), changes, referenceChecks };
  output.write('source-manifest.json', jsonBytes(manifest));
  return { roots: Object.fromEntries(Object.keys(pins.providers).map(key => [key, output.filename(`work/sources/${key}`)])), variants, manifest };
}
