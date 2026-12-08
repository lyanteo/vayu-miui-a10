import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { fileHash } from './cache.mjs';
import { PARTITION_INPUTS, requirePartitionRunner, parseTimeBatch, timestampWrites, compareTrees,
  treeDifferences, symlinkModeCorrections, partitionAllocation, validateProductTree } from './assemble-partitions.mjs';
import { parseLdConfig, selectLdSection, compileLdSection, namespaceAccessible } from './rom-namespace-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const MiB = 1024 * 1024;
const q = '5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7';
const framework = 'dff3deab5d25f8bbfd49abfb423043c9be47b7db';
const bionic = '290c0cb5044b643e5d6cbcb1a5b275541ca3a89e';
const selinux = 'c4d3d93c335fbcd34b589b008ee27e5a2a590a43';
export const SELECTED_PARTITION_REVIEW = Object.freeze({
  run: '48017428758',
  files: {
    'partition-assembly.json': '45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84',
    'source-integrity.json': 'd93693c129cc2c90e720f188042f41a3ed6b6ee730bdbbe3482d129730ae00e0',
    'product-copied-immediate-differences.json': 'ad1ddf7fec95257aad7e74239666cec11438c50efebf6625a7e600410ba2c0ce',
    'product-persisted-checked-differences.json': '311d3e174355527c80624f15be613dc660ba7bbad4d869b206955f681736bd1c',
  },
});
export const SYSTEM_EXT_REFERENCES = [
  ['environment', 'platform/frameworks/base', framework, 'core/java/android/os/Environment.java', 'a82c4e4fce117dce2f78c7caae0035ede3466e481d79d2c79d056bc977154b82'],
  ['package-manager', 'platform/frameworks/base', framework, 'services/core/java/com/android/server/pm/PackageManagerService.java', '9a63d14bd83b1bb4a4f26456eb07c27798a3a74e3bee37e505cb3dd7f1596dea'],
  ['system-config', 'platform/frameworks/base', framework, 'core/java/com/android/server/SystemConfig.java', '1ac60abd906f003bfa96963c27dbbd1b4dcb0829f71f3b4cfbe7a8301eb1f933'],
  ['init', 'platform/system/core', q, 'init/init.cpp', '6b63a57a736a6f586fbc990fc978b4e5156eddafeb2e7f73765cc9d4a9c264f8'],
  ['property-loader', 'platform/system/core', q, 'init/property_service.cpp', '76faf8a43782208858638eca7cfaa82f53af452ea5206484c0ae4300c6e0672d'],
  ['selinux-platform', 'platform/external/selinux', selinux, 'libselinux/src/android/android_platform.c', 'bda1186c9ae85c00b062ac995eeda5c9addbe11d04d6f4a099da43d6eee6288f'],
  ['selinux-service', 'platform/external/selinux', selinux, 'libselinux/src/android/android.c', '223e4d4f5b0b485f349451d8a9f7230fced3ee7550dc60716e4b00e7617b4943'],
  ['linker-config', 'platform/bionic', bionic, 'linker/linker_config.cpp', '5ddb1b321b8a21e90f818922ac0dcfd7a8738f53ff937ba87faa9fab76787941'],
  ['linker', 'platform/bionic', bionic, 'linker/linker.cpp', 'd08cf923e13a0937d6218c1ba52287d9989df083401f9ba938ee87203d1fbcc5'],
].map(([id, repository, revision, member, sha256]) => ({ id, repository, revision, member, sha256 }));

// Accepts small report bytes only; this cannot assemble or write an image.
export function selectedPartitionDecision(inputs, pins = SELECTED_PARTITION_REVIEW) {
  const decoded = {};
  for (const [name, sha256] of Object.entries(pins.files)) {
    const bytes = inputs[name];
    if (!Buffer.isBuffer(bytes) || bytes.length > 2 * MiB || digest(bytes) !== sha256) throw new Error(`Pinned partition evidence differs: ${name}`);
    decoded[name] = JSON.parse(bytes);
  }
  const report = decoded['partition-assembly.json'];
  const integrity = decoded['source-integrity.json'];
  const copied = decoded['product-copied-immediate-differences.json'];
  const persisted = decoded['product-persisted-checked-differences.json'];
  if (report.run !== pins.run || report.target !== 'vayu' || !same(report.source?.components, PARTITION_INPUTS)
    || report.sourceCachesAndArtifactsUnchanged !== true || integrity.unchanged !== true || integrity.checkedAfterFailure !== false
    || integrity.files?.length !== 7 || integrity.files.some(item => item.unchanged !== true || item.sha256 !== item.expectedSha256)
    || integrity.cleanupErrors?.length !== 0
    || ['readyToPackage', 'readyToFlash', 'deviceBootTested', 'phonePartitionsWritten', 'systemExtImageBuilt'].some(key => report[key] !== false)) {
    throw new Error('Passing source-integrity and blocked partition provenance required');
  }
  const original = report.originalTopology?.nodes?.find(item => item.path === '/system/product_services');
  const candidate = report.candidateTopology?.find(item => item.path === '/system/product_services');
  const alias = report.candidateTopology?.find(item => item.path === '/product_services');
  const services = report.productServices;
  if (original?.type !== 'missing' || candidate?.type !== 'missing' || alias?.type !== 'symlink'
    || alias.target !== '/system/product_services' || services?.nodes !== 0 || services.files !== 0 || services.contentBytes !== 0
    || services.embeddedDirectoryPresent !== false || services.keptEmbeddedAndUnchanged !== false || services.rootAliasUnchanged !== true) {
    throw new Error('The observed missing product_services source must not be replaced with a populated or preserved claim');
  }
  if (copied.mismatchCount !== 2 || copied.mismatches?.length !== 2 || copied.truncated !== false || copied.compareTimes !== false
    || persisted.mismatchCount !== 0 || persisted.compareTimes !== true || persisted.sourceNodes !== copied.sourceNodes
    || persisted.candidateNodes !== copied.candidateNodes || report.product?.allXattrsModesOwnersHardlinksPreserved !== true
    || report.product.allFourRawTimestampFieldsPreserved !== true) throw new Error('Actual mode diff and strict persisted recheck evidence required');
  const expectedNames = ['priv-app/ims/lib/arm64/libimscamera_jni.so', 'priv-app/ims/lib/arm64/libimsmedia_jni.so'];
  for (const item of copied.mismatches) {
    if (!expectedNames.includes(item.path) || !same(item.fields, ['mode']) || item.before?.type !== 'symlink'
      || item.after?.type !== 'symlink' || item.before.mode !== 0o644 || item.after.mode !== 0o777
      || !same({ ...item.before, mode: item.after.mode }, item.after)) throw new Error('Mode-only IMS symlink drift was not proved by before/after fields');
  }
  if (new Set(copied.mismatches.map(item => item.path)).size !== 2) throw new Error('Distinct IMS symlink evidence required');
  return { sourcePresence: 'missing', sourcePartitionRun: report.run,
    sourceReportSha256: pins.files['partition-assembly.json'],
    productServices: { nodes: 0, files: 0, bytes: 0, rootAliasExists: true, aliasTargetExists: false },
    decision: 'blocked-no-real-product-services-payload', transportAllowed: false, systemExtCandidateBuilt: false,
    productCopyModeRepair: { provenFromActualBoundedFields: true, symlinks: 2, donorMode: 0o644, hostCopyMode: 0o777,
      persistedNodes: persisted.candidateNodes, persistedMismatchCount: 0, persistedIncludesRawTimes: true },
    allocation: report.allocation, images: report.images,
    blockers: ['The selected donor /system/product_services subtree is absent, not an embedded payload available for relocation',
      'The existing /product_services symlink has a missing target; preserving the alias alone supplies no Android 10 files',
      'No actual Android 10 middleware subset for system_ext is established by this source; selecting files from system/product requires a separate consumer-backed relocation plan',
      'A populated candidate cannot be made from an absent subtree; no empty image or wholesale Android 11 framework substitution is permitted',
      ...report.blockers],
    compatible: false, readyToPackage: false, readyToFlash: false, deviceBootTested: false };
}

export function validatePartitionInput(reportBytes, manifestBytes, { run, sha256 }) {
  if (!/^\d+$/.test(run ?? '') || !/^[a-f0-9]{64}$/.test(sha256 ?? '') || digest(reportBytes) !== sha256
    || !reportBytes.equals(manifestBytes)) throw new Error('Parent-reviewed partition run, exact report hash and identical manifest required');
  const report = JSON.parse(reportBytes);
  if (report.schema !== 1 || report.target !== 'vayu' || report.android !== '10' || report.run !== run
    || report.status !== 'partial-partition-candidates-prepared-with-explicit-blockers'
    || !same(report.source?.components, PARTITION_INPUTS)
    || !same(report.images?.map(item => item.name).sort(), ['odm', 'product', 'system', 'vendor'])
    || report.product?.built !== true || report.product.productMountpointsAdapted !== true
    || report.product.allXattrsModesOwnersHardlinksPreserved !== true || report.product.allFourRawTimestampFieldsPreserved !== true
    || report.productServices?.keptEmbeddedAndUnchanged !== true || report.sourceCachesAndArtifactsUnchanged !== true
    || ['readyToPackage', 'readyToFlash', 'deviceBootTested', 'avbReady', 'phonePartitionsWritten', 'romInitExecuted',
      'firstStageMountsValidated', 'finalPartitionAllocationValidated', 'systemExtImageBuilt'].some(key => report[key] !== false)) {
    throw new Error('Reviewed four-image partition provenance or closed gates differ');
  }
  for (const image of report.images) {
    if (!Number.isSafeInteger(image.bytes) || image.bytes <= 0 || image.bytes % 4096 || !/^[a-f0-9]{64}$/.test(image.sha256 ?? '')) {
      throw new Error('Every supplied partition must have measured bytes and SHA-256');
    }
  }
  return report;
}

export function contentDecision(entries) {
  const regular = entries.filter(item => item.type === 'regular');
  const nonempty = regular.filter(item => item.bytes > 0);
  const categories = { apps: 0, overlays: 0, nativeLibraries: 0, executables: 0, properties: 0, initRc: 0,
    permissions: 0, sysconfig: 0, selinux: 0, other: 0 };
  for (const item of regular) {
    const name = item.path;
    const category = /^(?:app|priv-app)\//.test(name) && name.endsWith('.apk') ? 'apps'
      : /^overlay\//.test(name) && name.endsWith('.apk') ? 'overlays'
        : /^lib(?:64)?\//.test(name) ? 'nativeLibraries' : /^bin\//.test(name) ? 'executables'
          : /(?:^|\/)build\.prop$/.test(name) ? 'properties' : /^etc\/init\/.*\.rc$/.test(name) ? 'initRc'
            : /^etc\/permissions\//.test(name) ? 'permissions' : /^etc\/sysconfig\//.test(name) ? 'sysconfig'
              : /^etc\/selinux\//.test(name) ? 'selinux' : 'other';
    categories[category]++;
  }
  let integrityBlocker = null;
  if (nonempty.length) {
    try { validateProductTree(entries); } catch (error) { integrityBlocker = error.message; }
  }
  const transportAllowed = nonempty.length > 0 && !integrityBlocker;
  return { nodes: entries.length, regularFiles: regular.length, nonemptyRegularFiles: nonempty.length,
    bytes: regular.reduce((sum, item) => sum + item.bytes, 0), categories, transportAllowed,
    decision: transportAllowed ? 'provisional-transport-of-entire-real-android10-subtree'
      : 'no-populated-transport-candidate',
    blockers: [...(!nonempty.length ? ['Donor product_services has no nonempty regular file; an image made from it would be a placeholder'] : []),
      ...(integrityBlocker ? [integrityBlocker] : [])],
    android11FrameworkCopied: false, productServicesEquivalentToAndroid11SystemExt: false,
    requiredSubset: transportAllowed ? 'preserve the entire existing Android 10 subtree to avoid silently omitting an untested consumer'
      : 'no Android 10 file subset was established by this donor subtree; another reviewed source or first-stage layout decision is required' };
}

export function transportTopology(nodes, mounts) {
  const get = name => nodes.find(item => item.path === name);
  if (get('/system')?.type !== 'directory' || get('/system/product_services')?.type !== 'directory'
    || get('/product_services')?.type !== 'symlink' || get('/product_services').target !== '/system/product_services'
    || get('/system_ext')?.type !== 'missing') throw new Error('Exact donor services subtree, original legacy alias and absent system_ext required');
  if (mounts.filter(item => item.mountPoint === '/system_ext' && item.source === 'system_ext').length !== 1
    || mounts.some(item => ['/product_services', '/system/product_services'].includes(item.mountPoint))) throw new Error('Exactly one system_ext mount and no legacy-path double mount required');
  return { mountPoint: '/system_ext', sourcePartition: 'system_ext', realRootDirectoryRequired: true,
    aliases: [{ path: '/system/product_services', target: '/system_ext' },
      { path: '/product_services', target: '/system/product_services', keptUnchanged: true }],
    copiedSubtreeRemovedAfterVerifiedCopy: true, mountCountForSubtree: 1, duplicateMountedCopies: false,
    originalCanonicalPrefix: '/system/product_services', candidateCanonicalPrefix: '/system_ext' };
}

export function compareLookupProbes(before, after) {
  const mapped = new Map(after.map(item => [item.path, item]));
  const failures = [];
  let checked = 0;
  for (const item of before) {
    const candidate = mapped.get(item.path);
    checked++;
    const fields = ['exists', 'kind', 'sha256', 'bytes'];
    if (!candidate || fields.some(key => !same(item[key] ?? null, candidate[key] ?? null))) {
      failures.push({ path: item.path, before: item, after: candidate ?? null });
    }
  }
  return { checked, mismatchCount: failures.length, mismatches: failures.slice(0, 24), truncated: failures.length > 24,
    actualHostVfsLookupPreserved: failures.length === 0, androidConsumerExecuted: false, android10CompatibilityValidated: false };
}

export function linkerPathImpact(text, beforeProbes, afterProbes, relocatedElfs, vndkVersion = '29') {
  const config = parseLdConfig(text);
  const before = new Map(beforeProbes.map(item => [item.path, item]));
  const after = new Map(afterProbes.map(item => [item.path, item]));
  const canonical = (map, name) => map.get(name)?.exists ? map.get(name).canonical : null;
  const effects = [];
  for (const item of relocatedElfs) {
    const filename = `/product_services/${item.path}`;
    const original = canonical(before, filename);
    const candidate = canonical(after, filename);
    const originalSection = original ? selectLdSection(config, original, directory => canonical(before, directory)) : null;
    const candidateSection = candidate ? selectLdSection(config, candidate, directory => canonical(after, directory)) : null;
    let beforeAllowed = null, afterAllowed = null;
    if (originalSection && candidateSection) {
      const abiDirectory = item.abi === 'ELF64-machine183' ? 'lib64' : 'lib';
      const a = compileLdSection(config, originalSection, abiDirectory, vndkVersion).namespaces.default;
      const b = compileLdSection(config, candidateSection, abiDirectory, vndkVersion).namespaces.default;
      const resolveNamespace = (ns, map) => ({ ...ns,
        // Q linker_config.cpp:566-577 resolves search paths but deliberately
        // leaves permitted paths literal, even when they point through aliases.
        search: ns.search.map(name => canonical(map, name)).filter(Boolean), permitted: ns.permitted });
      beforeAllowed = namespaceAccessible(resolveNamespace(a, before), original);
      afterAllowed = namespaceAccessible(resolveNamespace(b, after), candidate);
    }
    effects.push({ path: filename, abi: item.abi, original, candidate, originalSection, candidateSection,
      sameSection: Boolean(originalSection && originalSection === candidateSection), beforeAllowed, afterAllowed });
  }
  return { configSha256: digest(Buffer.from(text)), vndkVersionAssumption: vndkVersion, configurationSelectionValidated: false,
    searchPathsCanonicalized: true, permittedPathsCanonicalized: false, elfPathsChecked: effects.length,
    routingChanges: effects.filter(item => !item.sameSection || item.beforeAllowed !== item.afterAllowed).slice(0, 24),
    routingChangeCount: effects.filter(item => !item.sameSection || item.beforeAllowed !== item.afterAllowed).length,
    examples: effects.slice(0, 8), scope: 'directory-section and default-namespace path accessibility only; not dependency/symbol closure or execution',
    fullNamespaceValidated: false, linkerExecuted: false };
}

function run(command, args, options = {}) {
  return execFileSync(command, args, { encoding: 'utf8', timeout: 300000, maxBuffer: 32 * MiB,
    stdio: ['ignore', 'pipe', 'pipe'], ...options });
}
function directory(filename) {
  if (!fs.lstatSync(filename).isDirectory()) throw new Error('Real directory required');
  return filename;
}
function regular(filename) {
  const stat = fs.lstatSync(filename);
  if (!stat.isFile() || stat.nlink !== 1) throw new Error('Independent regular input required');
  return filename;
}
function confined(root, relative) {
  if (!relative || path.posix.isAbsolute(relative) || relative.split('/').some(value => ['', '.', '..'].includes(value))) throw new Error('Invalid relative input path');
  let filename = directory(root);
  for (const part of relative.split('/')) {
    filename = path.join(filename, part);
    if (fs.lstatSync(filename).isSymbolicLink()) throw new Error('Symlink in input path');
  }
  return filename;
}
function xattrs(filename) {
  const text = run('getfattr', ['--no-dereference', '--absolute-names', '--dump', '--match=-', '--encoding=hex', '--', filename]);
  const result = {};
  for (const line of text.split('\n').sort()) {
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)=0x((?:[a-f0-9]{2})*)$/);
    if (!match) throw new Error('Unsupported xattr encoding');
    result[match[1]] = match[2];
  }
  return result;
}
async function node(filename, relative = '') {
  const stat = fs.lstatSync(filename);
  const type = stat.isDirectory() ? 'directory' : stat.isSymbolicLink() ? 'symlink' : stat.isFile() ? 'regular' : 'special';
  if (type === 'special') throw new Error('Special nodes cannot be copied as middleware content');
  const result = { path: relative, type, inode: stat.ino, mode: stat.mode & 0o7777, uid: stat.uid, gid: stat.gid,
    links: stat.nlink, xattrs: xattrs(filename) };
  if (type === 'symlink') result.target = fs.readlinkSync(filename);
  if (type === 'regular') {
    result.bytes = stat.size;
    result.sha256 = await fileHash(filename);
    const descriptor = fs.openSync(filename, 'r');
    const header = Buffer.alloc(20);
    let count;
    try { count = fs.readSync(descriptor, header, 0, header.length, 0); } finally { fs.closeSync(descriptor); }
    if (count === 20 && header.subarray(0, 4).toString('hex') === '7f454c46' && header[5] === 1) {
      result.abi = `ELF${header[4] === 2 ? 64 : 32}-machine${header.readUInt16LE(18)}`;
    }
  }
  return result;
}
async function inventory(root) {
  const result = [];
  async function visit(filename, relative) {
    const item = await node(filename, relative);
    result.push(item);
    if (item.type === 'directory') for (const name of fs.readdirSync(filename).sort()) await visit(path.join(filename, name), relative ? `${relative}/${name}` : name);
  }
  await visit(directory(root), '');
  return result;
}
function rawTimes(image, entries, work, name) {
  const inodes = [...new Set(entries.map(item => item.inode))];
  if (inodes.some(value => !Number.isInteger(value) || value < 2 || value > 0xffffffff)) throw new Error('Invalid ext4 inode');
  const commandFile = path.join(work, `${name}-stat`);
  fs.writeFileSync(commandFile, inodes.map(value => `stat <${value}>`).join('\n') + '\n', { flag: 'wx' });
  const values = parseTimeBatch(run('debugfs', ['-f', commandFile, image], { maxBuffer: 128 * MiB }), inodes);
  return entries.map(item => ({ ...item, rawTimes: values.get(item.inode) }));
}
function restoreInodes(image, entries, corrections, work, name) {
  const commands = [...corrections.map(item => item.command), ...timestampWrites(entries)];
  const commandFile = path.join(work, `${name}-restore`);
  fs.writeFileSync(commandFile, commands.join('\n') + '\n', { flag: 'wx' });
  run('debugfs', ['-w', '-f', commandFile, image]);
}
function setMetadata(filename, template) {
  fs.lchownSync(filename, template.uid, template.gid);
  if (template.type !== 'symlink') fs.chmodSync(filename, template.mode);
  for (const key of Object.keys(xattrs(filename))) if (!Object.hasOwn(template.xattrs, key)) run('setfattr', ['--no-dereference', '-x', key, '--', filename]);
  for (const [key, value] of Object.entries(template.xattrs)) run('setfattr', ['--no-dereference', '-n', key, '-v', `0x${value}`, '--', filename]);
}
function saveEvidence(root, name, value) {
  fs.writeFileSync(path.join(root, `${name}.json.gz`), gzipSync(Buffer.from(JSON.stringify(value))));
  return { nodes: Array.isArray(value) ? value.length : undefined, sha256: digest(Buffer.from(JSON.stringify(value))) };
}
function fsck(image, reports, name) {
  const result = spawnSync('e2fsck', ['-f', '-n', image], { encoding: 'utf8', timeout: 300000, maxBuffer: 8 * MiB });
  fs.writeFileSync(path.join(reports, `${name}-e2fsck.txt`), `${result.stdout ?? ''}${result.stderr ?? ''}`);
  if (result.error || result.status !== 0) throw result.error ?? new Error(`e2fsck failed: ${name}`);
}
function removeCopiedSubtree(filename) {
  if (fs.lstatSync(filename).isDirectory()) {
    for (const name of fs.readdirSync(filename)) removeCopiedSubtree(path.join(filename, name));
    fs.rmdirSync(filename);
  } else fs.unlinkSync(filename);
}

// Host Python is initialized before chroot. It opens no device, executes no ROM
// code and mounts nothing. The actual host VFS resolves the candidate aliases.
const probePython = `import os,sys,json,hashlib,stat
root=sys.argv[1]
with open(sys.argv[2],"r") as f: paths=json.load(f)
os.chroot(root)
os.chdir("/")
results=[]
for p in paths:
  out={"path":p,"exists":False}
  try:
    s=os.stat(p)
    out.update(exists=True,canonical=os.path.realpath(p),kind="directory" if stat.S_ISDIR(s.st_mode) else "regular" if stat.S_ISREG(s.st_mode) else "other")
    if stat.S_ISREG(s.st_mode):
      h=hashlib.sha256()
      with open(p,"rb") as f:
        while True:
          b=f.read(1048576)
          if not b: break
          h.update(b)
      out.update(bytes=s.st_size,sha256=h.hexdigest())
  except OSError as e: out["errno"]=e.errno
  results.append(out)
print(json.dumps(results,separators=(",",":")))
`;
function probe(root, paths, work, name) {
  const list = [...new Set(paths)].sort();
  if (list.some(value => !value.startsWith('/') || value.includes('\0'))) throw new Error('Invalid Android probe path');
  const input = path.join(work, `${name}-paths.json`);
  fs.writeFileSync(input, JSON.stringify(list), { flag: 'wx' });
  return JSON.parse(run('python3', ['-c', probePython, root, input], { maxBuffer: 128 * MiB, timeout: 600000 }));
}

async function sourceReferences(evidence) {
  const result = [];
  for (const item of SYSTEM_EXT_REFERENCES) {
    const encoded = run('curl', ['--fail', '--location', '--retry', '3', '--max-time', '120', '--silent', '--show-error',
      `https://android.googlesource.com/${item.repository}/+/${item.revision}/${item.member}?format=TEXT`]);
    const bytes = Buffer.from(encoded, 'base64');
    if (digest(bytes) !== item.sha256) throw new Error(`Pinned consumer source differs: ${item.id}`);
    fs.writeFileSync(path.join(evidence, `${item.id}-source.gz`), gzipSync(bytes));
    const lines = bytes.toString().split('\n');
    const selected = new Set();
    for (const [index, line] of lines.entries()) if (/product_services|ProductServices|PRODUCT_SERVICES|realpath\(|getCanonical|load_properties_from_file\(|seopts_.*(?:product|plat)|\/product\/etc\/selinux/.test(line)) {
      for (let cursor = Math.max(0, index - 1); cursor <= Math.min(lines.length - 1, index + 2); cursor++) selected.add(cursor);
    }
    result.push({ ...item, bytes: bytes.length, evidence: [...selected].slice(0, 100).map(index => ({ line: index + 1, text: lines[index].slice(0, 400) })),
      evidenceTruncated: selected.size > 100, donorImplementationEquivalenceProven: false });
  }
  return result;
}

async function actualConfiguration(root, servicesEntries, evidence) {
  const configs = [];
  const textFiles = [];
  async function visit(directoryName, logical) {
    if (!fs.existsSync(directoryName) || !fs.lstatSync(directoryName).isDirectory()) return;
    for (const name of fs.readdirSync(directoryName).sort()) {
      const filename = path.join(directoryName, name);
      const stat = fs.lstatSync(filename);
      if (stat.isDirectory()) await visit(filename, `${logical}/${name}`);
      else if (stat.isFile() && stat.size <= 4 * MiB && /(?:\.rc|build\.prop|ld\.config[^/]*\.txt|file_contexts|service_contexts|seapp_contexts)$/.test(name)) {
        textFiles.push({ physical: filename, path: `${logical}/${name}` });
      }
    }
  }
  for (const name of fs.readdirSync(root)) {
    const filename = path.join(root, name);
    if (fs.lstatSync(filename).isFile() && name.endsWith('.rc')) textFiles.push({ physical: filename, path: `/${name}` });
  }
  await visit(path.join(root, 'system/etc'), '/system/etc');
  for (const entry of servicesEntries.filter(item => item.type === 'regular' && item.bytes <= 4 * MiB && /(?:\.rc|\.xml|build\.prop|_contexts)$/.test(item.path))) {
    textFiles.push({ physical: path.join(root, 'system/product_services', entry.path), path: `/system/product_services/${entry.path}` });
  }
  const contents = new Map();
  for (const item of textFiles) {
    const bytes = fs.readFileSync(item.physical);
    const text = bytes.toString();
    contents.set(item.path, text);
    const references = text.split('\n').flatMap((line, index) => /product_services|system_ext|PRODUCT_SERVICES_ROOT/.test(line)
      ? [{ line: index + 1, text: line.slice(0, 400) }] : []);
    configs.push({ path: item.path, bytes: bytes.length, sha256: digest(bytes), referenceCount: references.length, references: references.slice(0, 24) });
  }
  saveEvidence(evidence, 'actual-configuration-index', configs);
  const environments = configs.filter(item => item.path === '/init.environ.rc').flatMap(item => item.references);
  return { contents, summary: { filesInspected: configs.length, filesWithReferences: configs.filter(item => item.referenceCount).length,
    referenceExamples: configs.filter(item => item.referenceCount).slice(0, 16), environmentReferences: environments,
    absentRcReferencesDoNotProveAbsentConsumer: true } };
}

async function actualConsumerBinaries(root) {
  const markers = ['/product_services', '/system/product_services', '/system_ext', 'PRODUCT_SERVICES_ROOT',
    'getProductServicesDirectory', 'getCanonicalFile', 'getCanonicalPath', '/system/etc/selinux/plat_file_contexts'];
  const result = [];
  for (const member of ['system/bin/init', 'system/bin/linker', 'system/bin/linker64', 'system/lib/libselinux.so',
    'system/lib64/libselinux.so', 'system/framework/framework.jar', 'system/framework/services.jar']) {
    const filename = path.join(root, member);
    let stat;
    try { stat = fs.lstatSync(filename); } catch (error) { if (error.code === 'ENOENT') { result.push({ path: `/${member}`, present: false }); continue; } throw error; }
    if (!stat.isFile()) { result.push({ path: `/${member}`, present: true, inspected: false, kind: stat.isSymbolicLink() ? 'symlink' : 'other' }); continue; }
    if (stat.size > 64 * MiB) throw new Error('Oversized consumer binary; explicit review required');
    const bytes = fs.readFileSync(filename);
    const units = [];
    if (member.endsWith('.jar')) {
      const names = run('unzip', ['-Z1', filename]).trim().split('\n').filter(name => /^classes\d*\.dex$/.test(name));
      for (const name of names) {
        const dex = run('unzip', ['-p', filename, name], { encoding: 'buffer', maxBuffer: 128 * MiB });
        units.push({ name, bytes: dex.length, sha256: digest(dex), markers: markers.filter(marker => dex.includes(Buffer.from(marker))) });
      }
    } else units.push({ name: 'raw-binary', markers: markers.filter(marker => bytes.includes(Buffer.from(marker))) });
    result.push({ path: `/${member}`, present: true, inspected: true, bytes: bytes.length, sha256: digest(bytes), units,
      stringsDoNotProveReachedConsumerControlFlow: true });
  }
  return result;
}

async function main() {
  requirePartitionRunner(process.env, process.platform, process.getuid?.());
  if (process.env.GITHUB_WORKSPACE !== project || !process.env.RUNNER_TEMP) throw new Error('Hosted workspace and RUNNER_TEMP required');
  const mode = process.env.SYSTEM_EXT_MODE ?? 'review-selected-partition';
  if (!['review-selected-partition', 'inspect-donor', 'prepare-from-partitions'].includes(mode)) throw new Error('Unknown system_ext preparation mode');
  const reports = path.join(project, 'system-ext-candidate-reports');
  const evidence = path.join(project, 'system-ext-candidate-evidence');
  const output = path.join(project, 'system-ext-candidate-output');
  for (const root of [reports, evidence, output]) fs.mkdirSync(root);
  const input = directory(path.join(project, 'system-ext-candidate-input'));
  if (mode === 'review-selected-partition') {
    const root = directory(path.join(input, 'selected-partition'));
    const inputs = Object.fromEntries(Object.keys(SELECTED_PARTITION_REVIEW.files).map(name => [name, fs.readFileSync(regular(confined(root, name)))]));
    const decision = selectedPartitionDecision(inputs);
    let references;
    try { references = await sourceReferences(evidence); }
    finally {
      const rechecked = Object.fromEntries(Object.keys(inputs).map(name => [name, fs.readFileSync(regular(confined(root, name)))]));
      selectedPartitionDecision(rechecked);
      fs.writeFileSync(path.join(reports, 'source-integrity.json'), JSON.stringify({ unchanged: true,
        inputs: SELECTED_PARTITION_REVIEW, imageOpened: false, checkedAfterFailure: !references }, null, 2));
    }
    const result = { schema: 1, target: 'vayu', android: '10', run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA,
      mode, status: 'blocked-selected-donor-product-services-absent', ...decision, references,
      sourceEvidence: SELECTED_PARTITION_REVIEW, sourceReportsUnchanged: true, imagesBuilt: [],
      firstStageMountsValidated: false, namespaceValidated: false, selinuxPolicyAdapted: false, neverallowFailuresResolved: false,
      vintfValidated: false, binderDriverIpcTested: false, avbReady: false, completeRomAssembled: false,
      phonePartitionsWritten: false, romInitExecuted: false, bootImageModified: false, androidFrameworkExecuted: false,
      installerIncluded: false, actualHostVfsProbeExecuted: false, imageOpened: false };
    fs.writeFileSync(path.join(reports, 'system-ext-candidate.json'), JSON.stringify(result, null, 2));
    fs.writeFileSync(path.join(reports, 'summary.md'), '# system_ext source decision: selected donor payload is absent\n\n'
      + `Reviewed exact small reports from run ${SELECTED_PARTITION_REVIEW.run}. /system/product_services is missing; zero nodes/files/bytes. The preserved /product_services alias has a missing target. No image was opened or built by this mode.\n\n`
      + 'Actual product copy evidence proves two mode-only IMS symlink changes from donor 0644 to host 0777 and a clean strict recheck across 874 persisted nodes, including raw timestamps. The evidence covers offline filesystem metadata preservation. Android boot and hardware remain untested.\n\n'
      + result.blockers.map(item => `- ${item}`).join('\n') + '\n\nNo placeholder or Android 11 framework payload was generated. All ROM, package, flash and boot gates remain false.\n');
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, 'candidate_built=false\n');
    return;
  }
  const donorRoot = directory(path.join(input, 'donor'));
  const reportFile = regular(confined(donorRoot, 'system-assembly.json'));
  const reportBytes = fs.readFileSync(reportFile);
  const donorReport = JSON.parse(reportBytes);
  const donorImage = regular(confined(donorRoot, 'system.img'));
  if (digest(reportBytes) !== PARTITION_INPUTS.system.reportSha256 || donorReport.run !== PARTITION_INPUTS.system.run
    || fs.statSync(donorImage).size !== PARTITION_INPUTS.system.bytes || await fileHash(donorImage) !== PARTITION_INPUTS.system.sha256) {
    throw new Error('Pinned Android 10 donor component differs');
  }
  const integrity = new Map([[reportFile, digest(reportBytes)], [donorImage, PARTITION_INPUTS.system.sha256]]);
  const work = fs.mkdtempSync(path.join(directory(process.env.RUNNER_TEMP), 'vayu-system-ext-'));
  const mounted = new Set();
  const mount = (image, target, writable = false) => {
    if (!fs.existsSync(target)) fs.mkdirSync(target);
    directory(target);
    run('mount', ['-t', 'ext4', '-o', `${writable ? 'rw' : 'ro,noload'},loop,noatime,nodiratime,noexec,nodev,nosuid`, image, target]);
    mounted.add(target);
    return target;
  };
  const unmount = target => { run('umount', [target]); mounted.delete(target); };
  let candidateBuilt = false;
  let complete = false;
  let failure;
  try {
    const references = await sourceReferences(evidence);
    const donor = mount(donorImage, path.join(work, 'donor'));
    directory(path.join(donor, 'system'));
    const servicesRoot = path.join(donor, 'system/product_services');
    const entries = fs.existsSync(servicesRoot) && fs.lstatSync(servicesRoot).isDirectory()
      ? rawTimes(donorImage, await inventory(servicesRoot), work, 'donor-services') : [];
    const inventoryIdentity = saveEvidence(evidence, 'donor-product-services', entries);
    const decision = contentDecision(entries);
    const config = await actualConfiguration(donor, entries, evidence);
    const consumerBinaries = await actualConsumerBinaries(donor);
    const consumerPaths = ['/product_services', '/system/product_services', ...['app', 'priv-app', 'overlay', 'etc/init',
      'etc/permissions', 'etc/sysconfig', 'build.prop'].map(name => `/product_services/${name}`),
      ...entries.flatMap(item => ['/product_services', '/system/product_services'].map(prefix => `${prefix}${item.path ? `/${item.path}` : ''}`))];
    const donorLookups = probe(donor, consumerPaths, work, 'donor-consumers');
    const donorLookupIdentity = saveEvidence(evidence, 'donor-consumer-lookups', donorLookups);
    const blockers = [...decision.blockers,
      'The physical system_ext partition is used only as a provisional container for existing Q content; Android 11 framework semantics are not supplied',
      'Xiaomi PackageManager/init/property/libselinux control flow is not proved equivalent to the pinned AOSP references',
      'Actual device-tree/ramdisk fstab selection and Xiaomi first-stage binary behavior remain unproved',
      'Canonical path changes require full linker namespace and SELinux label/policy validation on the newest candidate layout',
      'AVB, VINTF/HAL, Binder IPC, permissive/data/recovery and device boot remain separate closed gates'];
    const defaults = { schema: 1, target: 'vayu', android: '10', mode, run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA,
      source: { system: PARTITION_INPUTS.system, references: SYSTEM_EXT_REFERENCES }, references,
      content: { ...decision, inventory: inventoryIdentity }, configuration: config.summary, consumerBinaries,
      qConsumerLookup: { queriedPaths: donorLookups.length, presentPaths: donorLookups.filter(item => item.exists).length,
        evidence: donorLookupIdentity, examples: donorLookups.slice(0, 16), actualHostVfs: true, androidConsumerExecuted: false },
      donorStoredLabelSummary: { distinct: [...new Set(entries.map(item => item.xattrs?.['security.selinux']).filter(Boolean))]
        .slice(0, 24).map(value => Buffer.from(value, 'hex').toString().replaceAll('\0', '')),
        canonicalRegexAcceptanceProven: false },
      systemExtCandidateBuilt: false, compatible: false, productServicesEquivalentToAndroid11SystemExt: false,
      firstStageMountsValidated: false, namespaceValidated: false, selinuxPolicyAdapted: false, neverallowFailuresResolved: false,
      vintfValidated: false, binderDriverIpcTested: false, avbReady: false, completeRomAssembled: false,
      readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false,
      romInitExecuted: false, bootImageModified: false, androidFrameworkExecuted: false, installerIncluded: false, blockers };
    let result = { ...defaults, status: 'donor-content-investigation-only' };
    if (mode === 'prepare-from-partitions' && decision.transportAllowed) {
      const partitionRoot = directory(path.join(input, 'partitions'));
      const parentReportFile = regular(confined(partitionRoot, 'partition-assembly.json'));
      const manifestFile = regular(confined(partitionRoot, 'partition-manifest.json'));
      const parentReportBytes = fs.readFileSync(parentReportFile);
      const partition = validatePartitionInput(parentReportBytes, fs.readFileSync(manifestFile), {
        run: process.env.PARTITION_RUN_ID, sha256: process.env.PARTITION_REPORT_SHA256 });
      if (partition.odm?.donorUnderlyingContent?.nodes > 1) blockers.push('Parent partition report found nonempty donor /odm content hidden by stock hardware ODM; reconciliation remains required');
      for (const filename of [parentReportFile, manifestFile]) integrity.set(filename, digest(fs.readFileSync(filename)));
      const sources = {};
      for (const item of partition.images) {
        const filename = regular(confined(partitionRoot, `${item.name}.img`));
        if (fs.statSync(filename).size !== item.bytes || await fileHash(filename) !== item.sha256) throw new Error(`Parent partition image differs: ${item.name}`);
        integrity.set(filename, item.sha256);
        sources[item.name] = filename;
      }
      const disk = fs.statfsSync(output);
      const imageBytes = Math.ceil((decision.bytes + entries.length * 8192 + 64 * MiB) / MiB) * MiB;
      if (disk.bavail * disk.bsize < PARTITION_INPUTS.system.bytes + imageBytes + 256 * MiB) throw new Error('Insufficient hosted disk for independent system/system_ext copies');
      const systemImage = path.join(output, 'system.img');
      fs.copyFileSync(sources.system, systemImage, fs.constants.COPYFILE_EXCL);
      if (await fileHash(systemImage) !== partition.images.find(item => item.name === 'system').sha256
        || fs.statSync(systemImage).ino === fs.statSync(sources.system).ino) throw new Error('Independent system copy differs');
      fsck(systemImage, reports, 'system-before');
      const system = mount(systemImage, path.join(work, 'system'), true);
      const originalNodes = ['/system', '/system/product_services', '/product_services', '/system_ext'].map(member => {
        const filename = path.join(system, member.slice(1));
        try {
          const stat = fs.lstatSync(filename);
          return { path: member, type: stat.isDirectory() ? 'directory' : stat.isSymbolicLink() ? 'symlink' : 'other',
            ...(stat.isSymbolicLink() ? { target: fs.readlinkSync(filename) } : {}) };
        } catch (error) { if (error.code === 'ENOENT') return { path: member, type: 'missing' }; throw error; }
      });
      const topology = transportTopology(originalNodes, partition.firstStage.logical);
      const assertProtected = async root => {
        const identities = [...donorReport.protectedFrameworkFiles.map(item => ({ path: `system/${item.name}`, sha256: item.sha256 })),
          ...donorReport.changes.map(item => ({ path: item.path.slice(1), sha256: item.sha256 })),
          { path: 'system/etc/ld.config.30.txt', sha256: donorReport.linkerConfig.sha256 }];
        for (const item of identities) {
          const filename = regular(confined(root, item.path));
          if (await fileHash(filename) !== item.sha256) throw new Error(`Protected framework/runtime changed: ${item.path}`);
        }
        return identities.length;
      };
      await assertProtected(system);
      const embedded = path.join(system, 'system/product_services');
      const oldTree = rawTimes(systemImage, await inventory(directory(embedded)), work, 'parent-services');
      compareTrees(entries, oldTree);
      const parents = rawTimes(systemImage, [await node(system), await node(path.join(system, 'system'), 'system'),
        await node(path.join(system, 'product_services'), 'product_services')], work, 'parent-times');
      const aliasTemplate = parents[2];
      const extImage = path.join(output, 'system_ext.img');
      const descriptor = fs.openSync(extImage, 'wx');
      try { fs.ftruncateSync(descriptor, imageBytes); } finally { fs.closeSync(descriptor); }
      const features = 'ext_attr,resize_inode,dir_index,filetype,extent,sparse_super,large_file,huge_file,uninit_bg,dir_nlink,extra_isize';
      const donorHeader = run('dumpe2fs', ['-h', donorImage]);
      const donorFeatures = donorHeader.match(/^Filesystem features:\s+(.+)$/m)?.[1].split(/\s+/) ?? [];
      if (!features.split(',').every(value => donorFeatures.includes(value))) throw new Error('New filesystem feature is absent in donor');
      run('mke2fs', ['-t', 'ext4', '-F', '-b', '4096', '-I', '256', '-m', '0', '-L', 'system_ext', '-N',
        String(Math.max(4096, Math.ceil((entries.length + 1024) / 4096) * 4096)), '-O', `none,${features}`, '-E', 'lazy_itable_init=0', extImage]);
      const ext = mount(extImage, path.join(work, 'ext-copy'), true);
      fs.rmdirSync(path.join(ext, 'lost+found'));
      run('cp', ['--archive', '--preserve=all', '--no-dereference', '--', `${servicesRoot}/.`, ext], { timeout: 600000 });
      const copied = await inventory(ext);
      saveEvidence(evidence, 'system-ext-copied-immediate', copied);
      fs.writeFileSync(path.join(reports, 'system-ext-copy-differences.json'), JSON.stringify(treeDifferences(entries, copied, false), null, 2));
      const modeCorrections = symlinkModeCorrections(entries, copied);
      unmount(ext);
      restoreInodes(extImage, copied.map(item => ({ ...item, rawTimes: entries.find(before => before.path === item.path).rawTimes })), modeCorrections, work, 'ext');
      fsck(extImage, reports, 'ext-copied');
      const extRead = mount(extImage, path.join(work, 'ext-read'));
      const persisted = rawTimes(extImage, await inventory(extRead), work, 'ext-persisted');
      saveEvidence(evidence, 'system-ext-persisted', persisted);
      compareTrees(entries, persisted);
      unmount(extRead);
      removeCopiedSubtree(embedded);
      fs.symlinkSync('/system_ext', embedded);
      setMetadata(embedded, aliasTemplate);
      fs.mkdirSync(path.join(system, 'system_ext'));
      setMetadata(path.join(system, 'system_ext'), entries[0]);
      const alias = await node(embedded, 'system/product_services');
      const mountpoint = await node(path.join(system, 'system_ext'), 'system_ext');
      const expectedAlias = { ...aliasTemplate, path: alias.path, target: '/system_ext' };
      const aliasCorrections = symlinkModeCorrections([expectedAlias], [alias]);
      if (fs.readdirSync(path.join(system, 'system_ext')).length) throw new Error('Underlying system_ext mountpoint must not hide copied donor contents');
      unmount(system);
      restoreInodes(systemImage, [...parents, { ...alias, rawTimes: aliasTemplate.rawTimes }, { ...mountpoint, rawTimes: entries[0].rawTimes }], aliasCorrections, work, 'system');
      fsck(systemImage, reports, 'system-after');
      const projected = mount(systemImage, path.join(work, 'candidate-root'));
      const expectedMountpoint = { ...entries[0], path: 'system_ext' };
      const finalParents = rawTimes(systemImage, [await node(projected), await node(path.join(projected, 'system'), 'system'),
        await node(path.join(projected, 'system_ext'), 'system_ext')], work, 'final-parents');
      for (const [index, expected] of [parents[0], parents[1], expectedMountpoint].entries()) {
        if (['type', 'mode', 'uid', 'gid', 'xattrs', 'rawTimes'].some(key => !same(expected[key], finalParents[index][key]))) {
          throw new Error('Persisted system parents or real system_ext mountpoint metadata changed');
        }
      }
      if (fs.readdirSync(path.join(projected, 'system_ext')).length) throw new Error('Persisted mountpoint contains a hidden second middleware copy');
      const protectedFilesVerified = await assertProtected(projected);
      const mountedExt = mount(extImage, path.join(projected, 'system_ext'));
      // A single mount carries the subtree. Both legacy paths are only symlinks.
      for (const name of ['product', 'vendor', 'odm']) mount(sources[name], path.join(projected, name));
      const ldConfigs = [...config.contents].filter(([name]) => /\/ld\.config[^/]*\.txt$/.test(name));
      const queryPaths = new Set(['/product_services', '/system/product_services', '/system_ext',
        ...['app', 'priv-app', 'overlay', 'etc/init', 'etc/permissions', 'etc/sysconfig', 'build.prop'].map(name => `/product_services/${name}`)]);
      for (const item of entries) for (const prefix of ['/product_services', '/system/product_services']) queryPaths.add(`${prefix}${item.path ? `/${item.path}` : ''}`);
      for (const [filename, text] of ldConfigs) {
        const version = filename.match(/\.config\.(\d+)\.txt$/)?.[1] ?? '29';
        const parsed = parseLdConfig(text);
        for (const item of parsed.directories) queryPaths.add(item.path);
        for (const section of Object.keys(parsed.sections)) for (const lib of ['lib', 'lib64']) {
          const model = compileLdSection(parsed, section, lib, version);
          for (const ns of Object.values(model.namespaces)) for (const value of [...ns.search, ...ns.permitted]) queryPaths.add(value);
        }
      }
      const beforeProbe = probe(donor, [...queryPaths].filter(name => name !== '/system_ext'), work, 'before');
      const afterProbe = probe(projected, [...queryPaths], work, 'after');
      saveEvidence(evidence, 'lookup-before', beforeProbe);
      saveEvidence(evidence, 'lookup-after', afterProbe);
      const legacyBefore = beforeProbe.filter(item => /^\/(?:system\/)?product_services(?:\/|$)/.test(item.path));
      const lookup = compareLookupProbes(legacyBefore, afterProbe);
      if (!lookup.actualHostVfsLookupPreserved) blockers.push('Some legacy host VFS lookups differ; consult bounded lookup mismatches and full probe evidence');
      const linkerImpact = ldConfigs.map(([filename, text]) => ({ path: filename,
        ...linkerPathImpact(text, beforeProbe, afterProbe, entries.filter(item => item.abi), filename.match(/\.config\.(\d+)\.txt$/)?.[1] ?? '29') }));
      if (linkerImpact.some(item => item.routingChangeCount)) blockers.push('Observed canonical relocation changes linker section/path accessibility for some donor ELF paths');
      const finalAliases = rawTimes(systemImage, [await node(path.join(projected, 'system/product_services'), 'system/product_services'),
        await node(path.join(projected, 'product_services'), 'product_services')], work, 'final-aliases');
      compareTrees([expectedAlias, aliasTemplate], finalAliases);
      const finalExtTree = rawTimes(extImage, await inventory(mountedExt), work, 'final-ext');
      compareTrees(entries, finalExtTree);
      saveEvidence(evidence, 'final-aliases', finalAliases);
      for (const target of [...mounted].reverse()) if (target !== donor) unmount(target);
      fsck(systemImage, reports, 'system-final');
      fsck(extImage, reports, 'ext-final');
      const images = [{ name: 'system', bytes: fs.statSync(systemImage).size, sha256: await fileHash(systemImage) },
        { name: 'system_ext', bytes: imageBytes, sha256: await fileHash(extImage) }]
        .map(item => ({ ...item, partitionSizeBytes: null, avbReserveBytes: null, partitionSizeFinalized: false, avbReady: false }));
      const allocation = partitionAllocation(JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json'))).partitionLayout,
        [...partition.images.filter(item => item.name !== 'system'), ...images]);
      if (!allocation.knownImagesFit) blockers.push('Measured five candidates exceed the reserved super group capacity');
      result = { ...defaults, status: 'provisional-android10-middleware-container-built', systemExtCandidateBuilt: true,
        parentPartition: { run: partition.run, reportSha256: digest(parentReportBytes), blockersRetainedForReview: partition.blockers }, topology, lookup,
        linkerPathImpact: linkerImpact, metadataPreserved: true, rawInodeTimestampsPreserved: true,
        protectedFrameworkAndRuntimeFilesVerified: protectedFilesVerified,
        hostVfsProofOnly: true, aliasesVerified: true, noDoubleMount: true, images, allocation,
        selinuxCanonicalPathReview: { canonicalPrefixChanged: true, before: '/system/product_services', after: '/system_ext',
          allStoredLabelsPreserved: true, restoreconPolicyLookupValidated: false,
          finding: 'Q restorecon resolves containing-directory realpath; aliases do not preserve canonical pathname regex matches. Q libselinux does not automatically discover system_ext context files.' },
        blockers };
      candidateBuilt = true;
    } else if (mode === 'prepare-from-partitions') result.status = 'blocked-no-populated-donor-services-source';
    fs.writeFileSync(path.join(reports, 'system-ext-candidate.json'), JSON.stringify(result, null, 2));
    if (candidateBuilt) fs.writeFileSync(path.join(output, 'system-ext-manifest.json'), JSON.stringify(result, null, 2));
    fs.writeFileSync(path.join(reports, 'summary.md'), '# Android 10 middleware/system_ext investigation\n\n'
      + `Status: ${result.status}. Donor product_services: ${decision.regularFiles} regular files, ${decision.nonemptyRegularFiles} nonempty, ${decision.bytes} bytes. Candidate built: ${candidateBuilt}.\n\n`
      + 'The physical partition name does not establish Android 11 framework semantics. Q legacy paths are retained by aliases only in the provisional candidate; host VFS lookup is distinct from execution of Android consumers.\n\n'
      + blockers.map(item => `- ${item}`).join('\n') + '\n\nAll compatibility, package, flash and device-boot gates remain false. No ROM init or phone partition operation was executed.\n');
    complete = true;
  } catch (error) { failure = error; }
  finally {
    const errors = [];
    for (const target of [...mounted].reverse()) {
      try { unmount(target); } catch (error) { errors.push(error.message); }
    }
    const results = [];
    for (const [filename, expectedSha256] of integrity) {
      let actual;
      try { actual = await fileHash(regular(filename)); } catch (error) { errors.push(error.message); }
      results.push({ path: path.relative(project, filename), expectedSha256, sha256: actual ?? null, unchanged: actual === expectedSha256 });
    }
    const unchanged = results.every(item => item.unchanged);
    fs.writeFileSync(path.join(reports, 'source-integrity.json'), JSON.stringify({ unchanged, checkedAfterFailure: !complete, files: results, cleanupErrors: errors }, null, 2));
    if (!unchanged || errors.length) { complete = false; candidateBuilt = false; failure = new Error('Source integrity or unmount cleanup failed'); }
    if (!complete) {
      fs.rmSync(path.join(reports, 'system-ext-candidate.json'), { force: true });
      fs.writeFileSync(path.join(reports, 'summary.md'), '# system_ext investigation failed\n\nSee error.txt, source-integrity.json and the preserved evidence. No output may be accepted from this job.\n');
      if (!mounted.size) for (const name of ['system.img', 'system_ext.img', 'system-ext-manifest.json']) fs.rmSync(path.join(output, name), { force: true });
    }
    if (!mounted.size) fs.rmSync(work, { recursive: true, force: true });
  }
  if (failure) throw failure;
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `candidate_built=${candidateBuilt}\n`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const reports = path.join(project, 'system-ext-candidate-reports');
    if (process.platform === 'linux' && process.env.GITHUB_ACTIONS === 'true' && fs.existsSync(reports)) fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.stack ?? error.message);
    process.exitCode = 1;
  });
}
