import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { fileHash } from './cache.mjs';
import { PARTITION_INPUTS, MOUNT_REFERENCES, requirePartitionRunner, validateLogicalFstab,
  parseTimeBatch, timestampWrites, compareTrees, partitionAllocation } from './assemble-partitions.mjs';
import { parseLdConfig, compileLdSection, namespaceAccessible } from './rom-namespace-audit.mjs';
import { parseReadelf } from './native-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MiB = 1024 * 1024;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const privateName = 'vayu-vendor-runtime';
const libDirectories = ['lib', 'lib64'];
const abiFor = directory => directory === 'lib' ? 'ELF32-machine40' : 'ELF64-machine183';
const providerPattern = /^\/system\/(lib|lib64)\/vayu-vendor-runtime\/([A-Za-z0-9+_.@-]+\.so)$/;
const features = ['ext_attr', 'resize_inode', 'dir_index', 'filetype', 'extent', 'sparse_super',
  'large_file', 'huge_file', 'uninit_bg', 'dir_nlink', 'extra_isize'];
const closed = Object.freeze({ readyToPackage: false, readyToFlash: false, deviceBootTested: false,
  namespaceValidated: false, linkerExecuted: false, selinuxPolicyAdapted: false, neverallowFailuresResolved: false,
  firstStageMountsValidated: false, finalPartitionAllocationValidated: false, avbReady: false,
  vintfValidated: false, binderDriverIpcTested: false, completeRomAssembled: false,
  permissiveBootValidated: false, unencryptedDataBootValidated: false, safeBootPathValidated: false,
  phonePartitionsWritten: false, currentPhoneSelinuxChanged: false, romInitExecuted: false,
  androidFrameworkExecuted: false, installerIncluded: false });

export const RELOCATION_PINS = Object.freeze({
  partitionRun: '48017428758',
  partitionReportSha256: '45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84',
  systemRun: '48008314146',
  systemReportSha256: '5d42aa6c8ae4b86fbd8910a9d3d1126bcaa4bd4a89433a23beabbbca8bb40171',
  runtimeBundleRun: '47976240956',
  runtimeBundleSha256: '14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb',
  runtimeBundleBytes: 4369484,
  linkerConfigSha256: 'f9d691be00b3b949e608fdc989af16f603a6ffe383d5da819d2219ee6334dda2',
  images: {
    system: { bytes: 4429185024, sha256: '7a0a6e23cdd4d8dab9c09daa4320e8eae71fa824f55f329e4d7fb4865c538377' },
    vendor: { bytes: 1610612736, sha256: '848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7' },
    product: { bytes: 1215299584, sha256: '163c5e8bbe4da92048fa838fc615efefc7e6f14676d623c3dff4981ea123aa9e' },
    odm: { bytes: 1179648, sha256: '53ecb435c6d5894312577ff4ebfa073c94ada4230cefe189ed85a999a70a7924' },
  },
});

const bionicRevision = '290c0cb5044b643e5d6cbcb1a5b275541ca3a89e';
export const RELOCATION_REFERENCES = Object.freeze([
  { repository: 'https://android.googlesource.com/platform/bionic', revision: bionicRevision,
    member: 'linker/linker_config.cpp', sha256: '5ddb1b321b8a21e90f818922ac0dcfd7a8738f53ff937ba87faa9fab76787941' },
  { repository: 'https://android.googlesource.com/platform/bionic', revision: bionicRevision,
    member: 'linker/linker_namespaces.cpp', sha256: 'aadbea27330a88cf8e6c8d4c921d781aca63a9e2f704424675ddcc28eb74bd28' },
  { repository: 'https://android.googlesource.com/platform/system/core', revision: '5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7',
    member: 'init/property_service.cpp', sha256: '76faf8a43782208858638eca7cfaa82f53af452ea5206484c0ae4300c6e0672d' },
  ...MOUNT_REFERENCES,
]);

export const RELOCATION_BLOCKERS = Object.freeze([
  'This is a provisional relocation option; no decision to use it or evidence of ROM boot is implied',
  'Stock Q property_load_boot_defaults does not load system_ext properties; no property loader or version declaration is patched',
  'Actual Xiaomi first-stage binary behavior and device-tree versus ramdisk fstab selection remain unproved',
  'Stored SELinux labels do not prove system_ext file-context regex matches, restorecon behavior or namespace access',
  'The historical SELinux candidate still fails 16 neverallow checks across eight allows; permissive runtime does not resolve them',
  'The [vendor] linker model is static and conditional on ld.config.30.txt with VNDK_VER=30; actual property/config selection, loaded state, namespace links, symbols and execution remain unproved',
  'RUNPATH/RPATH and absolute-path consumers require review against the changed canonical paths; identical bytes are not a runtime test',
  'Parent stock ODM still hides donor mountpoint content; framework compatibility and reconciliation remain unresolved',
  'Final AVB reserves, signatures, rollback, liblp geometry, Binder IPC, VINTF/HAL, data/permissive boot and recovery remain closed gates',
]);

export function assertManifestIdentity(reportBytes, manifestBytes) {
  if (!Buffer.isBuffer(reportBytes) || !Buffer.isBuffer(manifestBytes) || !reportBytes.equals(manifestBytes)) {
    throw new Error('The partition manifest must be byte-identical to the exact partition report');
  }
}

export function decodePinnedReports(partitionBytes, systemBytes, manifestBytes = null) {
  for (const [bytes, sha256] of [[partitionBytes, RELOCATION_PINS.partitionReportSha256], [systemBytes, RELOCATION_PINS.systemReportSha256]]) {
    if (!Buffer.isBuffer(bytes) || bytes.length > 2 * MiB || digest(bytes) !== sha256) throw new Error('Exact pinned successful report bytes required');
  }
  if (manifestBytes !== null) assertManifestIdentity(partitionBytes, manifestBytes);
  const partition = JSON.parse(partitionBytes);
  const system = JSON.parse(systemBytes);
  return { partition, system, providers: validateRelocationProvenance(partition, system) };
}

// This semantic validator is also tested with synthetic reports. Production must
// first pass decodePinnedReports: template metadata is never an inode inventory.
export function validateRelocationProvenance(partition, system) {
  if (partition?.schema !== 1 || partition.target !== 'vayu' || partition.android !== '10'
    || partition.run !== RELOCATION_PINS.partitionRun || partition.status !== 'partial-partition-candidates-prepared-with-explicit-blockers'
    || !same(partition.source?.components, PARTITION_INPUTS) || partition.sourceCachesAndArtifactsUnchanged !== true
    || partition.product?.built !== true || partition.product.productMountpointsAdapted !== true
    || partition.product.allXattrsModesOwnersHardlinksPreserved !== true || partition.product.allFourRawTimestampFieldsPreserved !== true
    || partition.productServices?.nodes !== 0 || partition.productServices.files !== 0 || partition.productServices.contentBytes !== 0
    || partition.productServices.embeddedDirectoryPresent !== false || partition.productServices.keptEmbeddedAndUnchanged !== false
    || partition.systemExtImageBuilt !== false || partition.vendorBytesUnchanged !== true
    || ['readyToPackage', 'readyToFlash', 'deviceBootTested', 'avbReady', 'phonePartitionsWritten', 'romInitExecuted',
      'firstStageMountsValidated', 'finalPartitionAllocationValidated'].some(key => partition[key] !== false)) {
    throw new Error('Exact successful four-component partition provenance with absent product_services and closed gates required');
  }
  if (!Array.isArray(partition.images) || partition.images.length !== 4
    || new Set(partition.images.map(item => item.name)).size !== 4) throw new Error('Exactly four pinned partition components required');
  for (const [name, pin] of Object.entries(RELOCATION_PINS.images)) {
    const image = partition.images.find(item => item.name === name);
    if (image?.bytes !== pin.bytes || image.sha256 !== pin.sha256 || image.avbReserveBytes !== null || image.partitionSizeBytes !== null) {
      throw new Error(`Pinned partition component identity or unresolved AVB reserve differs: ${name}`);
    }
  }
  const fields = ['device', 'android', 'version', 'md5'];
  for (const [role, values] of Object.entries({ donor: ['raphael', '10', 'V12.0.6.0.QFKMIXM', '07255317488e52a0962470a8e2622475'],
    base: ['vayu', '11', 'V12.0.6.0.RJUMIXM', 'eccd7da42b35f027c314b508d4675e31'] })) {
    if (fields.some((key, index) => system?.source?.[role]?.[key] !== values[index]
      || partition?.source?.[role]?.[key] !== values[index])) throw new Error('Fixed donor Q/base R source pair differs');
  }
  if (system?.schema !== 1 || system.run !== RELOCATION_PINS.systemRun || system.runtimeBundleRun !== RELOCATION_PINS.runtimeBundleRun
    || system.runtimeBundleSha256 !== RELOCATION_PINS.runtimeBundleSha256 || system.runtimeFilesInstalled !== 586
    || system.filesystemCheck !== 'passed' || system.originalZipCacheUnchanged !== true
    || system.image?.bytes !== PARTITION_INPUTS.system.bytes || system.image.sha256 !== PARTITION_INPUTS.system.sha256
    || system.linkerConfig?.path !== '/system/etc/ld.config.30.txt' || system.linkerConfig.sha256 !== RELOCATION_PINS.linkerConfigSha256
    || !Array.isArray(system.changes) || system.changes.length !== 586
    || ['readyToPackage', 'readyToFlash', 'deviceBootTested', 'phonePartitionsWritten', 'avbReady', 'namespaceValidated'].some(key => system[key] !== false)) {
    throw new Error('Exact 586-provider system assembly and patched runtime bundle provenance required');
  }
  const paths = new Set();
  const excluded = new Set(['libc.so', 'libdl.so', 'libm.so', 'ld-android.so', 'libvayu_throw_test.so',
    'libvayu_namespace_binder.so', 'libvayu_namespace_unwind.so']);
  for (const item of system.changes) {
    const match = item.path?.match(providerPattern);
    if (!match || paths.has(item.path) || excluded.has(match[2]) || item.soname !== match[2] || item.abi !== abiFor(match[1])
      || !['stock-vndk30', 'verified-patched-bundle'].includes(item.source) || !Number.isSafeInteger(item.bytes) || item.bytes <= 0
      || !/^[a-f0-9]{64}$/.test(item.sha256 ?? '') || !Array.isArray(item.needed) || item.needed.some(value => typeof value !== 'string' || !value)) {
      throw new Error('Invalid, duplicate, nested or wrong-ABI private provider');
    }
    paths.add(item.path);
  }
  for (const directory of libDirectories) {
    if (system.changes.filter(item => item.path.startsWith(`/system/${directory}/`)).length !== 293) throw new Error('Exactly 293 providers per ABI required');
  }
  const mounts = partition.firstStage?.logical;
  if (!Array.isArray(mounts)) throw new Error('Pinned five logical mounts required');
  const fstab = mounts.map(item => `${item.source} ${item.mountPoint} ${item.fsType} ${item.mountFlags?.join(',')} ${item.managerFlags?.join(',')}`).join('\n');
  validateLogicalFstab(fstab);
  return system.changes;
}

export function validateRuntimeTree(entries, providers, directory) {
  if (!libDirectories.includes(directory) || providers.length !== 293 || entries.length !== 294
    || entries[0]?.path !== '' || entries[0].type !== 'directory') throw new Error('One real runtime directory and exactly 293 direct providers required');
  const expected = new Map(providers.map(item => [path.posix.basename(item.path), item]));
  const paths = new Set();
  const hardlinks = new Map();
  for (const item of entries) {
    if (paths.has(item.path) || !Number.isInteger(item.inode) || item.inode < 2
      || !Number.isSafeInteger(item.inodeBytes) || item.inodeBytes < 0 || !Number.isInteger(item.links) || item.links < 1
      || !Number.isInteger(item.mode) || item.mode < 0 || item.mode > 0o7777
      || ![item.uid, item.gid].every(value => Number.isInteger(value) && value >= 0)
      || !item.xattrs?.['security.selinux'] || Object.entries(item.xattrs).some(([key, value]) => !/^[A-Za-z0-9_.-]+$/.test(key) || !/^(?:[a-f0-9]{2})*$/.test(value))) {
      throw new Error('Complete unique raw-image inode, size, owner, mode and all-xattr inventory required');
    }
    // Validate all seconds, epoch/nanosecond bits, ctime and crtime before copying.
    timestampWrites([item]);
    paths.add(item.path);
    if (item.path === '') {
      if (item.links !== 2) throw new Error('Nested runtime directories or unsupported directory hardlinks are not accepted');
      continue;
    }
    const provider = expected.get(item.path);
    if (item.type !== 'regular' || !provider || provider.abi !== abiFor(directory) || item.bytes !== provider.bytes
      || item.inodeBytes !== provider.bytes || item.sha256 !== provider.sha256) throw new Error('Runtime must contain the exact direct-child regular providers only');
    const group = hardlinks.get(item.inode) ?? [];
    group.push(item);
    hardlinks.set(item.inode, group);
  }
  for (const group of hardlinks.values()) {
    if (group.some(item => item.links !== group.length)) throw new Error('Hardlink crosses a moved subtree; relocation cannot preserve its identity');
  }
}

export function compareRuntimeTrees(source, candidate, compareTimes = true) {
  compareTrees(source, candidate, compareTimes);
  const indexed = new Map(candidate.map(item => [item.path, item]));
  for (const before of source) {
    const after = indexed.get(before.path);
    if (before.inodeBytes !== after.inodeBytes) throw new Error(`Persisted runtime inode size differs: ${before.path || '/'}`);
  }
}

export function parseDynamicAudit(text) {
  const { needed, soname } = parseReadelf(text);
  const values = tag => [...text.matchAll(new RegExp(`\\(${tag}\\)[^\\n]*?\\[([^\\]]*)\\]`, 'g'))].map(match => match[1]);
  return { needed, soname: soname ?? null, runpath: values('RUNPATH'), rpath: values('RPATH') };
}

export function compileVendorModel(text, directory, probes) {
  const config = parseLdConfig(text);
  if (config.warnings.length || !config.sections.vendor) throw new Error('Unambiguous actual [vendor] linker configuration required');
  const model = compileLdSection(config, 'vendor', directory, '30');
  const byPath = new Map(probes.map(item => [item.path, item]));
  return { ...model, namespaces: Object.fromEntries(Object.entries(model.namespaces).map(([name, ns]) => [name, {
    ...ns, declaredSearch: ns.search,
    // Q linker_config.cpp resolves search.paths. permitted.paths deliberately
    // stays literal: resolving it would silently grant a different subtree.
    search: ns.search.map(value => byPath.get(value)).filter(item => item?.exists && item.kind === 'directory').map(item => item.canonical),
    permitted: ns.permitted,
  }])) };
}

export function vendorLookupComparison(text, providers, beforeProbes, afterProbes) {
  const before = new Map(beforeProbes.map(item => [item.path, item]));
  const after = new Map(afterProbes.map(item => [item.path, item]));
  const evidence = [];
  for (const directory of libDirectories) {
    const models = [compileVendorModel(text, directory, beforeProbes), compileVendorModel(text, directory, afterProbes)];
    for (const item of providers.filter(value => value.abi === abiFor(directory))) {
      const name = path.posix.basename(item.path);
      for (const namespace of Object.keys(models[0].namespaces)) {
        const lookup = (model, probes) => {
          const ns = model.namespaces[namespace];
          for (const declared of ns.declaredSearch) {
            const candidate = probes.get(`${declared}/${name}`);
            if (!candidate?.exists || candidate.kind !== 'regular') continue;
            // File names must be exact immediate children; SONAME alone cannot
            // turn an arbitrary file or descendant into a search-path match.
            if (path.posix.basename(candidate.path) !== name || path.posix.dirname(candidate.path) !== declared
              || !namespaceAccessible(ns, candidate.canonical)) continue;
            return { path: candidate.path, canonical: candidate.canonical, sha256: candidate.sha256, abi: candidate.abi,
              canonicalImmediateSearchChild: ns.search.includes(path.posix.dirname(candidate.canonical)),
              privateProvider: candidate.sha256 === item.sha256 && candidate.abi === item.abi
                && [item.path, item.path.replace(/^\/system\//, '/system_ext/')].includes(candidate.canonical),
              wrongAbi: candidate.abi !== item.abi };
          }
          return null;
        };
        const a = lookup(models[0], before), b = lookup(models[1], after);
        const relocatedCanonical = a?.canonical.replace(/^\/system\/(lib|lib64)\/vayu-vendor-runtime(\/|$)/,
          '/system_ext/$1/vayu-vendor-runtime$2');
        const sameIdentity = a === null && b === null || Boolean(a && b && a.path === b.path
          && b.canonical === relocatedCanonical && a.sha256 === b.sha256 && a.abi === b.abi
          && a.privateProvider === b.privateProvider && a.wrongAbi === b.wrongAbi);
        evidence.push({ path: item.path, abi: item.abi, name, namespace, before: a, after: b, sameIdentity });
      }
    }
  }
  return { providersCompared: providers.length, comparisons: evidence.length,
    changedIdentityCount: evidence.filter(item => !item.sameIdentity).length,
    unavailableBefore: evidence.filter(item => !item.before).length, unavailableAfter: evidence.filter(item => !item.after).length,
    privateProviderBefore: evidence.filter(item => item.before?.privateProvider).length,
    privateProviderAfter: evidence.filter(item => item.after?.privateProvider).length,
    searchPathsCanonicalized: true, permittedPathsCanonicalized: false,
    section: 'vendor', assumedConfig: '/system/etc/ld.config.30.txt', assumedVndkVersion: '30',
    scope: 'ordered direct filename search only; no RUNPATH, links, loaded state, symbol closure or Android execution',
    actualConfigSelectionValidated: false, namespaceValidated: false, linkerExecuted: false, evidence };
}

export function verifyProviderLookups(providers, before, after) {
  const maps = [before, after].map(entries => new Map(entries.map(item => [item.path, item])));
  for (const item of providers) {
    const a = maps[0].get(item.path), b = maps[1].get(item.path);
    const relocated = item.path.replace(/^\/system\//, '/system_ext/');
    if (!a?.exists || !b?.exists || a.kind !== 'regular' || b.kind !== 'regular' || a.canonical !== item.path || b.canonical !== relocated
      || [a, b].some(value => value.sha256 !== item.sha256 || value.bytes !== item.bytes || value.abi !== item.abi)
      || path.posix.basename(b.canonical) !== path.posix.basename(item.path)) throw new Error(`Actual ABI/name/path lookup changed: ${item.path}`);
  }
  return { checked: providers.length, mismatchCount: 0, hostVfsOnly: true, androidConsumerExecuted: false };
}

export function verifyUnderlyingSystem(before, after) {
  const moved = name => /^system\/(?:lib|lib64)\/vayu-vendor-runtime(?:\/|$)/.test(name);
  const parents = new Map([['', 1], ['system/lib', -1], ['system/lib64', -1]]);
  const expected = before.filter(item => !moved(item.path)).map(item => parents.has(item.path) ? { ...item, links: item.links + parents.get(item.path) } : item);
  const actual = after.filter(item => !moved(item.path) && item.path !== 'system_ext');
  compareTrees(expected, actual);
  const indexed = new Map(actual.map(item => [item.path, item]));
  for (const item of expected) {
    const candidate = indexed.get(item.path);
    if (item.inode !== candidate.inode || (!parents.has(item.path) && item.inodeBytes !== candidate.inodeBytes)) {
      throw new Error(`Unrelated persisted system inode or size changed: ${item.path || '/'}`);
    }
  }
  const aliases = after.filter(item => /^system\/(?:lib|lib64)\/vayu-vendor-runtime$/.test(item.path));
  if (aliases.length !== 2 || after.filter(item => moved(item.path)).length !== 2
    || aliases.some(item => item.type !== 'symlink' || item.target !== `/${item.path.replace(/^system\//, 'system_ext/')}`)) {
    throw new Error('Exactly two legacy aliases and no embedded second runtime copy required');
  }
  const mountpoint = after.find(item => item.path === 'system_ext');
  if (mountpoint?.type !== 'directory' || mountpoint.links !== 2 || after.some(item => item.path.startsWith('system_ext/'))) {
    throw new Error('Exactly one real empty underlying system_ext mountpoint required');
  }
  return { unrelatedNodesCompared: expected.length, sameInodes: true, allContentXattrsModesOwnersRawTimesPreserved: true,
    controlledDirectoryLinkDeltas: Object.fromEntries(parents), parentDirectorySizesMayChange: [...parents.keys()] };
}

export function validateProjectionMounts(records, root) {
  const expected = new Set([root, ...['system_ext', 'product', 'vendor', 'odm'].map(name => `${root}/${name}`)]);
  const mounted = records.filter(item => item.target === root || item.target.startsWith(`${root}/`));
  if (mounted.length !== 5 || new Set(mounted.map(item => item.target)).size !== 5
    || mounted.some(item => !expected.has(item.target) || item.type !== 'ext4' || !['ro', 'nosuid', 'nodev', 'noexec'].every(flag => item.options.includes(flag)))) {
    throw new Error('Exactly five read-only ext4 projection mounts and one system_ext mount required');
  }
  return { logicalMounts: 5, systemExtMounts: 1, duplicateMountedCopy: false, hostProjectionOnly: true, firstStageMountsValidated: false };
}

function run(command, args, options = {}) {
  return execFileSync(command, args, { encoding: 'utf8', timeout: 300000, maxBuffer: 32 * MiB,
    stdio: ['ignore', 'pipe', 'pipe'], ...options });
}
function realDirectory(filename) {
  if (!fs.lstatSync(filename).isDirectory()) throw new Error('A real directory without a symlink is required');
  return filename;
}
function confined(root, relative) {
  if (!relative || relative.startsWith('/') || relative.split('/').some(value => !/^[A-Za-z0-9+_.@-]+$/.test(value) || ['.', '..'].includes(value))) {
    throw new Error('Unsafe or unsupported input path');
  }
  let filename = realDirectory(root);
  for (const part of relative.split('/')) {
    filename = path.join(filename, part);
    if (fs.lstatSync(filename).isSymbolicLink()) throw new Error('Symlink in source path');
  }
  return filename;
}
function independentRegular(filename) {
  const stat = fs.lstatSync(filename);
  if (!stat.isFile() || stat.nlink !== 1) throw new Error('Independent regular input file required');
  return filename;
}
function readSmallReport(filename) {
  if (fs.statSync(independentRegular(filename)).size > 2 * MiB) throw new Error('Oversized source report or manifest');
  return fs.readFileSync(filename);
}
function allXattrs(filename) {
  const result = {};
  for (const line of run('getfattr', ['--no-dereference', '--absolute-names', '--dump', '--match=-', '--encoding=hex', '--', filename]).split('\n').sort()) {
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)=0x((?:[a-f0-9]{2})*)$/);
    if (!match || Object.hasOwn(result, match[1])) throw new Error('Unsupported or duplicate xattr; cannot establish a lossless copy');
    result[match[1]] = match[2];
  }
  return result;
}
async function inodeInfo(filename, relative = '') {
  const stat = fs.lstatSync(filename);
  const type = stat.isDirectory() ? 'directory' : stat.isSymbolicLink() ? 'symlink' : stat.isFile() ? 'regular' : 'unsupported';
  if (type === 'unsupported') throw new Error(`Unsupported source inode type: ${relative}`);
  return { path: relative, inode: stat.ino, inodeBytes: stat.size, type, mode: stat.mode & 0o7777,
    uid: stat.uid, gid: stat.gid, links: stat.nlink, xattrs: allXattrs(filename),
    ...(type === 'regular' ? { bytes: stat.size, sha256: await fileHash(filename) } : {}),
    ...(type === 'symlink' ? { target: fs.readlinkSync(filename) } : {}) };
}
async function inventory(root) {
  const entries = [];
  async function visit(filename, relative) {
    const item = await inodeInfo(filename, relative);
    entries.push(item);
    if (item.type === 'directory') for (const name of fs.readdirSync(filename).sort()) {
      if (name.includes('\n') || name.includes('\0')) throw new Error('Unsupported directory entry name');
      await visit(path.join(filename, name), relative ? `${relative}/${name}` : name);
    }
  }
  await visit(realDirectory(root), '');
  return entries;
}
function attachRawTimes(image, entries, work, tag) {
  const ids = [...new Set(entries.map(item => item.inode))];
  if (ids.some(value => !Number.isInteger(value) || value < 2 || value > 0xffffffff)) throw new Error('Unsupported ext4 inode number');
  const commandFile = path.join(work, `${tag}-stat.debugfs`);
  fs.writeFileSync(commandFile, ids.map(value => `stat <${value}>`).join('\n') + '\n', { flag: 'wx' });
  const values = parseTimeBatch(run('debugfs', ['-f', commandFile, image], { maxBuffer: 256 * MiB }), ids);
  return entries.map(item => ({ ...item, rawTimes: values.get(item.inode) }));
}
function restoreRawTimes(image, entries, work, tag) {
  const filename = path.join(work, `${tag}-restore.debugfs`);
  fs.writeFileSync(filename, timestampWrites(entries).join('\n') + '\n', { flag: 'wx' });
  run('debugfs', ['-w', '-f', filename, image]);
}
function setMetadata(filename, template, symlink = false) {
  fs.lchownSync(filename, template.uid, template.gid);
  if (!symlink) fs.chmodSync(filename, template.mode);
  for (const key of Object.keys(allXattrs(filename))) if (!Object.hasOwn(template.xattrs, key)) run('setfattr', ['--no-dereference', '-x', key, '--', filename]);
  // chown/chmod must precede security.capability. No namespace of xattrs is filtered.
  for (const [key, value] of Object.entries(template.xattrs)) run('setfattr', ['--no-dereference', '-n', key, '-v', `0x${value}`, '--', filename]);
}
function saveEvidence(root, name, value) {
  const bytes = Buffer.from(JSON.stringify(value));
  fs.writeFileSync(path.join(root, `${name}.json.gz`), gzipSync(bytes));
  return { filename: `${name}.json.gz`, uncompressedBytes: bytes.length, uncompressedSha256: digest(bytes),
    records: Array.isArray(value) ? value.length : undefined };
}
function fsck(image, reports, tag) {
  const result = spawnSync('e2fsck', ['-f', '-n', image], { encoding: 'utf8', timeout: 600000, maxBuffer: 8 * MiB });
  fs.writeFileSync(path.join(reports, `${tag}-e2fsck.txt`), `${result.stdout ?? ''}${result.stderr ?? ''}`);
  if (result.error || result.status !== 0) throw result.error ?? new Error(`Read-only e2fsck failed: ${tag} (${result.status})`);
}
function inspectDynamic(filename) {
  const descriptor = fs.openSync(filename, 'r');
  const header = Buffer.alloc(20);
  let bytes;
  try { bytes = fs.readSync(descriptor, header, 0, 20, 0); } finally { fs.closeSync(descriptor); }
  if (bytes !== 20 || header.subarray(0, 4).toString('hex') !== '7f454c46') return null;
  if (![1, 2].includes(header[4]) || ![1, 2].includes(header[5])) throw new Error('Unsupported ELF encoding');
  const machine = header[5] === 1 ? header.readUInt16LE(18) : header.readUInt16BE(18);
  return { abi: `ELF${header[4] === 2 ? 64 : 32}-machine${machine}`,
    ...parseDynamicAudit(run('readelf', ['--wide', '--dynamic', '--', filename], { maxBuffer: 8 * MiB })) };
}

// Host Python is loaded before chroot; no executable or driver in the ROM is
// opened for execution. This is VFS/path/ELF-header evidence only.
const probePython = `import os,sys,json,hashlib,stat
with open(sys.argv[2],"r") as f: paths=json.load(f)
os.chroot(sys.argv[1]); os.chdir("/")
out=[]; cache={}
for p in paths:
 r={"path":p,"exists":False}
 try:
  s=os.stat(p); canonical=os.path.realpath(p,strict=True)
  r.update(exists=True,canonical=canonical,kind="directory" if stat.S_ISDIR(s.st_mode) else "regular" if stat.S_ISREG(s.st_mode) else "other")
  if stat.S_ISREG(s.st_mode):
   key=(s.st_dev,s.st_ino)
   if key not in cache:
    h=hashlib.sha256(); header=b""
    with open(p,"rb") as f:
     while True:
      b=f.read(1048576)
      if not b: break
      if not header: header=b[:20]
      h.update(b)
    abi=None
    if len(header)==20 and header[:4]==b"\\x7fELF" and header[4] in (1,2) and header[5] in (1,2):
     abi="ELF%d-machine%d" % (64 if header[4]==2 else 32,int.from_bytes(header[18:20],"little" if header[5]==1 else "big"))
    cache[key]={"bytes":s.st_size,"sha256":h.hexdigest(),"abi":abi}
   r.update(cache[key])
 except OSError as e: r["errno"]=e.errno
 out.append(r)
print(json.dumps(out,separators=(",",":")))
`;
function probe(root, paths, work, tag) {
  const list = [...new Set(paths)].sort();
  if (list.some(value => !value.startsWith('/') || value.includes('\0') || path.posix.normalize(value) !== value)) throw new Error('Non-normalized or unsupported linker lookup path');
  const filename = path.join(work, `${tag}-paths.json`);
  fs.writeFileSync(filename, JSON.stringify(list), { flag: 'wx' });
  return JSON.parse(run('python3', ['-I', '-S', '-c', probePython, root, filename], { timeout: 600000, maxBuffer: 256 * MiB }));
}
function lookupPaths(configText, providers) {
  const config = parseLdConfig(configText);
  if (config.warnings.length) throw new Error('Actual linker parser warnings require review');
  const paths = new Set(providers.map(item => item.path));
  for (const directory of libDirectories) {
    const model = compileLdSection(config, 'vendor', directory, '30');
    for (const ns of Object.values(model.namespaces)) {
      for (const value of [...ns.search, ...ns.permitted]) paths.add(value);
      for (const value of ns.search) for (const provider of providers.filter(item => item.abi === abiFor(directory))) {
        paths.add(`${value}/${path.posix.basename(provider.path)}`);
      }
    }
  }
  return [...paths];
}

async function references(evidence) {
  const result = [];
  for (const item of RELOCATION_REFERENCES) {
    const encoded = run('curl', ['--fail', '--location', '--retry', '3', '--max-time', '120', '--silent', '--show-error',
      `${item.repository}/+/${item.revision}/${item.member}?format=TEXT`]);
    const bytes = Buffer.from(encoded, 'base64');
    if (digest(bytes) !== item.sha256) throw new Error(`Pinned source reference differs: ${item.member}`);
    fs.writeFileSync(path.join(evidence, `${item.member.replaceAll('/', '_')}.source.gz`), gzipSync(bytes));
    const lines = bytes.toString().split('\n').flatMap((text, index) => /search_paths|permitted_paths|resolve_paths|realpath|load_properties_from_file|fstab|SwitchRoot/.test(text)
      ? [{ line: index + 1, text: text.slice(0, 300) }] : []);
    result.push({ ...item, bytes: bytes.length, examples: lines.slice(0, 12), examplesTruncated: lines.length > 12,
      xiaomiImplementationEquivalenceProven: false });
  }
  return result;
}

async function auditConsumers(root, evidence) {
  const elfs = [], references = [];
  const markers = ['/system/lib/vayu-vendor-runtime', '/system/lib64/vayu-vendor-runtime', '/system_ext/'];
  async function visit(filename, logical) {
    const stat = fs.lstatSync(filename);
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(filename).sort()) await visit(path.join(filename, name), `${logical === '/' ? '' : logical}/${name}`);
    } else if (stat.isSymbolicLink()) {
      const target = fs.readlinkSync(filename);
      if (markers.some(marker => target.includes(marker))) references.push({ path: logical, type: 'symlink', target });
    } else if (stat.isFile()) {
      const dynamic = inspectDynamic(filename);
      if (dynamic) {
        const item = { path: logical, sha256: await fileHash(filename), ...dynamic };
        item.absoluteDynamicPaths = [...dynamic.needed, ...dynamic.runpath.flatMap(value => value.split(':')),
          ...dynamic.rpath.flatMap(value => value.split(':'))].filter(value => value.startsWith('/'));
        item.originRelativePaths = [...dynamic.runpath, ...dynamic.rpath].filter(value => value.includes('$ORIGIN') || value.includes('${ORIGIN}'));
        elfs.push(item);
      }
      // Stream all regular file bytes, including scripts/configs/DEX, without
      // decoding whole ROM archives or executing a consumer. Strings are hints.
      const descriptor = fs.openSync(filename, 'r');
      const chunk = Buffer.alloc(MiB);
      let tail = Buffer.alloc(0), bytes, found = new Set();
      try {
        while ((bytes = fs.readSync(descriptor, chunk, 0, chunk.length, null)) > 0) {
          const block = Buffer.concat([tail, chunk.subarray(0, bytes)]);
          for (const marker of markers) if (block.includes(Buffer.from(marker))) found.add(marker);
          tail = block.subarray(Math.max(0, block.length - 256));
        }
      } finally { fs.closeSync(descriptor); }
      if (found.size) references.push({ path: logical, type: 'regular', markers: [...found].sort(),
        sha256: await fileHash(filename), bytes: stat.size, stringsDoNotProveControlFlow: true });
    } else throw new Error('Unsupported consumer inode; audit is incomplete');
  }
  await visit(root, '/');
  return { elfs, summary: { elfFiles: elfs.length,
    absoluteDynamicPathConsumers: elfs.filter(item => item.absoluteDynamicPaths.length).length,
    runpathConsumers: elfs.filter(item => item.runpath.length).length, rpathConsumers: elfs.filter(item => item.rpath.length).length,
    originRelativeConsumers: elfs.filter(item => item.originRelativePaths.length).length,
    privateRuntimePathMarkerConsumers: references.length,
    dynamicEvidence: saveEvidence(evidence, 'all-mounted-consumer-dynamic', elfs),
    absolutePathEvidence: saveEvidence(evidence, 'all-mounted-consumer-path-markers', references),
    postRelocationDynamicBytesPreservedByContentIdentity: false, androidConsumerExecuted: false,
    limitation: 'DT_NEEDED/RUNPATH/RPATH of directly visible ELF nodes and all regular-file bytes scanned; archive/APEX contents are not recursively unpacked, and strings do not exhaust computed paths, dlopen or consumer behavior' } };
}

async function verifyBundle(input, providers, integrity, evidence) {
  const bundle = independentRegular(confined(input, 'runtime/native-runtime.tar.gz'));
  if (fs.statSync(bundle).size !== RELOCATION_PINS.runtimeBundleBytes || await fileHash(bundle) !== RELOCATION_PINS.runtimeBundleSha256) {
    throw new Error('Exact native runtime bundle payload required');
  }
  integrity.set(bundle, RELOCATION_PINS.runtimeBundleSha256);
  const read = member => run('tar', ['-xOzf', bundle, '--', `native-runtime/${member}`], { encoding: 'buffer', maxBuffer: 8 * MiB });
  const manifest = JSON.parse(read('manifest.json'));
  if (manifest.schema !== 1 || manifest.cxxUnwindDependencyPatched !== true || manifest.files?.length !== 52
    || manifest.namespaceQemuResults?.length !== 2 || manifest.namespaceQemuResults.some(item => !item.passed || !item.cxxNegativeControlPassed)) {
    throw new Error('Patched bundle provenance and both ABI controls required');
  }
  const identities = [];
  for (const provider of providers.filter(item => item.source === 'verified-patched-bundle')) {
    const member = provider.path.replace(/^\/system\/(lib|lib64)\/vayu-vendor-runtime\//, '$1/');
    const entries = manifest.files.filter(item => item.path === member);
    if (entries.length !== 1 || entries[0].sha256 !== provider.sha256 || entries[0].bytes !== provider.bytes) throw new Error('Runtime bundle provider manifest differs');
    const bytes = read(member);
    if (bytes.length !== provider.bytes || digest(bytes) !== provider.sha256) throw new Error('Runtime bundle provider bytes differ');
    identities.push({ path: provider.path, member, bytes: bytes.length, sha256: digest(bytes) });
  }
  for (const directory of libDirectories) {
    const patch = manifest.cxxPatches?.filter(item => item.abi === abiFor(directory));
    const cxx = providers.find(item => item.path === `/system/${directory}/${privateName}/libc++.so`);
    const bridge = providers.find(item => item.path === `/system/${directory}/${privateName}/libvayu_unwind_compat.so`);
    if (patch?.length !== 1 || patch[0].loadedDataPreserved !== true || patch[0].zeroFillPreserved !== true
      || patch[0].patchedSha256 !== cxx?.sha256 || patch[0].bridgeSha256 !== bridge?.sha256) throw new Error('Patched C++ data/BSS or unwind provenance differs');
  }
  return { run: RELOCATION_PINS.runtimeBundleRun, sha256: RELOCATION_PINS.runtimeBundleSha256,
    bytes: RELOCATION_PINS.runtimeBundleBytes, verifiedPatchedProviders: identities.length,
    evidence: saveEvidence(evidence, 'patched-runtime-bundle-identities', identities) };
}

function mountRecords() {
  return fs.readFileSync('/proc/self/mountinfo', 'utf8').trim().split('\n').map(line => {
    const [head, tail] = line.split(' - '), fields = head.split(' '), suffix = tail.split(' ');
    return { target: fields[4].replace(/\\([0-7]{3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8))),
      options: fields[5].split(','), type: suffix[0] };
  });
}
function removeVerifiedSubtree(filename) {
  if (fs.lstatSync(filename).isDirectory()) {
    for (const name of fs.readdirSync(filename)) removeVerifiedSubtree(path.join(filename, name));
    fs.rmdirSync(filename);
  } else fs.unlinkSync(filename);
}
function compareStructuralNode(expected, actual) {
  if (['type', 'mode', 'uid', 'gid', 'links', 'xattrs', 'rawTimes', ...(expected.type === 'symlink' ? ['target', 'inodeBytes'] : [])]
    .some(key => !same(expected[key], actual[key]))) throw new Error(`Structural inode metadata differs: ${actual.path}`);
}

async function buildCandidate({ input, output, reports, evidence, work, partition, system, providers, integrity }) {
  const mounted = new Set();
  const createdImages = [];
  const mount = (image, target, writable = false) => {
    if (!fs.existsSync(target)) fs.mkdirSync(target);
    realDirectory(target);
    run('mount', ['-t', 'ext4', '-o', `${writable ? 'rw' : 'ro,noload'},loop,noatime,nodiratime,nodev,nosuid,noexec`, image, target]);
    mounted.add(target);
    return target;
  };
  const unmount = target => { run('umount', [target]); mounted.delete(target); };
  let result, failure;
  try {
    const images = {};
    for (const [name, pin] of Object.entries(RELOCATION_PINS.images)) {
      const filename = independentRegular(confined(input, `partitions/${name}.img`));
      if (fs.statSync(filename).size !== pin.bytes || await fileHash(filename) !== pin.sha256) throw new Error(`Exact input image differs: ${name}`);
      integrity.set(filename, pin.sha256);
      fsck(filename, reports, `input-${name}`);
      images[name] = filename;
    }
    const bundle = await verifyBundle(input, providers, integrity, evidence);
    const source = mount(images.system, path.join(work, 'source-system'));
    const sourceInventory = attachRawTimes(images.system, await inventory(source), work, 'source-system');
    const sourceEvidence = saveEvidence(evidence, 'source-system-full-inodes', sourceInventory);
    const sourceByPath = new Map(sourceInventory.map(item => [item.path, item]));
    if (sourceByPath.has('system_ext') || sourceByPath.get('system')?.type !== 'directory') throw new Error('Expected system-as-root with absent system_ext required');
    const sourceTrees = {};
    for (const directory of libDirectories) {
      const prefix = `system/${directory}/${privateName}`;
      sourceTrees[directory] = sourceInventory.filter(item => item.path === prefix || item.path.startsWith(`${prefix}/`))
        .map(item => ({ ...item, path: item.path === prefix ? '' : item.path.slice(prefix.length + 1) }));
      validateRuntimeTree(sourceTrees[directory], providers.filter(item => item.abi === abiFor(directory)), directory);
      saveEvidence(evidence, `source-${directory}-runtime`, sourceTrees[directory]);
    }
    const configFile = confined(source, 'system/etc/ld.config.30.txt');
    const configText = fs.readFileSync(configFile, 'utf8');
    if (digest(Buffer.from(configText)) !== RELOCATION_PINS.linkerConfigSha256) throw new Error('Actual installed linker config differs');
    const sourceDynamic = [];
    for (const provider of providers) {
      const dynamic = inspectDynamic(confined(source, provider.path.slice(1)));
      if (!dynamic || dynamic.abi !== provider.abi || dynamic.soname !== path.posix.basename(provider.path) || !same(dynamic.needed, provider.needed)) {
        throw new Error('Actual provider dynamic metadata differs from pinned assembly report');
      }
      sourceDynamic.push({ path: provider.path, ...dynamic });
    }
    saveEvidence(evidence, 'source-runtime-dynamic', sourceDynamic);
    for (const name of ['product', 'vendor', 'odm']) mount(images[name], path.join(source, name));
    const sourceVendorFstab = fs.readFileSync(confined(source, 'vendor/etc/fstab.qcom'), 'utf8');
    if (digest(Buffer.from(sourceVendorFstab)) !== partition.firstStage.fstabSha256
      || !same(validateLogicalFstab(sourceVendorFstab), partition.firstStage.logical)) throw new Error('Actual vendor fstab differs from pinned five-mount report');
    const paths = lookupPaths(configText, providers);
    const beforeProbes = probe(source, paths, work, 'before');
    saveEvidence(evidence, 'lookup-before', beforeProbes);
    const consumerAudit = await auditConsumers(source, evidence);
    for (const name of ['odm', 'vendor', 'product']) unmount(path.join(source, name));

    const runtimeBytes = providers.reduce((sum, item) => sum + item.bytes, 0);
    const extBytes = Math.ceil((runtimeBytes + 591 * 8192 + 64 * MiB) / MiB) * MiB;
    const space = fs.statfsSync(output);
    if (space.bavail * space.bsize < RELOCATION_PINS.images.system.bytes + extBytes + 256 * MiB) throw new Error('Insufficient hosted disk for independent system and populated system_ext');
    const header = run('dumpe2fs', ['-h', images.system]);
    const sourceFeatures = header.match(/^Filesystem features:\s+(.+)$/m)?.[1].split(/\s+/) ?? [];
    if (sourceFeatures.includes('shared_blocks') || !features.every(value => sourceFeatures.includes(value))
      || !/^Block size:\s+4096$/m.test(header) || !/^Inode size:\s+256$/m.test(header)) throw new Error('Unsupported source ext4 features or geometry');
    const extImage = path.join(output, 'system_ext.img');
    const descriptor = fs.openSync(extImage, 'wx');
    createdImages.push(extImage);
    try { fs.ftruncateSync(descriptor, extBytes); } finally { fs.closeSync(descriptor); }
    run('mke2fs', ['-t', 'ext4', '-F', '-b', '4096', '-I', '256', '-m', '0', '-L', 'system_ext', '-N', '4096',
      '-O', `none,${features.join(',')}`, '-E', 'lazy_itable_init=0', extImage]);
    const ext = mount(extImage, path.join(work, 'ext-copy'), true);
    fs.rmdirSync(path.join(ext, 'lost+found'));
    setMetadata(ext, sourceByPath.get(''));
    for (const directory of libDirectories) {
      const target = path.join(ext, directory);
      fs.mkdirSync(target);
      setMetadata(target, sourceByPath.get(`system/${directory}`));
      run('cp', ['--archive', '--preserve=all', '--no-dereference', '--', path.join(source, 'system', directory, privateName), target], { timeout: 600000 });
    }
    const immediate = await inventory(ext);
    saveEvidence(evidence, 'system-ext-immediate-inodes', immediate);
    const timestampTargets = immediate.map(item => {
      const match = item.path.match(/^(lib|lib64)\/vayu-vendor-runtime(?:\/(.*))?$/);
      const template = match ? sourceTrees[match[1]].find(value => value.path === (match[2] ?? ''))
        : sourceByPath.get(item.path ? `system/${item.path}` : '');
      if (!template) throw new Error('Unexpected system_ext file; only runtime and three structural directories are allowed');
      return { ...item, mode: template.mode, uid: template.uid, gid: template.gid, xattrs: template.xattrs,
        ...(!match ? { type: 'directory', links: item.path ? 3 : 4 } : {}), rawTimes: template.rawTimes };
    });
    for (const directory of libDirectories) {
      const prefix = `${directory}/${privateName}`;
      const copied = immediate.filter(item => item.path === prefix || item.path.startsWith(`${prefix}/`))
        .map(item => ({ ...item, path: item.path === prefix ? '' : item.path.slice(prefix.length + 1) }));
      compareRuntimeTrees(sourceTrees[directory], copied, false);
    }
    if (immediate.length !== 591 || immediate.filter(item => item.type === 'regular').length !== 586) throw new Error('Unexpected populated system_ext node count');
    unmount(ext);
    restoreRawTimes(extImage, timestampTargets, work, 'system-ext');
    fsck(extImage, reports, 'system-ext-persisted');
    const extRead = mount(extImage, path.join(work, 'ext-persisted'));
    const persistedExt = attachRawTimes(extImage, await inventory(extRead), work, 'ext-persisted');
    saveEvidence(evidence, 'system-ext-persisted-inodes', persistedExt);
    for (const directory of libDirectories) {
      const prefix = `${directory}/${privateName}`;
      const persisted = persistedExt.filter(item => item.path === prefix || item.path.startsWith(`${prefix}/`))
        .map(item => ({ ...item, path: item.path === prefix ? '' : item.path.slice(prefix.length + 1) }));
      validateRuntimeTree(persisted, providers.filter(item => item.abi === abiFor(directory)), directory);
      compareRuntimeTrees(sourceTrees[directory], persisted);
    }
    for (const name of ['', 'lib', 'lib64']) {
      const expected = timestampTargets.find(item => item.path === name);
      compareStructuralNode(expected, persistedExt.find(item => item.path === name));
    }
    unmount(extRead);
    unmount(source);

    // No subtree removal is reachable until both ABI copies passed a complete
    // unmounted fsck and persisted raw-inode/content/hardlink comparison.
    const systemImage = path.join(output, 'system.img');
    fs.copyFileSync(images.system, systemImage, fs.constants.COPYFILE_EXCL);
    createdImages.push(systemImage);
    const a = fs.statSync(images.system), b = fs.statSync(systemImage);
    if (a.dev === b.dev && a.ino === b.ino || a.size !== b.size || await fileHash(systemImage) !== RELOCATION_PINS.images.system.sha256) throw new Error('Independent system copy identity differs');
    const writable = mount(systemImage, path.join(work, 'system-write'), true);
    const structural = [];
    for (const directory of libDirectories) {
      const relative = `system/${directory}/${privateName}`;
      const target = confined(writable, relative);
      realDirectory(target);
      removeVerifiedSubtree(target);
      const alias = `/system_ext/${directory}/${privateName}`;
      fs.symlinkSync(alias, target);
      const template = sourceTrees[directory][0];
      setMetadata(target, template, true);
      structural.push({ ...await inodeInfo(target, relative), type: 'symlink', mode: 0o777, links: 1,
        uid: template.uid, gid: template.gid, xattrs: template.xattrs, target: alias, inodeBytes: Buffer.byteLength(alias), rawTimes: template.rawTimes });
    }
    const mountpoint = path.join(writable, 'system_ext');
    fs.mkdirSync(mountpoint);
    setMetadata(mountpoint, sourceByPath.get(''));
    structural.push({ ...await inodeInfo(mountpoint, 'system_ext'), rawTimes: sourceByPath.get('').rawTimes });
    unmount(writable);
    restoreRawTimes(systemImage, [...['', 'system/lib', 'system/lib64'].map(name => sourceByPath.get(name)), ...structural], work, 'system');
    fsck(systemImage, reports, 'system-persisted');
    const projected = mount(systemImage, path.join(work, 'candidate-root'));
    const finalUnderlying = attachRawTimes(systemImage, await inventory(projected), work, 'system-final');
    const systemComparison = verifyUnderlyingSystem(sourceInventory, finalUnderlying);
    for (const expected of structural) compareStructuralNode(expected, finalUnderlying.find(item => item.path === expected.path));
    saveEvidence(evidence, 'candidate-system-full-inodes', finalUnderlying);
    const finalExt = mount(extImage, path.join(projected, 'system_ext'));
    for (const name of ['product', 'vendor', 'odm']) mount(images[name], path.join(projected, name));
    const topology = validateProjectionMounts(mountRecords(), projected);
    const afterProbes = probe(projected, [...paths, ...providers.map(item => item.path.replace(/^\/system\//, '/system_ext/'))], work, 'after');
    saveEvidence(evidence, 'lookup-after', afterProbes);
    const hostLookup = verifyProviderLookups(providers, beforeProbes, afterProbes);
    const linkerModel = vendorLookupComparison(configText, providers, beforeProbes, afterProbes);
    const modelEvidence = saveEvidence(evidence, 'vendor-linker-lookups', linkerModel.evidence);
    const finalDynamic = [];
    for (const before of sourceDynamic) {
      const relocatedPath = before.path.replace(/^\/system\//, '/system_ext/');
      const dynamic = inspectDynamic(confined(finalExt, relocatedPath.slice('/system_ext/'.length)));
      if (!same(dynamic, Object.fromEntries(Object.entries(before).filter(([key]) => key !== 'path')))) throw new Error('Persisted DT_NEEDED/RUNPATH/RPATH/SONAME or ABI changed');
      finalDynamic.push({ ...before, relocatedPath,
        originBefore: path.posix.dirname(before.path), originAfter: path.posix.dirname(relocatedPath),
        originSensitive: [...before.runpath, ...before.rpath].some(value => /\$(?:ORIGIN|\{ORIGIN\})/.test(value)) });
    }
    const finalExtInventory = attachRawTimes(extImage, await inventory(finalExt), work, 'ext-final');
    compareRuntimeTrees(persistedExt, finalExtInventory);
    const dynamicEvidence = saveEvidence(evidence, 'candidate-runtime-dynamic-and-origin-impact', finalDynamic);
    for (const target of [...mounted].reverse()) unmount(target);
    for (const [tag, image] of [['system-final', systemImage], ['system-ext-final', extImage]]) fsck(image, reports, tag);
    const outputs = [];
    for (const [name, image] of [['system', systemImage], ['system_ext', extImage]]) outputs.push({ name, bytes: fs.statSync(image).size,
      sha256: await fileHash(image), partitionSizeBytes: null, avbReserveBytes: null, partitionSizeFinalized: false, avbReady: false });
    const allocation = partitionAllocation({ dynamic: true, group: 'qti_dynamic_partitions', superBytes: 9126805504,
      metadataReserveBytes: 4 * MiB, proposedGroupLimitBytes: 9122611200 }, [...partition.images.filter(item => item.name !== 'system'), ...outputs]);
    if (!allocation.knownImagesFit) throw new Error('Measured provisional images exceed the reserved group capacity');
    result = { status: 'provisional-runtime-relocation-built-content-verified-compatibility-unproved', candidateBuilt: true,
      realRuntimeProviders: 586, providersPerAbi: { 'ELF32-machine40': 293, 'ELF64-machine183': 293 },
      inputSystemRawInventory: sourceEvidence, bundle, systemComparison, hostLookup, topology,
      copiedRuntimeMetadata: { source: 'actual read-only pinned partition system.img; not assembly template metadata',
        allInodeTypesSizesModesOwnersXattrsHardlinksRawTimesPreserved: true, directories: 2, regularFiles: 586,
        persistedVerificationBeforeSubtreeRemoval: true, xattrsIncludeSecurityCapabilityAndSelinux: true },
      structuralDirectories: { addedImageDirectories: ['', 'lib', 'lib64'], templates: ['/', '/system/lib', '/system/lib64'],
        payloadFilesInvented: false, android11FrameworkCopied: false, selinuxPathCompatibilityValidated: false },
      consumerAudit: { ...consumerAudit.summary, postRelocationDynamicBytesPreservedByContentIdentity: true,
        allUnderlyingSystemNodesCompared: true, parentProductVendorOdmIdentical: true,
        movedDynamicRecordsCompared: finalDynamic.length, movedOriginSensitiveRecords: finalDynamic.filter(item => item.originSensitive).length,
        movedDynamicEvidence: dynamicEvidence },
      vendorLinkerModel: { ...linkerModel, evidence: modelEvidence, examples: linkerModel.evidence.slice(0, 6) },
      aliases: libDirectories.map(directory => ({ path: `/system/${directory}/${privateName}`, target: `/system_ext/${directory}/${privateName}` })),
      originalFrameworkQPreserved: true, originalLinkerConfigBytesPreserved: true,
      productVendorOdmModified: false, filesystemCheck: 'passed', outputImages: outputs, allocation,
      mountCleanupPassed: true,
      additionalBlockers: linkerModel.changedIdentityCount ? ['Static [vendor] direct-name lookup identity changed for some comparisons; inspect the full evidence'] : [] };
  } catch (error) { failure = error; }
  finally {
    const cleanupErrors = [];
    for (const target of [...mounted].reverse()) try { unmount(target); } catch (error) { cleanupErrors.push(error.message); }
    if (cleanupErrors.length) failure = new Error(`Mount cleanup failed: ${cleanupErrors.join('; ')}`);
    if (failure && !mounted.size) for (const filename of createdImages) fs.unlinkSync(filename);
  }
  if (failure) throw failure;
  return result;
}

export async function main() {
  requirePartitionRunner(process.env, process.platform, process.getuid?.());
  if (process.env.GITHUB_WORKSPACE !== project || !process.env.RUNNER_TEMP) throw new Error('Expected hosted workspace and runner temporary directory');
  const mode = process.env.RELOCATION_MODE ?? 'static-plan';
  if (!['static-plan', 'build-offline-candidate'].includes(mode)) throw new Error('Unknown relocation mode');
  const reports = path.join(project, 'system-ext-runtime-relocation-reports');
  const evidence = path.join(project, 'system-ext-runtime-relocation-evidence');
  const output = path.join(project, 'system-ext-runtime-relocation-output');
  for (const root of [reports, evidence]) fs.mkdirSync(root);
  const integrity = new Map();
  let result, failure, work, ownedOutput = false;
  const baseResult = { schema: 1, target: 'vayu', android: '10', run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA,
    mode, pins: RELOCATION_PINS, optionSelected: false, candidateBuilt: false, outputImages: [],
    finalAvbReserveBytes: null, finalPartitionSizes: null, ...closed, blockers: [...RELOCATION_BLOCKERS] };
  try {
    const input = realDirectory(path.join(project, 'system-ext-runtime-relocation-input'));
    const partitionFile = independentRegular(confined(input, 'partitions/partition-assembly.json'));
    const systemFile = independentRegular(confined(input, 'system/system-assembly.json'));
    const partitionBytes = readSmallReport(partitionFile), systemBytes = readSmallReport(systemFile);
    integrity.set(partitionFile, RELOCATION_PINS.partitionReportSha256);
    integrity.set(systemFile, RELOCATION_PINS.systemReportSha256);
    let manifest = null;
    if (mode === 'build-offline-candidate') {
      const filename = independentRegular(confined(input, 'partitions/partition-manifest.json'));
      manifest = readSmallReport(filename);
      integrity.set(filename, RELOCATION_PINS.partitionReportSha256);
    }
    const sources = decodePinnedReports(partitionBytes, systemBytes, manifest);
    const sourceReferences = await references(evidence);
    result = { ...baseResult, references: sourceReferences, status: 'static-provenance-plan-raw-ext4-build-required',
      sourceProviders: sources.providers.length, sourceProvidersPerAbi: { 'ELF32-machine40': 293, 'ELF64-machine183': 293 },
      partitionManifestIdentityChecked: manifest !== null, sourceImageOpened: false,
      rawInodeMetadataAvailableFromOldReport: false, outputHashesMeasured: false,
      sourceCachesUsed: false, sourceCachesModified: false };
    if (mode === 'build-offline-candidate') {
      // No workflow cache is restored or changed. Refuse inherited cache paths
      // rather than claim an integrity check of files this invocation did not use.
      if (['.rom-cache', '.compat-input', '.framework-input'].some(name => fs.existsSync(path.join(project, name)))) {
        throw new Error('Relocation job must use pinned component artifacts only, without restored source caches');
      }
      fs.mkdirSync(output);
      ownedOutput = true;
      work = fs.mkdtempSync(path.join(realDirectory(process.env.RUNNER_TEMP), 'vayu-runtime-relocation-'));
      const built = await buildCandidate({ input, output, reports, evidence, work, ...sources, integrity });
      result = { ...result, ...built, sourceImageOpened: true, outputHashesMeasured: true,
        blockers: [...RELOCATION_BLOCKERS, ...(sources.partition.blockers ?? []), ...built.additionalBlockers] };
    }
  } catch (error) { failure = error; }
  finally {
    const checks = [];
    for (const [filename, expectedSha256] of integrity) {
      let actualSha256 = null;
      try { actualSha256 = await fileHash(independentRegular(filename)); } catch (error) { failure ??= error; }
      checks.push({ path: path.relative(project, filename), expectedSha256, sha256: actualSha256, unchanged: actualSha256 === expectedSha256 });
    }
    if (!checks.length || checks.some(item => !item.unchanged)) failure ??= new Error('Source input integrity check failed');
    fs.writeFileSync(path.join(reports, 'source-integrity.json'), JSON.stringify({ unchanged: checks.length > 0 && checks.every(item => item.unchanged),
      checkedAfterFailure: Boolean(failure), files: checks, sourceCachesRestored: false }, null, 2));
    if (failure) {
      // Upload eligibility is false even if cleanup itself failed. Remove only
      // this invocation's images when no mounted descendant remains.
      const mountsRemain = work && mountRecords().some(item => item.target === work || item.target.startsWith(`${work}/`));
      if (ownedOutput && !mountsRemain) for (const name of ['system.img', 'system_ext.img']) {
        const filename = path.join(output, name);
        if (fs.existsSync(filename)) fs.unlinkSync(filename);
      }
      result = { ...baseResult, status: 'blocked-no-component-artifact', error: failure.message.slice(0, 1600),
        blockers: [...RELOCATION_BLOCKERS, failure.message.slice(0, 1600)], outputHashesMeasured: false };
    }
    fs.writeFileSync(path.join(reports, 'system-ext-runtime-relocation.json'), JSON.stringify(result, null, 2));
    if (!failure && result.candidateBuilt) fs.writeFileSync(path.join(output, 'relocation-manifest.json'), JSON.stringify(result, null, 2));
    fs.writeFileSync(path.join(reports, 'summary.md'), '# Provisional private-runtime relocation — DO NOT FLASH\n\n'
      + `Status: ${result.status}. Candidate built: ${result.candidateBuilt}. Target framework: Android 10.\n\n`
      + (result.candidateBuilt ? '586 real providers were copied to a populated ext4 system_ext and strictly checked after persistence before replacing the two original directories with aliases. Exact output hashes are in the report.\n\n'
        : 'No component image is accepted from this mode/result. Old assembly template metadata cannot substitute for raw ext4 inode evidence.\n\n')
      + result.blockers.map(item => `- ${item}`).join('\n') + '\n\nAll full-ROM, AVB, package, flash and device-boot gates remain false.\n');
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `candidate_built=${!failure && result.candidateBuilt}\n`);
    if (failure) fs.writeFileSync(path.join(reports, 'error.txt'), failure.stack ?? failure.message);
  }
  if (failure) throw failure;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.stack ?? error.message); process.exitCode = 1; });
}
