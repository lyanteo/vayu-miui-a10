import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { gzipSync, gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash } from './cache.mjs';
import { extractMember } from './native-audit.mjs';
import { bootHeader, cpioEntries } from './layout-audit.mjs';
import { parseFstab, parseDynamicPartitions } from './boot-path-audit.mjs';
import { planFullOta } from './stream-ota.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const MiB = 1024 * 1024;
const logicalNames = ['system', 'system_ext', 'product', 'vendor', 'odm'];
const times = ['atime', 'mtime', 'ctime', 'crtime'];
const qcomFstabSha256 = 'dd863280d5efc5ede94abda7d7af1589aef39e83fa1e30b69b218282ff7143ca';
const firstStageInitSha256 = '8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f';
const baseZipSha256 = 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339';
const productFeatures = ['ext_attr', 'resize_inode', 'dir_index', 'filetype', 'extent', 'sparse_super',
  'large_file', 'huge_file', 'uninit_bg', 'dir_nlink', 'extra_isize'];

// Report bytes as well as payloads are pinned to the results already reviewed.
export const PARTITION_INPUTS = Object.freeze({
  system: { run: '48008314146', bytes: 4429185024,
    sha256: '9fcf7c5e5423f0fe7405f3d791e8af05bf02d782e0cf315c103589c5b23c548f',
    report: 'system-assembly.json', reportSha256: '5d42aa6c8ae4b86fbd8910a9d3d1126bcaa4bd4a89433a23beabbbca8bb40171' },
  vendor: { run: '48009325230', bytes: 1610612736,
    sha256: '848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7',
    report: 'vendor-assembly.json', reportSha256: '292f27141a49d3fefcddf3c3f24ac2f8bff30bf7593bd5b39001a3c2ac1f7cd6' },
  boot: { run: '48000222985', bytes: 134217728,
    sha256: 'b9d93709445c8b39bb86267973c388e435239f96151952c669484a2dc0776b00',
    report: 'boot-manifest.json', reportSha256: '4a780168acb42efcbc9cde6c2cddab08ff59a5b67b2a8f1c073d25a5a5410ae9' },
});
const revision = '6072de17cd812daf238092695f26a552d3122f8c';
export const MOUNT_REFERENCES = [
  { member: 'init/first_stage_mount.cpp', sha256: '242f5d5138b3a5cc66cd637990610208bedc7a85269f8bd97df0a38637b37bc9' },
  { member: 'init/switch_root.cpp', sha256: 'ccb59f87ecb6f06abdb2a4a0f620cadc79bb19d2f033919c5d9699da32bd92ce' },
  { member: 'fs_mgr/fs_mgr.cpp', sha256: '7432ee9f9510452a655570a699b1326c1e53caaed1d8ed73a31dfda41e2d9b57' },
  { member: 'fs_mgr/fs_mgr_fstab.cpp', sha256: 'b9f125c286641c8e3bb029f1857e200f4761cb395181cf9842c934735d2d3748' },
].map(item => ({ repository: 'https://android.googlesource.com/platform/system/core', revision, ...item }));

export function requirePartitionRunner(env, platform, uid) {
  if (platform !== 'linux' || uid !== 0 || env.GITHUB_ACTIONS !== 'true' || env.RUNNER_OS !== 'Linux'
    || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
    || !/^\d+$/.test(env.GITHUB_RUN_ID ?? '')) {
    throw new Error('Partition assembly requires the root GitHub-hosted Linux runner for lyanteo/vayu-miui-a10');
  }
}

export function validatePartitionSources(plan, roms, reports, runs) {
  if (plan?.target !== 'vayu' || plan.readyToPackage !== false || plan.deviceBootTested !== false
    || plan.experimentalProfile?.dataEncryption !== 'disabled' || plan.experimentalProfile?.selinux !== 'permissive') {
    throw new Error('The blocked experimental vayu project is required');
  }
  const fixed = { donor: ['raphael', '10', 'V12.0.6.0.QFKMIXM', '07255317488e52a0962470a8e2622475'],
    base: ['vayu', '11', 'V12.0.6.0.RJUMIXM', 'eccd7da42b35f027c314b508d4675e31'] };
  const fields = ['device', 'android', 'version', 'md5'];
  for (const [role, values] of Object.entries(fixed)) {
    const selected = roms.filter(item => item.role === role);
    if (selected.length !== 1 || fields.some((key, index) => selected[0][key] !== values[index])) throw new Error('Fixed ROM pair differs');
    for (const report of [reports.system, reports.vendor, ...(role === 'base' ? [reports.boot] : [])]) {
      const source = report === reports.boot ? report?.source : report?.source?.[role];
      if (fields.some((key, index) => source?.[key] !== values[index])) throw new Error('Component ROM provenance differs');
    }
  }
  for (const [name, expected] of Object.entries(PARTITION_INPUTS)) {
    const report = reports[name];
    const state = plan[name === 'boot' ? 'bootCandidate' : `${name}Assembly`];
    const image = name === 'boot' ? report?.boot : report?.image;
    if (runs[name] !== expected.run || report?.schema !== 1 || report.run !== expected.run || state?.run !== expected.run
      || image?.bytes !== expected.bytes || image.sha256 !== expected.sha256
      || state.bytes !== expected.bytes || state.sha256 !== expected.sha256
      || ['readyToPackage', 'readyToFlash', 'deviceBootTested', 'phonePartitionsWritten', 'avbReady'].some(key => report[key] !== false)) {
      throw new Error(`Pinned component identity or closed gates differ: ${name}`);
    }
  }
  if (reports.system.filesystemCheck !== 'passed' || reports.system.originalZipCacheUnchanged !== true
    || reports.system.runtimeFilesInstalled !== 586 || reports.system.sourceZipChecksum?.md5 !== fixed.donor[3]
    || reports.system.sourceZipChecksum?.sha256 !== 'a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56'
    || reports.vendor.filesystemCheck !== 'passed' || reports.vendor.originalCacheUnchanged !== true
    || reports.vendor.rawInodeTimestampsPreserved !== true || reports.vendor.source?.stockArchiveSha256 !== baseZipSha256
    || reports.boot.candidateBootImageBuilt !== true || reports.boot.independentMkbootimg?.bytesMatched !== true) {
    throw new Error('Reviewed filesystem/runtime/cache/boot provenance is incomplete');
  }
}

export function validateLogicalFstab(text) {
  const entries = parseFstab(text);
  const logical = entries.filter(item => item.managerFlags.includes('logical'));
  if (!same(logical.map(item => item.source), logicalNames)) throw new Error('Exact ordered five-partition first-stage fstab required');
  for (const entry of logical) {
    const avb = ['system', 'system_ext', 'product'].includes(entry.source) ? 'avb=vbmeta_system' : 'avb';
    if (entry.mountPoint !== `/${entry.source}` || entry.fsType !== 'ext4' || !entry.mountFlags.includes('ro')
      || !entry.managerFlags.includes('first_stage_mount') || !entry.managerFlags.includes(avb)
      || entry.managerFlags.some(flag => ['nofail', 'formattable'].includes(flag))) throw new Error('Logical mount semantics differ');
  }
  if (entries.some(entry => entry.managerFlags.some(flag => /^(?:fileencryption|metadata_encryption|forceencrypt|encryptable|keydirectory)=/.test(flag)))) {
    throw new Error('Pinned unencrypted candidate fstab required');
  }
  return logical;
}

// This models the pinned AOSP source. It does not claim a Xiaomi binary match.
export function assessDonorLayout(nodes, logical) {
  if (!same(logical.map(item => item.source), logicalNames)) throw new Error('Checked logical fstab required');
  const get = name => nodes.find(item => item.path === name);
  const exactLink = (name, target) => get(name)?.type === 'symlink' && get(name).target === target;
  const productCanBeSeparated = exactLink('/product', '/system/product') && get('/system/product')?.type === 'directory'
    && get('/system')?.type === 'directory' && get('/vendor')?.type === 'directory';
  const blockers = [];
  if (!productCanBeSeparated) blockers.push('Donor product topology differs; product extraction and alias changes are not authorized by this layout');
  if (get('/system_ext')?.type !== 'directory') blockers.push('Donor root /system_ext is absent or not a directory; A11 mkdir after the read-only root switch cannot be relied on to create it');
  blockers.push('No reviewed Android 10 system_ext source exists; embedded product_services is not accepted as a system_ext replacement');
  blockers.push('Pinned AOSP first-stage/fs_mgr behavior has not been proved equivalent to the stock Xiaomi first-stage binary');
  blockers.push('AOSP prefers a device-tree fstab before the ramdisk fallback; actual DT-versus-ramdisk selection is not proved by this audit');
  if (get('/odm')?.type !== 'directory') blockers.push('Donor /odm is not a directory mountpoint');
  return { productCanBeSeparated, nodes,
    sourceReference: { systemMountedThenSwitchedToRoot: true, remainingMountsAfterRootSwitch: true,
      mountWrapperAttemptsSymlinkUnlink: true, unlinkAndMkdirErrorsUnchecked: true,
      readOnlySymlinkMayRemainAndMountCanFollowItsTarget: true, deviceTreeFstabTakesPrecedence: true,
      ramdiskFstabSelectionProven: false, xiaomiBinaryEquivalenceProven: false },
    productPlan: { imageContents: 'exact donor /system/product subtree at product image root',
      rootMountpoint: '/product directory', legacyAlias: '/system/product -> /product',
      existingEmbeddedDirectoryRemovedOnlyAfterVerifiedCopy: true },
    productServicesPlan: { keepEmbedded: true, originalRootAlias: '/product_services -> /system/product_services',
      relocateToSystemExt: false, systemExtEquivalenceProven: false },
    systemExtImageBuilt: false, firstStageMountsValidated: false, blockers };
}

export function partitionAllocation(layout, images) {
  if (layout?.dynamic !== true || layout.group !== 'qti_dynamic_partitions' || layout.superBytes !== 9126805504
    || layout.metadataReserveBytes !== 4 * MiB || layout.proposedGroupLimitBytes !== layout.superBytes - layout.metadataReserveBytes) {
    throw new Error('Reviewed super/group geometry with 4 MiB reserve required');
  }
  const seen = new Set();
  const partitions = images.map(item => {
    if (!logicalNames.includes(item.name) || seen.has(item.name) || !Number.isSafeInteger(item.bytes) || item.bytes <= 0
      || item.bytes % 4096 || !/^[a-f0-9]{64}$/.test(item.sha256 ?? '')) throw new Error('Unique, nonempty, measured partition images required');
    seen.add(item.name);
    return { ...item, allocationBytes: Math.ceil(item.bytes / MiB) * MiB };
  });
  const knownImageBytes = partitions.reduce((sum, item) => sum + item.bytes, 0);
  const knownAllocationBytes = partitions.reduce((sum, item) => sum + item.allocationBytes, 0);
  const groupLimitBytes = layout.proposedGroupLimitBytes;
  const missingImages = logicalNames.filter(name => !seen.has(name));
  return { group: layout.group, superBytes: layout.superBytes, metadataReserveBytes: layout.metadataReserveBytes,
    groupLimitBytes, conservativeAlignmentBytes: MiB, partitions, knownImageBytes, knownAllocationBytes,
    knownImagesFit: knownAllocationBytes <= groupLimitBytes, remainingBytes: groupLimitBytes - knownAllocationBytes,
    missingImages, allFiveImagesMeasured: missingImages.length === 0,
    finalAllocationFeasible: missingImages.length ? null : knownAllocationBytes <= groupLimitBytes,
    liblpGeometryValidated: false, finalPartitionAllocationValidated: false };
}

export function parseRawTimes(text) {
  const result = {};
  for (const key of times) {
    const matches = [...text.matchAll(new RegExp(`^\\s*${key}:\\s+0x([a-f0-9]{8}):([a-f0-9]{8})\\b`, 'gm'))];
    if (matches.length !== 1) throw new Error('Exactly four complete raw ext4 timestamps required');
    result[key] = { seconds: matches[0][1], extra: matches[0][2] };
  }
  return result;
}

export function parseTimeBatch(text, expectedInodes) {
  const records = text.split(/^debugfs:[ \t]+stat <(\d+)>[ \t]*$/m);
  const result = new Map();
  for (let index = 1; index < records.length; index += 2) {
    const inode = Number(records[index]);
    const body = records[index + 1];
    if (!expectedInodes.includes(inode) || result.has(inode) || Number(body.match(/Inode:\s+(\d+)/)?.[1]) !== inode) {
      throw new Error('Unexpected, duplicate or mismatched debugfs inode');
    }
    result.set(inode, parseRawTimes(body));
  }
  if (result.size !== new Set(expectedInodes).size) throw new Error('Incomplete debugfs timestamp batch');
  return result;
}

export function timestampWrites(records) {
  const seen = new Map();
  const commands = [];
  for (const item of records) {
    if (!Number.isInteger(item.inode) || item.inode < 2 || item.inode > 0xffffffff) throw new Error('Invalid ext4 inode number');
    if (seen.has(item.inode)) {
      if (!same(seen.get(item.inode), item.rawTimes)) throw new Error('Conflicting hardlink timestamps');
      continue;
    }
    seen.set(item.inode, item.rawTimes);
    for (const key of times) {
      const value = item.rawTimes?.[key];
      if (!/^[a-f0-9]{8}$/.test(value?.seconds ?? '') || !/^[a-f0-9]{8}$/.test(value?.extra ?? '')) throw new Error('Invalid raw timestamp bits');
      commands.push(`set_inode_field <${item.inode}> ${key}_lo 0x${value.seconds}`,
        `set_inode_field <${item.inode}> ${key}_extra 0x${value.extra}`);
    }
  }
  return commands;
}

export function validateProductTree(entries) {
  if (!entries.length || entries[0].path !== '' || entries[0].type !== 'directory'
    || !entries.some(item => item.type === 'regular' && item.bytes > 0)) throw new Error('A populated donor product directory is required; no empty placeholder');
  const inodes = new Map();
  for (const entry of entries) {
    if (!['regular', 'directory', 'symlink'].includes(entry.type) || (entry.path && entry.path.split('/').some(part => !part || part === '.' || part === '..'))) {
      throw new Error('Unsupported product node or unsafe path');
    }
    if (!entry.xattrs?.['security.selinux']) throw new Error('Every product node needs its donor SELinux xattr');
    if (entry.type !== 'directory') {
      const values = inodes.get(entry.inode) ?? [];
      values.push(entry);
      inodes.set(entry.inode, values);
    }
  }
  for (const values of inodes.values()) {
    if (values.some(item => item.links !== values.length)) throw new Error('Hardlink crosses product boundary; splitting would lose its identity');
  }
}

export function compareTrees(source, candidate, compareTimes = true) {
  if (source.length !== candidate.length || new Set(candidate.map(item => item.path)).size !== candidate.length) throw new Error('Product inventory size or duplicate paths differ');
  const byPath = new Map(candidate.map(item => [item.path, item]));
  const inodeMap = new Map();
  const reverse = new Map();
  for (const before of source) {
    const after = byPath.get(before.path);
    const keys = ['type', 'mode', 'uid', 'gid', 'links', 'xattrs'];
    if (before.type === 'regular') keys.push('bytes', 'sha256');
    if (before.type === 'symlink') keys.push('target');
    if (compareTimes) keys.push('rawTimes');
    if (!after || keys.some(key => !same(before[key], after[key]))) throw new Error(`Persisted product content/metadata/timestamps differ: ${before.path || '/'}`);
    if (before.type !== 'directory') {
      if ((inodeMap.has(before.inode) && inodeMap.get(before.inode) !== after.inode)
        || (reverse.has(after.inode) && reverse.get(after.inode) !== before.inode)) throw new Error('Product hardlink graph differs');
      inodeMap.set(before.inode, after.inode);
      reverse.set(after.inode, before.inode);
    }
  }
}

// Small reports keep field values bounded; complete inventories stay in the
// separate evidence artifact. This is diagnostic only, never an equality gate.
export function treeDifferences(source, candidate, compareTimes = true, limit = 24) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 64) throw new Error('Invalid bounded mismatch limit');
  const keys = ['type', 'mode', 'uid', 'gid', 'links', 'xattrs', 'target', 'bytes', 'sha256', ...(compareTimes ? ['rawTimes'] : [])];
  const bounded = value => {
    const text = JSON.stringify(value ?? null);
    const bytes = Buffer.from(text);
    return bytes.length <= 1024 ? value ?? null : { truncated: true, bytes: bytes.length, sha256: hash(bytes), preview: bytes.subarray(0, 512).toString() };
  };
  const snapshot = item => item ? Object.fromEntries(keys.map(key => [key, bounded(item[key])])) : null;
  const indexed = new Map(candidate.map(item => [item.path, item]));
  const expectedPaths = new Set(source.map(item => item.path));
  const mismatches = [];
  let mismatchCount = 0;
  const add = (name, fields, before, after) => {
    mismatchCount++;
    if (mismatches.length < limit) mismatches.push({ path: bounded(name || '/'), fields,
      sourceInode: before?.inode ?? null, candidateInode: after?.inode ?? null,
      before: snapshot(before), after: snapshot(after) });
  };
  if (indexed.size !== candidate.length) add('/', ['duplicate-candidate-path'], null, null);
  const mapping = new Map();
  const reverse = new Map();
  for (const before of source) {
    const after = indexed.get(before.path);
    const fields = after ? keys.filter(key => !same(before[key], after[key])) : ['missing-candidate-path'];
    if (after && before.type !== 'directory' && after.type !== 'directory') {
      if ((mapping.has(before.inode) && mapping.get(before.inode) !== after.inode)
        || (reverse.has(after.inode) && reverse.get(after.inode) !== before.inode)) fields.push('hardlink-graph');
      mapping.set(before.inode, after.inode);
      reverse.set(after.inode, before.inode);
    }
    if (fields.length) add(before.path, fields, before, after);
  }
  for (const after of candidate) if (!expectedPaths.has(after.path)) add(after.path, ['unexpected-candidate-path'], null, after);
  return { sourceNodes: source.length, candidateNodes: candidate.length, compareTimes, mismatchCount,
    reportedMismatchCount: mismatches.length, truncated: mismatchCount > mismatches.length,
    maxReportedMismatches: limit, maxFieldBytes: 1024, mismatches };
}

// Linux does not provide chmod on symlinks. Correct only observed symlink-mode
// drift on an unmounted independent ext4 copy; all other copy fields must match.
export function symlinkModeCorrections(source, candidate) {
  if (source.length !== candidate.length || new Set(candidate.map(item => item.path)).size !== candidate.length) throw new Error('Cannot correct incomplete or duplicate copy inventories');
  const expected = new Map(source.map(item => [item.path, item]));
  const corrections = [];
  const projected = candidate.map(after => {
    const before = expected.get(after.path);
    if (!before || before.type !== 'symlink' || after.type !== 'symlink' || before.mode === after.mode) return after;
    if (![before.mode, after.mode].every(value => Number.isInteger(value) && value >= 0 && value <= 0o7777)
      || !Number.isInteger(after.inode) || after.inode < 2 || after.inode > 0xffffffff) throw new Error('Invalid symlink inode or permission bits');
    corrections.push({ path: after.path, inode: after.inode, beforeMode: after.mode, donorMode: before.mode,
      rawMode: 0xa000 | before.mode, command: `set_inode_field <${after.inode}> mode 0x${(0xa000 | before.mode).toString(16)}` });
    return { ...after, mode: before.mode };
  });
  // This projection authorizes inode writes, not acceptance of the actual copy.
  // The persisted candidate must later pass the original strict comparison.
  compareTrees(source, projected, false);
  return corrections;
}

function run(command, args, options = {}) {
  return execFileSync(command, args, { encoding: 'utf8', timeout: 300000, maxBuffer: 32 * MiB,
    stdio: ['ignore', 'pipe', 'pipe'], ...options });
}

function regular(filename) {
  const stat = fs.lstatSync(filename);
  if (!stat.isFile() || stat.nlink !== 1) throw new Error(`Expected independent regular input: ${path.basename(filename)}`);
  return filename;
}

function directory(filename) {
  if (!fs.lstatSync(filename).isDirectory()) throw new Error('A real directory, without a symlink, is required');
  return filename;
}

function xattrs(filename) {
  const text = run('getfattr', ['--no-dereference', '--absolute-names', '--dump', '--match=-', '--encoding=hex', '--', filename]);
  const result = {};
  for (const line of text.split('\n').sort()) {
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)=0x((?:[a-f0-9]{2})*)$/);
    if (!match || Object.hasOwn(result, match[1])) throw new Error('Unsupported or duplicate xattr representation');
    result[match[1]] = match[2];
  }
  return result;
}

async function nodeInfo(filename, relative = '') {
  const stat = fs.lstatSync(filename);
  const type = stat.isDirectory() ? 'directory' : stat.isFile() ? 'regular' : stat.isSymbolicLink() ? 'symlink' : 'special';
  if (type === 'special') throw new Error('Special nodes are not accepted in partition content copies');
  return { path: relative, inode: stat.ino, type, mode: stat.mode & 0o7777, uid: stat.uid, gid: stat.gid, links: stat.nlink,
    ...(type === 'regular' ? { bytes: stat.size, sha256: await fileHash(filename) } : {}),
    ...(type === 'symlink' ? { target: fs.readlinkSync(filename) } : {}), xattrs: xattrs(filename) };
}

async function tree(root) {
  directory(root);
  const result = [];
  async function visit(filename, relative) {
    const info = await nodeInfo(filename, relative);
    result.push(info);
    if (info.type === 'directory') {
      for (const name of fs.readdirSync(filename).sort()) await visit(path.join(filename, name), relative ? `${relative}/${name}` : name);
    }
  }
  await visit(root, '');
  return result;
}

function rawTimes(image, entries, work, tag) {
  const ids = [...new Set(entries.map(item => item.inode))];
  if (ids.some(id => !Number.isInteger(id) || id < 2 || id > 0xffffffff)) throw new Error('Invalid mounted ext4 inode');
  const commands = path.join(work, `${tag}-stat.debugfs`);
  fs.writeFileSync(commands, ids.map(id => `stat <${id}>`).join('\n') + '\n', { flag: 'wx' });
  const output = run('debugfs', ['-f', commands, image], { maxBuffer: 128 * MiB });
  const values = parseTimeBatch(output, ids);
  for (const entry of entries) entry.rawTimes = values.get(entry.inode);
  return entries;
}

function restoreTimes(image, entries, work, tag) {
  const commands = path.join(work, `${tag}-restore.debugfs`);
  fs.writeFileSync(commands, timestampWrites(entries).join('\n') + '\n', { flag: 'wx' });
  run('debugfs', ['-w', '-f', commands, image]);
}

function correctSymlinkModes(image, corrections, work, reports, evidence, tag) {
  fs.writeFileSync(path.join(evidence, `${tag}-mode-corrections.json.gz`), gzipSync(Buffer.from(JSON.stringify(corrections))));
  const summary = { corrections: corrections.length, authorization: 'only symlink mode differs; all other copied fields matched strictly',
    verificationPending: true, entries: corrections.slice(0, 24).map(item => ({ ...item, path: item.path.slice(0, 256) })),
    entriesTruncated: corrections.length > 24 };
  fs.writeFileSync(path.join(reports, `${tag}-mode-corrections.json`), JSON.stringify(summary, null, 2));
  if (!corrections.length) return;
  const commands = path.join(work, `${tag}-mode.debugfs`);
  fs.writeFileSync(commands, corrections.map(item => item.command).join('\n') + '\n', { flag: 'wx' });
  const output = run('debugfs', ['-w', '-f', commands, image]);
  fs.writeFileSync(path.join(evidence, `${tag}-mode-debugfs.txt.gz`), gzipSync(Buffer.from(output)));
}

function saveDifferences(reports, evidence, name, source, candidate, compareTimes) {
  saveInventory(evidence, name, candidate);
  const differences = treeDifferences(source, candidate, compareTimes);
  fs.writeFileSync(path.join(reports, `${name}-differences.json`), JSON.stringify(differences, null, 2));
  return differences;
}

function applyMetadata(filename, template) {
  fs.lchownSync(filename, template.uid, template.gid);
  if (template.type !== 'symlink') fs.chmodSync(filename, template.mode);
  for (const key of Object.keys(xattrs(filename))) {
    if (!Object.hasOwn(template.xattrs, key)) run('setfattr', ['--no-dereference', '-x', key, '--', filename]);
  }
  for (const [key, value] of Object.entries(template.xattrs)) run('setfattr', ['--no-dereference', '-n', key, '-v', `0x${value}`, '--', filename]);
}

function fsck(image, reportRoot, tag) {
  const result = spawnSync('e2fsck', ['-f', '-n', image], { encoding: 'utf8', timeout: 300000, maxBuffer: 8 * MiB });
  fs.writeFileSync(path.join(reportRoot, `${tag}-e2fsck.txt`), `${result.stdout ?? ''}${result.stderr ?? ''}`);
  if (result.error || result.status !== 0) throw result.error ?? new Error(`Read-only e2fsck failed: ${tag} (${result.status})`);
}

async function independentCopy(source, target, expectedHash) {
  regular(source);
  fs.copyFileSync(source, target, fs.constants.COPYFILE_EXCL);
  const a = fs.statSync(source);
  const b = fs.statSync(target);
  if ((a.dev === b.dev && a.ino === b.ino) || a.size !== b.size || await fileHash(target) !== expectedHash) throw new Error('Independent image copy differs');
}

async function references(reports) {
  for (const item of MOUNT_REFERENCES) {
    const encoded = run('curl', ['--fail', '--location', '--retry', '3', '--max-time', '90', '--silent', '--show-error',
      `${item.repository}/+/${item.revision}/${item.member}?format=TEXT`]);
    const bytes = Buffer.from(encoded, 'base64');
    if (hash(bytes) !== item.sha256) throw new Error(`Pinned first-stage reference differs: ${item.member}`);
    fs.writeFileSync(path.join(reports, item.member.replaceAll('/', '_')), bytes);
  }
}

function bootFstab(filename) {
  const bytes = fs.readFileSync(regular(filename));
  const header = bootHeader(bytes);
  if (header.headerVersion !== 2) throw new Error('Pinned boot v2 required');
  const ramdisk = bytes.subarray(header.ramdiskOffset, header.ramdiskOffset + header.ramdiskSize);
  const entries = cpioEntries(gunzipSync(ramdisk, { maxOutputLength: 16 * MiB }));
  const read = name => {
    const values = entries.filter(item => item.name === name && (item.mode & 0xf000) === 0x8000);
    if (values.length !== 1) throw new Error(`Exactly one regular ramdisk ${name} required`);
    return values[0].bytes;
  };
  const init = read('init');
  const fstab = read('fstab.qcom');
  if (hash(init) !== firstStageInitSha256 || hash(fstab) !== qcomFstabSha256) throw new Error('First-stage init or candidate fstab hash differs');
  return { text: fstab.toString(), logical: validateLogicalFstab(fstab.toString()),
    initSha256: hash(init), fstabSha256: hash(fstab), firstStageBinaryEquivalenceProven: false };
}

function layoutNodes(root) {
  return ['/system', '/vendor', '/odm', '/product', '/system/product', '/product_services', '/system/product_services',
    '/system_ext', '/system/system_ext'].map(member => {
    // All parents here are fixed directories; never resolve Android absolute symlinks on the runner.
    const filename = path.join(root, member.slice(1));
    let stat;
    try { stat = fs.lstatSync(filename); } catch (error) { if (error.code === 'ENOENT') return { path: member, type: 'missing' }; throw error; }
    return { path: member, type: stat.isDirectory() ? 'directory' : stat.isSymbolicLink() ? 'symlink' : 'other',
      ...(stat.isSymbolicLink() ? { target: fs.readlinkSync(filename) } : {}) };
  });
}

function treeSummary(entries) {
  return { nodes: entries.length, files: entries.filter(item => item.type === 'regular').length,
    symlinks: entries.filter(item => item.type === 'symlink').length,
    contentBytes: entries.reduce((sum, item) => sum + (item.bytes ?? 0), 0),
    inventorySha256: hash(Buffer.from(JSON.stringify(entries))) };
}

function saveInventory(evidence, name, entries) {
  fs.writeFileSync(path.join(evidence, `${name}.json.gz`), gzipSync(Buffer.from(JSON.stringify(entries))));
  return treeSummary(entries);
}

function removePrivateTree(filename) {
  const stat = fs.lstatSync(filename);
  if (stat.isDirectory()) {
    for (const name of fs.readdirSync(filename)) removePrivateTree(path.join(filename, name));
    fs.rmdirSync(filename);
  } else fs.unlinkSync(filename);
}

async function main() {
  requirePartitionRunner(process.env, process.platform, process.getuid?.());
  if (process.env.GITHUB_WORKSPACE !== project || !process.env.RUNNER_TEMP) throw new Error('Expected GitHub workspace and runner temporary directory');
  directory(project);
  directory(process.env.RUNNER_TEMP);
  const reportRoot = path.join(project, 'partition-assembly-reports');
  const output = path.join(project, 'partition-assembly-output');
  const evidence = path.join(project, 'partition-assembly-evidence');
  fs.mkdirSync(reportRoot);
  fs.mkdirSync(output);
  fs.mkdirSync(evidence);
  const input = directory(path.join(project, 'partition-assembly-input'));
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const reports = {};
  const sourceFiles = new Map();
  const sourceImages = {};
  for (const [name, expected] of Object.entries(PARTITION_INPUTS)) {
    const root = directory(path.join(input, name));
    const metadata = regular(path.join(root, expected.report));
    if (fs.statSync(metadata).size > 2 * MiB) throw new Error('Oversized source report');
    const bytes = fs.readFileSync(metadata);
    if (hash(bytes) !== expected.reportSha256) throw new Error(`Pinned source report differs: ${name}`);
    reports[name] = JSON.parse(bytes);
    sourceFiles.set(metadata, expected.reportSha256);
    fs.writeFileSync(path.join(reportRoot, `source-${name}.json`), bytes);
    const image = regular(path.join(root, `${name}.img`));
    if (fs.statSync(image).size !== expected.bytes || await fileHash(image) !== expected.sha256) throw new Error(`Pinned input image differs: ${name}`);
    sourceFiles.set(image, expected.sha256);
    sourceImages[name] = image;
  }
  validatePartitionSources(plan, roms, reports, Object.fromEntries(Object.keys(PARTITION_INPUTS).map(name => [name, process.env[`${name.toUpperCase()}_RUN_ID`]])));
  const base = roms.find(item => item.role === 'base');
  directory(path.join(project, '.rom-cache'));
  directory(path.join(project, '.rom-cache/roms'));
  const archive = regular(path.join(project, '.rom-cache/roms', `${base.md5}.zip`));
  const checksum = await checkChecksum(archive, base.md5);
  if (checksum.sha256 !== baseZipSha256) throw new Error('Stock base ZIP SHA-256 differs from reviewed provenance');
  sourceFiles.set(archive, checksum.sha256);
  const work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'vayu-partition-assembly-'));
  const mounted = new Set();
  let complete = false;
  let failure;
  const mount = (image, name, writable = false) => {
    const target = path.join(work, name);
    if (!fs.existsSync(target)) fs.mkdirSync(target);
    directory(target);
    run('mount', ['-t', 'ext4', '-o', `${writable ? 'rw' : 'ro,noload'},loop,noatime,nodiratime,nodev,nosuid,noexec`, image, target]);
    mounted.add(target);
    return target;
  };
  const unmount = target => { run('umount', [target]); mounted.delete(target); };
  try {
    await references(reportRoot);
    const boot = bootFstab(sourceImages.boot);
    const zipMember = member => run('unzip', ['-p', archive, member], { maxBuffer: MiB });
    const dynamic = parseDynamicPartitions(zipMember('dynamic_partitions_op_list'));
    const stockOdm = dynamic.partitions.find(item => item.name === 'odm');
    const stockSystemExt = dynamic.partitions.find(item => item.name === 'system_ext');
    if (stockOdm?.bytes !== 1179648 || stockSystemExt?.bytes !== 320176128) throw new Error('Pinned ODM/system_ext stock allocation differs');
    const space = fs.statfsSync(output);
    if (space.bavail * space.bsize < PARTITION_INPUTS.system.bytes + PARTITION_INPUTS.vendor.bytes + stockSystemExt.bytes + 512 * MiB) {
      throw new Error('Insufficient runner space for independent image copies');
    }
    const images = {};
    for (const name of ['system', 'vendor']) {
      images[name] = path.join(output, `${name}.img`);
      await independentCopy(sourceImages[name], images[name], PARTITION_INPUTS[name].sha256);
      fsck(images[name], reportRoot, `${name}-before`);
    }
    const sourceHeader = run('dumpe2fs', ['-h', images.system]);
    if (/^Filesystem features:.*\bshared_blocks\b/m.test(sourceHeader)) throw new Error('Unexpected shared blocks in the already assembled system component');
    fs.writeFileSync(path.join(reportRoot, 'system-source-filesystem.txt'), sourceHeader);
    const system = mount(images.system, 'system-read');
    directory(path.join(system, 'system'));
    const nodes = layoutNodes(system);
    const topology = assessDonorLayout(nodes, boot.logical);
    const blockers = [...topology.blockers];
    const donorOdm = nodes.find(item => item.path === '/odm')?.type === 'directory' ? await tree(path.join(system, 'odm')) : [];
    const donorOdmSummary = saveInventory(evidence, 'donor-embedded-odm', donorOdm);
    if (donorOdm.length > 1) blockers.push('Stock ODM would hide nonempty donor /odm contents; explicit reconciliation is required');
    const services = nodes.find(item => item.path === '/system/product_services')?.type === 'directory'
      ? rawTimes(images.system, await tree(path.join(system, 'system/product_services')), work, 'product-services-source') : [];
    const servicesSummary = saveInventory(evidence, 'donor-product-services', services);
    const parentMetadata = rawTimes(images.system, [await nodeInfo(system), await nodeInfo(path.join(system, 'system'), 'system')], work, 'system-parents');
    const protectedFiles = [...reports.system.protectedFrameworkFiles.map(item => ({ path: `system/${item.name}`, sha256: item.sha256 })),
      ...reports.system.changes.map(item => ({ path: item.path.slice(1), sha256: item.sha256 })),
      { path: 'system/etc/ld.config.30.txt', sha256: reports.system.linkerConfig.sha256 }];
    const assertProtected = async root => {
      for (const item of protectedFiles) {
        const parts = item.path.split('/');
        let filename = root;
        for (const part of parts) {
          if (!part || ['.', '..'].includes(part)) throw new Error('Unsafe protected source path');
          filename = path.join(filename, part);
          if (fs.lstatSync(filename).isSymbolicLink()) throw new Error('Protected framework path contains a symlink');
        }
        if (await fileHash(filename) !== item.sha256) throw new Error(`Protected framework/runtime file differs: ${item.path}`);
      }
    };
    await assertProtected(system);
    let productSummary = null;
    let productMetadataPreserved = false;
    let productMountpointsAdapted = false;
    let expectedAliases = [];
    if (topology.productCanBeSeparated) {
      const sourceRoot = path.join(system, 'system/product');
      const productTree = rawTimes(images.system, await tree(sourceRoot), work, 'product-source');
      validateProductTree(productTree);
      const alias = rawTimes(images.system, [await nodeInfo(path.join(system, 'product'))], work, 'product-alias')[0];
      saveInventory(evidence, 'product-source', productTree);
      const productBytes = Math.ceil((productTree.reduce((sum, item) => sum + (item.bytes ?? 0), 0) + productTree.length * 8192 + 128 * MiB) / MiB) * MiB;
      const available = fs.statfsSync(output);
      if (available.bavail * available.bsize < productBytes + stockSystemExt.bytes + 256 * MiB) throw new Error('Insufficient runner space for populated product plus stock control');
      const sourceFeatures = sourceHeader.match(/^Filesystem features:\s+(.+)$/m)?.[1].trim().split(/\s+/);
      if (!sourceFeatures || productFeatures.some(item => !sourceFeatures.includes(item))) throw new Error('New product features are not a subset of donor ext4 features');
      images.product = path.join(output, 'product.img');
      const fd = fs.openSync(images.product, 'wx');
      try { fs.ftruncateSync(fd, productBytes); } finally { fs.closeSync(fd); }
      run('mke2fs', ['-t', 'ext4', '-F', '-b', '4096', '-I', '256', '-m', '0', '-L', 'product',
        '-N', String(Math.max(4096, Math.ceil((productTree.length + 1024) / 4096) * 4096)),
        '-O', `none,${productFeatures.join(',')}`, '-E', 'lazy_itable_init=0', images.product]);
      const product = mount(images.product, 'product-write', true);
      // The mke2fs-created directory is our own empty node, not a donor file.
      fs.rmdirSync(path.join(product, 'lost+found'));
      run('cp', ['--archive', '--preserve=all', '--no-dereference', '--', `${sourceRoot}/.`, product], { timeout: 600000 });
      const copied = await tree(product);
      saveDifferences(reportRoot, evidence, 'product-copied-immediate', productTree, copied, false);
      const modeCorrections = symlinkModeCorrections(productTree, copied);
      unmount(product);
      correctSymlinkModes(images.product, modeCorrections, work, reportRoot, evidence, 'product-copy');
      restoreTimes(images.product, copied.map(item => ({ ...item, rawTimes: productTree.find(source => source.path === item.path).rawTimes })), work, 'product');
      fsck(images.product, reportRoot, 'product-after');
      const persisted = mount(images.product, 'product-read');
      const persistedTree = rawTimes(images.product, await tree(persisted), work, 'product-persisted');
      saveDifferences(reportRoot, evidence, 'product-persisted-checked', productTree, persistedTree, true);
      compareTrees(productTree, persistedTree);
      productSummary = saveInventory(evidence, 'product-persisted', persistedTree);
      productMetadataPreserved = true;
      unmount(persisted);
      unmount(system);
      const writableSystem = mount(images.system, 'system-write', true);
      // Exact, reviewed path on a new independent image. Never follow Android symlinks.
      const embedded = path.join(writableSystem, 'system/product');
      const rootAlias = path.join(writableSystem, 'product');
      directory(embedded);
      if (!fs.lstatSync(rootAlias).isSymbolicLink() || fs.readlinkSync(rootAlias) !== '/system/product') throw new Error('Product alias drift before modification');
      removePrivateTree(embedded);
      fs.unlinkSync(rootAlias);
      fs.mkdirSync(rootAlias);
      applyMetadata(rootAlias, productTree[0]);
      fs.symlinkSync('/product', embedded);
      applyMetadata(embedded, alias);
      const rootNode = await nodeInfo(rootAlias);
      const aliasNode = await nodeInfo(embedded);
      expectedAliases = [{ ...productTree[0], type: 'directory' }, { ...alias, target: '/product' }];
      const expectedLegacyAlias = [{ ...alias, path: 'system/product', target: '/product' }];
      const actualLegacyAlias = [{ ...aliasNode, path: 'system/product' }];
      saveDifferences(reportRoot, evidence, 'legacy-product-alias-immediate', expectedLegacyAlias, actualLegacyAlias, false);
      const aliasModeCorrections = symlinkModeCorrections(expectedLegacyAlias, actualLegacyAlias);
      unmount(writableSystem);
      correctSymlinkModes(images.system, aliasModeCorrections, work, reportRoot, evidence, 'legacy-product-alias');
      restoreTimes(images.system, [...parentMetadata, { ...rootNode, rawTimes: productTree[0].rawTimes },
        { ...aliasNode, rawTimes: alias.rawTimes }], work, 'system');
      fsck(images.system, reportRoot, 'system-after');
      productMountpointsAdapted = true;
      blockers.push('Product canonical paths now resolve under /product; complete ROM namespace/path-consumer validation must use this candidate layout');
    } else unmount(system);
    const finalSystem = mount(images.system, 'system-final');
    await assertProtected(finalSystem);
    const finalNodes = layoutNodes(finalSystem);
    if (!same(nodes.filter(item => ['/product_services', '/system/product_services', '/vendor', '/odm'].includes(item.path)),
      finalNodes.filter(item => ['/product_services', '/system/product_services', '/vendor', '/odm'].includes(item.path)))) {
      throw new Error('Unrelated donor aliases or mountpoint types changed');
    }
    if (productMountpointsAdapted && (finalNodes.find(item => item.path === '/product')?.type !== 'directory'
      || finalNodes.find(item => item.path === '/system/product')?.target !== '/product'
      || fs.readdirSync(path.join(finalSystem, 'product')).length)) throw new Error('Product mountpoint/legacy alias adaptation differs');
    const finalParents = rawTimes(images.system, [await nodeInfo(finalSystem), await nodeInfo(path.join(finalSystem, 'system'), 'system')], work, 'system-final-parents');
    for (const [index, before] of parentMetadata.entries()) {
      const after = finalParents[index];
      if (['mode', 'uid', 'gid', 'xattrs', 'rawTimes'].some(key => !same(before[key], after[key]))) throw new Error('System parent metadata/timestamps differ');
    }
    if (services.length) {
      const finalServices = rawTimes(images.system, await tree(path.join(finalSystem, 'system/product_services')), work, 'product-services-final');
      compareTrees(services, finalServices);
    }
    const rootAliasAfter = productMountpointsAdapted ? rawTimes(images.system, [await nodeInfo(path.join(finalSystem, 'product')),
      await nodeInfo(path.join(finalSystem, 'system/product'))], work, 'final-product-aliases') : [];
    saveInventory(evidence, 'final-product-mountpoints', rootAliasAfter);
    for (const [index, expected] of expectedAliases.entries()) {
      const actual = rootAliasAfter[index];
      if (['type', 'mode', 'uid', 'gid', 'xattrs', 'rawTimes', ...(expected.type === 'symlink' ? ['target'] : [])]
        .some(key => !same(expected[key], actual[key]))) throw new Error('Product directory or legacy symlink metadata/timestamps differ');
    }
    unmount(finalSystem);
    const vendor = mount(images.vendor, 'vendor-read');
    directory(path.join(vendor, 'etc'));
    const vendorFstab = fs.readFileSync(regular(path.join(vendor, 'etc/fstab.qcom')));
    if (hash(vendorFstab) !== boot.fstabSha256 || vendorFstab.toString() !== boot.text) throw new Error('Ramdisk/vendor fstab bytes differ');
    unmount(vendor);
    if (await fileHash(images.vendor) !== PARTITION_INPUTS.vendor.sha256) throw new Error('Read-only vendor inspection changed its image');
    const stock = {};
    for (const name of ['odm', 'system_ext']) {
      const transfer = zipMember(`${name}.transfer.list`);
      const expectedBytes = name === 'odm' ? stockOdm.bytes : stockSystemExt.bytes;
      if (planFullOta(transfer).imageBytes !== expectedBytes) throw new Error('Stock transfer-list bounds differ');
      const image = path.join(work, `stock-${name}.img`);
      await extractMember(archive, `${name}.new.dat.br`, image, transfer);
      const imageSha256 = await fileHash(image);
      fsck(image, reportRoot, `stock-${name}`);
      const content = mount(image, `stock-${name}-read`);
      const inventory = await tree(content);
      stock[name] = { source: 'selected stock vayu Android 11 ZIP', bytes: expectedBytes, sha256: imageSha256,
        ...saveInventory(evidence, `stock-${name}`, inventory),
        rootEntries: fs.readdirSync(content).sort(), files: inventory.filter(item => item.type === 'regular').length,
        configurationFiles: inventory.filter(item => item.type === 'regular' && /(?:build\.prop|fstab[^/]*|\.rc|\.xml|_contexts|\.cil)$/.test(item.path))
          .slice(0, 60).map(({ path: member, sha256 }) => ({ path: member, sha256 })),
        usedAsAndroid10SystemExt: false, frameworkCompatibilityValidated: false };
      const buildProp = inventory.find(item => item.path === 'build.prop' && item.type === 'regular');
      stock[name].buildVersionLines = buildProp ? fs.readFileSync(path.join(content, 'build.prop'), 'utf8').split('\n')
        .filter(line => /^ro\.[A-Za-z0-9_.]+(?:version\.(?:sdk|release)|fingerprint)=/.test(line)).slice(0, 20) : [];
      unmount(content);
      if (await fileHash(image) !== imageSha256) throw new Error('Read-only stock control image changed');
      if (name === 'odm') {
        images.odm = path.join(output, 'odm.img');
        await independentCopy(image, images.odm, imageSha256);
      }
    }
    blockers.push('ODM retains the complete stock vayu hardware content and opaque AVB tail; its Android 10 framework compatibility is unvalidated');
    const imageEntries = [];
    for (const [name, filename] of Object.entries(images)) {
      fsck(filename, reportRoot, `${name}-final`);
      imageEntries.push({ name, bytes: fs.statSync(filename).size, sha256: await fileHash(filename),
        source: name === 'product' ? 'populated donor /system/product' : name === 'odm' ? 'stock hardware ODM without edits' : `pinned ${name} component`,
        partitionSizeBytes: null, avbReserveBytes: null, partitionSizeFinalized: false, avbReady: false });
    }
    const allocation = partitionAllocation(plan.partitionLayout, imageEntries);
    if (!allocation.knownImagesFit) blockers.push('Measured known partition candidates exceed the proposed group capacity');
    const report = { schema: 1, run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA,
      target: 'vayu', android: '10', artifact: 'vayu-a10-partition-components-not-flashable',
      status: 'partial-partition-candidates-prepared-with-explicit-blockers', source: { base, donor: roms.find(item => item.role === 'donor'),
        components: PARTITION_INPUTS, stockZipChecksum: checksum, references: MOUNT_REFERENCES },
      firstStage: { ...boot, text: undefined, referenceModel: topology.sourceReference, mountsExecuted: false },
      originalTopology: topology, candidateTopology: finalNodes, product: { built: Boolean(images.product),
        source: '/system/product', rootMountpoint: '/product', legacyAlias: '/system/product -> /product',
        productMountpointsAdapted, allXattrsModesOwnersHardlinksPreserved: productMetadataPreserved,
        allFourRawTimestampFieldsPreserved: productMetadataPreserved, filesystemCheck: images.product ? 'passed' : 'not-built', ...productSummary },
      productServices: { ...servicesSummary, embeddedDirectoryPresent: services.length > 0,
        keptEmbeddedAndUnchanged: services.length > 0, rootAliasUnchanged: true, usedAsSystemExt: false },
      odm: { ...stock.odm, donorUnderlyingContent: donorOdmSummary, entireStockHardwareImageRetained: true, mergedWithDonor: false },
      rejectedSystemExtControl: stock.system_ext, allocation, protectedFrameworkAndRuntimeFilesVerified: protectedFiles.length,
      vendorBytesUnchanged: true, ramdiskVendorFstabsIdentical: true, sourceCachesAndArtifactsUnchanged: true,
      images: imageEntries, missingFinalLogicalImages: allocation.missingImages, blockers,
      systemExtImageBuilt: false, firstStageMountsValidated: false, finalPartitionAllocationValidated: false,
      completeRomAssembled: false, namespaceValidated: false, binderDriverIpcTested: false, vintfValidated: false,
      selinuxPolicyAdapted: false, neverallowFailuresResolved: false, avbReady: false,
      permissiveBootValidated: false, unencryptedDataBootValidated: false, safeBootPathValidated: false,
      readyToPackage: false, readyToFlash: false, deviceBootTested: false, installerIncluded: false,
      phonePartitionsWritten: false, currentPhoneSelinuxChanged: false, romInitExecuted: false, bootImageModified: false };
    fs.writeFileSync(path.join(reportRoot, 'partition-assembly.json'), JSON.stringify(report, null, 2));
    fs.writeFileSync(path.join(output, 'partition-manifest.json'), JSON.stringify(report, null, 2));
    fs.writeFileSync(path.join(reportRoot, 'summary.md'), '# Partial offline partition assembly — DO NOT FLASH\n\n'
      + `Prepared ${imageEntries.map(item => item.name).join(', ')} candidates. Product is populated from the donor subtree and checked for content, all xattrs, mode/owner, hardlinks and raw timestamps. product_services stays embedded. Full stock hardware ODM is retained without rewriting properties or policy.\n\n`
      + `Known allocation: ${allocation.knownAllocationBytes} / ${allocation.groupLimitBytes} bytes; remaining ${allocation.remainingBytes}. Missing: ${allocation.missingImages.join(', ') || 'none'}. This is a capacity bound, not a completed five-image or liblp validation.\n\n`
      + blockers.map(item => `- ${item}`).join('\n') + '\n\nAll full-ROM, package, flash and device-boot gates remain false. No ROM init, updater or phone partition operation was executed.\n');
    complete = true;
  } catch (error) { failure = error; }
  finally {
    const cleanupErrors = [];
    for (const target of [...mounted].reverse()) {
      try { unmount(target); } catch (error) { cleanupErrors.push(error.message); }
    }
    const integrity = [];
    for (const [filename, expected] of sourceFiles) {
      let actual;
      try { actual = await fileHash(regular(filename)); } catch (error) { cleanupErrors.push(error.message); }
      integrity.push({ input: path.relative(project, filename), expectedSha256: expected, sha256: actual ?? null, unchanged: actual === expected });
    }
    const unchanged = integrity.every(item => item.unchanged);
    fs.writeFileSync(path.join(reportRoot, 'source-integrity.json'), JSON.stringify({ unchanged, checkedAfterFailure: !complete, files: integrity, cleanupErrors }, null, 2));
    if (!unchanged || cleanupErrors.length) {
      complete = false;
      failure = new Error(`Input integrity or mount cleanup failed: ${cleanupErrors.join('; ')}`);
      fs.rmSync(path.join(reportRoot, 'partition-assembly.json'), { force: true });
      fs.writeFileSync(path.join(reportRoot, 'summary.md'), '# Partition assembly failed\n\nInput integrity or mount cleanup did not pass. See source-integrity.json and error.txt; no candidate may be accepted from this run.\n');
    }
    if (!mounted.size) fs.rmSync(work, { recursive: true, force: true });
    if (!complete && !mounted.size) {
      // Only files created by this invocation are eligible for removal.
      for (const name of ['system', 'vendor', 'product', 'odm']) fs.rmSync(path.join(output, `${name}.img`), { force: true });
      fs.rmSync(path.join(output, 'partition-manifest.json'), { force: true });
    }
  }
  if (failure) throw failure;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const reports = path.join(project, 'partition-assembly-reports');
    if (process.platform === 'linux' && process.env.GITHUB_ACTIONS === 'true' && fs.existsSync(reports)) fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.stack ?? error.message);
    process.exitCode = 1;
  });
}
