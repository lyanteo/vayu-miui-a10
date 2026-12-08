import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { splitBootV2 } from './build-boot-candidate.mjs';
import { cpioEntries } from './layout-audit.mjs';
import { parseFstab } from './boot-path-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const owned = path.join(project, 'compat/first-stage-dt-audit');
export const DT_PINS = Object.freeze(JSON.parse(fs.readFileSync(path.join(owned, 'pins.json'))));
const MiB = 1024 ** 2;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const uint = n => Number.isSafeInteger(n) && n >= 0;
export const DT_LIMITS = Object.freeze({ trees: 256, treeBytes: 16 * MiB, dtbBytes: 32 * MiB,
  cpioBytes: 16 * MiB, nativeBytes: 48 * MiB, evidenceBytes: 160 * MiB, reportBytes: 512 * 1024,
  sourceBytes: MiB, responseBytes: 2 * MiB, archiveBytes: 8 * 1024 ** 3, hostToolBytes: 64 * MiB });
export const DT_CLOSED_GATES = Object.freeze({ actualDtSelectionKnown: false, overlaysApplied: false,
  actualFstabSelectionKnown: false, xiaomiBinaryEquivalenceProven: false,
  firstStageHandoffProven: false, donorEntryDispatchProven: false,
  cmdlineToEnforcementArgumentProven: false, kernelAndPolicyAcceptanceProven: false,
  firstStageMountsValidated: false, permissiveBootValidated: false, unencryptedDataBootValidated: false,
  avbReady: false, binderValidated: false, vintfValidated: false, selinuxValidated: false,
  readyToPackage: false, readyToFlash: false, deviceBootTested: false,
  romInitExecuted: false, androidMountExecuted: false, androidExecExecuted: false,
  rebootExecuted: false, policyWritten: false, phonePartitionsRead: false, phonePartitionsWritten: false,
  currentPhoneSelinuxChanged: false, candidateImagesCreated: false, installerIncluded: false,
  initExecuted: false, kernelExecuted: false, androidFrameworkExecuted: false,
  sourceFunctionsExecuted: false, nativeSourceReplayImplemented: false });

export function requireDtRunner(env = process.env, platform = process.platform, arch = process.arch, workspace = project) {
  if (platform !== 'linux' || arch !== 'x64' || env.GITHUB_ACTIONS !== 'true' || env.RUNNER_OS !== 'Linux'
    || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.GITHUB_REPOSITORY !== DT_PINS.repository
    || env.GITHUB_WORKSPACE !== workspace || !path.isAbsolute(workspace) || path.normalize(workspace) !== workspace
    || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID ?? '') || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT ?? '')
    || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '') || !path.isAbsolute(env.RUNNER_TEMP ?? '')
    || path.normalize(env.RUNNER_TEMP) !== env.RUNNER_TEMP) {
    throw new Error('Exact repository/workspace and GitHub-hosted x86_64 Linux required before side effects');
  }
}
export function validateDtProject(roms, plan) {
  if (!Array.isArray(roms) || roms.length !== 2) throw new Error('Exact selected Q/R ROM pair required');
  for (const [role, expected] of [['base', DT_PINS.base], ['donor', DT_PINS.donor]]) {
    const rows = roms.filter(row => row.role === role);
    if (rows.length !== 1 || ['device', 'android', 'version', 'md5'].some(k => rows[0][k] !== expected[k])) {
      throw new Error('Exact selected Q/R ROM pair required');
    }
  }
  if (plan.target !== 'vayu' || ['readyToPackage', 'readyToFlash', 'deviceBootTested'].some(k => plan[k] !== false)
    || plan.experimentalProfile?.dataEncryption !== 'disabled' || plan.experimentalProfile?.selinux !== 'permissive') {
    throw new Error('Reviewed offline profile and closed project gates required');
  }
}
function range(offset, length, limit, label) {
  if (!uint(offset) || !uint(length) || offset > limit || length > limit - offset) throw new Error(`Out-of-bounds ${label}`);
}
function nonoverlap(ranges, allowShared = false) {
  const sorted = [...ranges].filter(r => r.size).sort((a, b) => a.offset - b.offset || a.size - b.size);
  for (let i = 1; i < sorted.length; i++) {
    const a = sorted[i - 1], b = sorted[i];
    if (b.offset < a.offset + a.size && !(allowShared && a.offset === b.offset && a.size === b.size)) {
      throw new Error(`Overlapping ranges: ${a.name}/${b.name}`);
    }
  }
}

// This is a framing check only. fdt_check_full is independently required before property reads.
export function fdtFrame(bytes, offset = 0, available = bytes.length - offset) {
  range(offset, available, bytes.length, 'FDT container');
  if (available < 40 || bytes.readUInt32BE(offset) !== 0xd00dfeed) throw new Error('FDT header missing at declared boundary');
  const get = at => bytes.readUInt32BE(offset + at);
  const header = { totalsize: get(4), structureOffset: get(8), stringsOffset: get(12), reserveOffset: get(16),
    version: get(20), lastCompatibleVersion: get(24), bootCpuId: get(28), stringsBytes: get(32), structureBytes: get(36) };
  if (header.version !== 17 || header.lastCompatibleVersion > 17 || header.lastCompatibleVersion < 16) {
    throw new Error('Unsupported FDT version; only complete v17 framing is implemented');
  }
  if (header.totalsize < 56 || header.totalsize > DT_LIMITS.treeBytes || header.totalsize > available
    || header.structureOffset % 4 || header.structureBytes % 4 || header.reserveOffset % 8) throw new Error('Invalid FDT size or alignment');
  const regions = [{ name: 'header', offset: 0, size: 40 }];
  for (const [name, start, size] of [['structure', header.structureOffset, header.structureBytes],
    ['strings', header.stringsOffset, header.stringsBytes]]) {
    range(start, size, header.totalsize, `FDT ${name}`);
    if (start < 40) throw new Error('FDT block overlaps header');
    regions.push({ name, offset: start, size });
  }
  let end = header.reserveOffset;
  if (end < 40) throw new Error('FDT reserve map overlaps header');
  for (let count = 0; ; count++) {
    if (count > 65536) throw new Error('FDT reserve map budget');
    range(end, 16, header.totalsize, 'FDT reserve map');
    const address = bytes.readBigUInt64BE(offset + end), size = bytes.readBigUInt64BE(offset + end + 8);
    end += 16;
    if (!address && !size) break;
    if (address + size > (1n << 64n) - 1n) throw new Error('FDT reserve map overflow');
  }
  header.reserveBytes = end - header.reserveOffset;
  regions.push({ name: 'reserve', offset: header.reserveOffset, size: header.reserveBytes });
  nonoverlap(regions);
  return header;
}
export function splitDtbSequence(bytes) {
  if (!bytes.length || bytes.length > DT_LIMITS.dtbBytes) throw new Error('DTB container size budget');
  const trees = []; let offset = 0, paddingBytes = 0;
  while (offset < bytes.length) {
    if (bytes.length - offset <= 4096 && bytes.subarray(offset).every(b => b === 0)) { paddingBytes += bytes.length - offset; break; }
    if (trees.length >= DT_LIMITS.trees) throw new Error('DTB tree count budget');
    const header = fdtFrame(bytes, offset);
    const tree = bytes.subarray(offset, offset + header.totalsize);
    trees.push({ index: trees.length, offset, size: tree.length, header, sha256: sha(tree), bytes: tree });
    offset += tree.length;
    // Some writers align the next FDT to a 4-byte boundary; do not search for magic.
    const aligned = Math.ceil(offset / 4) * 4;
    if (offset < bytes.length && bytes.length - offset >= 4 && bytes.readUInt32BE(offset) !== 0xd00dfeed
      && aligned > offset && aligned <= bytes.length && bytes.subarray(offset, aligned).every(b => b === 0)) {
      paddingBytes += aligned - offset; offset = aligned;
    }
  }
  if (!trees.length) throw new Error('DTB container contains no framed trees');
  return { trees, paddingBytes };
}
export function avbPayloadBoundary(bytes) {
  if (bytes.length < 64 || bytes.subarray(-64, -60).toString() !== 'AVBf') return { payloadLimit: bytes.length, footer: null };
  const start = bytes.length - 64;
  const safe64 = at => {
    const n = bytes.readBigUInt64BE(start + at);
    if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('AVB footer integer overflow');
    return Number(n);
  };
  const footer = { major: bytes.readUInt32BE(start + 4), minor: bytes.readUInt32BE(start + 8),
    originalImageSize: safe64(12), vbmetaOffset: safe64(20), vbmetaSize: safe64(28) };
  if (footer.major !== 1 || footer.minor !== 0 || footer.originalImageSize < 32
    || footer.originalImageSize > footer.vbmetaOffset || footer.vbmetaSize < 256
    || bytes.subarray(start + 36).some(b => b !== 0)) throw new Error('Invalid AVB footer layout');
  range(footer.vbmetaOffset, footer.vbmetaSize, start, 'AVB vbmeta');
  if (bytes.subarray(footer.vbmetaOffset, footer.vbmetaOffset + 4).toString() !== 'AVB0') throw new Error('AVB metadata magic missing');
  return { payloadLimit: footer.originalImageSize, footer };
}
export function parseDtboTable(bytes) {
  const boundary = avbPayloadBoundary(bytes), limit = boundary.payloadLimit;
  if (limit < 32 || limit > DT_LIMITS.dtbBytes || bytes.readUInt32BE(0) !== 0xd7b7ab1e) throw new Error('DTBO table header missing');
  const header = Object.fromEntries(['magic', 'totalSize', 'headerSize', 'entrySize', 'entryCount', 'entriesOffset', 'pageSize', 'version']
    .map((k, i) => [k, bytes.readUInt32BE(i * 4)]));
  if (header.totalSize > limit || header.totalSize < 32 || header.headerSize !== 32 || header.entrySize !== 32
    || !header.entryCount || header.entryCount > DT_LIMITS.trees || ![0, 1].includes(header.version)
    || header.entriesOffset < header.headerSize || header.entriesOffset % 4
    || header.pageSize < 512 || header.pageSize > 65536 || (header.pageSize & (header.pageSize - 1))) throw new Error('Invalid or unsupported DTBO table layout');
  range(header.entriesOffset, header.entrySize * header.entryCount, header.totalSize, 'DTBO entries');
  const tableEnd = header.entriesOffset + header.entrySize * header.entryCount, entries = [];
  for (let i = 0; i < header.entryCount; i++) {
    const row = header.entriesOffset + i * header.entrySize;
    const fields = Array.from({ length: 8 }, (_, n) => bytes.readUInt32BE(row + n * 4));
    const [size, offset, id, rev] = fields;
    if (offset < tableEnd || !size) throw new Error('DTBO entry overlaps table or is empty');
    range(offset, size, header.totalSize, 'DTBO payload');
    const flags = header.version === 1 ? fields[4] : null;
    if (flags !== null && (flags & 15)) throw new Error('Compressed DTBO entry unsupported; no silent omission');
    const frame = fdtFrame(bytes, offset, size);
    if (frame.totalsize !== size) throw new Error('DTBO entry size differs from FDT totalsize');
    const tree = bytes.subarray(offset, offset + size);
    entries.push({ index: i, offset, size, id, rev, flags, custom: fields.slice(header.version === 1 ? 5 : 4),
      header: frame, sha256: sha(tree), bytes: tree });
  }
  nonoverlap(entries.map(e => ({ ...e, name: `dtbo-${e.index}` })), true);
  const covered = [{ offset: 0, size: 32 }, { offset: header.entriesOffset, size: tableEnd - header.entriesOffset }, ...entries]
    .sort((a, b) => a.offset - b.offset);
  let cursor = 0, paddingBytes = 0;
  for (const part of covered) {
    if (part.offset > cursor) {
      if (bytes.subarray(cursor, part.offset).some(b => b !== 0)) throw new Error('Unparsed nonzero DTBO padding; unsupported data is not omitted');
      paddingBytes += part.offset - cursor;
    }
    cursor = Math.max(cursor, part.offset + part.size);
  }
  if (bytes.subarray(cursor, limit).some(b => b !== 0)) throw new Error('Unparsed nonzero DTBO tail; unsupported data is not omitted');
  paddingBytes += limit - cursor;
  return { header, ...boundary, entries, paddingBytes };
}

export function authenticateReport(bytes, pin) {
  if (bytes.length !== pin.bytes || sha(bytes) !== pin.sha256) throw new Error(`Pinned report bytes differ: ${pin.id}`);
  const report = JSON.parse(bytes);
  if (report.run !== pin.run || report.readyToPackage !== false || report.deviceBootTested !== false) throw new Error(`Report identity/gates differ: ${pin.id}`);
  return report;
}
export function validateReportSet(reports) {
  const base = reports.layout.results.find(r => r.source.role === 'base');
  if (base?.checksum.sha256 !== DT_PINS.base.sha256 || base.source.md5 !== DT_PINS.base.md5
    || reports.boot.sourceBootSha256 !== DT_PINS.payloads.boot.sha256
    || reports.partition.firstStage.initSha256 !== DT_PINS.payloads.init.sha256
    || reports.partition.firstStage.fstabSha256 !== DT_PINS.payloads.candidateFstab.sha256
    || reports.partition.firstStageMountsValidated !== false || reports.relocation.optionSelected !== false
    || reports.init.initExecuted !== false || reports.init.proofObligations.length !== 4
    || reports.init.proofObligations.some(p => p.proven !== false)) throw new Error('Pinned report contracts differ');
  return base;
}

export function validateNativeInventory(inventory, bytes) {
  const frame = fdtFrame(bytes);
  if (inventory?.schema !== 1 || inventory.validator !== 'libfdt:fdt_check_full' || inventory.valid !== true
    || inventory.totalsize !== bytes.length || frame.totalsize !== bytes.length
    || !Array.isArray(inventory.nodes) || !inventory.nodes.length || inventory.nodes.length > 65536
    || inventory.nodeCount !== inventory.nodes.length) throw new Error('Incomplete native FDT validation');
  const paths = new Set(); let count = 0;
  for (const node of inventory.nodes) {
    if (typeof node.path !== 'string' || !node.path.startsWith('/') || node.path.length > 8192 || paths.has(node.path)
      || !Array.isArray(node.properties) || !uint(node.offset) || node.offset >= frame.structureBytes) throw new Error('Ambiguous or malformed native node');
    paths.add(node.path); const names = new Set();
    for (const property of node.properties) {
      if (typeof property.name !== 'string' || names.has(property.name) || !uint(property.bytes)
        || typeof property.hex !== 'string' || /[^a-f0-9]/.test(property.hex) || property.hex.length !== property.bytes * 2
        || !uint(property.offset) || property.offset >= frame.structureBytes) throw new Error('Malformed native property');
      names.add(property.name); count++;
    }
  }
  if (!paths.has('/') || count !== inventory.propertyCount || count > 262144) throw new Error('Incomplete native inventory counts');
  return inventory;
}
function property(node, name) { return node?.properties.find(p => p.name === name); }
function sourceValue(node, name) {
  const p = property(node, name);
  if (!p || p.bytes === 0) return null; // ReadDtFile returns false for an empty file.
  return Buffer.from(p.hex, 'hex').subarray(0, -1).toString('latin1'); // R source removes exactly one byte.
}
export function observeDtFstab(inventory, directory = '/firmware/android') {
  const byPath = new Map(inventory.nodes.map(n => [n.path, n]));
  const android = byPath.get(directory), fstab = byPath.get(`${directory}/fstab`);
  const result = { kind: 'conditional-source-text-observation', directory,
    assumptions: ['This unmodified tree is exposed at /proc/device-tree', 'android_dt_dir resolves to this directory', 'No unknown overlay or bootloader mutation'],
    sourceFunctionExecuted: false, xiaomiBehaviorValidated: false, readFstabFileExecuted: false,
    outcome: 'source-dt-rejected', reason: null, entries: [], disabledChildren: [] };
  if (sourceValue(android, 'compatible') !== 'android,firmware') result.reason = 'android-compatible-not-exact';
  else if (sourceValue(fstab, 'compatible') !== 'android,fstab') result.reason = 'fstab-compatible-not-exact';
  else if (sourceValue(fstab, 'status') !== null && !['ok', 'okay'].includes(sourceValue(fstab, 'status'))) result.reason = 'fstab-disabled';
  if (result.reason) return result;
  const prefix = `${directory}/fstab/`;
  for (const node of inventory.nodes.filter(n => n.path.startsWith(prefix) && !n.path.slice(prefix.length).includes('/'))) {
    const name = node.path.slice(prefix.length);
    if (name.startsWith('.')) continue;
    const status = sourceValue(node, 'status');
    if (status !== null && !['ok', 'okay'].includes(status)) { result.disabledChildren.push(node.path); continue; }
    const values = Object.fromEntries(['dev', 'type', 'mnt_flags', 'fsmgr_flags', 'mnt_point'].map(k => [k, sourceValue(node, k)]));
    const missing = ['dev', 'type', 'mnt_flags', 'fsmgr_flags'].filter(k => values[k] === null);
    if (missing.length) { result.reason = `required-property-missing:${node.path}:${missing.join(',')}`; result.entries = []; return result; }
    const mountPoint = values.mnt_point ?? `/${name}`;
    if ([values.dev, mountPoint, values.type, values.mnt_flags, values.fsmgr_flags].some(v => !v || /[^\x21-\x7e]/.test(v)) || !mountPoint.startsWith('/')) {
      result.outcome = 'unresolved-source-fstab-parser'; result.reason = `unsupported-text-fields:${node.path}`; result.entries = []; return result;
    }
    result.entries.push({ node: node.path, source: values.dev, mountPoint, fsType: values.type,
      mountFlags: values.mnt_flags.split(','), managerFlags: values.fsmgr_flags.split(',') });
  }
  result.entries.sort((a, b) => a.mountPoint < b.mountPoint ? -1 : a.mountPoint > b.mountPoint ? 1 : 0);
  if (!result.entries.length) { result.reason = 'no-enabled-dt-entries'; return result; }
  result.outcome = 'source-dt-text-available-parser-not-executed';
  result.reason = 'Required text properties present; native AOSP ReadFstabFile and Xiaomi binary remain unaudited';
  result.ifReadFstabFromDtSucceeds = { usesOnlyDtResult: true, appendsRamdisk: false, filtersFirstStageFlag: false };
  return result;
}
export function ramdiskViews(entries) {
  const table = new Map();
  for (const entry of entries) {
    const name = entry.name.replace(/^\.\//, '');
    if (!name || name === '.' || name.startsWith('/') || name.includes('\0') || name.split('/').some(p => !p || p === '..' || p === '.') || table.has(name)) {
      throw new Error('Ambiguous ramdisk path');
    }
    table.set(name, entry);
  }
  // Conservative exact files only: symlinks are inventoried, never followed into the host root.
  const make = prefix => [...table].filter(([name, entry]) => name.startsWith(prefix) && (entry.mode & 0xf000) === 0x8000)
    .map(([name, entry]) => ({ path: `/${name.slice(prefix.length)}`, bytes: entry.bytes.length, sha256: sha(entry.bytes) }));
  return { initial: make(''), forceNormalBoot: make('first_stage_ramdisk/'),
    symlinks: [...table.values()].filter(e => (e.mode & 0xf000) === 0xa000).map(e => ({ name: e.name, targetHex: e.bytes.toString('hex') })),
    forceNormalBootBranchKnown: false, vendorOrOdmImagesProjected: false };
}
export function observeFallback(view, entries, headerCmdline, unresolvedSymlinks = false) {
  const visible = new Set(view.map(p => p.path));
  const paths = ['/odm/etc/fstab.qcom', '/vendor/etc/fstab.qcom', '/fstab.qcom'];
  const first = paths.find(p => visible.has(p)) ?? null;
  return { kind: 'conditional-source-text-observation', actualSelectionKnown: false,
    assumptions: ['ReadFstabFromDt fails', 'Normal boot without visible recovery executable',
      'No fstab_suffix or higher-priority DT/property/bootloader hardware override', 'hardware resolves to qcom'],
    headerContainsHardwareQcom: headerCmdline.split(' ').includes('androidboot.hardware=qcom'),
    configPrecedence: ['DT', 'existing ro.boot property', 'kernel cmdline'], suffixOrder: ['fstab_suffix', 'hardware', 'hardware.platform'],
    qcomCandidates: paths.map(p => ({ path: p, exactRegularFileVisible: visible.has(p) })),
    conditionalSelectedPath: unresolvedSymlinks ? null : first, symlinkLookupExecuted: false, unresolvedSymlinks,
    conditionalFileFirstStageEntries: !unresolvedSymlinks && first === '/fstab.qcom' ? entries.filter(e => e.managerFlags.includes('first_stage_mount')) : [],
    recoveryExecutableExactRegularVisible: visible.has('/system/bin/recovery'),
    recoveryFstabExactRegularVisible: visible.has('/etc/recovery.fstab'),
    recoveryRule: 'If access(/system/bin/recovery,F_OK) succeeds, default file is /etc/recovery.fstab',
    readDefaultFstabRetriesDtThenAppendsFile: true, readFirstStageFstabFiltersFallbackFirstStageFlag: true,
    vendorImageBytesDoNotEstablishPreMountVisibility: true };
}

export function sourceContractObservations(sources) {
  for (const pin of DT_PINS.sources) {
    if (!sources[pin.id] || sha(sources[pin.id]) !== pin.sha256) throw new Error(`Authenticated source missing: ${pin.id}`);
  }
  const observations = [];
  const record = (id, source, startLine, endLine, description, required) => {
    const excerpt = sources[source].toString('utf8').split('\n').slice(startLine - 1, endLine).join('\n');
    for (const text of required) if (!excerpt.includes(text)) throw new Error(`Source observation anchor differs: ${id}`);
    observations.push({ id, source, startLine, endLine, excerptSha256: sha(excerpt), description });
  };
  record('dt-success-vs-fallback', 'r-mount', 159, 172,
    'ReadFirstStageFstab uses successful DT alone; only its ReadDefaultFstab fallback is filtered for first_stage_mount.',
    ['if (!ReadFstabFromDt(&fstab))', 'ReadDefaultFstab(&fstab)', '!entry.fs_mgr_flags.first_stage_mount']);
  record('default-entry-point-differs', 'r-fstab', 767, 792,
    'ReadDefaultFstab itself retries DT, then appends the selected default file. It is a different entry point.',
    ['ReadFstabFromDt(&dt_fstab, false)', 'GetFstabPath()', 'emplace_back']);
  record('android-dt-dir-override', 'r-fstab', 298, 305,
    'android_dt_dir is read from kernel cmdline; default /proc/device-tree/firmware/android. Header cmdline is incomplete bootloader evidence.',
    ['fs_mgr_get_boot_config_from_kernel_cmdline("android_dt_dir"', 'kDefaultAndroidDtDir']);
  record('dt-status-required-fields-sort', 'r-fstab', 308, 402,
    'Exact compatible values, absent/ok/okay status, required dev/type/mnt_flags/fsmgr_flags, optional mnt_point, then lexicographic sorting.',
    ['android,fstab', 'status_value == "okay"', '/%s/dev', '/%s/fsmgr_flags', 'std::sort']);
  record('file-suffix-and-path-order', 'r-fstab', 408, 423,
    'Suffix order fstab_suffix, hardware, hardware.platform; each tries ODM, vendor, root with access(F_OK).',
    ['{"fstab_suffix", "hardware", "hardware.platform"}', '{"/odm/etc/fstab.", "/vendor/etc/fstab.", "/fstab."}', 'F_OK']);
  record('boot-config-precedence', 'r-config', 93, 119,
    'Boot config values prefer DT, then an existing ro.boot property, then kernel cmdline.',
    ['is_dt_compatible()', 'GetProperty("ro.boot."', 'fs_mgr_get_boot_config_from_kernel_cmdline']);
  record('skip-before-root-switch', 'r-fstab', 725, 762,
    'Parser skip call is conditional on NO_SKIP_MOUNT; exact lines from /system/system_ext/etc/init/config/skip_mount.cfg remove equal mountpoints. Missing file succeeds unchanged.',
    ['#ifndef NO_SKIP_MOUNT', 'SkipMountingPartitions(fstab)', '/system/system_ext/etc/init/config/skip_mount.cfg', 'entry.mount_point == skip_mount_point']);
  record('skip-after-root-switch', 'r-mount', 474, 520,
    'Metadata precedes logical setup; /system is mounted/switched first, then SkipMountingPartitions is called again before remaining mounts. No Android operation is executed by this audit.',
    ['CreateLogicalPartitions()', 'TrySwitchSystemAsRoot()', 'SkipMountingPartitions(&fstab_)', 'current->fs_mgr_flags.no_fail']);
  record('force-normal-boot-view', 'r-first', 279, 287,
    'force_normal_boot can switch to /first_stage_ramdisk before DoFirstStageMount; that visibility differs from the initial ramdisk.',
    ['ForceNormalBoot(cmdline)', 'SwitchRoot("/first_stage_ramdisk")']);
  record('q-apex-first-stage', 'q-first', 161, 163,
    'Q first stage creates the tmpfs /apex mount.', ['mount("tmpfs", "/apex", "tmpfs"']);
  record('r-apex-second-stage', 'r-init', 642, 652,
    'R moves tmpfs /apex and /linkerconfig creation into second-stage setup.', ['mount("tmpfs", "/apex", "tmpfs"', '"/linkerconfig"']);
  record('r-second-stage-extra-filesystems-call', 'r-init', 749, 750,
    'R second-stage setup calls the function that creates the extra tmpfs mounts.', ['during second stage init', 'MountExtraFilesystems();']);
  record('q-apex-namespace-prerequisite', 'q-ns', 90, 101,
    'Q SetupMountNamespaces makes root shared and /apex private; an ordinary directory is not evidence of that mountpoint.', ['MakeShared("/", true /*recursive*/)', 'MakePrivate("/apex")']);
  record('q-next-stage-namespace-call', 'q-init', 697, 699,
    'Q second stage calls SetupMountNamespaces, but does not create the tmpfs /apex here.', ['SetupMountNamespaces()']);
  record('r-missing-partitions-fallback', 'r-selinux', 604, 684,
    'R SELinux setup calls MountMissingSystemPartitions for system_ext/product before policy setup; Q SetupSelinux has no such fallback.',
    ['void MountMissingSystemPartitions()', '{"system_ext", "product"}', 'MountMissingSystemPartitions();']);
  record('q-time-unit', 'q-first', 234, 236,
    'Q writes INIT_STARTED_AT in milliseconds; R FIRST_STAGE_STARTED_AT uses the clock count in nanoseconds.', ['start_ms', '"INIT_STARTED_AT"']);
  record('r-time-key', 'r-first-h', 24, 24,
    'R timing key is FIRST_STAGE_STARTED_AT, distinct from Q INIT_STARTED_AT.', ['FIRST_STAGE_STARTED_AT']);
  record('r-time-write', 'r-first', 318, 319,
    'R first stage writes its start clock count to kEnvFirstStageStartedAt.', ['setenv(kEnvFirstStageStartedAt', 'time_since_epoch().count()']);
  record('q-time-read-and-unset', 'q-init', 655, 669,
    'Q second stage reads and removes INIT_STARTED_AT; an absent Q key does not establish a crash.', ['getenv("INIT_STARTED_AT")', 'unsetenv("INIT_STARTED_AT")']);
  for (const [source, first, last] of [['q-fsmgr', 1098, 1105], ['r-fsmgr', 1348, 1355]]) {
    record(`${source}-mount-all-first-stage-skip`, source, first, last,
      'mount_all skips nonformattable first_stage_mount entries; it does not promise to repair a missing first-stage logical mount.',
      ['current_entry.fs_mgr_flags.first_stage_mount', '!current_entry.fs_mgr_flags.formattable', 'continue;']);
  }
  for (const id of ['r-first', 'q-init']) {
    if (/mount\("tmpfs",\s*"\/apex"/.test(sources[id].toString())) throw new Error('Pinned APEX contract observation differs');
  }
  if (sources['q-selinux'].includes(Buffer.from('MountMissingSystemPartitions'))) throw new Error('Pinned Q fallback absence differs');
  return { kind: 'authenticated-source-text-observations', observations, sourceFunctionsExecuted: false,
    nativeSourceReplayImplemented: false, combinedRFirstQNextApexMountProvidedAtTheseLocations: false,
    xiaomiBinaryEquivalenceProven: false, historicalNeverallow: { statements: 5350, failures: 16, conflictingAllows: 8, solved: false } };
}

function canonical(directory) {
  if (fs.realpathSync(directory) !== directory || !fs.lstatSync(directory).isDirectory()) throw new Error('Canonical ordinary directory required');
}
function safeAncestors(filename, io = fs) {
  for (let at = path.dirname(filename); ; at = path.dirname(at)) {
    if (io.lstatSync(at).isSymbolicLink()) throw new Error('Input/output ancestor symlink rejected');
    if (at === path.dirname(at)) break;
  }
}
function fileType(st) {
  if (!st) return 'unknown';
  for (const [name, check] of [['regular', 'isFile'], ['directory', 'isDirectory'], ['symlink', 'isSymbolicLink'],
    ['fifo', 'isFIFO'], ['socket', 'isSocket'], ['character-device', 'isCharacterDevice'], ['block-device', 'isBlockDevice']]) {
    if (st[check]()) return name;
  }
  return 'other';
}
function identityError(filename, maximum, st, kind, reason, requested = null) {
  const diagnostic = { path: String(filename).slice(0, 512), pathTruncated: String(filename).length > 512,
    requested: requested === null ? null : String(requested).slice(0, 512), kind, type: fileType(st),
    nlink: st ? String(st.nlink) : null, size: st ? String(st.size) : null, maximum: String(maximum), reason: String(reason).slice(0, 512) };
  const error = new Error(`Input identity rejected: ${JSON.stringify(diagnostic)}`);
  error.inputIdentity = diagnostic;
  return error;
}
function boundedOrdinary(st, maximum, kind) {
  if (!st.isFile()) throw new Error('Ordinary regular file required before read');
  if (!uint(maximum) || st.size < 0n || st.size > BigInt(maximum)) throw new Error('Input size cap exceeded');
  if (st.nlink < 1n || (kind === 'independent' && st.nlink !== 1n)) throw new Error('Independent input requires nlink=1');
}
const stableFields = ['dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtimeNs', 'ctimeNs'];
function sameFileMetadata(a, b) { return stableFields.every(k => a[k] === b[k]); }
async function fileIdentity(filename, maximum, kind, io, requested = null) {
  let before, fd;
  try {
    safeAncestors(filename, io);
    before = io.lstatSync(filename, { bigint: true });
    boundedOrdinary(before, maximum, kind); // Never open a symlink, directory, device or over-cap file.
    fd = io.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const opened = io.fstatSync(fd, { bigint: true });
    boundedOrdinary(opened, maximum, kind);
    if (!sameFileMetadata(before, opened)) throw new Error('Input replaced between lstat and open');
    const hash = createHash('sha256'), md5 = createHash('md5'); let bytes = 0;
    for await (const chunk of io.createReadStream('', { fd, autoClose: false, highWaterMark: MiB })) {
      bytes += chunk.length; if (bytes > maximum) throw new Error('Input size budget exceeded');
      hash.update(chunk); md5.update(chunk);
    }
    const after = io.fstatSync(fd, { bigint: true }), named = io.lstatSync(filename, { bigint: true });
    if (!sameFileMetadata(before, after) || !sameFileMetadata(before, named) || BigInt(bytes) !== before.size) throw new Error('Input identity changed while hashing');
    return { bytes, sha256: hash.digest('hex'), md5: md5.digest('hex'), type: 'regular',
      ...Object.fromEntries(stableFields.map(k => [k, String(before[k])])) };
  } catch (error) {
    throw identityError(filename, maximum, before, kind, error.message, requested);
  } finally { if (fd !== undefined) io.closeSync(fd); }
}
const hostPackageTools = Object.freeze({
  '/usr/bin/dtc': { aliases: [], canonical: /^\/usr\/bin\/dtc$/, owners: ['device-tree-compiler'] },
  '/usr/bin/cc': { aliases: ['/etc/alternatives/cc', '/usr/bin/gcc', '/usr/bin/gcc-13'],
    canonical: /^\/usr\/bin\/x86_64-linux-gnu-gcc-13$/, owners: ['gcc-13', 'gcc-13-x86-64-linux-gnu'] },
  '/usr/bin/unzip': { aliases: [], canonical: /^\/usr\/bin\/unzip$/, owners: ['unzip'] },
  '/usr/lib/x86_64-linux-gnu/libfdt.so.1': { aliases: [], canonical: /^\/usr\/lib\/x86_64-linux-gnu\/libfdt-1\.[0-9]+\.[0-9]+\.so$/, owners: ['libfdt1'] },
});
export const DT_HOST_TOOLS = Object.freeze(Object.keys(hostPackageTools));
function resolvePackageTool(requested, io) {
  const rule = Object.hasOwn(hostPackageTools, requested) ? hostPackageTools[requested] : null;
  let filename = requested, st;
  try {
    if (!rule) throw new Error('Host package tool is not allowlisted');
    const seen = new Set();
    for (let count = 0; count < 8; count++) {
      if (seen.has(filename)) throw new Error('Host package alias loop');
      seen.add(filename);
      if (filename !== requested && !rule.aliases.includes(filename) && !rule.canonical.test(filename)) throw new Error('Host package alias target is not allowlisted');
      safeAncestors(filename, io); // Resolve permitted leaf aliases only, never directory symlinks.
      st = io.lstatSync(filename, { bigint: true });
      if (!st.isSymbolicLink()) {
        if (!rule.canonical.test(filename)) throw new Error('Host package canonical filename is not allowlisted');
        return { filename, rule, st };
      }
      const target = io.readlinkSync(filename);
      if (target.length > 512 || !/^[A-Za-z0-9_+./-]+$/.test(target)) throw new Error('Unsupported host package alias text');
      filename = path.resolve(path.dirname(filename), target); st = undefined;
    }
    throw new Error('Host package alias depth cap exceeded');
  } catch (error) { throw identityError(filename, DT_LIMITS.hostToolBytes, st, 'host-package', error.message, requested); }
}
async function packageMembership(filename, rule, query) {
  const ownership = String(await query('owner', filename));
  if (ownership.length > 4096) throw new Error('Package ownership response cap exceeded');
  const rows = ownership.trimEnd().split('\n');
  const match = rows.length === 1 && rows[0].match(/^([a-z0-9][a-z0-9+.-]*(?::amd64)?): (\/[^\r\n]+)$/);
  if (!match || match[2] !== filename || !rule.owners.includes(match[1].replace(/:amd64$/, ''))) throw new Error('Canonical tool lacks exact allowlisted dpkg ownership');
  const status = String(await query('status', match[1]));
  if (status.length > 4096) throw new Error('Package status response cap exceeded');
  const details = status.trimEnd().split('\t');
  if (details.length !== 4 || details[0].replace(/:amd64$/, '') !== match[1].replace(/:amd64$/, '')
    || !/^[A-Za-z0-9:.+~_-]{1,128}$/.test(details[1]) || details[2] !== 'amd64' || details[3] !== 'install ok installed') {
    throw new Error('Installed amd64 package identity required for host tool');
  }
  return { owner: match[1], binaryPackage: details[0], version: details[1], architecture: details[2], status: details[3], canonicalFile: filename };
}
export class DtAuditInputs {
  records = new Map();
  constructor({ io = fs } = {}) { this.io = io; } // Tests map logical package paths to ordinary text fixtures; main supplies no override.
  #record(filename, maximum, identity, context) {
    const previous = this.records.get(filename);
    if (previous && (previous.kind !== context.kind || JSON.stringify(previous.identity) !== JSON.stringify(identity))) throw new Error('Tracked input identity changed before reuse');
    this.records.set(filename, { filename, maximum, identity, ...context });
    return identity;
  }
  async track(filename, maximum = DT_LIMITS.sourceBytes) {
    const identity = await fileIdentity(filename, maximum, 'independent', this.io);
    return this.#record(filename, maximum, identity, { kind: 'independent' });
  }
  async trackPackageTool(requested, query) {
    const resolved = resolvePackageTool(requested, this.io), maximum = DT_LIMITS.hostToolBytes;
    let membership;
    try { membership = await packageMembership(resolved.filename, resolved.rule, query); }
    catch (error) { throw identityError(resolved.filename, maximum, resolved.st, 'host-package', error.message, requested); }
    const identity = await fileIdentity(resolved.filename, maximum, 'host-package', this.io, requested);
    this.#record(resolved.filename, maximum, identity, { kind: 'host-package', requested, query, membership });
    return { requested, actual: resolved.filename, package: membership, ...identity };
  }
  async read(filename, maximum = DT_LIMITS.sourceBytes) {
    const identity = await this.track(filename, maximum);
    const bytes = this.io.readFileSync(filename);
    if (bytes.length !== identity.bytes || sha(bytes) !== identity.sha256) throw new Error('Tracked read changed');
    return bytes;
  }
  async rehash() {
    const results = [];
    for (const record of this.records.values()) {
      const label = path.relative(project, record.filename);
      let currentFilename = record.filename, currentStat;
      try {
        if (record.kind === 'host-package') {
          const resolved = resolvePackageTool(record.requested, this.io);
          currentFilename = resolved.filename; currentStat = resolved.st;
          const membership = await packageMembership(resolved.filename, resolved.rule, record.query);
          if (resolved.filename !== record.filename || JSON.stringify(membership) !== JSON.stringify(record.membership)) throw new Error('Host package resolution or ownership changed before cleanup');
        }
        const after = await fileIdentity(record.filename, record.maximum, record.kind, this.io, record.requested);
        results.push({ path: label, kind: record.kind, maximum: record.maximum, ...record.identity, unchanged: JSON.stringify(after) === JSON.stringify(record.identity) });
      } catch (error) {
        const rejected = error.inputIdentity ? error : identityError(currentFilename, record.maximum, currentStat, record.kind, error.message, record.requested);
        results.push({ path: label, kind: record.kind, maximum: record.maximum, ...record.identity, unchanged: false,
          error: rejected.message, rejection: rejected.inputIdentity });
      }
    }
    return results;
  }
}
export function exclusiveWrite(filename, bytes, maximum) {
  if (Buffer.byteLength(bytes) > maximum) throw new Error('Output size budget exceeded');
  safeAncestors(filename);
  const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
function host(command, args, work, options = {}) {
  requireDtRunner();
  canonical(work);
  if (path.dirname(work) !== process.env.RUNNER_TEMP || !path.basename(work).startsWith('first-stage-dt-audit-')) throw new Error('Private owned host-tool working directory required');
  return execFileSync(command, args, { cwd: work, timeout: 60000, maxBuffer: DT_LIMITS.nativeBytes,
    env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', TMPDIR: work }, ...options });
}
export function buildDtReader(work) {
  requireDtRunner(); canonical(work);
  const reader = path.join(work, 'inventory-host');
  host('/usr/bin/cc', ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-D_FORTIFY_SOURCE=2',
    '-fstack-protector-strong', '-Wl,-z,relro,-z,now', path.join(owned, 'inventory.c'), '-lfdt', '-o', reader], work);
  return reader;
}
export async function runDtNativeControls(work, reader, track = async () => {}) {
  requireDtRunner();
  const fixture = '/dts-v1/; / { compatible = "fixture,offline"; firmware { android { compatible = "android,firmware"; fstab { compatible = "android,fstab"; system { dev = "system"; type = "ext4"; mnt_flags = "ro"; fsmgr_flags = "wait,logical"; }; disabled { status = "disabled"; }; }; }; }; };';
  const dtb = host('/usr/bin/dtc', ['-I', 'dts', '-O', 'dtb', '-o', '-'], work, { input: fixture });
  const filename = path.join(work, 'control-valid.dtb');
  exclusiveWrite(filename, dtb, DT_LIMITS.treeBytes);
  await track(filename);
  const valid = validateNativeInventory(JSON.parse(host(reader, [filename], work)), dtb);
  const obs = observeDtFstab(valid);
  if (obs.entries.length !== 1 || obs.entries[0].mountPoint !== '/system' || obs.disabledChildren.length !== 1) throw new Error('Native fixture inventory differs');
  const corruptions = [
    ['bad-magic', b => b.writeUInt32BE(0, 0)],
    ['truncated-structure', b => b.writeUInt32BE(b.length + 4, 36)],
    ['invalid-token', b => b.writeUInt32BE(0xdeadbeef, b.readUInt32BE(8))],
    ['unclosed-root', b => { const at = b.readUInt32BE(8) + b.readUInt32BE(36) - 8; b.writeUInt32BE(4, at); }],
  ];
  const rejected = [];
  for (const [name, mutate] of corruptions) {
    const bytes = Buffer.from(dtb); mutate(bytes);
    const target = path.join(work, `control-${name}.dtb`); exclusiveWrite(target, bytes, DT_LIMITS.treeBytes);
    await track(target);
    let error;
    try { host(reader, [target], work, { stdio: ['ignore', 'pipe', 'pipe'] }); } catch (caught) { error = caught; }
    if (!error || error.status !== 1 || !String(error.stderr).includes('libfdt inventory rejected:')) throw new Error(`Native rejection control failed: ${name}`);
    rejected.push(name);
  }
  return { kind: 'host-libfdt-synthetic-controls', validFixturePassed: true, rejected, romCodeExecuted: false,
    sourceFunctionsExecuted: false, fixtureSha256: sha(dtb), readerSha256: sha(fs.readFileSync(reader)) };
}
async function fetchSource(pin) {
  const repository = pin.repository ?? DT_PINS.coreRepository, revision = pin.revision ?? DT_PINS.revisions[pin.role];
  const url = `${repository}/+/${revision}/${pin.member}?format=TEXT`;
  let last;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(30000), redirect: 'error' });
      if (!response.ok) throw new Error(`HTTP ${response.status}: ${pin.id}`);
      if (Number(response.headers.get('content-length')) > DT_LIMITS.responseBytes) throw new Error('Source response length budget');
      const chunks = []; let length = 0;
      for await (const chunk of response.body) {
        length += chunk.length; if (length > DT_LIMITS.responseBytes) throw new Error('Source response byte budget');
        chunks.push(Buffer.from(chunk));
      }
      const text = Buffer.concat(chunks).toString('ascii').replace(/\s/g, '');
      if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) throw new Error('Invalid source base64');
      const bytes = Buffer.from(text, 'base64');
      if (bytes.length > DT_LIMITS.sourceBytes || sha(bytes) !== pin.sha256) throw new Error(`Source checksum differs: ${pin.id}`);
      return { bytes, identity: { ...pin, repository, revision, url, bytes: bytes.length } };
    } catch (error) { last = error; }
  }
  throw last;
}

export function finalizedDtReport(report, failures, integrity, cleanupPassed) {
  const rejections = [...(report.inputRejections ?? []), ...failures.flatMap(e => e.inputIdentity ? [e.inputIdentity] : []),
    ...integrity.flatMap(row => row.rejection ? [row.rejection] : [])];
  const result = { ...report, ...DT_CLOSED_GATES, integrity, inputRehashCompleted: true,
    allInputsUnchanged: integrity.length > 0 && integrity.every(r => r.unchanged), temporaryCleanupPassed: cleanupPassed,
    inputRejections: [...new Map(rejections.map(row => [JSON.stringify(row), row])).values()].slice(0, 32),
    errors: failures.slice(0, 32).map(e => String(e.message ?? e).slice(0, 4096)) };
  const completed = result.auditCompleted === true && result.errors.length === 0 && result.allInputsUnchanged && cleanupPassed;
  result.auditCompleted = completed;
  result.status = completed ? 'completed-offline-inventory-source-contract-only-selection-unknown' : 'blocked-offline-audit-incomplete';
  return result;
}

function reportSummary(report) {
  return `Offline first-stage DT audit: ${report.status}.\n\n`
    + `Validated DT inventory: ${report.dtInventoryCompleted === true}; trees: ${report.treeCount ?? 0}. `
    + 'DT selection, overlay application and Xiaomi fstab/mount behavior remain unknown. '
    + 'Source observations do not execute AOSP functions or ROM code. R-first plus Q-next does not provide the /apex tmpfs at the two pinned AOSP creation locations.\n\n'
    + `Input rehash unchanged: ${report.allInputsUnchanged}; temporary cleanup: ${report.temporaryCleanupPassed}. `
    + 'No Android mounts, init/exec/reboot, policy writes, candidate image or installer. Package, flash and device boot gates remain false.\n'
    + (report.errors.length ? `\nBlocked: ${report.errors.join('\n')}\n` : '');
}
// Retry output as blocked after a write/summary failure, including write-then-throw failures.
export function persistDtReports(report, writer) {
  let current = report;
  try {
    writer('first-stage-dt-audit.json', JSON.stringify(current, null, 2));
    writer('summary.md', reportSummary(current));
  } catch (error) {
    current = finalizedDtReport(current, [...current.errors, error], current.integrity, current.temporaryCleanupPassed);
    if (Buffer.byteLength(JSON.stringify(current, null, 2)) > DT_LIMITS.reportBytes) {
      delete current.trees;
      current.perTreeDetailsRetainedInEvidenceOnly = true;
    }
    writer('first-stage-dt-audit.json', JSON.stringify(current, null, 2));
    writer('summary.md', reportSummary(current));
  }
  return current;
}
function finalWriter(directory) {
  let serial = 0;
  return (name, bytes) => {
    if (!['first-stage-dt-audit.json', 'summary.md'].includes(name)) throw new Error('Unowned final output path');
    canonical(directory);
    const filename = path.join(directory, name), temporary = path.join(directory, `.final-${++serial}`);
    exclusiveWrite(temporary, bytes, DT_LIMITS.reportBytes);
    if (fs.existsSync(filename)) {
      const st = fs.lstatSync(filename);
      if (!st.isFile() || st.nlink !== 1) throw new Error('Final report replacement target is not ordinary');
    }
    fs.renameSync(temporary, filename);
  };
}

export async function main() {
  requireDtRunner(); canonical(project); canonical(process.env.RUNNER_TEMP);
  if (process.argv[2] === 'preflight') {
    validateDtProject(JSON.parse(fs.readFileSync(path.join(project, 'roms.json'))), JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json'))));
    return;
  }
  if (process.argv.length > 2) throw new Error('Only audit or preflight is supported');
  const reportsDir = path.join(project, 'first-stage-dt-audit-reports');
  const evidenceDir = path.join(project, 'first-stage-dt-audit-evidence');
  fs.mkdirSync(reportsDir, { mode: 0o700 }); // New owned paths only; never reuse another audit output.
  const inputs = new DtAuditInputs(), failures = [], report = { schema: 1, run: process.env.GITHUB_RUN_ID,
    commit: process.env.GITHUB_SHA, scope: 'Pinned stock boot DTB/DTBO inventory and authenticated AOSP source-text observations',
    ...DT_CLOSED_GATES, auditCompleted: false, dtInventoryCompleted: false, sources: [], evidence: [],
    unresolved: ['Bootloader DT/overlay selection, IDs and mutations are unknown; no board/index is selected',
      'Full bootloader cmdline, android_dt_dir, suffix/property overrides and force_normal_boot are unknown',
      'No native AOSP fstab/parser replay; JavaScript observations are conditional source interpretation only',
      'Xiaomi binary DT/fallback/filter/skip/mount paths and all four init proof obligations remain unproved',
      'Post-switch skip config visibility/content and Xiaomi NO_SKIP_MOUNT build variant are unknown',
      'No candidate system/vendor/product/ODM/system_ext image is read or projected by this bounded audit',
      'Kernel-embedded or bootloader-supplied DT data outside the declared boot-v2/DTBO inputs is unaudited',
      'Historical neverallow 5350/16/8, Binder, VINTF, AVB/trust and device boot gates remain open'] };
  let work, cleanupPassed = true, evidenceBytes = 0;
  const evidence = (name, bytes) => {
    if (!/^[a-zA-Z0-9_.-]+$/.test(name)) throw new Error('Unsafe evidence name');
    const size = Buffer.byteLength(bytes);
    if (evidenceBytes + size > DT_LIMITS.evidenceBytes) throw new Error('Aggregate evidence budget exceeded');
    exclusiveWrite(path.join(evidenceDir, name), bytes, DT_LIMITS.nativeBytes);
    evidenceBytes += size;
    const identity = { file: name, bytes: size, sha256: sha(bytes) };
    report.evidence.push(identity); return identity;
  };
  try {
    fs.mkdirSync(evidenceDir, { mode: 0o700 });
    work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'first-stage-dt-audit-'));
    canonical(work);
    const loaded = {};
    // Attempt all baselines even if a small input fails, so every restored/read cache is rehashed on failure.
    const files = ['roms.json', 'port-plan.json', 'compat/first-stage-dt-audit/pins.json',
      'compat/first-stage-dt-audit/inventory.c', 'scripts/first-stage-dt-audit.mjs',
      '.github/workflows/first-stage-dt-audit.yml', 'scripts/build-boot-candidate.mjs',
      'scripts/layout-audit.mjs', 'scripts/boot-path-audit.mjs', 'scripts/cache.mjs'];
    for (const file of files) {
      try { loaded[file] = await inputs.read(path.join(project, file)); } catch (error) { failures.push(error); }
    }
    const reports = {};
    for (const pin of DT_PINS.reports) {
      try {
        const bytes = await inputs.read(path.join(project, 'first-stage-dt-audit-input', pin.id, pin.file));
        reports[pin.id] = authenticateReport(bytes, pin);
      } catch (error) { failures.push(error); }
    }
    const archive = path.join(project, '.rom-cache/roms', `${DT_PINS.base.md5}.zip`);
    try {
      const identity = await inputs.track(archive, DT_LIMITS.archiveBytes); report.archive = identity;
      if (identity.md5 !== DT_PINS.base.md5 || identity.sha256 !== DT_PINS.base.sha256) throw new Error('Selected cached vayu archive checksum differs');
    } catch (error) { failures.push(error); }
    if (failures.length) throw new Error('Required input/cache baseline or authentication failed; extraction not started');
    validateDtProject(JSON.parse(loaded['roms.json']), JSON.parse(loaded['port-plan.json']));
    validateReportSet(reports);
    if (process.env.FIRST_STAGE_DT_AUDIT_TESTS !== 'success' || process.env.FIRST_STAGE_DT_AUDIT_TOOLS !== 'success') {
      throw new Error('Workflow tests and host tool installation must both succeed before native controls or extraction');
    }
    report.inputReports = DT_PINS.reports;
    report.priorInitProofs = reports.init.proofObligations.map(({ id, proven }) => ({ id, proven }));
    report.candidateLayoutsReadAsReportsOnly = { partition: { run: reports.partition.run, images: reports.partition.images },
      relocation: { run: reports.relocation.run, optionSelected: reports.relocation.optionSelected, images: reports.relocation.outputImages },
      layoutsMerged: false };
    const sources = {};
    for (const pin of DT_PINS.sources) {
      const fetched = await fetchSource(pin);
      evidence(`source-${pin.id}.txt`, fetched.bytes);
      await inputs.track(path.join(evidenceDir, `source-${pin.id}.txt`));
      sources[pin.id] = fetched.bytes; report.sources.push(fetched.identity);
    }
    report.sourceContract = sourceContractObservations(sources);
    evidence('source-observations.json', JSON.stringify(report.sourceContract, null, 2));
    report.tools = { packages: host('/usr/bin/dpkg-query', ['-W', '-f=${binary:Package}\t${Version}\t${Architecture}\n',
      'device-tree-compiler', 'libfdt1', 'libfdt-dev', 'gcc', 'libc6', 'unzip'], work, { encoding: 'utf8', maxBuffer: 65536 }), identities: [] };
    const packageQuery = (kind, value) => host('/usr/bin/dpkg-query', kind === 'owner' ? ['-S', value]
      : ['-W', '-f=${binary:Package}\t${Version}\t${Architecture}\t${Status}\n', value], work, { encoding: 'utf8', maxBuffer: 65536 });
    for (const requested of DT_HOST_TOOLS) {
      report.tools.pendingIdentity = { requested, maximum: DT_LIMITS.hostToolBytes };
      report.tools.identities.push(await inputs.trackPackageTool(requested, packageQuery));
      delete report.tools.pendingIdentity;
    }
    const reader = buildDtReader(work);
    await inputs.track(reader, 4 * MiB);
    report.nativeControls = await runDtNativeControls(work, reader, filename => inputs.track(filename, DT_LIMITS.treeBytes));
    const zipNames = host('/usr/bin/unzip', ['-Z1', archive], work, { encoding: 'utf8', maxBuffer: 2 * MiB }).trimEnd().split('\n');
    if (zipNames.length > 16384) throw new Error('ZIP member inventory budget');
    const otherDt = zipNames.filter(n => /(?:\.(?:dtb|dtbo)$|(?:^|\/)(?:dtb|dtbo|vendor_boot)\.img$)/.test(n)
      && n !== DT_PINS.payloads.dtbo.member);
    report.otherDeclaredDtMembers = otherDt;
    if (otherDt.length) throw new Error('Additional declared DT container requires separate reviewed framing; nothing omitted silently');
    const extracted = {};
    for (const name of ['boot', 'dtbo']) {
      const pin = DT_PINS.payloads[name];
      if (zipNames.filter(n => n === pin.member).length !== 1) throw new Error('Pinned ZIP member missing or duplicated');
      const bytes = host('/usr/bin/unzip', ['-p', archive, pin.member], work, { maxBuffer: pin.bytes + 1 });
      if (bytes.length !== pin.bytes || sha(bytes) !== pin.sha256) throw new Error(`Pinned stock ${name} payload differs`);
      const filename = path.join(work, `${name}.stock-input`); exclusiveWrite(filename, bytes, pin.bytes);
      await inputs.track(filename, pin.bytes); extracted[name] = bytes;
    }
    const boot = splitBootV2(extracted.boot);
    if (!boot.imageIdMatches || boot.parts.second.length) throw new Error('Verified boot-v2 ID and no unaudited second payload required');
    for (const name of ['kernel', 'dtb']) if (sha(boot.parts[name]) !== DT_PINS.payloads[name].sha256) throw new Error(`Pinned stock ${name} differs`);
    const cpio = gunzipSync(boot.parts.ramdisk, { maxOutputLength: DT_LIMITS.cpioBytes });
    const entries = cpioEntries(cpio);
    for (const [name, key] of [['init', 'init'], ['fstab.qcom', 'fstab']]) {
      const matches = entries.filter(e => e.name === name);
      if (matches.length !== 1 || (matches[0].mode & 0xf000) !== 0x8000 || sha(matches[0].bytes) !== DT_PINS.payloads[key].sha256
        || DT_PINS.payloads[key].bytes && matches[0].bytes.length !== DT_PINS.payloads[key].bytes) throw new Error(`Pinned stock ramdisk ${name} differs`);
    }
    const views = ramdiskViews(entries), fstab = parseFstab(entries.find(e => e.name === 'fstab.qcom').bytes.toString('utf8'));
    report.ramdisk = { cpioSha256: sha(cpio), entries: entries.map(e => ({ name: e.name, mode: e.mode, bytes: e.bytes.length, sha256: sha(e.bytes) })),
      views, headerCmdline: boot.header.cmdline, fullBootloaderCmdlineKnown: false,
      fallbackInitial: observeFallback(views.initial, fstab, boot.header.cmdline, views.symlinks.length > 0),
      fallbackForceNormalBoot: observeFallback(views.forceNormalBoot, fstab, boot.header.cmdline, views.symlinks.length > 0),
      symlinksPreventExactFileVisibilityConclusion: views.symlinks.length > 0,
      candidateFirstStageEntriesFromPinnedReportOnly: reports.partition.firstStage.logical };
    const skipPath = '/system/system_ext/etc/init/config/skip_mount.cfg';
    report.skipConfig = { path: skipPath, initialExactRegularFile: views.initial.find(e => e.path === skipPath) ?? null,
      forceNormalBootExactRegularFile: views.forceNormalBoot.find(e => e.path === skipPath) ?? null,
      postSystemSwitchVisibility: 'unknown-no-system-image-read', binaryNoSkipMountVariant: 'unknown',
      sourceParserCallGuard: 'NO_SKIP_MOUNT', sourceMountLoopCallAfterSwitchRoot: true,
      symlinkResolutionNotExecuted: true };
    report.boot = { header: boot.header, offsets: boot.offsets, payloadBytes: boot.payloadBytes,
      originalImageBytes: boot.originalImageBytes, components: Object.entries(boot.parts).map(([name, b]) => ({ name, bytes: b.length, sha256: sha(b) })) };
    const dtb = splitDtbSequence(boot.parts.dtb), dtbo = parseDtboTable(extracted.dtbo);
    const containers = [{ name: 'boot-dtb', trees: dtb.trees, paddingBytes: dtb.paddingBytes },
      { name: 'dtbo', trees: dtbo.entries, table: dtbo.header, footer: dtbo.footer, paddingBytes: dtbo.paddingBytes }];
    if (boot.parts.recoveryDtbo.length) {
      const recovery = parseDtboTable(boot.parts.recoveryDtbo);
      containers.push({ name: 'boot-recovery-dtbo', trees: recovery.entries, table: recovery.header, footer: recovery.footer });
    }
    if (containers.reduce((n, c) => n + c.trees.length, 0) > DT_LIMITS.trees) throw new Error('Combined tree count budget');
    report.containers = containers.map(c => ({ ...c, trees: c.trees.map(({ bytes, ...tree }) => tree) }));
    evidence('containers.json', JSON.stringify(report.containers, null, 2));
    report.trees = [];
    for (const container of containers) for (const tree of container.trees) {
      const id = `${container.name}-${tree.index}`, filename = path.join(work, `${id}.dtb`);
      exclusiveWrite(filename, tree.bytes, DT_LIMITS.treeBytes); await inputs.track(filename, DT_LIMITS.treeBytes);
      const raw = host(reader, [filename], work);
      const inventory = validateNativeInventory(JSON.parse(raw), tree.bytes);
      const saved = evidence(`${id}.json`, raw);
      const firmwareNodes = inventory.nodes.filter(n => sourceValue(n, 'compatible') === 'android,firmware').map(n => n.path);
      const observations = { id, sha256: tree.sha256, isUnappliedDtboEntry: container.name !== 'boot-dtb',
        defaultPath: observeDtFstab(inventory), alternateFirmwareDirectories: firmwareNodes.filter(p => p !== '/firmware/android')
          .map(p => observeDtFstab(inventory, p)), actualSelectionKnown: false, sourceFunctionsExecuted: false };
      const observationFile = evidence(`${id}-source-observations.json`, JSON.stringify(observations, null, 2));
      const root = inventory.nodes.find(n => n.path === '/');
      report.trees.push({ id, sha256: tree.sha256, inventory: saved, observations: observationFile,
        nodeCount: inventory.nodeCount, propertyCount: inventory.propertyCount,
        statusNodeCount: inventory.nodes.filter(n => property(n, 'status')).length,
        androidFirmwareNodeCount: firmwareNodes.length,
        selectionMetadata: root.properties.filter(p => ['compatible', 'model', 'qcom,msm-id', 'qcom,board-id', 'qcom,pmic-id'].includes(p.name))
          .map(p => p.bytes <= 256 ? p : { name: p.name, bytes: p.bytes, sha256: sha(Buffer.from(p.hex, 'hex')), rawInFullInventory: true }),
        defaultPathObservation: container.name === 'boot-dtb' ? observations.defaultPath : 'unapplied-dtbo-no-effective-tree-assumed',
        alternateDirectoryObservationsInEvidence: observations.alternateFirmwareDirectories.length });
    }
    report.treeCount = report.trees.length;
    report.dtInventoryCompleted = true; report.auditCompleted = true;
  } catch (error) { failures.push(error); }
  let integrity = [];
  try { integrity = await inputs.rehash(); } catch (error) { failures.push(error); }
  if (integrity.some(i => !i.unchanged)) failures.push(new Error('Input/cache cleanup rehash failed'));
  if (work) {
    try {
      if (path.dirname(work) !== process.env.RUNNER_TEMP || !path.basename(work).startsWith('first-stage-dt-audit-')) throw new Error('Unowned temporary cleanup target');
      canonical(work); fs.rmSync(work, { recursive: true });
      if (fs.existsSync(work)) throw new Error('Temporary directory remains');
    } catch (error) { cleanupPassed = false; failures.push(error); }
  }
  let final = finalizedDtReport(report, failures, integrity, cleanupPassed);
  try { final = persistDtReports(final, finalWriter(reportsDir)); }
  catch (error) {
    // These two outputs belong to the fresh directory above. Remove a stale success if retry also fails.
    for (const name of ['first-stage-dt-audit.json', 'summary.md']) {
      const filename = path.join(reportsDir, name);
      try { if (fs.lstatSync(filename).isFile()) fs.unlinkSync(filename); } catch (ignored) { if (ignored.code !== 'ENOENT') console.error(ignored.message); }
    }
    throw error;
  }
  console.log(reportSummary(final));
  if (!final.auditCompleted) process.exitCode = 1;
  return final;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => { console.error(String(error.message).slice(0, 4096)); process.exitCode = 1; });
}
