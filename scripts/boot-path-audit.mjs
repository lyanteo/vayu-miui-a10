import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash } from './cache.mjs';

const AVBTOOL = {
  revision: '386fb90492db3bd6bc484a579bcde5b43a2a0292',
  sha256: '1f1fddd2764eba76dc659415406062251edcf2eb6b4e83b0f01d0224cd631281',
};
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function parseFstab(text) {
  const entries = [];
  for (const [index, raw] of text.split(/\r?\n/).entries()) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    const fields = line.split(/\s+/);
    if (fields.length !== 5 || !fields[1].startsWith('/')) throw new Error(`Malformed fstab line ${index + 1}`);
    entries.push({ line: index + 1, source: fields[0], mountPoint: fields[1], fsType: fields[2],
      mountFlags: fields[3].split(','), managerFlags: fields[4].split(',') });
  }
  return entries;
}

export function parseDynamicPartitions(text) {
  const groups = new Map();
  const partitions = new Map();
  const operations = [];
  let removeAllGroups = false;
  const integer = (value, label) => {
    if (!/^\d+$/.test(value)) throw new Error(`Invalid ${label} size`);
    const number = Number(value);
    if (!Number.isSafeInteger(number) || number <= 0 || number % 4096) throw new Error(`Invalid ${label} size`);
    return number;
  };
  for (const [index, raw] of text.split(/\r?\n/).entries()) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    const fields = line.split(/\s+/);
    const lineNumber = index + 1;
    if (fields[0] === 'remove_all_groups' && fields.length === 1) {
      if (removeAllGroups) throw new Error(`Duplicate remove_all_groups at line ${lineNumber}`);
      removeAllGroups = true;
      operations.push({ op: fields[0], line: lineNumber });
    } else if (fields[0] === 'add_group' && fields.length === 3) {
      if (!/^[A-Za-z0-9_]+$/.test(fields[1]) || groups.has(fields[1])) throw new Error(`Invalid group at line ${lineNumber}`);
      groups.set(fields[1], { name: fields[1], bytes: integer(fields[2], 'group'), line: lineNumber });
      operations.push({ op: fields[0], group: fields[1], bytes: groups.get(fields[1]).bytes, line: lineNumber });
    } else if (fields[0] === 'add' && fields.length === 3) {
      if (!/^[A-Za-z0-9_]+$/.test(fields[1]) || !groups.has(fields[2]) || partitions.has(fields[1])) {
        throw new Error(`Invalid partition at line ${lineNumber}`);
      }
      partitions.set(fields[1], { name: fields[1], group: fields[2], bytes: 0, line: lineNumber });
      operations.push({ op: fields[0], partition: fields[1], group: fields[2], line: lineNumber });
    } else if (fields[0] === 'resize' && fields.length === 3) {
      if (!partitions.has(fields[1])) throw new Error(`Resize references unknown partition at line ${lineNumber}`);
      const bytes = integer(fields[2], 'partition');
      const partition = partitions.get(fields[1]);
      if (partition.bytes) throw new Error(`Duplicate resize at line ${lineNumber}`);
      partition.bytes = bytes;
      operations.push({ op: fields[0], partition: fields[1], bytes, line: lineNumber });
    } else {
      throw new Error(`Unsupported dynamic partition operation at line ${lineNumber}`);
    }
  }
  return { removeAllGroups, groups: [...groups.values()], partitions: [...partitions.values()], operations };
}

export function validateDynamicPartitions(parsed, expected) {
  const issues = [];
  const group = parsed.groups.find(item => item.name === expected.group);
  if (!parsed.removeAllGroups) issues.push('missing-remove-all-groups');
  if (!group) issues.push('expected-group-missing');
  else if (group.bytes !== expected.superBytes) issues.push('group-size-differs-from-stock-super');
  const expectedNames = [...expected.logicalPartitions].sort();
  const actualNames = parsed.partitions.map(item => item.name).sort();
  if (JSON.stringify(actualNames) !== JSON.stringify(expectedNames)) issues.push('logical-partition-set-mismatch');
  for (const item of parsed.partitions) {
    if (item.group !== expected.group) issues.push(`partition-in-wrong-group:${item.name}`);
    if (!item.bytes) issues.push(`partition-not-resized:${item.name}`);
  }
  const resizedBytes = parsed.partitions.reduce((total, item) => total + item.bytes, 0);
  const portGroupLimit = expected.proposedGroupLimitBytes ?? expected.superBytes - (expected.metadataReserveBytes ?? 0);
  return { status: issues.length ? 'stock-layout-mismatch' : 'stock-layout-matches', issues,
    group: expected.group, declaredGroupBytes: group?.bytes ?? null, stockSuperBytes: expected.superBytes,
    proposedPortGroupLimitBytes: portGroupLimit, resizedLogicalBytes: resizedBytes,
    resizedLogicalBytesFitProposedPortGroup: resizedBytes <= portGroupLimit,
    operationCount: parsed.operations.length, logicalPartitions: parsed.partitions.map(item => ({ ...item })) };
}

export function reviewFstab(entries) {
  const firstStageMounts = [];
  const logicalMounts = [];
  const avbBindings = [];
  const removableVolumes = [];
  const internalMutationRisks = [];
  const encryption = [];
  for (const entry of entries) {
    const flags = entry.managerFlags;
    const firstStage = flags.includes('first_stage_mount');
    const removable = flags.some(flag => flag.startsWith('voldmanaged='));
    const rawPartition = ['emmc', 'mtd', 'bml'].includes(entry.fsType);
    const internal = !removable && (entry.source.startsWith('/dev/block/') || flags.includes('logical'));
    if (firstStage) firstStageMounts.push(entry.mountPoint);
    if (flags.includes('logical')) logicalMounts.push({ source: entry.source, mountPoint: entry.mountPoint });
    const avb = flags.find(flag => flag === 'avb' || flag.startsWith('avb='));
    if (avb) avbBindings.push({ mountPoint: entry.mountPoint, vbmeta: avb === 'avb' ? 'vbmeta' : avb.slice(4) });
    if (removable) removableVolumes.push({ source: entry.source, mountPoint: entry.mountPoint, firstStage });
    const encryptionFlags = flags.filter(flag => /^(?:fileencryption|metadata_encryption|keydirectory|encryptable|forceencrypt|forcefdeorfbe)=/.test(flag));
    if (encryptionFlags.length) encryption.push({ mountPoint: entry.mountPoint, flags: encryptionFlags });
    if (!internal || rawPartition) continue;
    const risks = [];
    if (!entry.mountFlags.includes('ro')) risks.push('read-write-mount');
    if (flags.includes('formattable')) risks.push('format-fallback');
    if (flags.includes('check')) risks.push('filesystem-check-may-repair');
    if (flags.includes('quota')) risks.push('quota-metadata-maintenance');
    if (flags.some(flag => flag.startsWith('checkpoint='))) risks.push('checkpoint-state-maintenance');
    if (risks.length) internalMutationRisks.push({ source: entry.source, mountPoint: entry.mountPoint, firstStage, risks });
  }
  return { entries: entries.length, firstStageMounts, logicalMounts, avbBindings, removableVolumes,
    sdCardFirstStageEntryFound: removableVolumes.some(entry => entry.firstStage), internalMutationRisks, encryption,
    safeBootPathValidated: false,
    scope: 'Static stock fstab inspection only; init/services, bootloader and candidate ramdisk are not validated' };
}

export function parseAvbInfo(text) {
  const header = {};
  const descriptors = [];
  let current;
  for (const line of text.split(/\r?\n/)) {
    const top = line.match(/^([A-Za-z][A-Za-z0-9 ()]+):\s*(.*)$/);
    if (top) header[top[1]] = top[2];
    const descriptor = line.match(/^    ([A-Za-z ]+) descriptor:$/);
    if (descriptor) {
      current = { type: descriptor[1], fields: {} };
      descriptors.push(current);
    } else {
      // Properties have no nested fields. Do not attach them to the preceding descriptor.
      if (/^    \S/.test(line)) current = undefined;
      const field = line.match(/^      ([A-Za-z][A-Za-z0-9 ()]+):\s*(.*)$/);
      if (current && field) current.fields[field[1]] = field[2];
    }
  }
  if (!/^[\d.]+(?: \(Sparse\))?$/.test(header['Minimum libavb version'] ?? '')
    || !/^(?:NONE|SHA(?:256|512)_RSA(?:2048|4096|8192))$/.test(header.Algorithm ?? '')
    || !/^\d+$/.test(header.Flags ?? '') || !/^\d+$/.test(header['Rollback Index'] ?? '')
    || !Object.hasOwn(header, 'Descriptors')) throw new Error('Incomplete avbtool info_image output');
  return { header, descriptors, verificationDisabledFlag: Boolean(Number(header.Flags) & 2),
    hashtreeDisabledFlag: Boolean(Number(header.Flags) & 1), signatureVerified: false };
}

export function verifyAvbHash(descriptor, bytes) {
  if (descriptor.type !== 'Hash') throw new Error('An AVB hash descriptor is required');
  const fields = descriptor.fields;
  const size = Number(fields['Image Size']?.replace(/ bytes$/, ''));
  const algorithm = fields['Hash Algorithm'];
  const digest = fields.Digest;
  const salt = fields.Salt;
  if (!['sha256', 'sha512'].includes(algorithm) || !Number.isSafeInteger(size) || size <= 0 || size > bytes.length
    || !/^(?:[a-f0-9]{2})*$/i.test(salt ?? '')
    || !new RegExp(`^[a-f0-9]{${algorithm === 'sha256' ? 64 : 128}}$`, 'i').test(digest ?? '')) {
    throw new Error('Invalid or out-of-range AVB hash descriptor');
  }
  const actual = createHash(algorithm).update(Buffer.from(salt, 'hex')).update(bytes.subarray(0, size)).digest('hex');
  if (actual !== digest.toLowerCase()) throw new Error(`Stock AVB hash mismatch: ${fields['Partition Name']}`);
  return { partition: fields['Partition Name'], algorithm, bytes: size, digestMatched: true,
    signatureVerified: false, trustedBootChainValidated: false };
}

async function main() {
  if (process.env.GITHUB_ACTIONS !== 'true') throw new Error('Large ROM boot inspection runs only on GitHub Actions');
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const reports = path.join(root, 'layout-reports');
  const roms = JSON.parse(fs.readFileSync(path.join(root, 'roms.json')));
  const input = path.join(root, '.boot-audit-input');
  fs.mkdirSync(input, { recursive: true });
  const source = execFileSync('curl', ['--fail', '--location', '--retry', '3', '--max-time', '120', '--silent', '--show-error',
    `https://android.googlesource.com/platform/external/avb/+/${AVBTOOL.revision}/avbtool.py?format=TEXT`],
  { maxBuffer: 2 * 1024 * 1024 });
  const tool = Buffer.from(source.toString(), 'base64');
  if (sha256(tool) !== AVBTOOL.sha256) throw new Error('Pinned AOSP avbtool source checksum mismatch');
  const toolPath = path.join(input, 'avbtool.py');
  fs.writeFileSync(toolPath, tool);
  const results = [];
  const plan = JSON.parse(fs.readFileSync(path.join(root, 'port-plan.json')));
  for (const rom of roms) {
    const archive = path.join(root, '.rom-cache/roms', `${rom.md5}.zip`);
    const checksum = await checkChecksum(archive, rom.md5);
    const names = new Set(execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8' }).trim().split(/\r?\n/));
    const output = path.join(reports, `${rom.role}-${rom.device}`);
    const layout = JSON.parse(fs.readFileSync(path.join(output, 'layout.json')));
    if (layout.source.md5 !== rom.md5 || layout.source.version !== rom.version) throw new Error('Layout source mismatch');
    let dynamicPartitionAudit = { status: 'no-dynamic-partition-op-list', issues: [], operationCount: 0 };
    const dynamicFile = path.join(output, 'dynamic-partitions.txt');
    if (fs.existsSync(dynamicFile)) {
      const dynamic = parseDynamicPartitions(fs.readFileSync(dynamicFile, 'utf8'));
      const expected = rom.device === plan.target ? {
        group: plan.partitionLayout.group, superBytes: plan.partitionLayout.superBytes,
        proposedGroupLimitBytes: plan.partitionLayout.proposedGroupLimitBytes,
        metadataReserveBytes: plan.partitionLayout.metadataReserveBytes,
        logicalPartitions: ['system', 'vendor', 'product', 'odm', 'system_ext'],
      } : { group: dynamic.groups[0]?.name ?? '', superBytes: dynamic.groups[0]?.bytes ?? 0,
        logicalPartitions: dynamic.partitions.map(item => item.name) };
      dynamicPartitionAudit = { ...validateDynamicPartitions(dynamic, expected), source: 'cached dynamic_partitions_op_list' };
    }
    const fstabReports = [];
    for (const item of layout.ramdisk.filter(item => /(?:^|\/)fstab[^/]*$/.test(item.name))) {
      if (item.name.startsWith('/') || item.name.split('/').includes('..')) throw new Error('Unsafe layout fstab path');
      const bytes = fs.readFileSync(path.join(output, 'ramdisk', `${item.name}.txt`));
      if (bytes.length !== item.bytes || sha256(bytes) !== item.sha256) throw new Error('Fstab report checksum mismatch');
      fstabReports.push({ name: item.name, sha256: item.sha256, ...reviewFstab(parseFstab(bytes.toString())) });
    }
    const staging = fs.mkdtempSync(path.join(input, `${rom.device}-`));
    const images = [];
    try {
      for (const member of ['boot.img', 'firmware-update/dtbo.img', 'firmware-update/vbmeta.img', 'firmware-update/vbmeta_system.img']) {
        if (!names.has(member)) continue;
        const bytes = execFileSync('unzip', ['-p', archive, member], { maxBuffer: 192 * 1024 * 1024 });
        const filename = path.join(staging, path.basename(member));
        fs.writeFileSync(filename, bytes, { mode: 0o400 });
        const hasAvb = bytes.subarray(0, 4).toString() === 'AVB0'
          || bytes.subarray(bytes.length - 64, bytes.length - 60).toString() === 'AVBf';
        let avb = null;
        if (hasAvb) {
          const info = execFileSync('python3', [toolPath, 'info_image', '--image', filename],
            { encoding: 'utf8', maxBuffer: 1024 * 1024, timeout: 60000 });
          fs.writeFileSync(path.join(output, `${path.basename(member, '.img')}-avb.txt`), info);
          avb = parseAvbInfo(info);
        }
        images.push({ member, name: path.basename(member, '.img'), bytes: bytes.length, sha256: sha256(bytes), avb });
      }
      const selectedHashChecks = [];
      const chainKeyChecks = [];
      for (const image of images) {
        for (const descriptor of image.avb?.descriptors ?? []) {
          const target = images.find(item => item.name === descriptor.fields['Partition Name']);
          if (!target) continue;
          if (descriptor.type === 'Hash') {
            selectedHashChecks.push({ from: image.name, ...verifyAvbHash(descriptor,
              fs.readFileSync(path.join(staging, `${target.name}.img`))) });
          } else if (descriptor.type === 'Chain Partition') {
            const expected = descriptor.fields['Public key (sha1)'];
            const actual = target.avb?.header['Public key (sha1)'];
            if (!expected || !actual || expected !== actual) throw new Error(`Stock AVB chain key mismatch: ${target.name}`);
            chainKeyChecks.push({ from: image.name, to: target.name, keyIdentifierMatches: true,
              signatureVerified: false, deviceRollbackStateChecked: false });
          }
        }
      }
      const originalCacheUnchanged = await fileHash(archive) === checksum.sha256;
      if (!originalCacheUnchanged) throw new Error('ROM ZIP changed during boot inspection');
      results.push({ source: rom, checksum, originalCacheUnchanged, boot: layout.boot,
        dynamicPartitionAudit, ramdiskFstabs: fstabReports, images, selectedHashChecks, chainKeyChecks,
        candidateRamdiskBuilt: false, recoveryCompatibilityValidated: false,
        safeBootPathValidated: false, deviceBootTested: false, phonePartitionsWritten: false });
    } finally { fs.rmSync(staging, { recursive: true, force: true }); }
  }
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, tool: AVBTOOL,
    method: 'Read-only cached ZIP and ramdisk inspection; AVB metadata parsing and selected stock payload hashes only',
    results, readyToPackage: false, deviceBootTested: false };
  fs.writeFileSync(path.join(reports, 'boot-path.json'), JSON.stringify(report, null, 2));
  const summary = '\n## Stock boot-path risk and AVB inspection\n\n'
    + results.map(result => `- ${result.source.device}: ${result.images.length} stock boot/AVB images inspected, ${result.selectedHashChecks.length} selected payload hash checks and ${result.chainKeyChecks.length} chain key identifier checks. `
      + result.ramdiskFstabs.map(fstab => `${fstab.name}: ${fstab.logicalMounts.length} logical mounts; internal mutation risks at ${fstab.internalMutationRisks.map(item => item.mountPoint).join(', ')}; removable first-stage entry: ${fstab.sdCardFirstStageEntryFound}.`).join(' ')).join('\n')
    + '\n\nAll source ZIP checksums stayed unchanged. AVB signatures, device rollback state, recovery compatibility and candidate boot were not validated. Stock fstab may mount, repair or format internal data/metadata and write persist/cache; temporary boot is not a safe no-write test. SD storage entries do not prove SD OS boot support. No boot image, installer or phone partition was modified.\n';
  fs.appendFileSync(path.join(reports, 'summary.md'), summary);
  console.log(summary);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.stack); process.exitCode = 1; });
}
