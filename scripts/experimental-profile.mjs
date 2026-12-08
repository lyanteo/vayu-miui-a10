import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { gzipSync, gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { extractMember, parseReadelf } from './native-audit.mjs';
import { bootHeader, cpioEntries } from './layout-audit.mjs';
import { parseFstab, reviewFstab } from './boot-path-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const reports = path.join(project, 'experimental-profile-reports');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const align = (value, size) => Math.ceil(value / size) * size;
const encryption = /^(?:fileencryption|metadata_encryption|keydirectory|forceencrypt|forcefdeorfbe|encryptable)=/;

export function unencryptedFstab(text) {
  const entries = new Map(parseFstab(text).map(item => [item.line, item]));
  const changes = [];
  const parts = text.split(/(\r?\n)/);
  for (let index = 0; index < parts.length; index += 2) {
    const entry = entries.get(index / 2 + 1);
    if (!entry) continue;
    const managerFlags = entry.managerFlags.filter(flag => !encryption.test(flag));
    const mountFlags = entry.mountFlags.filter(flag => flag !== 'inlinecrypt');
    const removedManagerFlags = entry.managerFlags.filter(flag => encryption.test(flag));
    const removedMountFlags = entry.mountFlags.filter(flag => flag === 'inlinecrypt');
    if (!removedManagerFlags.length && !removedMountFlags.length) continue;
    const fields = parts[index].match(/^(\s*\S+\s+\S+\s+\S+\s+)(\S+)(\s+)(\S+)(\s*(?:#.*)?)$/);
    if (!fields) throw new Error(`Cannot preserve fstab formatting at line ${entry.line}`);
    parts[index] = fields[1] + (mountFlags.join(',') || 'defaults') + fields[3]
      + (managerFlags.join(',') || 'defaults') + fields[5];
    changes.push({ line: entry.line, mountPoint: entry.mountPoint, removedManagerFlags, removedMountFlags });
  }
  const candidate = parts.join('');
  const after = parseFstab(candidate);
  if (after.some(item => item.managerFlags.some(flag => encryption.test(flag)) || item.mountFlags.includes('inlinecrypt'))) {
    throw new Error('Encryption options remain in candidate fstab');
  }
  return { text: candidate, changes, sourceSha256: hash(Buffer.from(text)), sha256: hash(Buffer.from(candidate)),
    review: reviewFstab(after), existingEncryptedUserdataSupported: false, bootValidated: false };
}

export function permissiveCmdline(cmdline) {
  if (typeof cmdline !== 'string' || /[\0\r\n]/.test(cmdline)) throw new Error('Invalid boot cmdline');
  const args = cmdline.trim().split(/\s+/).filter(Boolean);
  if (args.includes('selinux=0')) throw new Error('Disabled SELinux is different from the requested permissive mode');
  const candidate = [...args.filter(arg => !arg.startsWith('androidboot.selinux=')), 'androidboot.selinux=permissive'].join(' ');
  if (Buffer.byteLength(candidate) > 1534) throw new Error('Candidate cmdline exceeds boot v2 storage');
  return candidate;
}

export function patchRamdiskFstabs(bytes) {
  const chunks = [];
  const files = [];
  const entries = [];
  const names = new Set();
  let offset = 0;
  while (offset + 110 <= bytes.length) {
    const header = bytes.subarray(offset, offset + 110).toString('ascii');
    const magic = header.slice(0, 6);
    if (!['070701', '070702'].includes(magic) || !/^[a-f0-9]{104}$/i.test(header.slice(6))) throw new Error('Invalid CPIO record');
    const fields = Array.from({ length: 13 }, (_, index) => Number.parseInt(header.slice(6 + index * 8, 14 + index * 8), 16));
    const [mode, size, nameSize] = [fields[1], fields[6], fields[11]];
    const dataOffset = align(offset + 110 + nameSize, 4);
    if (nameSize < 1 || dataOffset + size > bytes.length) throw new Error('Truncated CPIO record');
    const nameBytes = bytes.subarray(offset + 110, offset + 110 + nameSize);
    if (nameBytes[nameSize - 1] !== 0 || nameBytes.subarray(0, -1).includes(0)) throw new Error('Invalid CPIO name');
    const name = nameBytes.subarray(0, -1).toString('utf8');
    if (path.posix.isAbsolute(name) || name.split('/').includes('..') || names.has(name)) throw new Error('Unsafe or duplicate CPIO name');
    names.add(name);
    const original = bytes.subarray(dataOffset, dataOffset + size);
    const sum = data => data.reduce((total, byte) => (total + byte) >>> 0, 0);
    if (magic === '070702' && sum(original) !== fields[12]) throw new Error('CPIO CRC differs');
    if (name === 'TRAILER!!!') {
      const end = align(dataOffset + size, 4);
      if (size || end > bytes.length || bytes.subarray(end).some(byte => byte !== 0)) throw new Error('Invalid CPIO trailer');
      chunks.push(bytes.subarray(offset, end));
      const body = Buffer.concat(chunks);
      const candidate = Buffer.concat([body, Buffer.alloc(align(body.length, 512) - body.length)]);
      const parsed = cpioEntries(candidate);
      if (parsed.length !== entries.length || !files.length) throw new Error('Ramdisk fstab inventory differs or is empty');
      for (const [index, item] of parsed.entries()) {
        const expected = entries[index];
        if (item.name !== expected.name || item.mode !== expected.mode || hash(item.bytes) !== expected.sha256) throw new Error('Repacked ramdisk differs');
      }
      return { bytes: candidate, files, entries, sourceSha256: hash(bytes), sha256: hash(candidate), metadataPreserved: true };
    }
    let data = original;
    const prefix = Buffer.from(bytes.subarray(offset, dataOffset));
    if (/(?:^|\/)fstab[^/]*$/.test(name)) {
      if ((mode & 0xf000) !== 0x8000 || size > 256 * 1024) throw new Error('Unexpected ramdisk fstab type or size');
      const patched = unencryptedFstab(original.toString('utf8'));
      data = Buffer.from(patched.text);
      prefix.write(data.length.toString(16).padStart(8, '0'), 54, 8, 'ascii');
      if (magic === '070702') prefix.write(sum(data).toString(16).padStart(8, '0'), 102, 8, 'ascii');
      files.push({ name, mode, ...patched });
    }
    chunks.push(prefix, data, Buffer.alloc(align(data.length, 4) - data.length));
    entries.push({ name, mode, uid: fields[2], gid: fields[3], mtime: fields[5], sha256: hash(data),
      metadataFieldsPreserved: fields.filter((_, index) => ![6, 12].includes(index)) });
    offset = align(dataOffset + size, 4);
  }
  throw new Error('CPIO trailer missing');
}

function debugfs(image, command) {
  return execFileSync('debugfs', ['-R', command, image], { encoding: 'utf8', maxBuffer: 1024 * 1024, timeout: 60000 });
}

function inode(image, member) {
  const text = debugfs(image, `stat ${member}`);
  return /Inode:\s+\d+\s+Type:\s+regular\b/.test(text) ? text : null;
}

function readImageFile(image, member, target) {
  if (!/^\/[A-Za-z0-9_./+-]+$/.test(member) || /["\r\n\\]/.test(target)) throw new Error('Unsafe debugfs path');
  const metadata = inode(image, member);
  if (!metadata) return null;
  debugfs(image, `dump ${member} "${target}"`);
  return { bytes: fs.readFileSync(target), metadata };
}

function initEvidence(bytes, filename, source) {
  fs.writeFileSync(filename, bytes);
  const text = execFileSync('strings', ['--all', filename], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  const symbols = execFileSync('readelf', ['--wide', '--symbols', '--dynamic', filename], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  const parsed = parseReadelf(symbols);
  return { source, sha256: hash(bytes), bytes: bytes.length,
    strings: ['androidboot.selinux', 'permissive', 'selinux_setup', 'security_setenforce', 'security_getenforce']
      .map(marker => ({ marker, observed: text.split('\n').includes(marker) })),
    needed: parsed.needed, enforcementSymbols: symbols.split('\n').filter(line => /IsEnforcing|StatusFromCmdline|SelinuxInitialize|security_setenforce|security_getenforce/.test(line)),
    permissiveArgumentHandlingValidated: false, executed: false };
}

async function main() {
  if (process.env.GITHUB_ACTIONS !== 'true') throw new Error('Experimental ROM profile preparation runs only on GitHub Actions');
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  if (plan.experimentalProfile?.requestedByUser !== true || plan.experimentalProfile.dataEncryption !== 'disabled'
    || plan.experimentalProfile.selinux !== 'permissive') throw new Error('Explicit unencrypted/permissive candidate request required');
  fs.mkdirSync(reports, { recursive: true });
  const bundle = path.join(reports, 'candidate');
  fs.mkdirSync(bundle);
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const base = roms.find(item => item.role === 'base');
  const donor = roms.find(item => item.role === 'donor');
  const layoutRoot = path.join(project, 'experimental-layout-input');
  const audit = JSON.parse(fs.readFileSync(path.join(layoutRoot, 'boot-path.json')));
  if (!/^\d+$/.test(process.env.LAYOUT_RUN_ID ?? '') || audit.run !== process.env.LAYOUT_RUN_ID) throw new Error('Layout run differs');
  const checksums = [];
  for (const rom of roms) {
    const archive = path.join(project, '.rom-cache/roms', `${rom.md5}.zip`);
    const checksum = await checkChecksum(archive, rom.md5);
    const result = audit.results.find(item => item.source.md5 === rom.md5 && item.source.version === rom.version);
    if (!result || result.checksum.sha256 !== checksum.sha256) throw new Error('ROM source differs from stock layout audit');
    checksums.push({ rom, archive, checksum });
  }
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-experimental-profile-'));
  try {
    const baseAudit = audit.results.find(item => item.source.role === 'base');
    const boot = execFileSync('unzip', ['-p', checksums.find(item => item.rom.role === 'base').archive, 'boot.img'], { maxBuffer: 192 * 1024 * 1024 });
    if (hash(boot) !== baseAudit.images.find(item => item.name === 'boot').sha256) throw new Error('Boot image differs from layout audit');
    const header = bootHeader(boot);
    if (header.headerVersion !== 2) throw new Error('Expected vayu boot v2');
    const cpio = gunzipSync(boot.subarray(header.ramdiskOffset, header.ramdiskOffset + header.ramdiskSize), { maxOutputLength: 128 * 1024 * 1024 });
    const originalEntries = cpioEntries(cpio);
    const patched = patchRamdiskFstabs(cpio);
    for (const file of patched.files) {
      const expected = baseAudit.ramdiskFstabs.find(item => item.name === file.name);
      if (!expected || expected.sha256 !== file.sourceSha256) throw new Error('Ramdisk fstab differs from verified audit');
    }
    const ramdisk = gzipSync(patched.bytes, { level: 9 });
    fs.writeFileSync(path.join(bundle, 'ramdisk-no-encryption.cpio.gz'), ramdisk);
    const cmdline = permissiveCmdline(header.cmdline);
    fs.writeFileSync(path.join(bundle, 'boot-cmdline.txt'), `${cmdline}\n`);
    const inits = [initEvidence(originalEntries.find(item => item.name === 'init').bytes,
      path.join(work, 'ramdisk-init'), 'vayu stock boot ramdisk /init')];
    const fstabs = patched.files.map(({ text, ...file }) => ({ scope: 'boot-ramdisk', ...file }));
    for (const file of patched.files) fs.writeFileSync(path.join(reports, `ramdisk-${path.basename(file.name)}.txt`), file.text);

    const key = extractorKey();
    const vendor = await readVendorCache(vendorCacheDirectory(path.join(project, '.rom-cache'), base, key), base, key);
    if (!vendor) throw new Error('Verified stock vayu vendor cache required');
    const vendorHash = await fileHash(vendor.image);
    const listing = debugfs(vendor.image, 'ls -p /etc');
    const vendorNames = listing.split('\n').map(line => line.split('/')[5]).filter(name => /^fstab[A-Za-z0-9_.-]*$/.test(name ?? ''));
    if (!vendorNames.length) throw new Error('No stock vendor fstab found');
    for (const name of vendorNames) {
      const source = readImageFile(vendor.image, `/etc/${name}`, path.join(work, 'vendor-fstab'));
      if (!source) throw new Error('Vendor fstab must be a regular file');
      const file = unencryptedFstab(source.bytes.toString('utf8'));
      const target = path.join(bundle, 'vendor/etc', name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, file.text);
      fs.writeFileSync(path.join(reports, `vendor-${name}.txt`), file.text);
      const { text, ...metadata } = file;
      fstabs.push({ scope: 'vendor-file-overlay', name: `/vendor/etc/${name}`, sourceInode: source.metadata, ...metadata });
    }
    const vendorCacheUnchanged = await fileHash(vendor.image) === vendorHash;
    if (!vendorCacheUnchanged) throw new Error('Stock vendor cache changed');

    const donorArchive = checksums.find(item => item.rom.role === 'donor').archive;
    const transfer = execFileSync('unzip', ['-p', donorArchive, 'system.transfer.list'], { encoding: 'utf8' });
    const systemImage = path.join(work, 'donor-system.img');
    await extractMember(donorArchive, 'system.new.dat.br', systemImage, transfer);
    const system = inode(systemImage, '/system/build.prop') ? '/system' : '';
    const donorInit = readImageFile(systemImage, `${system}/bin/init`, path.join(work, 'donor-init'));
    if (!donorInit) throw new Error('Original donor second-stage init not found as a regular file');
    inits.push(initEvidence(donorInit.bytes, path.join(work, 'donor-init'), 'raphael Android 10 /system/bin/init'));
    for (const item of checksums) {
      if (await fileHash(item.archive) !== item.checksum.sha256) throw new Error('Source ROM cache changed');
    }
    const blockers = [
      'Permissive cmdline request is prepared; stock init handling and kernel permissive support are not validated',
      'Candidate ramdisk and vendor fstab overlays are separate inputs, not a rebuilt signed boot or complete ROM',
      'All system/product/system_ext/odm fstab and init sources still require assembly-wide review',
      'Existing encrypted userdata is not converted by removing encryption flags; no phone data was accessed',
      'Policy loading/neverallow failures, VINTF/HAL, Binder IPC, full namespaces, recovery and AVB adaptation remain unresolved',
    ];
    const result = { schema: 1, run: process.env.GITHUB_RUN_ID, layoutRun: process.env.LAYOUT_RUN_ID,
      requestedProfile: plan.experimentalProfile, source: { base, donor },
      ramdisk: { bytes: ramdisk.length, sha256: hash(ramdisk), sourceCpioSha256: patched.sourceSha256,
        candidateCpioSha256: patched.sha256, metadataPreserved: patched.metadataPreserved, entries: patched.entries,
        stockInitUnchanged: true, fullBootImageBuilt: false },
      fstabs, cmdline: { source: header.cmdline, candidate: cmdline, appliedToBootImage: false }, inits,
      vendorCacheUnchanged, originalZipCachesUnchanged: true,
      existingEncryptedUserdataSupported: false, permissiveBootValidated: false, unencryptedDataBootValidated: false,
      appliedToRomImages: false, candidateRamdiskBuilt: true, candidateBootImageBuilt: false,
      readyToPackage: false, safeBootPathValidated: false, deviceBootTested: false,
      phonePartitionsWritten: false, currentPhoneSelinuxChanged: false, blockers };
    fs.writeFileSync(path.join(reports, 'experimental-profile.json'), JSON.stringify(result, null, 2));
    fs.writeFileSync(path.join(bundle, 'profile-manifest.json'), JSON.stringify(result, null, 2));
    const summary = '# Unencrypted-data / permissive experimental profile\n\n'
      + `Prepared a metadata-preserving candidate ramdisk and ${vendorNames.length} vendor fstab overlay(s). Removed encryption flags from ${fstabs.reduce((total, file) => total + file.changes.length, 0)} mount entries. Stock ZIP/vendor caches stayed unchanged.\n\n`
      + 'The cmdline requests androidboot.selinux=permissive; stock init and kernel acceptance are not validated. No complete boot image or ROM was built, no data was decrypted and no executable from the ROM was run.\n\n'
      + blockers.map(item => `- ${item}`).join('\n') + '\n\nPackaging, safe-boot and device-boot gates remain false.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    fs.mkdirSync(reports, { recursive: true });
    fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.stack);
    process.exitCode = 1;
  });
}
