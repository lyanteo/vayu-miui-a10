import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash } from './cache.mjs';
import { bootHeader, cpioEntries } from './layout-audit.mjs';
import { parseFstab, reviewFstab, verifyAvbHash } from './boot-path-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const reports = path.join(project, 'boot-candidate-reports');
const candidates = path.join(project, 'boot-candidate-output');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const align = (value, size) => Math.ceil(value / size) * size;
const MKBOOTIMG = {
  repository: 'https://android.googlesource.com/platform/system/core',
  revision: '5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7',
  member: 'mkbootimg/mkbootimg.py',
  sha256: '4d87cfb5482efcd556008cfe563ae442a934acb7ef0df082d422307f26a120b7',
};

function bootId(parts) {
  const sha = createHash('sha1');
  for (const name of ['kernel', 'ramdisk', 'second', 'recoveryDtbo', 'dtb']) {
    const bytes = parts[name];
    const size = Buffer.alloc(4);
    size.writeUInt32LE(bytes.length);
    sha.update(bytes).update(size);
  }
  return Buffer.concat([sha.digest(), Buffer.alloc(12)]);
}

export function splitBootV2(bytes) {
  const header = bootHeader(bytes);
  if (header.headerVersion !== 2 || bytes.readUInt32LE(1644) !== 1660) throw new Error('Complete v2 boot header required');
  let limit = bytes.length;
  if (header.avbFooter) {
    const value = bytes.readBigUInt64BE(bytes.length - 64 + 12);
    if (value > BigInt(Number.MAX_SAFE_INTEGER) || value < BigInt(header.pageSize) || value > BigInt(bytes.length - 64)) throw new Error('Invalid stock AVB original image size');
    limit = Number(value);
  }
  let offset = header.pageSize;
  const parts = {};
  const offsets = {};
  for (const [name, size] of [
    ['kernel', header.kernelSize], ['ramdisk', header.ramdiskSize], ['second', bytes.readUInt32LE(24)],
    ['recoveryDtbo', bytes.readUInt32LE(1632)], ['dtb', bytes.readUInt32LE(1648)],
  ]) {
    if (offset + size > limit) throw new Error(`Truncated boot ${name}`);
    if (name === 'recoveryDtbo') {
      const expected = size ? BigInt(offset) : 0n;
      if (bytes.readBigUInt64LE(1636) !== expected) throw new Error('Unexpected recovery DTBO offset');
    }
    offsets[name] = offset;
    parts[name] = bytes.subarray(offset, offset + size);
    offset += align(size, header.pageSize);
  }
  if (offset > limit || bytes.subarray(offset, limit).some(byte => byte !== 0)) throw new Error('Unexpected data outside boot payloads');
  return { header, parts, offsets, payloadBytes: offset, originalImageBytes: limit,
    imageIdMatches: bootId(parts).equals(bytes.subarray(576, 608)) };
}

export function rebuildBootV2(source, ramdisk, cmdline) {
  const original = splitBootV2(source);
  if (!original.imageIdMatches || !ramdisk.length) throw new Error('Verified stock boot ID and nonempty candidate ramdisk required');
  if (typeof cmdline !== 'string' || /[^\x20-\x7e]/.test(cmdline) || Buffer.byteLength(cmdline) > 1535) throw new Error('Invalid v2 boot cmdline');
  const parts = { ...original.parts, ramdisk };
  const header = Buffer.from(source.subarray(0, original.header.pageSize));
  header.writeUInt32LE(ramdisk.length, 16);
  header.fill(0, 64, 576);
  header.fill(0, 608, 1632);
  const text = Buffer.from(cmdline);
  text.subarray(0, 512).copy(header, 64);
  text.subarray(512).copy(header, 608);
  bootId(parts).copy(header, 576);
  const recoveryOffset = header.length + ['kernel', 'ramdisk', 'second']
    .reduce((total, name) => total + align(parts[name].length, original.header.pageSize), 0);
  header.writeBigUInt64LE(parts.recoveryDtbo.length ? BigInt(recoveryOffset) : 0n, 1636);
  const chunks = [header];
  for (const name of ['kernel', 'ramdisk', 'second', 'recoveryDtbo', 'dtb']) {
    chunks.push(parts[name], Buffer.alloc(align(parts[name].length, original.header.pageSize) - parts[name].length));
  }
  const bytes = Buffer.concat(chunks);
  const rebuilt = splitBootV2(bytes);
  if (!rebuilt.imageIdMatches || rebuilt.header.cmdline !== cmdline || rebuilt.header.avbFooter) throw new Error('Rebuilt boot metadata differs');
  for (const name of ['kernel', 'second', 'recoveryDtbo', 'dtb']) {
    if (!original.parts[name].equals(rebuilt.parts[name])) throw new Error(`Stock ${name} changed`);
  }
  for (const [offset, size] of [[12, 4], [20, 4], [28, 4], [32, 4], [36, 28], [1644, 16]]) {
    if (!source.subarray(offset, offset + size).equals(bytes.subarray(offset, offset + size))) throw new Error('Hardware/header identity changed');
  }
  return { bytes, original, rebuilt, avbReady: false, safeBootPathValidated: false, deviceBootTested: false };
}

export function embeddedKernelConfig(bytes) {
  let decoded = bytes;
  const kernelCompression = bytes.subarray(0, 2).toString('hex') === '1f8b' ? 'gzip' : 'raw-or-unrecognized';
  if (kernelCompression === 'gzip') {
    try { decoded = gunzipSync(bytes, { maxOutputLength: 256 * 1024 * 1024 }); }
    catch { return { found: false, kernelCompression, reason: 'kernel-gzip-decode-unavailable', permissiveBootValidated: false }; }
  }
  const start = decoded.indexOf('IKCFG_ST');
  const end = start < 0 ? -1 : decoded.indexOf('IKCFG_ED', start + 8);
  if (start < 0 || end < 0) return { found: false, kernelCompression, reason: 'embedded-config-not-found', permissiveBootValidated: false };
  const config = gunzipSync(decoded.subarray(start + 8, end), { maxOutputLength: 2 * 1024 * 1024 }).toString('utf8');
  const names = ['CONFIG_SECURITY_SELINUX', 'CONFIG_SECURITY_SELINUX_DEVELOP', 'CONFIG_SECURITY_SELINUX_BOOTPARAM', 'CONFIG_SECURITY_SELINUX_BOOTPARAM_VALUE'];
  return { found: true, kernelCompression, configSha256: hash(Buffer.from(config)),
    options: Object.fromEntries(names.map(name => [name, config.match(new RegExp(`^${name}=(.+)$`, 'm'))?.[1]
      ?? (config.includes(`# ${name} is not set`) ? 'n' : null)])), permissiveBootValidated: false };
}

async function main() {
  if (process.env.GITHUB_ACTIONS !== 'true') throw new Error('Boot image assembly runs only on GitHub Actions');
  fs.mkdirSync(reports, { recursive: true });
  fs.mkdirSync(candidates);
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const base = roms.find(item => item.role === 'base');
  const profileRoot = path.join(project, 'boot-profile-input');
  const profile = JSON.parse(fs.readFileSync(path.join(profileRoot, 'experimental-profile.json')));
  const candidateRoot = path.join(profileRoot, 'candidate');
  const manifest = JSON.parse(fs.readFileSync(path.join(candidateRoot, 'profile-manifest.json')));
  const layout = JSON.parse(fs.readFileSync(path.join(project, 'boot-layout-input/boot-path.json')));
  const source = layout.results.find(item => item.source.role === 'base');
  if (JSON.stringify(profile) !== JSON.stringify(manifest) || profile.run !== process.env.PROFILE_RUN_ID
    || profile.layoutRun !== process.env.LAYOUT_RUN_ID || layout.run !== process.env.LAYOUT_RUN_ID
    || profile.run !== plan.experimentalProfile?.run || profile.candidateRamdiskBuilt !== true
    || profile.source.base.md5 !== base.md5 || profile.source.base.version !== base.version
    || source.source.md5 !== base.md5 || source.source.version !== base.version
    || plan.experimentalProfile.dataEncryption !== 'disabled' || plan.experimentalProfile.selinux !== 'permissive') throw new Error('Boot/profile source or requested mode differs');
  const archive = path.join(project, '.rom-cache/roms', `${base.md5}.zip`);
  const checksum = await checkChecksum(archive, base.md5);
  if (checksum.sha256 !== source.checksum.sha256) throw new Error('Base ZIP differs from audited stock source');
  const stock = execFileSync('unzip', ['-p', archive, 'boot.img'], { maxBuffer: 192 * 1024 * 1024 });
  if (hash(stock) !== source.images.find(item => item.name === 'boot').sha256) throw new Error('Stock boot checksum differs');
  const ramdisk = fs.readFileSync(path.join(candidateRoot, 'ramdisk-no-encryption.cpio.gz'));
  if (hash(ramdisk) !== profile.ramdisk.sha256 || ramdisk.length !== profile.ramdisk.bytes) throw new Error('Candidate ramdisk checksum differs');
  const cpio = gunzipSync(ramdisk, { maxOutputLength: 128 * 1024 * 1024 });
  if (hash(cpio) !== profile.ramdisk.candidateCpioSha256) throw new Error('Candidate CPIO checksum differs');
  const entries = cpioEntries(cpio);
  for (const expected of profile.ramdisk.entries) {
    const item = entries.find(entry => entry.name === expected.name);
    if (!item || item.mode !== expected.mode || hash(item.bytes) !== expected.sha256) throw new Error('Candidate ramdisk entry differs');
  }
  const fstabs = entries.filter(item => /(?:^|\/)fstab[^/]*$/.test(item.name));
  if (!fstabs.length || fstabs.some(item => reviewFstab(parseFstab(item.bytes.toString('utf8'))).encryption.length)) throw new Error('Candidate ramdisk has encryption or no fstab');
  const cmdline = fs.readFileSync(path.join(candidateRoot, 'boot-cmdline.txt'), 'utf8').trim();
  if (cmdline !== profile.cmdline.candidate || !cmdline.split(' ').includes('androidboot.selinux=permissive')) throw new Error('Candidate permissive request differs');
  const result = rebuildBootV2(stock, ramdisk, cmdline);
  if (hash(gunzipSync(result.original.parts.ramdisk)) !== profile.ramdisk.sourceCpioSha256) throw new Error('Candidate provenance differs from original ramdisk');

  const work = path.join(candidates, 'components');
  fs.mkdirSync(work);
  for (const [name, bytes] of Object.entries(result.rebuilt.parts)) fs.writeFileSync(path.join(work, name), bytes);
  const rawTool = execFileSync('curl', ['--fail', '--location', '--retry', '3', '--max-time', '120', '--silent', '--show-error',
    `${MKBOOTIMG.repository}/+/${MKBOOTIMG.revision}/${MKBOOTIMG.member}?format=TEXT`], { maxBuffer: 2 * 1024 * 1024 });
  const tool = Buffer.from(rawTool.toString(), 'base64');
  if (hash(tool) !== MKBOOTIMG.sha256) throw new Error('Pinned mkbootimg checksum differs');
  const toolPath = path.join(work, 'mkbootimg.py');
  fs.writeFileSync(toolPath, tool);
  const reference = path.join(work, 'reference-boot.img');
  const header = result.original.header;
  const args = [toolPath, '--header_version', '2', '--base', '0', '--pagesize', String(header.pageSize),
    '--kernel_offset', String(stock.readUInt32LE(12)), '--ramdisk_offset', String(stock.readUInt32LE(20)),
    '--second_offset', String(stock.readUInt32LE(28)), '--tags_offset', String(stock.readUInt32LE(32)),
    '--dtb_offset', String(stock.readBigUInt64LE(1652)), '--board', stock.subarray(48, 64).toString('utf8').split('\0')[0],
    '--os_version', header.osVersion, '--os_patch_level', `${header.securityPatch}-01`, '--cmdline', cmdline,
    '--kernel', path.join(work, 'kernel'), '--ramdisk', path.join(work, 'ramdisk'), '-o', reference];
  for (const [name, flag] of [['second', '--second'], ['recoveryDtbo', '--recovery_dtbo'], ['dtb', '--dtb']]) {
    if (result.rebuilt.parts[name].length) args.push(flag, path.join(work, name));
  }
  execFileSync('python3', args, { timeout: 120000 });
  if (!fs.readFileSync(reference).equals(result.bytes)) throw new Error('Independent AOSP mkbootimg bytes differ from candidate');
  if (result.bytes.length > plan.partitionLayout.bootBytes) throw new Error('Candidate exceeds vayu boot partition');
  const boot = Buffer.alloc(plan.partitionLayout.bootBytes);
  result.bytes.copy(boot);
  const bootPath = path.join(candidates, 'boot.img');
  fs.writeFileSync(bootPath, boot);
  if (!splitBootV2(fs.readFileSync(bootPath)).imageIdMatches) throw new Error('Padded candidate boot ID differs');
  const stockHashChecks = [];
  const staleStockAvbChecks = [];
  for (const image of source.images) for (const descriptor of image.avb?.descriptors ?? []) {
    if (descriptor.type !== 'Hash' || descriptor.fields['Partition Name'] !== 'boot') continue;
    stockHashChecks.push({ from: image.name, ...verifyAvbHash(descriptor, stock) });
    let failed = false;
    try { verifyAvbHash(descriptor, boot); }
    catch (error) {
      if (!error.message.includes('Stock AVB hash mismatch')) throw error;
      failed = true;
    }
    if (!failed) throw new Error('Changed boot unexpectedly matches stock AVB digest');
    staleStockAvbChecks.push({ from: image.name, stockDigestRejected: true });
  }
  if (stockHashChecks.length !== 2) throw new Error('Both stock boot AVB descriptors required');
  const originalZipCacheUnchanged = await fileHash(archive) === checksum.sha256;
  if (!originalZipCacheUnchanged) throw new Error('Stock ZIP cache changed');
  const components = Object.entries(result.rebuilt.parts).map(([name, bytes]) => ({ name, bytes: bytes.length,
    sha256: hash(bytes), stockBytesPreserved: name === 'ramdisk' ? false : bytes.equals(result.original.parts[name]) }));
  const kernelConfig = embeddedKernelConfig(result.original.parts.kernel);
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, profileRun: profile.run, layoutRun: layout.run,
    source: base, checksum, sourceBootSha256: hash(stock),
    boot: { bytes: boot.length, payloadBytes: result.bytes.length, sha256: hash(boot), header: bootHeader(boot),
      imageIdMatches: true, partitionLimitRespected: true, zeroPaddingApplied: true, avbFooter: false },
    components, independentMkbootimg: { ...MKBOOTIMG, bytesMatched: true },
    kernel: { source: 'stock-vayu-boot', rebuiltFromSource: false, bytesPreserved: true,
      config: kernelConfig,
      bootArguments: { androidbootSelinuxPermissive: true, kernelHandlesAndroidbootSelinux: false,
        userspaceMayRequestPermissive: kernelConfig.options?.CONFIG_SECURITY_SELINUX_DEVELOP === 'y',
        permissiveBootValidated: false } },
    stockHashChecks, staleStockAvbChecks, originalZipCacheUnchanged,
    candidateBootImageBuilt: true, cmdlineAppliedToBootImage: true, candidateFstabEncryptionEntries: 0,
    initExecuted: false, kernelExecuted: false, installedInRom: false,
    avbReady: false, signaturesVerified: false, permissiveBootValidated: false,
    unencryptedDataBootValidated: false, safeBootPathValidated: false, readyToPackage: false,
    readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false,
    blockers: ['Candidate has no AVB footer/signature; both stock boot descriptors reject its changed bytes',
      'CONFIG_SECURITY_SELINUX_BOOTPARAM governs kernel selinux=, not Android init androidboot.selinux=; the latter still requires verified init control flow and kernel/policy acceptance',
      'Stock kernel/DTB and first-stage init are retained; Android 10 init/kernel behavior and permissive acceptance remain unvalidated',
      'Vendor fstab overlay and other runtime/policy/VINTF components are not assembled in a complete ROM',
      'Recovery, device rollback/trust state and safe device boot are unvalidated'] };
  fs.writeFileSync(path.join(reports, 'boot-candidate.json'), JSON.stringify(report, null, 2));
  fs.writeFileSync(path.join(candidates, 'boot-manifest.json'), JSON.stringify(report, null, 2));
  fs.writeFileSync(path.join(candidates, 'boot.img.sha256'), `${report.boot.sha256}  boot.img\n`);
  fs.rmSync(work, { recursive: true, force: true });
  fs.writeFileSync(path.join(candidates, 'kernel-vayu-stock'), result.rebuilt.parts.kernel);
  if (result.rebuilt.parts.dtb.length) fs.writeFileSync(path.join(candidates, 'dtb-vayu-stock'), result.rebuilt.parts.dtb);
  const summary = '# Diagnostic vayu boot image assembly\n\n'
    + `Built boot.img: ${boot.length} bytes; payload ${result.bytes.length} bytes. Pinned AOSP mkbootimg output matched byte-for-byte. Stock vayu kernel/DTB and hardware header fields were preserved; no kernel was compiled from source.\n\n`
    + 'The ramdisk fstab has no encryption entries and the image cmdline requests permissive. Neither init nor kernel was executed. Both stock AVB boot descriptors correctly reject the changed image; the candidate is unsigned and has no AVB footer.\n\n'
    + report.blockers.map(item => `- ${item}`).join('\n')
    + '\n\nThis diagnostic artifact is not ready to flash, package or boot. No phone partition was written.\n';
  fs.writeFileSync(path.join(reports, 'summary.md'), summary);
  console.log(summary);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    fs.mkdirSync(reports, { recursive: true });
    fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.stack);
    process.exitCode = 1;
  });
}
