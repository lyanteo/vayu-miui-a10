import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { extractorKey, fileHash, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { elf, fileMetadata, setMetadata, validateElfPatch } from './vendor-overlay.mjs';
import { validateMediaSource, validateMediaElfPatch } from './media-overlay.mjs';
import { mediaConstants } from './media-constants.mjs';
import { unencryptedFstab } from './experimental-profile.mjs';

// These are the exact, already reviewed artifacts, not arbitrary workflow inputs.
export const ASSEMBLY_SOURCES = Object.freeze({
  graphics: { run: '47877393918', manifest: 'overlay-manifest.json',
    sha256: '7ae95f646ff190d061ddc3e7e95982d43b4a066b58cca18c13f0c61b96687cef' },
  media: { run: '47914015130', manifest: 'media-overlay-manifest.json',
    sha256: 'cefa22799ec771c42301960ab62acb626aba2ec30d6606dedbe6c385fae70a24' },
  profile: { run: '47998854348', manifest: 'experimental-profile.json',
    sha256: '0599a170a15a4dac71bad2432a53a6caa394b6fdac4a0b13706e790fb3f32ecd' },
});
const GRAPHICS = ['lib', 'lib64'].flatMap((directory, index) => [
  { path: `${directory}/libalRnBRT_GL_GBWRAPPER.so`, abi: index ? 'ELF64-machine183' : 'ELF32-machine40' },
  { path: `${directory}/libvayu_graphicbuffer_compat.so`, abi: index ? 'ELF64-machine183' : 'ELF32-machine40',
    template: `${directory}/libalRnBRT_GL_GBWRAPPER.so` },
]);
const MEDIA = [
  { path: 'lib/vndk/libstagefright_omx.so', abi: 'ELF32-machine40' },
  { path: 'lib/vndk/libvayu_media_compat.so', abi: 'ELF32-machine40', template: 'lib/vndk/libstagefright_omx.so' },
];
const FSTAB = 'etc/fstab.qcom';
const DIRECTORIES = ['lib', 'lib64', 'lib/vndk', 'etc'];
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const isHash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const normalized = values => values.map(value => JSON.stringify(value)).sort();

export function requireActions(env, platform, uid) {
  if (env.GITHUB_ACTIONS !== 'true' || platform !== 'linux' || env.RUNNER_OS !== 'Linux'
    || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10' || !/^\d+$/.test(env.GITHUB_RUN_ID ?? '') || uid !== 0) {
    throw new Error('Vendor image assembly requires the root GitHub Actions Linux runner for lyanteo/vayu-miui-a10');
  }
}

export function safeRelativePath(member) {
  if (typeof member !== 'string' || !/^[A-Za-z0-9_+.-]+(?:\/[A-Za-z0-9_+.-]+)*$/.test(member)
    || member.split('/').some(part => part === '.' || part === '..')) throw new Error('Unsafe vendor or artifact path');
  return member;
}

// Walk every component: a safe final filename alone does not prevent a symlinked parent.
export function confinedPath(root, member, allowMissing = false) {
  safeRelativePath(member);
  if (!fs.lstatSync(root).isDirectory() || fs.lstatSync(root).isSymbolicLink()) throw new Error('Unsafe root directory');
  const parts = member.split('/');
  let filename = root;
  for (const [index, part] of parts.entries()) {
    filename = path.join(filename, part);
    let stat;
    try { stat = fs.lstatSync(filename); }
    catch (error) {
      if (error.code === 'ENOENT' && allowMissing && index === parts.length - 1) return filename;
      throw error;
    }
    if (stat.isSymbolicLink() || (index < parts.length - 1 && !stat.isDirectory())) throw new Error('Symlink or non-directory path component');
  }
  return filename;
}

function regularFile(root, member, limit = Infinity) {
  const filename = confinedPath(root, member);
  const stat = fs.lstatSync(filename);
  if (!stat.isFile() || stat.nlink !== 1 || stat.size > limit) throw new Error(`Expected a bounded, unshared regular file: ${member}`);
  return filename;
}

function validateMetadata(metadata) {
  if (!metadata || !Number.isInteger(metadata.mode) || metadata.mode < 0 || metadata.mode > 0o7777
    || !['uid', 'gid'].every(key => Number.isInteger(metadata[key]) && metadata[key] >= 0 && metadata[key] <= 0xffffffff)
    || typeof metadata.context !== 'string' || !/^(?:[a-f0-9]{2})+$/.test(metadata.context)
    || !/^u:object_r:[A-Za-z0-9_]+:s0\0$/.test(Buffer.from(metadata.context, 'hex').toString())) {
    throw new Error('Invalid vendor mode, owner or SELinux metadata');
  }
}

export function validateOverlayChanges(changes, kind) {
  const expected = kind === 'graphics' ? GRAPHICS : kind === 'media' ? MEDIA : null;
  if (!expected || !Array.isArray(changes) || changes.length !== expected.length
    || new Set(changes.map(item => item.path)).size !== expected.length) throw new Error('Exact overlay allowlist required');
  for (const item of changes) {
    safeRelativePath(item.path);
    const entry = expected.find(value => value.path === item.path);
    if (!entry || item.abi !== entry.abi || !isHash(item.sha256)
      || (entry.template ? item.originalSha256 !== null : !isHash(item.originalSha256))) {
      throw new Error('Overlay path, ABI or original checksum differs from allowlist');
    }
    validateMetadata(item.metadata);
    if (entry.template && !same(item.metadata, changes.find(value => value.path === entry.template)?.metadata)) {
      throw new Error('Added bridge metadata must match its stock target');
    }
  }
}

function sameRom(source, rom) {
  return rom && ['role', 'device', 'android', 'version', 'filename', 'md5'].every(key => source?.[key] === rom[key]);
}

export function validateAssemblySources({ graphics, media, profile }, roms, plan, runs) {
  if (plan.readyToPackage !== false || plan.deviceBootTested !== false
    || plan.experimentalProfile?.requestedByUser !== true || plan.experimentalProfile.dataEncryption !== 'disabled'
    || plan.experimentalProfile.selinux !== 'permissive') throw new Error('Blocked packaging gates and requested experimental profile required');
  for (const [kind, manifest] of Object.entries({ graphics, media, profile })) {
    if (runs[kind] !== ASSEMBLY_SOURCES[kind].run || manifest.schema !== 1
      || ['base', 'donor'].some(role => !sameRom(manifest.source?.[role], roms.find(item => item.role === role)))) {
      throw new Error('Assembly source ROM pair or pinned artifact run differs');
    }
    if (manifest.deviceBootTested !== false) throw new Error('Input must retain the untested device gate');
  }
  if (plan.sourceRuns?.graphicsVendorOverlay !== runs.graphics || plan.sourceRuns?.mediaVendorOverlay !== runs.media
    || plan.sourceRuns?.experimentalProfile !== runs.profile || profile.run !== runs.profile
    || profile.layoutRun !== plan.experimentalProfile.layoutRun) throw new Error('Assembly run differs from project provenance');
  for (const [kind, manifest] of Object.entries({ graphics, media })) {
    validateOverlayChanges(manifest.changes, kind);
    if (manifest.status !== `${kind}-overlay-tested-on-image-copy` || manifest.filesystemCheck !== 'passed'
      || manifest.originalCacheUnchanged !== true || !isHash(manifest.source.stockVendorSha256)) {
      throw new Error('Passing independent vendor overlay report required');
    }
    const expected = plan[kind === 'graphics' ? 'graphicsVendorOverlay' : 'mediaVendorOverlay'];
    if (manifest.bundle?.name !== `vendor-${kind}-overlay.tar.gz` || manifest.bundle.sha256 !== expected?.bundleSha256
      || manifest.bundle.bytes !== expected?.bundleBytes || !isHash(manifest.bundle.sha256)
      || !Number.isSafeInteger(manifest.bundle.bytes) || manifest.bundle.bytes <= 0) throw new Error('Pinned overlay bundle differs from project plan');
  }
  if (graphics.source.stockVendorSha256 !== media.source.stockVendorSha256 || graphics.readyToFlash !== false
    || media.readyToPackage !== false || media.bridgeValuesVerified !== true || media.dependencyPatchValidated !== true) {
    throw new Error('Overlay stock image identity or validation gates differ');
  }
  validateMediaSource({ schema: 1, emulatorTestPassed: true, source: media.source,
    sourcePath: '/vayu/system/lib/libstagefright.so', sourceSha256: media.sourceLibrarySha256,
    librarySha256: media.changes.find(item => item.path === MEDIA[1].path).sha256, constants: media.constants }, roms);
  if (profile.requestedProfile?.requestedByUser !== true || profile.requestedProfile.dataEncryption !== 'disabled'
    || profile.requestedProfile.selinux !== 'permissive' || profile.vendorCacheUnchanged !== true
    || profile.originalZipCachesUnchanged !== true || profile.readyToPackage !== false || profile.phonePartitionsWritten !== false
    || profile.currentPhoneSelinuxChanged !== false || profile.existingEncryptedUserdataSupported !== false
    || profile.permissiveBootValidated !== false || profile.unencryptedDataBootValidated !== false) {
    throw new Error('Verified offline unencrypted profile with unvalidated boot gates required');
  }
  const fstabs = profile.fstabs?.filter(item => item.scope === 'vendor-file-overlay');
  if (fstabs?.length !== 1 || fstabs[0].name !== `/vendor/${FSTAB}` || !isHash(fstabs[0].sourceSha256)
    || fstabs[0].sha256 !== plan.experimentalProfile.ramdiskAndVendorFstabSha256 || !isHash(fstabs[0].sha256)
    || fstabs[0].review?.encryption?.length !== 0 || !fstabs[0].changes?.some(item => item.mountPoint === '/data')) {
    throw new Error('Exactly the checked unencrypted vendor fstab is required');
  }
  return fstabs[0];
}

function tarNumber(bytes) {
  const text = bytes.toString('ascii').replace(/\0.*$/s, '').trim();
  if (!/^[0-7]+$/.test(text)) throw new Error('Unsupported tar numeric field');
  const value = Number.parseInt(text, 8);
  if (!Number.isSafeInteger(value)) throw new Error('Oversized tar numeric field');
  return value;
}

function paxFields(bytes) {
  const fields = new Map();
  let offset = 0;
  while (offset < bytes.length) {
    const space = bytes.indexOf(32, offset);
    const prefix = bytes.subarray(offset, space).toString();
    if (space < offset || !/^[1-9]\d*$/.test(prefix)) throw new Error('Invalid PAX record length');
    const size = Number(prefix);
    if (!Number.isSafeInteger(size) || size <= space - offset + 2 || offset + size > bytes.length
      || bytes[offset + size - 1] !== 10) throw new Error('Truncated PAX record');
    const record = bytes.subarray(space + 1, offset + size - 1);
    const equals = record.indexOf(61);
    const key = record.subarray(0, equals).toString();
    if (equals < 1 || fields.has(key) || !['path', 'mtime', 'atime', 'ctime', 'SCHILY.xattr.security.selinux'].includes(key)) {
      throw new Error('Unsupported or duplicate PAX field');
    }
    fields.set(key, record.subarray(equals + 1));
    offset += size;
  }
  return fields;
}

// Decode into memory; never ask tar to restore paths, links, ownership or xattrs.
export function readOverlayBundle(compressed, manifest, kind) {
  validateOverlayChanges(manifest.changes, kind);
  if (compressed.length > 8 * 1024 * 1024 || compressed.length !== manifest.bundle?.bytes
    || digest(compressed) !== manifest.bundle.sha256) throw new Error('Overlay bundle checksum or size differs');
  const bytes = gunzipSync(compressed, { maxOutputLength: 32 * 1024 * 1024 });
  if (bytes.length % 512) throw new Error('Truncated tar block');
  const files = new Map();
  let offset = 0;
  let pax;
  while (offset + 512 <= bytes.length) {
    const header = bytes.subarray(offset, offset + 512);
    if (header.every(byte => byte === 0)) {
      if (offset + 1024 > bytes.length || bytes.subarray(offset).some(byte => byte !== 0) || pax
        || files.size !== manifest.changes.length) throw new Error('Incomplete or trailing tar entries');
      return files;
    }
    const checksum = header.reduce((sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte), 0);
    if (checksum !== tarNumber(header.subarray(148, 156))) throw new Error('Tar header checksum differs');
    const string = (start, end) => header.subarray(start, end).toString().replace(/\0.*$/s, '');
    if (string(257, 263) !== 'ustar') throw new Error('POSIX tar header required');
    const name = [string(345, 500), string(0, 100)].filter(Boolean).join('/');
    safeRelativePath(name);
    const size = tarNumber(header.subarray(124, 136));
    const start = offset + 512;
    const end = start + size;
    if (end > bytes.length || size > 8 * 1024 * 1024) throw new Error('Truncated or oversized tar member');
    const content = bytes.subarray(start, end);
    const type = header[156];
    if (type === 120) {
      if (pax || size > 16 * 1024) throw new Error('Unexpected PAX header');
      pax = paxFields(content);
    } else {
      if (![0, 48].includes(type) || string(157, 257)) throw new Error('Only regular overlay files are allowed; links are forbidden');
      if (pax?.has('path') && pax.get('path').toString() !== name) throw new Error('PAX path override is forbidden');
      const change = manifest.changes.find(item => item.path === name);
      if (!change || files.has(name)) throw new Error('Unexpected or duplicate tar member');
      if (tarNumber(header.subarray(100, 108)) !== change.metadata.mode
        || tarNumber(header.subarray(108, 116)) !== change.metadata.uid
        || tarNumber(header.subarray(116, 124)) !== change.metadata.gid
        || (pax?.has('SCHILY.xattr.security.selinux')
          && pax.get('SCHILY.xattr.security.selinux').toString('hex') !== change.metadata.context)) {
        throw new Error('Archive metadata differs from overlay manifest');
      }
      if (digest(content) !== change.sha256) throw new Error('Overlay file checksum differs');
      validateElfBytes(content, change.abi);
      files.set(name, Buffer.from(content));
      pax = undefined;
    }
    offset = start + Math.ceil(size / 512) * 512;
    if (bytes.subarray(end, offset).some(byte => byte !== 0)) throw new Error('Nonzero tar padding');
  }
  throw new Error('Tar end markers missing');
}

export function validateElfBytes(bytes, abi) {
  const wide = abi === 'ELF64-machine183';
  if (!['ELF32-machine40', 'ELF64-machine183'].includes(abi) || bytes.length < (wide ? 64 : 52)
    || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[4] !== (wide ? 2 : 1) || bytes[5] !== 1
    || bytes.readUInt16LE(16) !== 3 || bytes.readUInt16LE(18) !== (wide ? 183 : 40)) throw new Error('Overlay ELF ABI or shared library type differs');
}

export function validateGraphicsAssemblyPatch(before, after, bridge) {
  validateElfPatch(before, after, bridge);
  for (const field of ['versionedImports', 'versionedExports']) {
    if (!Array.isArray(before[field]) || !Array.isArray(after[field])
      || !same(normalized(before[field]), normalized(after[field]))) throw new Error(`Graphics versioned symbols changed: ${field}`);
  }
}

export function validateFstabReplacement(source, candidate, manifest) {
  if (source.length > 256 * 1024 || candidate.length > 256 * 1024 || digest(source) !== manifest.sourceSha256
    || digest(candidate) !== manifest.sha256) throw new Error('Vendor fstab source or candidate checksum differs');
  const transformed = unencryptedFstab(source.toString());
  if (!Buffer.from(transformed.text).equals(candidate) || !same(transformed.changes, manifest.changes)
    || transformed.review.encryption.length !== 0) throw new Error('Vendor fstab differs from the exact unencrypted transformation');
  return transformed.review;
}

export function parseInodeStat(text) {
  const header = text.match(/Inode:\s+(\d+)\s+Type:\s+(regular|directory)\s+Mode:\s+([0-7]+)/);
  const owner = text.match(/User:\s+(\d+)\s+Group:\s+(\d+)/);
  const links = text.match(/Links:\s+(\d+)/);
  const timestamps = {};
  for (const key of ['atime', 'mtime', 'ctime', 'crtime']) {
    const matches = [...text.matchAll(new RegExp(`^\\s*${key}:\\s+0x([a-f0-9]{8}):([a-f0-9]{8})\\b`, 'gm'))];
    if (matches.length !== 1) throw new Error('Complete raw ext4 timestamps required');
    timestamps[key] = { seconds: matches[0][1], extra: matches[0][2] };
  }
  const label = text.match(/security\.selinux \(\d+\) = "(u:object_r:[A-Za-z0-9_]+:s0)\\000"/);
  if (!header || !owner || !links || !label) throw new Error('Expected labelled regular file or directory inode');
  const metadata = { mode: Number.parseInt(header[3], 8), uid: Number(owner[1]), gid: Number(owner[2]),
    context: Buffer.from(`${label[1]}\0`).toString('hex') };
  validateMetadata(metadata);
  return { inode: Number(header[1]), type: header[2], links: Number(links[1]), metadata, timestamps };
}

export function timestampCommands(member, timestamps) {
  if (![...GRAPHICS, ...MEDIA, { path: FSTAB }, ...DIRECTORIES.map(value => ({ path: value }))].some(item => item.path === member)) {
    throw new Error('Timestamp path outside assembly allowlist');
  }
  return ['atime', 'mtime', 'ctime', 'crtime'].flatMap(key => {
    const value = timestamps[key];
    if (!value || !/^[a-f0-9]{8}$/.test(value.seconds) || !/^[a-f0-9]{8}$/.test(value.extra)) throw new Error('Invalid raw inode timestamp');
    // _lo avoids date parsing and preserves ext4 epoch bits/nanoseconds exactly.
    return [`set_inode_field /${member} ${key}_lo 0x${value.seconds}`,
      `set_inode_field /${member} ${key}_extra 0x${value.extra}`];
  });
}

export function ext4Geometry(superblock, imageBytes) {
  if (superblock.length !== 1024 || superblock.readUInt16LE(56) !== 0xef53 || superblock.readUInt32LE(24) > 6) {
    throw new Error('Raw ext4 vendor image required');
  }
  const blockBytes = 1024 * 2 ** superblock.readUInt32LE(24);
  const high = superblock.readUInt32LE(96) & 0x80 ? superblock.readUInt32LE(336) : 0;
  const blocks = superblock.readUInt32LE(4) + high * 2 ** 32;
  const filesystemBytes = blocks * blockBytes;
  if (!Number.isSafeInteger(filesystemBytes) || filesystemBytes <= 2048 || filesystemBytes > imageBytes) throw new Error('Ext4 geometry exceeds the stock image');
  return { blockBytes, blocks, filesystemBytes, imageBytes, tailBytes: imageBytes - filesystemBytes };
}

export function avbFooter(footer, imageBytes) {
  if (footer.length !== 64) throw new Error('Truncated image footer');
  if (footer.subarray(0, 4).toString() !== 'AVBf') return { present: false, last64BytesSha256: digest(footer) };
  const number = offset => {
    const value = footer.readBigUInt64BE(offset);
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Oversized AVB footer value');
    return Number(value);
  };
  const originalImageBytes = number(12);
  const vbmetaOffset = number(20);
  const vbmetaBytes = number(28);
  if (!originalImageBytes || originalImageBytes > vbmetaOffset || !vbmetaBytes || vbmetaOffset + vbmetaBytes > imageBytes - 64) {
    throw new Error('AVB footer lies outside the stock image');
  }
  return { present: true, major: footer.readUInt32BE(4), minor: footer.readUInt32BE(8), originalImageBytes,
    vbmetaOffset, vbmetaBytes, sha256: digest(footer) };
}

function readRange(filename, position, size) {
  const bytes = Buffer.alloc(size);
  const descriptor = fs.openSync(filename, 'r');
  try {
    if (fs.readSync(descriptor, bytes, 0, size, position) !== size) throw new Error('Truncated vendor image');
    return bytes;
  } finally { fs.closeSync(descriptor); }
}

function geometry(image) { return ext4Geometry(readRange(image, 1024, 1024), fs.statSync(image).size); }

async function tailHash(image, start) {
  const hash = createHash('sha256');
  if (start < fs.statSync(image).size) for await (const bytes of fs.createReadStream(image, { start })) hash.update(bytes);
  return hash.digest('hex');
}

function debugfs(image, command) {
  return execFileSync('debugfs', ['-R', command, image], { encoding: 'utf8', maxBuffer: 1024 * 1024, timeout: 60000,
    stdio: ['ignore', 'pipe', 'pipe'] });
}

function inode(image, member) { return parseInodeStat(debugfs(image, `stat /${safeRelativePath(member)}`)); }

function fsck(image, reports, filename, unshare = false) {
  const result = spawnSync('e2fsck', unshare ? ['-f', '-y', '-E', 'unshare_blocks', image] : ['-f', '-n', image],
    { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 300000 });
  fs.writeFileSync(path.join(reports, filename), `${result.stdout ?? ''}${result.stderr ?? ''}`);
  if (result.error) throw result.error;
  if (!(unshare ? [0, 1] : [0]).includes(result.status)) throw new Error(`Private vendor e2fsck failed: ${result.status}`);
}

async function cacheInventory(root) {
  const result = {};
  async function walk(directory, prefix = '') {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const member = prefix + entry.name;
      const filename = confinedPath(root, member);
      if (entry.isDirectory()) await walk(filename, `${member}/`);
      else {
        regularFile(root, member);
        result[member] = await fileHash(filename);
      }
    }
  }
  await walk(root);
  return result;
}

async function main() {
  requireActions(process.env, process.platform, process.getuid?.());
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  if (process.env.GITHUB_WORKSPACE !== project || !process.env.RUNNER_TEMP) throw new Error('Expected GitHub workspace and runner temporary directory');
  const reports = path.join(project, 'vendor-assembly-reports');
  const output = path.join(project, 'vendor-assembly-image');
  // Never overwrite an earlier candidate or unrelated workspace data.
  fs.mkdirSync(reports);
  fs.mkdirSync(output);
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  const input = confinedPath(project, 'vendor-assembly-input');
  const manifests = {};
  const runs = { graphics: process.env.GRAPHICS_OVERLAY_RUN_ID, media: process.env.MEDIA_OVERLAY_RUN_ID, profile: process.env.PROFILE_RUN_ID };
  for (const [kind, source] of Object.entries(ASSEMBLY_SOURCES)) {
    const filename = regularFile(input, `${kind}/${source.manifest}`, 512 * 1024);
    const bytes = fs.readFileSync(filename);
    if (digest(bytes) !== source.sha256) throw new Error(`Pinned ${kind} manifest checksum differs`);
    manifests[kind] = JSON.parse(bytes);
    fs.writeFileSync(path.join(reports, `source-${kind}-manifest.json`), bytes);
  }
  const fstabManifest = validateAssemblySources(manifests, roms, plan, runs);
  const overlay = new Map();
  for (const kind of ['graphics', 'media']) {
    const manifest = manifests[kind];
    const bundle = regularFile(input, `${kind}/${manifest.bundle.name}`, 8 * 1024 * 1024);
    for (const [member, bytes] of readOverlayBundle(fs.readFileSync(bundle), manifest, kind)) overlay.set(member, bytes);
  }
  const fstabBytes = fs.readFileSync(regularFile(input, `profile/candidate/vendor/${FSTAB}`, 256 * 1024));
  if (digest(fstabBytes) !== fstabManifest.sha256) throw new Error('Candidate fstab checksum differs from pinned profile');
  const base = roms.find(item => item.role === 'base');
  const key = extractorKey();
  const cacheRoot = vendorCacheDirectory(path.join(project, '.rom-cache'), base, key);
  const sourceImage = regularFile(project, path.relative(project, path.join(cacheRoot, 'vendor.img')));
  const cached = await readVendorCache(cacheRoot, base, key);
  const stockSha256 = manifests.graphics.source.stockVendorSha256;
  if (!cached || cached.image !== sourceImage) throw new Error('Verified stock vayu vendor cache required');
  const cacheBefore = await cacheInventory(cacheRoot);
  if (cacheBefore['vendor.img'] !== stockSha256) throw new Error('Stock vendor cache differs from both overlay sources');
  const cacheSource = JSON.parse(fs.readFileSync(regularFile(cacheRoot, 'metadata/source.json', 64 * 1024)));
  if (!sameRom(cacheSource, base) || !isHash(cacheSource.sha256)) throw new Error('Stock vendor cache ROM metadata differs');
  const work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'vayu-vendor-assembly-'));
  const image = path.join(output, 'vendor.img');
  const mount = path.join(work, 'vendor');
  let mounted = false;
  let complete = false;
  let integrityChecked = false;
  async function checkCache(afterFailure = true) {
    const after = await cacheInventory(cacheRoot);
    const unchanged = same(cacheBefore, after);
    fs.writeFileSync(path.join(reports, 'source-cache-integrity.json'), JSON.stringify({ originalCacheUnchanged: unchanged,
      files: cacheBefore, after, checkedAfterFailure: afterFailure }, null, 2));
    integrityChecked = true;
    if (!unchanged) throw new Error('Original vendor cache or its provenance changed');
  }
  try {
    const disk = fs.statfsSync(output);
    if (disk.bavail * disk.bsize < fs.statSync(sourceImage).size + 512 * 1024 * 1024) throw new Error('Insufficient space for independent vendor image');
    fs.copyFileSync(sourceImage, image, fs.constants.COPYFILE_EXCL);
    const sourceStat = fs.statSync(sourceImage);
    const copyStat = fs.statSync(image);
    if ((copyStat.dev === sourceStat.dev && copyStat.ino === sourceStat.ino)
      || await fileHash(image) !== stockSha256) throw new Error('Private vendor copy verification failed');
    const stockGeometry = geometry(image);
    const stockTailSha256 = await tailHash(image, stockGeometry.filesystemBytes);
    const stockFooter = avbFooter(readRange(image, stockGeometry.imageBytes - 64, 64), stockGeometry.imageBytes);
    const stockInodes = new Map([...GRAPHICS, ...MEDIA, { path: FSTAB }].filter(item => !item.template)
      .map(item => [item.path, inode(image, item.path)]));
    for (const value of stockInodes.values()) {
      if (value.type !== 'regular' || value.links !== 1) throw new Error('Stock replacements must be unshared regular inodes');
    }
    const profileInode = parseInodeStat(fstabManifest.sourceInode);
    if (!same(profileInode, stockInodes.get(FSTAB))) throw new Error('Stock fstab inode differs from experimental profile provenance');
    const directoryInodes = new Map(DIRECTORIES.map(member => [member, inode(image, member)]));
    if ([...directoryInodes.values()].some(item => item.type !== 'directory')) throw new Error('Expected stock vendor parent directories');
    const header = execFileSync('dumpe2fs', ['-h', image], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    fs.writeFileSync(path.join(reports, 'filesystem-source.txt'), header);
    const sharedBlocks = /^Filesystem features:.*\bshared_blocks\b/m.test(header);
    if (sharedBlocks) fsck(image, reports, 'filesystem-unshare.txt', true);
    fsck(image, reports, 'filesystem-before-assembly.txt');
    if (!same(geometry(image), stockGeometry)) throw new Error('Unshare changed the stock filesystem geometry');
    fs.mkdirSync(mount);
    execFileSync('mount', ['-t', 'ext4', '-o', 'rw,loop,noatime,nodiratime,nodev,nosuid,noexec', image, mount]);
    mounted = true;
    const changes = [...GRAPHICS, ...MEDIA].map(entry => ({ ...entry,
      ...[...manifests.graphics.changes, ...manifests.media.changes].find(item => item.path === entry.path) }));
    changes.push({ path: FSTAB, originalSha256: fstabManifest.sourceSha256, sha256: fstabManifest.sha256,
      metadata: stockInodes.get(FSTAB).metadata });
    const beforeElf = new Map();
    for (const change of changes) {
      const target = confinedPath(mount, change.path, Boolean(change.template));
      if (change.template) {
        try { fs.lstatSync(target); throw new Error('Stock vendor already contains an added bridge'); }
        catch (error) { if (error.code !== 'ENOENT') throw error; }
        if (!same(change.metadata, stockInodes.get(change.template).metadata)) throw new Error('Bridge metadata differs from stock template');
      } else {
        regularFile(mount, change.path);
        if (await fileHash(target) !== change.originalSha256 || !same(fileMetadata(target), change.metadata)
          || !same(change.metadata, stockInodes.get(change.path).metadata)
          || fs.statSync(target).ino !== stockInodes.get(change.path).inode) throw new Error('Original vendor file hash, inode or metadata differs');
        if (change.abi) beforeElf.set(change.path, elf(target));
      }
    }
    const fstabReview = validateFstabReplacement(fs.readFileSync(confinedPath(mount, FSTAB)), fstabBytes, fstabManifest);
    const staged = new Map();
    const afterElf = new Map();
    for (const [index, change] of changes.filter(item => item.abi).entries()) {
      const filename = path.join(work, `overlay-${index}.so`);
      fs.writeFileSync(filename, overlay.get(change.path), { flag: 'wx' });
      const info = elf(filename);
      if (info.abi !== change.abi) throw new Error('Staged overlay ELF ABI differs');
      const headers = execFileSync('readelf', ['--wide', '--program-headers', filename], { encoding: 'utf8' });
      if (/^\s*LOAD\s+.*\sRWE\s/m.test(headers)) throw new Error('Writable executable overlay LOAD segment');
      staged.set(change.path, filename);
      afterElf.set(change.path, info);
    }
    for (const item of GRAPHICS.filter(entry => !entry.template)) {
      validateGraphicsAssemblyPatch(beforeElf.get(item.path), afterElf.get(item.path), afterElf.get(`${path.posix.dirname(item.path)}/libvayu_graphicbuffer_compat.so`));
    }
    validateMediaElfPatch(beforeElf.get(MEDIA[0].path), afterElf.get(MEDIA[0].path), afterElf.get(MEDIA[1].path), manifests.media.constants);
    const mime = mediaConstants(overlay.get(MEDIA[1].path), manifests.media.constants.map(item => item.name));
    const values = entries => entries.map(({ name, value, pointerBytes }) => ({ name, value, pointerBytes }));
    if (!same(normalized(values(mime)), normalized(values(manifests.media.constants)))) throw new Error('Media bridge pointer values differ from tested source');
    // All source, path, checksum, ABI and metadata checks above precede the first file replacement.
    for (const change of changes) {
      const target = confinedPath(mount, change.path, Boolean(change.template));
      const bytes = change.path === FSTAB ? fstabBytes : fs.readFileSync(staged.get(change.path));
      fs.writeFileSync(target, bytes, { flag: change.template ? 'wx' : 'w' });
      setMetadata(target, change.metadata);
      if (await fileHash(target) !== change.sha256) throw new Error('Written vendor file checksum differs');
    }
    execFileSync('umount', [mount]);
    mounted = false;
    const timestamps = new Map(changes.map(change => [change.path, stockInodes.get(change.template ?? change.path).timestamps]));
    for (const [member, value] of directoryInodes) timestamps.set(member, value.timestamps);
    const commands = [...timestamps].flatMap(([member, value]) => timestampCommands(member, value));
    const timestampFile = path.join(work, 'restore-timestamps.debugfs');
    fs.writeFileSync(timestampFile, commands.join('\n') + '\n');
    const restore = spawnSync('debugfs', ['-w', '-f', timestampFile, image], { encoding: 'utf8', timeout: 60000 });
    fs.writeFileSync(path.join(reports, 'timestamp-restoration.txt'), `${restore.stdout ?? ''}${restore.stderr ?? ''}`);
    if (restore.error) throw restore.error;
    if (restore.status !== 0) throw new Error('Offline inode timestamp restoration failed');
    fsck(image, reports, 'filesystem-after-assembly.txt');
    const verified = [];
    for (const [member, expected] of timestamps) {
      const after = inode(image, member);
      if (!same(after.timestamps, expected)) throw new Error(`Raw inode timestamps changed: ${member}`);
      const change = changes.find(item => item.path === member);
      const source = stockInodes.get(change?.template ?? member) ?? directoryInodes.get(member);
      if (!same(after.metadata, source.metadata) || (change && (after.type !== 'regular' || after.links !== 1))
        || (!change && (after.type !== 'directory' || after.links !== source.links))
        || (!change?.template && after.inode !== source.inode)) throw new Error('Persisted vendor inode metadata differs');
      if (change) {
        const dump = path.join(work, 'verified-file');
        if (/["\\\r\n]/.test(dump)) throw new Error('Unsafe debugfs dump destination');
        fs.rmSync(dump, { force: true });
        debugfs(image, `dump /${member} "${dump}"`);
        if (await fileHash(dump) !== change.sha256) throw new Error('Persisted vendor file checksum differs');
        verified.push({ path: member, abi: change.abi, originalSha256: change.originalSha256, sha256: change.sha256,
          metadata: after.metadata, timestamps: after.timestamps, timestampSource: change.template ?? member,
          inode: after.inode, originalInodePreserved: change.template ? null : true,
          needed: change.abi ? afterElf.get(member).needed : undefined });
      }
    }
    const candidateGeometry = geometry(image);
    const candidateFooter = avbFooter(readRange(image, stockGeometry.imageBytes - 64, 64), stockGeometry.imageBytes);
    if (!same(candidateGeometry, stockGeometry) || candidateFooter.present !== stockFooter.present
      || (stockFooter.present && !same(candidateFooter, stockFooter))
      || await tailHash(image, stockGeometry.filesystemBytes) !== stockTailSha256) throw new Error('Image geometry or opaque AVB tail changed');
    const imageSha256 = await fileHash(image);
    if (imageSha256 === stockSha256) throw new Error('Combined vendor candidate unexpectedly equals stock');
    await checkCache(false);
    const report = { schema: 1, run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA, symbolParser: 2,
      status: 'combined-vendor-image-assembled-offline', candidateVendorImageBuilt: true,
      appliedToVendorImage: true, installedInRom: false, source: { base, donor: roms.find(item => item.role === 'donor'),
        stockVendorSha256: stockSha256, stockArchiveSha256: cacheSource.sha256, extractor: key, runs,
        manifests: ASSEMBLY_SOURCES }, image: { name: 'vendor.img', bytes: candidateGeometry.imageBytes, sha256: imageSha256,
        artifact: 'vayu-a10-vendor-assembly-image', independentCopyVerified: true, ...candidateGeometry },
      changes: verified, replacedFiles: 4, addedFiles: 3, overlayFiles: 7,
      filesystemCheck: 'passed', stockSharedBlocks: sharedBlocks, originalCacheUnchanged: true,
      modesOwnersSelinuxPreserved: true, replacedInodesPreserved: true, rawInodeTimestampsPreserved: true,
      parentDirectoryTimestampsPreserved: true, graphicsVersionedSymbolsPreserved: true, mediaVersionedSymbolsPreserved: true,
      originalDependencyOrderPreserved: true, bridgeValuesVerified: true, fstabReview,
      experimentalProfile: { dataEncryption: 'disabled-in-vendor-fstab', selinux: 'permissive-requested-in-separate-boot-candidate',
        vendorPolicyModified: false, existingEncryptedUserdataSupported: false, permissiveBootValidated: false,
        unencryptedDataBootValidated: false },
      avb: { status: 'stale-after-filesystem-modification', ready: false, stockFooter, opaqueTailSha256: stockTailSha256,
        opaqueTailPreserved: true, footerRemoved: false, hashtreeRegenerated: false, vbmetaUpdated: false, signaturesVerified: false },
      runtimeProvidersInstalled: false, namespaceValidated: false, binderDriverIpcTested: false, vintfValidated: false,
      selinuxPolicyAdapted: false, neverallowFailuresResolved: false, codecRuntimeTested: false,
      historicalNeverallow: { run: plan.sourceRuns.policyNeverallowReview,
        failedChecks: plan.policyCandidate.neverallowConflictChecks, conflictingAllows: plan.policyCandidate.conflictingCandidateAllows,
        candidatePassed: plan.policyCandidate.candidateCompiledWithNeverallowEnabled, modifiedByAssembly: false },
      avbReady: false, permissiveBootValidated: false, unencryptedDataBootValidated: false,
      existingEncryptedUserdataSupported: false,
      readyToPackage: false, readyToFlash: false, safeBootPathValidated: false, deviceBootTested: false,
      phonePartitionsWritten: false, currentPhoneSelinuxChanged: false, romInitExecuted: false,
      blockers: ['Modified vendor contents invalidate stock AVB/hashtree verification; tail is retained, not re-signed',
        'VNDK 30, patched C++/Binder/logging runtime placement and full linker namespaces remain unresolved',
        'SELinux mapping/policy and historical neverallow failures, VINTF/HAL and Binder driver IPC remain unresolved',
        'Permissive init/kernel handling, unencrypted data boot, complete partition allocation, compatible recovery and boot remain unvalidated'] };
    fs.writeFileSync(path.join(reports, 'vendor-assembly.json'), JSON.stringify(report, null, 2));
    fs.writeFileSync(path.join(reports, 'summary.md'), '# Combined offline vayu vendor candidate\n\n'
      + 'Assembled four graphics files, two media files and the unencrypted vendor fstab together on one checksum-verified independent stock vendor copy. File hashes, ABI/versioned symbols, bridge values, stock modes/owners/SELinux labels and raw inode timestamps were checked after writing. The candidate passed e2fsck and the original cache contents stayed unchanged.\n\n'
      + `Image SHA-256: \`${imageSha256}\`; bytes: ${candidateGeometry.imageBytes}. The image is published only in vayu-a10-vendor-assembly-image; this report artifact contains no image or ELF payloads.\n\n`
      + 'Stock AVB data is retained but stale. Permissive remains a separate boot request; vendor policy and historical neverallow failures are unchanged. Runtime placement, namespaces, VINTF/HAL, Binder IPC, boot and hardware remain unvalidated. All package/flash/boot gates remain false. No phone partitions were accessed and no ROM init was executed.\n');
    complete = true;
  } finally {
    try {
      if (mounted) {
        execFileSync('umount', [mount]);
        mounted = false;
      }
    } finally {
      if (!mounted) {
        fs.rmSync(work, { recursive: true, force: true });
        if (!complete) fs.rmSync(image, { force: true });
      }
      if (!integrityChecked) await checkCache();
    }
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../vendor-assembly-reports');
    if (process.env.GITHUB_ACTIONS === 'true' && fs.existsSync(reports)) fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.stack ?? error.message);
    process.exitCode = 1;
  });
}
