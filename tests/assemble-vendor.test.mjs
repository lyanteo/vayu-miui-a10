import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ASSEMBLY_SOURCES, requireActions, safeRelativePath, confinedPath, validateOverlayChanges,
  validateAssemblySources, readOverlayBundle, validateElfBytes, validateGraphicsAssemblyPatch,
  validateFstabReplacement, parseInodeStat, timestampCommands, ext4Geometry, avbFooter } from '../scripts/assemble-vendor.mjs';
import { unencryptedFstab } from '../scripts/experimental-profile.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const metadata = { mode: 0o644, uid: 0, gid: 0, context: Buffer.from('u:object_r:vendor_file:s0\0').toString('hex') };
const entries = {
  graphics: ['lib', 'lib64'].flatMap((directory, index) => [
    { path: `${directory}/libalRnBRT_GL_GBWRAPPER.so`, abi: index ? 'ELF64-machine183' : 'ELF32-machine40', originalSha256: 'a'.repeat(64) },
    { path: `${directory}/libvayu_graphicbuffer_compat.so`, abi: index ? 'ELF64-machine183' : 'ELF32-machine40', originalSha256: null },
  ]),
  media: [
    { path: 'lib/vndk/libstagefright_omx.so', abi: 'ELF32-machine40', originalSha256: 'a'.repeat(64) },
    { path: 'lib/vndk/libvayu_media_compat.so', abi: 'ELF32-machine40', originalSha256: null },
  ],
};

function elfBytes(abi) {
  const bytes = Buffer.alloc(64);
  bytes.write('7f454c46', 0, 'hex');
  bytes[4] = abi === 'ELF64-machine183' ? 2 : 1;
  bytes[5] = 1;
  bytes.writeUInt16LE(3, 16);
  bytes.writeUInt16LE(abi === 'ELF64-machine183' ? 183 : 40, 18);
  return bytes;
}

function overlayManifest(kind) {
  return { changes: entries[kind].map(item => ({ ...item, metadata: { ...metadata }, sha256: hash(elfBytes(item.abi)) })) };
}

function tarRecord(name, content = Buffer.alloc(0), options = {}) {
  const header = Buffer.alloc(512);
  const octal = (offset, width, value) => header.write(value.toString(8).padStart(width - 1, '0') + '\0', offset, width);
  header.write(name, 0, 100);
  octal(100, 8, options.mode ?? 0o644);
  octal(108, 8, options.uid ?? 0);
  octal(116, 8, 0);
  octal(124, 12, content.length);
  octal(136, 12, 1234567890);
  header.fill(32, 148, 156);
  header.write(options.type ?? '0', 156, 1);
  if (options.link) header.write(options.link, 157, 100);
  header.write('ustar\0', 257);
  header.write('00', 263);
  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148, 8);
  return Buffer.concat([header, content, Buffer.alloc((512 - content.length % 512) % 512)]);
}

function paxRecord(key, value) {
  const payload = Buffer.concat([Buffer.from(`${key}=`), Buffer.from(value), Buffer.from('\n')]);
  let size = payload.length + 2;
  while (size !== payload.length + String(size).length + 1) size = payload.length + String(size).length + 1;
  return Buffer.concat([Buffer.from(`${size} `), payload]);
}

function archive(kind, mutate = records => records) {
  const manifest = overlayManifest(kind);
  const records = manifest.changes.map(item => tarRecord(item.path, elfBytes(item.abi)));
  const compressed = gzipSync(Buffer.concat([...mutate(records, manifest), Buffer.alloc(1024)]));
  manifest.bundle = { bytes: compressed.length, sha256: hash(compressed) };
  return { manifest, compressed };
}

test('assembly CLI refuses local execution before writing reports or touching an image', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_RUN_ID: '123' };
  requireActions(env, 'linux', 0);
  for (const [key, value] of [['GITHUB_ACTIONS', 'false'], ['RUNNER_OS', 'Android'], ['GITHUB_REPOSITORY', 'other/repo'], ['GITHUB_RUN_ID', '../1']]) {
    assert.throws(() => requireActions({ ...env, [key]: value }, 'linux', 0), /requires.*GitHub Actions/);
  }
  assert.throws(() => requireActions(env, 'android', 0), /requires.*GitHub Actions/);
  assert.throws(() => requireActions(env, 'linux', 1000), /requires.*GitHub Actions/);
  const script = fileURLToPath(new URL('../scripts/assemble-vendor.mjs', import.meta.url));
  const reports = fileURLToPath(new URL('../vendor-assembly-reports', import.meta.url));
  const existed = fs.existsSync(reports);
  const result = spawnSync(process.execPath, [script], { env: { ...process.env, GITHUB_ACTIONS: 'false' }, encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /requires.*GitHub Actions/);
  assert.equal(fs.existsSync(reports), existed);
});

test('confined paths reject traversal, absolute paths, symlink parents and dangling links', () => {
  for (const member of ['/etc/fstab.qcom', '../file', 'lib/../file', 'lib//file', './lib/file', 'lib\\file', 'lib/file\n', '-x/./file', '']) {
    assert.throws(() => safeRelativePath(member), /Unsafe/);
  }
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vendor-assembly-test-'));
  try {
    fs.mkdirSync(path.join(work, 'lib'));
    fs.writeFileSync(path.join(work, 'lib/file'), 'data');
    fs.symlinkSync('lib', path.join(work, 'alias'));
    fs.symlinkSync('missing', path.join(work, 'lib/dangling'));
    assert.equal(confinedPath(work, 'lib/file'), path.join(work, 'lib/file'));
    assert.equal(confinedPath(work, 'lib/new-file', true), path.join(work, 'lib/new-file'));
    assert.throws(() => confinedPath(work, 'alias/file'), /Symlink/);
    assert.throws(() => confinedPath(work, 'lib/dangling', true), /Symlink/);
    assert.throws(() => confinedPath(work, 'lib/file/child'), /non-directory/);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('overlay manifests enforce the exact ABI/path/action allowlist and stock metadata templates', () => {
  const original = overlayManifest('graphics').changes;
  validateOverlayChanges(original, 'graphics');
  for (const change of [
    [...original.slice(0, -1)],
    original.map((item, index) => index === 3 ? original[2] : item),
    original.map((item, index) => index === 0 ? { ...item, path: 'lib/another.so' } : item),
    original.map((item, index) => index === 0 ? { ...item, abi: 'ELF64-machine183' } : item),
    original.map((item, index) => index === 0 ? { ...item, originalSha256: null } : item),
    original.map((item, index) => index === 1 ? { ...item, originalSha256: 'b'.repeat(64) } : item),
    original.map((item, index) => index === 1 ? { ...item, metadata: { ...metadata, mode: 0o777 } } : item),
    original.map((item, index) => index === 0 ? { ...item, metadata: { ...metadata, context: '00' } } : item),
  ]) assert.throws(() => validateOverlayChanges(change, 'graphics'), /allowlist|metadata/);
});

test('bounded archive reader accepts exact regular ELF members and binary SELinux PAX values', () => {
  const { compressed, manifest } = archive('graphics', (records, metadataManifest) => [
    tarRecord('lib/PaxHeaders/graphics', Buffer.concat([
      paxRecord('mtime', '1234567890.123456789'),
      paxRecord('SCHILY.xattr.security.selinux', Buffer.from(metadataManifest.changes[0].metadata.context, 'hex')),
    ]), { type: 'x' }), ...records,
  ]);
  const result = readOverlayBundle(compressed, manifest, 'graphics');
  assert.equal(result.size, 4);
  assert.deepEqual(result.get(manifest.changes[0].path), elfBytes('ELF32-machine40'));
});

test('archive reader rejects extra, missing, duplicated, traversing and linked members even with matching bundle hashes', () => {
  const cases = [
    records => [...records, tarRecord('etc/unexpected', Buffer.from('extra'))],
    records => records.slice(1),
    records => [...records, records[0]],
    records => [tarRecord('../escape', Buffer.from('bad')), ...records],
    records => [tarRecord('/absolute', Buffer.from('bad')), ...records],
    records => [tarRecord('lib/link', Buffer.alloc(0), { type: '2', link: '/etc/passwd' }), ...records],
    records => [tarRecord('lib/link', Buffer.alloc(0), { type: '1', link: entries.media[0].path }), ...records],
    records => [tarRecord('lib/device', Buffer.alloc(0), { type: '3' }), ...records],
    records => [tarRecord('lib', Buffer.alloc(0), { type: '5' }), ...records],
    records => [tarRecord('PaxHeaders/global', paxRecord('path', 'escape'), { type: 'g' }), ...records],
    records => [tarRecord('PaxHeaders/path', paxRecord('path', 'lib/escape'), { type: 'x' }), ...records],
    records => [tarRecord('PaxHeaders/link', paxRecord('linkpath', '/etc/passwd'), { type: 'x' }), ...records],
  ];
  for (const mutate of cases) {
    const { compressed, manifest } = archive('media', mutate);
    assert.throws(() => readOverlayBundle(compressed, manifest, 'media'), /tar|Tar|PAX|regular|Unsafe|Incomplete/);
  }
});

test('archive reader rejects corrupt bundle/file/header hashes, archive metadata drift, bad ELF ABI and truncated PAX', () => {
  const valid = archive('media');
  assert.throws(() => readOverlayBundle(Buffer.concat([valid.compressed, Buffer.from([0])]), valid.manifest, 'media'), /bundle checksum/);
  assert.throws(() => readOverlayBundle(valid.compressed, { ...valid.manifest, bundle: { ...valid.manifest.bundle, sha256: '0'.repeat(64) } }, 'media'), /bundle checksum/);
  const cases = [
    records => { const bytes = Buffer.from(records[0]); bytes[512 + 40] ^= 1; return [bytes, ...records.slice(1)]; },
    records => { const bytes = Buffer.from(records[0]); bytes[0] ^= 1; return [bytes, ...records.slice(1)]; },
    records => { const bytes = Buffer.from(records[0]); bytes[bytes.length - 1] = 1; return [bytes, ...records.slice(1)]; },
    records => [tarRecord(entries.media[0].path, elfBytes('ELF32-machine40'), { mode: 0o777 }), ...records.slice(1)],
    records => [tarRecord(entries.media[0].path, elfBytes('ELF32-machine40'), { uid: 1000 }), ...records.slice(1)],
    records => [tarRecord('PaxHeaders/label', paxRecord('SCHILY.xattr.security.selinux', 'u:object_r:other:s0\0'), { type: 'x' }), ...records],
    records => [tarRecord('PaxHeaders/broken', Buffer.from('999 path=lib/x\n'), { type: 'x' }), ...records],
    records => [...records, tarRecord('PaxHeaders/dangling', paxRecord('mtime', '123'), { type: 'x' })],
  ];
  for (const mutate of cases) {
    const { compressed, manifest } = archive('media', mutate);
    assert.throws(() => readOverlayBundle(compressed, manifest, 'media'), /checksum|metadata|PAX|Incomplete|padding/);
  }
  const wrongAbi = archive('media', (records, manifest) => {
    const wrong = elfBytes('ELF64-machine183');
    manifest.changes[0].sha256 = hash(wrong);
    return [tarRecord(manifest.changes[0].path, wrong), ...records.slice(1)];
  });
  assert.throws(() => readOverlayBundle(wrongAbi.compressed, wrongAbi.manifest, 'media'), /ELF ABI/);
  const truncated = gzipSync(Buffer.concat([tarRecord(entries.media[0].path, elfBytes('ELF32-machine40')), Buffer.alloc(512)]));
  const manifest = { ...overlayManifest('media'), bundle: { bytes: truncated.length, sha256: hash(truncated) } };
  assert.throws(() => readOverlayBundle(truncated, manifest, 'media'), /Incomplete/);
});

test('ELF validation separates ARM32 and AArch64 and rejects executable or foreign-endian input', () => {
  validateElfBytes(elfBytes('ELF32-machine40'), 'ELF32-machine40');
  validateElfBytes(elfBytes('ELF64-machine183'), 'ELF64-machine183');
  for (const mutate of [bytes => { bytes[5] = 2; }, bytes => { bytes.writeUInt16LE(2, 16); }, bytes => { bytes.writeUInt16LE(62, 18); }]) {
    const bytes = elfBytes('ELF64-machine183');
    mutate(bytes);
    assert.throws(() => validateElfBytes(bytes, 'ELF64-machine183'), /ELF ABI/);
  }
  assert.throws(() => validateElfBytes(elfBytes('ELF32-machine40'), 'ELF64-machine183'), /ELF ABI/);
  assert.throws(() => validateElfBytes(Buffer.alloc(19), 'ELF32-machine40'), /ELF ABI/);
});

test('combined graphics validation preserves versioned imports and exports as well as dependency order', () => {
  const legacy = '_ZN7android13GraphicBuffer4lockEjPPv';
  const modern = '_ZN7android13GraphicBuffer4lockEjPPvPiS3_';
  const before = { abi: 'ELF64-machine183', soname: 'wrapper.so', imports: [legacy], exports: ['entry'],
    needed: ['libui.so', 'libc.so'], versionedImports: [{ name: legacy, version: 'LIBUI' }],
    versionedExports: [{ name: 'entry', version: 'PRIVATE', default: true }] };
  const bridge = { abi: before.abi, soname: 'libvayu_graphicbuffer_compat.so', imports: [modern], exports: [legacy], needed: ['libui.so'] };
  const after = { ...before, needed: [bridge.soname, ...before.needed] };
  validateGraphicsAssemblyPatch(before, after, bridge);
  for (const field of ['versionedImports', 'versionedExports']) {
    assert.throws(() => validateGraphicsAssemblyPatch(before, { ...after, [field]: [] }, bridge), /versioned symbols/);
  }
  assert.throws(() => validateGraphicsAssemblyPatch(before, { ...after, needed: [bridge.soname, 'libc.so', 'libui.so'] }, bridge), /dependency order/);
});

const fstab = Buffer.from('vendor /vendor ext4 ro wait,logical,first_stage_mount,avb=vbmeta\n'
  + '/dev/block/userdata /data f2fs nosuid,inlinecrypt wait,formattable,fileencryption=aes,metadata_encryption=aes,keydirectory=/metadata/key\n');

test('fstab assembly requires both source hashes and the exact transformation, preserving AVB and mount risks', () => {
  const transformed = unencryptedFstab(fstab.toString());
  const candidate = Buffer.from(transformed.text);
  const review = validateFstabReplacement(fstab, candidate, transformed);
  assert.equal(review.encryption.length, 0);
  assert.equal(review.avbBindings[0].vbmeta, 'vbmeta');
  assert.ok(review.internalMutationRisks.some(item => item.risks.includes('format-fallback')));
  assert.throws(() => validateFstabReplacement(Buffer.from('different stock file'), candidate, transformed), /source.*checksum/);
  assert.throws(() => validateFstabReplacement(fstab, Buffer.from('different candidate'), transformed), /candidate checksum/);
  const bad = Buffer.from(candidate.toString().replace('avb=vbmeta', 'avb=disabled'));
  assert.throws(() => validateFstabReplacement(fstab, bad, { ...transformed, sha256: hash(bad) }), /exact unencrypted/);
  assert.throws(() => validateFstabReplacement(fstab, candidate, { ...transformed, changes: [] }), /exact unencrypted/);
});

const inodeText = 'Inode: 633   Type: regular    Mode:  0644   Flags: 0x80000\n'
  + 'User:     0   Group:     0   Project:     0   Size: 3759\nLinks: 1   Blockcount: 8\n'
  + ' ctime: 0x495c0780:12345678 -- ignored formatted date\n atime: 0x495c0780:00000000 -- date\n'
  + ' mtime: 0x495c0780:00000003 -- date\ncrtime: 0x495c0780:00000000 -- date\n'
  + 'Extended attributes:\n  security.selinux (34) = "u:object_r:vendor_configs_file:s0\\000"\n';

test('inode preservation keeps all raw timestamp bits and rejects incomplete records or unsafe timestamp targets', () => {
  const inode = parseInodeStat(inodeText);
  assert.equal(inode.inode, 633);
  assert.equal(inode.metadata.mode, 0o644);
  assert.equal(inode.timestamps.ctime.extra, '12345678');
  const commands = timestampCommands('etc/fstab.qcom', inode.timestamps);
  assert.equal(commands.length, 8);
  assert.ok(commands.includes('set_inode_field /etc/fstab.qcom ctime_extra 0x12345678'));
  assert.ok(commands.includes('set_inode_field /etc/fstab.qcom mtime_lo 0x495c0780'));
  assert.throws(() => parseInodeStat(inodeText.replace(/^crtime:.*\n/m, '')), /timestamps/);
  assert.throws(() => parseInodeStat(inodeText.replace('Type: regular', 'Type: symlink')), /labelled regular/);
  assert.throws(() => parseInodeStat(inodeText.replace('u:object_r:vendor_configs_file:s0', 'unknown')), /labelled regular/);
  assert.throws(() => timestampCommands('../etc/fstab.qcom', inode.timestamps), /allowlist/);
  assert.throws(() => timestampCommands('etc/fstab.qcom', { ...inode.timestamps, ctime: { seconds: '0;quit', extra: '00000000' } }), /timestamp/);
});

function sourceFixture() {
  const roms = [{ role: 'base', device: 'vayu', android: '11', version: 'R', filename: 'base.zip', md5: 'a'.repeat(32) },
    { role: 'donor', device: 'raphael', android: '10', version: 'Q', filename: 'donor.zip', md5: 'b'.repeat(32) }];
  const source = { base: roms[0], donor: roms[1], stockVendorSha256: 'c'.repeat(64) };
  const graphics = { ...overlayManifest('graphics'), schema: 1, source: structuredClone(source), status: 'graphics-overlay-tested-on-image-copy',
    filesystemCheck: 'passed', originalCacheUnchanged: true, readyToFlash: false, deviceBootTested: false,
    bundle: { name: 'vendor-graphics-overlay.tar.gz', sha256: 'd'.repeat(64), bytes: 123 } };
  const media = { ...overlayManifest('media'), schema: 1, source: structuredClone(source), status: 'media-overlay-tested-on-image-copy',
    filesystemCheck: 'passed', originalCacheUnchanged: true, readyToPackage: false, deviceBootTested: false,
    bridgeValuesVerified: true, dependencyPatchValidated: true, sourceLibrarySha256: 'e'.repeat(64),
    constants: Array.from({ length: 10 }, (_, index) => ({ name: `_ZN7android24MEDIA_MIMETYPE_AUDIO_TEST${index}E`, pointerBytes: 4, value: `audio/test${index}` })),
    bundle: { name: 'vendor-media-overlay.tar.gz', sha256: 'f'.repeat(64), bytes: 456 } };
  const runs = Object.fromEntries(Object.entries(ASSEMBLY_SOURCES).map(([kind, value]) => [kind, value.run]));
  const fstabManifest = { ...unencryptedFstab(fstab.toString()), scope: 'vendor-file-overlay', name: '/vendor/etc/fstab.qcom', sourceInode: inodeText };
  const profile = { schema: 1, source: structuredClone(source), run: runs.profile, layoutRun: '456',
    requestedProfile: { requestedByUser: true, dataEncryption: 'disabled', selinux: 'permissive' },
    vendorCacheUnchanged: true, originalZipCachesUnchanged: true, readyToPackage: false, deviceBootTested: false,
    phonePartitionsWritten: false, currentPhoneSelinuxChanged: false, existingEncryptedUserdataSupported: false,
    permissiveBootValidated: false, unencryptedDataBootValidated: false, fstabs: [fstabManifest] };
  const plan = { readyToPackage: false, deviceBootTested: false,
    experimentalProfile: { ...profile.requestedProfile, layoutRun: '456', ramdiskAndVendorFstabSha256: fstabManifest.sha256 },
    sourceRuns: { graphicsVendorOverlay: runs.graphics, mediaVendorOverlay: runs.media, experimentalProfile: runs.profile },
    graphicsVendorOverlay: { bundleSha256: graphics.bundle.sha256, bundleBytes: graphics.bundle.bytes },
    mediaVendorOverlay: { bundleSha256: media.bundle.sha256, bundleBytes: media.bundle.bytes } };
  return { manifests: { graphics, media, profile }, roms, plan, runs };
}

test('combined source gate rejects ROM/run/stock-image/bundle/profile drift and unsupported readiness claims', () => {
  const valid = sourceFixture();
  assert.equal(validateAssemblySources(valid.manifests, valid.roms, valid.plan, valid.runs).name, '/vendor/etc/fstab.qcom');
  const mutations = [
    fixture => { fixture.manifests.media.source.base.md5 = 'wrong'; },
    fixture => { fixture.manifests.graphics.source.donor.version = 'wrong'; },
    fixture => { fixture.runs.graphics = '100'; },
    fixture => { fixture.plan.sourceRuns.mediaVendorOverlay = '100'; },
    fixture => { fixture.manifests.profile.run = '100'; },
    fixture => { fixture.manifests.media.source.stockVendorSha256 = '1'.repeat(64); },
    fixture => { fixture.manifests.graphics.bundle.sha256 = '1'.repeat(64); },
    fixture => { fixture.manifests.media.bundle.bytes += 1; },
    fixture => { fixture.manifests.media.bridgeValuesVerified = false; },
    fixture => { fixture.manifests.media.constants[0].pointerBytes = 8; },
    fixture => { fixture.manifests.profile.requestedProfile.selinux = 'enforcing'; },
    fixture => { fixture.manifests.profile.fstabs.push(structuredClone(fixture.manifests.profile.fstabs[0])); },
    fixture => { fixture.manifests.profile.fstabs[0].name = '/vendor/etc/other'; },
    fixture => { fixture.manifests.profile.phonePartitionsWritten = true; },
    fixture => { fixture.plan.readyToPackage = true; },
    fixture => { fixture.manifests.graphics.deviceBootTested = true; },
  ];
  for (const mutate of mutations) {
    const fixture = structuredClone(valid);
    mutate(fixture);
    assert.throws(() => validateAssemblySources(fixture.manifests, fixture.roms, fixture.plan, fixture.runs));
  }
});

test('image geometry and AVB parsing preserve tail bounds and reject oversized or truncated metadata', () => {
  const superblock = Buffer.alloc(1024);
  superblock.writeUInt16LE(0xef53, 56);
  superblock.writeUInt32LE(2, 24);
  superblock.writeUInt32LE(16, 4);
  assert.deepEqual(ext4Geometry(superblock, 131072), { blockBytes: 4096, blocks: 16, filesystemBytes: 65536, imageBytes: 131072, tailBytes: 65536 });
  assert.throws(() => ext4Geometry(superblock, 100), /exceeds/);
  assert.throws(() => ext4Geometry(Buffer.alloc(1024), 131072), /Raw ext4/);
  const footer = Buffer.alloc(64);
  assert.equal(avbFooter(footer, 131072).present, false);
  footer.write('AVBf');
  footer.writeUInt32BE(1, 4);
  footer.writeBigUInt64BE(65536n, 12);
  footer.writeBigUInt64BE(100000n, 20);
  footer.writeBigUInt64BE(4096n, 28);
  assert.equal(avbFooter(footer, 131072).originalImageBytes, 65536);
  assert.equal(avbFooter(footer, 131072).sha256, hash(footer));
  assert.throws(() => avbFooter(footer.subarray(0, 63), 131072), /Truncated/);
  assert.throws(() => avbFooter(footer, 100000), /outside/);
  footer.writeBigUInt64BE(2n ** 63n, 20);
  assert.throws(() => avbFooter(footer, 131072), /Oversized/);
});
