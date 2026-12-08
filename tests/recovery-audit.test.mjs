import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { RECOVERY_CANDIDATE, RECOVERY_SOURCES, officialDownloadLinks, publishedDigest,
  verifyImageIdentity, verifiedSignature, requireHostedRunner, parseRecoveryFstab,
  recoveryMountReview, recoveryProperties, resolveRamdiskPath, updaterMarkers,
  reviewUpdaterClosure, recoveryAuditGates } from '../scripts/recovery-audit.mjs';

const hash = (bytes, algorithm = 'sha256') => createHash(algorithm).update(bytes).digest('hex');
const abi = 'ELF64-machine183';
const symbol = (name, version = null) => ({ name, version });
const definition = (name, version = null) => ({ ...symbol(name, version), default: true });
const elf = (filename, needed = [], imports = [], exports = [], extra = {}) => ({
  path: filename, abi, needed, versionedImports: imports, versionedExports: exports, ...extra,
});

test('official candidate is pinned to the Android 11 line and its own published image identity', () => {
  assert.equal(RECOVERY_CANDIDATE.buildId, 'twrp-3.6.2_11-0-vayu');
  assert.equal(RECOVERY_CANDIDATE.androidSourceLine, 'android-11');
  assert.equal(RECOVERY_CANDIDATE.bytes, 128 * 1024 * 1024);
  assert.equal(RECOVERY_CANDIDATE.sha256, '63f1d0887f190c17276c07ecbf55160991aca103dbf78dfbd472913b2982d04a');
  assert.equal(publishedDigest(`${RECOVERY_CANDIDATE.sha256}  ${RECOVERY_CANDIDATE.filename}\n`, RECOVERY_CANDIDATE.filename, 'sha256'), RECOVERY_CANDIDATE.sha256);
  assert.equal(publishedDigest(`${RECOVERY_CANDIDATE.md5.toUpperCase()} *${RECOVERY_CANDIDATE.filename}`, RECOVERY_CANDIDATE.filename, 'md5'), RECOVERY_CANDIDATE.md5);
  assert.equal(publishedDigest(`${RECOVERY_CANDIDATE.md5}\n`, RECOVERY_CANDIDATE.filename, 'md5'), RECOVERY_CANDIDATE.md5);
  assert.throws(() => publishedDigest(`${RECOVERY_CANDIDATE.sha256}  different.img`, RECOVERY_CANDIDATE.filename, 'sha256'), /mismatch/);
  assert.throws(() => publishedDigest(`${RECOVERY_CANDIDATE.sha256}  ${RECOVERY_CANDIDATE.filename}\nsecond line`, RECOVERY_CANDIDATE.filename, 'sha256'), /mismatch/);
  assert.ok(RECOVERY_SOURCES.every(source => /^[a-f0-9]{40}$/.test(source.revision) && /^[a-f0-9]{64}$/.test(source.sha256)));
});

test('image link selection requires the expected official paths on the HTML download page', () => {
  const page = ['', '.sha256', '.md5', '.asc'].map(suffix => `<a href="/vayu/${RECOVERY_CANDIDATE.filename}${suffix}">download</a>`).join('\n');
  const links = officialDownloadLinks(page);
  assert.equal(links.image, `https://dl.twrp.me/vayu/${RECOVERY_CANDIDATE.filename}`);
  assert.throws(() => officialDownloadLinks(page.replace(`/vayu/${RECOVERY_CANDIDATE.filename}"`, `https://other.invalid/vayu/${RECOVERY_CANDIDATE.filename}"`)), /image link/);
  assert.throws(() => officialDownloadLinks(page.replace('.img.asc', '.img.bad')), /signature link/);
});

test('image verification binds size, SHA-256 and MD5 to the selected bytes', () => {
  const bytes = Buffer.from('synthetic recovery image, never bootable');
  const candidate = { bytes: bytes.length, sha256: hash(bytes), md5: hash(bytes, 'md5') };
  assert.equal(verifyImageIdentity(bytes, candidate).pinnedDigestsMatched, true);
  assert.throws(() => verifyImageIdentity(Buffer.from('changed'), candidate), /checksum mismatch/);
  assert.throws(() => verifyImageIdentity(bytes, { ...candidate, sha256: '0'.repeat(64) }), /checksum mismatch/);
  assert.throws(() => verifyImageIdentity(bytes, { ...candidate, md5: '0'.repeat(32) }), /checksum mismatch/);
});

test('detached signature verification requires the pinned primary key and a strong valid signature', () => {
  const fingerprint = RECOVERY_CANDIDATE.primaryFingerprint;
  const signature = `[GNUPG:] VALIDSIG ${fingerprint} 2022-06-04 1654386557 0 4 0 1 10 00 ${fingerprint}\n`;
  assert.equal(verifiedSignature(signature).verified, true);
  assert.equal(verifiedSignature(signature).deviceAvbTrustValidated, false);
  const subkey = signature.replace(fingerprint, 'A'.repeat(40));
  assert.equal(verifiedSignature(subkey).primaryFingerprint, fingerprint);
  assert.throws(() => verifiedSignature('[GNUPG:] GOODSIG 1D8597D7891A43DF TeamWin'), /single valid/);
  assert.throws(() => verifiedSignature(signature.replaceAll(fingerprint, 'B'.repeat(40))), /fingerprint/);
  assert.throws(() => verifiedSignature(signature.replace(' 1 10 00 ', ' 1 2 00 ')), /digest algorithm/);
  assert.throws(() => verifiedSignature(signature + '[GNUPG:] BADSIG bad\n'), /single valid/);
  assert.throws(() => verifiedSignature(signature + signature), /single valid/);
});

test('large image inspection rejects phones, local runs and self-hosted runners', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted' };
  requireHostedRunner(env, 'linux');
  assert.throws(() => requireHostedRunner(env, 'android'), /GitHub-hosted Linux/);
  assert.throws(() => requireHostedRunner({ ...env, GITHUB_ACTIONS: 'false' }, 'linux'), /GitHub-hosted Linux/);
  assert.throws(() => requireHostedRunner({ ...env, RUNNER_ENVIRONMENT: 'self-hosted' }, 'linux'), /GitHub-hosted Linux/);
  assert.throws(() => requireHostedRunner({}, 'linux'), /metadata-only/);
});

test('recovery mount review distinguishes Android logical entries and TWRP flags without validating Android 10', () => {
  const android = ['system', 'vendor', 'product', 'odm', 'system_ext'].map(name =>
    `${name} /${name} ext4 ro,discard wait,logical,first_stage_mount`).join('\n')
    + '\n/dev/block/by-name/metadata /metadata ext4 nosuid wait,check,formattable\n';
  const flags = `/data f2fs /dev/block/by-name/userdata flags=fileencryption=aes:v2,metadata_encryption=aes,keydirectory=/metadata/vold\n`
    + `/external_sd vfat /dev/block/mmcblk0p1 /dev/block/mmcblk0 flags=display="Micro SD";storage;removable # note\n`;
  const entries = [...parseRecoveryFstab(android), ...parseRecoveryFstab(flags)];
  const result = recoveryMountReview(entries);
  assert.equal(result.logicalMounts.length, 5);
  assert.ok(result.logicalMounts.every(entry => entry.readOnly));
  assert.deepEqual(result.missingExpectedLogicalMounts, []);
  assert.deepEqual(result.mutationRisks.map(entry => entry.mountPoint), ['/metadata', '/data']);
  assert.ok(result.mutationRisks[0].risks.includes('format-fallback'));
  assert.equal(result.encryption[0].mountPoint, '/data');
  assert.equal(result.android10MountValidated, false);
  assert.equal(result.existingEncryptedDataValidated, false);
  assert.equal(entries.at(-1).alternateSource, '/dev/block/mmcblk0');
  assert.ok(entries.at(-1).recoveryFlags.includes('display="Micro SD"'));
  assert.equal(recoveryMountReview(parseRecoveryFstab(flags)).missingExpectedLogicalMounts, null);
  assert.throws(() => parseRecoveryFstab('system /system ext4 ro'), /Malformed/);
  assert.throws(() => parseRecoveryFstab('/data f2fs /dev/block/data flags=display="unfinished'), /Unclosed quote/);
  const properties = recoveryProperties('# public recovery properties\nro.twrp.version=3.6.2_11-0\nro.build.version.release=127\nro.product.device=vayu\nservice.secret=ignored');
  assert.deepEqual(properties, { 'ro.twrp.version': '3.6.2_11-0', 'ro.build.version.release': '127', 'ro.product.device': 'vayu' });
});

test('ramdisk symlink resolution stays within in-memory entries and handles nested links and cycles', () => {
  const file = (name, text = '') => ({ name, mode: 0o100644, bytes: Buffer.from(text) });
  const link = (name, target) => ({ name, mode: 0o120777, bytes: Buffer.from(target) });
  const entries = [file('system/bin/linker64'), file('system/lib64/libc.so'), link('sbin', '/system/bin'),
    link('lib64', 'system/lib64'), link('lib64-alias', '/lib64'), link('host-file', '/etc/passwd'),
    link('loop-a', 'loop-b'), link('loop-b', 'loop-a')];
  assert.equal(resolveRamdiskPath(entries, '/sbin/linker64'), '/system/bin/linker64');
  assert.equal(resolveRamdiskPath(entries, '/lib64-alias/libc.so'), '/system/lib64/libc.so');
  assert.equal(resolveRamdiskPath(entries, '/host-file'), null);
  assert.equal(resolveRamdiskPath(entries, '/loop-a'), null);
  assert.equal(resolveRamdiskPath(entries, '/dev/block/by-name/super'), null);
});

test('updater dependency screening checks transitive ABI and symbol versions and excludes unrelated exports', () => {
  const updater = elf('/package/update-binary', ['libdynamic.so'], [symbol('resize', 'LP_1')]);
  const dynamic = elf('/system/lib64/libdynamic.so', ['libhelper.so'], [symbol('helper', 'HELPER_2')], [definition('resize', 'LP_1')]);
  const helper = elf('/system/lib64/libhelper.so', [], [], [definition('helper', 'HELPER_2')]);
  const result = reviewUpdaterClosure(updater, [dynamic, helper]);
  assert.equal(result.status, 'no-gaps-in-optimistic-closure');
  assert.equal(result.nodes.length, 3);
  assert.equal(result.edges.length, 2);
  assert.equal(result.dynamicPartitionUpdaterValidated, false);
  const wrongVersion = reviewUpdaterClosure(updater, [dynamic, { ...helper, versionedExports: [definition('helper', 'HELPER_1')] }]);
  assert.deepEqual(wrongVersion.symbolGaps, [{ requester: dynamic.path, abi, ...symbol('helper', 'HELPER_2') }]);
  const unrelated = elf('/system/lib64/unrelated.so', [], [], [definition('helper', 'HELPER_2')]);
  assert.equal(reviewUpdaterClosure(updater, [dynamic, unrelated]).symbolGaps.length, 1);
  assert.equal(reviewUpdaterClosure(updater, [dynamic, { ...helper, abi: 'ELF32-machine40' }]).missingDependencies[0].name, 'libhelper.so');
  assert.throws(() => reviewUpdaterClosure(updater, [{ ...helper, versionedExports: undefined }]), /Corrected versioned/);
});

test('PT_INTERP and ambiguous providers remain explicit even with no symbol gaps', () => {
  const updater = elf('/package/update-binary', ['libc.so'], [symbol('puts', 'LIBC')], [], { interpreter: '/system/bin/linker64' });
  const libc = elf('/system/lib64/libc.so', [], [], [definition('puts')]);
  const loader = elf('/system/bin/linker64');
  const missingLoader = reviewUpdaterClosure(updater, [libc]);
  assert.equal(missingLoader.interpreterResolved, false);
  assert.equal(missingLoader.status, 'static-dependency-gaps');
  const result = reviewUpdaterClosure(updater, [libc, { ...libc, path: '/vendor/lib64/libc.so' }, loader], loader.path);
  assert.equal(result.status, 'no-gaps-in-optimistic-closure');
  assert.equal(result.ambiguousDependencies.length, 1);
  assert.equal(result.namespaceValidated, false);
  assert.equal(result.updaterExecuted, false);
});

test('static linkage and installer marker strings cannot open recovery or installation gates', () => {
  const updater = elf('/package/update-binary');
  const result = reviewUpdaterClosure(updater, []);
  assert.equal(result.linkage, 'no-interpreter-or-needed-observed');
  assert.equal(result.status, 'no-gaps-in-optimistic-closure');
  const markers = updaterMarkers(Buffer.from('\0update_dynamic_partitions\0map_partition_extra\0BrotliDecoderCreateInstance\0dlopen\0'));
  assert.equal(markers.requiredInstallerFunctions.find(item => item.name === 'update_dynamic_partitions').stringObserved, true);
  assert.equal(markers.requiredInstallerFunctions.find(item => item.name === 'map_partition').stringObserved, false);
  assert.equal(markers.brotliIdentifierObserved, true);
  assert.equal(markers.dynamicLoadingIdentifierObserved, true);
  assert.ok(Object.values(recoveryAuditGates()).every(value => value === false));
  assert.equal(recoveryAuditGates().activeRecoveryIdentified, false);
});
