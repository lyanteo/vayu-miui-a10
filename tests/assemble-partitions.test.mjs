import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PARTITION_INPUTS, requirePartitionRunner, validatePartitionSources, validateLogicalFstab, assessDonorLayout,
  partitionAllocation, parseRawTimes, parseTimeBatch, timestampWrites, validateProductTree, compareTrees,
  treeDifferences, symlinkModeCorrections } from '../scripts/assemble-partitions.mjs';

const hash = 'a'.repeat(64);
const context = Buffer.from('u:object_r:system_file:s0\0').toString('hex');
const rawTimes = Object.fromEntries(['atime', 'mtime', 'ctime', 'crtime'].map((key, index) => [key, { seconds: '495c0780', extra: `1234567${index}` }]));
const fstab = ['system', 'system_ext', 'product', 'vendor', 'odm'].map(name => `${name} /${name} ext4 ro,barrier=1,discard wait,${['system', 'system_ext', 'product'].includes(name) ? 'avb=vbmeta_system' : 'avb'},logical,first_stage_mount`).join('\n')
  + '\n/dev/block/by-name/metadata /metadata ext4 noatime,nosuid,nodev wait,check,formattable,first_stage_mount\n'
  + '/dev/block/by-name/userdata /data f2fs noatime wait,check,formattable\n';
const nodes = [
  { path: '/system', type: 'directory' }, { path: '/vendor', type: 'directory' }, { path: '/odm', type: 'directory' },
  { path: '/product', type: 'symlink', target: '/system/product' }, { path: '/system/product', type: 'directory' },
  { path: '/product_services', type: 'symlink', target: '/system/product_services' },
  { path: '/system/product_services', type: 'directory' }, { path: '/system_ext', type: 'missing' },
];
const layout = { dynamic: true, group: 'qti_dynamic_partitions', superBytes: 9126805504,
  metadataReserveBytes: 4194304, proposedGroupLimitBytes: 9122611200 };

test('partition CLI refuses Android, self-hosted, wrong-repository and nonroot execution before writing files', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_RUN_ID: '123' };
  requirePartitionRunner(env, 'linux', 0);
  for (const [key, value] of [['GITHUB_ACTIONS', 'false'], ['RUNNER_OS', 'Android'], ['RUNNER_ENVIRONMENT', 'self-hosted'],
    ['GITHUB_REPOSITORY', 'another/repo'], ['GITHUB_RUN_ID', '../123']]) {
    assert.throws(() => requirePartitionRunner({ ...env, [key]: value }, 'linux', 0), /GitHub-hosted/);
  }
  assert.throws(() => requirePartitionRunner(env, 'android', 0), /GitHub-hosted/);
  assert.throws(() => requirePartitionRunner(env, 'linux', 1000), /GitHub-hosted/);
  const script = fileURLToPath(new URL('../scripts/assemble-partitions.mjs', import.meta.url));
  const reports = fileURLToPath(new URL('../partition-assembly-reports', import.meta.url));
  const existed = fs.existsSync(reports);
  const result = spawnSync(process.execPath, [script], { encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false' } });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /GitHub-hosted/);
  assert.equal(fs.existsSync(reports), existed);
});

test('first-stage fstab keeps all five logical AVB mounts, order and unencrypted profile', () => {
  const logical = validateLogicalFstab(fstab);
  assert.equal(logical.length, 5);
  for (const bad of [fstab.replace(/^system_ext .*\n/m, ''), fstab.replace('product /product', 'product /system/product'),
    fstab.replace('first_stage_mount', 'nofail'), fstab.replace('ext4 ro', 'ext4 rw'),
    fstab.replace('avb=vbmeta_system', 'avb'), fstab.replace('wait,check,formattable\n', 'wait,check,formattable,fileencryption=aes\n'),
    fstab.replace('odm /odm', 'product /odm')]) assert.throws(() => validateLogicalFstab(bad), /fstab|mount|unencrypted/);
});

test('donor product and product_services stay distinct and missing system_ext remains a blocker', () => {
  const assessment = assessDonorLayout(nodes, validateLogicalFstab(fstab));
  assert.equal(assessment.productCanBeSeparated, true);
  assert.equal(assessment.productPlan.legacyAlias, '/system/product -> /product');
  assert.equal(assessment.productServicesPlan.keepEmbedded, true);
  assert.equal(assessment.productServicesPlan.relocateToSystemExt, false);
  assert.equal(assessment.sourceReference.unlinkAndMkdirErrorsUnchecked, true);
  assert.equal(assessment.sourceReference.readOnlySymlinkMayRemainAndMountCanFollowItsTarget, true);
  assert.equal(assessment.systemExtImageBuilt, false);
  assert.equal(assessment.firstStageMountsValidated, false);
  assert.ok(assessment.blockers.some(item => item.includes('/system_ext')));
  assert.ok(assessment.blockers.some(item => item.includes('product_services')));
  assert.ok(assessment.blockers.some(item => item.includes('Xiaomi')));
  const changed = nodes.map(item => item.path === '/system/product' ? { ...item, type: 'symlink', target: '/host' } : item);
  assert.equal(assessDonorLayout(changed, validateLogicalFstab(fstab)).productCanBeSeparated, false);
  // Adding a directory does not prove that any compatible system_ext content exists.
  const withEmptyMountpoint = nodes.map(item => item.path === '/system_ext' ? { ...item, type: 'directory' } : item);
  assert.equal(assessDonorLayout(withEmptyMountpoint, validateLogicalFstab(fstab)).systemExtImageBuilt, false);
});

test('allocation uses measured images, metadata reserve and conservative alignment without filling a missing partition', () => {
  const images = ['system', 'vendor'].map(name => ({ name, bytes: PARTITION_INPUTS[name].bytes, sha256: PARTITION_INPUTS[name].sha256 }));
  const result = partitionAllocation(layout, images);
  assert.equal(result.knownImageBytes, 6039797760);
  assert.deepEqual(result.missingImages, ['system_ext', 'product', 'odm']);
  assert.equal(result.knownImagesFit, true);
  assert.equal(result.finalAllocationFeasible, null);
  assert.equal(result.finalPartitionAllocationValidated, false);
  assert.equal(result.liblpGeometryValidated, false);
  const odm = partitionAllocation(layout, [...images, { name: 'odm', bytes: 1179648, sha256: hash }]);
  assert.equal(odm.partitions.at(-1).allocationBytes, 2097152);
  for (const invalid of [
    [...images, { name: 'system_ext', bytes: 0, sha256: hash }], [...images, images[0]],
    [...images, { name: 'product_services', bytes: 4096, sha256: hash }],
    [...images, { name: 'product', bytes: 4097, sha256: hash }],
  ]) assert.throws(() => partitionAllocation(layout, invalid), /measured/);
  assert.throws(() => partitionAllocation({ ...layout, metadataReserveBytes: 0 }, images), /geometry/);
  const oversized = partitionAllocation(layout, [{ name: 'system', bytes: 10 * 1024 ** 3, sha256: hash }]);
  assert.equal(oversized.knownImagesFit, false);
  assert.ok(oversized.remainingBytes < 0);
});

function statText(inode = 2) {
  return `Inode: ${inode}   Type: symlink    Mode:  0777   Flags: 0x0\n`
    + Object.entries(rawTimes).map(([key, value]) => ` ${key}: 0x${value.seconds}:${value.extra} -- formatted date ignored\n`).join('');
}

test('raw ext4 times preserve ctime, creation time, epoch and nanosecond bits for links and directories', () => {
  assert.deepEqual(parseRawTimes(statText()), rawTimes);
  const text = `debugfs: stat <2>\n${statText(2)}debugfs: stat <97>\n${statText(97)}`;
  assert.equal(parseTimeBatch(text, [2, 97]).size, 2);
  const writes = timestampWrites([{ inode: 97, rawTimes }, { inode: 97, rawTimes }]);
  assert.equal(writes.length, 8);
  assert.ok(writes.includes('set_inode_field <97> ctime_extra 0x12345672'));
  assert.ok(writes.includes('set_inode_field <97> crtime_lo 0x495c0780'));
  assert.throws(() => parseRawTimes(statText().replace(/^ crtime:.*\n/m, '')), /complete raw/);
  assert.throws(() => parseTimeBatch(text, [2, 97, 98]), /Incomplete/);
  assert.throws(() => parseTimeBatch(text + `debugfs: stat <2>\n${statText(2)}`, [2, 97]), /duplicate/);
  assert.throws(() => parseTimeBatch(text, [2]), /Unexpected/);
  assert.throws(() => timestampWrites([{ inode: '2;quit', rawTimes }]), /inode/);
  assert.throws(() => timestampWrites([{ inode: 2, rawTimes: { ...rawTimes, ctime: { seconds: 'bad', extra: '00000000' } } }]), /timestamp/);
});

function productTree() {
  const node = { mode: 0o644, uid: 0, gid: 1000, links: 1, xattrs: { 'security.selinux': context, 'security.capability': '0100' }, rawTimes };
  return [{ ...node, path: '', inode: 2, type: 'directory', mode: 0o755, links: 2 },
    { ...node, path: 'app.apk', inode: 11, type: 'regular', bytes: 17, sha256: hash, links: 2 },
    { ...node, path: 'alias.apk', inode: 11, type: 'regular', bytes: 17, sha256: hash, links: 2 },
    { ...node, path: 'legacy-link', inode: 12, type: 'symlink', mode: 0o777, target: '/system/product/app.apk' }];
}

test('product copies require populated donor content, labels and a contained hardlink graph', () => {
  const source = productTree();
  validateProductTree(source);
  assert.throws(() => validateProductTree(source.slice(0, 1)), /populated/);
  assert.throws(() => validateProductTree(source.filter(item => item.path !== 'alias.apk')), /crosses product/);
  assert.throws(() => validateProductTree(source.map(item => ({ ...item, xattrs: {} }))), /SELinux/);
  assert.throws(() => validateProductTree([...source, { ...source[1], path: '../escape' }]), /unsafe/);
  const copied = source.map(item => ({ ...item, inode: item.inode + 100 }));
  compareTrees(source, copied);
  for (const mutate of [
    item => { item.xattrs = { 'security.selinux': context }; }, item => { item.uid = 1000; },
    item => { item.mode = 0o777; }, item => { item.sha256 = 'b'.repeat(64); },
    item => { item.rawTimes = { ...rawTimes, ctime: { seconds: '495c0780', extra: '00000000' } }; },
  ]) {
    const bad = structuredClone(copied);
    mutate(bad[1]);
    assert.throws(() => compareTrees(source, bad), /metadata/);
  }
  const brokenLinks = structuredClone(copied);
  brokenLinks[2].inode += 1;
  assert.throws(() => compareTrees(source, brokenLinks), /hardlink/);
  assert.throws(() => compareTrees(source, [...copied.slice(0, -1), copied[0]]), /duplicate/);
});

test('bounded copy diagnostics show every differing metadata field and preserve complete snapshots', () => {
  const source = productTree();
  const copied = structuredClone(source);
  Object.assign(copied[1], { uid: 999, gid: 777, links: 1, mode: 0o600, bytes: 11, sha256: 'b'.repeat(64), xattrs: {} });
  Object.assign(copied[3], { mode: 0o644, target: '/unexpected' });
  const diff = treeDifferences(source, copied, false);
  assert.equal(diff.mismatchCount, 2);
  assert.deepEqual(diff.mismatches[0].fields, ['mode', 'uid', 'gid', 'links', 'xattrs', 'bytes', 'sha256']);
  assert.equal(diff.mismatches[0].before.type, 'regular');
  assert.equal(diff.mismatches[0].after.type, 'regular');
  assert.equal(diff.mismatches[0].before.mode, 0o644);
  assert.equal(diff.mismatches[0].after.mode, 0o600);
  assert.equal(diff.mismatches[0].before.sha256, hash);
  assert.equal(diff.mismatches[0].after.sha256, 'b'.repeat(64));
  assert.equal(diff.mismatches[1].before.target, '/system/product/app.apk');
  assert.equal(diff.mismatches[1].after.target, '/unexpected');
  const bounded = treeDifferences(source, copied, false, 1);
  assert.equal(bounded.mismatchCount, 2);
  assert.equal(bounded.reportedMismatchCount, 1);
  assert.equal(bounded.truncated, true);
  copied[1].xattrs = { 'user.large': 'ff'.repeat(100000) };
  const large = treeDifferences(source, copied, false);
  assert.equal(large.mismatches[0].after.xattrs.truncated, true);
  assert.ok(large.mismatches[0].after.xattrs.bytes > 1024);
  assert.ok(JSON.stringify(large).length < 12000);
  assert.throws(() => treeDifferences(source, copied, false, 1000), /bounded/);
  const changedType = structuredClone(source);
  changedType[3].type = 'regular';
  assert.ok(treeDifferences(source, changedType, false).mismatches[0].fields.includes('type'));
});

test('offline symlink mode correction preserves inode type and never accepts unresolved owner, target, capability or content drift', () => {
  const source = productTree();
  source[3].mode = 0o644;
  const copied = source.map(item => ({ ...item, inode: item.inode + 100 }));
  copied[3].mode = 0o777;
  assert.throws(() => compareTrees(source, copied, false), /metadata/);
  const corrections = symlinkModeCorrections(source, copied);
  assert.deepEqual(corrections, [{ path: 'legacy-link', inode: 112, beforeMode: 0o777, donorMode: 0o644,
    rawMode: 0o120644, command: 'set_inode_field <112> mode 0xa1a4' }]);
  assert.equal(corrections[0].rawMode & 0xf000, 0xa000);
  assert.equal(copied[3].mode, 0o777);
  assert.throws(() => compareTrees(source, copied), /metadata/);
  const corrected = structuredClone(copied);
  corrected[3].mode = source[3].mode;
  compareTrees(source, corrected);
  assert.deepEqual(symlinkModeCorrections(source, corrected), []);
  for (const mutate of [
    item => { item.uid = 1000; }, item => { item.target = '/wrong'; },
    item => { item.xattrs = { 'security.selinux': context }; },
    item => { item.links = 2; }, item => { item.type = 'regular'; },
  ]) {
    const invalid = structuredClone(copied);
    mutate(invalid[3]);
    assert.throws(() => symlinkModeCorrections(source, invalid), /metadata/);
  }
  const regularMode = structuredClone(copied);
  regularMode[1].mode = 0o600;
  assert.throws(() => symlinkModeCorrections(source, regularMode), /metadata/);
  const corruptContent = structuredClone(copied);
  corruptContent[1].sha256 = 'b'.repeat(64);
  assert.throws(() => symlinkModeCorrections(source, corruptContent), /metadata/);
  const brokenGraph = structuredClone(copied);
  brokenGraph[2].inode++;
  assert.throws(() => symlinkModeCorrections(source, brokenGraph), /hardlink/);
});

function sourceFixture() {
  const roms = JSON.parse(fs.readFileSync(new URL('../roms.json', import.meta.url)));
  const source = Object.fromEntries(roms.map(item => [item.role, item]));
  const blocked = { schema: 1, readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false, avbReady: false };
  const reports = {};
  const plan = { target: 'vayu', readyToPackage: false, deviceBootTested: false,
    experimentalProfile: { dataEncryption: 'disabled', selinux: 'permissive' } };
  for (const [name, value] of Object.entries(PARTITION_INPUTS)) {
    reports[name] = { ...blocked, run: value.run, source: structuredClone(name === 'boot' ? source.base : source),
      [name === 'boot' ? 'boot' : 'image']: { bytes: value.bytes, sha256: value.sha256 } };
    plan[name === 'boot' ? 'bootCandidate' : `${name}Assembly`] = { run: value.run, bytes: value.bytes, sha256: value.sha256 };
  }
  Object.assign(reports.system, { filesystemCheck: 'passed', originalZipCacheUnchanged: true, runtimeFilesInstalled: 586,
    sourceZipChecksum: { md5: source.donor.md5, sha256: 'a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56' } });
  Object.assign(reports.vendor, { filesystemCheck: 'passed', originalCacheUnchanged: true, rawInodeTimestampsPreserved: true });
  reports.vendor.source.stockArchiveSha256 = 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339';
  Object.assign(reports.boot, { candidateBootImageBuilt: true, independentMkbootimg: { bytesMatched: true } });
  return { plan, roms, reports, runs: Object.fromEntries(Object.entries(PARTITION_INPUTS).map(([name, value]) => [name, value.run])) };
}

test('source gates bind the reviewed component runs, bytes, SHA-256, ROM pair and closed readiness state', () => {
  const valid = sourceFixture();
  validatePartitionSources(valid.plan, valid.roms, valid.reports, valid.runs);
  for (const mutate of [
    fixture => { fixture.runs.system = '1'; }, fixture => { fixture.plan.vendorAssembly.sha256 = hash; },
    fixture => { fixture.reports.system.image.bytes += 4096; }, fixture => { fixture.reports.vendor.readyToFlash = true; },
    fixture => { fixture.reports.system.source.donor.android = '11'; }, fixture => { fixture.reports.boot.source.device = 'raphael'; },
    fixture => { fixture.reports.system.runtimeFilesInstalled = 0; }, fixture => { fixture.reports.vendor.rawInodeTimestampsPreserved = false; },
    fixture => { fixture.plan.readyToPackage = true; }, fixture => { fixture.plan.experimentalProfile.dataEncryption = 'enabled'; },
  ]) {
    const invalid = structuredClone(valid);
    mutate(invalid);
    assert.throws(() => validatePartitionSources(invalid.plan, invalid.roms, invalid.reports, invalid.runs), /project|provenance|differ|incomplete/);
  }
});
