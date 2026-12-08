import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PARTITION_INPUTS, validateLogicalFstab } from '../scripts/assemble-partitions.mjs';
import { RELOCATION_PINS, RELOCATION_REFERENCES, RELOCATION_BLOCKERS, assertManifestIdentity,
  decodePinnedReports, validateRelocationProvenance, validateRuntimeTree, compareRuntimeTrees,
  parseDynamicAudit, compileVendorModel, vendorLookupComparison, verifyProviderLookups,
  verifyUnderlyingSystem, validateProjectionMounts } from '../scripts/system-ext-runtime-relocation.mjs';

const sha = 'a'.repeat(64);
const label = Buffer.from('u:object_r:system_file:s0\0').toString('hex');
const rawTimes = Object.fromEntries(['atime', 'mtime', 'ctime', 'crtime'].map((name, index) => [name, { seconds: '495c0780', extra: `1234567${index}` }]));
const inode = { inode: 2, inodeBytes: 4096, type: 'directory', mode: 0o755, uid: 0, gid: 0, links: 2,
  xattrs: { 'security.selinux': label, 'security.capability': '0000000200000000000000000000000000000000', 'user.arbitrary': 'ff00' }, rawTimes };
const directories = ['lib', 'lib64'];
const abi = directory => directory === 'lib' ? 'ELF32-machine40' : 'ELF64-machine183';
const providerPath = (directory, name) => `/system/${directory}/vayu-vendor-runtime/${name}`;
const fstab = ['system', 'system_ext', 'product', 'vendor', 'odm'].map(name => `${name} /${name} ext4 ro wait,${['system', 'system_ext', 'product'].includes(name) ? 'avb=vbmeta_system' : 'avb'},logical,first_stage_mount`).join('\n');

function fixture() {
  const source = Object.fromEntries(JSON.parse(fs.readFileSync(new URL('../roms.json', import.meta.url))).map(item => [item.role, item]));
  const providers = directories.flatMap(directory => Array.from({ length: 293 }, (_, index) => ({
    path: providerPath(directory, `libProvider${String(index).padStart(3, '0')}.so`), soname: `libProvider${String(index).padStart(3, '0')}.so`,
    source: 'stock-vndk30', abi: abi(directory), bytes: 4096, sha256: sha, needed: ['libc.so'],
    // Deliberately incomplete: raw timestamps and full xattrs must come from ext4.
    metadata: { mode: 0o644, uid: 0, gid: 0, context: label },
  })));
  const gates = { readyToPackage: false, readyToFlash: false, deviceBootTested: false, avbReady: false,
    phonePartitionsWritten: false, romInitExecuted: false, firstStageMountsValidated: false,
    finalPartitionAllocationValidated: false, namespaceValidated: false };
  const partition = { schema: 1, target: 'vayu', android: '10', run: RELOCATION_PINS.partitionRun,
    status: 'partial-partition-candidates-prepared-with-explicit-blockers', source: { ...source, components: structuredClone(PARTITION_INPUTS) },
    sourceCachesAndArtifactsUnchanged: true, systemExtImageBuilt: false, vendorBytesUnchanged: true,
    images: Object.entries(RELOCATION_PINS.images).map(([name, value]) => ({ name, ...value, partitionSizeBytes: null, avbReserveBytes: null })),
    product: { built: true, productMountpointsAdapted: true, allXattrsModesOwnersHardlinksPreserved: true, allFourRawTimestampFieldsPreserved: true },
    productServices: { nodes: 0, files: 0, contentBytes: 0, embeddedDirectoryPresent: false, keptEmbeddedAndUnchanged: false },
    firstStage: { logical: validateLogicalFstab(fstab) }, ...gates };
  const system = { schema: 1, run: RELOCATION_PINS.systemRun, source, ...gates,
    runtimeBundleRun: RELOCATION_PINS.runtimeBundleRun, runtimeBundleSha256: RELOCATION_PINS.runtimeBundleSha256,
    runtimeFilesInstalled: 586, filesystemCheck: 'passed', originalZipCacheUnchanged: true,
    image: { bytes: PARTITION_INPUTS.system.bytes, sha256: PARTITION_INPUTS.system.sha256 },
    linkerConfig: { path: '/system/etc/ld.config.30.txt', sha256: RELOCATION_PINS.linkerConfigSha256 }, changes: providers };
  return { partition, system, providers };
}

function runtimeTree(directory = 'lib') {
  const providers = fixture().providers.filter(item => item.abi === abi(directory));
  return { providers, entries: [{ ...inode, path: '', inodeBytes: 16384 }, ...providers.map((item, index) => ({
    ...inode, path: item.soname, inode: index + 100, type: 'regular', mode: 0o644, links: 1,
    bytes: item.bytes, inodeBytes: item.bytes, sha256: item.sha256,
  }))] };
}

test('relocation pins bind the selected four images, source reports and patched runtime without inventing output hashes', () => {
  assert.equal(RELOCATION_PINS.partitionRun, '48017428758');
  assert.equal(RELOCATION_PINS.partitionReportSha256, '45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84');
  assert.equal(RELOCATION_PINS.systemReportSha256, PARTITION_INPUTS.system.reportSha256);
  assert.equal(RELOCATION_PINS.runtimeBundleSha256, '14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb');
  assert.equal(RELOCATION_PINS.images.system.sha256, '7a0a6e23cdd4d8dab9c09daa4320e8eae71fa824f55f329e4d7fb4865c538377');
  assert.equal(Object.hasOwn(RELOCATION_PINS.images, 'system_ext'), false);
  const bytes = Buffer.from('{"synthetic":true}');
  assertManifestIdentity(bytes, Buffer.from(bytes));
  assert.throws(() => assertManifestIdentity(bytes, Buffer.concat([bytes, Buffer.from('\n')])), /byte-identical/);
  assert.throws(() => decodePinnedReports(bytes, bytes, bytes), /Exact pinned successful report bytes/);
});

test('successful partition provenance accepts actual absent product_services and exact 293-per-ABI system identities', () => {
  const { partition, system } = fixture();
  assert.equal(validateRelocationProvenance(partition, system).length, 586);
  assert.equal(system.changes.every(item => item.rawTimes === undefined), true);
  assert.equal(system.changes.every(item => item.metadata['security.capability'] === undefined), true);
});

test('provenance fails closed for changed runs, hashes, mounts, ABI, name, component reserves or readiness claims', () => {
  for (const mutate of [
    f => { f.partition.run = '48015185504'; },
    f => { f.system.run = '1'; },
    f => { f.system.runtimeBundleSha256 = 'b'.repeat(64); },
    f => { f.partition.images[0].sha256 = PARTITION_INPUTS.system.sha256; },
    f => { f.partition.images[1].avbReserveBytes = 0; },
    f => { f.partition.productServices.keptEmbeddedAndUnchanged = true; },
    f => { f.partition.productServices.nodes = 1; },
    f => { f.partition.source.donor.android = '11'; },
    f => { f.system.runtimeFilesInstalled = 585; },
    f => { f.system.changes[0].path = providerPath('lib', 'nested/libProvider000.so'); },
    f => { f.system.changes[0].soname = 'libOther.so'; },
    f => { f.system.changes[0].abi = 'ELF64-machine183'; },
    f => { f.system.changes[0] = f.system.changes[1]; },
    f => { f.system.changes[0].source = 'hypothetical'; },
    f => { f.system.readyToFlash = true; },
    f => { f.partition.firstStage.logical.splice(1, 1); },
    f => { f.partition.firstStage.logical[1].mountPoint = '/system/system_ext'; },
    f => { f.partition.firstStage.logical.push(f.partition.firstStage.logical[1]); },
  ]) {
    const invalid = fixture();
    mutate(invalid);
    assert.throws(() => validateRelocationProvenance(invalid.partition, invalid.system));
  }
});

test('raw runtime inventory requires every inode, all xattrs including capabilities and four complete raw times', () => {
  const { entries, providers } = runtimeTree();
  validateRuntimeTree(entries, providers, 'lib');
  for (const mutate of [
    e => { e.pop(); }, e => { e[1].rawTimes = undefined; }, e => { e[0].rawTimes = { ...rawTimes, crtime: undefined }; },
    e => { e[1].xattrs = {}; }, e => { e[1].xattrs = { ...e[1].xattrs, 'user.bad': 'not-hex' }; },
    e => { e[1].inodeBytes++; }, e => { e[1].sha256 = 'b'.repeat(64); },
    e => { e[1].type = 'symlink'; e[1].target = '/outside'; },
    e => { e[1].path = 'nested/libProvider000.so'; }, e => { e[0].links = 3; },
    e => { e[1].uid = -1; }, e => { e[1].mode = 0o100644; }, e => { e[1].inode = 1; },
  ]) {
    const invalid = structuredClone(entries);
    mutate(invalid);
    assert.throws(() => validateRuntimeTree(invalid, providers, 'lib'));
  }
});

test('contained runtime hardlinks are preserved and any cross-subtree hardlink blocks relocation', () => {
  const { entries, providers } = runtimeTree();
  entries[1].links = entries[2].links = 2;
  entries[2].inode = entries[1].inode;
  validateRuntimeTree(entries, providers, 'lib');
  const copied = entries.map(item => ({ ...item, inode: item.inode + 1000 }));
  compareRuntimeTrees(entries, copied);
  const broken = structuredClone(copied);
  broken[2].inode++;
  assert.throws(() => compareRuntimeTrees(entries, broken), /hardlink/);
  entries[2].links = entries[1].links = 3;
  assert.throws(() => validateRuntimeTree(entries, providers, 'lib'), /crosses a moved subtree/);
});

test('persisted verification rejects lost capabilities, unknown xattrs, nanoseconds, creation time or inode directory size', () => {
  const { entries } = runtimeTree();
  for (const mutate of [
    e => { delete e[1].xattrs['security.capability']; },
    e => { delete e[1].xattrs['user.arbitrary']; },
    e => { e[1].xattrs['security.selinux'] = '00'; },
    e => { e[1].gid++; }, e => { e[1].mode = 0o600; },
    e => { e[1].rawTimes.ctime.extra = '00000000'; },
    e => { e[0].rawTimes.crtime.seconds = '00000000'; },
    e => { e[0].inodeBytes = 4096; }, e => { e[1].bytes--; },
  ]) {
    const after = structuredClone(entries);
    mutate(after);
    assert.throws(() => compareRuntimeTrees(entries, after), /metadata|size/);
  }
});

const linkerText = `dir.vendor = /vendor/bin
[vendor]
additional.namespaces = vndk,system
namespace.default.isolated = true
namespace.default.search.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.default.search.paths += /vendor/\${LIB}
namespace.default.permitted.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.vndk.isolated = true
namespace.vndk.search.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.vndk.permitted.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.system.isolated = true
namespace.system.search.paths = /system/\${LIB}/vayu-vendor-runtime
namespace.system.permitted.paths = /system/\${LIB}/vayu-vendor-runtime
`;

function lookupFixture() {
  const { providers } = fixture();
  const before = directories.flatMap(directory => [
    { path: `/system/${directory}/vayu-vendor-runtime`, canonical: `/system/${directory}/vayu-vendor-runtime`, exists: true, kind: 'directory' },
    { path: `/vendor/${directory}`, canonical: `/vendor/${directory}`, exists: true, kind: 'directory' },
    ...providers.filter(item => item.abi === abi(directory)).map(item => ({ path: item.path, canonical: item.path,
      exists: true, kind: 'regular', abi: item.abi, bytes: item.bytes, sha256: item.sha256 })),
  ]);
  const after = before.map(item => ({ ...item, canonical: item.canonical.replace(/^\/system\//, '/system_ext/') }));
  return { providers, before, after };
}

test('the Q vendor model canonicalizes search paths and keeps permitted paths literal on the actual parsed section', () => {
  const f = lookupFixture();
  const model = compileVendorModel(linkerText, 'lib', f.after);
  assert.deepEqual(model.namespaces.default.search, ['/system_ext/lib/vayu-vendor-runtime', '/vendor/lib']);
  assert.deepEqual(model.namespaces.default.permitted, ['/system/lib/vayu-vendor-runtime']);
  assert.deepEqual(model.namespaces.default.declaredSearch, ['/system/lib/vayu-vendor-runtime', '/vendor/lib']);
  const changes = vendorLookupComparison(linkerText, f.providers, f.before, f.after);
  assert.equal(changes.providersCompared, 586);
  assert.equal(changes.comparisons, 1758);
  assert.equal(changes.privateProviderBefore, 1758);
  assert.equal(changes.privateProviderAfter, 1758);
  assert.equal(changes.changedIdentityCount, 0);
  assert.equal(changes.searchPathsCanonicalized, true);
  assert.equal(changes.permittedPathsCanonicalized, false);
  assert.equal(changes.namespaceValidated, false);
  assert.equal(changes.actualConfigSelectionValidated, false);
  assert.equal(changes.linkerExecuted, false);
  assert.throws(() => compileVendorModel(linkerText + 'malformed line\n', 'lib', f.after), /Unambiguous/);
});

test('a SONAME or equal content in a nested descendant does not satisfy a direct filename search-child lookup', () => {
  const f = lookupFixture();
  f.after.find(item => item.path === f.providers[0].path).canonical = '/system_ext/lib/vayu-vendor-runtime/plugins/libProvider000.so';
  const comparison = vendorLookupComparison(linkerText, f.providers, f.before, f.after);
  assert.equal(comparison.changedIdentityCount, 3);
  assert.equal(comparison.privateProviderAfter, 1755);
  assert.throws(() => verifyProviderLookups(f.providers, f.before, f.after), /Actual ABI\/name\/path/);
});

test('literal permitted prefixes can allow the original search-child target and reject its relocated canonical path', () => {
  const text = linkerText.replaceAll('search.paths = /system/${LIB}/vayu-vendor-runtime', 'search.paths = /vendor/${LIB}');
  const f = lookupFixture();
  for (const item of f.before.filter(item => item.kind === 'regular')) {
    f.before.push({ ...item, path: item.path.replace(/^\/system\/(lib|lib64)\/vayu-vendor-runtime/, '/vendor/$1') });
    f.after.push({ ...item, path: item.path.replace(/^\/system\/(lib|lib64)\/vayu-vendor-runtime/, '/vendor/$1'),
      canonical: item.canonical.replace(/^\/system\//, '/system_ext/') });
  }
  const model = compileVendorModel(text, 'lib', f.after);
  assert.deepEqual(model.namespaces.default.permitted, ['/system/lib/vayu-vendor-runtime']);
  // The raw /vendor/lib/name is a direct filename lookup. Its canonical target
  // is permitted before relocation, but the unchanged literal prefix rejects it
  // afterward. Permitted paths themselves do not supply a search order.
  const result = vendorLookupComparison(text, f.providers, f.before, f.after);
  assert.equal(result.privateProviderBefore, 1758);
  assert.equal(result.privateProviderAfter, 0);
  assert.equal(result.changedIdentityCount, 1758);
});

test('a direct filename whose symlink target is a descendant uses the literal permitted prefix without canonicalizing it', () => {
  const f = lookupFixture();
  const selected = f.providers[0];
  const source = f.before.find(item => item.path === selected.path);
  const candidate = f.after.find(item => item.path === selected.path);
  source.canonical = source.canonical.replace('/libProvider000.so', '/plugins/libProvider000.so');
  candidate.canonical = candidate.canonical.replace('/libProvider000.so', '/plugins/libProvider000.so');
  const result = vendorLookupComparison(linkerText, f.providers, f.before, f.after);
  const record = result.evidence.find(item => item.path === selected.path && item.namespace === 'default');
  assert.equal(record.before.canonicalImmediateSearchChild, false);
  assert.equal(record.before.privateProvider, false);
  assert.equal(record.after, null);
  assert.equal(record.sameIdentity, false);
  assert.equal(result.changedIdentityCount, 3);
});

test('equal bytes at a different canonical or declared search path still expose a lookup routing change', () => {
  const f = lookupFixture();
  const provider = f.providers[0];
  const source = f.before.find(item => item.path === provider.path);
  const candidate = f.after.find(item => item.path === provider.path);
  candidate.exists = false;
  f.after.push({ ...source, path: '/vendor/lib/libProvider000.so', canonical: '/vendor/lib/libProvider000.so' });
  const result = vendorLookupComparison(linkerText, f.providers, f.before, f.after);
  const record = result.evidence.find(item => item.path === provider.path && item.namespace === 'default');
  assert.equal(record.before.sha256, record.after.sha256);
  assert.equal(record.sameIdentity, false);
  assert.equal(record.after.privateProvider, false);
});

test('all 586 actual ABI/name/path probes must match the original and relocated canonical file identity', () => {
  const f = lookupFixture();
  assert.equal(verifyProviderLookups(f.providers, f.before, f.after).checked, 586);
  for (const mutate of [
    entries => { entries.pop(); }, entries => { entries[2].sha256 = 'b'.repeat(64); },
    entries => { entries[2].abi = 'ELF64-machine183'; }, entries => { entries[2].bytes++; },
    entries => { entries[2].kind = 'directory'; }, entries => { entries[2].exists = false; },
    entries => { entries[2].canonical = entries[2].path; },
  ]) {
    const after = structuredClone(f.after);
    mutate(after);
    assert.throws(() => verifyProviderLookups(f.providers, f.before, after), /lookup changed/);
  }
});

test('dynamic auditing preserves complete DT_NEEDED order and both RUNPATH/RPATH including absolute and origin paths', () => {
  const dynamic = parseDynamicAudit(` 0x0001 (NEEDED) Shared library: [libbinder_ndk.so]
 0x0001 (NEEDED) Shared library: [/system/lib/private/libabsolute.so]
 0x000e (SONAME) Library soname: [libconsumer.so]
 0x001d (RUNPATH) Library runpath: [$ORIGIN/../plugins:/system/lib/vayu-vendor-runtime]
 0x000f (RPATH) Library rpath: [\${ORIGIN}:/vendor/lib]
`);
  assert.deepEqual(dynamic, { needed: ['libbinder_ndk.so', '/system/lib/private/libabsolute.so'], soname: 'libconsumer.so',
    runpath: ['$ORIGIN/../plugins:/system/lib/vayu-vendor-runtime'], rpath: ['${ORIGIN}:/vendor/lib'] });
  assert.deepEqual(parseDynamicAudit('There is no dynamic section in this file.'), { needed: [], soname: null, runpath: [], rpath: [] });
});

function systemInventoryFixture() {
  const before = [
    { ...inode, path: '', inode: 2, links: 5 }, { ...inode, path: 'system', inode: 3, links: 4 },
    ...directories.flatMap((directory, index) => [
      { ...inode, path: `system/${directory}`, inode: 10 + index, links: 3 },
      { ...inode, path: `system/${directory}/vayu-vendor-runtime`, inode: 20 + index },
      { ...inode, path: `system/${directory}/vayu-vendor-runtime/libProvider.so`, inode: 30 + index, type: 'regular', links: 1, bytes: 4096, sha256: sha },
    ]),
    { ...inode, path: 'system/build.prop', inode: 40, type: 'regular', links: 1, bytes: 4096, sha256: sha },
    { ...inode, path: 'system/product', inode: 41, type: 'symlink', links: 1, target: '/product' },
    ...['product', 'vendor', 'odm'].map((name, index) => ({ ...inode, path: name, inode: 50 + index })),
  ];
  const after = before.filter(item => !/vayu-vendor-runtime/.test(item.path)).map(item => ({ ...item,
    links: item.links + (item.path === '' ? 1 : /^system\/lib(?:64)?$/.test(item.path) ? -1 : 0) }));
  for (const directory of directories) after.push({ ...inode, path: `system/${directory}/vayu-vendor-runtime`, type: 'symlink',
    inode: directory === 'lib' ? 60 : 61, mode: 0o777, links: 1, target: `/system_ext/${directory}/vayu-vendor-runtime` });
  after.push({ ...inode, path: 'system_ext', inode: 62 });
  return { before, after };
}

test('only two aliases, one empty mountpoint and known parent link deltas may differ in the complete system inode inventory', () => {
  const { before, after } = systemInventoryFixture();
  assert.equal(verifyUnderlyingSystem(before, after).sameInodes, true);
  for (const mutate of [
    a => { a.find(item => item.path === 'system/build.prop').sha256 = 'b'.repeat(64); },
    a => { a.find(item => item.path === 'system/build.prop').inode++; },
    a => { a.find(item => item.path === 'odm').xattrs = {}; },
    a => { a.find(item => item.path === 'system/product').target = '/system/product'; },
    a => { a.find(item => item.path === 'vendor').rawTimes.crtime.extra = '00000000'; },
    a => { a.find(item => item.path === 'system/lib/vayu-vendor-runtime').type = 'directory'; },
    a => { a.push({ ...inode, path: 'system_ext/hidden-copy.so', inode: 80, type: 'regular', sha256: sha, bytes: 4096 }); },
    a => { a.push({ ...inode, path: 'system/lib/vayu-vendor-runtime/duplicate.so', inode: 81, type: 'regular', sha256: sha, bytes: 4096 }); },
  ]) {
    const invalid = structuredClone(after);
    mutate(invalid);
    assert.throws(() => verifyUnderlyingSystem(before, invalid));
  }
});

test('host projection retains five read-only ext4 mounts and rejects legacy double mounts or writable copies', () => {
  const root = '/runner/candidate';
  const records = ['', '/system_ext', '/product', '/vendor', '/odm'].map(suffix => ({ target: root + suffix,
    type: 'ext4', options: ['ro', 'nosuid', 'nodev', 'noexec'] }));
  assert.equal(validateProjectionMounts(records, root).systemExtMounts, 1);
  assert.equal(validateProjectionMounts(records, root).firstStageMountsValidated, false);
  assert.throws(() => validateProjectionMounts([...records, { ...records[1], target: `${root}/system/lib/vayu-vendor-runtime` }], root), /Exactly five/);
  assert.throws(() => validateProjectionMounts(records.slice(1), root), /Exactly five/);
  assert.throws(() => validateProjectionMounts(records.map(item => ({ ...item, options: ['rw', 'nosuid', 'nodev', 'noexec'] })), root), /read-only/);
  assert.throws(() => validateProjectionMounts(records.map(item => ({ ...item, type: 'overlay' })), root), /ext4/);
});

test('source-backed unresolved property, mount, SELinux and AVB gates remain explicit', () => {
  const linker = RELOCATION_REFERENCES.find(item => item.member === 'linker/linker_config.cpp');
  assert.equal(linker.revision, '290c0cb5044b643e5d6cbcb1a5b275541ca3a89e');
  assert.equal(linker.sha256, '5ddb1b321b8a21e90f818922ac0dcfd7a8738f53ff937ba87faa9fab76787941');
  assert.equal(RELOCATION_REFERENCES.every(item => /^[a-f0-9]{64}$/.test(item.sha256) && /^[a-f0-9]{40}$/.test(item.revision)), true);
  for (const pattern of [/property_load_boot_defaults/, /device-tree versus ramdisk/, /16 neverallow/, /SELinux/, /AVB reserves/, /static/]) {
    assert.equal(RELOCATION_BLOCKERS.some(item => pattern.test(item)), true);
  }
});

test('CLI refuses local/phone execution before creating reports, images, mounts or source inventories', () => {
  const script = fileURLToPath(new URL('../scripts/system-ext-runtime-relocation.mjs', import.meta.url));
  const roots = ['reports', 'evidence', 'output'].map(name => fileURLToPath(new URL(`../system-ext-runtime-relocation-${name}`, import.meta.url)));
  const existed = roots.map(name => fs.existsSync(name));
  const result = spawnSync(process.execPath, [script], { encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false', RELOCATION_MODE: 'build-offline-candidate' } });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /GitHub-hosted/);
  assert.deepEqual(roots.map(name => fs.existsSync(name)), existed);
});
