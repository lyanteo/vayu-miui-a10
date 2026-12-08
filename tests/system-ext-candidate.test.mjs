import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PARTITION_INPUTS } from '../scripts/assemble-partitions.mjs';
import { SYSTEM_EXT_REFERENCES, SELECTED_PARTITION_REVIEW, selectedPartitionDecision, validatePartitionInput, contentDecision, transportTopology,
  compareLookupProbes, linkerPathImpact } from '../scripts/system-ext-candidate.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const label = Buffer.from('u:object_r:system_file:s0\0').toString('hex');
const entries = [
  { path: '', type: 'directory', inode: 2, links: 2, xattrs: { 'security.selinux': label } },
  { path: 'app/RealQ/RealQ.apk', type: 'regular', inode: 10, links: 1, bytes: 123, sha256: 'a'.repeat(64), xattrs: { 'security.selinux': label } },
  { path: 'etc/permissions/real-q.xml', type: 'regular', inode: 11, links: 1, bytes: 29, sha256: 'b'.repeat(64), xattrs: { 'security.selinux': label } },
  { path: 'build.prop', type: 'regular', inode: 12, links: 1, bytes: 17, sha256: 'c'.repeat(64), xattrs: { 'security.selinux': label } },
];

function reviewFixture() {
  const report = { run: '123', target: 'vayu', source: { components: structuredClone(PARTITION_INPUTS) },
    sourceCachesAndArtifactsUnchanged: true, readyToPackage: false, readyToFlash: false, deviceBootTested: false,
    phonePartitionsWritten: false, systemExtImageBuilt: false,
    originalTopology: { nodes: [{ path: '/system/product_services', type: 'missing' }] },
    candidateTopology: [{ path: '/system/product_services', type: 'missing' }, { path: '/product_services', type: 'symlink', target: '/system/product_services' }],
    productServices: { nodes: 0, files: 0, contentBytes: 0, embeddedDirectoryPresent: false, keptEmbeddedAndUnchanged: false, rootAliasUnchanged: true },
    product: { allXattrsModesOwnersHardlinksPreserved: true, allFourRawTimestampFieldsPreserved: true }, blockers: [] };
  const snapshot = { type: 'symlink', mode: 0o644, uid: 0, gid: 0, links: 1, xattrs: { 'security.selinux': label }, target: '/system/product/lib64/ims.so', bytes: null, sha256: null };
  const copied = { sourceNodes: 874, candidateNodes: 874, compareTimes: false, mismatchCount: 2, truncated: false,
    mismatches: ['libimscamera_jni.so', 'libimsmedia_jni.so'].map(name => ({ path: `priv-app/ims/lib/arm64/${name}`, fields: ['mode'],
      before: { ...snapshot }, after: { ...snapshot, mode: 0o777 } })) };
  const values = { 'partition-assembly.json': report,
    'source-integrity.json': { unchanged: true, checkedAfterFailure: false, files: Array.from({ length: 7 }, () => ({ unchanged: true, sha256: 'a', expectedSha256: 'a' })), cleanupErrors: [] },
    'product-copied-immediate-differences.json': copied,
    'product-persisted-checked-differences.json': { sourceNodes: 874, candidateNodes: 874, compareTimes: true, mismatchCount: 0 } };
  const encode = () => {
    const inputs = Object.fromEntries(Object.entries(values).map(([name, item]) => [name, Buffer.from(JSON.stringify(item))]));
    return { inputs, pins: { run: '123', files: Object.fromEntries(Object.entries(inputs).map(([name, bytes]) => [name, hash(bytes)])) } };
  };
  return { values, encode };
}

test('selected partition absence is a concrete blocker and actual mode-only proof requires both field snapshots and persisted strict equality', () => {
  const fixture = reviewFixture();
  const { inputs, pins } = fixture.encode();
  const result = selectedPartitionDecision(inputs, pins);
  assert.equal(result.sourcePresence, 'missing');
  assert.equal(result.transportAllowed, false);
  assert.equal(result.systemExtCandidateBuilt, false);
  assert.equal(result.productServices.aliasTargetExists, false);
  assert.equal(result.productCopyModeRepair.provenFromActualBoundedFields, true);
  assert.equal(result.productCopyModeRepair.persistedNodes, 874);
  assert.equal(SELECTED_PARTITION_REVIEW.run, '48017428758');
  assert.equal(SELECTED_PARTITION_REVIEW.files['partition-assembly.json'], '45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84');
  assert.throws(() => selectedPartitionDecision(inputs), /Pinned partition evidence/);
  for (const mutate of [
    values => { values['partition-assembly.json'].productServices.keptEmbeddedAndUnchanged = true; },
    values => { values['partition-assembly.json'].originalTopology.nodes[0].type = 'directory'; },
    values => { values['source-integrity.json'].files[0].unchanged = false; },
    values => { values['product-copied-immediate-differences.json'].mismatches[0].after.uid = 1000; },
    values => { values['product-copied-immediate-differences.json'].mismatches[0].before.mode = 0o777; },
    values => { values['product-persisted-checked-differences.json'].mismatchCount = 1; },
    values => { values['product-persisted-checked-differences.json'].compareTimes = false; },
  ]) {
    const invalid = reviewFixture();
    mutate(invalid.values);
    const encoded = invalid.encode();
    assert.throws(() => selectedPartitionDecision(encoded.inputs, encoded.pins), /required|missing|proved/);
  }
});

function parentFixture() {
  const report = { schema: 1, target: 'vayu', android: '10', run: '123',
    status: 'partial-partition-candidates-prepared-with-explicit-blockers', source: { components: PARTITION_INPUTS },
    images: ['system', 'vendor', 'product', 'odm'].map(name => ({ name, bytes: 1048576, sha256: 'a'.repeat(64) })),
    product: { built: true, productMountpointsAdapted: true, allXattrsModesOwnersHardlinksPreserved: true, allFourRawTimestampFieldsPreserved: true },
    productServices: { keptEmbeddedAndUnchanged: true }, sourceCachesAndArtifactsUnchanged: true,
    readyToPackage: false, readyToFlash: false, deviceBootTested: false, avbReady: false, phonePartitionsWritten: false,
    romInitExecuted: false, firstStageMountsValidated: false, finalPartitionAllocationValidated: false, systemExtImageBuilt: false };
  const bytes = Buffer.from(JSON.stringify(report));
  return { report, bytes, pin: { run: '123', sha256: hash(bytes) } };
}

test('system_ext preparation requires reviewed real partition report bytes and never guesses output hashes', () => {
  const fixture = parentFixture();
  assert.equal(validatePartitionInput(fixture.bytes, fixture.bytes, fixture.pin).images.length, 4);
  assert.throws(() => validatePartitionInput(fixture.bytes, fixture.bytes, { run: '123', sha256: '' }), /exact report hash/);
  assert.throws(() => validatePartitionInput(fixture.bytes, Buffer.concat([fixture.bytes, Buffer.from('\n')]), fixture.pin), /identical manifest/);
  assert.throws(() => validatePartitionInput(fixture.bytes, fixture.bytes, { ...fixture.pin, sha256: 'b'.repeat(64) }), /exact report hash/);
  for (const mutate of [
    report => { report.run = '999'; }, report => { report.source.components.system.sha256 = 'b'.repeat(64); },
    report => { report.images.push({ name: 'system_ext', bytes: 1048576, sha256: 'b'.repeat(64) }); },
    report => { report.product.productMountpointsAdapted = false; }, report => { report.productServices.keptEmbeddedAndUnchanged = false; },
    report => { report.readyToFlash = true; }, report => { report.namespaceValidated = true; report.firstStageMountsValidated = true; },
    report => { report.images[0].bytes = 0; }, report => { report.images[0].sha256 = 'not-a-hash'; },
  ]) {
    const invalid = structuredClone(fixture.report);
    mutate(invalid);
    const bytes = Buffer.from(JSON.stringify(invalid));
    assert.throws(() => validatePartitionInput(bytes, bytes, { run: '123', sha256: hash(bytes) }), /provenance|measured/);
  }
});

test('real middleware content can be transported provisionally while empty directories and cross-boundary links remain blocked', () => {
  const decision = contentDecision(entries);
  assert.equal(decision.transportAllowed, true);
  assert.equal(decision.regularFiles, 3);
  assert.equal(decision.categories.apps, 1);
  assert.equal(decision.categories.permissions, 1);
  assert.equal(decision.categories.properties, 1);
  assert.equal(decision.productServicesEquivalentToAndroid11SystemExt, false);
  assert.equal(decision.android11FrameworkCopied, false);
  for (const empty of [[], [entries[0]], [entries[0], { ...entries[1], bytes: 0 }]]) {
    const blocked = contentDecision(empty);
    assert.equal(blocked.transportAllowed, false);
    assert.ok(blocked.blockers.some(item => item.includes('placeholder')));
  }
  const linked = structuredClone(entries);
  linked[1].links = 2;
  assert.equal(contentDecision(linked).transportAllowed, false);
  assert.ok(contentDecision(linked).blockers.some(item => item.includes('Hardlink crosses')));
  const unlabeled = structuredClone(entries);
  unlabeled[1].xattrs = {};
  assert.equal(contentDecision(unlabeled).transportAllowed, false);
});

const nodes = [{ path: '/system', type: 'directory' }, { path: '/system/product_services', type: 'directory' },
  { path: '/product_services', type: 'symlink', target: '/system/product_services' }, { path: '/system_ext', type: 'missing' }];
const mounts = ['system', 'system_ext', 'product', 'vendor', 'odm'].map(source => ({ source, mountPoint: `/${source}` }));

test('transport uses a real system_ext mountpoint once and preserves both legacy aliases without a hidden mounted copy', () => {
  const plan = transportTopology(nodes, mounts);
  assert.equal(plan.realRootDirectoryRequired, true);
  assert.equal(plan.mountCountForSubtree, 1);
  assert.equal(plan.duplicateMountedCopies, false);
  assert.deepEqual(plan.aliases.map(item => [item.path, item.target]), [
    ['/system/product_services', '/system_ext'], ['/product_services', '/system/product_services'],
  ]);
  assert.throws(() => transportTopology(nodes, [...mounts, { source: 'system_ext', mountPoint: '/product_services' }]), /double mount/);
  assert.throws(() => transportTopology(nodes, [...mounts, mounts[1]]), /Exactly one/);
  assert.throws(() => transportTopology(nodes.map(item => item.path === '/system_ext' ? { ...item, type: 'directory' } : item), mounts), /Exact donor/);
  assert.throws(() => transportTopology(nodes.map(item => item.path === '/product_services' ? { ...item, target: '/other' } : item), mounts), /Exact donor/);
});

test('actual host VFS lookup equality includes every file hash and missing consumer path without claiming Android execution', () => {
  const before = [{ path: '/product_services/app/Q.apk', exists: true, kind: 'regular', bytes: 7, sha256: 'a'.repeat(64), canonical: '/system/product_services/app/Q.apk' },
    { path: '/product_services/etc/init', exists: false }];
  const after = [{ ...before[0], canonical: '/system_ext/app/Q.apk' }, before[1]];
  const result = compareLookupProbes(before, after);
  assert.equal(result.actualHostVfsLookupPreserved, true);
  assert.equal(result.androidConsumerExecuted, false);
  assert.equal(result.android10CompatibilityValidated, false);
  assert.equal(compareLookupProbes(before, [{ ...after[0], sha256: 'b'.repeat(64) }, after[1]]).mismatchCount, 1);
  assert.equal(compareLookupProbes(before, [after[0]]).mismatchCount, 1);
  assert.equal(compareLookupProbes(before, [after[0], { ...after[1], exists: true, kind: 'directory' }]).mismatchCount, 1);
});

test('canonical relocation can preserve linker section routing through a legacy directory rule or expose its absence', () => {
  const text = 'dir.system = /system\ndir.system = /product_services\n[system]\nnamespace.default.isolated = true\n'
    + 'namespace.default.search.paths = /product_services/${LIB}\nnamespace.default.permitted.paths = /product_services\n';
  const before = ['/system', '/product_services', '/product_services/lib64', '/product_services/lib64/Q.so'].map((name, index) => ({ path: name, exists: true,
    canonical: ['/system', '/system/product_services', '/system/product_services/lib64', '/system/product_services/lib64/Q.so'][index] }));
  const after = before.map(item => ({ ...item, canonical: item.canonical.replace('/system/product_services', '/system_ext') }));
  const elf = [{ path: 'lib64/Q.so', abi: 'ELF64-machine183' }];
  const preserved = linkerPathImpact(text, before, after, elf);
  assert.equal(preserved.routingChangeCount, 0);
  assert.equal(preserved.examples[0].sameSection, true);
  assert.equal(preserved.fullNamespaceValidated, false);
  const missingRoute = linkerPathImpact(text.replace('dir.system = /product_services\n', ''), before, after, elf);
  assert.equal(missingRoute.routingChangeCount, 1);
  assert.equal(missingRoute.examples[0].candidateSection, null);
});

test('Q canonicalizes search paths while a literal permitted path can reject a relocated descendant', () => {
  const text = 'dir.system = /system\ndir.system = /product_services\n[system]\nnamespace.default.isolated = true\n'
    + 'namespace.default.search.paths = /system/lib64\nnamespace.default.permitted.paths = /system/product_services/lib64\n';
  const before = [
    { path: '/system', exists: true, canonical: '/system' },
    { path: '/product_services', exists: true, canonical: '/system/product_services' },
    { path: '/system/lib64', exists: true, canonical: '/system/lib64' },
    { path: '/system/product_services/lib64', exists: true, canonical: '/system/product_services/lib64' },
    { path: '/product_services/lib64/plugins/Q.so', exists: true, canonical: '/system/product_services/lib64/plugins/Q.so' },
  ];
  const after = before.map(item => ({ ...item, canonical: item.canonical.replace('/system/product_services', '/system_ext') }));
  const result = linkerPathImpact(text, before, after, [{ path: 'lib64/plugins/Q.so', abi: 'ELF64-machine183' }]);
  assert.equal(result.examples[0].sameSection, true);
  assert.equal(result.examples[0].beforeAllowed, true);
  assert.equal(result.examples[0].afterAllowed, false);
  assert.equal(result.routingChangeCount, 1);
  assert.equal(result.searchPathsCanonicalized, true);
  assert.equal(result.permittedPathsCanonicalized, false);
  // Neither a directory alias nor unchanged config text can convert a literal
  // permitted prefix into the new canonical prefix.
  assert.equal(result.fullNamespaceValidated, false);
});

test('consumer sources are immutable Q revisions and source hashes; CLI cannot open local images', () => {
  assert.equal(SYSTEM_EXT_REFERENCES.length, 9);
  assert.equal(new Set(SYSTEM_EXT_REFERENCES.map(item => item.id)).size, 9);
  assert.ok(SYSTEM_EXT_REFERENCES.every(item => /^[a-f0-9]{40}$/.test(item.revision) && /^[a-f0-9]{64}$/.test(item.sha256)));
  assert.ok(SYSTEM_EXT_REFERENCES.some(item => item.id === 'package-manager' && item.sha256 === '9a63d14bd83b1bb4a4f26456eb07c27798a3a74e3bee37e505cb3dd7f1596dea'));
  const script = fileURLToPath(new URL('../scripts/system-ext-candidate.mjs', import.meta.url));
  const reports = fileURLToPath(new URL('../system-ext-candidate-reports', import.meta.url));
  const existed = fs.existsSync(reports);
  const result = spawnSync(process.execPath, [script], { encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false' } });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /GitHub-hosted/);
  assert.equal(fs.existsSync(reports), existed);
});
