import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { CANDIDATE_PINS, LOGICAL, requireAvbCandidateRunner, confinedAvbInput, validateCandidateSources,
  candidateAllocation, validatePartitionInput, inspectCandidateFooter, readCandidateMetadata,
  preservedExtent, footerArguments, validateCandidateDescriptors, classifyAvbRejection,
  corruptionRejected, reportedSyntheticSelfTest } from '../scripts/build-avb-candidate.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const closed = { avbReady: false, readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false };
const layout = { dynamic: true, group: 'qti_dynamic_partitions', superBytes: 9126805504,
  metadataReserveBytes: 4194304, proposedGroupLimitBytes: 9122611200,
  bootBytes: 134217728, dtboBytes: 33554432, vbmetaBytes: 131072, vbmetaSystemBytes: 131072 };
const roms = ['base', 'donor'].map(role => ({ role, ...CANDIDATE_PINS[role] }));
const item = name => ({ name, bytes: 8 * 1024 * 1024, sha256: 'a'.repeat(64),
  partitionSizeBytes: 12 * 1024 * 1024, avbReserveBytes: 4 * 1024 * 1024, partitionSizeFinalized: true, avbReady: false });

function partition() {
  return { schema: 1, run: '123', source: Object.fromEntries(roms.map(rom => [rom.role, rom])),
    ...closed, sourceCachesAndArtifactsUnchanged: true, images: LOGICAL.map(item) };
}

function unsigned() {
  const bytes = Buffer.alloc(256);
  bytes.write('AVB0');
  bytes.writeUInt32BE(1, 4);
  return bytes;
}

function footer(original = 4096, offset = original, size = 256) {
  const bytes = Buffer.alloc(64);
  bytes.write('AVBf');
  bytes.writeUInt32BE(1, 4);
  bytes.writeBigUInt64BE(BigInt(original), 12);
  bytes.writeBigUInt64BE(BigInt(offset), 20);
  bytes.writeBigUInt64BE(BigInt(size), 28);
  return bytes;
}

function ext4Prefix() {
  const bytes = Buffer.alloc(16384);
  bytes.write('synthetic geometry only, not a mounted filesystem');
  bytes.writeUInt32LE(4, 1024 + 4);
  bytes.writeUInt32LE(2, 1024 + 24);
  bytes.writeUInt16LE(0xef53, 1024 + 56);
  return bytes;
}

test('candidate AVB runner rejects phones, self-hosted runs, other repositories and local CLI before output', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_RUN_ID: '123' };
  assert.doesNotThrow(() => requireAvbCandidateRunner(env, 'linux'));
  for (const change of [{ GITHUB_ACTIONS: 'false' }, { RUNNER_ENVIRONMENT: 'self-hosted' },
    { GITHUB_REPOSITORY: 'other/repository' }, { GITHUB_RUN_ID: '../123' }, { RUNNER_OS: 'Android' }]) {
    assert.throws(() => requireAvbCandidateRunner({ ...env, ...change }, 'linux'), /GitHub-hosted Linux/);
  }
  assert.throws(() => requireAvbCandidateRunner(env, 'android'), /GitHub-hosted Linux/);
  const before = ['avb-candidate-input', 'avb-candidate-output', 'avb-candidate-reports'].map(name => fs.existsSync(name));
  for (const args of [[], ['self-test']]) {
    const result = spawnSync(process.execPath, ['scripts/build-avb-candidate.mjs', ...args], { encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false' } });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /GitHub-hosted Linux/);
  }
  assert.deepEqual(['avb-candidate-input', 'avb-candidate-output', 'avb-candidate-reports'].map(name => fs.existsSync(name)), before);
});

test('five measured logical images need explicit AVB allocations within the complete group', () => {
  const allocation = candidateAllocation(layout, LOGICAL.map(item));
  assert.equal(allocation.allFiveImagesPresent, true);
  assert.equal(allocation.logicalPartitionBytes, 5 * 12 * 1024 * 1024);
  assert.equal(allocation.finalPartitionAllocationValidated, false);
  assert.equal(allocation.liblpGeometryValidated, false);
  assert.deepEqual(candidateAllocation(layout, LOGICAL.slice(0, 4).map(item)).missing, ['odm']);
  for (const change of [{ partitionSizeBytes: null }, { bytes: 0 }, { partitionSizeBytes: 4096 },
    { bytes: 8193 }, { sha256: 'unknown' }, { name: 'userdata' }]) {
    assert.throws(() => candidateAllocation(layout, [{ ...item('system'), ...change }]), /Exact measured/);
  }
  assert.throws(() => candidateAllocation(layout, [item('system'), item('system')]), /Exact measured/);
  assert.throws(() => candidateAllocation(layout, [{ ...item('system'), partitionSizeBytes: 12 * 1024 ** 3 }]), /group budget/);
  assert.throws(() => candidateAllocation({ ...layout, metadataReserveBytes: 0 }, LOGICAL.map(item)), /geometry/);
});

test('the real four-image contract returns missing system_ext and never invents an allocation', () => {
  const report = partition();
  report.images = report.images.filter(entry => entry.name !== 'system_ext').map(entry => ({ ...entry,
    partitionSizeBytes: null, avbReserveBytes: null, partitionSizeFinalized: false }));
  const result = validatePartitionInput(report, structuredClone(report), 'b'.repeat(64), '123', layout);
  assert.deepEqual(result.missing, ['system_ext']);
  assert.deepEqual(result.images, []);
  assert.equal(result.allocation, null);
  const unallocated = partition();
  unallocated.images[0].partitionSizeFinalized = false;
  assert.throws(() => validatePartitionInput(unallocated, structuredClone(unallocated), 'b'.repeat(64), '123', layout), /finalized sizes/);
});

test('partition source validation rejects report, run, ROM, image, reserve and readiness substitution', () => {
  const report = partition();
  assert.equal(validatePartitionInput(report, structuredClone(report), 'b'.repeat(64), '123', layout).images.length, 5);
  assert.throws(() => validatePartitionInput(report, report, '', '123', layout), /Pinned/);
  assert.throws(() => validatePartitionInput(report, report, 'b'.repeat(64), '124', layout), /Pinned/);
  assert.throws(() => validatePartitionInput(report, { ...report, run: '124' }, 'b'.repeat(64), '123', layout), /matching manifest/);
  for (const edit of [
    candidate => { candidate.avbReady = true; },
    candidate => { candidate.source.base.version = 'other'; },
    candidate => { candidate.images[0].sha256 = ''; },
    candidate => { candidate.images[0].avbReserveBytes = null; },
    candidate => { candidate.images[0].avbReady = true; },
    candidate => { candidate.images.push(item('system')); },
  ]) {
    const candidate = structuredClone(report);
    edit(candidate);
    assert.throws(() => validatePartitionInput(candidate, structuredClone(candidate), 'b'.repeat(64), '123', layout));
  }
});

test('reviewed boot and stock controls must match immutable report bytes and closed trust gates', () => {
  const plan = { target: 'vayu', readyToPackage: false, deviceBootTested: false,
    experimentalProfile: { dataEncryption: 'disabled', selinux: 'permissive' } };
  const reports = { boot: { schema: 1, run: CANDIDATE_PINS.boot.run, ...closed, candidateBootImageBuilt: true,
    source: CANDIDATE_PINS.base, independentMkbootimg: { bytesMatched: true }, boot: CANDIDATE_PINS.boot },
  layout: { schema: 1, run: CANDIDATE_PINS.layout.run, results: [{ source: { role: 'base' },
    checksum: { sha256: CANDIDATE_PINS.base.zipSha256 }, originalCacheUnchanged: true }] },
  signatures: { schema: 1, run: CANDIDATE_PINS.signatures.run, layoutRun: CANDIDATE_PINS.layout.run,
    status: 'selected-embedded-key-signatures-and-controls-verified', tool: { sha256: '1f1fddd2764eba76dc659415406062251edcf2eb6b4e83b0f01d0224cd631281' },
    ...closed, safeBootPathValidated: false, trustedDeviceKeyKnown: false, trustedDeviceKeyVerified: false,
    trustedBootChainValidated: false, xiaomiOemOriginVerified: false, deviceRollbackStateChecked: false, rollbackCompatible: false,
    results: [{ source: { role: 'base' }, checksum: { sha256: CANDIDATE_PINS.base.zipSha256 },
      selectedChecksPassed: true, originalZipCacheUnchanged: true }] } };
  const checksums = Object.fromEntries(['boot', 'layout', 'signatures'].map(name => [name, CANDIDATE_PINS[name].reportSha256]));
  assert.ok(validateCandidateSources(plan, roms, reports, checksums).stock);
  assert.throws(() => validateCandidateSources(plan, roms, reports, { ...checksums, boot: 'a'.repeat(64) }), /Pinned report/);
  const changed = structuredClone(reports);
  changed.signatures.trustedDeviceKeyVerified = true;
  assert.throws(() => validateCandidateSources(plan, roms, changed, checksums), /stock signature control/);
  assert.throws(() => validateCandidateSources({ ...plan, readyToPackage: true }, roms, reports, checksums), /Blocked experimental/);
});

test('input confinement excludes traversal, symlink parents, hardlinks and special nodes', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'avb-path-'));
  try {
    fs.mkdirSync(path.join(root, 'images'));
    fs.writeFileSync(path.join(root, 'images/boot.img'), 'small synthetic');
    assert.equal(confinedAvbInput(root, 'images/boot.img'), path.join(root, 'images/boot.img'));
    for (const bad of ['../boot.img', '/boot.img', 'images//boot.img', 'images/./boot.img', 'images/a:b']) assert.throws(() => confinedAvbInput(root, bad), /Unsafe/);
    fs.symlinkSync('images', path.join(root, 'alias'));
    assert.throws(() => confinedAvbInput(root, 'alias/boot.img'), /symlink parents/);
    fs.linkSync(path.join(root, 'images/boot.img'), path.join(root, 'linked.img'));
    assert.throws(() => confinedAvbInput(root, 'linked.img'), /independent regular/);
    fs.symlinkSync('nonexistent', path.join(root, 'dangling.img'));
    assert.throws(() => confinedAvbInput(root, 'dangling.img'), /independent regular/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('footer bounds reject unsupported versions, overflow and overlap before stale metadata removal', () => {
  assert.deepEqual(inspectCandidateFooter(footer(), 8192), { originalImageBytes: 4096, offset: 4096, bytes: 256 });
  assert.equal(inspectCandidateFooter(Buffer.alloc(64), 8192), null);
  for (const edit of [bytes => bytes.writeUInt32BE(2, 4), bytes => { bytes[63] = 1; },
    bytes => bytes.writeBigUInt64BE(4097n, 12), bytes => bytes.writeBigUInt64BE((1n << 64n) - 1n, 20),
    bytes => bytes.writeBigUInt64BE(8192n, 28)]) {
    const candidate = footer(); edit(candidate);
    assert.throws(() => inspectCandidateFooter(candidate, 8192), /extent|footer/);
  }
});

test('payload preservation includes the whole filesystem prefix and rejects unknown nonzero tails', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'avb-extents-'));
  const filename = path.join(root, 'synthetic.img');
  try {
    const prefix = ext4Prefix();
    fs.writeFileSync(filename, Buffer.concat([prefix, Buffer.alloc(4096)]));
    const before = fs.readFileSync(filename);
    const extent = await preservedExtent(filename, 'ext4');
    assert.equal(extent.dataBytes, 16384);
    assert.equal(extent.filesystemBytes, 16384);
    assert.equal(extent.preservedPrefixSha256, hash(prefix));
    assert.deepEqual(fs.readFileSync(filename), before);
    const bad = Buffer.from(before); bad[16384] = 1;
    fs.writeFileSync(filename, bad);
    await assert.rejects(preservedExtent(filename, 'ext4'), /Unknown nonzero/);
    const withFooter = Buffer.concat([prefix, unsigned(), Buffer.alloc(4096 - 256 - 64), footer(16384)]);
    fs.writeFileSync(filename, withFooter);
    assert.equal((await preservedExtent(filename, 'ext4')).dataBytes, 16384);
    assert.equal(readCandidateMetadata(filename).algorithm, 'NONE');
    await assert.rejects(preservedExtent(filename, 'ext4', 4096), /extent differs/);
    withFooter[16384] = 0; fs.writeFileSync(filename, withFooter);
    await assert.rejects(preservedExtent(filename, 'ext4'), /AVB0/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('footer commands require signatures and keep hashtrees enabled with AVB flags zero', () => {
  for (const name of ['boot', 'dtbo', ...LOGICAL]) {
    const args = footerArguments(name, `${name}.img`, 8 * 1024 * 1024, 12 * 1024 * 1024, 'private/experiment.pem');
    assert.equal(args[args.indexOf('--flags') + 1], '0');
    assert.equal(args[args.indexOf('--algorithm') + 1], 'SHA256_RSA2048');
    assert.equal(args[args.indexOf('--hash_algorithm') + 1], 'sha256');
    assert.equal(args[0], LOGICAL.includes(name) ? 'add_hashtree_footer' : 'add_hash_footer');
    assert.ok(!args.some(value => /--(?:disable|no_hashtree|accept_zeroed|use_persistent)/.test(value)));
    assert.equal(args.includes('--do_not_generate_fec'), LOGICAL.includes(name));
  }
  assert.throws(() => footerArguments('userdata', 'x.img', 8192, 16384, 'x.pem'), /Invalid/);
  assert.throws(() => footerArguments('boot', 'x.img', 8192, 8192, 'x.pem'), /Invalid/);
});

test('candidate descriptor validation rejects unsigned metadata, alternate keys and disabled/incomplete hashtrees', () => {
  const key = Buffer.from('synthetic expected public-key bytes');
  const parsed = { signed: true, algorithm: 'SHA256_RSA2048', flags: 0, rollbackIndex: '0', rollbackIndexLocation: 0, publicKey: key };
  const info = { header: { Flags: '0' }, descriptors: [{ type: 'Hashtree', fields: { 'Partition Name': 'system',
    'Hash Algorithm': 'sha256', Flags: '0', 'Tree Size': '4096 bytes', 'Data Block Size': '4096 bytes',
    'Hash Block Size': '4096 bytes', 'FEC num roots': '0' } }] };
  assert.doesNotThrow(() => validateCandidateDescriptors(parsed, info, 'system', ['system'], key));
  for (const changes of [{ signed: false }, { flags: 2 }, { flags: 1 }, { algorithm: 'NONE' }, { publicKey: Buffer.from('other') }]) {
    assert.throws(() => validateCandidateDescriptors({ ...parsed, ...changes }, info, 'system', ['system'], key), /exact experimental key/);
  }
  for (const changes of [{ 'Tree Size': '0 bytes' }, { Flags: '1' }, { 'Partition Name': 'vendor' }, { 'FEC num roots': '2' }]) {
    const candidate = structuredClone(info);
    Object.assign(candidate.descriptors[0].fields, changes);
    assert.throws(() => validateCandidateDescriptors(parsed, candidate, 'system', ['system'], key));
  }
  const incorrectType = structuredClone(info); incorrectType.descriptors[0].type = 'Hash';
  assert.throws(() => validateCandidateDescriptors(parsed, incorrectType, 'system', ['system'], key), /incomplete/);
});

function verifierContext(image = 'boot', control = 'payload') {
  return { image, control, filename: `/private-canary/output/${image}.img`, tool: '/private-canary/private/avbtool.py' };
}

function verifierFailure(context, override = {}) {
  const message = context.control === 'expected-key' ? `${context.tool}: Embedded public key does not match given key.`
    : context.control === 'hashtree' ? `hashtree of ${context.filename} contains invalid data`
      : LOGICAL.includes(context.image) ? `hashtree of ${context.filename} does not match descriptor`
        : `sha256 digest of ${context.filename} does not match digest in descriptor`;
  return { status: 1, signal: null, error: undefined,
    stdout: `Verifying image ${context.filename} using key at /private-canary/private/root.pem\n`
      + `vbmeta: Successfully verified footer and SHA256_RSA2048 vbmeta struct in ${context.filename}\n`,
    stderr: `${message}\n${context.control === 'expected-key' ? '' : `${context.tool}: Error verifying descriptor.\n`}`,
    ...override };
}

test('the pinned AOSP hash rejection wording is recognized with exact target, signature and exit evidence', () => {
  const context = verifierContext();
  const process = verifierFailure(context);
  // This is the output template in the pinned AvbHashDescriptor.verify method.
  assert.match(process.stderr, /does not match digest in descriptor/);
  assert.doesNotMatch(process.stderr, /does not match descriptor|contains invalid data|Signature check failed|Signature not correct|Error verifying data/);
  const result = classifyAvbRejection(process, context);
  assert.equal(result.rejected, true);
  assert.equal(result.observedRejection, 'hash-digest-mismatch');
  assert.equal(result.signatureVerified, true);
  assert.equal(result.descriptorRejected, true);
  assert.deepEqual(result.diagnostics, ['sha256 digest of <image> does not match digest in descriptor', 'Error verifying descriptor.']);
  assert.ok(!JSON.stringify(result).includes('private-canary'));
  assert.ok(!JSON.stringify(result).includes('.pem'));
});

test('payload, tree and wrong-key controls require their own specific AOSP rejection', () => {
  for (const image of ['boot', 'dtbo', ...LOGICAL]) {
    const context = verifierContext(image);
    assert.equal(classifyAvbRejection(verifierFailure(context), context).rejected, true);
  }
  const tree = verifierContext('system', 'hashtree');
  assert.equal(classifyAvbRejection(verifierFailure(tree), tree).observedRejection, 'hashtree-data-mismatch');
  assert.equal(classifyAvbRejection(verifierFailure(verifierContext('system')), tree).rejected, false);
  const key = verifierContext('vbmeta', 'expected-key');
  assert.equal(classifyAvbRejection(verifierFailure(key), key).rejected, true);
  assert.equal(classifyAvbRejection(verifierFailure(verifierContext('boot')), key).rejected, false);
  const altered = verifierContext('dtbo');
  assert.equal(classifyAvbRejection(verifierFailure(altered), verifierContext('boot')).rejected, false);
});

test('unrelated exits, missing tools, crashes, timeouts and generic signature failures cannot pass a payload control', () => {
  const context = verifierContext();
  const baseline = verifierFailure(context);
  const overrides = [
    { status: 0 }, { status: 2 }, { status: 139 }, { status: null }, { signal: 'SIGSEGV' },
    { error: { code: 'ENOENT', message: 'private-canary' } }, { error: { code: 'ETIMEDOUT' } }, { error: { code: 'ENOBUFS' } },
    { stdout: '' }, { stderr: `${context.tool}: Error verifying descriptor.\n` },
    { stderr: `${context.tool}: Signature check failed for SHA256_RSA2048\n` },
    { stderr: `${baseline.stderr}Traceback (most recent call last):\nFileNotFoundError: /private-canary/private/key.pem` },
    { stderr: `${baseline.stderr}Segmentation fault\n` },
    { stderr: `${baseline.stderr}usage: avbtool\n` },
  ];
  for (const override of overrides) assert.equal(classifyAvbRejection({ ...baseline, ...override }, context).rejected, false);
  const large = classifyAvbRejection({ ...baseline, stderr: baseline.stderr + 'private-canary'.repeat(100000) }, context);
  assert.equal(large.rejected, false);
  assert.equal(large.outputOverLimit, true);
  assert.equal(large.verdict, 'verifier-output-limit');
  assert.ok(JSON.stringify(large).length < 2048);
  assert.ok(!JSON.stringify(large).includes('private-canary'));
});

test('a mocked verifier observes the changed byte and every failed or successful control restores it', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'avb-corruption-'));
  const filename = path.join(root, 'boot.img');
  const original = Buffer.from('ordinary small unit-test byte fixture');
  const context = { ...verifierContext(), filename };
  const parameters = { ...context, position: 4, key: '/private-canary/root.pem' };
  try {
    fs.writeFileSync(filename, original);
    let calls = 0;
    const execute = result => (command, args, options) => {
      calls++;
      assert.equal(command, 'python3');
      assert.equal(options.env.AVB_INVOCATION_LOGFILE, '');
      assert.equal(options.maxBuffer, 65536);
      assert.equal(args[args.indexOf('--image') + 1], filename);
      const changed = fs.readFileSync(filename);
      assert.equal(changed[4], original[4] ^ 1);
      assert.deepEqual(changed.subarray(5), original.subarray(5));
      return result;
    };
    const accepted = corruptionRejected({ ...parameters, runVerifier: execute(verifierFailure(context)) });
    assert.equal(accepted.rejected, true);
    assert.equal(accepted.restored, true);
    assert.deepEqual(fs.readFileSync(filename), original);
    for (const result of [verifierFailure(context, { status: 0 }), { status: 1, stderr: 'unrelated startup error' },
      verifierFailure(context, { signal: 'SIGKILL' })]) {
      assert.throws(() => corruptionRejected({ ...parameters, runVerifier: execute(result) }), error => {
        assert.equal(error.controlDiagnostic.rejected, false);
        assert.equal(error.controlDiagnostic.restored, true);
        assert.ok(!error.message.includes('private-canary'));
        return true;
      });
      assert.deepEqual(fs.readFileSync(filename), original);
    }
    assert.throws(() => corruptionRejected({ ...parameters, runVerifier: () => { throw new Error('-----BEGIN PRIVATE KEY----- private-canary'); } }), error => {
      assert.equal(error.controlDiagnostic.verdict, 'verifier-process-failed');
      assert.equal(error.controlDiagnostic.restored, true);
      assert.ok(!JSON.stringify(error.controlDiagnostic).includes('PRIVATE KEY'));
      return true;
    });
    assert.deepEqual(fs.readFileSync(filename), original);
    assert.equal(calls, 4);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

function mockSyntheticResult() {
  return { signatures: ['boot', 'dtbo', ...LOGICAL, 'vbmeta', 'vbmeta_system'].map(name => ({ name,
    embeddedKeySignatureVerified: true, negativeControls: Array.from({ length: 5 }, () => ({ rejected: true })) })),
  payloadControls: ['boot', 'dtbo', ...LOGICAL].map(name => ({ name, payloadCorruptionRejected: true,
    hashtreeCorruptionRejected: LOGICAL.includes(name) ? true : null, restoredAndReverified: true })),
  chainKeyBindings: [{ from: 'vbmeta', to: 'vbmeta_system', status: 'bytes-bound-by-parent-and-child-signatures',
    rollbackIndexLocation: 2, keyBytesMatched: true, parentSignatureVerified: true, childSignatureVerified: true,
    negativeControls: { corruptedDescriptorKeyRejected: true, corruptedChildKeyRejected: true } }],
  wrongExpectedRootKeyRejected: true };
}

test('self-test failure persists a bounded sanitized control report and summary after cleanup, before throwing', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'avb-report-failure-'));
  const directory = path.join(root, 'reports');
  const scratch = path.join(root, 'private-canary');
  fs.mkdirSync(scratch);
  let cleaned = 0;
  try {
    await assert.rejects(reportedSyntheticSelfTest({ directory, run: '123', execute: audit => {
      assert.equal(JSON.parse(fs.readFileSync(path.join(directory, 'synthetic-selftest.json'))).passed, false);
      audit.stage = 'verify-payload';
      audit.image = 'boot';
      audit.signedMetadataBlobs = 9;
      audit.signatureControlsRejected = 45;
      audit.verifierControls.push({ ...classifyAvbRejection(verifierFailure(verifierContext(), { status: 0 }), verifierContext()),
        privateKey: '-----BEGIN PRIVATE KEY-----', stderr: 'private-canary'.repeat(100000) });
      throw new Error('Command failed /private-canary/private/root.pem -----BEGIN PRIVATE KEY-----');
    }, cleanup: () => { cleaned++; fs.rmdirSync(scratch); } }), /self-test failed during verify-payload/);
    const bytes = fs.readFileSync(path.join(directory, 'synthetic-selftest.json'), 'utf8');
    const report = JSON.parse(bytes);
    const summary = fs.readFileSync(path.join(directory, 'synthetic-selftest-summary.md'), 'utf8');
    assert.equal(cleaned, 1);
    assert.equal(report.passed, false);
    assert.equal(report.status, 'failed');
    assert.equal(report.allSyntheticFilesAndKeysRemoved, true);
    assert.equal(report.verificationAudit.verifierControls[0].image, 'boot');
    assert.equal(report.verificationAudit.verifierControls[0].verdict, 'unexpected-success');
    assert.equal(report.verificationAudit.signatureControlsRejected, 45);
    assert.match(summary, /boot\/payload/);
    assert.ok(bytes.length < 32768 && summary.length < 4096);
    assert.doesNotMatch(bytes + summary, /private-canary|PRIVATE KEY|\.pem/);
    assert.equal(report.trustedDeviceKeyVerified, false);
    assert.equal(report.avbReady, false);
    assert.equal(report.deviceBootTested, false);
    assert.equal(report.selectedRomInputsTested, false);
    assert.equal(fs.existsSync(scratch), false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('self-test startup and cleanup failures keep passed=false without leaking thrown errors', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'avb-report-cleanup-'));
  try {
    for (const cleanupFailure of [false, true]) {
      const directory = path.join(root, cleanupFailure ? 'cleanup' : 'startup');
      await assert.rejects(reportedSyntheticSelfTest({ directory, run: '123', execute: () => {
        if (cleanupFailure) return mockSyntheticResult();
        throw new Error('private-canary ENOENT /private/key.pem');
      }, cleanup: () => { if (cleanupFailure) throw new Error('private-canary EACCES /private/key.pem'); } }), /Synthetic self-test/);
      const bytes = fs.readFileSync(path.join(directory, 'synthetic-selftest.json'), 'utf8');
      const report = JSON.parse(bytes);
      assert.equal(report.passed, false);
      assert.equal(report.status, cleanupFailure ? 'cleanup-failed' : 'failed');
      assert.equal(report.allSyntheticFilesAndKeysRemoved, !cleanupFailure);
      assert.doesNotMatch(bytes, /private-canary|\.pem/);
      assert.ok(fs.statSync(path.join(directory, 'synthetic-selftest-summary.md')).size > 0);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('self-test reports success only for the complete synthetic controls and successful cleanup', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'avb-report-success-'));
  let cleaned = false;
  try {
    const report = await reportedSyntheticSelfTest({ directory: root, run: '123',
      execute: () => mockSyntheticResult(), cleanup: () => { cleaned = true; } });
    assert.equal(cleaned, true);
    assert.equal(report.passed, true);
    assert.equal(report.signedMetadataBlobs, 9);
    assert.equal(report.signatureControlsRejected, 45);
    assert.equal(report.payloadControls.length, 7);
    assert.equal(report.payloadControls.filter(item => item.hashtreeCorruptionRejected).length, 5);
    const incomplete = mockSyntheticResult(); incomplete.signatures.pop();
    await assert.rejects(reportedSyntheticSelfTest({ directory: root, run: '123',
      execute: () => incomplete, cleanup: () => {} }), /Synthetic self-test failed/);
    assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'synthetic-selftest.json'))).passed, false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
