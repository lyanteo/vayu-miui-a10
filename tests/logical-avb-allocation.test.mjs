import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { parseVbmetaBlob, AVB_SIGNATURE_TOOL } from '../scripts/avb-signature-audit.mjs';
import { LOGICAL, validatePartitionInput } from '../scripts/build-avb-candidate.mjs';
import { PARTITION_INPUTS, validateLogicalFstab } from '../scripts/assemble-partitions.mjs';
import { ALLOCATION_LAYOUT, ALLOCATION_PINS, ALLOCATION_CLOSED_GATES, requireAllocationRunner,
  decodeAllocationReports, validateAllocationSources, calcMaximumArguments, avbTreeBytes, parseMaximumOutput,
  smallestAvbPartition, parseTailHashtree, recognizedTailRanges, inspectLogicalPayload,
  executePinnedSizing, assembleAllocationContract, persistAllocationPair } from '../scripts/logical-avb-allocation.mjs';

const block = 4096;
const MiB = 1024 * 1024;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const maximum = size => size - avbTreeBytes(size) - 65536 - 4096;
const fakeSizing = args => ({ status: 0, stdout: `${maximum(Number(args[2]))}\n`, stderr: '', signal: null });

function sources() {
  const roms = JSON.parse(fs.readFileSync(new URL('../roms.json', import.meta.url)));
  const source = Object.fromEntries(roms.map(item => [item.role, item]));
  const sourceImage = (name, sha256, bytes) => ({ name, bytes, sha256, partitionSizeBytes: null,
    avbReserveBytes: null, partitionSizeFinalized: false, avbReady: false });
  const partitionSystem = { bytes: 4429185024, sha256: '7a0a6e23cdd4d8dab9c09daa4320e8eae71fa824f55f329e4d7fb4865c538377' };
  const partition = { schema: 1, run: ALLOCATION_PINS.partition.run, commit: ALLOCATION_PINS.partition.commit,
    target: 'vayu', android: '10', ...ALLOCATION_CLOSED_GATES, source: { ...source, components: PARTITION_INPUTS },
    images: ['system', 'vendor', 'product', 'odm'].map(name => {
      const pin = name === 'system' ? partitionSystem : ALLOCATION_PINS.images[name];
      return sourceImage(name, pin.sha256, pin.bytes);
    }), sourceCachesAndArtifactsUnchanged: true, systemExtImageBuilt: false,
    product: { allFourRawTimestampFieldsPreserved: true, allXattrsModesOwnersHardlinksPreserved: true },
    productServices: { nodes: 0 }, firstStage: { logical: validateLogicalFstab(LOGICAL.map(name => `${name} /${name} ext4 ro wait,${['system', 'system_ext', 'product'].includes(name) ? 'avb=vbmeta_system' : 'avb'},logical,first_stage_mount`).join('\n')) } };
  const relocation = { schema: 1, run: ALLOCATION_PINS.relocation.run, commit: ALLOCATION_PINS.relocation.commit,
    target: 'vayu', android: '10', ...ALLOCATION_CLOSED_GATES,
    status: 'provisional-runtime-relocation-built-content-verified-compatibility-unproved', mode: 'build-offline-candidate',
    candidateBuilt: true, outputHashesMeasured: true, partitionManifestIdentityChecked: true, realRuntimeProviders: 586,
    providersPerAbi: { 'ELF32-machine40': 293, 'ELF64-machine183': 293 }, mountCleanupPassed: true,
    filesystemCheck: 'passed', productVendorOdmModified: false,
    copiedRuntimeMetadata: { allInodeTypesSizesModesOwnersXattrsHardlinksRawTimesPreserved: true, persistedVerificationBeforeSubtreeRemoval: true },
    hostLookup: { checked: 586, mismatchCount: 0 }, vendorLinkerModel: { comparisons: 2344, changedIdentityCount: 0,
      searchPathsCanonicalized: true, permittedPathsCanonicalized: false },
    pins: { partitionRun: ALLOCATION_PINS.partition.run, partitionReportSha256: ALLOCATION_PINS.partition.reportSha256,
      systemRun: PARTITION_INPUTS.system.run, systemReportSha256: PARTITION_INPUTS.system.reportSha256,
      runtimeBundleRun: '47976240956', runtimeBundleSha256: '14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb',
      images: { system: partitionSystem } },
    outputImages: ['system', 'system_ext'].map(name => sourceImage(name, ALLOCATION_PINS.images[name].sha256, ALLOCATION_PINS.images[name].bytes)),
    blockers: ['Full namespace and boot unproved'] };
  const integrity = hashes => ({ unchanged: true, checkedAfterFailure: false, cleanupErrors: [],
    files: hashes.map((sha256, index) => ({ input: `source${index}`, expectedSha256: sha256, sha256, unchanged: true })) });
  const relocationIntegrity = integrity([ALLOCATION_PINS.partition.reportSha256, PARTITION_INPUTS.system.reportSha256,
    ALLOCATION_PINS.partition.reportSha256, partitionSystem.sha256, ALLOCATION_PINS.images.vendor.sha256,
    ALLOCATION_PINS.images.product.sha256, ALLOCATION_PINS.images.odm.sha256, relocation.pins.runtimeBundleSha256]);
  return { partition, relocation, partitionIntegrity: integrity([PARTITION_INPUTS.system.reportSha256, PARTITION_INPUTS.system.sha256,
    PARTITION_INPUTS.vendor.reportSha256, PARTITION_INPUTS.vendor.sha256, PARTITION_INPUTS.boot.reportSha256,
    PARTITION_INPUTS.boot.sha256, 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339']), relocationIntegrity };
}

test('allocation pins the actual relocation and parent image identities and never infers a relocation decision', () => {
  assert.equal(ALLOCATION_PINS.relocation.run, '48037592728');
  assert.equal(ALLOCATION_PINS.relocation.reportSha256, 'aa8387f0881237d77eb8802d4a229d7e8f9d262f65cc55986ad6aa6d81be153a');
  assert.equal(ALLOCATION_PINS.relocation.integritySha256, '540cc1f32261ac01fed3b537c0cf9a27b844e75c1cb490a06d5862c3ee69f52a');
  assert.equal(ALLOCATION_PINS.images.system.sha256, '1cff58fbf6e43b4aab8315baeabd3e8a01ffe1421c6b638d2e9e272f9e86689a');
  assert.equal(ALLOCATION_PINS.images.system_ext.sha256, '1e01d7c745929ea92f190f80ead9662f20a67bc0d1b03ea675c3147c280dee11');
  assert.equal(Object.values(ALLOCATION_PINS.images).reduce((sum, item) => sum + item.bytes, 0), 7441874944);
  assert.equal(ALLOCATION_CLOSED_GATES.optionSelected, false);
  assert.equal(ALLOCATION_CLOSED_GATES.liblpGeometryValidated, false);
  assert.equal(ALLOCATION_CLOSED_GATES.finalPartitionAllocationValidated, false);
});

test('exact provenance requires successful source commits, all hashes, paired manifests and complete source-integrity evidence', () => {
  const valid = sources();
  validateAllocationSources(valid);
  for (const mutate of [
    s => { s.partition.run = '48015185504'; }, s => { s.relocation.commit = 'a'.repeat(40); },
    s => { s.partition.images[0].sha256 = ALLOCATION_PINS.images.system.sha256; },
    s => { s.partition.source.donor.android = '11'; }, s => { s.relocation.optionSelected = true; },
    s => { s.relocation.outputImages[0].partitionSizeBytes = 1; },
    s => { s.relocation.outputImages[0].bytes -= 4096; },
    s => { s.partition.images.pop(); }, s => { s.relocation.outputImages.push(s.relocation.outputImages[0]); },
    s => { s.relocation.realRuntimeProviders = 585; }, s => { s.relocation.vendorLinkerModel.changedIdentityCount = 1; },
    s => { s.relocation.vendorLinkerModel.permittedPathsCanonicalized = true; },
    s => { s.relocation.copiedRuntimeMetadata.persistedVerificationBeforeSubtreeRemoval = false; },
    s => { s.relocation.mountCleanupPassed = false; }, s => { s.relocation.avbReady = true; },
    s => { s.relocationIntegrity.files.pop(); }, s => { s.relocationIntegrity.files[0].unchanged = false; },
    s => { s.partitionIntegrity.cleanupErrors = ['failure']; },
    s => { s.relocationIntegrity.files[0].expectedSha256 = 'b'.repeat(64); },
    s => { s.partition.firstStage.logical[1].mountPoint = '/other'; },
  ]) {
    const invalid = sources(); mutate(invalid);
    assert.throws(() => validateAllocationSources(invalid));
  }
  const syntheticBytes = Object.fromEntries(Object.entries(valid).map(([name, value]) => [name, Buffer.from(JSON.stringify(value))]));
  assert.throws(() => decodeAllocationReports(syntheticBytes), /Exact pinned source report/);
});

test('sizing arguments exactly match complete AVB no-FEC SHA256 and 4096 parameters without signing or image writes', () => {
  assert.deepEqual(calcMaximumArguments(MiB), ['add_hashtree_footer', '--partition_size', String(MiB),
    '--hash_algorithm', 'sha256', '--block_size', '4096', '--do_not_generate_fec', '--calc_max_image_size']);
  for (const size of [0, -4096, MiB + 1, Number.MAX_SAFE_INTEGER, 9122615296]) assert.throws(() => calcMaximumArguments(size));
  assert.doesNotMatch(calcMaximumArguments(MiB).join(' '), /--(?:image|key|algorithm|flags|no_hashtree|signing_helper) /);
});

test('strict tool-output parsing rejects fallback, unknown diagnostics, wrong params, failed processes and invented rounded reserves', () => {
  const size = 128 * MiB;
  const result = fakeSizing(calcMaximumArguments(size));
  assert.equal(parseMaximumOutput(result, size), maximum(size));
  for (const change of [
    { status: 1 }, { status: null }, { signal: 'SIGKILL' }, { error: { code: 'ENOENT' } },
    { stderr: 'warning\n' }, { stdout: `${maximum(size)} bytes\n` },
    { stdout: `result: ${maximum(size)}\n` }, { stdout: `${maximum(size)}\n0\n` },
    { stdout: `${maximum(size) + 4096}\n` }, { stdout: 'NaN\n' },
    { stdout: '9007199254740992\n' }, { stdout: ' 1\n' },
  ]) assert.throws(() => parseMaximumOutput({ ...result, ...change }, size), /integer|semantics/);
  assert.equal(avbTreeBytes(block), 0);
  assert.equal(avbTreeBytes(128 * block), block);
  assert.equal(avbTreeBytes(129 * block), 3 * block);
});

test('minimal sizing preserves the source floor and handles nonmonotone maximum-payload discontinuities without binary-search assumptions', () => {
  for (const dataBytes of [block, 12 * block, 110 * block, 111 * block, 112 * block, 127 * block,
    128 * block, 129 * block, 16300 * block, 16301 * block, 16384 * block]) {
    const allocation = smallestAvbPartition({ sourceBytes: dataBytes, dataBytes, execute: fakeSizing });
    let brute = dataBytes;
    while (maximum(brute) < dataBytes) brute += block;
    assert.equal(allocation.partitionSizeBytes, brute);
    assert.equal(allocation.avbReserveBytes, brute - dataBytes);
    assert.equal(allocation.actualToolOutputVerified, true);
    assert.equal(allocation.partitionSizeFinalized, true);
    assert.equal(allocation.liblpGeometryValidated, false);
    assert.equal(allocation.precedingAlignedSize.maxImageBytes < dataBytes, true);
  }
  // max(P) drops at a Merkle-tree level threshold; arithmetic rounding or a
  // globally monotone binary search is not a sound minimum proof.
  assert.equal(maximum(129 * block) < maximum(128 * block), true);
  const sourceFloor = 8 * MiB, dataBytes = MiB;
  const withTail = smallestAvbPartition({ sourceBytes: sourceFloor, dataBytes, execute: fakeSizing });
  assert.equal(withTail.partitionSizeBytes, sourceFloor);
  assert.equal(withTail.precedingAlignedSize, null);
  assert.equal(withTail.avbReserveBytes, sourceFloor - dataBytes);
});

test('smallest sizing rejects unaligned, shrinking, fabricated output and group overflow before producing a finalized reserve', () => {
  for (const input of [{ sourceBytes: block, dataBytes: 2 * block }, { sourceBytes: 3, dataBytes: 3 },
    { sourceBytes: MiB, dataBytes: 0 }]) assert.throws(() => smallestAvbPartition({ ...input, execute: fakeSizing }));
  assert.throws(() => smallestAvbPartition({ sourceBytes: MiB, dataBytes: MiB,
    execute: () => ({ status: 0, stdout: '1000000\n', stderr: '' }) }), /semantics/);
  assert.throws(() => smallestAvbPartition({ sourceBytes: ALLOCATION_LAYOUT.proposedGroupLimitBytes,
    dataBytes: ALLOCATION_LAYOUT.proposedGroupLimitBytes, execute: fakeSizing }), /group bound/);
});

function descriptor({ name = 'system', dataBytes = 16384, fec = false, algorithm = 'sha256' } = {}) {
  const digestBytes = algorithm === 'sha1' ? 20 : 32;
  const size = Math.ceil((180 + Buffer.byteLength(name) + digestBytes * 2) / 8) * 8;
  const bytes = Buffer.alloc(size);
  bytes.writeBigUInt64BE(1n, 0); bytes.writeBigUInt64BE(BigInt(size - 16), 8); bytes.writeUInt32BE(1, 16);
  bytes.writeBigUInt64BE(BigInt(dataBytes), 20); bytes.writeBigUInt64BE(BigInt(dataBytes), 28);
  const treeBytes = avbTreeBytes(dataBytes, digestBytes);
  bytes.writeBigUInt64BE(BigInt(treeBytes), 36); bytes.writeUInt32BE(block, 44); bytes.writeUInt32BE(block, 48);
  if (fec) { bytes.writeUInt32BE(2, 52); bytes.writeBigUInt64BE(BigInt(dataBytes + treeBytes), 56); bytes.writeBigUInt64BE(4096n, 64); }
  bytes.write(algorithm, 72); bytes.writeUInt32BE(Buffer.byteLength(name), 104);
  bytes.writeUInt32BE(digestBytes, 108); bytes.writeUInt32BE(digestBytes, 112); bytes.write(name, 180);
  bytes.fill(0xa5, 180 + Buffer.byteLength(name), 180 + Buffer.byteLength(name) + digestBytes * 2);
  return bytes;
}
function vbmeta(desc) {
  const bytes = Buffer.alloc(256 + Math.ceil(desc.length / 64) * 64);
  bytes.write('AVB0'); bytes.writeUInt32BE(1, 4);
  bytes.writeBigUInt64BE(BigInt(bytes.length - 256), 20);
  bytes.writeBigUInt64BE(BigInt(desc.length), 104);
  desc.copy(bytes, 256);
  return bytes;
}
function footer(original, offset, size) {
  const bytes = Buffer.alloc(64); bytes.write('AVBf'); bytes.writeUInt32BE(1, 4);
  bytes.writeBigUInt64BE(BigInt(original), 12); bytes.writeBigUInt64BE(BigInt(offset), 20); bytes.writeBigUInt64BE(BigInt(size), 28);
  return bytes;
}
function ext4Bytes() {
  const bytes = Buffer.alloc(16384); bytes.write('Synthetic geometry only; never mounted');
  bytes.writeUInt32LE(4, 1028); bytes.writeUInt32LE(2, 1048); bytes.writeUInt16LE(0xef53, 1080);
  return bytes;
}
function withTail(fec = false) {
  const payload = ext4Bytes();
  const desc = descriptor({ fec }); const metadata = vbmeta(desc);
  const tree = Buffer.alloc(avbTreeBytes(payload.length), 0x23);
  const fecBytes = fec ? Buffer.alloc(4096, 0x51) : Buffer.alloc(0);
  const metadataOffset = payload.length + tree.length + fecBytes.length + block;
  const imageBytes = metadataOffset + block + block;
  const bytes = Buffer.alloc(imageBytes);
  payload.copy(bytes); tree.copy(bytes, payload.length); fecBytes.copy(bytes, payload.length + tree.length);
  metadata.copy(bytes, metadataOffset); footer(payload.length, metadataOffset, metadata.length).copy(bytes, imageBytes - 64);
  return { bytes, payload, metadata, metadataOffset };
}

test('recognized old AVB tails are bounded by named hashtree/FEC/vbmeta/footer extents without asserting signatures or digest validity', () => {
  for (const fec of [false, true]) {
    const f = withTail(fec);
    const parsed = { ...parseVbmetaBlob(f.metadata), footer: { originalImageBytes: f.payload.length, offset: f.metadataOffset, bytes: f.metadata.length } };
    const recognized = recognizedTailRanges({ parsed, dataBytes: f.payload.length, sourceBytes: f.bytes.length, name: 'system' });
    assert.equal(recognized.ranges.length, fec ? 4 : 3);
    assert.equal(recognized.oldRootDigestVerified, false);
    assert.equal(recognized.sourceSignatureVerified, false);
    assert.equal(recognized.oldFecVerified, false);
    assert.throws(() => recognizedTailRanges({ parsed, dataBytes: f.payload.length, sourceBytes: f.bytes.length, name: 'vendor' }), /metadata/);
  }
  assert.equal(parseTailHashtree(descriptor({ algorithm: 'sha1' }), 'system').hashAlgorithm, 'sha1');
});

test('tail descriptors reject identity drift, truncation, tree-size lies, overlap, unsupported algorithms and missing FEC metadata', () => {
  for (const mutate of [
    b => { b.writeUInt32BE(0, 16); }, b => { b.writeUInt32BE(1024, 44); }, b => { b.writeUInt32BE(2048, 48); },
    b => { b.writeBigUInt64BE(0n, 36); }, b => { b.writeUInt32BE(2, 52); },
    b => { b.writeUInt32BE(1, 52); }, b => { b.writeUInt32BE(2, 116); },
    b => { b[120] = 1; }, b => { b.write('md5\0', 72); },
    b => { b.writeUInt32BE(0xffffffff, 104); }, b => { b.writeUInt32BE(0, 112); },
  ]) { const bytes = descriptor(); mutate(bytes); assert.throws(() => parseTailHashtree(bytes, 'system')); }
  assert.throws(() => parseTailHashtree(descriptor().subarray(0, 179), 'system'));
  const f = withTail();
  const parsed = { ...parseVbmetaBlob(f.metadata), footer: { originalImageBytes: 16384, offset: 16384, bytes: f.metadata.length } };
  assert.throws(() => recognizedTailRanges({ parsed, dataBytes: 16384, sourceBytes: f.bytes.length, name: 'system' }), /Overlapping|overlaps/);
});

test('full-prefix inspection reads ordinary tiny fixtures only and rejects unknown nonzero gaps even with a valid footer', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'logical-tail-fixture-'));
  const filename = path.join(root, 'fixture.img');
  try {
    const prefix = ext4Bytes();
    fs.writeFileSync(filename, Buffer.concat([prefix, Buffer.alloc(block)]));
    const before = fs.readFileSync(filename);
    const bare = await inspectLogicalPayload(filename, 'system');
    assert.equal(bare.dataBytes, prefix.length);
    assert.equal(bare.preservedPrefixSha256, hash(prefix));
    assert.equal(bare.zeroGaps.length, 1);
    assert.deepEqual(fs.readFileSync(filename), before);
    const bad = Buffer.from(before); bad[prefix.length] = 7; fs.writeFileSync(filename, bad);
    await assert.rejects(inspectLogicalPayload(filename, 'system'), /Unknown nonzero/);
    for (const fec of [false, true]) {
      const f = withTail(fec); fs.writeFileSync(filename, f.bytes);
      const result = await inspectLogicalPayload(filename, 'system');
      assert.equal(result.dataBytes, prefix.length); assert.equal(result.ranges.length, fec ? 4 : 3);
      assert.equal(result.staleTailRemoved, false); assert.equal(result.oldRootDigestVerified, false);
      assert.deepEqual(fs.readFileSync(filename), f.bytes);
      for (const index of [prefix.length + block + (fec ? block : 0), f.metadataOffset + f.metadata.length]) {
        const corrupted = Buffer.from(f.bytes); corrupted[index] = 0x66; fs.writeFileSync(filename, corrupted);
        await assert.rejects(inspectLogicalPayload(filename, 'system'), /Unknown nonzero/);
      }
    }
    await assert.rejects(inspectLogicalPayload(filename, 'userdata'), /Known logical/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

function images() {
  return LOGICAL.map(name => {
    const pin = ALLOCATION_PINS.images[name];
    const dataBytes = pin.bytes;
    const sizing = smallestAvbPartition({ sourceBytes: pin.bytes, dataBytes, execute: fakeSizing });
    return { name, bytes: pin.bytes, sha256: pin.sha256, ...sizing, preservedPrefixSha256: 'b'.repeat(64),
      entireSourceImageByteIdentical: true, payloadPrefixByteIdentical: true, avbReady: false };
  });
}

test('five-image producer emits a byte-identical contract accepted unchanged by the existing complete AVB validator', () => {
  const result = assembleAllocationContract({ run: '12345', commit: 'b'.repeat(40), sources: sources(), images: images(),
    sizingEvidence: { filename: 'synthetic-injected-sizing', actualRunnerEvidence: false } });
  const duplicateManifest = Buffer.from(result.bytes);
  assert.equal(result.bytes.equals(duplicateManifest), true);
  assert.equal(hash(result.bytes), result.sha256);
  const validated = validatePartitionInput(result.report, JSON.parse(duplicateManifest), result.sha256, '12345', ALLOCATION_LAYOUT);
  assert.equal(validated.images.length, 5); assert.deepEqual(validated.missing, []);
  assert.equal(result.report.partitionSizeFinalized, true);
  for (const [key, expected] of Object.entries(ALLOCATION_CLOSED_GATES)) assert.equal(result.report[key], expected, key);
  assert.equal(result.report.allocation.liblpControlBuilt, false); assert.equal(result.report.allocation.liblpControlExecuted, false);
  assert.equal(result.report.sourceCachesAndArtifactsUnchanged, true);
  assert.equal(result.report.images.every(item => item.avbReserveBytes === item.partitionSizeBytes - item.dataBytes), true);
  assert.equal(result.report.allocation.logicalPartitionBytes < ALLOCATION_LAYOUT.proposedGroupLimitBytes, true);
});

test('the producer refuses reserve nulls, fabricated verification, capacity overflow or lost prefix proof', () => {
  for (const mutate of [
    a => { a[0].partitionSizeFinalized = false; }, a => { a[0].actualToolOutputVerified = false; },
    a => { a[0].partitionSizeBytes = a[0].bytes - block; }, a => { a[0].avbReserveBytes = null; },
    a => { a[0].avbReserveBytes++; }, a => { a[0].payloadPrefixByteIdentical = false; },
    a => { a[0].entireSourceImageByteIdentical = false; }, a => { a[0].maxImageBytes = a[0].dataBytes - block; },
    a => { a[0].sha256 = 'b'.repeat(64); }, a => { a[0].preservedPrefixSha256 = ''; },
    a => { a[0].partitionSizeBytes = ALLOCATION_LAYOUT.proposedGroupLimitBytes; }, a => { a.pop(); },
  ]) {
    const records = images(); mutate(records);
    assert.throws(() => assembleAllocationContract({ run: '123', commit: 'b'.repeat(40), sources: sources(), images: records }));
  }
});

test('paired contract persistence fsyncs exact bytes and cleans only its created half if the other target fails', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'logical-contract-pair-'));
  const bytes = Buffer.from('{"ordinary":"small paired fixture"}');
  const contract = { bytes, sha256: hash(bytes) };
  const report = path.join(root, 'report.json'), manifest = path.join(root, 'manifest.json');
  try {
    fs.writeFileSync(manifest, 'preexisting fixture, preserve this');
    assert.throws(() => persistAllocationPair(contract, report, manifest), /EEXIST/);
    assert.equal(fs.existsSync(report), false);
    assert.equal(fs.readFileSync(manifest, 'utf8'), 'preexisting fixture, preserve this');
    fs.unlinkSync(manifest);
    persistAllocationPair(contract, report, manifest);
    assert.deepEqual(fs.readFileSync(report), bytes); assert.deepEqual(fs.readFileSync(manifest), bytes);
    assert.equal(hash(fs.readFileSync(manifest)), contract.sha256);
    fs.unlinkSync(report); fs.unlinkSync(manifest);
    assert.throws(() => persistAllocationPair({ ...contract, sha256: 'a'.repeat(64) }, report, manifest), /hash or identity/);
    assert.equal(fs.existsSync(report), false); assert.equal(fs.existsSync(manifest), false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('hosted-only guard rejects phone, self-hosted, alternate repository and local commands before writing or downloading', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_RUN_ID: '123', GITHUB_SHA: 'a'.repeat(40),
    GITHUB_WORKSPACE: fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, ''), RUNNER_TEMP: '/hosted/tmp' };
  requireAllocationRunner(env, 'linux');
  for (const changes of [{ GITHUB_ACTIONS: 'false' }, { RUNNER_ENVIRONMENT: 'self-hosted' }, { GITHUB_REPOSITORY: 'other/repo' },
    { RUNNER_OS: 'Android' }, { GITHUB_WORKSPACE: '/wrong' }, { GITHUB_RUN_ID: '../123' }, { GITHUB_SHA: '1' }]) {
    assert.throws(() => requireAllocationRunner({ ...env, ...changes }, 'linux'));
  }
  assert.throws(() => requireAllocationRunner(env, 'android'));
  const names = ['logical-avb-allocation-input', 'logical-avb-allocation-output', 'logical-avb-allocation-reports', 'logical-avb-allocation-evidence'];
  const before = names.map(name => fs.existsSync(name));
  for (const args of [[], ['download-parent-components']]) {
    const result = spawnSync(process.execPath, ['scripts/logical-avb-allocation.mjs', ...args], { env: { ...process.env, GITHUB_ACTIONS: 'false' }, encoding: 'utf8' });
    assert.equal(result.status, 1); assert.match(result.stderr, /GitHub-hosted Linux/);
  }
  assert.deepEqual(names.map(name => fs.existsSync(name)), before);
});

const toolPath = process.env.LOGICAL_AVB_TOOL_PATH;
test('actual pinned AOSP CLI confirms smallest no-FEC sizing across tree discontinuities and five source-size floors', {
  skip: !toolPath ? 'Hosted allocation workflow requires LOGICAL_AVB_TOOL_PATH for the actual AOSP sizing control' : false,
}, () => {
  requireAllocationRunner();
  assert.equal(hash(fs.readFileSync(toolPath)), AVB_SIGNATURE_TOOL.sha256);
  const execute = args => executePinnedSizing(toolPath, args);
  for (const sourceBytes of [110 * block, 111 * block, 112 * block, 128 * block, 129 * block,
    ...Object.values(ALLOCATION_PINS.images).map(item => item.bytes)]) {
    const result = smallestAvbPartition({ sourceBytes, dataBytes: sourceBytes, execute });
    assert.equal(result.actualToolOutputVerified, true);
    assert.equal(result.maxImageBytes >= sourceBytes, true);
    assert.equal(result.precedingAlignedSize.maxImageBytes < sourceBytes, true);
  }
});

test('required tool integration cannot silently skip its runner control', () => {
  if (process.env.LOGICAL_AVB_REQUIRE_TOOL === 'true') assert.ok(toolPath, 'LOGICAL_AVB_TOOL_PATH required by allocation workflow');
});
