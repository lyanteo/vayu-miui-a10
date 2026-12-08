import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { pipeline } from 'node:stream/promises';
import { Readable, Transform } from 'node:stream';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { fileHash } from './cache.mjs';
import { AVB_SIGNATURE_TOOL } from './avb-signature-audit.mjs';
import { LOGICAL, CANDIDATE_PINS, requireAvbCandidateRunner, confinedAvbInput,
  preservedExtent, readCandidateMetadata, validatePartitionInput, candidateAllocation } from './build-avb-candidate.mjs';
import { PARTITION_INPUTS, validateLogicalFstab } from './assemble-partitions.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MiB = 1024 * 1024;
const block = 4096;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const safeHash = value => /^[a-f0-9]{64}$/.test(value ?? '');
const aligned = value => Number.isSafeInteger(value) && value > 0 && value % block === 0;
const align = value => Math.ceil(value / block) * block;
export const ALLOCATION_LAYOUT = Object.freeze({ dynamic: true, group: 'qti_dynamic_partitions',
  superBytes: 9126805504, metadataReserveBytes: 4194304, proposedGroupLimitBytes: 9122611200,
  bootBytes: 134217728, dtboBytes: 33554432, vbmetaBytes: 131072, vbmetaSystemBytes: 131072 });
export const ALLOCATION_PINS = Object.freeze({
  partition: { run: '48017428758', commit: 'f6d8e6f62c016aa26fd3d35a1f2ec903b3cb386d',
    reportSha256: '45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84',
    integritySha256: 'd93693c129cc2c90e720f188042f41a3ed6b6ee730bdbbe3482d129730ae00e0' },
  relocation: { run: '48037592728', commit: 'c63667a329592b33430b3c6e06a4d178f84534c7',
    reportSha256: 'aa8387f0881237d77eb8802d4a229d7e8f9d262f65cc55986ad6aa6d81be153a',
    integritySha256: '540cc1f32261ac01fed3b537c0cf9a27b844e75c1cb490a06d5862c3ee69f52a',
    publishedBuilderSha256: '49626669096bd7624f7f0c14f13f6ca0db5f85e34794c566bdaae30fb399dd48' },
  originalPartitionSystem: { bytes: 4429185024,
    sha256: '7a0a6e23cdd4d8dab9c09daa4320e8eae71fa824f55f329e4d7fb4865c538377' },
  images: {
    system: { run: '48037592728', directory: 'relocation', bytes: 4429185024,
      sha256: '1cff58fbf6e43b4aab8315baeabd3e8a01ffe1421c6b638d2e9e272f9e86689a' },
    system_ext: { run: '48037592728', directory: 'relocation', bytes: 185597952,
      sha256: '1e01d7c745929ea92f190f80ead9662f20a67bc0d1b03ea675c3147c280dee11' },
    product: { run: '48017428758', directory: 'partitions', bytes: 1215299584,
      sha256: '163c5e8bbe4da92048fa838fc615efefc7e6f14676d623c3dff4981ea123aa9e' },
    vendor: { run: '48017428758', directory: 'partitions', bytes: 1610612736,
      sha256: '848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7' },
    odm: { run: '48017428758', directory: 'partitions', bytes: 1179648,
      sha256: '53ecb435c6d5894312577ff4ebfa073c94ada4230cefe189ed85a999a70a7924' },
  },
});
export const ALLOCATION_CLOSED_GATES = Object.freeze({ optionSelected: false, avbReady: false,
  readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false,
  currentPhoneSelinuxChanged: false, romInitExecuted: false, updaterExecuted: false, installerIncluded: false,
  namespaceValidated: false, linkerExecuted: false, selinuxPolicyAdapted: false, neverallowFailuresResolved: false,
  firstStageMountsValidated: false, vintfValidated: false, binderDriverIpcTested: false,
  completeRomAssembled: false, safeBootPathValidated: false, permissiveBootValidated: false,
  unencryptedDataBootValidated: false, liblpGeometryValidated: false, finalPartitionAllocationValidated: false,
  trustedBootChainValidated: false, deviceRollbackStateChecked: false, candidateSigned: false });
export const ALLOCATION_BLOCKERS = Object.freeze([
  'The private-runtime relocation remains a provisional option; this numeric AVB reserve plan does not select it',
  'No pinned native liblp control was built or executed; sector alignment and a group-capacity sum do not validate super metadata geometry or placement',
  'No signatures or new hashtrees were generated; old AVB metadata can be stale and structurally recognized extents do not prove source authenticity',
  'Stock Q does not load system_ext properties; actual Xiaomi first-stage behavior and DT-versus-ramdisk fstab selection remain unproved',
  'Real linker namespaces, system_ext file contexts/restorecon and SELinux remain unproved; historical 16 neverallow failures across eight allows remain unresolved',
  'AVB device trust, rollback, Binder IPC, VINTF/HAL, plaintext/permissive boot, recovery, device boot and hardware remain closed gates',
]);

export function requireAllocationRunner(env = process.env, platform = process.platform) {
  requireAvbCandidateRunner(env, platform);
  if (env.GITHUB_WORKSPACE !== project || !path.isAbsolute(env.RUNNER_TEMP ?? '')
    || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '')) throw new Error('Exact hosted workspace, commit and RUNNER_TEMP required');
}

export function decodeAllocationReports(bytes) {
  const values = {};
  for (const [name, expected] of Object.entries({ partition: ALLOCATION_PINS.partition.reportSha256,
    partitionIntegrity: ALLOCATION_PINS.partition.integritySha256,
    relocation: ALLOCATION_PINS.relocation.reportSha256, relocationIntegrity: ALLOCATION_PINS.relocation.integritySha256 })) {
    if (!Buffer.isBuffer(bytes[name]) || bytes[name].length > 2 * MiB || digest(bytes[name]) !== expected) throw new Error(`Exact pinned source report differs: ${name}`);
    values[name] = JSON.parse(bytes[name]);
  }
  for (const [name, report] of [['partitionManifest', 'partition'], ['relocationManifest', 'relocation']]) {
    if (!Buffer.isBuffer(bytes[name]) || !bytes[name].equals(bytes[report])) throw new Error(`Byte-identical source manifest required: ${name}`);
  }
  validateAllocationSources(values);
  return values;
}

// The production entry point always authenticates exact report bytes above.
// Keeping semantic validation separate permits useful negative fixture tests.
export function validateAllocationSources({ partition, relocation, partitionIntegrity, relocationIntegrity }) {
  const falseKeys = ['readyToPackage', 'readyToFlash', 'deviceBootTested', 'phonePartitionsWritten', 'romInitExecuted',
    'avbReady', 'firstStageMountsValidated', 'finalPartitionAllocationValidated', 'completeRomAssembled'];
  for (const [name, report] of [['partition', partition], ['relocation', relocation]]) {
    const pin = ALLOCATION_PINS[name];
    if (report?.schema !== 1 || report.run !== pin.run || report.commit !== pin.commit || report.target !== 'vayu' || report.android !== '10'
      || falseKeys.some(key => report[key] !== false)) throw new Error('Pinned source runs, commits, Android Q target and closed gates required');
  }
  if (!same(partition.source?.components, PARTITION_INPUTS) || partition.sourceCachesAndArtifactsUnchanged !== true
    || partition.systemExtImageBuilt !== false || partition.product?.allFourRawTimestampFieldsPreserved !== true
    || partition.product.allXattrsModesOwnersHardlinksPreserved !== true || partition.productServices?.nodes !== 0
    || relocation.status !== 'provisional-runtime-relocation-built-content-verified-compatibility-unproved'
    || relocation.mode !== 'build-offline-candidate' || relocation.optionSelected !== false || relocation.candidateBuilt !== true
    || relocation.outputHashesMeasured !== true || relocation.partitionManifestIdentityChecked !== true
    || relocation.realRuntimeProviders !== 586 || relocation.providersPerAbi?.['ELF32-machine40'] !== 293
    || relocation.providersPerAbi?.['ELF64-machine183'] !== 293 || relocation.mountCleanupPassed !== true
    || relocation.filesystemCheck !== 'passed' || relocation.productVendorOdmModified !== false
    || relocation.copiedRuntimeMetadata?.allInodeTypesSizesModesOwnersXattrsHardlinksRawTimesPreserved !== true
    || relocation.copiedRuntimeMetadata.persistedVerificationBeforeSubtreeRemoval !== true
    || relocation.hostLookup?.checked !== 586 || relocation.hostLookup.mismatchCount !== 0
    || relocation.vendorLinkerModel?.comparisons !== 2344 || relocation.vendorLinkerModel.changedIdentityCount !== 0
    || relocation.vendorLinkerModel.searchPathsCanonicalized !== true || relocation.vendorLinkerModel.permittedPathsCanonicalized !== false
    || relocation.pins?.partitionRun !== ALLOCATION_PINS.partition.run
    || relocation.pins.partitionReportSha256 !== ALLOCATION_PINS.partition.reportSha256
    || relocation.pins.systemRun !== PARTITION_INPUTS.system.run || relocation.pins.systemReportSha256 !== PARTITION_INPUTS.system.reportSha256
    || relocation.pins.runtimeBundleRun !== '47976240956'
    || relocation.pins.runtimeBundleSha256 !== '14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb') {
    throw new Error('Successful exact relocation and parent metadata/runtime provenance required');
  }
  for (const role of ['base', 'donor']) {
    if (['device', 'android', 'version', 'md5'].some(key => partition.source?.[role]?.[key] !== CANDIDATE_PINS[role][key])) throw new Error('Selected Q donor and R hardware source pair differs');
  }
  const checkInventory = (items, names) => {
    if (!Array.isArray(items) || !same(items.map(item => item.name).sort(), [...names].sort())) throw new Error('Exact source image inventory required');
    for (const name of names) {
      const expected = name === 'system' && items === partition.images ? ALLOCATION_PINS.originalPartitionSystem : ALLOCATION_PINS.images[name];
      const item = items.find(value => value.name === name);
      if (item.bytes !== expected.bytes || item.sha256 !== expected.sha256 || item.partitionSizeBytes !== null
        || item.avbReserveBytes !== null || item.partitionSizeFinalized !== false || item.avbReady !== false) throw new Error(`Pinned source image or unresolved source reserve differs: ${name}`);
    }
  };
  checkInventory(partition.images, ['system', 'product', 'vendor', 'odm']);
  checkInventory(relocation.outputImages, ['system', 'system_ext']);
  const expectedIntegrity = [
    ['partitionIntegrity', partitionIntegrity, 7], ['relocationIntegrity', relocationIntegrity, 8],
  ];
  for (const [name, report, count] of expectedIntegrity) {
    if (report?.unchanged !== true || report.checkedAfterFailure !== false || report.files?.length !== count
      || report.files.some(item => !safeHash(item.sha256) || item.sha256 !== item.expectedSha256 || item.unchanged !== true)
      || new Set(report.files.map(item => item.path ?? item.input)).size !== count
      || (name === 'partitionIntegrity' && report.cleanupErrors?.length !== 0)) throw new Error('Exact complete successful source-integrity evidence required');
  }
  const expectedPartitionInputs = [PARTITION_INPUTS.system.reportSha256, PARTITION_INPUTS.system.sha256,
    PARTITION_INPUTS.vendor.reportSha256, PARTITION_INPUTS.vendor.sha256, PARTITION_INPUTS.boot.reportSha256,
    PARTITION_INPUTS.boot.sha256, 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339'].sort();
  if (!same(partitionIntegrity.files.map(item => item.sha256).sort(), expectedPartitionInputs)) throw new Error('The seven parent input hashes differ');
  if (!same(relocation.pins.images.system, ALLOCATION_PINS.originalPartitionSystem)) throw new Error('Original partition system identity differs');
  const expectedRelocationInputs = [ALLOCATION_PINS.partition.reportSha256, PARTITION_INPUTS.system.reportSha256,
    ALLOCATION_PINS.partition.reportSha256, ALLOCATION_PINS.originalPartitionSystem.sha256,
    ALLOCATION_PINS.images.vendor.sha256, ALLOCATION_PINS.images.product.sha256, ALLOCATION_PINS.images.odm.sha256,
    relocation.pins.runtimeBundleSha256].sort();
  if (!same(relocationIntegrity.files.map(item => item.sha256).sort(), expectedRelocationInputs)) throw new Error('The eight relocation input hashes differ');
  const mounts = partition.firstStage?.logical;
  if (!Array.isArray(mounts)) throw new Error('Five logical first-stage mount records required');
  validateLogicalFstab(mounts.map(item => `${item.source} ${item.mountPoint} ${item.fsType} ${item.mountFlags.join(',')} ${item.managerFlags.join(',')}`).join('\n'));
}

export function calcMaximumArguments(partitionSizeBytes) {
  if (!aligned(partitionSizeBytes) || partitionSizeBytes > ALLOCATION_LAYOUT.proposedGroupLimitBytes) throw new Error('Bounded positive 4096-aligned partition size required');
  return ['add_hashtree_footer', '--partition_size', String(partitionSizeBytes), '--hash_algorithm', 'sha256',
    '--block_size', '4096', '--do_not_generate_fec', '--calc_max_image_size'];
}

// Monotone tree overhead from the checksum-pinned calc_hash_level_offsets.
// This proves excluded lower sizes and cross-checks every real tool response;
// acceptance still requires the actual --calc_max_image_size process output.
export function avbTreeBytes(bytes, digestBytes = 32) {
  if (!aligned(bytes) || ![20, 32].includes(digestBytes)) throw new Error('Unsupported tree geometry');
  const paddedDigest = 2 ** Math.ceil(Math.log2(digestBytes));
  let size = bytes, total = 0;
  while (size > block) {
    size = align(Math.ceil(size / block) * paddedDigest);
    total += size;
  }
  return total;
}

export function parseMaximumOutput(result, partitionSizeBytes) {
  const stdout = typeof result?.stdout === 'string' ? result.stdout : '';
  if (result?.status !== 0 || result.error || result.signal || result.stderr !== '' || !/^-?(?:0|[1-9]\d*)\n?$/.test(stdout)) {
    throw new Error('Pinned calc_max_image_size must exit cleanly with one exact integer and no diagnostics');
  }
  const maximum = Number(stdout.trim());
  if (!Number.isSafeInteger(maximum) || maximum !== partitionSizeBytes - avbTreeBytes(partitionSizeBytes) - 65536 - 4096) {
    throw new Error('Actual AOSP sizing output disagrees with the pinned no-FEC SHA256/4096 source semantics');
  }
  return maximum;
}

export function smallestAvbPartition({ sourceBytes, dataBytes, execute }) {
  if (!aligned(sourceBytes) || !aligned(dataBytes) || dataBytes > sourceBytes || typeof execute !== 'function') throw new Error('Aligned actual payload and nonshrinking source size required');
  const steps = [];
  let size = sourceBytes;
  for (let iteration = 0; iteration < 64; iteration++) {
    const maximum = parseMaximumOutput(execute(calcMaximumArguments(size)), size);
    const overhead = size - maximum;
    steps.push({ partitionSizeBytes: size, maxImageBytes: maximum, overheadBytes: overhead });
    if (maximum >= dataBytes) {
      const repeat = parseMaximumOutput(execute(calcMaximumArguments(size)), size);
      if (repeat !== maximum) throw new Error('Final sizing response changed on independent repeat');
      let preceding = null;
      if (size > sourceBytes) {
        const previousSize = size - block;
        const previousMaximum = parseMaximumOutput(execute(calcMaximumArguments(previousSize)), previousSize);
        if (previousMaximum >= dataBytes) throw new Error('The immediately smaller nonshrinking allocation also fits');
        preceding = { partitionSizeBytes: previousSize, maxImageBytes: previousMaximum, fitsPayload: false };
      }
      return { partitionSizeBytes: size, dataBytes, avbReserveBytes: size - dataBytes,
        maxImageBytes: maximum, toolOverheadBytes: overhead, payloadHeadroomBytes: maximum - dataBytes,
        partitionSizeFinalized: true, numericReserveOnly: true, actualToolOutputVerified: true,
        sourceSizeFloorBytes: sourceBytes, shrinkingPermitted: false, alignmentBytes: block,
        minimumProof: 'Each failed size P excludes all lower sizes until align(dataBytes + overhead(P)); pinned tree overhead is monotone. The maximum payload itself need not be monotone.',
        iterations: steps, precedingAlignedSize: preceding, liblpGeometryValidated: false };
    }
    const next = align(dataBytes + overhead);
    if (next <= size || next > ALLOCATION_LAYOUT.proposedGroupLimitBytes) throw new Error('No nonshrinking AVB allocation fits the group bound');
    size = next;
  }
  throw new Error('Pinned AVB sizing failed to converge within the fixed bound');
}

function integer64(bytes, offset) {
  const value = bytes.readBigUInt64BE(offset);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Unsafe AVB descriptor integer');
  return Number(value);
}

export function parseTailHashtree(descriptor, name) {
  if (!Buffer.isBuffer(descriptor) || descriptor.length < 180 || integer64(descriptor, 0) !== 1
    || integer64(descriptor, 8) !== descriptor.length - 16 || descriptor.length % 8) throw new Error('Complete bounded hashtree descriptor required');
  const partitionLength = descriptor.readUInt32BE(104), saltLength = descriptor.readUInt32BE(108), rootLength = descriptor.readUInt32BE(112);
  const end = 180 + partitionLength + saltLength + rootLength;
  const algorithmField = descriptor.subarray(72, 104);
  const algorithm = algorithmField.toString('ascii').replace(/\0+$/, '');
  const digestBytes = algorithm === 'sha256' ? 32 : algorithm === 'sha1' ? 20 : null;
  if (descriptor.readUInt32BE(16) !== 1 || descriptor.subarray(120, 180).some(value => value)
    || !digestBytes || !algorithmField.equals(Buffer.concat([Buffer.from(algorithm), Buffer.alloc(32 - algorithm.length)]))
    || !partitionLength || saltLength > 64 || rootLength !== digestBytes || end > descriptor.length
    || alignDescriptor(end) !== descriptor.length || descriptor.subarray(end).some(value => value)
    || descriptor.subarray(180, 180 + partitionLength).toString() !== name
    || descriptor.readUInt32BE(44) !== block || descriptor.readUInt32BE(48) !== block
    || ![0, 1].includes(descriptor.readUInt32BE(116))) throw new Error('Unsupported or ambiguous source hashtree metadata');
  const result = { imageBytes: integer64(descriptor, 20), treeOffset: integer64(descriptor, 28), treeBytes: integer64(descriptor, 36),
    fecRoots: descriptor.readUInt32BE(52), fecOffset: integer64(descriptor, 56), fecBytes: integer64(descriptor, 64),
    hashAlgorithm: algorithm, dataBlockBytes: block, hashBlockBytes: block, flags: descriptor.readUInt32BE(116) };
  if (!aligned(result.imageBytes) || result.treeBytes !== avbTreeBytes(result.imageBytes, digestBytes)
    || result.treeOffset % block || result.treeOffset < result.imageBytes
    || ![0, 2].includes(result.fecRoots)
    || (result.fecRoots === 0 ? result.fecOffset !== 0 || result.fecBytes !== 0
      : !aligned(result.fecBytes) || result.fecOffset % block || result.fecOffset < result.treeOffset + result.treeBytes)) {
    throw new Error('Source hashtree/FEC extents do not match recognized geometry');
  }
  return result;
}
const alignDescriptor = value => Math.ceil(value / 8) * 8;

export function recognizedTailRanges({ parsed, dataBytes, sourceBytes, name }) {
  const footer = parsed.footer;
  if (!footer || footer.originalImageBytes !== dataBytes || footer.offset % block || parsed.flags > 3) throw new Error('Consistent recognized AVB footer and payload required');
  const descriptors = parsed.blob.subarray(parsed.auxiliaryOffset + parsed.fields.descriptors.offset,
    parsed.auxiliaryOffset + parsed.fields.descriptors.offset + parsed.fields.descriptors.bytes);
  let tree = null;
  for (let offset = 0; offset < descriptors.length;) {
    const tag = integer64(descriptors, offset), length = 16 + integer64(descriptors, offset + 8);
    if (length < 16 || length % 8 || length > descriptors.length - offset || ![0, 1, 3].includes(tag)) throw new Error('Unsupported source AVB tail descriptor');
    if (tag === 1) {
      if (tree) throw new Error('Duplicate source hashtree descriptor');
      tree = parseTailHashtree(descriptors.subarray(offset, offset + length), name);
    }
    offset += length;
  }
  if (!tree || tree.imageBytes !== dataBytes) throw new Error('Exactly one name-bound source hashtree descriptor required');
  const ranges = [
    ...(tree.treeBytes ? [{ kind: 'declared-hashtree', offset: tree.treeOffset, bytes: tree.treeBytes }] : []),
    ...(tree.fecRoots ? [{ kind: 'declared-fec-not-verified', offset: tree.fecOffset, bytes: tree.fecBytes }] : []),
    { kind: 'bounded-vbmeta', offset: footer.offset, bytes: footer.bytes },
    { kind: 'footer', offset: sourceBytes - 64, bytes: 64 },
  ].sort((a, b) => a.offset - b.offset);
  let end = dataBytes;
  for (const item of ranges) {
    if (!Number.isSafeInteger(item.offset + item.bytes) || item.bytes <= 0 || item.offset < end || item.offset + item.bytes > sourceBytes) throw new Error('Overlapping or out-of-bounds recognized AVB tail range');
    end = item.offset + item.bytes;
  }
  if (tree.treeOffset + tree.treeBytes > footer.offset || tree.fecRoots && tree.fecOffset + tree.fecBytes > footer.offset) throw new Error('Tree or FEC overlaps vbmeta');
  return { ranges, descriptor: tree, sourceSignatureVerified: false, oldRootDigestVerified: false, oldFecVerified: false };
}

async function hashExtent(filename, offset, bytes, zerosOnly = false) {
  if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(bytes) || bytes < 0) throw new Error('Bounded extent required');
  const hasher = createHash('sha256');
  let count = 0;
  if (bytes) for await (const chunk of fs.createReadStream(filename, { start: offset, end: offset + bytes - 1, flags: fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW })) {
    if (zerosOnly && chunk.some(value => value)) throw new Error('Unknown nonzero data outside recognized AVB tail ranges');
    count += chunk.length;
    hasher.update(chunk);
  }
  if (count !== bytes) throw new Error('Truncated source extent');
  return hasher.digest('hex');
}

export async function inspectLogicalPayload(filename, name) {
  if (!LOGICAL.includes(name)) throw new Error('Known logical partition required');
  // Shared contract also protects the filesystem prefix and rejects nonzero
  // tails without a footer. Its footer case is tightened by full range checks.
  const extent = await preservedExtent(filename, 'ext4');
  if (!aligned(extent.dataBytes) || !aligned(extent.sourceBytes) || extent.dataBytes < extent.filesystemBytes) throw new Error('Entire aligned filesystem payload must be preserved');
  let recognized = { ranges: [], sourceSignatureVerified: false, oldRootDigestVerified: false, oldFecVerified: false };
  if (extent.oldFooter) recognized = recognizedTailRanges({ parsed: readCandidateMetadata(filename), ...extent, name });
  const gaps = [];
  let offset = extent.dataBytes;
  for (const range of [...recognized.ranges, { offset: extent.sourceBytes, bytes: 0 }]) {
    if (range.offset > offset) gaps.push({ offset, bytes: range.offset - offset,
      sha256: await hashExtent(filename, offset, range.offset - offset, true), allZero: true });
    offset = range.offset + range.bytes;
  }
  const ranges = [];
  for (const range of recognized.ranges) ranges.push({ ...range, sha256: await hashExtent(filename, range.offset, range.bytes) });
  return { ...extent, ...recognized, ranges, zeroGaps: gaps, unknownNonzeroTailAccepted: false,
    wholeSourceTailSha256: await hashExtent(filename, extent.dataBytes, extent.sourceBytes - extent.dataBytes),
    mounted: false, filesystemShrunk: false, staleTailRemoved: false };
}

function directory(filename) {
  const stat = fs.lstatSync(filename);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Real independent directory required');
  return filename;
}
function readSmall(filename) {
  if (fs.statSync(filename).size > 2 * MiB) throw new Error('Small bounded report required');
  return fs.readFileSync(filename);
}
function saveEvidence(root, name, value) {
  const bytes = Buffer.from(JSON.stringify(value));
  fs.writeFileSync(path.join(root, `${name}.json.gz`), gzipSync(bytes), { flag: 'wx' });
  return { filename: `${name}.json.gz`, uncompressedSha256: digest(bytes), uncompressedBytes: bytes.length };
}
function checkFs(image, evidence, name) {
  const result = spawnSync('e2fsck', ['-f', '-n', image], { encoding: 'utf8', timeout: 600000, maxBuffer: 8 * MiB });
  fs.writeFileSync(path.join(evidence, `${name}-e2fsck.txt.gz`), gzipSync(Buffer.from(`${result.stdout ?? ''}${result.stderr ?? ''}`)), { flag: 'wx' });
  if (result.error || result.status !== 0) throw new Error(`Read-only e2fsck failed: ${name}`);
}

async function prepareSizingTool(work) {
  const result = spawnSync('curl', ['--fail', '--silent', '--show-error', '--location', '--retry', '3', '--retry-all-errors', '--max-time', '45',
    `${AVB_SIGNATURE_TOOL.repository}/+/${AVB_SIGNATURE_TOOL.revision}/avbtool.py?format=TEXT`], { encoding: 'utf8', timeout: 210000, maxBuffer: 2 * MiB });
  if (result.error || result.status !== 0) throw new Error('Pinned AOSP sizing source could not be fetched');
  const source = Buffer.from(result.stdout, 'base64');
  if (digest(source) !== AVB_SIGNATURE_TOOL.sha256) throw new Error('Pinned AOSP sizing source checksum differs');
  const filename = path.join(work, 'avbtool.py');
  fs.writeFileSync(filename, source, { mode: 0o400, flag: 'wx' });
  return filename;
}

export function executePinnedSizing(tool, args) {
  if (digest(fs.readFileSync(tool)) !== AVB_SIGNATURE_TOOL.sha256 || !same(args, calcMaximumArguments(Number(args[2])))) throw new Error('Exact pinned sizing implementation and read-only argument set required');
  return spawnSync('python3', ['-I', '-B', tool, ...args], { encoding: 'utf8', timeout: 30000, maxBuffer: 4096,
    env: { ...process.env, AVB_INVOCATION_LOGFILE: '' } });
}

export function assembleAllocationContract({ run, commit, sources, images, sizingEvidence }) {
  if (!/^\d+$/.test(run ?? '') || !/^[a-f0-9]{40}$/.test(commit ?? '')) throw new Error('Actual allocation run and commit required');
  const allocation = candidateAllocation(ALLOCATION_LAYOUT, images);
  if (!allocation.allFiveImagesPresent || images.some(item => item.bytes !== ALLOCATION_PINS.images[item.name]?.bytes
    || item.sha256 !== ALLOCATION_PINS.images[item.name]?.sha256 || !aligned(item.dataBytes) || !safeHash(item.preservedPrefixSha256)
    || item.partitionSizeFinalized !== true
    || item.actualToolOutputVerified !== true || item.avbReserveBytes !== item.partitionSizeBytes - item.dataBytes
    || item.dataBytes > item.maxImageBytes || item.partitionSizeBytes < item.bytes
    || item.entireSourceImageByteIdentical !== true || item.payloadPrefixByteIdentical !== true)) throw new Error('Five actual tool-verified numeric reserves and preserved images required');
  const report = { schema: 1, run, commit, target: 'vayu', android: '10',
    status: 'five-image-diagnostic-assembly-numeric-avb-reserves-verified-geometry-unproved',
    artifact: 'vayu-a10-partition-components-not-flashable', ...ALLOCATION_CLOSED_GATES,
    source: { base: sources.partition.source.base, donor: sources.partition.source.donor,
      components: PARTITION_INPUTS, reportPins: ALLOCATION_PINS, relocationOptionOnly: true },
    firstStage: sources.partition.firstStage,
    sourceCachesAndArtifactsUnchanged: true, sourceCachesUsed: false, sourceCachesModified: false,
    logicalImageAssemblyComplete: true, partitionSizeFinalized: true, numericReserveOnly: true,
    allFiveImagesMeasured: true, images, allocation: { ...allocation,
      remainingBytes: ALLOCATION_LAYOUT.proposedGroupLimitBytes - allocation.logicalPartitionBytes,
      alignmentBytes: block, liblpControlBuilt: false, liblpControlExecuted: false },
    tool: { ...AVB_SIGNATURE_TOOL, function: 'add_hashtree_footer --calc_max_image_size',
      hashAlgorithm: 'sha256', dataBlockBytes: block, hashBlockBytes: block, fecGenerated: false,
      sizingOnly: true, signingPerformed: false, sizingEvidence },
    payloadsTruncated: false, imagesPadded: false, outputImageHashesEqualSource: true,
    blockers: [...ALLOCATION_BLOCKERS, ...(sources.relocation.blockers ?? [])] };
  const bytes = Buffer.from(JSON.stringify(report, null, 2));
  const accepted = validatePartitionInput(report, JSON.parse(bytes), digest(bytes), run, ALLOCATION_LAYOUT);
  if (accepted.missing.length || accepted.images.length !== 5) throw new Error('Existing complete AVB input contract rejected this assembly');
  return { report, bytes, sha256: digest(bytes) };
}

export function persistAllocationPair(contract, reportFile, manifestFile) {
  const created = [];
  try {
    for (const filename of [reportFile, manifestFile]) {
      const descriptor = fs.openSync(filename, 'wx');
      created.push(filename);
      try { fs.writeFileSync(descriptor, contract.bytes); fs.fsyncSync(descriptor); }
      finally { fs.closeSync(descriptor); }
    }
    const report = fs.readFileSync(reportFile), manifest = fs.readFileSync(manifestFile);
    if (!report.equals(manifest) || !report.equals(contract.bytes) || digest(report) !== contract.sha256) throw new Error('Persisted allocation report/manifest hash or identity differs');
  } catch (error) {
    for (const filename of created) fs.unlinkSync(filename);
    throw error;
  }
}

// The old parent artifact also contains an unused 4.4 GB system image. Spool
// its ZIP only on the hosted runner and extract the three selected images plus
// its manifest. No source archive or image is downloaded to the phone.
async function downloadParentComponents() {
  const token = process.env.GH_TOKEN;
  if (!token) throw new Error('Read-only Actions token required for source artifact download');
  const api = 'https://api.github.com/repos/lyanteo/vayu-miui-a10';
  const request = url => fetch(url, { headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28' }, signal: AbortSignal.timeout(120000) });
  const runResponse = await request(`${api}/actions/runs/${ALLOCATION_PINS.partition.run}`);
  if (!runResponse.ok) throw new Error('Cannot read source Actions run');
  const run = await runResponse.json();
  if (run.status !== 'completed' || run.conclusion !== 'success' || run.head_sha !== ALLOCATION_PINS.partition.commit) throw new Error('Successful pinned source Actions run required');
  const response = await request(`${api}/actions/runs/${ALLOCATION_PINS.partition.run}/artifacts?per_page=100`);
  if (!response.ok) throw new Error('Cannot list source Actions artifacts');
  const listing = await response.json();
  const choices = listing.artifacts?.filter(item => item.name === 'vayu-a10-partition-components-not-flashable' && !item.expired);
  if (listing.total_count > 100 || choices?.length !== 1 || !Number.isSafeInteger(choices[0].id)) throw new Error('One unexpired pinned parent component artifact required');
  const root = directory(path.join(project, 'logical-avb-allocation-input/partitions'));
  const work = fs.mkdtempSync(path.join(directory(process.env.RUNNER_TEMP), 'vayu-parent-artifact-'));
  const zip = path.join(work, 'parent-components.zip');
  const created = [];
  try {
    const archive = await request(`${api}/actions/artifacts/${choices[0].id}/zip`);
    if (!archive.ok || !archive.body) throw new Error('Cannot download pinned parent component artifact');
    let count = 0;
    const hasher = createHash('sha256');
    await pipeline(Readable.fromWeb(archive.body), new Transform({ transform(chunk, encoding, done) {
      count += chunk.length;
      if (count > 8 * 1024 ** 3) return done(new Error('Source artifact archive exceeds its bound'));
      hasher.update(chunk); done(null, chunk);
    } }), fs.createWriteStream(zip, { flags: 'wx', mode: 0o600 }));
    if (choices[0].digest && choices[0].digest !== `sha256:${hasher.digest('hex')}`) throw new Error('Actions artifact transport digest differs');
    const names = execFileSync('unzip', ['-Z1', zip], { encoding: 'utf8', maxBuffer: MiB }).trim().split('\n');
    if (!same([...names].sort(), ['system.img', 'vendor.img', 'product.img', 'odm.img', 'partition-manifest.json'].sort())) throw new Error('Parent artifact contains unexpected, duplicate or missing members');
    for (const name of ['vendor.img', 'product.img', 'odm.img', 'partition-manifest.json']) {
      const output = path.join(root, name);
      if (fs.existsSync(output)) throw new Error('Parent artifact extraction target already exists');
      created.push(output);
      const child = spawn('unzip', ['-p', zip, name], { stdio: ['ignore', 'pipe', 'pipe'] });
      const close = new Promise((resolve, reject) => {
        child.on('error', reject);
        child.on('close', code => code === 0 ? resolve() : reject(new Error('Parent artifact member extraction failed')));
      });
      child.stderr.resume();
      let extractedBytes = 0;
      const limit = name === 'partition-manifest.json' ? 2 * MiB : ALLOCATION_PINS.images[path.basename(name, '.img')].bytes;
      const bounded = new Transform({ transform(chunk, encoding, done) {
        extractedBytes += chunk.length;
        if (extractedBytes > limit) { child.kill('SIGKILL'); return done(new Error('Source artifact member exceeds its exact bound')); }
        done(null, chunk);
      } });
      const results = await Promise.allSettled([pipeline(child.stdout, bounded, fs.createWriteStream(output, { flags: 'wx' })), close]);
      for (const result of results) if (result.status === 'rejected') throw result.reason;
      const expected = name === 'partition-manifest.json' ? ALLOCATION_PINS.partition.reportSha256 : ALLOCATION_PINS.images[path.basename(name, '.img')].sha256;
      if (await fileHash(confinedAvbInput(root, name)) !== expected) throw new Error('Extracted pinned parent component hash differs');
    }
  } catch (error) {
    for (const filename of created) if (fs.existsSync(filename)) fs.unlinkSync(filename);
    throw error;
  } finally {
    if (fs.existsSync(zip)) fs.unlinkSync(zip);
    fs.rmdirSync(work);
  }
}

export async function main() {
  requireAllocationRunner(); // Before any report, scratch, image or API operation.
  directory(project); directory(process.env.RUNNER_TEMP);
  if (process.argv[2] === 'download-parent-components') return downloadParentComponents();
  if (process.argv[2]) throw new Error('Unknown allocation command');
  const root = directory(path.join(project, 'logical-avb-allocation-input'));
  const reports = path.join(project, 'logical-avb-allocation-reports');
  const evidence = path.join(project, 'logical-avb-allocation-evidence');
  const output = path.join(project, 'logical-avb-allocation-output');
  fs.mkdirSync(reports); fs.mkdirSync(evidence);
  const originals = new Map(), owned = [];
  let work, tool, contract, failure;
  try {
    const specs = { partition: ['partitions/partition-assembly.json', ALLOCATION_PINS.partition.reportSha256],
      partitionManifest: ['partitions/partition-manifest.json', ALLOCATION_PINS.partition.reportSha256],
      partitionIntegrity: ['partitions/source-integrity.json', ALLOCATION_PINS.partition.integritySha256],
      relocation: ['relocation/system-ext-runtime-relocation.json', ALLOCATION_PINS.relocation.reportSha256],
      relocationManifest: ['relocation/relocation-manifest.json', ALLOCATION_PINS.relocation.reportSha256],
      relocationIntegrity: ['relocation/source-integrity.json', ALLOCATION_PINS.relocation.integritySha256] };
    const reportsBytes = {};
    for (const [name, [member, sha256]] of Object.entries(specs)) {
      const filename = confinedAvbInput(root, member);
      originals.set(filename, sha256);
      reportsBytes[name] = readSmall(filename);
    }
    const sources = decodeAllocationReports(reportsBytes);
    const input = {};
    for (const name of LOGICAL) {
      const pin = ALLOCATION_PINS.images[name];
      const filename = confinedAvbInput(root, `${pin.directory}/${name}.img`);
      originals.set(filename, pin.sha256);
      if (fs.statSync(filename).size !== pin.bytes || await fileHash(filename) !== pin.sha256) throw new Error(`Pinned logical source image differs: ${name}`);
      checkFs(filename, evidence, `source-${name}`);
      input[name] = filename;
    }
    work = fs.mkdtempSync(path.join(directory(process.env.RUNNER_TEMP), 'vayu-logical-avb-sizing-'));
    tool = await prepareSizingTool(work);
    const queries = [], extents = [], images = [];
    for (const name of LOGICAL) {
      const pin = ALLOCATION_PINS.images[name];
      const extent = await inspectLogicalPayload(input[name], name);
      const sizing = smallestAvbPartition({ sourceBytes: pin.bytes, dataBytes: extent.dataBytes,
        execute: args => {
          const result = executePinnedSizing(tool, args);
          queries.push({ name, arguments: args, stdout: result.stdout ?? null, stderr: result.stderr ?? null,
            exit: result.status, signal: result.signal, error: result.error?.code ?? null });
          return result;
        } });
      extents.push({ name, ...extent });
      images.push({ name, bytes: pin.bytes, sha256: pin.sha256, dataBytes: extent.dataBytes,
        filesystemBytes: extent.filesystemBytes, preservedPrefixSha256: extent.preservedPrefixSha256,
        ...sizing, source: { run: pin.run, directory: pin.directory }, avbReady: false,
        entireSourceImageByteIdentical: true, payloadPrefixByteIdentical: true });
    }
    candidateAllocation(ALLOCATION_LAYOUT, images);
    const space = fs.statfsSync(project);
    if (space.bavail * space.bsize < images.reduce((sum, item) => sum + item.bytes, 0) + 128 * MiB) throw new Error('Insufficient hosted disk for independent byte-identical five-image assembly');
    fs.mkdirSync(output);
    for (const item of images) {
      const filename = path.join(output, `${item.name}.img`);
      owned.push(filename);
      fs.copyFileSync(input[item.name], filename, fs.constants.COPYFILE_EXCL);
      const before = fs.statSync(input[item.name]), after = fs.statSync(filename);
      if (before.dev === after.dev && before.ino === after.ino || after.nlink !== 1 || after.size !== item.bytes
        || await fileHash(filename) !== item.sha256 || await hashExtent(filename, 0, item.dataBytes) !== item.preservedPrefixSha256) throw new Error('Independent assembly changed a whole image or payload prefix');
      checkFs(filename, evidence, `assembled-${item.name}`);
    }
    const sizingEvidence = saveEvidence(evidence, 'actual-sizing-invocations', queries);
    saveEvidence(evidence, 'source-payloads-and-recognized-tail-ranges', extents);
    contract = assembleAllocationContract({ run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA, sources, images, sizingEvidence });
  } catch (error) { failure = error; }
  finally {
    const integrity = [];
    for (const [filename, expectedSha256] of originals) {
      let sha256 = null;
      try { sha256 = await fileHash(confinedAvbInput(root, path.relative(root, filename))); } catch {}
      integrity.push({ input: path.relative(project, filename), expectedSha256, sha256, unchanged: sha256 === expectedSha256 });
    }
    if (integrity.length !== 11 || integrity.some(item => !item.unchanged)) failure ??= new Error('Complete source reports/manifests/images did not remain unchanged');
    if (tool) {
      try { if (digest(fs.readFileSync(tool)) !== AVB_SIGNATURE_TOOL.sha256) throw new Error('Sizing tool changed'); }
      catch { failure ??= new Error('Sizing tool integrity failed'); }
    }
    if (work) {
      try { if (tool) fs.unlinkSync(tool); fs.rmdirSync(work); }
      catch { failure ??= new Error('Sizing scratch cleanup failed'); }
    }
    fs.writeFileSync(path.join(reports, 'source-integrity.json'), JSON.stringify({ unchanged: integrity.length === 11 && integrity.every(item => item.unchanged),
      checkedAfterFailure: Boolean(failure), files: integrity, sourceCachesUsed: false, sourceCachesModified: false }, null, 2));
    if (!failure) {
      try {
        persistAllocationPair(contract, path.join(reports, 'partition-assembly.json'), path.join(output, 'partition-manifest.json'));
        fs.writeFileSync(path.join(reports, 'logical-avb-allocation.json'), JSON.stringify({ ...contract.report,
          partitionReportSha256: contract.sha256, partitionManifestSha256: contract.sha256 }, null, 2));
      } catch (error) {
        failure = error;
        // Both paths live in directories created exclusively by this run.
        for (const filename of [path.join(reports, 'partition-assembly.json'), path.join(output, 'partition-manifest.json')]) {
          if (fs.existsSync(filename)) fs.unlinkSync(filename);
        }
      }
    }
    if (failure) {
      for (const filename of owned) try { fs.unlinkSync(filename); } catch {}
      const report = { schema: 1, run: process.env.GITHUB_RUN_ID, target: 'vayu', android: '10',
        status: 'blocked-no-five-image-allocation-artifact', ...ALLOCATION_CLOSED_GATES,
        partitionSizeFinalized: false, images: [], error: failure.message.slice(0, 1600), blockers: [...ALLOCATION_BLOCKERS] };
      fs.writeFileSync(path.join(reports, 'logical-avb-allocation.json'), JSON.stringify(report, null, 2));
    }
    fs.writeFileSync(path.join(reports, 'summary.md'), '# Five-image diagnostic AVB reserve plan — DO NOT FLASH\n\n'
      + (failure ? `Blocked: ${failure.message.slice(0, 1000)}. No component artifact is accepted.\n\n`
        : `Five unchanged source images assembled; exact paired contract SHA-256: ${contract.sha256}. Numeric AVB allocation: ${contract.report.allocation.logicalPartitionBytes} / ${ALLOCATION_LAYOUT.proposedGroupLimitBytes} bytes.\n\n`)
      + ALLOCATION_BLOCKERS.map(item => `- ${item}`).join('\n') + '\n\nNo signing, hashtree generation, filesystem shrinking, init, installer or device operation was performed.\n');
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `allocation_built=${!failure}\n`);
  }
  if (failure) throw failure;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
