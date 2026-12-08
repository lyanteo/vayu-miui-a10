import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash } from './cache.mjs';
import { AVB_SIGNATURE_TOOL, AVB_UNVALIDATED_GATES, parseVbmetaBlob, signatureNegativeControls,
  verifySignatureBatch, auditChainBindings } from './avb-signature-audit.mjs';
import { parseAvbInfo, verifyAvbHash } from './boot-path-audit.mjs';
import { ext4Geometry } from './assemble-vendor.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MiB = 1024 * 1024;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const isHash = value => /^[a-f0-9]{64}$/.test(value ?? '');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
export const LOGICAL = Object.freeze(['system', 'system_ext', 'product', 'vendor', 'odm']);
const childNames = ['system', 'system_ext', 'product'];
const closed = ['avbReady', 'readyToPackage', 'readyToFlash', 'deviceBootTested', 'phonePartitionsWritten'];
export const CANDIDATE_PINS = Object.freeze({
  boot: { run: '48000222985', reportSha256: '4a780168acb42efcbc9cde6c2cddab08ff59a5b67b2a8f1c073d25a5a5410ae9',
    bytes: 134217728, payloadBytes: 44720128, sha256: 'b9d93709445c8b39bb86267973c388e435239f96151952c669484a2dc0776b00' },
  layout: { run: '47996562939', reportSha256: '32dff4e8edda1b21fd3edaa8c78836e152b063b414f9fd58d1560f5f8ac58c91' },
  signatures: { run: '48011532177', reportSha256: '553f3f0d4b915ca91e05beb35c26e89a47ecf1d0570c1611c607de0624414c7c' },
  base: { device: 'vayu', android: '11', version: 'V12.0.6.0.RJUMIXM', md5: 'eccd7da42b35f027c314b508d4675e31',
    zipSha256: 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339' },
  donor: { device: 'raphael', android: '10', version: 'V12.0.6.0.QFKMIXM', md5: '07255317488e52a0962470a8e2622475' },
});

export function requireAvbCandidateRunner(env = process.env, platform = process.platform) {
  if (platform !== 'linux' || env.GITHUB_ACTIONS !== 'true' || env.RUNNER_OS !== 'Linux'
    || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
    || !/^\d+$/.test(env.GITHUB_RUN_ID ?? '')) throw new Error('AVB candidate work requires this repository on GitHub-hosted Linux');
}

export function confinedAvbInput(root, member) {
  if (typeof member !== 'string' || !/^[A-Za-z0-9_./-]+$/.test(member)
    || member.split('/').some(part => !part || part === '.' || part === '..')) throw new Error('Unsafe AVB input path');
  let filename = path.resolve(root);
  const rootStat = fs.lstatSync(filename);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw new Error('Independent AVB input directory required');
  for (const [index, part] of member.split('/').entries()) {
    filename = path.join(filename, part);
    const stat = fs.lstatSync(filename);
    if (stat.isSymbolicLink() || (index < member.split('/').length - 1 ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1)) {
      throw new Error('AVB inputs must be independent regular files without symlink parents');
    }
  }
  return filename;
}

export function validateCandidateSources(plan, roms, reports, checksums) {
  if (plan?.target !== 'vayu' || plan.readyToPackage !== false || plan.deviceBootTested !== false
    || plan.experimentalProfile?.dataEncryption !== 'disabled' || plan.experimentalProfile?.selinux !== 'permissive') {
    throw new Error('Blocked experimental vayu project required');
  }
  for (const role of ['base', 'donor']) {
    const selected = roms.filter(item => item.role === role);
    if (selected.length !== 1 || ['device', 'android', 'version', 'md5'].some(key => selected[0][key] !== CANDIDATE_PINS[role][key])) {
      throw new Error('Fixed ROM selection differs');
    }
  }
  for (const name of ['boot', 'layout', 'signatures']) {
    if (checksums[name] !== CANDIDATE_PINS[name].reportSha256 || reports[name]?.schema !== 1
      || reports[name].run !== CANDIDATE_PINS[name].run) throw new Error(`Pinned report differs: ${name}`);
  }
  const boot = reports.boot;
  if (closed.some(key => boot[key] !== false) || boot.candidateBootImageBuilt !== true
    || boot.independentMkbootimg?.bytesMatched !== true || boot.boot?.sha256 !== CANDIDATE_PINS.boot.sha256
    || boot.boot.bytes !== CANDIDATE_PINS.boot.bytes || boot.boot.payloadBytes !== CANDIDATE_PINS.boot.payloadBytes
    || ['device', 'android', 'version', 'md5'].some(key => boot.source?.[key] !== CANDIDATE_PINS.base[key])) {
    throw new Error('Reviewed diagnostic boot differs');
  }
  const signature = reports.signatures;
  if (signature.status !== 'selected-embedded-key-signatures-and-controls-verified'
    || signature.tool?.sha256 !== AVB_SIGNATURE_TOOL.sha256 || signature.layoutRun !== reports.layout.run
    || Object.keys(AVB_UNVALIDATED_GATES).some(key => signature[key] !== false)) throw new Error('Verified stock signature control required');
  const stock = reports.layout.results?.filter(item => item.source?.role === 'base');
  const signed = signature.results?.filter(item => item.source?.role === 'base');
  if (stock?.length !== 1 || signed?.length !== 1 || stock[0].checksum?.sha256 !== CANDIDATE_PINS.base.zipSha256
    || signed[0].checksum?.sha256 !== CANDIDATE_PINS.base.zipSha256 || signed[0].selectedChecksPassed !== true
    || stock[0].originalCacheUnchanged !== true || signed[0].originalZipCacheUnchanged !== true) throw new Error('Stock ZIP control identity differs');
  return { stock: stock[0], signed: signed[0] };
}

// Sizes are byte extents, never declarations of Android compatibility or liblp validation.
export function candidateAllocation(layout, images) {
  if (layout?.dynamic !== true || layout.group !== 'qti_dynamic_partitions' || layout.superBytes !== 9126805504
    || layout.metadataReserveBytes !== 4 * MiB || layout.proposedGroupLimitBytes !== 9122611200
    || layout.bootBytes !== 134217728 || layout.dtboBytes !== 33554432
    || layout.vbmetaBytes !== 131072 || layout.vbmetaSystemBytes !== 131072) throw new Error('Reviewed partition geometry required');
  const seen = new Set();
  let total = 0;
  for (const item of images) {
    if (!LOGICAL.includes(item.name) || seen.has(item.name) || !Number.isSafeInteger(item.bytes) || item.bytes <= 2048
      || item.bytes % 4096 || !isHash(item.sha256) || !Number.isSafeInteger(item.partitionSizeBytes)
      || item.partitionSizeBytes < item.bytes || item.partitionSizeBytes % 4096) throw new Error('Exact measured images with explicit final partition sizes required');
    seen.add(item.name);
    total += item.partitionSizeBytes;
  }
  const missing = LOGICAL.filter(name => !seen.has(name));
  if (total > layout.proposedGroupLimitBytes) throw new Error('AVB partition sizes exceed the final group budget');
  return { group: layout.group, groupLimitBytes: layout.proposedGroupLimitBytes, logicalPartitionBytes: total,
    metadataReserveBytes: layout.metadataReserveBytes, missing, allFiveImagesPresent: missing.length === 0,
    liblpGeometryValidated: false, finalPartitionAllocationValidated: false };
}

export function validatePartitionInput(report, manifest, pin, run, layout) {
  if (!isHash(pin) || !/^\d+$/.test(run ?? '') || report?.schema !== 1 || report.run !== run || !same(report, manifest)
    || closed.some(key => report[key] !== false) || report.sourceCachesAndArtifactsUnchanged !== true) {
    throw new Error('Pinned independent partition report and matching manifest required');
  }
  for (const role of ['base', 'donor']) {
    if (['device', 'android', 'version', 'md5'].some(key => report.source?.[role]?.[key] !== CANDIDATE_PINS[role][key])) throw new Error('Partition ROM provenance differs');
  }
  if (!Array.isArray(report.images)) throw new Error('Measured partition image inventory required');
  const seen = new Set();
  for (const item of report.images) {
    if (!LOGICAL.includes(item.name) || seen.has(item.name) || !isHash(item.sha256)
      || !Number.isSafeInteger(item.bytes) || item.bytes <= 2048 || item.bytes % 4096
      || item.avbReady !== false) throw new Error('Invalid measured partition inventory');
    seen.add(item.name);
  }
  const missing = LOGICAL.filter(name => !seen.has(name));
  if (missing.length) return { missing, images: [], allocation: null };
  // An AVB allocation is explicitly provided by the producer and pinned report.
  // Existing allocationBytes may be only an alignment bound with no AVB reserve.
  const images = report.images.map(item => ({ ...item, partitionSizeBytes: item.partitionSizeBytes }));
  if (images.some(item => item.partitionSizeFinalized !== true || !Number.isSafeInteger(item.avbReserveBytes)
    || item.avbReserveBytes <= 0 || item.avbReserveBytes >= item.partitionSizeBytes)) {
    throw new Error('Explicit finalized sizes and measured AVB reserves required; alignment bounds are not AVB allocations');
  }
  return { missing, images, allocation: candidateAllocation(layout, images) };
}

function readRange(filename, position, size) {
  if (!Number.isSafeInteger(size) || size < 0 || size > 2 * MiB) throw new Error('Bounded AVB read required');
  const bytes = Buffer.alloc(size);
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    if (fs.readSync(fd, bytes, 0, size, position) !== size) throw new Error('Truncated AVB input');
    return bytes;
  } finally { fs.closeSync(fd); }
}

function number64(bytes, offset) {
  const value = bytes.readBigUInt64BE(offset);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Unsafe AVB extent');
  return Number(value);
}

export function inspectCandidateFooter(footer, imageBytes) {
  if (footer.length !== 64) throw new Error('Complete footer required');
  if (!footer.subarray(0, 4).equals(Buffer.from('AVBf'))) return null;
  const originalImageBytes = number64(footer, 12);
  const offset = number64(footer, 20);
  const bytes = number64(footer, 28);
  if (footer.readUInt32BE(4) !== 1 || footer.readUInt32BE(8) !== 0 || footer.subarray(36).some(byte => byte)
    || !originalImageBytes || originalImageBytes > offset || bytes < 256 || bytes > 2 * MiB
    || offset > imageBytes - 64 || bytes > imageBytes - 64 - offset) throw new Error('Malformed or out-of-range candidate footer');
  return { originalImageBytes, offset, bytes };
}

export function readCandidateMetadata(filename) {
  const imageBytes = fs.statSync(filename).size;
  const footer = inspectCandidateFooter(readRange(filename, imageBytes - 64, 64), imageBytes);
  const offset = footer?.offset ?? 0;
  const header = readRange(filename, offset, 256);
  const size = 256 + number64(header, 12) + number64(header, 20);
  if (size > 2 * MiB || size > imageBytes - offset || (footer && footer.bytes !== size)) throw new Error('Invalid vbmeta size');
  return { ...parseVbmetaBlob(readRange(filename, offset, size)), footer, imageBytes };
}

async function hashRange(filename, bytes, start = 0, zeros = false) {
  if (!Number.isSafeInteger(bytes) || bytes <= 0) throw new Error('Positive bounded hash extent required');
  const hasher = createHash('sha256');
  let count = 0;
  for await (const chunk of fs.createReadStream(filename, { start, end: start + bytes - 1 })) {
    if (zeros && chunk.some(byte => byte)) throw new Error('Unknown nonzero data outside preserved payload');
    count += chunk.length;
    hasher.update(chunk);
  }
  if (count !== bytes) throw new Error('Truncated payload while hashing');
  return hasher.digest('hex');
}

export async function preservedExtent(filename, kind, declaredBytes) {
  const bytes = fs.statSync(filename).size;
  if (bytes < 256 || readRange(filename, 0, 4).equals(Buffer.from('3aff26ed', 'hex'))) throw new Error('Raw non-sparse image required');
  const footer = inspectCandidateFooter(readRange(filename, bytes - 64, 64), bytes);
  let filesystemBytes = null;
  if (kind === 'ext4') {
    const geometry = ext4Geometry(readRange(filename, 1024, 1024), bytes);
    if (geometry.blockBytes !== 4096) throw new Error('4096-byte ext4 blocks required');
    filesystemBytes = geometry.filesystemBytes;
  }
  const dataBytes = declaredBytes ?? footer?.originalImageBytes ?? filesystemBytes;
  if (!Number.isSafeInteger(dataBytes) || dataBytes <= 0 || dataBytes > bytes
    || (filesystemBytes && dataBytes < filesystemBytes) || (footer && footer.originalImageBytes !== dataBytes)) throw new Error('Preserved payload extent differs');
  if (footer) readCandidateMetadata(filename); // Reject malformed offsets before discarding stale AVB.
  else if (dataBytes < bytes) await hashRange(filename, bytes - dataBytes, dataBytes, true);
  return { dataBytes, filesystemBytes, sourceBytes: bytes, oldFooter: footer,
    preservedPrefixSha256: await hashRange(filename, dataBytes) };
}

function toolRun(tool, args, options = {}) {
  try {
    return execFileSync('python3', ['-B', tool, ...args], { encoding: 'utf8', timeout: 900000, maxBuffer: 2 * MiB,
      stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, AVB_INVOCATION_LOGFILE: '' }, ...options });
  } catch { throw new Error(`Pinned avbtool failed at ${args[0]}; private tool output was not published`); }
}

export function footerArguments(name, filename, dataBytes, partitionSizeBytes, key) {
  if (!['boot', 'dtbo', ...LOGICAL].includes(name) || !Number.isSafeInteger(dataBytes) || dataBytes <= 0
    || !Number.isSafeInteger(partitionSizeBytes) || partitionSizeBytes <= dataBytes || partitionSizeBytes % 4096) throw new Error('Invalid AVB footer request');
  const tree = LOGICAL.includes(name);
  return [tree ? 'add_hashtree_footer' : 'add_hash_footer', '--image', filename, '--partition_name', name,
    '--partition_size', String(partitionSizeBytes), '--hash_algorithm', 'sha256',
    ...(tree ? ['--block_size', '4096', '--do_not_generate_fec'] : []),
    '--algorithm', 'SHA256_RSA2048', '--key', key, '--rollback_index', '0', '--flags', '0'];
}

export function validateCandidateDescriptors(parsed, info, name, expected, key) {
  if (!parsed.signed || parsed.algorithm !== 'SHA256_RSA2048' || parsed.flags !== 0 || parsed.rollbackIndex !== '0'
    || parsed.rollbackIndexLocation !== 0 || !parsed.publicKey.equals(key) || Number(info.header.Flags) !== 0) {
    throw new Error('Candidate must have the exact experimental key, signature declaration and zero AVB flags');
  }
  const descriptors = info.descriptors.filter(item => ['Hash', 'Hashtree'].includes(item.type));
  const want = [...expected].sort();
  if (descriptors.length !== want.length || !same(descriptors.map(item => item.fields['Partition Name']).sort(), want)) throw new Error(`Unexpected descriptor set: ${name}`);
  for (const item of descriptors) {
    if (item.type !== (LOGICAL.includes(item.fields['Partition Name']) ? 'Hashtree' : 'Hash')
      || item.fields['Hash Algorithm'] !== 'sha256' || item.fields.Flags !== '0'
      || (item.type === 'Hashtree' && (item.fields['Tree Size'] === '0 bytes' || item.fields['Data Block Size'] !== '4096 bytes'
        || item.fields['Hash Block Size'] !== '4096 bytes' || item.fields['FEC num roots'] !== '0'))) throw new Error('Disabled, incomplete or unexpected candidate descriptor');
  }
}

async function pinnedTool(work) {
  const encoded = await fetch(`${AVB_SIGNATURE_TOOL.repository}/+/${AVB_SIGNATURE_TOOL.revision}/avbtool.py?format=TEXT`,
    { signal: AbortSignal.timeout(120000) });
  if (!encoded.ok) throw new Error(`AOSP source HTTP ${encoded.status}`);
  const source = Buffer.from(await encoded.text(), 'base64');
  if (digest(source) !== AVB_SIGNATURE_TOOL.sha256) throw new Error('Pinned AOSP source checksum differs');
  const filename = path.join(work, 'avbtool.py');
  fs.writeFileSync(filename, source, { mode: 0o400, flag: 'wx' });
  return filename;
}

function privateWorkspace(prefix) {
  const root = process.env.RUNNER_TEMP;
  if (typeof root !== 'string' || !path.isAbsolute(root) || !fs.lstatSync(root).isDirectory()
    || fs.lstatSync(root).isSymbolicLink()) throw new Error('Independent runner temporary directory required for private keys');
  const work = fs.mkdtempSync(path.join(root, prefix));
  fs.chmodSync(work, 0o700);
  return work;
}

function generateKeys(work, tool) {
  const result = {};
  for (const name of ['root', 'child']) {
    const privateKey = path.join(work, `${name}.pem`);
    try { execFileSync('openssl', ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', privateKey], { stdio: 'pipe', timeout: 60000 }); }
    catch { throw new Error('Temporary experimental key generation failed'); }
    fs.chmodSync(privateKey, 0o600);
    const publicKey = path.join(work, `${name}.avbpubkey`);
    toolRun(tool, ['extract_public_key', '--key', privateKey, '--output', publicKey]);
    result[name] = { privateKey, publicKey, bytes: fs.readFileSync(publicKey) };
  }
  if (result.root.bytes.equals(result.child.bytes)) throw new Error('Independent root and child keys required');
  return result;
}

function checkSignatureControls(images, tool) {
  const inputs = images.flatMap(item => [{ id: item.name, blob: item.parsed.blob },
    ...signatureNegativeControls(item.parsed).map(control => ({ id: `${item.name}/${control.name}`, blob: control.blob }))]);
  const results = new Map(verifySignatureBatch(inputs, tool).map(item => [item.id, item]));
  const checks = images.map(image => {
    const controls = signatureNegativeControls(image.parsed).map(control => {
      const verified = results.get(`${image.name}/${control.name}`);
      const status = control.name === 'out-of-range-signature-offset' ? 'invalid-metadata'
        : ['corrupted-metadata', 'corrupted-stored-digest'].includes(control.name) ? 'digest-mismatch' : 'signature-mismatch';
      if (verified.embeddedKeySignatureVerified || verified.status !== status) throw new Error('Signature corruption control did not reject as expected');
      return { name: control.name, rejected: true, status: verified.status, digestMatches: verified.digestMatches };
    });
    if (results.get(image.name)?.embeddedKeySignatureVerified !== true || !image.parsed.signed) throw new Error('Reference embedded-key signature verification failed');
    return { name: image.name, embeddedKeySignatureVerified: true, negativeControls: controls };
  });
  return { checks, results };
}

async function copyIndependent(source, output, sha256) {
  fs.copyFileSync(source, output, fs.constants.COPYFILE_EXCL);
  const a = fs.statSync(source);
  const b = fs.statSync(output);
  if ((a.dev === b.dev && a.ino === b.ino) || await fileHash(output) !== sha256) throw new Error('Independent private image copy differs');
}

function verifyWithExpectedKey(tool, image, key, chain) {
  return toolRun(tool, ['verify_image', '--image', image, '--key', key,
    ...(chain ? ['--expected_chain_partition', `vbmeta_system:2:${chain}`] : [])]);
}

function corruptionRejected(tool, image, position, key, chain) {
  const fd = fs.openSync(image, 'r+');
  const old = Buffer.alloc(1);
  try {
    if (fs.readSync(fd, old, 0, 1, position) !== 1) throw new Error('Invalid payload corruption position');
    fs.writeSync(fd, Buffer.from([old[0] ^ 1]), 0, 1, position);
    const result = spawnSync('python3', ['-B', tool, 'verify_image', '--image', image, '--key', key,
      ...(chain ? ['--expected_chain_partition', `vbmeta_system:2:${chain}`] : [])], { encoding: 'utf8', timeout: 900000,
      maxBuffer: 2 * MiB, env: { ...process.env, AVB_INVOCATION_LOGFILE: '' } });
    if (result.error || result.signal || result.status === 0
      || !/does not match descriptor|contains invalid data|Signature check failed|Signature not correct|Error verifying data/.test(`${result.stdout}\n${result.stderr}`)) {
      throw new Error('Corruption control did not produce an integrity rejection');
    }
  } finally {
    fs.writeSync(fd, old, 0, 1, position);
    fs.closeSync(fd);
  }
}

async function buildIntegritySet({ mode, entries, output, work, tool, layout }) {
  const keys = generateKeys(work, tool);
  const images = [];
  const preserved = [];
  for (const item of entries) {
    const filename = path.join(output, `${item.name}.img`);
    await copyIndependent(item.filename, filename, item.sha256);
    const extent = await preservedExtent(filename, LOGICAL.includes(item.name) ? 'ext4' : 'payload', item.dataBytes);
    if (LOGICAL.includes(item.name) && item.avbReserveBytes !== item.partitionSizeBytes - extent.dataBytes) {
      throw new Error(`Measured AVB reserve differs from finalized allocation: ${item.name}`);
    }
    const family = childNames.includes(item.name) ? 'child' : 'root';
    const args = footerArguments(item.name, filename, extent.dataBytes, item.partitionSizeBytes, keys[family].privateKey);
    const maximum = Number(toolRun(tool, [args[0], '--partition_size', String(item.partitionSizeBytes),
      ...(LOGICAL.includes(item.name) ? ['--hash_algorithm', 'sha256', '--block_size', '4096', '--do_not_generate_fec'] : []), '--calc_max_image_size']).trim());
    if (!Number.isSafeInteger(maximum) || extent.dataBytes > maximum) throw new Error(`AVB reserve insufficient for ${item.name}; filesystem shrinking is not permitted`);
    fs.truncateSync(filename, extent.dataBytes);
    toolRun(tool, args);
    if (fs.statSync(filename).size !== item.partitionSizeBytes || await hashRange(filename, extent.dataBytes) !== extent.preservedPrefixSha256) {
      throw new Error('AVB generation changed preserved payload or exceeded partition size');
    }
    if (LOGICAL.includes(item.name)) {
      const check = spawnSync('e2fsck', ['-f', '-n', filename], { stdio: 'pipe', timeout: 300000 });
      if (check.error || check.status !== 0) throw new Error(`Read-only ext4 check failed: ${item.name}`);
    }
    const parsed = readCandidateMetadata(filename);
    const info = parseAvbInfo(toolRun(tool, ['info_image', '--image', filename]));
    validateCandidateDescriptors(parsed, info, item.name, [item.name], keys[family].bytes);
    const fields = info.descriptors.find(desc => ['Hash', 'Hashtree'].includes(desc.type)).fields;
    if (Number(fields['Image Size'].replace(/ bytes$/, '')) !== extent.dataBytes) throw new Error('Descriptor payload extent differs');
    images.push({ name: item.name, filename, parsed, info, family });
    preserved.push({ name: item.name, bytes: extent.dataBytes, sha256: extent.preservedPrefixSha256,
      filesystemBytes: extent.filesystemBytes, entireFilesystemBytesPreserved: LOGICAL.includes(item.name),
      payloadPrefixByteIdentical: true, filesystemMounted: false, oldAvbTailReplaced: Boolean(extent.oldFooter), fecGenerated: false });
  }
  const make = (name, family, selected, chain) => {
    const filename = path.join(output, `${name}.img`);
    toolRun(tool, ['make_vbmeta_image', '--output', filename, '--algorithm', 'SHA256_RSA2048', '--key', keys[family].privateKey,
      '--rollback_index', '0', '--flags', '0', '--padding_size', String(name === 'vbmeta' ? layout.vbmetaBytes : layout.vbmetaSystemBytes),
      ...selected.flatMap(item => ['--include_descriptors_from_image', item.filename]),
      ...(chain ? ['--chain_partition', `vbmeta_system:2:${keys.child.publicKey}`] : [])]);
    const parsed = readCandidateMetadata(filename);
    const info = parseAvbInfo(toolRun(tool, ['info_image', '--image', filename]));
    validateCandidateDescriptors(parsed, info, name, selected.map(item => item.name), keys[family].bytes);
    if (parsed.imageBytes !== (name === 'vbmeta' ? layout.vbmetaBytes : layout.vbmetaSystemBytes)) throw new Error('VBMeta partition size differs');
    const image = { name, filename, parsed, info, family };
    images.push(image);
    return image;
  };
  if (mode === 'complete') make('vbmeta_system', 'child', images.filter(item => childNames.includes(item.name)), false);
  make('vbmeta', 'root', images.filter(item => ['boot', 'dtbo', 'vendor', 'odm'].includes(item.name)), mode === 'complete');
  const signatures = checkSignatureControls(images, tool);
  const chains = auditChainBindings(images, signatures.results);
  if (mode === 'complete' && (chains.length !== 1 || chains[0].status !== 'bytes-bound-by-parent-and-child-signatures'
    || chains[0].rollbackIndexLocation !== 2 || !Object.values(chains[0].negativeControls).every(Boolean))) throw new Error('Exact signed root/child chain binding failed');
  if (mode !== 'complete' && chains.length) throw new Error('Boot-only scope must not claim a child chain');
  const payloadControls = [];
  for (const image of images) {
    const key = keys[image.family].privateKey;
    const chain = image.name === 'vbmeta' && mode === 'complete' ? keys.child.publicKey : null;
    verifyWithExpectedKey(tool, image.filename, key, chain);
    if (!['vbmeta', 'vbmeta_system'].includes(image.name)) {
      corruptionRejected(tool, image.filename, 0, key, chain);
      if (LOGICAL.includes(image.name)) {
        const descriptor = image.info.descriptors.find(item => item.type === 'Hashtree');
        corruptionRejected(tool, image.filename, Number(descriptor.fields['Tree Offset']), key, chain);
      }
      verifyWithExpectedKey(tool, image.filename, key, chain);
      payloadControls.push({ name: image.name, payloadCorruptionRejected: true,
        hashtreeCorruptionRejected: LOGICAL.includes(image.name) ? true : null, restoredAndReverified: true });
    }
  }
  const root = images.find(item => item.name === 'vbmeta');
  const wrongKey = spawnSync('python3', ['-B', tool, 'verify_image', '--image', root.filename, '--key', keys.child.privateKey],
    { encoding: 'utf8', timeout: 120000, maxBuffer: 2 * MiB });
  if (wrongKey.error || wrongKey.status === 0 || !/Embedded public key does not match/.test(wrongKey.stderr)) throw new Error('Independent wrong-root-key control failed');
  const result = [];
  for (const image of images) result.push({ name: image.name, bytes: fs.statSync(image.filename).size,
    sha256: await fileHash(image.filename), vbmetaSha256: digest(image.parsed.blob), flags: image.parsed.flags,
    signingKey: image.family, publicKeySha256: digest(image.parsed.publicKey), aospPayloadOrHashtreeVerified: true });
  for (const item of preserved) {
    if (await hashRange(path.join(output, `${item.name}.img`), item.bytes) !== item.sha256) throw new Error('Payload did not survive corruption-control restoration');
  }
  return { images: result, signatures: signatures.checks, chainKeyBindings: chains, preservedPayloads: preserved,
    payloadControls, wrongExpectedRootKeyRejected: true, experimentalKeyFingerprints: {
      root: digest(keys.root.bytes), child: digest(keys.child.bytes) }, temporaryPrivateKeysPublished: false };
}

function readPinnedJson(root, member, expected) {
  const filename = confinedAvbInput(root, member);
  if (fs.statSync(filename).size > 2 * MiB) throw new Error('Small bounded report required');
  const bytes = fs.readFileSync(filename);
  if (digest(bytes) !== expected) throw new Error(`Report checksum differs: ${member}`);
  return { filename, bytes, json: JSON.parse(bytes), sha256: expected };
}

async function stockControl({ reports, selected, work, tool, originals }) {
  const archive = confinedAvbInput(path.join(project, '.rom-cache/roms'), `${CANDIDATE_PINS.base.md5}.zip`);
  const checksum = await checkChecksum(archive, CANDIDATE_PINS.base.md5);
  if (checksum.sha256 !== CANDIDATE_PINS.base.zipSha256) throw new Error('Stock ZIP differs from independently reviewed source');
  originals.set(archive, checksum.sha256);
  const images = [];
  const payloads = new Map();
  const zipNames = toolZipNames(archive);
  for (const expected of selected.stock.images) {
    if (zipNames.filter(name => name === expected.member).length !== 1) throw new Error('Missing or duplicate stock image member');
    const bytes = execFileSync('unzip', ['-p', archive, expected.member], { maxBuffer: 192 * MiB, timeout: 120000 });
    const previous = selected.signed.images.find(item => item.name === expected.name);
    if (bytes.length !== expected.bytes || digest(bytes) !== expected.sha256 || previous?.sha256 !== expected.sha256) throw new Error('Stock image identity differs');
    const filename = path.join(work, `stock-${expected.name}.img`);
    fs.writeFileSync(filename, bytes, { flag: 'wx' });
    images.push({ name: expected.name, parsed: readCandidateMetadata(filename) });
    if (['boot', 'dtbo'].includes(expected.name)) payloads.set(expected.name, bytes);
  }
  const signed = images.filter(item => item.parsed.signed);
  if (signed.length !== 2) throw new Error('Both selected signed vayu controls required');
  const signatures = checkSignatureControls(signed, tool);
  const chain = auditChainBindings(images, signatures.results);
  if (chain.length !== 1 || chain[0].status !== 'bytes-bound-by-parent-and-child-signatures') throw new Error('Stock exact child key control failed');
  const payloadChecks = [];
  for (const descriptor of selected.stock.images.find(item => item.name === 'vbmeta').avb.descriptors) {
    const name = descriptor.fields['Partition Name'];
    if (descriptor.type !== 'Hash' || !payloads.has(name)) continue;
    const bytes = payloads.get(name);
    verifyAvbHash(descriptor, bytes);
    bytes[0] ^= 1;
    let rejected = false;
    try { verifyAvbHash(descriptor, bytes); } catch (error) { rejected = /Stock AVB hash mismatch/.test(error.message); }
    finally { bytes[0] ^= 1; }
    if (!rejected) throw new Error('Stock payload negative control failed');
    payloadChecks.push({ name, stockPayloadDigestMatched: true, corruptedPayloadRejected: true });
  }
  if (payloadChecks.length !== 2) throw new Error('Both stock boot/DTBO descriptors required');
  const dtboImage = selected.stock.images.find(item => item.name === 'dtbo');
  const filename = path.join(work, 'stock-dtbo.img');
  return { archive, checksum, entry: { name: 'dtbo', filename, sha256: dtboImage.sha256, partitionSizeBytes: 33554432 },
    report: { run: reports.signatures.run, signatures: signatures.checks, chain, payloadChecks,
      trustedDeviceKeyVerified: false, fullStockHashtreesVerified: false } };
}

function toolZipNames(archive) {
  return execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8', maxBuffer: 2 * MiB, timeout: 60000 }).trim().split(/\r?\n/);
}

function reportFiles(report, directory) {
  fs.writeFileSync(path.join(directory, 'avb-candidate.json'), JSON.stringify(report, null, 2));
  fs.writeFileSync(path.join(directory, 'summary.md'), '# Offline experimental AVB candidate — DO NOT FLASH\n\n'
    + `Status: ${report.status}. Mode: ${report.mode}. Missing logical inputs: ${(report.missingLogicalImages ?? []).join(', ') || 'none listed'}.\n\n`
    + (report.error ? `${report.error}\n\n` : '')
    + 'Custom temporary keys establish offline integrity only. The locked device has no established trust in these keys. '
    + 'All trusted-device, AVB-ready, rollback, package, flash and device-boot gates remain false. '
    + 'No init, updater, ROM code or phone partition operation was executed. Private keys are excluded from reports and artifacts.\n');
}

async function main() {
  requireAvbCandidateRunner();
  process.umask(0o077);
  const input = path.join(project, 'avb-candidate-input');
  const output = path.join(project, 'avb-candidate-output');
  const directory = path.join(project, 'avb-candidate-reports');
  const mode = process.env.AVB_CANDIDATE_MODE ?? 'complete';
  if (!['complete', 'boot-only'].includes(mode)) throw new Error('Explicit complete or boot-only AVB mode required');
  fs.mkdirSync(directory, { recursive: true });
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, mode, status: 'input-validation',
    tool: AVB_SIGNATURE_TOOL, sourceReportPins: CANDIDATE_PINS,
    ...AVB_UNVALIDATED_GATES, completeRomAssembled: false, installerIncluded: false,
    romInitExecuted: false, updaterExecuted: false, currentPhoneSelinuxChanged: false,
    customSigningScope: 'offline-integrity-only-no-device-trust', rollbackIndexChoice: 'diagnostic-zero-not-device-approved',
    avbDisableFlagsUsed: false, fecGenerated: false, missingLogicalImages: [...LOGICAL] };
  let work;
  let outputCreated = false;
  let complete = false;
  const originals = new Map();
  try {
    const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
    const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
    candidateAllocation(plan.partitionLayout, []); // Enforce hardware geometry in boot-only mode too.
    const inputs = Object.fromEntries(['boot', 'layout', 'signatures'].map(name => [name,
      readPinnedJson(input, `${name}/${name === 'boot' ? 'boot-candidate.json' : name === 'layout' ? 'boot-path.json' : 'avb-signatures.json'}`, CANDIDATE_PINS[name].reportSha256)]));
    const reports = Object.fromEntries(Object.entries(inputs).map(([name, value]) => [name, value.json]));
    const selected = validateCandidateSources(plan, roms, reports, Object.fromEntries(Object.entries(inputs).map(([name, value]) => [name, value.sha256])));
    for (const item of Object.values(inputs)) originals.set(item.filename, item.sha256);
    let logical = [];
    if (mode === 'complete') {
      const pin = process.env.PARTITION_REPORT_SHA256;
      if (!isHash(pin) || !/^\d+$/.test(process.env.PARTITION_RUN_ID ?? '')) throw new Error('Complete AVB requires a reviewed partition run and exact partition-report SHA-256; no logical image is substituted');
      const partition = readPinnedJson(input, 'partitions/partition-assembly.json', pin);
      const manifest = readPinnedJson(input, 'partitions/partition-manifest.json', pin);
      originals.set(partition.filename, pin);
      originals.set(manifest.filename, pin);
      const validated = validatePartitionInput(partition.json, manifest.json, pin, process.env.PARTITION_RUN_ID, plan.partitionLayout);
      report.missingLogicalImages = validated.missing;
      report.partitionRun = partition.json.run;
      report.partitionReportSha256 = pin;
      if (validated.missing.length) throw new Error(`Complete AVB blocked: missing exact logical images ${validated.missing.join(', ')}`);
      report.allocation = validated.allocation;
      logical = validated.images;
    }
    report.completeChainScope = mode === 'complete';
    const bootFile = confinedAvbInput(input, 'boot/boot.img');
    if (fs.statSync(bootFile).size !== CANDIDATE_PINS.boot.bytes || await fileHash(bootFile) !== CANDIDATE_PINS.boot.sha256) throw new Error('Candidate boot input differs');
    originals.set(bootFile, CANDIDATE_PINS.boot.sha256);
    const entries = [{ name: 'boot', filename: bootFile, sha256: CANDIDATE_PINS.boot.sha256,
      dataBytes: CANDIDATE_PINS.boot.payloadBytes, partitionSizeBytes: plan.partitionLayout.bootBytes }];
    for (const item of logical) {
      const filename = confinedAvbInput(input, `partitions/${item.name}.img`);
      if (fs.statSync(filename).size !== item.bytes || await fileHash(filename) !== item.sha256) throw new Error(`Logical image differs: ${item.name}`);
      originals.set(filename, item.sha256);
      entries.push({ ...item, filename });
    }
    fs.mkdirSync(output);
    outputCreated = true;
    work = privateWorkspace('vayu-avb-candidate-private-');
    const tool = await pinnedTool(work);
    const stock = await stockControl({ reports, selected, work, tool, originals });
    report.stockControl = stock.report;
    entries.push(stock.entry);
    const space = fs.statfsSync(output);
    if (space.bavail * space.bsize < entries.reduce((sum, item) => sum + item.partitionSizeBytes, 0) + 512 * MiB) throw new Error('Insufficient space for independent AVB output');
    Object.assign(report, await buildIntegritySet({ mode, entries, output, work, tool, layout: plan.partitionLayout }));
    report.status = mode === 'complete' ? 'complete-selected-candidate-integrity-chain-verified-offline' : 'boot-only-integrity-subset-verified-no-logical-chain';
    report.logicalHashtreesVerified = mode === 'complete';
    report.missingLogicalImages = mode === 'complete' ? [] : [...LOGICAL];
    complete = true;
  } catch (error) {
    report.status = 'blocked-or-failed';
    report.error = error.message;
  } finally {
    report.sourceIntegrity = [];
    for (const [filename, sha256] of originals) {
      let actual = null;
      try { actual = await fileHash(filename); } catch {}
      report.sourceIntegrity.push({ input: path.relative(project, filename), sha256: actual, unchanged: actual === sha256 });
    }
    report.sourceFilesUnchanged = report.sourceIntegrity.every(item => item.unchanged);
    if (!report.sourceFilesUnchanged) { complete = false; report.status = 'source-integrity-failed'; }
    report.temporaryPrivateKeysRemoved = false;
    if (work) {
      try {
        fs.rmSync(work, { recursive: true, force: true });
        report.temporaryPrivateKeysRemoved = true;
      } catch {
        complete = false;
        report.status = 'private-work-cleanup-failed';
        report.error = 'Private work cleanup failed; output artifacts must not be published';
      }
    }
    if (!complete && outputCreated) {
      for (const name of ['boot', 'dtbo', ...LOGICAL, 'vbmeta', 'vbmeta_system']) fs.rmSync(path.join(output, `${name}.img`), { force: true });
    }
    if (complete) fs.writeFileSync(path.join(output, 'avb-candidate-manifest.json'), JSON.stringify(report, null, 2));
    reportFiles(report, directory);
  }
  if (!complete) throw new Error(report.error ?? 'Candidate integrity build failed');
}

// This creates only tiny synthetic fixtures on hosted Linux, never replacement
// images for missing ROM inputs. The entire synthetic directory is discarded.
async function selfTest() {
  requireAvbCandidateRunner();
  process.umask(0o077);
  const work = privateWorkspace('vayu-avb-candidate-selftest-');
  const source = path.join(work, 'source');
  const output = path.join(work, 'output');
  const privateWork = path.join(work, 'private');
  const directory = path.join(project, 'avb-candidate-reports');
  fs.mkdirSync(directory, { recursive: true });
  let result;
  try {
    for (const item of [source, output, privateWork]) fs.mkdirSync(item);
    const tool = await pinnedTool(privateWork);
    const entries = [];
    for (const name of ['boot', 'dtbo', ...LOGICAL]) {
      const filename = path.join(source, `${name}.img`);
      const dataBytes = LOGICAL.includes(name) ? 8 * MiB : 8192;
      const bytes = Buffer.alloc(dataBytes);
      bytes.write('synthetic AVB integrity self-test');
      fs.writeFileSync(filename, bytes, { flag: 'wx' });
      if (LOGICAL.includes(name)) {
        try { execFileSync('mke2fs', ['-q', '-t', 'ext4', '-F', '-b', '4096', '-O', '^has_journal', filename], { stdio: 'pipe', timeout: 30000 }); }
        catch { throw new Error('Synthetic ext4 creation failed'); }
      }
      entries.push({ name, filename, sha256: await fileHash(filename), dataBytes,
        partitionSizeBytes: dataBytes + 4 * MiB, ...(LOGICAL.includes(name) ? { avbReserveBytes: 4 * MiB } : {}) });
    }
    result = await buildIntegritySet({ mode: 'complete', entries, output, work: privateWork, tool,
      layout: { vbmetaBytes: 131072, vbmetaSystemBytes: 131072 } });
    for (const item of entries) if (await fileHash(item.filename) !== item.sha256) throw new Error('Synthetic source changed');
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
  fs.writeFileSync(path.join(directory, 'synthetic-selftest.json'), JSON.stringify({ schema: 1,
    run: process.env.GITHUB_RUN_ID, kind: 'synthetic-fixtures-only', passed: true,
    signedMetadataBlobs: result.signatures.length,
    signatureControlsRejected: result.signatures.reduce((sum, item) => sum + item.negativeControls.length, 0),
    payloadControls: result.payloadControls, chainKeyBindings: result.chainKeyBindings,
    wrongExpectedRootKeyRejected: result.wrongExpectedRootKeyRejected, allSyntheticFilesAndKeysRemoved: true,
    selectedRomInputsTested: false, ...AVB_UNVALIDATED_GATES }, null, 2));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  (process.argv[2] === 'self-test' ? selfTest() : main()).catch(error => { console.error(error.message); process.exitCode = 1; });
}
