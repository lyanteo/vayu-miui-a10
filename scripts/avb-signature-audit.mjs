import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash } from './cache.mjs';

// Same immutable AOSP source used by boot-path-audit.mjs; that shared file is unchanged.
export const AVB_SIGNATURE_TOOL = Object.freeze({
  repository: 'https://android.googlesource.com/platform/external/avb',
  revision: '386fb90492db3bd6bc484a579bcde5b43a2a0292',
  sha256: '1f1fddd2764eba76dc659415406062251edcf2eb6b4e83b0f01d0224cd631281',
  function: 'verify_vbmeta_signature',
});
const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const MAX_VBMETA = 2 * 1024 * 1024;
const MAGIC = Buffer.from('AVB0');
const FOOTER_MAGIC = Buffer.from('AVBf');
const ALGORITHMS = [
  ['NONE', '', 0, 0], ['SHA256_RSA2048', 'sha256', 32, 2048],
  ['SHA256_RSA4096', 'sha256', 32, 4096], ['SHA256_RSA8192', 'sha256', 32, 8192],
  ['SHA512_RSA2048', 'sha512', 64, 2048], ['SHA512_RSA4096', 'sha512', 64, 4096],
  ['SHA512_RSA8192', 'sha512', 64, 8192],
];
export const AVB_UNVALIDATED_GATES = Object.freeze({
  avbReady: false, readyToPackage: false, readyToFlash: false, safeBootPathValidated: false,
  trustedDeviceKeyKnown: false, trustedDeviceKeyVerified: false, trustedBootChainValidated: false,
  xiaomiOemOriginVerified: false, deviceRollbackStateChecked: false, rollbackCompatible: false,
  deviceBootTested: false, phonePartitionsWritten: false,
});
const selectedMembers = device => ['boot.img', 'firmware-update/dtbo.img', 'firmware-update/vbmeta.img',
  ...(device === 'vayu' ? ['firmware-update/vbmeta_system.img'] : [])];

export function requireHostedAvbRunner(env = process.env, platform = process.platform) {
  if (env.GITHUB_ACTIONS !== 'true' || platform !== 'linux' || env.RUNNER_ENVIRONMENT !== 'github-hosted') {
    throw new Error('Large ROM signature inspection runs only on GitHub-hosted Linux');
  }
}

function u64(bytes, offset, label) {
  const value = bytes.readBigUInt64BE(offset);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`Unsafe AVB integer: ${label}`);
  return Number(value);
}

function range(offset, size, limit, label) {
  if (offset > limit || size > limit - offset) throw new Error(`Out-of-range AVB ${label}`);
}

function disjoint(ranges, label) {
  const active = ranges.filter(([, size]) => size).sort((a, b) => a[0] - b[0]);
  for (let index = 1; index < active.length; index++) {
    if (active[index][0] < active[index - 1][0] + active[index - 1][1]) throw new Error(`Overlapping AVB ${label}`);
  }
}

function validatePublicKey(bytes, expectedBits) {
  if (bytes.length < 8) throw new Error('Truncated AVB public key');
  const bits = bytes.readUInt32BE(0);
  if (![2048, 4096, 8192].includes(bits) || (expectedBits && bits !== expectedBits)
    || bytes.length !== 8 + bits / 4 || !(bytes[8] & 0x80) || !(bytes[8 + bits / 8 - 1] & 1)) {
    throw new Error('Invalid AVB RSA public-key size or modulus');
  }
}

// Parses only bounded metadata. RSA verification is delegated to unmodified AOSP code.
export function parseVbmetaBlob(blob) {
  if (!Buffer.isBuffer(blob) || blob.length < 256 || blob.length > MAX_VBMETA || !blob.subarray(0, 4).equals(MAGIC)) {
    throw new Error('Complete bounded AVB0 header required');
  }
  const major = blob.readUInt32BE(4);
  const minor = blob.readUInt32BE(8);
  if (major !== 1 || minor > 2 || blob[175] !== 0 || blob.subarray(176, 256).some(byte => byte)) {
    throw new Error('Unsupported AVB version or malformed reserved header');
  }
  const authenticationBytes = u64(blob, 12, 'authentication size');
  const auxiliaryBytes = u64(blob, 20, 'auxiliary size');
  if (authenticationBytes % 64 || auxiliaryBytes % 64 || authenticationBytes > MAX_VBMETA
    || auxiliaryBytes > MAX_VBMETA || blob.length !== 256 + authenticationBytes + auxiliaryBytes) {
    throw new Error('Invalid AVB block sizes or truncated vbmeta');
  }
  const algorithmType = blob.readUInt32BE(28);
  const algorithm = ALGORITHMS[algorithmType];
  if (!algorithm) throw new Error('Unsupported AVB signature algorithm');
  const [algorithmName, hashAlgorithm, hashBytes, keyBits] = algorithm;
  const fields = Object.fromEntries(['hash', 'signature', 'publicKey', 'publicKeyMetadata', 'descriptors']
    .map((name, index) => [name, { offset: u64(blob, 32 + 16 * index, `${name} offset`),
      bytes: u64(blob, 40 + 16 * index, `${name} size`) }]));
  for (const name of ['hash', 'signature']) range(fields[name].offset, fields[name].bytes, authenticationBytes, name);
  for (const name of ['publicKey', 'publicKeyMetadata', 'descriptors']) range(fields[name].offset, fields[name].bytes, auxiliaryBytes, name);
  disjoint(['hash', 'signature'].map(name => [fields[name].offset, fields[name].bytes]), 'authentication fields');
  disjoint(['publicKey', 'publicKeyMetadata', 'descriptors'].map(name => [fields[name].offset, fields[name].bytes]), 'auxiliary fields');
  if (fields.hash.bytes !== hashBytes || fields.signature.bytes !== keyBits / 8
    || fields.publicKey.bytes !== (keyBits ? 8 + keyBits / 4 : 0)
    || (!keyBits && (authenticationBytes || fields.publicKeyMetadata.bytes))) {
    throw new Error('AVB algorithm and authentication sizes differ');
  }
  const auxiliaryOffset = 256 + authenticationBytes;
  const publicKey = blob.subarray(auxiliaryOffset + fields.publicKey.offset,
    auxiliaryOffset + fields.publicKey.offset + fields.publicKey.bytes);
  if (keyBits) validatePublicKey(publicKey, keyBits);
  const descriptors = blob.subarray(auxiliaryOffset + fields.descriptors.offset,
    auxiliaryOffset + fields.descriptors.offset + fields.descriptors.bytes);
  if (fields.descriptors.offset % 8 || descriptors.length % 8) throw new Error('Misaligned AVB descriptors');
  const chains = [];
  const descriptorTypes = {};
  for (let offset = 0; offset < descriptors.length;) {
    if (descriptors.length - offset < 16) throw new Error('Truncated AVB descriptor header');
    const tag = u64(descriptors, offset, 'descriptor tag');
    const following = u64(descriptors, offset + 8, 'descriptor length');
    if (following % 8) throw new Error('Misaligned AVB descriptor size');
    range(offset + 16, following, descriptors.length, 'descriptor payload');
    const descriptor = descriptors.subarray(offset, offset + 16 + following);
    descriptorTypes[tag] = (descriptorTypes[tag] ?? 0) + 1;
    if (tag === 4) {
      if (descriptor.length < 92) throw new Error('Truncated AVB chain descriptor');
      const rollbackIndexLocation = descriptor.readUInt32BE(16);
      const nameBytes = descriptor.readUInt32BE(20);
      const keyBytes = descriptor.readUInt32BE(24);
      const size = 92 + nameBytes + keyBytes;
      if (!nameBytes || !keyBytes || !rollbackIndexLocation || Math.ceil(size / 8) * 8 !== descriptor.length
        || descriptor.subarray(28, 92).some(byte => byte) || descriptor.subarray(size).some(byte => byte)) {
        throw new Error('Malformed AVB chain descriptor lengths or reserved fields');
      }
      const name = descriptor.subarray(92, 92 + nameBytes).toString('utf8');
      if (!/^[A-Za-z0-9_]+$/.test(name) || Buffer.byteLength(name) !== nameBytes
        || chains.some(item => item.partition === name || item.rollbackIndexLocation === rollbackIndexLocation)) {
        throw new Error('Invalid or duplicate AVB chain partition');
      }
      const key = descriptor.subarray(92 + nameBytes, size);
      validatePublicKey(key);
      chains.push({ partition: name, rollbackIndexLocation, publicKey: key });
    }
    offset += descriptor.length;
  }
  return { blob, algorithm: algorithmName, algorithmType, hashAlgorithm, keyBits, signed: keyBits !== 0,
    authenticationBytes, auxiliaryBytes, auxiliaryOffset, fields, publicKey, chains, descriptorTypes,
    rollbackIndex: blob.readBigUInt64BE(112).toString(), rollbackIndexLocation: blob.readUInt32BE(124),
    flags: blob.readUInt32BE(120), requiredLibavb: `${major}.${minor}` };
}

export function parseAvbImage(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 256) throw new Error('Truncated AVB image');
  const footerOffset = bytes.length - 64;
  const hasFooter = bytes.subarray(footerOffset, footerOffset + 4).equals(FOOTER_MAGIC);
  let offset = 0;
  let size;
  let footer = null;
  if (hasFooter) {
    if (bytes.subarray(0, 4).equals(MAGIC)) throw new Error('Ambiguous AVB header and footer');
    const data = bytes.subarray(footerOffset);
    if (data.readUInt32BE(4) !== 1 || data.readUInt32BE(8) !== 0 || data.subarray(36).some(byte => byte)) {
      throw new Error('Unsupported or malformed AVB footer');
    }
    const originalImageBytes = u64(data, 12, 'original image size');
    offset = u64(data, 20, 'vbmeta offset');
    size = u64(data, 28, 'vbmeta size');
    range(offset, size, footerOffset, 'footer vbmeta extent');
    if (offset < originalImageBytes || size < 256 || size > MAX_VBMETA) throw new Error('Invalid AVB footer extent');
    footer = { originalImageBytes, vbmetaOffset: offset, vbmetaBytes: size };
  } else {
    if (!bytes.subarray(0, 4).equals(MAGIC)) throw new Error('AVB header or footer required');
    const auth = u64(bytes, 12, 'authentication size');
    const aux = u64(bytes, 20, 'auxiliary size');
    if (auth > MAX_VBMETA || aux > MAX_VBMETA) throw new Error('Oversized AVB metadata');
    size = 256 + auth + aux;
    range(0, size, bytes.length, 'vbmeta extent');
    if (size > MAX_VBMETA || bytes.subarray(size).some(byte => byte)) throw new Error('Unexpected data after standalone vbmeta');
  }
  return { ...parseVbmetaBlob(bytes.subarray(offset, offset + size)), vbmetaOffset: offset, footer };
}

export function signatureNegativeControls(parsed) {
  if (!parsed.signed) return [];
  const changed = (name, edit) => {
    const blob = Buffer.from(parsed.blob);
    edit(blob);
    return { name, blob };
  };
  return [
    changed('corrupted-metadata', blob => { blob[112] ^= 1; }),
    changed('corrupted-stored-digest', blob => { blob[256 + parsed.fields.hash.offset] ^= 1; }),
    changed('corrupted-signature', blob => { blob[256 + parsed.fields.signature.offset + parsed.fields.signature.bytes - 1] ^= 1; }),
    changed('corrupted-key-with-recomputed-digest', blob => {
      // Change the modulus, preserve its bit length/parity, then repair only the unkeyed digest.
      blob[parsed.auxiliaryOffset + parsed.fields.publicKey.offset + 8 + parsed.keyBits / 8 - 1] ^= 2;
      createHash(parsed.hashAlgorithm).update(blob.subarray(0, 256)).update(blob.subarray(parsed.auxiliaryOffset))
        .digest().copy(blob, 256 + parsed.fields.hash.offset);
    }),
    changed('out-of-range-signature-offset', blob => { blob.writeBigUInt64BE(BigInt(parsed.authenticationBytes), 48); }),
  ];
}

export function auditChainBindings(images, verifications) {
  const results = [];
  for (const parent of images) for (const chain of parent.parsed.chains) {
    const child = images.find(item => item.name === chain.partition);
    const parentSignatureVerified = verifications.get(parent.name)?.embeddedKeySignatureVerified === true;
    const childSignatureVerified = child ? verifications.get(child.name)?.embeddedKeySignatureVerified === true : false;
    const keyBytesMatched = Boolean(child && chain.publicKey.equals(child.parsed.publicKey));
    const corrupt = bytes => {
      const changed = Buffer.from(bytes);
      changed[changed.length - 1] ^= 1;
      return changed;
    };
    results.push({ from: parent.name, to: chain.partition, rollbackIndexLocation: chain.rollbackIndexLocation,
      descriptorPublicKeyBytes: chain.publicKey.length, descriptorPublicKeySha256: sha256(chain.publicKey),
      childPublicKeySha256: child?.parsed.publicKey.length ? sha256(child.parsed.publicKey) : null,
      status: !child ? 'child-outside-selected-images' : !keyBytesMatched ? 'key-mismatch'
        : parentSignatureVerified && childSignatureVerified ? 'bytes-bound-by-parent-and-child-signatures' : 'signature-unverified',
      keyBytesMatched, parentSignatureVerified, childSignatureVerified,
      negativeControls: keyBytesMatched ? {
        corruptedDescriptorKeyRejected: !corrupt(chain.publicKey).equals(child.parsed.publicKey),
        corruptedChildKeyRejected: !chain.publicKey.equals(corrupt(child.parsed.publicKey)),
      } : null,
      trustedBootChainValidated: false, deviceRollbackStateChecked: false });
  }
  return results;
}

export function validateLayoutSource(layout, rom, checksum, run) {
  const matches = layout.results?.filter(item => item.source?.role === rom.role);
  if (layout.schema !== 1 || layout.run !== run || !/^\d+$/.test(run ?? '') || matches?.length !== 1) {
    throw new Error('Layout run or source selection differs');
  }
  const source = matches[0];
  if (['role', 'device', 'android', 'version', 'filename', 'md5'].some(name => source.source[name] !== rom[name])
    || checksum.md5 !== rom.md5 || source.checksum?.md5 !== checksum.md5 || source.checksum?.sha256 !== checksum.sha256
    || !/^[a-f0-9]{64}$/.test(checksum.sha256 ?? '') || source.originalCacheUnchanged !== true) {
    throw new Error('ROM identity or ZIP checksum differs from layout source');
  }
  const members = selectedMembers(rom.device);
  if (!['vayu', 'raphael'].includes(rom.device) || !Array.isArray(source.images)
    || JSON.stringify(source.images.map(item => item.member).sort()) !== JSON.stringify(members.sort())
    || source.images.some(item => item.name !== path.basename(item.member, '.img')
      || !Number.isSafeInteger(item.bytes) || item.bytes < 256 || !/^[a-f0-9]{64}$/.test(item.sha256 ?? ''))) {
    throw new Error('Selected image inventory differs from layout source');
  }
  return source;
}

export function verifySignatureBatch(inputs, toolPath, python = 'python3') {
  if (sha256(fs.readFileSync(toolPath)) !== AVB_SIGNATURE_TOOL.sha256) throw new Error('Pinned AOSP avbtool checksum differs');
  if (inputs.length > 64 || new Set(inputs.map(item => item.id)).size !== inputs.length
    || inputs.some(item => !/^[A-Za-z0-9_./-]+$/.test(item.id) || !Buffer.isBuffer(item.blob) || item.blob.length > MAX_VBMETA)) {
    throw new Error('Invalid signature probe input');
  }
  const request = JSON.stringify({ inputs: inputs.map(item => ({ id: item.id, blob: item.blob.toString('base64') })) });
  if (Buffer.byteLength(request) > 16 * 1024 * 1024) throw new Error('Oversized signature probe batch');
  const output = execFileSync(python, ['-B', path.join(project, 'scripts/avb-signature-probe.py'), '--avbtool', toolPath],
    { input: request, encoding: 'utf8', timeout: 120000, maxBuffer: 1024 * 1024,
      env: { ...process.env, AVB_INVOCATION_LOGFILE: '' } });
  const response = JSON.parse(output);
  if (response.schema !== 1 || response.toolSha256 !== AVB_SIGNATURE_TOOL.sha256 || !Array.isArray(response.results)
    || response.results.length !== inputs.length || response.results.some((item, index) => item.id !== inputs[index].id
      || typeof item.signed !== 'boolean' || typeof item.embeddedKeySignatureVerified !== 'boolean'
      || typeof item.referenceVerifierCalled !== 'boolean'
      || (item.embeddedKeySignatureVerified && (!item.signed || item.digestMatches !== true
        || item.referenceVerifierCalled !== true || item.status !== 'embedded-key-signature-valid')))) {
    throw new Error('Malformed AOSP verification response');
  }
  return response.results;
}

async function prepareTool() {
  requireHostedAvbRunner();
  const directory = path.join(project, '.avb-signature-input');
  fs.mkdirSync(directory, { recursive: true });
  const filename = path.join(directory, 'avbtool.py');
  if (!fs.existsSync(filename)) {
    const response = await fetch(`${AVB_SIGNATURE_TOOL.repository}/+/${AVB_SIGNATURE_TOOL.revision}/avbtool.py?format=TEXT`,
      { signal: AbortSignal.timeout(120000) });
    if (!response.ok) throw new Error(`AOSP source HTTP ${response.status}`);
    const raw = await response.text();
    if (raw.length > 2 * MAX_VBMETA) throw new Error('Oversized AOSP source response');
    const tool = Buffer.from(raw, 'base64');
    if (sha256(tool) !== AVB_SIGNATURE_TOOL.sha256) throw new Error('Pinned AOSP avbtool checksum differs');
    fs.writeFileSync(filename, tool, { mode: 0o400 });
  }
  if (sha256(fs.readFileSync(filename)) !== AVB_SIGNATURE_TOOL.sha256) throw new Error('Pinned cached AOSP avbtool checksum differs');
  return filename;
}

function writeReports(report, directory) {
  fs.writeFileSync(path.join(directory, 'avb-signatures.json'), JSON.stringify(report, null, 2));
  const summary = '# Offline selected stock AVB signatures\n\n'
    + `Status: ${report.status}. Layout source run: ${report.layoutRun}.\n\n`
    + report.results.map(result => `- ${result.source.device}: ${result.images.filter(item => item.embeddedKeySignatureVerified).length} embedded-key RSA signatures verified; `
      + `${result.images.filter(item => !item.signed).length} unsigned NONE blobs; ${result.chainKeyBindings.filter(item => item.keyBytesMatched).length} exact child-key bindings; `
      + `${result.chainKeyBindings.filter(item => item.status === 'child-outside-selected-images').length} child branches outside the selected images.`).join('\n')
    + (report.error ? `\n\nAudit error: ${report.error}\n` : '')
    + '\n\nSignature results apply only to these checksum-bound blobs and their embedded keys. No independent device trust anchor or Xiaomi/OEM origin is established. '
    + 'Green verified boot / flash.locked=1 reported previously does not identify or authorize a signing key. '
    + 'Rollback compatibility, complete hashtrees, candidate signatures, packaging and device boot remain unvalidated. '
    + 'No new signing keys, AVB flag edits, hashtrees or phone writes were made. All AVB/package/device/trust gates remain false.\n';
  fs.writeFileSync(path.join(directory, 'summary.md'), summary);
}

async function main() {
  requireHostedAvbRunner();
  const directory = path.join(project, 'avb-signature-reports');
  fs.mkdirSync(directory, { recursive: true });
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, layoutRun: process.env.LAYOUT_RUN_ID,
    status: 'incomplete', tool: AVB_SIGNATURE_TOOL,
    method: 'Unmodified pinned AOSP verify_vbmeta_signature, strict metadata bounds, exact chain key bytes, corruption controls',
    trustScope: 'Mathematical signature verification with the key embedded in each blob; no independent trusted key supplied',
    previousDeviceObservation: { verifiedBootState: 'green', flashLocked: '1', source: 'prior read-only inspection reported by parent session',
      currentDeviceInspected: false, trustedKeyIdentified: false },
    ...AVB_UNVALIDATED_GATES, signingKeyGenerated: false, candidateSigned: false, avbFlagsEdited: false,
    hashtreesRegenerated: false, fullHashtreesVerified: false, results: [] };
  try {
    const toolPath = await prepareTool();
    execFileSync('python3', ['--version'], { stdio: 'pipe' });
    const opensslVersion = execFileSync('openssl', ['version'], { encoding: 'utf8' }).trim();
    report.opensslVersion = opensslVersion;
    const layoutBytes = fs.readFileSync(path.join(project, 'avb-layout-input/boot-path.json'));
    const layout = JSON.parse(layoutBytes);
    report.layoutReportSha256 = sha256(layoutBytes);
    const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
    if (roms.length !== 2 || new Set(roms.map(item => item.role)).size !== 2) throw new Error('Exactly the selected donor/base sources are required');
    for (const rom of roms) {
      if (!/^[a-f0-9]{32}$/.test(rom.md5)) throw new Error('Invalid selected ROM checksum');
      const archive = path.join(project, '.rom-cache/roms', `${rom.md5}.zip`);
      const checksum = await checkChecksum(archive, rom.md5);
      const previous = validateLayoutSource(layout, rom, checksum, report.layoutRun);
      const zipNames = execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8', maxBuffer: 2 * MAX_VBMETA }).trim().split(/\r?\n/);
      const images = [];
      for (const expected of previous.images) {
        if (zipNames.filter(name => name === expected.member).length !== 1) throw new Error(`Missing or duplicate ZIP member: ${expected.member}`);
        const bytes = execFileSync('unzip', ['-p', archive, expected.member], { maxBuffer: 192 * 1024 * 1024, timeout: 120000 });
        if (bytes.length !== expected.bytes || sha256(bytes) !== expected.sha256) throw new Error(`Image differs from layout source: ${expected.member}`);
        images.push({ name: expected.name, member: expected.member, bytes: bytes.length, sha256: expected.sha256, parsed: parseAvbImage(bytes) });
      }
      const inputs = images.flatMap(image => [{ id: image.name, blob: image.parsed.blob },
        ...signatureNegativeControls(image.parsed).map(control => ({ id: `${image.name}/${control.name}`, blob: control.blob }))]);
      const verified = new Map(verifySignatureBatch(inputs, toolPath).map(item => [item.id, item]));
      const checkedImages = images.map(image => {
        const parsed = image.parsed;
        const verification = verified.get(image.name);
        const negativeControls = signatureNegativeControls(parsed).map(control => {
          const item = verified.get(`${image.name}/${control.name}`);
          const expectedStatus = control.name === 'out-of-range-signature-offset' ? 'invalid-metadata'
            : ['corrupted-metadata', 'corrupted-stored-digest'].includes(control.name) ? 'digest-mismatch' : 'signature-mismatch';
          return { name: control.name, rejected: item.embeddedKeySignatureVerified === false && item.status === expectedStatus,
            expectedStatus, observedStatus: item.status, digestMatches: item.digestMatches,
            referenceVerifierCalled: item.referenceVerifierCalled };
        });
        return { name: image.name, member: image.member, bytes: image.bytes, sha256: image.sha256, layoutImageSha256Matched: true,
          vbmeta: { offset: parsed.vbmetaOffset, bytes: parsed.blob.length, sha256: sha256(parsed.blob), footer: parsed.footer,
            algorithm: parsed.algorithm, flags: parsed.flags, rollbackIndex: parsed.rollbackIndex,
            rollbackIndexLocation: parsed.rollbackIndexLocation, requiredLibavb: parsed.requiredLibavb,
            descriptorTypes: parsed.descriptorTypes, publicKeyBytes: parsed.publicKey.length,
            publicKeySha256: parsed.publicKey.length ? sha256(parsed.publicKey) : null },
          ...verification, signatureDeclarationMatchesHeader: verification.signed === parsed.signed,
          negativeControls, trustedDeviceKeyVerified: false, trustedBootChainValidated: false };
      });
      const chainKeyBindings = auditChainBindings(images, verified);
      const originalZipCacheUnchanged = await fileHash(archive) === checksum.sha256;
      const checksPassed = originalZipCacheUnchanged && checkedImages.every(image => image.signatureDeclarationMatchesHeader
        && (image.signed ? image.embeddedKeySignatureVerified && image.digestMatches === true
          && image.referenceVerifierCalled === true && image.negativeControls.every(item => item.rejected)
          : image.status === 'unsigned-NONE' && image.embeddedKeySignatureVerified === false && image.referenceVerifierCalled === false))
        && chainKeyBindings.every(item => item.status === 'child-outside-selected-images'
          || (item.status === 'bytes-bound-by-parent-and-child-signatures'
            && Object.values(item.negativeControls).every(Boolean)));
      report.results.push({ source: rom, checksum, originalZipCacheUnchanged, layoutRun: layout.run,
        images: checkedImages, chainKeyBindings, selectedChecksPassed: checksPassed, ...AVB_UNVALIDATED_GATES });
      if (!checksPassed) throw new Error(`Selected signatures or corruption controls failed: ${rom.device}`);
    }
    report.status = 'selected-embedded-key-signatures-and-controls-verified';
    writeReports(report, directory);
    console.log(fs.readFileSync(path.join(directory, 'summary.md'), 'utf8'));
  } catch (error) {
    report.status = 'audit-failed';
    report.error = error.message;
    writeReports(report, directory);
    throw error;
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  (process.argv[2] === 'prepare-tool' ? prepareTool() : main()).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
