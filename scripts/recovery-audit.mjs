import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import { bootHeader, cpioEntries } from './layout-audit.mjs';
import { parseDynamicPartitions, validateDynamicPartitions } from './boot-path-audit.mjs';
import { checkChecksum, fileHash } from './cache.mjs';
import { parseReadelf } from './native-audit.mjs';
import { providesSymbol } from './compatibility-review.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const LOGICAL = ['system', 'vendor', 'product', 'odm', 'system_ext'];
const REQUIRED_FUNCTIONS = ['assert', 'abort', 'getprop', 'ui_print', 'package_extract_file',
  'update_dynamic_partitions', 'map_partition', 'block_image_update'];

// This is an alternative candidate, not an identification of the installed recovery.
export const RECOVERY_CANDIDATE = Object.freeze({
  buildId: 'twrp-3.6.2_11-0-vayu',
  filename: 'twrp-3.6.2_11-0-vayu.img',
  androidSourceLine: 'android-11',
  indexUrl: 'https://dl.twrp.me/vayu/',
  pageUrl: 'https://dl.twrp.me/vayu/twrp-3.6.2_11-0-vayu.img.html',
  devicePageUrl: 'https://twrp.me/xiaomi/xiaomipocox3pro.html',
  listedAt: '2022-06-04T23:09:12Z',
  bytes: 134217728,
  sha256: '63f1d0887f190c17276c07ecbf55160991aca103dbf78dfbd472913b2982d04a',
  md5: '1250952a49b1481c3999155d7a1eb5e6',
  signatureSha256: '37159f77555a69a0f7328a125842e54df904556ffca284bdb6460478b64dcc69',
  publicKeyUrl: 'https://dl.twrp.me/public.asc',
  publicKeySha256: '078362f72f87a2ed496e24014a738bdeb5f77eebdd147cf500c6cd20b345abca',
  primaryFingerprint: '95707D42307C9D41D09BF7091D8597D7891A43DF',
});

// References preceding the image's publication. They are not a reproducible-build attestation.
const DEVICE_REVISION = '5c406d54af60a62c15f183e6cd18c182def3b021';
const CORE_REVISION = '03989a88a646f623d6cd16cdb0b31faccd84f907';
export const RECOVERY_SOURCES = Object.freeze([
  ['device', 'BoardConfig.mk', '64d50c318f519701652705c31be33acf44bbe3f0f6826c765efe96c08af20790'],
  ['device', 'device.mk', 'ec170364ebb55f056f9ac919c23d6c7172a1a81ea711ba76f7cc41c644d015d9'],
  ['device', 'recovery/root/system/etc/recovery.fstab', '96eeaf49582b115ae4845a41bab53544297432bc9c17c761b1acfb8eea54a986'],
  ['device', 'recovery/root/system/etc/twrp.flags', 'b9db114bfa4abf755d6402bbac9c70f1379b84f4fb3fe25a95d8440c01b08ff5'],
  ['core', 'variables.h', 'd7f9d7e6fb7434159f15eef2135ac7512fcbcd805d67efdba88da87cce54bfb5'],
  ['core', 'Android.mk', '5c0678615968ca27e9dddca2cd829d328d5b0949d016ca078f9cddd27c478089'],
  ['core', 'twrpinstall/twinstall.cpp', '661c973c678cbb4678d57de081a2959d4fe52202bb109e7601afc444acaa2443'],
  ['core', 'twrpinstall/installcommand.cpp', 'f37c8e311952e62eb077f66753589c2b3166b185a8983c30b2c9daff0cd8a4e8'],
  ['core', 'partitionmanager.cpp', 'a3f1d9efeb15c9ff26b8940f61d455fd16935ccda98968cc95a5ee5ac6bacb30'],
  ['core', 'updater/dynamic_partitions.cpp', '42c07398b10c6377c20f33dc5908aa24086eee45810fb597afa38a5079328106'],
  ['core', 'updater/updater_runtime_dynamic_partitions.cpp', '1e8ce68357b37dc4f184730ef52fbdcc1e8b9c0a1e7883de7a5442d470171536'],
  ['core', 'updater/blockimg.cpp', '704d6fba22db1e3a914d8362c078113dc1af95726878e0cf43391c2571a8e6d2'],
].map(([role, filename, checksum]) => Object.freeze({ role, filename, sha256: checksum,
  revision: role === 'device' ? DEVICE_REVISION : CORE_REVISION,
  url: `https://raw.githubusercontent.com/TeamWin/android_${role === 'device' ? 'device_xiaomi_vayu' : 'bootable_recovery'}/${role === 'device' ? DEVICE_REVISION : CORE_REVISION}/${filename}`,
})));

export function officialDownloadLinks(html, candidate = RECOVERY_CANDIDATE) {
  const hrefs = [...html.matchAll(/\bhref\s*=\s*["']([^"']+)["']/gi)].map(match => new URL(match[1], candidate.pageUrl));
  const links = {};
  for (const [kind, suffix] of [['image', ''], ['sha256', '.sha256'], ['md5', '.md5'], ['signature', '.asc']]) {
    const expected = new URL(`/vayu/${candidate.filename}${suffix}`, candidate.pageUrl);
    const matches = hrefs.filter(url => url.href === expected.href);
    if (!matches.length || expected.origin !== 'https://dl.twrp.me') throw new Error(`Official download page lacks expected ${kind} link`);
    links[kind] = expected.href;
  }
  return links;
}

export function publishedDigest(text, filename, algorithm) {
  const length = { md5: 32, sha256: 64 }[algorithm];
  if (!length) throw new Error('Unsupported published checksum algorithm');
  const match = text.trim().match(new RegExp(`^([a-fA-F0-9]{${length}})(?:[ \\t]+\\*?([^\\r\\n]+))?$`));
  // Accept sidecars containing the digest alone or a digest with the exact image filename.
  // The caller has already pinned the sidecar URL to the exact official image path.
  if (!match || (match[2] !== undefined && match[2] !== filename)) throw new Error('Published checksum filename or format mismatch');
  return match[1].toLowerCase();
}

export function verifyImageIdentity(bytes, candidate = RECOVERY_CANDIDATE) {
  if (bytes.length !== candidate.bytes || sha256(bytes) !== candidate.sha256
    || createHash('md5').update(bytes).digest('hex') !== candidate.md5) throw new Error('Pinned recovery image size or checksum mismatch');
  return { bytes: bytes.length, sha256: candidate.sha256, md5: candidate.md5, pinnedDigestsMatched: true };
}

export function verifiedSignature(status, fingerprint = RECOVERY_CANDIDATE.primaryFingerprint) {
  const signatures = status.split(/\r?\n/).filter(line => line.startsWith('[GNUPG:] VALIDSIG '));
  if (/\[GNUPG:\] (?:BADSIG|ERRSIG|REVKEYSIG|EXPKEYSIG|EXPSIG|KEYREVOKED|NO_PUBKEY)\b/.test(status)
    || signatures.length !== 1) throw new Error('A single valid TeamWin signature is required');
  const fields = signatures[0].split(/\s+/).slice(2);
  // VALIDSIG: signer, date, timestamp, expiry, version, reserved, pk-algo, hash-algo,
  // signature-class, optional primary-key fingerprint (for a signing subkey).
  const primary = fields[9] ?? fields[0];
  if (primary !== fingerprint || !/^[A-F0-9]{40}$/.test(fields[0] ?? '')
    || !['8', '9', '10', '11'].includes(fields[7])) throw new Error('Unexpected signature fingerprint or digest algorithm');
  return { verified: true, primaryFingerprint: primary, signerFingerprint: fields[0],
    signatureDate: fields[1], hashAlgorithmId: Number(fields[7]), deviceAvbTrustValidated: false };
}

export function requireHostedRunner(env = process.env, platform = process.platform) {
  if (platform !== 'linux' || env.GITHUB_ACTIONS !== 'true' || env.RUNNER_OS !== 'Linux'
    || env.RUNNER_ENVIRONMENT !== 'github-hosted') {
    throw new Error('Recovery image and cached ROM inspection run only on a GitHub-hosted Linux Actions runner; use --metadata-only locally');
  }
}

function fieldsInLine(line) {
  const fields = [];
  let field = '', quote = null;
  for (const character of line) {
    if (quote) {
      field += character;
      if (character === quote) quote = null;
    } else if (['"', "'"].includes(character)) { quote = character; field += character; }
    else if (character === '#') break;
    else if (/\s/.test(character)) { if (field) { fields.push(field); field = ''; } }
    else field += character;
  }
  if (quote) throw new Error('Unclosed quote in recovery fstab');
  if (field) fields.push(field);
  return fields;
}

export function parseRecoveryFstab(text) {
  const entries = [];
  for (const [index, raw] of text.split(/\r?\n/).entries()) {
    const fields = fieldsInLine(raw);
    if (!fields.length) continue;
    if (fields.length === 5 && fields[1].startsWith('/')) {
      entries.push({ line: index + 1, format: 'android', source: fields[0], mountPoint: fields[1],
        fsType: fields[2], mountFlags: fields[3].split(','), managerFlags: fields[4].split(','), recoveryFlags: [] });
    } else if (fields.length >= 3 && fields[0].startsWith('/') && !fields[1].startsWith('/')) {
      entries.push({ line: index + 1, format: 'twrp', source: fields[2], mountPoint: fields[0], fsType: fields[1],
        mountFlags: [], managerFlags: [], alternateSource: fields.slice(3).find(field => field.startsWith('/')) ?? null,
        recoveryFlags: fields.slice(3).filter(field => field.startsWith('flags=')).flatMap(field => field.slice(6).split(';')) });
    } else throw new Error(`Malformed recovery fstab line ${index + 1}`);
  }
  return entries;
}

export function recoveryMountReview(entries) {
  const logical = entries.filter(entry => entry.managerFlags.includes('logical') || entry.recoveryFlags.includes('logical'));
  const encryption = entries.flatMap(entry => [...entry.managerFlags, ...entry.recoveryFlags].filter(flag =>
    /(?:^|,)(?:fileencryption|metadata_encryption|keydirectory|encryptable|forceencrypt|forcefdeorfbe)=/.test(flag))
    .map(flag => ({ mountPoint: entry.mountPoint, flag })));
  const mutationRisks = entries.filter(entry => !['emmc', 'mtd', 'bml'].includes(entry.fsType)
    && entry.source.startsWith('/dev/block/') && !entry.recoveryFlags.includes('removable')).map(entry => ({
    mountPoint: entry.mountPoint, source: entry.source,
    risks: [!entry.mountFlags.includes('ro') && 'writable-mount-configured-or-not-excluded',
      entry.managerFlags.includes('check') && 'filesystem-check-may-repair',
      entry.managerFlags.includes('formattable') && 'format-fallback'].filter(Boolean),
  })).filter(entry => entry.risks.length);
  const androidFstabPresent = entries.some(entry => entry.format === 'android');
  return { entries: entries.length, logicalMounts: logical.map(entry => ({ mountPoint: entry.mountPoint,
    source: entry.source, fsType: entry.fsType, readOnly: entry.mountFlags.includes('ro') })),
  expectedLogicalMountCheckApplicable: androidFstabPresent,
  missingExpectedLogicalMounts: androidFstabPresent ? LOGICAL.filter(name => !logical.some(entry => entry.source === name)) : null,
  encryption, mutationRisks, android10MountValidated: false, existingEncryptedDataValidated: false };
}

export function recoveryProperties(text) {
  const properties = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^([^=\s]+)=(.*)$/);
    if (match && /^(?:ro\.(?:build\.|product\.|twrp\.|recovery\.|crypto\.|vndk\.)|ro\.hardware$|ro\.board\.platform$)/.test(match[1])) {
      properties[match[1]] = match[2];
    }
  }
  return properties;
}

// Resolve Android symlinks against the in-memory ramdisk, never the host filesystem.
export function resolveRamdiskPath(entries, filename) {
  const indexed = new Map(entries.map(entry => ['/' + entry.name.replace(/^(?:\.\/)+/, ''), entry]));
  let current = path.posix.resolve('/', filename);
  const visited = new Set();
  for (let attempts = 0; attempts < 40; attempts++) {
    if (visited.has(current)) return null;
    visited.add(current);
    const components = current.split('/').filter(Boolean);
    let replaced = false;
    for (let index = 0; index < components.length; index++) {
      const prefix = '/' + components.slice(0, index + 1).join('/');
      const entry = indexed.get(prefix);
      if (!entry || (entry.mode & 0xf000) !== 0xa000) continue;
      const target = entry.bytes.toString('utf8');
      if (!target || target.includes('\0')) return null;
      current = path.posix.resolve(path.posix.dirname(prefix), target, ...components.slice(index + 1));
      replaced = true;
      break;
    }
    if (replaced) continue;
    const entry = indexed.get(current);
    return entry && (entry.mode & 0xf000) === 0x8000 ? current : null;
  }
  return null;
}

export function updaterMarkers(bytes) {
  const tokens = new Set(bytes.toString('latin1').split('\0'));
  return { requiredInstallerFunctions: REQUIRED_FUNCTIONS.map(name => ({ name, stringObserved: tokens.has(name) })),
    brotliIdentifierObserved: /BrotliDecoder|brotli|BROTLI/.test(bytes.toString('latin1')),
    dynamicLoadingIdentifierObserved: tokens.has('dlopen') || tokens.has('android_dlopen_ext'),
    scope: 'String/symbol presence only; function registration and behavior have not executed' };
}

// An optimistic union of ABI-matched DT_NEEDED alternatives. Every reachable provider is
// checked transitively; unrelated ramdisk exports cannot satisfy the closure.
export function reviewUpdaterClosure(root, inventory, interpreterPath = null) {
  for (const item of [root, ...inventory]) {
    if (!Array.isArray(item.needed) || !Array.isArray(item.versionedImports) || !Array.isArray(item.versionedExports)) {
      throw new Error('Corrected versioned ELF inventory is required');
    }
  }
  const candidates = new Map();
  for (const item of inventory.filter(item => item.abi === root.abi)) {
    for (const name of new Set([item.soname, path.posix.basename(item.path), ...(item.aliases ?? []).map(alias => path.posix.basename(alias))].filter(Boolean))) {
      if (!candidates.has(name)) candidates.set(name, []);
      candidates.get(name).push(item);
    }
  }
  const missingDependencies = [], ambiguousDependencies = [], edges = [];
  const pending = [root];
  let interpreterResolved = root.interpreter === null || root.interpreter === undefined;
  if (root.interpreter) {
    const loader = inventory.find(item => item.path === interpreterPath && item.abi === root.abi);
    interpreterResolved = Boolean(loader);
    if (loader) pending.push(loader);
  }
  const nodes = new Map();
  while (pending.length) {
    const item = pending.pop();
    if (nodes.has(item.path)) continue;
    nodes.set(item.path, item);
    for (const name of item.needed) {
      const providers = [root.soname, path.posix.basename(root.path)].includes(name) ? [root] : candidates.get(name) ?? [];
      edges.push({ requester: item.path, name, providers: providers.map(provider => provider.path) });
      if (!providers.length) missingDependencies.push({ requester: item.path, name, abi: item.abi });
      if (providers.length > 1) ambiguousDependencies.push({ requester: item.path, name, providers: providers.map(provider => provider.path) });
      pending.push(...providers);
    }
  }
  const definitions = new Map();
  for (const item of nodes.values()) for (const definition of item.versionedExports) {
    if (!definitions.has(definition.name)) definitions.set(definition.name, []);
    definitions.get(definition.name).push(definition);
  }
  const symbolGaps = [];
  for (const item of nodes.values()) for (const request of item.versionedImports) {
    if (!(definitions.get(request.name) ?? []).some(definition => providesSymbol(definition, request))) {
      symbolGaps.push({ requester: item.path, abi: item.abi, ...request });
    }
  }
  const hasGaps = !interpreterResolved || missingDependencies.length > 0 || symbolGaps.length > 0;
  return { status: hasGaps ? 'static-dependency-gaps' : 'no-gaps-in-optimistic-closure', symbolParser: 2,
    method: 'Union of ABI-matched DT_NEEDED providers and PT_INTERP with versioned strong imports; search order and namespaces not simulated',
    linkage: !root.interpreter && !root.needed.length ? 'no-interpreter-or-needed-observed' : 'dynamic',
    interpreter: root.interpreter ?? null, interpreterPath, interpreterResolved,
    nodes: [...nodes.values()].map(({ path: filename, abi, sha256: checksum, soname, needed }) => ({ path: filename, abi, sha256: checksum, soname, needed })),
    edges, missingDependencies, ambiguousDependencies, symbolGaps,
    namespaceValidated: false, updaterExecuted: false, dynamicPartitionUpdaterValidated: false };
}

export function recoveryAuditGates() {
  return { activeRecoveryIdentified: false, recoveryValidated: false, android10Validated: false,
    android10MountValidated: false, dynamicPartitionUpdaterValidated: false, installationAuthorized: false,
    readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false };
}

async function boundedFetch(url, limit, headers = {}) {
  const response = await fetch(url, { redirect: 'error', headers, signal: AbortSignal.timeout(120000) });
  if (!response.ok) throw new Error(`HTTP ${response.status} reading ${url}`);
  if (Number(response.headers.get('content-length')) > limit) throw new Error(`Oversized audit metadata: ${url}`);
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > limit) throw new Error(`Oversized audit metadata: ${url}`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function officialMetadata() {
  const candidate = RECOVERY_CANDIDATE;
  const [index, page, devicePage, publicKey] = await Promise.all([
    boundedFetch(candidate.indexUrl, 1024 * 1024), boundedFetch(candidate.pageUrl, 1024 * 1024),
    boundedFetch(candidate.devicePageUrl, 1024 * 1024), boundedFetch(candidate.publicKeyUrl, 64 * 1024),
  ]);
  if (!index.toString().includes(`${candidate.filename}.html`)) throw new Error('Pinned recovery is missing from the official device listing');
  const links = officialDownloadLinks(page.toString());
  const [sha, md5, signature] = await Promise.all([
    boundedFetch(links.sha256, 4096), boundedFetch(links.md5, 4096), boundedFetch(links.signature, 64 * 1024),
  ]);
  if (publishedDigest(sha.toString(), candidate.filename, 'sha256') !== candidate.sha256
    || publishedDigest(md5.toString(), candidate.filename, 'md5') !== candidate.md5
    || sha256(signature) !== candidate.signatureSha256 || sha256(publicKey) !== candidate.publicKeySha256) {
    throw new Error('Official recovery digest, signature or public key differs from the recorded pins');
  }
  return { links, signature, publicKey, report: { candidate, publishedDigestsMatchPins: true,
    signatureFetchedAndHashPinned: true, signatureVerifiedAgainstImage: false,
    devicePageMentionsFastbootdForIndividualPartitions: /individual partitions[\s\S]{0,200}fastbootd/i.test(devicePage.toString()),
    pages: [{ url: candidate.indexUrl, sha256: sha256(index) }, { url: candidate.pageUrl, sha256: sha256(page) },
      { url: candidate.devicePageUrl, sha256: sha256(devicePage) }],
    keyTrust: 'Primary fingerprint and key bytes pinned from the official HTTPS site; not a device AVB trust anchor' } };
}

async function sourceAudit() {
  const records = await Promise.all(RECOVERY_SOURCES.map(async source => {
    const bytes = await boundedFetch(source.url, 256 * 1024);
    if (sha256(bytes) !== source.sha256) throw new Error(`Pinned recovery source checksum mismatch: ${source.filename}`);
    return { ...source, text: bytes.toString('utf8') };
  }));
  const text = filename => records.find(record => record.filename === filename).text;
  const observations = [
    ['device-enables-dynamic-partitions', 'device.mk', /PRODUCT_USE_DYNAMIC_PARTITIONS\s*:=\s*true/],
    ['reference-version-is-3.6.2_11', 'variables.h', /TW_MAIN_VERSION_STR\s+"3\.6\.2_11"/],
    ['recovery-api-3', 'Android.mk', /RECOVERY_API_VERSION\s*:=\s*3/],
    ['zip-extracts-package-updater', 'twrpinstall/twinstall.cpp', /ExtractEntryToFile\(Zip, &binary_entry, fd\)/],
    ['zip-launches-package-updater', 'twrpinstall/twinstall.cpp', /execve\(chr_args\[0\], const_cast<char\*\*>\(chr_args\), environ\)/],
    ['zip-passes-recovery-api', 'twrpinstall/installcommand.cpp', /cmd->push_back\(EXPAND\(RECOVERY_API_VERSION\)\)/],
    ['gui-logical-volumes-read-only', 'partitionmanager.cpp', /twrpPart->Change_Mount_Read_Only\(true\)/],
    ['gui-logical-wipe-disabled', 'partitionmanager.cpp', /twrpPart->Set_Can_Be_Wiped\(false\)/],
    ['updater-registers-dynamic-operation', 'updater/dynamic_partitions.cpp', /RegisterFunction\("update_dynamic_partitions", UpdateDynamicPartitionsFn\)/],
    ['updater-registers-map-partition', 'updater/dynamic_partitions.cpp', /RegisterFunction\("map_partition", MapPartitionFn\)/],
    ['updater-maps-writable-logical-volume', 'updater/updater_runtime_dynamic_partitions.cpp', /\.force_writable\s*=\s*true/],
    ['updater-writes-super-metadata', 'updater/updater_runtime_dynamic_partitions.cpp', /UpdatePartitionTable\(super_device, \*metadata, 0\)/],
    ['updater-decodes-brotli-stream', 'updater/blockimg.cpp', /BrotliDecoderDecompressStream\(/],
    ['updater-accepts-transfer-list-version-4', 'updater/blockimg.cpp', /ParseInt\(lines\[0\], &params\.version, 3, 4\)/],
  ].map(([id, filename, expression]) => ({ id, filename, observed: expression.test(text(filename)),
    lines: text(filename).split('\n').flatMap((line, index) => expression.test(line) ? [{ number: index + 1, text: line.trim() }] : []) }));
  if (observations.some(item => !item.observed)) throw new Error('Pinned recovery source no longer matches expected reference observations');
  const fstabs = ['recovery/root/system/etc/recovery.fstab', 'recovery/root/system/etc/twrp.flags']
    .map(filename => ({ filename, sha256: sha256(text(filename)), entries: parseRecoveryFstab(text(filename)) }));
  return { records, report: { deviceRevision: DEVICE_REVISION, coreRevision: CORE_REVISION,
    relationshipToImage: 'Dated reference sources only; exact image build revision not attested',
    files: records.map(({ text: omitted, ...record }) => record), observations,
    referenceFstabs: fstabs.map(({ entries, ...record }) => ({ ...record, ...recoveryMountReview(entries) })),
    zipUpdaterAndGuiRawFlashingAreSeparatePaths: true,
    android10CompatibilityInferredFromRecoveryOsVersion: false } };
}

async function downloadImage(url, destination) {
  requireHostedRunner();
  const response = await fetch(url, { redirect: 'error', headers: { Referer: RECOVERY_CANDIDATE.pageUrl },
    signal: AbortSignal.timeout(600000) });
  if (!response.ok) throw new Error(`Recovery download returned HTTP ${response.status}`);
  if (Number(response.headers.get('content-length')) !== RECOVERY_CANDIDATE.bytes) throw new Error('Unexpected official image Content-Length');
  const descriptor = fs.openSync(destination, 'wx', 0o400);
  let length = 0;
  try {
    for await (const chunk of response.body) {
      length += chunk.length;
      if (length > RECOVERY_CANDIDATE.bytes) throw new Error('Official image exceeded its pinned size');
      let written = 0;
      while (written < chunk.length) written += fs.writeSync(descriptor, chunk, written, chunk.length - written);
    }
  } finally { fs.closeSync(descriptor); }
  return verifyImageIdentity(fs.readFileSync(destination));
}

function inspectElf(bytes, logicalPath, directory, number) {
  if (bytes.length < 64 || bytes.subarray(0, 4).toString('hex') !== '7f454c46') return null;
  if (![1, 2].includes(bytes[4]) || bytes[5] !== 1) throw new Error(`Unsupported recovery ELF encoding: ${logicalPath}`);
  const filename = path.join(directory, `elf-${number}`);
  fs.writeFileSync(filename, bytes, { mode: 0o400 });
  const text = execFileSync('readelf', ['--wide', '--program-headers', '--dynamic', '--dyn-syms', '--version-info', filename],
    { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 60000 });
  // These files are data inputs to readelf. They are never chmodded or executed.
  fs.unlinkSync(filename);
  return { path: logicalPath, bytes: bytes.length, sha256: sha256(bytes),
    abi: `${bytes[4] === 2 ? 'ELF64' : 'ELF32'}-machine${bytes.readUInt16LE(18)}`,
    elfType: bytes.readUInt16LE(16), interpreter: text.match(/\[Requesting program interpreter:\s*([^\]]+)\]/)?.[1] ?? null,
    ...parseReadelf(text) };
}

function imageRamdisk(bytes) {
  const header = bootHeader(bytes);
  const packed = bytes.subarray(header.ramdiskOffset, header.ramdiskOffset + header.ramdiskSize);
  const maxOutputLength = 512 * 1024 * 1024;
  let unpacked, compression;
  if (packed.subarray(0, 2).toString('hex') === '1f8b') { unpacked = gunzipSync(packed, { maxOutputLength }); compression = 'gzip'; }
  else if (['02214c18', '04224d18'].includes(packed.subarray(0, 4).toString('hex'))) {
    unpacked = execFileSync('lz4', ['-d', '-c'], { input: packed, maxBuffer: maxOutputLength, timeout: 60000 }); compression = 'lz4';
  } else if (['070701', '070702'].includes(packed.subarray(0, 6).toString())) { unpacked = packed; compression = 'none'; }
  else throw new Error('Unsupported recovery ramdisk compression');
  const entries = cpioEntries(unpacked).map(entry => ({ ...entry, name: entry.name.replace(/^(?:\.\/)+/, '') }));
  if (new Set(entries.map(entry => entry.name)).size !== entries.length) throw new Error('Duplicate normalized ramdisk entry');
  return { header, compression, entries };
}

async function binaryAudit(project, work, metadata, sources, details) {
  requireHostedRunner();
  const image = path.join(work, RECOVERY_CANDIDATE.filename);
  const identity = await downloadImage(metadata.links.image, image);
  const publicKey = path.join(work, 'public.asc'), signature = path.join(work, 'recovery-signature.asc');
  fs.writeFileSync(publicKey, metadata.publicKey, { mode: 0o400 });
  fs.writeFileSync(signature, metadata.signature, { mode: 0o400 });
  const gnupg = path.join(work, 'gnupg');
  fs.mkdirSync(gnupg, { mode: 0o700 });
  const gpgArgs = ['--no-options', '--batch', '--homedir', gnupg, '--no-auto-key-retrieve'];
  execFileSync('gpg', [...gpgArgs, '--import', publicKey], { stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });
  const signatureCheck = verifiedSignature(execFileSync('gpg', [...gpgArgs, '--status-fd', '1', '--verify', signature, image],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 }));
  const { header, compression, entries } = imageRamdisk(fs.readFileSync(image));
  const regular = entries.filter(entry => (entry.mode & 0xf000) === 0x8000);
  const configuration = [];
  const fstabs = [], properties = [], linkerConfiguration = [];
  for (const entry of regular) {
    if (entry.bytes.length > 512 * 1024) continue;
    const name = path.posix.basename(entry.name);
    if (/^(?:fstab(?:\..*)?|.*\.fstab|twrp\.flags)$/.test(name)) {
      const parsed = parseRecoveryFstab(entry.bytes.toString());
      fstabs.push({ path: '/' + entry.name, sha256: sha256(entry.bytes), ...recoveryMountReview(parsed) });
    } else if (/^(?:prop\.default|default\.prop|build\.prop)$/.test(name)) {
      properties.push({ path: '/' + entry.name, sha256: sha256(entry.bytes), values: recoveryProperties(entry.bytes.toString()) });
    } else if (/^(?:ld\.config.*\.txt|linker\.config\.json)$/.test(name)) {
      linkerConfiguration.push({ path: '/' + entry.name, sha256: sha256(entry.bytes) });
    } else continue;
    configuration.push({ name: entry.name, text: entry.bytes.toString() });
  }
  const inventory = [];
  for (const entry of regular) {
    const elf = inspectElf(entry.bytes, '/' + entry.name, work, inventory.length);
    if (elf) inventory.push(elf);
  }
  const byPath = new Map(inventory.map(item => [item.path, item]));
  for (const entry of entries.filter(item => (item.mode & 0xf000) === 0xa000)) {
    const resolved = resolveRamdiskPath(entries, '/' + entry.name);
    const target = byPath.get(resolved);
    if (target) (target.aliases ??= []).push('/' + entry.name);
  }
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const base = roms.find(item => item.role === 'base');
  if (base?.device !== 'vayu' || base.version !== 'V12.0.6.0.RJUMIXM' || base.md5 !== 'eccd7da42b35f027c314b508d4675e31') {
    throw new Error('Selected stock vayu updater source differs from this audit');
  }
  const archive = path.join(project, '.rom-cache/roms', `${base.md5}.zip`);
  const checksum = await checkChecksum(archive, base.md5);
  const read = (member, maxBuffer) => execFileSync('unzip', ['-p', archive, member], { maxBuffer, timeout: 120000 });
  const updaterBytes = read('META-INF/com/google/android/update-binary', 64 * 1024 * 1024);
  const updater = inspectElf(updaterBytes, '/package/META-INF/com/google/android/update-binary', work, inventory.length);
  if (updater?.abi !== 'ELF64-machine183') throw new Error('The selected stock ARM64 vayu updater is required');
  const markers = updaterMarkers(updaterBytes);
  const closure = reviewUpdaterClosure(updater, inventory, updater.interpreter ? resolveRamdiskPath(entries, updater.interpreter) : null);
  const script = read('META-INF/com/google/android/updater-script', 4 * 1024 * 1024).toString();
  const dynamicText = read('dynamic_partitions_op_list', 1024 * 1024).toString();
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  const dynamic = validateDynamicPartitions(parseDynamicPartitions(dynamicText), {
    ...plan.partitionLayout, logicalPartitions: LOGICAL,
  });
  const originalCacheUnchanged = await fileHash(archive) === checksum.sha256;
  if (!originalCacheUnchanged || await fileHash(image) !== identity.sha256) throw new Error('Recovery or ROM input changed during inspection');
  fs.mkdirSync(details, { recursive: true });
  const full = { schema: 1, symbolParser: 2, recoveryImageSha256: identity.sha256,
    source: base, updater, recoveryElf: inventory, closure, ramdisk: entries.map(entry => ({
      name: entry.name, mode: entry.mode, bytes: entry.bytes.length, sha256: sha256(entry.bytes),
    })), configuration };
  const detailBytes = gzipSync(JSON.stringify(full), { level: 9 });
  fs.writeFileSync(path.join(details, 'recovery-linker-inventory.json.gz'), detailBytes);
  const expectedVersion = RECOVERY_CANDIDATE.buildId.replace(/^twrp-/, '').replace(/-vayu$/, '');
  const versionObserved = properties.some(item => item.values['ro.twrp.version'] === expectedVersion);
  const recoveryExecutables = regular.filter(entry => /(?:^|\/)(?:twrp|recovery)$/.test(entry.name)).map(entry => ({
    path: '/' + entry.name, sha256: sha256(entry.bytes),
    exactVersionStringObserved: entry.bytes.toString('latin1').split('\0').includes(expectedVersion),
  }));
  const referenceFstabMatches = sources.report.referenceFstabs.map(source => ({ reference: source.filename,
    sha256: source.sha256, matchingRamdiskPaths: fstabs.filter(item => item.sha256 === source.sha256).map(item => item.path) }));
  return { image: { ...identity, signature: signatureCheck, header, compression, ramdiskEntries: entries.length,
    elfFilesInspected: inventory.length, versionPropertyMatchesCandidate: versionObserved,
    recoveryExecutables, fstabs, properties, linkerConfiguration, referenceFstabMatches,
    sourceRevisionAttested: false, originalImageUnchanged: true },
  stockUpdater: { source: base, zipChecksum: checksum, originalCacheUnchanged, sha256: updater.sha256, bytes: updater.bytes,
    abi: updater.abi, elfType: updater.elfType, needed: updater.needed, interpreter: updater.interpreter, ...markers,
    scriptSha256: sha256(script), scriptUsesDynamicPartitions: /\bupdate_dynamic_partitions\s*\(/.test(script),
    scriptUsesMapPartition: /\bmap_partition\s*\(/.test(script),
    scriptContainsFirmwareWrites: /package_extract_file\s*\(\s*"firmware-update\//.test(script),
    stockScriptReusableUnchanged: false, dynamicPartitions: dynamic,
    dependencyReview: { status: closure.status, method: closure.method, symbolParser: 2,
      linkage: closure.linkage, interpreterResolved: closure.interpreterResolved, reachableElfFiles: closure.nodes.length,
      missingDependencies: closure.missingDependencies, ambiguousDependencyEdges: closure.ambiguousDependencies.length,
      symbolGapCount: closure.symbolGaps.length, namespaceValidated: false, updaterExecuted: false } },
  detailsArtifact: { filename: 'recovery-linker-inventory.json.gz', bytes: detailBytes.length, sha256: sha256(detailBytes),
    contains: 'Full recovery ELF inventory, transitive updater review, ramdisk metadata and configuration text; no image or executable files' } };
}

function summary(report) {
  const binary = report.binary;
  return '# Official vayu recovery candidate audit\n\n'
    + `Candidate: [${RECOVERY_CANDIDATE.buildId}](${RECOVERY_CANDIDATE.pageUrl}), Android 11 source line, ${RECOVERY_CANDIDATE.bytes} bytes. `
    + 'The current phone recovery remains unidentified. Recovery OS release alone does not decide whether it can mount or install an Android 10 ROM.\n\n'
    + `Pinned SHA-256: \`${RECOVERY_CANDIDATE.sha256}\`. Published digest metadata matched the pins. `
    + (binary ? `Image digests and TeamWin detached signature verified. ${binary.image.elfFilesInspected} ramdisk ELF files inspected.\n\n`
      : 'Metadata and reference sources inspected only; image bytes and signature verification are still pending Actions.\n\n')
    + 'The official device page directs individual dynamic-partition flashing to fastbootd. Reference TWRP sources separately extract and launch the ZIP updater; the reference updater maps logical partitions writable and writes super metadata. GUI volume restrictions do not prove the ZIP path works or fails.\n\n'
    + (binary ? `Stock vayu updater: \`${binary.stockUpdater.sha256}\`, ${binary.stockUpdater.bytes} bytes, ${binary.stockUpdater.abi}. `
      + `Static dependency review: ${binary.stockUpdater.dependencyReview.status}; ${binary.stockUpdater.dependencyReview.reachableElfFiles} reachable ELF files, `
      + `${binary.stockUpdater.dependencyReview.missingDependencies.length} missing dependency edges, ${binary.stockUpdater.dependencyReview.symbolGapCount} strong ABI/name/version gaps. `
      + `PT_INTERP resolved: ${binary.stockUpdater.dependencyReview.interpreterResolved}. All inputs remained unchanged.\n\n` : '')
    + 'Static ELF/string/source observations do not validate linker namespaces, device-mapper ioctls, Android 10 mounts, plaintext userdata, actual installation, recovery boot or ROM boot. '
    + 'No updater, recovery init, installer, block-device harness, mount, reboot or phone partition operation was executed. '
    + 'recoveryValidated=false; dynamicPartitionUpdaterValidated=false; installationAuthorized=false; readyToPackage=false; deviceBootTested=false.\n';
}

async function main() {
  const args = process.argv.slice(2);
  if (args.some(arg => arg !== '--metadata-only') || args.length > 1) throw new Error('Usage: node scripts/recovery-audit.mjs [--metadata-only]');
  const metadataOnly = args.includes('--metadata-only');
  if (!metadataOnly) requireHostedRunner();
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const output = path.resolve(process.env.RECOVERY_AUDIT_OUTPUT ?? path.join(project, 'recovery-audit-reports'));
  const details = path.join(project, 'recovery-audit-details');
  fs.mkdirSync(output, { recursive: true });
  const [metadata, sources] = await Promise.all([officialMetadata(), sourceAudit()]);
  const report = { schema: 1, status: metadataOnly ? 'official-metadata-and-reference-sources-audited' : 'static-image-and-updater-audited',
    run: process.env.GITHUB_RUN_ID ?? null, observedAt: new Date().toISOString(),
    candidateRole: 'alternative-to-unidentified-active-recovery', metadata: metadata.report, sources: sources.report,
    method: 'Read-only official metadata and pinned source review; optional Actions image/ramdisk and stock updater ELF inspection',
    gates: recoveryAuditGates(), updaterExecuted: false, hostBlockDevicesOpened: false };
  if (!metadataOnly) {
    const work = fs.mkdtempSync(path.join(project, '.recovery-audit-'));
    try {
      report.binary = await binaryAudit(project, work, metadata, sources, details);
      report.metadata.signatureVerifiedAgainstImage = true;
    } finally { fs.rmSync(work, { recursive: true, force: true }); }
  }
  const installer = fs.readFileSync(path.join(project, 'scripts/recovery-package.mjs'));
  report.installerReference = { filename: 'scripts/recovery-package.mjs', sha256: sha256(installer),
    requiredFunctions: REQUIRED_FUNCTIONS, packagingGateOpened: false, modified: false };
  fs.writeFileSync(path.join(output, 'recovery-audit.json'), JSON.stringify(report, null, 2) + '\n');
  const markdown = summary(report);
  fs.writeFileSync(path.join(output, 'summary.md'), markdown);
  console.log(markdown);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const output = path.resolve(process.env.RECOVERY_AUDIT_OUTPUT ?? path.join(path.dirname(fileURLToPath(import.meta.url)), '../recovery-audit-reports'));
    fs.mkdirSync(output, { recursive: true });
    fs.writeFileSync(path.join(output, 'error.json'), JSON.stringify({ schema: 1, status: 'audit-incomplete',
      error: error.message, gates: recoveryAuditGates(), updaterExecuted: false }, null, 2) + '\n');
    console.error(error.stack);
    process.exitCode = 1;
  });
}
