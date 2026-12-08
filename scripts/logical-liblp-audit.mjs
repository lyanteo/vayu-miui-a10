import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { inflateRawSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { LOGICAL, CANDIDATE_PINS, validatePartitionInput, confinedAvbInput } from './build-avb-candidate.mjs';
import { ALLOCATION_LAYOUT, ALLOCATION_PINS, ALLOCATION_CLOSED_GATES, requireAllocationRunner } from './logical-avb-allocation.mjs';
import { PARTITION_INPUTS } from './assemble-partitions.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sourceRoot = path.join(project, 'compat/logical-liblp-audit');
const MiB = 1024 * 1024;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const hash = value => /^[a-f0-9]{64}$/.test(value ?? '');
const safe = value => Number.isSafeInteger(value) && value >= 0;
export const LIBLP_PINS = Object.freeze(JSON.parse(fs.readFileSync(path.join(sourceRoot, 'pins.json'))));
export const LIBLP_SOURCE = Object.freeze({ run: '48045738217', commit: 'd85a2020329f762dea4c800ea932ad9ec13849d4',
  reportSha256: '70cbde0d36c6dca37a775416c70095568272065ca4814442262dd967350bc86b',
  integritySha256: 'c6ef7414b33e924ba0eb8b5428ac4d9342e7d1cd7f03adc67ac747f11f4a65ec',
  reportsArtifact: { id: 16160034192, name: 'vayu-a10-partition-assembly-reports', sizeInBytes: 12446 },
  componentsArtifact: { id: 16160234119, name: 'vayu-a10-partition-components-not-flashable', sizeInBytes: 3376576991 },
  measured: {
    system: { partitionSizeBytes: 4464414720, dataBytes: 4429185024, avbReserveBytes: 35229696 },
    system_ext: { partitionSizeBytes: 187146240, dataBytes: 185597952, avbReserveBytes: 1548288 },
    product: { partitionSizeBytes: 1225023488, dataBytes: 1215299584, avbReserveBytes: 9723904 },
    vendor: { partitionSizeBytes: 1610612736, dataBytes: 1585115136, avbReserveBytes: 25497600 },
    odm: { partitionSizeBytes: 1179648, dataBytes: 1073152, avbReserveBytes: 106496 },
  }, totalPartitionBytes: 7488376832, groupSlackBytes: 1634234368 });
export const LIBLP_STOCK_ARTIFACT = Object.freeze({ id: 16140065911, name: 'vayu-a10-layout-reports',
  sizeInBytes: 16897, run: '47996562939', commit: '36b4ee7fc6da27c877587dcae014efec6fb8e2de' });
// These are diagnostic scenarios, never a reconstruction of unknown stock lpdump.
export const LIBLP_SCENARIOS = Object.freeze([65536, 262144].flatMap(metadataMaxBytes =>
  [2, 3].map(metadataSlots => ({ metadataMaxBytes, metadataSlots, alignmentBytes: MiB,
    alignmentOffsetBytes: 0, logicalBlockBytes: 4096 }))));
// Pinned reader.cpp AdjustMetadataForSlot always asks utility.cpp for an A/B
// suffix. Its public reader accepts only slots 0/1; raw readers cover all copies.
export const LIBLP_PUBLIC_METADATA_SLOT_LIMIT = 2;
export const LIBLP_CLOSED_GATES = Object.freeze({ ...ALLOCATION_CLOSED_GATES,
  stockMetadataGeometryKnown: false, hardwareGeometryValidated: false,
  flashableSuperBuilt: false, logicalImagePayloadsRead: false, stockLpdumpObtained: false,
  phoneInspected: false, liblpFlashWriterExecuted: false, installerBuilt: false });
export const LIBLP_BLOCKERS = Object.freeze([
  'Stock super metadata/lpdump, metadata slot count, maximum metadata size, physical alignment and topology remain unknown; all native scenarios explicitly use assumptions',
  'The existing stock report derives its super-size constraint from the cached dynamic-partition operation list and reviewed plan; this audit does not measure physical hardware geometry',
  'The five sizes and image hashes come from the authenticated successful allocation run; this audit reads no logical image payload',
  'Native allocation under assumed geometry does not validate final hardware allocation, select the provisional relocation option or make a flashable super ROM',
  'AVB generation/trust/rollback, real namespaces, SELinux and first-stage mounting remain independent gates; historical 16 neverallow failures across eight allows remain unresolved',
  'Binder, VINTF/HAL, permissive/plaintext boot, packaging, flashing, device boot and hardware compatibility remain closed gates',
]);

export function requireLiblpRunner(env = process.env, platform = process.platform) {
  requireAllocationRunner(env, platform);
  if (env.GITHUB_WORKSPACE !== project) throw new Error('Exact liblp audit workspace required');
}
export function requiredLiblpInput(env = process.env) {
  if (env.LIBLP_ALLOCATION_RUN !== LIBLP_SOURCE.run || env.LIBLP_ALLOCATION_REPORT_SHA256 !== LIBLP_SOURCE.reportSha256) {
    throw new Error('Both required inputs must identify the actual successful pinned allocation run and report SHA-256');
  }
  return { run: env.LIBLP_ALLOCATION_RUN, reportSha256: env.LIBLP_ALLOCATION_REPORT_SHA256 };
}
export function validateAllocationRun(run) {
  if (String(run?.id) !== LIBLP_SOURCE.run || run.status !== 'completed' || run.conclusion !== 'success'
    || run.head_sha !== LIBLP_SOURCE.commit || run.repository?.full_name !== 'lyanteo/vayu-miui-a10'
    || run.path !== '.github/workflows/logical-avb-allocation.yml' || run.event !== 'workflow_dispatch') {
    throw new Error('Exact successful allocation Actions run, repository, workflow and commit required');
  }
}

export function validateAllocationReport(report) {
  if (report?.schema !== 1 || report.run !== LIBLP_SOURCE.run || report.commit !== LIBLP_SOURCE.commit
    || report.target !== 'vayu' || report.android !== '10'
    || report.status !== 'five-image-diagnostic-assembly-numeric-avb-reserves-verified-geometry-unproved'
    || report.artifact !== LIBLP_SOURCE.componentsArtifact.name
    || Object.keys(ALLOCATION_CLOSED_GATES).some(key => report[key] !== false)
    || report.logicalImageAssemblyComplete !== true || report.partitionSizeFinalized !== true
    || report.numericReserveOnly !== true || report.allFiveImagesMeasured !== true
    || report.outputImageHashesEqualSource !== true || report.payloadsTruncated !== false || report.imagesPadded !== false
    || report.sourceCachesAndArtifactsUnchanged !== true || report.sourceCachesUsed !== false || report.sourceCachesModified !== false
    || !same(report.source?.reportPins, ALLOCATION_PINS) || !same(report.source.components, PARTITION_INPUTS)
    || report.source.relocationOptionOnly !== true) throw new Error('Successful five-image numeric allocation contract and closed gates required');
  const checked = validatePartitionInput(report, structuredClone(report), LIBLP_SOURCE.reportSha256, LIBLP_SOURCE.run, ALLOCATION_LAYOUT);
  if (checked.missing.length || checked.images.length !== 5
    || !same(checked.images.map(item => item.name), LOGICAL)) throw new Error('Exact five-image allocation order required');
  for (const item of checked.images) {
    const pin = ALLOCATION_PINS.images[item.name], measured = LIBLP_SOURCE.measured[item.name];
    if (item.bytes !== pin.bytes || item.sha256 !== pin.sha256
      || Object.keys(measured).some(key => item[key] !== measured[key])
      || item.actualToolOutputVerified !== true || item.entireSourceImageByteIdentical !== true
      || item.payloadPrefixByteIdentical !== true || !hash(item.preservedPrefixSha256)
      || item.numericReserveOnly !== true || item.liblpGeometryValidated !== false
      || item.shrinkingPermitted !== false || item.alignmentBytes !== 4096
      || item.source?.run !== pin.run || item.source.directory !== pin.directory
      || !safe(item.filesystemBytes) || item.filesystemBytes > item.dataBytes
      || !safe(item.maxImageBytes) || item.dataBytes > item.maxImageBytes) {
      throw new Error(`Actual measured allocation/image identity differs: ${item.name}`);
    }
  }
  if (report.allocation?.logicalPartitionBytes !== LIBLP_SOURCE.totalPartitionBytes
    || report.allocation.remainingBytes !== LIBLP_SOURCE.groupSlackBytes
    || report.allocation.group !== ALLOCATION_LAYOUT.group
    || report.allocation.groupLimitBytes !== ALLOCATION_LAYOUT.proposedGroupLimitBytes
    || report.allocation.liblpControlBuilt !== false || report.allocation.liblpControlExecuted !== false
    || report.allocation.liblpGeometryValidated !== false || report.allocation.finalPartitionAllocationValidated !== false) {
    throw new Error('Measured numeric sum, slack and unproved source geometry required');
  }
  return checked.images;
}
export function authenticateAllocationPair(reportBytes, manifestBytes, integrityBytes) {
  for (const bytes of [reportBytes, manifestBytes, integrityBytes]) {
    if (!Buffer.isBuffer(bytes) || bytes.length > 2 * MiB) throw new Error('Bounded ordinary report/manifest bytes required');
  }
  if (sha(reportBytes) !== LIBLP_SOURCE.reportSha256 || !reportBytes.equals(manifestBytes)
    || sha(integrityBytes) !== LIBLP_SOURCE.integritySha256) throw new Error('Actual report SHA-256, independent matching component manifest and exact integrity report required');
  const report = JSON.parse(reportBytes), integrity = JSON.parse(integrityBytes);
  const images = validateAllocationReport(report);
  const expected = [ALLOCATION_PINS.partition.reportSha256, ALLOCATION_PINS.partition.reportSha256,
    ALLOCATION_PINS.partition.integritySha256, ALLOCATION_PINS.relocation.reportSha256,
    ALLOCATION_PINS.relocation.reportSha256, ALLOCATION_PINS.relocation.integritySha256,
    ...LOGICAL.map(name => ALLOCATION_PINS.images[name].sha256)].sort();
  if (integrity.unchanged !== true || integrity.checkedAfterFailure !== false || integrity.sourceCachesUsed !== false
    || integrity.sourceCachesModified !== false || integrity.files?.length !== 11
    || new Set(integrity.files.map(item => item.input)).size !== 11
    || integrity.files.some(item => item.unchanged !== true || item.sha256 !== item.expectedSha256)
    || !same(integrity.files.map(item => item.sha256).sort(), expected)) throw new Error('All eleven unchanged allocation inputs required');
  return { report, images, integrity };
}
export function validateStockReport(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > 2 * MiB || sha(bytes) !== CANDIDATE_PINS.layout.reportSha256) throw new Error('Exact stock boot-path report required');
  const report = JSON.parse(bytes), base = report.results?.filter(item => item.source?.role === 'base');
  const dynamic = base?.[0]?.dynamicPartitionAudit;
  if (report.schema !== 1 || report.run !== CANDIDATE_PINS.layout.run || base.length !== 1
    || base[0].source.md5 !== CANDIDATE_PINS.base.md5 || base[0].originalCacheUnchanged !== true
    || base[0].checksum?.sha256 !== CANDIDATE_PINS.base.zipSha256
    || dynamic?.status !== 'stock-layout-matches' || dynamic.issues?.length !== 0
    || dynamic.declaredGroupBytes !== ALLOCATION_LAYOUT.superBytes || dynamic.stockSuperBytes !== ALLOCATION_LAYOUT.superBytes
    || dynamic.proposedPortGroupLimitBytes !== ALLOCATION_LAYOUT.proposedGroupLimitBytes
    || dynamic.group !== ALLOCATION_LAYOUT.group) throw new Error('Pinned stock operation-list constraints differ');
  return { run: report.run, reportSha256: sha(bytes), dynamicPartitionAudit: dynamic,
    method: 'cached stock dynamic_partitions_op_list and reviewed plan; no stock lpdump or physical topology measured' };
}

// ZIP parsing is for bounded metadata-member range reads only. No image is
// downloaded, decompressed, opened or supplied to liblp by this audit.
function u64(bytes, at) {
  const value = bytes.readBigUInt64LE(at);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Unsafe ZIP64 integer');
  return Number(value);
}
export function zipEnd(tail, start, total) {
  if (!Buffer.isBuffer(tail) || !safe(start) || !safe(total) || start + tail.length !== total) throw new Error('Exact archive tail required');
  for (let at = tail.length - 22; at >= 0; at--) {
    if (tail.readUInt32LE(at) !== 0x06054b50 || at + 22 + tail.readUInt16LE(at + 20) !== tail.length) continue;
    if (tail.readUInt16LE(at + 4) || tail.readUInt16LE(at + 6) || tail.readUInt16LE(at + 8) !== tail.readUInt16LE(at + 10)) throw new Error('Split ZIP archives are forbidden');
    const count = tail.readUInt16LE(at + 10), size = tail.readUInt32LE(at + 12), offset = tail.readUInt32LE(at + 16);
    if (count !== 0xffff && size !== 0xffffffff && offset !== 0xffffffff) return { count, size, offset, end: start + at };
    if (at < 20) {
      if (start + at < 20) throw new Error('ZIP64 locator cannot precede the archive');
      return { zip64LocatorOffset: start + at - 20, end: start + at };
    }
    if (tail.readUInt32LE(at - 20) !== 0x07064b50 || tail.readUInt32LE(at - 16) !== 0 || tail.readUInt32LE(at - 4) !== 1) throw new Error('Single-disk ZIP64 locator required');
    return { zip64Offset: u64(tail, at - 12), end: start + at - 20 };
  }
  throw new Error('Complete ZIP end record not found');
}
export function zip64End(bytes, end) {
  if (bytes.length !== 56 || bytes.readUInt32LE(0) !== 0x06064b50 || u64(bytes, 4) !== 44
    || bytes.readUInt32LE(16) || bytes.readUInt32LE(20) || u64(bytes, 24) !== u64(bytes, 32)) throw new Error('Bounded single-disk ZIP64 end required');
  return { count: u64(bytes, 32), size: u64(bytes, 40), offset: u64(bytes, 48), end };
}
export function zipDirectory(bytes, directory) {
  if (!Buffer.isBuffer(bytes) || directory.size !== bytes.length || !safe(directory.offset)
    || !safe(directory.end) || directory.offset + bytes.length > directory.end
    || !Number.isSafeInteger(directory.count) || directory.count < 1 || directory.count > 2000 || bytes.length > 2 * MiB) throw new Error('Bounded ZIP directory required');
  const entries = new Map();
  for (let at = 0; at < bytes.length;) {
    if (at + 46 > bytes.length || bytes.readUInt32LE(at) !== 0x02014b50) throw new Error('Malformed ZIP directory entry');
    const flags = bytes.readUInt16LE(at + 8), method = bytes.readUInt16LE(at + 10);
    const nameSize = bytes.readUInt16LE(at + 28), extraSize = bytes.readUInt16LE(at + 30), commentSize = bytes.readUInt16LE(at + 32);
    const end = at + 46 + nameSize + extraSize + commentSize;
    if (end > bytes.length || flags & ~0x0808 || ![0, 8].includes(method) || bytes.readUInt16LE(at + 34)) throw new Error('Unsupported or encrypted ZIP member');
    const name = bytes.subarray(at + 46, at + 46 + nameSize).toString('utf8');
    if (!/^[A-Za-z0-9_.\/-]+$/.test(name) || name.startsWith('/') || name.split('/').some(part => part === '..' || part === '.') || entries.has(name)) throw new Error('Unsafe or duplicate ZIP member');
    let compressed = bytes.readUInt32LE(at + 20), uncompressed = bytes.readUInt32LE(at + 24), offset = bytes.readUInt32LE(at + 42);
    if ([compressed, uncompressed, offset].includes(0xffffffff)) {
      let found = false;
      for (let e = at + 46 + nameSize; e + 4 <= end - commentSize;) {
        const id = bytes.readUInt16LE(e), length = bytes.readUInt16LE(e + 2); e += 4;
        if (e + length > end - commentSize) throw new Error('Truncated ZIP extra field');
        if (id === 1) {
          if (found) throw new Error('Duplicate ZIP64 sizes');
          found = true; let pos = e;
          const next = () => { if (pos + 8 > e + length) throw new Error('Missing ZIP64 size'); const n = u64(bytes, pos); pos += 8; return n; };
          if (uncompressed === 0xffffffff) uncompressed = next();
          if (compressed === 0xffffffff) compressed = next();
          if (offset === 0xffffffff) offset = next();
        }
        e += length;
      }
      if (!found) throw new Error('Missing ZIP64 extra field');
    }
    if (![compressed, uncompressed, offset].every(safe) || offset + 30 > directory.offset || compressed > 8 * 1024 ** 3 || uncompressed > 12 * 1024 ** 3) throw new Error('Unbounded ZIP member');
    entries.set(name, { name, flags, method, compressed, uncompressed, offset, crc32: bytes.readUInt32LE(at + 16) });
    at = end;
  }
  if (entries.size !== directory.count) throw new Error('ZIP entry count differs');
  return entries;
}
export function zipMemberOffset(header, entry, directoryOffset) {
  if (header.length < 30 || header.readUInt32LE(0) !== 0x04034b50 || header.readUInt16LE(6) !== entry.flags
    || header.readUInt16LE(8) !== entry.method) throw new Error('Local ZIP header differs');
  const nameSize = header.readUInt16LE(26), extraSize = header.readUInt16LE(28), length = 30 + nameSize + extraSize;
  if (length > header.length || header.subarray(30, 30 + nameSize).toString('utf8') !== entry.name
    || entry.offset + length + entry.compressed > directoryOffset) throw new Error('ZIP member range/name differs');
  return entry.offset + length;
}
export function decodeZipMember(compressed, entry) {
  if (!Buffer.isBuffer(compressed) || compressed.length !== entry.compressed || entry.uncompressed > 2 * MiB) throw new Error('Small complete metadata ZIP member required');
  const bytes = entry.method === 8 ? inflateRawSync(compressed, { maxOutputLength: 2 * MiB }) : compressed;
  let crc = 0xffffffff;
  for (const value of bytes) { crc ^= value; for (let bit = 0; bit < 8; bit++) crc = crc >>> 1 ^ (crc & 1 ? 0xedb88320 : 0); }
  if (bytes.length !== entry.uncompressed || ((crc ^ 0xffffffff) >>> 0) !== entry.crc32) throw new Error('ZIP metadata length/CRC differs');
  return bytes;
}

function realDirectory(filename) {
  if (fs.realpathSync(filename) !== filename || !fs.lstatSync(filename).isDirectory()) throw new Error('Real canonical ordinary directory required');
  return filename;
}
function write(root, name, bytes) {
  fs.writeFileSync(path.join(root, name), bytes, { flag: 'wx', mode: 0o600 });
}
function readSmall(root, name) {
  const filename = confinedAvbInput(root, name);
  if (fs.statSync(filename).size > 2 * MiB) throw new Error('Small evidence file required');
  return fs.readFileSync(filename);
}
function tokenRequest(url, token) {
  if (!url.startsWith('https://api.github.com/repos/lyanteo/vayu-miui-a10/')) throw new Error('Selected repository API required');
  return fetch(url, { redirect: 'manual', headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28' }, signal: AbortSignal.timeout(60000) });
}
async function api(member, token) {
  const response = await tokenRequest(`https://api.github.com/repos/lyanteo/vayu-miui-a10/${member}`, token);
  if (!response.ok) throw new Error(`Source GitHub API failed with HTTP ${response.status}`);
  const text = await response.text();
  if (text.length > 2 * MiB) throw new Error('Bounded GitHub API response required');
  return JSON.parse(text);
}
export function selectArtifact(list, expected) {
  const selected = list.artifacts?.filter(item => item.name === expected.name && !item.expired);
  if (list.total_count > 100 || selected?.length !== 1 || !Number.isSafeInteger(selected[0].id)
    || expected.id && selected[0].id !== expected.id || !safe(selected[0].size_in_bytes)
    || selected[0].size_in_bytes < 22 || selected[0].size_in_bytes > 8 * 1024 ** 3
    || selected[0].size_in_bytes !== expected.sizeInBytes
    || String(selected[0].workflow_run?.id) !== (expected.run ?? LIBLP_SOURCE.run)
    || selected[0].workflow_run?.head_sha !== (expected.commit ?? LIBLP_SOURCE.commit)) {
    throw new Error('One exact unexpired source artifact with pinned archive size, run and commit required');
  }
  return selected[0];
}
export async function rangeArchive(artifact, token, phase = 'artifact') {
  const total = artifact?.size_in_bytes;
  if (!Number.isSafeInteger(artifact?.id) || artifact.id <= 0 || !safe(total) || total < 22
    || total > 8 * 1024 ** 3 || !/^[a-z-]{1,40}$/.test(phase)) throw new Error('Authenticated bounded artifact ID and size_in_bytes required before any archive request');
  const redirect = await tokenRequest(`https://api.github.com/repos/lyanteo/vayu-miui-a10/actions/artifacts/${artifact.id}/zip`, token);
  if (redirect.status !== 302) { await redirect.body?.cancel(); throw new Error(`Artifact stage=${phase}/redirect artifact=${artifact.id} HTTP=${redirect.status}; GitHub signed artifact redirect required`); }
  const url = new URL(redirect.headers.get('location'));
  if (url.protocol !== 'https:' || !['.blob.core.windows.net', '.actions.githubusercontent.com'].some(suffix => url.hostname.endsWith(suffix))) throw new Error('GitHub artifact storage host required');
  const spans = [];
  const read = async (start, length, stage) => {
    // Azure documents absolute start-end ranges, not suffix ranges. The
    // authenticated GitHub archive size fixes every span before its request.
    if (!safe(start) || !Number.isSafeInteger(length) || length < 1 || length > 2 * MiB
      || start > total - length) throw new Error(`Artifact stage=${phase}/${stage} artifact=${artifact.id}; requested metadata span exceeds authenticated size`);
    const request = `bytes=${start}-${start + length - 1}`;
    const failure = (status, reason) => {
      const error = new Error(`Artifact range rejected: stage=${phase}/${stage} artifact=${artifact.id} HTTP=${status} requested=${request} archiveBytes=${total} reason=${reason}; full-archive fallback is forbidden`);
      error.rangeFailure = { stage: `${phase}/${stage}`, artifactId: artifact.id, httpStatus: status,
        requestedRange: request, authenticatedArchiveBytes: total, reason };
      return error;
    };
    let response;
    try { response = await fetch(url, { redirect: 'error', headers: { range: request, 'accept-encoding': 'identity' }, signal: AbortSignal.timeout(60000) }); }
    catch { throw failure('unavailable', 'transport-failure'); }
    const reject = async reason => { try { await response.body?.cancel(); } catch {} throw failure(response.status, reason); };
    const match = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(response.headers.get('content-range') ?? '');
    if (response.status !== 206) return reject('expected-206');
    if (!match) return reject('missing-or-malformed-content-range');
    const [first, last, size] = match.slice(1).map(Number);
    if (![first, last, size].every(safe) || size !== total) return reject('archive-size-differs-from-authenticated-metadata');
    if (first !== start || last !== start + length - 1) return reject('returned-span-differs');
    if (response.headers.get('content-length') !== String(length)) return reject('content-length-differs');
    if (response.headers.has('content-encoding') && response.headers.get('content-encoding') !== 'identity') return reject('encoded-range-forbidden');
    if (!response.body) return reject('missing-body');
    const chunks = []; let received = 0;
    const reader = response.body.getReader();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        received += value.length;
        if (received > length) throw failure(response.status, 'body-exceeds-requested-span');
        chunks.push(value);
      }
      if (received !== length) throw failure(response.status, 'truncated-body');
    } catch (error) {
      try { await reader.cancel(); } catch {}
      throw error.rangeFailure ? error : failure(response.status, 'body-transport-failure');
    } finally { reader.releaseLock(); }
    spans.push({ stage, requestedRange: request, httpStatus: response.status, bytes: received, archiveBytes: size });
    return { bytes: Buffer.concat(chunks), first };
  };
  const tail = await read(total - 22, 22, 'tail');
  let end = zipEnd(tail.bytes, tail.first, total);
  if (end.zip64LocatorOffset !== undefined) {
    const locator = await read(end.zip64LocatorOffset, 20, 'zip64-locator');
    end = zipEnd(Buffer.concat([locator.bytes, tail.bytes]), locator.first, total);
  }
  if (end.zip64Offset !== undefined) {
    if (end.zip64Offset + 56 !== end.end) throw new Error('Unexpected ZIP64 end layout');
    end = zip64End((await read(end.zip64Offset, 56, 'zip64-end')).bytes, end.zip64Offset);
  }
  if (!safe(end.size) || end.size <= 0 || end.size > 2 * MiB) throw new Error('Small bounded central directory required');
  const entries = zipDirectory((await read(end.offset, end.size, 'directory')).bytes, end);
  return { entries, transport: { artifactId: artifact.id, archiveBytes: total, method: 'bounded-absolute-http-ranges',
    archiveSizeSource: 'authenticated-github-artifact-size_in_bytes', spans,
    archiveTransportDigestVerified: false, logicalImageBytesDownloaded: 0 },
  member: async name => {
    // Callers cannot request even a tiny image member through this interface.
    if (!/^(?:partition-assembly|partition-manifest|source-integrity|boot-path)\.json$/.test(name)) throw new Error('Only named source report/manifest members may be requested');
    const entry = entries.get(name);
    if (!entry || entry.uncompressed > 2 * MiB || entry.compressed > 2 * MiB) throw new Error('Small metadata member required');
    const first = (await read(entry.offset, 30, `member-header:${name}`)).bytes;
    const headerSize = 30 + first.readUInt16LE(26) + first.readUInt16LE(28);
    if (headerSize > 131100 || entry.offset + headerSize + entry.compressed > end.offset) throw new Error('Bounded local ZIP header required');
    const header = (await read(entry.offset, headerSize, `member-header-complete:${name}`)).bytes;
    const offset = zipMemberOffset(header, entry, end.offset);
    return decodeZipMember((await read(offset, entry.compressed, `member-data:${name}`)).bytes, entry);
  } };
}

export function authenticateAllocationReport(reportBytes, integrityBytes) {
  // Establish report provenance before opening the separate component archive.
  // Independent manifest identity remains mandatory in authenticateAllocationPair.
  for (const bytes of [reportBytes, integrityBytes]) {
    if (!Buffer.isBuffer(bytes) || bytes.length > 2 * MiB) throw new Error('Bounded report/integrity bytes required');
  }
  if (sha(reportBytes) !== LIBLP_SOURCE.reportSha256 || sha(integrityBytes) !== LIBLP_SOURCE.integritySha256) {
    throw new Error('Exact allocation report and integrity SHA-256 required before component ranges');
  }
  validateAllocationReport(JSON.parse(reportBytes));
}

async function prepare(input) {
  const token = process.env.GH_TOKEN;
  if (!token) throw new Error('Read-only Actions token required');
  const run = await api(`actions/runs/${input.run}`, token); validateAllocationRun(run);
  const list = await api(`actions/runs/${input.run}/artifacts?per_page=100`, token);
  const reports = await rangeArchive(selectArtifact(list, LIBLP_SOURCE.reportsArtifact), token, 'allocation-reports');
  if (!same([...reports.entries.keys()].sort(), ['logical-avb-allocation.json', 'partition-assembly.json', 'source-integrity.json', 'summary.md'].sort())) throw new Error('Exact allocation report ZIP inventory required');
  const reportBytes = await reports.member('partition-assembly.json');
  const integrityBytes = await reports.member('source-integrity.json');
  authenticateAllocationReport(reportBytes, integrityBytes);
  const components = await rangeArchive(selectArtifact(list, LIBLP_SOURCE.componentsArtifact), token, 'allocation-components');
  if (!same([...components.entries.keys()].sort(), [...LOGICAL.map(name => `${name}.img`), 'partition-manifest.json'].sort())) throw new Error('Exact component ZIP inventory required');
  for (const name of LOGICAL) if (components.entries.get(`${name}.img`).uncompressed !== ALLOCATION_PINS.images[name].bytes) throw new Error('Source component ZIP declaration differs');
  const manifestBytes = await components.member('partition-manifest.json');
  authenticateAllocationPair(reportBytes, manifestBytes, integrityBytes);
  const stockList = await api(`actions/runs/${CANDIDATE_PINS.layout.run}/artifacts?per_page=100`, token);
  const stock = await rangeArchive(selectArtifact(stockList, LIBLP_STOCK_ARTIFACT), token, 'stock-layout');
  const stockBytes = await stock.member('boot-path.json'); validateStockReport(stockBytes);
  // No files or native/build tools are touched until all source evidence passes.
  const root = path.join(project, 'logical-liblp-audit-input'); fs.mkdirSync(root);
  write(root, 'partition-assembly.json', reportBytes); write(root, 'partition-manifest.json', manifestBytes);
  write(root, 'source-integrity.json', integrityBytes); write(root, 'boot-path.json', stockBytes);
  write(root, 'provenance.json', JSON.stringify({ allocationRun: { id: run.id, status: run.status, conclusion: run.conclusion,
    head_sha: run.head_sha, repository: { full_name: run.repository.full_name }, path: run.path, event: run.event },
  artifactReads: [reports.transport, components.transport, stock.transport], componentManifestIndependentlyRead: true,
  reportSha256: sha(reportBytes), manifestSha256: sha(manifestBytes), integritySha256: sha(integrityBytes) }, null, 2));
}

export function nativeContract(images) {
  if (images.length !== 5 || !same(images.map(item => item.name), LOGICAL)
    || images.some(item => Object.keys(LIBLP_SOURCE.measured[item.name]).some(key => item[key] !== LIBLP_SOURCE.measured[item.name][key])
      || item.sha256 !== ALLOCATION_PINS.images[item.name].sha256 || !hash(item.preservedPrefixSha256))) throw new Error('Authenticated actual five-image numeric contract required');
  return `logical-liblp-audit-v1\n${LIBLP_SOURCE.run} ${LIBLP_SOURCE.commit} ${LIBLP_SOURCE.reportSha256}\n`
    + `${ALLOCATION_LAYOUT.superBytes} ${ALLOCATION_LAYOUT.proposedGroupLimitBytes} ${ALLOCATION_LAYOUT.metadataReserveBytes}\n`
    + images.map(item => `${item.name} ${item.bytes} ${item.dataBytes} ${item.partitionSizeBytes} ${item.sha256} ${item.preservedPrefixSha256}`).join('\n')
    + `\n${LIBLP_SCENARIOS.length}\n` + LIBLP_SCENARIOS.map(s => `${s.metadataMaxBytes} ${s.metadataSlots} ${s.alignmentBytes} ${s.alignmentOffsetBytes} ${s.logicalBlockBytes}`).join('\n') + '\n';
}
export function validateNativeReport(report) {
  if (report?.schema !== 1 || report.allocatorRevision !== LIBLP_PINS.core.revision
    || report.allocationRun !== LIBLP_SOURCE.run || report.allocationReportSha256 !== LIBLP_SOURCE.reportSha256
    || report.logicalImagePayloadsRead !== false || report.hardwareGeometryValidated !== false
    || report.finalPartitionAllocationValidated !== false || report.scenarios?.length !== LIBLP_SCENARIOS.length) throw new Error('Actual native liblp identity, scope and complete scenario output required');
  const checks = ['builderAllocated', 'groupLimitVerified', 'extentsVerified', 'alignmentVerified', 'nonoverlapVerified',
    'slackVerified', 'compactReadbackVerified', 'allSlotsReadbackVerified', 'publicReadMetadataReadbackVerified', 'importExportVerified',
    'groupOverflowRejected', 'physicalOverflowRejected', 'invalidSlotRejected', 'corruptMetadataRejected',
    'corruptGeometryRejected', 'primaryMetadataFallbackVerified', 'primaryGeometryFallbackVerified', 'independentRegularFilesVerified'];
  for (const [index, scenario] of report.scenarios.entries()) {
    const rawSlots = Array.from({ length: LIBLP_SCENARIOS[index].metadataSlots }, (_, slot) => slot);
    const publicSlots = rawSlots.filter(slot => slot < LIBLP_PUBLIC_METADATA_SLOT_LIMIT);
    if (!same(scenario.assumptions, LIBLP_SCENARIOS[index]) || checks.some(key => scenario[key] !== true)
      || scenario.publicReadMetadataSlotLimit !== LIBLP_PUBLIC_METADATA_SLOT_LIMIT
      || !same(scenario.rawMetadataReadbackSlots, rawSlots) || !same(scenario.publicReadMetadataSlots, publicSlots)
      || !same(scenario.publicReadMetadataUnsupportedSlots, rawSlots.filter(slot => slot >= LIBLP_PUBLIC_METADATA_SLOT_LIMIT))
      || scenario.usedBytes !== LIBLP_SOURCE.totalPartitionBytes || scenario.groupSlackBytes !== LIBLP_SOURCE.groupSlackBytes
      || !safe(scenario.firstLogicalByte) || scenario.firstLogicalByte < 12288 || scenario.firstLogicalByte > ALLOCATION_LAYOUT.metadataReserveBytes
      || !safe(scenario.rawPhysicalSlackBytes) || !safe(scenario.allocatableFreeRegionBytes)
      || scenario.allocatableFreeRegionBytes > scenario.rawPhysicalSlackBytes
      || !safe(scenario.allocatedFileBytes) || scenario.allocatedFileBytes > 16 * MiB
      || scenario.logicalFileBytes !== ALLOCATION_LAYOUT.superBytes || !Array.isArray(scenario.extents) || scenario.extents.length < 5
      || !Array.isArray(scenario.metadataCopies) || scenario.metadataCopies.length !== LIBLP_SCENARIOS[index].metadataSlots * 2) throw new Error(`Incomplete or failed actual native scenario ${index}`);
  }
  return report;
}

export function describeNativeCommandResult(result, timeout) {
  const stdout = result.stdout ?? '', stderr = result.stderr ?? '';
  const stream = text => ({ bytes: Buffer.byteLength(text), sha256: sha(text) });
  return { exit: result.status ?? null, signal: result.signal ?? null, error: result.error?.code ?? null,
    timeoutMilliseconds: timeout, timedOut: result.error?.code === 'ETIMEDOUT', stdout: stream(stdout), stderr: stream(stderr),
    diagnostics: `${stdout}${stderr}`.split('\n').filter(line => /fatal error:|error:|undefined reference|CMake Error|FAILED:|Check failed:/.test(line))
      .slice(0, 12).map(line => line.slice(0, 1600)) };
}
function command(program, args, cwd, evidence, label, timeout = 600000) {
  requireLiblpRunner(); requiredLiblpInput();
  const result = spawnSync(program, args, { cwd, encoding: 'utf8', timeout, maxBuffer: 32 * MiB,
    env: { ...process.env, GH_TOKEN: '', GITHUB_TOKEN: '', GIT_TERMINAL_PROMPT: '0' } });
  const output = `${result.stdout ?? ''}${result.stderr ?? ''}`;
  const details = describeNativeCommandResult(result, timeout);
  write(evidence, `${label}.log`, output);
  if (label === 'native-controls') {
    write(evidence, `${label}.stdout.log`, result.stdout ?? '');
    write(evidence, `${label}.stderr.log`, result.stderr ?? '');
  }
  write(evidence, `${label}.command.json`, JSON.stringify({ program, args, ...details }, null, 2));
  if (result.error || result.status !== 0 || result.signal) {
    const reason = [`exit ${details.exit}`, details.signal && `signal ${details.signal}`, details.error && `spawn error ${details.error}`].filter(Boolean).join(', ');
    const error = new Error(`Native source/provider/build stage ${label} failed: ${reason}${details.diagnostics.length ? `\n${details.diagnostics.join('\n')}` : ''}`);
    error.stage = label; error.diagnostics = details.diagnostics; error.commandFailure = { stage: label, ...details }; throw error;
  }
  return result.stdout;
}
function sourceCheck(aosp, evidence, label) {
  const result = {};
  for (const [name, pin] of Object.entries(LIBLP_PINS).filter(([name]) => name !== 'schema')) {
    const root = realDirectory(path.join(aosp, name));
    const git = args => command('git', ['-c', 'credential.helper=', ...args], root, evidence,
      `${label}-${name}-${args[0]}-${args[1] === 'HEAD^{tree}' ? 'tree' : args[1] === 'HEAD' ? 'head' : 'worktree'}`);
    if (git(['rev-parse', 'HEAD']).trim() !== pin.revision
      || git(['rev-parse', 'HEAD^{tree}']).trim() !== pin.tree || git(['status', '--porcelain', '--untracked-files=all']).trim()) throw new Error(`Pinned complete AOSP tree differs: ${name}`);
    const anchors = {};
    for (const [member, expected] of Object.entries(pin.anchors)) {
      const actual = sha(fs.readFileSync(confinedAvbInput(root, member)));
      if (actual !== expected) throw new Error(`AOSP critical SHA-256 anchor differs: ${name}/${member}`);
      anchors[member] = actual;
    }
    result[name] = { revision: pin.revision, tree: pin.tree, anchors };
  }
  return result;
}
function compiledSources(build, aosp) {
  const records = JSON.parse(fs.readFileSync(path.join(build, 'compile_commands.json')));
  return records.map(item => {
    const filename = path.resolve(item.file);
    const parent = Object.entries({ core: path.join(aosp, 'core'), extras: path.join(aosp, 'extras'),
      fmtlib: path.join(aosp, 'fmtlib'), boringssl: path.join(aosp, 'boringssl'), harness: sourceRoot }).find(([, root]) => filename.startsWith(`${root}/`));
    if (!parent) throw new Error('Unexpected generated or external native source provider');
    const [provider, root] = parent, member = path.relative(root, filename);
    return { provider, member, sha256: sha(fs.readFileSync(confinedAvbInput(root, member))) };
  });
}
async function audit() {
  const input = realDirectory(path.join(project, 'logical-liblp-audit-input'));
  const bytes = Object.fromEntries(['partition-assembly.json', 'partition-manifest.json', 'source-integrity.json', 'boot-path.json', 'provenance.json'].map(name => [name, readSmall(input, name)]));
  const authenticated = authenticateAllocationPair(bytes['partition-assembly.json'], bytes['partition-manifest.json'], bytes['source-integrity.json']);
  const stock = validateStockReport(bytes['boot-path.json']), provenance = JSON.parse(bytes['provenance.json']);
  validateAllocationRun(provenance.allocationRun);
  if (provenance.componentManifestIndependentlyRead !== true || provenance.manifestSha256 !== LIBLP_SOURCE.reportSha256) throw new Error('Independent component manifest provenance required');
  const reports = path.join(project, 'logical-liblp-audit-reports'), evidence = path.join(project, 'logical-liblp-audit-evidence');
  fs.mkdirSync(reports); fs.mkdirSync(evidence);
  let stage = 'native-source-fetch', native, failure, work, before, binarySha256, compiled, integrityAttempted = false;
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA, target: 'vayu', android: '10',
    ...LIBLP_CLOSED_GATES, source: { allocation: LIBLP_SOURCE, stock, provenance }, sourcePins: LIBLP_PINS,
    nativeLiblpControlBuilt: false, nativeLiblpControlExecuted: false, assumedGeometryAllocationValidated: false,
    sourceFilesUnchanged: false, sourceReportAndManifestUnchanged: false, blockers: [...LIBLP_BLOCKERS] };
  try {
    work = fs.mkdtempSync(path.join(realDirectory(process.env.RUNNER_TEMP), 'vayu-logical-liblp-audit-'));
    const aosp = path.join(work, 'aosp'); fs.mkdirSync(aosp);
    for (const [name, pin] of Object.entries(LIBLP_PINS).filter(([name]) => name !== 'schema')) {
      const root = path.join(aosp, name);
      command('git', ['init', '--quiet', root], work, evidence, `init-${name}`);
      command('git', ['-c', 'credential.helper=', '-c', 'http.version=HTTP/1.1', 'fetch', '--no-tags', '--depth=1', pin.repository, pin.revision], root, evidence, `fetch-${name}`);
      command('git', ['checkout', '--detach', '--quiet', pin.revision], root, evidence, `checkout-${name}`);
    }
    before = sourceCheck(aosp, evidence, 'before');
    write(evidence, 'source-anchors-before.json', JSON.stringify(before, null, 2));
    stage = 'native-configure';
    const build = path.join(work, 'build');
    command('cmake', ['-S', sourceRoot, '-B', build, '-G', 'Ninja', `-DAOSP_ROOT=${aosp}`,
      '-DCMAKE_BUILD_TYPE=RelWithDebInfo', '-DCMAKE_C_COMPILER=clang', '-DCMAKE_CXX_COMPILER=clang++'], work, evidence, 'configure');
    compiled = compiledSources(build, aosp); write(evidence, 'compiled-sources-before.json', JSON.stringify(compiled, null, 2));
    stage = 'native-build'; command('cmake', ['--build', build, '--verbose', '--parallel', '2'], work, evidence, 'build');
    report.nativeLiblpControlBuilt = true;
    const binary = confinedAvbInput(build, 'logical-liblp-audit'); binarySha256 = sha(fs.readFileSync(binary));
    command('ldd', [binary], work, evidence, 'native-shared-providers');
    command('dpkg-query', ['-W', 'clang', 'cmake', 'ninja-build', 'zlib1g-dev'], work, evidence, 'host-package-versions');
    stage = 'native-execution';
    const fixture = path.join(work, 'fixture'); fs.mkdirSync(fixture);
    write(fixture, 'contract.txt', nativeContract(authenticated.images));
    const stdout = command(binary, [], fixture, evidence, 'native-controls', 120000);
    report.nativeLiblpControlExecuted = true;
    native = validateNativeReport(JSON.parse(stdout));
    stage = 'source-integrity';
    integrityAttempted = true;
    const after = sourceCheck(aosp, evidence, 'after');
    write(evidence, 'source-anchors-after.json', JSON.stringify(after, null, 2));
    const compiledAfter = compiledSources(build, aosp);
    if (!same(before, after) || !same(compiled, compiledAfter) || sha(fs.readFileSync(binary)) !== binarySha256) throw new Error('AOSP sources, compile inputs or native binary changed');
    report.sourceFilesUnchanged = true;
    report.assumedGeometryAllocationValidated = true;
  } catch (error) {
    failure = error;
    report.status = 'blocked-native-liblp-control-incomplete'; report.blockedAtStage = error.stage ?? stage;
    report.error = error.message.slice(0, 4000); report.providerBuildBlockers = error.diagnostics ?? [];
    if (error.commandFailure) report.commandFailure = error.commandFailure;
  } finally {
    if (before && !integrityAttempted) {
      try {
        const aosp = path.join(work, 'aosp'), after = sourceCheck(aosp, evidence, 'after-failure');
        write(evidence, 'source-anchors-after-failure.json', JSON.stringify(after, null, 2));
        report.sourceFilesUnchanged = same(before, after) && (!compiled || same(compiled, compiledSources(path.join(work, 'build'), aosp)));
      } catch (error) { report.sourceIntegrityError = error.message.slice(0, 2000); }
    }
    // Keep existing build/metadata evidence even when a native control fails.
    // slots-*.bin are sparse 9.1 GB runner-only fixtures and are never uploaded.
    if (work) for (const [directory, names] of [
      ['build', ['compile_commands.json', 'native-link.map', 'CMakeCache.txt', 'logical-liblp-audit']],
      ['fixture', ['contract.txt', ...LIBLP_SCENARIOS.flatMap((_, i) => [`metadata-prefix-${i}.bin`, `compact-${i}.bin`])]],
    ]) for (const name of names) {
      const root = path.join(work, directory);
      if (!fs.existsSync(path.join(root, name))) continue;
      try { fs.copyFileSync(confinedAvbInput(root, name), path.join(evidence, name), fs.constants.COPYFILE_EXCL); }
      catch (error) { report.evidenceRetentionError ??= error.message.slice(0, 1000); failure ??= error; }
    }
    const unchanged = Object.entries(bytes).every(([name, original]) => { try { return readSmall(input, name).equals(original); } catch { return false; } });
    report.sourceReportAndManifestUnchanged = unchanged;
    if (!unchanged) { failure ??= new Error('Allocation source evidence changed'); report.status = 'blocked-source-evidence-changed'; report.assumedGeometryAllocationValidated = false; }
    report.nativeBinarySha256 = binarySha256 ?? null; report.native = native ?? null;
    if (failure) {
      report.status ??= 'blocked-native-liblp-control-incomplete';
      report.assumedGeometryAllocationValidated = false;
      report.error ??= failure.message.slice(0, 4000);
    }
    report.status ??= 'native-liblp-assumed-geometry-controls-passed-stock-geometry-unproved';
    write(reports, 'logical-liblp-audit.json', JSON.stringify(report, null, 2));
    write(reports, 'summary.md', `# Native liblp diagnostic allocation — DO NOT FLASH\n\n${failure ? `Blocked at ${report.blockedAtStage ?? stage}: ${failure.message.slice(0, 1600)}`
      : `Actual AOSP liblp allocated the authenticated five sizes in ${native.scenarios.length} explicitly assumed geometries; serialization, independent ordinary-file readback and native negative controls passed.`}\n\n`
      + `Source allocation: ${LIBLP_SOURCE.run}, SHA-256 ${LIBLP_SOURCE.reportSha256}. No logical image payload was read.\n\n`
      + LIBLP_BLOCKERS.map(item => `- ${item}`).join('\n') + '\n');
  }
  if (failure) throw failure;
}

export async function main() {
  requireLiblpRunner(); const input = requiredLiblpInput(); // Before scratch, API, report writes or build/native tools.
  realDirectory(project); realDirectory(process.env.RUNNER_TEMP);
  if (process.argv[2] === 'prepare') {
    try { return await prepare(input); }
    catch (error) {
      const reports = path.join(project, 'logical-liblp-audit-reports'); fs.mkdirSync(reports);
      write(reports, 'logical-liblp-audit.json', JSON.stringify({ schema: 1, run: process.env.GITHUB_RUN_ID,
        commit: process.env.GITHUB_SHA, target: 'vayu', android: '10', ...LIBLP_CLOSED_GATES,
        status: 'blocked-source-provenance-before-native-build', error: error.message.slice(0, 2000),
        rangeFailure: error.rangeFailure ?? null,
        nativeLiblpControlBuilt: false, nativeLiblpControlExecuted: false, assumedGeometryAllocationValidated: false,
        source: LIBLP_SOURCE, blockers: [...LIBLP_BLOCKERS] }, null, 2));
      write(reports, 'summary.md', `# Native liblp diagnostic allocation — DO NOT FLASH\n\nSource provenance blocked before native tools: ${error.message.slice(0, 1000)}\n\n`
        + LIBLP_BLOCKERS.map(item => `- ${item}`).join('\n') + '\n');
      throw error;
    }
  }
  if (process.argv[2] === 'audit') return audit();
  throw new Error('Use prepare then audit with both required allocation inputs; no local native execution mode exists');
}
if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
