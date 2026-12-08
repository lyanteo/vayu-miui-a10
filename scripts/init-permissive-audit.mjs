import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { gzipSync, gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash } from './cache.mjs';
import { extractMember } from './native-audit.mjs';
import { bootHeader, cpioEntries } from './layout-audit.mjs';
import { splitBootV2, embeddedKernelConfig } from './build-boot-candidate.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const reports = path.join(project, 'init-permissive-reports');
const evidence = path.join(project, 'init-permissive-evidence');
const sourceCache = path.join(project, 'init-permissive-source-cache');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = value => `0x${value.toString(16)}`;
const signed = (value, bits) => value >= 2 ** (bits - 1) ? value - 2 ** bits : value;
const mask = (word, bits, expected) => ((word & bits) >>> 0) === expected;
const markers = ['androidboot.selinux', 'permissive', 'selinux_setup', 'second_stage',
  '/system/bin/init', '/proc/cmdline', 'security_setenforce(%s) failed'];

export const INPUTS = Object.freeze({
  profileRun: '47998854348', bootRun: '48000222985', layoutRun: '47996562939',
  donor: { device: 'raphael', android: '10', version: 'V12.0.6.0.QFKMIXM', md5: '07255317488e52a0962470a8e2622475',
    bytes: 771760, sha256: '9b3598d47639fdbb37277036450a0be9f715ae0071863c1a32714adc6751a069' },
  base: { device: 'vayu', android: '11', version: 'V12.0.6.0.RJUMIXM', md5: 'eccd7da42b35f027c314b508d4675e31',
    bytes: 1778624, sha256: '8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f' },
});

const core = 'https://android.googlesource.com/platform/system/core';
const q = '5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7';
const r = '6072de17cd812daf238092695f26a552d3122f8c';
const linux = 'bebc6082da0a9f5d47a1ea2edc099bf671058bd4';
export const REFERENCES = [
  { id: 'a10-selinux', repository: core, revision: q, member: 'init/selinux.cpp', sha256: 'd43ef97f27a60d3249da52d302163f069a4c6d09b24ecbaba4e4689ce48d15f0', match: /StatusFromCmdline|ALLOW_PERMISSIVE_SELINUX|security_getenforce|security_setenforce|LoadPolicy\(|SetupSelinux|second_stage/ },
  { id: 'a10-main', repository: core, revision: q, member: 'init/main.cpp', sha256: '6213d3a0d941e0e584025a65d04f796586eccd49392e8ae321ca56585d2d687d', match: /selinux_setup|SetupSelinux|FirstStageMain/ },
  { id: 'a10-build', repository: core, revision: q, member: 'init/Android.bp', sha256: 'c925c25f7a7dd4311a49da48c051dd784277bc53df18281cc2aa4227e9a6611e', match: /debuggable|ALLOW_PERMISSIVE_SELINUX/ },
  { id: 'a10-cmdline', repository: core, revision: q, member: 'init/util.cpp', sha256: '3f8043b6ba6ba401b2d0e377505e8b3a95329f86a6cac419e8491ba22c3b9fe6', match: /import_kernel_cmdline|\/proc\/cmdline|callback\(/ },
  { id: 'a11-first-stage', repository: core, revision: r, member: 'init/first_stage_init.cpp', sha256: 'ec2f56c1c0a89630adc33a094604b9d33850b11d03e9ade48af89197ce71877e', match: /DoFirstStageMount|const char\* path|selinux_setup|execv\(/ },
  { id: 'a10-setenforce', repository: 'https://android.googlesource.com/platform/external/selinux', revision: 'c4d3d93c335fbcd34b589b008ee27e5a2a590a43', member: 'libselinux/src/setenforce.c', sha256: '2d1cb3aa5cca5f5b3d443fbfb172ab6361a669544211ddf3cebd66f7c624b92c', match: /security_setenforce|enforce|snprintf\(buf|write\(/ },
  { id: 'linux-kconfig', repository: 'https://github.com/torvalds/linux', revision: linux, member: 'security/selinux/Kconfig', sha256: 'c1c4f21d2be4e909002674d5f70f85cbcce0c2647ab1912a8fe793a24c929777', match: /config SECURITY_SELINUX|selinux=|enforcing=|toggle|permissive mode/ },
  { id: 'linux-enforce', repository: 'https://github.com/torvalds/linux', revision: linux, member: 'security/selinux/selinuxfs.c', sha256: 'ebdfd29746ec645c5fc1a3919e4731ae037331a7c96d20333717fb3b667387ca', match: /CONFIG_SECURITY_SELINUX_DEVELOP|sel_write_enforce|SECURITY__SETENFORCE|selinux_enforcing = new_value/ },
];

const RETRYABLE_STATUS = status => status === 429 || (status >= 500 && status <= 599);
const MAX_SOURCE_BYTES = 1024 * 1024;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const SOURCE_ATTEMPTS = 3;
const MAX_RETRY_DELAY_MS = 2000;
const LINUX_GITILES = 'https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux';

export function sourceReferenceCacheKey(references = REFERENCES) {
  const pinned = references.map(({ id, repository, revision, member, sha256 }) => ({ id, repository, revision, member, sha256 }))
    .sort((left, right) => left.id.localeCompare(right.id));
  return `vayu-init-source-v1-${hash(Buffer.from(JSON.stringify(pinned)))}`;
}

export function sourceReferenceEndpoints(reference) {
  const gitiles = reference.repository.includes('googlesource.com');
  const linuxReference = reference.repository === 'https://github.com/torvalds/linux'
    && /^security\/selinux\/[A-Za-z0-9_.-]+$/.test(reference.member);
  const endpoints = [{ url: gitiles
    ? `${reference.repository}/+/${reference.revision}/${reference.member}?format=TEXT`
    : `https://raw.githubusercontent.com/torvalds/linux/${reference.revision}/${reference.member}`,
  encoding: gitiles ? 'base64' : 'utf8', source: gitiles ? 'pinned-gitiles' : 'pinned-raw-github' }];
  if (linuxReference) endpoints.push({
    url: `${LINUX_GITILES}/+/${reference.revision}/${reference.member}?format=TEXT`,
    encoding: 'base64', source: 'pinned-kernel-gitiles-mirror',
  });
  return endpoints;
}

function retryDelay(response, attempt) {
  const header = response?.headers?.get?.('retry-after');
  let requested;
  if (header) {
    const seconds = Number(header);
    requested = Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : Date.parse(header) - Date.now();
  }
  if (!Number.isFinite(requested) || requested < 0) requested = 250 * 2 ** (attempt - 1);
  return Math.min(MAX_RETRY_DELAY_MS, Math.floor(requested));
}

function readVerifiedSourceCache(reference, directory) {
  if (!directory) return null;
  const filename = path.join(directory, `${reference.id}-${reference.sha256}.source`);
  try {
    const info = fs.lstatSync(filename);
    if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_SOURCE_BYTES) return null;
    const bytes = fs.readFileSync(filename);
    return hash(bytes) === reference.sha256 ? bytes : null;
  } catch { return null; }
}

function writeVerifiedSourceCache(reference, directory, bytes) {
  if (!directory) return false;
  fs.mkdirSync(directory, { recursive: true });
  const filename = path.join(directory, `${reference.id}-${reference.sha256}.source`);
  const temporary = path.join(directory, `.${reference.id}-${randomUUID()}.partial`);
  try {
    fs.writeFileSync(temporary, bytes, { flag: 'wx', mode: 0o600 });
    fs.renameSync(temporary, filename);
    return true;
  } finally {
    try { fs.unlinkSync(temporary); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}

async function responseBytes(response, endpoint, reference) {
  const declared = Number(response.headers?.get?.('content-length'));
  if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) throw new Error(`Source response exceeds limit: ${reference.id}`);
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body ?? []) {
    length += chunk.length;
    if (length > MAX_RESPONSE_BYTES) throw new Error(`Source response exceeds limit: ${reference.id}`);
    chunks.push(Buffer.from(chunk));
  }
  const payload = Buffer.concat(chunks);
  let bytes = payload;
  if (endpoint.encoding === 'base64') {
    const encoded = payload.toString('utf8').replace(/\s/g, '');
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
      throw new Error(`Invalid source base64 encoding: ${reference.id}`);
    }
    bytes = Buffer.from(encoded, 'base64');
  }
  if (bytes.length > MAX_SOURCE_BYTES) throw new Error(`Pinned source exceeds limit: ${reference.id}`);
  if (hash(bytes) !== reference.sha256) throw new Error(`Pinned source checksum differs: ${reference.id}`);
  return bytes;
}

export async function fetchSourceReference(reference, { fetchImpl = fetch, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  cacheDirectory = null } = {}) {
  if (!/^[a-z0-9-]+$/.test(reference.id) || !/^[a-f0-9]{64}$/.test(reference.sha256)
    || !/^[a-f0-9]{40}$/.test(reference.revision) || !/^[A-Za-z0-9_./-]+$/.test(reference.member)
    || reference.member.startsWith('/') || reference.member.split('/').includes('..')
    || ![core, 'https://android.googlesource.com/platform/external/selinux', 'https://github.com/torvalds/linux'].includes(reference.repository)) {
    throw new Error('Invalid pinned source reference');
  }
  const cached = readVerifiedSourceCache(reference, cacheDirectory);
  if (cached) return { bytes: cached, retrieval: { source: 'checksum-verified-runner-cache', url: null, attempts: [] } };

  const attempts = [];
  for (const endpoint of sourceReferenceEndpoints(reference)) {
    for (let attempt = 1; attempt <= SOURCE_ATTEMPTS; attempt++) {
      let response;
      try {
        response = await fetchImpl(endpoint.url, { signal: AbortSignal.timeout(60000) });
      } catch (error) {
        attempts.push({ source: endpoint.source, attempt, networkError: error.name ?? 'Error' });
        if (attempt < SOURCE_ATTEMPTS) {
          await sleep(250 * 2 ** (attempt - 1));
          continue;
        }
        break;
      }
      attempts.push({ source: endpoint.source, attempt, status: response.status });
      if (!response.ok) {
        await response.body?.cancel?.().catch(() => {});
        if (RETRYABLE_STATUS(response.status) && attempt < SOURCE_ATTEMPTS) {
          await sleep(retryDelay(response, attempt));
          continue;
        }
        break;
      }
      // Successful HTTP with wrong bytes is an integrity failure, not a reason
      // to silently select another mirror or retry until a checksum happens to fit.
      const bytes = await responseBytes(response, endpoint, reference);
      writeVerifiedSourceCache(reference, cacheDirectory, bytes);
      return { bytes, retrieval: { source: endpoint.source, url: endpoint.url, attempts } };
    }
  }
  const detail = attempts.map(item => `${item.source}#${item.attempt}:${item.status ?? item.networkError}`).join(', ');
  throw new Error(`Pinned source unavailable: ${reference.id} (${detail})`);
}

function safeInteger(value, description) {
  if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`Unsafe ${description}`);
  return Number(value);
}

function bounded(bytes, offset, size, description) {
  if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(size) || offset < 0 || size < 0
    || offset > bytes.length || size > bytes.length - offset) throw new Error(`Truncated ${description}`);
  return bytes.subarray(offset, offset + size);
}

function cstring(bytes, offset) {
  if (offset < 0 || offset >= bytes.length) throw new Error('String offset out of bounds');
  const end = bytes.indexOf(0, offset);
  if (end < 0) throw new Error('Unterminated ELF string');
  return bytes.subarray(offset, end).toString('utf8');
}

// Deliberately limited to the two fixed AArch64 sources. No target ELF is loaded.
export function parseElf64(bytes) {
  bounded(bytes, 0, 64, 'ELF header');
  if (bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[4] !== 2 || bytes[5] !== 1
    || bytes[6] !== 1 || bytes.readUInt16LE(18) !== 183 || ![2, 3].includes(bytes.readUInt16LE(16))
    || bytes.readUInt16LE(52) !== 64) throw new Error('Expected little-endian AArch64 ELF64 executable/PIE');
  const u64 = (offset, name) => safeInteger(bytes.readBigUInt64LE(offset), name);
  const phoff = u64(32, 'program header offset');
  const shoff = u64(40, 'section header offset');
  const phsize = bytes.readUInt16LE(54), phnum = bytes.readUInt16LE(56);
  const shsize = bytes.readUInt16LE(58), shnum = bytes.readUInt16LE(60), shstr = bytes.readUInt16LE(62);
  if (phsize !== 56 || shsize !== 64 || !phnum || phnum === 0xffff || !shnum || shstr >= shnum) throw new Error('Unsupported ELF header tables');
  bounded(bytes, phoff, phsize * phnum, 'program header table');
  bounded(bytes, shoff, shsize * shnum, 'section header table');
  const segments = Array.from({ length: phnum }, (_, index) => {
    const p = phoff + index * phsize;
    const item = { type: bytes.readUInt32LE(p), flags: bytes.readUInt32LE(p + 4),
      offset: u64(p + 8, 'segment offset'), address: u64(p + 16, 'segment address'),
      fileSize: u64(p + 32, 'segment file size'), memorySize: u64(p + 40, 'segment memory size') };
    bounded(bytes, item.offset, item.fileSize, 'ELF segment');
    if (item.fileSize > item.memorySize || !Number.isSafeInteger(item.address + item.memorySize)) throw new Error('Invalid ELF segment range');
    return item;
  });
  const sections = Array.from({ length: shnum }, (_, index) => {
    const p = shoff + index * shsize;
    const item = { index, nameOffset: bytes.readUInt32LE(p), type: bytes.readUInt32LE(p + 4),
      flags: u64(p + 8, 'section flags'), address: u64(p + 16, 'section address'),
      offset: u64(p + 24, 'section offset'), size: u64(p + 32, 'section size'),
      link: bytes.readUInt32LE(p + 40), entrySize: u64(p + 56, 'section entry size') };
    if (item.type !== 8) bounded(bytes, item.offset, item.size, 'ELF section');
    if (!Number.isSafeInteger(item.address + item.size)) throw new Error('Invalid ELF section range');
    return item;
  });
  if (sections[shstr].type !== 3) throw new Error('Section-name table is not STRTAB');
  const names = bytes.subarray(sections[shstr].offset, sections[shstr].offset + sections[shstr].size);
  for (const section of sections) section.name = cstring(names, section.nameOffset);
  const loads = segments.filter(item => item.type === 1);
  const offsetFor = (address, size = 1) => {
    if (!Number.isSafeInteger(address) || !Number.isSafeInteger(size) || size < 1 || address < 0) return null;
    const found = loads.filter(item => address >= item.address && size <= item.fileSize - (address - item.address));
    if (found.length > 1) throw new Error('Ambiguous ELF virtual address mapping');
    return found.length ? found[0].offset + address - found[0].address : null;
  };
  const executable = sections.filter(item => (item.flags & 4) && item.size);
  for (const section of executable) {
    if (section.type !== 1 || section.address % 4 || section.size % 4
      || offsetFor(section.address, section.size) !== section.offset
      || !loads.some(item => (item.flags & 1) && section.address >= item.address
        && section.address + section.size <= item.address + item.fileSize)) throw new Error('Invalid executable section mapping');
  }
  if (!executable.length) throw new Error('No executable sections');
  const symbolTables = new Map();
  for (const section of sections.filter(item => [2, 11].includes(item.type))) {
    const strings = sections[section.link];
    if (section.entrySize !== 24 || section.size % 24 || strings?.type !== 3) throw new Error('Invalid ELF symbol table');
    const text = bytes.subarray(strings.offset, strings.offset + strings.size);
    symbolTables.set(section.index, Array.from({ length: section.size / 24 }, (_, index) => {
      const p = section.offset + index * 24;
      return { index, name: cstring(text, bytes.readUInt32LE(p)), type: bytes[p + 4] & 15,
        section: bytes.readUInt16LE(p + 6), value: u64(p + 8, 'symbol value'), size: u64(p + 16, 'symbol size') };
    }));
  }
  const relocations = [];
  for (const section of sections.filter(item => item.type === 4)) {
    if (section.entrySize !== 24 || section.size % 24 || !symbolTables.has(section.link)) throw new Error('Invalid ELF RELA table');
    for (let p = section.offset; p < section.offset + section.size; p += 24) {
      const info = bytes.readBigUInt64LE(p + 8), symbolIndex = Number(info >> 32n);
      const symbol = symbolTables.get(section.link)[symbolIndex];
      if (!symbol) throw new Error('Relocation symbol index out of bounds');
      const addend = bytes.readBigInt64LE(p + 16);
      relocations.push({ address: u64(p, 'relocation address'), type: Number(info & 0xffffffffn),
        symbol: symbol.name, symbolIndex, addend: addend.toString(),
        pointer: addend >= 0n && addend <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(addend) : null });
    }
  }
  return { bytes, segments, sections, executable, relocations, symbols: [...symbolTables.values()].flat(),
    entry: u64(24, 'entry point'), offsetFor,
    isCode: address => executable.some(item => address >= item.address && address + 4 <= item.address + item.size) };
}

// Only these raw instruction encodings contribute to local register facts.
// An unhandled instruction discards all facts; branches/joins also discard them.
export function decodeAarch64(word, pc) {
  const rd = word & 31, rn = (word >>> 5) & 31;
  if (mask(word, 0x9f000000, 0x90000000) || mask(word, 0x9f000000, 0x10000000)) {
    const page = (word >>> 31) === 1;
    const immediate = signed(((word >>> 5) & 0x7ffff) * 4 + ((word >>> 29) & 3), 21);
    return { kind: 'constant', rd, addressing: page ? 'adrp' : 'adr',
      value: page ? Math.floor(pc / 4096) * 4096 + immediate * 4096 : pc + immediate };
  }
  if (mask(word, 0x7f000000, 0x11000000)) return { kind: 'add', rd, rn,
    value: ((word >>> 10) & 0xfff) * (word & 0x400000 ? 4096 : 1), wide: Boolean(word >>> 31) };
  if (mask(word, 0x7f800000, 0x52800000) || mask(word, 0x7f800000, 0x12800000)
    || mask(word, 0x7f800000, 0x72800000)) {
    const wide = Boolean(word >>> 31), shift = ((word >>> 21) & 3) * 16;
    if (!wide && shift >= 32) return { kind: 'unknown' };
    return { kind: mask(word, 0x7f800000, 0x72800000) ? 'movk' : 'constant', rd, wide, shift,
      value: Number(BigInt.asUintN(wide ? 64 : 32,
        mask(word, 0x7f800000, 0x12800000) ? ~(BigInt((word >>> 5) & 0xffff) << BigInt(shift))
          : BigInt((word >>> 5) & 0xffff) << BigInt(shift))) };
  }
  if (mask(word, 0x7fe0ffe0, 0x2a0003e0)) return { kind: 'move', rd, rn: (word >>> 16) & 31, wide: Boolean(word >>> 31) };
  if (mask(word, 0x7f80001f, 0x7100001f)) return { kind: 'compare-immediate', rn,
    value: ((word >>> 10) & 0xfff) * (word & 0x400000 ? 4096 : 1), wide: Boolean(word >>> 31) };
  if (mask(word, 0x7fe0fc1f, 0x6b00001f)) return { kind: 'compare-register', rn, rm: (word >>> 16) & 31,
    wide: Boolean(word >>> 31) };
  if (mask(word, 0x7fff0fe0, 0x1a9f07e0) && ((word >>> 12) & 15) < 14) return { kind: 'cset', rd,
    condition: ((word >>> 12) & 15) ^ 1, wide: Boolean(word >>> 31) };
  if (mask(word, 0xffc00000, 0xf9400000)) return { kind: 'load', rd, rn, displacement: ((word >>> 10) & 0xfff) * 8 };
  if (mask(word, 0xffc00000, 0xb9400000)) return { kind: 'load-word', rd, rn, displacement: ((word >>> 10) & 0xfff) * 4 };
  if (mask(word, 0xff000000, 0x58000000)) return { kind: 'literal', rd, loadAddress: pc + signed((word >>> 5) & 0x7ffff, 19) * 4 };
  if (mask(word, 0x7c000000, 0x14000000)) return { kind: word >>> 31 ? 'call' : 'branch', target: pc + signed(word & 0x3ffffff, 26) * 4 };
  if (mask(word, 0xff000010, 0x54000000)) return { kind: 'conditional', condition: word & 15,
    target: pc + signed((word >>> 5) & 0x7ffff, 19) * 4 };
  if (mask(word, 0x7e000000, 0x34000000)) return { kind: 'conditional', target: pc + signed((word >>> 5) & 0x7ffff, 19) * 4 };
  if (mask(word, 0x7e000000, 0x36000000)) return { kind: 'conditional', target: pc + signed((word >>> 5) & 0x3fff, 14) * 4 };
  if (mask(word, 0xfffffc1f, 0xd63f0000)) return { kind: 'indirect-call', rn };
  if (mask(word, 0xfffffc1f, 0xd61f0000)) return { kind: 'indirect-branch', rn };
  if (mask(word, 0xfffffc1f, 0xd65f0000)) return { kind: 'return' };
  if (mask(word, 0xffe0001f, 0xd4000001)) return { kind: 'svc', immediate: (word >>> 5) & 0xffff };
  if (word === 0xd503201f) return { kind: 'nop' };
  return { kind: 'unknown' };
}

export function parseObjdump(text, elf) {
  const result = [], seen = new Set();
  for (const line of text.split('\n')) {
    const match = line.match(/^\s*([0-9a-f]+):\s+(\S+)(?:\s+(.*))?$/i);
    if (!match) continue;
    const address = Number.parseInt(match[1], 16);
    if (!elf.isCode(address) || address % 4 || seen.has(address)) throw new Error('Invalid/duplicate disassembly address');
    // Raw bytes must be suppressed in llvm-objdump; do not mistake bytes for a mnemonic.
    if (/^[0-9a-f]{8}$/i.test(match[2]) || /^[0-9a-f]{2}$/i.test(match[2])
      && /^[0-9a-f]{2}(?:\s|$)/i.test(match[3] ?? '')) throw new Error('Unexpected raw-byte objdump format');
    seen.add(address);
    const word = elf.bytes.readUInt32LE(elf.offsetFor(address, 4));
    result.push({ address, word, mnemonic: match[2], operands: match[3] ?? '',
      text: line.trim(), ...decodeAarch64(word, address) });
  }
  if (!result.length) throw new Error('No AArch64 instructions in llvm-objdump output');
  return result.sort((a, b) => a.address - b.address);
}

export function reviewFrameRanges(text, elf) {
  const ranges = [], rejected = [];
  for (const match of text.matchAll(/\bFDE\b[^\n]*\bpc=([0-9a-f]+)\.\.([0-9a-f]+)/gi)) {
    const start = Number.parseInt(match[1], 16), end = Number.parseInt(match[2], 16);
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= end || start % 4 || end % 4
      || !elf.executable.some(section => start >= section.address && end <= section.address + section.size)
      || elf.offsetFor(start, end - start) === null) {
      rejected.push({ start: match[1], end: match[2], reason: 'not-an-aligned-file-backed-range-within-one-executable-section' });
      continue;
    }
    if (!ranges.some(item => item.start === start && item.end === end)) ranges.push({ start, end, source: 'readelf-FDE' });
  }
  return { ranges: ranges.sort((a, b) => a.start - b.start), rejected };
}

export function parseFrameRanges(text, elf) {
  const review = reviewFrameRanges(text, elf);
  if (review.rejected.length) throw new Error(`Invalid unwind code range: ${review.rejected[0].start}..${review.rejected[0].end}`);
  return review.ranges;
}

export function markerAddresses(elf, marker) {
  const needle = Buffer.from(`${marker}\0`), result = [];
  for (const segment of elf.segments.filter(item => item.type === 1)) {
    const bytes = elf.bytes.subarray(segment.offset, segment.offset + segment.fileSize);
    for (let offset = bytes.indexOf(needle); offset >= 0; offset = bytes.indexOf(needle, offset + 1)) {
      result.push(segment.address + offset);
    }
  }
  return [...new Set(result)];
}

// Bind PLT calls to a relocation's GOT slot, never to an assumed PLT entry order.
export function mapPlt(elf, instructions) {
  const result = new Map(), at = new Map(instructions.map(item => [item.address, item]));
  for (const item of instructions) {
    if (item.kind !== 'constant' || item.addressing !== 'adrp' || item.rd !== 16) continue;
    const load = at.get(item.address + 4), add = at.get(item.address + 8), branch = at.get(item.address + 12);
    if (load?.kind !== 'load' || load.rn !== 16 || load.rd !== 17 || add?.kind !== 'add' || !add.wide
      || add.rn !== 16 || add.rd !== 16 || branch?.kind !== 'indirect-branch' || branch.rn !== 17) continue;
    const slot = item.value + load.displacement;
    if (item.value + add.value !== slot) continue;
    const relocations = elf.relocations.filter(rel => rel.address === slot && [1025, 1026].includes(rel.type) && rel.symbol);
    if (relocations.length !== 1) continue;
    result.set(item.address, { symbol: relocations[0].symbol, got: slot, relocationType: relocations[0].type,
      instructions: [item, load, add, branch].map(ins => ins.address) });
  }
  return result;
}

function regionFor(address, ranges) {
  const candidates = ranges.filter(item => address >= item.start && address < item.end);
  return candidates.length === 1 ? candidates[0] : null;
}

function numeric(value) { return value?.kind === 'number' ? value.value : null; }
function numberFact(value, instructions) {
  return Number.isSafeInteger(value) && value >= 0 ? { kind: 'number', value, instructions } : undefined;
}
function addressFact(value, instructions) {
  const fact = numberFact(value, instructions);
  return fact ? { ...fact, kind: 'address' } : undefined;
}

export function classifyTransfer(transfer, plt) {
  for (const [entry, binding] of plt) {
    if (transfer.kind === 'indirect-branch' && binding.instructions.at(-1) === transfer.address
      && binding.got === transfer.got && binding.symbol === transfer.symbol) return { ...transfer,
      transferRole: 'plt-dispatch', pltEntry: entry, invocationSite: false };
  }
  const role = { call: 'direct-call', 'indirect-call': 'indirect-call' }[transfer.kind];
  if (role) return { ...transfer, transferRole: role, invocationSite: true };
  if (transfer.symbol && Number.isSafeInteger(transfer.got) && ['branch', 'indirect-branch'].includes(transfer.kind)) {
    return { ...transfer, transferRole: transfer.kind === 'branch' ? 'direct-tail-transfer' : 'indirect-tail-transfer', invocationSite: true };
  }
  return { ...transfer, transferRole: 'unclassified-control-transfer', invocationSite: false };
}

// Prove a conditional instruction relation, not whole-program reachability.
// The compared register remains symbolic, so this never asserts x0 is zero.
export function enforcementArgumentRelation(instructions, call, frames = []) {
  const at = new Map(instructions.map(item => [item.address, item]));
  const get = distance => at.get(call.address - distance * 4);
  const compare = get(2), set = get(1);
  if (call.kind !== 'call' || compare?.kind !== 'compare-immediate' || compare.wide || compare.rn === 31
    || compare.value !== 1 || set?.kind !== 'cset' || set.wide || set.rd !== 0 || set.condition !== 0) return null;
  const hasRaw = items => items.every(item => item && Number.isInteger(item.word)
    && item.word >= 0 && item.word <= 0xffffffff
    && Object.entries(decodeAarch64(item.word, item.address)).every(([key, value]) => item[key] === value));
  const entryTargets = start => instructions.filter(item => ['call', 'branch', 'conditional'].includes(item.kind)
    && item.target > start && item.target <= call.address && (item.address < start || item.address > call.address))
    .map(item => ({ from: item.address, to: item.target }));
  const argumentEntries = entryTargets(compare.address);
  const result = { kind: 'conditional-register-relation', suffixEntry: compare.address,
    comparisonRegister: compare.rn, registerWidth: 32,
    expression: `w0 = (uint32(w${compare.rn}) == 1) ? 1 : 0`,
    conditionalZeroCase: { comparedRegisterEquals: 0, argumentW0Equals: 0 },
    instructions: [compare.address, set.address, call.address],
    rawEncodingValidated: hasRaw([compare, set, at.get(call.address) ?? call]),
    knownDirectEntriesBypassingCompare: argumentEntries,
    unwindEntriesBypassingCompare: frames.filter(frame => frame.start > compare.address && frame.start <= call.address).map(frame => frame.start),
    assumesExecutionEntersAtSuffixEntry: true, unknownIndirectEntryExcluded: false,
    comparedRegisterProvenZero: false, statusEnumIdentityProven: false,
    commandLineDependencyProven: false, wholeProgramReachabilityProven: false };
  const sourceLoad = get(9);
  if (sourceLoad?.kind === 'load-word' && sourceLoad.rd === compare.rn && sourceLoad.rn === 31) {
    result.precedingStackLoad = { address: sourceLoad.address, destination: `w${sourceLoad.rd}`,
      base: 'sp', offset: sourceLoad.displacement, rawEncodingValidated: hasRaw([sourceLoad]),
      storedValueProven: false, callbackWritesThisSlotProven: false };
  }
  const kernelCompare = get(8), kernelSet = get(7), statusCompare = get(6), statusSet = get(5),
    booleanCompare = get(4), skip = get(3);
  if (kernelCompare?.kind !== 'compare-immediate' || kernelCompare.wide || kernelCompare.rn === 31
    || kernelCompare.rn === compare.rn || kernelCompare.value !== 1
    || kernelSet?.kind !== 'cset' || kernelSet.wide || kernelSet.condition !== 0
    || statusCompare?.kind !== 'compare-immediate' || statusCompare.wide || statusCompare.rn !== compare.rn || statusCompare.value !== 1
    || statusSet?.kind !== 'cset' || statusSet.wide || statusSet.condition !== 0 || statusSet.rd === kernelSet.rd
    || [31, compare.rn, kernelCompare.rn].includes(kernelSet.rd) || [31, compare.rn, kernelCompare.rn].includes(statusSet.rd)
    || booleanCompare?.kind !== 'compare-register' || booleanCompare.wide || booleanCompare.rn !== kernelSet.rd
    || booleanCompare.rm !== statusSet.rd || skip?.kind !== 'conditional' || skip.condition !== 0
    || skip.target <= call.address || !at.has(skip.target)) return result;
  result.mismatchGuard = { entry: kernelCompare.address, skipTarget: skip.target,
    kernelRegister: kernelCompare.rn, requestedRegister: compare.rn,
    conditionForFallthrough: `(uint32(w${kernelCompare.rn}) == 1) != (uint32(w${compare.rn}) == 1)`,
    kernelGetenforceDependencyProven: false,
    rawEncodingValidated: hasRaw(Array.from({ length: 8 }, (_, index) => get(8 - index))),
    knownDirectEntriesBypassingGuard: entryTargets(kernelCompare.address),
    assumesExecutionEntersAtGuardEntry: true,
    truthTable: [{ kernelEqualsOne: false, requestedEqualsOne: false, callsSetenforce: false, argument: null },
      { kernelEqualsOne: true, requestedEqualsOne: false, callsSetenforce: true, argument: 0 },
      { kernelEqualsOne: false, requestedEqualsOne: true, callsSetenforce: true, argument: 1 },
      { kernelEqualsOne: true, requestedEqualsOne: true, callsSetenforce: false, argument: null }] };
  return result;
}

// Old small reports contain text only, without per-instruction raw words. Replay
// their narrow CMP/CSET suffix without upgrading it to raw-encoding proof.
function excerptInstructions(lines) {
  const at = new Map();
  for (const line of lines) {
    const match = line.match(/^\s*([0-9a-f]+):\s+(\S+)\s*(.*?)\s*$/i);
    if (!match) continue;
    const address = Number.parseInt(match[1], 16), mnemonic = match[2];
    const operands = match[3].replace(/\s*\/\/.*$/, '').replace(/\s*<[^>]*>/g, '').trim();
    let decoded = { kind: 'unknown' }, args;
    if (mnemonic === 'cmp' && (args = operands.match(/^w(\d+), #0x1$/))) decoded = { kind: 'compare-immediate', rn: Number(args[1]), value: 1, wide: false };
    if (mnemonic === 'cmp' && (args = operands.match(/^w(\d+), w(\d+)$/))) decoded = { kind: 'compare-register', rn: Number(args[1]), rm: Number(args[2]), wide: false };
    if (mnemonic === 'cset' && (args = operands.match(/^w(\d+), eq$/))) decoded = { kind: 'cset', rd: Number(args[1]), condition: 0, wide: false };
    if (mnemonic === 'bl' && (args = operands.match(/^0x([a-f0-9]+)$/))) decoded = { kind: 'call', target: Number.parseInt(args[1], 16) };
    if (mnemonic === 'b.eq' && (args = operands.match(/^0x([a-f0-9]+)$/))) decoded = { kind: 'conditional', target: Number.parseInt(args[1], 16), condition: 0 };
    if (mnemonic === 'ldr' && (args = operands.match(/^w(\d+), \[sp, #0x([a-f0-9]+)\]$/))) decoded = { kind: 'load-word', rd: Number(args[1]), rn: 31, displacement: Number.parseInt(args[2], 16) };
    const item = { address, mnemonic, operands, text: line, ...decoded };
    const old = at.get(address);
    if (old && (old.mnemonic !== mnemonic || old.operands !== operands)) throw new Error('Conflicting disassembly excerpts');
    at.set(address, item);
  }
  return [...at.values()].sort((left, right) => left.address - right.address);
}

export function reviewReportExcerpts(report) {
  for (const [name, role] of [['firstStage', 'base'], ['donor', 'donor']]) {
    if (report.inits?.[name]?.bytes !== INPUTS[role].bytes || report.inits[name].sha256 !== INPUTS[role].sha256) throw new Error('Report init identity differs');
  }
  const donor = report.inits.donor, plt = new Map(donor.pltBindings.map(item => [item.address, item]));
  const transfers = [...donor.setenforceCalls, ...(donor.setenforcePltDispatches ?? [])].map(item => classifyTransfer(item, plt));
  const instructions = excerptInstructions(transfers.flatMap(item => item.context ?? []));
  return { sourceRun: report.run, evidenceKind: 'existing-report-objdump-text',
    reportMetadataMatchesPinnedInits: true, sourceBytesIndependentlyRechecked: false,
    setenforceInvocationSiteCount: transfers.filter(item => item.invocationSite).length,
    setenforcePltDispatchCount: transfers.filter(item => item.transferRole === 'plt-dispatch').length,
    setenforceCalls: transfers.filter(item => item.invocationSite).map(item => ({ address: item.address,
      transferRole: item.transferRole, argumentRelation: enforcementArgumentRelation(instructions, item) })),
    encodingAndWholeImageControlFlowAvailable: false, permissiveControlFlowProven: false, executed: false };
}

function focusedCode(instructions, frames, facts) {
  const selected = new Map();
  const select = (address, reason) => {
    const frame = regionFor(address, frames);
    if (!frame) return;
    if (!selected.has(frame.start)) selected.set(frame.start, { ...frame, reasons: [] });
    const reasons = selected.get(frame.start).reasons;
    if (!reasons.includes(reason)) reasons.push(reason);
  };
  for (const call of facts.calls) if (call.invocationSite && /^security_(?:get|set)enforce$/.test(call.symbol ?? '')) select(call.address, call.symbol);
  for (const item of facts.xrefs) if (['androidboot.selinux', 'permissive', 'selinux_setup'].includes(item.marker)) select(item.address, item.marker);
  // Include a /proc/cmdline region if an enforcement region calls its entry.
  for (const item of facts.xrefs.filter(item => item.marker === '/proc/cmdline')) {
    const frame = regionFor(item.address, frames);
    if (frame && facts.calls.some(call => call.kind === 'call' && call.target === frame.start
      && selected.get(call.region?.start)?.reasons.some(reason => /^security_/.test(reason)))) select(item.address, 'cmdline-reader-called-from-enforcement-region');
  }
  let budget = 4096;
  return [...selected.values()].map(frame => {
    const rows = instructions.filter(item => item.address >= frame.start && item.address < frame.end);
    const selectedRows = rows.slice(0, Math.max(0, budget));
    budget -= selectedRows.length;
    return { ...frame, expectedInstructionSlots: (frame.end - frame.start) / 4, retainedInstructions: selectedRows.length,
      complete: rows.length === (frame.end - frame.start) / 4 && selectedRows.length === rows.length,
      instructions: selectedRows.map(item => `${hex(item.address)}: ${item.word.toString(16).padStart(8, '0')} ${item.mnemonic ?? ''} ${(item.operands ?? '').replace(/\s*<[^>]*>/g, '').replace(/\s*\/\/.*$/, '').trim()}`.trim()) };
  });
}

// This is straight-line abstract dataflow over disassembly, not an emulator.
// It never follows target code or calls a ROM function. Joins start with no facts.
export function localFacts(elf, instructions, plt, ranges = []) {
  const starts = new Set(ranges.map(item => item.start));
  const at = new Set(instructions.map(item => item.address));
  const predecessors = new Map();
  for (const item of instructions) {
    const successors = ['return', 'indirect-branch'].includes(item.kind) ? []
      : item.kind === 'branch' ? [item.target]
        : item.kind === 'conditional' ? [item.target, item.address + 4] : [item.address + 4];
    for (const next of successors) if (at.has(next)) {
      const list = predecessors.get(next) ?? [];
      list.push(item.address);
      predecessors.set(next, list);
    }
    if (['call', 'branch', 'conditional'].includes(item.kind)) starts.add(item.target);
    if (['branch', 'conditional', 'return', 'indirect-branch'].includes(item.kind)) starts.add(item.address + 4);
  }
  for (const [address, previous] of predecessors) if (previous.length !== 1 || previous[0] !== address - 4) starts.add(address);
  const xrefs = [], calls = [], syscalls = [], registers = new Map();
  const targets = new Map();
  for (const marker of markers) for (const address of markerAddresses(elf, marker)) {
    const values = targets.get(address) ?? [];
    values.push(marker);
    targets.set(address, values);
  }
  const readPointer = address => {
    const relocations = elf.relocations.filter(item => item.address === address);
    if (relocations.length > 1) return undefined;
    const relocation = relocations[0];
    if (relocation) {
      if ([1025, 1026].includes(relocation.type) && relocation.symbol && relocation.addend === '0') {
        return { kind: 'import', symbol: relocation.symbol, got: address };
      }
      if (relocation.type === 1027 && relocation.pointer !== null && !elf.segments.some(item => item.type === 1
        && (item.flags & 2) && address >= item.address && address < item.address + item.memorySize)) return addressFact(relocation.pointer, []);
      return undefined;
    }
    const offset = elf.offsetFor(address, 8);
    if (offset === null || elf.segments.some(item => item.type === 1 && (item.flags & 2)
      && address >= item.address && address < item.address + item.memorySize)) return undefined;
    const value = elf.bytes.readBigUInt64LE(offset);
    return value <= BigInt(Number.MAX_SAFE_INTEGER) ? numberFact(Number(value), []) : undefined;
  };
  let previous = null;
  for (const item of instructions) {
    if (previous !== item.address - 4 || starts.has(item.address)) registers.clear();
    previous = item.address;
    const get = register => register === 31 ? numberFact(0, []) : registers.get(register);
    let fact;
    if (item.kind === 'constant') fact = item.addressing ? addressFact(item.value, [item.address]) : numberFact(item.value, [item.address]);
    if (item.kind === 'move') {
      fact = get(item.rn);
      if (fact?.kind === 'number') fact = numberFact(item.wide ? fact.value : fact.value % 2 ** 32, [...fact.instructions, item.address]);
      else if (fact && item.wide) fact = { ...fact, instructions: [...(fact.instructions ?? []), item.address] };
      else fact = undefined;
    }
    if (item.kind === 'add') {
      // ADD's register 31 is SP, unlike MOV's zero register. SP is unknown.
      const base = item.rn === 31 ? null : get(item.rn);
      if (base?.kind === 'number') fact = numberFact(item.wide ? base.value + item.value : (base.value + item.value) % 2 ** 32,
        [...base.instructions, item.address]);
      if (base?.kind === 'address' && item.wide) fact = addressFact(base.value + item.value, [...base.instructions, item.address]);
    }
    if (item.kind === 'movk') {
      const base = numeric(get(item.rd));
      if (base !== null && Number.isSafeInteger(item.value)) {
        const value = (BigInt(base) & ~(0xffffn << BigInt(item.shift))) | BigInt(item.value);
        fact = numberFact(Number(BigInt.asUintN(item.wide ? 64 : 32, value)), [...get(item.rd).instructions, item.address]);
      }
    }
    if (item.kind === 'load' || item.kind === 'literal') {
      const base = item.kind === 'literal' ? item.loadAddress : item.rn === 31 ? null
        : get(item.rn)?.kind === 'address' ? get(item.rn).value : null;
      if (base !== null) {
        fact = readPointer(item.kind === 'literal' ? base : base + item.displacement);
        if (fact) fact = { ...fact, instructions: [...(item.kind === 'load' ? get(item.rn)?.instructions ?? [] : []), item.address] };
      }
    }
    if (['constant', 'move', 'add', 'movk', 'load', 'literal'].includes(item.kind)) {
      if (item.rd !== 31) {
        registers.delete(item.rd);
        if (fact) registers.set(item.rd, fact);
      }
      for (const marker of targets.get(fact?.kind === 'address' ? fact.value : null) ?? []) xrefs.push({ marker, address: item.address,
        target: fact.value, register: item.rd, kind: 'local-address-fact', instructions: fact.instructions });
    } else if (['call', 'indirect-call', 'branch', 'indirect-branch'].includes(item.kind)) {
      const indirect = item.kind.startsWith('indirect'), target = indirect ? get(item.rn) : null;
      const binding = indirect ? target?.kind === 'import' ? target : null : plt.get(item.target);
      const defined = indirect ? null : elf.symbols.find(symbol => symbol.section && symbol.value === item.target && symbol.type === 2 && symbol.name);
      calls.push(classifyTransfer({ address: item.address, kind: item.kind, target: indirect ? target?.kind === 'address' ? target.value : numeric(target) : item.target,
        symbol: binding?.symbol ?? defined?.name ?? null, got: binding?.got ?? null,
        arguments: [0, 1, 2].map(register => get(register) ?? null), region: regionFor(item.address, ranges) }, plt));
      if (item.kind.endsWith('call')) {
        for (let register = 0; register <= 18; register++) registers.delete(register);
        registers.delete(30);
      } else registers.clear();
    } else if (item.kind === 'svc') {
      syscalls.push({ address: item.address, immediate: item.immediate, x8: get(8) ?? null,
        arguments: [0, 1, 2].map(register => get(register) ?? null), region: regionFor(item.address, ranges) });
      registers.clear();
    } else if (item.kind !== 'nop') registers.clear();
  }
  return { xrefs, calls, syscalls };
}

// A graph path ignores branch predicates and call outcomes. It is evidence for
// review, never a semantic reachability or successful-exec proof.
export function syntacticPath(instructions, start, goal, limit = 4096) {
  const byAddress = new Map(instructions.map(item => [item.address, item]));
  if (!byAddress.has(start) || !byAddress.has(goal)) return null;
  const queue = [start], parent = new Map([[start, null]]);
  for (let index = 0; index < queue.length && index < limit; index++) {
    const address = queue[index], item = byAddress.get(address);
    if (address === goal) {
      const result = [];
      for (let cursor = goal; cursor !== null; cursor = parent.get(cursor)) result.push(cursor);
      return result.reverse();
    }
    const next = ['return', 'indirect-branch'].includes(item.kind) ? []
      : item.kind === 'branch' ? [item.target] : item.kind === 'conditional' ? [item.target, address + 4] : [address + 4];
    for (const target of next) if (byAddress.has(target) && !parent.has(target)) {
      parent.set(target, address);
      queue.push(target);
    }
  }
  return null;
}

function context(instructions, address, before = 10, after = 10) {
  const index = instructions.findIndex(item => item.address === address);
  return index < 0 ? [] : instructions.slice(Math.max(0, index - before), index + after + 1).map(item => item.text);
}

export function analyzeStatic(elf, instructions, frames = []) {
  const plt = mapPlt(elf, instructions), facts = localFacts(elf, instructions, plt, frames);
  const relevant = /security_(?:get|set)enforce|(?:^|::)(?:execv|execve|strcmp|strncmp|memcmp)$|basic_string.*compare|import_kernel_cmdline|StatusFromCmdline|IsEnforcing|SelinuxInitialize|SetupSelinux/;
  const calls = facts.calls.filter(item => item.invocationSite && relevant.test(item.symbol ?? ''));
  const strings = markers.map(marker => {
    const refs = facts.xrefs.filter(item => item.marker === marker);
    const addresses = markerAddresses(elf, marker);
    return { marker, addresses: addresses.map(hex), xrefCount: refs.length,
      xrefs: refs.slice(0, 12).map(item => ({ ...item, region: regionFor(item.address, frames), context: context(instructions, item.address, 4, 8) })),
      relocationPointers: elf.relocations.filter(item => item.type === 1027 && addresses.includes(item.pointer)) };
  });
  const setenforce = calls.filter(item => item.symbol === 'security_setenforce').map(item => ({ ...item,
    localX0IsZero: numeric(item.arguments[0]) === 0, context: context(instructions, item.address, 16, 12),
    argumentRelation: enforcementArgumentRelation(instructions, item, frames),
    enclosingRegionInstructions: item.region ? (item.region.end - item.region.start) / 4 : null }));
  const dispatches = facts.calls.filter(item => item.transferRole === 'plt-dispatch' && relevant.test(item.symbol ?? ''));
  const priority = item => /^security_/.test(item.symbol ?? '') ? 0 : /^execv/.test(item.symbol ?? '') ? 1
    : facts.xrefs.some(ref => ['androidboot.selinux', 'permissive', 'selinux_setup'].includes(ref.marker)
      && ref.address >= (item.region?.start ?? Infinity) && ref.address < (item.region?.end ?? -Infinity)) ? 2 : 3;
  const remaining = calls.filter(item => item.symbol !== 'security_setenforce').sort((left, right) => priority(left) - priority(right) || left.address - right.address);
  const pairs = [];
  for (const left of strings.find(item => item.marker === 'androidboot.selinux').xrefs) {
    for (const right of strings.find(item => item.marker === 'permissive').xrefs) {
      if (!left.region || left.region.start !== right.region?.start || left.region.end !== right.region?.end) continue;
      const region = instructions.filter(item => item.address >= left.region.start && item.address < left.region.end);
      const graphPath = syntacticPath(region, left.address, right.address);
      pairs.push({ keyXref: left.address, valueXref: right.address, region: left.region,
        syntacticPath: graphPath, branchPredicatesEvaluated: false, comparisonSemanticsProven: false });
    }
  }
  const slots = elf.executable.reduce((total, section) => total + section.size / 4, 0);
  return { report: { entry: hex(elf.entry), instructionSlots: slots, objdumpInstructions: instructions.length,
    completeDisassemblyCoverage: slots === instructions.length,
    unwindRegions: frames.length, pltBindings: [...plt].map(([address, binding]) => ({ address, ...binding })),
    unsupportedRelocationSections: elf.sections.filter(item => [9, 19, 0x60000001, 0x60000002, 0x6fffff00].includes(item.type))
      .map(item => ({ name: item.name, type: item.type, bytes: item.size })),
    strings, relevantCallSiteCount: calls.length, relevantCallsOmitted: Math.max(0, remaining.length - 64),
    relevantCalls: remaining.slice(0, 64)
      .map(item => ({ ...item, context: context(instructions, item.address, 4, 5) })),
    setenforceCalls: setenforce, setenforcePltDispatches: dispatches.filter(item => item.symbol === 'security_setenforce'),
    relevantPltDispatches: dispatches.filter(item => item.symbol !== 'security_setenforce'),
    focusedCodeRegions: focusedCode(instructions, frames, facts), keyValueRegionPairs: pairs,
    execveSyscallCandidates: facts.syscalls.filter(item => item.immediate === 0 && numeric(item.x8) === 221)
      .map(item => ({ ...item, context: context(instructions, item.address, 8, 4) })),
    permissiveControlFlowProven: false, executed: false }, full: { frames, ...facts } };
}

export function assessKernelConfig(config) {
  const options = config.options ?? {};
  return { ...config,
    userspaceEnforcementToggleConfigured: config.found === true && options.CONFIG_SECURITY_SELINUX === 'y'
      && options.CONFIG_SECURITY_SELINUX_DEVELOP === 'y',
    bootparamControls: 'selinux= enable/disable, not androidboot.selinux=permissive',
    androidbootSelinuxConsumer: 'Android init userspace',
    implementationMatchedToReference: false, policyAllowsSetenforceProven: false, permissiveBootValidated: false };
}

function zippedText(name, text) { fs.writeFileSync(path.join(evidence, `${name}.gz`), gzipSync(Buffer.from(text), { level: 9 })); }

function inspect(bytes, name, work) {
  const filename = path.join(work, name);
  fs.writeFileSync(filename, bytes, { mode: 0o600 });
  const elf = parseElf64(bytes);
  const disassembly = execFileSync('llvm-objdump-18', ['--disassemble', '--no-show-raw-insn', '--print-imm-hex', filename],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 120000 });
  const readelf = execFileSync('readelf', ['--wide', '--headers', '--symbols', '--relocs', '--dynamic', '--debug-dump=frames', filename],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 120000 });
  zippedText(`${name}-objdump.txt`, disassembly);
  zippedText(`${name}-readelf.txt`, readelf);
  const instructions = parseObjdump(disassembly, elf), frameReview = reviewFrameRanges(readelf, elf);
  const analysis = analyzeStatic(elf, instructions, frameReview.ranges);
  zippedText(`${name}-unwind-review.json`, JSON.stringify(frameReview));
  zippedText(`${name}-xref-callgraph.json`, JSON.stringify(analysis.full));
  return { bytes: bytes.length, sha256: hash(bytes), ...analysis.report,
    unwindMetadata: { acceptedRanges: frameReview.ranges.length, rejectedRanges: frameReview.rejected.length,
      rejectedExamples: frameReview.rejected.slice(0, 32), rejectedRangesUsedForGrouping: false } };
}

export async function sourceReferences(options = { cacheDirectory: sourceCache }) {
  const results = await Promise.allSettled(REFERENCES.map(async reference => {
    const { bytes, retrieval } = await fetchSourceReference(reference, options);
    zippedText(`${reference.id}.txt`, bytes);
    const { match, ...metadata } = reference;
    return { ...metadata, url: retrieval.url ?? sourceReferenceEndpoints(reference)[0].url,
      retrieval, checksumVerified: true, exactMiuiSourceProven: false,
      excerpts: bytes.toString('utf8').split('\n').flatMap((line, index) => match.test(line) ? [{ line: index + 1, text: line }] : []) };
  }));
  for (const item of results) if (item.status === 'rejected') throw item.reason;
  return results.map(item => item.value);
}

function loadReport(folder, name) { return JSON.parse(fs.readFileSync(path.join(project, folder, name), 'utf8')); }

function checkInit(bytes, role) {
  if (bytes.length !== INPUTS[role].bytes || hash(bytes) !== INPUTS[role].sha256) throw new Error(`${role} init differs from the fixed verified profile`);
}

function debugfs(image, command) {
  return execFileSync('debugfs', ['-R', command, image], { encoding: 'utf8', maxBuffer: 1024 * 1024, timeout: 60000 });
}

async function main() {
  if (process.env.GITHUB_ACTIONS !== 'true') throw new Error('Actual ROM extraction/disassembly runs only on GitHub Actions');
  fs.mkdirSync(reports, { recursive: true });
  fs.mkdirSync(evidence, { recursive: true });
  const plan = loadReport('.', 'port-plan.json');
  if (plan.experimentalProfile?.requestedByUser !== true || plan.experimentalProfile.selinux !== 'permissive'
    || plan.experimentalProfile.dataEncryption !== 'disabled') throw new Error('Requested offline candidate profile differs');
  const profile = loadReport('init-profile-input', 'experimental-profile.json');
  const bootReport = loadReport('init-boot-input', 'boot-candidate.json');
  const layout = loadReport('init-layout-input', 'boot-path.json');
  if (profile.run !== INPUTS.profileRun || profile.layoutRun !== INPUTS.layoutRun || layout.run !== INPUTS.layoutRun
    || bootReport.run !== INPUTS.bootRun || bootReport.profileRun !== INPUTS.profileRun || bootReport.layoutRun !== INPUTS.layoutRun
    || bootReport.kernel?.bytesPreserved !== true || bootReport.cmdlineAppliedToBootImage !== true
    || bootReport.candidateBootImageBuilt !== true || bootReport.initExecuted !== false || bootReport.kernelExecuted !== false
    || profile.ramdisk.stockInitUnchanged !== true || !bootReport.boot.header.cmdline.split(/\s+/).includes('androidboot.selinux=permissive')) {
    throw new Error('Fixed source report runs or offline boot provenance differ');
  }
  // Resolve small pinned references before repeating large source extraction.
  const references = await sourceReferences();
  const roms = loadReport('.', 'roms.json');
  const sources = [];
  for (const role of ['base', 'donor']) {
    const rom = roms.find(item => item.role === role), expected = INPUTS[role];
    if (!rom || ['device', 'version', 'android', 'md5'].some(key => rom[key] !== expected[key])
      || ['version', 'md5'].some(key => profile.source[role]?.[key] !== expected[key])) throw new Error(`Fixed ${role} ROM source differs`);
    const archive = path.join(project, '.rom-cache/roms', `${rom.md5}.zip`);
    const checksum = await checkChecksum(archive, rom.md5);
    const audit = layout.results.find(item => item.source.role === role && item.source.md5 === rom.md5 && item.source.version === rom.version);
    if (!audit || checksum.sha256 !== audit.checksum.sha256) throw new Error(`${role} ZIP differs from verified layout audit`);
    sources.push({ role, rom, archive, checksum, audit });
  }
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-init-static-'));
  try {
    const base = sources.find(item => item.role === 'base'), donor = sources.find(item => item.role === 'donor');
    const boot = execFileSync('unzip', ['-p', base.archive, 'boot.img'], { maxBuffer: 192 * 1024 * 1024 });
    if (hash(boot) !== base.audit.images.find(item => item.name === 'boot')?.sha256
      || hash(boot) !== bootReport.sourceBootSha256 || bootReport.checksum.sha256 !== base.checksum.sha256) throw new Error('Stock boot source differs');
    const header = bootHeader(boot), split = splitBootV2(boot);
    const cpio = gunzipSync(split.parts.ramdisk, { maxOutputLength: 128 * 1024 * 1024 });
    if (hash(cpio) !== profile.ramdisk.sourceCpioSha256) throw new Error('Stock ramdisk provenance differs');
    const entries = cpioEntries(cpio).filter(item => item.name === 'init');
    if (entries.length !== 1 || (entries[0].mode & 0xf000) !== 0x8000) throw new Error('Unique regular first-stage init required');
    checkInit(entries[0].bytes, 'base');
    for (const name of ['kernel', 'dtb']) {
      const component = bootReport.components.find(item => item.name === name);
      if (!component || component.stockBytesPreserved !== true || component.bytes !== split.parts[name].length
        || component.sha256 !== hash(split.parts[name])) throw new Error(`Candidate ${name} is not the verified stock payload`);
    }
    const transfer = execFileSync('unzip', ['-p', donor.archive, 'system.transfer.list'], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
    const systemImage = path.join(work, 'donor-system.img');
    await extractMember(donor.archive, 'system.new.dat.br', systemImage, transfer);
    const root = /Type:\s+regular\b/.test(debugfs(systemImage, 'stat /system/build.prop')) ? '/system' : '';
    const member = `${root}/bin/init`, target = path.join(work, 'donor-extracted-init');
    const metadata = debugfs(systemImage, `stat ${member}`);
    if (!/Inode:\s+\d+\s+Type:\s+regular\b/.test(metadata)) throw new Error('Donor init is not a regular source file');
    debugfs(systemImage, `dump ${member} ${target}`);
    const donorBytes = fs.readFileSync(target);
    checkInit(donorBytes, 'donor');
    for (const role of ['base', 'donor']) {
      const expected = INPUTS[role];
      if (!profile.inits.some(item => item.bytes === expected.bytes && item.sha256 === expected.sha256)) throw new Error('Init identity absent from fixed profile report');
    }
    const inits = { firstStage: inspect(entries[0].bytes, 'vayu-first-stage-init', work),
      donor: inspect(donorBytes, 'raphael-system-init', work) };
    const kernel = assessKernelConfig(embeddedKernelConfig(split.parts.kernel));
    if (kernel.configSha256 !== bootReport.kernel.config.configSha256
      || JSON.stringify(kernel.options) !== JSON.stringify(bootReport.kernel.config.options)) throw new Error('Kernel config differs from boot candidate run');
    for (const source of sources) if (await fileHash(source.archive) !== source.checksum.sha256) throw new Error('Original ROM cache changed');
    const obligations = [
      { id: 'first-stage-handoff', proven: false,
        unresolved: 'Prove /system/bin/init and argv={path,selinux_setup,NULL} reach the execv/execve implementation after first-stage mount; static stripped vayu libc calls may have no symbol bindings.' },
      { id: 'donor-entry-dispatch', proven: false,
        unresolved: 'Prove actual argv[1] strcmp(selinux_setup) success dispatches to the policy/enforcement setup region; source reference is not a binary build identity.' },
      { id: 'cmdline-to-enforcement-argument', proven: false,
        unresolved: 'Prove /proc/cmdline parsing installs the identified callback, both exact key/value comparisons select permissive, and the resulting false value reaches x0 at security_setenforce. Same-region xrefs and graph paths do not prove these data dependencies.' },
      { id: 'kernel-and-policy-acceptance', proven: false,
        unresolved: 'DEVELOP=y config supports a userspace toggle in the pinned upstream reference. Actual kernel implementation, policy load, permission to setenforce and return success are not proven.' },
    ];
    const report = { schema: 1, run: process.env.GITHUB_RUN_ID, profileRun: profile.run, bootRun: bootReport.run, layoutRun: layout.run,
      status: 'static-evidence-collected-control-flow-unresolved',
      sources: sources.map(({ rom, checksum }) => ({ rom, checksum })), references, inits, kernel,
      stockCmdline: header.cmdline, candidateCmdline: bootReport.boot.header.cmdline, donorInitInode: metadata,
      tools: { objdump: execFileSync('llvm-objdump-18', ['--version'], { encoding: 'utf8' }).trim(),
        readelf: execFileSync('readelf', ['--version'], { encoding: 'utf8' }).trim() },
      proofObligations: obligations,
      analysisLimits: ['Only supported straight-line instruction encodings produce register facts; unknown instructions, control-flow joins and branches discard facts. Function calls clobber caller-saved registers. PC-relative addresses carry an unknown load bias and cannot be treated as integer zero.',
        'CMP/CSET argument relations describe a conditional instruction suffix and optional mismatch guard. The compared register, callback-to-stack dependency, unknown indirect entries and global reachability remain unproven.',
        'Calls/tail transfers outside PLT are invocation sites. A relocation-bound terminal BR inside the same PLT entry is a separate dispatch record, never another invocation site. Counts describe static sites, not runtime invocations.',
        'Unwind FDE ranges group evidence; they do not prove source-level function identity, callback invocation or global reachability.',
        'FDE ranges outside one aligned file-backed executable section are rejected and reported; they never group code or provide reachability evidence.',
        'Syntactic CFG paths ignore predicates and assume call fallthrough; no such path alone is a semantic proof.',
        'No stack/mutable-memory propagation, C++ string semantics, lambda/callback model or interprocedural return-value proof is implemented.',
        'Full disassembly/readelf/relocation-callgraph evidence is a separate artifact; the small report caps contexts and xrefs.'],
      originalZipCachesUnchanged: true, initPatched: false, candidateArtifactsCreated: false,
      initExecuted: false, kernelExecuted: false, emulationUsed: false, installedInRom: false,
      permissiveControlFlowProven: false, permissiveBootValidated: false, policyLoadValidated: false,
      namespaceValidated: false, fullRomNamespaceValidated: false, binderDriverIpcTested: false, fullVintfCompatibilityValidated: false,
      safeBootPathValidated: false, readyToPackage: false, readyToFlash: false, deviceBootTested: false,
      phonePartitionsWritten: false, currentPhoneSelinuxChanged: false };
    const json = JSON.stringify(report, null, 2);
    if (Buffer.byteLength(json) > 1024 * 1024) throw new Error('Small report exceeds 1 MiB; inspect separate evidence on runner');
    fs.writeFileSync(path.join(reports, 'init-permissive.json'), json);
    const summary = '# Static init permissive audit\n\n'
      + `Verified the fixed vayu first-stage and raphael Android 10 init checksums against profile ${INPUTS.profileRun}; kernel/DTB and cmdline provenance match boot run ${INPUTS.bootRun}.\n\n`
      + `Donor: ${inits.donor.setenforceCalls.length} relocation-bound security_setenforce invocation site(s), ${inits.donor.setenforcePltDispatches.length} separate PLT dispatch(es); ${inits.donor.setenforceCalls.filter(item => item.localX0IsZero).length} with a conservative local zero argument fact. Static site counts and conditional CMP/CSET relations do not prove a permissive boot.\n\n`
      + `Kernel userspace enforcement-toggle support configured: ${kernel.userspaceEnforcementToggleConfigured}. CONFIG_SECURITY_SELINUX_BOOTPARAM controls selinux= enable/disable; androidboot.selinux=permissive requires init handling. Upstream reference is pinned, actual MIUI source identity is unproven.\n\n`
      + obligations.map(item => `- ${item.id}: unresolved. ${item.unresolved}`).join('\n')
      + '\n\nNo init/kernel was executed or patched. No candidate was created. Boot, policy, namespace, packaging and device-test gates remain false. Read JSON and separate static evidence even if this audit job succeeds.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  if (process.argv[2] === 'source-cache-key') {
    const key = sourceReferenceCacheKey();
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `source_cache=${key}\n`);
    console.log(key);
  } else {
    main().catch(error => {
      fs.mkdirSync(reports, { recursive: true });
      fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
      console.error(error.stack);
      process.exitCode = 1;
    });
  }
}
