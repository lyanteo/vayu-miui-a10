import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileHash } from './cache.mjs';
import { parseReadelf } from './native-audit.mjs';

const bridgeName = 'libvayu_unwind_compat.so';
const normalize = values => values.map(value => JSON.stringify(value)).sort();
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);

const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const DT_NEEDED = 1;
const DT_STRTAB = 5;
const DT_STRSZ = 10;
const DT_NULL = 0;

const align = (value, size) => Math.ceil(value / size) * size;

function elfLayout(bytes) {
  if (bytes.length < 64 || bytes.subarray(0, 4).toString('hex') !== '7f454c46'
    || bytes[5] !== 1 || ![1, 2].includes(bytes[4])) throw new Error('Little-endian ELF required');
  const wide = bytes[4] === 2;
  const read = (offset, size = wide ? 8 : 4) => {
    const value = size === 8 ? Number(bytes.readBigUInt64LE(offset)) : bytes.readUInt32LE(offset);
    if (!Number.isSafeInteger(value)) throw new Error('ELF integer exceeds safe range');
    return value;
  };
  const phoff = read(wide ? 32 : 28, wide ? 8 : 4);
  const phentsize = bytes.readUInt16LE(wide ? 54 : 42);
  const phnum = bytes.readUInt16LE(wide ? 56 : 44);
  if (!phnum || phentsize !== (wide ? 56 : 32) || phoff + phnum * phentsize > bytes.length) {
    throw new Error('Malformed ELF program headers');
  }
  const ph = [];
  for (let index = 0; index < phnum; index++) {
    const offset = phoff + index * phentsize;
    const type = bytes.readUInt32LE(offset);
    const fileOffset = read(offset + (wide ? 8 : 4), wide ? 8 : 4);
    const virtualAddress = read(offset + (wide ? 16 : 8), wide ? 8 : 4);
    const fileSize = read(offset + (wide ? 32 : 16), wide ? 8 : 4);
    const memorySize = read(offset + (wide ? 40 : 20), wide ? 8 : 4);
    const flags = wide ? bytes.readUInt32LE(offset + 4) : bytes.readUInt32LE(offset + 24);
    if (type === PT_LOAD && (memorySize < fileSize || fileOffset + fileSize > bytes.length)) {
      throw new Error('Malformed ELF load segment');
    }
    ph.push({ offset, type, fileOffset, virtualAddress, fileSize, memorySize, flags,
      physicalAddress: read(offset + (wide ? 24 : 12)), alignment: read(offset + (wide ? 48 : 28)) });
  }
  const shoff = read(wide ? 40 : 32);
  const shentsize = bytes.readUInt16LE(wide ? 58 : 46);
  const shnum = bytes.readUInt16LE(wide ? 60 : 48);
  if (!shoff || shoff % (wide ? 8 : 4) || !shnum || shentsize !== (wide ? 64 : 40)
    || shoff + shnum * shentsize > bytes.length) {
    throw new Error('ELF section headers required for metadata relocation');
  }
  const sections = Array.from({ length: shnum }, (_, index) => {
    const offset = shoff + index * shentsize;
    const section = { offset, type: bytes.readUInt32LE(offset + 4), flags: read(offset + 8),
      address: read(offset + (wide ? 16 : 12)), fileOffset: read(offset + (wide ? 24 : 16)),
      size: read(offset + (wide ? 32 : 20)) };
    if (section.type !== 8 && section.fileOffset + section.size > bytes.length) throw new Error('ELF section exceeds file');
    return section;
  });
  return { wide, read, ph, phentsize, shoff, shentsize, sections };
}

export function validateCxxMemoryLayout(original, patched) {
  const before = elfLayout(original);
  const after = elfLayout(patched);
  if (before.wide !== after.wide || before.ph.length !== after.ph.length) throw new Error('ELF program layout changed');
  const lastLoad = before.ph.filter(item => item.type === PT_LOAD).at(-1);
  const dynamic = before.ph.find(item => item.type === PT_DYNAMIC);
  const ignored = [[before.wide ? 40 : 32, before.wide ? 48 : 36],
    [lastLoad.offset, lastLoad.offset + before.phentsize], [dynamic.offset, dynamic.offset + before.phentsize]];
  for (const [index, segment] of before.ph.entries()) {
    const next = after.ph[index];
    if (segment === dynamic) {
      if (next.type !== PT_DYNAMIC || next.flags !== segment.flags || next.alignment !== segment.alignment
        || next.fileSize !== segment.fileSize + (before.wide ? 16 : 8)
        || next.memorySize !== next.fileSize) throw new Error('ELF dynamic relocation differs');
    } else if (segment === lastLoad) {
      if (!same({ ...segment, fileSize: next.fileSize, memorySize: next.memorySize }, next)
        || next.fileSize < segment.memorySize || next.memorySize < next.fileSize
        || !(next.flags & 2) || next.flags & 1) throw new Error('ELF final load mapping differs');
    } else if (!same(segment, next)) throw new Error('Unrelated ELF program header changed');
    if (segment.type !== PT_LOAD) continue;
    const expected = Buffer.from(original.subarray(segment.fileOffset, segment.fileOffset + segment.fileSize));
    const actual = Buffer.from(patched.subarray(next.fileOffset, next.fileOffset + segment.fileSize));
    for (const [start, end] of ignored) {
      const lo = Math.max(start, segment.fileOffset) - segment.fileOffset;
      const hi = Math.min(end, segment.fileOffset + segment.fileSize) - segment.fileOffset;
      if (lo < hi) { expected.fill(0, lo, hi); actual.fill(0, lo, hi); }
    }
    if (!expected.equals(actual)) throw new Error('Original ELF loaded data changed');
    const zeroEnd = next.fileOffset + Math.min(segment.memorySize, next.fileSize);
    if (!patched.subarray(next.fileOffset + segment.fileSize, zeroEnd).every(byte => byte === 0)) {
      throw new Error('Original ELF zero-filled memory changed');
    }
  }
  return { loadedDataPreserved: true, zeroFillPreserved: true };
}

export function addDynamicNeededInPlace(filename, name) {
  const original = fs.readFileSync(filename);
  let bytes = original;
  const { wide, read, ph, shoff, sections } = elfLayout(bytes);
  const write = (offset, value) => wide ? bytes.writeBigUInt64LE(BigInt(value), offset) : bytes.writeUInt32LE(value, offset);
  if (!/^[A-Za-z0-9+_.-]+\.so$/.test(name)) throw new Error('ELF dependency name required');
  const dynamic = ph.find(item => item.type === PT_DYNAMIC);
  if (!dynamic) throw new Error('ELF dynamic segment missing');
  const entrySize = wide ? 16 : 8;
  if (dynamic.fileSize < entrySize || dynamic.fileSize % entrySize
    || dynamic.fileOffset + dynamic.fileSize > bytes.length) throw new Error('Malformed ELF dynamic segment');
  const loadForFile = (offset, size = 1) => ph.find(item => item.type === PT_LOAD
    && offset >= item.fileOffset && offset + size <= item.fileOffset + item.fileSize);
  if (!loadForFile(dynamic.fileOffset, dynamic.fileSize)) throw new Error('ELF dynamic segment is not loadable');
  const virtualToFile = address => {
    const load = ph.find(item => item.type === PT_LOAD && address >= item.virtualAddress
      && address < item.virtualAddress + item.fileSize);
    if (!load) throw new Error('ELF dynamic string table is not file-backed');
    return load.fileOffset + address - load.virtualAddress;
  };
  const readTag = offset => wide ? Number(bytes.readBigInt64LE(offset)) : bytes.readInt32LE(offset);
  const readValue = offset => read(offset + (wide ? 8 : 4), wide ? 8 : 4);
  const entries = [];
  let nullIndex = -1;
  for (let offset = dynamic.fileOffset; offset < dynamic.fileOffset + dynamic.fileSize; offset += entrySize) {
    const entry = { offset, tag: readTag(offset), value: readValue(offset) };
    entries.push(entry);
    if (entry.tag === DT_NULL) { nullIndex = entries.length - 1; break; }
  }
  if (nullIndex < 0 || nullIndex !== entries.length - 1
    || entries.length * entrySize !== dynamic.fileSize) throw new Error('Dynamic section must end in one DT_NULL');
  if (entries.some(entry => entry.tag === DT_NEEDED && entry.value === 0)) throw new Error('Malformed DT_NEEDED');
  const strtab = entries.find(entry => entry.tag === DT_STRTAB);
  const strsz = entries.find(entry => entry.tag === DT_STRSZ);
  if (!strtab || !strsz || !strsz.value || strsz.value > 0x7fffffff) throw new Error('Dynamic string table metadata missing');
  const stringOffset = virtualToFile(strtab.value);
  const end = stringOffset + strsz.value;
  if (!loadForFile(stringOffset, strsz.value)) throw new Error('ELF string table exceeds load segment');
  const added = Buffer.from(`${name}\0`);
  if (bytes.subarray(stringOffset, end).includes(Buffer.from(`${name}\0`))) throw new Error('DT_NEEDED already present');
  const originalStrings = Buffer.from(bytes.subarray(stringOffset, end));
  const loads = ph.filter(item => item.type === PT_LOAD);
  const lastLoad = loads.at(-1);
  if (!lastLoad || !(lastLoad.flags & 2) || lastLoad.flags & 1
    || loads.some(item => item !== lastLoad && (item.virtualAddress + item.memorySize > lastLoad.virtualAddress
      || item.fileOffset + item.fileSize > lastLoad.fileOffset))) {
    throw new Error('ELF has no writable appendable load segment for dynamic metadata');
  }
  const tailStart = lastLoad.fileOffset + lastLoad.fileSize;
  if (shoff < tailStart || sections.some(section => section.type !== 8 && section.flags & 2
    && section.fileOffset + section.size > tailStart)) throw new Error('ELF tail contains loaded metadata');
  const dynamicSection = sections.find(section => section.type === 6 && section.fileOffset === dynamic.fileOffset);
  const stringSection = sections.find(section => section.type === 3 && section.fileOffset === stringOffset);
  if (!dynamicSection || dynamicSection.size !== dynamic.fileSize || !stringSection
    || stringSection.size !== strsz.value) throw new Error('ELF dynamic section metadata differs');
  const appendedStrings = Buffer.concat([originalStrings, added]);
  // File-only sections commonly occupy the file offsets corresponding to BSS.
  // Move that tail before extending PT_LOAD, leaving the entire original BSS
  // backed by zeros rather than .shstrtab or compressed debug data.
  const appendedDynamicOffset = align(Math.max(bytes.length, lastLoad.fileOffset + lastLoad.memorySize), entrySize);
  const appendedDynamicAddress = lastLoad.virtualAddress + appendedDynamicOffset - lastLoad.fileOffset;
  const appendedStringOffset = appendedDynamicOffset + (entries.length + 1) * entrySize;
  const appendedStringAddress = lastLoad.virtualAddress + appendedStringOffset - lastLoad.fileOffset;
  const dynamicBytes = Buffer.alloc((entries.length + 1) * entrySize);
  const writeDynamic = (offset, tag, value) => {
    if (wide) {
      dynamicBytes.writeBigInt64LE(BigInt(tag), offset);
      dynamicBytes.writeBigUInt64LE(BigInt(value), offset + 8);
    } else {
      dynamicBytes.writeInt32LE(tag, offset);
      dynamicBytes.writeUInt32LE(value, offset + 4);
    }
  };
  // Relocate the complete table instead of shifting it into the next section.
  // The stock files place .got directly after .dynamic; overwriting its first
  // reserved-looking words corrupts loader state and can hang during startup.
  writeDynamic(0, DT_NEEDED, originalStrings.length);
  entries.forEach((entry, index) => {
    const value = entry.tag === DT_STRTAB ? appendedStringAddress
      : entry.tag === DT_STRSZ ? appendedStrings.length : entry.value;
    writeDynamic((index + 1) * entrySize, entry.tag, value);
  });
  const sectionAlignment = wide ? 8 : 4;
  const tailEnd = appendedStringOffset + appendedStrings.length;
  // Preserve the original section-header alignment when moving the
  // nonallocated tail.  The tail starts immediately after a BSS section and
  // is not necessarily aligned itself; aligning only the new tail would make
  // e_shoff misaligned by the same remainder. Android's linker rejects that
  // ELF even though the loadable bytes are otherwise valid.
  const tailOffset = tailEnd + ((tailStart - tailEnd) % sectionAlignment + sectionAlignment) % sectionAlignment;
  const tailShift = tailOffset - tailStart;
  bytes = Buffer.alloc(tailOffset + original.length - tailStart);
  original.copy(bytes, 0, 0, tailStart);
  dynamicBytes.copy(bytes, appendedDynamicOffset);
  appendedStrings.copy(bytes, appendedStringOffset);
  original.copy(bytes, tailOffset, tailStart);
  const newLoadFileSize = bytes.length - lastLoad.fileOffset;
  const newLoadMemorySize = Math.max(lastLoad.memorySize, newLoadFileSize);
  write(lastLoad.offset + (wide ? 32 : 16), newLoadFileSize);
  write(lastLoad.offset + (wide ? 40 : 20), newLoadMemorySize);
  write(dynamic.offset + (wide ? 8 : 4), appendedDynamicOffset);
  write(dynamic.offset + (wide ? 16 : 8), appendedDynamicAddress);
  write(dynamic.offset + (wide ? 24 : 12), appendedDynamicAddress);
  write(dynamic.offset + (wide ? 32 : 16), dynamicBytes.length);
  write(dynamic.offset + (wide ? 40 : 20), dynamicBytes.length);
  write(wide ? 40 : 32, shoff + tailShift);
  for (const section of sections) {
    const offset = section.offset + tailShift;
    if (section === dynamicSection || section === stringSection) {
      const isDynamic = section === dynamicSection;
      write(offset + (wide ? 16 : 12), isDynamic ? appendedDynamicAddress : appendedStringAddress);
      write(offset + (wide ? 24 : 16), isDynamic ? appendedDynamicOffset : appendedStringOffset);
      write(offset + (wide ? 32 : 20), isDynamic ? dynamicBytes.length : appendedStrings.length);
    } else if (section.type !== 8 && section.fileOffset >= tailStart) {
      write(offset + (wide ? 24 : 16), section.fileOffset + tailShift);
    }
  }
  const preservation = validateCxxMemoryLayout(original, bytes);
  fs.writeFileSync(filename, bytes);
  return preservation;
}

export function validateCxxUnwindPatch(before, after, bridge) {
  if (before.abi !== after.abi || before.abi !== bridge.abi || before.soname !== 'libc++.so'
    || after.soname !== before.soname || bridge.soname !== bridgeName) throw new Error('C++ runtime patch ABI or SONAME differs');
  for (const field of ['versionedImports', 'versionedExports']) {
    if (!same(normalize(before[field]), normalize(after[field]))) throw new Error(`C++ runtime patch changed ${field}`);
  }
  if (before.needed.includes(bridgeName) || after.needed.filter(name => name === bridgeName).length !== 1
    || !same(before.needed, after.needed.filter(name => name !== bridgeName))) throw new Error('C++ runtime patch must add only unwind dependency');
  const required = before.versionedImports.filter(item => item.version === 'LIBC_R');
  if (!required.length || required.some(request => !bridge.versionedExports.some(item =>
    item.name === request.name && item.version === request.version))) throw new Error('C++ runtime unwind exports missing');
  return required;
}

export async function patchCxxUnwind(source, bridge, destination, abi) {
  if (fs.existsSync(destination)) throw new Error('C++ runtime patch destination already exists');
  const inspect = filename => {
    const bytes = fs.readFileSync(filename);
    if (bytes.length < 20 || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[5] !== 1
      || `${bytes[4] === 2 ? 'ELF64' : 'ELF32'}-machine${bytes.readUInt16LE(18)}` !== abi) throw new Error('C++ runtime patch ELF ABI differs');
    return { abi, ...parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8' })) };
  };
  const originalSha256 = await fileHash(source);
  const before = inspect(source);
  const provider = inspect(bridge);
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.copyFileSync(source, destination, fs.constants.COPYFILE_EXCL);
  fs.chmodSync(destination, 0o644);
  const memoryLayout = addDynamicNeededInPlace(destination, bridgeName);
  const after = inspect(destination);
  const required = validateCxxUnwindPatch(before, after, provider);
  const originalUnwind = execFileSync('readelf', ['--wide', '--unwind', source], { encoding: 'utf8' });
  const patchedUnwind = execFileSync('readelf', ['--wide', '--unwind', destination], { encoding: 'utf8' });
  if (originalUnwind !== patchedUnwind) throw new Error('C++ runtime patch changed ARM unwind metadata');
  const headers = execFileSync('readelf', ['--wide', '--program-headers', destination], { encoding: 'utf8' });
  if (/^\s*LOAD\s+.*\sRWE\s/m.test(headers)) throw new Error('C++ runtime patch introduced writable executable segment');
  if (await fileHash(source) !== originalSha256) throw new Error('Original C++ runtime source changed');
  return { abi, originalSha256, patchedSha256: await fileHash(destination), bridgeSha256: await fileHash(bridge),
    addedDependency: bridgeName, required, beforeNeeded: before.needed, afterNeeded: after.needed,
    originalCacheUnchanged: true, versionedSymbolsPreserved: true, unwindMetadataPreserved: true,
    ...memoryLayout,
    scope: 'diagnostic-file-copy-only',
    installedInRom: false, readyToPackage: false };
}
