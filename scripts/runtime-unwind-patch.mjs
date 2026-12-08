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

function updateSectionMetadata(bytes, wide, dynamicFileOffset, appendedStringOffset,
  appendedStringAddress, appendedStringSize, dynamicFileSize) {
  const sectionHeaderOffset = wide ? Number(bytes.readBigUInt64LE(40)) : bytes.readUInt32LE(32);
  const sectionHeaderSize = bytes.readUInt16LE(wide ? 58 : 46);
  const sectionCount = bytes.readUInt16LE(wide ? 60 : 48);
  const stringSectionIndex = bytes.readUInt16LE(wide ? 62 : 50);
  const sectionStride = wide ? 64 : 40;
  if (!sectionHeaderOffset || !sectionCount || sectionHeaderSize < sectionStride
    || sectionHeaderOffset + sectionCount * sectionHeaderSize > bytes.length
    || stringSectionIndex >= sectionCount) return;
  const readSection = index => {
    const offset = sectionHeaderOffset + index * sectionHeaderSize;
    return { offset, name: bytes.readUInt32LE(offset), type: bytes.readUInt32LE(offset + 4),
      address: wide ? Number(bytes.readBigUInt64LE(offset + 16)) : bytes.readUInt32LE(offset + 12),
      fileOffset: wide ? Number(bytes.readBigUInt64LE(offset + 24)) : bytes.readUInt32LE(offset + 16),
      size: wide ? Number(bytes.readBigUInt64LE(offset + 32)) : bytes.readUInt32LE(offset + 20) };
  };
  const sections = Array.from({ length: sectionCount }, (_, index) => readSection(index));
  const names = sections[stringSectionIndex];
  if (names.fileOffset + names.size > bytes.length) return;
  const sectionName = section => {
    if (section.name >= names.size) return null;
    const start = names.fileOffset + section.name;
    const end = bytes.indexOf(0, start);
    return end >= 0 && end < names.fileOffset + names.size ? bytes.subarray(start, end).toString() : null;
  };
  const dynamicSection = sections.find(section => section.type === 6 && section.fileOffset === dynamicFileOffset);
  const stringSection = sections.find(section => sectionName(section) === '.dynstr');
  if (!dynamicSection || !stringSection || dynamicSection.fileOffset !== dynamicFileOffset) return;
  const writeSectionInteger = (section, relativeOffset, size, value) => {
    if (size === 8) bytes.writeBigUInt64LE(BigInt(value), section.offset + relativeOffset);
    else bytes.writeUInt32LE(value, section.offset + relativeOffset);
  };
  // Keep section headers consistent with the two PT_* changes. Android's linker
  // validates .dynamic against PT_DYNAMIC, while ordinary ELF tooling validates
  // .dynstr against the updated DT_STRTAB/DT_STRSZ pair.
  writeSectionInteger(dynamicSection, wide ? 32 : 20, wide ? 8 : 4, dynamicFileSize);
  writeSectionInteger(stringSection, wide ? 24 : 16, wide ? 8 : 4, appendedStringOffset);
  writeSectionInteger(stringSection, wide ? 16 : 12, wide ? 8 : 4, appendedStringAddress);
  writeSectionInteger(stringSection, wide ? 32 : 20, wide ? 8 : 4, appendedStringSize);
}

export function addDynamicNeededInPlace(filename, name) {
  let bytes = fs.readFileSync(filename);
  if (bytes.length < 64 || bytes.subarray(0, 4).toString('hex') !== '7f454c46'
    || bytes[5] !== 1 || ![1, 2].includes(bytes[4])) throw new Error('Little-endian ELF required');
  const wide = bytes[4] === 2;
  const read = (offset, size) => size === 8 ? Number(bytes.readBigUInt64LE(offset)) : bytes.readUInt32LE(offset);
  const write = (offset, size, value) => size === 8 ? bytes.writeBigUInt64LE(BigInt(value), offset) : bytes.writeUInt32LE(value, offset);
  const phoff = read(wide ? 32 : 28, wide ? 8 : 4);
  const phentsize = bytes.readUInt16LE(wide ? 54 : 42);
  const phnum = bytes.readUInt16LE(wide ? 56 : 44);
  const ph = [];
  for (let index = 0; index < phnum; index++) {
    const offset = phoff + index * phentsize;
    const type = bytes.readUInt32LE(offset);
    const fileOffset = read(offset + (wide ? 8 : 4), wide ? 8 : 4);
    const virtualAddress = read(offset + (wide ? 16 : 8), wide ? 8 : 4);
    const fileSize = read(offset + (wide ? 32 : 16), wide ? 8 : 4);
    const memorySize = read(offset + (wide ? 40 : 20), wide ? 8 : 4);
    ph.push({ offset, type, fileOffset, virtualAddress, fileSize, memorySize });
  }
  const dynamic = ph.find(item => item.type === PT_DYNAMIC);
  if (!dynamic) throw new Error('ELF dynamic segment missing');
  const entrySize = wide ? 16 : 8;
  if (dynamic.fileSize < entrySize || dynamic.fileSize % entrySize
    || dynamic.fileOffset + dynamic.fileSize > bytes.length) throw new Error('Malformed ELF dynamic segment');
  const loadForFile = (offset, size = 1) => ph.find(item => item.type === PT_LOAD
    && offset >= item.fileOffset && offset + size <= item.fileOffset + item.fileSize);
  const dynamicLoad = loadForFile(dynamic.fileOffset, dynamic.fileSize + entrySize);
  if (!dynamicLoad) throw new Error('No writable ELF load segment has room for DT_NEEDED');
  const dynamicGap = bytes.subarray(dynamic.fileOffset + dynamic.fileSize,
    dynamic.fileOffset + dynamic.fileSize + entrySize);
  if (!dynamicGap.every(byte => byte === 0)) throw new Error('Dynamic segment has no zero-filled in-place extension');
  const virtualToFile = address => {
    const load = ph.find(item => item.type === PT_LOAD && address >= item.virtualAddress
      && address < item.virtualAddress + item.fileSize);
    if (!load) throw new Error('ELF dynamic string table is not file-backed');
    return load.fileOffset + address - load.virtualAddress;
  };
  const readTag = offset => wide ? Number(bytes.readBigInt64LE(offset)) : bytes.readInt32LE(offset);
  const readValue = offset => read(offset + (wide ? 8 : 4), wide ? 8 : 4);
  const writeTag = (offset, value) => wide ? bytes.writeBigInt64LE(BigInt(value), offset) : bytes.writeInt32LE(value, offset);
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
  const added = Buffer.from(`${name}\0`);
  if (bytes.subarray(stringOffset, end).includes(Buffer.from(`${name}\0`))) throw new Error('DT_NEEDED already present');
  const originalStrings = Buffer.from(bytes.subarray(stringOffset, end));
  const lastLoad = ph.filter(item => item.type === PT_LOAD && item.fileOffset + item.fileSize <= bytes.length)
    .sort((left, right) => right.virtualAddress - left.virtualAddress)[0];
  if (!lastLoad || end > bytes.length || lastLoad.fileOffset > bytes.length) {
    throw new Error('ELF has no appendable load segment for dynamic strings');
  }
  const appendedStrings = Buffer.concat([originalStrings, added]);
  const appendedStringOffset = bytes.length;
  const appendedStringAddress = lastLoad.virtualAddress + appendedStringOffset - lastLoad.fileOffset;
  const neededValue = originalStrings.length;
  // Shift the complete original dynamic table by one entry. This keeps the new
  // dependency first while retaining every original tag and its relative order.
  bytes.copyWithin(dynamic.fileOffset + entrySize, dynamic.fileOffset, dynamic.fileOffset + dynamic.fileSize);
  writeTag(dynamic.fileOffset, DT_NEEDED);
  write(dynamic.fileOffset + (wide ? 8 : 4), wide ? 8 : 4, neededValue);
  const shiftedDynamicEnd = dynamic.fileOffset + dynamic.fileSize + entrySize;
  bytes = Buffer.concat([bytes, appendedStrings]);
  for (let offset = dynamic.fileOffset + entrySize; offset < shiftedDynamicEnd; offset += entrySize) {
    const tag = readTag(offset);
    if (tag === DT_STRTAB) write(offset + (wide ? 8 : 4), wide ? 8 : 4, appendedStringAddress);
    if (tag === DT_STRSZ) write(offset + (wide ? 8 : 4), wide ? 8 : 4, appendedStrings.length);
  }
  const newLoadFileSize = appendedStringOffset + appendedStrings.length - lastLoad.fileOffset;
  const newLoadMemorySize = Math.max(lastLoad.memorySize, newLoadFileSize);
  write(lastLoad.offset + (wide ? 32 : 16), wide ? 8 : 4, newLoadFileSize);
  write(lastLoad.offset + (wide ? 40 : 20), wide ? 8 : 4, newLoadMemorySize);
  write(dynamic.offset + (wide ? 32 : 16), wide ? 8 : 4, dynamic.fileSize + entrySize);
  write(dynamic.offset + (wide ? 40 : 20), wide ? 8 : 4, dynamic.memorySize + entrySize);
  updateSectionMetadata(bytes, wide, dynamic.fileOffset, appendedStringOffset, appendedStringAddress,
    appendedStrings.length, dynamic.fileSize + entrySize);

  // The dynamic table and unwind sections retain their offsets; only the
  // final load segment is extended to map the copied string table.
  fs.writeFileSync(filename, bytes);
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
  addDynamicNeededInPlace(destination, bridgeName);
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
    scope: 'diagnostic-file-copy-only',
    installedInRom: false, readyToPackage: false };
}
