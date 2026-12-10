import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { helperPin, aidlRoot, generatedSources, snapshotAnchors, reviewedHelpers,
  helperImportClosureEvidence, verifyHelperImportClosure } from './hal-vibrator-adapter-pins.mjs';
const {
  crossBuild: buildLightsPrecedent, targets, compileArguments, inspectElfIdentity,
  parsePlatformSymbols, parseDefinedSymbols, parseDepfile, selectRuntimeCandidates,
  verifyBinder30Exports, verifyPrivateLoaderProxy, auditSelectedClosure, auditQbionicImports,
  explainStaticLinkGaps, parseArchiveExtractions, ndkRevision, ndkLinkPins, manualLinkArguments,
  qBionicPins, qCxxProviderPins, qCxx, snapshotPin,
  runtimeRoot, verifiedRuntimeInputs, vintfRoot, verifiedVintfInputs,
  extractorKey, readVendorCache, vendorCacheDirectory, fileHash,
} = reviewedHelpers;

export const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const hashFile = filename => digest(fs.readFileSync(filename));
const fail = message => { throw new Error(message); };
const under = (root, filename) => filename.startsWith(`${root}${path.sep}`);
const outline = name => /^__aarch64_(?:cas|swp|ldadd|ldclr|ldeor|ldset)\d+_/.test(name);
export function gnuVersionHash(name) {
  let hash = 0;
  for (const byte of Buffer.from(name, 'utf8')) {
    hash = ((hash << 4) + byte) >>> 0;
    const high = hash & 0xf0000000;
    if (high) hash = (hash ^ (high >>> 24)) >>> 0;
    hash = (hash & ~high) >>> 0;
  }
  return hash;
}

// Independent, vibrator-local ELF/GNU reader. Readelf remains evidence for the
// unchanged Lights checks; it cannot supply or override this binary metadata.
export function parseElfMetadata(bytes, { table = 'dynamic', sourceRole, sourcePath, inputPath,
  providerName, sourceRomVersion, abi } = {}) {
  const sourceContext = {
    ...(typeof sourceRole === 'string' ? { role: sourceRole.slice(0, 96) } : {}),
    ...(typeof sourcePath === 'string' ? { path: sourcePath.slice(0, 384) } : {}),
    ...(typeof inputPath === 'string' ? { inputPath: inputPath.slice(0, 384) } : {}),
    ...(typeof providerName === 'string' ? { provider: providerName.slice(0, 128) } : {}),
    ...(typeof sourceRomVersion === 'string' ? { romVersion: sourceRomVersion.slice(0, 64) } : {}),
    ...(typeof abi === 'string' ? { abi: abi.slice(0, 48) } : {}),
  };
  const contextText = Object.keys(sourceContext).length ? ` ${JSON.stringify(sourceContext)}` : '';
  const reject = (message, evidence) => fail(`Vibrator ELF metadata${contextText}: ${message}${evidence ? `; ${JSON.stringify(evidence).slice(0, 1536)}` : ''}`);
  if (!Buffer.isBuffer(bytes) || bytes.length < 52 || bytes.subarray(0, 4).toString('hex') !== '7f454c46'
      || ![1, 2].includes(bytes[4]) || bytes[5] !== 1 || bytes[6] !== 1) reject('unsupported or truncated ELF identity');
  const wide = bytes[4] === 2, headerSize = wide ? 64 : 52, sectionSize = wide ? 64 : 40;
  const range = (offset, length) => {
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 0 || offset > bytes.length - length)
      reject('truncated or overflowing file range');
    return offset;
  };
  range(0, headerSize);
  const u16 = at => bytes.readUInt16LE(range(at, 2));
  const u32 = at => bytes.readUInt32LE(range(at, 4));
  const word = at => wide ? bytes.readBigUInt64LE(range(at, 8)) : BigInt(u32(at));
  const number = value => { if (value > BigInt(Number.MAX_SAFE_INTEGER)) reject('integer exceeds safe file bounds'); return Number(value); };
  const sizeValue = value => value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value.toString();
  const elfType = u16(16), machine = u16(18), sectionOffset = number(word(wide ? 40 : 32));
  if (u32(20) !== 1 || u16(wide ? 52 : 40) !== headerSize) reject('ELF header revision or size mismatch');
  const sectionCount = u16(wide ? 60 : 48), nameIndex = u16(wide ? 62 : 50);
  if (![1, 2, 3].includes(elfType) || ![40, 183].includes(machine) || (machine === 183) !== wide)
    reject('unsupported ELF type/Android ABI');
  if (!sectionCount || nameIndex === 0xffff || u16(wide ? 58 : 46) !== sectionSize) reject('missing or unsupported extended section table');
  range(sectionOffset, sectionCount * sectionSize);
  const sections = Array.from({ length: sectionCount }, (_, index) => {
    const at = sectionOffset + index * sectionSize;
    const section = { index, nameOffset: u32(at), type: u32(at + 4), flags: word(at + 8), address: word(at + (wide ? 16 : 12)),
      offset: number(word(at + (wide ? 24 : 16))), size: number(word(at + (wide ? 32 : 20))),
      link: u32(at + (wide ? 40 : 24)), info: u32(at + (wide ? 44 : 28)), entrySize: number(word(at + (wide ? 56 : 36))) };
    if (section.type !== 8) range(section.offset, section.size); // SHT_NOBITS has no file bytes.
    return section;
  });
  const string = (section, offset) => {
    if (!section || section.type !== 3 || !Number.isInteger(offset) || offset < 0 || offset >= section.size) reject('invalid string-table reference');
    const at = section.offset + offset, end = bytes.indexOf(0, at);
    if (end < at || end >= section.offset + section.size) reject('unterminated ELF string');
    const text = bytes.toString('utf8', at, end);
    if (!Buffer.from(text, 'utf8').equals(bytes.subarray(at, end))) reject('invalid UTF-8 ELF name');
    return text;
  };
  if (nameIndex >= sectionCount) reject('invalid section-name table');
  for (const section of sections) section.name = nameIndex ? string(sections[nameIndex], section.nameOffset) : '';
  const one = type => {
    const matches = sections.filter(section => section.type === type);
    if (matches.length > 1) reject(`ambiguous section type ${type}`);
    return matches[0];
  };
  const symbols = one(table === 'static' || elfType === 1 ? 2 : 11);
  if (!symbols || symbols.entrySize !== (wide ? 24 : 16) || symbols.size % symbols.entrySize) reject('missing or malformed symbol table');
  const strings = sections[symbols.link];
  if (strings?.type !== 3) reject('symbol table has no linked string table');
  const programHeaders = [];
  if (symbols.type === 11) {
    const programOffset = number(word(wide ? 32 : 28)), count = u16(wide ? 56 : 44), entrySize = wide ? 56 : 32;
    if (!count || count === 0xffff || u16(wide ? 54 : 42) !== entrySize) reject('missing or unsupported dynamic program headers');
    range(programOffset, count * entrySize);
    for (let index = 0; index < count; ++index) {
      const at = programOffset + index * entrySize;
      const entry = { type: u32(at), offset: number(word(at + (wide ? 8 : 4))), address: word(at + (wide ? 16 : 8)),
        fileSize: number(word(at + (wide ? 32 : 16))), memorySize: word(at + (wide ? 40 : 20)) };
      range(entry.offset, entry.fileSize);
      if (BigInt(entry.fileSize) > entry.memorySize) reject('program file range exceeds memory range');
      programHeaders.push(entry);
    }
  }
  const mapped = section => {
    if (!(section.flags & 2n)) reject('runtime metadata section is not allocated');
    const matches = programHeaders.filter(entry => entry.type === 1 && section.address >= entry.address
      && section.address + BigInt(section.size) <= entry.address + BigInt(entry.fileSize));
    if (!matches.length || matches.some(entry => BigInt(section.offset) !== BigInt(entry.offset) + section.address - entry.address))
      reject('runtime metadata section disagrees with file-backed PT_LOAD mapping');
  };
  const versym = symbols.type === 11 ? one(0x6fffffff) : null;
  const verneed = symbols.type === 11 ? one(0x6ffffffe) : null;
  const verdef = symbols.type === 11 ? one(0x6ffffffd) : null;
  if (versym && (versym.entrySize !== 2 || versym.link !== symbols.index || versym.size !== symbols.size / symbols.entrySize * 2)) reject('versym/symbol count or link mismatch');
  if ((verneed || verdef) && !versym) reject('GNU version declarations lack their symbol version table');
  const needs = new Map(), definitions = new Map(), versionRecords = [];
  // vn_next/vd_next link fixed headers; they do not bound the owner's auxiliaries.
  // Claim disjoint file ranges across both version sections, including every
  // fixed header before following that section's independently linked aux chains.
  const versionOwnership = [];
  const claimVersionRange = (section, offset, size, kind, recordOffset, ordinal) => {
    const fileOffset = section.offset + offset, end = fileOffset + size;
    let low = 0, high = versionOwnership.length;
    while (low < high) {
      const middle = Math.floor((low + high) / 2);
      if (versionOwnership[middle].fileOffset < fileOffset) low = middle + 1; else high = middle;
    }
    const conflict = [versionOwnership[low - 1], versionOwnership[low]]
      .find(entry => entry && entry.fileOffset < end && fileOffset < entry.fileOffset + entry.size);
    if (conflict) return conflict;
    versionOwnership.splice(low, 0, { sectionIndex: section.index, kind, recordOffset, ordinal, fileOffset, size });
    return null;
  };
  function versions(section, need) {
    if (!section) return 0;
    if (section.link !== strings.index) reject('GNU version string-table link mismatch');
    let relative = 0;
    const seen = new Set(), headers = [], recordSize = need ? 16 : 20;
    const versionSection = { role: need ? 'VERNEED' : 'VERDEF', name: section.name, index: section.index, type: section.type,
      fileOffset: section.offset, size: section.size, link: section.link, declaredRecords: section.info };
    while (true) {
      if (seen.has(relative) || relative < 0 || relative > section.size - recordSize) reject('invalid GNU version record chain');
      seen.add(relative); const at = section.offset + relative;
      const conflict = claimVersionRange(section, relative, recordSize, 'record-header', relative);
      if (conflict) reject('overlapping GNU version record ownership', {
        diagnosticCode: 'GNU_VERSION_RECORD_RANGE_CONFLICT', versionSection,
        record: { sectionRelativeOffset: relative, fileOffset: at, fixedSize: recordSize }, ownershipConflict: conflict });
      if (u16(at) !== 1) reject('unknown GNU version metadata revision');
      const auxCount = u16(at + (need ? 2 : 6)), auxOffset = u32(at + (need ? 8 : 12));
      const next = u32(at + (need ? 12 : 16));
      if (next && (next < recordSize || relative + next > section.size - recordSize)) reject('overlapping or truncated GNU version record boundary');
      const provider = need ? string(strings, u32(at + 4)) : null;
      if (!auxCount || auxCount > 4096 || auxOffset < recordSize || need && !provider) reject('invalid GNU version auxiliary header');
      headers.push({ relative, at, auxCount, auxOffset, next, provider });
      if (!next) break;
      relative += next;
    }
    if (headers.length !== section.info) reject('GNU version record count conflicts with section');
    for (const { relative, at, auxCount, auxOffset, next, provider } of headers) {
      let aux = relative + auxOffset;
      const auxSeen = new Set(), auxiliaries = []; let firstName;
      for (let index = 0; index < auxCount; ++index) {
        const auxSize = need ? 16 : 8;
        const inSection = Number.isSafeInteger(aux) && aux >= relative + recordSize && aux <= section.size - auxSize;
        const conflict = inSection && !auxSeen.has(aux)
          ? claimVersionRange(section, aux, auxSize, 'auxiliary', relative, index) : null;
        if (!inSection || auxSeen.has(aux) || conflict) {
          let rawAuxiliary = null;
          if (inSection) {
            const rawAt = section.offset + aux;
            rawAuxiliary = need
              ? { hash: u32(rawAt), flags: u16(rawAt + 4), other: u16(rawAt + 6), nameOffset: u32(rawAt + 8), next: u32(rawAt + 12) }
              : { nameOffset: u32(rawAt), next: u32(rawAt + 4) };
          }
          const rawRecord = need
            ? { revision: u16(at), auxiliaryCount: auxCount, providerStringOffset: u32(at + 4),
              auxiliaryOffset: auxOffset, nextRecordDelta: next }
            : { revision: u16(at), flags: u16(at + 2), versionIndex: u16(at + 4), auxiliaryCount: auxCount,
              hash: u32(at + 8), auxiliaryOffset: auxOffset, nextRecordDelta: next };
          reject('GNU version auxiliary range is outside its section, repeated or overlaps owned bytes', {
            diagnosticCode: 'GNU_VERSION_AUXILIARY_RANGE_CONFLICT', versionSection,
            record: { sectionRelativeOffset: relative, fileOffset: section.offset + relative, fixedSize: recordSize,
              auxiliaryOffsetField: auxOffset, auxiliaryCount: auxCount, nextRecordDelta: next, rawFields: rawRecord,
              nextRecordHeaderOffset: next ? relative + next : null },
            auxiliary: { ordinal: index, sectionRelativeOffset: aux, fileOffset: section.offset + aux,
              fixedSize: auxSize, availableSectionBytes: inSection ? section.size - aux : 0, rawFields: rawAuxiliary },
            ...(conflict ? { ownershipConflict: conflict } : {}),
          });
        }
        auxSeen.add(aux); const address = section.offset + aux;
        const name = string(strings, u32(address + (need ? 8 : 0)));
        const auxNext = u32(address + (need ? 12 : 4));
        if (!name) reject('empty GNU version name');
        firstName ??= name;
        auxiliaries.push({ offset: aux, name });
        if (need) {
          const raw = u16(address + 6), versionIndex = raw & 0x7fff;
          if (versionIndex <= 1 || needs.has(versionIndex)) reject('reserved or conflicting VERNEED version index');
          const hash = u32(address);
          if (hash !== gnuVersionHash(name)) reject('VERNEED name/hash evidence conflicts');
          needs.set(versionIndex, { name, provider, flags: u16(address + 4), rawIndex: raw, hash,
            sectionIndex: section.index, recordOffset: relative, auxiliaryOffset: aux });
        }
        if (index + 1 < auxCount) {
          if (auxNext < auxSize) reject('truncated GNU version auxiliary chain');
          aux += auxNext;
        } else if (auxNext !== 0) reject('GNU version auxiliary count conflicts with chain');
      }
      if (!need) {
        const rawIndex = u16(at + 4), versionIndex = rawIndex & 0x7fff, flags = u16(at + 2);
        if (!versionIndex || definitions.has(versionIndex) || versionIndex === 1 && !(flags & 1) || flags & 1 && versionIndex !== 1
            || [...definitions.values()].some(entry => entry.name === firstName)) reject('reserved or conflicting VERDEF version index/name');
        const hash = u32(at + 8);
        if (hash !== gnuVersionHash(firstName)) reject('VERDEF name/hash evidence conflicts');
        definitions.set(versionIndex, { name: firstName, flags, rawIndex, hash,
          sectionIndex: section.index, recordOffset: relative, auxiliaryOffset: auxiliaries[0].offset });
      }
      versionRecords.push({ sectionIndex: section.index, stringTableIndex: section.link,
        role: need ? 'VERNEED' : 'VERDEF', offset: relative, next, auxCount, auxiliaries, provider });
    }
    return headers.length;
  }
  const needCount = versions(verneed, true), definitionCount = versions(verdef, false);
  for (const index of needs.keys()) if (definitions.has(index)) reject('conflicting VERNEED/VERDEF index');
  const dynamic = symbols.type === 11 ? one(6) : null, dynamicValues = new Map(), needed = [];
  let soname;
  if (symbols.type === 11) {
    if (!dynamic || dynamic.link !== strings.index || dynamic.entrySize !== (wide ? 16 : 8) || dynamic.size % dynamic.entrySize)
      reject('missing or malformed linked dynamic table');
    for (const section of [symbols, strings, versym, verneed, verdef, dynamic].filter(Boolean)) mapped(section);
    const dynamicSegments = programHeaders.filter(entry => entry.type === 2);
    if (dynamicSegments.length !== 1 || dynamicSegments[0].offset !== dynamic.offset || dynamicSegments[0].address !== dynamic.address
        || dynamicSegments[0].fileSize !== dynamic.size) reject('PT_DYNAMIC/section metadata mismatch');
    let terminated = false;
    for (let at = dynamic.offset; at < dynamic.offset + dynamic.size; at += dynamic.entrySize) {
      const tag = number(word(at)), value = word(at + (wide ? 8 : 4));
      if (tag === 0) { terminated = true; break; }
      if (tag === 1) needed.push(string(strings, number(value)));
      else if (tag === 14) { if (soname !== undefined) reject('duplicate SONAME'); soname = string(strings, number(value)); }
      else if ([5, 6, 10, 11, 0x6ffffff0, 0x6ffffffc, 0x6ffffffd, 0x6ffffffe, 0x6fffffff].includes(tag)) {
        if (dynamicValues.has(tag)) reject('conflicting dynamic metadata tag');
        dynamicValues.set(tag, value);
      }
    }
    if (!terminated) reject('unterminated dynamic table');
    for (const [tag, expected, required] of [[5, strings.address, true], [10, BigInt(strings.size), true],
      [6, symbols.address, true], [11, BigInt(symbols.entrySize), true], [0x6ffffff0, versym?.address, !!versym],
      [0x6ffffffe, verneed?.address, !!verneed], [0x6fffffff, BigInt(needCount), !!verneed],
      [0x6ffffffc, verdef?.address, !!verdef], [0x6ffffffd, BigInt(definitionCount), !!verdef]]) {
      if (required ? dynamicValues.get(tag) !== expected : dynamicValues.has(tag)) reject(`dynamic/section metadata mismatch for tag ${tag}`);
    }
  }
  const typeNames = { 0: 'NOTYPE', 1: 'OBJECT', 2: 'FUNC', 3: 'SECTION', 4: 'FILE', 5: 'COMMON', 6: 'TLS', 10: 'GNU_IFUNC' };
  const bindingNames = { 0: 'LOCAL', 1: 'GLOBAL', 2: 'WEAK', 10: 'UNIQUE' };
  const strictImports = [], strictExports = [], strictDefinitions = [];
  for (let index = 1; index < symbols.size / symbols.entrySize; ++index) {
    const at = symbols.offset + index * symbols.entrySize;
    const rawName = string(strings, u32(at)), info = bytes[at + (wide ? 4 : 12)], visibility = bytes[at + (wide ? 5 : 13)] & 3;
    const sectionIndex = u16(at + (wide ? 6 : 14)), undefinedSymbol = sectionIndex === 0;
    if (sectionIndex === 0xffff) reject('unsupported extended symbol section index');
    if (!undefinedSymbol && sectionIndex < 0xff00 && sectionIndex >= sections.length) reject('defined symbol section index is out of range');
    const binding = bindingNames[info >> 4] ?? `BIND_${info >> 4}`, type = typeNames[info & 15] ?? `TYPE_${info & 15}`;
    if (undefinedSymbol && binding === 'UNIQUE' || symbols.type === 11 && undefinedSymbol && ['GLOBAL', 'WEAK'].includes(binding) && visibility !== 0)
      reject('invalid external symbol binding/visibility');
    const rawVersion = versym ? u16(versym.offset + index * 2) : 1, versionIndex = rawVersion & 0x7fff;
    if (rawVersion & 0x8000 && versionIndex <= 1) reject('hidden bit on reserved local/global version index');
    let version = null, versionProvider = null, versionSource = versionIndex === 0 ? 'reserved-local' : 'reserved-global';
    if (versionIndex > 1) {
      const entry = (undefinedSymbol ? needs : definitions).get(versionIndex);
      if (!entry) reject(undefinedSymbol ? 'undefined symbol lacks named VERNEED evidence' : 'defined symbol lacks VERDEF evidence');
      version = entry.name; versionProvider = undefinedSymbol ? entry.provider : null;
      versionSource = undefinedSymbol ? 'VERNEED' : 'VERDEF';
    }
    // Q/R bionic lookup_version_info treats raw VERSYM 0 and 1 as no requested
    // version. Keep index 0 distinct: it does not localize STB_GLOBAL/STB_WEAK
    // requests, prove their kind/provider, or make index-0 definitions exports.
    // Both exact linker.cpp sources are verified by the vibrator source catalog.
    if (elfType === 1 && rawName.includes('@')) reject('ET_REL symver requires a named final-provider proof; unsupported in this diagnostic');
    const symbol = { index, name: rawName, type, size: sizeValue(word(at + (wide ? 16 : 8))), value: sizeValue(word(at + (wide ? 8 : 4))), binding, weak: binding === 'WEAK',
      visibility, sectionIndex, version, versionProvider, versionSource, versionIndex, versionHidden: !!(rawVersion & 0x8000),
      default: !version || !(rawVersion & 0x8000) };
    if (!rawName) continue;
    if (undefinedSymbol && ['GLOBAL', 'WEAK'].includes(binding)) strictImports.push(symbol);
    else if (!undefinedSymbol) {
      strictDefinitions.push(symbol);
      if (['GLOBAL', 'WEAK', 'UNIQUE'].includes(binding) && [0, 3].includes(visibility) && versionIndex !== 0) strictExports.push(symbol);
    }
  }
  return { metadataVersion: 1, elfType, abi: `ELF${wide ? 64 : 32}-machine${machine}`, needed, soname, symbolCount: symbols.size / symbols.entrySize,
    metadataSha256: digest(bytes), symbolTable: symbols.type === 11 ? 'DYNSYM' : 'SYMTAB', strictImports, strictExports, strictDefinitions,
    programHeaders: programHeaders.map(entry => ({ ...entry, address: entry.address.toString(), memorySize: entry.memorySize.toString() })),
    gnuVersions: { versymPresent: !!versym, needs: [...needs.entries()], definitions: [...definitions.entries()], records: versionRecords,
      sections: [versym, verneed, verdef].filter(Boolean).map(section => ({ index: section.index, type: section.type,
        link: section.link, declaredCount: section.info, bytes: section.size, address: section.address.toString() })),
      reservedLocalIndex: 0, reservedGlobalIndex: 1, baseVerdefIsNotSymbolVersion: true } };
}

// Parse GNU readelf evidence independently of the binary reader. Never fill a
// missing textual field from raw metadata: all full symbol keys must agree.
export function parseReadelfSymbolMetadata(text, { table = 'dynamic' } = {}) {
  const reject = message => fail(`Vibrator GNU symbol evidence: ${message}`);
  if (typeof text !== 'string' || Buffer.byteLength(text) > 32 * 1024 * 1024) reject('missing or oversized output');
  const bits = text.match(/^\s*Class:\s+ELF(32|64)\s*$/m)?.[1];
  const machine = text.match(/^\s*Machine:\s+(ARM|AArch64)\s*$/m)?.[1];
  const elfType = { REL: 1, EXEC: 2, DYN: 3 }[text.match(/^\s*Type:\s+(REL|EXEC|DYN)\b/m)?.[1]];
  if (!elfType || !bits || machine !== (bits === '32' ? 'ARM' : 'AArch64')
      || !/^\s*Data:\s+2's complement, little endian\s*$/m.test(text)) reject('missing or conflicting Android ELF header');
  const symbolTable = table === 'static' || elfType === 1 ? 'SYMTAB' : 'DYNSYM';
  const tableName = symbolTable === 'SYMTAB' ? '.symtab' : '.dynsym';
  const rows = [], versions = [], needs = new Map(), definitions = new Map();
  let mode, selectedTables = 0, symbolCount, versionCount, provider, versionSections = new Set();
  for (const line of text.split('\n')) {
    let match;
    if ((match = line.match(/^Symbol table '([^']+)' contains (\d+) entr(?:y|ies):\s*$/))) {
      mode = match[1] === tableName ? 'symbols' : null;
      if (mode) { ++selectedTables; symbolCount = Number(match[2]); }
      continue;
    }
    if ((match = line.match(/^Version (symbols|needs|definition) section '[^']+' contains (\d+) entr(?:y|ies):\s*$/))) {
      mode = match[1]; provider = null;
      if (versionSections.has(mode)) reject('duplicate GNU version section');
      versionSections.add(mode);
      if (mode === 'symbols') { mode = 'versions'; versionCount = Number(match[2]); }
      continue;
    }
    if (mode === 'symbols' && /^\s*\d+:/.test(line)) {
      match = line.match(/^\s*(\d+):\s+([\da-f]+)\s+(\d+|0x[\da-f]+)\s+(.+?)\s+(LOCAL|GLOBAL|WEAK|UNIQUE)\s+(DEFAULT|INTERNAL|HIDDEN|PROTECTED)\s+(UND|ABS|COM|\d+)\s*(.*?)\s*$/i);
      if (!match || Number(match[1]) !== rows.length) reject('unparsed, repeated or missing symbol row');
      const [, index, value, size, kind, binding, visibility, section, printedName] = match;
      const type = kind === '<OS specific>: 10' || kind === 'IFUNC' ? 'GNU_IFUNC' : kind;
      rows.push({ index: Number(index), value: BigInt(`0x${value}`).toString(), size: BigInt(size).toString(), type, binding,
        visibility: { DEFAULT: 0, INTERNAL: 1, HIDDEN: 2, PROTECTED: 3 }[visibility],
        sectionIndex: { UND: 0, ABS: 0xfff1, COM: 0xfff2 }[section] ?? Number(section), printedName });
    } else if (mode === 'versions' && (match = line.match(/^\s*([\da-f]+):\s*(.*?)\s*$/i))) {
      if (Number.parseInt(match[1], 16) !== versions.length) reject('noncontiguous VERSYM rows');
      const fields = [...match[2].matchAll(/([\da-f]+)(h?)\s*\(([^)]+)\)/gi)];
      if (!fields.length || match[2].replace(/([\da-f]+)(h?)\s*\(([^)]+)\)/gi, '').trim()) reject('unparsed VERSYM field');
      for (const field of fields) versions.push({ index: Number.parseInt(field[1], 16), hidden: !!field[2], label: field[3] });
    } else if (mode === 'needs' && (match = line.match(/^\s*(?:0x)?[\da-f]+:\s+Version:\s+1\s+File:\s+(\S+)\s+Cnt:\s+\d+\s*$/i))) provider = match[1];
    else if (mode === 'needs' && (match = line.match(/^\s*(?:0x)?[\da-f]+:\s+Name:\s+(\S+)\s+Flags:.*?\s+Version:\s+(\d+)\s*$/i))) {
      const index = Number(match[2]);
      if (!provider || needs.has(index)) reject('missing provider or duplicate VERNEED index');
      needs.set(index, { name: match[1], provider });
    } else if (mode === 'definition' && (match = line.match(/^\s*(?:0x)?[\da-f]+:\s+Rev:\s+1\s+Flags:.*?\s+Index:\s+(\d+)\s+Cnt:\s+\d+\s+Name:\s+(\S+)\s*$/i))) {
      const index = Number(match[1]);
      if (definitions.has(index)) reject('duplicate VERDEF index');
      definitions.set(index, { name: match[2] });
    } else if (/^\S/.test(line) && !/^\s*(?:Num:|Addr:)/.test(line)) mode = null;
  }
  if (selectedTables !== 1 || rows.length !== symbolCount || !symbolCount) reject('missing, ambiguous or incomplete selected symbol table');
  const dynamic = symbolTable === 'DYNSYM', versymPresent = dynamic && versionSections.has('symbols');
  if (versymPresent && (versionCount !== symbolCount || versions.length !== symbolCount)) reject('VERSYM/symbol count mismatch');
  const strictImports = [], strictDefinitions = [], strictExports = [];
  for (const row of rows) {
    const encoded = versymPresent ? versions[row.index] : { index: 1, hidden: false }, versionIndex = encoded.index;
    const undefinedSymbol = row.sectionIndex === 0;
    let version = null, versionProvider = null, versionSource = versionIndex === 0 ? 'reserved-local' : 'reserved-global';
    if (versionIndex > 1) {
      const entry = (undefinedSymbol ? needs : definitions).get(versionIndex);
      if (!entry) reject('symbol lacks its own named VERNEED/VERDEF entry');
      version = entry.name; versionProvider = undefinedSymbol ? entry.provider : null; versionSource = undefinedSymbol ? 'VERNEED' : 'VERDEF';
    }
    if (versymPresent && encoded.label !== (versionIndex === 0 ? '*local*' : versionIndex === 1 ? '*global*' : version)) reject('VERSYM label/role disagrees');
    let name = row.printedName;
    if (dynamic) {
      const decorated = name.match(/^(\S+?)@@?(\S+?)(?:\s+\((\d+)\))?$/);
      if (decorated) {
        if (decorated[2] !== version || decorated[3] && Number(decorated[3]) !== versionIndex
            || name.includes('@@') !== (!undefinedSymbol && !encoded.hidden)) reject('symbol suffix disagrees with its raw version role');
        name = decorated[1];
      }
    }
    if (/\s/.test(name)) reject('unparsed symbol name/version suffix');
    const symbol = { ...row, name, weak: row.binding === 'WEAK', version, versionProvider, versionSource, versionIndex,
      versionHidden: encoded.hidden, default: !version || !encoded.hidden };
    if (!name) continue;
    if (undefinedSymbol && ['GLOBAL', 'WEAK'].includes(row.binding)) strictImports.push(symbol);
    else if (!undefinedSymbol) {
      strictDefinitions.push(symbol);
      if (['GLOBAL', 'WEAK', 'UNIQUE'].includes(row.binding) && [0, 3].includes(row.visibility) && versionIndex !== 0) strictExports.push(symbol);
    }
  }
  return { abi: `ELF${bits}-machine${bits === '32' ? 40 : 183}`, elfType, symbolTable, symbolCount, strictImports, strictDefinitions, strictExports,
    gnuVersions: { versymPresent, needs: dynamic ? [...needs] : [], definitions: dynamic ? [...definitions] : [] } };
}
const symbolKey = symbol => [symbol.index, symbol.name, symbol.binding, symbol.weak, symbol.type, String(symbol.size), String(symbol.value),
  symbol.visibility, symbol.sectionIndex, symbol.version, symbol.versionProvider, symbol.versionSource, symbol.versionIndex, symbol.versionHidden, symbol.default];
const sortedKeys = (items, key) => items.map(item => JSON.stringify(key(item))).sort(); // A multiset, never a Set.
export function symbolReaderAgreement(metadata, independent, legacy) {
  const gaps = [];
  const equal = (label, left, right, key = value => value) => {
    if (!Array.isArray(left) || !Array.isArray(right) || JSON.stringify(sortedKeys(left, key)) !== JSON.stringify(sortedKeys(right, key))) gaps.push(label);
  };
  if (!independent) return { passed: false, gaps: ['independent-symbol-evidence-missing'] };
  for (const field of ['abi', 'elfType', 'symbolTable', 'symbolCount']) if (metadata[field] !== independent[field]) gaps.push(field);
  if (metadata.gnuVersions?.versymPresent !== independent.gnuVersions?.versymPresent) gaps.push('versym-presence');
  equal('imports-full-key', metadata.strictImports, independent.strictImports, symbolKey);
  equal('definitions-full-key', metadata.strictDefinitions?.filter(symbol => symbol.binding !== 'LOCAL'), independent.strictDefinitions?.filter(symbol => symbol.binding !== 'LOCAL'), symbolKey);
  const exports = metadata.symbolExportScope === 'linked-component' && metadata.elfType === 1
    ? independent.strictDefinitions.filter(symbol => ['GLOBAL', 'WEAK', 'UNIQUE'].includes(symbol.binding)) : independent.strictExports;
  equal('exports-full-key', metadata.strictExports, exports, symbolKey);
  for (const role of ['needs', 'definitions']) equal(`GNU-${role}-identity`, metadata.gnuVersions?.[role], independent.gnuVersions?.[role],
    ([index, entry]) => [index, entry.name, role === 'needs' ? entry.provider : null]);
  if (legacy) {
    equal('legacy-imports', legacy.allVersionedImports ?? legacy.versionedImports, metadata.strictImports, symbol => [symbol.name, symbol.version, symbol.weak === true]);
    equal('legacy-exports', legacy.versionedExports, metadata.strictExports, symbol => [symbol.name, symbol.version, symbol.default === true]);
    for (const [field, weak] of [['versionedImports', false], ['weakImports', true]])
      if (legacy[field]) equal(`legacy-${field}`, legacy[field], metadata.strictImports.filter(symbol => symbol.weak === weak), symbol => [symbol.name, symbol.version]);
    for (const [field, symbols] of [['imports', metadata.strictImports.filter(symbol => !symbol.weak)], ['exports', metadata.strictExports]])
      if (legacy[field]) equal(`legacy-${field}-names`, legacy[field], [...new Set(symbols.map(symbol => symbol.name))]);
  }
  return { passed: !gaps.length, gaps, fullKeyMultiplicityCompared: true, rawReservedIndicesPreserved: true };
}
export function inspectSymbolReaders(bytes, text, options = {}) {
  const metadata = parseElfMetadata(bytes, options), independentReadelfMetadata = parseReadelfSymbolMetadata(text, options);
  const agreement = symbolReaderAgreement(metadata, independentReadelfMetadata);
  if (!agreement.passed) fail(`Vibrator independent symbol-key disagreement: ${agreement.gaps.join(', ')}`);
  return { ...metadata, independentReadelfMetadata, symbolReaderAgreement: agreement };
}

export function strictSymbolCompatibility(request, definition) {
  const callable = type => ['FUNC', 'GNU_IFUNC'].includes(type);
  const observable = type => callable(type) || ['OBJECT', 'TLS'].includes(type);
  const kindObservable = observable(request.type) && observable(definition.type);
  const kindMatches = kindObservable && (request.type === definition.type || callable(request.type) && callable(definition.type));
  const data = ['OBJECT', 'TLS'].includes(request.type), requestedSize = request.size == null ? null : BigInt(request.size);
  const definedSize = definition.size == null ? null : BigInt(definition.size);
  const sizeApplicable = data && requestedSize !== null && requestedSize > 0n;
  const sizeMatches = !sizeApplicable || definedSize !== null && requestedSize === definedSize;
  const indirectFunction = request.type === 'GNU_IFUNC' || definition.type === 'GNU_IFUNC';
  const unknownDataBound = data && !sizeApplicable;
  return { passed: kindMatches && sizeMatches && !indirectFunction && !unknownDataBound, kindObservable, kindMatches, sizeApplicable, sizeMatches,
    dataBoundObligation: unknownDataBound ? 'positive requested data storage bound unobservable' : null,
    indirectFunctionObligation: indirectFunction ? 'IFUNC resolver/selected-target ABI unproved; no runtime binding inferred' : null,
    requestedKind: request.type ?? null, definedKind: definition.type ?? null,
    requestedSize: request.size ?? null, definedSize: definition.size ?? null,
    sizeObservation: callable(request.type) ? 'function-code-lengths-are-evidence-only'
      : data && !sizeApplicable ? 'no-positive-requested-storage-bound-observable' : 'positive-data-storage-bound',
    kindObligation: kindObservable ? null : 'symbol-kind-unobservable; no ABI compatibility inferred' };
}

export function auditStrictMetadata(roots, providers) {
  const byName = new Map(providers.map(node => [node.name, node]));
  if (byName.size !== providers.length) fail('Ambiguous strict provider SONAME');
  const all = new Map(), queue = [...roots], missing = [], gaps = [], resolutions = [], unobservable = [];
  while (queue.length) {
    const node = queue.shift(); if (all.has(node.path)) continue; all.set(node.path, node);
    if (node.metadataVersion !== 1 || ![1, 2, 3].includes(node.elfType) || !Array.isArray(node.strictImports) || !Array.isArray(node.strictExports))
      gaps.push({ requester: node.path, reason: 'binary-symbol-metadata-unavailable' });
    for (const name of node.needed ?? []) {
      const provider = byName.get(name);
      if (!provider || provider.abi !== node.abi) missing.push({ requester: node.path, name, abi: node.abi });
      else queue.push(provider);
    }
  }
  for (const node of all.values()) {
    const scope = [], pending = node.elfType === 1 ? roots.filter(root => root.elfType === 1 && root.abi === node.abi) : [node], seen = new Set();
    while (pending.length) {
      const candidate = pending.shift(); if (seen.has(candidate.path)) continue; seen.add(candidate.path); scope.push(candidate);
      for (const name of candidate.needed ?? []) {
        const provider = byName.get(name); if (provider?.abi === node.abi) pending.push(provider);
      }
    }
    for (const request of node.strictImports ?? []) {
      if (![0, 1, 2, 3].includes(request.visibility)) {
        gaps.push({ requester: node.path, ...request, reason: 'request-visibility-unobservable' }); continue;
      }
      const localVisibility = request.visibility === 1 || request.visibility === 2;
      if (localVisibility && node.elfType !== 1) {
        gaps.push({ requester: node.path, ...request, reason: 'external-hidden-or-internal-undefined-request' }); continue;
      }
      const androidLocalIndexRequest = request.versionIndex === 0 && [2, 3].includes(node.elfType)
        && node.symbolTable === 'DYNSYM' && node.gnuVersions?.versymPresent === true
        && request.version === null && request.versionProvider === null && request.versionSource === 'reserved-local'
        && request.versionHidden === false && request.sectionIndex === 0 && request.visibility === 0
        && ['GLOBAL', 'WEAK'].includes(request.binding);
      if (!Number.isInteger(request.versionIndex) || request.versionIndex < 0 || request.versionIndex > 0x7fff
          || request.versionIndex === 0 && !androidLocalIndexRequest
          || (request.version ? request.versionIndex <= 1 : request.versionIndex > 1
            || request.versionSource !== (request.versionIndex === 0 ? 'reserved-local' : 'reserved-global'))) {
        gaps.push({ requester: node.path, ...request, reason: 'conflicting-reserved-version-evidence' }); continue;
      }
      if (request.version && (request.versionSource !== 'VERNEED' || !request.versionProvider)) {
        gaps.push({ requester: node.path, ...request, reason: 'named-VERNEED-provider-unobservable' }); continue;
      }
      const matching = scope.flatMap(provider => (provider.strictExports ?? []).filter(definition =>
        definition.name === request.name && (!localVisibility || provider.elfType === 1)
          && (request.version ? definition.version === request.version : !definition.version || definition.default === true))
        .map(definition => ({ provider, definition })));
      const named = request.version ? matching.filter(({ provider }) => (provider.soname ?? provider.name) === request.versionProvider) : matching;
      // A matching named provider is necessary. It does not establish that a
      // competing definition in this requester's visible closure is irrelevant.
      const candidates = matching.map(({ provider, definition }) => ({ provider: provider.path,
        providerSoname: provider.soname ?? provider.name, definition, compatibility: strictSymbolCompatibility(request, definition),
        namedProvider: !request.version || (provider.soname ?? provider.name) === request.versionProvider,
        definitionVersionEvidence: definition.version ? definition.versionSource === 'VERDEF' && definition.versionIndex > 1 : definition.versionIndex === 1 }));
      const resolved = named.length > 0 && candidates.length === 1
        && candidates.every(candidate => candidate.compatibility.passed && candidate.definitionVersionEvidence) ? candidates[0] : null;
      if (resolved) {
        resolutions.push({ requester: node.path, ...request, ...resolved });
        if (resolved.compatibility.sizeObservation === 'no-positive-requested-storage-bound-observable')
          unobservable.push({ requester: node.path, name: request.name, obligation: 'data-size-bound-not-encoded', applicable: false });
      } else {
        const reason = !named.length ? localVisibility ? 'hidden-or-internal-request-missing-linked-component-definition'
          : request.version && matching.length ? 'wrong-named-VERNEED-provider' : 'no-reachable-symbol-provider'
          : candidates.some(candidate => !candidate.definitionVersionEvidence) ? 'conflicting-definition-version-evidence'
            : candidates.some(candidate => !candidate.compatibility.kindObservable) ? 'symbol-kind-unobservable'
              : candidates.some(candidate => candidate.compatibility.indirectFunctionObligation) ? 'IFUNC-target-ABI-unproved'
                : candidates.some(candidate => candidate.compatibility.dataBoundObligation) ? 'data-size-bound-unobservable'
                : candidates.some(candidate => !candidate.compatibility.passed) ? 'symbol-kind-or-data-size-mismatch' : 'ambiguous-reachable-definitions';
        gaps.push({ requester: node.path, ...request, reason, candidates });
        if (['symbol-kind-unobservable', 'IFUNC-target-ABI-unproved', 'data-size-bound-unobservable'].includes(reason))
          unobservable.push({ requester: node.path, name: request.name, obligation: reason === 'symbol-kind-unobservable' ? 'symbol-kind'
            : reason === 'IFUNC-target-ABI-unproved' ? 'IFUNC-target-ABI' : 'data-size-bound-not-encoded', applicable: true });
      }
    }
  }
  return { passed: !missing.length && !gaps.length, metadataReader: 'vibrator-local-binary-GNU-v1', missingDependencies: missing,
    symbolGaps: gaps, resolutions, unobservableObligations: unobservable,
    functionLengthsComparedAsData: false, runtimeBindingValidated: false };
}

// Validate every real entry point before mkdir, child process, ROM read, or
// compiler/service execution. The workflow also guards before its setup steps.
export function assertRunnerHost({ platform = process.platform, env = process.env,
  projectDirectory = project, cwd = process.cwd() } = {}) {
  const expected = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
  if (platform !== 'linux' || env.GITHUB_ACTIONS !== 'true' || env.RUNNER_ENVIRONMENT !== 'github-hosted'
      || env.RUNNER_OS !== 'Linux' || env.RUNNER_ARCH !== 'X64' || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
      || env.GITHUB_WORKSPACE !== expected || projectDirectory !== expected || cwd !== expected
      || env.RUNNER_TEMP !== '/home/runner/work/_temp')
    fail('Vibrator diagnostics are restricted to the exact GitHub-hosted repository/workspace');
}
export function assertRealRunner() {
  assertCanonicalRunner();
  if (JSON.stringify(verifyHelperImportClosure()) !== JSON.stringify(helperImportClosureEvidence))
    fail('Evaluated reviewed helper import closure changed since its pre-evaluation verification');
}
export function assertCanonicalRunner({ platform = process.platform, env = process.env,
  projectDirectory = project, cwd = process.cwd(), filesystem = fs } = {}) {
  assertRunnerHost({ platform, env, projectDirectory, cwd });
  const identities = [];
  for (const directory of [...new Set([cwd, projectDirectory, env.RUNNER_TEMP])]) {
    const actual = filesystem.lstatSync(directory, { bigint: true });
    if (!actual.isDirectory() || actual.isSymbolicLink() || filesystem.realpathSync(directory) !== directory)
      fail('Runner cwd/workspace/temp must be canonical ordinary directories');
    const descriptor = filesystem.openSync(directory, filesystem.constants.O_RDONLY | filesystem.constants.O_DIRECTORY | filesystem.constants.O_NOFOLLOW);
    try {
      const opened = filesystem.fstatSync(descriptor, { bigint: true }), after = filesystem.lstatSync(directory, { bigint: true });
      const identity = item => [item.dev, item.ino, item.mode, item.uid].map(String).join(':');
      if (!opened.isDirectory() || opened.isSymbolicLink() || !after.isDirectory() || after.isSymbolicLink()
          || identity(actual) !== identity(opened) || identity(opened) !== identity(after) || filesystem.realpathSync(directory) !== directory)
        fail('Runner cwd/workspace/temp directory identity changed during canonical guard');
      identities.push({ path: directory, dev: String(opened.dev), ino: String(opened.ino), mode: String(opened.mode), uid: String(opened.uid) });
    } finally { filesystem.closeSync(descriptor); }
  }
  return identities;
}
export function prepareOutput(name) {
  assertRealRunner();
  const directory = path.resolve(process.env.RUNNER_TEMP, name);
  if (!under(process.env.RUNNER_TEMP, directory) || path.dirname(directory) !== process.env.RUNNER_TEMP)
    fail('Report output must be an immediate private child of runner temp');
  if (fs.existsSync(directory) && (!fs.lstatSync(directory).isDirectory() || fs.realpathSync(directory) !== directory))
    fail('Report output cannot be a symlink');
  fs.mkdirSync(directory, { recursive: true });
  return directory;
}
export function writeJsonBounded(filename, value, limit = 256 * 1024) {
  const text = `${JSON.stringify(value, null, 2)}\n`;
  if (Buffer.byteLength(text) > limit) fail('Bounded report limit exceeded; full evidence must stay in its separate artifact');
  const descriptor = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW, 0o600);
  try {
    const actual = fs.fstatSync(descriptor);
    if (!actual.isFile() || actual.nlink !== 1) fail('Bounded report cannot follow links or overwrite a shared inode');
    fs.ftruncateSync(descriptor, 0);
    fs.writeFileSync(descriptor, text);
  } finally { fs.closeSync(descriptor); }
}
function execute(command, args, options = {}) {
  return execFileSync(command, args, { timeout: 120000, maxBuffer: 32 * 1024 * 1024, ...options });
}
function assertEvidenceDirectory(directory) {
  const expected = path.join(process.env.RUNNER_TEMP, 'hal-vibrator-adapter-full-evidence');
  if (directory !== expected || fs.realpathSync(directory) !== expected || !fs.lstatSync(directory).isDirectory())
    fail('Full native evidence must stay in its canonical dedicated runner directory');
}
function compile(compiler, args, directory, label) {
  const outcome = spawnSync(compiler, args, { encoding: 'utf8', timeout: 180000, maxBuffer: 16 * 1024 * 1024 });
  const log = `${outcome.stdout ?? ''}${outcome.stderr ?? ''}${outcome.error ? outcome.error.message : ''}`;
  fs.writeFileSync(path.join(directory, `${label}.txt`), log);
  return { passed: outcome.status === 0 && !outcome.signal && !outcome.error,
    exit: outcome.status, signal: outcome.signal, error: outcome.error?.message ?? null,
    log: `${label}.txt`, logSha256: digest(log), logBytes: Buffer.byteLength(log) };
}
function inspected(filename, target, tools, name, source, sourceRole, sourceRomVersion) {
  const bytes = fs.readFileSync(filename);
  inspectElfIdentity(bytes, target, 3);
  const text = execute('/usr/bin/readelf', ['--wide', '--file-header', '--dynamic', '--dyn-syms', '--version-info', filename], { encoding: 'utf8' });
  const parsed = parsePlatformSymbols(text);
  const metadata = inspectSymbolReaders(bytes, text, { sourceRole: sourceRole ?? 'selected-ELF', sourcePath: source ?? filename,
    inputPath: filename, providerName: name, sourceRomVersion, abi: `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}` });
  if (JSON.stringify(parsed.needed) !== JSON.stringify(metadata.needed) || parsed.soname !== metadata.soname)
    fail('Readelf/binary dynamic provider metadata disagrees');
  if (name && name !== 'ld-android.so' && parsed.soname !== name) fail(`Provider SONAME differs: ${name}`);
  const agreement = symbolReaderAgreement(metadata, metadata.independentReadelfMetadata, parsed);
  if (!agreement.passed) fail(`Vibrator independent symbol-key disagreement: ${agreement.gaps.join(', ')}`);
  return { path: filename, name, source, sourceRole, sourceRomVersion, abi: `ELF${target.class === 1 ? '32' : '64'}-machine${target.machine}`,
    sha256: digest(bytes), bytes: bytes.length, ...parsed, ...metadata };
}
// The predecessor checks all strong imports and all Bionic weak imports. Add an
// independent all-weak closure check for this adapter without changing its code.
export function auditAllImports(roots, providers) {
  const readerGaps = [...new Set([...roots, ...providers])].flatMap(node => {
    const agreement = symbolReaderAgreement(node, node.independentReadelfMetadata, node);
    return agreement.passed ? [] : [{ path: node.path, ...agreement }];
  });
  const original = auditSelectedClosure(roots.map(node => ({ ...node, versionedImports: node.allVersionedImports ?? node.versionedImports })),
    providers.map(node => ({ ...node, versionedImports: node.allVersionedImports ?? node.versionedImports })));
  const strictMetadata = auditStrictMetadata(roots, providers);
  return { ...original, strictMetadata, independentSymbolReaders: { passed: !readerGaps.length, gaps: readerGaps },
    passed: original.passed && strictMetadata.passed && !readerGaps.length };
}
function dependencyEvidence(filename, roots, ndk) {
  const canonical = fs.realpathSync(filename), bytes = fs.readFileSync(canonical);
  for (const [directory, pin] of roots) {
    if (!under(directory, canonical)) continue;
    const member = path.relative(directory, canonical);
    const expected = execute('git', ['-C', directory, 'rev-parse', `HEAD:${member}`], { encoding: 'utf8' }).trim();
    const blob = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
    if (blob !== expected || !/^[a-f0-9]{40}$/.test(expected)) fail(`Consumed source differs from immutable Git blob: ${member}`);
    return { member, repository: pin.repository, revision: pin.revision, gitBlob: blob, sha256: digest(bytes), bytes: bytes.length };
  }
  if (under(project, canonical) || under(ndk, canonical)) return {
    role: under(project, canonical) ? 'project' : 'ndk', member: path.relative(under(project, canonical) ? project : ndk, canonical),
    sha256: digest(bytes), bytes: bytes.length };
  fail('Compiler dependency escaped the pinned/project/NDK roots');
}
function staticEvidence({ tools, directory, extraction, target, inputs, executable }) {
  const symbols = filename => execute('/usr/bin/readelf', ['--wide', '--file-header', '--symbols', filename], { encoding: 'utf8' });
  const inputsEvidence = inputs.filter(input => input.role !== 'builtins').map(input => {
    const text = symbols(input.filename);
    inspectElfIdentity(fs.readFileSync(input.filename), target, 1);
    return { ...input, member: input.filename, abi: target.abi, definitions: parseDefinedSymbols(text), imports: parsePlatformSymbols(text).allVersionedImports,
      binaryMetadata: inspectSymbolReaders(fs.readFileSync(input.filename), text, { table: 'static', sourceRole: input.role,
        sourcePath: input.member ?? input.filename, inputPath: input.filename, abi: target.abi }) };
  });
  const records = parseArchiveExtractions(fs.readFileSync(extraction, 'utf8'));
  const builtins = inputs.find(input => input.role === 'builtins');
  const members = execute(path.join(tools, 'llvm-ar'), ['t', builtins.filename], { encoding: 'utf8' }).trimEnd().split('\n');
  for (const [index, member] of [...new Set(records.map(record => record.member))].entries()) {
    const references = records.filter(record => record.member === member);
    if (references.some(record => path.resolve(record.archive) !== builtins.filename) || members.filter(name => name === member).length !== 1)
      fail('Static extraction must identify one unique member of the exact pinned archive');
    const bytes = execute(path.join(tools, 'llvm-ar'), ['p', builtins.filename, member]);
    inspectElfIdentity(bytes, target, 1);
    const output = path.join(directory, `extracted-${index}.o`);
    fs.writeFileSync(output, bytes);
    const text = symbols(output), definitions = parseDefinedSymbols(text);
    if (!references.every(record => definitions.some(def => def.name === record.symbol && ['GLOBAL', 'WEAK'].includes(def.binding))))
      fail('Extracted member does not define its actual LLD trigger');
    inputsEvidence.push({ role: 'extracted-builtins', member: `${builtins.filename}(${member})`, sha256: digest(bytes), archiveSha256: builtins.sha256,
      verified: builtins.verified, abi: target.abi, definitions, imports: parsePlatformSymbols(text).allVersionedImports, references,
      binaryMetadata: inspectSymbolReaders(bytes, text, { table: 'static', sourceRole: 'extracted-builtins',
        sourcePath: `${builtins.filename}(${member})`, inputPath: output, abi: target.abi }) });
  }
  const finalText = symbols(executable);
  return { allInputsVerified: inputs.every(input => input.verified), inputs: inputsEvidence,
    extractionSha256: hashFile(extraction), finalDefinitions: parseDefinedSymbols(finalText),
    finalBinaryMetadata: inspectSymbolReaders(fs.readFileSync(executable), finalText, { table: 'static', sourceRole: 'final-static-ELF',
      sourcePath: executable, inputPath: executable, abi: target.abi }) };
}

export function verifyStaticExplanations(rawAudit, resolution, inputs, finalMetadata, objectMetadata, finalDynamicMetadata) {
  const sameFinal = finalMetadata.symbolTable === 'SYMTAB' && finalDynamicMetadata?.symbolTable === 'DYNSYM'
    && finalMetadata.metadataSha256 === finalDynamicMetadata.metadataSha256 && finalMetadata.abi === finalDynamicMetadata.abi
    && [2, 3].includes(finalMetadata.elfType) && finalMetadata.elfType === finalDynamicMetadata.elfType;
  const explicitUnversioned = definition => definition.version === null && definition.versionIndex === 1 && definition.versionSource === 'reserved-global';
  const checks = resolution.explained.map(gap => {
    const requester = objectMetadata.find(object => object.path === gap.requester);
    const requests = requester?.strictImports?.filter(request => request.name === gap.name && !request.version) ?? [];
    const candidates = inputs.filter(input => input.verified && input.abi === gap.abi && input.binaryMetadata.elfType === 1
      && input.binaryMetadata.symbolTable === 'SYMTAB' && input.binaryMetadata.metadataSha256 === input.sha256).flatMap(input =>
      input.binaryMetadata.strictDefinitions.filter(definition => definition.name === gap.name && explicitUnversioned(definition)
        && ['GLOBAL', 'WEAK'].includes(definition.binding)).map(definition => ({ input, definition })));
    const final = finalMetadata.strictDefinitions.filter(definition => definition.name === gap.name && explicitUnversioned(definition));
    const compatibility = candidates.length === 1 && final.length === 1
      ? strictSymbolCompatibility(candidates[0].definition, final[0]) : null;
    const passed = sameFinal && requester?.elfType === 1 && requester.abi === gap.abi && finalMetadata.abi === gap.abi && gap.requester.startsWith('object:') && gap.version === null && requests.length === 1
      && candidates.length === 1 && candidates[0].input.member === gap.staticInput && candidates[0].input.sha256 === gap.sha256
      && candidates[0].input.binaryMetadata.abi === gap.abi
      && compatibility?.passed === true && !finalMetadata.strictImports.some(request => request.name === gap.name);
    return { ...gap, passed, compatibility,
      requestedKindObservable: requests.length === 1 && requests[0].type !== 'NOTYPE',
      scope: 'Unique verified unversioned ET_REL input definition matched to actual final definition; does not invent an unencoded requester kind' };
  });
  return { passed: sameFinal && resolution.passed && !rawAudit.missingDependencies.length && checks.every(check => check.passed), sameFinalFileProven: sameFinal, checks };
}

// Read actual stock vendor closure offline with debugfs; no mounts or native ROM
// code execution. Cached image hashes are checked before and after, even errors.
export async function auditStockVendor({ evidence, tools, candidates }) {
  assertRealRunner();
  assertEvidenceDirectory(evidence);
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const rom = roms.find(rom => rom.role === 'base'), key = extractorKey();
  const cacheDirectory = vendorCacheDirectory(path.join(project, '.rom-cache'), rom, key);
  const result = { status: 'blocked-cache', serviceExecuted: false, hardwareTested: false, sourceUnchanged: false,
    actualStockAbi: 'ELF64-machine183', arm32StockServiceAssumed: false, roots: [], passed: false };
  const cached = await readVendorCache(cacheDirectory, rom, key);
  if (!cached) { result.error = 'Verified selected vayu vendor cache absent or invalid'; return result; }
  const before = await fileHash(cached.image);
  result.input = { md5: rom.md5, version: rom.version, vendorSha256: before };
  const directory = path.join(evidence, 'stock-vendor'); fs.mkdirSync(directory);
  const target = targets[1], byName = new Map(candidates.map(item => [item.name, item]));
  const selected = new Map();
  function dump(member, filename) {
    if (!/^\/(?:lib64\/[A-Za-z0-9+_.@-]+\.so|bin\/hw\/[A-Za-z0-9+_.@-]+)$/.test(member)
        || !under(directory, filename) || /[\s"\\]/.test(filename)) fail('Unsafe debugfs dump path');
    execute('debugfs', ['-R', `dump ${member} ${filename}`, cached.image], { encoding: 'utf8' });
    return fs.existsSync(filename) && fs.lstatSync(filename).isFile();
  }
  try {
    for (const member of ['/bin/hw/vendor.qti.hardware.vibrator.service', '/lib64/vendor.qti.hardware.vibrator.impl.so']) {
      const filename = path.join(directory, path.basename(member));
      if (!dump(member, filename)) fail(`Actual selected vibrator provider missing: ${member}`);
      const elf = inspected(filename, target, tools, member.endsWith('.so') ? path.basename(member) : null,
        `/vendor${member}`, 'base-vendor', rom.version);
      result.roots.push(elf);
      if (elf.name) { byName.set(elf.name, elf); selected.set(elf.name, elf); }
    }
    const queue = result.roots.flatMap(root => root.needed);
    const missing = [];
    while (queue.length) {
      const name = queue.shift();
      if (selected.has(name)) continue;
      if (!/^[A-Za-z0-9+_.@-]+\.so$/.test(name)) fail('Unexpected actual vendor DT_NEEDED');
      let elf = byName.get(name);
      if (!elf) {
        const filename = path.join(directory, name);
        if (!dump(`/lib64/${name}`, filename)) { missing.push(name); continue; }
        elf = inspected(filename, target, tools, name, `/vendor/lib64/${name}`, 'base-vendor', rom.version);
      }
      selected.set(name, elf); queue.push(...elf.needed);
    }
    result.closure = auditAllImports(result.roots, [...selected.values()]);
    result.missingProviders = [...new Set(missing)];
    result.passed = result.closure.passed && missing.length === 0;
    result.status = result.passed ? 'actual-stock-provider-static-closure-passed' : 'blocked-actual-stock-provider-static-closure';
  } catch (error) { result.status = 'blocked-actual-stock-provider-inspection'; result.error = String(error.stack ?? error); }
  finally {
    result.afterSha256 = await fileHash(cached.image);
    result.sourceUnchanged = result.afterSha256 === before;
    if (!result.sourceUnchanged) { result.passed = false; result.status = 'failed-source-integrity'; }
  }
  return result;
}

export async function crossBuild({ evidence }) {
  assertRealRunner();
  assertEvidenceDirectory(evidence);
  const result = { profile: 'API30 headers / API29 CRT / Q std::__1 and core bionic / actual R Binder/logging/private proxy',
    evaluatedHelperImportClosure: helperImportClosureEvidence,
    ndkRevision, androidCompiledBothAbis: false, generatedAidlCompiledBothAbis: false, linkedBothAbis: false,
    staticAuditsPassedBothAbis: false, stockProviderAuditPassed: false, passed: false, serviceExecuted: false, results: [] };
  try {
    const precedentDirectory = path.join(evidence, 'lights-precedent'); fs.mkdirSync(precedentDirectory);
    result.lightsPrecedent = await buildLightsPrecedent({ project, reports: precedentDirectory });
    if (!result.lightsPrecedent.androidTranslationUnitsCompiled || !result.lightsPrecedent.actualGeneratedBindingsCompiled
        || !result.lightsPrecedent.api29RejectionControlsPassed || !result.lightsPrecedent.arm64BaselineAtomicsValidated
        || !result.lightsPrecedent.mixedRuntimeLinkAuditsPassed) fail('Fresh unchanged Lights build-profile/provider/atomics prerequisite failed; no vibrator audit is inferred');
    const commands = JSON.parse(fs.readFileSync(path.join(precedentDirectory, 'android-compile-commands.json')));
    const compileCommand = commands.find(command => command.role === 'mixed-runtime-platform-compile');
    const compiler = compileCommand.compiler, tools = path.dirname(compiler);
    const ndk = path.resolve(tools, '../../../../..');
    const includePaths = compileCommand.args.flatMap((arg, index, args) => arg === '-isystem' ? [args[index + 1]] : []);
    const cxxDirectory = path.dirname(includePaths.find(directory => directory.endsWith('/q-libcxx/include')) ?? fail('Q source include root absent'));
    const snapshotDirectory = (includePaths.find(directory => directory.includes('/vndk30-headers/')) ?? fail('VNDK source include root absent')).split('/vndk30-headers/')[0] + '/vndk30-headers';
    for (const [directory, pin] of [[cxxDirectory, qCxx], [snapshotDirectory, snapshotPin]]) {
      if (execute('git', ['-C', directory, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim() !== pin.revision
          || execute('git', ['-C', directory, 'rev-parse', 'HEAD^{tree}'], { encoding: 'utf8' }).trim() !== pin.tree)
        fail('Reused immutable source checkout differs');
    }
    const runtime = await verifiedRuntimeInputs(), donor = await verifiedVintfInputs();
    const providerGroups = [];
    for (const original of targets) {
      const target = { ...original, abi: `ELF${original.class === 1 ? '32' : '64'}-machine${original.machine}` };
      const item = { arch: target.arch, passed: false, units: [], linked: false }; result.results.push(item);
      const directory = path.join(evidence, `vibrator-${target.arch}`); fs.mkdirSync(directory);
      const reference = commands.find(command => command.role === 'mixed-runtime-platform-compile'
        && command.args[command.args.indexOf('-target') + 1] === target.target.replace(/29$/, '30'));
      const includes = reference.args.flatMap((arg, index, args) => arg === '-isystem' ? [args[index + 1]] : []);
      for (const [member, hash] of Object.entries(snapshotAnchors))
        if (hashFile(path.join(snapshotDirectory, target.arch, 'include', member)) !== hash) fail(`Pinned actual binding/header differs: ${target.arch}/${member}`);
      const candidates = selectRuntimeCandidates(runtime.files, donor.files, target);
      const providers = candidates.selected.map(entry => inspected(path.join(entry.cache === 'runtime' ? runtimeRoot : vintfRoot, entry.path),
        target, tools, entry.name, entry.source, entry.sourceRole, entry.sourceRomVersion));
      for (const provider of providers) {
        const entry = candidates.selected.find(entry => entry.name === provider.name);
        if (provider.sha256 !== entry.sha256) fail('Selected provider changed after cache verification');
        if (qBionicPins[target.abi][provider.name] && provider.sha256 !== qBionicPins[target.abi][provider.name]) fail('Q core bionic differs');
        if (provider.name === 'libc++.so' && provider.sha256 !== qCxxProviderPins[target.arch]) fail('Q C++ provider differs');
      }
      const binder = providers.find(provider => provider.name === 'libbinder_ndk.so');
      item.binder30Preflight = verifyBinder30Exports(binder, target);
      if (!item.binder30Preflight.passed) fail('Vibrator requires its exact actual R Binder API30 provider');
      const units = [
        ...['core.cpp', 'android.cpp', 'service.cpp'].map(name => ({ name, source: path.join(project, 'compat/hal-vibrator-adapter', name), generated: false })),
        ...Object.keys(generatedSources).map(name => ({ name, source: path.join(snapshotDirectory, target.arch, aidlRoot, 'android/hardware/vibrator', name), generated: true })),
      ];
      item.commands = [];
      item.api29Controls = [];
      for (const unit of units.filter(unit => ['android.cpp', 'IVibrator.cpp'].includes(unit.name))) {
        const args = [...compileArguments(target, includes), '-c', unit.source, '-o', path.join(directory, `api29-${unit.name}.o`)];
        item.commands.push({ role: 'API29-rejection', compiler, args });
        const attempt = compile(compiler, args, directory, `api29-${unit.name}`);
        const log = fs.readFileSync(path.join(directory, attempt.log), 'utf8');
        const names = ['AStatus_getDescription', 'AStatus_deleteDescription', 'AIBinder_Class_setHandleShellCommand'];
        item.api29Controls.push({ ...attempt, expectedRejection: attempt.exit === 1 && !attempt.signal && !attempt.error
          && names.every(name => log.includes(`'${name}' is unavailable: introduced in Android 30`)) });
      }
      for (const unit of units) {
        const object = path.join(directory, `${unit.name}.o`), depfile = `${object}.d`;
        const args = [...compileArguments(target, includes, { api: 30, atomics: target.arch === 'arm64' ? 'armv8-baseline' : 'toolchain-default' }),
          '-Werror', '-MD', '-MF', depfile, '-c', unit.source, '-o', object];
        item.commands.push({ role: 'actual-vibrator-compile', compiler, args });
        const attempt = compile(compiler, args, directory, `${unit.name}-compile`);
        const compiled = { ...unit, ...attempt, object }; item.units.push(compiled);
        if (!attempt.passed) continue;
        compiled.abi = inspectElfIdentity(fs.readFileSync(object), target, 1);
        compiled.sha256 = hashFile(object);
        const text = execute('/usr/bin/readelf', ['--wide', '--file-header', '--symbols', object], { encoding: 'utf8' });
        compiled.symbols = parsePlatformSymbols(text);
        compiled.binaryMetadata = inspectSymbolReaders(fs.readFileSync(object), text, { table: 'static',
          sourceRole: unit.generated ? 'generated-object' : 'adapter-object', sourcePath: object, inputPath: object, abi: target.abi });
        if ([...compiled.symbols.imports, ...compiled.symbols.exports].some(name => name.includes('__ndk1'))) fail('Vibrator object used NDK libc++ ABI');
        if (target.arch === 'arm64' && compiled.symbols.allVersionedImports.some(imported => outline(imported.name))) fail('Vibrator baseline retained an outlined atomic helper');
        if (['IVibrator.cpp', 'IVibratorCallback.cpp'].includes(unit.name) && !compiled.symbols.imports.includes('AIBinder_markVintfStability'))
          fail('Generated VINTF-stable binding lost its real stability dependency');
        compiled.dependencies = parseDepfile(fs.readFileSync(depfile, 'utf8')).map(filename => dependencyEvidence(filename,
          [[cxxDirectory, qCxx], [snapshotDirectory, snapshotPin]], ndk));
      }
      item.androidCompiled = item.units.filter(unit => !unit.generated).length === 3 && item.units.filter(unit => !unit.generated).every(unit => unit.passed);
      item.generatedCompiled = item.units.filter(unit => unit.generated).length === 3 && item.units.filter(unit => unit.generated).every(unit => unit.passed);
      if (!item.androidCompiled || !item.generatedCompiled) continue;
      if (!item.units.some(unit => [...unit.symbols.imports, ...unit.symbols.exports].some(name => name.includes('St3__1')))) fail('No Q std::__1 ABI was observed');
      const roots = ['android.hardware.vibrator@1.0.so', 'android.hardware.vibrator@1.1.so', 'android.hardware.vibrator@1.2.so',
        'android.hardware.vibrator@1.3.so', 'android.hardware.vibrator-V1-ndk_platform.so',
        'libhidlbase.so', 'libbinder_ndk.so', 'libbinder.so', 'libutils.so', 'liblog.so', 'libc++.so', 'libc.so', 'libm.so', 'libdl.so'];
      const selected = new Map(), queue = [...roots], byName = new Map(providers.map(provider => [provider.name, provider]));
      item.missing = [];
      while (queue.length) {
        const name = queue.shift(); if (selected.has(name)) continue;
        const provider = byName.get(name);
        if (!provider) { item.missing.push(name); continue; }
        selected.set(name, provider); queue.push(...provider.needed);
      }
      item.selectedProviders = [...selected.values()]; providerGroups.push({ target, providers });
      if (item.missing.length) continue;
      const qProviders = [...selected.values()].filter(provider => ['libc.so', 'libm.so', 'libdl.so', 'ld-android.so'].includes(provider.name));
      const privateProxy = selected.get('libdl_android.so');
      item.privateLoaderAudit = verifyPrivateLoaderProxy(privateProxy, selected.get('ld-android.so'), target);
      const catalogs = { api29: [], api30: [] }, triple = target.arch === 'arm' ? 'arm-linux-androideabi' : 'aarch64-linux-android';
      for (const api of [29, 30]) for (const name of ['libc.so', 'libm.so', 'libdl.so'])
        catalogs[`api${api}`].push(...inspected(path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib', triple, String(api), name), target, tools, name).exports);
      const crt = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib', triple, '29');
      const inputs = Object.entries({ crtBegin: path.join(crt, 'crtbegin_dynamic.o'), crtEnd: path.join(crt, 'crtend_android.o'),
        builtins: execute(compiler, ['-target', target.target, '--print-libgcc-file-name'], { encoding: 'utf8' }).trim() }).map(([role, filename]) => ({
          role, filename, sha256: hashFile(filename), verified: under(ndk, fs.realpathSync(filename)) && hashFile(filename) === ndkLinkPins[target.arch][role] }));
      if (!inputs.every(input => input.verified)) fail('Vibrator API29 CRT/builtins provenance rejected');
      const executable = path.join(directory, 'vayu.vibrator-hidl-bridge'), extraction = path.join(directory, 'archive-extractions.tsv');
      const args = [...manualLinkArguments(target), inputs[0].filename, ...item.units.filter(unit => !unit.generated).map(unit => unit.object),
        ...selected.values()].map(value => typeof value === 'object' ? value.path : value).filter(value => value !== selected.get('ld-android.so')?.path);
      args.push(inputs[2].filename, inputs[1].filename, `-Wl,--why-extract=${extraction}`, '-o', executable);
      item.commands.push({ role: 'real-selected-vibrator-link', compiler, args });
      item.link = compile(compiler, args, directory, 'service-link');
      const objects = item.units.filter(unit => !unit.generated).map(unit => ({ ...unit.symbols,
        ...unit.binaryMetadata, path: `object:${unit.name}`, abi: target.abi, needed: roots }));
      const generatedObjects = item.units.filter(unit => unit.generated).map(unit => ({ ...unit.symbols,
        ...unit.binaryMetadata, path: `object:generated:${unit.name}`, abi: target.abi, needed: roots }));
      item.generatedMetadataAudit = auditAllImports(generatedObjects, [...selected.values()]);
      item.rawObjectClosure = auditAllImports(objects, [...selected.values()]);
      item.qBionicObjectAndTransitiveAudit = auditQbionicImports([...objects,
        ...item.units.filter(unit => unit.generated).map(unit => ({ path: `generated:${unit.name}`, abi: target.abi, ...unit.symbols })), ...selected.values()], qProviders, catalogs, privateProxy);
      if (!item.link.passed) continue;
      item.executable = inspected(executable, target, tools);
      item.linked = true;
      item.finalClosure = auditAllImports([item.executable], [...selected.values()]);
      item.staticInputs = staticEvidence({ tools, directory, extraction, target, inputs, executable });
      const staticObjects = item.staticInputs.inputs.map(input => ({ path: `object:static:${input.member}`, abi: target.abi,
        ...input.binaryMetadata, symbolExportScope: 'linked-component', needed: roots, allVersionedImports: input.imports,
        strictExports: input.binaryMetadata.strictDefinitions.filter(definition => ['GLOBAL', 'WEAK'].includes(definition.binding)),
        versionedExports: input.definitions.filter(definition => ['GLOBAL', 'WEAK'].includes(definition.binding))
          .map(definition => ({ name: definition.name, version: null, default: true })) }));
      item.staticGroupClosure = auditAllImports([...objects, ...staticObjects], [...selected.values()]);
      item.objectResolution = explainStaticLinkGaps(item.rawObjectClosure, { abi: target.abi, linkPassed: true,
        inputs: item.staticInputs.inputs, finalDefinitions: item.staticInputs.finalDefinitions, finalImports: item.executable.allVersionedImports });
      item.strictStaticExplanations = verifyStaticExplanations(item.rawObjectClosure, item.objectResolution,
        item.staticInputs.inputs, item.staticInputs.finalBinaryMetadata, objects, item.executable);
      item.qBionicFinalAndStaticAudit = auditQbionicImports([item.executable, ...selected.values(), ...item.staticInputs.inputs.map(input => ({
        path: `ndk:${input.member}`, abi: target.abi, allVersionedImports: input.imports }))], qProviders, catalogs, privateProxy);
      const forbidden = [item.executable, ...item.staticInputs.inputs.map(input => ({ allVersionedImports: input.imports }))].flatMap(input => input.allVersionedImports)
        .filter(imported => outline(imported.name) || imported.name === 'memfd_create');
      const probeDefinitions = [...item.staticInputs.finalDefinitions, ...item.staticInputs.inputs.flatMap(input => input.definitions)].filter(definition => outline(definition.name)
        || ['__aarch64_have_lse_atomics', '__aarch64_cpu_features', '__init_cpu_features', '__init_cpu_features_resolver', 'init_have_lse_atomics'].includes(definition.name));
      item.baselinePassed = target.arch !== 'arm64' || forbidden.length === 0 && probeDefinitions.length === 0;
      item.passed = item.api29Controls.every(control => control.expectedRejection) && item.privateLoaderAudit.passed && item.finalClosure.passed
        && item.staticInputs.allInputsVerified && item.staticGroupClosure.passed && item.objectResolution.passed && item.strictStaticExplanations.passed
        && item.generatedMetadataAudit.passed && item.qBionicObjectAndTransitiveAudit.passed
        && item.qBionicFinalAndStaticAudit.passed && item.baselinePassed;
    }
    const arm64 = providerGroups.find(group => group.target.arch === 'arm64');
    result.stockVendor = arm64 ? await auditStockVendor({ evidence, tools, candidates: arm64.providers }) : { passed: false, error: 'No complete ARM64 adapter provider input' };
    result.stockProviderAuditPassed = result.stockVendor.passed;
  } catch (error) { result.error = String(error.stack ?? error); }
  finally {
    result.androidCompiledBothAbis = result.results.length === 2 && result.results.every(item => item.androidCompiled);
    result.generatedAidlCompiledBothAbis = result.results.length === 2 && result.results.every(item => item.generatedCompiled);
    result.linkedBothAbis = result.results.length === 2 && result.results.every(item => item.linked);
    result.staticAuditsPassedBothAbis = result.results.length === 2 && result.results.every(item => item.passed);
    result.passed = result.staticAuditsPassedBothAbis && result.stockProviderAuditPassed;
    fs.writeFileSync(path.join(evidence, 'vibrator-cross-build.full.json'), `${JSON.stringify(result, null, 2)}\n`);
  }
  return result;
}
