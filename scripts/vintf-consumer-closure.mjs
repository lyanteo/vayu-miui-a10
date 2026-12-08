import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { gzipSync, gunzipSync } from 'node:zlib';
import { setTimeout as delay } from 'node:timers/promises';
import { checkChecksum, fileHash, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { extractMember, parseReadelf } from './native-audit.mjs';
import { ABI_PINS, INPUT_PINS, CLOSED_GATES, STATIC_Q_API, assertHosted, assertArtifactMetadata,
  assertHistoricalReport, verifyBytes, verifySources as verifyLibrarySources } from './vintf-q-integration.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
export const CALLER_PINS = JSON.parse(fs.readFileSync(path.join(project, 'compat/vintf-consumer-closure/source-pins.json')));
export const ROM_PINS = Object.freeze({
  donor: { role: 'donor', device: 'raphael', android: '10', version: 'V12.0.6.0.QFKMIXM', md5: '07255317488e52a0962470a8e2622475',
    archiveSha256: 'a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56',
    systemSha256: 'dc042ad0f776723b6ff117e368545456a6c77978ba99faa7e761c3ffaec404f6' },
  base: { role: 'base', device: 'vayu', android: '11', version: 'V12.0.6.0.RJUMIXM', md5: 'eccd7da42b35f027c314b508d4675e31',
    archiveSha256: 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339',
    vendorSha256: '92f2b01b76aece17a86f3f20a8c3ea3c5b27863f0e3074a4210110ee44b69dbd' },
});
export const PRIOR_RESULT = Object.freeze({ run: '48050021883', revision: '6061af40189d276ce26b181a248efb49257422c6',
  reportSha256: '4abbdc9d92cb2d77cb4be6e82e614a6fbf98ce1ec51a19401b6d6400debe2204', status: 'blocked-required-donor-imports',
  directLibraryConsumers: [1, 2], strongRequests: [25, 45], missingRequiredImportsPerAbi: 1,
  provenance: 'Previously reviewed small actual report; context only, not downloaded or reclassified by this audit' });
export const HELPER_PINS = [
  'b2f69133b4e9679107aa50814243fe64eaeb66ef1ed3c21dcd9c021ab9d32f2e',
  'df122803f05cd8e68d1409c6ffb3f7a646c954ce0317157e4f26b7cf7e64857c',
];
export const SYSTEM_TREES = ['bin', 'xbin', 'sbin', 'lib', 'lib64', 'product/bin', 'product/xbin', 'product/lib', 'product/lib64',
  'system_ext/bin', 'system_ext/xbin', 'system_ext/lib', 'system_ext/lib64', 'product_services/bin', 'product_services/lib', 'product_services/lib64', 'apex'];
export const VENDOR_TREES = ['bin', 'xbin', 'lib', 'lib64'];
export const GATES = Object.freeze({ ...CLOSED_GATES, integrationGatePassed: false, romCodeExecuted: false,
  dynamicLookupTargetsValidated: false, inlineAccessValidated: false, vtableLayoutValidated: false, allElfCoverageComplete: false });
const safeName = /^[A-Za-z0-9_+@.,=:-]+$/;
const setEqual = (a, b) => a.size === b.size && [...a].every(value => b.has(value));
const symbolKey = symbol => JSON.stringify([symbol.name, symbol.version]);
const definitionIndexes = new WeakMap(), closureIndexes = new WeakMap();
function exportIndex(provider) {
  if (!definitionIndexes.has(provider)) {
    const result = new Map();
    for (const symbol of provider.exports) {
      if (!result.has(symbol.name)) result.set(symbol.name, []);
      result.get(symbol.name).push(symbol);
    }
    definitionIndexes.set(provider, result);
  }
  return definitionIndexes.get(provider);
}

export function assertInspectionRunner(env = process.env, platform = process.platform, arch = process.arch,
  effectiveUid = process.geteuid?.()) {
  assertHosted(env, platform, arch);
  if (effectiveUid !== 0) throw new Error('Actual read-only image inspection requires effective uid 0 on this GitHub-hosted runner');
}

export function createReportDirectories(root) {
  // Only newly generated host outputs use these modes. Preserved Android image
  // ownership/modes remain untouched; ordinary runner artifact steps can read
  // root-owned report/evidence directories (0755) and regular files (0644).
  process.umask(0o022);
  const reports = path.join(root, 'vintf-consumer-closure-reports'), evidence = path.join(root, 'vintf-consumer-closure-evidence');
  for (const dir of [reports, evidence]) fs.mkdirSync(dir, { recursive: false, mode: 0o755 });
  return { reports, evidence };
}

// Raw observations remain useful when classification fails. Never infer a
// machine from a filename, rfsa location, suffix, or a failed ARM table parse.
export function elfHeaderEvidence(bytes) {
  const elfClass = bytes[4] ?? null, dataEncoding = bytes[5] ?? null;
  const integer = (offset, width) => {
    if (bytes.length < offset + width || ![1, 2].includes(dataEncoding)) return null;
    return bytes[`${width === 2 ? 'readUInt16' : 'readUInt32'}${dataEncoding === 1 ? 'LE' : 'BE'}`](offset);
  };
  return { capturedBytes: Math.min(bytes.length, 64), hex: bytes.subarray(0, 64).toString('hex'),
    magic: bytes.subarray(0, 4).toString('hex'), elfClass, dataEncoding, identVersion: bytes[6] ?? null,
    type: integer(16, 2), machine: integer(18, 2), elfVersion: integer(20, 4),
    declaredHeaderBytes: [1, 2].includes(elfClass) ? integer(elfClass === 2 ? 52 : 40, 2) : null };
}

export function classifyElfScope(bytes) {
  const header = elfHeaderEvidence(bytes);
  if (bytes.length < 16) throw new Error('ELF header exceeds input bounds (truncated identification)');
  if (header.magic !== '7f454c46' || ![1, 2].includes(header.elfClass) || header.dataEncoding !== 1 || header.identVersion !== 1) {
    throw new Error('Expected valid little-endian ELF identification and class');
  }
  const expectedHeaderBytes = header.elfClass === 2 ? 64 : 52;
  if (bytes.length < expectedHeaderBytes) throw new Error('ELF header exceeds input bounds (truncated file header)');
  if (header.elfVersion !== 1 || header.declaredHeaderBytes !== expectedHeaderBytes) throw new Error('Invalid ELF header version or size');
  if (![2, 3].includes(header.type)) throw new Error('Unexpected ELF file type; only ET_EXEC and ET_DYN are classified');
  const machineName = ({ 40: 'EM_ARM', 183: 'EM_AARCH64', 164: 'EM_HEXAGON' })[header.machine];
  if (!machineName) throw new Error(`Unexpected ELF ABI machine ${header.machine}; no known non-target classification`);
  if (header.elfClass !== (header.machine === 183 ? 2 : 1)) throw new Error(`Unexpected ELF ABI class for ${machineName}`);
  const excluded = header.machine === 164;
  return { classification: excluded ? 'excluded-non-target' : 'target-arm', machine: header.machine, machineName,
    elfClass: header.elfClass, dataEncoding: header.dataEncoding, type: header.type, elfType: header.type === 2 ? 'EXEC' : 'DYN',
    abi: excluded ? null : `ELF${header.elfClass === 2 ? 64 : 32}-machine${header.machine}`, headerValidated: true,
    reason: excluded ? 'Known EM_HEXAGON machine is outside ARM32/ARM64 consumer scope; firmware tables are not audited' : null };
}

// Read the actual ELF tables instead of guessing version-provider indices from
// readelf whitespace. GNU readelf remains independent evidence and is cross-checked
// against the repository's corrected symbolParser:2 for strong name/version rows.
export function parseElf(bytes) {
  const bounds = (offset, length, limit = bytes.length) => {
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 0 || offset + length > limit) throw new Error('ELF table exceeds input bounds');
  };
  const scope = classifyElfScope(bytes);
  if (scope.classification !== 'target-arm') throw new Error('Unexpected ELF ABI for ARM consumer table parser');
  const wide = scope.elfClass === 2, { machine, type } = scope;
  const word = offset => { bounds(offset, wide ? 8 : 4); const n = wide ? bytes.readBigUInt64LE(offset) : BigInt(bytes.readUInt32LE(offset));
    if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('ELF integer exceeds safe range'); return Number(n); };
  const phoff = word(wide ? 32 : 28), phsize = bytes.readUInt16LE(wide ? 54 : 42), phcount = bytes.readUInt16LE(wide ? 56 : 44), programHeaders = [];
  if (phcount) {
    if (!phoff || phcount === 0xffff || phsize !== (wide ? 56 : 32)) throw new Error('Unsupported ELF program-header evidence');
    bounds(phoff, phcount * phsize);
    for (let i = 0; i < phcount; ++i) {
      const p = phoff + phsize * i, kind = bytes.readUInt32LE(p), offset = word(p + (wide ? 8 : 4)), size = word(p + (wide ? 32 : 16));
      bounds(offset, size); programHeaders.push({ type: kind, offset, fileBytes: size });
    }
  }
  const dynamicSegment = programHeaders.some(item => item.type === 2);
  const shoff = word(wide ? 40 : 32), shsize = bytes.readUInt16LE(wide ? 58 : 46);
  let count = bytes.readUInt16LE(wide ? 60 : 48);
  if (!shoff && type === 2 && phcount && !dynamicSegment) return {
    abi: `ELF${wide ? 64 : 32}-machine${machine}`, elfType: 'EXEC', soname: null, needed: [], searchPaths: [], programHeaders,
    symbolParser: 2, closureParser: 1, dynamicSymbolsAvailable: false, staticExecutableObserved: true,
    undefinedImportCoverage: 'unobservable-no-dynamic-symbol-table', strongImportAbsenceProven: false,
    imports: [], exports: [], symbols: [], versionNeeds: [], versionDefinitions: [],
    dynamicSymbolCount: 0, dynamicSymbolTableSection: null, dynamicStringTableSection: null,
    rawDynamicSymbols: [], versionNeedRecords: [], versionTableEvidence: { symbols: null, definitions: null, needs: null },
  };
  if (!shoff || shsize !== (wide ? 64 : 40)) throw new Error('ELF section evidence unavailable; no empty-inventory fallback');
  const section = index => {
    const p = shoff + index * shsize; bounds(p, shsize);
    const result = { index, type: bytes.readUInt32LE(p + 4), offset: word(p + (wide ? 24 : 16)), size: word(p + (wide ? 32 : 20)),
      link: bytes.readUInt32LE(p + (wide ? 40 : 24)), info: bytes.readUInt32LE(p + (wide ? 44 : 28)), entsize: word(p + (wide ? 56 : 36)) };
    if (result.type !== 8) bounds(result.offset, result.size);
    return result;
  };
  if (!count) count = section(0).size;
  if (!count || count > 65536) throw new Error('ELF section count exceeds audit bounds');
  bounds(shoff, count * shsize);
  const sections = Array.from({ length: count }, (_, index) => section(index));
  const only = type => { const matches = sections.filter(item => item.type === type); if (matches.length > 1) throw new Error('Ambiguous ELF table'); return matches[0]; };
  const string = (table, offset, allowWhitespace = false) => {
    if (!table || table.type !== 3 || offset >= table.size) throw new Error('Invalid ELF string-table reference');
    bounds(offset, 1, table.size);
    const start = table.offset + offset, end = bytes.indexOf(0, start);
    if (end < start || end >= table.offset + table.size || end - start > 65536) throw new Error('Unterminated or oversized ELF string');
    const value = bytes.subarray(start, end).toString('utf8');
    if (!allowWhitespace && /[\x00-\x20\x7f]/.test(value) || value.includes('\ufffd')) throw new Error('Unsupported ELF symbol or library name');
    return value;
  };
  const dynamic = only(6), needed = [], searchPaths = [], versionNeeds = new Map(), versionDefinitions = new Map(), versionNeedRecords = [];
  if (dynamicSegment && !dynamic) throw new Error('ELF dynamic program segment has no auditable section');
  let soname = null;
  if (dynamic) {
    const size = wide ? 16 : 8;
    if (dynamic.entsize !== size || dynamic.size % size) throw new Error('Invalid ELF dynamic entries');
    for (let p = dynamic.offset; p < dynamic.offset + dynamic.size; p += size) {
      const tag = word(p); if (!tag) break;
      if (![1, 14, 15, 29].includes(tag)) continue;
      const value = string(sections[dynamic.link], word(p + size / 2));
      if (tag === 1) needed.push(value);
      else if (tag === 14) { if (soname) throw new Error('Duplicate ELF SONAME'); soname = value; }
      else searchPaths.push({ kind: tag === 15 ? 'RPATH' : 'RUNPATH', value });
    }
  }
  const chain = (table, headerSize, visit) => {
    if (!table) return;
    let at = 0, entries = 0;
    while (true) {
      bounds(at, headerSize, table.size);
      const next = visit(table.offset + at, table, at);
      if (++entries > 65536) throw new Error('ELF version chain exceeds bound');
      if (!next) break;
      if (next < headerSize) throw new Error('ELF version chain does not progress');
      at += next;
    }
    if (entries !== table.info) throw new Error('ELF version chain count differs');
  };
  const needTable = only(0x6ffffffe), definitionTable = only(0x6ffffffd);
  chain(needTable, 16, (p, table, at) => {
    if (bytes.readUInt16LE(p) !== 1) throw new Error('Unsupported ELF verneed format');
    const provider = string(sections[table.link], bytes.readUInt32LE(p + 4));
    const n = bytes.readUInt16LE(p + 2); let aux = bytes.readUInt32LE(p + 8);
    if (!n || aux < 16) throw new Error('Invalid ELF verneed auxiliary chain');
    const record = { version: 1, provider, entries: [] }; versionNeedRecords.push(record);
    for (let i = 0; i < n; ++i) {
      bounds(at + aux, 16, table.size); const q = p + aux, index = bytes.readUInt16LE(q + 6) & 0x7fff;
      const value = { index, name: string(sections[table.link], bytes.readUInt32LE(q + 8)), provider, flags: bytes.readUInt16LE(q + 4) };
      if (index < 2 || versionNeeds.has(index)) throw new Error('Duplicate or reserved ELF version-need index');
      versionNeeds.set(index, value); record.entries.push({ index, name: value.name, flags: value.flags });
      const next = bytes.readUInt32LE(q + 12);
      if ((i === n - 1) !== (next === 0) || next && next < 16) throw new Error('Invalid ELF vernaux count or progress');
      aux += next;
    }
    return bytes.readUInt32LE(p + 12);
  });
  chain(definitionTable, 20, (p, table, at) => {
    if (bytes.readUInt16LE(p) !== 1) throw new Error('Unsupported ELF verdef format');
    const index = bytes.readUInt16LE(p + 4) & 0x7fff, n = bytes.readUInt16LE(p + 6), names = [], nameOffsets = [];
    let aux = bytes.readUInt32LE(p + 12);
    if (!index || !n || aux < 20 || versionDefinitions.has(index) || versionNeeds.has(index)) throw new Error('Invalid or conflicting ELF version-definition index');
    for (let i = 0; i < n; ++i) {
      bounds(at + aux, 8, table.size); const q = p + aux;
      const nameOffset = bytes.readUInt32LE(q); names.push(string(sections[table.link], nameOffset)); nameOffsets.push(nameOffset);
      const next = bytes.readUInt32LE(q + 4);
      if ((i === n - 1) !== (next === 0) || next && next < 8) throw new Error('Invalid ELF verdaux count or progress');
      aux += next;
    }
    versionDefinitions.set(index, { index, name: names[0], parents: names.slice(1), flags: bytes.readUInt16LE(p + 2),
      nameOffset: nameOffsets[0], stringTableSection: table.link });
    return bytes.readUInt32LE(p + 16);
  });
  const dynsym = only(11), versions = only(0x6fffffff), symbols = [], rawDynamicSymbols = [];
  if (!dynsym && (dynamic || versions || versionNeeds.size || versionDefinitions.size)) throw new Error('Dynamic ELF has no auditable dynsym table');
  if (dynsym) {
    const size = wide ? 24 : 16, n = dynsym.size / size;
    if (dynsym.entsize !== size || !Number.isInteger(n) || n > 2_000_000) throw new Error('Invalid or oversized ELF dynsym table');
    if (versions && (versions.link !== dynsym.index || versions.size !== n * 2 || ![0, 2].includes(versions.entsize))) throw new Error('ELF versym does not match dynsym');
    if (!versions && (versionNeeds.size || versionDefinitions.size)) throw new Error('ELF version-provider tables lack versym');
    for (let i = 0; i < n; ++i) {
      const p = dynsym.offset + i * size, info = bytes[p + (wide ? 4 : 12)], binding = info >> 4;
      const rawNameOffset = bytes.readUInt32LE(p), rawVersion = versions ? bytes.readUInt16LE(versions.offset + i * 2) : 1;
      rawDynamicSymbols.push({ index: i, name: string(sections[dynsym.link], rawNameOffset, ![1, 2, 10].includes(binding)),
        nameOffset: rawNameOffset, stringTableSection: dynsym.link, typeCode: info & 15, bindingCode: binding,
        visibilityCode: bytes[p + (wide ? 5 : 13)] & 3, sectionIndex: bytes.readUInt16LE(p + (wide ? 6 : 14)),
        value: (wide ? bytes.readBigUInt64LE(p + 8) : BigInt(bytes.readUInt32LE(p + 4))).toString(16),
        size: word(p + (wide ? 16 : 8)), versionIndex: rawVersion & 0x7fff, versionHidden: Boolean(rawVersion & 0x8000) });
      if (![1, 2, 10].includes(binding)) continue;
      const nameOffset = bytes.readUInt32LE(p), name = string(sections[dynsym.link], nameOffset); if (!name) throw new Error('Unnamed externally bound ELF symbol');
      const ndx = bytes.readUInt16LE(p + (wide ? 6 : 14)); if (ndx === 0xffff) throw new Error('Extended ELF symbol section index unsupported');
      const raw = versions ? bytes.readUInt16LE(versions.offset + i * 2) : 1, versionIndex = raw & 0x7fff;
      // ELF versym indices 0 and 1 are reserved as local/global markers. In
      // particular, index 1 can numerically match a base VERDEF entry; that
      // does not make an unversioned symbol use the DSO's base definition.
      const need = versionIndex > 1 ? versionNeeds.get(versionIndex) : undefined;
      const definition = versionIndex > 1 ? versionDefinitions.get(versionIndex) : undefined;
      if (versionIndex > 1 && Number(Boolean(need)) + Number(Boolean(definition)) !== 1) {
        throw new Error('ELF symbol version index does not have exactly one provider or definition');
      }
      const kind = info & 15, visibility = ['DEFAULT', 'INTERNAL', 'HIDDEN', 'PROTECTED'][bytes[p + (wide ? 5 : 13)] & 3];
      symbols.push({ index: i, name, nameOffset, stringTableSection: dynsym.link, binding: { 1: 'GLOBAL', 2: 'WEAK', 10: 'UNIQUE' }[binding],
        type: ({ 0: 'NOTYPE', 1: 'OBJECT', 2: 'FUNC', 3: 'SECTION', 4: 'FILE', 5: 'COMMON', 6: 'TLS', 10: 'IFUNC' })[kind] ?? `TYPE_${kind}`,
        size: word(p + (wide ? 16 : 8)), visibility, sectionIndex: ndx, undefined: ndx === 0,
        versionIndex, version: versionIndex > 1 ? (need ?? definition).name : null,
        versionSource: versionIndex > 1 ? need ? 'verneed' : 'verdef' : versionIndex === 0 ? 'local' : 'global',
        versionDefinition: definition ?? null, versionProvider: need?.provider ?? null, versionNeedFlags: need?.flags ?? null,
        versionHidden: Boolean(raw & 0x8000),
        default: versionIndex <= 1 || Boolean(definition && !(raw & 0x8000)) });
    }
  }
  const imports = symbols.filter(item => item.undefined && ['GLOBAL', 'WEAK'].includes(item.binding));
  const exports = symbols.filter(item => !item.undefined && ['DEFAULT', 'PROTECTED'].includes(item.visibility));
  return { abi: `ELF${wide ? 64 : 32}-machine${machine}`, elfType: type === 2 ? 'EXEC' : 'DYN', soname, needed, searchPaths,
    symbolParser: 2, closureParser: 1, programHeaders, dynamicSymbolsAvailable: Boolean(dynsym),
    staticExecutableObserved: type === 2 && !dynamicSegment && !dynsym,
    undefinedImportCoverage: dynsym ? 'recorded-global-and-weak-dynamic-rows' : 'unobservable-no-dynamic-symbol-table', strongImportAbsenceProven: false,
    imports, exports, symbols,
    versionNeeds: [...versionNeeds.values()], versionDefinitions: [...versionDefinitions.values()],
    dynamicSymbolCount: dynsym ? dynsym.size / (wide ? 24 : 16) : 0,
    dynamicSymbolTableSection: dynsym?.index ?? null, dynamicStringTableSection: dynsym?.link ?? null,
    rawDynamicSymbols, versionNeedRecords,
    versionTableEvidence: { symbols: versions ? { count: versions.size / 2, link: versions.link } : null,
      definitions: definitionTable ? { count: definitionTable.info, link: definitionTable.link } : null,
      needs: needTable ? { count: needTable.info, link: needTable.link } : null } };
}

// GNU binutils 2.42 readelf.c, c7f28aad0c99d1d2fec4e52ebfa3735d90ceb8e9,
// get_symbol_version_string: suppresses the suffix when st_name == vda_name.
// This comparison-only decoder additionally restricts recovery to zero-sized
// public GLOBAL ABS OBJECT labels and requires independent GNU table evidence.
function readelfVersionLabelProjection(elf, output, parsed) {
  const candidates = elf.exports.filter(item => item.sectionIndex === 0xfff1 && item.binding === 'GLOBAL' && item.type === 'OBJECT'
    && item.size === 0 && item.visibility === 'DEFAULT' && item.undefined === false && item.versionIndex > 1
    && item.versionSource === 'verdef' && item.versionHidden === false && item.default === true && item.version === item.name
    && Number.isSafeInteger(item.nameOffset) && item.nameOffset > 0 && item.nameOffset === item.versionDefinition?.nameOffset
    && item.stringTableSection === item.versionDefinition?.stringTableSection && item.versionDefinition?.flags === 0
    && item.versionDefinition?.parents.length === 0 && parsed.versionedExports.some(row => row.name === item.name && row.version === null));
  if (!candidates.length) return { exports: parsed.versionedExports, labels: [] };
  const lines = output.split('\n'), labels = [], projections = new Map();
  const fail = reason => { throw new Error(reason); };
  try {
    if (candidates.length > 64) fail('Version-label candidates exceed 64-row evidence bound');
    const sections = new Map(); let current;
    for (const line of lines) {
      const header = line.match(/^Version (symbols|definition|needs) section '([^']+)' contains (\d+) entr(?:y|ies):\s*$/);
      if (header) {
        if (sections.has(header[1])) fail('Duplicate GNU version section');
        current = { kind: header[1], name: header[2], count: Number(header[3]), header: line, lines: [] };
        if (!current.count || current.count > 2_000_000) fail('Invalid GNU version section count');
        sections.set(current.kind, current);
      } else if (/^Version |^Symbol table |^Histogram |^Displaying notes/.test(line)) current = undefined;
      else if (current && line.trim()) current.lines.push(line);
    }
    const symbols = sections.get('symbols'), definitions = sections.get('definition');
    if (!symbols || symbols.name !== '.gnu.version' || !definitions || definitions.name !== '.gnu.version_d') fail('Independent GNU versym and VERDEF sections are required');
    const rawTables = elf.versionTableEvidence;
    if (!rawTables || !Array.isArray(elf.versionNeedRecords) || !Array.isArray(elf.rawDynamicSymbols)) fail('Complete raw version-table and dynsym evidence is required');
    for (const [kind, table] of [['symbols', rawTables.symbols], ['definition', rawTables.definitions], ['needs', rawTables.needs]]) {
      const section = sections.get(kind);
      if (Boolean(section) !== Boolean(table) || section && section.count !== table.count) fail(`GNU ${kind} section presence/count differs from raw table`);
    }
    if (definitions.count !== elf.versionDefinitions.length || (sections.get('needs')?.count ?? 0) !== elf.versionNeedRecords.length) fail('GNU definition/need record counts differ from raw inventory');
    const link = (section, name) => {
      const row = section.lines.shift(), match = row?.match(/^\s*Addr:\s+0x[0-9a-f]+\s+Offset:\s+0x[0-9a-f]+\s+Link:\s+(\d+)\s+\(([^)]+)\)\s*$/i);
      if (!match || match[2] !== name) fail('Invalid GNU version table link');
      return { section: Number(match[1]), row };
    };
    const versymLink = link(symbols, '.dynsym'), verdefLink = link(definitions, '.dynstr');
    if (versymLink.section !== elf.dynamicSymbolTableSection || versymLink.section !== rawTables.symbols.link
      || verdefLink.section !== elf.dynamicStringTableSection || verdefLink.section !== rawTables.definitions.link) fail('GNU and binary version table links differ');
    const dynHeaders = lines.flatMap((line, index) => /^Symbol table '\.dynsym' contains \d+ entries:\s*$/.test(line) ? [{ line, index }] : []);
    if (dynHeaders.length !== 1 || lines.filter(line => /^Symbol table /.test(line)).length !== 1) fail('One independent GNU dynsym header is required');
    const dynCount = Number(dynHeaders[0].line.match(/contains (\d+)/)[1]);
    if (dynCount !== symbols.count || dynCount !== elf.dynamicSymbolCount) fail('GNU dynsym/versym and binary row counts differ');
    const dynRows = new Map();
    const typeCodes = { NOTYPE: 0, OBJECT: 1, FUNC: 2, SECTION: 3, FILE: 4, COMMON: 5, TLS: 6, IFUNC: 10 };
    const bindingCodes = { LOCAL: 0, GLOBAL: 1, WEAK: 2, UNIQUE: 10 }, visibilityCodes = { DEFAULT: 0, INTERNAL: 1, HIDDEN: 2, PROTECTED: 3 };
    for (const line of lines.slice(dynHeaders[0].index + 1)) {
      if (/^Symbol table |^Version /.test(line)) break;
      if (!line.trim() || /^\s*Num:\s+Value\s+Size\s+Type\s+Bind\s+Vis\s+Ndx\s+Name\s*$/.test(line)) continue;
      const row = line.match(/^\s*(\d+):\s+([0-9a-f]+)\s+(0x[0-9a-f]+|\d+)\s+(.+?)\s+(LOCAL|GLOBAL|WEAK|UNIQUE)\s+(DEFAULT|INTERNAL|HIDDEN|PROTECTED)\s+(UND|ABS|COM|\d+)(?:\s+(.*?))?\s*$/i);
      if (!row) fail('Malformed GNU dynsym row');
      const index = Number(row[1]), specific = row[4].match(/^<(?:OS|processor) specific>:\s*(\d+)$/);
      const typeCode = typeCodes[row[4]] ?? (specific ? Number(specific[1]) : undefined);
      if (typeCode === undefined || typeCode > 15) fail('Unsupported GNU dynsym type');
      if (index !== dynRows.size || index >= dynCount) fail('GNU dynsym rows duplicate, skip or exceed their count');
      const name = row[8]?.match(/^([^@\s]+)(?:(@@?)([^@\s]+))?(?:\s+\((\d+)\))?$/);
      if (row[8] && !name) fail('Malformed GNU dynsym name/version presentation');
      const sectionIndex = ({ UND: 0, ABS: 0xfff1, COM: 0xfff2 })[row[7]] ?? Number(row[7]);
      const size = Number(BigInt(row[3]));
      if (!Number.isSafeInteger(size) || !Number.isSafeInteger(sectionIndex)) fail('GNU dynsym integer exceeds bound');
      dynRows.set(index, { index, line, name: name?.[1] ?? '', suffix: name?.[2] ?? null, version: name?.[3] ?? null,
        annotation: name?.[4] === undefined ? null : Number(name[4]),
        value: BigInt(`0x${row[2]}`).toString(16), size, typeCode,
        bindingCode: bindingCodes[row[5]], visibilityCode: visibilityCodes[row[6]], sectionIndex });
    }
    if (dynRows.size !== dynCount) fail('GNU dynsym rows are truncated');
    const versionRows = new Map(); let at = 0;
    for (const line of symbols.lines) {
      const row = line.match(/^\s*([0-9a-f]+):\s*(.*)$/i);
      if (!row || Number.parseInt(row[1], 16) !== at) fail('GNU versym rows duplicate, skip or have invalid indices');
      let rest = row[2], count = 0;
      while (rest.trim()) {
        const entry = rest.match(/^\s*([0-9a-f]+)(h?)\s*\(([^()\s]+)\)\s*/i);
        if (!entry || ++count > 4 || at >= symbols.count) fail('Malformed or oversized GNU versym row');
        const index = Number.parseInt(entry[1], 16), hidden = Boolean(entry[2]), name = entry[3];
        if (index > 0x7fff || index < 2 && (hidden || name !== (index === 0 ? '*local*' : '*global*'))) fail('Invalid reserved GNU versym marker');
        versionRows.set(at++, { index, hidden, name, row: line }); rest = rest.slice(entry[0].length);
      }
      if (!count) fail('Empty GNU versym row');
    }
    if (at !== symbols.count) fail('GNU versym rows are truncated');
    const flags = text => {
      if (text === 'none') return 0;
      const tokens = text.split('|').map(value => value.trim()), values = { BASE: 1, WEAK: 2, INFO: 4 };
      if (!tokens.length || new Set(tokens).size !== tokens.length || tokens.some(token => !values[token])) fail('Unsupported or duplicate GNU version flags');
      return tokens.reduce((value, token) => value | values[token], 0);
    };
    const versionDefinitions = new Map(); let definition;
    for (const line of definitions.lines) {
      const row = line.match(/^\s*(?:0x)?[0-9a-f]+:\s+Rev:\s+(\d+)\s+Flags:\s+(.+?)\s+Index:\s+(\d+)\s+Cnt:\s+(\d+)\s+Name:\s+(\S+)\s*$/i);
      if (row) {
        const index = Number(row[3]);
        if (definition && definition.parents.length !== definition.count - 1 || Number(row[1]) !== 1 || index < 1 || index > 0x7fff
          || versionDefinitions.has(index) || Number(row[4]) < 1) fail('Invalid or duplicate GNU VERDEF record');
        definition = { index, flags: flags(row[2]), count: Number(row[4]), name: row[5], parents: [], row: line };
        versionDefinitions.set(index, definition);
      } else {
        const parent = line.match(/^\s*(?:0x)?[0-9a-f]+:\s+Parent (\d+):\s+(\S+)\s*$/i);
        if (!definition || !parent || Number(parent[1]) !== definition.parents.length + 1 || definition.parents.length + 1 >= definition.count) fail('Malformed GNU VERDEF auxiliary evidence');
        definition.parents.push(parent[2]);
      }
    }
    if (versionDefinitions.size !== definitions.count || definition?.parents.length !== definition?.count - 1) fail('GNU VERDEF records are truncated');
    const gnuDefinitions = [...versionDefinitions.values()].map(({ index, name, flags, parents }) => ({ index, name, flags, parents }));
    const rawDefinitions = elf.versionDefinitions.map(({ index, name, flags, parents }) => ({ index, name, flags, parents }));
    if (JSON.stringify(gnuDefinitions) !== JSON.stringify(rawDefinitions)) fail('Complete GNU VERDEF records differ from raw table');
    const needs = sections.get('needs');
    const versionNeeds = new Map(), needRecords = []; let need, verneedLink;
    if (needs) {
      if (needs.name !== '.gnu.version_r') fail('Unsupported GNU version-needs section');
      verneedLink = link(needs, '.dynstr');
      if (verneedLink.section !== rawTables.needs.link) fail('GNU and binary version-needs table links differ');
      let count = 0;
      for (const line of needs.lines) {
        const row = line.match(/^\s*(?:0x)?[0-9a-f]+:\s+Version:\s+1\s+File:\s+(\S+)\s+Cnt:\s+(\d+)\s*$/i);
        if (row) {
          if (need && need.entries.length !== need.count || Number(row[2]) < 1) fail('Invalid GNU VERNEED auxiliary count');
          need = { version: 1, provider: row[1], count: Number(row[2]), entries: [] }; needRecords.push(need); ++count;
        } else {
          const aux = line.match(/^\s*(?:0x)?[0-9a-f]+:\s+Name:\s+(\S+)\s+Flags:\s+(.+?)\s+Version:\s+(\d+)\s*$/i);
          const index = aux && Number(aux[3]);
          if (!need || !aux || need.entries.length >= need.count || index < 2 || index > 0x7fff || versionNeeds.has(index)
            || versionDefinitions.has(index)) fail('Malformed, duplicate or conflicting GNU VERNEED index');
          const entry = { index, name: aux[1], flags: flags(aux[2]) };
          need.entries.push(entry); versionNeeds.set(index, { ...entry, provider: need.provider });
        }
      }
      if (count !== needs.count || need?.entries.length !== need?.count) fail('GNU VERNEED records are truncated');
    }
    const gnuNeedRecords = needRecords.map(({ version, provider, entries }) => ({ version, provider, entries }));
    if (JSON.stringify(gnuNeedRecords) !== JSON.stringify(elf.versionNeedRecords)) fail('Complete GNU VERNEED provider/flags/grouping differs from raw table');
    const gnuNeeds = [...versionNeeds.values()].map(({ index, name, provider, flags }) => ({ index, name, provider, flags }));
    const rawNeeds = elf.versionNeeds.map(({ index, name, provider, flags }) => ({ index, name, provider, flags }));
    if (JSON.stringify(gnuNeeds) !== JSON.stringify(rawNeeds)) fail('Complete GNU VERNEED entries differ from raw inventory');
    for (const version of versionRows.values()) {
      if (version.index < 2) continue;
      const definition = versionDefinitions.get(version.index), need = versionNeeds.get(version.index);
      if (Number(Boolean(definition)) + Number(Boolean(need)) !== 1 || (definition?.name ?? need?.name) !== version.name) {
        fail('GNU versym index/name does not resolve to one independent definition or need');
      }
    }
    if (elf.rawDynamicSymbols.length !== dynCount) fail('Complete raw dynsym row inventory is required');
    const candidateIndices = new Set(candidates.map(item => item.index));
    for (let index = 0; index < dynCount; ++index) {
      const raw = elf.rawDynamicSymbols[index], row = dynRows.get(index), version = versionRows.get(index);
      if (!raw || raw.index !== index || !row || !version || row.name !== raw.name || row.value !== raw.value || row.size !== raw.size
        || row.typeCode !== raw.typeCode || row.bindingCode !== raw.bindingCode || row.visibilityCode !== raw.visibilityCode
        || row.sectionIndex !== raw.sectionIndex) fail(`GNU dynsym row ${index} fields differ from raw observation`);
      if (version.index !== raw.versionIndex || version.hidden !== raw.versionHidden) fail(`GNU dynsym/versym row ${index} version index/hidden association differs from raw observation`);
      if (version.index < 2) {
        if (row.suffix !== null || row.version !== null || row.annotation !== null) fail(`GNU reserved-version row ${index} has a suffix or provider annotation`);
        continue;
      }
      const definition = versionDefinitions.get(version.index), need = versionNeeds.get(version.index);
      if (need) {
        if (row.suffix !== '@' || row.version !== need.name || row.annotation !== version.index) fail(`GNU VERNEED dynsym row ${index} suffix/index/source association differs`);
      } else if (definition) {
        if (candidateIndices.has(index)) {
          if (row.suffix !== null || row.version !== null || row.annotation !== null) fail(`GNU candidate row ${index} is not an unsuffixed version label`);
        } else if (row.suffix !== (version.hidden ? '@' : '@@') || row.version !== definition.name || row.annotation !== null) {
          fail(`GNU VERDEF dynsym row ${index} suffix/hidden/source association differs`);
        }
      } else fail(`GNU dynsym row ${index} version source is absent`);
    }
    for (const item of candidates) {
      const dynsym = dynRows.get(item.index), row = dynsym?.line.match(/^\s*\d+:\s+0+\s+0\s+OBJECT\s+GLOBAL\s+DEFAULT\s+ABS\s+(\S+)\s*$/);
      const versym = versionRows.get(item.index), verdef = versym && versionDefinitions.get(versym.index);
      if (!row || row[1].includes('@') || row[1] !== item.name || versym?.index < 2 || versym?.hidden !== false
        || versym?.name !== row[1] || verdef?.name !== row[1] || verdef?.flags !== 0 || verdef?.count !== 1
        || verdef?.index !== item.versionIndex || item.versionDefinition?.index !== verdef.index) fail('GNU version-label row, index or definition does not agree');
      if (versionNeeds.has(verdef.index)) fail('GNU version-label index collides with VERNEED');
      projections.set(item.index, verdef.name); // Independent GNU name, never a binary fallback.
      labels.push({ dynsymIndex: item.index, versionIndex: verdef.index, namePreview: verdef.name.slice(0, 128), nameSha256: hash(verdef.name),
        gnuDynsymRow: dynsym.line.slice(0, 512), gnuVersymRow: versym.row.slice(0, 512), gnuVerdefRow: verdef.row.slice(0, 512),
        gnuVersymLink: versymLink.row.slice(0, 256), gnuVerdefLink: verdefLink.row.slice(0, 256),
        gnuVerneedLink: verneedLink?.row.slice(0, 256) ?? null, sameBinaryStringOffset: item.nameOffset,
        stringTableSection: item.stringTableSection, rawBinaryMetadataPreserved: true,
        completeEvidence: { dynsymRows: dynCount, versionDefinitionRecords: versionDefinitions.size,
          versionNeedRecords: needRecords.length, versionNeedEntries: versionNeeds.size,
          allOrdinalsAndVersionSourcesMatched: true, allVersionRecordsAndProvidersMatched: true } });
    }
    const exports = lines.flatMap(line => {
      const rows = parseReadelf(line).versionedExports, index = Number(line.match(/^\s*(\d+):/)?.[1]);
      return rows.map(row => projections.has(index) ? { ...row, version: projections.get(index) } : row);
    });
    if (exports.length !== parsed.versionedExports.length) fail('Projected GNU export row count differs');
    return { exports, labels };
  } catch (error) {
    const failure = new Error(`GNU version-label evidence rejected: ${String(error.message).slice(0, 512)}`);
    const selected = { versymRows: [], verdefRows: [], tableLinks: [] }; let section;
    for (const line of lines) {
      const header = line.match(/^Version (symbols|definition|needs) section /);
      if (header) { section = header[1]; continue; }
      if (/^Symbol table /.test(line)) section = undefined;
      if (section && /\bLink:/.test(line) && selected.tableLinks.length < 3) selected.tableLinks.push(line.slice(0, 256));
      const at = section === 'symbols' && line.match(/^\s*([0-9a-f]+):/i), index = section === 'definition' && line.match(/\bIndex:\s+(\d+)/);
      if (at && candidates.some(item => item.index >= Number.parseInt(at[1], 16) && item.index < Number.parseInt(at[1], 16) + 4)
        && selected.versymRows.length < 4) selected.versymRows.push(line.slice(0, 512));
      if (index && candidates.some(item => item.versionIndex === Number(index[1])) && selected.verdefRows.length < 4) selected.verdefRows.push(line.slice(0, 512));
    }
    failure.gnuVersionLabelEvidence = { status: 'rejected', reason: failure.message,
      candidateIndices: candidates.slice(0, 8).map(item => item.index), candidateCount: candidates.length,
      independentVersionHeaders: lines.filter(line => /^Version /.test(line)).slice(0, 4).map(line => line.slice(0, 256)),
      independentSelectedRows: selected,
      tablesInferredFromBinary: false, rawBinaryMetadataPreserved: true };
    throw failure;
  }
}

function readelfMismatch(kind, actual, expected, output) {
  // Diagnostic previews never participate in equality. Full names/versions above
  // the preview cap still differ, and full rejected table evidence stays remote.
  const sampleLimit = 4, text = (value, limit = 128) => {
    const bytes = Buffer.from(value);
    return { text: bytes.subarray(0, limit).toString('utf8'), bytes: bytes.length, sha256: hash(bytes), truncated: bytes.length > limit };
  };
  const binary = new Map(actual.map(item => [symbolKey(item), item])), gnu = new Map(expected.map(item => [symbolKey(item), item]));
  const binaryOnly = [...binary.keys()].filter(key => !gnu.has(key)), readelfOnly = [...gnu.keys()].filter(key => !binary.has(key));
  const wantedKeys = new Set([...binaryOnly.slice(0, sampleLimit), ...readelfOnly.slice(0, sampleLimit)]);
  const wantedIndices = new Set(binaryOnly.slice(0, sampleLimit).map(key => binary.get(key).index));
  const byKey = new Map(), byIndex = new Map(), unparsedRows = []; let unparsedCount = 0;
  for (const line of output.split('\n')) {
    const row = line.match(/^\s*(\d+):\s+[0-9a-fA-F]+\s+\S+\s+/);
    if (!row) continue;
    const index = Number(row[1]);
    if (wantedIndices.has(index) && !byIndex.has(index)) byIndex.set(index, text(line, 512));
    const parsed = parseReadelf(line), symbols = [...parsed.versionedImports, ...parsed.versionedExports];
    for (const item of symbols) {
      const key = symbolKey(item);
      if (wantedKeys.has(key) && !byKey.has(key)) byKey.set(key, { index, line: text(line, 512) });
    }
    if (/\s(?:GLOBAL|WEAK|UNIQUE)\s/.test(line) && !symbols.length) {
      ++unparsedCount; if (unparsedRows.length < sampleLimit) unparsedRows.push({ index, line: text(line, 512) });
    }
  }
  const sample = (key, side) => {
    const [name, version] = JSON.parse(key), item = side === 'binary' ? binary.get(key) : null;
    return { keySha256: hash(key), name: text(name), version: version === null ? null : text(version),
      ...(item ? { binarySymbol: { index: item.index, binding: item.binding, type: item.type, size: item.size,
        visibility: item.visibility, sectionIndex: item.sectionIndex, undefined: item.undefined,
        versionIndex: item.versionIndex, versionSource: item.versionSource, versionHidden: item.versionHidden, default: item.default,
        ...(Number.isSafeInteger(item.nameOffset) ? { nameOffset: item.nameOffset, stringTableSection: item.stringTableSection,
          versionDefinitionNameOffset: item.versionDefinition?.nameOffset ?? null,
          versionDefinitionStringTableSection: item.versionDefinition?.stringTableSection ?? null } : {}) },
        gnuRowAtBinaryIndex: byIndex.get(item.index) ?? null } : {}),
      gnuRowWithKey: byKey.get(key) ?? null };
  };
  const comparison = { schema: 1, kind, equality: 'Exact full symbol-name/version sets; GLOBAL imports or all recorded exports',
    binaryRows: actual.length, readelfRows: expected.length, binaryUniqueKeys: binary.size, readelfUniqueKeys: gnu.size,
    binaryOnlyCount: binaryOnly.length, readelfOnlyCount: readelfOnly.length,
    binaryOnlySamples: binaryOnly.slice(0, sampleLimit).map(key => sample(key, 'binary')),
    readelfOnlySamples: readelfOnly.slice(0, sampleLimit).map(key => sample(key, 'readelf')),
    rowsWithoutFrozenInventoryEntryCount: unparsedCount, rowsWithoutFrozenInventoryEntrySamples: unparsedRows,
    omittedRowMeaning: 'May include intentionally omitted weak undefined or hidden/internal definitions; no comparison exemption is added',
    sampleLimit, nameVersionPreviewBytes: 128, gnuRowPreviewBytes: 512, maxDiagnosticBytes: 24 * 1024,
    fullReadelfSha256: hash(output), comparisonPassed: false, actualMismatchCauseEstablished: false };
  if (Buffer.byteLength(JSON.stringify(comparison)) > comparison.maxDiagnosticBytes) throw new Error('Readelf mismatch diagnostic exceeds bound; strict comparison remains rejected');
  const error = new Error(`Binary ELF and corrected readelf ${kind} differ`);
  error.readelfComparison = comparison; return error;
}

export function crossCheckReadelf(elf, output, { onVersionLabels = () => {} } = {}) {
  const parsed = parseReadelf(output);
  let projection;
  try { projection = readelfVersionLabelProjection(elf, output, parsed); }
  catch (error) {
    const failure = readelfMismatch('exports', elf.exports, parsed.versionedExports, output);
    failure.gnuVersionLabelEvidence = error.gnuVersionLabelEvidence; throw failure;
  }
  for (const [kind, actual] of [['Imports', elf.imports.filter(item => item.binding === 'GLOBAL')], ['Exports', elf.exports]]) {
    const expected = kind === 'Exports' ? projection.exports : parsed.versionedImports;
    if (!setEqual(new Set(expected.map(symbolKey)), new Set(actual.map(symbolKey)))) throw readelfMismatch(kind.toLowerCase(), actual, expected, output);
  }
  if (parsed.soname !== (elf.soname ?? undefined) || JSON.stringify(parsed.needed) !== JSON.stringify(elf.needed)) throw new Error('Binary ELF and readelf dynamic metadata differ');
  onVersionLabels(projection.labels);
  return true;
}

// Preserve function definition sizes as evidence, but never require equal code
// lengths. Data/TLS size mismatches are distinct from missing export names.
export function definitionEvidence(request, provider) {
  const names = exportIndex(provider).get(request.name) ?? [];
  const versions = names.filter(item => item.versionIndex !== 0 && (request.version !== null ? item.version === request.version : item.version === null || item.default));
  const typed = versions.filter(item => item.type === request.type && request.type !== 'NOTYPE');
  const data = ['OBJECT', 'TLS', 'COMMON'].includes(request.type);
  const sized = typed.filter(item => !data || request.size > 0 && item.size === request.size);
  return { provider: { role: provider.role, path: provider.path, abi: provider.abi, sha256: provider.sha256, soname: provider.soname },
    reason: provider.abi !== request.abi ? 'wrong-abi' : !names.length ? 'export-name-absent' : !versions.length ? 'version-or-default-absent'
      : !typed.length ? request.type === 'NOTYPE' ? 'request-type-unspecified' : 'symbol-type-differs'
        : data && !request.size ? 'request-data-size-unspecified' : !sized.length ? 'symbol-data-size-differs' : null,
    definitions: names, nameVersionPresent: provider.abi === request.abi && versions.length > 0,
    typeSizeEvidenceMatches: provider.abi === request.abi && sized.length > 0,
    runtimeBindingValidated: false, objectContractValidated: false };
}

export function consumerEvidence(consumer, original, replacement) {
  if (consumer.abi !== original.abi || replacement.abi !== original.abi) throw new Error('Consumer/provider ABI differs');
  const originalNames = new Set(original.exports.map(item => item.name));
  const requests = consumer.imports.filter(item => originalNames.has(item.name) || /vintf/.test(item.name)).map(item => {
    const request = { ...item, abi: consumer.abi };
    const knownOtherProvider = item.versionProvider !== null && item.versionProvider !== original.soname;
    return { ...item, direct: consumer.needed.includes('libvintf.so'),
      staticVintfObligation: consumer.needed.includes('libvintf.so') && !knownOtherProvider && originalNames.has(item.name),
      versionNamesAnotherProvider: knownOtherProvider, original: definitionEvidence(request, original), candidate: definitionEvidence(request, replacement),
      risks: [ ...(/Get.*(?:Manifest|Matrix|RuntimeInfo)|get.*(?:Manifest|Matrix|RuntimeInfo)/.test(item.name) ? ['returned-Q-model-ownership-and-inline-access'] : []),
        ...(/_ZTV|_ZTI|MatrixInstance|HalManifest|CompatibilityMatrix|RuntimeInfo|KernelInfo|HalGroup/.test(item.name) ? ['Q-model-layout-or-virtual-interface'] : []),
        ...(item.name === STATIC_Q_API ? ['Q-package-XML-semantics'] : []) ] };
  });
  return { role: consumer.role, path: consumer.path, abi: consumer.abi, sha256: consumer.sha256, needed: consumer.needed,
    direct: consumer.needed.includes('libvintf.so'), requests, dynamicLookup: consumer.dynamicLookup,
    providerBindingValidated: false, qObjectLayoutValidated: false, qApiSemanticsValidated: false };
}

// Enumerate every observed same-ABI candidate. No search order or namespace is
// invented; even a singleton is a static obligation, never a proven binding.
export function neededClosure(roots, index, load, { roles, limit = 512 } = {}) {
  const names = new Map(), queue = [...roots], visited = new Set(), scheduled = new Set(roots.map(item => `${item.role}:${item.path}`)), edges = [], objects = [];
  for (const object of index.filter(item => roles.includes(item.role))) {
    for (const name of new Set([object.soname, path.posix.basename(object.path)].filter(Boolean))) {
      const key = `${object.abi}:${name}`; if (!names.has(key)) names.set(key, []); names.get(key).push(object);
    }
  }
  while (queue.length) {
    const object = queue.shift(), key = `${object.role}:${object.path}`;
    if (visited.has(key)) continue;
    if (visited.size >= limit) throw new Error('Transitive candidate enumeration exceeds bound; closure remains incomplete');
    visited.add(key); objects.push(object);
    for (const name of object.needed) {
      const candidates = names.get(`${object.abi}:${name}`) ?? [];
      edges.push({ from: key, needed: name, candidates: candidates.map(item => ({ role: item.role, path: item.path, sha256: item.sha256 })),
        status: candidates.length === 0 ? 'not-observed' : candidates.length === 1 ? 'one-static-candidate' : 'ambiguous-static-candidates', runtimeBindingValidated: false });
      for (const candidate of candidates) {
        const candidateKey = `${candidate.role}:${candidate.path}`;
        if (!scheduled.has(candidateKey)) { scheduled.add(candidateKey); queue.push(load(candidate)); }
      }
    }
  }
  return { objects, edges, runtimeBindingValidated: false, namespaceValidated: false };
}

export function versionProviderObligations(object, closure) {
  if (!closureIndexes.has(closure)) {
    const nodes = new Map(closure.objects.map(item => [`${item.role}:${item.path}`, item])), edges = new Map();
    for (const edge of closure.edges ?? []) {
      if (!edges.has(edge.from)) edges.set(edge.from, []);
      edges.get(edge.from).push(...edge.candidates.map(item => `${item.role}:${item.path}`));
    }
    closureIndexes.set(closure, { nodes, edges, reachable: new Map() });
  }
  const cache = closureIndexes.get(closure), key = `${object.role}:${object.path}`;
  if (!cache.reachable.has(key)) {
    const seen = new Set([key]), queue = [...(cache.edges.get(key) ?? [])], providers = new Map(), names = new Map();
    while (queue.length) {
      const candidate = queue.shift(); if (seen.has(candidate)) continue; seen.add(candidate);
      const item = cache.nodes.get(candidate); if (!item) throw new Error('Static closure edge lacks actual ELF evidence');
      if (item.abi !== object.abi) throw new Error('Static closure mixes ELF ABIs');
      for (const name of new Set([item.soname, path.posix.basename(item.path)].filter(Boolean))) {
        if (!providers.has(name)) providers.set(name, []); providers.get(name).push(item);
      }
      for (const name of exportIndex(item).keys()) {
        if (!names.has(name)) names.set(name, []); names.get(name).push(item);
      }
      queue.push(...(cache.edges.get(candidate) ?? []));
    }
    cache.reachable.set(key, { providers, names });
  }
  const reachable = cache.reachable.get(key);
  return object.imports.map(request => {
    const declared = request.versionProvider && object.needed.includes(request.versionProvider);
    const localDefinition = request.versionSource === 'verdef' ? request.versionDefinition : null;
    const providers = localDefinition ? [] : request.versionProvider ? declared ? reachable.providers.get(request.versionProvider) ?? [] : [] : reachable.names.get(request.name) ?? [];
    return { ...request, requiredAtLoad: request.binding === 'GLOBAL', declaredVersionProvider: Boolean(declared),
      localVersionDefinition: localDefinition,
      providerEvidence: providers.map(provider => definitionEvidence({ ...request, abi: object.abi }, provider)),
      binding: request.binding, runtimeBindingValidated: false };
  });
}

export function walkTree(root, relative, visit, omitted, { maxEntries = 40000, maxDepth = 24 } = {}) {
  if (relative !== '' && (path.posix.isAbsolute(relative) || relative.split('/').some(part => !safeName.test(part) || part === '.' || part === '..'))) throw new Error('Unsafe relative image tree');
  const descend = (name, depth) => {
    if (depth > maxDepth || ++state.entries > maxEntries) throw new Error('Image tree exceeds scan bounds');
    const filename = path.join(root, name), stat = fs.lstatSync(filename, { throwIfNoEntry: false });
    if (!stat) { omitted.push({ path: name, reason: 'absent-tree' }); return; }
    if (stat.isSymbolicLink()) { omitted.push({ path: name, reason: 'symlink-not-followed', target: fs.readlinkSync(filename) }); return; }
    if (stat.isDirectory()) {
      for (const child of fs.readdirSync(filename).sort()) {
        if (!safeName.test(child) || child === '.' || child === '..') throw new Error('Unsupported image basename');
        descend(name ? `${name}/${child}` : child, depth + 1);
      }
    } else if (stat.isFile()) visit(filename, name, stat);
    else omitted.push({ path: name, reason: 'special-file-not-read' });
  };
  // Check all ancestors with lstat before traversing a requested nested root.
  let parent = root;
  if (!fs.lstatSync(parent).isDirectory() || fs.lstatSync(parent).isSymbolicLink()) throw new Error('Image root must be a regular directory');
  for (const part of relative.split('/').slice(0, -1)) {
    parent = path.join(parent, part); const stat = fs.lstatSync(parent, { throwIfNoEntry: false });
    if (!stat?.isDirectory() || stat.isSymbolicLink()) { omitted.push({ path: relative, reason: 'ancestor-absent-or-symlink' }); return; }
  }
  const state = { entries: 0 }; descend(relative, 0);
}

async function response(url, options = {}) {
  for (let attempt = 0; attempt < 3; ++attempt) {
    let value;
    try { value = await fetch(url, { signal: AbortSignal.timeout(90000), ...options }); }
    catch { if (attempt === 2) throw new Error('Pinned transfer transport failed'); await delay(1000 * (attempt + 1)); continue; }
    if (![429, 500, 502, 503, 504].includes(value.status) || attempt === 2) return value;
    await value.body?.cancel(); await delay(1000 * (attempt + 1));
  }
}
async function boundedBytes(res, limit) {
  const chunks = []; let size = 0;
  for await (const chunk of res.body) { size += chunk.length; if (size > limit) throw new Error('Pinned transfer exceeds bound'); chunks.push(chunk); }
  return Buffer.concat(chunks);
}
async function publicBytes(url) {
  const res = await response(url); if (!res.ok) throw new Error(`Pinned public source HTTP ${res.status}`);
  return boundedBytes(res, 256 * 1024);
}
export async function verifyCallerSources({ fetchBytes = publicBytes } = {}) {
  const sources = [], metadata = new Set();
  for (const pin of CALLER_PINS.sources) {
    const base = `https://android.googlesource.com/${pin.repository}/+/${pin.revision}`;
    if (!metadata.has(base)) {
      const value = JSON.parse((await fetchBytes(`${base}?format=JSON`)).toString().replace(/^\)\]\}'\s*/, ''));
      if (value.commit !== pin.revision || value.tree !== pin.tree) throw new Error('Caller source commit/tree differs');
      metadata.add(base);
    }
    const encoded = (await fetchBytes(`${base}/${pin.member}?format=TEXT`)).toString('ascii').trim();
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) throw new Error('Invalid caller source encoding');
    const bytes = verifyBytes(Buffer.from(encoded, 'base64'), pin.sha256, pin.member), text = bytes.toString();
    const lines = text.split('\n').flatMap((line, index) => /CheckCompatibility|checkCompatibility|getHidlTransport|vm->getTransport|manifest->|Manifest->|deviceManifest->|frameworkManifest->|std::shared_ptr<const|VintfObject::|libvintf/.test(line)
      ? [{ line: index + 1, text: line }] : []);
    sources.push({ ...pin, bytes: bytes.length, lines, upstreamReferenceOnly: true, exactMiuiSourceProven: false });
  }
  return sources;
}

async function artifact(pin, work, token, tracked) {
  const api = suffix => response(`https://api.github.com/repos/${INPUT_PINS.repository}/${suffix}`, {
    headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}`, 'X-GitHub-Api-Version': '2022-11-28' }, redirect: 'manual' });
  const results = await Promise.allSettled([api(`actions/runs/${pin.run}`), api(`actions/artifacts/${pin.artifact}`)]), metadata = [];
  for (const result of results) {
    if (result.status === 'rejected') throw result.reason;
    if (!result.value.ok) throw new Error(`Pinned artifact metadata HTTP ${result.value.status}`);
    metadata.push(JSON.parse((await boundedBytes(result.value, 128 * 1024)).toString()));
  }
  assertArtifactMetadata(pin, metadata[0], metadata[1]);
  const res = await api(`actions/artifacts/${pin.artifact}/zip`);
  if (res.status !== 302) throw new Error(`Pinned artifact archive HTTP ${res.status}`);
  let url; try { url = new URL(res.headers.get('location')); } catch { throw new Error('Invalid artifact redirect'); }
  if (url.protocol !== 'https:' || url.username || url.password || !/(?:\.blob\.core\.windows\.net|\.actions\.githubusercontent\.com)$/.test(url.hostname)) throw new Error('Unexpected artifact redirect host');
  // The signed URL receives no credential and never appears in a report.
  const download = await response(url, { redirect: 'error' }); if (!download.ok) throw new Error(`Pinned artifact transfer HTTP ${download.status}`);
  const bytes = await boundedBytes(download, pin.bytes);
  if (bytes.length !== pin.bytes) throw new Error('Pinned archive length differs');
  verifyBytes(bytes, pin.sha256, pin.name);
  const filename = path.join(work, `${pin.artifact}.zip`); fs.writeFileSync(filename, bytes, { flag: 'wx' });
  tracked.push({ filename, label: `artifact:${pin.artifact}`, before: hash(bytes), expected: pin.sha256 }); return filename;
}
function member(archive, name, limit = 32 * 1024 * 1024) {
  const names = execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8', maxBuffer: 1024 * 1024, timeout: 60000 }).trim().split('\n');
  if (names.filter(item => item === name).length !== 1) throw new Error(`Expected unique archive member: ${name}`);
  return execFileSync('unzip', ['-p', archive, name], { maxBuffer: limit, timeout: 120000 });
}

export async function checkTrackedFiles(tracked) {
  const results = [];
  for (const item of tracked) {
    try { const after = await fileHash(item.filename); results.push({ input: item.label, before: item.before, expected: item.expected ?? null,
      after, unchanged: after === item.before, pinMatched: !item.expected || after === item.expected }); }
    catch { results.push({ input: item.label, before: item.before, after: null, unchanged: false, pinMatched: false, error: 'Input could not be rehashed' }); }
  }
  return { files: results, unchanged: results.length > 0 && results.every(item => item.unchanged && item.pinMatched) };
}

function readelfOutput(filename) {
  return execFileSync('readelf', ['--wide', '--file-header', '--program-headers', '--dynamic', '--dyn-syms', '--version-info', filename],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 60000, env: { ...process.env, LC_ALL: 'C' } });
}
export function inspectElf(filename, logical, role, evidence, { readelf = readelfOutput } = {}) {
  const stat = fs.lstatSync(filename); if (!stat.isFile() || stat.size > 512 * 1024 * 1024) throw new Error('Target ELF is not bounded regular input');
  const bytes = fs.readFileSync(filename), id = hash(`${role}:${logical}`), readelfName = `${id}-readelf.txt.gz`;
  const identity = { role, path: logical, bytes: bytes.length, sha256: hash(bytes), mode: stat.mode & 0o7777, uid: stat.uid, gid: stat.gid, inode: stat.ino,
    header: elfHeaderEvidence(bytes), headerEvidence: `${id}-header.json`, sourceMetadataModified: false };
  fs.writeFileSync(path.join(evidence, identity.headerEvidence), JSON.stringify(identity));
  let parsed, elfScope, gnuVersionLabelPresentations = [], phase = 'header-classification';
  try {
    elfScope = classifyElfScope(bytes);
    fs.writeFileSync(path.join(evidence, identity.headerEvidence), JSON.stringify({ ...identity, elfScope }));
    if (elfScope.classification === 'excluded-non-target') return { ...identity, elfScope, armTablesParsed: false };
    phase = 'gnu-readelf';
    const output = readelf(filename);
    fs.writeFileSync(path.join(evidence, readelfName), gzipSync(output)); identity.readelfEvidence = readelfName;
    phase = 'arm-tables'; parsed = parseElf(bytes);
    phase = 'gnu-cross-check'; crossCheckReadelf(parsed, output, { onVersionLabels: labels => { gnuVersionLabelPresentations = labels; } });
  } catch (error) {
    const diagnostic = { ...identity, elfScope: elfScope ?? null, phase, failureEvidence: `${id}-parser-failure.json`,
      message: String(error?.message ?? 'ELF inspection failed').slice(0, 2048) };
    if (error?.gnuVersionLabelEvidence) diagnostic.gnuVersionLabelEvidence = error.gnuVersionLabelEvidence;
    if (error?.readelfComparison) {
      diagnostic.readelfComparison = error.readelfComparison;
      diagnostic.comparisonEvidence = `${id}-readelf-comparison.json`;
      // A parsed-but-rejected ARM file never enters the accepted inventory. Keep
      // its full binary tables on the runner so a later review has both sides.
      diagnostic.rejectedParsedEvidence = `${id}-rejected-elf.json.gz`;
      fs.writeFileSync(path.join(evidence, diagnostic.rejectedParsedEvidence), gzipSync(JSON.stringify({ ...identity, elfScope, ...parsed,
        readelfCrossCheckPassed: false, acceptedIntoArmInventory: false })));
      const detail = JSON.stringify({ role, path: logical, bytes: bytes.length, sha256: identity.sha256,
        readelfEvidence: readelfName, rejectedParsedEvidence: diagnostic.rejectedParsedEvidence, comparison: error.readelfComparison,
        ...(diagnostic.gnuVersionLabelEvidence ? { gnuVersionLabelEvidence: diagnostic.gnuVersionLabelEvidence } : {}) });
      if (Buffer.byteLength(detail) > 64 * 1024) throw new Error('Bounded readelf comparison evidence exceeds 64 KiB; strict comparison remains rejected');
      fs.writeFileSync(path.join(evidence, diagnostic.comparisonEvidence), detail);
    }
    fs.writeFileSync(path.join(evidence, diagnostic.failureEvidence), JSON.stringify(diagnostic));
    const failure = new Error(`ELF evidence rejected at ${role}:${logical}: ${diagnostic.message}`);
    failure.elfDiagnostic = diagnostic; throw failure;
  }
  const lookupImports = parsed.imports.filter(item => /^(dlsym|dlvsym|dlopen|android_dlopen_ext)$/.test(item.name));
  const hints = [];
  // Only NUL-delimited printable strings; absence never establishes no dlsym use.
  for (const match of bytes.toString('latin1').matchAll(/(?:^|\x00)([\x20-\x7e]{4,2048})\x00/g)) {
    if (/libvintf|VintfObject|CheckCompatibility|_Z[^\s]*vintf/.test(match[1]) && hints.length < 64) hints.push({ offset: match.index + (match[0][0] === '\0' ? 1 : 0), text: match[1] });
  }
  return { ...identity, elfScope, armTablesParsed: true, ...parsed, gnuVersionLabelPresentations,
    dynamicLookup: { imports: lookupImports, vintfStringHints: hints, hintLimit: 64,
    targetBindingProven: false, computedNamesOrOtherLookupMechanismsExcluded: false }, parsedEvidence: `${id}-elf.json.gz` };
}
function demangleConsumers(result) {
  const names = [...new Set(result.consumers.flatMap(item => item.requests.map(request => request.name)))];
  if (!names.length) return;
  const output = execFileSync('c++filt', [], { input: `${names.join('\n')}\n`, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 60000 });
  const lines = output.trimEnd().split('\n'); if (lines.length !== names.length) throw new Error('Demangled API row count differs');
  const mapped = new Map(names.map((name, index) => [name, lines[index]]));
  for (const consumer of result.consumers) for (const request of consumer.requests) request.demangled = mapped.get(request.name);
}
function saveElf(item, evidence, index, consumers, providers, exclusions) {
  if (item.elfScope.classification === 'excluded-non-target') { exclusions.push(item); return false; }
  if (item.elfScope.classification !== 'target-arm' || !item.armTablesParsed) throw new Error('Unvalidated ELF cannot enter ARM consumer inventory');
  fs.writeFileSync(path.join(evidence, item.parsedEvidence), gzipSync(JSON.stringify(item)));
  const { imports, exports, symbols, versionNeeds, versionDefinitions, rawDynamicSymbols, versionNeedRecords, versionTableEvidence, ...small } = item;
  index.push({ ...small, importCount: imports.length, exportCount: exports.length,
    weakImportCount: imports.filter(symbol => symbol.binding === 'WEAK').length });
  // Index once per actual provider, avoiding an exports scan per import row.
  const names = new Set(providers.filter(provider => provider.abi === item.abi).flatMap(provider => provider.exports.filter(symbol => /vintf/.test(symbol.name)).map(symbol => symbol.name)));
  if (item.role !== 'candidate' && (item.needed.includes('libvintf.so') || imports.some(symbol => /vintf/.test(symbol.name) || names.has(symbol.name))
      || item.dynamicLookup.imports.length && item.dynamicLookup.vintfStringHints.length)) consumers.push(item);
  return true;
}
function loadElf(item, evidence) {
  return JSON.parse(gunzipSync(fs.readFileSync(path.join(evidence, item.parsedEvidence)), { maxOutputLength: 64 * 1024 * 1024 }));
}

export function scanElfTree(root, tree, logicalRoot, role,
  { evidence, index, relevant, providers, packages, exclusions, omissions, trees, progress = () => {}, readelf }) {
  const omitted = [], result = { role, tree, logicalRoot, status: 'scanning', regularFiles: 0,
    observedElfFiles: 0, elfFiles: 0, excludedElfFiles: 0, rejectedElfFiles: 0, omittedEntries: 0 };
  trees.push(result);
  try {
    progress({ stage: 'scan-started', role, tree, logicalRoot });
    walkTree(root, tree, (filename, relative) => {
      ++result.regularFiles;
      const header = Buffer.alloc(4), fd = fs.openSync(filename, 'r'); let n;
      try { n = fs.readSync(fd, header, 0, 4, 0); } finally { fs.closeSync(fd); }
      const logical = `${logicalRoot}/${relative}`;
      if (relative.endsWith('.apex')) packages.push({ filename, logical, role });
      if (n !== 4 || header.toString('hex') !== '7f454c46') return;
      ++result.observedElfFiles;
      let item, included;
      try {
        item = inspectElf(filename, logical, role, evidence, { readelf });
        included = saveElf(item, evidence, index, relevant, providers, exclusions);
      } catch (error) { ++result.rejectedElfFiles; throw error; }
      if (included) ++result.elfFiles;
      else {
        ++result.excludedElfFiles;
        progress({ stage: 'excluded-non-target-elf', role, path: logical, sha256: item.sha256, elfScope: item.elfScope, headerEvidence: item.headerEvidence });
      }
    }, omitted);
    result.status = 'completed';
  } catch (error) { result.status = 'failed'; throw error; }
  finally {
    result.omittedEntries = omitted.length;
    omissions.push(...omitted.map(item => ({ role, logicalRoot, ...item })));
    progress({ stage: result.status === 'completed' ? 'scan-completed' : 'scan-failed', ...result });
  }
  return result;
}

export function summarizeElfScope(index, exclusions) {
  const sampleLimit = 8;
  return { schema: 1, targetAbis: ABI_PINS.map(item => item.abi),
    method: 'Validate ELF identification, complete header, class/machine, version and EXEC/DYN type before ARM table parsing; path does not select scope',
    parsedArmElfFiles: index.length, excludedElfFiles: exclusions.length,
    excludedMachines: [{ machine: 164, name: 'EM_HEXAGON', files: exclusions.filter(item => item.elfScope.machine === 164).length }],
    excludedSamples: exclusions.slice(0, sampleLimit).map(item => ({ role: item.role, path: item.path, bytes: item.bytes, sha256: item.sha256,
      ...item.elfScope, headerEvidence: item.headerEvidence, armTablesParsed: false })),
    sampleLimit, excludedSamplesOmitted: Math.max(0, exclusions.length - sampleLimit), exclusionsEvidence: 'excluded-elfs.json.gz',
    gnuVersionLabelPresentation: { files: index.filter(item => item.gnuVersionLabelPresentations?.length).length,
      rows: index.reduce((sum, item) => sum + (item.gnuVersionLabelPresentations?.length ?? 0), 0),
      samples: index.filter(item => item.gnuVersionLabelPresentations?.length).slice(0, 4).map(item => ({ role: item.role, path: item.path, sha256: item.sha256,
        rowCount: item.gnuVersionLabelPresentations.length, rows: item.gnuVersionLabelPresentations.slice(0, 2), evidence: item.parsedEvidence })),
      fileSampleLimit: 4, rowSampleLimit: 2, independentGnuTablesRequired: true, rawBinaryMetadataPreserved: true },
    nonTargetTablesAudited: false, allElfCoverageComplete: false };
}

export function summarizeConsumers(items, original, candidate) {
  const consumers = items.filter(item => item.abi === original.abi && item.path !== original.path).map(item => consumerEvidence(item, original, candidate));
  const direct = consumers.filter(item => item.direct), obligations = direct.flatMap(item => item.requests.filter(request => request.staticVintfObligation).map(request => ({ consumer: `${item.role}:${item.path}`, ...request })));
  const gaps = obligations.filter(item => item.binding === 'GLOBAL' && !item.candidate.nameVersionPresent);
  return { abi: original.abi, original: { path: original.path, sha256: original.sha256 }, candidate: { path: candidate.path, sha256: candidate.sha256, soname: candidate.soname },
    directConsumers: direct.map(item => ({ role: item.role, path: item.path, sha256: item.sha256,
      globalRequests: item.requests.filter(request => request.staticVintfObligation && request.binding === 'GLOBAL').length,
      weakRequests: item.requests.filter(request => request.staticVintfObligation && request.binding === 'WEAK').length })),
    strongNameVersionGapCount: gaps.length, weakNameVersionGapCount: obligations.filter(item => item.binding === 'WEAK' && !item.candidate.nameVersionPresent).length,
    typeOrDataSizeObligationCount: obligations.filter(item => item.candidate.nameVersionPresent && !item.candidate.typeSizeEvidenceMatches).length,
    missingStrongNames: [...new Set(gaps.map(item => item.name))].sort(), consumers, ...GATES };
}

export async function run() {
  assertInspectionRunner(); // Before output modes/directories, caches, image readers, tools or downloads.
  if (!process.env.RUNNER_TEMP || !path.isAbsolute(process.env.RUNNER_TEMP) || fs.lstatSync(process.env.RUNNER_TEMP).isSymbolicLink()) throw new Error('Absolute regular runner temporary directory required');
  const { reports, evidence } = createReportDirectories(project);
  const work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'vintf-consumer-closure-'));
  const report = { schema: 1, status: 'blocked-prerequisite', run: process.env.GITHUB_RUN_ID, revision: process.env.GITHUB_SHA,
    inputPins: { roms: ROM_PINS, backportReport: INPUT_PINS.report, backportBinaries: INPUT_PINS.binaries, abis: ABI_PINS, helperSha256: HELPER_PINS },
    priorReviewedResult: PRIOR_RESULT, execution: { effectiveUid: process.geteuid(), generatedDirectoryMode: '0755', generatedRegularFileMode: '0644',
      sourceMetadataModified: false }, trees: [], auditCompleted: false, ...GATES };
  const tracked = [], mounts = [], index = [], relevant = [], providers = [], candidateProviders = [], packages = [];
  const omissions = [], exclusions = [], progress = event => fs.appendFileSync(path.join(evidence, 'progress.jsonl'), `${JSON.stringify(event)}\n`);
  const track = async (filename, label, expected) => {
    if (!fs.lstatSync(filename).isFile()) throw new Error(`Regular input required: ${label}`);
    const before = await fileHash(filename); tracked.push({ filename, label, before, expected });
    if (expected && before !== expected) throw new Error(`Pinned input differs: ${label}`);
  };
  const mount = (image, name) => {
    const target = path.join(work, name); fs.mkdirSync(target);
    execFileSync('mount', ['-t', 'ext4', '-o', 'ro,noload,nodev,nosuid,noexec,loop', image, target], { timeout: 60000 }); mounts.push(target);
    const line = fs.readFileSync('/proc/self/mountinfo', 'utf8').split('\n').find(item => item.split(' ')[4] === target);
    const parts = line?.split(' '), options = new Set(parts?.[5].split(','));
    if (!parts || !['ro', 'nodev', 'nosuid', 'noexec'].every(option => options.has(option)) || !line.includes(' - ext4 ')) throw new Error('Read-only restricted image mount could not be verified');
    progress({ stage: 'mounted-read-only', image: name, options: [...options] }); return target;
  };
  const unmount = target => { execFileSync('umount', [target], { timeout: 60000 }); mounts.splice(mounts.indexOf(target), 1); };
  const inspectTree = (root, tree, logicalRoot, role) => scanElfTree(root, tree, logicalRoot, role,
    { evidence, index, relevant, providers, packages, exclusions, omissions, trees: report.trees, progress });
  try {
    report.librarySource = await verifyLibrarySources({ cacheRoot: path.join(work, 'sources') });
    report.callerSource = await verifyCallerSources();
    const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
    for (const [role, pin] of Object.entries(ROM_PINS)) {
      const matches = roms.filter(item => item.role === role);
      if (matches.length !== 1 || ['role', 'device', 'android', 'version', 'md5'].some(key => matches[0][key] !== pin[key])) throw new Error('Selected ROM identity differs');
    }
    const archive = path.join(project, '.rom-cache/roms', `${ROM_PINS.donor.md5}.zip`);
    await track(archive, 'fixed-donor-ROM-cache', ROM_PINS.donor.archiveSha256);
    const checksum = await checkChecksum(archive, ROM_PINS.donor.md5); report.donorArchiveChecksum = checksum;
    const baseRom = roms.find(item => item.role === 'base'), key = extractorKey(), cacheRoot = vendorCacheDirectory(path.join(project, '.rom-cache'), baseRom, key);
    await track(path.join(cacheRoot, 'ready.json'), 'base-vendor-cache-marker');
    for (const name of ['source.json', 'zip-entries.txt', 'vendor.transfer.list', 'ota-metadata.txt']) {
      const filename = path.join(cacheRoot, 'metadata', name);
      if (name !== 'ota-metadata.txt' || fs.existsSync(filename)) await track(filename, `base-vendor-cache-metadata:${name}`);
    }
    await track(path.join(cacheRoot, 'vendor.img'), 'base-vendor-cache-image', ROM_PINS.base.vendorSha256);
    const source = JSON.parse(fs.readFileSync(path.join(cacheRoot, 'metadata/source.json')));
    if (['role', 'device', 'android', 'version', 'md5'].some(field => source[field] !== ROM_PINS.base[field]) || source.sha256 !== ROM_PINS.base.archiveSha256) throw new Error('Base vendor cache source provenance differs');
    const base = await readVendorCache(cacheRoot, baseRom, key); if (!base) throw new Error('Verified selected base vendor cache required');
    report.vendorCache = { extractor: key, source, imageSha256: ROM_PINS.base.vendorSha256, readOnly: true };
    const donorImages = {};
    for (const name of ['system', 'vendor']) {
      const transfer = member(archive, `${name}.transfer.list`, 16 * 1024 * 1024).toString();
      const filename = path.join(work, `donor-${name}.img`);
      progress({ stage: 'reconstructing', image: name });
      // Existing streaming helper avoids intermediate multi-GB DAT files.
      await extractMember(archive, `${name}.new.dat.br`, filename, transfer);
      await track(filename, `donor-${name}-image-derived-from-pinned-ROM`, name === 'system' ? ROM_PINS.donor.systemSha256 : undefined);
      donorImages[name] = filename;
    }
    const systemMount = mount(donorImages.system, 'donor-system');
    const system = path.join(systemMount, 'system');
    if (!fs.lstatSync(system).isDirectory() || !fs.lstatSync(path.join(system, 'build.prop')).isFile()) throw new Error('Expected pinned system-as-root donor layout');
    for (const pin of ABI_PINS) {
      const filename = path.join(system, pin.directory, 'libvintf.so'), item = inspectElf(filename, pin.donor, 'donorSystem', evidence);
      if (item.sha256 !== pin.donorSha256 || item.abi !== pin.abi || item.soname !== 'libvintf.so' || !item.exports.some(symbol => symbol.name === STATIC_Q_API)) throw new Error('Actual original VINTF provider differs');
      providers.push(item);
    }
    const token = process.env.GITHUB_TOKEN; if (!token) throw new Error('Read-only Actions token required');
    const reportArchive = await artifact(INPUT_PINS.report, work, token, tracked), binaryArchive = await artifact(INPUT_PINS.binaries, work, token, tracked);
    const history = JSON.parse(verifyBytes(member(reportArchive, 'vintf-backport.json', 2 * 1024 * 1024), INPUT_PINS.report.memberSha256, 'backport report'));
    assertHistoricalReport(history);
    for (const [i, pin] of ABI_PINS.entries()) {
      const old = history.results.find(item => item.abi === pin.abi);
      if (old.hidlHelperBuild?.sha256 !== HELPER_PINS[i] || old.hidlHelperBuild.abi !== pin.abi) throw new Error('Pinned R helper provenance differs');
      for (const [name, expected] of [['libvintf_backport_full.so', pin.fullSha256], ['libvintf_fqinstance_backport.so', HELPER_PINS[i]]]) {
        const filename = path.join(work, `${pin.directory}-${name}`);
        fs.writeFileSync(filename, verifyBytes(member(binaryArchive, `${pin.directory}/${name}`), expected, name), { flag: 'wx', mode: 0o644 });
        await track(filename, `candidate:${pin.directory}/${name}`, expected);
        const item = inspectElf(filename, `/candidate/${pin.directory}/${name}`, 'candidate', evidence);
        if (item.abi !== pin.abi || item.soname !== name) throw new Error('Candidate ABI or SONAME differs');
        candidateProviders.push(item); saveElf(item, evidence, index, relevant, providers, exclusions);
      }
      const candidate = candidateProviders.find(item => item.abi === pin.abi && item.soname === 'libvintf_backport_full.so');
      const missing = [...new Set(providers[i].exports.map(item => item.name))].filter(name => !candidate.exports.some(item => item.name === name));
      if (missing.length !== pin.missingExports || !setEqual(new Set(missing), new Set(old.fullBuild.missingDonorExports))) throw new Error('Fresh original/R export gap set differs');
    }
    for (const tree of SYSTEM_TREES) inspectTree(system, tree, '/system', 'donorSystem');
    // Root init aliases are kept as evidence; never follow Android absolute links.
    const rootInit = fs.lstatSync(path.join(systemMount, 'init'), { throwIfNoEntry: false });
    report.rootInit = !rootInit ? { observed: false } : rootInit.isSymbolicLink() ? { observed: true, kind: 'symlink', target: fs.readlinkSync(path.join(systemMount, 'init')), followed: false }
      : { observed: true, kind: rootInit.isFile() ? 'regular-file' : 'other', followed: false };
    if (rootInit?.isFile()) { const item = inspectElf(path.join(systemMount, 'init'), '/init', 'donorSystem', evidence); saveElf(item, evidence, index, relevant, providers, exclusions); }
    const apexPackages = [...packages];
    for (const [i, item] of apexPackages.entries()) {
      const image = path.join(work, `apex-${i}.img`);
      await extractMember(item.filename, 'apex_payload.img', image);
      await track(image, `APEX-payload:${item.logical}`);
      const root = mount(image, `apex-${i}`);
      for (const tree of ['bin', 'lib', 'lib64']) inspectTree(root, tree, `${item.logical}!`, item.role);
      unmount(root);
    }
    report.apexPackages = apexPackages.map(item => ({ role: item.role, path: item.logical, payloadInspected: true, runtimePathMappingValidated: false }));
    unmount(systemMount);
    for (const [role, image, logical] of [['donorVendor', donorImages.vendor, '/donor-vendor'], ['baseVendor', base.image, '/vendor']]) {
      const root = mount(image, role);
      for (const tree of VENDOR_TREES) inspectTree(root, tree, logical, role);
      unmount(root);
    }
    const load = item => loadElf(item, evidence);
    fs.writeFileSync(path.join(evidence, 'elf-index.json.gz'), gzipSync(JSON.stringify(index)));
    fs.writeFileSync(path.join(evidence, 'omitted-entries.json.gz'), gzipSync(JSON.stringify(omissions)));
    report.results = [];
    for (const pin of ABI_PINS) {
      const original = providers.find(item => item.abi === pin.abi), replacement = candidateProviders.find(item => item.abi === pin.abi && item.soname === 'libvintf_backport_full.so');
      const full = summarizeConsumers(relevant, original, replacement);
      demangleConsumers(full);
      const filename = `${pin.directory}-consumers.json.gz`;
      fs.writeFileSync(path.join(evidence, filename), gzipSync(JSON.stringify(full)));
      const { consumers, ...small } = full;
      const closureRoots = [original, ...candidateProviders.filter(item => item.abi === pin.abi), ...relevant.filter(item => item.abi === pin.abi && item.needed.includes('libvintf.so'))];
      const closureSummaries = [];
      for (const [scenario, roles] of [['donor-control-static-candidates', ['donorSystem', 'donorVendor']], ['mixed-static-candidates', ['donorSystem', 'baseVendor', 'candidate']]]) {
        const roots = closureRoots.filter(item => roles.includes(item.role));
        const closure = neededClosure(roots, index, load, { roles });
        const obligations = closure.objects.map(object => ({ role: object.role, path: object.path, abi: object.abi, sha256: object.sha256,
          requests: versionProviderObligations(object, closure) }));
        const name = `${pin.directory}-${scenario}.json.gz`;
        fs.writeFileSync(path.join(evidence, name), gzipSync(JSON.stringify({ scenario, method: 'Enumerate candidate graph only; no Android search order, interposition or namespace binding is asserted',
          edges: closure.edges, obligations, runtimeBindingValidated: false })));
        closureSummaries.push({ scenario, objects: closure.objects.length, edges: closure.edges.length, missingNamedCandidates: closure.edges.filter(item => item.status === 'not-observed').length,
          ambiguousEdges: closure.edges.filter(item => item.status === 'ambiguous-static-candidates').length, evidence: name, runtimeBindingValidated: false });
      }
      report.results.push({ ...small, consumerEvidence: filename, closures: closureSummaries });
    }
    report.coverage = { actualElfs: index.length, actualElfsMeaning: 'Parsed ARM32/ARM64 files only; excludes non-target firmware and rejected evidence',
      excludedElfFiles: exclusions.length, allElfCoverageComplete: false,
      roles: Object.fromEntries(['donorSystem', 'donorVendor', 'baseVendor', 'candidate'].map(role => [role, index.filter(item => item.role === role).length])),
      perAbi: Object.fromEntries(ABI_PINS.map(pin => [pin.abi, index.filter(item => item.abi === pin.abi).length])),
      weakUndefinedRows: index.reduce((sum, item) => sum + item.weakImportCount, 0), globalAndWeakUndefinedRecorded: true,
      elfsWithoutDynamicSymbolVisibility: index.filter(item => !item.dynamicSymbolsAvailable).length,
      absentDynamicSymbolTableProvesNoCallerUse: false,
      symbolTypesSizesVersionsProvidersRecorded: true, treesCompleted: report.trees.filter(item => item.status === 'completed').length,
      treesAttempted: report.trees.length, omittedEntries: omissions.length,
      indexEvidence: 'elf-index.json.gz', omissionsEvidence: 'omitted-entries.json.gz',
      nonDirectConsumerFilter: 'VINTF namespace imports or lookup imports plus VINTF string hints; unrelated compiler/template-only intersections excluded from consumer summary, retained in full per-ELF evidence',
      outsideDeclaredTreesInspected: false, embeddedApkNativeLibrariesInspected: false, symlinkAliasesResolved: false, dynamicLookupTargetsValidated: false };
    report.criticalExecutables = ['init', 'hwservicemanager', 'checkvintf', 'check_vintf'].map(name => ({ name,
      observed: index.filter(item => item.role === 'donorSystem' && path.posix.basename(item.path) === name).map(item => ({ path: item.path, abi: item.abi,
        sha256: item.sha256, dynamicSymbolsAvailable: item.dynamicSymbolsAvailable, needed: item.needed, evidence: item.parsedEvidence })),
      absenceProvesUnused: false }));
    report.auditCompleted = true;
    report.status = report.results.some(item => item.strongNameVersionGapCount) ? 'blocked-required-consumer-imports' : 'blocked-object-layout-semantics-and-runtime-bindings';
  } catch (error) {
    report.error = String(error?.message ?? 'Consumer closure prerequisite failed').slice(0, 2048);
    if (error.elfDiagnostic) report.elfFailure = error.elfDiagnostic;
    report.status = 'blocked-incomplete-consumer-audit';
  } finally {
    report.cleanupErrors = [];
    for (const target of [...mounts].reverse()) {
      try { unmount(target); } catch { report.cleanupErrors.push('Runner read-only image unmount failed'); }
    }
    report.inputIntegrity = await checkTrackedFiles(tracked);
    report.inputIntegrity.checkedAfterFailure = !report.auditCompleted;
    report.mountCleanupPassed = mounts.length === 0;
    if (tracked.length && !report.inputIntegrity.unchanged || !report.mountCleanupPassed) { report.status = 'blocked-input-integrity-or-cleanup'; report.auditCompleted = false; }
    fs.writeFileSync(path.join(evidence, 'partial-elf-index.json.gz'), gzipSync(JSON.stringify(index)));
    fs.writeFileSync(path.join(evidence, 'partial-omissions.json.gz'), gzipSync(JSON.stringify(omissions)));
    fs.writeFileSync(path.join(evidence, 'excluded-elfs.json.gz'), gzipSync(JSON.stringify(exclusions)));
    report.elfScope = summarizeElfScope(index, exclusions);
    let json = JSON.stringify(report, null, 2);
    if (Buffer.byteLength(json) > 256 * 1024) {
      fs.writeFileSync(path.join(evidence, 'full-conclusions.json.gz'), gzipSync(json));
      for (const name of ['librarySource', 'callerSource', 'results', 'trees', 'apexPackages', 'criticalExecutables']) {
        if (Object.hasOwn(report, name)) report[name] = { detailsEvidence: 'full-conclusions.json.gz', field: name };
      }
      report.detailsMovedToEvidence = true;
      json = JSON.stringify(report, null, 2);
    }
    if (Buffer.byteLength(json) > 256 * 1024) throw new Error('Small report metadata exceeds 256 KiB bound');
    fs.writeFileSync(path.join(reports, 'vintf-consumer-closure.json'), json);
    const summary = '# VINTF consumer closure supplement\n\n' + `Status: ${report.status}. Bounded static audit completed: ${report.auditCompleted}.\n\n`
      + `ARM table evidence retained: ${report.elfScope.parsedArmElfFiles} files. Header-classified non-target ELF exclusions: ${report.elfScope.excludedElfFiles}. All-ELF coverage complete: false. Full exclusion paths/machines/reasons remain in excluded-elfs.json.gz on GitHub.\n\n`
      + `GNU version-label presentations independently decoded: ${report.elfScope.gnuVersionLabelPresentation.rows}. Raw binary names, versions and provider metadata remain preserved.\n\n`
      + (Array.isArray(report.results) ? report.results : []).map(item => `- ${item.abi}: ${item.directConsumers.length} observed direct consumers; ${item.strongNameVersionGapCount} strong name/version gaps; ${item.weakNameVersionGapCount} weak gaps; ${item.typeOrDataSizeObligationCount} separate type/data-size obligations.`).join('\n')
      + '\n\nActual GLOBAL/WEAK undefined and exported type/size/version/provider evidence is retained separately on GitHub. DT_NEEDED and verneed are static obligations; runtime provider selection, weak use, dlsym targets, Q model ownership/inline/vtable layout and semantics remain unproved. No ROM executable is run. Full VINTF, namespace, HAL, package, flash and device gates remain false.\n'
      + (report.error ? `\nBlocked input/audit: ${report.error}\n` : '')
      + (report.elfFailure ? `\nRejected ELF header observation: class=${report.elfFailure.header.elfClass}, encoding=${report.elfFailure.header.dataEncoding}, machine=${report.elfFailure.header.machine}, type=${report.elfFailure.header.type}; phase=${report.elfFailure.phase}. This is bounded diagnostic evidence, not an accepted ARM file.\n` : '')
      + (report.elfFailure?.readelfComparison ? `\nStrict ${report.elfFailure.readelfComparison.kind} mismatch: ${report.elfFailure.readelfComparison.binaryOnlyCount} binary-only keys and ${report.elfFailure.readelfComparison.readelfOnlyCount} GNU-only keys. Bounded comparison: ${report.elfFailure.comparisonEvidence}; rejected binary tables: ${report.elfFailure.rejectedParsedEvidence}. Detailed files stay on GitHub; the file remains rejected.\n` : '');
    fs.writeFileSync(path.join(reports, 'summary.md'), summary); console.log(summary);
    // Keep failed mounted directories for inspection; never recursively remove
    // a tree that still contains a mounted source image.
    if (mounts.length === 0) fs.rmSync(work, { recursive: true, force: true });
  }
  process.exitCode = 1; // A completed static audit cannot open the integration gate.
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  if (process.argv.length === 3 && process.argv[2] === '--guard-only') {
    try { assertHosted(); console.log('Hosted selected-repository Linux x64 guard passed'); }
    catch (error) { console.error(error.message); process.exitCode = 1; }
  } else if (process.argv.length !== 2) { console.error('Unexpected audit argument'); process.exitCode = 1; }
  else run().catch(error => { console.error(String(error.message).slice(0, 2048)); process.exitCode = 1; });
}
