// Exact function projection from scripts/vintf-consumer-closure.mjs at
// 093186305049a5e0b0b369f49e9c137d76372330 (source SHA-256
// 305f253dc366f50777c42a614eb720c645c89011ddb3e3d8ca8abae87e763d3d).
// No dependency on that owner's changing draft. Production pins each function
// body and independently checks GNU readelf strong/export and weak rows.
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
  const string = (table, offset) => {
    if (!table || table.type !== 3 || offset >= table.size) throw new Error('Invalid ELF string-table reference');
    bounds(offset, 1, table.size);
    const start = table.offset + offset, end = bytes.indexOf(0, start);
    if (end < start || end >= table.offset + table.size || end - start > 65536) throw new Error('Unterminated or oversized ELF string');
    const value = bytes.subarray(start, end).toString('utf8');
    if (/[\x00-\x20\x7f]/.test(value) || value.includes('\ufffd')) throw new Error('Unsupported ELF symbol or library name');
    return value;
  };
  const dynamic = only(6), needed = [], searchPaths = [], versionNeeds = new Map(), versionDefinitions = new Map();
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
  chain(only(0x6ffffffe), 16, (p, table, at) => {
    if (bytes.readUInt16LE(p) !== 1) throw new Error('Unsupported ELF verneed format');
    const provider = string(sections[table.link], bytes.readUInt32LE(p + 4));
    const n = bytes.readUInt16LE(p + 2); let aux = bytes.readUInt32LE(p + 8);
    if (!n || aux < 16) throw new Error('Invalid ELF verneed auxiliary chain');
    for (let i = 0; i < n; ++i) {
      bounds(at + aux, 16, table.size); const q = p + aux, index = bytes.readUInt16LE(q + 6) & 0x7fff;
      const value = { index, name: string(sections[table.link], bytes.readUInt32LE(q + 8)), provider, flags: bytes.readUInt16LE(q + 4) };
      if (index < 2 || versionNeeds.has(index)) throw new Error('Duplicate or reserved ELF version-need index');
      versionNeeds.set(index, value);
      const next = bytes.readUInt32LE(q + 12);
      if ((i === n - 1) !== (next === 0) || next && next < 16) throw new Error('Invalid ELF vernaux count or progress');
      aux += next;
    }
    return bytes.readUInt32LE(p + 12);
  });
  chain(only(0x6ffffffd), 20, (p, table, at) => {
    if (bytes.readUInt16LE(p) !== 1) throw new Error('Unsupported ELF verdef format');
    const index = bytes.readUInt16LE(p + 4) & 0x7fff, n = bytes.readUInt16LE(p + 6), names = [];
    let aux = bytes.readUInt32LE(p + 12);
    if (!index || !n || aux < 20 || versionDefinitions.has(index) || versionNeeds.has(index)) throw new Error('Invalid or conflicting ELF version-definition index');
    for (let i = 0; i < n; ++i) {
      bounds(at + aux, 8, table.size); const q = p + aux;
      names.push(string(sections[table.link], bytes.readUInt32LE(q)));
      const next = bytes.readUInt32LE(q + 4);
      if ((i === n - 1) !== (next === 0) || next && next < 8) throw new Error('Invalid ELF verdaux count or progress');
      aux += next;
    }
    versionDefinitions.set(index, { index, name: names[0], parents: names.slice(1), flags: bytes.readUInt16LE(p + 2) });
    return bytes.readUInt32LE(p + 16);
  });
  const dynsym = only(11), versions = only(0x6fffffff), symbols = [];
  if (!dynsym && (dynamic || versions || versionNeeds.size || versionDefinitions.size)) throw new Error('Dynamic ELF has no auditable dynsym table');
  if (dynsym) {
    const size = wide ? 24 : 16, n = dynsym.size / size;
    if (dynsym.entsize !== size || !Number.isInteger(n) || n > 2_000_000) throw new Error('Invalid or oversized ELF dynsym table');
    if (versions && (versions.link !== dynsym.index || versions.size !== n * 2 || ![0, 2].includes(versions.entsize))) throw new Error('ELF versym does not match dynsym');
    if (!versions && (versionNeeds.size || versionDefinitions.size)) throw new Error('ELF version-provider tables lack versym');
    for (let i = 0; i < n; ++i) {
      const p = dynsym.offset + i * size, info = bytes[p + (wide ? 4 : 12)], binding = info >> 4;
      if (![1, 2, 10].includes(binding)) continue;
      const name = string(sections[dynsym.link], bytes.readUInt32LE(p)); if (!name) throw new Error('Unnamed externally bound ELF symbol');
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
      symbols.push({ index: i, name, binding: { 1: 'GLOBAL', 2: 'WEAK', 10: 'UNIQUE' }[binding],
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
    versionNeeds: [...versionNeeds.values()], versionDefinitions: [...versionDefinitions.values()] };
}
