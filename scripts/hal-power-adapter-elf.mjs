// Power-owned, pure binary/GNU evidence and static obligation checks. This
// module neither reads files nor invokes a native tool. Actual ELFs are supplied
// only by the guarded Actions runner; local controls use synthetic buffers.
import { createHash } from 'node:crypto';

const hash = value => createHash('sha256').update(value).digest('hex');
const seals = new WeakSet();
const types = { 0: 'NOTYPE', 1: 'OBJECT', 2: 'FUNC', 3: 'SECTION', 4: 'FILE', 5: 'COMMON', 6: 'TLS', 10: 'IFUNC' };
const bindings = { 0: 'LOCAL', 1: 'GLOBAL', 2: 'WEAK', 10: 'UNIQUE' };
const visibilities = ['DEFAULT', 'INTERNAL', 'HIDDEN', 'PROTECTED'];
const publicBindings = new Set(['GLOBAL', 'WEAK', 'UNIQUE']);
const dataTypes = new Set(['OBJECT', 'TLS', 'COMMON']);
const fail = reason => { throw new Error(`Power strict ELF evidence rejected: ${reason}`); };
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const safeName = name => typeof name === 'string' && name.length <= 65536 && !/[\x00-\x20\x7f\ufffd]/.test(name);
const sectionText = index => index === 0 ? 'UND' : index === 0xfff1 ? 'ABS' : index === 0xfff2 ? 'COM' : String(index);
const rowKey = row => [row.index, row.name, row.value, row.size, row.type, row.binding, row.visibility,
  row.sectionIndex, row.versionIndex, row.version, row.versionSource, row.versionProvider,
  row.versionHidden, row.default, row.versionNeedFlags, row.nameOffset, row.stringTableSection, row.versionDefinition];
const payload = value => [value.abi, value.elfType, value.soname, value.needed, value.table,
  value.symbolRows.map(rowKey), value.versionNeeds, value.versionDefinitions, value.versionTables,
  value.symbolTableSection, value.stringTableSection, value.dynamicSymbolTableSection, value.versymSection];
const explicitlyUnversioned = row => row.version === null && row.versionIndex === 1
  && row.versionSource === 'global' && row.versionProvider === null && row.versionHidden === false
  && row.versionNeedFlags === null && row.versionDefinition === null && row.default === true;

export function parsePowerBinary(bytes, { table = '.dynsym' } = {}) {
  if (!Buffer.isBuffer(bytes) || bytes.length > 256 * 1024 * 1024 || bytes.length < 52
      || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[5] !== 1 || bytes[6] !== 1) fail('unsupported header or byte bound');
  const wide = bytes[4] === 2;
  if (![1, 2].includes(bytes[4]) || wide && bytes.length < 64) fail('unsupported ELF class');
  const machine = bytes.readUInt16LE(18), kind = bytes.readUInt16LE(16);
  if (machine !== (wide ? 183 : 40) || ![1, 2, 3].includes(kind) || bytes.readUInt32LE(20) !== 1) fail('unsupported ABI/type/version');
  if (kind === 1 && table !== '.symtab' || kind !== 1 && !['.symtab', '.dynsym'].includes(table)) fail('wrong symbol table profile');
  const bounds = (offset, size, limit = bytes.length) => {
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(size) || offset < 0 || size < 0 || offset + size > limit) fail('table bounds');
  };
  const word = at => {
    bounds(at, wide ? 8 : 4);
    const n = wide ? bytes.readBigUInt64LE(at) : BigInt(bytes.readUInt32LE(at));
    if (n > BigInt(Number.MAX_SAFE_INTEGER)) fail('unsafe integer');
    return Number(n);
  };
  const valueHex = at => { bounds(at, wide ? 8 : 4); return (wide ? bytes.readBigUInt64LE(at) : BigInt(bytes.readUInt32LE(at))).toString(16); };
  const shoff = word(wide ? 40 : 32), shsize = bytes.readUInt16LE(wide ? 58 : 46), count = bytes.readUInt16LE(wide ? 60 : 48);
  const stringsIndex = bytes.readUInt16LE(wide ? 62 : 50);
  if (!shoff || shsize !== (wide ? 64 : 40) || !count || count >= 0xff00 || stringsIndex >= count) fail('missing, extended or invalid section evidence');
  bounds(shoff, shsize * count);
  const sections = Array.from({ length: count }, (_, index) => {
    const at = shoff + index * shsize;
    const result = { index, nameOffset: bytes.readUInt32LE(at), type: bytes.readUInt32LE(at + 4),
      address: word(at + (wide ? 16 : 12)),
      offset: word(at + (wide ? 24 : 16)), size: word(at + (wide ? 32 : 20)),
      link: bytes.readUInt32LE(at + (wide ? 40 : 24)), info: bytes.readUInt32LE(at + (wide ? 44 : 28)),
      entsize: word(at + (wide ? 56 : 36)) };
    if (result.type !== 8) bounds(result.offset, result.size);
    return result;
  });
  const string = (section, offset) => {
    if (!section || section.type !== 3 || !Number.isSafeInteger(offset) || offset < 0 || offset >= section.size) fail('invalid string reference');
    const start = section.offset + offset, end = bytes.indexOf(0, start);
    if (end < start || end >= section.offset + section.size || end - start > 65536) fail('unterminated or unbounded string');
    const result = bytes.subarray(start, end).toString('utf8');
    if (!safeName(result)) fail('invalid symbol/library text'); return result;
  };
  for (const section of sections) section.name = string(sections[stringsIndex], section.nameOffset);
  const only = (type, name = null) => {
    const entries = sections.filter(item => item.type === type && (name === null || item.name === name));
    if (entries.length > 1) fail('ambiguous section'); return entries[0];
  };
  const sym = only(table === '.dynsym' ? 11 : 2, table);
  if (!sym || sections[sym.link]?.type !== 3 || sym.entsize !== (wide ? 24 : 16) || sym.size % sym.entsize || sym.size / sym.entsize > 2_000_000) fail('missing or invalid symbol table');
  const dynamic = only(6), needed = []; let soname = null;
  if (kind === 1 && dynamic) fail('relocatable input has dynamic section');
  if (kind !== 1 && !dynamic) fail('dynamic input lacks auditable dynamic section');
  if (dynamic) {
    const size = wide ? 16 : 8;
    if (dynamic.entsize !== size || dynamic.size % size || sections[dynamic.link]?.type !== 3) fail('invalid dynamic table');
    let terminated = false;
    for (let at = dynamic.offset; at < dynamic.offset + dynamic.size; at += size) {
      const tag = word(at);
      if (!tag) { terminated = true; break; }
      if (![1, 14].includes(tag)) continue;
      const name = string(sections[dynamic.link], word(at + size / 2));
      if (!name || name.includes('/')) fail('invalid needed/SONAME');
      if (tag === 1) { if (needed.includes(name)) fail('duplicate DT_NEEDED'); needed.push(name); }
      else { if (soname !== null) fail('duplicate SONAME'); soname = name; }
    }
    if (!terminated) fail('unterminated dynamic table');
  }
  const needs = new Map(), definitions = new Map(), needGroups = [], definitionGroups = [];
  const chain = (section, header, visitor) => {
    if (!section) return;
    if (!section.info || section.info > 65536 || sections[section.link]?.type !== 3) fail('invalid version chain metadata');
    let relative = 0, rows = 0;
    for (;;) {
      bounds(relative, header, section.size);
      const next = visitor(section.offset + relative, relative, section);
      if (++rows > section.info) fail('version chain overrun');
      if (next === 0) break;
      if (next < header) fail('version chain does not progress'); relative += next;
    }
    if (rows !== section.info) fail('version chain is incomplete');
  };
  const needSection = only(0x6ffffffe), definitionSection = only(0x6ffffffd);
  chain(needSection, 16, (at, relative, section) => {
    if (bytes.readUInt16LE(at) !== 1) fail('invalid VERNEED revision');
    const provider = string(sections[section.link], bytes.readUInt32LE(at + 4)), count = bytes.readUInt16LE(at + 2);
    let auxiliary = bytes.readUInt32LE(at + 8);
    if (!provider || !count || auxiliary < 16) fail('invalid VERNEED auxiliary record');
    const group = { offset: relative, revision: 1, provider, count, auxiliaryOffset: auxiliary,
      nextOffset: bytes.readUInt32LE(at + 12), records: [] };
    for (let i = 0; i < count; ++i) {
      bounds(relative + auxiliary, 16, section.size); const p = at + auxiliary;
      const rawIndex = bytes.readUInt16LE(p + 6), index = rawIndex & 0x7fff, flags = bytes.readUInt16LE(p + 4);
      if (rawIndex !== index || index < 2 || needs.has(index) || flags & ~2) fail('reserved, duplicate or unsupported VERNEED record');
      needs.set(index, { index, name: string(sections[section.link], bytes.readUInt32LE(p + 8)), provider, flags });
      group.records.push({ offset: relative + auxiliary, index, name: needs.get(index).name, flags });
      const next = bytes.readUInt32LE(p + 12);
      if ((i === count - 1) !== (next === 0) || next && next < 16) fail('VERNEED auxiliary chain'); auxiliary += next;
    }
    needGroups.push(group); return group.nextOffset;
  });
  chain(definitionSection, 20, (at, relative, section) => {
    if (bytes.readUInt16LE(at) !== 1) fail('invalid VERDEF revision');
    const index = bytes.readUInt16LE(at + 4), flags = bytes.readUInt16LE(at + 2), count = bytes.readUInt16LE(at + 6);
    let auxiliary = bytes.readUInt32LE(at + 12); const names = [], nameOffsets = [], records = [];
    const auxiliaryOffset = auxiliary;
    if (!index || index > 0x7fff || !count || auxiliary < 20 || definitions.has(index) || needs.has(index) || flags & ~3) fail('reserved, conflicting or invalid VERDEF record');
    for (let i = 0; i < count; ++i) {
      bounds(relative + auxiliary, 8, section.size); const p = at + auxiliary, offset = bytes.readUInt32LE(p);
      names.push(string(sections[section.link], offset)); nameOffsets.push(offset);
      records.push({ offset: relative + auxiliary, name: names.at(-1) });
      const next = bytes.readUInt32LE(p + 4);
      if ((i === count - 1) !== (next === 0) || next && next < 8) fail('VERDEF auxiliary chain'); auxiliary += next;
    }
    if (index === 1 && !(flags & 1) || index > 1 && flags & 1) fail('VERDEF base flag/index conflict');
    definitions.set(index, { index, name: names[0], parents: names.slice(1), flags,
      nameOffset: nameOffsets[0], stringTableSection: section.link });
    definitionGroups.push({ offset: relative, revision: 1, index, count, name: names[0], flags,
      auxiliaryOffset, nextOffset: bytes.readUInt32LE(at + 16), records });
    return bytes.readUInt32LE(at + 16);
  });
  const versym = only(0x6fffffff);
  const dynamicSym = only(11);
  if (versym && (!dynamicSym || versym.link !== dynamicSym.index || versym.size !== dynamicSym.size / dynamicSym.entsize * 2 || ![0, 2].includes(versym.entsize))) fail('versym count/link mismatch');
  if ((needs.size || definitions.size) && !versym) fail('missing versym for named versions');
  const association = (section, count) => section ? { sectionIndex: section.index, name: section.name,
    type: section.type, address: section.address, offset: section.offset, size: section.size,
    link: section.link, linkName: sections[section.link]?.name, info: section.info, entsize: section.entsize, count } : null;
  const versionTables = {
    symbols: association(versym, versym ? versym.size / 2 : 0),
    needs: association(needSection, needSection?.info ?? 0),
    definition: association(definitionSection, definitionSection?.info ?? 0),
    symbolVersions: versym ? Array.from({ length: versym.size / 2 }, (_, i) => {
      const raw = bytes.readUInt16LE(versym.offset + i * 2), index = raw & 0x7fff;
      if (index < 2 && raw & 0x8000) fail('hidden reserved symbol version');
      const need = needs.get(index), definition = definitions.get(index);
      if (index > 1 && Number(Boolean(need)) + Number(Boolean(definition)) !== 1) fail('raw versym lacks unique need/definition');
      return { index, hidden: Boolean(raw & 0x8000), name: index === 0 ? '*local*' : index === 1 ? '*global*' : (need ?? definition).name };
    }) : [], needGroups, definitionGroups,
  };
  const associatedIndices = new Set([sym.index, sym.link, dynamicSym?.index,
    ...[versym, needSection, definitionSection].filter(Boolean).flatMap(section => [section.index, section.link])].filter(Number.isInteger));
  versionTables.associatedSections = [...associatedIndices].sort((a, b) => a - b).map(index => association(sections[index], null));
  versionTables.totalSectionCount = sections.length;
  const symbolRows = [];
  for (let i = 0; i < sym.size / sym.entsize; ++i) {
    const at = sym.offset + i * sym.entsize, info = bytes[at + (wide ? 4 : 12)], other = bytes[at + (wide ? 5 : 13)];
    const sectionIndex = bytes.readUInt16LE(at + (wide ? 6 : 14)), binding = bindings[info >> 4], type = types[info & 15];
    if (!binding || !type || other & ~3 || sectionIndex === 0xffff) fail('unsupported symbol binding/type/visibility/index');
    const nameOffset = bytes.readUInt32LE(at), rawName = string(sections[sym.link], nameOffset);
    let name = rawName, rawVersion = table === '.dynsym' && versym ? bytes.readUInt16LE(versym.offset + i * 2) : i === 0 ? 0 : 1;
    if (i === 0 && table === '.symtab') rawVersion = 0;
    const versionIndex = rawVersion & 0x7fff, versionHidden = Boolean(rawVersion & 0x8000);
    if (versionIndex < 2 && versionHidden) fail('hidden reserved symbol version');
    let need = versionIndex > 1 ? needs.get(versionIndex) : null, definition = versionIndex > 1 ? definitions.get(versionIndex) : null;
    if (versionIndex > 1 && Number(Boolean(need)) + Number(Boolean(definition)) !== 1) fail('symbol version lacks one unique need/definition');
    let version = (need ?? definition)?.name ?? null, defaultVersion = versionIndex === 1 || Boolean(definition && !versionHidden);
    let versionSource = versionIndex === 0 ? 'local' : versionIndex === 1 ? 'global' : need ? 'verneed' : 'verdef';
    // Linked .symtab stores suffixes as names, independently of .dynsym versym.
    // Its definitions are used only for uniquely proven static explanations.
    if (table === '.symtab' && rawName.includes('@')) {
      const match = rawName.match(/^([^@]+)(@@?)([^@]+)$/);
      if (!match) fail('invalid static symbol suffix');
      name = match[1]; version = match[3]; defaultVersion = match[2] === '@@';
      versionSource = 'static-name'; need = null; definition = null;
    }
    if (!name && publicBindings.has(binding)) fail('unnamed externally bound symbol');
    symbolRows.push({ index: i, name, value: valueHex(at + (wide ? 8 : 4)), size: word(at + (wide ? 16 : 8)),
      type, binding, weak: binding === 'WEAK', visibility: visibilities[other & 3], sectionIndex,
      undefined: sectionIndex === 0, versionIndex, version, versionSource,
      versionProvider: need?.provider ?? null, versionNeedFlags: need?.flags ?? null, versionHidden,
      default: defaultVersion, nameOffset, stringTableSection: sym.link, versionDefinition: definition });
  }
  return { abi: `ELF${wide ? 64 : 32}-machine${machine}`, elfType: { 1: 'REL', 2: 'EXEC', 3: 'DYN' }[kind],
    soname, needed, table, symbolRows, symbolTableSection: sym.index, stringTableSection: sym.link,
    dynamicSymbolTableSection: dynamicSym?.index ?? null, versionTables,
    versymSection: versym ? { link: versym.link, count: versym.size / 2 } : null,
    versionNeeds: [...needs.values()], versionDefinitions: [...definitions.values()], binarySha256: hash(bytes) };
}

function parseGnuVersions(text) {
  const sections = new Map(); let active;
  for (const line of text.split('\n')) {
    const header = line.match(/^Version (symbols|definition|needs) section '([^']+)' contains (\d+) entr(?:y|ies):\s*$/);
    if (header) {
      if (sections.has(header[1]) || Number(header[3]) > 2_000_000) fail('duplicate or unbounded GNU version section');
      active = { kind: header[1], name: header[2], count: Number(header[3]), lines: [] }; sections.set(header[1], active);
    } else if (/^Symbol table |^Dynamic section |^No version information|^Version /.test(line)) active = null;
    else if (active && line.trim()) active.lines.push(line);
  }
  const flags = text => {
    if (text === 'none') return 0;
    const parts = text.trim().split(/\s*\|\s*|\s+/); let result = 0;
    for (const part of parts) { if (part === 'BASE') result |= 1; else if (part === 'WEAK') result |= 2; else fail('unsupported GNU version flags'); }
    return result;
  };
  const link = section => {
    const match = section.lines.shift()?.match(/^\s*Addr:\s+0x([0-9a-f]+)\s+Offset:\s+0x([0-9a-f]+)\s+Link:\s+(\d+)\s+\(([^)]+)\)\s*$/i);
    if (!match) fail('missing GNU version table link');
    section.address = Number.parseInt(match[1], 16); section.offset = Number.parseInt(match[2], 16);
    section.link = Number(match[3]); section.linkName = match[4];
  };
  const rows = new Map(), definitions = new Map(), needs = new Map(), needGroups = [], definitionGroups = [];
  for (const section of sections.values()) link(section);
  const symbols = sections.get('symbols');
  if (symbols) {
    if (symbols.name !== '.gnu.version' || symbols.linkName !== '.dynsym') fail('wrong GNU versym section/link');
    let at = 0;
    for (const line of symbols.lines) {
      const match = line.match(/^\s*([0-9a-f]+):\s*(.*)$/i);
      if (!match || Number.parseInt(match[1], 16) !== at) fail('GNU versym row indices/count');
      let rest = match[2], columns = 0;
      while (rest.trim()) {
        const entry = rest.match(/^\s*([0-9a-f]+)(h?)\s*\(([^()\s]+)\)\s*/i);
        if (!entry || ++columns > 4 || at >= symbols.count) fail('GNU versym entry');
        const index = Number.parseInt(entry[1], 16), hidden = Boolean(entry[2]), name = entry[3];
        if (index > 0x7fff || index < 2 && (hidden || name !== (index === 0 ? '*local*' : '*global*'))) fail('GNU reserved/hidden version conflict');
        rows.set(at++, { index, hidden, name }); rest = rest.slice(entry[0].length);
      }
      if (!columns) fail('empty GNU versym row');
    }
    if (at !== symbols.count) fail('truncated GNU versym rows');
  }
  const defs = sections.get('definition');
  if (defs) {
    if (defs.name !== '.gnu.version_d' || defs.linkName !== '.dynstr') fail('wrong GNU VERDEF section/link');
    let current;
    for (const line of defs.lines) {
      const match = line.match(/^\s*(?:0x)?([0-9a-f]+):\s+Rev:\s+(\d+)\s+Flags:\s+(.+?)\s+Index:\s+(\d+)\s+Cnt:\s+(\d+)\s+Name:\s+(\S+)\s*$/i);
      if (match) {
        if (current && current.parents.length !== current.count - 1) fail('truncated GNU VERDEF parents');
        const index = Number(match[4]);
        if (match[2] !== '1' || index < 1 || index > 0x7fff || definitions.has(index) || Number(match[5]) < 1) fail('invalid GNU VERDEF record');
        current = { index, name: match[6], flags: flags(match[3]), count: Number(match[5]), parents: [],
          offset: Number.parseInt(match[1], 16), revision: Number(match[2]), parentRecords: [] };
        definitions.set(index, current); definitionGroups.push(current);
      } else {
        const parent = line.match(/^\s*(?:0x)?([0-9a-f]+):\s+Parent (\d+):\s+(\S+)\s*$/i);
        if (!current || !parent || Number(parent[2]) !== current.parents.length + 1 || Number(parent[2]) >= current.count) fail('invalid GNU VERDEF parent');
        current.parents.push(parent[3]); current.parentRecords.push({ offset: Number.parseInt(parent[1], 16), name: parent[3] });
      }
    }
    if (definitions.size !== defs.count || current?.parents.length !== current?.count - 1) fail('truncated GNU VERDEF table');
  }
  const needSection = sections.get('needs');
  if (needSection) {
    if (needSection.name !== '.gnu.version_r' || needSection.linkName !== '.dynstr') fail('wrong GNU VERNEED section/link');
    let current, count = 0;
    for (const line of needSection.lines) {
      const match = line.match(/^\s*(?:0x)?([0-9a-f]+):\s+Version:\s+(\d+)\s+File:\s+(\S+)\s+Cnt:\s+(\d+)\s*$/i);
      if (match) {
        if (current && current.seen !== current.count || match[2] !== '1' || Number(match[4]) < 1) fail('truncated GNU VERNEED group');
        current = { provider: match[3], seen: 0, count: Number(match[4]), revision: Number(match[2]),
          offset: Number.parseInt(match[1], 16), records: [] }; ++count; needGroups.push(current);
      } else {
        const aux = line.match(/^\s*(?:0x)?([0-9a-f]+):\s+Name:\s+(\S+)\s+Flags:\s+(.+?)\s+Version:\s+(\d+)\s*$/i);
        const index = aux && Number(aux[4]);
        if (!current || !aux || ++current.seen > current.count || index < 2 || index > 0x7fff || needs.has(index) || definitions.has(index)) fail('invalid GNU VERNEED record');
        needs.set(index, { index, name: aux[2], provider: current.provider, flags: flags(aux[3]) });
        current.records.push({ offset: Number.parseInt(aux[1], 16), index, name: aux[2], flags: flags(aux[3]) });
      }
    }
    if (count !== needSection.count || current?.seen !== current?.count) fail('truncated GNU VERNEED table');
  }
  if ((needs.size || definitions.size) && !symbols) fail('GNU named versions without versym');
  return { rows, definitions, needs, sections, needGroups, definitionGroups };
}

function gnuSectionAssociations(text) {
  const result = new Map();
  for (const line of text.split('\n')) {
    const match = line.match(/^\s*\[\s*(\d+)\]\s+(.*)$/);
    if (!match) continue;
    const index = Number(match[1]), fields = match[2].trim().split(/\s+/);
    if (index === 0 && fields[0] === 'NULL') fields.unshift('');
    const tail = fields.splice(-3), [name, type, address, offset, size, entsize, ...flags] = fields;
    if (result.has(index) || !/^\d+$/.test(tail[0]) || !/^\d+$/.test(tail[1]) || !/^\d+$/.test(tail[2])
        || ![address, offset, size, entsize].every(value => /^[0-9a-f]+$/i.test(value ?? '')) || flags.length > 1) fail('invalid GNU section association row');
    result.set(index, { sectionIndex: index, name, type, address: Number.parseInt(address, 16), offset: Number.parseInt(offset, 16),
      size: Number.parseInt(size, 16), entsize: Number.parseInt(entsize, 16), link: Number(tail[0]), info: Number(tail[1]) });
  }
  return result;
}

export function crossCheckPowerGnu(binary, text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > 32 * 1024 * 1024) fail('GNU output bound');
  const versions = parseGnuVersions(text), tables = new Map(); let current;
  for (const line of text.split('\n')) {
    const header = line.match(/^Symbol table '([^']+)' contains (\d+) entries:\s*$/);
    if (header) {
      if (tables.has(header[1]) || Number(header[2]) > 2_000_000) fail('duplicate or unbounded GNU symbol table');
      current = { count: Number(header[2]), rows: [] }; tables.set(header[1], current); continue;
    }
    if (/^Version |^Dynamic section |^No version information/.test(line)) current = null;
    const match = current && line.match(/^\s*(\d+):\s+([0-9a-f]+)\s+(0x[0-9a-f]+|[0-9]+)\s+(<OS specific>:\s+\d+|\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*?))?\s*$/i);
    if (!match) {
      if (current && /^\s*\d+:/.test(line)) fail('unsupported GNU symbol row');
      continue;
    }
    if (Number(match[1]) !== current.rows.length) fail('GNU symbol row duplication/omission');
    const size = Number(BigInt(match[3])); if (!Number.isSafeInteger(size)) fail('GNU symbol size exceeds integer bound');
    // GNU 2.42 prints ARM32 st_type 10 as one spaced numeric type field.
    // Decode only that exact observed spelling/ABI; raw IFUNC equality remains required.
    const type = match[4] === 'GNU_IFUNC' || binary.abi === 'ELF32-machine40' && /^<OS specific>:\s+10$/.test(match[4])
      ? 'IFUNC' : match[4];
    current.rows.push({ index: Number(match[1]), value: BigInt(`0x${match[2]}`).toString(16), size,
      type, binding: match[5] === 'GNU_UNIQUE' ? 'UNIQUE' : match[5],
      visibility: match[6], section: match[7], rawName: match[8] ?? '' });
  }
  const table = tables.get(binary.table);
  if (!table || table.count !== binary.symbolRows.length || table.rows.length !== table.count) fail('GNU symbol table count differs or is missing');
  const dynamicNeeded = [...text.matchAll(/\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]/g)].map(match => match[1]);
  const sonames = [...text.matchAll(/\(SONAME\)\s+Library soname:\s+\[([^\]]+)\]/g)].map(match => match[1]);
  if (!equal(dynamicNeeded, binary.needed) || sonames.length > 1 || (sonames[0] ?? null) !== binary.soname) fail('GNU dynamic metadata differs');
  const sections = gnuSectionAssociations(text), raw = binary.versionTables;
  if (!raw || sections.size !== raw.totalSectionCount || [...sections.keys()].some(index => index < 0 || index >= raw.totalSectionCount)) fail('GNU complete section association evidence missing');
  const sectionTypes = { 2: ['SYMTAB'], 3: ['STRTAB'], 11: ['DYNSYM'],
    0x6fffffff: ['VERSYM', 'GNU_versym'], 0x6ffffffe: ['VERNEED', 'GNU_verneed'], 0x6ffffffd: ['VERDEF', 'GNU_verdef'] };
  for (const item of raw.associatedSections) {
    const printed = sections.get(item.sectionIndex);
    if (!printed || !sectionTypes[item.type]?.includes(printed.type)
        || !equal([printed.name, printed.address, printed.offset, printed.size, printed.link, printed.info, printed.entsize],
          [item.name, item.address, item.offset, item.size, item.link, item.info, item.entsize])) fail('GNU/raw symbol or version section association differs');
  }
  for (const key of ['symbols', 'needs', 'definition']) {
    const printed = versions.sections.get(key), actual = raw[key];
    if (Boolean(printed) !== Boolean(actual)) fail('GNU/raw version table presence differs');
    if (!actual) continue;
    if (!equal([printed.name, printed.count, printed.address, printed.offset, printed.link, printed.linkName],
      [actual.name, actual.count, actual.address, actual.offset, actual.link, actual.linkName])) fail('GNU/raw version table association/count/link differs');
  }
  if (!equal([...versions.rows.values()], raw.symbolVersions)) fail('GNU/raw complete versym rows differ');
  const needGroup = group => ({ offset: group.offset, revision: group.revision, provider: group.provider, count: group.count, records: group.records });
  const definitionGroup = group => ({ offset: group.offset, revision: group.revision, index: group.index, name: group.name,
    count: group.count, flags: group.flags, parentRecords: group.parentRecords ?? group.records.slice(1) });
  if (!equal(versions.needGroups.map(needGroup), raw.needGroups.map(needGroup))
      || !equal(versions.definitionGroups.map(definitionGroup), raw.definitionGroups.map(definitionGroup))) fail('GNU/raw complete version record association differs');
  const stripDefinition = row => ({ index: row.index, name: row.name, parents: row.parents, flags: row.flags });
  if (!equal([...versions.needs.values()], binary.versionNeeds)
      || !equal([...versions.definitions.values()].map(stripDefinition), binary.versionDefinitions.map(stripDefinition))) fail('GNU named version provider/definition metadata differs');
  if (binary.versymSection) {
    const section = versions.sections.get('symbols');
    if (!section || section.link !== binary.versymSection.link || section.count !== binary.versymSection.count) fail('GNU versym count/link differs');
  } else if (versions.sections.has('symbols')) fail('unexpected GNU versym metadata');
  for (const raw of table.rows) {
    const actual = binary.symbolRows[raw.index];
    if (!equal([raw.value, raw.size, raw.type, raw.binding, raw.visibility, raw.section],
      [actual.value, actual.size, actual.type, actual.binding, actual.visibility, sectionText(actual.sectionIndex)])) {
      const fields = ['value', 'size', 'type', 'binding', 'visibility', 'section'];
      const binaryRow = { value:actual.value, size:actual.size, type:actual.type, binding:actual.binding,
        visibility:actual.visibility, section:sectionText(actual.sectionIndex) };
      const error = new Error(`Power strict ELF evidence rejected: GNU symbol kind/binding/size/value/section differs at ${raw.index}`);
      error.powerElfMismatch = { table:binary.table, index:raw.index, binarySha256:binary.binarySha256,
        differingFields:fields.filter(field=>raw[field]!==binaryRow[field]),
        binary:binaryRow, gnu:Object.fromEntries(fields.map(field=>[field,raw[field]])),
        symbolName:{preview:actual.name.slice(0,256),bytes:Buffer.byteLength(actual.name),sha256:hash(actual.name)},
        accepted:false, rawMetadataUnchanged:true };
      throw error;
    }
    const suffix = raw.rawName.match(/^(.*?)(@@?)([^@\s]+)(?:\s+\((\d+)\))?$/);
    const rawName = suffix ? suffix[1] : raw.rawName;
    if (rawName !== actual.name && !(actual.type === 'SECTION' && !actual.name && rawName.startsWith('.'))) fail(`GNU symbol name differs at ${raw.index}`);
    if (binary.table === '.symtab') {
      if ((suffix?.[3] ?? null) !== actual.version || Boolean(suffix?.[2] === '@@') !== (actual.version !== null && actual.default)) fail('GNU static suffix differs');
      continue;
    }
    const version = versions.rows.get(raw.index) ?? { index: raw.index === 0 ? 0 : 1, hidden: false, name: raw.index === 0 ? '*local*' : '*global*' };
    if (version.index !== actual.versionIndex || version.hidden !== actual.versionHidden) fail('GNU reserved/index/hidden version differs');
    if (actual.versionIndex < 2) { if (suffix) fail('GNU names a reserved/unversioned symbol'); continue; }
    const need = versions.needs.get(version.index), definition = versions.definitions.get(version.index);
    if (Number(Boolean(need)) + Number(Boolean(definition)) !== 1 || (need ?? definition).name !== version.name
        || version.name !== actual.version || (need?.provider ?? null) !== actual.versionProvider) fail('GNU symbol named provider or version differs');
    if (suffix) {
      if (suffix[3] !== actual.version || suffix[4] && Number(suffix[4]) !== actual.versionIndex
          || (suffix[2] === '@@') !== actual.default) fail('GNU symbol suffix/default metadata differs');
    } else {
      // GNU may suppress self-named version-label suffixes. This is a single
      // exact presentation case, independently anchored by all three GNU tables
      // AND identical binary dynstr offsets. It never changes raw metadata.
      if (actual.type !== 'OBJECT' || actual.binding !== 'GLOBAL' || actual.visibility !== 'DEFAULT'
          || actual.sectionIndex !== 0xfff1 || actual.size !== 0 || actual.versionHidden || !actual.default
          || actual.name !== actual.version || !definition || definition.flags !== 0 || definition.parents.length
          || actual.nameOffset !== actual.versionDefinition?.nameOffset || actual.stringTableSection !== actual.versionDefinition?.stringTableSection) fail('unproved GNU omitted version-label suffix');
    }
  }
  return { passed: true, gnuSha256: hash(text), table: binary.table, rows: table.count,
    namedProviderRows: binary.versionNeeds.length, independentBinaryAndGnu: true };
}

export function powerElfEvidence(bytes, gnuText, options = {}) {
  const binary = parsePowerBinary(bytes, options), gnu = crossCheckPowerGnu(binary, gnuText);
  const external = binary.symbolRows.filter(row => publicBindings.has(row.binding) && row.name);
  const requests = external.filter(row => row.undefined);
  const definitions = external.filter(row => !row.undefined && ['DEFAULT', 'PROTECTED'].includes(row.visibility));
  const evidence = Object.freeze({ schema: 1, binarySha256: binary.binarySha256, ...gnu,
    rowsSha256: hash(JSON.stringify(payload(binary))) }); seals.add(evidence);
  return { ...binary, strictEvidence: evidence, allVersionedImports: requests,
    versionedImports: requests.filter(row => row.binding !== 'WEAK'), weakImports: requests.filter(row => row.binding === 'WEAK'),
    versionedExports: definitions, imports: requests.filter(row => row.binding !== 'WEAK').map(row => row.name),
    exports: definitions.map(row => row.name), definitions: binary.symbolRows.filter(row => !row.undefined && row.name), symbolParser: 2 };
}
export function validPowerEvidence(object) {
  try {
    const seal = object?.strictEvidence;
    return Boolean(seal && seals.has(seal) && seal.independentBinaryAndGnu && seal.passed
      && seal.binarySha256 === object.binarySha256
      && seal.rowsSha256 === hash(JSON.stringify(payload(object)))
      && equal(object.allVersionedImports, object.symbolRows.filter(row => publicBindings.has(row.binding) && row.name && row.undefined))
      && equal(object.definitions, object.symbolRows.filter(row => !row.undefined && row.name))
      && equal(object.versionedExports, object.symbolRows.filter(row => publicBindings.has(row.binding) && row.name && !row.undefined && ['DEFAULT', 'PROTECTED'].includes(row.visibility))));
  } catch { return false; }
}

export function powerDefinitionMatch(request, definition, { staticDefinition = false, sameLinkedComponent = false } = {}) {
  if (!request || !definition || !['GLOBAL', 'WEAK', 'UNIQUE'].includes(request.binding)
      || !['GLOBAL', 'WEAK', 'UNIQUE', ...(staticDefinition ? ['LOCAL'] : [])].includes(definition.binding)
      || request.name !== definition.name || definition.undefined || !request.undefined) return false;
  if (!staticDefinition && !['DEFAULT', 'PROTECTED'].includes(definition.visibility)) return false;
  if (!visibilities.includes(request.visibility) || !visibilities.includes(definition.visibility)
      || ['HIDDEN', 'INTERNAL'].includes(request.visibility) && !sameLinkedComponent) return false;
  if (staticDefinition && (!sameLinkedComponent || !explicitlyUnversioned(request) || !explicitlyUnversioned(definition))) return false;
  if (definition.versionIndex === 0 || request.versionIndex === 0 || request.versionSource === 'verdef') return false;
  if (request.version !== null ? definition.version !== request.version
    : definition.version !== null && definition.default !== true) return false;
  // NOTYPE is an explicitly untyped contract, not a type/size proof. Keep it
  // unresolved instead of inventing FUNC/data declarations from provider names.
  if (request.type === 'NOTYPE' || request.type !== definition.type) return false;
  if (dataTypes.has(request.type) && (!Number.isSafeInteger(request.size) || request.size <= 0 || request.size !== definition.size)) return false;
  return true; // Function code lengths are evidence, never an equivalence gate.
}

export function strictPowerClosure(roots, providers, { linkNeeded = [] } = {}) {
  const byName = new Map(), nodes = new Map(), missingDependencies = [], evidenceFailures = [], symbolGaps = [], resolutions = [];
  for (const provider of providers) {
    if (!provider?.name || byName.has(provider.name)) fail('ambiguous selected provider SONAME');
    byName.set(provider.name, provider);
  }
  const dependencies = object => object.elfType === 'REL' ? linkNeeded : object.needed ?? [];
  const queue = [...roots];
  while (queue.length) {
    const object = queue.shift(); if (!object || nodes.has(object.path)) continue;
    nodes.set(object.path, object);
    if (!validPowerEvidence(object)) evidenceFailures.push({ requester: object.path, reason: 'missing, conflicting or changed Power binary/GNU evidence' });
    for (const name of dependencies(object)) {
      const provider = byName.get(name);
      if (!provider || provider.abi !== object.abi || provider.soname !== name && name !== 'ld-android.so') missingDependencies.push({ requester: object.path, name, abi: object.abi });
      else queue.push(provider);
    }
  }
  for (const object of nodes.values()) {
    if (!validPowerEvidence(object)) {
      for (const request of object.allVersionedImports ?? object.versionedImports ?? []) symbolGaps.push({ requester: object.path, abi: object.abi, ...request, reason: 'strict-evidence-missing-or-conflicting' });
      continue;
    }
    const scope = [], seen = new Set(), pending = object.elfType === 'REL' ? roots.filter(item => item.elfType === 'REL') : [object];
    while (pending.length) {
      const item = pending.shift(); if (!item || seen.has(item.path)) continue;
      seen.add(item.path); scope.push(item);
      for (const name of dependencies(item)) { const provider = byName.get(name); if (provider?.abi === object.abi) pending.push(provider); }
    }
    for (const request of object.allVersionedImports) {
      const named = request.versionProvider;
      const declared = named === null || object.needed.includes(named);
      const candidates = declared ? scope.filter(item => validPowerEvidence(item) && item.abi === object.abi
        && (named === null || item.name === named && item.soname === named)) : [];
      const matches = candidates.flatMap(provider => (provider.elfType === 'REL'
        ? provider.definitions.filter(definition => publicBindings.has(definition.binding)) : provider.versionedExports)
        .filter(definition => powerDefinitionMatch(request, definition, { staticDefinition: provider.elfType === 'REL',
          sameLinkedComponent: object.elfType === 'REL' && provider.elfType === 'REL' && roots.includes(object) && roots.includes(provider) }))
        .map(definition => ({ provider, definition })));
      if (matches.length === 1) resolutions.push({ requester: object.path, abi: object.abi, ...request,
        provider: matches[0].provider.path, providerSoname: matches[0].provider.soname, definition: matches[0].definition });
      else symbolGaps.push({ requester: object.path, abi: object.abi, ...request,
        reason: !declared ? 'named-version-provider-not-declared' : request.type === 'NOTYPE' ? 'request-symbol-kind-unproved'
          : dataTypes.has(request.type) && request.size <= 0 ? 'request-data-size-unproved'
            : matches.length > 1 ? 'ambiguous-compatible-definitions' : 'no-type-size-version-provider-match',
        candidateProviders: candidates.filter(item => item.versionedExports.some(def => def.name === request.name)).map(item => ({ path: item.path, soname: item.soname,
          definitions: item.versionedExports.filter(def => def.name === request.name) })) });
    }
  }
  return { symbolParser: 2, powerStrictEvidence: 1, weakImportsIncluded: true, missingDependencies, evidenceFailures, symbolGaps, resolutions,
    libraries: [...nodes.values()].map(item => ({ path: item.path, name: item.name, soname: item.soname, abi: item.abi, sha256: item.sha256,
      needed: item.needed, source: item.source, strictEvidence: item.strictEvidence })),
    passed: roots.length > 0 && !missingDependencies.length && !evidenceFailures.length && !symbolGaps.length,
    namespaceValidated: false, runtimeBindingValidated: false };
}

export function explainPowerStaticGaps(audit, { abi, linkPassed, inputs, finalSymbols, finalElf, finalImports }) {
  const explained = [], remainingGaps = [];
  const finalValid = validPowerEvidence(finalSymbols) && finalSymbols.table === '.symtab'
    && validPowerEvidence(finalElf) && finalElf.table === '.dynsym' && ['DYN', 'EXEC'].includes(finalElf.elfType)
    && finalElf.abi === abi && finalElf.binarySha256 === finalSymbols.binarySha256;
  for (const gap of audit.symbolGaps) {
    const sources = inputs.flatMap(input => input.verified === true && input.abi === abi && validPowerEvidence(input.symbols)
      && input.symbols.abi === abi && input.symbols.elfType === 'REL' && input.symbols.table === '.symtab'
      && /^[a-f0-9]{64}$/.test(input.sha256 ?? '') && input.sha256 === input.symbols.binarySha256
      && typeof input.member === 'string' && input.member.length > 0
      ? input.symbols.definitions.filter(definition => ['GLOBAL', 'WEAK'].includes(definition.binding)
        && powerDefinitionMatch(gap, definition, { staticDefinition: true, sameLinkedComponent: true }))
        .map(definition => ({ input, definition })) : []);
    const finalMatches = finalValid ? finalSymbols.definitions.filter(definition =>
      powerDefinitionMatch(gap, definition, { staticDefinition: true, sameLinkedComponent: true })) : [];
    const eligible = linkPassed === true && finalValid && gap.abi === abi && gap.requester.startsWith('object:')
      && explicitlyUnversioned(gap) && sources.length === 1 && finalMatches.length === 1
      && equal(finalImports, finalElf.allVersionedImports)
      && !finalImports.some(request => request.name === gap.name);
    if (eligible) explained.push({ ...gap, staticInput: sources[0].input.member, sha256: sources[0].input.sha256,
      inputDefinition: sources[0].definition, finalDefinition: finalMatches[0] });
    else remainingGaps.push(gap);
  }
  return { passed: linkPassed === true && finalValid && !audit.missingDependencies.length && !audit.evidenceFailures.length && remainingGaps.length === 0,
    explained, remainingGaps, missingDependencies: audit.missingDependencies, evidenceFailures: audit.evidenceFailures,
    scope: 'Only unique verified unversioned static inputs and actual final binary/GNU symbol definitions explain object-only gaps' };
}
