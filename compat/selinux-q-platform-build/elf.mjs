// Independent bounded ELF inspection. No readelf text parser or native execution.
export const ELF_LIMIT = 32 * 1024 * 1024;
const kinds = { 0: 'NOTYPE', 1: 'OBJECT', 2: 'FUNC', 6: 'TLS', 10: 'IFUNC' };
const bindings = { 0: 'LOCAL', 1: 'GLOBAL', 2: 'WEAK', 10: 'GNU_UNIQUE' };
const visibilities = ['DEFAULT', 'INTERNAL', 'HIDDEN', 'PROTECTED'];
export function elfHash(name) {
  let hash = 0;
  for (const c of Buffer.from(name)) { hash = ((hash << 4) + c) >>> 0; const high = hash & 0xf0000000; if (high) hash ^= high >>> 24; hash &= ~high; }
  return hash >>> 0;
}
function gnuHash(name) { let hash = 5381; for (const c of Buffer.from(name)) hash = (Math.imul(hash, 33) + c) >>> 0; return hash; }

export function parseElf(bytes, expectedAbi) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 64 || bytes.length > ELF_LIMIT
      || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[5] !== 1 || bytes[6] !== 1) throw new Error('Unsupported ELF header');
  const wide = bytes[4] === 2;
  const abi = bytes[4] === 1 && bytes.readUInt16LE(18) === 40 ? 'ELF32-machine40'
    : wide && bytes.readUInt16LE(18) === 183 ? 'ELF64-machine183' : null;
  if (!abi || (expectedAbi && abi !== expectedAbi) || bytes.readUInt16LE(16) !== 3 || bytes.readUInt32LE(20) !== 1) throw new Error('ELF ABI/type differs');
  const abiFlags = bytes.readUInt32LE(wide ? 48 : 36);
  if (wide ? abiFlags !== 0 : abiFlags >>> 24 !== 5 || (abiFlags & 0x00fffdff) !== 0) throw new Error('ELF ARM ABI flags differ');
  function range(offset, size) {
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(size) || offset < 0 || size < 0 || offset > bytes.length - size) throw new Error('ELF range outside file');
    return bytes.subarray(offset, offset + size);
  }
  const u16 = o => { range(o, 2); return bytes.readUInt16LE(o); };
  const u32 = o => { range(o, 4); return bytes.readUInt32LE(o); };
  const word = o => {
    if (!wide) return u32(o);
    range(o, 8); const n = bytes.readBigUInt64LE(o);
    if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('ELF integer exceeds safe range');
    return Number(n);
  };
  const shoff = word(wide ? 40 : 32), shsize = u16(wide ? 58 : 46), count = u16(wide ? 60 : 48);
  if (count < 2 || count > 4096 || shsize !== (wide ? 64 : 40)) throw new Error('Unsupported ELF section table');
  range(shoff, count * shsize);
  const sections = Array.from({ length: count }, (_, index) => {
    const o = shoff + index * shsize;
    const item = { index, type: u32(o + 4), flags: word(o + 8), address: word(o + (wide ? 16 : 12)),
      offset: word(o + (wide ? 24 : 16)), size: word(o + (wide ? 32 : 20)), link: u32(o + (wide ? 40 : 24)),
      info: u32(o + (wide ? 44 : 28)), entrySize: word(o + (wide ? 56 : 36)) };
    if (item.type !== 8) range(item.offset, item.size);
    return item;
  });
  const one = type => {
    const found = sections.filter(s => s.type === type);
    if (found.length !== 1) throw new Error(`ELF section count differs: ${type}`);
    return found[0];
  };
  const symbols = one(11), dynamic = one(6), strings = sections[symbols.link];
  if (!strings || strings.type !== 3 || dynamic.link !== symbols.link || symbols.entrySize !== (wide ? 24 : 16)
      || symbols.size % symbols.entrySize || symbols.size / symbols.entrySize > 200000) throw new Error('ELF dynamic table linkage differs');
  function string(table, relative) {
    if (!table || relative < 0 || relative >= table.size) throw new Error('ELF string offset differs');
    const end = bytes.indexOf(0, table.offset + relative);
    if (end < 0 || end >= table.offset + table.size || end - table.offset - relative > 8192) throw new Error('ELF string is unterminated/oversized');
    const text = bytes.subarray(table.offset + relative, end).toString('utf8');
    if (/[\x00-\x20\x7f-\uffff]/.test(text)) throw new Error('ELF string contains unsupported bytes');
    return text;
  }
  // Verify dynamic virtual addresses against actual PT_LOAD file mappings.
  const phoff = word(wide ? 32 : 28), phsize = u16(wide ? 54 : 42), phcount = u16(wide ? 56 : 44);
  if (!phcount || phcount > 256 || phsize !== (wide ? 56 : 32)) throw new Error('Unsupported ELF program table');
  range(phoff, phcount * phsize);
  const segments = Array.from({ length: phcount }, (_, i) => {
    const o = phoff + i * phsize;
    return { index: i, type: u32(o), offset: word(o + (wide ? 8 : 4)), address: word(o + (wide ? 16 : 8)),
      filesz: word(o + (wide ? 32 : 16)), memsz: word(o + (wide ? 40 : 20)), flags: u32(o + (wide ? 4 : 24)) };
  });
  for (const s of segments) { range(s.offset, s.filesz); if (s.filesz > s.memsz) throw new Error('ELF segment file/memory sizes differ'); }
  const virtualLimit = wide ? Number.MAX_SAFE_INTEGER : 0x100000000;
  const checkedEnd = (start, size, label, limit = Number.MAX_SAFE_INTEGER) => {
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(size) || start < 0 || size < 0 || start > limit - size) throw new Error(`ELF ${label} range overflows`);
    return start + size;
  };
  const loads = segments.filter(s => s.type === 1 && s.memsz).sort((a, b) => a.address - b.address);
  for (const segment of loads) checkedEnd(segment.address, segment.memsz, 'PT_LOAD virtual', virtualLimit);
  for (let i = 1; i < loads.length; i++) if (loads[i].address < checkedEnd(loads[i - 1].address, loads[i - 1].memsz, 'PT_LOAD', virtualLimit)) throw new Error('ELF overlapping load mappings');
  const loadMapping = (section, label) => {
    const addressEnd = checkedEnd(section.address, section.size, `${label} virtual`, virtualLimit), offsetEnd = checkedEnd(section.offset, section.size, `${label} file`);
    const matches = loads.filter(segment => {
      const segmentAddressEnd = checkedEnd(segment.address, segment.filesz, `${label} PT_LOAD virtual`, virtualLimit), segmentOffsetEnd = checkedEnd(segment.offset, segment.filesz, `${label} PT_LOAD file`);
      return (segment.flags & 4) && section.address >= segment.address && addressEnd <= segmentAddressEnd
        && section.offset >= segment.offset && offsetEnd <= segmentOffsetEnd
        && section.address - segment.address === section.offset - segment.offset;
    });
    if (!(section.flags & 2) || matches.length !== 1) throw new Error(`ELF ${label} has no unique complete PT_LOAD mapping`);
    return { label, segment: matches[0].index, addressEnd, offsetEnd };
  };
  const ptDynamic = segments.filter(s => s.type === 2);
  if (ptDynamic.length !== 1 || ptDynamic[0].offset !== dynamic.offset || ptDynamic[0].filesz !== dynamic.size) throw new Error('ELF PT_DYNAMIC differs from section evidence');
  loadMapping(dynamic, 'PT_DYNAMIC');
  const tags = new Map(); const neededOffsets = []; let terminated = false;
  if (dynamic.size % (wide ? 16 : 8)) throw new Error('ELF dynamic entry size differs');
  for (let o = dynamic.offset; o < dynamic.offset + dynamic.size; o += wide ? 16 : 8) {
    const tag = word(o), value = word(o + (wide ? 8 : 4));
    if (tag === 0) { terminated = true; break; }
    if (tag === 1) neededOffsets.push(value);
    else { if (tags.has(tag)) throw new Error(`Duplicate ELF dynamic tag: ${tag}`); tags.set(tag, value); }
  }
  if (!terminated) throw new Error('ELF dynamic table not terminated');
  const needed = neededOffsets.map(o => string(strings, o));
  if (new Set(needed).size !== needed.length || needed.some(n => !/^[A-Za-z0-9+_.-]+\.so$/.test(n))) throw new Error('ELF dependency name differs');
  for (const [tag, section, sizeTag, strideTag] of [[5, strings, 10, null], [6, symbols, null, 11]]) {
    if (tags.get(tag) !== section.address || (sizeTag && tags.get(sizeTag) !== section.size)
        || (strideTag && tags.get(strideTag) !== section.entrySize)
        || !segments.some(s => s.type === 1 && section.address >= s.address && section.address + section.size <= s.address + s.filesz
          && section.offset === s.offset + section.address - s.address)) throw new Error('ELF loader/section address evidence differs');
  }
  loadMapping(strings, 'DT_STRTAB'); loadMapping(symbols, 'DT_SYMTAB');
  const versions = new Map(); const versionNodes = new Set(), versionTables = [], versionOwnership = [];
  const claimVersionRange = (table, relative, size, kind, recordOffset, ordinal) => {
    if (!Number.isSafeInteger(relative) || !Number.isSafeInteger(size) || relative < 0 || size < 0
        || relative > table.size - size) throw new Error('ELF version ownership range out of range');
    const fileOffset = table.offset + relative;
    let low = 0, high = versionOwnership.length;
    while (low < high) {
      const middle = Math.floor((low + high) / 2);
      if (versionOwnership[middle].fileOffset < fileOffset) low = middle + 1; else high = middle;
    }
    const conflict = [versionOwnership[low - 1], versionOwnership[low]]
      .find(entry => entry && entry.fileOffset < fileOffset + size && fileOffset < entry.fileOffset + entry.size);
    if (conflict) throw new Error('ELF version record ownership overlaps');
    versionOwnership.splice(low, 0, { sectionIndex: table.index, kind, recordOffset, ordinal, fileOffset, size });
  };
  function chains(type, entryMin, dynamicTag, countTag, parse) {
    const found = sections.filter(s => s.type === type);
    if (!found.length) { if (tags.has(dynamicTag) || tags.has(countTag)) throw new Error('ELF version section missing'); return; }
    if (found.length !== 1) throw new Error('Multiple ELF version sections');
    const table = found[0];
    if (table.link !== symbols.link || tags.get(dynamicTag) !== table.address || tags.get(countTag) !== table.info || !table.info || table.info > 4096) throw new Error('ELF version table identity differs');
    const mapping = loadMapping(table, type === 0x6ffffffd ? 'VERDEF' : 'VERNEED');
    versionTables.push({ type, sectionIndex: table.index, linkedStringSection: table.link, count: table.info, address: table.address,
      fileOffset: table.offset, mappedSegment: mapping.segment,
      dynamicTag, dynamicCountTag: countTag, dynamicCount: tags.get(countTag), bytes: table.size });
    const headers = []; let relative = 0;
    for (let i = 0; i < table.info; i++) {
      if (relative > table.size - entryMin) throw new Error('ELF version chain out of range');
      claimVersionRange(table, relative, entryMin, 'record-header', relative, i);
      const next = u32(table.offset + relative + entryMin - 4);
      if (i === table.info - 1 ? next !== 0 : !next || next < entryMin || relative + next > table.size - entryMin)
        throw new Error('ELF version chain differs');
      headers.push({ relative });
      if (!next) break;
      relative += next;
    }
    if (headers.length !== table.info) throw new Error('ELF version chain count differs');
    for (const header of headers) parse(table, header.relative);
    const owned = versionOwnership.filter(entry => entry.sectionIndex === table.index);
    if (!owned.length || Math.max(...owned.map(entry => entry.fileOffset + entry.size - table.offset)) !== table.size)
      throw new Error('ELF version raw section/count coverage differs');
  }
  function addVersion(index, item) {
    if (index < 1 || index > 0x7fff || versions.has(index)) throw new Error('Ambiguous ELF version index');
    versions.set(index, item);
  }
  chains(0x6ffffffd, 20, 0x6ffffffc, 0x6ffffffd, (table, relative, limit) => {
    const o = table.offset + relative, index = u16(o + 4), count = u16(o + 6), aux = u32(o + 12);
    if (u16(o) !== 1 || !count || aux < 20 || !Number.isSafeInteger(relative + aux))
      throw new Error('ELF version definition differs');
    let p = relative + aux; let name;
    for (let i = 0; i < count; i++) {
      if (p < relative + 20 || p > table.size - 8) throw new Error('ELF version definition auxiliary out of range');
      claimVersionRange(table, p, 8, 'auxiliary', relative, i);
      const a = table.offset + p, n = string(strings, u32(a)), next = u32(a + 4);
      if (!n || (i === count - 1 ? next !== 0 : next < 8 || p + next > table.size - 8))
        throw new Error('ELF version definition auxiliary differs');
      if (i === 0) name = n;
      if (next) p += next;
    }
    if (u32(o + 8) !== elfHash(name) || u16(o + 2) & ~3) throw new Error('ELF version definition hash/flags differ');
    addVersion(index, { name, definition: true }); versionNodes.add(name);
  });
  chains(0x6ffffffe, 16, 0x6ffffffe, 0x6fffffff, (table, relative, limit) => {
    const o = table.offset + relative, count = u16(o + 2), provider = string(strings, u32(o + 4)), aux = u32(o + 8);
    if (u16(o) !== 1 || !count || count > 4096 || !needed.includes(provider) || aux < 16
        || !Number.isSafeInteger(relative + aux)) throw new Error('ELF version requirement differs');
    let p = relative + aux;
    for (let i = 0; i < count; i++) {
      if (p < relative + 16 || p > table.size - 16) throw new Error('ELF version requirement auxiliary out of range');
      claimVersionRange(table, p, 16, 'auxiliary', relative, i);
      const a = table.offset + p, next = u32(a + 12), name = string(strings, u32(a + 8)), index = u16(a + 6);
      if (!name || (i === count - 1 ? next !== 0 : next < 16 || p + next > table.size - 16))
        throw new Error('ELF version requirement auxiliary differs');
      if (u32(a) !== elfHash(name) || u16(a + 4) & ~2) throw new Error('ELF version requirement hash/flags differ');
      addVersion(index, { name, provider, definition: false, flags: u16(a + 4) });
      if (next) p += next;
    }
  });
  const countSymbols = symbols.size / symbols.entrySize;
  const versym = sections.filter(s => s.type === 0x6fffffff);
  if (versym.length > 1 || (versions.size && versym.length !== 1)) throw new Error('ELF symbol versions missing/ambiguous');
  if (versym.length && (versym[0].link !== symbols.index || versym[0].size !== countSymbols * 2
      || tags.get(0x6ffffff0) !== versym[0].address)) throw new Error('ELF symbol version table differs');
  const versymMapping = versym.length ? loadMapping(versym[0], 'VERSYM') : null;
  if (!versym.length && tags.has(0x6ffffff0)) throw new Error('ELF versym section missing');
  const imports = [], exports = [], unsupported = [];
  for (let i = 1; i < countSymbols; i++) {
    const o = symbols.offset + i * symbols.entrySize, info = bytes[o + (wide ? 4 : 12)], other = bytes[o + (wide ? 5 : 13)], section = u16(o + (wide ? 6 : 14));
    const binding = bindings[info >> 4] ?? `BIND_${info >> 4}`, type = kinds[info & 15] ?? `TYPE_${info & 15}`;
    if (binding === 'LOCAL') continue;
    const name = string(strings, u32(o)); if (!name) throw new Error('Unnamed external ELF symbol');
    const size = word(o + (wide ? 16 : 8)), value = word(o + (wide ? 8 : 4));
    const rawVersion = versym.length ? u16(versym[0].offset + i * 2) : 1, index = rawVersion & 0x7fff;
    const version = index > 1 ? versions.get(index) : null;
    if (index > 1 && (!version || version.definition !== (section !== 0))) throw new Error('ELF symbol version direction differs');
    const item = { index: i, name, version: version?.name ?? null, provider: version?.provider ?? null, default: !(rawVersion & 0x8000),
      binding, type, visibility: visibilities[other & 3], size, section, value };
    if (!['GLOBAL', 'WEAK'].includes(binding) || !kinds[info & 15] || (other & ~3)) unsupported.push({ name, reason: 'binding/type/visibility-unsupported' });
    if (index === 0) unsupported.push({ name, reason: 'external-symbol-with-local-version-index' });
    if (section === 0) { if (item.visibility !== 'DEFAULT') unsupported.push({ name, reason: 'undefined-nondefault-visibility' }); imports.push(item); }
    else if (['DEFAULT', 'PROTECTED'].includes(item.visibility)) {
      if (section === 0xfff1 && versionNodes.has(name) && size === 0) continue; // Version labels are not data objects.
      if (section >= count || section === 0xfff1) unsupported.push({ name, reason: 'unproved-export-section' });
      else {
        const s = sections[section];
        const tls = segments.filter(p => p.type === 7), address = abi === 'ELF32-machine40' && ['FUNC', 'IFUNC'].includes(type) ? value - (value % 2) : value;
        if (!(s.flags & 2) || (type === 'FUNC' || type === 'IFUNC') && !(s.flags & 4)
            || type === 'TLS' && !(s.flags & 0x400)
            || type === 'TLS' && (tls.length !== 1 || value + size > tls[0].memsz || value + tls[0].address < s.address || value + tls[0].address + size > s.address + s.size)
            || type !== 'TLS' && (address < s.address || address + size > s.address + s.size
              || !loads.some(p => s.address >= p.address && s.address + s.size <= p.address + p.memsz && (p.flags & 4)
                && (!['FUNC', 'IFUNC'].includes(type) || p.flags & 1)
                && (s.type === 8 || s.address + s.size <= p.address + p.filesz && s.offset === p.offset + s.address - p.address)))) unsupported.push({ name, reason: 'export-range/kind-unproved' });
      }
      exports.push(item);
    }
  }
  let hashTables = 0;
  for (const [tag, sectionType] of [[4, 5], [0x6ffffef5, 0x6ffffff6]]) {
    const found = sections.filter(s => s.type === sectionType);
    if (!tags.has(tag) && !found.length) continue;
    if (found.length !== 1 || tags.get(tag) !== found[0].address || found[0].link !== symbols.index) throw new Error('ELF loader hash table identity differs');
    const table = found[0]; hashTables++;
    if (table.size < 8) throw new Error('ELF hash table not loadable');
    loadMapping(table, tag === 4 ? 'DT_HASH' : 'DT_GNU_HASH');
    const buckets = u32(table.offset);
    if (!buckets || buckets > 1000000) throw new Error('ELF hash bucket count differs');
    if (tag === 4) {
      const chains = u32(table.offset + 4);
      if (chains !== countSymbols || table.size !== 8 + 4 * (buckets + chains)) throw new Error('ELF SysV hash size differs');
      const bucketBase = table.offset + 8, chainBase = bucketBase + 4 * buckets;
      for (let i = 0; i < buckets + chains; i++) if (u32(bucketBase + i * 4) >= chains) throw new Error('ELF SysV hash index differs');
      for (const item of exports) {
        let index = u32(bucketBase + 4 * (elfHash(item.name) % buckets)); const seen = new Set();
        while (index && index !== item.index) { if (seen.has(index)) throw new Error('ELF SysV hash cycle'); seen.add(index); index = u32(chainBase + index * 4); }
        if (index !== item.index) throw new Error('ELF export absent from SysV loader hash');
      }
    } else {
      if (table.size < 16) throw new Error('ELF GNU hash header truncated');
      const first = u32(table.offset + 4), bloomSize = u32(table.offset + 8), shift = u32(table.offset + 12), bits = wide ? 64 : 32;
      if (first > countSymbols || !bloomSize || bloomSize > countSymbols || (bloomSize & (bloomSize - 1)) || shift > 31) throw new Error('ELF GNU hash header differs');
      const bloomBase = table.offset + 16, bucketBase = bloomBase + bloomSize * bits / 8, chainBase = bucketBase + 4 * buckets;
      if (table.size !== chainBase - table.offset + 4 * (countSymbols - first)) throw new Error('ELF GNU hash size differs');
      for (let i = 0; i < buckets; i++) { const v = u32(bucketBase + i * 4); if (v && (v < first || v >= countSymbols)) throw new Error('ELF GNU hash bucket differs'); }
      for (const item of exports) {
        const hash = gnuHash(item.name), bloomOffset = bloomBase + Math.floor(hash / bits) % bloomSize * bits / 8;
        const bloom = wide ? bytes.readBigUInt64LE(bloomOffset) : BigInt(u32(bloomOffset));
        const mask = (1n << BigInt(hash % bits)) | (1n << BigInt((hash >>> shift) % bits));
        if ((bloom & mask) !== mask) throw new Error('ELF export absent from GNU bloom filter');
        let index = u32(bucketBase + 4 * (hash % buckets)), found = false;
        while (index && index < countSymbols) {
          const chain = u32(chainBase + 4 * (index - first));
          if (index === item.index && (chain & ~1) === (hash & ~1)) { found = true; break; }
          if (chain & 1) break; index++;
        }
        if (!found) throw new Error('ELF export absent from GNU loader hash');
      }
    }
  }
  if (!hashTables) throw new Error('ELF loader symbol hash evidence missing');
  const mappedVersionRanges = [
    ...versionTables.map(table => ({ label: table.type === 0x6ffffffd ? 'VERDEF' : 'VERNEED', address: table.address, bytes: table.bytes, offset: table.fileOffset })),
    ...(versym.length ? [{ label: 'VERSYM', address: versym[0].address, bytes: versym[0].size, offset: versym[0].offset }] : []),
  ];
  for (let i = 0; i < mappedVersionRanges.length; i++) for (let j = i + 1; j < mappedVersionRanges.length; j++) {
    const a = mappedVersionRanges[i], b = mappedVersionRanges[j], aEnd = checkedEnd(a.address, a.bytes, a.label), bEnd = checkedEnd(b.address, b.bytes, b.label);
    const aFileEnd = checkedEnd(a.offset, a.bytes, a.label), bFileEnd = checkedEnd(b.offset, b.bytes, b.label);
    if (a.address < bEnd && b.address < aEnd || a.offset < bFileEnd && b.offset < aFileEnd) throw new Error('ELF version tables overlap or alias');
  }
  return { abi, abiFlags, soname: tags.has(14) ? string(strings, tags.get(14)) : null, needed, imports, exports, unsupported, versionTables,
    versymMapping,
    dynamicSymbolTable: { sectionIndex: symbols.index, linkedStringSection: symbols.link, entrySize: symbols.entrySize, count: countSymbols, address: symbols.address },
    runpath: tags.has(29) ? string(strings, tags.get(29)) : null, rpath: tags.has(15) ? string(strings, tags.get(15)) : null,
    filterTags: [0x7fffffff, 0x7ffffffd, 0x6ffffefb, 0x6ffffefc].filter(t => tags.has(t)),
    flags1: tags.get(0x6ffffffb) ?? 0 };
}

function symbolKey(s) { return `${s.name}|${s.version ?? ''}|${s.default ? 'D' : 'H'}`; }
function obligation(actual, expected) {
  if (!['GLOBAL', 'WEAK'].includes(actual.binding) || !['GLOBAL', 'WEAK'].includes(expected.binding)) return 'binding';
  if (!['NOTYPE', 'OBJECT', 'FUNC', 'TLS', 'IFUNC'].includes(actual.type) || !['NOTYPE', 'OBJECT', 'FUNC', 'TLS', 'IFUNC'].includes(expected.type)) return 'unsupported-kind';
  if (actual.type === 'NOTYPE' || expected.type === 'NOTYPE') return 'NOTYPE-kind-unproved';
  if (actual.type === 'IFUNC' || expected.type === 'IFUNC') return 'IFUNC-resolver-unproved';
  if (actual.type !== expected.type) return 'kind';
  if (['OBJECT', 'TLS'].includes(expected.type) && (!expected.size || !actual.size || actual.size !== expected.size)) return 'data-size-unproved-or-different';
  return null;
}

export function compareExports(actual, expected) {
  const a = new Map(), e = new Map();
  for (const [list, map] of [[actual, a], [expected, e]]) for (const item of list) {
    const k = symbolKey(item); if (map.has(k)) return false; map.set(k, item);
  }
  return a.size === e.size && [...e].every(([k, item]) => {
    const found = a.get(k);
    return found && !obligation(found, item) && found.binding === item.binding && found.visibility === item.visibility;
  });
}

export function inspectDependencyClosure(root, providers) {
  const gaps = [], selected = new Map([[root.soname, root]]), available = new Map();
  const gap = (requester, reason, detail = {}) => gaps.push({ requester: requester.soname, abi: root.abi, reason, ...detail });
  for (const provider of providers) {
    if (provider.abi !== root.abi) continue;
    if (!provider.soname || available.has(provider.soname)) { gap(root, 'ambiguous-provider', { name: provider.soname }); continue; }
    available.set(provider.soname, provider);
  }
  // Each edge is mandatory, including edges of libc/libdl and the donor linker.
  const queue = [root];
  while (queue.length) {
    const requester = queue.shift();
    if (requester.unsupported?.length) gap(requester, 'unsupported-elf-obligations', { details: requester.unsupported });
    if (requester.rpath || requester.runpath || requester.filterTags?.length || requester.flags1 & (0x2 | 0x4 | 0x100 | 0x800)
        || requester.flags1 & 0x8000000 && requester.soname !== 'ld-android.so') gap(requester, 'unmodelled-loader-scope');
    for (const name of requester.needed) {
      if (selected.has(name)) continue;
      const provider = available.get(name);
      if (!provider) { gap(requester, 'missing-provider', { name }); continue; }
      selected.set(name, provider); queue.push(provider);
    }
  }
  const bindings = [];
  for (const requester of selected.values()) for (const request of requester.imports) {
    if (request.visibility !== 'DEFAULT') { gap(requester, 'undefined-nondefault-visibility', { name: request.name, binding: request.binding, visibility: request.visibility }); continue; }
    let candidates = [...selected.values()];
    if (request.provider) {
      if (!requester.needed.includes(request.provider)) { gap(requester, 'version-provider-not-needed', { name: request.name, provider: request.provider }); continue; }
      candidates = candidates.filter(p => p.soname === request.provider);
    }
    const matches = candidates.flatMap(provider => provider.exports.filter(definition => definition.name === request.name
      && (request.version ? definition.version === request.version : !definition.version || definition.default))
      .map(definition => ({ provider, definition })));
    const detail = { name: request.name, version: request.version, provider: request.provider, binding: request.binding, type: request.type, size: request.size };
    if (matches.length !== 1) { gap(requester, matches.length ? 'ambiguous-symbol-provider' : 'missing-symbol', detail); continue; }
    const match = matches[0], reason = obligation(match.definition, request);
    if (reason || !['DEFAULT', 'PROTECTED'].includes(match.definition.visibility)) { gap(requester, reason ?? 'provider-visibility', detail); continue; }
    bindings.push({ requester: requester.soname, ...detail, resolvedProvider: match.provider.soname, providerBinding: match.definition.binding, providerType: match.definition.type, providerSize: match.definition.size });
  }
  return { abi: root.abi, providerOrder: [...selected.keys()], checkedImports: [...selected.values()].reduce((n, p) => n + p.imports.length, 0),
    weakImportsRequired: true, gaps, bindings, passed: gaps.length === 0 };
}
