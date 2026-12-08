// Synthetic table bytes and independently mutable GNU text only. These buffers
// are never linked, loaded, executed or treated as actual native ELF evidence.
export function syntheticPowerElf({ arch = 'arm64', rel = false, needed = [], soname = null,
  requests = [], definitions = [], base = false, hiddenReserved = false, dualTables = false } = {}) {
  const wide = arch === 'arm64', table = rel ? '.symtab' : '.dynsym', stringsName = rel ? '.strtab' : '.dynstr';
  const typeCode = { NOTYPE: 0, OBJECT: 1, FUNC: 2, SECTION: 3, FILE: 4, COMMON: 5, TLS: 6, IFUNC: 10 };
  const bindingCode = { LOCAL: 0, GLOBAL: 1, WEAK: 2, UNIQUE: 10 }, visibilityCode = { DEFAULT: 0, INTERNAL: 1, HIDDEN: 2, PROTECTED: 3 };
  const strings = [0], offsets = new Map([['', 0]]);
  const str = value => {
    if (offsets.has(value)) return offsets.get(value);
    const offset = strings.length; strings.push(...Buffer.from(value), 0); offsets.set(value, offset); return offset;
  };
  for (const name of [...needed, ...(soname ? [soname] : [])]) str(name);
  const needs = [], defs = [], versionRows = [0]; let nextVersion = 2;
  if (base) { defs.push({ index: 1, name: soname ?? 'base.so', flags: 1, parents: [] }); str(soname ?? 'base.so'); }
  const rows = [{ name: '', type: 'NOTYPE', binding: 'LOCAL', size: 0, sectionIndex: 0, value: 0, visibility: 'DEFAULT', version: null, versionIndex: 0, hidden: false }];
  const add = (input, undefinedSymbol) => {
    const item = { type: 'FUNC', binding: 'GLOBAL', size: undefinedSymbol ? 0 : 4, visibility: 'DEFAULT', value: undefinedSymbol ? 0 : 0x1000,
      sectionIndex: undefinedSymbol ? 0 : input.type === 'OBJECT' || input.type === 'TLS' ? 5 : 4, version: null, hidden: false, ...input };
    item.undefined = undefinedSymbol;
    if (item.version && !rel) {
      const list = undefinedSymbol ? needs : defs;
      let version = list.find(row => row.name === item.version && (!undefinedSymbol || row.provider === item.provider));
      if (!version) {
        version = { index: item.versionIndex ?? nextVersion++, name: item.version, flags: item.flags ?? 0,
          ...(undefinedSymbol ? { provider: item.provider ?? needed[0] } : { parents: item.parents ?? [] }) };
        list.push(version);
      }
      item.versionIndex = version.index;
    } else item.versionIndex = item.versionIndex ?? 1;
    str(item.name); if (item.version) str(item.version);
    if (item.provider) str(item.provider);
    rows.push(item); versionRows.push(item.versionIndex | (item.hidden ? 0x8000 : 0));
  };
  for (const row of requests) add(row, true);
  for (const row of definitions) add(row, false);
  if (hiddenReserved) versionRows[1] |= 0x8000;
  const sections = [{ name: '', type: 0, bytes: Buffer.alloc(0), link: 0, info: 0, entsize: 0 },
    { name: '.shstrtab', type: 3 }, { name: stringsName, type: 3 }, { name: table, type: rel ? 2 : 11 },
    { name: '.text', type: 1, bytes: Buffer.alloc(128) }, { name: '.data', type: 1, bytes: Buffer.alloc(128) }];
  const word = (buffer, at, value) => wide ? buffer.writeBigUInt64LE(BigInt(value), at) : buffer.writeUInt32LE(value, at);
  const symbols = Buffer.alloc(rows.length * (wide ? 24 : 16));
  rows.forEach((row, i) => {
    const at = i * (wide ? 24 : 16);
    const name = rel && row.version ? `${row.name}${row.default ? '@@' : '@'}${row.version}` : row.name;
    symbols.writeUInt32LE(str(name), at);
    symbols[at + (wide ? 4 : 12)] = (bindingCode[row.binding] << 4) | typeCode[row.type];
    symbols[at + (wide ? 5 : 13)] = visibilityCode[row.visibility];
    symbols.writeUInt16LE(row.sectionIndex, at + (wide ? 6 : 14));
    word(symbols, at + (wide ? 8 : 4), row.value); word(symbols, at + (wide ? 16 : 8), row.size);
  });
  sections[3] = { ...sections[3], bytes: symbols, link: 2, info: 1, entsize: wide ? 24 : 16 };
  if (!rel) {
    const entries = [...needed.map(name => [1, str(name)]), ...(soname ? [[14, str(soname)]] : []), [0, 0]];
    const dynamic = Buffer.alloc(entries.length * (wide ? 16 : 8));
    entries.forEach(([tag, value], i) => { word(dynamic, i * (wide ? 16 : 8), tag); word(dynamic, i * (wide ? 16 : 8) + (wide ? 8 : 4), value); });
    sections.push({ name: '.dynamic', type: 6, bytes: dynamic, link: 2, entsize: wide ? 16 : 8 });
  }
  const hasVersions = !rel && (needs.length || defs.length || hiddenReserved || rows.some(row => row.versionIndex !== (row.name ? 1 : 0)));
  if (hasVersions) {
    const versions = Buffer.alloc(rows.length * 2); versionRows.forEach((value, i) => versions.writeUInt16LE(value, i * 2));
    sections.push({ name: '.gnu.version', type: 0x6fffffff, bytes: versions, link: 3, entsize: 2 });
  }
  const needGroups = [...new Set(needs.map(row => row.provider))].map(provider => ({ provider, rows: needs.filter(row => row.provider === provider) }));
  if (needs.length) {
    const chunks = needGroups.map((group, groupIndex) => {
      const chunk = Buffer.alloc(16 + group.rows.length * 16);
      chunk.writeUInt16LE(1, 0); chunk.writeUInt16LE(group.rows.length, 2); chunk.writeUInt32LE(str(group.provider), 4); chunk.writeUInt32LE(16, 8);
      chunk.writeUInt32LE(groupIndex === needGroups.length - 1 ? 0 : chunk.length, 12);
      group.rows.forEach((row, i) => {
        const at = 16 + i * 16; chunk.writeUInt16LE(row.flags, at + 4); chunk.writeUInt16LE(row.index, at + 6);
        chunk.writeUInt32LE(str(row.name), at + 8); chunk.writeUInt32LE(i === group.rows.length - 1 ? 0 : 16, at + 12);
      }); return chunk;
    });
    sections.push({ name: '.gnu.version_r', type: 0x6ffffffe, bytes: Buffer.concat(chunks), link: 2, info: needGroups.length });
  }
  if (defs.length) {
    const chunks = defs.map((row, rowIndex) => {
      const names = [row.name, ...row.parents], chunk = Buffer.alloc(20 + names.length * 8);
      chunk.writeUInt16LE(1, 0); chunk.writeUInt16LE(row.flags, 2); chunk.writeUInt16LE(row.index, 4); chunk.writeUInt16LE(names.length, 6);
      chunk.writeUInt32LE(20, 12); chunk.writeUInt32LE(rowIndex === defs.length - 1 ? 0 : chunk.length, 16);
      names.forEach((name, i) => { const at = 20 + i * 8; chunk.writeUInt32LE(str(name), at); chunk.writeUInt32LE(i === names.length - 1 ? 0 : 8, at + 4); });
      return chunk;
    });
    sections.push({ name: '.gnu.version_d', type: 0x6ffffffd, bytes: Buffer.concat(chunks), link: 2, info: defs.length });
  }
  if (dualTables) sections.push({ name: '.symtab', type: 2, bytes: Buffer.from(symbols), link: 2, info: 1, entsize: wide ? 24 : 16 });
  sections[2].bytes = Buffer.from(strings);
  const sectionNames = [0];
  sections.forEach(section => { section.nameOffset = section.name ? sectionNames.length : 0; if (section.name) sectionNames.push(...Buffer.from(section.name), 0); });
  sections[1].bytes = Buffer.from(sectionNames);
  let nextOffset = wide ? 64 : 52;
  for (const section of sections) { nextOffset = (nextOffset + 7) & ~7; section.offset = nextOffset; nextOffset += section.bytes?.length ?? 0; }
  const shoff = (nextOffset + 7) & ~7, shsize = wide ? 64 : 40, bytes = Buffer.alloc(shoff + sections.length * shsize);
  bytes.write('\x7fELF', 0); bytes[4] = wide ? 2 : 1; bytes[5] = 1; bytes[6] = 1;
  bytes.writeUInt16LE(rel ? 1 : 3, 16); bytes.writeUInt16LE(wide ? 183 : 40, 18); bytes.writeUInt32LE(1, 20);
  word(bytes, wide ? 40 : 32, shoff); bytes.writeUInt16LE(wide ? 64 : 52, wide ? 52 : 40);
  bytes.writeUInt16LE(shsize, wide ? 58 : 46); bytes.writeUInt16LE(sections.length, wide ? 60 : 48); bytes.writeUInt16LE(1, wide ? 62 : 50);
  sections.forEach((section, index) => {
    section.bytes?.copy(bytes, section.offset); const at = shoff + index * shsize;
    bytes.writeUInt32LE(section.nameOffset, at); bytes.writeUInt32LE(section.type, at + 4);
    word(bytes, at + (wide ? 24 : 16), section.offset); word(bytes, at + (wide ? 32 : 20), section.bytes?.length ?? 0);
    bytes.writeUInt32LE(section.link ?? 0, at + (wide ? 40 : 24)); bytes.writeUInt32LE(section.info ?? 0, at + (wide ? 44 : 28));
    word(bytes, at + (wide ? 56 : 36), section.entsize ?? 0);
  });
  const sectionTypeNames = { 0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 6: 'DYNAMIC', 11: 'DYNSYM',
    0x6fffffff: 'VERSYM', 0x6ffffffe: 'VERNEED', 0x6ffffffd: 'VERDEF' };
  const lines = ['Section Headers:', ' [Nr] Name Type Address Off Size ES Flg Lk Inf Al',
    ...sections.map((section, index) => ` [${String(index).padStart(2)}] ${section.name} ${sectionTypeNames[section.type]} 00000000 ${section.offset.toString(16)} ${(section.bytes?.length ?? 0).toString(16)} ${(section.entsize ?? 0).toString(16)} ${section.link ?? 0} ${section.info ?? 0} 1`),
    ...needed.map(name => ` 0x00000001 (NEEDED) Shared library: [${name}]`), ...(soname ? [` 0x0000000e (SONAME) Library soname: [${soname}]`] : []),
    `Symbol table '${table}' contains ${rows.length} entries:`, ' Num: Value Size Type Bind Vis Ndx Name'];
  rows.forEach((row, index) => {
    const version = row.version ? `${!row.undefined && !row.hidden ? '@@' : '@'}${row.version}${row.undefined && !rel ? ` (${row.versionIndex})` : ''}` : '';
    lines.push(` ${index}: ${row.value.toString(16).padStart(wide ? 16 : 8, '0')} ${row.size} ${row.type} ${row.binding} ${row.visibility} ${row.sectionIndex === 0 ? 'UND' : row.sectionIndex === 0xfff1 ? 'ABS' : row.sectionIndex} ${row.name}${version}`.trimEnd());
  });
  if (hasVersions) {
    const section = sections.find(item => item.name === '.gnu.version');
    lines.push(`Version symbols section '.gnu.version' contains ${rows.length} entries:`, ` Addr: 0x0 Offset: 0x${section.offset.toString(16)} Link: 3 (.dynsym)`);
    for (let i = 0; i < rows.length; i += 4) lines.push(` ${i.toString(16).padStart(3, '0')}: ` + rows.slice(i, i + 4).map((row, col) => {
      const raw = versionRows[i + col], index = raw & 0x7fff;
      return `${index.toString(16)}${raw & 0x8000 ? 'h' : ''} (${index === 0 ? '*local*' : index === 1 ? '*global*' : row.version})`;
    }).join(' '));
  }
  if (defs.length) {
    const section = sections.find(item => item.name === '.gnu.version_d');
    lines.push(`Version definition section '.gnu.version_d' contains ${defs.length} entries:`, ` Addr: 0x0 Offset: 0x${section.offset.toString(16)} Link: 2 (.dynstr)`);
    let relative = 0;
    defs.forEach(row => {
      lines.push(` 0x${relative.toString(16)}: Rev: 1 Flags: ${row.flags === 1 ? 'BASE' : row.flags === 2 ? 'WEAK' : 'none'} Index: ${row.index} Cnt: ${1 + row.parents.length} Name: ${row.name}`);
      row.parents.forEach((name, i) => lines.push(` 0x${(relative + 28 + i * 8).toString(16)}: Parent ${i + 1}: ${name}`));
      relative += 20 + (1 + row.parents.length) * 8;
    });
  }
  if (needs.length) {
    const section = sections.find(item => item.name === '.gnu.version_r');
    lines.push(`Version needs section '.gnu.version_r' contains ${needGroups.length} entries:`, ` Addr: 0x0 Offset: 0x${section.offset.toString(16)} Link: 2 (.dynstr)`);
    let relative = 0;
    needGroups.forEach(group => { lines.push(` 0x${relative.toString(16)}: Version: 1 File: ${group.provider} Cnt: ${group.rows.length}`);
      group.rows.forEach((row, i) => lines.push(` 0x${(relative + 16 + i * 16).toString(16)}: Name: ${row.name} Flags: ${row.flags === 2 ? 'WEAK' : 'none'} Version: ${row.index}`));
      relative += 16 + group.rows.length * 16;
    });
  }
  if (dualTables) {
    const start = lines.findIndex(line => line.startsWith('Symbol table '));
    lines.push(`Symbol table '.symtab' contains ${rows.length} entries:`, ...lines.slice(start + 1, start + 2 + rows.length));
  }
  return { bytes, text: lines.join('\n') + '\n', table, rows, sections, shoff, shsize };
}
