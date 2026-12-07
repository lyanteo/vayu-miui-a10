// NDK libunwind is built for static use with hidden definitions. Promote only
// the unwind ABI in an independent object copy before constructing a shared DSO.
export function exposeUnwindSymbols(input) {
  const bytes = Buffer.from(input);
  const exports = [];
  if (bytes.length < 64 || bytes.subarray(0, 4).toString('hex') !== '7f454c46'
    || bytes[5] !== 1 || ![1, 2].includes(bytes[4]) || bytes.readUInt16LE(16) !== 1) {
    throw new Error('Little-endian ELF relocatable object required');
  }
  const wide = bytes[4] === 2;
  const integer = offset => wide ? Number(bytes.readBigUInt64LE(offset)) : bytes.readUInt32LE(offset);
  const table = integer(wide ? 40 : 32);
  const stride = bytes.readUInt16LE(wide ? 58 : 46);
  const count = bytes.readUInt16LE(wide ? 60 : 48);
  if (stride !== (wide ? 64 : 40) || !count || !Number.isSafeInteger(table) || table < 0
    || table + stride * count > bytes.length) throw new Error('Unsupported object section table');
  const sections = Array.from({ length: count }, (_, index) => {
    const start = table + index * stride;
    const section = { type: bytes.readUInt32LE(start + 4), offset: integer(start + (wide ? 24 : 16)),
      size: integer(start + (wide ? 32 : 20)), link: bytes.readUInt32LE(start + (wide ? 40 : 24)),
      entrySize: integer(start + (wide ? 56 : 36)) };
    if (section.type !== 8 && (!Number.isSafeInteger(section.offset) || !Number.isSafeInteger(section.size)
      || section.offset < 0 || section.size < 0 || section.offset + section.size > bytes.length)) {
      throw new Error('Object section exceeds file');
    }
    return section;
  });
  for (const section of sections.filter(item => item.type === 2)) {
    const strings = sections[section.link];
    if (strings?.type !== 3 || section.entrySize !== (wide ? 24 : 16) || section.size % section.entrySize) {
      throw new Error('Malformed object symbol table');
    }
    for (let index = 0; index < section.size; index += section.entrySize) {
      const start = section.offset + index;
      const info = bytes[start + (wide ? 4 : 12)];
      const defined = bytes.readUInt16LE(start + (wide ? 6 : 14));
      if (![1, 2].includes(info >>> 4) || !defined) continue;
      const nameOffset = bytes.readUInt32LE(start);
      if (nameOffset >= strings.size) throw new Error('Object symbol name outside table');
      const end = bytes.indexOf(0, strings.offset + nameOffset);
      if (end < 0 || end >= strings.offset + strings.size) throw new Error('Unterminated object symbol name');
      const name = bytes.subarray(strings.offset + nameOffset, end).toString();
      if (!/^(_Unwind_[A-Za-z0-9_]+|__aeabi_unwind_cpp_pr[012]|__gnu_unwind_frame)$/.test(name)) continue;
      const other = start + (wide ? 5 : 13);
      bytes[other] &= ~3;
      exports.push(name);
    }
  }
  return { bytes, exports };
}
