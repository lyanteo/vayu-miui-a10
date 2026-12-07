// Read ARM32 data symbols and their relative pointer relocations without
// executing the original media library on the build host.
export function mediaConstants(bytes, names) {
  function range(offset, length) {
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 0
      || offset + length > bytes.length) throw new Error('Truncated ELF data');
    return bytes.subarray(offset, offset + length);
  }
  range(0, 52);
  if (bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[4] !== 1 || bytes[5] !== 1
    || bytes.readUInt16LE(18) !== 40 || bytes.readUInt16LE(16) !== 3) throw new Error('ARM32 little-endian shared ELF required');
  const offset = bytes.readUInt32LE(32);
  const size = bytes.readUInt16LE(46);
  const count = bytes.readUInt16LE(48);
  if (size !== 40 || !count) throw new Error('Unsupported ELF section table');
  range(offset, size * count);
  const sections = Array.from({ length: count }, (_, index) => {
    const start = offset + index * size;
    return { type: bytes.readUInt32LE(start + 4), address: bytes.readUInt32LE(start + 12),
      offset: bytes.readUInt32LE(start + 16), size: bytes.readUInt32LE(start + 20),
      link: bytes.readUInt32LE(start + 24), entrySize: bytes.readUInt32LE(start + 36) };
  });
  function cstring(data, start, limit = data.length) {
    if (start < 0 || start >= data.length) throw new Error('ELF string offset outside table');
    const end = data.indexOf(0, start);
    if (end < 0 || end >= Math.min(data.length, limit)) throw new Error('Unterminated ELF string');
    return data.subarray(start, end).toString('utf8');
  }
  const relocations = new Map();
  function relocation(address, info) {
    if (relocations.has(address)) throw new Error('Duplicate ELF relocation offset');
    relocations.set(address, { type: info & 255, symbol: info >>> 8 });
  }
  for (const section of sections) {
    if (section.type === 9) {
      if (section.entrySize !== 8 || section.size % 8) throw new Error('Malformed ARM REL section');
      const data = range(section.offset, section.size);
      for (let i = 0; i < data.length; i += 8) relocation(data.readUInt32LE(i), data.readUInt32LE(i + 4));
    } else if ([19, 0x6fffff00].includes(section.type)) {
      if (section.entrySize !== 4 || section.size % 4) throw new Error('Malformed ARM RELR section');
      const data = range(section.offset, section.size);
      let next = null;
      for (let i = 0; i < data.length; i += 4) {
        const word = data.readUInt32LE(i);
        if (!(word & 1)) {
          relocation(word, 23);
          next = word + 4;
        } else {
          if (next === null) throw new Error('RELR bitmap without base address');
          for (let bit = 1; bit < 32; ++bit) if ((word >>> bit) & 1) {
            if (next + (bit - 1) * 4 > 0xffffffff) throw new Error('RELR offset exceeds ARM32 address space');
            relocation(next + (bit - 1) * 4, 23);
          }
          next += 31 * 4;
        }
      }
    } else if (section.type === 0x60000001) {
      const data = range(section.offset, section.size);
      if (data.subarray(0, 4).toString() !== 'APS2') throw new Error('Unsupported packed Android REL format');
      let cursor = 4;
      function sleb() {
        let value = 0n;
        let shift = 0n;
        let byte;
        do {
          if (cursor >= data.length || shift > 35n) throw new Error('Truncated or oversized Android relocation');
          byte = data[cursor++];
          value |= BigInt(byte & 127) << shift;
          shift += 7n;
        } while (byte & 128);
        if (byte & 64) value -= 1n << shift;
        const result = Number(value);
        if (!Number.isSafeInteger(result)) throw new Error('Invalid Android relocation integer');
        return result;
      }
      const total = sleb();
      let address = sleb();
      let done = 0;
      if (total < 0 || total > 1000000) throw new Error('Invalid packed relocation count');
      while (done < total) {
        const groupSize = sleb();
        const flags = sleb();
        if (groupSize <= 0 || done + groupSize > total || flags < 0 || flags & ~3) {
          throw new Error('Unsupported packed ARM REL group');
        }
        const delta = flags & 2 ? sleb() : null;
        const info = flags & 1 ? sleb() : null;
        for (let i = 0; i < groupSize; ++i) {
          address += delta ?? sleb();
          const currentInfo = info ?? sleb();
          if (address < 0 || address > 0xffffffff || currentInfo < 0 || currentInfo > 0xffffffff) {
            throw new Error('ARM relocation outside 32-bit range');
          }
          relocation(address, currentInfo);
        }
        done += groupSize;
      }
      if (cursor !== data.length) throw new Error('Trailing packed relocation data');
    }
  }
  function virtualRange(address, length) {
    const section = sections.find(item => item.type !== 8 && address >= item.address
      && address + length <= item.address + item.size);
    if (!section) throw new Error('ELF pointer does not reference file-backed data');
    return range(section.offset + address - section.address, length);
  }
  const symbols = [];
  for (const section of sections.filter(item => item.type === 11)) {
    if (section.entrySize !== 16 || section.size % 16 || sections[section.link]?.type !== 3) {
      throw new Error('Unsupported ELF dynamic symbol table');
    }
    const strings = sections[section.link];
    const strtab = range(strings.offset, strings.size);
    const data = range(section.offset, section.size);
    for (let i = 0; i < data.length; i += 16) {
      const name = cstring(strtab, data.readUInt32LE(i));
      if (!names.includes(name)) continue;
      const address = data.readUInt32LE(i + 4);
      const width = data.readUInt32LE(i + 8);
      if (width !== 4 || data[i + 12] !== 0x11 || data.readUInt16LE(i + 14) === 0) {
        throw new Error(`Expected a defined global pointer object: ${name}`);
      }
      const fixup = relocations.get(address);
      if (fixup?.type !== 23 || fixup.symbol !== 0) {
        throw new Error(`Expected R_ARM_RELATIVE pointer: ${name}, address=${address}, relocation=${JSON.stringify(fixup)}`);
      }
      const pointer = virtualRange(address, 4).readUInt32LE(0);
      let text = '';
      for (let index = 0; index < 256; ++index) {
        const byte = virtualRange(pointer + index, 1)[0];
        if (!byte) break;
        text += String.fromCharCode(byte);
        if (index === 255) throw new Error('Unterminated MIME constant');
      }
      if (!/^(audio|video|application)\/[a-z0-9.+_-]+$/i.test(text)) throw new Error(`Unexpected MIME value for ${name}`);
      symbols.push({ name, value: text, pointerBytes: width, address, stringAddress: pointer });
    }
  }
  if (new Set(symbols.map(item => item.name)).size !== names.length || symbols.length !== names.length) {
    throw new Error('Missing or duplicate requested MIME symbols');
  }
  return symbols.sort((a, b) => a.name.localeCompare(b.name));
}
