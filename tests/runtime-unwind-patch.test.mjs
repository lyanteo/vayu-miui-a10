import { test } from 'node:test';
import assert from 'node:assert/strict';
import { addDynamicNeededInPlace, validateCxxMemoryLayout, validateCxxUnwindPatch } from '../scripts/runtime-unwind-patch.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

test('C++ unwind attachment preserves versioned ABI and dependency order and requires the correct bridge exports', () => {
  const before = { abi: 'ELF32-machine40', soname: 'libc++.so', needed: ['libc.so', 'libdl.so'],
    versionedImports: [{ name: '_Unwind_Resume', version: 'LIBC_R' }], versionedExports: [{ name: '__cxa_throw', version: null, default: true }] };
  const after = { ...before, needed: ['libvayu_unwind_compat.so', ...before.needed] };
  const bridge = { abi: before.abi, soname: 'libvayu_unwind_compat.so', versionedExports: [{ name: '_Unwind_Resume', version: 'LIBC_R', default: true }] };
  assert.deepEqual(validateCxxUnwindPatch(before, after, bridge), before.versionedImports);
  assert.throws(() => validateCxxUnwindPatch(before, { ...after, needed: [...after.needed].reverse() }, bridge), /dependency/);
  assert.throws(() => validateCxxUnwindPatch(before, { ...after, versionedImports: [] }, bridge), /versionedImports/);
  assert.throws(() => validateCxxUnwindPatch(before, after, { ...bridge, abi: 'ELF64-machine183' }), /ABI/);
  assert.throws(() => validateCxxUnwindPatch(before, after, { ...bridge, versionedExports: [{ name: '_Unwind_Resume', version: 'LIBC' }] }), /exports/);
});

function runtimeFixture(wide, unalignedTail = false) {
  const bytes = Buffer.alloc(0x800);
  bytes.write('7f454c46', 0, 'hex');
  bytes[4] = wide ? 2 : 1;
  bytes[5] = 1;
  bytes.writeUInt16LE(3, 16);
  const write = (offset, value) => wide ? bytes.writeBigUInt64LE(BigInt(value), offset) : bytes.writeUInt32LE(value, offset);
  const phoff = wide ? 64 : 52;
  const phsize = wide ? 56 : 32;
  const shsize = wide ? 64 : 40;
  const entrySize = wide ? 16 : 8;
  write(wide ? 32 : 28, phoff);
  write(wide ? 40 : 32, 0x600);
  bytes.writeUInt16LE(phsize, wide ? 54 : 42);
  bytes.writeUInt16LE(3, wide ? 56 : 44);
  bytes.writeUInt16LE(shsize, wide ? 58 : 46);
  bytes.writeUInt16LE(6, wide ? 60 : 48);
  bytes.writeUInt16LE(4, wide ? 62 : 50);
  const program = (index, type, offset, address, fileSize, memorySize, flags) => {
    const start = phoff + index * phsize;
    bytes.writeUInt32LE(type, start + 4);
    bytes.writeUInt32LE(type, start);
    bytes.writeUInt32LE(flags, start + (wide ? 4 : 24));
    write(start + (wide ? 8 : 4), offset);
    write(start + (wide ? 16 : 8), address);
    write(start + (wide ? 24 : 12), address);
    write(start + (wide ? 32 : 16), fileSize);
    write(start + (wide ? 40 : 20), memorySize);
    write(start + (wide ? 48 : 28), 0x100);
  };
  program(0, 1, 0, 0, 0x280, 0x280, 4);
  const tail = unalignedTail ? 0x381 : 0x380;
  program(1, 1, 0x300, 0x1300, tail - 0x300, 0x180, 6);
  program(2, 2, 0x300, 0x1300, 4 * entrySize, 4 * entrySize, 6);
  for (const [index, [tag, value]] of [[1, 1], [5, 0x200], [10, 9], [0, 0]].entries()) {
    write(0x300 + index * entrySize, tag);
    write(0x300 + index * entrySize + entrySize / 2, value);
  }
  bytes.fill(0x9c, 0x300 + 4 * entrySize, tail); // live GOT/data immediately follows .dynamic
  bytes.fill(0xad, tail, 0x400); // file-only debug bytes overlap the BSS file offsets
  bytes.write('\0libc.so\0', 0x200);
  const names = '\0.dynamic\0.dynstr\0.bss\0.shstrtab\0.debug\0';
  bytes.write(names, 0x400);
  const section = (index, name, type, flags, address, offset, size) => {
    const start = 0x600 + index * shsize;
    bytes.writeUInt32LE(names.indexOf(name), start);
    bytes.writeUInt32LE(type, start + 4);
    write(start + 8, flags);
    write(start + (wide ? 16 : 12), address);
    write(start + (wide ? 24 : 16), offset);
    write(start + (wide ? 32 : 20), size);
  };
  section(1, '.dynamic', 6, 3, 0x1300, 0x300, 4 * entrySize);
  section(2, '.dynstr', 3, 2, 0x200, 0x200, 9);
  section(3, '.bss', 8, 3, 0x1000 + tail, tail, 0x480 - tail);
  section(4, '.shstrtab', 3, 0, 0, 0x400, names.length);
  section(5, '.debug', 1, 0, 0, tail, 0x400 - tail);
  return { bytes, entrySize, shsize, tail };
}

for (const wide of [false, true]) for (const unalignedTail of [false, true]) test(`ELF${wide ? 64 : 32} DT_NEEDED relocation preserves GOT, BSS and section alignment with ${unalignedTail ? 'unaligned' : 'aligned'} file tail`, () => {
  const { bytes, entrySize, shsize, tail } = runtimeFixture(wide, unalignedTail);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'vayu-cxx-patch-'));
  try {
    const filename = path.join(directory, 'libc++.so');
    fs.writeFileSync(filename, bytes);
    const result = addDynamicNeededInPlace(filename, 'libvayu_unwind_compat.so');
    assert.deepEqual(result, { loadedDataPreserved: true, zeroFillPreserved: true });
    const patched = fs.readFileSync(filename);
    const read = offset => wide ? Number(patched.readBigUInt64LE(offset)) : patched.readUInt32LE(offset);
    const shoff = read(wide ? 40 : 32);
    assert.equal(shoff % (wide ? 8 : 4), 0);
    assert.ok(shoff + 6 * shsize <= patched.length);
    const dynamic = 0x800;
    const strings = dynamic + 5 * entrySize;
    const stringSize = 9 + Buffer.byteLength('libvayu_unwind_compat.so\0');
    assert.equal(read(dynamic), 1);
    assert.equal(read(dynamic + entrySize / 2), 9);
    assert.equal(read(dynamic + entrySize), 1);
    assert.equal(read(dynamic + 2 * entrySize), 5);
    assert.equal(read(dynamic + 2 * entrySize + entrySize / 2), strings + 0x1000);
    assert.equal(read(dynamic + 3 * entrySize + entrySize / 2), stringSize);
    assert.equal(read(dynamic + 4 * entrySize), 0);
    assert.equal(patched.subarray(strings + 9, strings + stringSize).toString(), 'libvayu_unwind_compat.so\0');
    assert.deepEqual(patched.subarray(0x300, tail), bytes.subarray(0x300, tail));
    assert.ok(patched.subarray(tail, 0x480).every(byte => byte === 0));
    assert.equal(read(shoff + shsize + (wide ? 24 : 16)), dynamic);
    assert.equal(read(shoff + shsize + (wide ? 32 : 20)), 5 * entrySize);
    assert.equal(read(shoff + 2 * shsize + (wide ? 24 : 16)), strings);
    const debug = read(shoff + 5 * shsize + (wide ? 24 : 16));
    assert.deepEqual(patched.subarray(debug, debug + 0x400 - tail), bytes.subarray(tail, 0x400));
    const badGot = Buffer.from(patched);
    badGot[0x37f] ^= 1;
    assert.throws(() => validateCxxMemoryLayout(bytes, badGot), /loaded data changed/);
    const badBss = Buffer.from(patched);
    badBss[tail] = 1;
    assert.throws(() => validateCxxMemoryLayout(bytes, badBss), /zero-filled memory changed/);
    const badSections = Buffer.from(patched);
    if (wide) badSections.writeBigUInt64LE(BigInt(shoff + 1), 40);
    else badSections.writeUInt32LE(shoff + 1, 32);
    assert.throws(() => validateCxxMemoryLayout(bytes, badSections), /section headers/);
    assert.throws(() => addDynamicNeededInPlace(filename, 'libvayu_unwind_compat.so'), /already present/);
    assert.deepEqual(fs.readFileSync(filename), patched);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
