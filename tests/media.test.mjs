import assert from 'node:assert/strict';
import test from 'node:test';
import { mediaConstants } from '../scripts/media-constants.mjs';

function fixture(packed = false) {
  const bytes = Buffer.alloc(512);
  bytes.write('7f454c460101', 'hex');
  bytes.writeUInt16LE(3, 16);
  bytes.writeUInt16LE(40, 18);
  bytes.writeUInt32LE(52, 32);
  bytes.writeUInt16LE(40, 46);
  bytes.writeUInt16LE(5, 48);
  const section = (index, type, address, offset, size, link = 0, entrySize = 0) => {
    const base = 52 + index * 40;
    for (const [position, value] of [[4, type], [12, address], [16, offset], [20, size], [24, link], [36, entrySize]]) {
      bytes.writeUInt32LE(value, base + position);
    }
  };
  section(1, 3, 0, 252, 32);
  bytes.write('\0mime_symbol\0', 252);
  section(2, 11, 0, 284, 32, 1, 16);
  bytes.writeUInt32LE(1, 300);
  bytes.writeUInt32LE(0x1000, 304);
  bytes.writeUInt32LE(4, 308);
  bytes[312] = 0x11;
  bytes.writeUInt16LE(3, 314);
  section(3, 1, 0x1000, 316, 64);
  bytes.writeUInt32LE(0x1004, 316);
  bytes.write('audio/x-test\0', 320);
  if (packed) {
    const rel = Buffer.from([65, 80, 83, 50, 1, 0, 1, 3, 0x80, 0x20, 23]);
    section(4, 0x60000001, 0, 380, rel.length);
    rel.copy(bytes, 380);
  } else {
    section(4, 9, 0, 380, 8, 0, 8);
    bytes.writeUInt32LE(0x1000, 380);
    bytes.writeUInt32LE(23, 384);
  }
  return bytes;
}

test('MIME pointers are read from normal and Android packed relative relocations', () => {
  for (const packed of [false, true]) {
    const result = mediaConstants(fixture(packed), ['mime_symbol']);
    assert.equal(result[0].value, 'audio/x-test');
    assert.equal(result[0].pointerBytes, 4);
  }
});

test('MIME extraction accepts Android RELR address and bitmap encodings', () => {
  for (const bitmap of [false, true]) {
    const bytes = fixture();
    const section = 52 + 4 * 40;
    bytes.writeUInt32LE(0x6fffff00, section + 4);
    bytes.writeUInt32LE(bitmap ? 8 : 4, section + 20);
    bytes.writeUInt32LE(4, section + 36);
    bytes.writeUInt32LE(bitmap ? 0x0ffc : 0x1000, 380);
    if (bitmap) bytes.writeUInt32LE(3, 384);
    assert.equal(mediaConstants(bytes, ['mime_symbol'])[0].value, 'audio/x-test');
  }
});

test('MIME extraction rejects nonrelative pointers, wrong object sizes, missing symbols and truncated relocations', () => {
  const wrongRel = fixture();
  wrongRel.writeUInt32LE(2, 384);
  assert.throws(() => mediaConstants(wrongRel, ['mime_symbol']), /R_ARM_RELATIVE/);
  const wrongSize = fixture();
  wrongSize.writeUInt32LE(8, 308);
  assert.throws(() => mediaConstants(wrongSize, ['mime_symbol']), /pointer object/);
  assert.throws(() => mediaConstants(fixture(), ['absent_symbol']), /Missing/);
  assert.throws(() => mediaConstants(fixture(true).subarray(0, 390), ['mime_symbol']), /Truncated/);
});
