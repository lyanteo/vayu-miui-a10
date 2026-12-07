import assert from 'node:assert/strict';
import test from 'node:test';
import { exposeUnwindSymbols } from '../scripts/unwind-exports.mjs';

function fixture(wide) {
  const bytes = Buffer.alloc(1024);
  bytes.write('7f454c46', 'hex');
  bytes[4] = wide ? 2 : 1;
  bytes[5] = 1;
  bytes.writeUInt16LE(1, 16);
  const integer = (offset, value) => wide ? bytes.writeBigUInt64LE(BigInt(value), offset) : bytes.writeUInt32LE(value, offset);
  const table = wide ? 64 : 52;
  const stride = wide ? 64 : 40;
  integer(wide ? 40 : 32, table);
  bytes.writeUInt16LE(stride, wide ? 58 : 46);
  bytes.writeUInt16LE(3, wide ? 60 : 48);
  const strings = '\0_Unwind_Resume\0internal_helper\0';
  const section = (index, type, offset, size, link, entrySize) => {
    const start = table + index * stride;
    bytes.writeUInt32LE(type, start + 4);
    integer(start + (wide ? 24 : 16), offset);
    integer(start + (wide ? 32 : 20), size);
    bytes.writeUInt32LE(link, start + (wide ? 40 : 24));
    integer(start + (wide ? 56 : 36), entrySize);
  };
  section(1, 3, 300, strings.length, 0, 0);
  bytes.write(strings, 300);
  const symbolSize = wide ? 24 : 16;
  section(2, 2, 400, symbolSize * 3, 1, symbolSize);
  for (const [index, name] of [[1, 1], [2, 16]]) {
    const start = 400 + index * symbolSize;
    bytes.writeUInt32LE(name, start);
    bytes[start + (wide ? 4 : 12)] = 0x12;
    bytes[start + (wide ? 5 : 13)] = 2;
    bytes.writeUInt16LE(1, start + (wide ? 6 : 14));
  }
  return { bytes, visibility: 400 + symbolSize + (wide ? 5 : 13), internal: 400 + 2 * symbolSize + (wide ? 5 : 13) };
}

test('only unwind visibility changes in an independent ARM32 or ARM64 object copy', () => {
  for (const wide of [false, true]) {
    const { bytes, visibility, internal } = fixture(wide);
    const result = exposeUnwindSymbols(bytes);
    assert.deepEqual(result.exports, ['_Unwind_Resume']);
    assert.equal(bytes[visibility], 2);
    assert.equal(result.bytes[visibility], 0);
    assert.equal(result.bytes[internal], 2);
    const differences = [...bytes.keys()].filter(index => bytes[index] !== result.bytes[index]);
    assert.deepEqual(differences, [visibility]);
  }
});
