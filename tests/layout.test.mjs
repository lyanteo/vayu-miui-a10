import assert from 'node:assert/strict';
import test from 'node:test';
import { bootHeader, cpioEntries } from '../scripts/layout-audit.mjs';

test('boot inspection computes aligned ramdisk offsets and rejects truncated images', () => {
  const bytes = Buffer.alloc(12288);
  bytes.write('ANDROID!');
  bytes.writeUInt32LE(3000, 8);
  bytes.writeUInt32LE(128, 16);
  bytes.writeUInt32LE(4096, 36);
  bytes.writeUInt32LE(2, 40);
  const result = bootHeader(bytes);
  assert.equal(result.ramdiskOffset, 8192);
  assert.equal(result.headerVersion, 2);
  assert.throws(() => bootHeader(bytes.subarray(0, 8200)), /Truncated/);
  bytes.writeUInt32LE(3, 36);
  assert.throws(() => bootHeader(bytes), /page size/);
});

function entry(name, contents) {
  const data = Buffer.from(contents);
  const fields = [1, 0o100644, 0, 0, 1, 0, data.length, 0, 0, 0, 0, name.length + 1, 0];
  const header = Buffer.from('070701' + fields.map(value => value.toString(16).padStart(8, '0')).join(''));
  const before = Buffer.concat([header, Buffer.from(name + '\0')]);
  const padded = Buffer.concat([before, Buffer.alloc((4 - before.length % 4) % 4), data]);
  return Buffer.concat([padded, Buffer.alloc((4 - padded.length % 4) % 4)]);
}

test('ramdisk inventory reads aligned CPIO records and rejects unsafe or truncated entries', () => {
  const bytes = Buffer.concat([entry('first_stage_ramdisk/fstab.qcom', 'fstab'), entry('TRAILER!!!', '')]);
  const records = cpioEntries(bytes);
  assert.equal(records[0].bytes.toString(), 'fstab');
  assert.equal(records.length, 1);
  assert.throws(() => cpioEntries(bytes.subarray(0, 120)), /Truncated/);
  assert.throws(() => cpioEntries(entry('../fstab', 'bad')), /Unsafe/);
});
