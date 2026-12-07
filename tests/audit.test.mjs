import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import test from 'node:test';
import { checkChecksum, convertDat, parseTransferList } from '../scripts/audit.mjs';

test('full OTA reconstruction preserves ordered data and zeroed gaps', () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'vayu-a10-test-'));
  try {
    const dat = path.join(directory, 'vendor.dat');
    const image = path.join(directory, 'vendor.img');
    fs.writeFileSync(dat, Buffer.concat([Buffer.alloc(4096, 0x41), Buffer.alloc(4096, 0x42)]));
    convertDat('4\n4\n0\n0\nnew 4,1,2,3,4\nzero 2,1,2\n', dat, image);
    const result = fs.readFileSync(image);
    assert.equal(result.length, 4 * 4096);
    assert.deepEqual(result.subarray(0, 3 * 4096), Buffer.alloc(3 * 4096));
    assert.deepEqual(result.subarray(3 * 4096), Buffer.alloc(4096, 0x42));
    assert.throws(() => convertDat('4\n1\n0\n0\nnew 2,0,1\n', dat, image), /length/);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('incremental commands and oversized ranges are rejected', () => {
  assert.throws(() => parseTransferList('4\n1\n0\n0\nmove abc 2,0,1\n'), /FULL/);
  assert.throws(() => parseTransferList('4\n1\n0\n0\nnew 2,0,999999999\n'), /oversized/);
  assert.throws(() => parseTransferList('4\n1\n0\n0\nnew 4,0,1\n'), /count/);
});

test('a mismatching ROM checksum blocks inspection', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'vayu-a10-checksum-'));
  try {
    const filename = path.join(directory, 'rom.zip');
    const bytes = Buffer.from('not a ROM');
    fs.writeFileSync(filename, bytes);
    await assert.rejects(checkChecksum(filename, '0'.repeat(32)), /Checksum mismatch/);
    const md5 = createHash('md5').update(bytes).digest('hex');
    const result = await checkChecksum(filename, md5);
    assert.equal(result.sha256, createHash('sha256').update(bytes).digest('hex'));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
