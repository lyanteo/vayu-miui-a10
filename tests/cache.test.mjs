import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import test from 'node:test';
import { getRomArchive, readVendorCache, saveVendorCache, vendorCacheDirectory } from '../scripts/cache.mjs';

test('verified ZIPs survive runs and corrupt or incomplete downloads cannot become hits', async () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vayu-rom-cache-test-'));
  try {
    const bytes = Buffer.from('small ROM fixture');
    const rom = { device: 'fixture', md5: createHash('md5').update(bytes).digest('hex') };
    let downloads = 0;
    const fetchArchive = async filename => { downloads++; fs.writeFileSync(filename, bytes); };
    const first = await getRomArchive(root, rom, fetchArchive);
    assert.equal(first.reused, false);
    const second = await getRomArchive(root, rom, fetchArchive);
    assert.equal(second.reused, true);
    assert.equal(downloads, 1);
    fs.writeFileSync(second.archive, 'damaged');
    const repaired = await getRomArchive(root, rom, fetchArchive);
    assert.equal(repaired.reused, false);
    assert.equal(downloads, 2);
    fs.unlinkSync(repaired.archive);
    await assert.rejects(getRomArchive(root, rom, async filename => {
      fs.writeFileSync(filename, 'partial download');
      throw new Error('connection interrupted');
    }), /interrupted/);
    assert.equal(fs.existsSync(repaired.archive), false);
    assert.equal(fs.existsSync(`${repaired.archive}.partial`), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('vendor cache requires the exact ROM, extractor, completed metadata and intact image', async () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vayu-vendor-cache-test-'));
  try {
    const rom = { md5: 'a'.repeat(32) };
    const key = 'b'.repeat(64);
    const directory = vendorCacheDirectory(root, rom, key);
    const reports = path.join(root, 'reports');
    fs.mkdirSync(reports);
    for (const name of ['source.json', 'zip-entries.txt', 'vendor.transfer.list']) {
      fs.writeFileSync(path.join(reports, name), 'fixture');
    }
    const image = path.join(root, 'image.img');
    fs.writeFileSync(image, Buffer.alloc(4096, 0x42));
    assert.equal(await readVendorCache(directory, rom, key), null);
    await saveVendorCache(directory, rom, key, image, reports);
    const cached = await readVendorCache(directory, rom, key);
    assert.ok(cached);
    assert.equal(await readVendorCache(directory, { md5: 'c'.repeat(32) }, key), null);
    assert.equal(await readVendorCache(directory, rom, 'd'.repeat(64)), null);
    fs.unlinkSync(path.join(cached.metadata, 'vendor.transfer.list'));
    assert.equal(await readVendorCache(directory, rom, key), null);
    fs.writeFileSync(path.join(cached.metadata, 'vendor.transfer.list'), 'fixture');
    fs.writeFileSync(cached.image, 'corrupt image');
    assert.equal(await readVendorCache(directory, rom, key), null);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
