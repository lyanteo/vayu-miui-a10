import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const METADATA_FILES = ['source.json', 'zip-entries.txt', 'ota-metadata.txt', 'vendor.transfer.list'];

export function extractorKey() {
  const scripts = path.dirname(fileURLToPath(import.meta.url));
  const hash = createHash('sha256');
  for (const name of ['audit.mjs', 'cache.mjs']) hash.update(fs.readFileSync(path.join(scripts, name)));
  return hash.digest('hex');
}

export function workflowOutput(name, value) {
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
}

export async function fileHash(filename, algorithm = 'sha256') {
  const hash = createHash(algorithm);
  for await (const chunk of fs.createReadStream(filename)) hash.update(chunk);
  return hash.digest('hex');
}

export async function checkChecksum(filename, expected) {
  const md5 = createHash('md5');
  const sha256 = createHash('sha256');
  for await (const chunk of fs.createReadStream(filename)) {
    md5.update(chunk);
    sha256.update(chunk);
  }
  const actual = md5.digest('hex');
  if (actual !== expected) throw new Error(`Checksum mismatch: expected ${expected}, got ${actual}`);
  return { md5: actual, sha256: sha256.digest('hex') };
}

export async function getRomArchive(cacheRoot, rom, fetchArchive) {
  if (!/^[a-f0-9]{32}$/.test(rom.md5)) throw new Error('Invalid ROM checksum');
  const directory = path.join(cacheRoot, 'roms');
  fs.mkdirSync(directory, { recursive: true });
  const archive = path.join(directory, `${rom.md5}.zip`);
  if (fs.existsSync(archive)) {
    try {
      const checksum = await checkChecksum(archive, rom.md5);
      return { archive, checksum, reused: true };
    } catch {
      console.log(`Ignoring invalid ZIP cache for ${rom.device}`);
      fs.rmSync(archive, { force: true });
    }
  }
  const partial = `${archive}.partial`;
  try {
    await fetchArchive(partial);
    const checksum = await checkChecksum(partial, rom.md5);
    fs.renameSync(partial, archive);
    return { archive, checksum, reused: false };
  } finally {
    fs.rmSync(partial, { force: true });
    fs.rmSync(`${partial}.aria2`, { force: true });
  }
}

export function vendorCacheDirectory(cacheRoot, rom, key) {
  if (!/^[a-f0-9]{32}$/.test(rom.md5) || !/^[a-f0-9]{64}$/.test(key)) {
    throw new Error('Invalid vendor cache identity');
  }
  return path.join(cacheRoot, 'vendor', rom.md5, key);
}

export async function readVendorCache(directory, rom, key) {
  try {
    const ready = JSON.parse(fs.readFileSync(path.join(directory, 'ready.json'), 'utf8'));
    if (ready.md5 !== rom.md5 || ready.extractor !== key || ready.schema !== 1) return null;
    const image = path.join(directory, 'vendor.img');
    if (await fileHash(image) !== ready.sha256) return null;
    const metadata = path.join(directory, 'metadata');
    for (const name of ['source.json', 'zip-entries.txt', 'vendor.transfer.list']) {
      if (!fs.statSync(path.join(metadata, name)).isFile()) return null;
    }
    return { image, metadata };
  } catch {
    return null;
  }
}

export function copyMetadata(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const name of METADATA_FILES) {
    const source = path.join(from, name);
    if (fs.existsSync(source)) fs.copyFileSync(source, path.join(to, name));
  }
}

export async function saveVendorCache(directory, rom, key, image, reportDirectory) {
  fs.mkdirSync(directory, { recursive: true });
  const marker = path.join(directory, 'ready.json');
  fs.rmSync(marker, { force: true });
  const sha256 = await fileHash(image);
  const destination = path.join(directory, 'vendor.img');
  try {
    fs.renameSync(image, destination);
  } catch (error) {
    if (error.code !== 'EXDEV') throw error;
    fs.copyFileSync(image, destination);
    fs.unlinkSync(image);
  }
  copyMetadata(reportDirectory, path.join(directory, 'metadata'));
  // Write the completion marker last; interrupted extraction cannot become a hit.
  fs.writeFileSync(`${marker}.partial`, JSON.stringify({ schema: 1, md5: rom.md5, extractor: key, sha256 }));
  fs.renameSync(`${marker}.partial`, marker);
}
