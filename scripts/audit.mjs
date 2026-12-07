import { spawn, execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { pipeline } from 'node:stream/promises';
import { createBrotliDecompress } from 'node:zlib';
import { checkChecksum, copyMetadata, extractorKey, getRomArchive, readVendorCache,
  saveVendorCache, vendorCacheDirectory, workflowOutput } from './cache.mjs';
export { checkChecksum } from './cache.mjs';

const BLOCK = 4096;
const MAX_BLOCKS = 1024 * 1024; // This inspector handles vendor images up to 4 GiB.

export function parseTransferList(text) {
  const lines = text.trim().split(/\r?\n/);
  const version = Number(lines[0]);
  if (![1, 2, 3, 4].includes(version)) throw new Error('Unknown transfer-list version');
  const commands = [];
  for (const line of lines.slice(version === 1 ? 2 : 4)) {
    if (!line.trim()) continue;
    const [kind, encoded, extra] = line.trim().split(/\s+/);
    if (!['new', 'zero', 'erase'].includes(kind) || extra || !encoded) {
      throw new Error(`Unsupported transfer command: ${kind}; use a FULL recovery ZIP`);
    }
    const numbers = encoded.split(',').map(Number);
    const count = numbers.shift();
    if (count !== numbers.length || count < 2 || count % 2 !== 0) {
      throw new Error('Invalid block range count');
    }
    const ranges = [];
    for (let i = 0; i < numbers.length; i += 2) {
      const [start, end] = numbers.slice(i, i + 2);
      if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)
          || start < 0 || end <= start || end > MAX_BLOCKS) {
        throw new Error('Invalid or oversized vendor block range');
      }
      ranges.push([start, end]);
    }
    commands.push({ kind, ranges });
  }
  if (!commands.some(command => command.kind === 'new')) {
    throw new Error('Transfer list has no new blocks');
  }
  return commands;
}

export function convertDat(transferText, datPath, imagePath) {
  const commands = parseTransferList(transferText);
  const newBytes = commands.filter(command => command.kind === 'new')
    .flatMap(command => command.ranges)
    .reduce((sum, [start, end]) => sum + (end - start) * BLOCK, 0);
  if (fs.statSync(datPath).size !== newBytes) {
    throw new Error('Vendor data length does not match the transfer list');
  }
  const blocks = Math.max(...commands.flatMap(command => command.ranges.map(range => range[1])));
  const input = fs.openSync(datPath, 'r');
  const output = fs.openSync(imagePath, 'w');
  const buffer = Buffer.alloc(1024 * 1024);
  let sourceOffset = 0;
  try {
    fs.ftruncateSync(output, blocks * BLOCK);
    // erase/zero ranges are already zero in the newly created sparse file.
    // Process them in order too, in case a list overwrites a previously new range.
    for (const { kind, ranges } of commands) {
      for (const [start, end] of ranges) {
        let position = start * BLOCK;
        while (position < end * BLOCK) {
          const length = Math.min(buffer.length, end * BLOCK - position);
          if (kind === 'new') {
            const read = fs.readSync(input, buffer, 0, length, sourceOffset);
            if (read !== length) throw new Error('Truncated vendor data');
            sourceOffset += length;
          } else {
            buffer.fill(0, 0, length);
          }
          let written = 0;
          while (written < length) {
            const count = fs.writeSync(output, buffer, written, length - written, position + written);
            if (!count) throw new Error('Unable to write vendor image');
            written += count;
          }
          position += length;
        }
      }
    }
  } finally {
    fs.closeSync(input);
    fs.closeSync(output);
  }
}

async function download(rom, destination) {
  const override = process.env[`${rom.role.toUpperCase()}_URL`]?.trim();
  const urls = override ? [override] : [
    `https://bigota.d.miui.com/${rom.version}/${rom.filename}`,
    `https://bn.d.miui.com/${rom.version}/${rom.filename}`,
  ];
  for (const [index, url] of urls.entries()) {
    if (new URL(url).protocol !== 'https:') throw new Error('ROM URL must use HTTPS');
    console.log(`Downloading ${rom.device} on the runner, source ${index + 1}`);
    try {
      execFileSync('aria2c', ['--continue=true', '--max-connection-per-server=8', '--split=8',
        '--min-split-size=4M', '--max-tries=3', '--retry-wait=5', '--connect-timeout=20',
        '--timeout=60', '--lowest-speed-limit=64K', '--stop=1500', '--file-allocation=none',
        '--auto-file-renaming=false', '--allow-overwrite=true', '--check-integrity=true',
        `--checksum=md5=${rom.md5}`, '--enable-color=false', '--show-console-readout=false',
        '--summary-interval=30', '--dir', path.dirname(destination), '--out', path.basename(destination),
        url], { stdio: 'inherit', timeout: 1530000, killSignal: 'SIGTERM' });
      return await checkChecksum(destination, rom.md5);
    } catch (error) {
      // Keep aria2's partial file and piece map so retries or another mirror can resume.
      if (index === urls.length - 1) {
        throw new Error(`Download/checksum failed for ${rom.device}. If Xiaomi returns 403, supply a direct mirror of the SAME ZIP. ${error.message}`);
      }
    }
  }
}

function zipText(archive, member) {
  return execFileSync('unzip', ['-p', archive, member], {
    encoding: 'utf8', maxBuffer: 4 * 1024 * 1024,
  });
}

async function extractDat(archive, member, destination) {
  const child = spawn('unzip', ['-p', archive, member], { stdio: ['ignore', 'pipe', 'inherit'] });
  const closed = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', code => code === 0 ? resolve() : reject(new Error(`unzip exited ${code}`)));
  });
  const streams = [child.stdout];
  if (member.endsWith('.br')) streams.push(createBrotliDecompress());
  streams.push(fs.createWriteStream(destination));
  const results = await Promise.allSettled([pipeline(...streams), closed]);
  const failure = results.find(result => result.status === 'rejected');
  if (failure) throw failure.reason;
}

function inspectImage(image, directory) {
  const read = command => execFileSync('debugfs', ['-R', command, image], {
    encoding: 'utf8', maxBuffer: 4 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const properties = [];
  for (const name of ['/build.prop', '/default.prop', '/etc/prop.default']) {
    const text = read(`cat ${name}`);
    if (text.trim()) {
      fs.writeFileSync(path.join(directory, path.basename(name)), text);
      properties.push(text);
    }
  }
  if (!properties.length) throw new Error('Unable to read vendor properties; image format needs inspection');
  const vintf = path.join(directory, 'vintf');
  fs.mkdirSync(vintf, { recursive: true });
  if (/["\\\n\r]/.test(vintf)) throw new Error('Unsupported report directory name');
  read(`rdump /etc/vintf "${vintf}"`);
  for (const name of ['/manifest.xml', '/compatibility_matrix.xml']) {
    const text = read(`cat ${name}`);
    if (text.trim()) fs.writeFileSync(path.join(directory, path.basename(name)), text);
  }
  for (const [label, command] of [
    ['hal-32', 'ls -p /lib/hw'], ['hal-64', 'ls -p /lib64/hw'],
    ['hal-services', 'ls -p /bin/hw'], ['init-services', 'ls -p /etc/init'],
    ['selinux-files', 'ls -p /etc/selinux'],
  ]) {
    fs.writeFileSync(path.join(directory, `${label}.txt`), read(command));
  }
  const selected = properties.join('\n').split('\n').filter(line =>
    /^(ro\.(vndk\.|vendor\.(build\.|api_level)|board\.|product\.|build\.version)|ro\.treble\.)/.test(line));
  return selected;
}

async function inspectRom(rom, reportRoot, cacheRoot, key) {
  const directory = path.join(reportRoot, `${rom.role}-${rom.device}`);
  fs.mkdirSync(directory, { recursive: true });
  const vendorDirectory = vendorCacheDirectory(cacheRoot, rom, key);
  const cached = await readVendorCache(vendorDirectory, rom, key);
  if (cached) {
    console.log(`Vendor cache hit for ${rom.device}; skipping ROM download and extraction`);
    copyMetadata(cached.metadata, directory);
    const properties = inspectImage(cached.image, directory);
    workflowOutput(`${rom.role}_vendor_ready`, 'true');
    return { properties, source: 'vendor cache (download and extraction skipped)' };
  }
  const temporary = fs.mkdtempSync(path.join(tmpdir(), 'vayu-a10-'));
  try {
    const { archive, checksum, reused } = await getRomArchive(cacheRoot, rom, destination => download(rom, destination));
    workflowOutput(`${rom.role}_rom_ready`, 'true');
    console.log(`${rom.device}: ${reused ? 'verified ZIP cache hit' : 'verified new ZIP saved for caching'}`);
    fs.writeFileSync(path.join(directory, 'source.json'), JSON.stringify({ ...rom, ...checksum }, null, 2));
    const entries = execFileSync('unzip', ['-Z1', archive], {
      encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
    }).trim().split(/\r?\n/);
    fs.writeFileSync(path.join(directory, 'zip-entries.txt'), entries.join('\n'));
    const metadata = 'META-INF/com/android/metadata';
    if (entries.includes(metadata)) fs.writeFileSync(path.join(directory, 'ota-metadata.txt'), zipText(archive, metadata));
    const transfer = entries.find(name => name === 'vendor.transfer.list');
    const data = entries.find(name => name === 'vendor.new.dat.br')
      ?? entries.find(name => name === 'vendor.new.dat');
    if (!transfer || !data) {
      throw new Error('Expected vendor.new.dat[.br] and vendor.transfer.list. Inspect zip-entries.txt for payload.bin/super.img; this format needs a different extractor.');
    }
    const transferText = zipText(archive, transfer);
    parseTransferList(transferText);
    fs.writeFileSync(path.join(directory, 'vendor.transfer.list'), transferText);
    const datPath = path.join(temporary, 'vendor.new.dat');
    await extractDat(archive, data, datPath);
    const image = path.join(temporary, 'vendor.img');
    convertDat(transferText, datPath, image);
    fs.unlinkSync(datPath);
    const properties = inspectImage(image, directory);
    await saveVendorCache(vendorDirectory, rom, key, image, directory);
    workflowOutput(`${rom.role}_vendor_ready`, 'true');
    return { properties, source: reused ? 'ROM ZIP cache (vendor extracted)' : 'new download (caches prepared)' };
  } finally {
    // This path was created by mkdtemp for this ROM only.
    fs.rmSync(temporary, { recursive: true, force: true });
  }
}

async function main() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const roms = JSON.parse(fs.readFileSync(path.join(root, 'roms.json'), 'utf8'));
  const key = extractorKey();
  if (process.argv[2] === 'cache-keys') {
    for (const rom of roms) {
      if (!['donor', 'base'].includes(rom.role) || !/^[a-f0-9]{32}$/.test(rom.md5)) {
        throw new Error('Invalid cache configuration');
      }
      workflowOutput(`${rom.role}_md5`, rom.md5);
    }
    workflowOutput('extractor', key);
    return;
  }
  const cacheRoot = process.env.ROM_CACHE_DIR || path.join(root, '.rom-cache');
  const reportRoot = path.join(root, 'reports');
  fs.mkdirSync(reportRoot, { recursive: true });
  const summaryPath = path.join(reportRoot, 'summary.md');
  let summary = '# Vayu / MIUI Android 10 vendor inspection\n\n'
    + 'This report is preparation for a port. It does not establish boot or hardware compatibility.\n\n';
  let failed = false;
  const role = process.env.ROM_ROLE;
  if (role && !['donor', 'base'].includes(role)) throw new Error('ROM_ROLE must be donor or base');
  const selectedRoms = role ? roms.filter(rom => rom.role === role) : roms;
  for (const rom of selectedRoms) {
    let section;
    try {
      const { properties, source } = await inspectRom(rom, reportRoot, cacheRoot, key);
      section = `## ${rom.role}: ${rom.device} ${rom.version}\n\nSource: ${source}.\n\n\`\`\`text\n${properties.join('\n')}\n\`\`\`\n\n`;
    } catch (error) {
      failed = true;
      fs.writeFileSync(path.join(reportRoot, `${rom.role}-error.txt`), error.stack ?? error.message);
      section = `## ${rom.role}: failed\n\nSee ${rom.role}-error.txt in the artifact.\n\n`;
      console.error(error.message);
    }
    fs.writeFileSync(path.join(reportRoot, `${rom.role}-summary.md`), section);
  }
  for (const rom of roms) {
    const sectionPath = path.join(reportRoot, `${rom.role}-summary.md`);
    if (fs.existsSync(sectionPath)) summary += fs.readFileSync(sectionPath, 'utf8');
  }
  summary += 'Next: compare VNDK/FCM, VINTF HALs, library dependencies and kernel interfaces before selecting vendor changes. Device boot logs are needed to validate a port.\n';
  fs.writeFileSync(summaryPath, summary);
  if (failed) process.exitCode = 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error); process.exitCode = 1; });
}
