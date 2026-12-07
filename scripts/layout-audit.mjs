import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { checkChecksum } from './cache.mjs';

const align = (value, size) => Math.ceil(value / size) * size;
const string = bytes => bytes.toString('utf8').split('\0')[0];

export function bootHeader(bytes) {
  if (bytes.length < 1660 || bytes.subarray(0, 8).toString() !== 'ANDROID!') {
    throw new Error('Unsupported or truncated Android boot image');
  }
  const version = bytes.readUInt32LE(40);
  if (version > 4) throw new Error(`Unsupported boot header version ${version}`);
  const page = version >= 3 ? 4096 : bytes.readUInt32LE(36);
  if (page < 2048 || page > 65536 || (page & (page - 1))) throw new Error('Invalid boot page size');
  const kernelSize = bytes.readUInt32LE(8);
  const ramdiskSize = bytes.readUInt32LE(version >= 3 ? 12 : 16);
  const kernelOffset = page;
  const ramdiskOffset = page + align(kernelSize, page);
  if (ramdiskOffset + ramdiskSize > bytes.length) throw new Error('Truncated boot kernel or ramdisk');
  const os = bytes.readUInt32LE(version >= 3 ? 16 : 44);
  const release = os >>> 11;
  const patch = os & 0x7ff;
  return { headerVersion: version, pageSize: page, kernelSize, ramdiskSize,
    kernelOffset, ramdiskOffset,
    osVersion: `${(release >>> 14) & 127}.${(release >>> 7) & 127}.${release & 127}`,
    securityPatch: `${2000 + (patch >>> 4)}-${String(patch & 15).padStart(2, '0')}`,
    cmdline: version >= 3 ? string(bytes.subarray(44, 1580))
      : [string(bytes.subarray(64, 576)), string(bytes.subarray(608, 1632))].join('').trim(),
    avbFooter: bytes.length >= 64 && bytes.subarray(bytes.length - 64, bytes.length - 60).toString() === 'AVBf',
  };
}

export function cpioEntries(bytes) {
  const result = [];
  let offset = 0;
  while (offset + 110 <= bytes.length) {
    const header = bytes.subarray(offset, offset + 110).toString('ascii');
    if (!['070701', '070702'].includes(header.slice(0, 6))) throw new Error('Unsupported ramdisk CPIO format');
    const number = index => {
      const value = header.slice(6 + index * 8, 14 + index * 8);
      if (!/^[0-9a-f]{8}$/i.test(value)) throw new Error('Invalid CPIO numeric field');
      return Number.parseInt(value, 16);
    };
    const mode = number(1);
    const size = number(6);
    const nameSize = number(11);
    const dataOffset = align(offset + 110 + nameSize, 4);
    if (!nameSize || dataOffset + size > bytes.length) throw new Error('Truncated ramdisk CPIO entry');
    const name = string(bytes.subarray(offset + 110, offset + 110 + nameSize));
    if (name === 'TRAILER!!!') return result;
    if (path.posix.isAbsolute(name) || name.split('/').includes('..')) throw new Error('Unsafe ramdisk CPIO path');
    result.push({ name, mode, bytes: bytes.subarray(dataOffset, dataOffset + size) });
    offset = align(dataOffset + size, 4);
  }
  throw new Error('Ramdisk CPIO trailer missing');
}

function readMember(archive, member) {
  return execFileSync('unzip', ['-p', archive, member], { maxBuffer: 192 * 1024 * 1024 });
}

async function main() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const reports = path.join(root, 'layout-reports');
  fs.mkdirSync(reports, { recursive: true });
  const roms = JSON.parse(fs.readFileSync(path.join(root, 'roms.json')));
  const results = [];
  for (const rom of roms) {
    const archive = path.join(root, '.rom-cache/roms', `${rom.md5}.zip`);
    await checkChecksum(archive, rom.md5);
    const names = new Set(execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8' }).trim().split(/\r?\n/));
    const output = path.join(reports, `${rom.role}-${rom.device}`);
    fs.mkdirSync(output, { recursive: true });
    for (const [member, target] of [
      ['META-INF/com/google/android/updater-script', 'updater-script.txt'],
      ['dynamic_partitions_op_list', 'dynamic-partitions.txt'],
    ]) {
      if (names.has(member)) fs.writeFileSync(path.join(output, target), readMember(archive, member));
    }
    const partitions = [...names].filter(name => name.endsWith('.transfer.list')).map(member => {
      const text = readMember(archive, member).toString('utf8');
      const lines = text.trim().split(/\r?\n/);
      return { name: member.split('.')[0], transferVersion: Number(lines[0]),
        writtenBlocks: Number(lines[1]), commands: lines.length - 4 };
    });
    const image = readMember(archive, 'boot.img');
    const header = bootHeader(image);
    const packed = image.subarray(header.ramdiskOffset, header.ramdiskOffset + header.ramdiskSize);
    let ramdisk;
    let compression;
    if (!packed.length) {
      ramdisk = null;
      compression = 'empty';
    } else if (packed[0] === 0x1f && packed[1] === 0x8b) {
      ramdisk = gunzipSync(packed, { maxOutputLength: 128 * 1024 * 1024 });
      compression = 'gzip';
    } else if (['02214c18', '04224d18'].includes(packed.subarray(0, 4).toString('hex'))) {
      ramdisk = execFileSync('lz4', ['-d', '-c'], { input: packed, maxBuffer: 128 * 1024 * 1024 });
      compression = 'lz4';
    } else if (packed.subarray(0, 6).toString() === '070701') {
      ramdisk = packed;
      compression = 'none';
    } else {
      throw new Error(`Unsupported ${rom.device} ramdisk compression: ${packed.subarray(0, 8).toString('hex')}`);
    }
    const entries = ramdisk ? cpioEntries(ramdisk) : [];
    const inventory = entries.map(item => ({ name: item.name, mode: item.mode,
      bytes: item.bytes.length, sha256: createHash('sha256').update(item.bytes).digest('hex') }));
    for (const item of entries) {
      if ((item.mode & 0xf000) !== 0x8000 || item.bytes.length > 256 * 1024) continue;
      if (!/(?:^|\/)(?:fstab[^/]*|prop\.default|default\.prop|[^/]+\.rc)$/.test(item.name)) continue;
      const target = path.join(output, 'ramdisk', `${item.name}.txt`);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, item.bytes);
    }
    const result = { source: rom, boot: header, compression, partitions,
      firmwareMembers: [...names].filter(name => name.startsWith('firmware-update/')),
      ramdisk: inventory };
    fs.writeFileSync(path.join(output, 'layout.json'), JSON.stringify(result, null, 2));
    results.push(result);
  }
  const summary = '# OTA and boot layout inspection\n\n'
    + results.map(item => `- ${item.source.device}: boot header v${item.boot.headerVersion}, kernel ${item.boot.kernelSize} bytes, ramdisk ${item.boot.ramdiskSize} bytes (${item.compression}), ${item.ramdisk.length} ramdisk entries; partitions: ${item.partitions.map(p => p.name).join(', ')}.`).join('\n')
    + '\n\nOnly cached ROM bytes were read. Stock updater scripts and firmware lists are references; they have not been executed or placed in a port package. Boot ramdisk, dynamic partition allocation, AVB and SELinux still need an explicit compatible build plan.\n';
  fs.writeFileSync(path.join(reports, 'summary.md'), summary);
  console.log(summary);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.stack); process.exitCode = 1; });
}
