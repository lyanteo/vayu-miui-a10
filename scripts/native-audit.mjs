import { execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { pipeline } from 'node:stream/promises';
import { createBrotliDecompress, gzipSync } from 'node:zlib';
import { checkChecksum, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { planFullOta, reconstructStream } from './stream-ota.mjs';

export { files, scan, extractMember };

export function copyConfiguration(root, destination) {
  const etc = path.join(root, 'etc');
  for (const filename of files(etc)) {
    const relative = path.relative(etc, filename);
    const name = path.basename(filename);
    if (!(relative.startsWith(`vintf${path.sep}`) && name.endsWith('.xml'))
      && !/^(ld\.config.*\.txt|linker\.config\.json|(?:llndk|vndksp|public)\.libraries.*\.txt|fstab.*|plat_sepolicy_vers\.txt)$/.test(name)) continue;
    const target = path.join(destination, 'etc', relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, fs.readFileSync(filename), { mode: 0o644 });
  }
  for (const name of ['build.prop', 'default.prop']) {
    const filename = path.join(root, name);
    if (fs.existsSync(filename) && fs.lstatSync(filename).isFile()) {
      fs.mkdirSync(destination, { recursive: true });
      fs.writeFileSync(path.join(destination, name), fs.readFileSync(filename), { mode: 0o644 });
    }
  }
}

export function parseReadelf(text) {
  const needed = [...text.matchAll(/\(NEEDED\)\s+Shared library: \[([^\]]+)\]/g)].map(match => match[1]);
  const soname = text.match(/\(SONAME\)\s+Library soname: \[([^\]]+)\]/)?.[1];
  const imports = new Set();
  const exports = new Set();
  const versionedImports = [];
  const versionedExports = [];
  for (const line of text.split('\n')) {
    // GNU readelf prints ARM IFUNC types as "<OS specific>: 10" on
    // some hosts. Whitespace columns then shift; match the binding instead.
    const fields = line.match(/^\s*\d+:\s+[0-9a-fA-F]+\s+\S+\s+.+?\s+(GLOBAL|WEAK|UNIQUE)\s+(DEFAULT|PROTECTED|HIDDEN|INTERNAL)\s+(\S+)\s+(\S+)/);
    if (!fields) continue;
    const [, bind, visibility, index, rawName] = fields;
    const name = rawName.split('@')[0];
    const version = rawName.includes('@') ? rawName.replace(/^[^@]*@@?/, '') : null;
    if (index === 'UND') {
      if (bind === 'GLOBAL') {
        imports.add(name);
        versionedImports.push({ name, version });
      }
    } else if (['DEFAULT', 'PROTECTED'].includes(visibility)) {
      exports.add(name);
      versionedExports.push({ name, version, default: !version || rawName.includes('@@') });
    }
  }
  return { needed, soname, imports: [...imports], exports: [...exports], versionedImports, versionedExports };
}

export function screenDependencies(base, system, donor) {
  const indexed = inventory => {
    const map = new Map();
    for (const item of inventory) {
      for (const name of [item.soname, path.basename(item.path)].filter(Boolean)) {
        map.set(`${item.abi}:${name}`, true);
      }
    }
    return map;
  };
  const baseIndex = indexed(base);
  const systemIndex = indexed(system);
  const donorIndex = indexed(donor);
  const exportPool = new Map();
  for (const item of [...base, ...system]) {
    if (!exportPool.has(item.abi)) exportPool.set(item.abi, new Set());
    for (const name of item.exports) exportPool.get(item.abi).add(name);
  }
  return base.map(item => ({
    path: item.path, abi: item.abi,
    dependencies: item.needed.map(name => {
      const key = `${item.abi}:${name}`;
      const candidate = baseIndex.has(key) ? 'base-vendor'
        : systemIndex.has(key) ? 'donor-system'
          : donorIndex.has(key) ? 'donor-vendor-only' : 'not-seen';
      return { name, candidate };
    }),
    unmatchedStrongImports: item.imports.filter(name => !exportPool.get(item.abi)?.has(name)),
  }));
}

function files(directory) {
  if (!fs.existsSync(directory)) return [];
  const result = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const filename = path.join(directory, entry.name);
    if (entry.isDirectory()) result.push(...files(filename));
    else if (entry.isFile()) result.push(filename);
    // Do not follow Android absolute symlinks into the runner filesystem.
  }
  return result;
}

function inspectElf(filename, logicalPath) {
  const descriptor = fs.openSync(filename, 'r');
  const header = Buffer.alloc(20);
  let length;
  try { length = fs.readSync(descriptor, header, 0, 20, 0); }
  finally { fs.closeSync(descriptor); }
  if (length < 20 || !header.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) return null;
  const machine = header[5] === 2 ? header.readUInt16BE(18) : header.readUInt16LE(18);
  const abi = `${header[4] === 2 ? 'ELF64' : 'ELF32'}-machine${machine}`;
  const output = execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], {
    encoding: 'utf8', maxBuffer: 32 * 1024 * 1024,
  });
  return { path: logicalPath, abi, ...parseReadelf(output) };
}

function scan(root, logicalRoot, subdirectories) {
  const inventory = [];
  const visited = new Set();
  for (const subdirectory of subdirectories) {
    const candidate = path.join(root, subdirectory);
    if (fs.existsSync(candidate) && fs.lstatSync(candidate).isSymbolicLink()) continue;
    for (const filename of files(candidate)) {
      if (visited.has(filename)) continue;
      visited.add(filename);
      const item = inspectElf(filename, `${logicalRoot}/${path.relative(root, filename)}`);
      if (item) inventory.push(item);
    }
  }
  console.log(`${logicalRoot}: inspected ${inventory.length} ELF files`);
  return inventory;
}

async function extractMember(archive, member, destination, transferText) {
  const plan = transferText ? planFullOta(transferText) : null;
  if (plan) {
    const disk = fs.statfsSync(path.dirname(destination));
    if (disk.bavail * disk.bsize < plan.imageBytes + 512 * 1024 * 1024) {
      throw new Error('Not enough disk space for the donor system image');
    }
  }
  const child = spawn('unzip', ['-p', archive, member], { stdio: ['ignore', 'pipe', 'inherit'] });
  const closed = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', code => code === 0 ? resolve() : reject(new Error(`unzip ${member}: exit ${code}`)));
  });
  const streams = [child.stdout];
  if (member.endsWith('.br')) streams.push(createBrotliDecompress());
  if (plan) {
    streams.push(async source => reconstructStream(plan, source, destination));
  } else {
    streams.push(fs.createWriteStream(destination));
  }
  const results = await Promise.allSettled([pipeline(...streams), closed]);
  for (const result of results) if (result.status === 'rejected') throw result.reason;
}

async function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const reports = path.join(project, 'native-reports');
  fs.mkdirSync(reports, { recursive: true });
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json'), 'utf8'));
  const donor = roms.find(rom => rom.role === 'donor');
  const cache = path.join(project, '.rom-cache');
  const key = extractorKey();
  const vendors = {};
  for (const rom of roms) {
    const entry = await readVendorCache(vendorCacheDirectory(cache, rom, key), rom, key);
    if (!entry) throw new Error(`Verified vendor cache missing for ${rom.device}; run vendor-audit first`);
    vendors[rom.role] = entry;
  }
  const archive = path.join(cache, 'roms', `${donor.md5}.zip`);
  await checkChecksum(archive, donor.md5);
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-native-'));
  const mounts = [];
  function mount(image, name) {
    const directory = path.join(work, name);
    fs.mkdirSync(directory);
    execFileSync('sudo', ['mount', '-t', 'ext4', '-o', 'ro,noload,loop', image, directory]);
    mounts.push(directory);
    return directory;
  }
  function unmount(directory) {
    execFileSync('sudo', ['umount', directory]);
    mounts.splice(mounts.indexOf(directory), 1);
  }
  try {
    const baseMount = mount(vendors.base.image, 'base-vendor');
    const donorMount = mount(vendors.donor.image, 'donor-vendor');
    const baseInventory = scan(baseMount, '/vendor', ['lib', 'lib64', 'bin']);
    const donorInventory = scan(donorMount, '/donor-vendor', ['lib', 'lib64', 'bin']);
    copyConfiguration(baseMount, path.join(reports, 'configuration/base-vendor'));
    copyConfiguration(donorMount, path.join(reports, 'configuration/donor-vendor'));
    unmount(baseMount);
    unmount(donorMount);
    const transfer = execFileSync('unzip', ['-p', archive, 'system.transfer.list'], {
      encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
    });
    const systemImage = path.join(work, 'system.img');
    console.log('Reconstructing donor system directly from the cached ZIP; no intermediate DAT file');
    await extractMember(archive, 'system.new.dat.br', systemImage, transfer);
    const systemMount = mount(systemImage, 'donor-system');
    const systemRoot = fs.existsSync(path.join(systemMount, 'system/build.prop'))
      ? path.join(systemMount, 'system') : systemMount;
    if (!fs.existsSync(path.join(systemRoot, 'build.prop'))) throw new Error('Unable to locate donor system root');
    copyConfiguration(systemRoot, path.join(reports, 'configuration/donor-system'));
    const propertyReport = path.join(reports, 'donor-system-build.prop');
    fs.writeFileSync(propertyReport, fs.readFileSync(path.join(systemRoot, 'build.prop')), { mode: 0o644 });
    const vintf = path.join(systemRoot, 'etc/vintf');
    for (const filename of files(vintf).filter(name => name.endsWith('.xml'))) {
      const destination = path.join(reports, 'donor-system-vintf', path.relative(vintf, filename));
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.writeFileSync(destination, fs.readFileSync(filename), { mode: 0o644 });
    }
    const systemInventory = scan(systemRoot, '/system', [
      'lib', 'lib64', 'product/lib', 'product/lib64', 'system_ext/lib', 'system_ext/lib64',
    ]);
    const apexRoot = path.join(systemRoot, 'apex');
    const apexes = [];
    const flattened = scan(apexRoot, '/system/apex', ['.']);
    systemInventory.push(...flattened);
    if (flattened.length) apexes.push({ package: 'flattened-apex-directories', libraries: flattened.length });
    const layout = { systemRootEntries: fs.readdirSync(systemRoot), apexEntries: [] };
    if (fs.existsSync(apexRoot)) {
      layout.apexEntries = fs.readdirSync(apexRoot).map(name => {
        const filename = path.join(apexRoot, name);
        const stat = fs.lstatSync(filename);
        return { name, directory: stat.isDirectory(), symlink: stat.isSymbolicLink(),
          target: stat.isSymbolicLink() ? fs.readlinkSync(filename) : undefined };
      });
    }
    fs.writeFileSync(path.join(reports, 'system-layout.json'), JSON.stringify(layout, null, 2));
    for (const filename of files(apexRoot)) {
      if (!filename.endsWith('.apex')) continue;
      const name = path.basename(filename);
      const payload = path.join(work, 'apex-payload.img');
      await extractMember(filename, 'apex_payload.img', payload);
      const apexMount = mount(payload, `apex-${apexes.length}`);
      const libraries = scan(apexMount, `/system/apex/${name}!`, ['lib', 'lib64']);
      systemInventory.push(...libraries);
      apexes.push({ package: name, libraries: libraries.length });
      unmount(apexMount);
      fs.unlinkSync(payload);
    }
    if (!apexes.some(apex => apex.libraries > 0)) {
      throw new Error('No donor APEX libraries were inspected; see system-layout.json before interpreting dependencies');
    }
    const screening = screenDependencies(baseInventory, systemInventory, donorInventory);
    const unresolved = screening.filter(item => item.unmatchedStrongImports.length
      || item.dependencies.some(dependency => ['not-seen', 'donor-vendor-only'].includes(dependency.candidate)));
    const inventory = items => items.map(({ imports, exports, ...item }) => ({
      path: item.path, abi: item.abi, soname: item.soname, needed: item.needed,
      strongImportCount: imports.length, exportedSymbolCount: exports.length,
    }));
    fs.writeFileSync(path.join(reports, 'linker-inventory.json.gz'), gzipSync(JSON.stringify({
      schema: 1, symbolParser: 2, source: { donor: donor.version, base: roms.find(rom => rom.role === 'base').version },
      baseVendor: baseInventory, donorVendor: donorInventory, donorSystem: systemInventory,
    }), { level: 9 }));
    fs.writeFileSync(path.join(reports, 'inventory.json'), JSON.stringify({
      source: { donor: donor.version, base: roms.find(rom => rom.role === 'base').version },
      apexes, baseVendor: inventory(baseInventory), donorVendor: inventory(donorInventory),
      donorSystem: inventory(systemInventory),
    }));
    fs.writeFileSync(path.join(reports, 'dependency-screening.json'), JSON.stringify(screening));
    const missing = [...new Set(screening.flatMap(item => item.dependencies
      .filter(dependency => dependency.candidate === 'not-seen').map(dependency => `${item.abi}: ${dependency.name}`)))].sort();
    const unmatched = [...new Set(screening.flatMap(item => item.unmatchedStrongImports))].sort();
    fs.writeFileSync(path.join(reports, 'unseen-libraries.txt'), missing.join('\n'));
    fs.writeFileSync(path.join(reports, 'unmatched-symbols.txt'), unmatched.join('\n'));
    const summary = '# Native vendor / Android 10 framework screening\n\n'
      + `Base vendor ELF files: ${baseInventory.length}. Donor system/APEX ELF libraries: ${systemInventory.length}.\n\n`
      + `Vendor files flagged for review: ${unresolved.length}. Unseen dependency names by ABI: ${missing.length}. Unmatched strong symbol names: ${unmatched.length}.\n\n`
      + 'Inputs came from verified GitHub caches. No ROM was downloaded from Xiaomi in this workflow.\n\n'
      + 'This is an inventory screening, not a dynamic-linker simulation or boot test. Candidate names are checked by ELF class/machine and SONAME/basename. Android linker namespaces, search order, inherited symbols, symbol versions, SELinux, kernel ioctls, VINTF compatibility and runtime HAL behavior still require separate validation. Unmatched symbols are checked against a broad export pool and are investigation leads, not confirmed boot failures.\n\n'
      + 'See dependency-screening.json, inventory.json, unseen-libraries.txt, unmatched-symbols.txt and donor-system-vintf/.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
  } finally {
    for (const directory of [...mounts].reverse()) {
      try { unmount(directory); }
      catch { console.error(`Unable to unmount ${directory}; retaining temporary directory`); }
    }
    if (!mounts.length) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../native-reports');
    fs.mkdirSync(reports, { recursive: true });
    fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.message);
    process.exitCode = 1;
  });
}
