import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { checkChecksum } from './cache.mjs';
import { files, scan, extractMember, copyConfiguration } from './native-audit.mjs';

const ANDROID_ABIS = new Set(['ELF32-machine40', 'ELF64-machine183']);
const RUNTIME_LIBRARIES = new Set(['libc.so', 'libdl.so', 'libm.so', 'libbinder.so',
  'libbinder_ndk.so', 'libhidlbase.so', 'libutils.so', 'liblog.so', 'libc++.so']);
const identity = (abi, name) => `${abi}:${name}`;

export function providerRequests(screening) {
  const libraries = new Map();
  const symbols = new Map();
  const add = (map, item, name) => {
    const key = identity(item.abi, name);
    if (!map.has(key)) map.set(key, { abi: item.abi, name, requesters: [] });
    map.get(key).requesters.push(item.path);
  };
  for (const item of screening.filter(entry => ANDROID_ABIS.has(entry.abi))) {
    for (const dependency of item.dependencies) {
      if (['not-seen', 'donor-vendor-only'].includes(dependency.candidate)) {
        add(libraries, item, dependency.name);
      }
    }
    for (const name of item.unmatchedStrongImports) add(symbols, item, name);
  }
  return { libraries: [...libraries.values()], symbols: [...symbols.values()],
    androidFiles: screening.filter(entry => ANDROID_ABIS.has(entry.abi)).length,
    otherArchitectureFiles: screening.filter(entry => !ANDROID_ABIS.has(entry.abi)).length };
}

function indexLibraries(inventory) {
  const index = new Map();
  for (const item of inventory) {
    for (const name of new Set([item.soname, path.basename(item.path)].filter(Boolean))) {
      const key = identity(item.abi, name);
      if (!index.has(key)) index.set(key, []);
      index.get(key).push(item);
    }
  }
  return index;
}

export function matchProviders(requests, candidateInventory, baseline) {
  const candidates = indexLibraries(candidateInventory);
  const vendor = indexLibraries(baseline.baseVendor);
  const donor = indexLibraries(baseline.donorSystem);
  const libraryProviders = requests.libraries.map(request => ({ ...request,
    providers: (candidates.get(identity(request.abi, request.name)) ?? []).map(item => item.path) }));
  const requestedSymbols = new Set(requests.symbols.map(request => identity(request.abi, request.name)));
  const symbolIndex = new Map();
  for (const item of candidateInventory) {
    for (const name of item.exports) {
      const key = identity(item.abi, name);
      if (!requestedSymbols.has(key)) continue;
      if (!symbolIndex.has(key)) symbolIndex.set(key, new Set());
      symbolIndex.get(key).add(item.path);
    }
  }
  const symbolProviders = requests.symbols.map(request => ({ ...request,
    providers: [...(symbolIndex.get(identity(request.abi, request.name)) ?? [])] }));
  const selected = new Set([...libraryProviders, ...symbolProviders].flatMap(request => request.providers));
  const candidateLibraries = candidateInventory.filter(item => selected.has(item.path)).map(item => ({
    path: item.path, abi: item.abi, soname: item.soname,
    runtimeCore: RUNTIME_LIBRARIES.has(item.soname ?? path.basename(item.path)),
    importCount: item.imports.length, exportCount: item.exports.length,
    dependencies: item.needed.map(name => {
      const key = identity(item.abi, name);
      return { name,
        baseVendorPaths: (vendor.get(key) ?? []).map(entry => entry.path),
        donorSystemPaths: (donor.get(key) ?? []).map(entry => entry.path),
        vayuSystemPaths: (candidates.get(key) ?? []).map(entry => entry.path) };
    }),
  }));
  return { libraryProviders, symbolProviders, candidateLibraries };
}

async function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const reports = path.join(project, 'provider-reports');
  fs.mkdirSync(reports, { recursive: true });
  const baselineRoot = path.join(project, 'native-input');
  const baseline = JSON.parse(fs.readFileSync(path.join(baselineRoot, 'inventory.json'), 'utf8'));
  const screening = JSON.parse(fs.readFileSync(path.join(baselineRoot, 'dependency-screening.json'), 'utf8'));
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json'), 'utf8'));
  const base = roms.find(rom => rom.role === 'base');
  const donor = roms.find(rom => rom.role === 'donor');
  if (baseline.source?.base !== base.version || baseline.source?.donor !== donor.version) {
    throw new Error('Native report ROM versions do not match roms.json');
  }
  const requests = providerRequests(screening);
  const archive = path.join(project, '.rom-cache/roms', `${base.md5}.zip`);
  await checkChecksum(archive, base.md5);
  const entries = new Set(execFileSync('unzip', ['-Z1', archive], {
    encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
  }).trim().split(/\r?\n/));
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-providers-'));
  const mounts = [];
  function mount(image, name) {
    const directory = path.join(work, name);
    fs.mkdirSync(directory);
    execFileSync('mount', ['-t', 'ext4', '-o', 'ro,noload,loop', image, directory]);
    mounts.push(directory);
    return directory;
  }
  function unmount(directory) {
    execFileSync('umount', [directory]);
    mounts.splice(mounts.indexOf(directory), 1);
  }
  const inventory = [];
  const inspected = [];
  const apexes = [];
  try {
    for (const partition of ['system', 'system_ext', 'product']) {
      const data = entries.has(`${partition}.new.dat.br`) ? `${partition}.new.dat.br` : `${partition}.new.dat`;
      const list = `${partition}.transfer.list`;
      if (!entries.has(data) || !entries.has(list)) {
        throw new Error(`Expected full OTA files missing for ${partition}`);
      }
      const transfer = execFileSync('unzip', ['-p', archive, list], {
        encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
      });
      const image = path.join(work, `${partition}.img`);
      console.log(`Inspecting vayu ${partition} from the verified ZIP cache`);
      await extractMember(archive, data, image, transfer);
      const partitionMount = mount(image, partition);
      const root = partition === 'system' && fs.existsSync(path.join(partitionMount, 'system/build.prop'))
        ? path.join(partitionMount, 'system') : partitionMount;
      copyConfiguration(root, path.join(reports, 'configuration', partition));
      const libraries = scan(root, `/vayu/${partition}`, ['lib', 'lib64']);
      inventory.push(...libraries);
      inspected.push({ partition, libraries: libraries.length });
      const apexRoot = path.join(root, 'apex');
      const flatLibraries = scan(apexRoot, `/vayu/${partition}/apex`, ['.']);
      inventory.push(...flatLibraries);
      if (flatLibraries.length) apexes.push({ partition, format: 'flattened', libraries: flatLibraries.length });
      for (const filename of files(apexRoot)) {
        if (filename.endsWith('.capex')) throw new Error('Compressed APEX needs an additional unpacking step');
        if (!filename.endsWith('.apex')) continue;
        const payload = path.join(work, 'apex.img');
        await extractMember(filename, 'apex_payload.img', payload);
        const apexMount = mount(payload, `apex-${apexes.length}`);
        const apexLibraries = scan(apexMount, `/vayu/${partition}/apex/${path.basename(filename)}!`, ['lib', 'lib64']);
        inventory.push(...apexLibraries);
        apexes.push({ partition, package: path.basename(filename), libraries: apexLibraries.length });
        unmount(apexMount);
        fs.unlinkSync(payload);
      }
      unmount(partitionMount);
      fs.unlinkSync(image);
    }
    const result = matchProviders(requests, inventory, baseline);
    const libraryMatches = result.libraryProviders.filter(request => request.providers.length).length;
    const symbolMatches = result.symbolProviders.filter(request => request.providers.length).length;
    const source = { nativeRun: process.env.NATIVE_RUN_ID, base, donor, inspected, apexes };
    fs.writeFileSync(path.join(reports, 'linker-inventory.json.gz'), gzipSync(JSON.stringify({
      schema: 1, symbolParser: 2, source, vayuSystem: inventory,
    }), { level: 9 }));
    fs.writeFileSync(path.join(reports, 'provider-map.json'), JSON.stringify({ source,
      androidFiles: requests.androidFiles, otherArchitectureFiles: requests.otherArchitectureFiles, ...result }));
    const missingLibraries = result.libraryProviders.filter(request => !request.providers.length);
    const missingSymbols = result.symbolProviders.filter(request => !request.providers.length);
    fs.writeFileSync(path.join(reports, 'libraries-without-provider.txt'), missingLibraries.map(request => `${request.abi}: ${request.name}`).join('\n'));
    fs.writeFileSync(path.join(reports, 'symbols-without-provider.txt'), missingSymbols.map(request => `${request.abi}: ${request.name}`).join('\n'));
    const summary = '# Vayu library provider investigation\n\n'
      + `Android ARM/ARM64 vendor ELF files: ${requests.androidFiles}. Other architectures kept outside this comparison: ${requests.otherArchitectureFiles}.\n\n`
      + `Requested library names by ABI found in vayu system/APEX: ${libraryMatches}/${requests.libraries.length}. Requested strong symbol names by ABI found: ${symbolMatches}/${requests.symbols.length}.\n\n`
      + `Candidate provider ELF files: ${result.candidateLibraries.length}. These are source candidates for further dependency review; no files were copied into a port.\n\n`
      + 'All inputs came from the verified vayu ROM ZIP cache and the selected successful native report. Partitions were inspected one at a time; large extracted images were removed after reading.\n\n'
      + 'A matching filename or symbol does not establish Android 10 compatibility. The map lists immediate dependency paths for review, not a proven dependency closure. Runtime-core libraries require particular care with linker namespaces, Bionic, binder protocol and ABI. Hardware HAL translation, FCM, SELinux and device boot tests remain necessary.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
  } finally {
    for (const directory of [...mounts].reverse()) {
      try { unmount(directory); }
      catch { console.error(`Unmount failed: ${directory}`); }
    }
    if (!mounts.length) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../provider-reports');
    fs.mkdirSync(reports, { recursive: true });
    fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.message);
    process.exitCode = 1;
  });
}
