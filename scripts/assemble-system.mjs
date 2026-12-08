import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash } from './cache.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { extractMember, files, parseReadelf } from './native-audit.mjs';
import { fileMetadata, setMetadata } from './vendor-overlay.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const reports = path.join(project, 'system-assembly-reports');
const output = path.join(project, 'system-assembly-output');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const safeLibrary = /^(lib|lib64)\/[A-Za-z0-9+_@.-]+\.so$/;
const bionic = new Set(['libc.so', 'libdl.so', 'libm.so', 'ld-android.so']);
const diagnostics = new Set(['libvayu_throw_test.so', 'libvayu_namespace_binder.so', 'libvayu_namespace_unwind.so']);

export function systemRuntimePlan(runtime, bundle, roms) {
  if (runtime.schema !== 1 || bundle.schema !== 1 || !runtime.files?.length || !bundle.files?.length
    || bundle.cxxUnwindDependencyPatched !== true || bundle.namespaceQemuResults?.length !== 2
    || !bundle.namespaceQemuResults.every(item => item.passed && item.cxxNegativeControlPassed)) throw new Error('Verified runtime inputs and passing patched namespace controls required');
  for (const role of ['base', 'donor']) {
    const rom = roms.find(item => item.role === role);
    for (const source of [runtime.source?.[role], bundle.source?.[role]]) {
      if (!rom || source?.md5 !== rom.md5 || source?.version !== rom.version) throw new Error('Runtime source ROM differs');
    }
  }
  const selected = new Map();
  const add = item => {
    if (!safeLibrary.test(item.relative) || bionic.has(path.basename(item.relative)) || diagnostics.has(path.basename(item.relative))
      || !Number.isSafeInteger(item.bytes) || item.bytes <= 0 || !/^[a-f0-9]{64}$/.test(item.sha256 ?? '')) throw new Error(`Invalid runtime library identity: ${item.relative} (${item.kind})`);
    selected.set(item.relative, { ...item, destination: `/system/${path.dirname(item.relative)}/vayu-vendor-runtime/${path.basename(item.relative)}` });
  };
  for (const item of runtime.files.filter(item => item.path.startsWith('vndk30/'))) {
    // VNDK APEX inputs can also contain bionic providers. Both source pools must
    // exclude these: the private namespace continues to use the donor bionic.
    if (bionic.has(path.basename(item.path))) continue;
    add({ ...item, kind: 'stock-vndk30', relative: item.path.slice(7) });
  }
  if (!selected.size) throw new Error('Stock VNDK30 input is missing');
  const seen = new Set();
  for (const item of bundle.files.filter(item => safeLibrary.test(item.path))) {
    const name = path.basename(item.path);
    if (bionic.has(name) || diagnostics.has(name)) continue;
    if (seen.has(item.path)) throw new Error('Duplicate bundle provider');
    seen.add(item.path);
    add({ ...item, kind: 'verified-patched-bundle', relative: item.path });
  }
  for (const [directory, abi] of [['lib', 'ELF32-machine40'], ['lib64', 'ELF64-machine183']]) {
    const patch = bundle.cxxPatches?.filter(item => item.abi === abi);
    const cxx = selected.get(`${directory}/libc++.so`);
    const bridge = selected.get(`${directory}/libvayu_unwind_compat.so`);
    if (patch?.length !== 1 || cxx?.sha256 !== patch[0].patchedSha256 || bridge?.sha256 !== patch[0].bridgeSha256
      || patch[0].loadedDataPreserved !== true || patch[0].zeroFillPreserved !== true
      || !seen.has(`${directory}/libbinder_ndk.so`) || !seen.has(`${directory}/liblog.so`)) throw new Error('Patched C++/Binder/logging provenance differs');
  }
  return [...selected.values()].sort((a, b) => a.relative.localeCompare(b.relative));
}

export function vendorRuntimeConfig(original) {
  const start = original.indexOf('[vendor]\n');
  if (start < 0 || original.indexOf('[vendor]\n', start + 1) >= 0) throw new Error('Exactly one donor vendor linker section required');
  const end = original.indexOf('\n[', start + 1);
  const before = original.slice(0, start);
  let section = original.slice(start, end < 0 ? undefined : end);
  const after = end < 0 ? '' : original.slice(end);
  if (original.includes('vayu-vendor-runtime')) throw new Error('Candidate linker config already adapted');
  for (const name of ['default', 'vndk', 'system']) {
    const prefix = `namespace.${name}.search.paths`;
    const pattern = new RegExp(`^(${prefix.replaceAll('.', '\\.')}\\s*=\\s*)([^\\n]+)$`, 'm');
    if (!pattern.test(section)) throw new Error(`Missing vendor namespace ${name}`);
    section = section.replace(pattern, `$1/system/\${LIB}/vayu-vendor-runtime\nnamespace.${name}.search.paths += $2`);
  }
  return before + section + after;
}

function inspect(filename, expected) {
  const bytes = fs.readFileSync(filename);
  const wide = expected.relative.startsWith('lib64/');
  if (bytes.length !== expected.bytes || sha256(bytes) !== expected.sha256 || bytes.length < 20
    || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[5] !== 1
    || bytes[4] !== (wide ? 2 : 1) || bytes.readUInt16LE(18) !== (wide ? 183 : 40)) throw new Error('Runtime file checksum or ABI differs');
  const metadata = parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 }));
  if (metadata.soname !== path.basename(expected.relative)) throw new Error('Runtime SONAME differs from target');
  return { abi: wide ? 'ELF64-machine183' : 'ELF32-machine40', soname: metadata.soname, needed: metadata.needed };
}

async function main() {
  if (process.env.GITHUB_ACTIONS !== 'true') throw new Error('System image assembly runs only on GitHub Actions');
  fs.mkdirSync(reports, { recursive: true });
  fs.mkdirSync(output);
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const donor = roms.find(item => item.role === 'donor');
  const port = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  const runtime = await verifiedRuntimeInputs();
  const root = path.join(project, 'system-runtime-bundle-input');
  const metadata = JSON.parse(fs.readFileSync(path.join(root, 'bundle.json')));
  const bundleFile = path.join(root, 'native-runtime.tar.gz');
  if (metadata.bytes !== fs.statSync(bundleFile).size || metadata.sha256 !== await fileHash(bundleFile)
    || metadata.sha256 !== port.patchedNativeRuntime.bundleSha256
    || process.env.RUNTIME_BUNDLE_RUN_ID !== port.patchedNativeRuntime.bundleRun) throw new Error('Runtime bundle differs from verified native run');
  const read = member => execFileSync('tar', ['-xOzf', bundleFile, '--', `native-runtime/${member}`], { maxBuffer: 8 * 1024 * 1024 });
  const manifest = JSON.parse(read('manifest.json'));
  const plan = systemRuntimePlan(runtime, manifest, roms);
  const archive = path.join(project, '.rom-cache/roms', `${donor.md5}.zip`);
  const checksum = await checkChecksum(archive, donor.md5);
  const transfer = execFileSync('unzip', ['-p', archive, 'system.transfer.list'], { encoding: 'utf8' });
  const image = path.join(output, 'system.img');
  await extractMember(archive, 'system.new.dat.br', image, transfer);
  const sourceImageSha256 = await fileHash(image);
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-system-assembly-'));
  const mount = path.join(work, 'system');
  let mounted = false;
  try {
    const sourceFilesystem = execFileSync('dumpe2fs', ['-h', image], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    fs.writeFileSync(path.join(reports, 'filesystem-source.txt'), sourceFilesystem);
    const originalBytes = fs.statSync(image).size;
    const addedBytes = plan.reduce((sum, item) => sum + item.bytes, 0);
    const growth = Math.ceil((addedBytes + 512 * 1024 * 1024) / (64 * 1024 * 1024)) * 64 * 1024 * 1024;
    fs.truncateSync(image, originalBytes + growth);
    const prepare = spawnSync('e2fsck', ['-f', '-y', image], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 300000 });
    if (prepare.error || ![0, 1].includes(prepare.status)) throw prepare.error ?? new Error('System filesystem preparation failed');
    execFileSync('resize2fs', [image], { timeout: 300000 });
    if (/^Filesystem features:.*\bshared_blocks\b/m.test(sourceFilesystem)) {
      const unshare = spawnSync('e2fsck', ['-f', '-y', '-E', 'unshare_blocks', image], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 600000 });
      fs.writeFileSync(path.join(reports, 'filesystem-unshare.txt'), `${unshare.stdout ?? ''}${unshare.stderr ?? ''}`);
      if (unshare.error || ![0, 1].includes(unshare.status)) throw unshare.error ?? new Error('System image unshare failed');
    }
    fs.mkdirSync(mount);
    execFileSync('mount', ['-t', 'ext4', '-o', 'rw,loop', image, mount]);
    mounted = true;
    const system = fs.existsSync(path.join(mount, 'system/build.prop')) ? path.join(mount, 'system') : mount;
    const rootEntries = fs.readdirSync(mount).map(name => {
      const file = path.join(mount, name);
      const stat = fs.lstatSync(file);
      return { name, directory: stat.isDirectory(), symlink: stat.isSymbolicLink(), target: stat.isSymbolicLink() ? fs.readlinkSync(file) : null };
    });
    const protectedFiles = ['bin/init', 'lib/libc++.so', 'lib64/libc++.so', 'lib/liblog.so', 'lib64/liblog.so', 'build.prop', 'etc/ld.config.29.txt'];
    const protectedHashes = await Promise.all(protectedFiles.map(async name => ({ name, sha256: await fileHash(path.join(system, name)) })));
    const changes = [];
    for (const directory of ['lib', 'lib64']) {
      const sample = path.join(system, directory, 'libc++.so');
      const template = fileMetadata(sample);
      const timestamps = fs.statSync(sample);
      const targetDirectory = path.join(system, directory, 'vayu-vendor-runtime');
      if (fs.existsSync(targetDirectory)) throw new Error('Donor already has private vayu runtime');
      fs.mkdirSync(targetDirectory, { mode: 0o755 });
      fs.chownSync(targetDirectory, 0, 0);
      execFileSync('setfattr', ['-n', 'security.selinux', '-v', `0x${template.context}`, targetDirectory]);
      for (const item of plan.filter(item => item.relative.startsWith(`${directory}/`))) {
        const target = path.join(targetDirectory, path.basename(item.relative));
        if (item.kind === 'stock-vndk30') fs.copyFileSync(path.join(runtimeRoot, item.path), target);
        else fs.writeFileSync(target, read(item.path));
        const elf = inspect(target, item);
        setMetadata(target, { ...template, mode: 0o644 });
        fs.utimesSync(target, timestamps.atime, timestamps.mtime);
        changes.push({ path: item.destination, source: item.kind, bytes: item.bytes, sha256: item.sha256,
          metadata: fileMetadata(target), timestampTemplate: `/system/${directory}/libc++.so`, ...elf });
      }
      fs.utimesSync(targetDirectory, timestamps.atime, timestamps.mtime);
    }
    const originalConfig = path.join(system, 'etc/ld.config.29.txt');
    const config = vendorRuntimeConfig(fs.readFileSync(originalConfig, 'utf8'));
    const targetConfig = path.join(system, 'etc/ld.config.30.txt');
    if (fs.existsSync(targetConfig)) throw new Error('Donor already has ld.config.30.txt');
    fs.writeFileSync(targetConfig, config);
    setMetadata(targetConfig, fileMetadata(originalConfig));
    const configTimes = fs.statSync(originalConfig);
    fs.utimesSync(targetConfig, configTimes.atime, configTimes.mtime);
    fs.writeFileSync(path.join(reports, 'ld.config.30.txt'), config);
    const initAndFstab = files(mount).filter(name => /(?:^|\/)(?:fstab[^/]*|[^/]+\.rc)$/.test(name));
    const configuration = initAndFstab.map(filename => ({ path: `/${path.relative(mount, filename)}`,
      sha256: sha256(fs.readFileSync(filename)), relatedLines: fs.readFileSync(filename, 'utf8').split('\n')
        .map((line, index) => ({ line: index + 1, text: line })).filter(item => /mount_all|fileencryption|metadata_encryption|setenforce|selinux|forceencrypt|encryptable|\/product|\/system_ext/.test(item.text)) }));
    for (const item of protectedHashes) {
      if (await fileHash(path.join(system, item.name)) !== item.sha256) throw new Error(`Framework input changed: ${item.name}`);
    }
    execFileSync('umount', [mount]);
    mounted = false;
    const fsck = execFileSync('e2fsck', ['-f', '-n', image], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 600000 });
    fs.writeFileSync(path.join(reports, 'filesystem-check.txt'), fsck);
    if (await fileHash(archive) !== checksum.sha256) throw new Error('Donor ZIP cache changed');
    const report = { schema: 1, run: process.env.GITHUB_RUN_ID, source: runtime.source,
      runtimeBundleRun: process.env.RUNTIME_BUNDLE_RUN_ID, runtimeBundleSha256: metadata.sha256,
      sourceImageSha256, sourceZipChecksum: checksum, originalZipCacheUnchanged: true,
      image: { name: 'system', bytes: fs.statSync(image).size, sha256: await fileHash(image) },
      runtimeFilesInstalled: changes.length, changes, protectedFrameworkFiles: protectedHashes,
      excludedStockBionicProviders: runtime.files.filter(item => item.path.startsWith('vndk30/') && bionic.has(path.basename(item.path))).map(item => ({ path: item.path, sha256: item.sha256 })),
      linkerConfig: { path: '/system/etc/ld.config.30.txt', sha256: sha256(Buffer.from(config)), installed: true,
        defaultFrameworkConfigPreserved: true, configSelectionAndExecutionValidated: false },
      rootEntries, configuration, filesystemCheck: 'passed',
      avbReady: false, namespaceValidated: false, policyAdapted: false, vintfValidated: false,
      completeRomAssembled: false, readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false };
    fs.writeFileSync(path.join(reports, 'system-assembly.json'), JSON.stringify(report, null, 2));
    fs.writeFileSync(path.join(output, 'system-manifest.json'), JSON.stringify(report, null, 2));
    const summary = '# Android 10 system image with private vendor runtime\n\n'
      + `Installed ${changes.length} verified VNDK30/patched-runtime providers under /system/lib{,64}/vayu-vendor-runtime on the donor image copy. Original framework init/libc++/liblog/build.prop and ld.config.29 remained unchanged. Filesystem check passed; source ZIP cache unchanged.\n\n`
      + 'Added ld.config.30.txt with private vendor lookup paths. Selection/execution of that configuration, all ROM namespaces, VINTF/HAL, policy and AVB integration remain unvalidated. Mountpoint/init references are recorded for final partition assembly. This is a component image, not a ready-to-flash ROM. No phone partition was written.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
  } finally {
    if (mounted) {
      try { execFileSync('umount', [mount]); mounted = false; } catch { console.error('System image remains mounted on runner'); }
    }
    if (!mounted) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    fs.mkdirSync(reports, { recursive: true });
    fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.stack);
    process.exitCode = 1;
  });
}
