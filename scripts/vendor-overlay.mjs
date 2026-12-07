import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { extractorKey, readVendorCache, vendorCacheDirectory, fileHash } from './cache.mjs';
import { parseReadelf } from './native-audit.mjs';

const SHIM = 'libvayu_graphicbuffer_compat.so';
const WRAPPER = 'libalRnBRT_GL_GBWRAPPER.so';
const LEGACY = '_ZN7android13GraphicBuffer4lockEjPPv';
const MODERN = '_ZN7android13GraphicBuffer4lockEjPPvPiS3_';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const sorted = items => [...items].sort();
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

export function validateShimSource(metadata, roms) {
  for (const role of ['base', 'donor']) {
    if (metadata.source?.[role] !== roms.find(rom => rom.role === role)?.version) {
      throw new Error(`Shim ${role} ROM version differs from the selected source`);
    }
  }
  if (metadata.hostForwardingTest !== 'passed') throw new Error('Shim host forwarding test must pass');
  for (const abi of ['ELF32-machine40', 'ELF64-machine183']) {
    const builds = metadata.builds?.filter(build => build.abi === abi) ?? [];
    if (builds.length !== 1 || builds[0].offeredSymbol !== LEGACY || builds[0].requiredSymbol !== MODERN) {
      throw new Error(`Exactly one verified GraphicBuffer shim build required for ${abi}`);
    }
  }
}

export function validateElfPatch(before, after, bridge) {
  if (before.abi !== after.abi || before.abi !== bridge.abi) throw new Error('ELF ABI mismatch');
  if (!before.imports.includes(LEGACY) || !bridge.exports.includes(LEGACY)
    || !bridge.imports.includes(MODERN) || bridge.soname !== SHIM) {
    throw new Error('Expected GraphicBuffer symbol bridge missing');
  }
  if (!bridge.needed.includes('libui.so')) throw new Error('Bridge must declare libui.so');
  if (before.soname !== after.soname
    || !same(sorted(before.imports), sorted(after.imports))
    || !same(sorted(before.exports), sorted(after.exports))) {
    throw new Error('Wrapper ABI symbols changed during dependency patch');
  }
  if (before.needed.includes(SHIM) || after.needed.filter(name => name === SHIM).length !== 1
    || !same(before.needed, after.needed.filter(name => name !== SHIM))) {
    throw new Error('Patch must add only the bridge and preserve existing dependency order');
  }
}

export function elf(filename) {
  const descriptor = fs.openSync(filename, 'r');
  const header = Buffer.alloc(20);
  try {
    if (fs.readSync(descriptor, header, 0, 20, 0) !== 20
      || !header.subarray(0, 4).equals(Buffer.from([127, 69, 76, 70])) || header[5] !== 1) {
      throw new Error(`Unsupported ELF header: ${filename}`);
    }
  } finally { fs.closeSync(descriptor); }
  const abi = `${header[4] === 2 ? 'ELF64' : 'ELF32'}-machine${header.readUInt16LE(18)}`;
  const text = execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8' });
  return { abi, ...parseReadelf(text) };
}

export function fileMetadata(filename) {
  const stat = fs.lstatSync(filename);
  if (!stat.isFile() || stat.nlink !== 1) throw new Error('Expected a regular, unshared vendor file');
  const context = execFileSync('getfattr', ['--only-values', '-n', 'security.selinux', filename],
    { stdio: ['ignore', 'pipe', 'pipe'] });
  if (!context.toString().startsWith('u:object_r:')) throw new Error('Vendor SELinux file context missing');
  return { mode: stat.mode & 0o7777, uid: stat.uid, gid: stat.gid, context: context.toString('hex') };
}

export function setMetadata(filename, metadata) {
  fs.chownSync(filename, metadata.uid, metadata.gid);
  fs.chmodSync(filename, metadata.mode);
  execFileSync('setfattr', ['-n', 'security.selinux', '-v', `0x${metadata.context}`, filename]);
  if (!same(fileMetadata(filename), metadata)) throw new Error('Vendor file metadata verification failed');
}

async function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const reports = path.join(project, 'vendor-overlay-reports');
  fs.mkdirSync(reports, { recursive: true });
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const base = roms.find(rom => rom.role === 'base');
  const shimRoot = path.join(project, 'shim-input');
  const metadata = JSON.parse(fs.readFileSync(path.join(shimRoot, 'shim-build.json')));
  validateShimSource(metadata, roms);
  const cached = await readVendorCache(vendorCacheDirectory(path.join(project, '.rom-cache'), base, extractorKey()), base, extractorKey());
  if (!cached) throw new Error('Verified stock vayu vendor cache is required');
  const sourceHash = await fileHash(cached.image);
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-vendor-overlay-'));
  const image = path.join(work, 'vendor-experiment.img');
  const mount = path.join(work, 'vendor');
  let mounted = false;
  const changes = [];
  try {
    const disk = fs.statfsSync(work);
    if (disk.bavail * disk.bsize < fs.statSync(cached.image).size + 512 * 1024 * 1024) {
      throw new Error('Not enough space for an independent experimental vendor image');
    }
    fs.copyFileSync(cached.image, image, fs.constants.COPYFILE_FICLONE);
    const filesystemHeader = execFileSync('dumpe2fs', ['-h', image],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    fs.writeFileSync(path.join(reports, 'filesystem-source.txt'), filesystemHeader);
    const sharedBlocks = /^Filesystem features:.*\bshared_blocks\b/m.test(filesystemHeader);
    if (sharedBlocks) {
      // Android OTA images can deduplicate ext4 data blocks. Linux cannot
      // mount those images writable until the private copy is unshared.
      const preparation = spawnSync('e2fsck', ['-f', '-y', '-E', 'unshare_blocks', image],
        { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 300000 });
      fs.writeFileSync(path.join(reports, 'filesystem-preparation.txt'),
        `${preparation.stdout ?? ''}${preparation.stderr ?? ''}`);
      if (preparation.error) throw preparation.error;
      if (![0, 1].includes(preparation.status)) {
        throw new Error(`Unable to unshare the private vendor copy: e2fsck exit ${preparation.status}`);
      }
    }
    fs.mkdirSync(mount);
    execFileSync('mount', ['-t', 'ext4', '-o', 'rw,loop', image, mount]);
    mounted = true;
    for (const [abi, directory] of [['ELF32-machine40', 'lib'], ['ELF64-machine183', 'lib64']]) {
      const build = metadata.builds.find(item => item.abi === abi);
      const shimSource = path.resolve(shimRoot, build.library);
      if (!shimSource.startsWith(`${shimRoot}/`)) throw new Error('Unexpected shim artifact path');
      const wrapper = path.join(mount, directory, WRAPPER);
      const wrapperMetadata = fileMetadata(wrapper);
      const oldBytes = fs.readFileSync(wrapper);
      const before = elf(wrapper);
      const bridge = elf(shimSource);
      const temporary = path.join(work, `${directory}-${WRAPPER}`);
      fs.writeFileSync(temporary, oldBytes);
      execFileSync('patchelf', ['--add-needed', SHIM, temporary]);
      const after = elf(temporary);
      validateElfPatch(before, after, bridge);
      const headers = execFileSync('readelf', ['--wide', '--program-headers', temporary], { encoding: 'utf8' });
      if (/^\s*LOAD\s+.*\sRWE\s/m.test(headers)) throw new Error('Patched wrapper contains a writable executable load segment');
      fs.writeFileSync(wrapper, fs.readFileSync(temporary));
      setMetadata(wrapper, wrapperMetadata);
      const shim = path.join(mount, directory, SHIM);
      if (fs.existsSync(shim)) throw new Error('Stock vendor unexpectedly already contains the shim');
      fs.copyFileSync(shimSource, shim);
      setMetadata(shim, wrapperMetadata);
      for (const [filename, original] of [[wrapper, oldBytes], [shim, null]]) {
        changes.push({ path: path.relative(mount, filename), abi,
          originalSha256: original ? digest(original) : null,
          sha256: digest(fs.readFileSync(filename)), metadata: fileMetadata(filename) });
      }
      fs.writeFileSync(path.join(reports, `${directory}-patched-elf.txt`),
        execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', wrapper], { encoding: 'utf8' }) + '\n' + headers);
    }
    const bundle = path.join(reports, 'vendor-graphics-overlay.tar.gz');
    execFileSync('tar', ['--xattrs', '--xattrs-include=security.selinux', '--numeric-owner', '--format=pax',
      '-czf', bundle, '-C', mount, ...changes.map(item => item.path)]);
    execFileSync('umount', [mount]);
    mounted = false;
    const fsck = execFileSync('e2fsck', ['-f', '-n', image], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    fs.writeFileSync(path.join(reports, 'filesystem-check.txt'), fsck);
    const originalUnchanged = await fileHash(cached.image) === sourceHash;
    if (!originalUnchanged) throw new Error('Original vendor cache changed unexpectedly');
    const manifest = { schema: 1, source: { base, donor: roms.find(rom => rom.role === 'donor'),
      stockVendorSha256: sourceHash, shimRun: process.env.SHIM_RUN_ID },
      status: 'graphics-overlay-tested-on-image-copy', readyToFlash: false, deviceBootTested: false,
      fullDependenciesResolved: false, selinuxPolicyAdapted: false, originalCacheUnchanged: originalUnchanged,
      filesystemCheck: 'passed', stockSharedBlocks: sharedBlocks, changes,
      bundle: { name: path.basename(bundle), sha256: await fileHash(bundle), bytes: fs.statSync(bundle).size } };
    fs.writeFileSync(path.join(reports, 'overlay-manifest.json'), JSON.stringify(manifest, null, 2));
    const summary = '# Vayu experimental graphics vendor overlay\n\n'
      + `Applied GraphicBuffer bridge to ARM32 and ARM64 wrappers on an independent copy of the verified stock vendor image. Files in the overlay: ${changes.length}.\n\n`
      + 'Existing ELF imports/exports and dependency order were preserved; only the bridge dependency was added. File permissions, owner and SELinux labels were retained. The modified ext4 image passed e2fsck, and the original cache hash remained unchanged.\n\n'
      + 'The overlay bundle contains the two patched wrappers and two bridge libraries. It is an assembly input, not a recovery ZIP. Other Android 11 runtime dependencies, linker namespaces, SELinux policy, VINTF and boot adaptation remain unresolved. No phone partition was read or written by this workflow.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
  } finally {
    if (mounted) {
      try { execFileSync('umount', [mount]); mounted = false; }
      catch { console.error(`Unable to unmount experimental image: ${mount}`); }
    }
    if (!mounted) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../vendor-overlay-reports');
    fs.mkdirSync(reports, { recursive: true });
    fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.stack);
    process.exitCode = 1;
  });
}
