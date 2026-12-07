import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { extractorKey, readVendorCache, vendorCacheDirectory, fileHash } from './cache.mjs';
import { elf, fileMetadata, setMetadata } from './vendor-overlay.mjs';
import { mediaConstants } from './media-constants.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';

const ABI = 'ELF32-machine40';
const BRIDGE = 'libvayu_media_compat.so';
const TARGET = 'lib/vndk/libstagefright_omx.so';
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const sorted = values => values.map(value => JSON.stringify(value)).sort();

export function validateMediaSource(metadata, roms) {
  if (metadata.schema !== 1 || metadata.emulatorTestPassed !== true) throw new Error('Passing media execution report required');
  for (const role of ['base', 'donor']) {
    const rom = roms.find(item => item.role === role);
    if (!rom || metadata.source?.[role]?.version !== rom.version || metadata.source[role].md5 !== rom.md5) {
      throw new Error('Media source differs from selected ROM pair');
    }
  }
  const constants = metadata.constants;
  if (metadata.sourcePath !== '/vayu/system/lib/libstagefright.so'
    || !/^[a-f0-9]{64}$/.test(metadata.sourceSha256 ?? '') || !/^[a-f0-9]{64}$/.test(metadata.librarySha256 ?? '')
    || constants?.length !== 10 || new Set(constants.map(item => item.name)).size !== 10
    || constants.some(item => !/^_ZN7android\d+MEDIA_MIMETYPE_[A-Z0-9_]+E$/.test(item.name)
      || item.pointerBytes !== 4 || typeof item.value !== 'string' || !/^[a-z]+\/[^\s\0]+$/.test(item.value))) {
    throw new Error('Ten checked ARM32 MIME pointer constants required');
  }
}

export function validateMediaElfPatch(before, after, bridge, constants) {
  if ([before, after, bridge].some(item => item.abi !== ABI)) throw new Error('Media ELF ABI mismatch');
  if (before.soname !== 'libstagefright_omx.so' || bridge.soname !== BRIDGE
    || bridge.imports.length || bridge.needed.length
    || !same([...bridge.exports].sort(), constants.map(item => item.name).sort())
    || constants.some(item => !before.imports.includes(item.name))) throw new Error('Media bridge exports or target imports differ');
  for (const field of ['imports', 'exports', 'versionedImports', 'versionedExports']) {
    if (!same(sorted(before[field]), sorted(after[field]))) throw new Error(`Media target ABI symbols changed: ${field}`);
  }
  if (before.soname !== after.soname || before.needed.includes(BRIDGE)
    || after.needed.filter(name => name === BRIDGE).length !== 1
    || !same(before.needed, after.needed.filter(name => name !== BRIDGE))) {
    throw new Error('Media patch must add only the bridge and preserve dependency order');
  }
}

async function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const reports = path.join(project, 'media-overlay-reports');
  fs.mkdirSync(reports, { recursive: true });
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const base = roms.find(rom => rom.role === 'base');
  const input = path.join(project, 'media-input');
  const metadata = JSON.parse(fs.readFileSync(path.join(input, 'media-build.json')));
  validateMediaSource(metadata, roms);
  await verifiedRuntimeInputs();
  const source = path.join(runtimeRoot, 'vayu/lib/libstagefright.so');
  const bridgeSource = path.join(input, BRIDGE);
  if (!fs.lstatSync(bridgeSource).isFile() || await fileHash(bridgeSource) !== metadata.librarySha256
    || await fileHash(source) !== metadata.sourceSha256) throw new Error('Media source or bridge checksum differs');
  const values = filename => mediaConstants(fs.readFileSync(filename), metadata.constants.map(item => item.name))
    .map(({ name, value, pointerBytes }) => ({ name, value, pointerBytes }));
  const expected = metadata.constants.map(({ name, value, pointerBytes }) => ({ name, value, pointerBytes }));
  if (!same(values(source), expected) || !same(values(bridgeSource), expected)) throw new Error('Media pointer values differ from tested source');
  const cached = await readVendorCache(vendorCacheDirectory(path.join(project, '.rom-cache'), base, extractorKey()), base, extractorKey());
  if (!cached) throw new Error('Verified stock vayu vendor cache required');
  const sourceHash = await fileHash(cached.image);
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-media-overlay-'));
  const image = path.join(work, 'vendor-experiment.img');
  const mount = path.join(work, 'vendor');
  let mounted = false;
  try {
    const disk = fs.statfsSync(work);
    if (disk.bavail * disk.bsize < fs.statSync(cached.image).size + 512 * 1024 * 1024) throw new Error('Insufficient space for private vendor copy');
    fs.copyFileSync(cached.image, image, fs.constants.COPYFILE_FICLONE);
    const header = execFileSync('dumpe2fs', ['-h', image], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    fs.writeFileSync(path.join(reports, 'filesystem-source.txt'), header);
    const sharedBlocks = /^Filesystem features:.*\bshared_blocks\b/m.test(header);
    if (sharedBlocks) {
      const result = spawnSync('e2fsck', ['-f', '-y', '-E', 'unshare_blocks', image],
        { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 300000 });
      fs.writeFileSync(path.join(reports, 'filesystem-preparation.txt'), `${result.stdout ?? ''}${result.stderr ?? ''}`);
      if (result.error) throw result.error;
      if (![0, 1].includes(result.status)) throw new Error(`Private image unshare failed: ${result.status}`);
    }
    fs.mkdirSync(mount);
    execFileSync('mount', ['-t', 'ext4', '-o', 'rw,loop', image, mount]);
    mounted = true;
    const target = path.join(mount, TARGET);
    const originalMetadata = fileMetadata(target);
    const originalSha256 = await fileHash(target);
    const before = elf(target);
    const bridge = elf(bridgeSource);
    const temporary = path.join(work, 'libstagefright_omx.so');
    fs.copyFileSync(target, temporary);
    execFileSync('patchelf', ['--add-needed', BRIDGE, temporary]);
    const after = elf(temporary);
    validateMediaElfPatch(before, after, bridge, metadata.constants);
    const headers = execFileSync('readelf', ['--wide', '--program-headers', temporary], { encoding: 'utf8' });
    if (/^\s*LOAD\s+.*\sRWE\s/m.test(headers)) throw new Error('Writable executable LOAD segment in patched media library');
    fs.writeFileSync(target, fs.readFileSync(temporary));
    setMetadata(target, originalMetadata);
    const bridgePath = path.join(mount, 'lib/vndk', BRIDGE);
    if (fs.existsSync(bridgePath)) throw new Error('Stock vendor already contains media bridge');
    fs.copyFileSync(bridgeSource, bridgePath);
    setMetadata(bridgePath, originalMetadata);
    const changes = [];
    for (const filename of [target, bridgePath]) changes.push({ path: path.relative(mount, filename), abi: ABI,
      originalSha256: filename === target ? originalSha256 : null,
      sha256: await fileHash(filename), metadata: fileMetadata(filename) });
    fs.writeFileSync(path.join(reports, 'patched-elf.txt'),
      execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', target], { encoding: 'utf8' }) + '\n' + headers);
    const bundle = path.join(reports, 'vendor-media-overlay.tar.gz');
    execFileSync('tar', ['--xattrs', '--xattrs-include=security.selinux', '--numeric-owner', '--format=pax',
      '-czf', bundle, '-C', mount, ...changes.map(item => item.path)]);
    execFileSync('umount', [mount]);
    mounted = false;
    const fsck = execFileSync('e2fsck', ['-f', '-n', image], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    fs.writeFileSync(path.join(reports, 'filesystem-check.txt'), fsck);
    if (await fileHash(cached.image) !== sourceHash) throw new Error('Original vendor cache changed');
    const manifest = { schema: 1, source: { base, donor: roms.find(rom => rom.role === 'donor'),
      stockVendorSha256: sourceHash, mediaRun: process.env.MEDIA_RUN_ID },
      status: 'media-overlay-tested-on-image-copy', filesystemCheck: 'passed', stockSharedBlocks: sharedBlocks,
      originalCacheUnchanged: true, bridgeValuesVerified: true, sourceLibrarySha256: metadata.sourceSha256,
      constants: metadata.constants, changes, dependencyPatchValidated: true,
      namespaceValidated: false, codecRuntimeTested: false, readyToPackage: false,
      installedInRom: false, deviceBootTested: false,
      bundle: { name: path.basename(bundle), bytes: fs.statSync(bundle).size, sha256: await fileHash(bundle) } };
    fs.writeFileSync(path.join(reports, 'media-overlay-manifest.json'), JSON.stringify(manifest, null, 2));
    const summary = '# ARM32 media overlay on a private vendor image\n\n'
      + 'Patched /vendor/lib/vndk/libstagefright_omx.so and added its ten-value MIME bridge in the same directory. Original imports, exports, symbol versions and dependency order were preserved; only the bridge DT_NEEDED was added. Bridge pointers and strings match the checksum-verified vayu source.\n\n'
      + 'Owner, permissions and SELinux labels were retained. The private ext4 image passed e2fsck and the stock cache checksum is unchanged. The image remains on the GitHub runner; the report artifact contains only the two-file overlay and diagnostics.\n\n'
      + 'This verifies a file patch, not media codec execution, namespace resolution, boot or hardware. No runtime libraries were installed into a complete port ROM. Package and device-boot status remain false.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
  } finally {
    if (mounted) {
      try { execFileSync('umount', [mount]); mounted = false; }
      catch { console.error(`Unable to unmount media image: ${mount}`); }
    }
    if (!mounted) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../media-overlay-reports');
    fs.mkdirSync(reports, { recursive: true });
    fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
    console.error(error.stack);
    process.exitCode = 1;
  });
}
