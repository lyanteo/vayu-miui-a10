import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { createReviewer } from './compatibility-review.mjs';
import { parseReadelf } from './native-audit.mjs';
import { validateElfPatch } from './vendor-overlay.mjs';
import { validateMediaSource, validateMediaElfPatch } from './media-overlay.mjs';
import { validateCxxUnwindPatch } from './runtime-unwind-patch.mjs';

const ABIS = ['ELF32-machine40', 'ELF64-machine183'];
const SHIM = 'libvayu_graphicbuffer_compat.so';
const WRAPPER = 'libalRnBRT_GL_GBWRAPPER.so';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function applyGraphicsInventory(native, manifest, libraries) {
  if (manifest.schema !== 1 || manifest.status !== 'graphics-overlay-tested-on-image-copy'
    || manifest.filesystemCheck !== 'passed' || manifest.originalCacheUnchanged !== true) {
    throw new Error('A successful vendor image overlay report is required');
  }
  for (const role of ['base', 'donor']) {
    if (!native.source?.[role] || native.source[role] !== manifest.source?.[role]?.version) {
      throw new Error(`Overlay ${role} source differs from the native inventory`);
    }
  }
  const expected = ['lib', 'lib64'].flatMap(directory => [`${directory}/${WRAPPER}`, `${directory}/${SHIM}`]);
  if (manifest.changes?.length !== expected.length || libraries.length !== expected.length
    || new Set(manifest.changes.map(item => item.path)).size !== expected.length
    || expected.some(filename => !manifest.changes.some(item => item.path === filename))) {
    throw new Error('Exactly the four expected graphics overlay files are required');
  }
  const replacements = new Map(libraries.map(item => [item.path, item]));
  if (replacements.size !== expected.length) throw new Error('Duplicate overlay ELF paths');
  for (const [index, directory] of ['lib', 'lib64'].entries()) {
    const wrapperPath = `/vendor/${directory}/${WRAPPER}`;
    const bridgePath = `/vendor/${directory}/${SHIM}`;
    const originals = native.baseVendor.filter(item => item.path === wrapperPath);
    const wrapper = replacements.get(wrapperPath);
    const bridge = replacements.get(bridgePath);
    if (originals.length !== 1 || !wrapper || !bridge
      || wrapper.abi !== ABIS[index] || bridge.abi !== ABIS[index]
      || native.baseVendor.some(item => item.path === bridgePath)) {
      throw new Error(`Unexpected original or patched ELF inventory for ${directory}`);
    }
    validateElfPatch(originals[0], wrapper, bridge);
    for (const item of [wrapper, bridge]) {
      const change = manifest.changes.find(entry => `/vendor/${entry.path}` === item.path);
      if (change.abi !== item.abi || change.sha256 !== item.sha256) {
        throw new Error(`Overlay ELF checksum or ABI differs from its manifest: ${item.path}`);
      }
    }
    for (const field of ['versionedImports', 'versionedExports']) {
      const normalize = values => values.map(value => JSON.stringify(value)).sort();
      if (JSON.stringify(normalize(originals[0][field])) !== JSON.stringify(normalize(wrapper[field]))) {
        throw new Error(`Wrapper versioned symbols changed: ${field}`);
      }
    }
  }
  return { ...native, baseVendor: [...native.baseVendor.map(item => replacements.get(item.path) ?? item),
    ...libraries.filter(item => item.soname === SHIM)] };
}

export function reviewRuntimeScenario(native, provider, overrides, name) {
  if (native.schema !== 1 || provider.schema !== 1 || native.symbolParser !== 2 || provider.symbolParser !== 2
    || native.source.base !== provider.source.base.version || native.source.donor !== provider.source.donor.version) {
    throw new Error('Corrected inventories for the same ROM pair are required');
  }
  const review = createReviewer(native, provider.vayuSystem, overrides);
  const results = native.baseVendor.filter(item => ABIS.includes(item.abi)).map(review);
  const gaps = new Map();
  const missing = new Map();
  for (const result of results) {
    for (const entry of result.missingDependencies) {
      missing.set(`${result.abi}:${entry.requester}:${entry.name}`, { abi: result.abi, ...entry });
    }
    for (const failure of result.failures) for (const request of failure.imports) {
      const key = `${result.abi}:${request.name}@${request.version ?? ''}`;
      if (!gaps.has(key)) gaps.set(key, { abi: result.abi, ...request, requesters: new Set() });
      gaps.get(key).requesters.add(failure.path);
    }
  }
  return { name, hypotheticalRuntimeOverrides: true, runtimeFilesCopied: false, readyToPackage: false,
    namespaceValidated: false, deviceBootTested: false, overridePaths: overrides.map(item => item.path),
    roots: results.length, rootsWithMissingDependencies: results.filter(item => item.missingDependencies.length).length,
    rootsWithSymbolGaps: results.filter(item => item.failures.length).length,
    missingDependencies: [...missing.values()],
    symbolGaps: [...gaps.values()].map(item => ({ ...item, requesters: [...item.requesters] })) };
}

export function applyMediaInventory(native, manifest, libraries, roms) {
  if (manifest.schema !== 1 || manifest.status !== 'media-overlay-tested-on-image-copy'
    || manifest.filesystemCheck !== 'passed' || manifest.originalCacheUnchanged !== true
    || manifest.bridgeValuesVerified !== true || manifest.dependencyPatchValidated !== true) {
    throw new Error('A successful media image overlay report is required');
  }
  validateMediaSource({ schema: 1, emulatorTestPassed: true, source: manifest.source,
    sourcePath: '/vayu/system/lib/libstagefright.so', sourceSha256: manifest.sourceLibrarySha256,
    librarySha256: manifest.changes?.find(item => item.path === 'lib/vndk/libvayu_media_compat.so')?.sha256,
    constants: manifest.constants }, roms);
  for (const role of ['base', 'donor']) {
    if (native.source?.[role] !== manifest.source[role].version) throw new Error('Media overlay inventory ROM version differs');
  }
  const target = '/vendor/lib/vndk/libstagefright_omx.so';
  const bridge = '/vendor/lib/vndk/libvayu_media_compat.so';
  const expected = [target, bridge];
  if (libraries.length !== 2 || manifest.changes?.length !== 2
    || new Set(libraries.map(item => item.path)).size !== 2
    || new Set(manifest.changes.map(item => item.path)).size !== 2
    || expected.some(filename => !libraries.some(item => item.path === filename))
    || native.baseVendor.some(item => item.path === bridge)) throw new Error('Exactly the two expected media files are required');
  const originals = native.baseVendor.filter(item => item.path === target);
  if (originals.length !== 1) throw new Error('Exactly one original ARM32 media target required');
  const replacement = libraries.find(item => item.path === target);
  const shim = libraries.find(item => item.path === bridge);
  validateMediaElfPatch(originals[0], replacement, shim, manifest.constants);
  for (const item of libraries) {
    const change = manifest.changes.find(entry => `/vendor/${entry.path}` === item.path);
    if (!change || change.abi !== item.abi || change.sha256 !== item.sha256) throw new Error('Media overlay ELF checksum or ABI differs');
  }
  return { ...native, baseVendor: [...native.baseVendor.map(item => item.path === target ? replacement : item), shim] };
}

export function validateRuntimeBundleInventory(native, provider, manifest, libraries, roms) {
  if (manifest.schema !== 1 || manifest.cxxUnwindDependencyPatched !== true || manifest.cxxPatches?.length !== 2
    || manifest.namespaceQemuResults?.length !== 2 || !manifest.namespaceQemuResults.every(item => item.passed && item.cxxNegativeControlPassed)
    || !manifest.binderTestsIncluded) throw new Error('Runtime bundle requires patched C++ and passing isolated controls');
  for (const role of ['base', 'donor']) {
    const rom = roms.find(item => item.role === role);
    if (manifest.source?.[role]?.md5 !== rom.md5 || manifest.source[role].version !== rom.version
      || native.source[role] !== rom.version) throw new Error('Runtime bundle ROM source differs');
  }
  for (const [abi, directory] of ABIS.map((abi, index) => [abi, index ? 'lib64' : 'lib'])) {
    const patches = manifest.cxxPatches.filter(item => item.abi === abi);
    const original = provider.vayuSystem.filter(item => item.abi === abi && item.path.endsWith(`com.android.vndk.current.apex!/${directory}/libc++.so`));
    const cxx = libraries.filter(item => item.abi === abi && item.soname === 'libc++.so');
    const unwind = libraries.filter(item => item.abi === abi && item.soname === 'libvayu_unwind_compat.so');
    if (patches.length !== 1 || original.length !== 1 || cxx.length !== 1 || unwind.length !== 1
      || patches[0].patchedSha256 !== cxx[0].sha256 || patches[0].bridgeSha256 !== unwind[0].sha256
       || patches[0].originalCacheUnchanged !== true || patches[0].versionedSymbolsPreserved !== true
       || patches[0].loadedDataPreserved !== true || patches[0].zeroFillPreserved !== true
       || patches[0].unwindMetadataPreserved !== true) throw new Error('Runtime bundle C++ patch provenance differs');
    validateCxxUnwindPatch(original[0], cxx[0], unwind[0]);
  }
  const names = new Set();
  for (const item of libraries) {
    const id = `${item.abi}:${item.soname}`;
    if (!item.soname || names.has(id) || ['libc.so', 'libdl.so', 'libm.so', 'ld-android.so'].includes(item.soname)) throw new Error('Runtime providers duplicated or replacing bionic');
    names.add(id);
  }
  return libraries;
}

function readRuntimeBundle(root, native, provider, roms) {
  const metadata = JSON.parse(fs.readFileSync(path.join(root, 'bundle.json')));
  const bundle = path.join(root, 'native-runtime.tar.gz');
  const bytes = fs.readFileSync(bundle);
  if (metadata.filename !== path.basename(bundle) || metadata.bytes !== bytes.length || metadata.sha256 !== sha256(bytes)) throw new Error('Runtime bundle checksum differs');
  const read = member => execFileSync('tar', ['-xOzf', bundle, '--', `native-runtime/${member}`], { maxBuffer: 8 * 1024 * 1024 });
  const manifest = JSON.parse(read('manifest.json'));
  const libraryEntries = manifest.files.filter(item => /^(lib|lib64)\/[^/]+\.so$/.test(item.path)
    && !['libc.so', 'libdl.so', 'libm.so', 'libvayu_throw_test.so', 'libvayu_namespace_binder.so', 'libvayu_namespace_unwind.so'].includes(path.basename(item.path)));
  const work = fs.mkdtempSync(path.join(root, 'runtime-elf-review-'));
  try {
    const libraries = libraryEntries.map(item => {
      const data = read(item.path);
      const wide = item.path.startsWith('lib64/');
      if (data.length !== item.bytes || sha256(data) !== item.sha256 || data.length < 20
        || data.subarray(0, 4).toString('hex') !== '7f454c46' || data[5] !== 1
        || data[4] !== (wide ? 2 : 1) || data.readUInt16LE(18) !== (wide ? 183 : 40)
        || item.abi !== ABIS[wide ? 1 : 0]) throw new Error('Runtime bundle file checksum or ABI differs');
      const filename = path.join(work, item.path.replaceAll('/', '-'));
      fs.writeFileSync(filename, data);
      return { path: `/vayu/runtime-candidate/${item.path}`, abi: item.abi, sha256: item.sha256,
        ...parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8' })) };
    });
    return { libraries: validateRuntimeBundleInventory(native, provider, manifest, libraries, roms), manifest, bundleSha256: metadata.sha256 };
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
}

function readOverlay(root, manifest, bundleName = 'vendor-graphics-overlay.tar.gz',
  members = ['lib', 'lib64'].flatMap(folder => [WRAPPER, SHIM].map(name => `${folder}/${name}`))) {
  const bundle = path.join(root, bundleName);
  const bytes = fs.readFileSync(bundle);
  if (manifest.bundle?.name !== path.basename(bundle) || manifest.bundle.bytes !== bytes.length
    || manifest.bundle.sha256 !== sha256(bytes)) throw new Error('Overlay bundle checksum mismatch');
  // Stream individual allowlisted archive members; never restore archive paths,
  // ownership or xattrs on the review runner.
  const directory = fs.mkdtempSync(path.join(root, 'elf-review-'));
  try {
    return members.map(member => {
      const data = execFileSync('tar', ['-xOzf', bundle, '--', member], { maxBuffer: 8 * 1024 * 1024 });
      if (data.length < 20 || !data.subarray(0, 4).equals(Buffer.from([127, 69, 76, 70]))
        || data[5] !== 1 || ![1, 2].includes(data[4])) throw new Error(`Unsupported overlay ELF: ${member}`);
      const filename = path.join(directory, member.replaceAll('/', '-'));
      fs.writeFileSync(filename, data);
      const text = execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename],
        { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
      return { path: `/vendor/${member}`, sha256: sha256(data),
        abi: `${data[4] === 2 ? 'ELF64' : 'ELF32'}-machine${data.readUInt16LE(18)}`, ...parseReadelf(text) };
    });
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
}

function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const readInventory = name => JSON.parse(gunzipSync(fs.readFileSync(path.join(project, name, 'linker-inventory.json.gz'))));
  const native = readInventory('native-input');
  const provider = readInventory('provider-input');
  const overlayRoot = path.join(project, 'overlay-input');
  const manifest = JSON.parse(fs.readFileSync(path.join(overlayRoot, 'overlay-manifest.json')));
  const patched = applyGraphicsInventory(native, manifest, readOverlay(overlayRoot, manifest));
  const vndk = provider.vayuSystem.filter(item =>
    /\/apex\/com\.android\.vndk\.current\.apex!\/lib(?:64)?\/[^/]+\.so$/.test(item.path));
  if (!vndk.length) throw new Error('Vayu VNDK 30 inventory missing');
  const logs = ABIS.map((abi, index) => {
    const filename = `/vayu/system/${index ? 'lib64' : 'lib'}/liblog.so`;
    const entries = provider.vayuSystem.filter(item => item.abi === abi && item.path === filename && item.soname === 'liblog.so');
    if (entries.length !== 1) throw new Error(`Exactly one stock liblog required for ${abi}`);
    return entries[0];
  });
  const scenarios = [
    reviewRuntimeScenario(native, provider, vndk, 'stock-vendor-vndk30'),
    reviewRuntimeScenario(patched, provider, vndk, 'graphics-overlay-vndk30'),
    reviewRuntimeScenario(patched, provider, [...vndk, ...logs], 'graphics-overlay-vndk30-vayu-liblog'),
  ];
  let mediaManifest;
  let mediaPatched;
  if (process.env.MEDIA_OVERLAY_RUN_ID) {
    const mediaRoot = path.join(project, 'media-overlay-input');
    mediaManifest = JSON.parse(fs.readFileSync(path.join(mediaRoot, 'media-overlay-manifest.json')));
    const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
    if (mediaManifest.source.mediaRun !== process.env.MEDIA_SOURCE_RUN_ID) throw new Error('Media candidate provenance differs');
    const mediaLibraries = readOverlay(mediaRoot, mediaManifest, 'vendor-media-overlay.tar.gz',
      ['lib/vndk/libstagefright_omx.so', 'lib/vndk/libvayu_media_compat.so']);
    mediaPatched = applyMediaInventory(patched, mediaManifest, mediaLibraries, roms);
    scenarios.push(reviewRuntimeScenario(mediaPatched, provider, [...vndk, ...logs], 'graphics-media-overlays-vndk30-vayu-liblog'));
  }
  let runtimeBundle;
  if (process.env.RUNTIME_BUNDLE_RUN_ID) {
    if (!mediaPatched) throw new Error('Runtime candidate review requires verified media overlay');
    runtimeBundle = readRuntimeBundle(path.join(project, 'runtime-bundle-input'), native, provider,
      JSON.parse(fs.readFileSync(path.join(project, 'roms.json'))));
    const replacements = new Set(runtimeBundle.libraries.map(item => `${item.abi}:${item.soname}`));
    const overrides = [...vndk, ...logs].filter(item => !replacements.has(`${item.abi}:${item.soname}`));
    scenarios.push({ ...reviewRuntimeScenario(mediaPatched, provider, [...overrides, ...runtimeBundle.libraries],
      'graphics-media-overlays-patched-cxx-binder-runtime'), runtimeCandidateFilesVerified: runtimeBundle.libraries.length,
      cxxDependencyPatchedOnFileCopies: true, runtimeBundleRun: process.env.RUNTIME_BUNDLE_RUN_ID });
  }
  const report = { schema: 1, source: { ...native.source, nativeRun: process.env.NATIVE_RUN_ID,
    providerRun: process.env.PROVIDER_RUN_ID, overlayRun: process.env.OVERLAY_RUN_ID,
    mediaOverlayRun: process.env.MEDIA_OVERLAY_RUN_ID, mediaSourceRun: process.env.MEDIA_SOURCE_RUN_ID,
    runtimeBundleRun: process.env.RUNTIME_BUNDLE_RUN_ID },
    graphicsOverlayVerifiedFromBundle: true, overlayBundleSha256: manifest.bundle.sha256,
    mediaOverlayVerifiedFromBundle: Boolean(mediaManifest), mediaOverlayBundleSha256: mediaManifest?.bundle.sha256,
    runtimeBundleVerified: Boolean(runtimeBundle), runtimeBundleSha256: runtimeBundle?.bundleSha256,
    method: 'Optimistic union of DT_NEEDED alternatives with versioned symbols; no namespace or load-order simulation',
    readyToPackage: false, scenarios };
  const output = path.join(project, 'runtime-reports');
  fs.mkdirSync(output, { recursive: true });
  fs.writeFileSync(path.join(output, 'runtime-scenarios.json'), JSON.stringify(report, null, 2));
  const summary = '# Vendor runtime follow-up\n\n'
    + 'The four real graphics overlay ELF files were checked against their bundle and file checksums, selected ROM versions, and original wrapper symbols.\n\n'
    + (mediaManifest ? 'The two media overlay ELF files were also checked against the successful image-patch report, bundle/file checksums, original ABI symbols, source ROM pair and tested MIME constants.\n\n' : '')
    + (runtimeBundle ? 'The runtime bundle was checksum verified. Its two patched libc++ files preserve versioned symbols and original dependency order with a real unwind DT_NEEDED. Selected Binder/logging dependencies are included transitively. These are diagnostic file copies; lookup placement remains a hypothesis for the ROM.\n\n' : '')
    + '| Scenario | Roots | Roots with symbol gaps | Distinct ABI/name/version gaps | Missing dependency edges |\n'
    + '| --- | ---: | ---: | ---: | ---: |\n'
    + scenarios.map(item => `| ${item.name} | ${item.roots} | ${item.rootsWithSymbolGaps} | ${item.symbolGaps.length} | ${item.missingDependencies.length} |`).join('\n')
    + '\n\nThe graphics overlay adds two bridge libraries to the reviewed roots. VNDK and liblog choices are hypothetical runtime lookup overrides; no runtime libraries were installed into an image by this review. The Android 10 framework runtime is retained in the model. Namespace visibility, private ABI, logging protocol, Binder, SELinux, VINTF, boot and hardware behavior remain untested.\n';
  fs.writeFileSync(path.join(output, 'summary.md'), summary);
  console.log(summary);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  try { main(); }
  catch (error) { console.error(error.stack); process.exitCode = 1; }
}
