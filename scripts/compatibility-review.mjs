import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync, gunzipSync } from 'node:zlib';

const ANDROID_ABIS = new Set(['ELF32-machine40', 'ELF64-machine183']);
const CORE = new Set(['libc.so', 'libdl.so', 'libm.so', 'libbinder.so', 'libbinder_ndk.so',
  'libhidlbase.so', 'libutils.so', 'liblog.so', 'libc++.so', 'libcutils.so']);
const key = (abi, name) => `${abi}:${name}`;

function indexLibraries(inventory) {
  const result = new Map();
  for (const item of inventory) {
    for (const name of new Set([item.soname, path.basename(item.path)].filter(Boolean))) {
      const id = key(item.abi, name);
      if (!result.has(id)) result.set(id, []);
      result.get(id).push(item);
    }
  }
  return result;
}

export function providesSymbol(definition, request) {
  // Android's linker accepts a global unversioned definition for a requested
  // version absent from the defining DSO. Keep this screening optimistic.
  return definition.name === request.name && (request.version
    ? !definition.version || definition.version === request.version : definition.default === true || !definition.version);
}

export function createReviewer(native, vayu, overrides = []) {
  const baseline = indexLibraries([...native.baseVendor, ...native.donorSystem]);
  const candidates = indexLibraries(vayu);
  const preferred = indexLibraries(overrides);
  const symbolCandidates = new Map();
  const all = [...native.baseVendor, ...native.donorSystem, ...vayu];
  for (const item of all) {
    if (!Array.isArray(item.versionedImports) || !Array.isArray(item.versionedExports)) {
      throw new Error('Full versioned inventories required; rerun native and provider inspection');
    }
  }
  for (const item of vayu) {
    for (const definition of item.versionedExports) {
      const id = key(item.abi, definition.name);
      if (!symbolCandidates.has(id)) symbolCandidates.set(id, []);
      symbolCandidates.get(id).push({ item, definition });
    }
  }
  return root => {
    const nodes = new Map();
    const missingDependencies = [];
    const ambiguousDependencies = [];
    const pending = [root];
    while (pending.length) {
      const item = pending.pop();
      if (nodes.has(item.path)) continue;
      nodes.set(item.path, item);
      for (const name of item.needed) {
        const id = key(item.abi, name);
        const providers = item.abi === root.abi && [root.soname, path.basename(root.path)].includes(name)
          ? [root] : preferred.get(id) ?? baseline.get(id) ?? candidates.get(id) ?? [];
        if (!providers.length) missingDependencies.push({ requester: item.path, name });
        if (providers.length > 1) ambiguousDependencies.push({ requester: item.path, name,
          providers: providers.map(provider => provider.path) });
        pending.push(...providers);
      }
    }
    // All alternatives are included to find necessary conditions, not to guess
    // Android namespace visibility or choose between different VNDK variants.
    const exports = new Map();
    for (const item of nodes.values()) {
      for (const definition of item.versionedExports) {
        if (!exports.has(definition.name)) exports.set(definition.name, []);
        exports.get(definition.name).push(definition);
      }
    }
    const failures = [];
    for (const item of nodes.values()) {
      if (item.path !== root.path && !item.path.startsWith('/vayu/')) continue;
      const unmatched = item.versionedImports.filter(request =>
        !(exports.get(request.name) ?? []).some(definition => providesSymbol(definition, request)));
      if (!unmatched.length) continue;
      failures.push({ path: item.path, imports: unmatched.map(request => ({ ...request,
        vayuProviders: [...new Set((symbolCandidates.get(key(item.abi, request.name)) ?? [])
          .filter(candidate => providesSymbol(candidate.definition, request))
          .map(candidate => candidate.item.path))],
      })) });
    }
    return { path: root.path, abi: root.abi, soname: root.soname,
      runtimeCore: CORE.has(root.soname ?? path.basename(root.path)),
      addedVayuDependencies: [...nodes.values()].filter(item => item.path.startsWith('/vayu/')
        && item.path !== root.path).map(item => item.path),
      missingDependencies, ambiguousDependencies, failures };
  };
}

export function compareVndkScenario(native, provider) {
  const overrides = provider.vayuSystem.filter(item =>
    /\/apex\/com\.android\.vndk\.current\.apex!\/lib(?:64)?\/[^/]+\.so$/.test(item.path));
  if (!overrides.length) throw new Error('Vayu VNDK APEX inventory missing');
  const review = createReviewer(native, provider.vayuSystem, overrides);
  const results = native.baseVendor.filter(item => ANDROID_ABIS.has(item.abi)).map(review);
  const gaps = new Map();
  for (const result of results) for (const failure of result.failures) for (const item of failure.imports) {
    const id = `${result.abi}:${item.name}@${item.version ?? ''}`;
    if (!gaps.has(id)) gaps.set(id, { abi: result.abi, ...item, requesters: new Set() });
    gaps.get(id).requesters.add(failure.path);
  }
  return { name: 'Vayu VNDK 30 preferred for vendor dependency lookup',
    hypothetical: true, filesCopied: false, readyToPackage: false,
    overridePaths: overrides.map(item => item.path), roots: results.length,
    rootsWithMissingDependencies: results.filter(item => item.missingDependencies.length).length,
    rootsWithSymbolGaps: results.filter(item => item.failures.length).length,
    symbolGaps: [...gaps.values()].map(item => ({ ...item, requesters: [...item.requesters] })),
    note: 'Framework continues to use Android 10. This is a hypothetical isolated vendor lookup, not a validated linker configuration. LL-NDK, binder behavior, HAL interfaces, SELinux and boot remain unchecked.' };
}

export function reviewCompatibility(native, provider, map) {
  if (native.schema !== 1 || provider.schema !== 1
    || native.source.base !== provider.source.base.version
    || native.source.donor !== provider.source.donor.version) {
    throw new Error('Native and provider inventories must describe the same ROM versions');
  }
  if (native.symbolParser !== 2 || provider.symbolParser !== 2) {
    throw new Error('Inventories must include ARM IFUNC definitions; rerun both inspections');
  }
  const requestedPaths = new Set([
    ...map.candidateLibraries.map(item => item.path),
    ...[...map.libraryProviders, ...map.symbolProviders].flatMap(item => item.requesters),
  ]);
  const roots = [...native.baseVendor, ...provider.vayuSystem]
    .filter(item => ANDROID_ABIS.has(item.abi) && requestedPaths.has(item.path));
  if (!roots.length) throw new Error('No requested ELF files found in the full inventories');
  const review = createReviewer(native, provider.vayuSystem);
  const results = roots.map(review);
  const symbolGaps = new Map();
  for (const result of results) for (const failure of result.failures) for (const request of failure.imports) {
    const id = `${result.abi}:${request.name}@${request.version ?? ''}`;
    if (!symbolGaps.has(id)) symbolGaps.set(id, { abi: result.abi, ...request, requesters: new Set() });
    symbolGaps.get(id).requesters.add(failure.path);
  }
  return { schema: 1, source: { ...native.source, nativeRun: process.env.NATIVE_RUN_ID,
    providerRun: process.env.PROVIDER_RUN_ID },
    method: 'Optimistic union of declared DT_NEEDED dependency closures, with ELF symbol versions',
    namespaceValidated: false, vintfValidated: false, selinuxValidated: false,
    kernelValidated: false, bootTested: false, readyToPackage: false,
    results, symbolGaps: [...symbolGaps.values()].map(item => ({ ...item, requesters: [...item.requesters] })) };
}

function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const native = JSON.parse(gunzipSync(fs.readFileSync(path.join(project, 'native-input/linker-inventory.json.gz'))));
  const provider = JSON.parse(gunzipSync(fs.readFileSync(path.join(project, 'provider-input/linker-inventory.json.gz'))));
  const map = JSON.parse(fs.readFileSync(path.join(project, 'provider-input/provider-map.json')));
  const result = reviewCompatibility(native, provider, map);
  const scenario = compareVndkScenario(native, provider);
  const root = path.join(project, 'compatibility-reports');
  fs.mkdirSync(root, { recursive: true });
  for (const kind of ['native', 'provider']) {
    const source = path.join(project, `${kind}-input/configuration`);
    if (fs.existsSync(source)) fs.cpSync(source, path.join(root, 'configuration', kind), { recursive: true });
  }
  fs.writeFileSync(path.join(root, 'compatibility-review.json.gz'), gzipSync(JSON.stringify(result), { level: 9 }));
  const missingLibraries = result.results.filter(item => item.missingDependencies.length);
  const missingSymbols = result.results.filter(item => item.failures.length);
  const absent = result.symbolGaps.filter(item => !item.vayuProviders.length);
  const overrides = [...new Set(result.symbolGaps.flatMap(item => item.vayuProviders))];
  const core = overrides.filter(filename => CORE.has(path.basename(filename)));
  const plan = { source: result.source, status: 'dependency-review-required', readyToPackage: false,
    proposedAdditions: [...new Set(result.results.flatMap(item => item.addedVayuDependencies))],
    possibleOverrides: overrides, runtimeCoreOverrides: core,
    symbolsWithoutVayuProvider: absent,
    requiredValidation: ['linker namespaces and selected VNDK variants', 'VINTF and HAL interface inheritance',
      'SELinux platform/vendor compatibility', 'kernel, boot image and partition layout', 'device boot and hardware tests'],
    note: 'No files were copied or patched. Paths are candidates requiring ABI and namespace review.' };
  fs.writeFileSync(path.join(root, 'candidate-copy-plan.json'), JSON.stringify(plan, null, 2));
  fs.writeFileSync(path.join(root, 'vndk30-scenario.json'), JSON.stringify(scenario, null, 2));
  const summary = '# Android 10 / vayu dependency review\n\n'
    + `Reviewed ELF roots: ${result.results.length}. Roots with unseen dependency names: ${missingLibraries.length}. Roots with strong symbol gaps in the optimistic dependency closure: ${missingSymbols.length}.\n\n`
    + `Distinct ABI/name/version symbol gaps: ${result.symbolGaps.length}. Gaps without a matching vayu source export: ${absent.length}. Runtime-core override candidates: ${core.length}.\n\n`
    + `Hypothetical isolated VNDK 30: ${scenario.rootsWithSymbolGaps}/${scenario.roots} vendor roots retain symbol gaps (${scenario.symbolGaps.length} distinct ABI/name/version requirements). No files were copied; see vndk30-scenario.json.\n\n`
    + 'This review includes all matching dependency alternatives and checks symbol versions. It can identify necessary missing pieces; passing it does not establish namespace visibility, load order, ABI layout, VINTF, SELinux, kernel or runtime compatibility. Imports from unrelated libraries cannot satisfy a dependency closure.\n\n'
    + 'The copy plan is a review artifact. No ROM image or flashable package has been created. See candidate-copy-plan.json and compatibility-review.json.gz.\n';
  fs.writeFileSync(path.join(root, 'summary.md'), summary);
  console.log(summary);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  try { main(); }
  catch (error) { console.error(error.stack); process.exitCode = 1; }
}
