import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { parseLdConfig, namespaceClosure, namespaceAccessible, compileLdSection } from './rom-namespace-audit.mjs';
import { canonicalModel, CLOSED_GATES } from './relocated-namespace-audit.mjs';
import { OwnedOutputRoot, outputError, boundedJsonBytes } from './framework-sphal-routing-output.mjs';

export const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const PINS = JSON.parse(fs.readFileSync(path.join(project, 'compat/framework-sphal-routing/pins.json')));
export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
export const ABIS = [
  { abi: 'ELF32-machine40', directory: 'lib', arch: 'arm', linker: 'linker', qemu: 'qemu-arm-static', target: 'armv7a-linux-androideabi29' },
  { abi: 'ELF64-machine183', directory: 'lib64', arch: 'arm64', linker: 'linker64', qemu: 'qemu-aarch64-static', target: 'aarch64-linux-android29' },
];
export const GATES = Object.freeze({ ...CLOSED_GATES, actualHalCallersResolved: false, actualHalRootsSelected: false,
  all293RootsRequired: false, unobservedRootsProvenUnused: false, candidateCompatible: false, candidateAppliedToImage: false,
  actualSymbolBindingValidated: false, halExecuted: false, driverExecuted: false });
const namePattern = /^[A-Za-z0-9_+@.-]+\.so$/;
const privateDirectory = '/system_ext/${LIB}/vayu-vendor-runtime';
const privateNamespace = 'vayu_sphal30';
const bionicNames = ['libc.so', 'libdl.so', 'libm.so'];
export const safeFixtureNames = new Set(['libc++.so', 'liblog.so', 'libvayu_unwind_compat.so', ...bionicNames, 'libnetd_client.so', 'libdl_android.so']);
export function libraryName(value) {
  if (typeof value !== 'string' || !namePattern.test(value) || value.includes('..') || value.length > 200) throw new Error('Exact library basename required');
  return value;
}

export function authenticateHistory(bytes) {
  const pin = PINS.history;
  if (!Buffer.isBuffer(bytes) || bytes.length !== pin.bytes || digest(bytes) !== pin.sha256) throw new Error('Pinned relocated history bytes differ');
  const report = JSON.parse(bytes);
  if (report.run !== pin.run || report.commit !== pin.commit || report.limitedRelocatedSubsetDiagnosticsCompleted !== true
    || report.sourceIntegrity?.unchanged !== true || report.sourceIntegrity.files?.length !== 12
    || report.filesystemChecks?.length !== 5 || report.filesystemChecks.some(item => !item.passed)
    || report.cleanup?.allImageMountsReleased !== true || report.cleanup.temporaryDirectoryRemoved !== true
    || report.cleanup.errors.length || Object.keys(CLOSED_GATES).some(key => report[key] !== false)) throw new Error('Successful bounded history with closed ROM gates required');
  if (report.scenarios.length !== 2) throw new Error('Two historical conditional scenarios required');
  for (const scenario of report.scenarios) {
    if (scenario.runtimeResults.length !== 14 || scenario.runtimeResults.some(item => !item.passed)
      || scenario.closures.length !== 4 || scenario.closures.some(item => item.missingEdges)
      || !['hypothetical-sku-absent', 'hypothetical-sku-value'].includes(scenario.id)) throw new Error('Historical conditional evidence differs');
    const direct = scenario.findings.filter(item => item.kind === 'framework-direct-routing-gaps');
    if (direct.length !== 4 || direct.some(item => item.roots !== 293 || item.rootsWithGaps !== 258 || item.providerSelectionMismatches !== 293)) throw new Error('Historical 258/293 routing evidence must remain intact');
  }
  return report;
}

// A bounded XML tree reader, not a VINTF compatibility/merge implementation.
// Unsupported declarations/entities fail closed instead of inventing HAL roots.
export function xmlTree(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > 2 * 1024 * 1024 || /<!DOCTYPE|<!ENTITY|<!\[CDATA\[|&/i.test(text)) throw new Error('Unsupported or oversized VINTF XML');
  text = text.replace(/<!--[\s\S]*?-->/g, '').replace(/<\?xml[^?]*\?>/g, '');
  const root = { name: '#document', attributes: {}, children: [], text: '' }, stack = [root];
  let at = 0, count = 0;
  for (const match of text.matchAll(/<[^>]*>|[^<]+/g)) {
    if (match.index !== at || ++count > 50000) throw new Error('Malformed or excessive XML tokens');
    const token = match[0]; at += token.length;
    if (!token.startsWith('<')) { stack.at(-1).text += token; continue; }
    const close = token.match(/^<\/([A-Za-z_][\w.-]*)\s*>$/);
    if (close) { if (stack.length === 1 || stack.pop().name !== close[1]) throw new Error('Unbalanced XML closing tag'); continue; }
    const open = token.match(/^<([A-Za-z_][\w.-]*)([\s\S]*?)(\/?)>$/);
    if (!open) throw new Error('Unsupported XML markup');
    const attributes = {}; let remainder = open[2];
    while (remainder.trim()) {
      const attribute = remainder.match(/^\s+([A-Za-z_][\w.-]*)\s*=\s*(["'])([^"']*)\2/);
      if (!attribute || Object.hasOwn(attributes, attribute[1])) throw new Error('Malformed or duplicate XML attribute');
      attributes[attribute[1]] = attribute[3]; remainder = remainder.slice(attribute[0].length);
    }
    const node = { name: open[1], attributes, children: [], text: '' };
    stack.at(-1).children.push(node); if (!open[3]) stack.push(node);
    if (stack.length > 64) throw new Error('XML nesting exceeds bound');
  }
  if (at !== text.length || stack.length !== 1 || root.children.length !== 1 || root.text.trim()) throw new Error('Incomplete XML document');
  return root.children[0];
}
const children = (node, name) => node.children.filter(item => item.name === name);
const one = (node, name, optional = false) => {
  const values = children(node, name);
  if (values.length !== 1 && !(optional && !values.length)) throw new Error(`Expected one ${name}`);
  return values[0]?.text.trim() ?? null;
};
export function manifestDeclarations(text, filename) {
  const manifest = xmlTree(text);
  if (manifest.name !== 'manifest') throw new Error('Manifest XML root required');
  return children(manifest, 'hal').map((hal, index) => {
    const name = one(hal, 'name'), format = hal.attributes.format ?? 'hidl', transports = children(hal, 'transport');
    if (!/^[a-zA-Z0-9_.]+$/.test(name) || transports.length > 1) throw new Error('Malformed HAL declaration');
    const transport = transports[0]?.text.trim() ?? null, arch = transports[0]?.attributes.arch ?? null;
    if (transport === 'passthrough' && (format !== 'hidl' || !['32', '64', '32+64'].includes(arch))) throw new Error('Passthrough HAL architecture must be explicit');
    const fqnames = children(hal, 'fqname').map(item => item.text.trim());
    const versions = children(hal, 'version').map(item => item.text.trim());
    const interfaces = children(hal, 'interface').map(item => ({ name: one(item, 'name'), instances: children(item, 'instance').map(i => i.text.trim()) }));
    const obligations = [];
    for (const fqname of fqnames) {
      const match = fqname.match(/^@(\d+\.\d+)::([A-Za-z_][A-Za-z0-9_]*)\/([^\s]+)$/);
      if (format === 'hidl' && !match) throw new Error('Unsupported HIDL fqname declaration');
      if (match) obligations.push({ version: match[1], interface: match[2], instance: match[3] });
    }
    if (format === 'hidl') for (const version of versions) for (const intf of interfaces) for (const instance of intf.instances) {
      if (!/^\d+\.\d+$/.test(version) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(intf.name)) throw new Error('Unsupported HIDL interface/version declaration');
      if (!obligations.some(item => item.version === version && item.interface === intf.name && item.instance === instance)) obligations.push({ version, interface: intf.name, instance });
    }
    return { filename, index, name, format, transport, arch, override: hal.attributes.override ?? null, obligations,
      declaredOnly: true, mergedManifestSelectionProven: false, actualFrameworkCallerProven: false };
  });
}

export function publicLibraries(text, filename) {
  const result = [];
  for (const [index, raw] of text.split('\n').entries()) {
    const line = raw.split('#')[0].trim(); if (!line) continue;
    const [name, ...options] = line.split(/\s+/); libraryName(name);
    if (options.some(value => !['32', '64', 'nopreload'].includes(value)) || options.filter(value => value === '32' || value === '64').length > 1) throw new Error('Unsupported public-library option');
    result.push({ filename, line: index + 1, name, arch: options.find(value => ['32', '64'].includes(value)) ?? '32+64',
      nopreload: options.includes('nopreload'), membershipOnly: true, actualHalRootProven: false });
    if (result.length > 2000) throw new Error('Public-library list exceeds bound');
  }
  return result;
}

// Enumerated implementation names are candidates, never assertions that Q's
// caller accepts that interface version or that its instance factory succeeds.
export function rootObligations({ declarations, properties, abi, implementationFiles, inspect }) {
  const roots = [], unresolved = [];
  const add = (filename, evidence) => {
    const elf = inspect(filename);
    if (!elf || elf.abi !== abi.abi) { unresolved.push({ kind: 'root-absent-or-wrong-abi', filename, evidence }); return; }
    let row = roots.find(item => item.path === filename);
    if (!row) { row = { path: filename, abi: abi.abi, observations: [], requiredAtRuntimeProven: false, callerSelectionProven: false }; roots.push(row); }
    row.observations.push(evidence);
  };
  for (const declaration of declarations.filter(item => item.transport === 'passthrough' && item.arch.includes(abi.directory === 'lib' ? '32' : '64'))) {
    for (const obligation of declaration.obligations) {
      const prefix = `${declaration.name}@${obligation.version}-impl`, symbol = `HIDL_FETCH_${obligation.interface}`;
      const candidates = implementationFiles.filter(filename => path.posix.basename(filename).startsWith(prefix) && filename.endsWith('.so'));
      if (!candidates.length) unresolved.push({ kind: 'manifest-implementation-not-found', declaration, obligation });
      for (const filename of candidates) {
        const exported = inspect(filename)?.exports.some(item => item.name === symbol);
        add(filename, { kind: 'declared-passthrough-candidate', declaration, obligation, factorySymbol: symbol, factoryExportObserved: Boolean(exported), source: 'hidl' });
        if (!exported) unresolved.push({ kind: 'factory-export-absent', filename, symbol });
      }
      if (candidates.length > 1) unresolved.push({ kind: 'multiple-passthrough-candidates-order-unproved', prefix, candidates });
    }
  }
  const suffixes = [['ro.hardware.egl', ['libGLES_', 'libEGL_', 'libGLESv1_CM_', 'libGLESv2_'], 'egl'],
    ['ro.hardware.vulkan', ['vulkan.'], 'vulkan']];
  for (const [property, prefixes, source] of suffixes) {
    const suffix = properties[property];
    if (!suffix || !/^[A-Za-z0-9_-]+$/.test(suffix)) { unresolved.push({ kind: 'loader-property-unresolved', property }); continue; }
    for (const filename of implementationFiles.filter(file => prefixes.some(prefix => path.posix.basename(file) === `${prefix}${suffix}.so`))) {
      add(filename, { kind: 'file-property-loader-candidate', property, value: suffix, source, exactLoaderSelectionProven: false });
    }
  }
  // Mapper is a mandatory Q source obligation independent of whether the R
  // manifests advertise a compatible passthrough version. Do not synthesize it.
  const qMapper = declarations.filter(item => item.name === 'android.hardware.graphics.mapper' && item.transport === 'passthrough'
    && item.obligations.some(o => ['2.0', '3.0'].includes(o.version)));
  if (!qMapper.length) unresolved.push({ kind: 'q-mapper-2-or-3-declaration-not-observed', source: 'gralloc2/gralloc3', version4IsNotQCompatibility: true });
  unresolved.push({ kind: 'actual-caller-and-instance-selection-unproved', sourceReferencesMatchDonorBuild: false,
    manifestMergeSkuAndFallbackOrderingUnproved: true, libraryPresenceDoesNotProveInvocation: true });
  return { roots, unresolved, observedRequiredHalRoots: [], allCandidateRootsProvenRequired: false, unobservedRootsProvenUnused: false };
}

// An explicit dependency-only hypothesis. Enumerate names justified by each
// root's vendor-reference closure, then re-run EACH root in the proposed model.
// No provider pools, allow_all links or framework default search modifications.
export function configCandidate(original, privateNames, externalNames) {
  const names = [...new Set(privateNames)].sort(), external = [...new Set(externalNames)].sort();
  names.forEach(libraryName); external.forEach(libraryName);
  if (!names.length || names.length > 293 || names.some(name => bionicNames.includes(name))
    || external.some(name => names.includes(name) || name === 'ld-android.so')) throw new Error('Nonempty disjoint private and external provider allowlists required');
  const config = parseLdConfig(original), properties = config.sections.system;
  if (config.warnings.length || !properties || properties['additional.namespaces'].split(',').includes(privateNamespace)) throw new Error('Unmodified system section required');
  const links = properties['namespace.sphal.links'];
  if (links !== 'rs,default,vndk' || !external.every(name => bionicNames.includes(name) || properties['namespace.sphal.link.default.shared_libs'].split(':').includes(name))) throw new Error('Exact original sphal links and existing LLNDK external names required');
  const start = original.indexOf('[system]'), end = original.indexOf('\n[vendor]', start);
  if (start < 0 || end < 0) throw new Error('Exact system/vendor section boundaries required');
  const before = original.slice(start, end);
  // Q checks already-loaded libraries in linked namespaces before searching
  // their paths. The probe (and a framework caller) can already have donor
  // liblog loaded in default. Link order alone cannot select its private copy.
  const defaultNames = properties['namespace.sphal.link.default.shared_libs'].split(':');
  const removedDefaultNames = defaultNames.filter(name => names.includes(name));
  const retainedDefaultNames = defaultNames.filter(name => !names.includes(name));
  if (!retainedDefaultNames.length) throw new Error('SP-HAL default link must retain its external providers');
  let after = before.replace(/^(additional\.namespaces\s*=\s*)([^\n]*)$/m, `$1$2,${privateNamespace}`)
    .replace(/^(namespace\.sphal\.links\s*=\s*)rs,default,vndk\s*$/m, `$1${privateNamespace},rs,default,vndk`);
  let replacedDefault = false;
  after = after.replace(/^namespace\.sphal\.link\.default\.shared_libs\s*\+?=[^\n]*$/gm, () => {
    if (replacedDefault) return '';
    replacedDefault = true;
    return `namespace.sphal.link.default.shared_libs = ${retainedDefaultNames.join(':')}`;
  });
  if (!replacedDefault) throw new Error('Exact SP-HAL default allowlist assignment required');
  if (after === before) throw new Error('Candidate substitutions absent');
  after += `\n# framework-sphal-routing: offline dependency hypothesis; not installed\n`
    + `namespace.sphal.link.${privateNamespace}.shared_libs = ${names.join(':')}\n`
    + `namespace.${privateNamespace}.isolated = true\nnamespace.${privateNamespace}.visible = false\n`
    + `namespace.${privateNamespace}.search.paths = ${privateDirectory}\nnamespace.${privateNamespace}.whitelisted = ${names.join(':')}\n`
    + (external.length ? `namespace.${privateNamespace}.links = default\nnamespace.${privateNamespace}.link.default.shared_libs = ${external.join(':')}\n` : '');
  const text = original.slice(0, start) + after + original.slice(end);
  const compiled = parseLdConfig(text);
  if (compiled.warnings.length) throw new Error('Candidate configuration syntax warnings');
  for (const [key, value] of Object.entries(properties)) {
    if (!['additional.namespaces', 'namespace.sphal.links', 'namespace.sphal.link.default.shared_libs'].includes(key) && compiled.sections.system[key] !== value) throw new Error(`Candidate altered original key: ${key}`);
  }
  for (const section of Object.keys(config.sections).filter(name => name !== 'system')) if (JSON.stringify(config.sections[section]) !== JSON.stringify(compiled.sections[section])) throw new Error('Candidate changed another process section');
  return { text, sha256: digest(text), originalSha256: digest(original), privateNamespace, privateNames: names, externalNames: external,
    removedSphalDefaultNames: [...new Set(removedDefaultNames)],
    configTextPrepared: true, appliedToStagedFixture: false, appliedToImage: false, candidateCompatible: false };
}

export function rootClosure(model, root, abi, inspect, resolveFile) {
  const canonical = resolveFile(root);
  if (!canonical || !namespaceAccessible(model.namespaces.sphal, canonical)) return { nodes: [], edges: [], missing: [{ root, canonical, namespace: 'sphal', reason: 'root-not-accessible' }] };
  return namespaceClosure({ section: model, abi, roots: [canonical], initialNamespace: 'sphal', inspect, resolveFile });
}

export function symbolObligations(closure, model) {
  const requests = [], versionNeeds = [];
  const key = node => JSON.stringify([node.path, node.namespace]);
  const nodes = new Map(closure.nodes.map(node => [key(node), node]));
  const reachable = consumer => {
    const seen = new Map([[key(consumer), consumer]]), queue = [consumer], invalidEdges = [];
    while (queue.length) {
      const from = queue.shift();
      for (const edge of closure.edges.filter(item => item.from === from.path && item.namespace === from.namespace)) {
        const to = nodes.get(JSON.stringify([edge.to, edge.providerNamespace]));
        const ns = model.namespaces[from.namespace];
        const declared = from.needed.includes(edge.needed);
        const linked = to && (from.namespace === to.namespace || ns?.links.some(link => link.target === to.namespace && (link.all || link.shared.includes(edge.needed))));
        if (!to || !declared || !linked || to.abi !== consumer.abi || to.soname !== edge.needed) {
          invalidEdges.push({ ...edge, reason: 'Declared exact ABI/name/namespace edge not established' }); continue;
        }
        if (!seen.has(key(to))) { seen.set(key(to), to); queue.push(to); }
      }
    }
    return { nodes: [...seen.values()], invalidEdges };
  };
  const named = (consumer, name) => {
    const edges = closure.edges.filter(item => item.from === consumer.path && item.namespace === consumer.namespace && item.needed === name);
    const edge = edges.length === 1 ? edges[0] : null;
    const provider = edge && nodes.get(JSON.stringify([edge.to, edge.providerNamespace]));
    const scope = reachable(consumer);
    const valid = consumer.needed.filter(item => item === name).length === 1 && edges.length === 1 && provider
      && provider.soname === name && provider.abi === consumer.abi && scope.nodes.some(item => key(item) === key(provider));
    return { provider: valid ? provider : null, edges, declared: consumer.needed.includes(name), scope };
  };
  for (const consumer of closure.nodes) for (const need of consumer.versionNeeds ?? []) {
    const selected = named(consumer, need.provider), provider = selected.provider;
    const definitions = provider?.versionDefinitions?.filter(item => item.name === need.name) ?? [];
    const observed = definitions.length === 1;
    versionNeeds.push({ consumer: consumer.path, namespace: consumer.namespace, ...need, neededProviderDeclared: selected.declared,
      selectedProvider: provider?.path ?? null, providerNamespace: provider?.namespace ?? null, definitionObserved: observed,
      weakVersionNeed: Boolean(need.flags & 2), missing: !observed, prerequisitePassed: observed,
      reason: !provider ? 'Unique declared named provider edge not established' : !observed ? 'Unique named version definition absent' : null,
      actualBindingValidated: false });
  }
  for (const consumer of closure.nodes) for (const request of consumer.imports ?? []) {
    const scope = reachable(consumer), selection = request.versionProvider ? named(consumer, request.versionProvider) : null;
    const metadataReasons = [];
    if (!['GLOBAL', 'WEAK'].includes(request.binding)) metadataReasons.push('request-binding-unresolved');
    if (['HIDDEN', 'INTERNAL'].includes(request.visibility)) metadataReasons.push('request-visibility-incompatible');
    if (request.type === 'NOTYPE') metadataReasons.push('request-kind-unspecified');
    if (request.type === 'IFUNC') metadataReasons.push('request-ifunc-resolution-unproved');
    if (request.version && !request.versionProvider) metadataReasons.push('version-provider-unspecified');
    if (selection && !selection.provider) metadataReasons.push('declared-version-provider-edge-unresolved');
    if (request.version && selection?.provider && !(consumer.versionNeeds ?? []).some(need => need.provider === request.versionProvider && need.name === request.version)) metadataReasons.push('matching-verneed-row-absent');
    const observedCandidates = scope.nodes.flatMap(provider => (provider.exports ?? []).filter(symbol => symbol.name === request.name).map(symbol => {
      // Exclude only definitions known unable to bind this name/version. A
      // different named provider, weak binding, kind/size mismatch, IFUNC or
      // NOTYPE is not evidence that the loader will skip a reachable definition.
      const bindingExclusions = [];
      if (provider.abi !== consumer.abi) bindingExclusions.push('wrong-abi');
      if (symbol.binding === 'LOCAL' || ['HIDDEN', 'INTERNAL'].includes(symbol.visibility)) bindingExclusions.push('definition-not-visible');
      if (symbol.undefined === true || symbol.sectionIndex === 0 || symbol.versionIndex === 0) bindingExclusions.push('definition-not-external');
      if (request.version ? symbol.version && symbol.version !== request.version
        : symbol.version && (symbol.default === false || symbol.versionHidden === true)) bindingExclusions.push('nonbinding-version');
      const reasons = [...metadataReasons];
      if (provider.abi !== consumer.abi) reasons.push('wrong-abi');
      if (selection && provider !== selection.provider) reasons.push('wrong-declared-version-provider');
      if (!['GLOBAL', 'WEAK'].includes(symbol.binding)) reasons.push('definition-binding-unresolved');
      if (!['DEFAULT', 'PROTECTED'].includes(symbol.visibility ?? 'DEFAULT')) reasons.push('definition-not-visible');
      if (symbol.undefined === true || symbol.sectionIndex === 0 || symbol.versionIndex === 0) reasons.push('definition-not-external');
      if (request.version ? symbol.version !== request.version : symbol.version && (symbol.default !== true || symbol.versionHidden === true)) reasons.push('version-or-default-incompatible');
      if (symbol.type === 'IFUNC') reasons.push('ifunc-resolution-unproved');
      if (symbol.type !== request.type) reasons.push('symbol-kind-incompatible');
      if (!['FUNC', 'OBJECT', 'TLS', 'COMMON'].includes(request.type)) reasons.push('request-kind-unresolved');
      if (['OBJECT', 'TLS', 'COMMON'].includes(request.type)) {
        if (!Number.isSafeInteger(request.size) || request.size <= 0 || !Number.isSafeInteger(symbol.size) || symbol.size <= 0) reasons.push('data-bound-unresolved');
        else if (symbol.size !== request.size) reasons.push('data-size-incompatible');
      }
      return { path: provider.path, namespace: provider.namespace, soname: provider.soname, version: symbol.version,
        binding: symbol.binding, visibility: symbol.visibility ?? 'DEFAULT', versionHidden: symbol.versionHidden ?? false,
        default: symbol.default, type: symbol.type, size: symbol.size, potentiallyBinding: bindingExclusions.length === 0,
        bindingExclusions, compatible: reasons.length === 0, reasons: [...new Set(reasons)] };
    }));
    const bindingCandidates = observedCandidates.filter(item => item.potentiallyBinding);
    const conflictingCandidates = bindingCandidates.filter(item => !item.compatible || bindingCandidates.length > 1);
    const bindingReasons = [];
    if (bindingCandidates.length > 1) bindingReasons.push('reachable-competing-definitions-unresolved');
    if (bindingCandidates.some(item => !item.compatible)) bindingReasons.push('reachable-incompatible-definition-unresolved');
    const candidates = observedCandidates.filter(item => item.compatible);
    // Loader-injected symbols are explicit unresolved obligations; never silently
    // add a synthetic export table or erase a weak request to make counts zero.
    requests.push({ consumer: consumer.path, namespace: consumer.namespace, index: request.index, name: request.name,
      binding: request.binding, version: request.version, versionProvider: request.versionProvider, type: request.type,
      size: request.size, candidates, observedCandidates, bindingCandidates, conflictingCandidates, bindingReasons, metadataReasons,
      missing: candidates.length === 0, ambiguous: bindingCandidates.length > 1,
      prerequisitePassed: candidates.length === 1 && bindingCandidates.length === 1 && bindingReasons.length === 0 && metadataReasons.length === 0 && scope.invalidEdges.length === 0,
      reachableProviders: scope.nodes.map(item => ({ path: item.path, namespace: item.namespace })), invalidEdges: scope.invalidEdges,
      actualBindingValidated: false, candidateScope: 'requester transitive DT_NEEDED graph with explicit compatible namespace edges; named VERNEED provider must be directly declared' });
  }
  return { requests, versionNeeds, prerequisitePassed: closure.missing.length === 0 && requests.every(item => item.prerequisitePassed) && versionNeeds.every(item => item.prerequisitePassed),
    unresolvedRequests: requests.filter(item => !item.prerequisitePassed).length,
    strongMissingVersions: versionNeeds.filter(item => item.missing && !item.weakVersionNeed).length,
    weakMissingVersions: versionNeeds.filter(item => item.missing && item.weakVersionNeed).length,
    strongMissing: requests.filter(item => item.binding === 'GLOBAL' && item.missing).length,
    weakMissing: requests.filter(item => item.binding === 'WEAK' && item.missing).length,
    ambiguous: requests.filter(item => item.ambiguous).length,
    conflictingReachableRequests: requests.filter(item => item.conflictingCandidates.length > 0).length,
    dynamicRelocationsAndGlobalStateValidated: false };
}

export function summarizeRoot(root, closure, symbols) {
  return { root, nodes: closure.nodes.length, neededEdges: closure.edges.length, missingEdges: closure.missing.length,
    strongRequests: symbols.requests.filter(item => item.binding === 'GLOBAL').length,
    weakRequests: symbols.requests.filter(item => item.binding === 'WEAK').length,
    strongMissing: symbols.strongMissing, weakMissing: symbols.weakMissing, ambiguous: symbols.ambiguous,
    strongMissingVersions: symbols.strongMissingVersions, weakMissingVersions: symbols.weakMissingVersions,
    providerPrerequisitePassed: symbols.prerequisitePassed, unresolvedRequests: symbols.unresolvedRequests,
    conflictingReachableRequests: symbols.conflictingReachableRequests,
    missingExamples: closure.missing.slice(0, 6), symbolExamples: symbols.requests.filter(item => !item.prerequisitePassed).slice(0, 6), actualBindingValidated: false };
}

export function analyzeRoots({ text, roots, abi, properties, tree, inspect, resolveFile }) {
  const config = parseLdConfig(text), system = canonicalModel(config, 'system', abi.directory, properties['ro.vndk.version'], tree);
  const vendor = canonicalModel(config, 'vendor', abi.directory, properties['ro.vndk.version'], tree);
  const names = new Set(), external = new Set(), reference = [], unsupported = [];
  for (const root of roots) {
    const closure = namespaceClosure({ section: vendor, abi: abi.abi, roots: [root.path], inspect, resolveFile });
    reference.push({ root: root.path, closure, scenario: 'vendor-reference-hypothesis-not-framework-selection' });
    for (const node of closure.nodes.filter(item => item.path.startsWith(`/system_ext/${abi.directory}/vayu-vendor-runtime/`))) {
      names.add(libraryName(node.soname));
      for (const edge of closure.edges.filter(item => item.from === node.path && !item.to?.startsWith(`/system_ext/${abi.directory}/vayu-vendor-runtime/`))) {
        if (edge.needed === 'ld-android.so') continue;
        if (edge.to && (bionicNames.includes(edge.needed) || config.sections.system['namespace.sphal.link.default.shared_libs'].split(':').includes(edge.needed))) external.add(edge.needed);
        else unsupported.push({ root: root.path, edge, reason: 'Private provider needs an unapproved external dependency' });
      }
    }
    if (closure.missing.length) unsupported.push({ root: root.path, missing: closure.missing, reason: 'Vendor-reference closure incomplete' });
  }
  if (!names.size) return { reference, unsupported, candidate: null, reason: 'No private provider obligation observed', results: [] };
  const candidate = configCandidate(text, [...names], [...external]);
  const proposed = canonicalModel(parseLdConfig(candidate.text), 'system', abi.directory, properties['ro.vndk.version'], tree);
  const results = roots.map(root => {
    const before = rootClosure(system, root.path, abi.abi, inspect, resolveFile), after = rootClosure(proposed, root.path, abi.abi, inspect, resolveFile);
    const originalSymbols = symbolObligations(before, system), candidateSymbols = symbolObligations(after, proposed);
    const privateJustifications = candidateSymbols.requests.filter(request => request.candidates.some(item => item.path.includes('/vayu-vendor-runtime/')))
      .map(request => ({ ...request, original: originalSymbols.requests.find(item => item.consumer === request.consumer && item.index === request.index) ?? null }))
      .map(request => ({ ...request, privateRequiredByObservedNameOrVersionGap: request.original?.missing === true && request.prerequisitePassed === true }));
    return { root, before, after, originalSymbols, candidateSymbols, privateJustifications,
      summary: { before: summarizeRoot(root.path, before, originalSymbols), candidate: summarizeRoot(root.path, after, candidateSymbols),
        privateNameOrVersionGapResolutions: privateJustifications.filter(item => item.privateRequiredByObservedNameOrVersionGap).length,
        privateExamples: privateJustifications.slice(0, 8), rootSelectionProven: false } };
  });
  return { reference, unsupported, candidate, results,
    providerPrerequisitePassed: results.length > 0 && unsupported.length === 0 && results.every(item => item.candidateSymbols.prerequisitePassed),
    candidateCompatible: false, actualHalCallersResolved: false };
}

export function fixtureEvidence(run, expected) {
  const stdout = run.stdout ?? '', stderr = run.stderr ?? '';
  const identities = ['framework-cxx', 'framework-log', 'sphal-cxx', 'sphal-log', 'bionic'];
  const identity = label => {
    const lines = stdout.split('\n').filter(line => line.startsWith(`SPHAL_ROUTING_IDENTITY ${label} `));
    return typeof expected[label] === 'string' && lines.length > 0 && lines.every(line => line === `SPHAL_ROUTING_IDENTITY ${label} ${expected[label]}`);
  };
  return { exit: run.status, signal: run.signal, error: run.error?.message ?? null,
    configObserved: /(?:open|openat)\([^\n]*"\/system\/etc\/ld\.config\.30\.txt"[^\n]*\)\s*=\s*\d+/.test(stderr),
    identitiesObserved: identities.every(identity),
    passed: run.status === 0 && !run.error && !run.signal && stdout.includes('SPHAL_ROUTING_PASS synthetic-root-only\n')
      && stdout.includes('SPHAL_ROUTING_DENIAL framework-private\n') && identities.every(identity)
      && /(?:open|openat)\([^\n]*"\/system\/etc\/ld\.config\.30\.txt"[^\n]*\)\s*=\s*\d+/.test(stderr),
    syntheticRootOnly: true, actualHalExecuted: false };
}
export function linkerRejectionCause(diagnostic) {
  // Complete Q bionic forms (android-10.0.0_r47 linker.cpp). Version metadata
  // errors are parsed for diagnosis but cannot prove the requested binding gap.
  // Other linker dialects remain unrecognized until represented by real evidence.
  if (typeof diagnostic !== 'string' || diagnostic.length > 4096) return null;
  const text = diagnostic.replace(/^dlopen failed: /, '');
  const needed = text.match(/^library "([^"\r\n]+)" not found$/);
  if (needed) return { kind: 'needed', provider: needed[1] };
  let match = text.match(/^cannot locate symbol "([^"\r\n]+)" referenced by "([^"\r\n]+)"(?:\.\.\.|\.)?$/);
  if (match) {
    const symbol = match[1].match(/^([^@]+)(?:@{1,2}([^@]+))?$/);
    return symbol ? { kind: 'symbol', symbol: symbol[1], version: symbol[2] ?? null, object: match[2] } : null;
  }
  match = text.match(/^cannot find "([^"\r\n]+)" from verneed\[\d+\] in DT_NEEDED list for "([^"\r\n]+)"$/);
  if (match) return { kind: 'provider', provider: match[1], object: match[2] };
  match = text.match(/^cannot find verneed\/verdef for version index=(\d+) referenced by symbol "([^"\r\n]+)" at "([^"\r\n]+)"$/);
  if (match) return { kind: 'version-metadata', versionIndex: Number(match[1]), symbol: match[2], object: match[3] };
  return null;
}
export function fixtureRequestLabel({ versionRequest, neededRequest } = {}) {
  return neededRequest ? `needed:${neededRequest.name}` : versionRequest?.version ?? 'none';
}
export function negativeFixturePassed(run, { mode, expected, object, mutationSha256, versionRequest, neededRequest, originalSha256, candidateSha256 } = {}) {
  if (run.error || run.signal || !expected || !/^\/[A-Za-z0-9_./+-]+\.so$/.test(object ?? '') || !/^[a-f0-9]{64}$/.test(mutationSha256 ?? '')
    || !/^[a-f0-9]{64}$/.test(originalSha256 ?? '') || !/^[a-f0-9]{64}$/.test(candidateSha256 ?? '') || originalSha256 === candidateSha256
    || !['original', 'private-search-missing', 'sphal-link-removed', 'framework-mixing-canary'].includes(mode)) return false;
  if (mode === 'original' ? mutationSha256 !== originalSha256 : mutationSha256 === originalSha256 || mutationSha256 === candidateSha256) return false;
  const stdout = run.stdout ?? '', stderr = run.stderr ?? '';
  const marker = line => stdout.split('\n').includes(line);
  const exactMarker = (prefix, expectedLine) => {
    const found = stdout.split('\n').filter(line => line.startsWith(prefix));
    return found.length === 1 && found[0] === expectedLine;
  };
  const identity = (label, value) => {
    const lines = stdout.split('\n').filter(line => line.startsWith(`SPHAL_ROUTING_IDENTITY ${label} `));
    return typeof value === 'string' && lines.length > 0 && lines.every(line => line === `SPHAL_ROUTING_IDENTITY ${label} ${value}`);
  };
  if (!exactMarker('SPHAL_ROUTING_CONTROL ', `SPHAL_ROUTING_CONTROL ${mode} ${mutationSha256}`)
    || !exactMarker('SPHAL_ROUTING_REQUEST ', `SPHAL_ROUTING_REQUEST ${object} ${fixtureRequestLabel({ versionRequest, neededRequest })}`)
    || !marker('SPHAL_ROUTING_PREREQUISITE framework-identities') || !marker('SPHAL_ROUTING_PREREQUISITE exported-sphal')
    || !identity('framework-bionic', expected.bionic)) return false;
  if (mode === 'framework-mixing-canary') return run.status === 17
    && identity('framework-cxx', expected['sphal-cxx']) && identity('framework-log', expected['sphal-log'])
    && marker(`SPHAL_ROUTING_REJECTION framework-mixing-canary ${expected['sphal-cxx']} ${expected['sphal-log']}`)
    && !stdout.includes('SPHAL_ROUTING_FAIL ');
  if (!identity('framework-cxx', expected['framework-cxx']) || !identity('framework-log', expected['framework-log']) || run.status !== 12) return false;
  const lines = `${stdout}\n${stderr}`.split('\n');
  const failures = lines.filter(line => line.startsWith('SPHAL_ROUTING_FAIL '));
  if (failures.length !== 1 || !failures[0].startsWith('SPHAL_ROUTING_FAIL synthetic-open ')) return false;
  // Parse the actual synthetic-open cause, never another trace line or marker.
  // Q may omit the version from a missing-symbol diagnostic; an explicit
  // version must agree. The compiled request/version is independently pinned.
  const cause = linkerRejectionCause(failures[0].slice('SPHAL_ROUTING_FAIL synthetic-open '.length));
  if (neededRequest) {
    // Q's missing-library diagnostic has no requester token. Establish that
    // separately with the verified first direct DT_NEEDED, exact staged object
    // bytes and a fresh namespace lookup under this particular config mutation.
    // An arbitrary missing file, transitive dependency or another failure phase
    // cannot stand in for this explicitly prepared dependency control.
    const route = neededRequest.routes?.filter(item => item.mode === mode) ?? [];
    return !versionRequest && neededRequest.name === 'libvayu_unwind_compat.so'
      && neededRequest.directNeededVerified === true && neededRequest.object === object
      && neededRequest.firstNeeded === neededRequest.name && neededRequest.namespace === 'sphal'
      && /^[a-f0-9]{64}$/.test(neededRequest.syntheticSha256 ?? '')
      && exactMarker('SPHAL_ROUTING_SYNTHETIC_SHA256 ', `SPHAL_ROUTING_SYNTHETIC_SHA256 ${neededRequest.syntheticSha256}`)
      && route.length === 1 && route[0].configSha256 === mutationSha256 && route[0].reachable === false
      && cause?.kind === 'needed' && cause.provider === neededRequest.name;
  }
  if (!versionRequest?.name || !versionRequest.version) return false;
  if (!cause || cause.object !== object) return false;
  if (cause.kind === 'symbol') return cause.symbol === versionRequest.name && (cause.version === null || cause.version === versionRequest.version);
  return false;
}

export function finalizeReport(report, failures) {
  Object.assign(report, GATES);
  report.failures = failures.slice(0, 128).map(error => outputError(error, 500));
  report.failureCount = failures.length;
  const required = ['inputs', 'filesystems', 'cleanup', 'providers', 'fixtures'];
  report.unmetCollectionPrerequisites = required.filter(name => report.collectionPrerequisites?.[name] !== true);
  report.auditCompleted = failures.length === 0 && report.unmetCollectionPrerequisites.length === 0;
  report.status = report.auditCompleted ? 'evidence-collected-routing-candidate-blocked-selection-and-binding' : 'blocked-audit-incomplete';
  return report;
}
function outputBytes(report, finalFailures, kind, maximum) {
  finalizeReport(report, finalFailures);
  if (kind === 'report') return boundedJsonBytes(report, maximum, { pretty: true });
  const summary = `# Framework SP-HAL routing evidence\n\nStatus: ${report.status}. Audit completed=${report.auditCompleted}. Candidate compatibility, actual caller/root selection and every ROM readiness gate remain false.\n\n`
        + `Historical run ${PINS.history.run}: both conditional 14/14 observations passed; direct sphal/vndk retain 258/293 root gaps and 293/293 relocated identity mismatches per ABI/branch.\n\n`
        + `Current candidate text files=${report.candidates?.length ?? 0}; synthetic namespace fixture observations=${report.fixtures?.length ?? 0}. Actual HAL/driver code was never executed. Full ELF/root/version evidence remains on GitHub.\n\n`
        + finalFailures.slice(0, 128).map(error => `Blocked: ${outputError(error)}\n`).join('');
  if (Buffer.byteLength(summary) > maximum) throw new Error('Bounded final summary exceeded');
  return Buffer.from(summary);
}
export function persistReports(report, failures, { reportPath, summaryPath, output, diagnostic = text => console.error(text) }) {
  const finalFailures = [...failures]; let root = output, openedHere = false;
  Object.defineProperty(report, 'outputPairConfirmed', { value: false, writable: true, configurable: true, enumerable: false });
  const names = { report: path.basename(reportPath), summary: path.basename(summaryPath) };
  const diagnostics = []; let emitted = 0, stderrFallbackUsed = false;
  const failed = (phase, error) => {
    const message = `${phase}: ${outputError(error)}`;
    finalFailures.push(new Error(message));
    if (diagnostics.length < 128) diagnostics.push(message);
    finalizeReport(report, finalFailures);
  };
  const emit = text => {
    const bounded = String(text).slice(0, 1000);
    if (emitted + bounded.length > 64 * 1024) return;
    emitted += bounded.length;
    try { diagnostic(bounded); }
    catch (error) {
      failed('External diagnostic failed', error);
      // stderr is a separate bounded last resort, never a foreign file writer.
      if (!stderrFallbackUsed) {
        stderrFallbackUsed = true;
        try { process.stderr.write(`SPHAL output diagnostic unavailable: ${outputError(error)}\n`); } catch (stderrError) { failed('stderr diagnostic failed', stderrError); }
      }
    }
  };
  const invalidate = phase => {
    for (const kind of ['report', 'summary']) {
      try { root.invalidate(names[kind]); }
      catch (error) { failed(`${phase} owned ${kind} invalidation; untrusted output may remain`, error); }
    }
    for (const error of root.cleanupTemps()) failed(`${phase} temporary cleanup`, error.message);
    for (const error of root.events.splice(0)) failed(`${phase} ${error.phase}`, error.message);
  };
  const retained = () => {
    const observations = [];
    for (const kind of ['report', 'summary']) try {
      const stat = root.lstat(names[kind]);
      if (!stat) { observations.push({ kind, absent: true }); continue; }
      const owned = root.owns(names[kind], stat), row = { kind, absent: false, positivelyOwned: owned, trusted: false };
      if (owned) try {
        const bytes = root.readExact(names[kind], root.receipts.get(names[kind]));
        row.observedSha256 = digest(bytes);
        if (kind === 'report') try { row.observedAuditCompleted = JSON.parse(bytes).auditCompleted === true; } catch { row.jsonInvalid = true; }
      } catch (error) { row.retainedBytesUnconfirmed = outputError(error); }
      else row.foreignSubstitutionPreservedUnread = true;
      observations.push(row);
    } catch (error) { observations.push({ kind, trusted: false, inspectionFailed: outputError(error) }); }
    report.untrustedRetainedOutputs = observations;
    for (const row of observations.filter(item => !item.absent)) emit(`SPHAL untrusted retained ${row.kind}: ${JSON.stringify(row)}`);
  };
  try {
    if (!path.isAbsolute(reportPath) || !path.isAbsolute(summaryPath) || path.dirname(reportPath) !== path.dirname(summaryPath)
      || path.normalize(reportPath) !== reportPath || path.normalize(summaryPath) !== summaryPath || reportPath === summaryPath) throw new Error('Two distinct confined absolute sibling outputs required');
    if (!root) { root = new OwnedOutputRoot(path.dirname(reportPath)); openedHere = true; }
    if (root.directory !== path.dirname(reportPath)) throw new Error('Output root differs from final paths');
    root.assert();
    // Initial and reversed retry are independent per member. Any writer error
    // stays sticky, even if bytes were committed before the exception.
    for (let attempt = 0; attempt < 2; attempt++) {
      const initialFailures = finalFailures.length, written = new Map();
      for (const kind of attempt === 0 ? ['summary', 'report'] : ['report', 'summary']) {
        try {
          const reservation = root.reserve(kind === 'report' ? 2 * 1024 * 1024 : 64 * 1024);
          const bytes = outputBytes(report, finalFailures, kind, reservation.maximum);
          root.write(names[kind], bytes, { category: 'final', maximum: reservation.maximum, reservation });
          written.set(kind, bytes);
        } catch (error) { failed(`Final ${kind} attempt ${attempt + 1}`, error); }
      }
      for (const error of root.cleanupTemps()) failed('Final temporary cleanup', error.message);
      for (const error of root.events.splice(0)) failed(`Output ${error.phase}`, error.message);
      // Re-read each exact owned inode AFTER the later writer. A new inode with
      // identical bytes is foreign and cannot be confirmed or invalidated.
      for (const kind of ['summary', 'report']) try {
        if (!written.has(kind)) throw new Error('Output is absent or predates a sticky failure');
        const reservation = root.reserve(kind === 'report' ? 2 * 1024 * 1024 : 64 * 1024);
        const current = outputBytes(report, finalFailures, kind, reservation.maximum);
        if (!written.get(kind).equals(current)) throw new Error('Output is absent or predates a sticky failure');
        root.verify(names[kind], current);
      } catch (error) { failed(`Final pair verification ${kind} attempt ${attempt + 1}`, error); }
      if (finalFailures.length === initialFailures && written.size === 2) {
        report.outputPairConfirmed = true; // Non-enumerable result; confirmed bytes remain exactly as rendered.
        if (openedHere) {
          try { root.close(); openedHere = false; }
          catch (error) {
            failed('Output directory close', error); report.outputPairConfirmed = false;
            emit('Output directory close failed after pair validation; retained collection result is untrusted.');
          }
        }
        return finalFailures;
      }
      invalidate(`Attempt ${attempt + 1}`);
    }
    emit('Framework SP-HAL main outputs exhausted; no collection success is trusted. Guarded blocked diagnostics follow.');
    // Independent small fallback writes have reserved file/count/byte headroom.
    // They contain only a bounded projection, so an oversized evidence row cannot
    // prevent the collection-failure statement from being attempted.
    for (const kind of ['report', 'summary']) try {
      const reservation = root.reserve(32 * 1024, 'diagnostic');
      const minimal = { schema: 1, ...GATES, auditCompleted: false, status: 'blocked-final-output-exhausted',
        failureCount: finalFailures.length, failures: finalFailures.slice(0, 24).map(error => outputError(error)), outputPairConfirmed: false,
        historicalDirectRouting: { rootsWithGaps: '258/293', identityMismatches: '293/293' } };
      const bytes = kind === 'report' ? boundedJsonBytes(minimal, reservation.maximum, { pretty: true })
        : Buffer.from(`Framework SP-HAL audit completed=false. Final outputs exhausted; no pair is confirmed. All ROM gates false. Historical routing 258/293 and 293/293 unchanged.\n${diagnostics.slice(0, 24).join('\n')}\n`);
      root.write(names[kind], bytes, { category: 'diagnostic', maximum: reservation.maximum, reservation });
      // Fallback members are always invalidated below. They are diagnostic
      // attempts, never a way to resurrect or claim a successful final pair.
    } catch (error) { failed(`Bounded fallback ${kind}`, error); }
    invalidate('Exhausted fallback');
    retained();
  } catch (error) { failed('Final output contract', error); }
  finally {
    finalizeReport(report, finalFailures);
    if (openedHere) try { root?.close(); } catch (error) { failed('Output directory close', error); }
  }
  finalizeReport(report, finalFailures);
  report.outputPairConfirmed = false;
  report.outputFailures = diagnostics;
  for (const line of diagnostics.slice(0, 24)) emit(`SPHAL unconfirmed output: ${line}`);
  emit('Framework SP-HAL outputs are unconfirmed. Owned cleanup failures or foreign substitutions may leave untrusted contents; no success is claimed.');
  return finalFailures;
}
