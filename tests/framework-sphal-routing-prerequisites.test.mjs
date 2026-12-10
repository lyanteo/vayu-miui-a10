import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import vm from 'node:vm';
import test from 'node:test';
import { ABIS, analyzeRoots, symbolObligations, negativeFixturePassed, linkerRejectionCause, configCandidate, digest } from '../scripts/framework-sphal-routing.mjs';
import { RomTree, parseLdConfig, compileLdSection, namespaceAccessible, namespaceClosure } from '../scripts/rom-namespace-audit.mjs';
import { canonicalModel } from '../scripts/relocated-namespace-audit.mjs';
import { evaluateFixtureRun, fixtureVariants, selectNeededFixtureControl, verifySyntheticNeededContract } from '../scripts/framework-sphal-routing-runner.mjs';

const symbol = (options = {}) => ({ name: 'requested', version: null, binding: 'GLOBAL', type: 'FUNC', size: 0,
  index: 1, versionIndex: 1, visibility: 'DEFAULT', default: true, versionHidden: false, ...options });
function graph(abi, options = {}) {
  const consumer = { path: `/vendor/${abi.directory}/consumer.so`, soname: 'consumer.so', namespace: 'sphal', abi: abi.abi,
    needed: ['provider.so'], imports: [symbol(options.request)], exports: [], versionNeeds: options.versionNeeds ?? [] };
  const provider = { path: `/vendor/${abi.directory}/provider.so`, soname: 'provider.so', namespace: 'sphal', abi: abi.abi,
    needed: [], imports: [], exports: [symbol(options.definition)], versionDefinitions: options.definitions ?? [] };
  return { consumer, provider, model: { namespaces: { sphal: { links: [] } } }, closure: { nodes: [consumer, provider], missing: [],
    edges: [{ from: consumer.path, namespace: 'sphal', needed: 'provider.so', to: provider.path, providerNamespace: 'sphal' }] } };
}

for (const abi of ABIS) {
  test(`${abi.directory}: only the requester's actual dependency graph and direct named VERNEED provider cover requests`, () => {
    const f = graph(abi); assert.equal(symbolObligations(f.closure, f.model).prerequisitePassed, true);
    f.closure.edges = []; f.consumer.needed = [];
    let result = symbolObligations(f.closure, f.model);
    assert.equal(result.requests[0].missing, true); assert.equal(result.prerequisitePassed, false);
    f.consumer.imports[0].version = 'R'; f.consumer.imports[0].versionProvider = 'provider.so';
    f.provider.exports[0].version = 'R'; f.provider.versionDefinitions = [{ name: 'R' }];
    f.consumer.versionNeeds = [{ provider: 'provider.so', name: 'R', flags: 0 }];
    result = symbolObligations(f.closure, f.model); assert.equal(result.strongMissingVersions, 1); assert.equal(result.requests[0].prerequisitePassed, false);
    f.consumer.needed = ['provider.so']; f.closure.edges = [{ from: f.consumer.path, namespace: 'sphal', needed: 'provider.so', to: f.provider.path, providerNamespace: 'sphal' }];
    assert.equal(symbolObligations(f.closure, f.model).prerequisitePassed, true);
    f.consumer.versionNeeds = []; assert.equal(symbolObligations(f.closure, f.model).requests[0].prerequisitePassed, false);
  });
  for (const [name, request, definition, providerAbi] of [
    ['FUNC to OBJECT', {}, { type: 'OBJECT', size: 8 }], ['FUNC to IFUNC', {}, { type: 'IFUNC' }],
    ['unknown NOTYPE', { type: 'NOTYPE' }, { type: 'NOTYPE' }], ['unknown IFUNC', { type: 'IFUNC' }, { type: 'IFUNC' }],
    ['OBJECT size', { type: 'OBJECT', size: 4 }, { type: 'OBJECT', size: 8 }],
    ['TLS size', { type: 'TLS', size: 8 }, { type: 'TLS', size: 4 }], ['COMMON unknown size', { type: 'COMMON', size: 0 }, { type: 'COMMON', size: 4 }],
    ['hidden visibility', {}, { visibility: 'HIDDEN' }], ['internal visibility', {}, { visibility: 'INTERNAL' }],
    ['hidden nondefault version', {}, { version: 'R', versionHidden: true, default: false }],
    ['unique binding unproved', {}, { binding: 'UNIQUE' }], ['wrong ABI', {}, {}, abi === ABIS[0] ? ABIS[1].abi : ABIS[0].abi],
  ]) test(`${abi.directory}: ${name} is substantive unresolved evidence`, () => {
    const f = graph(abi, { request, definition }); if (providerAbi) f.provider.abi = providerAbi;
    const result = symbolObligations(f.closure, f.model);
    assert.equal(result.prerequisitePassed, false); assert.equal(result.unresolvedRequests, 1); assert.equal(result.requests[0].missing, true);
  });
  test(`${abi.directory}: ambiguity and absent weak/version definitions cannot pass the provider prerequisite`, () => {
    const f = graph(abi); const other = { ...f.provider, path: `/vendor/${abi.directory}/other.so`, soname: 'other.so' };
    f.consumer.needed.push('other.so'); f.closure.nodes.push(other); f.closure.edges.push({ from: f.consumer.path, namespace: 'sphal', needed: 'other.so', to: other.path, providerNamespace: 'sphal' });
    let result = symbolObligations(f.closure, f.model); assert.equal(result.ambiguous, 1); assert.equal(result.prerequisitePassed, false);
    f.consumer.imports[0].binding = 'WEAK'; f.closure.nodes = [f.consumer]; f.closure.edges = [];
    result = symbolObligations(f.closure, f.model); assert.equal(result.weakMissing, 1); assert.equal(result.prerequisitePassed, false);
    f.consumer.imports = []; f.consumer.versionNeeds = [{ name: 'UNUSED_STRONG', provider: 'provider.so', flags: 0 }, { name: 'UNUSED_WEAK', provider: 'provider.so', flags: 2 }];
    result = symbolObligations(f.closure, f.model); assert.equal(result.strongMissingVersions, 1); assert.equal(result.weakMissingVersions, 1); assert.equal(result.prerequisitePassed, false);
  });
}

// Reuse the tiny text-only ROM projection fixture at the production analyzeRoots
// boundary, as the independent review did. No compiler/ROM binary is involved.
const fixtureText = fs.readFileSync(new URL('./framework-sphal-routing.test.mjs', import.meta.url), 'utf8');
const begin = fixtureText.indexOf('const original = `'), end = fixtureText.indexOf("test('history is exact bytes");
const context = vm.createContext({ fs, path, os, ABIS, RomTree });
vm.runInContext(`${fixtureText.slice(begin, end)}\nthis.api = { fixture, original };`, context);
for (const abi of ABIS) test(`${abi.directory}: production analysis fails sibling/ambiguity/unsupported prerequisites while retaining complete observations`, () => {
  const f = context.api.fixture(abi), base = `/system_ext/${abi.directory}/vayu-vendor-runtime`;
  try {
    f.root.needed = ['libutils.so', 'libhelper.so', 'libc++.so', 'liblog.so', 'libc.so']; f.root.imports = [];
    const util = f.records.get(`${base}/libutils.so`), helper = f.records.get(`${base}/libhelper.so`);
    util.needed = ['libc.so']; util.imports = [symbol({ name: 'sibling_only' })]; helper.exports = [symbol({ name: 'sibling_only' })];
    let result = analyzeRoots({ text: context.api.original, roots: [{ path: f.root.path }], abi, properties: { 'ro.vndk.version': '30' }, ...f });
    assert.equal(result.results[0].candidateSymbols.requests.find(item => item.name === 'sibling_only').missing, true);
    assert.equal(result.providerPrerequisitePassed, false); assert.ok(result.candidate); assert.ok(result.results[0].after.nodes.length > 0);
    util.imports = []; f.root.imports = [symbol({ name: 'duplicate' })]; util.exports = [symbol({ name: 'duplicate' })]; helper.exports = [symbol({ name: 'duplicate' })];
    result = analyzeRoots({ text: context.api.original, roots: [{ path: f.root.path }], abi, properties: { 'ro.vndk.version': '30' }, ...f });
    assert.equal(result.results[0].candidateSymbols.ambiguous, 1); assert.equal(result.providerPrerequisitePassed, false);
    helper.needed = ['missing.so'];
    result = analyzeRoots({ text: context.api.original, roots: [{ path: f.root.path }], abi, properties: { 'ro.vndk.version': '30' }, ...f });
    assert.ok(result.unsupported.length > 0); assert.equal(result.providerPrerequisitePassed, false);
  } finally { fs.rmSync(f.work, { recursive: true, force: true }); }
});

const expected = { 'framework-cxx': '/system/lib/libc++.so', 'framework-log': '/system/lib/liblog.so',
  'sphal-cxx': '/system_ext/lib/vayu-vendor-runtime/libc++.so', 'sphal-log': '/system_ext/lib/vayu-vendor-runtime/liblog.so', bionic: '/apex/com.android.runtime/lib/bionic/libc.so' };
function control(mode) {
  const mutationSha256 = mode === 'original' ? 'a'.repeat(64) : 'c'.repeat(64);
  const options = { mode, mutationSha256, originalSha256: 'a'.repeat(64), candidateSha256: 'b'.repeat(64), expected,
    object: '/vendor/lib/hw/libframework_sphal_routing.so', versionRequest: { name: 'rLog', version: 'LIBLOG_R' },
    scenario: { bootAssumption: { state: 'absent' } }, args: ['/vendor/lib/hw/libframework_sphal_routing.so', '', '', '', '', '', '', '/system_ext/lib/vayu-vendor-runtime/liblog.so', 'd'.repeat(64)] };
  const mixing = mode === 'framework-mixing-canary';
  const stdout = 'SPHAL_ROUTING_PROPERTY ro.vndk.version=30\nSPHAL_ROUTING_PRESENT ro.vndk.version=1\nSPHAL_ROUTING_PROPERTY ro.build.version.sdk=29\nSPHAL_ROUTING_PRESENT ro.build.version.sdk=1\nSPHAL_ROUTING_PROPERTY ro.boot.product.hardware.sku=\nSPHAL_ROUTING_PRESENT ro.boot.product.hardware.sku=0\n'
    + `SPHAL_ROUTING_CONTROL ${mode} ${mutationSha256}\nSPHAL_ROUTING_REQUEST ${options.object} LIBLOG_R\n`
    + `SPHAL_ROUTING_IDENTITY framework-cxx ${expected[mixing ? 'sphal-cxx' : 'framework-cxx']}\nSPHAL_ROUTING_IDENTITY framework-log ${expected[mixing ? 'sphal-log' : 'framework-log']}\nSPHAL_ROUTING_IDENTITY framework-bionic ${expected.bionic}\n`
    + 'SPHAL_ROUTING_PREREQUISITE framework-identities\nSPHAL_ROUTING_PREREQUISITE exported-sphal\n'
    + (mixing ? `SPHAL_ROUTING_REJECTION framework-mixing-canary ${expected['sphal-cxx']} ${expected['sphal-log']}\n`
      : `SPHAL_ROUTING_FAIL synthetic-open dlopen failed: cannot locate symbol "rLog" referenced by "${options.object}"...\n`);
  return { options, run: { status: mixing ? 17 : 12, signal: null, stdout, stderr: 'openat(AT_FDCWD,"/system/etc/ld.config.30.txt",O_RDONLY) = 3\n' } };
}
for (const mode of ['original', 'private-search-missing', 'sphal-link-removed', 'framework-mixing-canary']) {
  test(`${mode}: production evaluator requires precise mutation/cause/object and prerequisites`, () => {
    const { options, run } = control(mode);
    assert.equal(negativeFixturePassed(run, options), true); assert.equal(evaluateFixtureRun(run, options).passed, true);
    for (const bad of [{ ...run, status: 10, stdout: run.stdout.replace(/SPHAL_ROUTING_(?:FAIL|REJECTION)[^\n]+/, 'SPHAL_ROUTING_FAIL framework-open unrelated') },
      { ...run, signal: 'SIGSEGV' }, { ...run, status: null, error: new Error('timeout') },
      { ...run, stdout: run.stdout.replace('SPHAL_ROUTING_PREREQUISITE exported-sphal\n', '') },
      { ...run, stdout: run.stdout.replace(`SPHAL_ROUTING_CONTROL ${mode}`, 'SPHAL_ROUTING_CONTROL wrong-mode') },
      { ...run, stdout: run.stdout.replace(expected.bionic, '/wrong/libc.so') }]) assert.equal(evaluateFixtureRun(bad, options).passed, false);
    assert.equal(evaluateFixtureRun(run, { ...options, mutationSha256: 'e'.repeat(64) }).passed, false);
    assert.equal(evaluateFixtureRun({ ...run, stdout: run.stdout + 'SPHAL_ROUTING_FAIL framework-identity wrong\n' }, options).passed, false);
    if (mode !== 'framework-mixing-canary') {
      assert.equal(evaluateFixtureRun({ ...run, stdout: run.stdout.replace('cannot locate symbol "rLog"', 'No such file or directory') }, options).passed, false);
      assert.equal(evaluateFixtureRun({ ...run, stdout: run.stdout.replace(`referenced by "${options.object}"`, 'referenced by "/unrelated.so"') }, options).passed, false);
    }
  });
}

function addReachable(f, abi, definition) {
  const other = { ...f.provider, path: `/vendor/${abi.directory}/other.so`, soname: 'other.so', exports: [symbol(definition)] };
  f.consumer.needed.unshift(other.soname); f.closure.nodes.splice(1, 0, other);
  f.closure.edges.unshift({ from: f.consumer.path, namespace: f.consumer.namespace, needed: other.soname,
    to: other.path, providerNamespace: other.namespace });
  return other;
}
for (const abi of ABIS) {
  for (const binding of ['GLOBAL', 'WEAK']) for (const [kind, extra] of [
    ['FUNC', {}], ['OBJECT', { type: 'OBJECT', size: 8 }], ['IFUNC', { type: 'IFUNC' }],
    ['NOTYPE', { type: 'NOTYPE' }], ['UNIQUE', { binding: 'UNIQUE' }],
  ]) test(`${abi.directory}: ${binding} request retains a reachable ${kind} conflict before the named-provider filter`, () => {
    const f = graph(abi, { request: { binding, version: 'R', versionProvider: 'provider.so' }, definition: { version: 'R' },
      versionNeeds: [{ provider: 'provider.so', name: 'R', flags: 0 }], definitions: [{ name: 'R' }] });
    assert.equal(symbolObligations(f.closure, f.model).prerequisitePassed, true);
    const other = addReachable(f, abi, { version: 'R', binding: 'WEAK', ...extra });
    const result = symbolObligations(f.closure, f.model), request = result.requests[0];
    assert.equal(result.prerequisitePassed, false); assert.equal(result.unresolvedRequests, 1); assert.equal(result.ambiguous, 1);
    assert.equal(result.conflictingReachableRequests, 1); assert.equal(request.candidates.length, 1);
    assert.equal(request.bindingCandidates.length, 2); assert.equal(request.conflictingCandidates.length, 2);
    assert.ok(request.bindingReasons.includes('reachable-competing-definitions-unresolved'));
    assert.ok(request.bindingReasons.includes('reachable-incompatible-definition-unresolved'));
    const conflict = request.conflictingCandidates.find(row => row.path === other.path);
    assert.ok(conflict.reasons.includes('wrong-declared-version-provider'));
    if (kind === 'IFUNC') assert.ok(conflict.reasons.includes('ifunc-resolution-unproved'));
    if (kind === 'NOTYPE' || kind === 'OBJECT') assert.ok(conflict.reasons.includes('symbol-kind-incompatible'));
    assert.equal(request.actualBindingValidated, false);
  });
  for (const type of ['OBJECT', 'TLS', 'COMMON']) for (const size of [0, 16]) test(`${abi.directory}: a reachable ${type} bound ${size} remains unresolved beside a matching bound`, () => {
    const f = graph(abi, { request: { type, size: 8 }, definition: { type, size: 8 } });
    assert.equal(symbolObligations(f.closure, f.model).prerequisitePassed, true);
    addReachable(f, abi, { type, size });
    const result = symbolObligations(f.closure, f.model);
    assert.equal(result.prerequisitePassed, false); assert.equal(result.unresolvedRequests, 1); assert.equal(result.ambiguous, 1);
    assert.ok(result.requests[0].conflictingCandidates.some(row => row.reasons.includes(size ? 'data-size-incompatible' : 'data-bound-unresolved')));
  });
  test(`${abi.directory}: same-provider incompatible exports and unversioned interposers cannot be filtered into a pass`, () => {
    const f = graph(abi);
    f.provider.exports.push(symbol({ type: 'NOTYPE' }));
    let result = symbolObligations(f.closure, f.model);
    assert.equal(result.prerequisitePassed, false); assert.equal(result.requests[0].candidates.length, 1);
    assert.equal(result.requests[0].bindingCandidates.length, 2);
    f.provider.exports.pop(); f.consumer.imports[0].version = 'R'; f.consumer.imports[0].versionProvider = 'provider.so';
    f.consumer.versionNeeds = [{ provider: 'provider.so', name: 'R', flags: 0 }];
    f.provider.exports[0].version = 'R'; f.provider.versionDefinitions = [{ name: 'R' }];
    addReachable(f, abi, { version: null });
    result = symbolObligations(f.closure, f.model); assert.equal(result.prerequisitePassed, false);
    assert.ok(result.requests[0].bindingReasons.includes('reachable-incompatible-definition-unresolved'));
  });
  for (const exclusion of [{ version: 'Q' }, { visibility: 'HIDDEN' }, { visibility: 'INTERNAL' }, { binding: 'LOCAL' }, { undefined: true }, { sectionIndex: 0 }]) {
    test(`${abi.directory}: a provably nonbinding reachable definition ${JSON.stringify(exclusion)} preserves a clean unique prerequisite`, () => {
      const f = graph(abi, { request: { version: 'R', versionProvider: 'provider.so' }, definition: { version: 'R' },
        versionNeeds: [{ provider: 'provider.so', name: 'R', flags: 0 }], definitions: [{ name: 'R' }] });
      addReachable(f, abi, { version: 'R', ...exclusion });
      const result = symbolObligations(f.closure, f.model);
      assert.equal(result.prerequisitePassed, true); assert.equal(result.requests[0].bindingCandidates.length, 1);
      assert.equal(result.requests[0].observedCandidates.length, 2); assert.equal(result.requests[0].conflictingCandidates.length, 0);
    });
  }
  test(`${abi.directory}: production analyzeRoots rejects a filtered conflict for the specific binding prerequisite`, () => {
    const f = context.api.fixture(abi), base = `/system_ext/${abi.directory}/vayu-vendor-runtime`;
    try {
      f.root.needed = ['libhelper.so', 'libutils.so', 'libc++.so', 'liblog.so', 'libc.so'];
      f.root.imports = [symbol({ version: 'R', versionProvider: 'libutils.so' })];
      f.root.versionNeeds = [{ provider: 'libutils.so', name: 'R', flags: 0 }];
      const good = f.records.get(`${base}/libutils.so`), other = f.records.get(`${base}/libhelper.so`);
      good.needed = ['libc.so']; good.imports = []; good.exports = [symbol({ version: 'R' })]; good.versionDefinitions = [{ name: 'R' }];
      other.exports = [];
      const analyze = () => analyzeRoots({ text: context.api.original, roots: [{ path: f.root.path }], abi, properties: { 'ro.vndk.version': '30' }, ...f });
      assert.equal(analyze().providerPrerequisitePassed, true);
      other.exports = [symbol({ version: 'R', type: 'OBJECT', size: 8 })]; other.versionDefinitions = [{ name: 'R' }];
      const result = analyze(), request = result.results[0].candidateSymbols.requests[0];
      assert.deepEqual(result.unsupported, []); assert.equal(result.providerPrerequisitePassed, false);
      assert.equal(result.results[0].summary.candidate.conflictingReachableRequests, 1);
      assert.equal(request.candidates.length, 1); assert.equal(request.bindingCandidates.length, 2);
      assert.ok(request.conflictingCandidates.some(row => row.reasons.includes('symbol-kind-incompatible')));
      assert.equal(result.results[0].summary.candidate.unresolvedRequests, 1);
    } finally { fs.rmSync(f.work, { recursive: true, force: true }); }
  });
}

for (const mode of ['original', 'private-search-missing', 'sphal-link-removed']) {
  test(`${mode}: complete Q linker tokens allow precise causes and reject substring, version and unrelated trace matches`, () => {
    const { options, run } = control(mode), object = options.object;
    const replaceCause = cause => ({ ...run, stdout: run.stdout.replace(/SPHAL_ROUTING_FAIL synthetic-open [^\n]+/, `SPHAL_ROUTING_FAIL synthetic-open ${cause}`) });
    for (const name of ['rLog', 'rLog@LIBLOG_R']) {
      const diagnostic = `dlopen failed: cannot locate symbol "${name}" referenced by "${object}"...`;
      assert.deepEqual(linkerRejectionCause(diagnostic), { kind: 'symbol', symbol: 'rLog', version: name.includes('@') ? 'LIBLOG_R' : null, object });
      assert.equal(evaluateFixtureRun(replaceCause(diagnostic), options).passed, true);
    }
    for (const diagnostic of [
      `dlopen failed: cannot locate symbol "unrelated_rLog_suffix" referenced by "${object}"...`,
      `dlopen failed: cannot locate symbol "rLog@LIBLOG_Q" referenced by "${object}"...`,
      `dlopen failed: cannot locate symbol "rLog@LIBLOG_R_suffix" referenced by "${object}"...`,
      `dlopen failed: cannot locate symbol "rLog" referenced by "${object}.unrelated"...`,
      `dlopen failed: cannot locate symbol "rLog" referenced by "${object}"... unrelated failure`,
      `dlopen failed: undefined symbol "rLog" referenced by "${object}"`,
      `dlopen failed: cannot find "liblog.so" from verneed[0] in DT_NEEDED list for "${object}"`,
      `dlopen failed: cannot find verneed/verdef for version index=2 referenced by symbol "rLog" at "${object}"`,
      `dlopen failed: version "LIBLOG_R" not found in "${object}"`,
    ]) {
      assert.equal(negativeFixturePassed(replaceCause(diagnostic), options), false, diagnostic);
      assert.equal(evaluateFixtureRun(replaceCause(diagnostic), options).passed, false, diagnostic);
    }
    const unrelated = replaceCause('dlopen failed: unrelated dependency failure');
    unrelated.stderr += `cannot locate symbol "rLog" referenced by "${object}"...\n`;
    assert.equal(evaluateFixtureRun(unrelated, options).passed, false);
    for (const changed of [{ ...options, candidateSha256: 'invalid' }, { ...options, originalSha256: 'invalid' },
      { ...options, candidateSha256: options.originalSha256 }]) assert.equal(evaluateFixtureRun(run, changed).passed, false);
    for (const line of [`SPHAL_ROUTING_REQUEST ${object} LIBLOG_Q`, `SPHAL_ROUTING_CONTROL wrong-mode ${options.mutationSha256}`]) {
      assert.equal(evaluateFixtureRun({ ...run, stdout: run.stdout + line + '\n' }, options).passed, false);
    }
  });
}

for (const branch of ['hypothetical-sku-absent', 'hypothetical-sku-value']) for (const abi of ABIS) {
  test(`${branch}/${abi.directory}: a direct libc++ bridge fixture supports the control without a liblog version gap`, () => {
    const f = context.api.fixture(abi), base = `/system_ext/${abi.directory}/vayu-vendor-runtime`;
    try {
      // Text/table fixture only: equal log exports deliberately reproduce the
      // absence of the liblog-specific justification, not an actual ROM ELF.
      const log = f.records.get(`${base}/liblog.so`);
      log.exports = f.records.get(`/system/${abi.directory}/liblog.so`).exports;
      log.versionDefinitions = [{ name: 'LIBLOG' }];
      const cxx = f.records.get(`${base}/libc++.so`);
      cxx.needed.unshift('libvayu_unwind_compat.so'); cxx.sha256 = digest('invented private libc++ metadata');
      const bridge = f.add(`${base}/libvayu_unwind_compat.so`, ['libc.so']); bridge.sha256 = digest('invented bridge metadata');
      const analyze = () => analyzeRoots({ text: context.api.original, roots: [{ path: f.root.path }], abi, properties: { 'ro.vndk.version': '30' }, ...f });
      const analysis = analyze();
      assert.equal(analysis.providerPrerequisitePassed, false);
      assert.ok(!analysis.results[0].privateJustifications.some(item => item.versionProvider === 'liblog.so' && item.privateRequiredByObservedNameOrVersionGap));
      const select = (value = analysis) => selectNeededFixtureControl({ original: context.api.original, analysis: value, abi, ...f });
      const request = select();
      assert.equal(request.observedCaller, cxx.path); assert.equal(request.observedRoot, f.root.path); assert.equal(request.providerSha256, bridge.sha256);
      assert.equal(request.provesActualHalSelection, false);
      assert.deepEqual(request.routes.map(item => [item.mode, item.reachable]), [['original', false], ['candidate', true], ['private-search-missing', false], ['sphal-link-removed', false], ['framework-mixing-canary', true]]);
      assert.ok(request.routes.filter(item => item.reachable).every(item => item.selectedProvider === bridge.path && item.providerNamespace === 'vayu_sphal30'));
      const malformed = structuredClone(analysis); malformed.results[0].after.edges = malformed.results[0].after.edges.filter(item => item.needed !== request.name);
      assert.throws(() => select(malformed), /direct bridge dependency/);
      const wrongAbi = structuredClone(analysis); wrongAbi.results[0].after.nodes.find(item => item.path === bridge.path).abi = 'wrong';
      assert.throws(() => select(wrongAbi), /direct bridge dependency/);
      // An original search path that already exposes the bridge destroys the
      // intended negative cause and must block the control instead of passing.
      const exposed = context.api.original.replace('namespace.sphal.link.rs.shared_libs = libRS_internal.so', 'namespace.sphal.link.rs.shared_libs = libRS_internal.so:libvayu_unwind_compat.so')
        .replace('namespace.rs.search.paths = /system/${LIB}/vndk-sp-29', 'namespace.rs.search.paths = /system/${LIB}/vndk-sp-29:/system_ext/${LIB}/vayu-vendor-runtime');
      const exposedAnalysis = analyzeRoots({ text: exposed, roots: [{ path: f.root.path }], abi, properties: { 'ro.vndk.version': '30' }, ...f });
      assert.throws(() => selectNeededFixtureControl({ original: exposed, analysis: exposedAnalysis, abi, ...f }), /route not established: original/);
      const before = canonicalModel(parseLdConfig(context.api.original), 'system', abi.directory, '30', f.tree);
      const proposed = canonicalModel(parseLdConfig(analysis.candidate.text), 'system', abi.directory, '30', f.tree);
      assert.deepEqual(proposed.namespaces.sphal.permitted, before.namespaces.sphal.permitted);
      assert.equal(namespaceAccessible(proposed.namespaces.default, bridge.path), false);
      assert.deepEqual(proposed.namespaces.vayu_sphal30.search, [base]);
      assert.deepEqual(proposed.namespaces.vayu_sphal30.permitted, []);
      const config = compileLdSection(parseLdConfig(analysis.candidate.text), 'system', abi.directory, '30');
      assert.ok(!config.namespaces.sphal.links.find(item => item.target === 'default').shared.includes('liblog.so'));
      assert.ok(config.namespaces.sphal.links.find(item => item.target === 'vayu_sphal30').shared.includes('liblog.so'));
      // Exercise the production closure's existing loaded-before-search rule:
      // preload donor logging through an explicit default dependency, then
      // request liblog from the synthetic SP-HAL caller in the same graph.
      const preload = f.add(`/system/${abi.directory}/preload.so`, ['liblog.so']);
      const loadState = f.add(`/vendor/${abi.directory}/hw/preloaded.so`, ['liblog.so']);
      const withPreload = text => canonicalModel(parseLdConfig(text.replace('namespace.sphal.link.default.shared_libs =', 'namespace.sphal.link.default.shared_libs = preload.so:')), 'system', abi.directory, '30', f.tree);
      const resolveWithPreload = text => namespaceClosure({ section: withPreload(text), abi: abi.abi, roots: [{ name: 'preload.so' }, loadState.path], initialNamespace: 'sphal', inspect: f.inspect, resolveFile: f.resolveFile });
      const unpruned = analysis.candidate.text.replace('namespace.sphal.link.default.shared_libs =', 'namespace.sphal.link.default.shared_libs = liblog.so:');
      const reused = resolveWithPreload(unpruned), isolated = resolveWithPreload(analysis.candidate.text);
      assert.equal(reused.edges.find(item => item.from === preload.path && item.needed === 'liblog.so').to, `/system/${abi.directory}/liblog.so`);
      assert.equal(reused.edges.find(item => item.from === loadState.path && item.needed === 'liblog.so').to, `/system/${abi.directory}/liblog.so`);
      assert.equal(isolated.edges.find(item => item.from === preload.path && item.needed === 'liblog.so').to, `/system/${abi.directory}/liblog.so`);
      assert.equal(isolated.edges.find(item => item.from === loadState.path && item.needed === 'liblog.so').to, `${base}/liblog.so`);
    } finally { fs.rmSync(f.work, { recursive: true, force: true }); }
  });
}

test('SP-HAL default allowlist pruning preserves appended external names and rejects aliased config controls', () => {
  const original = context.api.original.replace('namespace.sphal.link.default.shared_libs = libc.so:libdl.so:libm.so:liblog.so',
    'namespace.sphal.link.default.shared_libs = libc.so:liblog.so\nnamespace.sphal.link.default.shared_libs += libdl.so:libm.so:liblog.so');
  const candidate = configCandidate(original, ['libc++.so', 'liblog.so'], ['libc.so', 'libdl.so', 'libm.so']);
  const config = parseLdConfig(candidate.text);
  assert.equal(config.sections.system['namespace.sphal.link.default.shared_libs'], 'libc.so:libdl.so:libm.so');
  assert.deepEqual(candidate.removedSphalDefaultNames, ['liblog.so']);
  assert.equal(fixtureVariants(original, candidate).length, 5);
  assert.throws(() => fixtureVariants(`${original}\n`, candidate), /Exact original/);
  const unavailable = { ...candidate, text: candidate.text.replace('namespace.vayu_sphal30.search.paths =', 'namespace.vayu_sphal30.search.paths  =') };
  unavailable.sha256 = digest(unavailable.text);
  assert.throws(() => fixtureVariants(original, unavailable), /distinct bytes/);
});

for (const abi of ABIS) test(`${abi.directory}: compiled control requires the bridge as its first exact direct dependency and only safe address imports`, () => {
  const request = { name: 'libvayu_unwind_compat.so' }, elf = { abi: abi.abi, needed: [request.name, 'libc++.so', 'liblog.so', 'libc.so'],
    imports: ['__android_log_write', '__cxa_throw', 'malloc'].map(name => symbol({ name })) };
  assert.equal(verifySyntheticNeededContract(elf, abi, request), true);
  for (const changed of [{ ...elf, needed: elf.needed.slice(1) }, { ...elf, needed: [...elf.needed.slice(1), request.name] },
    { ...elf, needed: [...elf.needed, 'libhardware.so'] }, { ...elf, abi: 'wrong' },
    { ...elf, imports: [...elf.imports, symbol({ name: '_Unwind_Resume' })] },
    { ...elf, imports: elf.imports.map(item => ({ ...item, binding: 'WEAK' })) },
    { ...elf, imports: elf.imports.map(item => ({ ...item, type: 'NOTYPE' })) }]) assert.throws(() => verifySyntheticNeededContract(changed, abi, request), /contract differs/);
});

for (const mode of ['original', 'private-search-missing', 'sphal-link-removed', 'framework-mixing-canary']) {
  test(`${mode}: exact Q bridge diagnostic requires the compiled direct edge, per-mode route, object, SHA and phase`, () => {
    const { options, run } = control(mode), name = 'libvayu_unwind_compat.so', sha = options.args[8];
    delete options.versionRequest; options.args[7] = 'none';
    options.neededRequest = { name, namespace: 'sphal', directNeededVerified: true, firstNeeded: name, object: options.object, syntheticSha256: sha,
      routes: [{ mode, configSha256: options.mutationSha256, reachable: false }] };
    run.stdout = run.stdout.replace(`SPHAL_ROUTING_REQUEST ${options.object} LIBLOG_R`, `SPHAL_ROUTING_REQUEST ${options.object} needed:${name}`)
      .replace('SPHAL_ROUTING_PREREQUISITE exported-sphal\n', `SPHAL_ROUTING_PREREQUISITE exported-sphal\nSPHAL_ROUTING_SYNTHETIC_SHA256 ${sha}\n`)
      .replace(/SPHAL_ROUTING_FAIL synthetic-open [^\n]+/, `SPHAL_ROUTING_FAIL synthetic-open dlopen failed: library "${name}" not found`);
    assert.equal(evaluateFixtureRun(run, options).passed, true);
    for (const changed of [{ ...run, stdout: run.stdout.replace(sha, 'e'.repeat(64)) },
      { ...run, stdout: run.stdout.replace(options.object, '/vendor/lib/hw/other.so') },
      { ...run, stdout: run.stdout.replace(`SPHAL_ROUTING_SYNTHETIC_SHA256 ${sha}\n`, '') },
      { ...run, status: 11 }, { ...run, signal: 'SIGSEGV' }]) assert.equal(evaluateFixtureRun(changed, options).passed, false);
    if (mode === 'framework-mixing-canary') return;
    assert.deepEqual(linkerRejectionCause(`dlopen failed: library "${name}" not found`), { kind: 'needed', provider: name });
    for (const cause of [`library "other.so" not found`, `library "prefix_${name}" not found`, `library "${name}" not found unrelated`, 'No such file or directory',
      `cannot locate symbol "${name}" referenced by "${options.object}"...`]) assert.equal(evaluateFixtureRun({ ...run,
      stdout: run.stdout.replace(/SPHAL_ROUTING_FAIL synthetic-open [^\n]+/, `SPHAL_ROUTING_FAIL synthetic-open dlopen failed: ${cause}`) }, options).passed, false);
    for (const changed of [{ directNeededVerified: false }, { firstNeeded: 'libc++.so' }, { object: '/other.so' },
      { routes: [] }, { routes: [{ mode, configSha256: 'f'.repeat(64), reachable: false }] }, { routes: [{ mode, configSha256: options.mutationSha256, reachable: true }] }])
      assert.equal(evaluateFixtureRun(run, { ...options, neededRequest: { ...options.neededRequest, ...changed } }).passed, false);
    assert.equal(evaluateFixtureRun({ ...run, stdout: run.stdout.replace('FAIL synthetic-open', 'FAIL framework-open') }, options).passed, false);
  });
}
