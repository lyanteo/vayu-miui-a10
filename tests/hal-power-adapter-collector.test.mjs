import test from 'node:test';
import assert from 'node:assert/strict';
import { stockServiceClosure, stockServiceAudit, stockXmlProvider, assertStockXmlProvider,
  compactAuditEvidence } from '../scripts/hal-power-adapter-cross-build.mjs';
import { powerElfEvidence } from '../scripts/hal-power-adapter-elf.mjs';
import { selectRuntimeCandidates, targets } from '../scripts/hal-power-adapter-reviewed-helpers.mjs';
import { syntheticPowerElf } from './hal-power-adapter-elf-fixtures.mjs';

// Synthetic table buffers/GNU text only; no native file, tool, driver or service
// is opened/executed. The actual ROM input identity is tested separately below.
const bindingName = 'android.hardware.power-V1-ndk_platform.so';
const evidence = (name, options = {}, source = {}) => {
  const fixture = syntheticPowerElf({ soname: name, ...options });
  const symbols = powerElfEvidence(fixture.bytes, fixture.text);
  return { path: `/synthetic/${name}`, name, sha256: symbols.binarySha256,
    bytes: fixture.bytes.length, ...symbols, ...source };
};
function scenario({ request = {}, definition = {} } = {}) {
  const service = evidence('stock-power-service', { needed: [bindingName, 'libqti-perfd.so'] });
  const binder = evidence(bindingName);
  const libc = evidence('libc.so', {}, { sourceRole: 'donor', sourceRomVersion: 'V12.0.6.0.QFKMIXM' });
  const log = evidence('liblog.so', {}, { sourceRole: 'base', sourceRomVersion: 'V12.0.6.0.RJUMIXM' });
  const vendor = evidence('libqti-perfd.so', { needed: ['libxml2.so'], requests: [
    { name: 'xmlReadFile', type: 'FUNC', version: 'XML_1', provider: 'libxml2.so' },
  ] }, { source: '/vendor/lib64/libqti-perfd.so', sourceRole: 'base', sourceRomVersion: 'V12.0.6.0.RJUMIXM' });
  const xml = evidence('libxml2.so', { needed: ['liblzma.so'], definitions: [
    { name: 'xmlReadFile', type: 'FUNC', version: 'XML_1' },
  ], requests: [{ name: 'decode', type: 'OBJECT', size: 8, binding: 'WEAK', version: 'LZMA_1', provider: 'liblzma.so', ...request }] });
  const lzma = evidence('liblzma.so', { needed: ['libc.so', 'libxml2.so'], definitions: [
    { name: 'decode', type: 'OBJECT', size: 8, version: 'LZMA_1', ...definition },
  ] });
  const binaries = new Map([xml, lzma].map(item => [item.name, item]));
  const files = [...binaries.values()].map(item => ({ path: `vndk30/lib64/${item.name}`, sha256: item.sha256,
    bytes: item.bytes, source: `/vayu/system/apex/com.android.vndk.current.apex!/lib64/${item.name}` }));
  const candidates = selectRuntimeCandidates(files, [], targets.find(item => item.arch === 'arm64')).selected;
  const calls = [], providers = [binder, libc, log];
  const options = { service, providers, candidates,
    loadCached: async entry => {
      calls.push(`cache:${entry.path}`);
      return { ...binaries.get(entry.name), source: entry.source, sourceRole: entry.sourceRole,
        sourceRomVersion: entry.sourceRomVersion, cache: entry.cache, member: entry.path };
    },
    loadVendor: async name => {
      calls.push(`vendor:${name}`);
      assert.equal(name, vendor.name, 'only the vendor-only dependency may use vendor extraction');
      return vendor;
    } };
  return { options, calls, binaries, vendor, xml, lzma, providers, libc, log };
}

// PWR-REVIEW-1's production-closure reproduction. Realistic runner paths and
// three independently sealed size-zero requests fill the stage with ordinary
// failing evidence. XML is fourth in both raw input and raw library order.
async function reviewFailure(symbolNameBytes) {
  const work = '/home/runner/work/_temp/hal-power-adapter-work-abcdef/';
  const project = '/home/runner/work/vayu-miui-a10/vayu-miui-a10/';
  const base = { sourceRole: 'base', sourceRomVersion: 'V12.0.6.0.RJUMIXM' };
  const cached = name => ({ ...base, source: `/vayu/system/apex/com.android.vndk.current.apex!/lib64/${name}`,
    cache: 'runtime', member: `vndk30/lib64/${name}`, path: `${project}.compat-input/vndk30/lib64/${name}` });
  const names = Array.from({ length: 3 }, (_, i) => `symbol_${i}${'x'.repeat(symbolNameBytes - 8)}`);
  assert.ok(names.every(name => Buffer.byteLength(name) === symbolNameBytes));
  const service = evidence('stock-power-service', { soname: null, needed: [bindingName, 'libqti-perfd.so'] },
    { ...base, source: '/vendor/bin/hw/android.hardware.power-service', name: null, path: `${work}stock-power-service` });
  const binder = evidence(bindingName, {}, cached(bindingName));
  const vendor = evidence('libqti-perfd.so', { needed: ['libxml2.so'], requests: names.map(name => ({
    name, type: 'OBJECT', size: 0, version: 'XML_1', provider: 'libxml2.so',
  })) }, { ...base, source: '/vendor/lib64/libqti-perfd.so', member: '/lib64/libqti-perfd.so', path: `${work}stock-libqti-perfd.so` });
  const xml = evidence('libxml2.so', { needed: ['libc.so'], definitions: names.map(name => ({
    name, type: 'OBJECT', size: 8, version: 'XML_1',
  })) }, cached('libxml2.so'));
  const libc = evidence('libc.so', {}, { sourceRole: 'donor', sourceRomVersion: 'V12.0.6.0.QFKMIXM',
    source: '/system/lib64/bootstrap/libc.so', cache: 'runtime', member: 'donor/lib64/libc.so',
    path: `${project}.compat-input/donor/lib64/libc.so` });
  const closure = await stockServiceClosure({ service, providers: [binder, libc], candidates: [{ name: 'libxml2.so' }],
    loadCached: async () => xml, loadVendor: async () => vendor });
  assert.equal(closure.passed, false); assert.equal(closure.missingDependencies.length, 0);
  assert.equal(closure.evidenceFailures.length, 0); assert.equal(closure.symbolGaps.length, 3);
  assert.ok(closure.symbolGaps.every(row => row.reason === 'request-data-size-unproved' && row.size === 0));
  assert.equal(closure.inputs.findIndex(row => row.name === 'libxml2.so'), 3);
  assert.equal(closure.libraries.findIndex(row => row.name === 'libxml2.so'), 3);
  return { closure, xml };
}

test('PWR-REVIEW-1 normal and budget-stressed failing stock closures retain the exact XML identity within 8 KiB', async () => {
  // 16 bytes was the review's normal control; 32 bytes dropped provider on the
  // reviewed source. Larger names stress per-example limits and stage priority.
  for (const symbolNameBytes of [16, 32, 64, 128, 256, 512]) {
    const { closure, xml } = await reviewFailure(symbolNameBytes);
    const partial = compactAuditEvidence({ checksPassed: false, stockPowerService: closure }, { partial: true });
    const stage = partial.stockPowerService;
    assert.equal(partial.checksPassed, false); assert.equal(stage.passed, false);
    assert.equal(stage.provider?.sha256, xml.sha256, `XML identity must survive ${symbolNameBytes}-byte names`);
    for (const key of ['name', 'sha256', 'abi', 'bytes', 'cache', 'member', 'source', 'sourceRole', 'sourceRomVersion', 'filename', 'role']) {
      assert.equal(stage.provider[key], closure.provider[key], `exact provider ${key} at ${symbolNameBytes} bytes`);
    }
    for (const key of ['symbolGaps', 'missingDependencies', 'evidenceFailures', 'libraries', 'inputs']) {
      assert.equal(stage[key].count, closure[key].length);
      assert.equal(stage[key].examplesOmitted, stage[key].count - stage[key].examples.length);
      assert.ok(stage[key].examples.length <= 3);
    }
    assert.ok(stage.symbolGaps.examples.length > 0, 'retain a real failure example alongside provider identity');
    assert.ok(stage.symbolGaps.examples.every(row => row.reason === 'request-data-size-unproved' && row.size === 0));
    for (const key of ['libraries', 'inputs']) {
      assert.ok(!stage[key].examples.some(row => row.name === 'libxml2.so'), 'identity cannot rely on the first three examples');
    }
    assert.ok(Buffer.byteLength(JSON.stringify(stage, null, 2)) <= 8192);
    assert.ok(Buffer.byteLength(JSON.stringify(partial, null, 2)) <= 1024 * 1024);
  }
});

test('stock closure collects unused real-cache candidates before vendor extraction and follows their entire graph once', async () => {
  const state = scenario(), original = [...state.providers];
  const result = await stockServiceClosure(state.options);
  assert.equal(result.passed, true); assert.equal(result.weakImportsIncluded, true);
  assert.equal(result.namespaceValidated, false); assert.equal(result.runtimeBindingValidated, false);
  assert.deepEqual(state.calls, ['vendor:libqti-perfd.so', 'cache:vndk30/lib64/libxml2.so', 'cache:vndk30/lib64/liblzma.so']);
  assert.equal(result.libraries.length, 6); // Includes the transitive original Q libc.
  assert.deepEqual(state.providers, original); assert.equal(state.providers[1], state.libc);
  assert.equal(state.providers[2], state.log); // Q catalog never overwrites the chosen R provider.
  const weak = result.resolutions.find(item => item.name === 'decode');
  assert.equal(weak.weak, true); assert.equal(weak.type, 'OBJECT'); assert.equal(weak.size, 8);
  assert.equal(weak.versionProvider, 'liblzma.so');
  assert.equal(result.provider.name, 'libxml2.so');
  assert.equal(result.provider.sourceRole, 'base'); assert.equal(result.provider.sourceRomVersion, 'V12.0.6.0.RJUMIXM');
  assert.equal(result.provider.source, '/vayu/system/apex/com.android.vndk.current.apex!/lib64/libxml2.so');
  assert.equal(result.provider.member, 'vndk30/lib64/libxml2.so'); assert.equal(result.provider.sha256, state.xml.sha256);
  const projected = compactAuditEvidence({ stockPowerService: result }, { partial: true }).stockPowerService;
  assert.equal(projected.provider.sha256, state.xml.sha256); assert.equal(projected.provider.sourceRole, 'base');
  assert.equal(projected.inputs.count, 5); assert.equal(projected.provider.role, 'stock-libxml2-provider');
});

test('new stock providers still reject weak unknown kinds, unknown/wrong data sizes and named version mismatches', async () => {
  for (const [request, definition, reason] of [
    [{ type: 'NOTYPE', size: 0 }, {}, 'request-symbol-kind-unproved'],
    [{ size: 0 }, {}, 'request-data-size-unproved'],
    [{ size: 4 }, {}, 'no-type-size-version-provider-match'],
    [{ type: 'TLS' }, {}, 'no-type-size-version-provider-match'],
    [{}, { version: 'LZMA_2' }, 'no-type-size-version-provider-match'],
  ]) {
    const state = scenario({ request, definition }), result = await stockServiceClosure(state.options);
    assert.equal(result.passed, false); assert.equal(result.evidenceFailures.length, 0);
    const gap = result.symbolGaps.find(item => item.name === 'decode');
    assert.equal(gap.weak, true); assert.equal(gap.binding, 'WEAK'); assert.equal(gap.reason, reason);
    assert.equal(gap.versionProvider, 'liblzma.so'); assert.equal(result.provider.sha256, state.xml.sha256);
  }
});

test('cached inspection failure or absent provider stays an error without switching providers', async () => {
  const state = scenario();
  state.options.loadCached = async entry => { throw new Error(`Changed actual cached input: ${entry.path}`); };
  await assert.rejects(stockServiceClosure(state.options), /Changed actual cached input: vndk30\/lib64\/libxml2.so/);
  assert.deepEqual(state.calls, ['vendor:libqti-perfd.so']);
  const missing = scenario(); missing.options.candidates = missing.options.candidates.filter(item => item.name !== 'libxml2.so');
  missing.options.loadVendor = async name => {
    if (name === 'libqti-perfd.so') return missing.vendor;
    throw new Error(`Actual vendor member missing: /lib64/${name}`);
  };
  await assert.rejects(stockServiceClosure(missing.options), /Actual vendor member missing: \/lib64\/libxml2.so/);
});

test('wrong ABI/SONAME and duplicate selections cannot enter the stock dependency graph', async () => {
  for (const change of [{ abi: 'ELF32-machine40' }, { name: 'other.so' }, { soname: 'other.so' }]) {
    const state = scenario(), load = state.options.loadCached;
    state.options.loadCached = async entry => ({ ...await load(entry), ...change });
    await assert.rejects(stockServiceClosure(state.options), /provider identity differs/);
  }
  for (const key of ['providers', 'candidates']) {
    const state = scenario(); state.options[key] = [...state.options[key], state.options[key][0]];
    await assert.rejects(stockServiceClosure(state.options), /ambiguous/); assert.deepEqual(state.calls, []);
  }
});

test('missing/transformed binary-GNU evidence and a transitive missing library still block the stock audit', async () => {
  const state = scenario(), load = state.options.loadCached;
  state.options.loadCached = async entry => ({ ...await load(entry), allVersionedImports: [] });
  const result = await stockServiceClosure(state.options);
  assert.equal(result.passed, false); assert.ok(result.evidenceFailures.some(item => item.requester === state.xml.path));
  const missing = scenario(), original = missing.options.loadCached;
  missing.options.loadCached = async entry => {
    if (entry.name === 'liblzma.so') throw new Error('Transitive verified cache member missing: liblzma.so');
    return original(entry);
  };
  await assert.rejects(stockServiceClosure(missing.options), /Transitive verified cache member missing: liblzma.so/);
  assert.deepEqual(missing.calls, ['vendor:libqti-perfd.so', 'cache:vndk30/lib64/libxml2.so']);
});

test('the actual recorded XML cache/source pin rejects donor/tinyxml substitutions and changed bytes before inspection', () => {
  const target = targets.find(item => item.arch === 'arm64'), entry = { ...stockXmlProvider };
  assert.equal(entry.sha256, 'a7a93d9315829167784f10ba43e119e54eda826e240bd99a7447ce220d1a8f58');
  assert.equal(entry.bytes, 1279512); assert.doesNotThrow(() => assertStockXmlProvider(entry, target));
  for (const change of [{ cache: 'donor-vintf' }, { path: 'lib64/libtinyxml2.so' }, { sourceRole: 'donor' },
    { sourceRomVersion: 'V12.0.6.0.QFKMIXM' }, { source: '/system/lib64/libxml2.so' }, { bytes: 1279511 },
    { sha256: '0'.repeat(64) }]) {
    assert.throws(() => assertStockXmlProvider({ ...entry, ...change }, target), /recorded fixed-ROM cache\/source identity/);
  }
});

test('stock native audit rejects an explicitly non-hosted environment before touching a cache or provider', async () => {
  const inheritedEnv = process.env;
  let touched = false, audit;
  try {
    // This negative case must also reject on hosted CI. Restore before awaiting.
    process.env = { ...inheritedEnv, GITHUB_ACTIONS: 'false' };
    audit = stockServiceAudit({ work: '/not-authorized', providers: [], candidates: [],
      target: targets.find(item => item.arch === 'arm64'), ledger: { capture: () => { touched = true; } } });
  } finally {
    process.env = inheritedEnv;
  }
  await assert.rejects(audit, /GitHub-hosted/);
  assert.equal(touched, false);
});
