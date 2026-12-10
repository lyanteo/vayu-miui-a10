import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import { OwnedOutputRoot, OutputBudget, OUTPUT_LIMITS, outputError, boundedEvidenceBytes, boundedJsonBytes,
  SELECTED_ELF_INVENTORY, verifySelectedElfInventory } from '../scripts/framework-sphal-routing-output.mjs';
import { persistReports, finalizeReport } from '../scripts/framework-sphal-routing.mjs';
import { saveInventory } from '../scripts/framework-sphal-routing-runner.mjs';
import { propertyArea, fixtureProperties } from '../scripts/rom-namespace-audit.mjs';

const passing = () => ({ collectionPrerequisites: { inputs: true, filesystems: true, cleanup: true, providers: true, fixtures: true } });
function temporary(fn) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'sphal-output-'));
  try { return fn(work); } finally { fs.rmSync(work, { recursive: true, force: true }); }
}
function paths(work) { return { reportPath: path.join(work, 'report.json'), summaryPath: path.join(work, 'summary.md') }; }
function noTrustedSuccess(work, report) {
  assert.equal(report.auditCompleted, false);
  if (report.outputPairConfirmed) assert.fail('Unconfirmed pair was claimed');
  const filename = path.join(work, 'report.json');
  if (fs.existsSync(filename)) {
    const text = fs.readFileSync(filename, 'utf8');
    try { assert.notEqual(JSON.parse(text).auditCompleted, true); }
    catch (error) { if (error.code === 'ERR_ASSERTION') throw error; }
  }
}

test('a clean passing initial production pair is exact and conditional gates remain closed', () => temporary(work => {
  const root = new OwnedOutputRoot(work), report = passing();
  const result = persistReports(report, [], { ...paths(work), output: root, diagnostic() {} });
  assert.equal(result.length, 0); assert.equal(report.auditCompleted, true);
  const bytes = fs.readFileSync(paths(work).reportPath);
  root.verify('report.json', bytes); root.verify('summary.md', fs.readFileSync(paths(work).summaryPath));
  assert.equal(JSON.parse(bytes).candidateCompatible, false); root.close();
}));

for (const kind of ['symlink', 'hardlink', 'ordinary-foreign', 'parent-alias']) test(`final ${kind} is preserved without overwrite or adoption`, () => temporary(work => {
  const external = path.join(work, 'external'); fs.mkdirSync(external); const target = path.join(external, 'report.json');
  fs.writeFileSync(target, 'tiny independent bytes');
  const directory = path.join(work, 'out');
  if (kind === 'parent-alias') fs.symlinkSync(external, directory);
  else {
    fs.mkdirSync(directory);
    if (kind === 'symlink') fs.symlinkSync(target, path.join(directory, 'report.json'));
    if (kind === 'hardlink') fs.linkSync(target, path.join(directory, 'report.json'));
    if (kind === 'ordinary-foreign') fs.copyFileSync(target, path.join(directory, 'report.json'));
  }
  const report = passing(), messages = [];
  const result = persistReports(report, [], { ...paths(directory), diagnostic: text => messages.push(text) });
  assert.ok(result.length > 0); assert.equal(fs.readFileSync(target, 'utf8'), 'tiny independent bytes');
  assert.equal(report.auditCompleted, false); assert.ok(messages.length > 0);
  if (kind !== 'parent-alias') assert.ok(fs.lstatSync(path.join(directory, 'report.json')));
}));

for (const action of ['missing', 'corrupt-inplace', 'corrupt-new-inode', 'identical-new-inode', 'symlink', 'hardlink']) {
  for (const attempt of ['initial', 'retry']) test(`complete pair detects ${action} after the later ${attempt} writer`, () => temporary(work => {
    const outside = path.join(work, 'external.txt'); fs.writeFileSync(outside, 'external retained bytes');
    const out = path.join(work, 'reports'); fs.mkdirSync(out);
    let reportWrites = 0, tampered = false; const diagnostics = [];
    const root = new OwnedOutputRoot(out, { hooks: { afterCommit: ({ name }) => {
      if (name === 'report.json') {
        reportWrites++;
        if (attempt === 'retry' && reportWrites === 1) throw new Error('force reversed retry');
      }
      const later = attempt === 'initial' ? name === 'report.json' && reportWrites === 1 : name === 'summary.md' && reportWrites === 2;
      if (!later || tampered) return;
      tampered = true;
      const earlier = path.join(out, attempt === 'initial' ? 'summary.md' : 'report.json');
      const bytes = fs.readFileSync(earlier);
      if (action === 'missing') fs.unlinkSync(earlier);
      if (action === 'corrupt-inplace') fs.writeFileSync(earlier, 'corrupt bytes');
      if (['corrupt-new-inode', 'identical-new-inode', 'symlink', 'hardlink'].includes(action)) {
        fs.renameSync(earlier, `${earlier}.foreign-old`);
        if (action === 'corrupt-new-inode') fs.writeFileSync(earlier, 'foreign corrupt bytes');
        if (action === 'identical-new-inode') fs.writeFileSync(earlier, bytes);
        if (action === 'symlink') fs.symlinkSync(outside, earlier);
        if (action === 'hardlink') fs.linkSync(outside, earlier);
      }
    } } });
    const report = passing(), failures = persistReports(report, [], { ...paths(out), output: root, diagnostic: text => diagnostics.push(text) });
    assert.equal(tampered, true); assert.ok(failures.length > 0); assert.equal(report.auditCompleted, false);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'external retained bytes');
    if (['corrupt-new-inode', 'identical-new-inode', 'symlink', 'hardlink'].includes(action)) {
      const retained = path.join(out, attempt === 'initial' ? 'summary.md' : 'report.json');
      assert.ok(fs.lstatSync(retained)); assert.equal(report.outputPairConfirmed, false);
      assert.ok(diagnostics.some(text => /Foreign|untrusted|unconfirmed/.test(text)));
    } else if (report.outputPairConfirmed) {
      const final = JSON.parse(fs.readFileSync(paths(out).reportPath)); assert.equal(final.auditCompleted, false);
    }
    root.close();
  }));
}

for (const phase of ['beforeWrite', 'afterWrite', 'afterCommit']) for (const name of ['summary.md', 'report.json']) {
  test(`sticky ${name} ${phase} failure keeps independent other-member attempt and reverses retry`, () => temporary(work => {
    let fired = false; const attempts = [];
    const root = new OwnedOutputRoot(work, { hooks: { beforeAttempt: row => attempts.push(row.name), [phase]: row => {
      if (row.name === name && !fired) { fired = true; throw new Error(`injected ${phase}`); }
    } } });
    const report = passing(), failures = persistReports(report, [], { ...paths(work), output: root, diagnostic() {} });
    assert.ok(failures.length > 0); assert.equal(fired, true);
    assert.deepEqual(attempts.slice(0, 4), ['summary.md', 'report.json', 'report.json', 'summary.md']);
    const retained = JSON.parse(fs.readFileSync(paths(work).reportPath)); assert.equal(retained.auditCompleted, false);
    assert.match(fs.readFileSync(paths(work).summaryPath, 'utf8'), /Audit completed=false/); root.close();
  }));
}

test('owned cleanup failures and denied foreign diagnostics are explicit and cannot stop independent attempts', () => temporary(work => {
  const calls = [], output = new OwnedOutputRoot(work, { hooks: { beforeAttempt: row => calls.push(row.name),
    afterCommit() { throw new Error('commit then throw'); }, beforeRemove() { throw new Error('owned cleanup denied'); } } });
  const report = passing(), failures = persistReports(report, [], { ...paths(work), output, diagnostic() { throw new Error('external diagnostics denied'); } });
  assert.ok(failures.some(error => /cleanup denied/.test(error.message))); assert.ok(failures.some(error => /diagnostic/.test(error.message)));
  assert.ok(calls.includes('report.json') && calls.includes('summary.md')); assert.equal(report.outputPairConfirmed, false);
  for (const filename of ['report.json', 'summary.md']) if (fs.existsSync(path.join(work, filename))) assert.doesNotMatch(fs.readFileSync(path.join(work, filename), 'utf8'), /"auditCompleted": true|Audit completed=true/);
  output.close();
}));

test('an unremovable first success is reported explicitly as untrusted after main and bounded fallback exhaustion', () => temporary(work => {
  let committed = false;
  const output = new OwnedOutputRoot(work, { hooks: {
    beforeWrite: ({ name }) => { if (name === 'report.json' && committed) throw new Error('retry and fallback denied'); },
    afterCommit: ({ name }) => { if (name === 'report.json') { committed = true; throw new Error('initial report commit then throw'); } },
    beforeRemove: ({ name }) => { if (name === 'report.json') throw new Error('owned success removal denied'); },
  } });
  const report = passing(), diagnostics = [];
  const failures = persistReports(report, [], { ...paths(work), output, diagnostic: text => diagnostics.push(text) });
  assert.ok(failures.length > 0); assert.equal(report.auditCompleted, false); assert.equal(report.outputPairConfirmed, false);
  assert.equal(JSON.parse(fs.readFileSync(paths(work).reportPath)).auditCompleted, true);
  assert.ok(report.untrustedRetainedOutputs.some(item => item.kind === 'report' && item.observedAuditCompleted && item.trusted === false));
  assert.ok(diagnostics.some(text => /untrusted retained report/.test(text) && /observedAuditCompleted.*true/.test(text)));
  assert.ok(failures.some(error => /removal denied/.test(error.message))); output.close();
}));

test('foreign error getters are never invoked by diagnostics or retained reports', () => temporary(work => {
  let getterCalls = 0;
  const foreign = Object.defineProperty({}, 'message', { get() { getterCalls++; throw new Error('getter executed'); } });
  const output = new OwnedOutputRoot(work, { hooks: { beforeWrite() { throw foreign; } } });
  const report = passing(), result = persistReports(report, [], { ...paths(work), output, diagnostic() { throw foreign; } });
  assert.ok(result.length > 0); assert.equal(getterCalls, 0); assert.match(outputError(foreign), /unprintable/); output.close();
}));

for (const substitution of ['symlink', 'hardlink', 'new-inode']) test(`exclusive descriptor rejects temporary ${substitution} before any external write`, () => temporary(work => {
  const external = path.join(work, 'external'); fs.writeFileSync(external, 'preserved');
  const root = new OwnedOutputRoot(work, { hooks: { afterTempOpen: ({ temporary }) => {
    const filename = path.join(work, temporary); fs.renameSync(filename, `${filename}.saved`);
    if (substitution === 'symlink') fs.symlinkSync(external, filename);
    if (substitution === 'hardlink') fs.linkSync(external, filename);
    if (substitution === 'new-inode') fs.writeFileSync(filename, 'foreign');
  } } });
  assert.throws(() => root.write('candidate.txt', 'replacement'), /identity changed/);
  assert.equal(fs.readFileSync(external, 'utf8'), 'preserved');
  assert.equal(fs.existsSync(path.join(work, 'candidate.txt')), false); assert.ok(root.events.some(item => item.phase === 'temporary-cleanup'));
  root.close();
}));

test('parent replacement before commit cannot redirect into an external directory', () => temporary(work => {
  const out = path.join(work, 'out'), other = path.join(work, 'other'); fs.mkdirSync(out); fs.mkdirSync(other);
  fs.writeFileSync(path.join(other, 'candidate.txt'), 'independent');
  const root = new OwnedOutputRoot(out, { hooks: { beforeCommit: () => { fs.renameSync(out, `${out}-moved`); fs.symlinkSync(other, out); } } });
  assert.throws(() => root.write('candidate.txt', 'replacement'), /parent identity/);
  assert.equal(fs.readFileSync(path.join(other, 'candidate.txt'), 'utf8'), 'independent'); root.close();
}));

test('aggregate limits reject before staging/read/probe work while reserved final diagnostic allowance remains', () => temporary(work => {
  const budget = new OutputBudget({ normalFiles: 1, normalBytes: 4, rawEvidenceBytes: 4, readFiles: 1, readBytes: 4 });
  const root = new OwnedOutputRoot(work, { budget }); root.write('first.txt', '1234');
  assert.throws(() => root.write('second.txt', 'x'), /budget/); assert.equal(fs.existsSync(path.join(work, 'second.txt')), false);
  budget.beforeRead(4); assert.throws(() => budget.beforeRead(1), /read budget/); budget.raw(4); assert.throws(() => budget.raw(1), /evidence budget/);
  root.write('final.json', '{}', { category: 'final', maximum: 20 }); assert.equal(root.verify('final.json', '{}').toString(), '{}'); root.close();
}));

test('evidence byte/count limits reject serialization before an already exhausted boundary is visited', () => {
  const budget = new OutputBudget({ normalFiles: 0 }); let visited = false;
  const evidence = { toJSON() { visited = true; return 'must not serialize'; } };
  assert.throws(() => boundedEvidenceBytes(evidence, budget), /budget/); assert.equal(visited, false);
  const capped = new OutputBudget({ rawEvidenceBytes: 100 });
  assert.throws(() => boundedEvidenceBytes({ large: 'x'.repeat(101) }, capped), /bounded|cap/);
  assert.equal(capped.rawBytes, 0); assert.equal(capped.finalBytes, 0);
});

test('provider/fixture/input prerequisites are required even with no caught exception', () => {
  const report = finalizeReport({}, []); assert.equal(report.auditCompleted, false);
  assert.deepEqual(report.unmetCollectionPrerequisites, ['inputs', 'filesystems', 'cleanup', 'providers', 'fixtures']);
});

for (const state of ['absent', 'value']) test(`the required confined property basename writes and verifies the ${state} fixture bytes`, () => temporary(work => {
  const scenario = { hypothetical: true, properties: { 'ro.vndk.version': '30', 'ro.build.version.sdk': '29' },
    bootAssumption: { property: 'ro.boot.product.hardware.sku', state, ...(state === 'value' ? { value: 'vayu' } : {}) } };
  const bytes = propertyArea(fixtureProperties(scenario)), root = new OwnedOutputRoot(work);
  const receipt = root.write('__properties__', bytes, { maximum: 1024 * 1024 });
  assert.equal(receipt.bytes, bytes.length); assert.deepEqual(root.verify('__properties__', bytes), bytes);
  assert.equal(root.verifyAll(), 1); root.close();
}));

for (const alias of ['symlink', 'hardlink', 'ordinary-foreign']) test(`the usable property basename rejects a real ${alias} at the ownership guard`, () => temporary(work => {
  const directory = path.join(work, 'out'); fs.mkdirSync(directory);
  const external = path.join(work, 'independent'); fs.writeFileSync(external, 'independent property bytes');
  const target = path.join(directory, '__properties__');
  if (alias === 'symlink') fs.symlinkSync(external, target);
  if (alias === 'hardlink') fs.linkSync(external, target);
  if (alias === 'ordinary-foreign') fs.copyFileSync(external, target);
  const root = new OwnedOutputRoot(directory);
  assert.throws(() => root.write('__properties__', 'replacement'), /Foreign or aliased final output preserved: __properties__/);
  assert.equal(fs.readFileSync(external, 'utf8'), 'independent property bytes');
  assert.equal(fs.readFileSync(target, 'utf8'), 'independent property bytes'); root.close();
}));

test('the property exception permits no other leading underscore or nonflat basename', () => temporary(work => {
  const root = new OwnedOutputRoot(work);
  for (const name of ['_properties', '__properties___', '__properties__/child', '../__properties__', '/__properties__', './__properties__', '__properties__..', '__properties__\0']) {
    assert.throws(() => root.write(name, 'no output'), /Confined flat/);
  }
  assert.deepEqual(fs.readdirSync(work), []); root.close();
}));

test('zero final capacity never visits report hooks and retains independent small diagnostics', () => temporary(work => {
  const budget = new OutputBudget({ finalFiles: 0, finalBytes: 0, normalFiles: 0, normalBytes: 0 });
  const attempts = [], root = new OwnedOutputRoot(work, { budget, hooks: { beforeAttempt: row => attempts.push(row.category) } });
  let visits = 0; const report = passing(); report.toJSON = () => { visits++; throw new Error('report hook must not run'); };
  Object.defineProperty(report, 'large', { enumerable: true, get() { visits++; throw new Error('report inspection must not run'); } });
  const failures = persistReports(report, [], { ...paths(work), output: root, diagnostic() {} });
  assert.equal(visits, 0); assert.ok(failures.some(error => /final output byte\/count budget exhausted/.test(error.message)));
  assert.equal(report.auditCompleted, false); assert.equal(report.outputPairConfirmed, false);
  assert.deepEqual(attempts, ['diagnostic', 'diagnostic']); assert.equal(budget.finalFiles, 0); assert.equal(budget.finalBytes, 0);
  assert.equal(budget.diagnosticFiles, 2); assert.equal(budget.diagnosticBytes, 64 * 1024);
  assert.deepEqual(fs.readdirSync(work), []); root.close();
}));

for (const finalFiles of [1, 2, 3]) test(`every final render, retry and pair verification stays within ${finalFiles} reserved attempts`, () => temporary(work => {
  const budget = new OutputBudget({ finalFiles }), root = new OwnedOutputRoot(work, { budget }), report = passing();
  const failures = persistReports(report, [], { ...paths(work), output: root, diagnostic() {} });
  assert.ok(failures.length > 0); assert.equal(report.auditCompleted, false); assert.equal(report.outputPairConfirmed, false);
  assert.equal(budget.finalFiles, finalFiles); assert.ok(budget.finalBytes <= budget.limits.finalBytes);
  assert.equal(budget.diagnosticFiles, 2); assert.deepEqual(fs.readdirSync(work), []); root.close();
}));

test('clean report serialization and pair rereads each reserve capacity before a successful pair', () => temporary(work => {
  const budget = new OutputBudget({ finalFiles: 4 }), root = new OwnedOutputRoot(work, { budget }), report = passing();
  assert.deepEqual(persistReports(report, [], { ...paths(work), output: root, diagnostic() {} }), []);
  assert.equal(report.auditCompleted, true); assert.equal(report.outputPairConfirmed, true);
  assert.equal(budget.finalFiles, 4); assert.equal(budget.finalBytes, 4 * 1024 * 1024 + 128 * 1024);
  assert.equal(budget.diagnosticFiles, 0); assert.equal(JSON.parse(fs.readFileSync(paths(work).reportPath)).auditCompleted, true); root.close();
}));

test('bounded JSON rejects huge strings, depth, accessors and proxies without invoking foreign serialization', () => {
  let hooks = 0;
  const data = { label: 'quotes " slash \\ newline\n lone\ud800 pair🙂', values: [null, 5, true, undefined, Infinity],
    toJSON() { hooks++; throw new Error('foreign toJSON'); } };
  const expected = { label: data.label, values: [null, 5, true, null, null] };
  assert.deepEqual(JSON.parse(boundedJsonBytes(data, 4096, { pretty: true })), expected); assert.equal(hooks, 0);
  const huge = { large: 'x'.repeat(4097) }; Object.defineProperty(huge, 'later', { enumerable: true, get() { hooks++; } });
  assert.throws(() => boundedJsonBytes(huge, 4096), /bounded bytes/); assert.equal(hooks, 0);
  assert.throws(() => boundedJsonBytes(Object.defineProperty({}, 'getter', { enumerable: true, get() { hooks++; } }), 1024), /accessor/);
  assert.throws(() => boundedJsonBytes(new Proxy({}, { ownKeys() { hooks++; return []; } }), 1024), /plain data/);
  let deep = {}; for (let i = 0; i < 70; i++) deep = { deep };
  assert.throws(() => boundedJsonBytes(deep, 65536), /depth/); assert.equal(hooks, 0);
});

test('large plain ELF-shaped catalogs retain every field within their evidence byte budget', () => {
  const row = { name: 'fixture_symbol', version: null, size: 0, index: 1, binding: 'GLOBAL',
    type: 'FUNC', visibility: 'DEFAULT', source: 'fixture', hidden: false, undefined: true };
  const rows = Array.from({ length: 50000 }, () => ({ ...row }));
  const budget = new OutputBudget(), maximum = 12 * 1024 * 1024;
  const bytes = boundedEvidenceBytes(rows, budget, maximum);
  assert.ok(bytes.length < maximum); assert.equal(budget.rawBytes, bytes.length);
  const restored = JSON.parse(bytes);
  assert.equal(restored.length, rows.length); assert.deepEqual(restored[0], row); assert.deepEqual(restored.at(-1), row);
  assert.throws(() => boundedEvidenceBytes(rows, new OutputBudget(), 1024), /bounded bytes|bounded nodes/);
});

test('root-closure ELF tables are replaced by exact fail-closed inventory references within the existing cap', () => {
  const symbols = Array.from({ length: 400 }, (_, index) => ({ index, name: `symbol_${index}_${'x'.repeat(120)}`,
    version: 'LIB_R', versionProvider: 'libprovider.so', binding: index % 2 ? 'WEAK' : 'GLOBAL', type: 'FUNC', size: 0 }));
  const elf = { path: '/system_ext/lib64/vayu-vendor-runtime/libprovider.so', sha256: 'a'.repeat(64),
    abi: 'ELF64-machine183', soname: 'libprovider.so', imports: symbols, exports: [], symbols, needed: ['libc.so'],
    searchPaths: [], programHeaders: [], versionNeeds: [], versionDefinitions: [], runpath: [] };
  const request = { ...symbols[1], missing: true, prerequisitePassed: false, actualBindingValidated: false,
    bindingReasons: ['reachable-competing-definitions-unresolved'], metadataReasons: ['declared-version-provider-edge-unresolved'] };
  const closure = () => ({ nodes: [{ ...elf, namespace: 'sphal' }], edges: [], missing: [{ needed: 'libc.so' }] });
  const value = { analysis: { results: Array.from({ length: 8 }, () => ({ before: closure(), after: closure(),
    candidateSymbols: { requests: [request], prerequisitePassed: false } })), providerPrerequisitePassed: false,
    candidateCompatible: false }, candidates: [], actualHalCallersResolved: false, namespaceValidated: false };
  const maximum = 128 * 1024, budget = new OutputBudget(), reference = 'selected-elf-inventory.json.gz';
  assert.throws(() => boundedEvidenceBytes(value, new OutputBudget(), maximum), /JSON string exceeds bounded bytes before escaping/);
  const bytes = boundedEvidenceBytes(value, budget, maximum, { elfTableReference: reference }), restored = JSON.parse(bytes);
  assert.ok(bytes.length < maximum); assert.equal(budget.rawBytes, bytes.length);
  const projected = restored.analysis.results[0].before.nodes[0];
  assert.equal(projected.path, elf.path); assert.equal(projected.sha256, elf.sha256); assert.equal(projected.abi, elf.abi);
  assert.equal(projected.elfTablesEvidence.filename, reference); assert.equal(projected.elfTablesEvidence.sha256, elf.sha256);
  assert.deepEqual(projected.elfTablesEvidence.fields, ['needed', 'searchPaths', 'programHeaders', 'imports', 'exports', 'symbols', 'versionNeeds', 'versionDefinitions', 'runpath']);
  assert.equal(Object.hasOwn(projected, 'imports'), false); assert.equal(Object.hasOwn(projected, 'symbols'), false);
  assert.equal(restored.analysis.results.at(-1).candidateSymbols.requests[0].binding, 'WEAK');
  assert.equal(restored.analysis.results.at(-1).candidateSymbols.requests[0].prerequisitePassed, false);
  assert.equal(restored.analysis.providerPrerequisitePassed, false); assert.equal(restored.namespaceValidated, false);
});

test('ELF table projection rejects malformed rows and still rejects cycles, accessors, proxies and byte excess', () => {
  let hooks = 0;
  const accessor = Object.defineProperty({}, 'getter', { enumerable: true, get() { hooks++; } });
  const proxy = new Proxy({}, { ownKeys() { hooks++; return []; }, getPrototypeOf() { hooks++; return Object.prototype; } });
  const cycle = {}; cycle.self = cycle;
  const valid = { path: '/vendor/lib64/hw/provider.so', sha256: 'b'.repeat(64), abi: 'ELF64-machine183', soname: 'provider.so',
    needed: [], searchPaths: [], programHeaders: [], imports: [], exports: [], symbols: [], versionNeeds: [], versionDefinitions: [], runpath: [] };
  for (const [changed, retainedReferenceField] of [[{ ...valid, sha256: 'bad' }, false], [{ ...valid, path: '/tmp/provider.so' }, false],
    [{ ...valid, abi: 'ELF64-machine62' }, false], [{ ...valid, imports: null }, false], [{ ...valid, elfTablesEvidence: {} }, true]]) {
    const encoded = JSON.parse(boundedJsonBytes(changed, 4096, { elfTableReference: 'selected-elf-inventory.json.gz' }));
    assert.equal(Object.hasOwn(encoded, 'elfTablesEvidence'), retainedReferenceField);
    assert.deepEqual(encoded.imports, changed.imports);
  }
  const deepAccessor = Object.defineProperty({}, 'imports', { enumerable: true, get() { hooks++; } });
  const accessorElf = { ...valid }; Object.defineProperty(accessorElf, 'imports', { enumerable: true, get() { hooks++; } });
  for (const [data, reason, options] of [[{ large: 'x'.repeat(5000) }, /bounded bytes/, { elfTableReference: null }],
    [cycle, /acyclic/, { elfTableReference: null }], [accessor, /accessor/, { elfTableReference: null }],
    [proxy, /plain data/, { elfTableReference: null }],
    [accessorElf, /accessor/, { elfTableReference: 'selected-elf-inventory.json.gz' }],
    [deepAccessor, /accessor/, { elfTableReference: 'selected-elf-inventory.json.gz' }]]) {
    const budget = new OutputBudget();
    assert.throws(() => boundedEvidenceBytes(data, budget, 4096, options), reason);
    assert.equal(budget.rawBytes, 0); assert.equal(budget.finalBytes, 0);
  }
  const exhausted = new OutputBudget({ rawEvidenceBytes: 0 });
  assert.throws(() => boundedEvidenceBytes(accessor, exhausted, 4096), /budget/);
  assert.equal(hooks, 0);
});

function inventoryControl(fn, limits = {}) {
  return temporary(work => {
    const budget = new OutputBudget(limits), evidence = path.join(work, 'evidence'), reports = path.join(work, 'reports');
    fs.mkdirSync(evidence); fs.mkdirSync(reports);
    const output = new OwnedOutputRoot(evidence, { budget }), reportOutput = new OwnedOutputRoot(reports, { budget });
    const catalog = ['ELF32-machine40', 'ELF64-machine183'].map((abi, index) => {
      const symbols = ['GLOBAL', 'WEAK'].map((binding, row) => ({ name: `symbol_${row}`, index: row + 1, binding,
        version: 'PROVIDER_R', versionProvider: 'provider.so', type: 'FUNC', size: 0 }));
      return { path: `/vendor/${index ? 'lib64' : 'lib'}/hw/consumer.so`, sha256: String(index + 1).repeat(64), abi,
        soname: 'consumer.so', needed: ['provider.so'], searchPaths: [{ kind: 'RUNPATH', value: '/vendor/lib' }],
        programHeaders: [{ type: 1, flags: 4 }], imports: symbols, exports: [], symbols,
        versionNeeds: [{ provider: 'provider.so', name: 'PROVIDER_R', flags: 2 }], versionDefinitions: [], runpath: ['/vendor/lib'] };
    });
    const value = { nodes: catalog.map(elf => ({ ...elf, namespace: 'sphal' })), providerPrerequisitePassed: false };
    const closure = boundedEvidenceBytes(value, budget, budget.limits.fileBytes, { elfTableReference: SELECTED_ELF_INVENTORY });
    output.write('closures.json.gz', gzipSync(closure));
    const report = { ...passing(), inventory: { symbolParser: 2, inspected: catalog.length } }, failures = [];
    const save = (options = {}) => saveInventory(report, catalog, failures, output, options);
    const final = () => {
      persistReports(report, failures, { ...paths(reports), output: reportOutput, diagnostic() {} });
      const saved = JSON.parse(fs.readFileSync(paths(reports).reportPath));
      assert.equal(saved.candidateCompatible, false); assert.equal(saved.readyToPackage, false);
      return saved;
    };
    try { return fn({ work, evidence, output, catalog, report, failures, save, final }); }
    finally { output.close(); reportOutput.close(); }
  });
}
function resolvedInventory({ evidence, catalog, report }) {
  const closure = JSON.parse(gunzipSync(fs.readFileSync(path.join(evidence, 'closures.json.gz'))));
  const record = report.inventory.evidence;
  assert.equal(record.status, 'available');
  const compressed = fs.readFileSync(path.join(evidence, record.filename)), bytes = gunzipSync(compressed), inventory = JSON.parse(bytes);
  const sha256 = value => createHash('sha256').update(value).digest('hex');
  assert.equal(record.sha256, sha256(bytes)); assert.equal(record.compressedSha256, sha256(compressed));
  assert.equal(record.bytes, bytes.length); assert.equal(record.compressedBytes, compressed.length);
  assert.equal(closure.providerPrerequisitePassed, false);
  for (const node of closure.nodes) {
    const reference = node.elfTablesEvidence;
    assert.equal(reference.filename, SELECTED_ELF_INVENTORY);
    assert.equal(reference.availability, 'see-final-report.inventory.evidence.status');
    const sameIdentity = item => ['path', 'sha256', 'abi', 'soname'].every(key => item[key] === reference[key]);
    const rows = inventory.filter(sameIdentity), expected = catalog.find(sameIdentity);
    assert.equal(rows.length, 1); assert.ok(expected);
    for (const field of reference.fields) { assert.equal(Object.hasOwn(node, field), false); assert.deepEqual(rows[0][field], expected[field]); }
  }
  assert.deepEqual(inventory, catalog);
  assert.equal(fs.existsSync(path.join(evidence, 'selected-elf-inventory-after-failure.json.gz')), false);
}

test('persisted inventory resolves both ABI closure identities to every original table and exact retained digests', () => inventoryControl(control => {
  assert.deepEqual(control.save().failures, []);
  verifySelectedElfInventory(control.output, control.report.inventory.evidence);
  assert.equal(control.output.verifyAll(), 2); resolvedInventory(control);
  const saved = control.final(); assert.equal(saved.auditCompleted, true); assert.equal(saved.inventory.evidence.status, 'available');
}));

test('failure-path inventory alone uses the canonical closure reference and remains explicitly partial', () => inventoryControl(control => {
  control.failures.push(new Error('Synthetic outer collection failure'));
  control.save({ partialAfterFailure: true });
  resolvedInventory(control);
  const saved = control.final(); assert.equal(saved.auditCompleted, false); assert.equal(saved.inventory.partialAfterFailure, true);
  assert.equal(saved.inventory.allElfCoverageComplete, false);
}));

for (const phase of ['beforeWrite', 'afterWrite', 'beforeCommit']) test(`inventory ${phase} failure retries the same canonical name without erasing the sticky failure`, () => inventoryControl(control => {
  const attempted = []; let fired = false;
  control.output.hooks.beforeAttempt = ({ name }) => attempted.push(name);
  control.output.hooks[phase] = ({ name }) => { if (name === SELECTED_ELF_INVENTORY && !fired) { fired = true; throw new Error(`injected ${phase}`); } };
  const first = control.save(); assert.equal(first.evidence.status, 'unavailable'); assert.ok(first.failures.length > 0);
  assert.equal(fs.existsSync(path.join(control.evidence, SELECTED_ELF_INVENTORY)), false);
  const second = control.save({ partialAfterFailure: true }); assert.equal(second.failures.length, 0); assert.equal(control.output.temps.size, 0);
  assert.deepEqual(attempted, [SELECTED_ELF_INVENTORY, SELECTED_ELF_INVENTORY]); resolvedInventory(control);
  const saved = control.final(); assert.equal(saved.auditCompleted, false); assert.ok(saved.failures.some(text => text.includes(`injected ${phase}`)));
}));

test('inventory commit-then-throw retains only verified owned bytes and never converts the writer failure into audit success', () => inventoryControl(control => {
  control.output.hooks.afterCommit = () => { throw new Error('inventory commit then throw'); };
  const saved = control.save(); assert.equal(saved.evidence.status, 'available'); assert.equal(saved.failures.length, 1);
  verifySelectedElfInventory(control.output, saved.evidence); resolvedInventory(control);
  const report = control.final(); assert.equal(report.auditCompleted, false); assert.match(report.failures[0], /commit then throw/);
}));

for (const mode of ['writer', 'budget']) test(`exhausted inventory ${mode} attempts report unavailable references without a retained-success claim`, () => inventoryControl(control => {
  control.output.hooks.beforeWrite = () => { throw new Error('inventory storage unavailable'); };
  for (let attempt = 0; attempt < 2; attempt++) {
    const saved = control.save(); assert.equal(saved.evidence.filename, SELECTED_ELF_INVENTORY);
    assert.equal(saved.evidence.status, 'unavailable'); assert.ok(saved.failures.length > 0); assert.ok(saved.evidence.reason);
    for (const field of ['sha256', 'bytes', 'keptOnGitHub', 'compressedSha256']) assert.equal(Object.hasOwn(saved.evidence, field), false);
  }
  const report = control.final(); assert.equal(report.auditCompleted, false); assert.equal(report.inventory.evidence.status, 'unavailable');
  assert.equal(fs.existsSync(path.join(control.evidence, SELECTED_ELF_INVENTORY)), false); assert.equal(control.output.temps.size, 0);
}, mode === 'budget' ? { normalFiles: 1 } : {}));

for (const failure of ['serialization', 'boundary']) test(`inventory ${failure} failure cannot leave an available reference or invoke foreign data`, () => inventoryControl(control => {
  let getters = 0;
  if (failure === 'serialization') Object.defineProperty(control.catalog[0], 'imports', { enumerable: true, get() { getters++; throw new Error('foreign data'); } });
  const options = failure === 'boundary' ? { boundary: bytes => { if (bytes > 0) throw new Error('inventory boundary rejected'); } } : {};
  const saved = control.save(options); assert.equal(saved.evidence.status, 'unavailable'); assert.ok(saved.failures.length > 0);
  assert.match(saved.evidence.reason, failure === 'serialization' ? /accessor/ : /boundary rejected/);
  assert.equal(getters, 0); assert.equal(fs.existsSync(path.join(control.evidence, SELECTED_ELF_INVENTORY)), false);
  const report = control.final(); assert.equal(report.auditCompleted, false); assert.equal(report.inventory.evidence.status, 'unavailable');
}));

for (const substitution of ['ordinary-foreign', 'symlink', 'hardlink']) test(`inventory commit-then-throw preserves ${substitution} substitution and refuses to adopt identical bytes`, () => inventoryControl(control => {
  const target = path.join(control.evidence, SELECTED_ELF_INVENTORY), outside = path.join(control.work, 'external.gz');
  let expected;
  control.output.hooks.afterCommit = () => {
    expected = fs.readFileSync(target); fs.writeFileSync(outside, expected); fs.renameSync(target, `${target}.saved`);
    if (substitution === 'ordinary-foreign') fs.copyFileSync(outside, target);
    if (substitution === 'symlink') fs.symlinkSync(outside, target);
    if (substitution === 'hardlink') fs.linkSync(outside, target);
    throw new Error('inventory substituted after commit');
  };
  assert.equal(control.save().evidence.status, 'unavailable');
  assert.equal(control.save().evidence.status, 'unavailable');
  assert.deepEqual(fs.readFileSync(outside), expected); assert.deepEqual(fs.readFileSync(target), expected);
  assert.throws(() => control.output.verifyAll(), /identity|size/);
  const report = control.final(); assert.equal(report.auditCompleted, false); assert.equal(report.inventory.evidence.status, 'unavailable');
  assert.equal(Object.hasOwn(report.inventory.evidence, 'keptOnGitHub'), false);
}));

for (const change of ['corrupt-inplace', 'owned-rewrite']) test(`pre-final inventory verification revokes availability after ${change}`, () => inventoryControl(control => {
  assert.equal(control.save().evidence.status, 'available');
  if (change === 'corrupt-inplace') fs.writeFileSync(path.join(control.evidence, SELECTED_ELF_INVENTORY), 'corrupt');
  else control.output.write(SELECTED_ELF_INVENTORY, gzipSync(Buffer.from('[]')));
  assert.throws(() => verifySelectedElfInventory(control.output, control.report.inventory.evidence), error => { control.failures.push(error); return true; });
  const report = control.final(); assert.equal(report.auditCompleted, false); assert.equal(report.inventory.evidence.status, 'unavailable');
  assert.equal(Object.hasOwn(report.inventory.evidence, 'sha256'), false); assert.ok(report.inventory.evidence.reason);
}));

test('oversized production reports fail bounded rendering and use only capped blocked fallback bytes', () => temporary(work => {
  const budget = new OutputBudget({ finalFileBytes: 4096 }), output = new OwnedOutputRoot(work, { budget });
  const report = { ...passing(), large: 'x'.repeat(20000) }, sizes = [];
  output.hooks.beforeAttempt = row => sizes.push({ category: row.category, bytes: row.bytes.length });
  const failures = persistReports(report, [], { ...paths(work), output, diagnostic() {} });
  assert.ok(failures.some(error => /bounded bytes/.test(error.message))); assert.equal(report.auditCompleted, false);
  assert.equal(report.outputPairConfirmed, false); assert.ok(sizes.some(row => row.category === 'diagnostic'));
  assert.ok(sizes.every(row => row.bytes <= (row.category === 'diagnostic' ? 32768 : 4096)));
  assert.deepEqual(fs.readdirSync(work), []); output.close();
}));

test('serialization reservations are charged once, cannot be reused, and fixture limits cannot grow', () => temporary(work => {
  for (const limits of [{ finalFiles: OUTPUT_LIMITS.finalFiles + 1 }, { unknown: 0 }, { finalBytes: -1 }]) assert.throws(() => new OutputBudget(limits), /only lower/);
  const budget = new OutputBudget({ finalBytes: 20, finalFileBytes: 20, diagnosticFiles: 0 }), root = new OwnedOutputRoot(work, { budget });
  const reservation = root.reserve(20);
  root.write('report.json', '{}', { category: 'final', reservation });
  assert.equal(budget.finalFiles, 1); assert.equal(budget.finalBytes, 20);
  assert.throws(() => root.write('second.json', '{}', { category: 'final', reservation }), /reservation/);
  assert.throws(() => root.reserve(1), /budget/); assert.throws(() => root.reserve(1, 'diagnostic'), /budget/);
  assert.throws(() => { budget.limits.finalBytes = 100; }, TypeError); root.close();
}));
