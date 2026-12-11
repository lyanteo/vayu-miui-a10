import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import vm from 'node:vm';
import { pathToFileURL } from 'node:url';
import { assertRunnerHost, assertCanonicalRunner, auditAllImports, writeJsonBounded, parseElfMetadata, strictSymbolCompatibility,
  verifyStaticExplanations, gnuVersionHash, inspectSymbolReaders, parseReadelfSymbolMetadata, symbolReaderAgreement } from '../scripts/hal-vibrator-adapter-cross-build.mjs';
import { pins, sourceFiles, snapshotAnchors, generatedSources, helperPin, reviewedHelpers,
  helperImportClosureEvidence, verifyHelperImportClosure, helperClosurePins,
  snapshotProjectIntegrity, projectIntegrityInputs } from '../scripts/hal-vibrator-adapter-pins.mjs';
import { closedGates, historicalNeverallow, fetchPinned, verifySourcePins, overallStatus, boundedResult,
  orchestrateDiagnostic, finalizePrerequisite, readCompletedPair, createOutputIo } from '../scripts/hal-vibrator-adapter-runner.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = member => fs.readFileSync(path.join(project, member), 'utf8');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const env = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64',
  GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_WORKSPACE: '/home/runner/work/vayu-miui-a10/vayu-miui-a10', RUNNER_TEMP: '/home/runner/work/_temp' };
const check = overrides => assertRunnerHost({ platform: 'linux', env, projectDirectory: env.GITHUB_WORKSPACE, cwd: env.GITHUB_WORKSPACE, ...overrides });

test('vibrator runner requires exact hosted repo/workspace before all real operations', () => {
  assert.doesNotThrow(() => check({}));
  for (const platform of ['android', 'darwin', 'win32']) assert.throws(() => check({ platform }), /restricted/);
  for (const patch of [{ GITHUB_ACTIONS: '' }, { RUNNER_ENVIRONMENT: 'self-hosted' }, { RUNNER_OS: 'Android' },
    { RUNNER_ARCH: 'ARM64' }, { GITHUB_REPOSITORY: 'other/repo' }, { RUNNER_TEMP: '/tmp' },
    { GITHUB_WORKSPACE: '/home/runner/work/other/other' }]) assert.throws(() => check({ env: { ...env, ...patch } }), /restricted/);
  assert.throws(() => check({ cwd: '/tmp' }), /restricted/);
  assert.throws(() => check({ projectDirectory: '/home/runner/work/vayu-miui-a10/fork' }), /restricted/);
  const source = read('scripts/hal-vibrator-adapter-cross-build.mjs');
  for (const name of ['crossBuild', 'auditStockVendor'])
    assert.match(source, new RegExp(`export async function ${name}\\([^]*?\\{\\n  assertRealRunner\\(\\)`));
  const workflow = read('.github/workflows/hal-vibrator-adapter.yml');
  assert.ok(workflow.indexOf('Guard exact hosted runner') < workflow.indexOf('actions/checkout'));
  assert.doesNotMatch(workflow, /workflow_run|schedule:|actions\/cache@|actions\/cache\/save|gh workflow run/);
});

test('real diagnostic CLI refuses phone/local side effects', () => {
  const child = spawnSync(process.execPath, ['scripts/hal-vibrator-adapter-runner.mjs', '--guard'], {
    cwd: project, encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false' } });
  assert.notEqual(child.status, 0);
  assert.match(child.stderr, /restricted/);
  assert.doesNotMatch(child.stdout, /offline-diagnostics-passed/);
});

function canonicalGuardFixture(mode = 'clean') {
  const calls = [], workspace = env.GITHUB_WORKSPACE, temporary = env.RUNNER_TEMP;
  const stat = (filename, opened = false) => ({ dev: 1n, ino: filename === temporary ? 3n : 2n, mode: 16877n, uid: 1001n,
    isDirectory: () => mode !== 'non-directory', isSymbolicLink: () => mode === 'symlink' && !opened });
  const fixture = {
    constants: fs.constants,
    lstatSync(filename) {
      calls.push(['lstat', filename]);
      if (mode === 'missing') throw Object.assign(new Error('Canonical fixture root absent'), { code: 'ENOENT' });
      return stat(filename);
    },
    realpathSync(filename) { calls.push(['realpath', filename]); return mode === 'realpath-alias' ? '/unowned/alias-target' : filename; },
    openSync(filename, flags) { calls.push(['open', filename, flags]); return filename === temporary ? 3 : 2; },
    fstatSync(descriptor) { calls.push(['fstat', descriptor]); return stat(descriptor === 3 ? temporary : workspace, true); },
    closeSync(descriptor) { calls.push(['close', descriptor]); },
    readFileSync(filename) {
      calls.push(['read-source', filename]);
      if (!filename.endsWith('/scripts/hal-light-adapter-cross-build.mjs')) throw new Error('Unexpected source read');
      return fs.readFileSync(path.join(project, 'scripts/hal-light-adapter-cross-build.mjs'));
    },
  };
  return { filesystem: fixture, calls };
}
function exactGuardVm(fixture, { cwd = env.GITHUB_WORKSPACE, option = '--guard' } = {}) {
  const strip = source => source.replace(/^import [^;]+;\n/gm, '').replace(/^export /gm, '');
  const crossUrl = pathToFileURL(`${env.GITHUB_WORKSPACE}/scripts/hal-vibrator-adapter-cross-build.mjs`).href;
  const source = strip(read('scripts/hal-vibrator-adapter-cross-build.mjs')).replaceAll('import.meta.url', JSON.stringify(crossUrl));
  const processBoundary = { platform: 'linux', env: { ...env }, cwd: () => cwd };
  const cross = vm.runInNewContext(`${source}\n({ project, assertRealRunner, assertCanonicalRunner, assertRunnerHost });`,
    { fs: fixture.filesystem, path, createHash, fileURLToPath, process: processBoundary, helperPin,
      reviewedHelpers, helperImportClosureEvidence, verifyHelperImportClosure });
  const runnerUrl = pathToFileURL(`${env.GITHUB_WORKSPACE}/scripts/hal-vibrator-adapter-runner.mjs`).href;
  const runner = strip(read('scripts/hal-vibrator-adapter-runner.mjs')).replaceAll('import.meta.url', JSON.stringify(runnerUrl));
  const evaluateCli = () => vm.runInNewContext(`(async () => { ${runner}\n})();`, { fs: fixture.filesystem, path, createHash, fileURLToPath,
    process: { ...processBoundary, argv: option === null ? ['node', fileURLToPath(runnerUrl)] : ['node', fileURLToPath(runnerUrl), option] },
    reviewedHelpers, helperImportClosureEvidence, ...cross });
  return { cross, evaluateCli };
}
test('exact CLI and real entrypoint canonical guards reject aliases, missing roots, non-directories and wrong actual cwd before side effects', async () => {
  const clean = canonicalGuardFixture(), good = exactGuardVm(clean);
  await good.evaluateCli();
  assert.ok(clean.calls.filter(([name]) => name === 'fstat').length === 2);
  for (const mode of ['realpath-alias', 'symlink', 'missing', 'non-directory']) {
    const fixture = canonicalGuardFixture(mode), exact = exactGuardVm(fixture);
    await assert.rejects(exact.evaluateCli(), /canonical|Canonical/);
    assert.ok(fixture.calls.length > 0, `${mode}: --guard must inspect actual filesystem state`);
    assert.throws(() => exact.cross.assertRealRunner(), /canonical|Canonical/);
    assert.ok(!fixture.calls.some(([name]) => name === 'read-source')); // rejects before even helper-source preflight
  }
  const wrong = canonicalGuardFixture(), exact = exactGuardVm(wrong, { cwd: '/wrong/physical/cwd' });
  await assert.rejects(exact.evaluateCli(), /restricted/);
  assert.equal(wrong.calls.length, 0);
  assert.throws(() => assertCanonicalRunner({ platform: 'linux', env, projectDirectory: env.GITHUB_WORKSPACE,
    cwd: env.GITHUB_WORKSPACE, filesystem: canonicalGuardFixture('realpath-alias').filesystem }), /canonical/);
  for (const option of ['--finalize-prerequisite', '--print-summary', null]) {
    const fixture = canonicalGuardFixture('realpath-alias');
    const boundary = exactGuardVm(fixture, { option });
    await assert.rejects(boundary.evaluateCli(), /canonical/);
  }
});

test('the pre-checkout inline guard validates canonical filesystem identities before any action, install or cache step', () => {
  const workflow = read('.github/workflows/hal-vibrator-adapter.yml');
  const block = workflow.match(/node --input-type=module <<'NODE'\n([^]*?)\n\s+NODE/);
  assert.ok(block);
  const inline = block[1].split('\n').map(line => line.replace(/^          /, '')).join('\n').replace(/^import fs from 'node:fs';\n/, '');
  const checkout = workflow.indexOf('actions/checkout@'), setup = workflow.indexOf('actions/setup-node@');
  assert.ok(block.index < checkout);
  assert.ok(workflow.indexOf('node scripts/hal-vibrator-adapter-runner.mjs --guard') > checkout);
  assert.ok(workflow.indexOf('node scripts/hal-vibrator-adapter-runner.mjs --guard') < setup);
  assert.ok(setup < workflow.indexOf('sudo apt-get'));
  assert.match(workflow, /Guard exact hosted runner[^]*?id: canonical_host/);
  assert.match(workflow, /Validate source entry point confinement\n\s+id: source_guard/);
  for (const name of ['Always preserve prerequisite failure without opening readiness gates', 'Keep full native evidence on GitHub separately']) {
    const step = workflow.slice(workflow.indexOf(`- name: ${name}`)).split(/\n      - /)[0];
    assert.match(step, /if: always\(\) && steps\.canonical_host\.outcome == 'success' && steps\.source_guard\.outcome == 'success'/);
  }
  assert.match(workflow.slice(0, checkout), /\$PWD[\s\S]*pwd -P/);
  for (const mode of ['clean', 'realpath-alias', 'symlink', 'missing', 'non-directory']) {
    const fixture = canonicalGuardFixture(mode);
    const operation = () => vm.runInNewContext(inline, { fs: fixture.filesystem, process: { platform: 'linux', cwd: () => env.GITHUB_WORKSPACE } });
    if (mode === 'clean') assert.doesNotThrow(operation); else assert.throws(operation, /Canonical|canonical/);
    assert.ok(fixture.calls.some(([name]) => name === 'lstat'));
  }
  assert.throws(() => vm.runInNewContext(inline, { fs: canonicalGuardFixture().filesystem,
    process: { platform: 'linux', cwd: () => '/noncanonical/alias' } }), /Canonical hosted cwd/);
});

test('source catalog binds all versioned Q interfaces, immutable R V1 and generated dependencies', () => {
  for (const version of ['1.0', '1.1', '1.2', '1.3']) {
    for (const name of ['IVibrator.hal', 'types.hal']) assert.ok(sourceFiles.some(([pin, member]) => pin === 'q' && member === `vibrator/${version}/${name}`));
    for (const name of ['IVibrator.h', 'types.h']) assert.ok(Object.keys(snapshotAnchors).some(member => member.endsWith(`/vibrator/${version}/${name}`)));
  }
  for (const name of ['IVibrator', 'IVibratorCallback', 'Effect', 'EffectStrength', 'CompositeEffect', 'CompositePrimitive'])
    assert.ok(sourceFiles.some(([pin, member]) => pin === 'r' && member.endsWith(`/1/android/hardware/vibrator/${name}.aidl`)));
  assert.deepEqual(Object.keys(generatedSources), ['IVibrator.cpp', 'IVibratorCallback.cpp', 'CompositeEffect.cpp']);
  assert.ok(sourceFiles.some(([pin, member]) => pin === 'r' && member.endsWith('/1/.hash')));
  assert.ok(sourceFiles.some(([pin, member]) => pin === 'fq' && member.endsWith('/com_android_server_VibratorService.cpp')));
  assert.ok(sourceFiles.some(([pin, member]) => pin === 'fr' && member.endsWith('/com_android_server_VibratorService.cpp')));
  assert.ok(sourceFiles.some(([pin, member]) => pin === 'nr' && member === 'libs/binder/ProcessState.cpp'));
  for (const pin of ['qLinker', 'privateLoaderSource'])
    assert.ok(sourceFiles.some(([name, member]) => name === pin && member === 'linker/linker.cpp'));
  const identities = new Set();
  for (const [pin, member, sha256] of sourceFiles) {
    assert.ok(pins[pin]); assert.match(sha256, /^[a-f0-9]{64}$/);
    assert.ok(!identities.has(`${pin}:${member}`)); identities.add(`${pin}:${member}`);
  }
  for (const pin of Object.values(pins)) { assert.match(pin.revision, /^[a-f0-9]{40}$/); assert.match(pin.tree, /^[a-f0-9]{40}$/); }
  assert.equal(hash(read('scripts/hal-light-adapter-cross-build.mjs')), helperPin);
});

test('source verifier accepts exact commit/tree but rejects a changed file hash before native work', async () => {
  const calls = [];
  const fetcher = async url => {
    calls.push(url);
    const pin = Object.values(pins).find(pin => url.includes(`/${pin.repository}/+/${pin.revision}`));
    if (url.endsWith('?format=JSON')) return new Response(`)]}'\n${JSON.stringify({ commit: pin.revision, tree: pin.tree })}`);
    return new Response(Buffer.from('incorrect pinned source bytes').toString('base64'));
  };
  await assert.rejects(verifySourcePins({ fetcher, wait: async () => {} }), /Source SHA-256 mismatch/);
  assert.equal(calls.length, Object.keys(pins).length + 1);
  await assert.rejects(verifySourcePins({ fetcher: async () => new Response(`)]}'\n${JSON.stringify({ commit: pins.q.revision, tree: '0'.repeat(40) })}`),
    wait: async () => {} }), /revision\/tree mismatch/);
});

test('source network retry is bounded, immutable and rejects oversized or nonretryable responses', async () => {
  const calls = [], waits = [], url = 'https://android.googlesource.com/platform/fixed/+/fixed/file?format=TEXT';
  const responses = [new Response('', { status: 429, headers: { 'retry-after': '9999' } }), new Response('', { status: 503 }), new Response('exact')];
  assert.equal(await fetchPinned(url, { fetcher: async value => { calls.push(value); return responses.shift(); }, wait: async ms => waits.push(ms) }), 'exact');
  assert.deepEqual(calls, [url, url, url]); assert.deepEqual(waits, [8000, 2000]);
  let count = 0;
  await assert.rejects(fetchPinned(url, { fetcher: async () => { ++count; return new Response('', { status: 429 }); }, wait: async () => {} }), /429/);
  assert.equal(count, 4); count = 0;
  await assert.rejects(fetchPinned(url, { fetcher: async () => { ++count; return new Response('', { status: 404 }); }, wait: async () => {} }), /404/);
  assert.equal(count, 1);
  await assert.rejects(fetchPinned(url, { fetcher: async () => new Response('x'.repeat(4 * 1024 * 1024 + 1)), wait: async () => {} }), /byte limit/);
});

const abi = 'ELF64-machine183';
const elf = (name, needed = [], requests = [], definitions = [], actualAbi = abi) => inspectedFixture(name, {
  wide: actualAbi === abi, needed, requests: requests.map(request => ({ type: 'FUNC', size: 0, versionProvider: 'binder.so', ...request })),
  definitions: definitions.map(definition => ({ type: 'FUNC', size: 16, ...definition })) });
test('every weak and strong actual DSO import requires its own reachable versioned same-ABI provider', () => {
  const request = { name: 'AIBinder_markVintfStability', version: 'LIBBINDER_NDK30', weak: false };
  const weak = { name: 'vendor_weak_dependency', version: 'V1', weak: true };
  const root = elf('vibrator', ['aidl.so']);
  const aidl = elf('aidl.so', ['binder.so'], [request, weak]);
  const binder = elf('binder.so', [], [], [{ ...request, default: true }, { ...weak, default: true }]);
  assert.equal(auditAllImports([root], [aidl, binder]).passed, true);
  const missingWeak = { ...binder, versionedExports: binder.versionedExports.slice(0, 1), strictExports: binder.strictExports.slice(0, 1) };
  const result = auditAllImports([root], [aidl, missingWeak]);
  assert.equal(result.passed, false); assert.equal(result.symbolGaps.length, 1); assert.equal(result.symbolGaps[0].weak, true);
  assert.equal(result.symbolParser, 2);
  for (const bad of [{ ...binder, abi: 'ELF32-machine40' }, { ...binder, versionedExports: binder.versionedExports.map(def => ({ ...def, version: null })) }])
    assert.equal(auditAllImports([root], [aidl, bad]).passed, false);
  const unrelated = elf('unrelated.so', [], [], binder.versionedExports);
  assert.equal(auditAllImports([root, unrelated], [aidl, missingWeak]).passed, false);
  assert.throws(() => auditAllImports([root], [binder, binder]), /Ambiguous/);
});

test('bounded report stays false after errors or failed integrity, regardless of build flags', () => {
  const good = { sourcesVerified: true, hostCoreControlsPassed: true, crossBuildPassed: true, inputIntegrity: { passed: true, checked: true } };
  assert.equal(overallStatus(good), 'offline-diagnostics-passed-no-service-execution');
  assert.equal(overallStatus({ ...good, inputIntegrity: { passed: false } }), 'failed-input-integrity');
  assert.equal(overallStatus({ ...good, inputIntegrity: undefined }), 'failed-input-integrity');
  assert.equal(overallStatus({ ...good, error: 'compiler unavailable' }), 'blocked-diagnostic-error');
  for (const field of ['sourcesVerified', 'hostCoreControlsPassed', 'crossBuildPassed']) assert.match(overallStatus({ ...good, [field]: false }), /blocked/);
  assert.ok(Object.values(closedGates).every(value => value === false));
  assert.deepEqual(historicalNeverallow, { total: 5350, failedChecks: 16, conflictingAllows: 8, resolvedByThisTask: false });
  const bounded = boundedResult({ ...good, ...closedGates }, { results: [{ arch: 'arm64', passed: false, units: [{ name: 'IVibrator.cpp', passed: false }],
    symbols: 'large private native inventory'.repeat(10000) }], error: 'x'.repeat(10000), profile: 'diagnostic', stockVendor: null });
  assert.ok(JSON.stringify(bounded).length < 10000);
  assert.equal(bounded.serviceExecuted, false);
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-small-report-'));
  try {
    const filename = path.join(directory, 'bounded.json');
    writeJsonBounded(filename, bounded);
    assert.deepEqual(JSON.parse(fs.readFileSync(filename)), JSON.parse(JSON.stringify(bounded)));
    assert.throws(() => writeJsonBounded(filename, { oversized: 'x'.repeat(300000) }), /Bounded report limit/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('the Android boundary has exact generated interfaces, null async callbacks and synchronous reply helper', () => {
  const source = read('compat/hal-vibrator-adapter/android.cpp'), header = read('compat/hal-vibrator-adapter/android.h');
  for (const [method, enumName] of [['perform', 'q10::Effect'], ['perform_1_1', 'q11::Effect_1_1'], ['perform_1_2', 'q12::Effect'], ['perform_1_3', 'q13::Effect']])
    assert.ok(header.includes(`${method}(${enumName}`));
  assert.match(source, /proxy_->on\(timeoutMs, nullptr\)/);
  assert.match(source, /proxy_->perform\(aidlEffect\(effect\), aidlStrength\(strength\), nullptr, &length\)/);
  assert.match(source, /AIBinder_isRemote\(binder.get\(\)\)/);
  assert.match(source, /proxy->isRemote\(\)/);
  assert.match(source, /adapter_\.performAndReply\(version, effect, strength/);
  assert.doesNotMatch(source, /make_shared<.*Callback|linkToDeath|AIBinder_DeathRecipient|static_cast<r::Effect/);
  assert.match(read('compat/hal-vibrator-adapter/service.cpp'), /initWithDriver\("\/dev\/vndbinder"\)/);
  assert.match(read('compat/hal-vibrator-adapter/service.cpp'), /while \(!service->preflight\(\).ok\(\)\)/);
  assert.match(read('compat/hal-vibrator-adapter/service.cpp'), /registerAsService\("default"\)/);
  const bp = read('compat/hal-vibrator-adapter/Android.bp');
  for (const version of ['1.0', '1.1', '1.2', '1.3']) assert.ok(bp.includes(`android.hardware.vibrator@${version}`));
  assert.match(bp, /android\.hardware\.vibrator-V1-ndk_platform/);
  assert.match(bp, /compile_multilib: "both"/);
});

test('host fixtures exercise production code without compiling or executing on the phone', () => {
  const fixture = read('tests/hal-vibrator-adapter.cpp');
  for (const name of ['exactMappings', 'boundaries', 'capabilities', 'supportedVsInvalid', 'errorsAndLifetime', 'preflightFailuresAndCallbacks']) assert.ok(fixture.includes(name));
  assert.match(fixture, /struct FakeBackend final : Backend/);
  assert.match(fixture, /performAndReply/);
  assert.match(fixture, /callbackNullChecks/);
  assert.doesNotMatch(fixture, /AServiceManager_|registerAsService|\/dev\/|ioctl\(/);
  const runner = read('scripts/hal-vibrator-adapter-runner.mjs');
  assert.ok(runner.indexOf('assertRealRunner();', runner.indexOf('async function nativeHostControls')) < runner.indexOf("spawnSync('g++'"));
  assert.match(runner, /-fsanitize=address,undefined/);
  assert.match(runner, /finally \{/);
  assert.match(runner, /captureInputs: snapshotInputs/);
});

// Small synthetic ELF bytes, never loaded or executed. This fixture contains
// linked binary dynstr/dynsym/dynamic/GNU version sections for both Android ABIs.
function binaryElf({ wide = true, elfType = 3, needed = [], soname, requests = [], definitions = [], omitNeed = false,
  dualTables = false, duplicateStrings = false, paddedVersionRecords = false, headersFirstVersionRecords = false,
  groupedVersionNeeds = false, namedSections = false } = {}) {
  let strings = Buffer.from([0]); const offsets = new Map([['', 0]]);
  const str = text => {
    if (!offsets.has(text)) { offsets.set(text, strings.length); strings = Buffer.concat([strings, Buffer.from(`${text}\0`)]); }
    return offsets.get(text);
  };
  const types = { NOTYPE: 0, OBJECT: 1, FUNC: 2, TLS: 6, GNU_IFUNC: 10 };
  const needs = [], defs = [], records = [], versionIndices = [];
  for (const request of requests) {
    const index = request.version ? needs.length + 2 : 1;
    if (request.version) needs.push({ index, name: request.version, provider: request.versionProvider ?? 'required.so' });
    records.push({ ...request, undefined: true }); versionIndices.push(request.versionIndex ?? index);
  }
  if (definitions.some(definition => definition.version)) defs.push({ index: 1, name: soname ?? 'BASE', flags: 1 });
  for (const definition of definitions) {
    let index = 1;
    if (definition.version) {
      const existing = defs.find(item => item.index > 1 && item.name === definition.version);
      index = existing?.index ?? needs.length + defs.length + 1;
      if (!existing) defs.push({ index, name: definition.version, flags: 0, parents: definition.parents ?? [] });
    }
    records.push(definition); versionIndices.push((definition.versionIndex ?? index) | (definition.default === false ? 0x8000 : 0));
  }
  records.forEach(record => str(record.name)); needed.forEach(str); if (soname) str(soname);
  needs.forEach(entry => { str(entry.name); str(entry.provider); });
  defs.forEach(entry => { str(entry.name); (entry.parents ?? []).forEach(str); });
  const symbolSize = wide ? 24 : 16, dynamicSize = wide ? 16 : 8;
  const symbols = Buffer.alloc(symbolSize * (records.length + 1)), versym = Buffer.alloc((records.length + 1) * 2);
  const putWord = (buffer, at, value) => wide ? buffer.writeBigUInt64LE(BigInt(value), at) : buffer.writeUInt32LE(Number(value), at);
  records.forEach((record, index) => {
    const bindings = { LOCAL: 0, GLOBAL: 1, WEAK: 2, UNIQUE: 10 };
    const at = symbolSize * (index + 1), info = ((bindings[record.binding] ?? (record.weak ? 2 : 1)) << 4) | types[record.type ?? 'FUNC'];
    symbols.writeUInt32LE(str(record.name), at);
    symbols[at + (wide ? 4 : 12)] = info;
    symbols[at + (wide ? 5 : 13)] = record.visibility ?? 0;
    symbols.writeUInt16LE(record.undefined ? 0 : 1, at + (wide ? 6 : 14));
    putWord(symbols, at + (wide ? 16 : 8), record.size ?? 0);
    versym.writeUInt16LE(versionIndices[index], (index + 1) * 2);
  });
  const needGroups = [];
  for (const entry of needs) {
    let group = groupedVersionNeeds ? needGroups.find(group => group.provider === entry.provider) : null;
    if (!group) { group = { provider: entry.provider, entries: [] }; needGroups.push(group); }
    group.entries.push(entry);
  }
  let needCursor = headersFirstVersionRecords ? needGroups.length * 16 : 0;
  needGroups.forEach((group, index) => {
    group.offset = headersFirstVersionRecords ? index * 16 : needCursor;
    group.auxiliary = headersFirstVersionRecords ? needCursor : needCursor + 16;
    needCursor += headersFirstVersionRecords ? group.entries.length * 16 : Math.max(paddedVersionRecords ? 64 : 0, 16 + group.entries.length * 16);
  });
  const need = Buffer.alloc(needCursor);
  needGroups.forEach((group, index) => {
    const at = group.offset;
    need.writeUInt16LE(1, at); need.writeUInt16LE(group.entries.length, at + 2); need.writeUInt32LE(str(group.provider), at + 4);
    need.writeUInt32LE(group.auxiliary - at, at + 8); need.writeUInt32LE(needGroups[index + 1] ? needGroups[index + 1].offset - at : 0, at + 12);
    group.entries.forEach((entry, ordinal) => {
      const aux = group.auxiliary + ordinal * 16;
      need.writeUInt32LE(gnuVersionHash(entry.name), aux); need.writeUInt16LE(entry.index, aux + 6);
      need.writeUInt32LE(str(entry.name), aux + 8); need.writeUInt32LE(ordinal + 1 < group.entries.length ? 16 : 0, aux + 12);
    });
  });
  let definitionCursor = headersFirstVersionRecords ? defs.length * 20 : 0;
  defs.forEach((entry, index) => {
    entry.names = [entry.name, ...(entry.parents ?? [])];
    entry.offset = headersFirstVersionRecords ? index * 20 : definitionCursor;
    entry.auxiliary = headersFirstVersionRecords ? definitionCursor : definitionCursor + 20;
    definitionCursor += headersFirstVersionRecords ? entry.names.length * 8 : Math.max(paddedVersionRecords ? 64 : 0, 20 + entry.names.length * 8);
  });
  const definitionBytes = Buffer.alloc(definitionCursor);
  defs.forEach((entry, index) => {
    const at = entry.offset;
    definitionBytes.writeUInt16LE(1, at); definitionBytes.writeUInt16LE(entry.flags, at + 2);
    definitionBytes.writeUInt16LE(entry.index, at + 4); definitionBytes.writeUInt16LE(entry.names.length, at + 6);
    definitionBytes.writeUInt32LE(gnuVersionHash(entry.name), at + 8);
    definitionBytes.writeUInt32LE(entry.auxiliary - at, at + 12); definitionBytes.writeUInt32LE(defs[index + 1] ? defs[index + 1].offset - at : 0, at + 16);
    entry.names.forEach((name, ordinal) => {
      definitionBytes.writeUInt32LE(str(name), entry.auxiliary + ordinal * 8);
      definitionBytes.writeUInt32LE(ordinal + 1 < entry.names.length ? 8 : 0, entry.auxiliary + ordinal * 8 + 4);
    });
  });
  const sections = [{ type: 0, bytes: Buffer.alloc(0), link: 0, info: 0, entry: 0 },
    { type: 3, bytes: strings, link: 0, info: 0, entry: 0 },
    { type: elfType === 1 ? 2 : 11, bytes: symbols, link: 1, info: 1, entry: symbolSize }];
  let versionSection, needSection, definitionSection, dynamicSection;
  if (elfType !== 1) {
    versionSection = sections.length; sections.push({ type: 0x6fffffff, bytes: versym, link: 2, info: 0, entry: 2 });
    if (needs.length && !omitNeed) { needSection = sections.length; sections.push({ type: 0x6ffffffe, bytes: need, link: 1, info: needGroups.length, entry: 0 }); }
    if (defs.length) { definitionSection = sections.length; sections.push({ type: 0x6ffffffd, bytes: definitionBytes, link: 1, info: defs.length, entry: 0 }); }
    dynamicSection = sections.length;
    const count = 4 + needed.length + (soname ? 1 : 0) + 1 + (needSection ? 2 : 0) + (definitionSection ? 2 : 0) + 1;
    sections.push({ type: 6, bytes: Buffer.alloc(count * dynamicSize), link: 1, info: 0, entry: dynamicSize });
  }
  if (elfType !== 1 && dualTables) sections.push({ type: 2, bytes: Buffer.from(symbols), link: 1, info: 1, entry: symbolSize });
  const duplicateStringSection = duplicateStrings ? sections.length : null;
  if (duplicateStrings) sections.push({ type: 3, bytes: Buffer.from(strings), link: 0, info: 0, entry: 0 });
  let nameIndex = 0;
  if (namedSections) {
    nameIndex = sections.length;
    const names = { 0: '', 2: '.symtab', 3: '.dynstr', 6: '.dynamic', 11: '.dynsym',
      0x6fffffff: '.gnu.version', 0x6ffffffe: '.gnu.version_r', 0x6ffffffd: '.gnu.version_d' };
    let sectionNames = Buffer.from([0]);
    for (const section of sections) {
      section.nameOffset = sectionNames.length;
      sectionNames = Buffer.concat([sectionNames, Buffer.from(`${names[section.type]}\0`)]);
    }
    const nameOffset = sectionNames.length;
    sectionNames = Buffer.concat([sectionNames, Buffer.from('.shstrtab\0')]);
    sections.push({ type: 3, bytes: sectionNames, nameOffset, link: 0, info: 0, entry: 0 });
  }
  let cursor = 256;
  for (const section of sections) { section.offset = cursor; section.address = section.type ? 0x1000 + cursor : 0; cursor += section.bytes.length; cursor = Math.ceil(cursor / 8) * 8; }
  if (dynamicSection) {
    const values = [[5, sections[1].address], [10, strings.length], [6, sections[2].address], [11, symbolSize],
      ...needed.map(name => [1, str(name)]), ...(soname ? [[14, str(soname)]] : []), [0x6ffffff0, sections[versionSection].address],
      ...(needSection ? [[0x6ffffffe, sections[needSection].address], [0x6fffffff, needGroups.length]] : []),
      ...(definitionSection ? [[0x6ffffffc, sections[definitionSection].address], [0x6ffffffd, defs.length]] : []), [0, 0]];
    values.forEach(([tag, value], index) => { putWord(sections[dynamicSection].bytes, index * dynamicSize, tag); putWord(sections[dynamicSection].bytes, index * dynamicSize + (wide ? 8 : 4), value); });
  }
  const sectionSize = wide ? 64 : 40, bytes = Buffer.alloc(cursor + sections.length * sectionSize);
  bytes.write('\x7fELF'); bytes[4] = wide ? 2 : 1; bytes[5] = 1; bytes[6] = 1;
  bytes.writeUInt16LE(elfType, 16); bytes.writeUInt16LE(wide ? 183 : 40, 18); bytes.writeUInt32LE(1, 20);
  putWord(bytes, wide ? 40 : 32, cursor); bytes.writeUInt16LE(wide ? 64 : 52, wide ? 52 : 40);
  bytes.writeUInt16LE(sectionSize, wide ? 58 : 46); bytes.writeUInt16LE(sections.length, wide ? 60 : 48);
  bytes.writeUInt16LE(nameIndex, wide ? 62 : 50);
  if (dynamicSection) {
    const entrySize = wide ? 56 : 32, programOffset = wide ? 64 : 52;
    putWord(bytes, wide ? 32 : 28, programOffset);
    bytes.writeUInt16LE(entrySize, wide ? 54 : 42); bytes.writeUInt16LE(2, wide ? 56 : 44);
    for (const [index, type, offset, address, size] of [[0, 1, 0, 0x1000, bytes.length],
      [1, 2, sections[dynamicSection].offset, sections[dynamicSection].address, sections[dynamicSection].bytes.length]]) {
      const at = programOffset + index * entrySize;
      bytes.writeUInt32LE(type, at); putWord(bytes, at + (wide ? 8 : 4), offset); putWord(bytes, at + (wide ? 16 : 8), address);
      putWord(bytes, at + (wide ? 32 : 16), size); putWord(bytes, at + (wide ? 40 : 20), size);
    }
  }
  sections.forEach((section, index) => {
    section.bytes.copy(bytes, section.offset); const at = cursor + index * sectionSize;
    bytes.writeUInt32LE(section.nameOffset ?? 0, at);
    bytes.writeUInt32LE(section.type, at + 4); putWord(bytes, at + (wide ? 16 : 12), section.address);
    putWord(bytes, at + 8, elfType !== 1 && section.type ? 2 : 0);
    putWord(bytes, at + (wide ? 24 : 16), section.offset); putWord(bytes, at + (wide ? 32 : 20), section.bytes.length);
    bytes.writeUInt32LE(section.link, at + (wide ? 40 : 24)); bytes.writeUInt32LE(section.info, at + (wide ? 44 : 28));
    putWord(bytes, at + (wide ? 56 : 36), section.entry);
  });
  // Independently authored textual fixture from the writer's declared records;
  // never derive the second reader's input from parseElfMetadata() results.
  const symbolText = dynamic => {
    const rows = ['     0: 00000000 0 NOTYPE LOCAL DEFAULT UND'];
    records.forEach((record, index) => {
      const versionIndex = versionIndices[index] & 0x7fff, hidden = !!(versionIndices[index] & 0x8000);
      const entry = (record.undefined ? needs : defs).find(entry => entry.index === versionIndex);
      const suffix = dynamic && versionIndex > 1 && entry ? `${record.undefined || hidden ? '@' : '@@'}${entry.name}${record.undefined ? ` (${versionIndex})` : ''}` : '';
      rows.push(` ${index + 1}: 00000000 ${record.size ?? 0} ${record.type ?? 'FUNC'} ${record.binding ?? (record.weak ? 'WEAK' : 'GLOBAL')} ${['DEFAULT', 'INTERNAL', 'HIDDEN', 'PROTECTED'][record.visibility ?? 0]} ${record.undefined ? 'UND' : '1'} ${record.name}${suffix}`);
    });
    return `Symbol table '${dynamic ? '.dynsym' : '.symtab'}' contains ${records.length + 1} entries:\n   Num: Value Size Type Bind Vis Ndx Name\n${rows.join('\n')}\n`;
  };
  let readelfText = `ELF Header:\n  Class: ELF${wide ? 64 : 32}\n  Data: 2's complement, little endian\n  Type: ${ { 1: 'REL', 2: 'EXEC', 3: 'DYN' }[elfType]}\n  Machine: ${wide ? 'AArch64' : 'ARM'}\n`;
  readelfText += needed.map(name => ` 0x00000001 (NEEDED) Shared library: [${name}]\n`).join('');
  if (soname) readelfText += ` 0x0000000e (SONAME) Library soname: [${soname}]\n`;
  readelfText += symbolText(elfType !== 1);
  if (dualTables && elfType !== 1) readelfText += symbolText(false);
  if (elfType !== 1) {
    readelfText += `Version symbols section '.gnu.version' contains ${records.length + 1} entries:\n Addr: 0x00000000 Offset: 0x00000000 Link: 2 (.dynsym)\n`;
    const indices = [0, ...versionIndices];
    for (let index = 0; index < indices.length; index += 4) {
      const fields = indices.slice(index, index + 4).map(raw => {
        const value = raw & 0x7fff, name = value === 0 ? '*local*' : value === 1 ? '*global*' : [...needs, ...defs].find(entry => entry.index === value)?.name;
        return `${value.toString(16)}${raw & 0x8000 ? 'h' : ''} (${name})`;
      });
      readelfText += ` ${index.toString(16).padStart(3, '0')}: ${fields.join('  ')}\n`;
    }
    if (defs.length) {
      readelfText += `Version definition section '.gnu.version_d' contains ${defs.length} entries:\n`;
      for (const entry of defs) readelfText += ` ${entry.offset.toString(16)}: Rev: 1 Flags: ${entry.flags ? 'BASE' : 'none'} Index: ${entry.index} Cnt: ${entry.names.length} Name: ${entry.name}\n`;
    }
    if (needs.length && !omitNeed) {
      readelfText += `Version needs section '.gnu.version_r' contains ${needGroups.length} entries:\n`;
      for (const group of needGroups) {
        readelfText += ` ${group.offset.toString(16)}: Version: 1 File: ${group.provider} Cnt: ${group.entries.length}\n`;
        group.entries.forEach((entry, index) => { readelfText += ` ${(group.auxiliary + index * 16).toString(16)}: Name: ${entry.name} Flags: none Version: ${entry.index}\n`; });
      }
    }
  }
  return { bytes, readelfText, sections, versionSection, needSection, definitionSection, dynamicSection, duplicateStringSection, sectionOffset: cursor, sectionSize, symbolSize };
}
function inspectedFixture(name, options) {
  const fixture = binaryElf({ soname: name.endsWith('.so') ? name : undefined, ...options });
  const metadata = inspectSymbolReaders(fixture.bytes, fixture.readelfText);
  return { ...reviewedHelpers.parsePlatformSymbols(fixture.readelfText), ...metadata, path: name, name };
}

function actualInspectionBoundary(wide, entries) {
  const source = read('scripts/hal-vibrator-adapter-cross-build.mjs').replace(/^import [^;]+;\n/gm, '')
    .replace(/^export /gm, '').replaceAll('import.meta.url', JSON.stringify(pathToFileURL(path.join(project, 'scripts/hal-vibrator-adapter-cross-build.mjs')).href));
  const calls = [];
  const functions = vm.runInNewContext(`${source}\n({ inspected, auditAllImports });`, {
    fs: { readFileSync: filename => entries[filename].bytes }, path, createHash, fileURLToPath, process, Buffer,
    reviewedHelpers, helperPin, helperImportClosureEvidence, verifyHelperImportClosure,
    execFileSync(command, args) {
      assert.equal(command, '/usr/bin/readelf');
      assert.deepEqual(Array.from(args.slice(0, -1)), ['--wide', '--file-header', '--dynamic', '--dyn-syms', '--version-info']);
      const filename = args.at(-1); calls.push(filename); return entries[filename].readelfText;
    },
  });
  return { calls, inspect: (filename, name) => functions.inspected(filename, reviewedHelpers.targets[wide ? 1 : 0], '/unused-tools', name), audit: functions.auditAllImports };
}
test('actual production inspected and audit paths require both independent readers on both ABIs, including raw index 0', () => {
  for (const wide of [false, true]) {
    const requests = [{ name: 'raw_call', type: 'FUNC', weak: true, versionIndex: 0 },
      { name: 'state', type: 'OBJECT', size: 8, version: 'V1', versionProvider: 'required.so' },
      { name: 'tls', type: 'TLS', size: 4, version: 'V2', versionProvider: 'required.so' }];
    const root = binaryElf({ wide, needed: ['required.so'], requests, definitions: [{ name: 'own_export', version: 'V1' }] });
    const provider = binaryElf({ wide, soname: 'required.so', definitions: requests.map(request => ({ ...request, versionIndex: undefined })) });
    const boundary = actualInspectionBoundary(wide, { root, provider });
    const inspected = boundary.inspect('root'), definition = boundary.inspect('provider', 'required.so');
    assert.equal(inspected.symbolReaderAgreement.passed, true);
    assert.equal(inspected.strictImports[0].versionIndex, 0);
    assert.equal(inspected.independentReadelfMetadata.strictImports[0].versionIndex, 0);
    assert.equal(inspected.strictImports[0].versionSource, 'reserved-local');
    assert.equal(boundary.audit([inspected], [definition]).passed, true);
    assert.deepEqual(boundary.calls, ['root', 'provider']);
    const dropped = { ...inspected, allVersionedImports: inspected.allVersionedImports.slice(1) };
    const rejected = boundary.audit([dropped], [definition]);
    assert.equal(rejected.passed, false);
    assert.equal(rejected.strictMetadata.passed, true); // A passing raw closure cannot hide dropped reader evidence.
    assert.equal(rejected.symbolGaps.length, 0);
    assert.ok(rejected.independentSymbolReaders.gaps[0].gaps.includes('legacy-imports'));
    assert.equal(boundary.audit([{ ...inspected, independentReadelfMetadata: undefined }], [definition]).passed, false);
  }
});

test('production inspection rejects omitted, extra, repeated and conflicting full-key GNU evidence on both ABIs', () => {
  for (const wide of [false, true]) {
    const options = { wide, needed: ['required.so'], requests: [{ name: 'raw_call', type: 'FUNC', weak: true, versionIndex: 0 },
      { name: 'named_call', version: 'V1', versionProvider: 'required.so' }], definitions: [{ name: 'own_export', version: 'V1' }] };
    const raw = binaryElf(options), text = raw.readelfText;
    const evidence = [
      ['omitted index-0 import', binaryElf({ ...options, requests: options.requests.slice(1) }).readelfText],
      ['extra import', binaryElf({ ...options, requests: [...options.requests, { name: 'extra_call' }] }).readelfText],
      ['omitted export', binaryElf({ ...options, definitions: [] }).readelfText],
      ['extra export', binaryElf({ ...options, definitions: [...options.definitions, { name: 'extra_export' }] }).readelfText],
      ['repeated request', binaryElf({ ...options, requests: [...options.requests, options.requests[0]] }).readelfText],
      ['name', text.replaceAll('raw_call', 'different_call')],
      ['binding/weak', text.replace('FUNC WEAK DEFAULT UND raw_call', 'FUNC GLOBAL DEFAULT UND raw_call')],
      ['kind', text.replace('FUNC WEAK DEFAULT UND raw_call', 'NOTYPE WEAK DEFAULT UND raw_call')],
      ['size', text.replace(' 1: 00000000 0 FUNC', ' 1: 00000000 8 FUNC')],
      ['value', text.replace(' 1: 00000000 0 FUNC', ' 1: 00000004 0 FUNC')],
      ['visibility', text.replace('WEAK DEFAULT UND raw_call', 'WEAK HIDDEN UND raw_call')],
      ['section/role', text.replace('WEAK DEFAULT UND raw_call', 'WEAK DEFAULT 1 raw_call')],
      ['raw reserved index', text.replace('000: 0 (*local*)  0 (*local*)', '000: 0 (*local*)  1 (*global*)')],
      ['named provider', text.replace('File: required.so', 'File: other.so')],
      ['version', text.replaceAll('V1', 'DIFFERENT')],
      ['nondefault definition', binaryElf({ ...options, definitions: [{ ...options.definitions[0], default: false }] }).readelfText],
      ['ABI', text.replaceAll(`ELF${wide ? 64 : 32}`, `ELF${wide ? 32 : 64}`).replace(`Machine: ${wide ? 'AArch64' : 'ARM'}`, `Machine: ${wide ? 'ARM' : 'AArch64'}`)],
    ];
    for (const [label, readelfText] of evidence) {
      assert.notEqual(readelfText, text, `${wide}/${label}: mutation must change independent evidence`);
      const boundary = actualInspectionBoundary(wide, { root: { bytes: raw.bytes, readelfText } });
      assert.throws(() => boundary.inspect('root'), /GNU symbol evidence|independent symbol-key disagreement/, `${wide}/${label}`);
    }
  }
});

test('full keys retain duplicate import multiplicity and separate named version roles in both readers', () => {
  for (const wide of [false, true]) {
    const options = { wide, needed: ['required.so'], requests: [{ name: 'duplicate', weak: true, versionIndex: 0 }, { name: 'duplicate', weak: true, versionIndex: 0 }],
      definitions: [{ name: 'duplicate_export', version: 'V1' }, { name: 'duplicate_export', version: 'V1' }] };
    const fixture = binaryElf(options), metadata = inspectSymbolReaders(fixture.bytes, fixture.readelfText);
    assert.equal(parseReadelfSymbolMetadata(fixture.readelfText).strictImports.length, 2);
    assert.equal(metadata.strictImports.length, 2); assert.equal(metadata.strictExports.length, 2);
    const oneImport = { ...metadata.independentReadelfMetadata, strictImports: metadata.independentReadelfMetadata.strictImports.slice(1) };
    assert.equal(symbolReaderAgreement(metadata, oneImport).passed, false);
    const oneExport = { ...metadata.independentReadelfMetadata, strictExports: metadata.independentReadelfMetadata.strictExports.slice(1) };
    assert.equal(symbolReaderAgreement(metadata, oneExport).passed, false);
    const roles = binaryElf({ wide, requests: [{ name: 'named_call', version: 'V1', versionProvider: 'required.so' }],
      definitions: [{ name: 'named_export', version: 'V1' }] });
    const checked = inspectSymbolReaders(roles.bytes, roles.readelfText);
    assert.equal(checked.independentReadelfMetadata.strictImports[0].versionSource, 'VERNEED');
    assert.equal(checked.independentReadelfMetadata.strictExports[0].versionSource, 'VERDEF');
    const wrongRole = { ...checked.independentReadelfMetadata, strictImports: checked.independentReadelfMetadata.strictImports.map(symbol => ({ ...symbol, versionSource: 'VERDEF' })) };
    assert.equal(symbolReaderAgreement(checked, wrongRole).passed, false);
  }
});

test('the same full-key comparison covers ET_REL and final static tables without inferring unencoded kind', () => {
  for (const wide of [false, true]) for (const elfType of [1, 3]) {
    const options = { wide, elfType, dualTables: elfType === 3,
      requests: [{ name: 'untyped_call', type: 'NOTYPE', weak: true }], definitions: [{ name: 'private_state', type: 'OBJECT', size: 8, visibility: 2 }] };
    const fixture = binaryElf(options), checked = inspectSymbolReaders(fixture.bytes, fixture.readelfText, { table: 'static' });
    assert.equal(checked.symbolTable, 'SYMTAB');
    assert.equal(checked.independentReadelfMetadata.strictImports[0].type, 'NOTYPE');
    assert.equal(checked.independentReadelfMetadata.strictDefinitions[0].visibility, 2);
    const changed = fixture.readelfText.replaceAll('NOTYPE WEAK DEFAULT UND untyped_call', 'FUNC WEAK DEFAULT UND untyped_call');
    assert.throws(() => inspectSymbolReaders(fixture.bytes, changed, { table: 'static' }), /independent symbol-key disagreement/);
  }
});

test('binary GNU evidence rejects function/object/TLS and positive data-size mismatches for strong and weak imports', () => {
  for (const wide of [false, true]) for (const weak of [false, true]) {
    const request = { name: 'state', type: 'OBJECT', size: 8, version: 'V1', versionProvider: 'required.so', weak };
    const root = inspectedFixture('service', { wide, needed: ['required.so'], requests: [request] });
    for (const definition of [{ type: 'FUNC', size: 4 }, { type: 'TLS', size: 8 }, { type: 'OBJECT', size: 4 }, { type: 'OBJECT', size: 16 }]) {
      const provider = inspectedFixture('required.so', { wide, definitions: [{ name: 'state', version: 'V1', ...definition }] });
      const result = auditAllImports([root], [provider]);
      assert.equal(result.passed, false);
      assert.equal(result.strictMetadata.symbolGaps[0].reason, 'symbol-kind-or-data-size-mismatch');
      assert.equal(result.strictMetadata.symbolGaps[0].weak, weak);
    }
    const provider = inspectedFixture('required.so', { wide, definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] });
    assert.equal(auditAllImports([root], [provider]).passed, true);
  }
  for (const [request, definition] of [[{ type: 'FUNC', size: 1 }, { type: 'FUNC', size: 4096 }]]) {
    const result = strictSymbolCompatibility(request, definition);
    assert.equal(result.passed, true); assert.equal(result.sizeApplicable, false);
    assert.equal(result.sizeObservation, 'function-code-lengths-are-evidence-only');
  }
  assert.equal(strictSymbolCompatibility({ type: 'TLS', size: 8 }, { type: 'TLS', size: 4 }).passed, false);
  assert.equal(strictSymbolCompatibility({ type: 'NOTYPE', size: 0 }, { type: 'FUNC', size: 4 }).kindObservable, false);
  assert.equal(strictSymbolCompatibility({ type: 'FUNC', size: 0 }, { type: 'GNU_IFUNC', size: 12 }).passed, false);
  assert.match(strictSymbolCompatibility({ type: 'FUNC', size: 0 }, { type: 'GNU_IFUNC', size: 12 }).indirectFunctionObligation, /unproved/);
});

test('named VERNEED provider cannot be replaced by a different reachable or sibling DSO', () => {
  for (const weak of [false, true]) {
    const request = { name: 'state', type: 'OBJECT', size: 8, version: 'V1', versionProvider: 'required.so', weak };
    const root = inspectedFixture('service', { needed: ['required.so', 'other.so'], requests: [request] });
    const required = inspectedFixture('required.so', { definitions: [] });
    const other = inspectedFixture('other.so', { definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] });
    let result = auditAllImports([root], [required, other]);
    assert.equal(result.passed, false); assert.equal(result.strictMetadata.symbolGaps[0].reason, 'wrong-named-VERNEED-provider');
    result = auditAllImports([{ ...root, needed: ['required.so'] }, other], [required]);
    assert.equal(result.passed, false);
    const correct = inspectedFixture('required.so', { definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] });
    assert.equal(auditAllImports([root], [correct, other]).passed, false); // compatible metadata is not selection evidence
    assert.equal(auditAllImports([{ ...root, needed: ['required.so'] }], [correct, other]).passed, true);
    assert.equal(auditAllImports([root], [{ ...correct, abi: 'ELF32-machine40' }, other]).passed, false);
  }
});

test('named version provider cannot hide any conflicting or ambiguous reachable candidate in either ABI or binding strength', () => {
  for (const wide of [false, true]) for (const weak of [false, true]) for (const definitionWeak of [false, true]) {
    const request = { name: 'state', type: 'OBJECT', size: 8, version: 'V1', versionProvider: 'required.so', weak };
    const root = inspectedFixture('service', { wide, needed: ['required.so', 'through.so'], requests: [request] });
    const correct = inspectedFixture('required.so', { wide, definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] });
    const through = inspectedFixture('through.so', { wide, needed: ['conflicting.so'] });
    assert.equal(auditAllImports([{ ...root, needed: ['required.so'] }], [correct]).passed, true);
    for (const definition of [{ type: 'FUNC', size: 4 }, { type: 'TLS', size: 8 }, { type: 'OBJECT', size: 4 },
      { type: 'NOTYPE', size: 0 }, { type: 'GNU_IFUNC', size: 8 }, { type: 'OBJECT', size: 8 }]) {
      const other = inspectedFixture('conflicting.so', { wide, definitions: [{ name: 'state', version: 'V1', weak: definitionWeak, ...definition }] });
      const result = auditAllImports([root], [correct, through, other]);
      assert.equal(result.passed, false, `${wide}/${weak}/${definition.type}/${definition.size}`);
      const gap = result.strictMetadata.symbolGaps.find(entry => entry.requester === 'service');
      assert.equal(gap.candidates.length, 2);
      assert.deepEqual(gap.candidates.map(entry => entry.provider), ['required.so', 'conflicting.so']);
      assert.deepEqual(gap.candidates.map(entry => entry.namedProvider), [true, false]);
      assert.equal(gap.weak, weak);
      assert.equal(gap.candidates[1].definition.weak, definitionWeak);
      if (definition.type === 'OBJECT' && definition.size === 8) assert.equal(gap.reason, 'ambiguous-reachable-definitions');
      if (definition.type === 'NOTYPE') assert.equal(gap.reason, 'symbol-kind-unobservable');
    }
    const hidden = inspectedFixture('conflicting.so', { wide, definitions: [{ name: 'state', type: 'FUNC', size: 4, version: 'V1', visibility: 2 }] });
    assert.equal(hidden.strictExports.length, 0);
    assert.equal(auditAllImports([root], [correct, through, hidden]).passed, true);
    const local = inspectedFixture('conflicting.so', { wide, definitions: [{ name: 'state', type: 'FUNC', size: 4, version: 'V1', binding: 'LOCAL' }] });
    assert.equal(auditAllImports([root], [correct, through, local]).passed, true);
    const nonDefault = inspectedFixture('conflicting.so', { wide, definitions: [{ name: 'state', type: 'FUNC', size: 4, version: 'V1', default: false }] });
    assert.equal(auditAllImports([root], [correct, through, nonDefault]).passed, false); // exact version requests still see it
    const unversioned = inspectedFixture('service', { wide, needed: ['required.so', 'conflicting.so'], requests: [{ ...request, version: null }] });
    assert.equal(auditAllImports([unversioned], [correct, nonDefault]).passed, true); // hidden/nondefault version is ineligible for an unversioned request
  }
});

test('raw binary parser preserves reserved global/base semantics and rejects missing/conflicting GNU evidence', () => {
  assert.equal(gnuVersionHash('V1'), 0x591);
  assert.equal(gnuVersionHash('LIBC'), 0x50d63);
  const fixture = binaryElf({ soname: 'required.so', definitions: [{ name: 'state', type: 'OBJECT', size: 8 }, { name: 'versioned', type: 'FUNC', size: 40, version: 'V1' }] });
  const metadata = parseElfMetadata(fixture.bytes);
  assert.equal(metadata.strictExports.find(definition => definition.name === 'state').version, null);
  assert.equal(metadata.gnuVersions.baseVerdefIsNotSymbolVersion, true);
  assert.equal(metadata.gnuVersions.definitions[0][0], 1);
  const unknown = binaryElf({ needed: ['required.so'], requests: [{ name: 'f', version: 'V1', versionProvider: 'required.so' }], omitNeed: true });
  assert.throws(() => parseElfMetadata(unknown.bytes), /lacks named VERNEED/);
  const conflicting = binaryElf({ needed: ['required.so'], requests: [{ name: 'a', version: 'V1' }, { name: 'b', version: 'V2' }] });
  conflicting.bytes.writeUInt16LE(2, conflicting.sections[conflicting.needSection].offset + 32 + 22);
  assert.throws(() => parseElfMetadata(conflicting.bytes), /conflicting VERNEED/);
  const reserved = binaryElf({ requests: [{ name: 'f', version: 'V1' }] });
  reserved.bytes.writeUInt16LE(1, reserved.sections[reserved.needSection].offset + 22);
  assert.throws(() => parseElfMetadata(reserved.bytes), /reserved or conflicting VERNEED/);
  const badCount = binaryElf({ requests: [{ name: 'f', version: 'V1' }] });
  badCount.bytes.writeUInt32LE(2, badCount.sectionOffset + badCount.needSection * badCount.sectionSize + 44);
  assert.throws(() => parseElfMetadata(badCount.bytes), /record count conflicts/);
  const badDynamic = Buffer.from(fixture.bytes);
  badDynamic.writeBigUInt64LE(999n, fixture.sections[fixture.dynamicSection].offset + 8);
  assert.throws(() => parseElfMetadata(badDynamic), /dynamic\/section metadata mismatch/);
  const badHash = binaryElf({ requests: [{ name: 'f', version: 'V1' }] });
  badHash.bytes.writeUInt32LE(0, badHash.sections[badHash.needSection].offset + 16);
  assert.throws(() => parseElfMetadata(badHash.bytes), /name\/hash evidence conflicts/);
  const badLoad = Buffer.from(fixture.bytes);
  badLoad.writeBigUInt64LE(1n, 64 + 8); // PT_LOAD file offset conflicts with allocated metadata.
  assert.throws(() => parseElfMetadata(badLoad), /truncated|PT_LOAD mapping/);
  assert.throws(() => parseElfMetadata(fixture.bytes.subarray(0, 90)), /truncated/);
  const root = inspectedFixture('service', { needed: ['required.so'], requests: [{ name: 'versioned', type: 'FUNC', version: 'V1', versionProvider: 'required.so' }] });
  const provider = inspectedFixture('required.so', { definitions: [{ name: 'versioned', type: 'FUNC', version: 'V1', size: 40 }] });
  const missing = { ...root, strictImports: root.strictImports.map(request => ({ ...request, versionProvider: null })) };
  assert.equal(auditAllImports([missing], [provider]).strictMetadata.symbolGaps[0].reason, 'named-VERNEED-provider-unobservable');
  const inconsistent = { ...root, strictImports: root.strictImports.map(request => ({ ...request, versionIndex: 1 })) };
  assert.equal(auditAllImports([inconsistent], [provider]).strictMetadata.symbolGaps[0].reason, 'conflicting-reserved-version-evidence');
  const wrongDefinition = { ...provider, strictExports: provider.strictExports.map(definition => ({ ...definition, versionSource: 'reserved-global' })) };
  assert.equal(auditAllImports([root], [wrongDefinition]).strictMetadata.symbolGaps[0].reason, 'conflicting-definition-version-evidence');
});

test('Android dynamic index-0 requests retain raw identity and require a unique same-ABI reachable provider', () => {
  for (const wide of [false, true]) for (const elfType of [2, 3]) for (const weak of [false, true]) {
    const request = { name: 'call', type: 'FUNC', versionIndex: 0, weak };
    const root = inspectedFixture('service', { wide, elfType, needed: ['required.so'], requests: [request] });
    assert.deepEqual(root.strictImports.map(entry => [entry.versionIndex, entry.versionSource, entry.version,
      entry.versionProvider, entry.versionHidden, entry.weak]), [[0, 'reserved-local', null, null, false, weak]]);
    for (const version of [null, 'V1']) {
      const provider = inspectedFixture('required.so', { wide, definitions: [{ name: 'call', type: 'FUNC', version }] });
      const result = auditAllImports([root], [provider]);
      assert.equal(result.passed, true);
      assert.equal(result.strictMetadata.resolutions[0].versionIndex, 0);
      assert.equal(result.strictMetadata.resolutions[0].versionSource, 'reserved-local');
      assert.equal(result.strictMetadata.runtimeBindingValidated, false);
      const wrongAbi = inspectedFixture('required.so', { wide: !wide, definitions: [{ name: 'call', type: 'FUNC', version }] });
      assert.equal(auditAllImports([root], [wrongAbi]).passed, false);
      const unrelated = { ...provider, name: 'unrelated.so', path: 'unrelated.so', soname: 'unrelated.so' };
      assert.equal(auditAllImports([root], [unrelated]).passed, false);
      const competing = { ...provider, name: 'other.so', path: 'other.so', soname: 'other.so' };
      const ambiguous = auditAllImports([{ ...root, needed: ['required.so', 'other.so'] }], [provider, competing]);
      assert.equal(ambiguous.passed, false);
      assert.equal(ambiguous.strictMetadata.symbolGaps[0].reason, 'ambiguous-reachable-definitions');
      assert.equal(ambiguous.strictMetadata.symbolGaps[0].candidates.length, 2);
    }
    const hidden = inspectedFixture('required.so', { wide, definitions: [{ name: 'call', version: 'V1', default: false }] });
    assert.equal(auditAllImports([root], [hidden]).passed, false);
    const missing = auditAllImports([root], [inspectedFixture('required.so', { wide })]);
    assert.equal(missing.passed, false);
    assert.equal(missing.symbolGaps[0].weak, weak);
    assert.equal(missing.strictMetadata.symbolGaps[0].reason, 'no-reachable-symbol-provider');
    const wrongKind = inspectedFixture('required.so', { wide, definitions: [{ name: 'call', type: 'OBJECT', size: 8 }] });
    assert.equal(auditAllImports([root], [wrongKind]).strictMetadata.symbolGaps[0].reason, 'symbol-kind-or-data-size-mismatch');
  }
});

test('libc-style identical GNU names retain separate VERDEF 2/3 and named VERNEED 10/11 identities beside index 0', () => {
  for (const wide of [false, true]) {
    const f = binaryElf({ wide, soname: 'libc.so', needed: ['libdl.so'],
      requests: [{ name: 'dlerror', version: 'LIBC', versionProvider: 'libdl.so' },
        { name: 'android_get_application_target_sdk_version', version: 'LIBC_N', versionProvider: 'libdl.so' },
        { name: '__cxa_begin_cleanup', type: 'NOTYPE', weak: true, versionIndex: 0 }],
      definitions: [{ name: 'public_c', version: 'LIBC' }, { name: 'public_n', version: 'LIBC_N' }] });
    const initial = parseElfMetadata(f.bytes), remap = new Map([[2, 10], [3, 11], [4, 2], [5, 3]]);
    for (const entry of [...initial.strictImports, ...initial.strictDefinitions])
      if (remap.has(entry.versionIndex)) f.bytes.writeUInt16LE(remap.get(entry.versionIndex), f.sections[f.versionSection].offset + entry.index * 2);
    for (const [index, entry] of initial.gnuVersions.needs)
      f.bytes.writeUInt16LE(remap.get(index), f.sections[f.needSection].offset + entry.auxiliaryOffset + 6);
    for (const [index, entry] of initial.gnuVersions.definitions)
      if (index > 1) f.bytes.writeUInt16LE(remap.get(index), f.sections[f.definitionSection].offset + entry.recordOffset + 4);
    const parsed = parseElfMetadata(f.bytes);
    assert.deepEqual(parsed.strictImports.map(entry => [entry.versionIndex, entry.version, entry.versionProvider, entry.versionSource]),
      [[10, 'LIBC', 'libdl.so', 'VERNEED'], [11, 'LIBC_N', 'libdl.so', 'VERNEED'], [0, null, null, 'reserved-local']]);
    assert.deepEqual(parsed.strictExports.map(entry => [entry.versionIndex, entry.version, entry.versionProvider, entry.versionSource]),
      [[2, 'LIBC', null, 'VERDEF'], [3, 'LIBC_N', null, 'VERDEF']]);
    const root = { ...parsed, path: 'libc.so', name: 'libc.so', versionedImports: parsed.strictImports.filter(entry => !entry.weak),
      allVersionedImports: parsed.strictImports, versionedExports: parsed.strictExports };
    const definitions = parsed.strictImports.slice(0, 2).map(entry => ({ name: entry.name, version: entry.version }));
    const provider = inspectedFixture('libdl.so', { wide, definitions });
    const other = inspectedFixture('other.so', { wide, definitions });
    const result = auditAllImports([{ ...root, needed: ['libdl.so', 'other.so'] }], [inspectedFixture('libdl.so', { wide }), other]);
    assert.equal(result.passed, false);
    assert.deepEqual(result.strictMetadata.symbolGaps.slice(0, 2).map(entry => entry.reason),
      ['wrong-named-VERNEED-provider', 'wrong-named-VERNEED-provider']);
    assert.equal(auditAllImports([root], [provider]).strictMetadata.resolutions.length, 2);
  }
});

test('the observed libc weak NOTYPE index-0 shape remains an explicit kind obligation after parsing', () => {
  // Small synthetic records model only the three bounded observed rows, never
  // the complete actual libc ELF, its relocation uses, or a selected provider.
  const names = ['__cxa_begin_cleanup', '__cxa_type_match', '__cxa_call_unexpected'];
  for (const wide of [false, true]) for (const weak of [false, true]) {
    const root = inspectedFixture('libc.so', { wide, needed: ['required.so'],
      requests: names.map(name => ({ name, type: 'NOTYPE', versionIndex: 0, weak })) });
    const provider = inspectedFixture('required.so', { wide, definitions: names.map(name => ({ name, type: 'FUNC', size: 16 })) });
    const result = auditAllImports([root], [provider]);
    assert.equal(result.passed, false);
    assert.deepEqual(result.strictMetadata.symbolGaps.map(entry => [entry.name, entry.reason, entry.versionIndex, entry.weak]),
      names.map(name => [name, 'symbol-kind-unobservable', 0, weak]));
    assert.equal(result.strictMetadata.unobservableObligations.length, 3);
    assert.ok(result.strictMetadata.unobservableObligations.every(entry => entry.applicable));
  }
});

test('index-0 request semantics cannot excuse hidden bits, declarations, exports or conflicting raw provenance', () => {
  for (const wide of [false, true]) {
    const root = inspectedFixture('service', { wide, needed: ['required.so'], requests: [{ name: 'call', versionIndex: 0 }] });
    const provider = inspectedFixture('required.so', { wide, definitions: [{ name: 'call' }] });
    for (const patch of [{ versionSource: 'reserved-global' }, { versionIndex: 1 }, { versionHidden: true },
      { version: 'V1' }, { versionProvider: 'required.so' }, { sectionIndex: 1 }, { binding: 'LOCAL' }]) {
      const changed = { ...root, strictImports: root.strictImports.map(request => ({ ...request, ...patch })) };
      const result = auditAllImports([changed], [provider]);
      assert.equal(result.passed, false);
      assert.equal(result.strictMetadata.symbolGaps[0].reason, 'conflicting-reserved-version-evidence');
    }
    for (const patch of [{ elfType: 1 }, { symbolTable: 'SYMTAB' }, { gnuVersions: { versymPresent: false } }]) {
      const result = auditAllImports([{ ...root, ...patch }], [provider]);
      assert.equal(result.passed, false);
      assert.equal(result.strictMetadata.symbolGaps[0].reason, 'conflicting-reserved-version-evidence');
    }
    for (const raw of [0x8000, 0x8001]) {
      const f = binaryElf({ wide, requests: [{ name: 'call', versionIndex: raw }] });
      assert.throws(() => parseElfMetadata(f.bytes), /hidden bit on reserved/);
    }
    const need = binaryElf({ wide, requests: [{ name: 'call', version: 'V1' }] });
    need.bytes.writeUInt16LE(0, need.sections[need.needSection].offset + 22);
    assert.throws(() => parseElfMetadata(need.bytes), /reserved or conflicting VERNEED/);
    const definition = binaryElf({ wide, definitions: [{ name: 'call', version: 'V1' }] });
    definition.bytes.writeUInt16LE(0, definition.sections[definition.definitionSection].offset + 4);
    assert.throws(() => parseElfMetadata(definition.bytes), /reserved or conflicting VERDEF/);
    const local = inspectedFixture('required.so', { wide, definitions: [{ name: 'call', versionIndex: 0 }] });
    assert.equal(local.strictDefinitions[0].versionSource, 'reserved-local');
    assert.equal(local.strictExports.length, 0);
    assert.equal(auditAllImports([root], [local]).passed, false);
    const named = inspectedFixture('service', { wide, needed: ['required.so'], requests: [{ name: 'call', version: 'V1', versionProvider: 'required.so' }] });
    assert.equal(auditAllImports([named], [provider]).passed, false);
    assert.equal(auditAllImports([named], [local]).passed, false);
  }
});

test('unobservable kinds remain blocked and unencoded zero data bounds are reported without invented sizes', () => {
  const root = inspectedFixture('service', { needed: ['required.so'], requests: [{ name: 'state', type: 'NOTYPE', size: 0 }] });
  const provider = inspectedFixture('required.so', { definitions: [{ name: 'state', type: 'OBJECT', size: 8 }] });
  let result = auditAllImports([root], [provider]);
  assert.equal(result.passed, false); assert.equal(result.strictMetadata.unobservableObligations[0].applicable, true);
  const typed = inspectedFixture('service', { needed: ['required.so'], requests: [{ name: 'state', type: 'OBJECT', size: 0 }] });
  result = auditAllImports([typed], [provider]);
  assert.equal(result.passed, false);
  assert.deepEqual(result.strictMetadata.unobservableObligations.map(entry => entry.obligation), ['data-size-bound-not-encoded']);
  assert.equal(result.strictMetadata.unobservableObligations[0].applicable, true);
});

test('static gap explanations require unique verified ET_REL input and real final kind/data metadata', () => {
  const request = { name: 'state', type: 'NOTYPE', size: 0 };
  const object = { ...parseElfMetadata(binaryElf({ elfType: 1, requests: [request] }).bytes), path: 'object:core.cpp', needed: [] };
  const metadata = parseElfMetadata(binaryElf({ elfType: 1, definitions: [{ name: 'state', type: 'OBJECT', size: 8 }] }).bytes);
  const finalBytes = binaryElf({ dualTables: true, definitions: [{ name: 'state', type: 'OBJECT', size: 8 }] }).bytes;
  const final = parseElfMetadata(finalBytes, { table: 'static' }), finalDynamic = parseElfMetadata(finalBytes);
  const gap = { requester: object.path, name: 'state', abi, version: null, staticInput: 'crt.o', sha256: metadata.metadataSha256 };
  const raw = { missingDependencies: [] }, resolution = { passed: true, explained: [gap] };
  const input = { member: 'crt.o', abi, verified: true, sha256: gap.sha256, binaryMetadata: metadata };
  assert.equal(verifyStaticExplanations(raw, resolution, [input], final, [object], finalDynamic).passed, true);
  for (const inputs of [[{ ...input, verified: false }], [input, input], [{ ...input, abi: 'ELF32-machine40' }]])
    assert.equal(verifyStaticExplanations(raw, resolution, inputs, final, [object], finalDynamic).passed, false);
  const wrong = parseElfMetadata(binaryElf({ definitions: [{ name: 'state', type: 'FUNC', size: 8 }] }).bytes);
  assert.equal(verifyStaticExplanations(raw, resolution, [input], wrong, [object], finalDynamic).passed, false);
  assert.equal(verifyStaticExplanations(raw, resolution, [input], final, [{ ...object, elfType: 3 }], finalDynamic).passed, false);
  assert.equal(verifyStaticExplanations(raw, resolution, [input], final, [object], { ...finalDynamic, metadataSha256: 'b'.repeat(64) }).passed, false);
  for (const definitions of [[...metadata.strictDefinitions, ...metadata.strictDefinitions], metadata.strictDefinitions.map(definition => ({ ...definition, version: 'V1', versionIndex: 2, versionSource: 'VERDEF', default: true }))])
    assert.equal(verifyStaticExplanations(raw, resolution, [{ ...input, binaryMetadata: { ...metadata, strictDefinitions: definitions } }], final, [object], finalDynamic).passed, false);
});

test('hidden/internal undefined requests cannot resolve externally, but proven same-REL-component definitions remain eligible', () => {
  for (const wide of [false, true]) for (const weak of [false, true]) for (const visibility of [1, 2]) {
    assert.throws(() => parseElfMetadata(binaryElf({ wide, requests: [{ name: 'call', type: 'FUNC', visibility, weak }] }).bytes), /binding\/visibility/);
    const object = { ...parseElfMetadata(binaryElf({ wide, elfType: 1, requests: [{ name: 'call', type: 'FUNC', size: 0, visibility, weak }] }).bytes),
      path: 'object:caller', name: 'caller', needed: ['required.so'], versionedImports: [], versionedExports: [] };
    const external = inspectedFixture('required.so', { wide, definitions: [{ name: 'call', type: 'FUNC', size: 16 }] });
    const blocked = auditAllImports([object], [external]);
    assert.equal(blocked.passed, false);
    assert.equal(blocked.strictMetadata.symbolGaps[0].reason, 'hidden-or-internal-request-missing-linked-component-definition');
    const local = { ...parseElfMetadata(binaryElf({ wide, elfType: 1, definitions: [{ name: 'call', type: 'FUNC', size: 16, visibility: 2 }] }).bytes),
      path: 'object:definition', name: 'definition', needed: [], versionedImports: [], versionedExports: [] };
    local.strictExports = local.strictDefinitions;
    assert.equal(auditAllImports([object, local], [external]).strictMetadata.passed, true);
  }
});

test('raw GNU version section associations and declared counts cannot be changed even with an identical duplicate string table', () => {
  for (const wide of [false, true]) for (const role of ['needs', 'definition']) {
    const fixture = binaryElf({ wide, duplicateStrings: true, soname: role === 'definition' ? 'provider.so' : undefined,
      requests: role === 'needs' ? [{ name: 'call', type: 'FUNC', version: 'V1', versionProvider: 'required.so' }] : [],
      definitions: role === 'definition' ? [{ name: 'call', type: 'FUNC', version: 'V1' }] : [] });
    const section = role === 'needs' ? fixture.needSection : fixture.definitionSection;
    const copy = Buffer.from(fixture.bytes);
    copy.writeUInt32LE(fixture.duplicateStringSection, fixture.sectionOffset + section * fixture.sectionSize + (wide ? 40 : 24));
    assert.throws(() => parseElfMetadata(copy), /GNU version string-table link mismatch/);
    const count = Buffer.from(fixture.bytes);
    count.writeUInt32LE(99, fixture.sectionOffset + section * fixture.sectionSize + (wide ? 44 : 28));
    assert.throws(() => parseElfMetadata(count), /record count conflicts/);
  }
});

test('GNU auxiliary ownership follows its declaring pointer, including disjoint space beyond the next header', () => {
  for (const wide of [false, true]) for (const role of ['needs', 'definition']) {
    const fixture = binaryElf({ wide, paddedVersionRecords: true, soname: role === 'definition' ? 'provider.so' : undefined,
      requests: role === 'needs' ? [{ name: 'a', version: 'V1', versionProvider: 'required.so' }, { name: 'b', version: 'V2', versionProvider: 'other.so' }] : [],
      definitions: role === 'definition' ? [{ name: 'a', version: 'V1' }] : [] });
    const metadata = parseElfMetadata(fixture.bytes), sectionIndex = role === 'needs' ? fixture.needSection : fixture.definitionSection;
    const entries = role === 'needs' ? metadata.gnuVersions.needs : metadata.gnuVersions.definitions;
    assert.equal(entries.length, 2);
    assert.deepEqual(entries.map(([, entry]) => entry.recordOffset), [0, 64]);
    assert.ok(entries.every(([, entry]) => entry.sectionIndex === sectionIndex));
    const section = metadata.gnuVersions.sections.find(entry => entry.index === sectionIndex);
    assert.equal(section.link, 1); assert.equal(section.declaredCount, 2);
    assert.equal(metadata.gnuVersions.records.filter(entry => entry.sectionIndex === sectionIndex).length, 2);
    const copy = Buffer.from(fixture.bytes), base = fixture.sections[sectionIndex].offset;
    const auxiliary = role === 'needs' ? 16 : 20, size = role === 'needs' ? 16 : 8, destination = 128 - size;
    // This formerly rejected layout is valid: next links the next fixed header;
    // it gives the second owner no claim over otherwise unused section bytes.
    copy.copy(copy, base + destination, base + auxiliary, base + auxiliary + size);
    copy.fill(0, base + auxiliary, base + auxiliary + size);
    copy.writeUInt32LE(destination, base + (role === 'needs' ? 8 : 12));
    const relocated = parseElfMetadata(copy);
    const moved = (role === 'needs' ? relocated.gnuVersions.needs : relocated.gnuVersions.definitions)[0][1];
    assert.equal(moved.recordOffset, 0); assert.equal(moved.auxiliaryOffset, destination);
    assert.deepEqual(relocated.strictImports, metadata.strictImports);
    assert.deepEqual(relocated.strictExports, metadata.strictExports);
  }
});

function headersFirstElf(wide) {
  return binaryElf({ wide, namedSections: true, headersFirstVersionRecords: true, groupedVersionNeeds: true,
    soname: 'provider.so', needed: ['required.so', 'other.so'],
    requests: [{ name: 'a', version: 'V1', versionProvider: 'required.so' },
      { name: 'b', version: 'V2', versionProvider: 'required.so', weak: true },
      { name: 'c', version: 'V3', versionProvider: 'other.so' }],
    definitions: [{ name: 'exported', version: 'EXPORT_1', type: 'OBJECT', size: 8, parents: ['provider.so'] }] });
}
function versionLayout(fixture, role) {
  const need = role === 'needs', sectionIndex = need ? fixture.needSection : fixture.definitionSection;
  const section = fixture.sections[sectionIndex], base = section.offset;
  const recordSize = need ? 16 : 20, auxSize = need ? 16 : 8;
  const countField = need ? 2 : 6, auxField = need ? 8 : 12, nextField = need ? 12 : 16;
  const second = fixture.bytes.readUInt32LE(base + nextField);
  const aux = fixture.bytes.readUInt32LE(base + auxField);
  const secondAux = second + fixture.bytes.readUInt32LE(base + second + auxField);
  return { sectionIndex, section, base, recordSize, auxSize, countField, auxField, nextField, second, aux, secondAux };
}
test('ELF32/64 headers-first VERNEED and VERDEF retain every owner, auxiliary, symbol, provider and hash', () => {
  for (const wide of [false, true]) {
    const f = headersFirstElf(wide), parsed = parseElfMetadata(f.bytes);
    const conventional = binaryElf({ wide, soname: 'provider.so', needed: ['required.so', 'other.so'],
      requests: [{ name: 'a', version: 'V1', versionProvider: 'required.so' },
        { name: 'b', version: 'V2', versionProvider: 'required.so', weak: true },
        { name: 'c', version: 'V3', versionProvider: 'other.so' }],
      definitions: [{ name: 'exported', version: 'EXPORT_1', type: 'OBJECT', size: 8, parents: ['provider.so'] }], groupedVersionNeeds: true });
    const reference = parseElfMetadata(conventional.bytes);
    assert.deepEqual(parsed.strictImports, reference.strictImports); assert.deepEqual(parsed.strictExports, reference.strictExports);
    assert.deepEqual(parsed.gnuVersions.needs.map(([index, entry]) => [index, entry.recordOffset, entry.auxiliaryOffset, entry.name, entry.provider, entry.hash]),
      [[2, 0, 32, 'V1', 'required.so', gnuVersionHash('V1')], [3, 0, 48, 'V2', 'required.so', gnuVersionHash('V2')],
        [4, 16, 64, 'V3', 'other.so', gnuVersionHash('V3')]]);
    const records = parsed.gnuVersions.records;
    assert.deepEqual(records.filter(record => record.role === 'VERNEED').map(record => [record.offset, record.next, record.auxCount]), [[0, 16, 2], [16, 0, 1]]);
    assert.equal(f.sections[f.needSection].bytes.length, 80); // V5's observed shape, synthetic bytes only.
    assert.deepEqual(records.filter(record => record.role === 'VERDEF').map(record => [record.offset, record.next, record.auxiliaries]),
      [[0, 20, [{ offset: 40, name: 'provider.so' }]], [20, 0, [{ offset: 48, name: 'EXPORT_1' }, { offset: 56, name: 'provider.so' }]]]);
    assert.deepEqual(parsed.strictImports.map(request => [request.name, request.weak, request.versionProvider]),
      [['a', false, 'required.so'], ['b', true, 'required.so'], ['c', false, 'other.so']]);
    assert.equal(parsed.strictExports[0].type, 'OBJECT'); assert.equal(parsed.strictExports[0].size, 8);
    assert.equal(parsed.gnuVersions.sections.find(section => section.index === f.needSection).declaredCount, 2);
  }
});

test('global GNU ownership rejects auxiliary/header collisions and cross-owner aliases or partial overlaps', () => {
  for (const wide of [false, true]) for (const role of ['needs', 'definitions']) {
    const f = headersFirstElf(wide), layout = versionLayout(f, role);
    const { base, auxField, second, aux, auxSize, secondAux } = layout;
    for (const offset of [second, second + 4]) {
      const copy = Buffer.from(f.bytes); copy.writeUInt32LE(offset, base + auxField);
      assert.throws(() => parseElfMetadata(copy), /auxiliary range.*overlaps owned bytes/);
    }
    // The first owner is parsed before the second. Give it the second owner's
    // otherwise valid name/hash/index bytes; claiming them twice must still fail.
    const alias = Buffer.from(f.bytes);
    alias.writeUInt32LE(secondAux, base + auxField);
    alias.writeUInt16LE(1, base + layout.countField);
    alias.writeUInt32LE(0, base + secondAux + (role === 'needs' ? 12 : 4));
    if (role === 'definitions') alias.writeUInt32LE(gnuVersionHash('EXPORT_1'), base + 8);
    assert.throws(() => parseElfMetadata(alias), /auxiliary range.*overlaps owned bytes/);
    // A partial collision is also an ownership failure before name/hash parsing.
    const overlap = Buffer.from(f.bytes);
    overlap.writeUInt32LE(aux + auxSize - 4 - second, base + second + auxField);
    assert.throws(() => parseElfMetadata(overlap), /auxiliary range.*overlaps owned bytes/);
    const ownHeader = Buffer.from(f.bytes); ownHeader.writeUInt32LE(layout.recordSize - 4, base + auxField);
    assert.throws(() => parseElfMetadata(ownHeader), /auxiliary header/);
    const truncatedHeader = Buffer.from(f.bytes); truncatedHeader.writeUInt32LE(layout.section.bytes.length - layout.recordSize + 1, base + layout.nextField);
    assert.throws(() => parseElfMetadata(truncatedHeader), /truncated GNU version record boundary/);
  }
  for (const wide of [false, true]) {
    const f = headersFirstElf(wide), field = f.sectionOffset + f.definitionSection * f.sectionSize + (wide ? 24 : 16);
    // Distinct GNU sections cannot reuse fixed headers or already owned aux
    // bytes through different file offsets, even before later mapping checks.
    for (const relative of [0, 32]) {
      const copy = Buffer.from(f.bytes), offset = f.sections[f.needSection].offset + relative;
      if (wide) copy.writeBigUInt64LE(BigInt(offset), field); else copy.writeUInt32LE(offset, field);
      assert.throws(() => parseElfMetadata(copy), /overlapping GNU version record ownership/);
    }
  }
});

test('GNU linked chains reject wrong counts, zero nonterminal links, cycles, overflow and truncation on both ABIs', () => {
  for (const wide of [false, true]) for (const role of ['needs', 'definitions']) {
    const f = headersFirstElf(wide), layout = versionLayout(f, role);
    const { base, countField, auxField, nextField, auxSize, section, second, recordSize } = layout;
    const multiHeader = role === 'needs' ? 0 : second;
    const multiAux = role === 'needs' ? layout.aux : layout.secondAux, auxNextField = role === 'needs' ? 12 : 4;
    const mutation = (label, change, expected) => {
      const copy = Buffer.from(f.bytes); change(copy); assert.throws(() => parseElfMetadata(copy), expected, `${wide}/${role}/${label}`);
    };
    mutation('zero auxiliary count', copy => copy.writeUInt16LE(0, base + countField), /auxiliary header/);
    mutation('oversized auxiliary count', copy => copy.writeUInt16LE(4097, base + countField), /auxiliary header/);
    mutation('short auxiliary count', copy => copy.writeUInt16LE(1, base + multiHeader + countField), /auxiliary count conflicts/);
    mutation('long auxiliary count', copy => copy.writeUInt16LE(3, base + multiHeader + countField), /truncated GNU version auxiliary chain/);
    mutation('zero nonterminal auxiliary link/self cycle', copy => copy.writeUInt32LE(0, base + multiAux + auxNextField), /truncated GNU version auxiliary chain/);
    mutation('partial self overlap', copy => copy.writeUInt32LE(auxSize - 1, base + multiAux + auxNextField), /truncated GNU version auxiliary chain/);
    // Links are unsigned and strictly forward. Encoded backwards/cyclic targets
    // must not wrap into a previously owned range in JavaScript arithmetic.
    mutation('backwards auxiliary cycle', copy => copy.writeUInt32LE(0xffffffff - auxSize + 1, base + multiAux + auxNextField), /auxiliary range/);
    mutation('nonzero terminal auxiliary link', copy => copy.writeUInt32LE(auxSize, base + multiAux + auxSize + auxNextField), /auxiliary count conflicts/);
    mutation('truncated auxiliary', copy => copy.writeUInt32LE(section.bytes.length - auxSize + 1, base + auxField), /auxiliary range/);
    mutation('overflowing auxiliary offset', copy => copy.writeUInt32LE(0xffffffff, base + auxField), /auxiliary range/);
    mutation('zero nonterminal record link', copy => copy.writeUInt32LE(0, base + nextField), /record count conflicts/);
    mutation('overlapping record headers', copy => copy.writeUInt32LE(recordSize - 1, base + nextField), /record boundary/);
    mutation('backwards record cycle', copy => copy.writeUInt32LE(0xffffffff - second + 1, base + second + nextField), /record boundary/);
    mutation('truncated record header', copy => copy.writeUInt32LE(section.bytes.length - recordSize + 1, base + nextField), /record boundary/);
    for (const count of [0, 1, 3]) mutation(`section count ${count}`, copy => copy.writeUInt32LE(count,
      f.sectionOffset + layout.sectionIndex * f.sectionSize + (wide ? 44 : 28)), /record count conflicts/);
    assert.throws(() => parseElfMetadata(f.bytes.subarray(0, base + section.bytes.length - 1)), /truncated/);
    const oldDiagnostic = binaryElf({ wide,
      requests: role === 'needs' ? [{ name: 'f', version: 'V1', versionProvider: 'required.so' }] : [],
      definitions: role === 'definitions' ? [{ name: 'f', version: 'V1' }] : [] });
    const oldSection = oldDiagnostic.sections[role === 'needs' ? oldDiagnostic.needSection : oldDiagnostic.definitionSection];
    oldDiagnostic.bytes.writeUInt32LE(24, oldSection.offset + nextField);
    assert.throws(() => parseElfMetadata(oldDiagnostic.bytes), /record boundary|metadata revision/);
  }
});

test('GNU ownership failures retain bounded V5 provider, section, record and auxiliary diagnostics', () => {
  for (const wide of [false, true]) for (const role of ['needs', 'definitions']) {
    const fixture = headersFirstElf(wide);
    const section = role === 'needs' ? fixture.needSection : fixture.definitionSection;
    const recordSize = role === 'needs' ? 16 : 20;
    const sectionBase = fixture.sections[section].offset;
    const fileOffset = role === 'needs' ? 16 : 20;
    const bytes = Buffer.from(fixture.bytes);
    // All fixed headers are valid. The first auxiliary now actually overlaps
    // the next header, unlike disjoint auxiliaries beyond that header.
    bytes.writeUInt32LE(recordSize, sectionBase + (role === 'needs' ? 8 : 12));
    let failure;
    try {
      parseElfMetadata(bytes, { sourceRole: 'base-vendor', sourcePath: '/vendor/lib64/libfixture.so',
        inputPath: '/runner/evidence/libfixture.so', providerName: 'libfixture.so', sourceRomVersion: 'V12-test', abi: wide ? 'ELF64-machine183' : 'ELF32-machine40' });
    } catch (error) { failure = error; }
    assert.ok(failure, `${wide}/${role}: malformed auxiliary must remain blocking`);
    assert.match(failure.message, /GNU version auxiliary range.*overlaps owned bytes/);
    assert.match(failure.message, /"role":"base-vendor"/);
    assert.match(failure.message, /\/vendor\/lib64\/libfixture\.so/);
    assert.match(failure.message, /\/runner\/evidence\/libfixture\.so/);
    assert.match(failure.message, /"provider":"libfixture\.so"/);
    assert.match(failure.message, /"romVersion":"V12-test"/);
    assert.match(failure.message, new RegExp(`"abi":"${wide ? 'ELF64-machine183' : 'ELF32-machine40'}"`));
    assert.match(failure.message, new RegExp(`"role":"${role === 'needs' ? 'VERNEED' : 'VERDEF'}"`));
    assert.match(failure.message, new RegExp(`"fileOffset":${sectionBase}`));
    assert.match(failure.message, /"sectionRelativeOffset":0/);
    assert.match(failure.message, new RegExp(`"fixedSize":${recordSize}`));
    assert.match(failure.message, /"auxiliaryOffsetField":(?:16|20)/);
    assert.match(failure.message, new RegExp(`"sectionRelativeOffset":${fileOffset}`));
    assert.match(failure.message, new RegExp(`"nextRecordDelta":${recordSize}`));
    assert.match(failure.message, /"diagnosticCode":"GNU_VERSION_AUXILIARY_RANGE_CONFLICT"/);
    assert.match(failure.message, /"providerStringOffset"|"versionIndex"/);
    assert.match(failure.message, /"rawFields"/);
    assert.match(failure.message, /"ownershipConflict"/);
    assert.ok(failure.message.length < 2048, `diagnostic is bounded (${failure.message.length} bytes)`);
  }
});

test('hosted GNU readelf full keys include headers-first versions and raw index-0 records on both ABIs', t => {
  const hosted = process.platform === 'linux' && process.arch === 'x64' && process.env.GITHUB_ACTIONS === 'true'
    && process.env.RUNNER_ENVIRONMENT === 'github-hosted' && process.env.GITHUB_REPOSITORY === 'lyanteo/vayu-miui-a10';
  if (!hosted) { t.skip('Actual GNU readelf controls run only on the guarded hosted workflow'); return; }
  assertRunnerHost(); assertCanonicalRunner(); assert.match(process.env.GITHUB_RUN_ID ?? '', /^\d+$/);
  const reader = '/usr/bin/readelf';
  fs.accessSync(reader, fs.constants.X_OK);
  const identity = spawnSync(reader, ['--version'], { encoding: 'utf8', timeout: 10000 });
  assert.equal(identity.status, 0, identity.stderr); assert.match(identity.stdout, /GNU readelf/);
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-gnu-control-'));
  try {
    for (const wide of [false, true]) {
      const f = headersFirstElf(wide), metadata = parseElfMetadata(f.bytes), filename = path.join(directory, wide ? 'arm64.so' : 'arm32.so');
      fs.writeFileSync(filename, f.bytes);
      const result = spawnSync(reader, ['--wide', '--file-header', '--dynamic', '--dyn-syms', '--version-info', filename], { encoding: 'utf8', timeout: 10000 });
      assert.equal(result.status, 0, result.stderr); assert.equal(result.stderr, '');
      const output = result.stdout;
      assert.equal(inspectSymbolReaders(f.bytes, output).symbolReaderAgreement.passed, true);
      assert.match(output, /Version needs section '\.gnu\.version_r' contains 2 entries:/);
      assert.match(output, /Version definition section '\.gnu\.version_d' contains 2 entries:/);
      const headers = [], auxiliaries = [], definitions = [], parents = []; let provider;
      for (const line of output.split('\n')) {
        let row;
        if ((row = line.match(/^\s*(?:0x)?([\da-f]+):\s+Version:\s+1\s+File:\s+(\S+)\s+Cnt:\s+(\d+)\s*$/i))) {
          provider = row[2]; headers.push([Number.parseInt(row[1], 16), provider, Number(row[3])]);
        } else if ((row = line.match(/^\s*(?:0x)?([\da-f]+):\s+Name:\s+(\S+)\s+Flags:\s+none\s+Version:\s+(\d+)\s*$/i))) {
          auxiliaries.push([Number.parseInt(row[1], 16), row[2], Number(row[3]), provider]);
        } else if ((row = line.match(/^\s*(?:0x)?([\da-f]+):\s+Rev:\s+1\s+Flags:\s+(BASE|none)\s+Index:\s+(\d+)\s+Cnt:\s+(\d+)\s+Name:\s+(\S+)\s*$/i))) {
          definitions.push([Number.parseInt(row[1], 16), Number(row[3]), Number(row[4]), row[5], row[2]]);
        } else if ((row = line.match(/^\s*(?:0x)?([\da-f]+):\s+Parent\s+1:\s+(\S+)\s*$/i))) parents.push([Number.parseInt(row[1], 16), row[2]]);
      }
      assert.deepEqual(headers, metadata.gnuVersions.records.filter(record => record.role === 'VERNEED')
        .map(record => [record.offset, record.provider, record.auxCount]));
      assert.deepEqual(auxiliaries, metadata.gnuVersions.needs.map(([index, entry]) => [entry.auxiliaryOffset, entry.name, index, entry.provider]));
      assert.deepEqual(definitions, metadata.gnuVersions.definitions.map(([index, entry]) => [entry.recordOffset, index,
        metadata.gnuVersions.records.find(record => record.role === 'VERDEF' && record.offset === entry.recordOffset).auxCount,
        entry.name, entry.flags & 1 ? 'BASE' : 'none']));
      assert.deepEqual(parents, [[56, 'provider.so']]);
      assert.match(output, /exported@@EXPORT_1/); assert.match(output, /\bWEAK\s+DEFAULT\s+UND\s+b@V2/);
      assert.match(result.stdout, /Shared library: \[required\.so\]/); assert.match(result.stdout, /Shared library: \[other\.so\]/);
      const zero = binaryElf({ wide, namedSections: true, needed: ['required.so'], requests: [
        { name: 'raw_call', versionIndex: 0 }, { name: '__cxa_begin_cleanup', versionIndex: 0, weak: true, type: 'NOTYPE' }],
        definitions: [{ name: 'named_export', version: 'V1' }] });
      fs.writeFileSync(filename, zero.bytes);
      const actualZero = spawnSync(reader, ['--wide', '--file-header', '--dynamic', '--dyn-syms', '--version-info', filename], { encoding: 'utf8', timeout: 10000 });
      assert.equal(actualZero.status, 0, actualZero.stderr); assert.equal(actualZero.stderr, '');
      const checked = inspectSymbolReaders(zero.bytes, actualZero.stdout);
      assert.deepEqual(checked.strictImports.map(symbol => [symbol.versionIndex, symbol.versionSource]), [[0, 'reserved-local'], [0, 'reserved-local']]);
      const omitted = actualZero.stdout.replace(/^\s*\d+:.*\bUND\s+raw_call\s*\n/m, '');
      assert.notEqual(omitted, actualZero.stdout);
      assert.throws(() => inspectSymbolReaders(zero.bytes, omitted), /GNU symbol evidence|independent symbol-key disagreement/);
      const alteredKind = actualZero.stdout.replace(/NOTYPE(\s+WEAK\s+DEFAULT\s+UND\s+__cxa_begin_cleanup)/, 'FUNC$1');
      assert.notEqual(alteredKind, actualZero.stdout);
      assert.throws(() => inspectSymbolReaders(zero.bytes, alteredKind), /independent symbol-key disagreement/);
    }
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('the complete helper import graph is pinned before evaluation, including an isolated modified stream-ota marker', () => {
  assert.equal(helperImportClosureEvidence.files.length, 6);
  assert.ok(helperImportClosureEvidence.edges.some(edge => edge.requester === 'scripts/native-audit.mjs' && edge.dependency === 'scripts/stream-ota.mjs'));
  assert.deepEqual(verifyHelperImportClosure(), helperImportClosureEvidence);
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-helper-closure-'));
  try {
    for (const member of [...Object.keys(helperClosurePins), 'scripts/hal-vibrator-adapter-pins.mjs']) {
      const destination = path.join(directory, member); fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.copyFileSync(path.join(project, member), destination, fs.constants.COPYFILE_EXCL);
    }
    const marker = path.join(directory, 'must-not-be-created.txt');
    const injected = `\nfs.writeFileSync(${JSON.stringify(marker)}, 'unbound marker executed');\n`;
    fs.appendFileSync(path.join(directory, 'scripts/stream-ota.mjs'), injected);
    assert.throws(() => verifyHelperImportClosure({ root: directory }), /import closure SHA-256 differs before evaluation: scripts\/stream-ota/);
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', `await import(${JSON.stringify(pathToFileURL(path.join(directory, 'scripts/hal-vibrator-adapter-pins.mjs')).href)})`],
      { encoding: 'utf8', timeout: 10000 });
    assert.notEqual(child.status, 0); assert.match(child.stderr, /import closure SHA-256 differs before evaluation/);
    assert.equal(fs.existsSync(marker), false);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('the production before/after ledger covers every evaluated helper and consumed project source even after work fails', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-source-ledger-'));
  try {
    const members = [...new Set([...projectIntegrityInputs, ...Object.keys(helperClosurePins)])];
    for (const member of members) {
      const destination = path.join(directory, member); fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.copyFileSync(path.join(project, member), destination, fs.constants.COPYFILE_EXCL);
    }
    const baseline = snapshotProjectIntegrity({ root: directory });
    assert.deepEqual(baseline.files.map(entry => entry.member).sort(), members.sort());
    assert.ok(projectIntegrityInputs.includes('scripts/audit.mjs'));
    assert.equal(projectIntegrityInputs.filter(member => member === 'scripts/audit.mjs').length, 1);
    for (const { member, sha256 } of helperImportClosureEvidence.files)
      assert.equal(baseline.files.find(entry => entry.member === member).sha256, sha256);
    const cacheSource = fs.readFileSync(path.join(directory, 'scripts/cache.mjs'), 'utf8');
    const extractorKeySource = cacheSource.match(/export function extractorKey\(\) \{[^]*?\n\}/)?.[0];
    assert.ok(extractorKeySource, 'Inspect the actual producer instead of inferring inputs from import edges');
    assert.match(extractorKeySource, /hash\.update\(fs\.readFileSync\(path\.join\(scripts, name\)\)\)/);
    const readList = extractorKeySource.match(/for \(const name of \[([^\]]+)\]\)/)?.[1];
    assert.ok(readList, 'The key producer must retain an explicit finite source read list');
    const directKeyReads = [...readList.matchAll(/'([^']+)'/g)].map(match => `scripts/${match[1]}`);
    assert.deepEqual(directKeyReads, ['scripts/audit.mjs', 'scripts/cache.mjs']);
    assert.ok(helperClosurePins['scripts/cache.mjs']);
    assert.deepEqual(directKeyReads.filter(member => !helperClosurePins[member]), ['scripts/audit.mjs']);
    assert.ok(directKeyReads.every(member => baseline.files.some(entry => entry.member === member)));
    assert.deepEqual(snapshotProjectIntegrity({ root: directory }), baseline);
    for (const member of ['scripts/stream-ota.mjs', 'scripts/hal-vibrator-adapter-runner.mjs', 'compat/hal-light-adapter/core.h']) {
      const filename = path.join(directory, member), original = fs.readFileSync(filename);
      const io = memoryIo(), boundary = pureBoundary(io); let captures = 0, persisted;
      boundary.captureInputs = async () => { ++captures; return [snapshotProjectIntegrity({ root: directory })]; };
      boundary.hostControls = async () => { fs.appendFileSync(filename, '\n// isolated changed consumed input\n'); throw new Error('first work error remains sticky'); };
      boundary.persistIntegrity = async value => { persisted = value; };
      const result = await orchestrateDiagnostic(boundary);
      assert.equal(captures, 2); assert.equal(result.report.inputIntegrity.checked, true);
      assert.equal(result.report.inputIntegrity.passed, false); assert.equal(result.status, 'failed-input-integrity');
      assert.match(result.report.error, /first work error remains sticky/);
      assert.equal(readCompletedPair(io).status, result.status);
      if (member === 'scripts/stream-ota.mjs') {
        assert.ok(result.report.diagnostics.some(entry => entry.phase === 'input-integrity-recheck' && entry.error.includes('stream-ota')));
        assert.equal(persisted.passed, false); assert.equal(persisted.after, null);
        assert.equal(persisted.before[0].files.length, members.length);
      } else {
        assert.equal(persisted.passed, false);
        assert.equal(persisted.before[0].files.length, members.length);
        assert.notDeepEqual(persisted.before, persisted.after);
      }
      fs.writeFileSync(filename, original);
    }
    // Reproduce the independent finding across the real production
    // orchestration boundary. extractorKey() is the exact unmodified
    // cache.mjs implementation loaded from this isolated source tree.
    const auditFilename = path.join(directory, 'scripts/audit.mjs');
    const originalAudit = fs.readFileSync(auditFilename);
    const { extractorKey } = await import(pathToFileURL(path.join(directory, 'scripts/cache.mjs')).href);
    const keyBefore = extractorKey(), auditIo = memoryIo(), auditBoundary = pureBoundary(auditIo);
    let auditCaptures = 0, auditIntegrity;
    auditBoundary.captureInputs = async () => { ++auditCaptures; return [snapshotProjectIntegrity({ root: directory })]; };
    auditBoundary.hostControls = async () => {
      fs.appendFileSync(auditFilename, '\n// isolated consumed extractor-key input changed during the run\n');
      auditBoundary.keyAfterMutation = extractorKey();
    };
    auditBoundary.persistIntegrity = async value => { auditIntegrity = value; };
    try {
      const result = await orchestrateDiagnostic(auditBoundary);
      assert.notEqual(auditBoundary.keyAfterMutation, keyBefore, 'The actual extractor key consumes audit.mjs bytes');
      assert.equal(auditCaptures, 2);
      assert.equal(result.complete, true); // a coherent blocked pair is expected
      assert.equal(result.report.inputIntegrity.checked, true);
      assert.equal(result.report.inputIntegrity.passed, false);
      assert.equal(result.status, 'failed-input-integrity');
      assert.equal(auditIntegrity.passed, false);
      const beforeAudit = auditIntegrity.before[0].files.find(entry => entry.member === 'scripts/audit.mjs');
      const afterAudit = auditIntegrity.after[0].files.find(entry => entry.member === 'scripts/audit.mjs');
      assert.notEqual(beforeAudit.sha256, afterAudit.sha256);
      assert.equal(beforeAudit.bytes, originalAudit.length);
      assert.ok(afterAudit.bytes > beforeAudit.bytes);
      assert.equal(readCompletedPair(auditIo).status, 'failed-input-integrity');
      assert.equal(auditIo.writes.length, 2);
    } finally { fs.writeFileSync(auditFilename, originalAudit); }
    const runner = read('scripts/hal-vibrator-adapter-runner.mjs');
    assert.match(runner, /async function snapshotInputs\(\) \{\n  const results = \[snapshotProjectIntegrity\(\)\]/);
    assert.match(runner, /captureInputs: snapshotInputs/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

function memoryIo({ fault, removeFault } = {}) {
  let sequence = 0; const identities = new Map(), owned = new Map();
  class ReportFiles extends Map {
    set(name, text) { identities.set(name, `${++sequence}`); return super.set(name, text); }
    delete(name) { identities.delete(name); return super.delete(name); }
  }
  const files = new ReportFiles(), writes = [], removals = [], logs = [];
  const directoryIdentity = { kind: 'directory', dev: '1', ino: '2', mode: '16832', nlink: '2', uid: '1000', canonicalPath: '/synthetic-small-reports' };
  const io = {
    files, writes, removals, logs, directoryIdentity,
    write(name, text) {
      if (files.has(name) && owned.get(name)?.identity.ino !== identities.get(name)) throw new Error('Foreign or substituted output preserved in memory fixture');
      const count = writes.filter(entry => entry.name === name).length + 1;
      writes.push({ name, text, count });
      try {
        if (fault?.({ name, text, count, files }) === true) return;
        files.set(name, text);
      } finally {
        if (files.has(name)) owned.set(name, { directoryIdentity: { ...directoryIdentity },
          identity: { kind: 'regular', dev: '1', ino: identities.get(name), mode: '33152', nlink: '1', uid: '1000' } });
      }
    },
    read(name) {
      if (!files.has(name)) throw Object.assign(new Error('Missing output'), { code: 'ENOENT' });
      return files.get(name);
    },
    observe(name) {
      const text = io.read(name);
      return { text, digest: hash(text), directoryIdentity: { ...directoryIdentity },
        identity: { kind: 'regular', dev: '1', ino: identities.get(name), mode: '33152', nlink: '1', uid: '1000' } };
    },
    ownedProof(name) { return owned.has(name) ? structuredClone(owned.get(name)) : null; },
    remove(name) {
      removals.push(name); if (removeFault) removeFault(name, files);
      if (files.has(name) && owned.get(name)?.identity.ino !== identities.get(name)) throw new Error('Foreign or substituted output preserved in memory fixture');
      owned.delete(name);
      return { removed: files.delete(name), kind: 'injected-owned-single-link-report' };
    },
    log(text) { logs.push(text); },
  };
  return io;
}
function pureBoundary(io, { cleanupError, workError, integrityError } = {}) {
  const events = []; let captures = 0;
  return {
    events, io,
    async captureInputs() {
      events.push(`capture-${++captures}`);
      if (integrityError && captures === 2) throw new Error(integrityError);
      return [{ files: [{ path: 'synthetic-report-only', sha256: 'a'.repeat(64) }] }];
    },
    async verifySources() { events.push('sources'); return { files: [], revisions: [] }; },
    async hostControls() { events.push('injected-host-boundary'); if (workError) throw new Error(workError); },
    async build() { events.push('injected-build-boundary'); return { passed: true, results: [], profile: 'pure-JS-injected-control' }; },
    async cleanup() { events.push('cleanup'); if (cleanupError) throw new Error(cleanupError); },
    async persistIntegrity() { events.push('persist-integrity'); },
    async fullEvidence() { events.push('evidence-hash'); return { synthetic: true, nativeExecuted: false }; },
  };
}
test('production orchestration clean-success control completes both outputs and rechecks inputs', async () => {
  const io = memoryIo(), boundary = pureBoundary(io);
  const result = await orchestrateDiagnostic(boundary);
  assert.equal(result.complete, true); assert.equal(result.status, 'offline-diagnostics-passed-no-service-execution');
  assert.deepEqual(boundary.events, ['capture-1', 'sources', 'injected-host-boundary', 'injected-build-boundary', 'cleanup', 'capture-2', 'persist-integrity', 'evidence-hash']);
  assert.equal(readCompletedPair(io).status, result.status);
  assert.equal(io.writes.length, 2);
  const kept = finalizePrerequisite(io, 'success');
  assert.equal(kept.keptVerifiedPair, true); assert.equal(io.writes.length, 2);
});

test('production cleanup failure preserves first error but independently hashes inputs and writes both blocked outputs', async () => {
  for (const workError of [undefined, 'first work failure']) {
    const io = memoryIo(), boundary = pureBoundary(io, { cleanupError: 'unlink denied', workError });
    const result = await orchestrateDiagnostic(boundary);
    assert.equal(result.complete, true); assert.match(result.status, /blocked/);
    assert.equal(result.report.inputIntegrity.checked, true); assert.equal(result.report.inputIntegrity.passed, true);
    assert.ok(boundary.events.includes('capture-2') && boundary.events.includes('persist-integrity'));
    assert.match(result.report.error, workError ? /first work failure/ : /unlink denied/);
    assert.ok(result.report.diagnostics.some(entry => entry.phase === 'cleanup-host-controls'));
    assert.equal(readCompletedPair(io).status, result.status);
    assert.equal(io.writes.length, 2);
  }
});

test('actual finalizer handles independent JSON/summary partial writes, write-then-throw and silent truncation from clean success and cleanup failure', async () => {
  for (const name of ['hal-vibrator-adapter.json', 'summary.md']) for (const mode of ['throw-before', 'partial-throw', 'partial-return', 'write-then-throw'])
    for (const cleanupError of [undefined, 'cleanup failed first']) {
      const io = memoryIo({ fault({ name: current, text, count, files }) {
        if (current !== name || count !== 1) return false;
        if (mode === 'partial-throw' || mode === 'partial-return') files.set(current, text.slice(0, 29));
        if (mode === 'write-then-throw') files.set(current, text);
        if (mode === 'partial-return') return true;
        throw new Error(`injected ${mode} for ${current}`);
      } });
      const boundary = pureBoundary(io, { cleanupError }), result = await orchestrateDiagnostic(boundary);
      assert.equal(result.complete, true, `${name}/${mode}`);
      assert.equal(result.report.inputIntegrity.passed, true);
      assert.match(result.status, /blocked/);
      assert.equal(readCompletedPair(io).status, result.status);
      assert.ok(io.writes.filter(entry => entry.name === 'hal-vibrator-adapter.json').length >= 2);
      assert.ok(io.writes.filter(entry => entry.name === 'summary.md').length >= 2);
      assert.match(result.report.error, cleanupError ? /cleanup failed first/ : /injected|Complete output pair lost/);
      assert.ok(result.report.diagnostics.some(entry => entry.phase.startsWith(`persist:${name}`)));
      assert.ok(result.report.staleOutputRemovals?.length > 0);
    }
});

test('exhausted storage still attempts both outputs three times, rechecks inputs and removes unconfirmed stale files', async () => {
  for (const failed of ['hal-vibrator-adapter.json', 'summary.md', 'both']) for (const cleanupError of [undefined, 'cleanup denied']) {
    const io = memoryIo({ fault({ name, text, files }) {
      if (failed !== 'both' && failed !== name) return false;
      files.set(name, text); // complete write followed by storage failure is still a failure
      throw new Error(`ENOSPC ${name}`);
    } });
    const boundary = pureBoundary(io, { cleanupError }), result = await orchestrateDiagnostic(boundary);
    assert.equal(result.complete, false); assert.equal(result.report.outputFinalization.exhausted, true);
    assert.match(result.status, /blocked/);
    assert.equal(result.report.inputIntegrity.passed, true);
    assert.equal(io.writes.filter(entry => entry.name === 'hal-vibrator-adapter.json').length, 3);
    assert.equal(io.writes.filter(entry => entry.name === 'summary.md').length, 3);
    assert.equal(io.files.size, 0);
    assert.ok(io.logs.some(text => text.includes('"exhausted":true')));
  }
});

test('prerequisite finalizer rejects mere JSON existence, incoherent output pairs and an earlier failed workflow', async () => {
  const original = memoryIo(); await orchestrateDiagnostic(pureBoundary(original));
  const goodJson = original.files.get('hal-vibrator-adapter.json'), goodSummary = original.files.get('summary.md');
  for (const corrupt of ['missing-summary', 'partial-json', 'partial-summary', 'false-gate', 'failed-prior-job']) {
    const io = memoryIo(); io.files.set('hal-vibrator-adapter.json', goodJson); io.files.set('summary.md', goodSummary);
    if (corrupt === 'missing-summary') io.files.delete('summary.md');
    if (corrupt === 'partial-json') io.files.set('hal-vibrator-adapter.json', goodJson.slice(0, 25));
    if (corrupt === 'partial-summary') io.files.set('summary.md', goodSummary.slice(0, 25));
    if (corrupt === 'false-gate') io.files.set('hal-vibrator-adapter.json', goodJson.replace('"readyToPackage": false', '"readyToPackage": true'));
    const before = new Map(io.files);
    const result = finalizePrerequisite(io, corrupt === 'failed-prior-job' ? 'failure' : 'success');
    assert.equal(result.status, 'blocked-workflow-prerequisite'); assert.equal(result.complete, false);
    for (const [name, text] of before) assert.equal(io.files.get(name), text); // a new writer cannot adopt previous or corrupt files
    assert.ok(result.report.diagnostics.some(entry => entry.error.includes('Foreign or substituted')));
    assert.equal(result.report.readyToPackage, false);
  }
  const io = memoryIo({ fault() { throw new Error('storage exhausted'); }, removeFault() { throw new Error('unlink denied'); } });
  io.files.set('hal-vibrator-adapter.json', goodJson); io.files.set('summary.md', goodSummary);
  const blocked = finalizePrerequisite(io, 'failure');
  assert.equal(blocked.complete, false); assert.equal(blocked.status, 'blocked-workflow-prerequisite');
  assert.equal(blocked.report.outputFinalization.remaining.length, 2);
  assert.ok(blocked.report.outputFinalization.remaining.every(entry => entry.unconfirmedStaleOutputMayRemain));
  assert.ok(io.logs.some(text => text.includes('unconfirmedStaleOutputMayRemain')));
});

test('integrity exceptions and oversized renderings cannot preserve success or bypass independent output attempts', async () => {
  const io = memoryIo(), boundary = pureBoundary(io, { cleanupError: 'cleanup first', integrityError: 'hash read denied' });
  const result = await orchestrateDiagnostic(boundary);
  assert.equal(result.status, 'failed-input-integrity'); assert.match(result.report.error, /cleanup first/);
  assert.equal(result.report.inputIntegrity.checked, true); assert.equal(result.report.inputIntegrity.passed, false);
  assert.ok(result.report.diagnostics.some(entry => entry.phase === 'input-integrity-recheck'));
  const bigIo = memoryIo(), bigBoundary = pureBoundary(bigIo);
  bigBoundary.verifySources = async () => ({ oversized: 'x'.repeat(300000) });
  const big = await orchestrateDiagnostic(bigBoundary);
  assert.equal(big.complete, true); assert.match(big.status, /blocked/);
  assert.equal(readCompletedPair(bigIo).fullBoundedProjectionUnavailable, true);
  assert.equal(bigIo.writes.length, 2);
  for (const cleanupError of [undefined, 'cleanup failure first']) {
    const evidenceIo = memoryIo(), evidenceBoundary = pureBoundary(evidenceIo, { cleanupError });
    evidenceBoundary.persistIntegrity = async () => { throw new Error('integrity evidence storage failed'); };
    const failed = await orchestrateDiagnostic(evidenceBoundary);
    assert.equal(failed.report.inputIntegrity.passed, true);
    assert.match(failed.status, /blocked/);
    assert.match(failed.report.error, cleanupError ? /cleanup failure first/ : /integrity evidence storage failed/);
    assert.equal(readCompletedPair(evidenceIo).status, failed.status);
  }
});

test('real small-report IO never follows links and removes only exact owned stale filenames', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-finalizer-'));
  const reports = path.join(directory, 'reports'); fs.mkdirSync(reports);
  const outside = path.join(directory, 'outside.txt'); fs.writeFileSync(outside, 'untouched');
  try {
    const io = createOutputIo(reports), link = path.join(reports, 'hal-vibrator-adapter.json');
    io.log = () => {}; // Synthetic clean-success boundary must not print a native result banner.
    fs.symlinkSync(outside, link);
    assert.throws(() => io.read('hal-vibrator-adapter.json'));
    assert.throws(() => io.write('hal-vibrator-adapter.json', 'unsafe'));
    assert.throws(() => io.remove('hal-vibrator-adapter.json'), /Foreign or substituted/);
    assert.equal(fs.lstatSync(link).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'untouched');
    assert.throws(() => io.remove('../outside.txt'), /Unowned/);
    const collisionIo = createOutputIo(reports), collision = path.join(reports, `.vibrator-output-${process.pid}-0.tmp`);
    fs.writeFileSync(collision, 'preexisting temporary file');
    assert.throws(() => collisionIo.write('summary.md', 'text'), /EEXIST/);
    assert.equal(fs.readFileSync(collision, 'utf8'), 'preexisting temporary file');
    fs.unlinkSync(collision);
    const result = await orchestrateDiagnostic(pureBoundary(io));
    assert.equal(result.complete, false);
    assert.equal(result.report.outputFinalization.exhausted, true);
    assert.equal(fs.lstatSync(link).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'untouched');
    const alias = path.join(directory, 'alias'); fs.symlinkSync(reports, alias);
    assert.throws(() => createOutputIo(alias), /Canonical/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('complete pair is revalidated after the later writer in both initial and retry orders without an injected exception', async () => {
  const names = ['hal-vibrator-adapter.json', 'summary.md'];
  for (const firstOutput of names) for (const stage of [1, 2]) for (const mutation of ['missing', 'corrupt', 'same-bytes-new-identity']) {
    const io = memoryIo(); let commits = 0, changed = false;
    const write = io.write.bind(io);
    io.write = (name, text) => {
      write(name, text); ++commits;
      if (stage === 2 && commits === 2) throw new Error('first attempt forces blocked retry');
      if (commits !== stage * 2) return;
      const earlier = names.find(other => other !== name), original = io.files.get(earlier);
      if (mutation === 'missing') io.files.delete(earlier);
      else io.files.set(earlier, mutation === 'corrupt' ? 'corrupt substitute' : original);
      changed = true; // later writer returned normally; no error was injected
    };
    const boundary = pureBoundary(io); boundary.outputOptions = { firstOutput };
    const result = await orchestrateDiagnostic(boundary);
    assert.equal(changed, true); assert.equal(result.complete, mutation === 'missing'); assert.match(result.status, /blocked/);
    if (mutation === 'missing') assert.equal(readCompletedPair(io).status, result.status);
    else assert.equal(result.report.outputFinalization.exhausted, true);
    assert.ok(result.report.diagnostics.some(entry => entry.phase === `verify-complete-pair:attempt-${stage}`));
    assert.ok(result.report.outputFinalization.attempt > stage);
  }
});

test('persistent later-writer interference exhausts bounded retries and post-logging interference also blocks', async () => {
  const io = memoryIo(), write = io.write.bind(io); let commits = 0;
  io.write = (name, text) => {
    write(name, text);
    if (++commits % 2 === 0) io.files.delete(name === 'summary.md' ? 'hal-vibrator-adapter.json' : 'summary.md');
  };
  const result = await orchestrateDiagnostic(pureBoundary(io));
  assert.equal(result.complete, false); assert.equal(result.report.outputFinalization.exhausted, true);
  assert.equal(io.writes.length, 6); assert.equal(io.files.size, 0);
  const logged = memoryIo(); let changed = false;
  logged.log = text => { logged.logs.push(text); if (!changed) { logged.files.delete('hal-vibrator-adapter.json'); changed = true; } };
  const afterLog = await orchestrateDiagnostic(pureBoundary(logged));
  assert.equal(afterLog.complete, true); assert.match(afterLog.status, /blocked/);
  assert.ok(afterLog.report.diagnostics.some(entry => entry.phase === 'verify-pair-after-last-controlled-boundary'));
  assert.equal(readCompletedPair(logged).status, afterLog.status);
});

function assertForeignRemovalsRefused(attemptedRemovals, substituted, context) {
  const removals = attemptedRemovals.slice(substituted.removalStart).filter(entry => entry.name === substituted.name
    && entry.before?.dev === substituted.identity.dev && entry.before?.ino === substituted.identity.ino);
  const detail = `${context}: ${JSON.stringify({ name: substituted.name, removalStart: substituted.removalStart,
    identity: substituted.identity, removals })}`;
  assert.ok(removals.length > 0, `Foreign replacement removal must be attempted; ${detail}`);
  assert.ok(removals.every(entry => entry.error && !entry.result), `Every foreign replacement removal must fail; ${detail}`);
}

test('foreign-removal accounting distinguishes earlier reused inodes and rejects successful post-substitution events', () => {
  const identity = { dev: '7', ino: '91', kind: 'regular', ctimeNs: '200', mtimeNs: '200' };
  const substituted = { name: 'summary.md', removalStart: 2, identity };
  const prior = [
    { name: substituted.name, before: { ...identity, ctimeNs: '100', mtimeNs: '100' }, result: { removed: true } },
    { name: 'hal-vibrator-adapter.json', before: { ...identity, ino: '92' }, result: { removed: true } },
  ];
  const refused = { name: substituted.name, before: { ...identity }, error: 'Foreign or substituted output preserved' };
  const unrelated = { name: substituted.name, before: { ...identity, dev: '8' }, result: { removed: true } };
  const history = [...prior, unrelated, refused];
  assert.doesNotThrow(() => assertForeignRemovalsRefused(history, substituted, 'reused-inode/retry'));
  for (const event of [
    { ...refused, error: undefined, result: { removed: true } },
    { ...refused, result: { removed: false } },
    { ...refused, before: { ...identity, ctimeNs: '300' }, error: undefined, result: { removed: true } },
  ]) for (const later of [[event, refused], [refused, event]])
    assert.throws(() => assertForeignRemovalsRefused([...prior, ...later], substituted, 'injected-foreign-removal'),
      /Every foreign replacement removal must fail; injected-foreign-removal/);
  assert.throws(() => assertForeignRemovalsRefused([...prior, unrelated], substituted, 'missing-foreign-attempt'),
    /Foreign replacement removal must be attempted; missing-foreign-attempt/);
});

test('production recovery preserves foreign replacements and external inode metadata through both orders, initial/retry commits and last logging', async () => {
  const inode = filename => {
    const stat = fs.lstatSync(filename, { bigint: true });
    return { dev: String(stat.dev), ino: String(stat.ino), mode: String(stat.mode), nlink: String(stat.nlink), uid: String(stat.uid),
      ctimeNs: String(stat.ctimeNs), mtimeNs: String(stat.mtimeNs), kind: stat.isSymbolicLink() ? 'symlink' : stat.isFile() ? 'regular' : 'other' };
  };
  for (const firstOutput of ['hal-vibrator-adapter.json', 'summary.md']) for (const stage of ['initial', 'retry', 'last-log'])
    for (const alias of ['symlink', 'hardlink', 'ordinary-corrupt', 'ordinary-identical']) {
    const context = `${firstOutput}/${stage}/${alias}`;
    const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-pair-'));
    const reports = path.join(directory, 'reports'); fs.mkdirSync(reports);
    const external = path.join(directory, 'external.txt'); fs.writeFileSync(external, 'external alias bytes stay unchanged');
    try {
      const io = createOutputIo(reports); io.log = () => {};
      const write = io.write.bind(io), remove = io.remove.bind(io); let commits = 0, substituted;
      const attemptedRemovals = [];
      function substitute(name) {
        const earlier = path.join(reports, name), original = fs.readFileSync(earlier, 'utf8');
        fs.unlinkSync(earlier); // external test boundary, never production cleanup
        if (alias === 'symlink') fs.symlinkSync(external, earlier);
        else if (alias === 'hardlink') fs.linkSync(external, earlier);
        else fs.writeFileSync(earlier, alias === 'ordinary-identical' ? original : 'foreign corrupt replacement must remain');
        // Earlier retries may have removed an owned inode whose number is now
        // reused by this replacement. Only later removals can target it.
        substituted = { name, path: earlier, removalStart: attemptedRemovals.length, identity: inode(earlier), external: inode(external),
          bytes: alias === 'symlink' ? null : fs.readFileSync(earlier, 'utf8') };
      }
      io.write = (name, text) => {
        write(name, text); ++commits;
        if (stage === 'retry' && commits === 2) throw new Error('Force one blocked retry before substitution');
        if (commits === (stage === 'initial' ? 2 : stage === 'retry' ? 4 : -1)) substitute(name === 'summary.md' ? 'hal-vibrator-adapter.json' : 'summary.md');
      };
      io.remove = name => {
        const before = fs.existsSync(path.join(reports, name)) ? inode(path.join(reports, name)) : null;
        try { const result = remove(name); attemptedRemovals.push({ name, before, result }); return result; }
        catch (error) { attemptedRemovals.push({ name, before, error: error.message }); throw error; }
      };
      io.log = () => { if (stage === 'last-log' && !substituted) substitute(firstOutput); };
      const boundary = pureBoundary(io); boundary.outputOptions = { firstOutput };
      const result = await orchestrateDiagnostic(boundary);
      assert.equal(result.complete, false, context); assert.match(result.status, /blocked/, context);
      assert.equal(result.report.outputFinalization.exhausted, true, context);
      assert.deepEqual(inode(substituted.path), substituted.identity, context);
      assert.deepEqual(inode(external), substituted.external, context);
      assert.equal(fs.lstatSync(external).nlink, alias === 'hardlink' ? 2 : 1, context);
      if (alias !== 'symlink') assert.equal(fs.readFileSync(substituted.path, 'utf8'), substituted.bytes, context);
      else assert.equal(fs.readlinkSync(substituted.path), external, context);
      assert.equal(fs.readFileSync(external, 'utf8'), 'external alias bytes stay unchanged', context);
      assert.ok(result.report.diagnostics.some(entry => /Foreign or substituted/.test(entry.error)), context);
      assertForeignRemovalsRefused(attemptedRemovals, substituted, context);
      assert.equal(result.report.inputIntegrity.passed, true, context);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});

test('captured canonical directory identity is rechecked after the later commit and cannot be replaced by an ordinary directory copy', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-dir-pair-'));
  const reports = path.join(directory, 'reports'); fs.mkdirSync(reports);
  try {
    const io = createOutputIo(reports); io.log = () => {};
    const write = io.write.bind(io); let commits = 0;
    io.write = (name, text) => {
      write(name, text);
      if (++commits !== 2) return;
      fs.renameSync(reports, path.join(directory, 'preserved-original'));
      fs.mkdirSync(reports);
      fs.writeFileSync(path.join(reports, 'external-marker.txt'), 'substituted ordinary directory stays untouched');
    };
    const result = await orchestrateDiagnostic(pureBoundary(io));
    assert.equal(result.complete, false); assert.match(result.status, /blocked/);
    assert.equal(result.report.outputFinalization.exhausted, true);
    assert.ok(result.report.diagnostics.some(entry => entry.error.includes('parent identity changed')));
    assert.equal(fs.readFileSync(path.join(reports, 'external-marker.txt'), 'utf8'), 'substituted ordinary directory stays untouched');
    assert.deepEqual(fs.readdirSync(reports), ['external-marker.txt']);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('destination ownership is checked immediately before rename and before every removal, not adopted from current lstat', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-ownership-'));
  try {
    const reports = path.join(directory, 'reports'); fs.mkdirSync(reports);
    const external = path.join(directory, 'external'); fs.writeFileSync(external, 'external bytes');
    const injected = Object.create(fs); let armed = false, substituted = false, renameCalls = 0;
    injected.lstatSync = (...args) => {
      const result = fs.lstatSync(...args);
      if (armed && !substituted && String(args[0]).includes('.vibrator-output-')) {
        fs.unlinkSync(path.join(reports, 'summary.md'));
        fs.linkSync(external, path.join(reports, 'summary.md'));
        substituted = true;
      }
      return result;
    };
    injected.renameSync = (...args) => { ++renameCalls; return fs.renameSync(...args); };
    const io = createOutputIo(reports, { filesystem: injected }); io.log = () => {};
    io.write('summary.md', 'owned first output');
    const first = io.ownedProof('summary.md');
    assert.ok(first?.identity && first.identity.nlink === '1');
    armed = true;
    assert.throws(() => io.write('summary.md', 'must not overwrite substitute'), /Foreign or substituted/);
    assert.equal(renameCalls, 1); // second rename never reaches the syscall
    assert.equal(fs.lstatSync(external).nlink, 2);
    assert.throws(() => io.remove('summary.md'), /Foreign or substituted/);
    assert.equal(fs.lstatSync(external).nlink, 2);
    assert.equal(fs.readFileSync(external, 'utf8'), 'external bytes');
    assert.equal(fs.readFileSync(path.join(reports, 'summary.md'), 'utf8'), 'external bytes');
    assert.deepEqual(io.ownedProof('summary.md'), first); // reads/checks never adopt foreign inode
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('owned unlink failures stay diagnosed and later replacements still require retained ownership', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-owned-unlink-'));
  try {
    const injected = Object.create(fs); let denied = 0;
    injected.unlinkSync = filename => {
      if (path.basename(filename) === 'hal-vibrator-adapter.json') { ++denied; throw Object.assign(new Error('Injected owned unlink denial'), { code: 'EACCES' }); }
      return fs.unlinkSync(filename);
    };
    const io = createOutputIo(directory, { filesystem: injected }); io.log = () => {};
    const actualWrite = io.write.bind(io); let first = true;
    io.write = (name, text) => {
      actualWrite(name, text);
      if (name === 'summary.md' && first) { first = false; throw new Error('Force retry after committed summary'); }
    };
    const result = await orchestrateDiagnostic(pureBoundary(io));
    assert.equal(result.complete, true); assert.match(result.status, /blocked/);
    assert.equal(denied, 1);
    assert.ok(result.report.diagnostics.some(entry => entry.phase.includes('remove-unconfirmed-output') && entry.error.includes('owned unlink denial')));
    assert.equal(readCompletedPair(io).status, result.status);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('temporary cleanup preserves foreign symlink, hardlink and identical ordinary replacements before and after commit', () => {
  for (const stage of ['before-commit', 'after-commit']) for (const kind of ['symlink', 'hardlink', 'ordinary-identical']) {
    const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-vibrator-adapter-temp-ownership-'));
    try {
      const external = path.join(directory, 'external'); fs.writeFileSync(external, 'tiny same output bytes');
      const reports = path.join(directory, 'reports'); fs.mkdirSync(reports);
      const filesystem = Object.create(fs); let substituted, temporary;
      const identity = filename => { const stat = fs.lstatSync(filename, { bigint: true });
        return [stat.dev, stat.ino, stat.mode, stat.uid, stat.nlink, stat.ctimeNs, stat.mtimeNs].map(String).join(':'); };
      const replace = filename => {
        if (fs.existsSync(filename)) fs.unlinkSync(filename); // external fixture action only
        if (kind === 'symlink') fs.symlinkSync(external, filename);
        else if (kind === 'hardlink') fs.linkSync(external, filename);
        else fs.writeFileSync(filename, 'tiny same output bytes');
        temporary = filename; substituted = { file: identity(filename), external: identity(external) };
      };
      filesystem.lstatSync = (...args) => {
        if (stage === 'before-commit' && !substituted && String(args[0]).includes('.vibrator-output-')) replace(String(args[0]));
        return fs.lstatSync(...args);
      };
      filesystem.renameSync = (from, to) => { fs.renameSync(from, to); if (stage === 'after-commit') replace(from); };
      const io = createOutputIo(reports, { filesystem });
      assert.throws(() => io.write('summary.md', 'tiny same output bytes'), /[Tt]emporary output|temporary output/);
      assert.equal(identity(temporary), substituted.file);
      assert.equal(identity(external), substituted.external);
      assert.equal(fs.readFileSync(external, 'utf8'), 'tiny same output bytes');
      if (kind === 'symlink') assert.equal(fs.readlinkSync(temporary), external);
      else assert.equal(fs.readFileSync(temporary, 'utf8'), 'tiny same output bytes');
      assert.equal(fs.lstatSync(external).nlink, kind === 'hardlink' ? 2 : 1);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});
