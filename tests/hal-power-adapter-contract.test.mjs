import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { assertHosted, assertWork, cacheMember, InputLedger, strictClosure, bothAbiPassed, compactAuditEvidence, project, precedent,
  powerCompileArguments, consume } from '../scripts/hal-power-adapter-cross-build.mjs';
import { pins, sourceFiles, generatedFiles, verifySourcePins } from '../scripts/hal-power-adapter-sources.mjs';
import { blockedReport, closedGates, writeReports, runDiagnostic } from '../scripts/hal-power-adapter-runner.mjs';
import { confirmedPair } from '../scripts/hal-power-adapter-output.mjs';
import { reviewedHelpers, verifyReviewedHelpers, compileArguments, targets, ndkRevision } from '../scripts/hal-power-adapter-reviewed-helpers.mjs';

const read = member => fs.readFileSync(path.join(project, member), 'utf8');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const smallDirectory = () => fs.mkdtempSync(path.join(tmpdir(), 'hal-power-adapter-text-'));
const env = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10',
  GITHUB_WORKSPACE: '/runner/work/vayu-miui-a10/vayu-miui-a10', RUNNER_TEMP: '/runner/temp' };

test('Power operational guard rejects Android, wrong repository/workspace and path aliases before filesystem access', () => {
  const base = { platform: 'linux', env, root: env.GITHUB_WORKSPACE, output: '/runner/temp/hal-power-adapter-reports', realpath: value => value };
  assert.doesNotThrow(() => assertHosted(base));
  for (const override of [{ platform: 'android' }, { platform: 'darwin' }, { output: '/runner/temp/other' }, { root: '/other/workspace' },
    ...[{ GITHUB_ACTIONS: '' }, { GITHUB_REPOSITORY: 'other/repo' }, { RUNNER_ENVIRONMENT: 'self-hosted' },
      { GITHUB_WORKSPACE: '/other' }, { GITHUB_WORKSPACE: 'relative' }, { RUNNER_TEMP: 'relative' }, { RUNNER_TEMP: '/runner/../tmp' }]
      .map(update => ({ env: { ...env, ...update } }))]) {
    let reads = 0;
    assert.throws(() => assertHosted({ ...base, ...override, realpath: () => { ++reads; throw new Error('must not touch filesystem'); } }), /exact GitHub-hosted/);
    assert.equal(reads, 0);
  }
  assert.throws(() => assertHosted({ ...base, realpath: value => `${value}-alias` }), /alias/);
});

test('operational entry rejects this local environment before creating output or doing fetch/compile', async () => {
  let prepared = false;
  await assert.rejects(runDiagnostic({ reports: '/not-an-authorized-output', prepare: () => { prepared = true; } }), /GitHub-hosted/);
  assert.equal(prepared, false);
  let fetches = 0;
  await assert.rejects(verifySourcePins({ fetcher: () => { ++fetches; } }), /operational guard/);
  await assert.rejects(verifySourcePins({ guard: () => { throw new Error('blocked guard'); }, fetcher: () => { ++fetches; } }), /blocked guard/);
  assert.equal(fetches, 0);
});

test('owned work and cached member checks reject traversal and arbitrary output roots before reads', () => {
  const base = { env, realpath: value => value };
  assert.doesNotThrow(() => assertWork('/runner/temp/hal-power-adapter-work-abCD12', base));
  for (const work of ['/other/hal-power-adapter-work-abCD12', '/runner/temp/other', '/runner/temp/hal-power-adapter-work-abCD12/child', 'relative']) {
    let reads = 0;
    assert.throws(() => assertWork(work, { ...base, realpath: () => { ++reads; } }), /confined/); assert.equal(reads, 0);
  }
  assert.equal(cacheMember('/runner/runtime', 'vndk30/lib64/android.hardware.power@1.3.so'), '/runner/runtime/vndk30/lib64/android.hardware.power@1.3.so');
  for (const member of ['../secret', '/absolute', 'vayu/../../other', 'vayu//double', 'vayu/./same', 'name\nfile', 'lib;other']) assert.throws(() => cacheMember('/runner/runtime', member), /Unsafe/);
});

test('immutable Q contracts, exact R frozen V1 and official generated both-ABI files are cataloged without a floating ref', () => {
  assert.equal(precedent.run, '48061397603');
  assert.equal(pins.hidlQ.revision, '4dd458dab6c7a29fc5394fd20b1e7931a3caabec');
  assert.equal(pins.aidlR.revision, '3fe3ba022e4da87110ca194b3ce6ad03f3c86e23');
  const names = new Set();
  for (const [role, member, checksum] of sourceFiles) {
    assert.match(pins[role].revision, /^[a-f0-9]{40}$/); assert.match(pins[role].tree, /^[a-f0-9]{40}$/);
    assert.match(checksum, /^[a-f0-9]{64}$/); assert.ok(!names.has(`${role}:${member}`)); names.add(`${role}:${member}`);
  }
  for (const version of ['1.0', '1.1', '1.2', '1.3']) {
    for (const file of ['IPower.hal', 'types.hal']) assert.ok(names.has(`hidlQ:power/${version}/${file}`));
  }
  assert.ok(names.has('aidlR:power/aidl/aidl_api/android.hardware.power/1/.hash'));
  for (const arch of ['arm', 'arm64']) for (const member of Object.keys(generatedFiles)) assert.ok(names.has(`snapshot:${arch}/${member}`));
});

test('reviewed read-only helper bytes are explicitly bound and changed or aliased helpers cannot be adopted', () => {
  const directory = smallDirectory();
  try {
    for (const member of Object.keys(reviewedHelpers)) fs.copyFileSync(path.join(project, 'scripts', member), path.join(directory, member));
    assert.equal(verifyReviewedHelpers(directory).length, 7);
    const member = Object.keys(reviewedHelpers)[0], filename = path.join(directory, member);
    fs.appendFileSync(filename, '\n// unreviewed fixture change\n');
    assert.throws(() => verifyReviewedHelpers(directory), /independent review of changed helper/);
    fs.unlinkSync(filename); fs.symlinkSync(path.join(project, 'scripts', member), filename);
    assert.throws(() => verifyReviewedHelpers(directory), /helper alias rejected/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

const elf = (name, needed = [], requests = [], definitions = [], abi = 'ELF64-machine183') => ({
  name, path: name, abi, needed, versionedImports: requests.filter(item => !item.weak), allVersionedImports: requests,
  versionedExports: definitions,
});
test('Power strict provider audit rejects weak/version/ABI/sibling substitutions and retains raw requests', () => {
  const request = { name: 'AIBinder_markVintfStability', version: 'LIBBINDER_NDK30', weak: true };
  const root = elf('power', ['binding'], [request]); const binding = elf('binding', ['binder']);
  for (const provider of [elf('binder', [], [], [{ name: request.name, version: null, default: true }]),
    elf('binder', [], [], [{ ...request, default: true }], 'ELF32-machine40')]) {
    const report = strictClosure([root], [binding, provider]);
    assert.equal(report.passed, false); assert.equal(report.symbolGaps[0].weak, true);
  }
  const binder = elf('binder', [], [], [{ ...request, default: true }]);
  assert.equal(strictClosure([root], [binding, binder]).passed, false); // Legacy name-only rows are no longer evidence.
  const sibling = elf('sibling', [], [], binder.versionedExports);
  assert.equal(strictClosure([root, sibling], [binding, elf('binder'), sibling]).passed, false);
  const report = strictClosure([root], [binding, binder]);
  assert.equal(report.symbolParser, 2); assert.equal(report.namespaceValidated, false); assert.equal(report.weakImportsIncluded, true);
  assert.ok(report.evidenceFailures.length > 0);
});

const passingAbi = arch => ({ arch, translationUnitsCompiled: true, generatedBindingsCompiled: true,
  api29RejectionControlsPassed: true, linked: true, binder30Preflight: { passed: true },
  providerClosure: { passed: true }, stockBindingClosure: { passed: true }, objectLinkResolution: { passed: true },
  finalClosure: { passed: true }, privateLoaderProxyAudit: { passed: true }, staticLinkEvidence: { allInputsVerified: true },
  strictStaticClosure: { passed: true }, objectClosure: { evidenceFailures: [] },
  qBionicAudits: Object.fromEntries(['object', 'transitive', 'static', 'final'].map(role => [role, { passed: true }])),
  atomics: { passed: true }, baselineFinal: { passed: true } });
test('both-ABI success requires every independent actual compile/closure/static/atomics result', () => {
  const passed = [passingAbi('arm'), passingAbi('arm64')];
  assert.equal(bothAbiPassed(passed), true);
  assert.equal(bothAbiPassed([passed[0]]), false); assert.equal(bothAbiPassed([passed[0], passed[0]]), false);
  for (const field of ['translationUnitsCompiled', 'generatedBindingsCompiled', 'api29RejectionControlsPassed', 'linked']) {
    assert.equal(bothAbiPassed([{ ...passed[0], [field]: false }, passed[1]]), false);
  }
  for (const field of ['binder30Preflight', 'providerClosure', 'stockBindingClosure', 'objectLinkResolution',
    'finalClosure', 'privateLoaderProxyAudit', 'strictStaticClosure', 'atomics', 'baselineFinal']) {
    assert.equal(bothAbiPassed([passed[0], { ...passed[1], [field]: { passed: false } }]), false);
  }
  for (const role of ['object', 'transitive', 'static', 'final']) assert.equal(bothAbiPassed([
    { ...passed[0], qBionicAudits: { ...passed[0].qBionicAudits, [role]: { passed: false } } }, passed[1]]), false);
  assert.equal(bothAbiPassed([{ ...passed[0], staticLinkEvidence: { allInputsVerified: false } }, passed[1]]), false);
});
test('bounded audit evidence preserves failed exact versions and hashes every checked success row', () => {
  const resolutions = [{ requester: 'power', name: 'VINTF', version: 'LIBBINDER_NDK30', provider: 'R-binder' }];
  const checks = [{ passed: true, name: 'close', weak: false }, { passed: false, name: 'memfd_create', version: null, weak: true }];
  const original = { passed: false, nested: [{ resolutions, checks, libraries: [{ name: 'R-binder', sha256: 'pinned' }] }] };
  const compact = compactAuditEvidence(original);
  assert.equal(compact.passed, false); assert.deepEqual(compact.nested[0].checks, [checks[1]]);
  assert.equal(compact.nested[0].resolutionEvidence.sha256, sha(JSON.stringify(resolutions)));
  assert.equal(compact.nested[0].checkEvidence.sha256, sha(JSON.stringify(checks)));
  assert.deepEqual(compact.nested[0].libraries, original.nested[0].libraries);
  assert.deepEqual(original.nested[0].checks, checks);
});

test('input ledger rehash detects content change, missing source and alias even after a failed operation', async () => {
  const directory = smallDirectory();
  try {
    const filename = path.join(directory, 'source.txt'); fs.writeFileSync(filename, 'original');
    const ledger = new InputLedger(); await ledger.capture(filename, sha('original'));
    assert.equal((await ledger.rehash()).passed, true);
    fs.writeFileSync(filename, 'modified'); assert.equal((await ledger.rehash()).passed, false);
    await assert.rejects(ledger.capture(filename), /changed during use/);
    fs.unlinkSync(filename); assert.equal((await ledger.rehash()).passed, false);
    const other = path.join(directory, 'other.txt'); fs.writeFileSync(other, 'original'); fs.symlinkSync(other, filename);
    await assert.rejects(new InputLedger().capture(filename), /unaliased regular/);
    assert.equal((await ledger.rehash()).passed, false);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('Power compile arguments supply one explicit canonical sysroot without changing reviewed ABI/API/atomics flags', () => {
  const ndk = `/runner/sdk/ndk/${ndkRevision}`, includes = ['/runner/q-libcxx/include'];
  for (const target of targets) for (const api of [29, 30]) {
    for (const atomics of target.arch === 'arm64' ? ['toolchain-default', 'armv8-baseline'] : ['toolchain-default']) {
      const args = powerCompileArguments(target, includes, { ndk, api, atomics });
      assert.deepEqual(args.filter(value => value.startsWith('--sysroot=')),
        [`--sysroot=${ndk}/toolchains/llvm/prebuilt/linux-x86_64/sysroot`]);
      assert.deepEqual(args.filter(value => !value.startsWith('--sysroot=')), compileArguments(target, includes, { api, atomics }));
    }
  }
  for (const invalid of [undefined, 'relative', `${ndk}/../${ndkRevision}`, `${ndk}/`]) {
    assert.throws(() => powerCompileArguments(targets[0], includes, { ndk: invalid }), /canonical absolute NDK/);
  }
});

test('canonical sysroot dependencies are ledger-bound while dotted and symlink paths still reject before capture', async () => {
  const directory = smallDirectory();
  try {
    const ndk = path.join(directory, 'ndk', ndkRevision);
    const args = powerCompileArguments(targets[1], [], { ndk });
    const sysroot = args.find(value => value.startsWith('--sysroot=')).slice('--sysroot='.length);
    const filename = path.join(sysroot, 'usr/include/features.h');
    fs.mkdirSync(path.dirname(filename), { recursive: true }); fs.writeFileSync(filename, 'synthetic text dependency only');
    const bin = path.join(path.dirname(sysroot), 'bin'); fs.mkdirSync(bin);
    const ledger = new InputLedger(), accepted = await consume(filename, [], ndk, ledger);
    assert.equal(accepted.sha256, sha('synthetic text dependency only'));
    const alias = path.join(path.dirname(filename), 'alias.h'); fs.symlinkSync(filename, alias);
    for (const requested of [`${bin}/../sysroot/usr/include/features.h`, alias]) {
      await assert.rejects(consume(requested, [], ndk, ledger), error => {
        assert.match(error.message, /Compiler dependency alias rejected/);
        assert.equal(error.compilerDependencyAlias.requested, requested);
        assert.equal(error.compilerDependencyAlias.canonical, filename);
        assert.equal(error.compilerDependencyAlias.accepted, false);
        return true;
      });
    }
    assert.equal(ledger.files.size, 1); assert.equal((await ledger.rehash()).passed, true);
    fs.writeFileSync(filename, 'changed text');
    await assert.rejects(consume(filename, [], ndk, ledger), /Input changed during use/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('write-then-throw on JSON or summary rewrites both reports blocked and retains false ROM gates', () => {
  for (const failureFile of ['hal-power-adapter.json', 'summary.md']) {
    const directory = smallDirectory();
    try {
      const report = { ...blockedReport(), status: 'both-abi-diagnostic-checks-passed-no-runtime-proof', bothAbiDiagnosticChecksPassed: true };
      let failed = false;
      const result = writeReports(report, directory, { write: (filename, text) => {
        fs.writeFileSync(filename, text);
        if (!failed && filename.endsWith(failureFile)) { failed = true; throw new Error('write then throw'); }
      } });
      assert.equal(result.passed, false);
      const actual = JSON.parse(fs.readFileSync(path.join(directory, 'hal-power-adapter.json')));
      assert.equal(actual.status, 'blocked-diagnostic-checks'); assert.equal(actual.bothAbiDiagnosticChecksPassed, false);
      assert.match(fs.readFileSync(path.join(directory, 'summary.md'), 'utf8'), /Result: blocked-diagnostic-checks/);
      for (const [gate, value] of Object.entries(closedGates)) assert.equal(actual[gate], value);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});
test('oversized diagnostics are closed and summarized within the bound instead of leaving stale success', () => {
  const directory = smallDirectory();
  try {
    const report = { ...blockedReport(), status: 'both-abi-diagnostic-checks-passed-no-runtime-proof', bothAbiDiagnosticChecksPassed: true,
      androidCrossBuild: { checksPassed: true, fixtureText: 'x'.repeat(4 * 1024 * 1024) } };
    assert.equal(writeReports(report, directory).passed, false);
    const saved = JSON.parse(fs.readFileSync(path.join(directory, 'hal-power-adapter.json')));
    assert.equal(saved.status, 'blocked-diagnostic-checks'); assert.equal(saved.bothAbiDiagnosticChecksPassed, false);
    assert.match(saved.omittedOversizedDiagnostic.sha256, /^[a-f0-9]{64}$/);
    assert.ok(fs.statSync(path.join(directory, 'hal-power-adapter.json')).size < 65536);
    assert.match(fs.readFileSync(path.join(directory, 'summary.md'), 'utf8'), /Result: blocked-diagnostic-checks/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
test('report aliases cannot redirect JSON writes through a dangling symlink', () => {
  const directory = smallDirectory();
  try {
    const outside = path.join(directory, 'outside.txt');
    fs.symlinkSync(outside, path.join(directory, 'hal-power-adapter.json'));
    assert.equal(writeReports(blockedReport(), directory).passed, false);
    assert.equal(fs.existsSync(outside), false);
    assert.equal(confirmedPair(directory).passed, false);
    assert.equal(JSON.parse(fs.readFileSync(path.join(directory, 'output-failure.json'))).blocked, true);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

function smallRunOptions(directory, overrides = {}) {
  return { reports: directory, guard: () => {}, prepare: () => {}, sources: async () => ({ files: [] }),
    host: async () => ({ passed: true }), android: async () => ({ checksPassed: true,
      results: ['arm', 'arm64'].map(arch => ({ arch, translationUnitsCompiled: true, generatedBindingsCompiled: true })) }),
    ledger: { capture: async () => {}, rehash: async () => ({ passed: true, checked: 1 }) },
    makeWork: () => 'small-text-fixture-only', cleanup: () => {}, ...overrides };
}
test('late input rehash and cleanup failures close previously passing diagnostics before writing either output', async () => {
  for (const failure of ['rehash', 'cleanup']) {
    const directory = smallDirectory(); const calls = [];
    try {
      const options = smallRunOptions(directory, failure === 'cleanup'
        ? { cleanup: () => { calls.push('cleanup'); throw new Error('cleanup failure'); } }
        : { ledger: { capture: async () => {}, rehash: async () => { calls.push('rehash'); throw new Error('rehash failure'); } } });
      const result = await runDiagnostic(options);
      assert.equal(result.passed, false); assert.deepEqual(calls, [failure]);
      const report = JSON.parse(fs.readFileSync(path.join(directory, 'hal-power-adapter.json')));
      assert.equal(report.status, 'blocked-diagnostic-checks'); assert.equal(report.bothAbiDiagnosticChecksPassed, false);
      assert.match(fs.readFileSync(path.join(directory, 'summary.md'), 'utf8'), /Result: blocked-diagnostic-checks/);
      assert.equal(report.readyToPackage, false);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});
test('compile exception retains bounded evidence and still rehashes every recorded source', async () => {
  const directory = smallDirectory(); let rehashed = false, cleaned = false;
  try {
    const result = await runDiagnostic(smallRunOptions(directory, {
      android: async () => { throw new Error('actual compile unavailable'); },
      ledger: { capture: async () => {}, rehash: async () => { rehashed = true; return { passed: true }; } },
      cleanup: () => { cleaned = true; },
    }));
    assert.equal(result.passed, false); assert.equal(rehashed, true); assert.equal(cleaned, true);
    assert.equal(result.report.sourceInputsUnchanged, true);
    assert.equal(result.report.androidTranslationUnitsCompiled, false);
    assert.equal(result.report.coreHostControlsPassed, true);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('C++/Android source controls remain hosted, source-only and separate from JavaScript validation', () => {
  const core = read('compat/hal-power-adapter/core.cpp'), wrapper = read('compat/hal-power-adapter/android.cpp');
  assert.match(core, /data < 0 \? ignoreAction\(Ignore::NegativeInteraction\)/);
  assert.match(core, /Boost::CameraLaunch, data != 0 \? 0 : -1/);
  for (const method of ['powerHint', 'powerHintAsync', 'powerHintAsync_1_2', 'powerHintAsync_1_3']) assert.match(wrapper, new RegExp(`HidlAdapter::${method}\\(`));
  assert.match(wrapper, /AIBinder_isRemote\(binder\.get\(\)\)/);
  assert.match(wrapper, /getInterfaceHash\(&hash\)/); assert.match(wrapper, /hash == interfaceHash/);
  assert.doesNotMatch(wrapper, /setDefaultImpl|IPowerDefault|AIBinder_new|open\(|ioctl\(/);
  const recipe = read('compat/hal-power-adapter/Android.bp');
  assert.doesNotMatch(recipe, /^\s*(?:init_rc|vintf_fragments)\s*:/m);
  assert.match(read('.github/workflows/hal-power-adapter.yml'), /node --test tests\/\*\.test\.mjs/);
  assert.match(read('scripts/hal-power-adapter-runner.mjs'), /-fsanitize=address,undefined/);
  assert.doesNotMatch(read('scripts/hal-power-adapter-cross-build.mjs'), /mount\s*\(|spawnSync\(executable|qemu-|setDefaultImpl/);
});

test('immutable source verification rejects a changed tree or corrupt source with bounded partial evidence', async () => {
  const metadata = url => {
    const pin = Object.values(pins).find(item => url.includes(`/${item.repository}/+/${item.revision}`));
    return new Response(JSON.stringify({ commit: pin.revision, tree: pin.tree }));
  };
  await assert.rejects(verifySourcePins({ guard: () => {}, fetcher: async url => {
    const response = metadata(url); const value = await response.json();
    return new Response(JSON.stringify({ ...value, tree: '0'.repeat(40) }));
  } }), /tree mismatch/);
  let fileRequests = 0;
  await assert.rejects(verifySourcePins({ guard: () => {}, fetcher: async url => {
    if (url.endsWith('?format=JSON')) return metadata(url);
    ++fileRequests;
    return new Response(Buffer.from('corrupt pinned source').toString('base64'));
  } }), error => {
    assert.match(error.message, /checksum mismatch/);
    assert.equal(error.partialSourceVerification.files.length, 0); return true;
  });
  assert.equal(fileRequests, 3);
});
