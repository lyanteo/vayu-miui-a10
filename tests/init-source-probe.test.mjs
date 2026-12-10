import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pins, parseOptions, requireHosted, closedGates, finishReport, main } from '../scripts/init-source-probe.mjs';
import { COLLECTION_LIMITS, namedModule, sourceList, verifyContracts, generationPlan,
  headerAllowed, boundedSourceFetch } from '../compat/selinux-q-platform-build/init-source-probe.mjs';
import { sha256, readBounded, LOCAL_TEMP } from '../compat/selinux-q-platform-build/io.mjs';
import { gitHash, verifyTree } from '../compat/selinux-q-platform-build/sources.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('source collector entry refuses local execution before allocating an output', async () => {
  const temporary = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP ?? LOCAL_TEMP, 'init-source-probe-test-'));
  const out = path.join(temporary, 'uncreated');
  const previous = process.env.GITHUB_ACTIONS;
  try {
    process.env.GITHUB_ACTIONS = 'false';
    await assert.rejects(main(['--out', out]), /selected GitHub-hosted Linux x64 workspace/);
    assert.equal(fs.existsSync(out), false);
  } finally {
    if (previous === undefined) delete process.env.GITHUB_ACTIONS;
    else process.env.GITHUB_ACTIONS = previous;
    fs.rmdirSync(temporary);
  }
});

test('hosted source collection requires the exact repository, workspace, platform and cwd', () => {
  const env = { RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted', GITHUB_ACTIONS: 'true',
    GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_WORKSPACE: project };
  assert.doesNotThrow(() => requireHosted(env, 'linux', 'x64', project));
  for (const [key, value] of [['GITHUB_REPOSITORY', 'other/repo'], ['GITHUB_WORKSPACE', '/elsewhere'],
    ['GITHUB_ACTIONS', 'false'], ['RUNNER_ENVIRONMENT', 'self-hosted']]) {
    assert.throws(() => requireHosted({ ...env, [key]: value }, 'linux', 'x64', project), /selected GitHub-hosted/);
  }
  assert.throws(() => requireHosted(env, 'android', 'arm64', project), /selected GitHub-hosted/);
  assert.throws(() => requireHosted(env, 'linux', 'x64', path.dirname(project)), /selected GitHub-hosted/);
});

test('collector CLI has no compiler, generator, runtime cache or source override mode', () => {
  assert.deepEqual(parseOptions(['--out', '/runner/temp/fresh']), { out: '/runner/temp/fresh' });
  for (const args of [[], ['--out', 'relative'], ['--out', '/runner/temp/./fresh'],
    ['--out', '/runner/temp/fresh', '--out', '/runner/temp/second'],
    ['--source-dir', '/runner/temp/source'], ['--out', '/runner/temp/fresh', '--generate'],
    ['--out', '/runner/temp/fresh', '--runtime-root', '/rom']]) assert.throws(() => parseOptions(args), /Expected exactly/);
});

const fixtureBlueprint = sources => `cc_library_static {\n    name: "libinit",\n    srcs: [\n${sources.map(s => `        "${s}",`).join('\n')}\n    ],\n}\n`;
const sourceTarget = sources => ({ type: 'cc_library_static', sourceCount: sources.length,
  sourceListSha256: sha256(Buffer.from(`${sources.join('\n')}\n`)) });

test('literal source expansion rejects omitted, duplicate, traversing and competing inputs', () => {
  const sources = ['selinux.cpp', 'property_service.cpp', 'subcontext.proto'];
  const target = sourceTarget(sources);
  assert.deepEqual(sourceList(fixtureBlueprint(sources), target, 'libinit'), sources);
  assert.throws(() => sourceList(fixtureBlueprint(sources.slice(1)), target, 'libinit'), /Pinned source expansion/);
  assert.throws(() => sourceList(fixtureBlueprint([...sources].reverse()), target, 'libinit'), /Pinned source expansion/);
  const repeated = ['selinux.cpp', 'selinux.cpp'];
  assert.throws(() => sourceList(fixtureBlueprint(repeated), sourceTarget(repeated), 'libinit'), /Pinned source expansion/);
  const traversal = ['../external.cpp'];
  assert.throws(() => sourceList(fixtureBlueprint(traversal), sourceTarget(traversal), 'libinit'), /Unsafe source member/);
  assert.throws(() => sourceList(fixtureBlueprint(sources).replace('srcs: [', 'srcs: glob + ['), target, 'libinit'), /literal source list/);
  assert.throws(() => namedModule(fixtureBlueprint(sources).repeat(2), target.type, 'libinit'), /ambiguous/);
  assert.throws(() => namedModule(fixtureBlueprint(sources), target.type, 'libinit_other'), /Missing/);
});

test('generation plan requires a genuine Q aprotoc and preserves both canonical proto output pairs', () => {
  const contracts = { libinit: ['subcontext.proto', 'persistent_properties.proto'], aprotoc: ['source.cc'], protobufVersion: 3000000 };
  const plan = generationPlan(contracts, pins);
  assert.equal(plan.hostTool.module, 'aprotoc');
  assert.equal(plan.hostTool.revision, '72d4b92eaca9390c6f857103c6c8f7b2ee1b6e29');
  assert.equal(plan.runtime.module, 'libprotobuf-cpp-lite');
  assert.equal(plan.runtime.protobufVersion, 3000000);
  assert.deepEqual(plan.generatedIncludeRoots, ['generated/proto', 'generated/proto/system/core/init']);
  assert.deepEqual(plan.commandsPreparedOnly.map(row => row.expectedOutputs), [
    ['system/core/init/subcontext.pb.h', 'system/core/init/subcontext.pb.cc'],
    ['system/core/init/persistent_properties.pb.h', 'system/core/init/persistent_properties.pb.cc'],
  ]);
  for (const row of plan.commandsPreparedOnly) {
    assert.equal(row.argv[0], '$AUTHENTICATED_Q_APROTOC');
    assert.equal(row.argv[1], '--cpp_out=lite:$GENERATED_PROTO_ROOT');
    assert.deepEqual(row.argv.slice(3, 5), ['-I', '.']);
    assert.match(row.inputSha256, /^[0-9a-f]{64}$/);
    assert.equal(row.generatedHeaderOrSourceObserved, false);
    assert.equal(row.outputHashes, null);
  }
  for (const value of [plan.generatorExecuted, plan.generatedFilesProduced, plan.generatedHeaderStubs,
    plan.hostTool.built, plan.hostTool.executableAuthenticated, plan.hostTool.hostProviderClosureValidated,
    plan.platformSoongBuild, plan.runtime.abiValidated]) assert.equal(value, false);
});

test('request and byte ceilings are sticky and prevent replacement fetches after exhaustion', async () => {
  let calls = 0;
  const limits = { ...COLLECTION_LIMITS, requests: 1, wireBytes: 4 };
  const reader = boundedSourceFetch({ limits, fetchImpl: async () => { calls++; return new Response('real'); } });
  assert.equal((await reader.fetchBytes('https://fixture.invalid/file', 10)).toString(), 'real');
  await assert.rejects(reader.fetchBytes('https://fixture.invalid/second', 10), /budget exhausted|Oversized/);
  await assert.rejects(reader.fetchBytes('https://fixture.invalid/retry', 10), /exhausted/);
  assert.equal(calls, 1);
  assert.equal(reader.stats().failed, true);
  let oversizedCalls = 0;
  const oversized = boundedSourceFetch({ limits, fetchImpl: async () => { oversizedCalls++; return new Response('large'); } });
  await assert.rejects(oversized.fetchBytes('https://fixture.invalid/large', 10), /Oversized/);
  await assert.rejects(oversized.fetchBytes('https://fixture.invalid/retry', 10), /exhausted/);
  assert.equal(oversizedCalls, 1);
});

test('global deadline and transport failure block later source requests', async () => {
  let elapsed = 0, calls = 0;
  const reader = boundedSourceFetch({ now: () => elapsed, limits: { ...COLLECTION_LIMITS, deadlineMs: 1000 },
    fetchImpl: async () => { calls++; return new Response('ok'); } });
  await reader.fetchBytes('https://fixture.invalid/first', 8);
  elapsed = 1000;
  await assert.rejects(reader.fetchBytes('https://fixture.invalid/after-deadline', 8), /deadline/);
  assert.equal(calls, 1);
  const transport = boundedSourceFetch({ fetchImpl: async () => new Response('failed', { status: 500 }) });
  await assert.rejects(transport.fetchBytes('https://fixture.invalid/failed', 8), /HTTP 500/);
  await assert.rejects(transport.fetchBytes('https://fixture.invalid/replacement', 8), /exhausted/);
});

test('header traversal excludes test trees and only selects source header suffixes', () => {
  for (const member of ['init/subcontext.h', 'src/google/protobuf/port_def.inc', 'src/google/protobuf/config.inl']) assert.equal(headerAllowed(member), true);
  for (const member of ['init/init.cpp', 'src/google/protobuf/testdata/large.h', 'src/google/protobuf/testing/util.h',
    'src/google/protobuf/tests/header.h']) assert.equal(headerAllowed(member), false);
});

test('successful collection cannot promote generated source, native, ROM or device gates', () => {
  for (const [error, unchanged, tree] of [[null, true, true], ['network failure', true, true],
    [null, false, true], [null, true, false]]) {
    const report = finishReport({ error, collection: { sourceFiles: 300 }, readyToPackage: true,
      generatorExecuted: true, fullQInitBuildValidated: true, nativeBuildExecuted: true }, { unchanged }, tree);
    assert.equal(report.collectionCompleted, !error && unchanged && tree);
    for (const key of Object.keys(closedGates())) assert.equal(report[key], false, key);
    assert.ok(report.unresolvedProof.some(row => row.includes('have not been generated')));
  }
});

test('actual pinned small source recipes reproduce the header chain and complete Q targets', {
  skip: !process.env.INIT_SOURCE_PROBE_FIXTURE,
}, () => {
  const root = process.env.INIT_SOURCE_PROBE_FIXTURE, evidence = new Map();
  for (const [provider, pin] of Object.entries(pins.providers)) {
    for (const [member, digest] of Object.entries(pin.anchors)) {
      const bytes = readBounded(path.join(root, 'work/sources', provider, member), 256 * 1024);
      assert.equal(sha256(bytes), digest);
      const parts = member.split('/'); let directory = '', expected = pin.tree;
      for (let i = 0; i < parts.length; i++) {
        const tree = JSON.parse(readBounded(path.join(root, 'tree-evidence', provider, `${directory || '_root'}.json`), 512 * 1024));
        verifyTree(tree, expected);
        const entry = tree.entries.find(row => row.name === parts[i]); assert.ok(entry);
        if (i === parts.length - 1) assert.equal(gitHash('blob', bytes), entry.id);
        else { assert.equal(entry.type, 'tree'); expected = entry.id; directory = parts.slice(0, i + 1).join('/'); }
      }
      evidence.set(`${provider}/${member}`, bytes);
    }
  }
  const contracts = verifyContracts(evidence, pins);
  assert.equal(contracts.libinit.filter(member => member.endsWith('.cpp')).length, 37);
  assert.equal(contracts.libinit.filter(member => member.endsWith('.proto')).length, 2);
  assert.equal(contracts.aprotoc.length, 143);
  assert.deepEqual(contracts.main, ['main.cpp']);
  const corrupt = new Map(evidence);
  corrupt.set('soongQ/android/proto.go', Buffer.from('different generator'));
  assert.throws(() => verifyContracts(corrupt, pins), /Recipe anchor differs/);
  const missing = new Map(evidence); missing.delete('coreQ/init/subcontext.h');
  assert.throws(() => verifyContracts(missing, pins), /Recipe anchor differs/);
});
