import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { authenticateBytes, blobId, digest, gitTreeId, makeProjection, projectRange, verifySourceTree } from '../scripts/first-stage-fstab-replay-sources.mjs';
import { authenticateDtReport, inventoryFixture, encodeFixture, verifyScenarioInput, emptyFixture, syntheticDt, reconstructRows, makeCases,
  verifyNativeResult, DT_DIRECTORY, SKIP_PATH } from '../scripts/first-stage-fstab-replay-cases.mjs';
import * as replayCases from '../scripts/first-stage-fstab-replay-cases.mjs';
import { CLOSED_GATES, WORKSPACE, TEMP, requireHosted, ReplayInputs, ReplayOutputs, finalizeReplay,
  persistReplay, replaySummary, cleanupPrivate } from '../scripts/first-stage-fstab-replay-io.mjs';
import { validateReplayProject, validateHostElf } from '../scripts/first-stage-fstab-replay.mjs';
import * as replayRunner from '../scripts/first-stage-fstab-replay.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pins = JSON.parse(fs.readFileSync(path.join(root, 'compat/first-stage-fstab-replay/pins.json')));
const pin = bytes => ({ bytes: bytes.length, sha256: digest(bytes) });
const candidateBytes = fs.readFileSync(path.join(root, 'compat/first-stage-fstab-replay/candidate-fstab.qcom'));
const candidatePin = { file: 'candidate-fstab.qcom', bytes: 3537,
  sha256: 'dd863280d5efc5ede94abda7d7af1589aef39e83fa1e30b69b218282ff7143ca',
  origin: { repository: 'lyanteo/vayu-miui-a10', run: '47998854348', commit: '1a2fc3833dac583075c1e5e589bd2dfad964640e',
    artifactId: '16139054313', artifact: 'vayu-a10-experimental-profile', artifactBytes: 838513,
    artifactSha256: '5dbe2d33f4edd904e7e5fbe567f6408e67a3d7b286c8c58990bc29fad706c2de',
    member: 'candidate/vendor/etc/fstab.qcom', equalRamdiskMember: 'ramdisk-fstab.qcom.txt',
    profile: { member: 'experimental-profile.json', bytes: 20353,
      sha256: '0599a170a15a4dac71bad2432a53a6caa394b6fdac4a0b13706e790fb3f32ecd' } } };
const reproductions = { schema: 1, nativeExecutionPerformed: false, scenarioSnapshots: [], candidateSnapshots: [], finalPairs: [], parserEvidence: [] };
after(() => {
  if (process.env.FIRST_STAGE_FSTAB_REPLAY_REPRO_OUTPUT) fs.writeFileSync(process.env.FIRST_STAGE_FSTAB_REPLAY_REPRO_OUTPUT,
    JSON.stringify(reproductions, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
});
const temporary = fn => {
  // Only ordinary JavaScript fixture files; no compiler, binary inspection or execution.
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'first-stage-fstab-replay-test-'));
  try { return fn(dir); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
};
const env = { GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_ENVIRONMENT: 'github-hosted',
  RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_WORKSPACE: WORKSPACE, RUNNER_TEMP: TEMP,
  GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: 'a'.repeat(40) };

test('replay rejects phone/local/foreign runners, CWD aliases and noncanonical temp before native operations', () => {
  requireHosted(env, 'linux', 'x64', WORKSPACE, WORKSPACE);
  for (const [key, value] of [['GITHUB_ACTIONS', 'false'], ['GITHUB_REPOSITORY', 'other/repo'], ['RUNNER_ENVIRONMENT', 'self-hosted'],
    ['RUNNER_OS', 'Android'], ['RUNNER_ARCH', 'ARM64'], ['GITHUB_WORKSPACE', WORKSPACE + '/.'], ['RUNNER_TEMP', '/tmp'],
    ['GITHUB_RUN_ATTEMPT', '0'], ['GITHUB_SHA', 'main']]) {
    assert.throws(() => requireHosted({ ...env, [key]: value }, 'linux', 'x64', WORKSPACE, WORKSPACE));
  }
  assert.throws(() => requireHosted(env, 'android', 'arm64', WORKSPACE, WORKSPACE));
  assert.throws(() => requireHosted(env, 'linux', 'x64', WORKSPACE, WORKSPACE + '/subdir'));
});

test('fixed pair and no-write/closed project gates remain required', () => {
  const roms = JSON.parse(fs.readFileSync(path.join(root, 'roms.json')));
  const plan = JSON.parse(fs.readFileSync(path.join(root, 'port-plan.json')));
  validateReplayProject(roms, plan);
  assert.throws(() => validateReplayProject(roms, { ...plan, readyToFlash: true }));
  assert.throws(() => validateReplayProject([...roms, roms[0]], plan));
  assert.throws(() => validateReplayProject(roms, { ...plan, deviceWriteAuthorization: { partitionWritesAuthorized: true } }));
});

test('full byte authentication and complete semantic projection bytes reject edits and shifted ranges', () => {
  const source = Buffer.from('// license\nint original() {\n return 7;\n}\n');
  const body = Buffer.from('int original() {\n return 7;\n}\n');
  const range = { first: 2, last: 4, ...pin(body) };
  assert.equal(projectRange(source, range), body.toString());
  assert.throws(() => projectRange(Buffer.from(source.toString().replace('return 7', 'return 8')), range));
  assert.throws(() => projectRange(source, { ...range, first: 1 }));
  assert.throws(() => authenticateBytes(Buffer.concat([source, Buffer.from('\n')]), pin(source)));
});

test('source provider proof binds full blob, commit, root tree and every directory ancestor', () => {
  const blob = blobId(Buffer.from('actual small source'));
  const leaf = [{ name: 'source.cpp', type: 'blob', mode: 33188, id: blob }];
  const baseId = gitTreeId(leaf), rootRows = [{ name: 'base', type: 'tree', mode: 16384, id: baseId }], rootId = gitTreeId(rootRows);
  const repository = { commit: 'c', tree: rootId, trees: [{ path: '', id: rootId }, { path: 'base', id: baseId }] };
  const trees = { '': { id: rootId, entries: rootRows }, base: { id: baseId, entries: leaf } };
  verifySourceTree(repository, { commit: 'c', tree: rootId }, trees, [{ member: 'base/source.cpp', blob }]);
  assert.throws(() => verifySourceTree(repository, { commit: 'other', tree: rootId }, trees, []));
  const bad = structuredClone(trees); bad[''].entries[0].id = 'a'.repeat(40);
  assert.throws(() => verifySourceTree(repository, { commit: 'c', tree: rootId }, bad, []));
  const dup = structuredClone(trees); dup.base.entries.push(dup.base.entries[0]);
  assert.throws(() => verifySourceTree(repository, { commit: 'c', tree: rootId }, dup, []));
});

test('fixture protocol rejects missing cmdline, ambiguous paths, DSU, malformed fields and exhaustion', () => {
  const original = syntheticDt();
  assert.ok(encodeFixture(original).startsWith('M\t656e747279\t6669727374\n'));
  const badCases = [f => { delete f.files['/proc/cmdline']; }, f => { f.files['/x/../y'] = 'bad'; },
    f => { f.dirs[DT_DIRECTORY].push('fstab'); }, f => { f.files[DT_DIRECTORY] = 'collision'; },
    f => { f.files['/metadata/gsi/dsu/booted'] = ''; }, f => { f.properties['ro.boot.hardware'] = 'a\0b'; },
    f => { f.files['/oversize'] = 'x'.repeat(65537); }, f => { f.unrecognized = true; }];
  for (const mutate of badCases) { const bad = structuredClone(original); mutate(bad); assert.throws(() => encodeFixture(bad)); }
  const comma = syntheticDt(); comma.dirs[DT_DIRECTORY] = ['ambiguous,child']; assert.throws(() => encodeFixture(comma));
  const rowExhaustion = emptyFixture();
  for (let i = 0; i < 1024; i++) rowExhaustion.files[`/fixture${i}`] = 'small';
  assert.throws(() => encodeFixture(rowExhaustion), /exhaustion/);
  const byteExhaustion = emptyFixture();
  for (let i = 0; i < 4; i++) byteExhaustion.files[`/fixture${i}`] = 'x'.repeat(65536);
  assert.throws(() => encodeFixture(byteExhaustion), /exhaustion/);
});

function smallInventory() {
  const nodes = [
    { path: '/', offset: 0, properties: [] }, { path: '/firmware', offset: 4, properties: [] },
    { path: '/firmware/android', offset: 8, properties: [{ name: 'compatible', offset: 12, bytes: 17, hex: Buffer.from('android,firmware\0').toString('hex') }] },
  ];
  const inv = { schema: 1, validator: 'libfdt:fdt_check_full', valid: true, totalsize: 256, nodes, nodeCount: 3, propertyCount: 1 };
  const bytes = Buffer.from(JSON.stringify(inv));
  const tree = { id: 'boot-dtb-0', sha256: 'treehash', nodeCount: 3, propertyCount: 1, inventory: { file: 'boot-dtb-0.json', ...pin(bytes) } };
  return { inv, bytes, tree, container: { size: 256, sha256: 'treehash' } };
}
test('inventory subset is authenticated before JSON/row traversal and retains raw NUL bytes', () => {
  const { bytes, tree, container } = smallInventory();
  const bound = inventoryFixture(bytes, tree, container);
  assert.equal(bound.fixture.files[DT_DIRECTORY + '/compatible'], 'android,firmware\0');
  assert.equal(bound.binding.treeSha256, 'treehash');
  assert.throws(() => inventoryFixture(Buffer.from('{}'), tree, container), /SHA-256/);
  assert.throws(() => inventoryFixture(bytes, tree, { ...container, sha256: 'another-tree' }));
});
test('authenticated inventory still rejects duplicate nodes/properties, parent loss and malformed lengths', () => {
  for (const mutate of [x => x.nodes.push(x.nodes[0]), x => x.nodes[2].properties.push(x.nodes[2].properties[0]),
    x => { x.nodes[1].path = '/elsewhere'; }, x => { x.nodes[2].properties[0].bytes--; }]) {
    const { inv, tree, container } = smallInventory(); mutate(inv);
    const bytes = Buffer.from(JSON.stringify(inv)); tree.inventory = pin(bytes);
    assert.throws(() => inventoryFixture(bytes, tree, container));
  }
});

test('six conditional report rows reconstruct only bounded input text, without a JS fstab parser', () => {
  const rows = Array.from({ length: 6 }, (_, i) => ({ source: `source${i}`, mountPoint: `/part${i}`, fsType: 'ext4',
    mountFlags: ['ro', 'discard'], managerFlags: ['wait', 'first_stage_mount'] }));
  assert.equal(reconstructRows(rows).split('\n').filter(Boolean).length, 6);
  rows[0].source = 'ambiguous value'; assert.throws(() => reconstructRows(rows));
});

test('complete candidate fixture is byte-bound to its recorded artifact member and profile provenance', () => {
  authenticateBytes(candidateBytes, candidatePin);
  assert.deepEqual(pins.candidate, candidatePin);
  const candidate = replayCases.authenticateCandidateFstab(candidateBytes, pins.candidate);
  assert.ok(Buffer.from(candidate.text, 'latin1').equals(candidateBytes));
  assert.deepEqual(candidate.binding, candidatePin);
  assert.ok(candidate.text.startsWith('# Android fstab file.\n'));
  assert.ok(candidate.text.endsWith('wait\n'));
  assert.ok(Object.isFrozen(candidate) && Object.isFrozen(candidate.binding.origin.profile));
});
test('candidate authentication rejects whole-file mutations, reconstructed rows and missing provenance', () => {
  const changed = Buffer.from(candidateBytes); changed[0] ^= 1;
  const rows = Array.from({ length: 6 }, (_, i) => ({ source: `source${i}`, mountPoint: `/part${i}`, fsType: 'ext4',
    mountFlags: ['ro'], managerFlags: ['wait', 'first_stage_mount'] }));
  for (const bytes of [changed, candidateBytes.subarray(0, -1), Buffer.concat([candidateBytes, Buffer.from('\n')]),
    Buffer.from(candidateBytes.toString().replaceAll('\n', '\r\n')), Buffer.from(reconstructRows(rows))]) {
    assert.throws(() => replayCases.authenticateCandidateFstab(bytes, candidatePin), /SHA-256/);
  }
  for (const mutate of [p => { delete p.origin; }, p => { p.origin.run = 'main'; },
    p => { p.origin.member = 'candidate/../fstab.qcom'; }, p => { p.origin.artifactSha256 = ''; },
    p => { p.origin.profile.sha256 = ''; }, p => { p.origin.equalRamdiskMember = 'invented'; }]) {
    const bad = structuredClone(candidatePin); mutate(bad);
    assert.throws(() => replayCases.authenticateCandidateFstab(candidateBytes, bad), /candidate provenance/);
  }
});

const candidateFirstMounts = ['/system', '/system_ext', '/product', '/vendor', '/odm', '/metadata'];
const candidateAllMounts = [...candidateFirstMounts, '/data', '/storage/sdcard1', '/storage/sdcard1',
  '/vendor/firmware_mnt', '/vendor/dsp', '/mnt/vendor/persist', '/vendor/bt_firmware', '/misc', '/storage/usbotg', '/cache'];
function candidateControlCases() {
  // Only registration/verifier inputs are synthetic. The complete candidate file is real, not parsed in JS.
  const report = { ramdisk: { headerCmdline: 'androidboot.hardware=qcom', fallbackInitial: {
    conditionalFileFirstStageEntries: candidateFirstMounts.map(mountPoint => ({ source: mountPoint.slice(1),
      mountPoint, fsType: 'ext4', mountFlags: ['ro'], managerFlags: ['wait', 'first_stage_mount'] })) } } };
  const bound = Array.from({ length: 5 }, (_, i) => ({ fixture: i === 4 ? emptyFixture() : syntheticDt(),
    binding: { tree: `boot-dtb-${i}`, exposure: 'synthetic-registration-control-only' } }));
  const before = structuredClone(bound);
  const candidate = replayCases.authenticateCandidateFstab(candidateBytes, pins.candidate);
  const cases = makeCases(report, bound, candidate);
  assert.deepEqual(bound, before);
  assert.equal(cases.length, 62);
  return cases.filter(c => c.id.startsWith('candidate-'));
}
test('full candidate scenarios preserve every byte through frozen registration, hex encoding and persisted stdin', () => {
  const cases = candidateControlCases();
  assert.equal(cases.length, 13);
  for (const c of cases) {
    const encoded = verifyScenarioInput(c), file = c.binding.candidateFile;
    assert.deepEqual(c.binding.candidate, candidatePin);
    assert.ok(verifyScenarioInput(c, Buffer.from(encoded)).equals(encoded));
    if (file) {
      const row = encoded.toString().split('\n').find(line => line.startsWith('F\t' + Buffer.from(file).toString('hex') + '\t'));
      assert.ok(Buffer.from(row.split('\t')[2], 'hex').equals(candidateBytes), c.id);
      assert.ok(Buffer.from(c.fixture.files[file], 'latin1').equals(candidateBytes), c.id);
      assert.throws(() => { c.fixture.files[file] += '\n'; });
      const changed = structuredClone(c); changed.fixture.files[file] = changed.fixture.files[file].slice(0, -1);
      const reencoded = Buffer.from(encodeFixture(changed.fixture));
      changed.fixtureBytes = reencoded.length; changed.fixtureSha256 = digest(reencoded);
      assert.throws(() => verifyScenarioInput(changed, reencoded), /SHA-256/);
    } else assert.equal(Object.hasOwn(c.fixture.files, '/fstab.qcom'), false);
    const corrupted = Buffer.from(encoded); corrupted[corrupted.length - 1] ^= 1;
    assert.throws(() => verifyScenarioInput(c, corrupted), /SHA-256/);
    reproductions.candidateSnapshots.push({ id: c.id, candidateFile: file, candidateSha256: c.binding.candidate.sha256,
      fixtureSha256: c.fixtureSha256, bytePreserved: Boolean(file), nativeExecutionPerformed: false });
  }
});
test('full candidate first/default expectations retain DT priority, all sixteen file rows and six first-stage rows', () => {
  const cases = candidateControlCases();
  for (let i = 0; i < 5; i++) {
    const first = cases.find(c => c.id === `candidate-boot-dtb-${i}-initial-first`);
    const direct = cases.find(c => c.id === `candidate-boot-dtb-${i}-initial-default`);
    assert.ok(first && direct);
    assert.equal(first.expected.branch, i === 4 ? 'fallback-first' : 'dt-first');
    assert.equal(first.expected.file, i === 4 ? '/fstab.qcom' : null);
    assert.deepEqual(first.expected.mounts, i === 4 ? candidateFirstMounts : ['/vendor']);
    assert.deepEqual(first.expected.firstStage, i === 4 ? [1, 1, 1, 1, 1, 1] : [0]);
    assert.deepEqual(direct.expected.mounts, [...(i === 4 ? [] : ['/vendor']), ...candidateAllMounts]);
    assert.equal(direct.expected.parserCount, i === 4 ? 1 : 2);
    assert.equal(direct.expected.file, '/fstab.qcom');
    assert.ok(first.binding.assumptions.some(s => /Xiaomi.*unknown/.test(s)));
    // Synthetic observations only exercise the evidence verifier, not the real native parser.
    assert.equal(verifyNativeResult(syntheticObservation(first), first, true).passed, true);
    assert.equal(verifyNativeResult(syntheticObservation(direct), direct, true).passed, true);
  }
});
test('candidate force-normal absence and post-switch skip visibility stay separate hypothetical source views', () => {
  const cases = candidateControlCases();
  const force = cases.find(c => c.id === 'candidate-boot-dtb-4-hypothetical-force-normal-view');
  assert.ok(force);
  assert.equal(force.binding.candidateFile, null); assert.deepEqual(force.expected.mounts, []);
  assert.ok(force.fixture.files['/proc/cmdline'].endsWith(' androidboot.force_normal_boot=1'));
  for (const visible of [false, true]) {
    const c = cases.find(row => row.id === `candidate-boot-dtb-4-hypothetical-post-skip-${visible ? 'visible' : 'absent'}`);
    assert.ok(c); assert.equal(c.fixture.post, true);
    assert.equal(Object.hasOwn(c.fixture.files, SKIP_PATH), false);
    assert.equal(c.fixture.postFiles[SKIP_PATH], visible ? '/system\n' : undefined);
    assert.deepEqual(c.expected.mounts, candidateFirstMounts);
    assert.deepEqual(c.expected.beforePostEnabled, candidateFirstMounts);
    assert.deepEqual(c.expected.skipEnabledMounts, visible ? candidateFirstMounts.slice(1) : candidateFirstMounts);
    assert.match(c.binding.view, /hypothetical.*no root switch/);
    assert.match(c.binding.skipText, /synthetic.*not recovered/);
  }
});
test('runner evidence authentication requires complete DT report and the fixed full candidate fixture before returning inputs', async () => {
  const report = { run: pins.report.run, commit: pins.report.commit, auditCompleted: true, dtInventoryCompleted: true,
    allInputsUnchanged: true, temporaryCleanupPassed: true, treeCount: 25, actualDtSelectionKnown: false,
    actualFstabSelectionKnown: false, overlaysApplied: false, sourceFunctionsExecuted: false,
    xiaomiBinaryEquivalenceProven: false, readyToPackage: false, readyToFlash: false, deviceBootTested: false,
    trees: Array.from({ length: 25 }, (_, i) => ({ id: i < 5 ? `boot-dtb-${i}` : `dtbo-${i}` })),
    ramdisk: { views: { symlinks: [], forceNormalBoot: [] }, fullBootloaderCmdlineKnown: false,
      fallbackInitial: { conditionalFileFirstStageEntries: Array(6).fill({}) } } };
  const reportBytes = Buffer.from(JSON.stringify(report));
  const testPins = { ...pins, report: { ...pins.report, ...pin(reportBytes) } };
  const reportPath = path.join(root, 'first-stage-fstab-replay-input/report', pins.report.file);
  const candidatePath = path.join(root, 'compat/first-stage-fstab-replay/candidate-fstab.qcom');
  const reads = [];
  const reader = candidate => ({ read(filename, maximum) {
    reads.push(filename);
    if (filename === reportPath) return reportBytes;
    assert.equal(filename, candidatePath); assert.equal(maximum, 65536); return candidate;
  } });
  const input = await replayRunner.authenticateReplayInputs(reader(candidateBytes), testPins);
  assert.deepEqual(input.dtReport, report);
  assert.ok(Buffer.from(input.candidate.text, 'latin1').equals(candidateBytes));
  assert.deepEqual(reads, [reportPath, candidatePath]);
  const changed = Buffer.from(candidateBytes); changed[0] ^= 1;
  await assert.rejects(replayRunner.authenticateReplayInputs(reader(changed), testPins), /SHA-256/);
  reads.length = 0;
  await assert.rejects(replayRunner.authenticateReplayInputs(reader(candidateBytes),
    { ...testPins, report: { ...testPins.report, sha256: '0'.repeat(64) } }), /SHA-256/);
  assert.deepEqual(reads, [reportPath]);
  await assert.rejects(replayRunner.authenticateReplayInputs(reader(candidateBytes), { ...testPins, candidate: undefined }));
});
test('ordinary persisted candidate fixture readback rejects byte mutation and final rehash stays blocking', () => temporary(dir => {
  const scenario = candidateControlCases().find(c => c.id === 'candidate-boot-dtb-4-initial-default');
  const encoded = verifyScenarioInput(scenario), filename = path.join(dir, 'candidate.fixture');
  const inputs = new ReplayInputs(), outputs = new ReplayOutputs();
  outputs.write(filename, encoded, 262144);
  assert.ok(verifyScenarioInput(scenario, inputs.read(filename, 262144)).equals(encoded));
  const changed = Buffer.from(encoded); changed[changed.length - 2] ^= 1;
  fs.writeFileSync(filename, changed);
  assert.throws(() => verifyScenarioInput(scenario, inputs.read(filename, 262144)), /SHA-256/);
  assert.equal(inputs.rehash()[0].unchanged, false);
}));

// Synthetic observations exercise only the production evidence verifier, never parser semantics.
function syntheticObservation(scenario, misplaced = false) {
  const calls = [], events = [], dtTextStreams = [], io = [];
  const enter = (name, body = () => {}) => {
    const call = calls.length; calls.push(name); events.push({ kind: 'enter', call });
    body(call); events.push({ kind: 'exit', call });
  };
  const dt = outcome => enter('ReadFstabFromDt(parsed)', call => {
    enter('ReadFstabFromDt(text)');
    if (outcome !== 'generation-failed') {
      const stream = dtTextStreams.length; dtTextStreams.push('synthetic generated DT bytes; never native parser evidence\n');
      events.push({ kind: 'dt-stream', call, stream }); io.push('memory-parser-stream');
      if (!misplaced) enter('ReadFstabFile');
    }
  });
  const fallback = () => enter('ReadDefaultFstab', () => {
    dt(scenario.expected.dtOutcomes.at(-1));
    if (scenario.expected.file) enter('ReadFstabFromFile', () => {
      io.push('fopen|' + scenario.expected.file);
      const parsers = misplaced ? scenario.expected.parserCount : Number(Object.hasOwn(scenario.fixture.files, scenario.expected.file));
      for (let i = 0; i < parsers; i++) enter('ReadFstabFile');
    });
  });
  if (scenario.expected.branch === 'default') fallback();
  else enter('ReadFirstStageFstab', () => {
    dt(scenario.expected.dtOutcomes[0]);
    if (scenario.expected.branch === 'fallback-first') fallback();
  });
  return { schema: 1, sandbox: true, ok: true,
    entries: scenario.expected.mounts.map((mountPoint, i) => ({ mountPoint, firstStage: scenario.expected.firstStage?.[i] ?? 0 })),
    beforePost: [], calls, events, io, dtTextStreams };
}
test('native call-order verifier refuses fallback supplementation on successful DT and requires bound parser events', () => {
  const scenario = { id: 'fixture', fixture: syntheticDt(), expected: { mounts: ['/vendor'], firstStage: [0], branch: 'dt-first', parserCount: 1, file: null, dtOutcomes: ['parsed'] } };
  const native = syntheticObservation(scenario);
  assert.equal(verifyNativeResult(native, scenario, true).passed, true);
  assert.throws(() => verifyNativeResult({ ...native, calls: native.calls.filter(x => x !== 'ReadFstabFile') }, scenario, true));
  assert.throws(() => verifyNativeResult({ ...native, io: ['fopen|/fstab.qcom'] }, scenario, true));
  assert.throws(() => verifyNativeResult({ ...native, calls: [...native.calls, 'ReadDefaultFstab'] }, scenario, true));
  assert.throws(() => verifyNativeResult({ ...native, sandbox: false }, scenario, true));
});
test('both rejected DT parser attempts require generated streams before default and fallback file parsing', () => {
  for (const id of ['generated-dt-real-parser-rejects-empty-fifth-field', 'slotselect-missing']) {
    const fixture = syntheticDt(); fixture.files['/fstab.qcom'] = 'synthetic fallback bytes';
    const scenario = { id, fixture, expected: { mounts: ['/system'], firstStage: [1], branch: 'fallback-first',
      parserCount: 3, file: '/fstab.qcom', dtOutcomes: ['parser-rejected', 'parser-rejected'] } };
    const valid = syntheticObservation(scenario);
    for (const noSkip of [false, true]) assert.equal(verifyNativeResult(valid, scenario, noSkip).passed, true);
    const invalid = [
      ['missing-generated-dt-streams', { ...valid, dtTextStreams: [] }],
      ['all-parser-entries-after-file-entry', syntheticObservation(scenario, true)],
      ['legacy-no-ordered-events', { ...valid, events: undefined }],
    ];
    const swapped = structuredClone(valid); swapped.events.filter(e => e.kind === 'dt-stream').forEach((e, i) => { e.stream = 1 - i; });
    invalid.push(['swapped-stream-identities', swapped]);
    const before = structuredClone(valid), position = before.events.findIndex(e => e.kind === 'dt-stream');
    [before.events[position], before.events[position + 1]] = [before.events[position + 1], before.events[position]];
    invalid.push(['stream-after-parser-entry', before]);
    for (const [mutation, observed] of invalid) {
      assert.throws(() => verifyNativeResult(observed, scenario, true), mutation);
      reproductions.parserEvidence.push({ id, mutation, rejected: true, syntheticOnly: true });
    }
  }
});
test('DT generation failure is distinct from actual parser rejection, with no unbound file/parser events', () => {
  const fixture = emptyFixture(); fixture.files['/fstab.qcom'] = 'synthetic fallback bytes';
  const scenario = { id: 'generation-failure-control', fixture, expected: { mounts: ['/system'], firstStage: [1],
    branch: 'fallback-first', parserCount: 1, file: '/fstab.qcom', dtOutcomes: ['generation-failed', 'generation-failed'] } };
  const valid = syntheticObservation(scenario);
  assert.equal(verifyNativeResult(valid, scenario, true).passed, true);
  assert.throws(() => verifyNativeResult({ ...valid, dtTextStreams: ['invented stream'] }, scenario, true));
  assert.throws(() => verifyNativeResult({ ...valid, events: valid.events.slice(0, -1) }, scenario, true));
  const wrong = structuredClone(scenario); wrong.expected.dtOutcomes = ['parser-rejected', 'parser-rejected'];
  assert.throws(() => verifyNativeResult(valid, wrong, true));
});

test('ordinary input finalizer retains missing/mutated/symlink/hardlink attempts and rehashes all rows', () => temporary(dir => {
  const a = path.join(dir, 'a'), b = path.join(dir, 'b'), stable = path.join(dir, 'stable');
  fs.writeFileSync(a, 'small'); fs.writeFileSync(b, 'hardlink-target'); fs.writeFileSync(stable, 'stable');
  const inputs = new ReplayInputs(); inputs.read(a); inputs.read(stable); fs.writeFileSync(a, 'changed');
  assert.throws(() => inputs.read(path.join(dir, 'missing')));
  fs.symlinkSync(b, path.join(dir, 'link')); assert.throws(() => inputs.read(path.join(dir, 'link')));
  fs.linkSync(b, path.join(dir, 'hard')); assert.throws(() => inputs.read(path.join(dir, 'hard')));
  fs.unlinkSync(path.join(dir, 'hard'));
  const rows = inputs.rehash();
  assert.equal(rows.length, 5); assert.equal(rows[0].unchanged, false); assert.equal(rows[1].unchanged, true);
  assert.ok(rows.slice(2).every(r => !r.unchanged));
}));
test('exclusive output rejects existing/link targets, and stale cleanup removes only owned inodes', () => temporary(dir => {
  const out = new ReplayOutputs(), filename = path.join(dir, 'own'); out.write(filename, 'first');
  assert.throws(() => out.write(filename, 'second'));
  fs.linkSync(filename, path.join(dir, 'hard')); assert.throws(() => out.remove(filename));
  fs.unlinkSync(path.join(dir, 'hard')); out.remove(filename); assert.equal(fs.existsSync(filename), false);
  const foreign = path.join(dir, 'foreign'); fs.writeFileSync(foreign, 'user');
  assert.throws(() => out.replace(dir, 'unowned.json', '{}')); out.remove(foreign); assert.equal(fs.readFileSync(foreign, 'utf8'), 'user');
  const dangling = path.join(dir, 'first-stage-fstab-replay.json'); fs.symlinkSync(path.join(dir, 'absent'), dangling);
  assert.throws(() => out.replace(dir, 'first-stage-fstab-replay.json', '{}'));
  assert.equal(fs.lstatSync(dangling).isSymbolicLink(), true);
  out.removeFinals(dir); assert.equal(fs.existsSync(foreign), true);
}));

function passing() {
  return finalizeReplay({ nativeReplayCompleted: true, sourceFunctionsExecuted: true, controls: [] }, [], [{ file: 'fixture', unchanged: true }], true);
}
test('summary write-then-throw forces both retained outputs to blocked status on retry', () => temporary(dir => {
  const outputs = new ReplayOutputs(), attempts = [], replace = outputs.replace.bind(outputs);
  outputs.replace = (...args) => {
    attempts.push(args[1]); replace(...args);
    if (attempts.length === 2) throw new Error('summary failed after write');
  };
  const final = persistReplay(passing(), outputs, dir);
  assert.equal(attempts.length, 4); assert.equal(final.nativeReplayCompleted, false);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'first-stage-fstab-replay.json'))).nativeReplayCompleted, false);
  assert.equal(fs.readFileSync(path.join(dir, 'summary.md'), 'utf8'), replaySummary(final));
  assert.equal(outputs.owned.size, 2);
}));
test('persistent output exhaustion attempts JSON and summary twice and removes own stale outputs', () => temporary(dir => {
  const attempts = [], outputs = new ReplayOutputs(); let removed = false;
  outputs.replace = (_, name) => { attempts.push(name); throw new Error('no space'); };
  const remove = outputs.removeFinals.bind(outputs); outputs.removeFinals = (...args) => { removed = true; remove(...args); };
  assert.throws(() => persistReplay(passing(), outputs, dir));
  assert.deepEqual(attempts, ['first-stage-fstab-replay.json', 'summary.md', 'first-stage-fstab-replay.json', 'summary.md']);
  assert.equal(removed, true);
  assert.equal(finalizeReplay(passing(), [], [{ unchanged: false }], true).nativeReplayCompleted, false);
  assert.equal(finalizeReplay(passing(), [], [{ unchanged: true }], false).nativeReplayCompleted, false);
  for (const [key, value] of Object.entries(CLOSED_GATES)) assert.equal(passing()[key], value);
}));
test('real atomic final files cannot retain passing JSON after persistent summary write-then-throw', () => temporary(dir => {
  const outputs = new ReplayOutputs(), replace = outputs.replace.bind(outputs);
  outputs.replace = (...args) => {
    replace(...args);
    if (args[1] === 'summary.md') throw new Error('summary failed after atomic replacement');
  };
  assert.throws(() => persistReplay(passing(), outputs, dir));
  assert.equal(fs.existsSync(path.join(dir, 'first-stage-fstab-replay.json')), false);
  assert.equal(fs.existsSync(path.join(dir, 'summary.md')), false);
  assert.deepEqual(fs.readdirSync(dir), []);
}));
test('oversized review detail retries as a bounded blocked report and summary', () => temporary(dir => {
  const outputs = new ReplayOutputs();
  const report = { ...passing(), scenarios: ['x'.repeat(1024 * 1024)] };
  const final = persistReplay(report, outputs, dir);
  assert.equal(final.nativeReplayCompleted, false);
  assert.equal(final.detailsRetainedInEvidence, true);
  assert.ok(fs.statSync(path.join(dir, 'first-stage-fstab-replay.json')).size < 1024 * 1024);
  assert.match(fs.readFileSync(path.join(dir, 'summary.md'), 'utf8'), /blocked-native/);
}));

// Evaluate the exact production function/class bodies. Only ESM linkage is supplied by the VM.
// All filesystem operations are in-memory JavaScript fixtures; no native/backend executable runs.
function outputModel(afterCommit) {
  const code = fs.readFileSync(path.join(root, 'scripts/first-stage-fstab-replay-io.mjs'), 'utf8');
  const nodes = new Map(), descriptors = new Map(), events = [], commits = [], removals = [];
  const directory = '/fixture-reports';
  let inode = 100n, fdSerial = 10;
  const node = (bytes = '', kind = 'file', nlink = 1n) => ({ bytes: Buffer.from(bytes), kind, nlink,
    dev: 1n, ino: ++inode, mode: kind === 'directory' ? 0o40700n : 0o100600n, uid: 1001n, gid: 1001n, mtimeNs: 1n, ctimeNs: 1n });
  let dir = node('', 'directory', 2n);
  const external = node('UNCHANGED-EXTERNAL-TEXT');
  const info = value => ({ ...value, size: BigInt(value.bytes.length), isFile: () => value.kind === 'file',
    isDirectory: () => value.kind === 'directory', isSymbolicLink: () => value.kind === 'symlink' });
  const absent = () => Object.assign(new Error('synthetic absent'), { code: 'ENOENT' });
  const api = {
    constants: fs.constants,
    lstatSync(filename) {
      events.push({ op: 'lstat', filename });
      if (filename === directory) return info(dir);
      if (!nodes.has(filename)) throw absent();
      return info(nodes.get(filename));
    },
    openSync(filename, flags, mode) {
      events.push({ op: 'open', filename, flags }); let value = nodes.get(filename);
      assert.ok(flags & fs.constants.O_NOFOLLOW);
      if (flags & fs.constants.O_CREAT) {
        assert.ok(flags & fs.constants.O_EXCL); assert.equal(mode, 0o600);
        if (value) throw Object.assign(new Error('exists'), { code: 'EEXIST' });
        value = node(); nodes.set(filename, value);
      }
      if (!value) throw absent();
      if (value.kind === 'symlink') throw new Error('NOFOLLOW rejected');
      const fd = ++fdSerial; descriptors.set(fd, { value, cursor: 0 }); return fd;
    },
    fstatSync(fd) { return info(descriptors.get(fd).value); },
    writeFileSync(fd, bytes) { descriptors.get(fd).value.bytes = Buffer.from(bytes); },
    fsyncSync() {},
    closeSync(fd) { assert.ok(descriptors.delete(fd)); },
    readSync(fd, buffer, offset, length, position) {
      const opened = descriptors.get(fd), from = position ?? opened.cursor;
      const n = opened.value.bytes.copy(buffer, offset, from, from + length);
      if (position === null) opened.cursor += n;
      return n;
    },
    renameSync(from, to) {
      const value = nodes.get(from); assert.ok(value); nodes.delete(from); nodes.set(to, value);
      commits.push(path.basename(to)); events.push({ op: 'commit', filename: to });
      afterCommit?.({ from, to, nodes, node, external, commits, replaceDirectory() { dir = node('', 'directory', 2n); } });
    },
    unlinkSync(filename) {
      if (!nodes.has(filename)) throw absent();
      removals.push({ filename, ino: String(nodes.get(filename).ino) }); nodes.get(filename).nlink--; nodes.delete(filename);
    },
  };
  const body = code.replace(/^import .*;\n/gm, '').replace(/^export /gm, '');
  const production = vm.runInNewContext(body + '\n({ReplayOutputs, persistReplay, replaySummary})', { fs: api, path, digest, Buffer },
    { filename: 'exact-production-first-stage-fstab-replay-io.mjs' });
  return { ...production, directory, nodes, external, events, commits, removals, descriptors, sourceSha256: digest(code) };
}

for (const order of [['first-stage-fstab-replay.json', 'summary.md'], ['summary.md', 'first-stage-fstab-replay.json']]) {
  for (const phase of ['initial', 'retry']) {
    for (const alteration of ['missing', 'corrupt', 'foreign-identical', 'symlink', 'hardlink', 'owned-external-hardlink', 'directory']) {
      test(`committed pair ${order[0]} first ${phase}: detects silent ${alteration} and preserves foreign entries`, () => {
        let altered = false, injected = false, foreign, previous, alias;
        const model = outputModel(state => {
          if (path.basename(state.to) !== order[1] || altered
            || phase === 'retry' && state.commits.filter(n => n === order[1]).length < 2) return;
          const earlier = model.directory + '/' + order[0]; previous = state.nodes.get(earlier); assert.ok(previous); altered = true;
          if (alteration === 'missing') state.nodes.delete(earlier);
          if (alteration === 'corrupt') previous.bytes = Buffer.from('silently corrupt retained bytes');
          if (alteration === 'foreign-identical') { foreign = state.node(previous.bytes); state.nodes.set(earlier, foreign); }
          if (alteration === 'symlink') { foreign = state.node('external-target', 'symlink'); state.nodes.set(earlier, foreign); }
          if (alteration === 'hardlink') { foreign = state.external; foreign.nlink = 2n; state.nodes.set(earlier, foreign); }
          if (alteration === 'owned-external-hardlink') {
            alias = '/external-retained-alias'; foreign = previous; previous.nlink = 2n; state.nodes.set(alias, previous);
          }
          if (alteration === 'directory') state.replaceDirectory();
        });
        const outputs = new model.ReplayOutputs(), replace = outputs.replace.bind(outputs);
        outputs.replace = (...args) => {
          model.events.push({ op: 'attempt-output', name: args[1] });
          replace(...args);
          if (phase === 'retry' && args[1] === order[1] && !injected) { injected = true; throw new Error('initial later writer failed after commit'); }
        };
        let final, failure;
        try { final = model.persistReplay(passing(), outputs, model.directory, order); } catch (error) { failure = error; }
        assert.ok(altered); assert.equal(model.descriptors.size, 0);
        assert.equal(model.external.bytes.toString(), 'UNCHANGED-EXTERNAL-TEXT');
        assert.equal(model.external.nlink, alteration === 'hardlink' ? 2n : 1n);
        const first = model.nodes.get(model.directory + '/' + order[0]);
        const recoverable = phase === 'initial' && ['missing', 'corrupt'].includes(alteration);
        if (recoverable) {
          assert.equal(failure, undefined); assert.equal(final.nativeReplayCompleted, false);
          const json = model.nodes.get(model.directory + '/first-stage-fstab-replay.json');
          const summary = model.nodes.get(model.directory + '/summary.md');
          assert.equal(json.bytes.toString(), JSON.stringify(final, null, 2) + '\n');
          assert.equal(summary.bytes.toString(), model.replaySummary(final));
          assert.equal(json.nlink, 1n); assert.equal(summary.nlink, 1n);
        } else {
          assert.ok(failure); assert.equal(final, undefined);
          assert.equal(model.commits.filter(n => n === order[1]).length >= (alteration === 'directory' && phase === 'initial' ? 1 : 2), true);
          if (foreign) {
            assert.equal(first, foreign); assert.equal(foreign.nlink, alteration === 'hardlink' || alias ? 2n : 1n);
            assert.ok(!model.removals.some(r => r.ino === String(foreign.ino)));
            assert.ok(failure.outputCleanupFailures.length > 0);
            if (alias) assert.equal(model.nodes.get(alias), foreign);
            if (alteration === 'foreign-identical') { assert.notEqual(foreign.ino, previous.ino); assert.ok(foreign.bytes.equals(previous.bytes)); }
          } else if (alteration !== 'directory') {
            assert.equal(model.nodes.has(model.directory + '/first-stage-fstab-replay.json'), false);
            assert.equal(model.nodes.has(model.directory + '/summary.md'), false);
          } else {
            assert.ok(failure.outputCleanupFailures.some(r => r.error.includes('directory identity')));
            assert.equal(model.removals.length, 0);
            assert.equal(first, previous);
          }
        }
        const later = model.events.findIndex(e => e.op === 'commit' && path.basename(e.filename) === order[1]);
        assert.deepEqual(model.events.filter(e => e.op === 'attempt-output').map(e => e.name), [...order, ...order]);
        for (const name of order) assert.ok(model.events.slice(later + 1).some(e => e.filename === model.directory + '/' + name
          || e.op === 'attempt-output' && e.name === name), 'both pair members must be attempted after later commit');
        reproductions.finalPairs.push({ order, phase, alteration, detected: true, recoveredBlockedPair: recoverable,
          returnedNormally: Boolean(final), returnedNativeReplayCompleted: final?.nativeReplayCompleted ?? null,
          sourceSha256: model.sourceSha256, externalBytesUnchanged: true, foreignEntryPreserved: Boolean(foreign),
          outputCleanupFailures: failure?.outputCleanupFailures ?? [], commits: model.commits,
          retainedEntries: [...model.nodes].map(([file, n]) => ({ file, ino: String(n.ino), kind: n.kind, nlink: String(n.nlink), sha256: digest(n.bytes) })) });
      });
    }
  }
}
test('silent corruption during both initial and retry commits exhausts the pair and removes only own files', () => {
  for (const order of [['first-stage-fstab-replay.json', 'summary.md'], ['summary.md', 'first-stage-fstab-replay.json']]) {
    const model = outputModel(state => {
      if (path.basename(state.to) === order[1]) state.nodes.get(model.directory + '/' + order[0]).bytes = Buffer.from('corrupt retained bytes');
    });
    assert.throws(() => model.persistReplay(passing(), new model.ReplayOutputs(), model.directory, order));
    assert.equal(model.nodes.size, 0); assert.equal(model.descriptors.size, 0);
    assert.equal(model.external.bytes.toString(), 'UNCHANGED-EXTERNAL-TEXT'); assert.equal(model.external.nlink, 1n);
    reproductions.finalPairs.push({ order, phase: 'both-attempts', alteration: 'corrupt', detected: true,
      exhausted: true, retainedEntries: [], externalBytesUnchanged: true, sourceSha256: model.sourceSha256 });
  }
});
test('private cleanup is bounded, rejects links, and cannot select an unrelated directory', () => temporary(dir => {
  const work = path.join(dir, 'first-stage-fstab-replay-private'); fs.mkdirSync(work); fs.writeFileSync(path.join(work, 'fixture'), 'x');
  assert.throws(() => cleanupPrivate(work, dir, 'unrelated-'));
  cleanupPrivate(work, dir, 'first-stage-fstab-replay-'); assert.equal(fs.existsSync(work), false);
}));

test('synthetic ELF metadata rejects Android/foreign architecture and direct mount/device imports', () => {
  const bytes = Buffer.alloc(64); Buffer.from('7f454c46', 'hex').copy(bytes); bytes[4] = 2; bytes[5] = 1;
  bytes.writeUInt16LE(3, 16); bytes.writeUInt16LE(62, 18);
  assert.equal(validateHostElf(bytes, '1: 0 0 FUNC GLOBAL DEFAULT UND free@GLIBC_2.2.5').androidBinary, false);
  assert.throws(() => validateHostElf(bytes, '1: 0 0 FUNC GLOBAL DEFAULT UND mount@GLIBC_2.2.5'));
  const arm = Buffer.from(bytes); arm.writeUInt16LE(183, 18); assert.throws(() => validateHostElf(arm, 'UND free'));
});

const sourceRoot = process.env.FIRST_STAGE_FSTAB_REPLAY_SMALL_SOURCE;
test('actual pinned small source texts match every full-file/blob/projection hash without native execution', { skip: !sourceRoot }, () => {
  const sources = Object.fromEntries(pins.sources.map(p => [p.id, fs.readFileSync(path.join(sourceRoot, `source-${p.id}.txt`))]));
  const projection = makeProjection(sources, pins);
  assert.equal(projection.observations.length, 7);
  assert.ok(projection.text.includes('bool ReadFstabFile(FILE* fstab_file, bool proc_mounts, Fstab* fstab_out)'));
  assert.ok(projection.text.includes('#define fopen replay_fopen'));
  const changed = { ...sources, fstab: Buffer.from(sources.fstab.toString().replace('wait', 'WAIT')) };
  assert.throws(() => makeProjection(changed, pins));
  for (const p of pins.sources) assert.equal(blobId(sources[p.id]), p.blob);
  for (const repository of pins.sourceRepositories) {
    const trees = Object.fromEntries(repository.trees.map(t => [t.path, JSON.parse(fs.readFileSync(
      path.join(sourceRoot, `${repository.id}-tree-${t.path.replaceAll('/', '__') || 'root'}.json`), 'utf8').slice(5))]));
    verifySourceTree(repository, { commit: repository.commit, tree: repository.tree }, trees,
      pins.sources.filter(p => p.repository === repository.id));
  }
});
const reportFile = process.env.FIRST_STAGE_FSTAB_REPLAY_SMALL_REPORT;
// Independently recorded registration hashes from the rejected-byte review, before its later
// object mutations. Those original intended inputs/expectations are retained, not retargeted.
const intendedHashes = new Map(`
boot-dtb-0-initial-first af0d53cec84da103b751e473642c305dde2b16a11442a8da7446679959f82a1f
boot-dtb-0-initial-default c4aeda31b2867ed43593813c5ff9287bc320747430522b293a407a45707bd20b
boot-dtb-1-initial-first af0d53cec84da103b751e473642c305dde2b16a11442a8da7446679959f82a1f
boot-dtb-1-initial-default c4aeda31b2867ed43593813c5ff9287bc320747430522b293a407a45707bd20b
boot-dtb-2-initial-first af0d53cec84da103b751e473642c305dde2b16a11442a8da7446679959f82a1f
boot-dtb-2-initial-default c4aeda31b2867ed43593813c5ff9287bc320747430522b293a407a45707bd20b
boot-dtb-3-initial-first af0d53cec84da103b751e473642c305dde2b16a11442a8da7446679959f82a1f
boot-dtb-3-initial-default c4aeda31b2867ed43593813c5ff9287bc320747430522b293a407a45707bd20b
boot-dtb-4-initial-first 382d9c6187afe52803db8b83cfc36c6309bde4e7b48e774e846e78fa67a7b753
boot-dtb-4-initial-default 3d4f677683d0c7e056a28de7c56266caee87d6c566bdffb1490040637786da57
boot-dtb-4-hypothetical-force-normal-view 908bfa2ae4cf790ea59e3baaea9b5b9439bc486a3f270b3afa5ac8e15ddcabf6
fstab-status-absent b222e606f4ab6e2b4a84018828de14060c5fe286b07cdb75bb97e675ed402a05
fstab-status-ok 1a276f3feff3658202f4b34e351f7cddaeabbee729ba825659f83387a9847fa5
fstab-status-okay ce97126b3ccf0ae3a24389920ca302d93c9ce21af44dfc26685fd1425265079f
fstab-status-disabled c59a448ccaefc2c389e3837f20135ec2039aa4f68a8aa3a54a4ef22079536de5
child-status-ok d6452cfcb18f3d09e45d12cc8bd3c9e348b910ade112343b2cb59fec2a444488
child-status-okay cfcc160666952944a9a73e3e6f4fe3720933a3f19d1ba1865c960de5e8cfba70
child-status-disabled a5c196baea49eb60c712baf9d0fa8a7fd39832f71fbb2c33a35e35f5f40eea70
required-dev-absent 88487d3fe455fe36843133ebd2c84ad5136fdf746298d8ca14b215b304da3423
required-type-absent 9ccf07425682584c2e1df5b1d1df4e755a8c143bbbc6551c7b3d202b5c8ae8f8
required-mnt_flags-absent f45b3ab7af60478c0fd9cb3712ac917fb4854bf8fde2e83e94001a5fbdfd9511
required-fsmgr_flags-absent c03818fa839ab3273d75a638d0ce3a17bd28caf3e3ba201fca139d52fa444d2e
compatible-absent d52be79d094a89ff1d9906a772a9e7fdeb28fd099c2e48f4b53c0cedc43a8c7f
compatible-wrong 14da84c4e286fdc5bd9f5b676fd9912a78f090c6764a15e7c2da9c62f810223b
fstab-compatible-absent 3e4b87c9f822caad834474e78a56ac891779411e8da43371205f5ce8a48ad702
fstab-compatible-wrong 107bf681ef96b0e62e34ef66e9adc6038d64b3a5d6eaadd1b70a1b36b9224e69
generated-dt-real-parser-rejects-empty-fifth-field 388ddc8775eade389e62b4b56c240b92ed1fea167e46365641c2a101c586d273
optional-mountpoint-lexical-sort-disabled-incomplete-child b94b0f891e7e925f41b890dbeaa831176b6b99681d8a30d8cd055ff2480d7f0b
default-appends-file-without-first-stage-filter 38d7bd5d1ee736bd4d5849fe003985e087958ef31949f049b4109eb3e14ff0db
dt-success-skip-to-empty-still-does-not-fallback f03852ba63bf7df36a5d8a5ec5aa36330c37b96c50c1b9c38751e36c1c3faeff
default-keeps-dt-when-selected-file-parser-fails 547bb0b67c87bb7210480518bc12aa3782a010fd77944de210d5f45746491b6c
file-real-parser-rejects-missing-fifth-field 06ef7b58a267d143c1513e77be2b115b08741bbf4fb2200b6557f18a5120d85a
missing-file-no-host-fallback 081e5cd31a070226dab725c76df562a2acb72795e12b4e310011e0c82322ef4c
suffix-prefix-odm 72e3b80ef91f47d4b1eb04ba833d4540dbc44d80a08551a0e95450eced8e220e
suffix-prefix-vendor af2b244c128eb247a407452f41e29e37b13a305ff4dabd7099a7526f4d227974
suffix-prefix-fstab. cc4977af1710a08423c687948b21ac33a740722abff573b8b9591c0cfd9227c4
missing-suffix-files-fall-through-to-hardware-before-platform 159c219ba2b05ddb9a26716e04c499da451566d9e39e15646a921b8cc91de402
config-precedence-dt 85506912436c3ec17b95beb54983e15ec01c2998c61dd9f323ec2d8541683a61
config-precedence-property a0ff63fb85fbb156c96c300edc15f88e3d85596a718f69568015581f435af533
config-precedence-cmdline 13bbf8d25c93225ead54d11728e0d5307110e81753036628c6b5032f60a20cc6
config-precedence-platform ae9f2afbe4081459344e4cee589062c58a73812b216f1ec6f39d603e1f62a55b
explicit-cmdline-android-dt-directory-override 7f58164b9a777fdc88dc1bae9138b88d4b4728257549c03435a2824ae72632f3
recovery-presence-selects-recovery-fstab 5b13cb7d4c9445b87b995017e30faee9cc4356ca55ddf5d24369052125d34a30
recovery-missing-fstab-does-not-select-normal-file 0267c2412ca47cdee1c156cd6fc043d5e7b9ea14399ad72733f88761a24690f1
skip-exact-path-pre 249ac28f2b6ca828288eba0038ae7ff32b6e09e9129483a738abc69bef2cb436
skip-exact-path-post 90c93f07d5ed3b684804435fde7d104080d70ad315dcee42fce1196e97d3e5cb
skip-exact-path-wrong-path a7ee20a5d686b43598c33377050b1150846ff77f2113fbb1cf2d1ae7f8bc025d
slotselect-missing 4e324ee0c6c1e1df8225bcaf76ec0f53f6041ce5409b140a9a4faa308b0b2bf6
slotselect-_a f4b0b5c8d6058984f53d7754ec868b87be21624c0dddaea48613a00219d5e39b
`.trim().split('\n').map(line => line.split(' ')));
test('all 49 completed registrations retain intended entry, fallback view, cmdline, hash and distinct identities', { skip: !reportFile }, () => {
  const report = authenticateDtReport(fs.readFileSync(reportFile), pins.report);
  const bound = report.trees.filter(t => t.id.startsWith('boot-dtb-')).map(t => ({ fixture: t.id === 'boot-dtb-4' ? emptyFixture() : syntheticDt(), binding: { tree: t.id } }));
  const before = structuredClone(bound), cases = makeCases(report, bound);
  assert.deepEqual(bound, before);
  assert.equal(cases.length, 49); assert.equal(intendedHashes.size, 49);
  for (const key of ['fixture', 'expected', 'binding']) assert.equal(new Set(cases.map(c => c[key])).size, 49);
  for (const key of ['files', 'dirs', 'properties', 'postFiles']) assert.equal(new Set(cases.map(c => c.fixture[key])).size, 49);
  for (const c of cases) {
    const encoded = verifyScenarioInput(c);
    assert.equal(c.fixtureSha256, intendedHashes.get(c.id), c.id);
    assert.equal(digest(encoded), c.fixtureSha256, c.id);
    assert.ok(verifyScenarioInput(c, Buffer.from(encoded)).equals(encoded));
    assert.equal(c.fixture.entry, /-initial-default$|^default-/.test(c.id) ? 'default' : 'first', c.id);
    const qcomAbsent = c.id.startsWith('config-precedence-') || ['missing-file-no-host-fallback', 'boot-dtb-4-hypothetical-force-normal-view'].includes(c.id);
    assert.equal(Object.hasOwn(c.fixture.files, '/fstab.qcom'), !qcomAbsent, c.id);
    let cmdline = 'androidboot.hardware=qcom';
    if (c.id.startsWith('boot-dtb-')) cmdline = report.ramdisk.headerCmdline + (c.id.endsWith('force-normal-view') ? ' androidboot.force_normal_boot=1' : '');
    else if (c.id.startsWith('suffix-prefix-')) cmdline = 'androidboot.fstab_suffix=suffix androidboot.hardware=qcom androidboot.hardware.platform=platform';
    else if (c.id === 'missing-suffix-files-fall-through-to-hardware-before-platform') cmdline = 'androidboot.fstab_suffix=missing androidboot.hardware=qcom androidboot.hardware.platform=platform';
    else if (c.id.startsWith('config-precedence-')) cmdline = c.id.endsWith('platform') ? 'androidboot.hardware.platform=platform' : 'androidboot.hardware=cmdline';
    else if (c.id === 'explicit-cmdline-android-dt-directory-override') cmdline += ' androidboot.android_dt_dir=/mock/android';
    else if (c.id === 'slotselect-_a') cmdline += ' androidboot.slot_suffix=_a';
    assert.equal(c.fixture.files['/proc/cmdline'], cmdline, c.id);
    assert.throws(() => { c.fixture.entry = 'mutated'; });
    const changed = Buffer.from(encoded); changed[changed.length - 1] ^= 1;
    assert.throws(() => verifyScenarioInput(c, changed), c.id);
    const stale = structuredClone(c); stale.fixture.files['/proc/cmdline'] += ' altered';
    assert.throws(() => verifyScenarioInput(stale), c.id);
    reproductions.scenarioSnapshots.push({ id: c.id, entry: c.fixture.entry, fallbackFileVisible: !qcomAbsent,
      cmdline, fixtureSha256: digest(encoded), recordedHashMatches: true, distinctIdentity: true });
  }
});
test('actual completed DT report authenticates before evidence; scenarios retain all conditional boundaries', { skip: !reportFile }, () => {
  const bytes = fs.readFileSync(reportFile), report = authenticateDtReport(bytes, pins.report);
  assert.throws(() => authenticateDtReport(Buffer.concat([bytes, Buffer.from('\n')]), pins.report));
  const changed = JSON.parse(bytes); changed.actualFstabSelectionKnown = true;
  const changedBytes = Buffer.from(JSON.stringify(changed));
  assert.throws(() => authenticateDtReport(changedBytes, { ...pins.report, ...pin(changedBytes) }));
  // Full real inventories are deliberately not downloaded here. Synthetic bounded rows test the serializer only.
  const bound = report.trees.filter(t => t.id.startsWith('boot-dtb-')).map(t => ({ fixture: t.id === 'boot-dtb-4' ? emptyFixture() : syntheticDt(),
    binding: { tree: t.id, inventory: t.inventory, treeSha256: t.sha256 } }));
  const cases = makeCases(report, bound);
  assert.ok(cases.length > 45);
  for (const id of ['required-dev-absent', 'required-type-absent', 'required-mnt_flags-absent', 'required-fsmgr_flags-absent',
    'fstab-status-absent', 'fstab-status-ok', 'fstab-status-okay', 'fstab-status-disabled', 'child-status-disabled',
    'config-precedence-dt', 'config-precedence-property', 'config-precedence-cmdline', 'config-precedence-platform',
    'recovery-presence-selects-recovery-fstab', 'skip-exact-path-pre', 'skip-exact-path-post',
    'boot-dtb-4-hypothetical-force-normal-view']) assert.ok(cases.some(c => c.id === id), id);
  assert.equal(cases.find(c => c.id === 'skip-exact-path-pre').fixture.files[SKIP_PATH], '/system\n');
  assert.equal(cases.find(c => c.id === 'boot-dtb-0-initial-first').expected.mounts.join(','), '/vendor');
  assert.equal(cases.find(c => c.id === 'boot-dtb-4-initial-first').expected.mounts.length, 6);
});
