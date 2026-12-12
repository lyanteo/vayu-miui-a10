import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { contractGates, requireContractEnvironment, readContractText, authenticateContractReports,
  attestContractSources, attestContractTrees, bindContractEvidence, validateContractPlan, contractBlockers,
  runContractAudit } from '../scripts/recovery-install-contract.mjs';
import * as contract from '../scripts/recovery-install-contract.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pins = JSON.parse(fs.readFileSync(path.join(project, 'compat/recovery-install-contract/pins.json')));
const plan = () => JSON.parse(fs.readFileSync(path.join(project, 'compat/recovery-install-contract/candidate-plan.json')));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const root = process.platform === 'android' ? '/data/data/com.termux/files/usr/tmp/opencode' : fs.realpathSync(os.tmpdir());
const temporary = () => fs.mkdtempSync(path.join(root, 'recovery-install-contract-test-'));
const evidenceFixture = () => {
  const p = plan();
  return { recovery: p.recovery, group: p.group, images: p.images };
};

test('contract binds a complete five-image metadata proposal without installation acceptance', () => {
  const result = validateContractPlan(plan(), evidenceFixture(), pins);
  assert.equal(result.wellFormed, true);
  assert.equal(result.acceptedForInstallation, false);
  assert.ok(Object.values(contractGates()).every(value => value === false));
});

test('raw source identities bind exact immutable commits and trees independently of image attestation', () => {
  for (const source of pins.sources) {
    assert.match(source.sha256, /^[a-f0-9]{64}$/);
    assert.match(pins.trees[source.tree].revision, /^[a-f0-9]{40}$/);
    assert.match(pins.trees[source.tree].tree, /^[a-f0-9]{40}$/);
    assert.ok(source.bytes > 0 && source.bytes <= 256 * 1024);
  }
  assert.equal(pins.sources.find(p => p.id === 'teamwin-dynamic').sha256, pins.sources.find(p => p.id === 'aosp-dynamic').sha256);
  assert.notEqual(pins.trees.teamwinRecovery.tree, pins.trees.aospRecovery.tree);
});

test('contract rejects swapped signed/raw hashes and stale sizes even when numeric capacity still fits', () => {
  for (const mutate of [
    p => { p.images[0].sha256 = '1cff58fbf6e43b4aab8315baeabd3e8a01ffe1421c6b638d2e9e272f9e86689a'; },
    p => { p.images[0].bytes = 4429185024; },
    p => { p.images.reverse(); }, p => { p.images[4] = p.images[0]; },
    p => { p.images[0].fsType = 'f2fs'; }, p => { p.images[0].file = '/dev/block/by-name/system'; },
    p => { p.evidence.candidate = p.evidence.allocation; }, p => { p.recovery.imageSha256 = '0'.repeat(64); },
    p => { p.images.push({ name: 'boot', file: 'boot.img' }); },
  ]) {
    const changed = plan(); mutate(changed);
    const result = validateContractPlan(changed, evidenceFixture(), pins);
    assert.equal(result.wellFormed, false); assert.equal(result.acceptedForInstallation, false);
  }
});

test('device-writer fallback slot defaults and executable updater options are outside the file model', () => {
  for (const mutate of [
    p => { p.model.deviceFallback = true; }, p => { p.model.import = 'MetadataBuilder::New(PartitionOpener(), super, 0)'; },
    p => { p.model.slots = 'current-slot-or-zero'; }, p => { p.model.writer = 'UpdatePartitionTable'; },
    p => { p.model.payloadWrites = true; }, p => { p.model.updaterExecution = true; },
    p => { p.model.mapping = 'device-mapper'; }, p => { p.model.flashPartitionTable = true; },
    p => { p.model.extra = '/dev/block/by-name/super'; },
  ]) {
    const changed = plan(); mutate(changed);
    assert.ok(validateContractPlan(changed, evidenceFixture(), pins).issues.some(i => i.id === 'file-model-boundary'));
  }
});

test('operation replay contract keeps readonly attributes order and exact total allocation', () => {
  for (const mutate of [
    p => { p.operations[2].attributes = []; }, p => { p.operations[7].bytes -= 4096; },
    p => { p.operations.shift(); }, p => { p.operations.push({ op: 'move', name: 'system', group: 'other' }); },
    p => { [p.operations[1], p.operations[2]] = [p.operations[2], p.operations[1]]; },
    p => { p.operations[1].maximumBytes = 9126805504; },
  ]) {
    const changed = plan(); mutate(changed);
    assert.ok(validateContractPlan(changed, evidenceFixture(), pins).issues.some(i => i.id === 'operation-sequence'));
  }
});

test('readiness claims are evidence obligations and a well formed plan cannot approve itself', () => {
  for (const key of Object.keys(plan().claims)) {
    const changed = plan(); changed.claims[key] = true;
    assert.ok(validateContractPlan(changed, evidenceFixture(), pins).issues.some(i => i.id === 'unsupported-readiness-claim'));
  }
  const changed = plan(); changed.installable = true;
  assert.ok(validateContractPlan(changed, evidenceFixture(), pins).issues.some(i => i.id === 'plan-shape'));
  const actual = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  assert.equal(actual.readyToPackage, false);
  const blockers = contractBlockers(actual);
  assert.ok(blockers.some(i => i.id === 'project-not-ready'));
  assert.ok(blockers.some(i => i.id === 'active-recovery-unknown'));
  assert.ok(blockers.some(i => i.id === 'installation-outside-capability'));
  assert.equal(validateContractPlan(actual, evidenceFixture(), pins).acceptedForInstallation, false);
  assert.equal(validateContractPlan(actual, evidenceFixture(), pins).wellFormed, false);
});

test('stock geometry blocker consumes canonical binding while missing false and legacy-only evidence stay blocked', () => {
  const fixture = { stockLiblpGeometryAudit: { stockMetadataGeometryKnown: true, selectedRecoveryOtaGeometryLinked: true } };
  assert.equal(contractBlockers(fixture).some(row => row.id === 'stock-geometry-unreviewed'), false);
  for (const stock of [{ stockMetadataGeometryKnown: true },
    { stockMetadataGeometryKnown: true, selectedRecoveryOtaGeometryLinked: false, selectedOtaBindingValidated: true },
    { stockMetadataGeometryKnown: false, selectedRecoveryOtaGeometryLinked: true },
    { stockMetadataGeometryKnown: true, selectedOtaBindingValidated: true },
    { stockMetadataGeometryKnown: true, selectedRecoveryOtaGeometryLinked: 'true' }]) {
    assert.equal(contractBlockers({ stockLiblpGeometryAudit: stock }).some(row => row.id === 'stock-geometry-unreviewed'), true);
  }
  assert.ok(contractBlockers(fixture).some(row => row.id === 'project-not-ready'));
  assert.ok(Object.values(contractGates()).every(value => value === false));
});

test('geometry run provenance reads canonical latestAttempt strings without inventing an active run or accepting malformed IDs', () => {
  const actual = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  assert.equal(contract.geometryRunReference(actual), '48694509159');
  for (const latestAttempt of [undefined, null, 48694509159, '', '0', '-1', '1.5', '1e3', ' 42', '42\n', {}]) {
    assert.equal(contract.geometryRunReference({ stockLiblpGeometryAudit: { latestAttempt, activeAttempt: { run: '123' } } }), 'not-declared');
  }
  assert.equal(contract.geometryRunReference({}), 'not-declared');
});

test('source or report authentication never accepts arbitrarily serialized claims', () => {
  const sourcePin = { id: 'sample', bytes: 4, sha256: hash('one\n'), tree: 'aospCore', path: 'sample', attestations: [{ line: 1, text: 'one' }] };
  const minimal = { trees: pins.trees, sources: [sourcePin] };
  assert.throws(() => attestContractSources(minimal, { sample: Buffer.from('two\n') }), /Pinned raw source/);
  assert.throws(() => authenticateContractReports(pins, Object.fromEntries(pins.reports.map(p => [p.id, Buffer.from('{}')]))), /Pinned report/);
});

test('ordinary text reader rejects traversal aliases symlinks hardlinks oversized files and binaries', () => {
  const dir = temporary();
  try {
    const input = path.join(dir, 'input.json'); fs.writeFileSync(input, '{}\n');
    assert.equal(readContractText(input).toString(), '{}\n');
    fs.symlinkSync(input, path.join(dir, 'link.json'));
    assert.throws(() => readContractText(path.join(dir, 'link.json')), /without symlink/);
    fs.mkdirSync(path.join(dir, 'nested')); fs.symlinkSync(path.join(dir, 'nested'), path.join(dir, 'alias'));
    fs.writeFileSync(path.join(dir, 'nested/source.txt'), 'text');
    assert.throws(() => readContractText(path.join(dir, 'alias/source.txt')), /without symlink/);
    fs.linkSync(input, path.join(dir, 'hard.json'));
    assert.throws(() => readContractText(input), /independent/);
    fs.writeFileSync(path.join(dir, 'binary.json'), Buffer.from([0x7f, 0, 0x45, 0x4c, 0x46]));
    assert.throws(() => readContractText(path.join(dir, 'binary.json')), /binary inputs/);
    fs.writeFileSync(path.join(dir, 'large.txt'), Buffer.alloc(128 * 1024 + 1, 0x61));
    assert.throws(() => readContractText(path.join(dir, 'large.txt')), /Bounded/);
    assert.throws(() => readContractText('/dev/null'), /non-device/);
    assert.throws(() => readContractText(`${dir}/nested/../input.json`), /Canonical/);
    assert.throws(() => readContractText(dir), /Ordinary text/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('Actions repository hosted environment and temp guard run before source or output operations', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_TEMP: root };
  assert.equal(requireContractEnvironment(env, 'linux'), root);
  for (const bad of [{ ...env, GITHUB_REPOSITORY: 'other/repo' }, { ...env, RUNNER_ENVIRONMENT: 'self-hosted' },
    { ...env, GITHUB_ACTIONS: 'false' }, { ...env, RUNNER_OS: 'Windows' }, {}]) {
    if (!Object.keys(bad).length) bad.GITHUB_ACTIONS = 'true';
    assert.throws(() => requireContractEnvironment(bad, 'linux'), /Exact lyanteo/);
  }
  assert.throws(() => requireContractEnvironment(env, 'android'), /Exact lyanteo/);
  const output = path.join(root, `recovery-install-contract-never-created-${process.pid}`);
  assert.throws(() => runContractAudit({ output }, { ...env, GITHUB_REPOSITORY: 'other/repo' }, 'linux'), /Exact lyanteo/);
  assert.equal(fs.existsSync(output), false);
});

test('missing inputs produce a bounded error report and closed gates in the exclusive output directory', () => {
  const dir = temporary(), output = `${dir}-report`;
  try {
    const result = runContractAudit({ reportsRoot: dir, sourcesRoot: dir, output }, {}, process.platform);
    assert.equal(result.exitCode, 1); assert.equal(result.report.status, 'audit-incomplete');
    assert.ok(result.report.errors.length); assert.equal(result.report.acceptedForInstallation, false);
    assert.ok(Object.values(JSON.parse(fs.readFileSync(path.join(output, 'recovery-install-contract.json'))).gates).every(v => v === false));
    assert.match(fs.readFileSync(path.join(output, 'summary.md'), 'utf8'), /audit-incomplete/);
    assert.ok(fs.statSync(path.join(output, 'recovery-install-contract.json')).size < 128 * 1024);
    assert.throws(() => runContractAudit({ reportsRoot: dir, sourcesRoot: dir, output }, {}, process.platform), /EEXIST/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(output, { recursive: true, force: true }); }
});

const reportsRoot = process.env.RECOVERY_INSTALL_CONTRACT_REPORT_ROOT;
const sourcesRoot = process.env.RECOVERY_INSTALL_CONTRACT_SOURCE_ROOT;
const actual = () => {
  const supplied = Object.fromEntries(pins.reports.map(p => [p.id, fs.readFileSync(path.join(reportsRoot, `vayu-reports-${p.run}`, p.file))]));
  const sources = Object.fromEntries(pins.sources.map(p => [p.id, fs.readFileSync(path.join(sourcesRoot, `${p.id}.txt`))]));
  const commits = Object.fromEntries(pins.commitEvidence.map(p => [p.tree, fs.readFileSync(path.join(sourcesRoot, p.file))]));
  return { reports: authenticateContractReports(pins, supplied), sources, supplied, commits };
};

test('actual reports source trees and precise attestations bind five signed candidates and raw prefixes',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const fixture = actual(), observations = attestContractSources(pins, fixture.sources);
    assert.equal(attestContractTrees(pins, fixture.commits).length, 4);
    assert.throws(() => attestContractTrees(pins, { ...fixture.commits, aospCore: Buffer.from('{}') }), /Pinned public commit/);
    const evidence = bindContractEvidence(fixture.reports, pins);
    assert.equal(observations.length, 12);
    assert.equal(evidence.logicalBytes, 7488376832);
    assert.equal(evidence.images.find(i => i.name === 'vendor').filesystemBytes, 1585115136);
    assert.equal(evidence.images.find(i => i.name === 'vendor').bytes, 1610612736);
    assert.equal(evidence.images.find(i => i.name === 'odm').filesystemBytes, 1073152);
    assert.ok(evidence.images.every(i => i.payloadVerifiedByThisAudit === false));
    assert.equal(validateContractPlan(plan(), evidence, pins).wellFormed, true);
    for (const mutate of [r => { r.candidate.images.find(i => i.name === 'system').bytes -= 4096; },
      r => { r.candidate.preservedPayloads.find(i => i.name === 'vendor').sha256 = '0'.repeat(64); },
      r => { r.recovery.binary.image.sourceRevisionAttested = true; },
      r => { r.allocation.firstStage.logical[0].fsType = 'f2fs'; },
      r => { r.candidate.sourceIntegrity.find(i => i.input.endsWith('/odm.img')).unchanged = false; },
    ]) {
      const changed = structuredClone(fixture.reports); mutate(changed);
      assert.throws(() => bindContractEvidence(changed, pins));
    }
    const changed = { ...fixture.supplied, recovery: Buffer.concat([fixture.supplied.recovery, Buffer.from('\n')]) };
    assert.throws(() => authenticateContractReports(pins, changed), /Pinned report/);
  });

test('actual CLI reads no image or binary and reports success only for static bindings with installation blocked',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const dir = temporary(), output = `${dir}-cli`;
    try {
      const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GITHUB_') && !key.startsWith('RUNNER_')));
      const result = spawnSync(process.execPath, ['scripts/recovery-install-contract.mjs', '--reports-root', reportsRoot,
        '--sources-root', sourcesRoot, '--output', output], { cwd: project, env, encoding: 'utf8', timeout: 30000 });
      assert.equal(result.status, 0, result.stderr);
      const report = JSON.parse(fs.readFileSync(path.join(output, 'recovery-install-contract.json')));
      assert.equal(report.status, 'static-contract-bound-installation-blocked');
      assert.equal(report.inputsRehashed, true); assert.equal(report.imageBytesRead, 0);
      assert.equal(report.nativeProgramsExecuted, 0); assert.equal(report.acceptedForInstallation, false);
      assert.ok(report.trackedInputs.every(i => i.unchanged && /\.(?:mjs|json|txt)$/.test(i.file)));
      assert.equal(report.contract.wellFormed, true);
      assert.ok(report.blockers.some(i => i.id === 'project-not-ready'));
      assert.ok(Object.values(report.gates).every(v => v === false));
      assert.deepEqual(fs.readdirSync(output).sort(), ['recovery-install-contract.json', 'summary.md']);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(output, { recursive: true, force: true }); }
  });

test('input rehash failure remains incomplete independently of the output fault controls',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const dir = temporary(), output = `${dir}-fault`;
    const originalRead = fs.readSync;
    let sourceRead = 0;
    try {
      // Do not alter real source bytes. Simulate a changed second read instead.
      fs.readSync = function(fd, buffer, offset, length, position) {
        const n = originalRead(fd, buffer, offset, length, position);
        if (buffer.length === pins.sources[0].bytes && ++sourceRead === 2 && n) buffer[0] ^= 1;
        return n;
      };
      syncBuiltinESMExports();
      const result = runContractAudit({ reportsRoot, sourcesRoot, output }, {}, process.platform);
      assert.equal(result.exitCode, 1); assert.equal(result.report.status, 'audit-incomplete');
      assert.ok(result.report.errors.some(i => i.stage === 'input-rehash'));
      assert.equal(result.report.errors.some(i => i.stage.startsWith('output-')), false);
      assert.equal(JSON.parse(fs.readFileSync(path.join(output, 'recovery-install-contract.json'))).status, 'audit-incomplete');
      assert.match(fs.readFileSync(path.join(output, 'summary.md'), 'utf8'), /audit-incomplete/);
    } finally {
      fs.readSync = originalRead; syncBuiltinESMExports();
      fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(output, { recursive: true, force: true });
    }
  });

// These controls enter runContractAudit with the real, clean source/report inputs.
// Faults apply only at the production output filesystem boundary, after successful
// binding and input rehash. All writes/renames/removals are observed, including retries.
function outputFaultControl(hooks = {}) {
  const dir = temporary(), output = `${dir}-output`, victim = path.join(dir, 'unrelated.txt');
  const original = { openSync: fs.openSync, closeSync: fs.closeSync, writeFileSync: fs.writeFileSync,
    renameSync: fs.renameSync, unlinkSync: fs.unlinkSync, stringify: JSON.stringify };
  const marker = 'External ordinary text must remain unchanged\n';
  original.writeFileSync(victim, marker, { flag: 'wx', mode: 0o600 });
  const context = { dir, output, victim, marker, report: path.join(output, 'recovery-install-contract.json'),
    summary: path.join(output, 'summary.md'), original, writes: [], commits: [], opens: [], unlinks: [],
    actorDescriptors: [], alterations: [], clean: false };
  const descriptors = new Map(), counts = {};
  const saved = {};
  try {
    fs.openSync = function(file, flags, mode) {
      const name = typeof file === 'string' && path.dirname(file) === output
        ? path.basename(file).match(/^\.(recovery-install-contract\.json|summary\.md)\.\d+\.tmp$/)?.[1] : null;
      if (name) {
        for (const flag of ['O_CREAT', 'O_EXCL', 'O_NOFOLLOW', 'O_WRONLY']) assert.ok(flags & fs.constants[flag], `Every output attempt requires ${flag}`);
        context.opens.push({ file, name, flags });
      }
      const next = () => original.openSync(file, flags, mode);
      const descriptor = name && hooks.open ? hooks.open({ file, name, flags, mode }, next, context) : next();
      if (name) descriptors.set(descriptor, { file, name });
      return descriptor;
    };
    fs.closeSync = function(descriptor) {
      const value = original.closeSync(descriptor); descriptors.delete(descriptor); return value;
    };
    fs.writeFileSync = function(file, bytes, options) {
      assert.ok(typeof file !== 'string' || path.dirname(file) !== output, 'Output writes must use exclusive no-follow descriptors');
      const entry = descriptors.get(file);
      if (!entry) return original.writeFileSync(file, bytes, options);
      assert.ok(Buffer.byteLength(bytes) > 0 && Buffer.byteLength(bytes) <= 128 * 1024, 'Initial and retry byte caps apply');
      const event = { ...entry, number: counts[entry.name] = (counts[entry.name] ?? 0) + 1, bytes };
      context.writes.push({ name: event.name, number: event.number, bytes: Buffer.byteLength(bytes) });
      if (entry.name.endsWith('.json') && event.number === 1) {
        const clean = JSON.parse(bytes);
        assert.equal(clean.status, 'static-contract-bound-installation-blocked');
        assert.deepEqual(clean.errors, []); assert.equal(clean.inputsRehashed, true);
        assert.equal(clean.contract.wellFormed, true); context.clean = true;
      }
      const next = () => original.writeFileSync(file, bytes, options);
      return hooks.write ? hooks.write(event, next, context) : next();
    };
    fs.renameSync = function(from, to) {
      const next = () => original.renameSync(from, to);
      if (path.dirname(to) !== output) return next();
      const name = path.basename(to), number = context.commits.filter(item => item.name === name).length + 1;
      context.commits.push({ name, number });
      return hooks.rename ? hooks.rename({ from, to, name, number }, next, context) : next();
    };
    fs.unlinkSync = function(file) {
      const next = () => original.unlinkSync(file);
      if (path.dirname(file) === output) context.unlinks.push(file);
      return path.dirname(file) === output && hooks.unlink ? hooks.unlink(file, next, context) : next();
    };
    JSON.stringify = function(value, ...args) {
      const next = () => original.stringify(value, ...args);
      return hooks.stringify ? hooks.stringify(value, next, context) : next();
    };
    syncBuiltinESMExports();
    const result = runContractAudit({ reportsRoot, sourcesRoot, output }, {}, process.platform);
    assert.equal(context.clean, true, 'Every output fault scenario must start with clean passing evidence');
    assert.equal(result.report.inputsRehashed, true);
    assert.equal(result.report.errors.some(error => !error.stage.startsWith('output-')), false);
    assert.equal(result.report.acceptedForInstallation, false);
    assert.ok(Object.values(result.report.gates).every(value => value === false));
    assert.equal(fs.readFileSync(victim, 'utf8'), marker, 'An external link target must never be overwritten');
    for (const name of fs.readdirSync(output)) {
      const file = path.join(output, name), stat = fs.lstatSync(file);
      saved[name] = { symbolicLink: stat.isSymbolicLink(), nlink: stat.nlink,
        bytes: stat.isFile() && stat.nlink === 1 ? fs.readFileSync(file) : null };
    }
    return { result, saved, context };
  } finally {
    for (const key of ['openSync', 'closeSync', 'writeFileSync', 'renameSync', 'unlinkSync']) fs[key] = original[key];
    JSON.stringify = original.stringify; syncBuiltinESMExports();
    for (const descriptor of context.actorDescriptors) fs.closeSync(descriptor);
    fs.rmSync(output, { recursive: true, force: true }); fs.rmSync(dir, { recursive: true, force: true });
  }
}

function blockedOutputs(control) {
  const { result, saved } = control;
  assert.equal(result.exitCode, 1); assert.equal(result.report.status, 'audit-incomplete');
  if (saved['recovery-install-contract.json']?.bytes) {
    const report = JSON.parse(saved['recovery-install-contract.json'].bytes);
    assert.equal(report.status, 'audit-incomplete'); assert.ok(report.errors.length > 0);
  }
  if (saved['summary.md']?.bytes) assert.match(saved['summary.md'].bytes.toString(), /Status: audit-incomplete/);
  assert.ok(result.attempts.every(attempt => [1, 2].includes(attempt.attempt)));
  assert.equal(result.outputDiagnostics.length, 1);
  assert.ok(Buffer.byteLength(result.outputDiagnostics[0]) <= 8192);
  const diagnostic = JSON.parse(result.outputDiagnostics[0]);
  assert.equal(diagnostic.status, 'audit-incomplete'); assert.equal(diagnostic.installationAccepted, false);
  return diagnostic;
}

function alterEarlierOutput(context, name, substitution) {
  const filename = path.join(context.output, name), initial = fs.lstatSync(filename);
  const originalBytes = fs.readFileSync(filename);
  // Hold the old ordinary inode only as a test fixture, so a replacement cannot
  // accidentally reuse it and hide whether the production identity guard ran.
  context.actorDescriptors.push(context.original.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW));
  let replacementBytes = null;
  if (substitution === 'in-place-corrupt') {
    replacementBytes = Buffer.from(originalBytes); replacementBytes[0] ^= 1;
    context.original.writeFileSync(filename, replacementBytes);
    assert.equal(fs.lstatSync(filename).ino, initial.ino);
    assert.equal(fs.statSync(filename).size, originalBytes.length);
  } else {
    context.original.unlinkSync(filename);
    if (substitution === 'symlink') fs.symlinkSync(context.victim, filename);
    else if (substitution === 'hardlink') fs.linkSync(context.victim, filename);
    else if (substitution === 'ordinary-corrupt' || substitution === 'ordinary-identical') {
      replacementBytes = substitution === 'ordinary-identical' ? originalBytes : Buffer.from('Unowned corrupt ordinary output\n');
      context.original.writeFileSync(filename, replacementBytes, { flag: 'wx', mode: 0o600 });
      assert.notEqual(fs.lstatSync(filename).ino, initial.ino);
    } else assert.equal(substitution, 'missing');
  }
  const alteration = { name, substitution, originalSha256: hash(originalBytes), replacementBytes };
  context.alterations.push(alteration);
  return alteration;
}

test('clean output pair is checked against both confirmed digests after the later commit',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const control = outputFaultControl();
    assert.equal(control.result.exitCode, 0); assert.deepEqual(control.result.report.errors, []);
    assert.deepEqual(control.result.outputDiagnostics, []);
    assert.equal(control.result.pairChecks.length, 1); assert.equal(control.result.pairChecks[0].complete, true);
    for (const file of control.result.pairChecks[0].files) {
      assert.equal(file.confirmed, true);
      assert.equal(file.expectedSha256, hash(control.saved[file.file].bytes));
      assert.equal(control.saved[file.file].nlink, 1);
    }
  });

for (const phase of ['initial', 'retry']) {
  for (const substitution of ['missing', 'ordinary-corrupt', 'ordinary-identical', 'in-place-corrupt', 'symlink', 'hardlink']) {
    test(`clean ${phase} pair rejects earlier output ${substitution} during the later commit without an interference exception`,
      { skip: !reportsRoot || !sourcesRoot }, () => {
        let interferenceReturnedNormally = false;
        const target = phase === 'initial' ? 'recovery-install-contract.json' : 'summary.md';
        const control = outputFaultControl({
          write(event, next) {
            const value = next();
            // A separate write failure enters the bounded retry order. The R3
            // interference below itself returns normally in both orders.
            if (phase === 'retry' && event.name === 'summary.md' && event.number === 1) throw new Error('Enter the reversed retry order');
            return value;
          },
          rename(event, next, context) {
            const value = next();
            if ((phase === 'initial' && event.name === 'summary.md' && event.number === 1)
              || (phase === 'retry' && event.name === 'recovery-install-contract.json' && event.number === 2)) {
              alterEarlierOutput(context, target, substitution);
              interferenceReturnedNormally = true;
            }
            return value;
          },
        });
        const { result, saved, context } = control;
        assert.equal(interferenceReturnedNormally, true); assert.equal(context.alterations.length, 1);
        assert.equal(result.exitCode, 1); assert.equal(result.report.status, 'audit-incomplete');
        const checked = result.pairChecks[phase === 'initial' ? 0 : 1];
        assert.equal(checked.complete, false);
        const failed = checked.files.find(file => file.file === target);
        assert.equal(failed.confirmed, false);
        assert.equal(failed.expectedSha256, context.alterations[0].originalSha256);
        assert.ok(result.report.errors.some(error => error.stage === 'output-pair-validation' && error.message.includes(target)));
        assert.equal(result.outputDiagnostics.length, 1);
        assert.ok(Buffer.byteLength(result.outputDiagnostics[0]) <= 8192);
        const diagnostic = JSON.parse(result.outputDiagnostics[0]);
        assert.ok(diagnostic.pairChecks.some(pair => !pair.complete && pair.files.some(file => file.file === target && !file.confirmed)));
        assert.ok(result.attempts.length <= 4); assert.ok(result.pairChecks.length <= 2);
        if (substitution.startsWith('ordinary-')) {
          assert.ok(saved[target].bytes.equals(context.alterations[0].replacementBytes), 'Unowned replacement bytes must remain untouched');
          assert.equal(context.unlinks.includes(path.join(context.output, target)), false);
        } else if (substitution === 'symlink' || substitution === 'hardlink') {
          assert.ok(substitution === 'symlink' ? saved[target].symbolicLink : saved[target].nlink === 2);
          assert.equal(context.unlinks.includes(path.join(context.output, target)), false);
        } else if (phase === 'initial') {
          // Repairing the file pair cannot erase the first observed failure.
          assert.equal(result.pairChecks[1].complete, true); assert.deepEqual(result.exhausted, []);
        } else {
          assert.ok(result.exhausted.includes(target)); assert.equal(saved[target], undefined);
        }
      });
  }
}

test('interference in both later commits exhausts the fixed budget without any injected filesystem exception',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const control = outputFaultControl({ rename(event, next, context) {
      const value = next();
      if (event.name === 'summary.md' && event.number === 1) alterEarlierOutput(context, 'recovery-install-contract.json', 'missing');
      if (event.name === 'recovery-install-contract.json' && event.number === 2) alterEarlierOutput(context, 'summary.md', 'missing');
      return value;
    } });
    const diagnostic = blockedOutputs(control);
    assert.equal(control.context.alterations.length, 2);
    assert.equal(control.result.attempts.length, 4); assert.equal(control.result.pairChecks.length, 2);
    assert.ok(control.result.pairChecks.every(pair => !pair.complete));
    assert.equal(control.result.report.errors.some(error => error.stage === 'output-write'), false);
    assert.deepEqual(diagnostic.exhausted, ['summary.md']);
  });

for (const name of ['recovery-install-contract.json', 'summary.md']) {
  for (const point of ['before-write', 'write-then-throw', 'commit-then-throw']) {
    test(`clean production output failure in ${name} at ${point} stays sticky after both independent retries`,
      { skip: !reportsRoot || !sourcesRoot }, () => {
        const hooks = point !== 'commit-then-throw' ? { write(event, next) {
          if (event.name === name && event.number === 1) {
            if (point === 'write-then-throw') next();
            throw new Error('Isolated initial output failure');
          }
          return next();
        } } : { rename(event, next) {
          const value = next();
          if (event.name === name && event.number === 1) throw new Error('Output committed then threw');
          return value;
        } };
        const control = outputFaultControl(hooks);
        blockedOutputs(control);
        assert.deepEqual(control.result.attempts.map(a => [a.file, a.attempt]), [
          ['recovery-install-contract.json', 1], ['summary.md', 1], ['summary.md', 2], ['recovery-install-contract.json', 2] ]);
        assert.deepEqual(control.result.exhausted, []);
        assert.deepEqual(Object.keys(control.saved).sort(), ['recovery-install-contract.json', 'summary.md']);
      });
  }
}

for (const retryFailure of ['before-write', 'commit-then-throw']) {
  test(`clean summary commit-then-throw plus exhausted report ${retryFailure} removes initial and unconfirmed JSON`,
    { skip: !reportsRoot || !sourcesRoot }, () => {
      const control = outputFaultControl({
        rename(event, next) {
          const value = next();
          if ((event.name === 'summary.md' && event.number === 1)
            || (retryFailure === 'commit-then-throw' && event.name.endsWith('.json') && event.number === 2)) {
            throw new Error('Output committed then threw');
          }
          return value;
        },
        write(event, next) {
          if (retryFailure === 'before-write' && event.name.endsWith('.json') && event.number === 2) throw new Error('Blocked report retry exhausted');
          return next();
        },
      });
      const diagnostic = blockedOutputs(control);
      assert.equal(control.saved['recovery-install-contract.json'], undefined);
      assert.deepEqual(control.result.exhausted, ['recovery-install-contract.json']);
      assert.ok(diagnostic.errors.some(error => error.stage === 'output-exhausted'));
      assert.equal(Object.keys(control.saved).some(name => name.endsWith('.tmp')), false);
    });
}

test('both clean output writers can exhaust without preventing the other independent attempts or retaining success',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const control = outputFaultControl({ write() { throw new Error('All bounded output writes fail'); } });
    blockedOutputs(control);
    assert.deepEqual(Object.keys(control.saved), []);
    assert.equal(control.result.attempts.length, 4);
    assert.deepEqual(control.result.exhausted.sort(), ['recovery-install-contract.json', 'summary.md']);
  });

for (const link of ['symlink', 'hardlink']) {
  for (const destination of ['report', 'summary']) {
    test(`clean output ${destination} ${link} substitution preserves external bytes on initial and retry paths`,
      { skip: !reportsRoot || !sourcesRoot }, () => {
        let substituted = false;
        const control = outputFaultControl({ rename(event, next, context) {
          const value = next();
          const trigger = destination === 'report' ? 'summary.md' : 'recovery-install-contract.json';
          if (event.name === trigger && event.number === 1) {
            const target = context[destination];
            if (fs.existsSync(target)) context.original.unlinkSync(target);
            if (link === 'symlink') fs.symlinkSync(context.victim, target);
            else fs.linkSync(context.victim, target);
            substituted = true;
            throw new Error('Final output substituted with an external link after commit');
          }
          return value;
        } });
        const diagnostic = blockedOutputs(control);
        assert.equal(substituted, true);
        assert.ok(control.result.report.errors.some(error => /Refused substituted/.test(error.message)));
        assert.ok(diagnostic.cleanup.some(item => item.removed === false));
        const retained = control.saved[destination === 'report' ? 'recovery-install-contract.json' : 'summary.md'];
        assert.ok(link === 'symlink' ? retained.symbolicLink : retained.nlink === 2);
      });
  }
}

for (const link of ['symlink', 'hardlink']) {
  for (const destination of ['report', 'summary']) {
    test(`clean retry-boundary ${destination} ${link} substitution is rechecked before final replacement`,
      { skip: !reportsRoot || !sourcesRoot }, () => {
        let substituted = false;
        const control = outputFaultControl({
          rename(event, next) {
            const value = next();
            if (event.name === 'summary.md' && event.number === 1) throw new Error('Initial summary committed then threw');
            return value;
          },
          open(event, next, context) {
            if (event.name === 'summary.md' && context.opens.filter(item => item.name === event.name).length === 2) {
              assert.equal(fs.existsSync(context[destination]), false, 'Initial outputs must be invalidated before retries');
              if (link === 'symlink') fs.symlinkSync(context.victim, context[destination]);
              else fs.linkSync(context.victim, context[destination]);
              substituted = true;
            }
            return next();
          },
        });
        blockedOutputs(control);
        assert.equal(substituted, true);
        assert.ok(control.result.report.errors.some(error => /Refused substituted/.test(error.message)));
        assert.ok(control.result.exhausted.includes(destination === 'report' ? 'recovery-install-contract.json' : 'summary.md'));
      });
  }
  test(`exclusive no-follow temporary creation rejects a substituted temp ${link} without changing external bytes`,
    { skip: !reportsRoot || !sourcesRoot }, () => {
      let substituted = false;
      const control = outputFaultControl({ open(event, next, context) {
        // First allow the clean JSON write, then substitute a later temporary path.
        if (event.name === 'summary.md' && !substituted) {
          if (link === 'symlink') fs.symlinkSync(context.victim, event.file);
          else fs.linkSync(context.victim, event.file);
          substituted = true;
        }
        return next();
      } });
      blockedOutputs(control);
      assert.equal(substituted, true);
      assert.ok(control.result.report.errors.some(error => /EEXIST/.test(error.message)));
    });
}

test('retry output cap is checked before opening or writing a new temporary file',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const control = outputFaultControl({
      rename(event, next) {
        const value = next();
        if (event.name === 'summary.md' && event.number === 1) throw new Error('Summary committed then threw');
        return value;
      },
      stringify(value, next) {
        if (value?.kind === 'bounded-static-prerequisite-audit' && value.status === 'audit-incomplete') return 'x'.repeat(128 * 1024 + 1);
        return next();
      },
    });
    blockedOutputs(control);
    assert.equal(control.saved['recovery-install-contract.json'], undefined);
    assert.equal(control.context.opens.filter(event => event.name.endsWith('.json')).length, 1);
    assert.ok(control.result.report.errors.some(error => /Bounded output bytes required on every attempt/.test(error.message)));
  });

test('unremovable stale success is explicitly diagnosed with exhausted writes and guarded cleanup failures',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const control = outputFaultControl({
      rename(event, next) {
        const value = next();
        if (event.name === 'summary.md' && event.number === 1) throw new Error('Summary committed then threw');
        return value;
      },
      write(event, next) {
        if (event.name.endsWith('.json') && event.number === 2) throw new Error('Blocked JSON cannot be written');
        return next();
      },
      unlink(file, next, context) {
        if (file === context.report) throw new Error('Injected own-output removal failure');
        return next();
      },
    });
    assert.equal(control.result.exitCode, 1); assert.equal(control.result.report.status, 'audit-incomplete');
    assert.equal(JSON.parse(control.saved['recovery-install-contract.json'].bytes).status, 'static-contract-bound-installation-blocked');
    assert.ok(control.result.report.errors.some(error => error.stage === 'output-cleanup' && /removal failure/.test(error.message)));
    const diagnostic = JSON.parse(control.result.outputDiagnostics[0]);
    assert.ok(Buffer.byteLength(control.result.outputDiagnostics[0]) <= 8192);
    assert.ok(diagnostic.cleanup.some(item => item.file === 'recovery-install-contract.json' && !item.removed));
    assert.ok(diagnostic.exhausted.includes('recovery-install-contract.json'));
    assert.match(diagnostic.note, /unconfirmed or stale path/);
  });

test('CLI emits a bounded explicit cleanup-failure diagnostic when stale success cannot be removed or replaced',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const dir = temporary(), output = `${dir}-cli-fault`, wrapper = path.join(dir, 'fault.mjs');
    try {
      const script = path.join(project, 'scripts/recovery-install-contract.mjs');
      fs.writeFileSync(wrapper, `import fs from 'node:fs';\nimport {syncBuiltinESMExports} from 'node:module';\nimport {pathToFileURL} from 'node:url';\n`
        + `const output=${JSON.stringify(output)}, script=${JSON.stringify(script)};\n`
        + `const rename=fs.renameSync, unlink=fs.unlinkSync; let summary=0, report=0;\n`
        + `fs.renameSync=(from,to)=>{if(to===output+'/recovery-install-contract.json'&&++report===2)throw new Error('Blocked report replacement exhausted');const result=rename(from,to);if(to===output+'/summary.md'&&++summary===1)throw new Error('Summary committed then threw');return result;};\n`
        + `fs.unlinkSync=file=>{if(file===output+'/recovery-install-contract.json')throw new Error('Own stale report removal failed');return unlink(file);};\n`
        + `syncBuiltinESMExports(); process.argv=[process.execPath,script,'--reports-root',${JSON.stringify(reportsRoot)},'--sources-root',${JSON.stringify(sourcesRoot)},'--output',output];\n`
        + `await import(pathToFileURL(script).href);\n`, { flag: 'wx' });
      const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GITHUB_') && !key.startsWith('RUNNER_')));
      const result = spawnSync(process.execPath, [wrapper], { cwd: project, env, encoding: 'utf8', timeout: 30000 });
      assert.equal(result.status, 1, result.stderr); assert.match(result.stdout, /audit-incomplete/);
      assert.ok(Buffer.byteLength(result.stderr) <= 8193);
      const diagnostic = JSON.parse(result.stderr.trim());
      assert.equal(diagnostic.status, 'audit-incomplete');
      assert.ok(diagnostic.cleanup.some(item => item.file === 'recovery-install-contract.json' && !item.removed));
      assert.ok(diagnostic.exhausted.includes('recovery-install-contract.json'));
      const retained = JSON.parse(fs.readFileSync(path.join(output, 'recovery-install-contract.json')));
      assert.equal(retained.status, 'static-contract-bound-installation-blocked');
      assert.equal(retained.acceptedForInstallation, false);
    } finally { fs.rmSync(output, { recursive: true, force: true }); fs.rmSync(dir, { recursive: true, force: true }); }
  });

test('actual CLI detects silent deletion of the earlier JSON during the later summary commit',
  { skip: !reportsRoot || !sourcesRoot }, () => {
    const dir = temporary(), output = `${dir}-pair-cli`, wrapper = path.join(dir, 'pair-fault.mjs');
    try {
      const script = path.join(project, 'scripts/recovery-install-contract.mjs');
      fs.writeFileSync(wrapper, `import fs from 'node:fs';\nimport assert from 'node:assert/strict';\nimport {syncBuiltinESMExports} from 'node:module';\nimport {pathToFileURL} from 'node:url';\n`
        + `const output=${JSON.stringify(output)}, script=${JSON.stringify(script)};\n`
        + `const rename=fs.renameSync, unlink=fs.unlinkSync; let altered=false;\n`
        + `fs.renameSync=(from,to)=>{const value=rename(from,to);if(to===output+'/summary.md'&&!altered){const report=JSON.parse(fs.readFileSync(output+'/recovery-install-contract.json'));assert.equal(report.status,'static-contract-bound-installation-blocked');assert.deepEqual(report.errors,[]);assert.equal(report.inputsRehashed,true);assert.equal(report.trackedInputs.length,28);unlink(output+'/recovery-install-contract.json');altered=true;}return value;};\n`
        + `syncBuiltinESMExports(); process.argv=[process.execPath,script,'--reports-root',${JSON.stringify(reportsRoot)},'--sources-root',${JSON.stringify(sourcesRoot)},'--output',output];\n`
        + `await import(pathToFileURL(script).href); assert.equal(altered,true);\n`, { flag: 'wx' });
      const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GITHUB_') && !key.startsWith('RUNNER_')));
      const result = spawnSync(process.execPath, [wrapper], { cwd: project, env, encoding: 'utf8', timeout: 30000 });
      assert.equal(result.status, 1, result.stderr); assert.match(result.stdout, /audit-incomplete/);
      assert.ok(Buffer.byteLength(result.stderr) <= 8193);
      const diagnostic = JSON.parse(result.stderr.trim());
      assert.equal(diagnostic.pairChecks[0].complete, false);
      assert.equal(diagnostic.pairChecks[1].complete, true);
      assert.ok(diagnostic.errors.some(error => error.stage === 'output-pair-validation'));
      const report = JSON.parse(fs.readFileSync(path.join(output, 'recovery-install-contract.json')));
      assert.equal(report.status, 'audit-incomplete');
      assert.ok(report.errors.some(error => error.stage === 'output-pair-validation'));
      assert.equal(report.acceptedForInstallation, false);
      assert.ok(Object.values(report.gates).every(value => value === false));
      assert.match(fs.readFileSync(path.join(output, 'summary.md'), 'utf8'), /Status: audit-incomplete/);
    } finally { fs.rmSync(output, { recursive: true, force: true }); fs.rmSync(dir, { recursive: true, force: true }); }
  });
