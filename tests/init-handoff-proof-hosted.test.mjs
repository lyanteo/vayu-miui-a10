import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { assertHosted, checkProjectedBytes, checkProjectedBounds, collectCodeWindow, observePointer, requireClosedPlan,
  syscallStubRelation, validateBindings, OUTPUT_MAX_BYTES } from '../scripts/init-handoff-proof-hosted.mjs';

function dataElf() {
  const bytes = Buffer.alloc(0x100);
  [0xd2801ba8, 0xd4000001, 0xd65f03c0].forEach((word, i) => bytes.writeUInt32LE(word, i * 4));
  bytes.writeBigUInt64LE(0x350fe0n, 0x80);
  return { bytes, segments: [{ type: 1, address: 0x350fe0, offset: 0, fileSize: bytes.length, memorySize: bytes.length, flags: 6 },
    { type: 0x6474e552, address: 0x351060, memorySize: 8 }],
  offsetFor: (address, length) => address >= 0x350fe0 && address + length <= 0x350fe0 + bytes.length ? address - 0x350fe0 : null,
  isCode: address => address >= 0x350fe0 && address < 0x350fec,
  relocationAt: address => address === 0x351060 ? { address, type: 1027, pointer: 0x350fe0, addend: '3477472', format: 'synthetic-rela' } : null };
}

test('local direct guard refuses before touching hosted directories', () => {
  assert.throws(() => assertHosted({}, 'android'), /Only the exact/);
  assert.equal(OUTPUT_MAX_BYTES, 1048576);
});

// Run the unchanged production ESM source in a VM with synthetic filesystem,
// process, decompression and child boundaries. No real collector is invoked.
async function productionBoundaries({ filename, proofUrl }) {
  const assert = (await import('node:assert/strict')).default;
  const fs = await import('node:fs'), path = await import('node:path'), vm = await import('node:vm');
  const { fileURLToPath, pathToFileURL } = await import('node:url');
  const proof = await import(proofUrl), source = fs.readFileSync(filename, 'utf8');
  const root = '/home/runner/work/vayu-miui-a10/vayu-miui-a10', temp = '/home/runner/work/_temp';
  const output = `${root}/init-handoff-proof-reports`, cap = 1048576;
  const good = { GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_ENVIRONMENT: 'github-hosted',
    RUNNER_OS: 'Linux', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_RUN_ID: '123', GITHUB_SHA: 'a'.repeat(40),
    GITHUB_WORKSPACE: root, RUNNER_TEMP: temp };
  async function load(options = {}) {
    const events = [], writes = [], files = new Map(), env = { ...good, ...options.env };
    const nodes = new Map(), descriptors = new Map(), commits = [], unlinks = [];
    let nextInode = 100, nextDescriptor = 10, directoryInode = 3;
    const node = (text = '', kind = 'file', nlink = 1) => ({ dev: 1, ino: ++nextInode, kind, nlink, bytes: Buffer.from(text) });
    const external = node('EXTERNAL-ALIAS-BYTES');
    const info = value => ({ dev: value.dev, ino: value.ino, nlink: value.nlink, size: value.bytes.length,
      isFile: () => value.kind === 'file', isDirectory: () => false, isSymbolicLink: () => value.kind === 'symlink' });
    const absent = () => { const error = new Error('Synthetic missing output'); error.code = 'ENOENT'; return error; };
    const syncFiles = () => {
      files.clear(); for (const [filename, value] of nodes) files.set(path.basename(filename), value.bytes.toString());
    };
    if (options.foreignError) { nodes.set(`${output}/error.txt`, external); syncFiles(); }
    const fakeProcess = { env, platform: options.platform ?? 'linux', cwd: () => options.cwd ?? root,
      argv: ['node', options.cli ? `${root}/scripts/init-handoff-proof-hosted.mjs` : '/synthetic-harness.mjs', options.cli ?? 'collect'],
      version: 'synthetic-node', exitCode: 0 };
    const fakeFs = {
      constants: fs.constants,
      lstatSync(filename) {
        events.push({ operation: 'lstatSync', filename });
        if ([root, temp, output].includes(filename)) return { dev: 1, ino: filename === output ? directoryInode : 1,
          isDirectory: () => options.nonDirectory !== filename, isSymbolicLink: () => options.symlink === filename };
        if (nodes.has(filename)) return info(nodes.get(filename));
        if (filename.includes('init-handoff-proof-input')) throw new Error('fixture-stop-at-report-before-cache-or-output');
        throw absent();
      },
      realpathSync(filename) {
        events.push({ operation: 'realpathSync', filename });
        return options.realAlias === filename ? '/outside/aliased' : filename;
      },
      mkdirSync(filename) { events.push({ operation: 'mkdirSync', filename }); throw new Error('No output creation permitted in this fixture'); },
      readFileSync(filename) { events.push({ operation: 'readFileSync', filename }); throw new Error('No real input access permitted'); },
      openSync(filename, flags) {
        assert.ok(flags & fs.constants.O_NOFOLLOW, 'Every output open, including readback, must refuse final symlinks');
        assert.equal(Boolean(flags & fs.constants.O_TRUNC), false, 'No direct truncation may mutate an external hardlink');
        let value = nodes.get(filename);
        if (flags & fs.constants.O_CREAT) {
          assert.ok(flags & fs.constants.O_EXCL);
          if (value) { const error = new Error('Synthetic exclusive-create collision'); error.code = 'EEXIST'; throw error; }
          value = node(); nodes.set(filename, value);
        } else if (!value) throw absent();
        if (value.kind === 'symlink') { const error = new Error('Synthetic NOFOLLOW refusal'); error.code = 'ELOOP'; throw error; }
        const descriptor = ++nextDescriptor; descriptors.set(descriptor, { filename, value }); return descriptor;
      },
      fstatSync(descriptor) { return info(descriptors.get(descriptor).value); },
      readSync(descriptor, buffer, offset, length, position) {
        return descriptors.get(descriptor).value.bytes.copy(buffer, offset, position, position + length);
      },
      closeSync(descriptor) { assert.ok(descriptors.delete(descriptor)); },
      writeFileSync(descriptor, text) {
        const { filename, value } = descriptors.get(descriptor);
        const bytes = Buffer.byteLength(text); writes.push({ name: path.basename(filename), bytes });
        assert.ok(bytes <= cap, `oversized production write: ${bytes}`);
        options.beforeWrite?.(filename, { nodes, writes, commits, external, node });
        if (options.failBefore?.(filename, writes.length)) throw new Error('f'.repeat(cap));
        value.bytes = Buffer.from(text); syncFiles();
        if (options.failAfter?.(filename, writes.length)) throw new Error('🔥'.repeat(cap));
        if (options.invalidateAfterWrite) env.GITHUB_WORKSPACE = '/outside/check-out';
      },
      renameSync(from, to) {
        const value = nodes.get(from); if (!value) throw absent();
        nodes.delete(from); nodes.set(to, value); commits.push(path.basename(to)); syncFiles();
        options.onCommit?.({ filename: to, commits, nodes, external, node,
          replaceDirectory() { directoryInode++; } });
        syncFiles();
      },
      unlinkSync(filename) {
        unlinks.push(filename);
        options.beforeUnlink?.(filename, { nodes, external });
        if (!nodes.delete(filename)) throw absent(); syncFiles();
      },
    };
    let childCalls = 0, helperImports = 0, decompressions = 0;
    const errors = [];
    const context = vm.createContext({ process: fakeProcess, Buffer, console: { log() {}, error(text) { errors.push(text); } } });
    const identifier = pathToFileURL(`${options.moduleProject ?? root}/scripts/init-handoff-proof-hosted.mjs`).href;
    const module = new vm.SourceTextModule(source, { context, identifier,
      initializeImportMeta(meta) { meta.url = identifier; },
      importModuleDynamically() { helperImports++; throw new Error('No helper imports permitted'); } });
    const bindings = { 'node:fs': fakeFs, 'node:path': path,
      'node:child_process': { execFileSync() { childCalls++; throw new Error('No child processes permitted'); } },
      'node:zlib': { gunzipSync() { decompressions++; throw new Error('No decompression permitted'); } },
      'node:url': { fileURLToPath }, './init-handoff-proof.mjs': proof };
    await module.link(specifier => {
      const values = bindings[specifier]; assert.ok(values, `Unexpected static import: ${specifier}`);
      return new vm.SyntheticModule(Object.keys(values), function () {
        for (const [key, value] of Object.entries(values)) this.setExport(key, value);
      }, { context });
    });
    await module.evaluate();
    await new Promise(resolve => setImmediate(resolve));
    return { exports: module.namespace, events, writes, files, errors, process: fakeProcess, nodes, external, commits, unlinks,
      counts: () => ({ childCalls, helperImports, decompressions }) };
  }
  const refused = [
    { env: { GITHUB_WORKSPACE: undefined } }, { env: { GITHUB_WORKSPACE: '/unrelated/check-out' } },
    { env: { GITHUB_WORKSPACE: 'relative' } }, { env: { GITHUB_WORKSPACE: `${root}/..` } },
    { env: { GITHUB_WORKSPACE: `${root}/` } }, { env: { GITHUB_WORKSPACE: `${root}/../vayu-miui-a10` } },
    { env: { RUNNER_TEMP: undefined } }, { env: { RUNNER_TEMP: 'relative' } },
    { env: { RUNNER_TEMP: `${temp}/../outside` } }, { env: { RUNNER_TEMP: '/outside' } },
    { env: { RUNNER_TEMP: `${temp}/` } }, { cwd: '/unrelated/current-directory' }, { cwd: `${root}/.` },
    { moduleProject: '/unrelated/module-project' }, { moduleProject: `${temp}/frozen-copies` },
    { symlink: root }, { symlink: temp }, { realAlias: root }, { realAlias: temp },
    { nonDirectory: root }, { nonDirectory: temp }, { platform: 'android' },
    ...[{ GITHUB_ACTIONS: 'false' }, { GITHUB_REPOSITORY: 'other/repo' }, { RUNNER_ENVIRONMENT: 'self-hosted' },
      { GITHUB_EVENT_NAME: 'push' }, { GITHUB_RUN_ID: '' }, { GITHUB_SHA: 'main' }, { RUNNER_OS: 'Windows' }].map(env => ({ env })),
  ];
  for (const options of refused) {
    const fixture = await load(options);
    assert.throws(() => fixture.exports.assertHosted());
    assert.throws(() => fixture.exports.authenticateHostedReport());
    await assert.rejects(fixture.exports.runHosted());
    assert.throws(() => fixture.exports.writeHostedResult({ errors: [] }, output));
    assert.equal(fixture.writes.length, 0);
    assert.ok(fixture.events.every(e => ['lstatSync', 'realpathSync'].includes(e.operation) && [root, temp].includes(e.filename)));
    assert.deepEqual(fixture.counts(), { childCalls: 0, helperImports: 0, decompressions: 0 });
  }
  for (const cli of ['authenticate', 'collect']) {
    const invalid = await load({ cli, env: { GITHUB_WORKSPACE: '/unrelated/check-out' } });
    assert.equal(invalid.process.exitCode, 1); assert.equal(invalid.writes.length, 0); assert.equal(invalid.events.length, 0);
    assert.ok(invalid.errors.every(text => Buffer.byteLength(text) <= cap));
  }
  const accepted = await load();
  assert.equal(accepted.exports.assertHosted().project, root);
  await assert.rejects(accepted.exports.runHosted(), /fixture-stop-at-report-before-cache-or-output/);
  assert.equal(accepted.events.find(e => e.filename !== root && e.filename !== temp).filename,
    `${root}/init-handoff-proof-input/init-permissive.json`);
  assert.equal(accepted.writes.length, 0);
  assert.deepEqual(accepted.counts(), { childCalls: 0, helperImports: 0, decompressions: 0 });
  for (const options of [{ symlink: output }, { realAlias: output }, { nonDirectory: output }]) {
    const fixture = await load(options);
    assert.throws(() => fixture.exports.writeHostedResult({ errors: [] }, output)); assert.equal(fixture.writes.length, 0);
  }
  assert.throws(() => accepted.exports.writeHostedResult({ errors: [] }, '/outside/output'));
  assert.equal(accepted.writes.length, 0);
  const metrics = [];
  const outputCases = [
    { name: 'normal', report: { errors: [] } },
    { name: 'oversized-error', report: { errors: ['e'.repeat(cap)] } },
    { name: 'many-escaped-errors', report: { errors: Array.from({ length: 64 }, () => '\u0000'.repeat(cap)) } },
    { name: 'oversized-unicode-errors', report: { errors: ['🔥'.repeat(cap)] } },
    { name: 'oversized-status-preview', report: { errors: [], status: '🔥'.repeat(cap) } },
    { name: 'oversized-data', report: { errors: [], data: 'a'.repeat(cap) } },
    { name: 'summary-write-then-throw', options: { failAfter: (file, count) => file.endsWith('summary.md') && count === 2 } },
    { name: 'json-write-then-throw', options: { failAfter: (file, count) => file.endsWith('.json') && count === 1 } },
    { name: 'json-before-write-failure', options: { failBefore: (_file, count) => count === 1 } },
    { name: 'oversized-errors-plus-write-failure', report: { errors: Array(20).fill('e'.repeat(cap)) },
      options: { failAfter: (_file, count) => count === 1 } },
    { name: 'persistent-write-failure', options: { failBefore: () => true } },
    { name: 'binding-lost-during-output', options: { invalidateAfterWrite: true } },
  ];
  for (const { name, report = { errors: [] }, options = {} } of outputCases) {
    const fixture = await load(options);
    const result = fixture.exports.writeHostedResult({ schema: 1, status: 'static-evidence-collected-proof-obligations-still-blocked',
      readyToPackage: true, ...report }, output);
    const json = fixture.files.has('init-handoff-proof.json') ? JSON.parse(fixture.files.get('init-handoff-proof.json')) : null;
    if (json) {
      assert.equal(json.readyToPackage, false); assert.equal(json.permissiveControlFlowProven, false);
      assert.equal(json.historicalNeverallow.statements, 5350); assert.equal(json.historicalNeverallow.conflictChecks, 16);
      assert.equal(json.historicalNeverallow.conflictingAllows, 8);
      assert.ok(json.errors.length <= 8); assert.ok(json.errors.every(text => Buffer.byteLength(text) <= 1024));
      assert.ok(Buffer.byteLength(json.status) <= 4096);
      if (fixture.files.has('summary.md')) assert.ok(fixture.files.get('summary.md').startsWith(`Status: ${json.status}\n`));
    }
    if (report.errors?.length) { assert.ok(result); assert.match(json.status, /^blocked-/); }
    if (name === 'normal') assert.equal(result, null);
    if (name.includes('failure') || name.includes('throw') || name === 'oversized-data' || name === 'binding-lost-during-output') assert.ok(result);
    if (name === 'binding-lost-during-output') assert.equal(fixture.writes.length, 1); // No fallback bypass after binding loss.
    metrics.push({ name, returnedFailure: Boolean(result), writes: fixture.writes.map(({ name, bytes }) => ({ name, bytes })) });
  }
  const pairCases = [];
  for (const phase of ['initial', 'retry-summary-first', 'retry-json-first']) for (const alteration of [
    'missing', 'same-inode-corrupt', 'foreign-ordinary', 'foreign-identical', 'symlink', 'hardlink', 'directory-replacement',
  ]) {
    let changed = false;
    const options = {
      failBefore: (_file, count) => phase !== 'initial' && count === 1,
      onCommit({ filename, commits, nodes, external, node, replaceDirectory }) {
        const laterName = phase === 'retry-summary-first' ? 'init-handoff-proof.json' : 'summary.md';
        if (!filename.endsWith('/' + laterName)) return;
        // Force the first retry order to fail so the second ordering is also exercised.
        if (phase === 'retry-json-first' && commits.filter(x => x === 'error.txt').length === 1) {
          const error = new Error('Force the second retry ordering'); throw error;
        }
        if (changed) return;
        const earlier = `${output}/${laterName === 'summary.md' ? 'init-handoff-proof.json' : 'summary.md'}`;
        if (!nodes.has(earlier)) return;
        changed = true;
        if (alteration === 'missing') nodes.delete(earlier);
        if (alteration === 'same-inode-corrupt') nodes.get(earlier).bytes = Buffer.from('corrupted');
        if (alteration === 'foreign-ordinary') nodes.set(earlier, node('foreign-corrupt-output'));
        if (alteration === 'foreign-identical') nodes.set(earlier, node(nodes.get(earlier).bytes));
        if (alteration === 'symlink') nodes.set(earlier, node('external-symlink-target', 'symlink'));
        if (alteration === 'hardlink') { external.nlink = 2; nodes.set(earlier, external); }
        if (alteration === 'directory-replacement') replaceDirectory();
        // Return normally: the finalizer must discover the stale earlier output itself.
      },
    };
    const fixture = await load(options);
    const result = fixture.exports.writeHostedResult({ schema: 1,
      status: 'static-evidence-collected-proof-obligations-still-blocked', errors: [] }, output);
    assert.equal(changed, true, `${phase}/${alteration} did not reach the intended commit`);
    assert.ok(result, `${phase}/${alteration} falsely reported completion`);
    assert.equal(fixture.external.bytes.toString(), 'EXTERNAL-ALIAS-BYTES');
    assert.ok(fixture.unlinks.every(filename => path.basename(filename).startsWith('.init-handoff-proof-')));
    if (['symlink', 'hardlink', 'foreign-ordinary', 'foreign-identical', 'directory-replacement'].includes(alteration)) assert.match(result.message, /pair unconfirmed/);
    pairCases.push({ phase, alteration, returnedFailure: true, externalBytesUnchanged: true,
      message: result.message, commits: fixture.commits });
  }
  const cleanReport = () => ({ schema: 1, status: 'static-evidence-collected-proof-obligations-still-blocked', errors: [] });
  const blockedPair = fixture => {
    const json = JSON.parse(fixture.files.get('init-handoff-proof.json'));
    const summary = fixture.files.get('summary.md');
    assert.equal(json.status, 'blocked-output-transaction');
    assert.ok(json.errors.length > 0 && json.errors.length <= 8);
    assert.ok(json.errors.every(text => Buffer.byteLength(text) <= 1024));
    assert.equal(json.readyToPackage, false); assert.equal(json.permissiveControlFlowProven, false);
    assert.ok(summary.startsWith(`Status: ${json.status}\n`));
    return { json, summary };
  };
  const independentRecoveryControls = [];
  for (const initialFailure of ['json', 'summary']) for (const diagnosticFailure of ['write-denied', 'foreign-ordinary']) {
    let failedInitial = false;
    const fixture = await load({ foreignError: diagnosticFailure === 'foreign-ordinary',
      beforeWrite(filename) {
        if (diagnosticFailure === 'write-denied' && filename.endsWith('error.txt')) throw new Error('SYNTHETIC_DIAGNOSTIC_WRITE_DENIED');
        if (!failedInitial && filename.endsWith(initialFailure === 'json' ? 'init-handoff-proof.json' : 'summary.md')) {
          failedInitial = true; throw new Error('SYNTHETIC_TRANSIENT_MAIN_FAILURE');
        }
      } });
    const result = fixture.exports.writeHostedResult(cleanReport(), output);
    assert.ok(result); const { json, summary } = blockedPair(fixture);
    const jsonAttempts = fixture.writes.filter(w => w.name.endsWith('init-handoff-proof.json')).length;
    const summaryAttempts = fixture.writes.filter(w => w.name.endsWith('summary.md')).length;
    assert.ok(jsonAttempts >= 2 && summaryAttempts >= 1);
    if (initialFailure === 'summary') assert.ok(summaryAttempts >= 2);
    assert.match(json.errors.join('\n'), /SYNTHETIC_TRANSIENT_MAIN_FAILURE/);
    assert.match(json.errors.join('\n'), diagnosticFailure === 'write-denied' ? /SYNTHETIC_DIAGNOSTIC_WRITE_DENIED/ : /unowned output: error.txt/);
    assert.equal(fixture.external.bytes.toString(), 'EXTERNAL-ALIAS-BYTES');
    if (diagnosticFailure === 'foreign-ordinary') assert.equal(fixture.nodes.get(`${output}/error.txt`), fixture.external);
    assert.ok(fixture.unlinks.every(f => path.basename(f).startsWith('.init-handoff-proof-')));
    independentRecoveryControls.push({ initialFailure, diagnosticFailure, jsonAttempts, summaryAttempts,
      returnedFailure: result.message, retainedJson: json, retainedSummary: summary, externalBytesUnchanged: true });
  }
  const independentMainAttemptControls = [];
  for (const unavailable of ['init-handoff-proof.json', 'summary.md']) {
    const fixture = await load({ beforeWrite(filename) {
      if (filename.endsWith(unavailable) || filename.endsWith('error.txt')) throw new Error('SYNTHETIC_PERSISTENT_OUTPUT_DENIAL');
    } });
    const result = fixture.exports.writeHostedResult(cleanReport(), output);
    assert.ok(result); assert.match(result.message, /pair unconfirmed/);
    const writable = unavailable.endsWith('.json') ? 'summary.md' : 'init-handoff-proof.json';
    const attempts = fixture.writes.filter(w => w.name.endsWith(writable)).length;
    assert.ok(attempts >= 2, `A failed ${unavailable} must not suppress ${writable}`);
    assert.ok(fixture.files.get(writable).includes('blocked-output-transaction'));
    independentMainAttemptControls.push({ unavailable, independentlyWritable: writable, attempts, returnedFailure: result.message });
  }
  const ownedCleanupControls = [];
  for (const diagnosticDenied of [false, true]) {
    let failedSummary = false;
    const fixture = await load({ beforeWrite(filename) {
      if (diagnosticDenied && filename.endsWith('error.txt')) throw new Error('SYNTHETIC_DIAGNOSTIC_WRITE_DENIED');
      if (!failedSummary && filename.endsWith('summary.md')) { failedSummary = true; throw new Error('SYNTHETIC_SUMMARY_WRITE_FAILURE'); }
    }, beforeUnlink() { throw new Error('SYNTHETIC_OWNED_TEMP_REMOVAL_FAILURE'); } });
    const result = fixture.exports.writeHostedResult(cleanReport(), output);
    assert.ok(result); const { json, summary } = blockedPair(fixture);
    const remaining = [...fixture.nodes].filter(([filename]) => path.basename(filename).startsWith('.init-handoff-proof-'));
    const retainedName = '.init-handoff-proof-2-summary.md';
    assert.ok(remaining.some(([filename, value]) => path.basename(filename) === retainedName && value.kind === 'file' && value.nlink === 1));
    for (const diagnostics of [json.errors.join('\n'), summary, result.message]) {
      assert.ok(diagnostics.includes(retainedName)); assert.match(diagnostics, /SYNTHETIC_OWNED_TEMP_REMOVAL_FAILURE/);
    }
    assert.equal(fixture.external.bytes.toString(), 'EXTERNAL-ALIAS-BYTES');
    ownedCleanupControls.push({ diagnosticDenied, returnedFailure: result.message, retainedJson: json, retainedSummary: summary,
      remaining: remaining.map(([filename, value]) => ({ name: path.basename(filename), kind: value.kind, nlink: value.nlink, bytes: value.bytes.length })) });
  }
  const foreignTemporaryControls = [];
  for (const alias of ['symlink', 'hardlink']) {
    let substituted = null;
    const fixture = await load({ beforeWrite(filename, state) {
      if (substituted || !filename.endsWith('summary.md')) return;
      substituted = filename;
      if (alias === 'hardlink') { state.external.nlink = 2; state.nodes.set(filename, state.external); }
      else state.nodes.set(filename, state.node('foreign-symlink-target', 'symlink'));
      throw new Error('SYNTHETIC_TEMPORARY_ALIAS_SUBSTITUTION');
    } });
    const result = fixture.exports.writeHostedResult(cleanReport(), output);
    assert.ok(result); const { json } = blockedPair(fixture);
    assert.ok(fixture.nodes.has(substituted)); assert.equal(fixture.unlinks.includes(substituted), false);
    assert.equal(fixture.external.bytes.toString(), 'EXTERNAL-ALIAS-BYTES');
    assert.equal(json.errors.some(text => text.includes('Owned temporary cleanup failed')), false);
    foreignTemporaryControls.push({ alias, preserved: path.basename(substituted), returnedFailure: result.message, externalBytesUnchanged: true });
  }
  return { refusedRootCases: refused.length, syntheticCliRefusals: 2, hostedCollectorExecuted: false,
    allGuardRefusalsHaveZeroWritesCacheReadsHelpersChildren: true, outputCapBytes: cap, outputCases: metrics,
    finalPairControls: pairCases, independentRecoveryControls, independentMainAttemptControls, ownedCleanupControls, foreignTemporaryControls };
}

test('production hosted guard and every output/fallback write are exercised behind synthetic boundaries', () => {
  const filename = new URL('../scripts/init-handoff-proof-hosted.mjs', import.meta.url).pathname;
  const proofUrl = new URL('../scripts/init-handoff-proof.mjs', import.meta.url).href;
  const script = `(${productionBoundaries.toString()})(${JSON.stringify({ filename, proofUrl })})\n`
    + `.then(value => console.log(JSON.stringify(value))).catch(error => { console.error(error); process.exitCode = 1; });`;
  const child = spawnSync(process.execPath, ['--experimental-vm-modules', '--input-type=module', '-e', script],
    { encoding: 'utf8', timeout: 30000, maxBuffer: 256 * 1024 });
  assert.equal(child.status, 0, child.stderr);
  const metrics = JSON.parse(child.stdout);
  assert.equal(metrics.hostedCollectorExecuted, false);
  assert.equal(metrics.allGuardRefusalsHaveZeroWritesCacheReadsHelpersChildren, true);
  assert.ok(metrics.refusedRootCases >= 29);
  assert.equal(metrics.outputCases.length, 12);
  assert.equal(metrics.finalPairControls.length, 21);
  assert.equal(metrics.independentRecoveryControls.length, 4);
  assert.equal(metrics.independentMainAttemptControls.length, 2);
  assert.equal(metrics.ownedCleanupControls.length, 2);
  assert.equal(metrics.foreignTemporaryControls.length, 2);
  for (const scenario of metrics.outputCases) for (const write of scenario.writes) assert.ok(write.bytes <= OUTPUT_MAX_BYTES);
});

test('plan preflight retains all closed gates and historical 5350/16/8', () => {
  const plan = { readyToPackage: false, readyToFlash: false, deviceBootTested: false,
    experimentalProfile: { selinux: 'permissive', dataEncryption: 'disabled' },
    policyCandidate: { neverallowStatementsInStock: 5350, neverallowConflictChecks: 16, conflictingCandidateAllows: 8 } };
  requireClosedPlan(plan);
  for (const mutate of [p => { p.readyToPackage = true; }, p => { p.policyCandidate.neverallowConflictChecks = 0; },
    p => { p.policyCandidate.conflictingCandidateAllows = 0; }, p => { p.experimentalProfile.selinux = 'enforcing'; }]) {
    const changed = structuredClone(plan); mutate(changed); assert.throws(() => requireClosedPlan(changed), /contract differs/);
  }
});

test('additional raw code carries offsets/bounds/budget and treats FDE identity separately', () => {
  const elf = dataElf(), frames = [{ start: 0x350fe0, end: 0x350fec }];
  const complete = collectCodeWindow(elf, frames, 0x350fe0);
  assert.equal(complete.completeAcceptedFunction, true); assert.equal(complete.rows[0].fileOffset, 0);
  assert.equal(complete.functionIdentityProven, false);
  assert.equal(syscallStubRelation(complete).rawExecveNumberAndTrapProven, true);
  assert.equal(syscallStubRelation(complete).execveAcceptedOrExecuted, false);
  const partial = collectCodeWindow(elf, frames, 0x350fe0, { limit: 1 });
  assert.equal(partial.completeRequestedWindow, false); assert.equal(partial.completeAcceptedFunction, false);
  assert.equal(syscallStubRelation(partial).rawExecveNumberAndTrapProven, false);
  assert.throws(() => collectCodeWindow(elf, [...frames, ...frames], 0x350fe0), /Ambiguous/);
  assert.throws(() => collectCodeWindow(elf, frames, 0x350fe0, { end: 0x350ff0 }), /Invalid bounded/);
  assert.throws(() => collectCodeWindow(elf, [], 0x351060), /not executable/);
});

test('raw syscall binding rejects a nearby constant that writes W0 instead of X8', () => {
  const elf = dataElf(); elf.bytes.writeUInt32LE(0x52801ba0, 0);
  const window = collectCodeWindow(elf, [{ start: 0x350fe0, end: 0x350fec }], 0x350fe0);
  assert.equal(syscallStubRelation(window).rawExecveNumberAndTrapProven, false);
});

test('pointer observations keep raw bytes, relative relocation and RELRO distinct from runtime value', () => {
  const result = observePointer(dataElf(), 0x351060);
  assert.equal(result.rawLittleEndian, 'e00f350000000000');
  assert.equal(result.relativeTarget, '0x350fe0'); assert.equal(result.targetExecutable, true);
  assert.equal(result.segmentWritableAtLoad, true); assert.equal(result.inGnuRelroSegment, true);
  assert.equal(result.runtimeValueOrNoClobberProven, false);
  assert.throws(() => observePointer(dataElf(), 0x351061), /Unmapped\/unaligned/);
  const elf = dataElf(); elf.relocationAt = () => null;
  assert.equal(observePointer(elf, 0x351060).relativeTarget, null); // Raw pointer alone is not a PIE relocation.
});

test('actual projected raw words and PLT relocation identities reject drift', () => {
  const elf = dataElf(), projected = { frames: [{ start: 0x350fe0, words: [0xd2801ba8, 0xd4000001] }] };
  assert.equal(checkProjectedBytes(elf, projected), 2);
  elf.bytes.writeUInt32LE(0xd503201f, 0);
  assert.throws(() => checkProjectedBytes(elf, projected), /raw words differ/);
  const binding = { address: 0x350fe0, got: 0x351060, symbol: 'fixture', relocationType: 1026 };
  const mapped = new Map([[binding.address, { ...binding, instructions: [0x350fe0, 0x350fe4] }]]);
  const accepted = validateBindings(elf, [], { imports: [binding] }, () => mapped);
  assert.equal(accepted[0].boundByRawPltAndRelocation, true);
  assert.equal(accepted[0].libraryImplementationBehaviorProven, false);
  assert.throws(() => validateBindings(elf, [], { imports: [{ ...binding, symbol: 'wrong' }] }, () => mapped), /binding differs/);
  const functions = [{ start: 0x350fe0, end: 0x350fec }];
  assert.equal(checkProjectedBounds(functions, { frames: [{ functionBounds: functions[0] }] }), 1);
  assert.throws(() => checkProjectedBounds([], { frames: [{ functionBounds: functions[0] }] }), /bounds differ/);
  assert.throws(() => checkProjectedBounds([...functions, { start: 0x350fe4, end: 0x350ff0 }],
    { frames: [{ functionBounds: functions[0] }] }), /bounds differ/);
});
