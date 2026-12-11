import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as vm from 'node:vm';
import { serviceFileTargets, completeDirectoryListing, inodeForListedEntry, traceServiceFile } from '../scripts/policy-domain-file-evidence.mjs';
import { compareNativeIdentity, sha256 } from '../scripts/policy-domain-adaptation.mjs';

const banner = 'debugfs 1.47.0 (5-Feb-2023)\n';
const probe = stdout => ({ status: 0, signal: null, stdout, stderr: banner });
const record = (inode, mode, name, size = '', uid = 0, gid = 0) => `/${inode}/${mode}/${uid}/${gid}/${name}/${size}/\n`;
const directory = (inode, parent, entries = '') => probe(record(inode, '040755', '.') + record(parent, '040755', '..') + entries);
const stat = (type = 'regular', inode = 30, mode = '0755') => probe(`Inode: ${inode}   Type: ${type}    Mode:  ${mode}   Flags: 0x80000\n`
  + 'User:     0   Group:  2000   Project:     0   Size: 35512\n'
  + 'Extended attributes:\n  security.selinux (31) = "u:object_r:perfservice_exec:s0\\000"\n');
const target = serviceFileTargets('donor', 'system', '/system')[1];
const label = Buffer.from('u:object_r:perfservice_exec:s0\0');

function fixture(changes = new Map()) {
  const calls = [];
  const replies = new Map([
    ['list:/', directory(2, 2, record(10, '040755', 'system'))],
    ['list:/system', directory(10, 2, record(20, '040755', 'bin'))],
    ['list:/system/bin', directory(20, 10, record(30, '100755', 'perfservice', 35512, 0, 2000))],
    ['stat:/system/bin/perfservice', stat()],
    ['xattr:/system/bin/perfservice:security.selinux', { ...probe(''), bytes: label }],
    ...changes,
  ]);
  return { calls, read(operation, member, attribute) {
    const key = `${operation}:${member}${attribute ? `:${attribute}` : ''}`;
    calls.push(key);
    assert.ok(replies.has(key), `unexpected image read: ${key}`);
    return replies.get(key);
  } };
}

// Replay the actual integration functions, as in the independent POLICY-R1/R2
// reproduction. All process replies and output files below are in memory.
const adaptation = fs.readFileSync(new URL('../scripts/policy-domain-adaptation.mjs', import.meta.url), 'utf8');
const readerSource = adaptation.slice(adaptation.indexOf('function debugfsRead('), adaptation.indexOf('\nexport function compareNativeIdentity('));
const partitionStart = adaptation.indexOf('    function readPartition(');
const partitionSource = adaptation.slice(partitionStart, adaptation.indexOf('\n    for (const partition of ', partitionStart)).trim();
assert.ok(readerSource && partitionSource);

function replayPartition({ role = 'donor', partition = 'system', physicalRoot = '/system', subjects, binaries = [], read,
  legacyReply = request => { throw new Error(`Unexpected downstream read: ${JSON.stringify(request)}`); },
  transformEvidence = value => value }) {
  const virtual = new Map(), calls = [], collectorCalls = [], discardedDiagnostics = [];
  const result = { policyFiles: [], executables: [], fileEntryEvidence: [] };
  const context = { result, Buffer, path, sha256, compareNativeIdentity, work: '/transcript-fixture', evidence: '/transcript-fixture',
    PINS: { runs: { audit: { id: '48029499436', sha256: '6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938' } },
      subjects, donorAdditionalPolicy: {} },
    allChecks: [], rom: { role }, pin: { rom: { role }, checksum: { sha256: '0'.repeat(64) }, vendorSha256: '1'.repeat(64) },
    reports: { audit: { binaries, policyManifest: { donor: [], base: [] } } }, contextSourceNames: () => [], policyLogical: () => '',
    fs: { existsSync: name => virtual.has(name), unlinkSync: name => virtual.delete(name) },
    boundedRead: name => { assert.ok(virtual.has(name)); return virtual.get(name); },
    debugfsReadRequest: (operation, member, options) => JSON.stringify({ operation, member, ...options }),
    execFileSync: (tool, args) => {
      assert.equal(tool, 'debugfs');
      const request = JSON.parse(args[1]); calls.push(request);
      const response = legacyReply(request);
      if (response.stderr) discardedDiagnostics.push({ ...request, stderr: response.stderr });
      if (response.output !== undefined) virtual.set(request.output, response.output);
      return response.stdout ?? '';
    },
    collectServiceFileEvidence: options => transformEvidence({ complete: true,
      observations: serviceFileTargets(options.role, options.partition, options.physicalRoot).map(item => traceServiceFile(item, (operation, member, attribute) => {
        collectorCalls.push({ operation, member, attribute });
        return read(operation, member, attribute);
      })) }),
  };
  return { result, calls, collectorCalls, discardedDiagnostics, run() {
    vm.runInNewContext(`${readerSource}\n${partitionSource}\nreadPartition('transcripts-only', ${JSON.stringify(partition)}, ${JSON.stringify(physicalRoot)});`, context);
    return result;
  } };
}

// Exact empty-capability convention from both perfservice records in audit
// 48029499436, report SHA-256 6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938.
const pinnedEmptyCapability = { observed: false, bytes: 0, hex: '' };
function executableFixture(capability) {
  const bytes = Buffer.from('ELF!');
  const inode = stat().stdout.replace('Size: 35512', 'Size: 4')
    + (capability ? `  security.capability (${capability.length})\n` : '');
  const expected = { role: 'donor', logicalPath: target.logicalPath, path: `donor:${target.logicalPath}`,
    bytes: bytes.length, sha256: sha256(bytes), sourceInode: inode,
    sourceSecurity: { attributes: {
      'security.selinux': { observed: true, bytes: label.length, hex: label.toString('hex') },
      'security.capability': capability ? { observed: true, bytes: capability.length, hex: capability.toString('hex') } : pinnedEmptyCapability,
    } } };
  const f = fixture(new Map([
    ['list:/system/bin', directory(20, 10, record(30, '100755', 'perfservice', bytes.length, 0, 2000))],
    ['stat:/system/bin/perfservice', probe(inode)],
    ...(capability ? [['xattr:/system/bin/perfservice:security.capability', { ...probe(''), bytes: capability }]] : []),
  ]));
  return { bytes, expected, read: f.read };
}

test('POLICY-R1 integration never issues a downstream read below blocked or absent ancestors', () => {
  for (const [entry, status] of [['', 'ancestor-entry-absent'], [record(20, '120777', 'bin', 7), 'ancestor-is-symlink'],
    [record(20, '100755', 'bin', 7), 'ancestor-is-not-directory']]) {
    const replay = replayPartition({ role: 'base', physicalRoot: '', subjects: [{ id: 'vps', stockPath: '/system/bin/vpsservice' }],
      read(operation, member) { assert.equal(operation, 'list'); assert.equal(member, '/'); return directory(2, 2, entry); } });
    replay.run();
    assert.equal(replay.result.fileEntryEvidence[0].observations[0].status, status);
    assert.equal(replay.result.executables[0].fileEntryStatus, status);
    assert.equal(replay.result.executables[0].finalEntryExamined, false);
    assert.equal(replay.result.executables[0].matchedPriorAbsenceObservation, false);
    assert.deepEqual(replay.calls, []);
    assert.equal(replay.collectorCalls.every(call => call.member === '/'), true);
  }
});

test('POLICY-R1 integration preserves final absence, symlink and special-file classifications without rereads', () => {
  for (const [entry, inode, status] of [['', null, 'final-entry-absent'],
    [record(30, '120755', 'perfservice', 35512, 0, 2000), stat('symlink'), 'final-is-symlink'],
    [record(30, '010755', 'perfservice', 35512, 0, 2000), stat('FIFO'), 'final-is-special-file']]) {
    const f = fixture(new Map([['list:/system/bin', directory(20, 10, entry)], ['stat:/system/bin/perfservice', inode]]));
    const replay = replayPartition({ subjects: [{ id: 'perf', donorPath: target.logicalPath }], read: f.read });
    replay.run();
    const actual = replay.result.executables[0];
    assert.equal(actual.fileEntryStatus, status);
    assert.equal(actual.finalEntryExamined, true);
    assert.equal(actual.matchedPriorAbsenceObservation, status === 'final-entry-absent');
    assert.deepEqual(replay.calls, []);
    assert.equal(replay.collectorCalls.some(call => call.operation === 'xattr'), false);
  }
  assert.equal(compareNativeIdentity(undefined, { regular: false }).matchedPriorAbsenceObservation, false);
});

test('POLICY-R1 integration requires the exact positive observation and directory ancestors before dumping', () => {
  for (const transformEvidence of [value => ({ ...value, complete: false }), value => ({ ...value, observations: [] }),
    value => ({ ...value, observations: [...value.observations, value.observations[1]] }),
    value => ({ ...value, observations: value.observations.map(row => ({ ...row, imagePath: '/different/perfservice' })) }),
    value => ({ ...value, observations: value.observations.map(row => ({ ...row, trace: row.trace.map(step => ({ ...step,
      entry: step.entry ? { ...step.entry, type: 0xa000 } : null })) })) })]) {
    const f = executableFixture();
    const replay = replayPartition({ subjects: [{ id: 'perf', donorPath: target.logicalPath }], binaries: [f.expected], read: f.read, transformEvidence });
    assert.throws(() => replay.run(), /file evidence|directory ancestors/);
    assert.deepEqual(replay.calls, []);
  }
});

test('POLICY-R2 integration reuses positive xattrs and never probes the pinned unobserved empty capability', () => {
  const f = executableFixture();
  const replay = replayPartition({ subjects: [{ id: 'perf', donorPath: target.logicalPath }], binaries: [f.expected], read: f.read,
    legacyReply: request => request.operation === 'dump' ? { output: f.bytes }
      : { stdout: '', stderr: banner + 'ea_get: Input/output error\n' } });
  replay.run();
  const actual = replay.result.executables[0];
  assert.deepEqual(replay.calls.map(({ operation, member }) => ({ operation, member })), [{ operation: 'dump', member: target.imagePath }]);
  assert.deepEqual(replay.discardedDiagnostics, []);
  assert.equal(actual.sourceInodeSha256, sha256(f.expected.sourceInode));
  assert.equal(actual.attributes['security.selinux'].hex, label.toString('hex'));
  assert.equal(actual.attributes['security.capability'].observation, 'unlisted-unknown');
  assert.equal(actual.attributes['security.capability'].absenceProven, false);
  assert.equal('bytes' in actual.attributes['security.capability'], false);
  assert.equal('hex' in actual.attributes['security.capability'], false);
  assert.equal(actual.pinnedBinaryMatched, true);
  assert.equal(actual.pinnedBinaryAndMetadataMatched, false);
  assert.equal(actual.metadataComparisonComplete, false);
  assert.deepEqual(actual.securityAttributesUnknown, ['security.capability']);
  assert.equal(replay.collectorCalls.some(call => call.attribute === 'security.capability'), false);
});

test('POLICY-R2 listed-xattr I/O diagnostics and missing output stop integration before any legacy read', () => {
  for (const reply of [{ ...probe(''), stderr: banner + 'ea_get: Input/output error\n' }, probe(''),
    { ...probe(''), bytes: label, stderr: banner + 'ea_get: Input/output error\n' }]) {
    const f = executableFixture();
    const replay = replayPartition({ subjects: [{ id: 'perf', donorPath: target.logicalPath }], binaries: [f.expected],
      read: (operation, member, attribute) => operation === 'xattr' ? reply : f.read(operation, member, attribute) });
    assert.throws(() => replay.run(), /reader diagnostic|xattr read differs/);
    assert.deepEqual(replay.calls, []);
    assert.deepEqual(replay.result.executables, []);
  }
});

test('POLICY-R2 pinned empty-capability convention cannot match an empty legacy buffer', () => {
  const { expected } = executableFixture();
  for (const capability of [{ bytes: 0, hex: '' }, { observed: true, bytes: 0, hex: '' }]) {
    const result = compareNativeIdentity(expected, { regular: true, bytes: expected.bytes, sha256: expected.sha256,
      sourceInodeSha256: sha256(expected.sourceInode), attributes: {
        'security.selinux': { ...expected.sourceSecurity.attributes['security.selinux'] }, 'security.capability': capability,
      } });
    assert.equal(result.pinnedBinaryAndMetadataMatched, false);
    assert.equal(result.metadataComparisonComplete, false);
    assert.deepEqual(result.securityAttributesUnknown, ['security.capability']);
  }
});

test('integration matches metadata only when both attributes have positive validated evidence', () => {
  const f = executableFixture(Buffer.alloc(20, 1));
  const replay = replayPartition({ subjects: [{ id: 'perf', donorPath: target.logicalPath }], binaries: [f.expected], read: f.read,
    legacyReply: request => { assert.equal(request.operation, 'dump'); return { output: f.bytes }; } });
  replay.run();
  assert.equal(replay.result.executables[0].pinnedBinaryAndMetadataMatched, true);
  assert.equal(replay.result.executables[0].metadataComparisonComplete, true);
  assert.deepEqual(replay.calls.map(call => call.operation), ['dump']);
});

test('a missing downstream dump cannot match the collected positive executable', () => {
  const f = executableFixture();
  const replay = replayPartition({ subjects: [{ id: 'perf', donorPath: target.logicalPath }], binaries: [f.expected], read: f.read,
    legacyReply: request => { assert.equal(request.operation, 'dump'); return { stderr: banner + 'dump: Input/output error\n' }; } });
  assert.throws(() => replay.run(), /dump differs from collected inode size/);
  assert.deepEqual(replay.result.executables, []);
});

test('fixed service file scope rejects unknown roles, partitions and roots before requests', () => {
  assert.deepEqual(serviceFileTargets('base', 'system_ext', '').map(row => row.logicalPath),
    ['/system_ext/bin/vpsservice', '/system_ext/bin/perfservice', '/system_ext/bin/install-recovery.sh']);
  for (const args of [['donor', 'product', ''], ['other', 'system', ''], ['base', 'system_ext', '/system'],
    ['donor', 'system', '/system/..'], ['base', 'vendor', '/dev']]) assert.throws(() => serviceFileTargets(...args), /selected policy-domain/);
});

test('an absent final directory entry is a scoped observation and cannot establish unused VPS', () => {
  const f = fixture();
  const result = traceServiceFile({ ...target, logicalPath: '/system/bin/vpsservice', imagePath: '/system/bin/vpsservice' }, f.read);
  assert.equal(result.status, 'final-entry-absent');
  assert.equal(result.finalEntryExamined, true);
  assert.equal(result.absenceDoesNotProveServiceUnused, true);
  assert.equal(result.serviceImplementationIdentified, false);
  assert.deepEqual(f.calls, ['list:/', 'list:/system', 'list:/system/bin']);
});

test('missing ancestors and symlink ancestors remain distinct without any traversal into links', () => {
  for (const [entry, expected] of [['', 'ancestor-entry-absent'], [record(20, '120777', 'bin', 7), 'ancestor-is-symlink'],
    [record(20, '100755', 'bin', 7), 'ancestor-is-not-directory']]) {
    const f = fixture(new Map([['list:/system', directory(10, 2, entry)]]));
    const result = traceServiceFile(target, f.read);
    assert.equal(result.status, expected);
    assert.equal(result.finalEntryExamined, false);
    assert.equal(result.followedImageSymlink, false);
    assert.deepEqual(f.calls, ['list:/', 'list:/system']);
  }
});

test('tool failures including exit-zero lookup errors never become file absence', () => {
  for (const changed of [{ status: 1 }, { signal: 'SIGTERM' }, { error: { code: 'ENOENT' } },
    { stderr: banner + '/system/bin: File not found by ext2_lookup\n' }, { stderr: banner + 'ls: Input/output error\n' },
    { stdout: '' }, { stdout: 'garbage\n' }]) {
    const f = fixture(new Map([['list:/system/bin', { ...directory(20, 10), ...changed }]]));
    assert.throws(() => traceServiceFile(target, f.read), /reader|listing/);
    assert.equal(f.calls.some(call => call.startsWith('stat:')), false);
  }
});

test('only complete unambiguous parent listings authorize missing-entry observations', () => {
  for (const text of [record(20, '040755', '.'), record(20, '040755', '.') + record(10, '100755', '..'),
    record(20, '040755', '.') + record(10, '040755', '..') + record(30, '100755', 'same') + record(31, '100755', 'same'),
    record(20, '040755', '.') + record(10, '040755', '..') + '/0/000000/0/0/unsafe\nname//\n']) {
    assert.throws(() => completeDirectoryListing(probe(text)), /listing|entries|identity/);
  }
  const f = fixture(new Map([['list:/system/bin', directory(99, 10)]]));
  assert.throws(() => traceServiceFile(target, f.read), /directory inode differs/);
});

test('unrelated metacharacter basenames stay listing data and never enter image requests', () => {
  const extra = record(31, '120777', '[', 6) + record(32, '120777', 'a"b;write', 7);
  const f = fixture(new Map([['list:/system/bin', directory(20, 10, record(30, '100755', 'perfservice', 35512, 0, 2000) + extra)]]));
  assert.equal(traceServiceFile(target, f.read).status, 'regular-file');
  assert.equal(f.calls.some(call => /\[|a"b/.test(call)), false);
  assert.equal(completeDirectoryListing(directory(20, 10, extra)).entries.length, 2);
});

test('regular file evidence binds entry/inode/label while leaving startup and policy gates false', () => {
  const f = fixture(), result = traceServiceFile(target, f.read);
  assert.equal(result.status, 'regular-file');
  assert.deepEqual([result.inode.inode, result.inode.mode, result.inode.uid, result.inode.gid, result.inode.size], [30, 0o755, 0, 2000, 35512]);
  assert.equal(result.security[0].label, 'u:object_r:perfservice_exec:s0');
  assert.equal(result.security[0].hex, label.toString('hex'));
  assert.deepEqual(result.securityAttributesNotRead, ['security.capability']);
  for (const gate of ['serviceImplementationIdentified', 'fileContextSelectionProven', 'initTransitionProven', 'serviceRegistrationProven',
    'capabilityNeedProven', 'runtimeValidated', 'unlistedSecurityAttributeAbsenceProven']) assert.equal(result[gate], false, gate);
});

test('entry/inode disagreement is fatal for inode number, type, mode, owner, group and size', () => {
  const entry = completeDirectoryListing(directory(20, 10, record(30, '100755', 'perfservice', 35512, 0, 2000))).entries[0];
  for (const text of [stat().stdout.replace('Inode: 30', 'Inode: 31'), stat('symlink').stdout, stat('regular', 30, '0644').stdout,
    stat().stdout.replace('User:     0', 'User:     1'), stat().stdout.replace('Group:  2000', 'Group:  1000'),
    stat().stdout.replace('Size: 35512', 'Size: 1'), 'Inode: 30 Type: regular Mode: 0755\n']) {
    assert.throws(() => inodeForListedEntry(probe(text), entry), /metadata differ|inode identity/);
  }
});

test('stat may list the stock recovery 43-byte label without displaying its value', () => {
  // Run 48029499436's base:/vendor/bin/install-recovery.sh inode text has
  // exactly this metadata-only xattr line; ea_get carries the actual bytes.
  const vendorLabel = Buffer.from('u:object_r:vendor_install_recovery_exec:s0\0');
  assert.equal(vendorLabel.length, 43);
  const raw = stat().stdout.replace(/^  security\.selinux .*$/m, '  security.selinux (43)');
  const f = fixture(new Map([
    ['stat:/system/bin/perfservice', probe(raw)],
    ['xattr:/system/bin/perfservice:security.selinux', { ...probe(''), bytes: vendorLabel }],
  ]));
  const result = traceServiceFile(target, f.read);
  assert.equal(result.security[0].bytes, 43);
  assert.equal(result.security[0].label, 'u:object_r:vendor_install_recovery_exec:s0');
  assert.equal(result.fileContextSelectionProven, false);
});

test('xattr read failures, mismatched lengths and invalid labels remain errors', () => {
  for (const reply of [{ ...probe(''), bytes: Buffer.from('x') }, { ...probe(''), bytes: Buffer.alloc(31, 65) },
    { ...probe(''), bytes: label, stderr: banner + 'ea_get: Extended attribute key not found\n' }, probe('')]) {
    const f = fixture(new Map([['xattr:/system/bin/perfservice:security.selinux', reply]]));
    assert.throws(() => traceServiceFile(target, f.read), /xattr|security.selinux|reader diagnostic/);
  }
});

test('final symlink retains its inode and raw fast-link text without xattr or target reads', () => {
  const f = fixture(new Map([
    ['list:/system/bin', directory(20, 10, record(30, '120755', 'perfservice', 35512, 0, 2000))],
    ['stat:/system/bin/perfservice', probe(stat('symlink').stdout + 'Fast link dest: "../../vendor/bin/real-perf"\n')],
  ]));
  const result = traceServiceFile(target, f.read);
  assert.equal(result.status, 'final-is-symlink');
  assert.equal(result.inode.fastLinkTargetText, '"../../vendor/bin/real-perf"');
  assert.equal(result.symlinkTargetResolved, false);
  assert.equal(f.calls.some(call => call.startsWith('xattr:')), false);
});

test('unsafe target path cannot invoke even the supplied transcript reader', () => {
  for (const imagePath of ['/system/../bin/perfservice', '/system/bin/a"b', '/system//bin/perfservice', '/']) {
    let read = false;
    assert.throws(() => traceServiceFile({ ...target, imagePath }, () => { read = true; }));
    assert.equal(read, false);
  }
});

test('actual collector rejects phone/self-hosted execution before image reads, mutations or tools', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'policy-domain-file-host-'));
  try {
    const marker = path.join(root, 'side-effect'), preload = path.join(root, 'observe.cjs');
    fs.writeFileSync(preload, `const fs = require('node:fs'), cp = require('node:child_process');
      const record = fs.writeFileSync.bind(fs);
      const fail = name => () => { record(process.env.POLICY_FILE_TEST_MARKER, name); throw new Error('Forbidden effect'); };
      for (const name of ['lstatSync','mkdirSync','writeFileSync','appendFileSync','unlinkSync','rmSync']) fs[name] = fail(name);
      for (const name of ['spawnSync','execFileSync']) cp[name] = fail(name);
      require('node:module').syncBuiltinESMExports();`);
    const modulePath = fileURLToPath(new URL('../scripts/policy-domain-file-evidence.mjs', import.meta.url));
    const source = `import { collectServiceFileEvidence } from ${JSON.stringify(modulePath)}; collectServiceFileEvidence({image:'/never-read'});`;
    for (const environment of [{ GITHUB_ACTIONS: 'false', RUNNER_OS: 'Android', RUNNER_ENVIRONMENT: '' },
      { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'self-hosted' }]) {
      const result = spawnSync(process.execPath, ['--require', preload, '--input-type=module', '-e', source], { encoding: 'utf8', timeout: 15000,
        env: { ...process.env, ...environment, NODE_OPTIONS: '', POLICY_FILE_TEST_MARKER: marker } });
      assert.equal(result.status, 1);
      assert.match(result.stderr, /GitHub-hosted Linux runner/);
      assert.equal(fs.existsSync(marker), false);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
