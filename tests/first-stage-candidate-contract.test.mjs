import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as vm from 'node:vm';
import { CANDIDATE_PINS, CANDIDATE_LIMITS, CANDIDATE_CLOSED_GATES, CPIO_FIELDS,
  CANDIDATE_REPOSITORY_INPUTS, CANDIDATE_REQUIRED_INPUTS, registerCandidateInputs,
  inspectCandidateCpio, compareCandidateCpio, authenticateCandidateReports, reviewCandidateReports,
  candidateSourceContract, verifyCandidateRamdisks, requireCandidateRunner, finalizeCandidateReport,
  writeCandidateReportPair } from '../scripts/first-stage-candidate-contract.mjs';
import { DT_PINS, DtAuditInputs } from '../scripts/first-stage-dt-audit.mjs';

const sha = b => createHash('sha256').update(b).digest('hex');
const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const firstStage = ['system', 'system_ext', 'product', 'vendor', 'odm']
  .map(p => `${p} /${p} ext4 ro wait,avb,logical,first_stage_mount\n`).join('');
const originalFstab = '# synthetic text only\r\n' + firstStage
  + '/dev/block/fixture /data f2fs nosuid,inlinecrypt wait,check,fileencryption=fixture,keydirectory=/metadata,quota\n';
const candidateFstab = '# synthetic text only\r\n' + firstStage
  + '/dev/block/fixture /data f2fs nosuid wait,check,quota\n';

function record(name, data = '', { crc = false, fields: changes = {}, pad = 0 } = {}) {
  const bytes = Buffer.from(data);
  const fields = [42, name === 'TRAILER!!!' ? 0 : 0o100640, 111, 222, 1, 123456,
    bytes.length, 7, 8, 9, 10, Buffer.byteLength(name) + 1,
    crc ? bytes.reduce((n, b) => (n + b) >>> 0, 0) : 0];
  for (const [key, value] of Object.entries(changes)) fields[CPIO_FIELDS.indexOf(key)] = value;
  const prefix = Buffer.from((crc ? '070702' : '070701') + fields.map(v => v.toString(16).padStart(8, '0')).join('') + name + '\0');
  return Buffer.concat([prefix, Buffer.alloc((4 - prefix.length % 4) % 4), bytes, Buffer.alloc((4 - bytes.length % 4) % 4, pad)]);
}
function archive({ candidate = false, crc = false, fstab = candidate ? candidateFstab : originalFstab,
  fields = {}, extra = [], init = 'synthetic-inert-init-text', order = false, tail = 17 } = {}) {
  const members = [record('init', init, { crc, fields: { mode: 0o100750 }, pad: 0x23 }),
    record('fstab.qcom', fstab, { crc, fields }), record('link', '/system/bin/init', { crc, fields: { mode: 0o120777 } })];
  if (order) members.reverse();
  return Buffer.concat([...members, ...extra, record('TRAILER!!!', '', { crc }), Buffer.alloc(tail)]);
}

for (const crc of [false, true]) test(`newc metadata comparison permits only the specified fstab edit (${crc ? 'CRC' : 'newc'})`, () => {
  const before = archive({ crc }), after = archive({ crc, candidate: true, tail: 43 });
  const hashes = [sha(before), sha(after)];
  const result = compareCandidateCpio(before, after);
  assert.equal(result.memberMetadataPreserved, true);
  assert.equal(result.trailerByteIdentical, true);
  assert.equal(result.allUntouchedRecordsByteIdentical, true);
  assert.equal(result.entries.length, 3);
  assert.equal(result.entries[1].sourceFields.uid, 111);
  assert.equal(result.entries[1].candidateFields.rdevminor, 10);
  assert.notEqual(result.entries[1].sourceFields.filesize, result.entries[1].candidateFields.filesize);
  assert.equal(result.changes.length, 1);
  assert.deepEqual(result.changes[0].removedFlags[0].removedMountFlags, ['inlinecrypt']);
  assert.equal(result.sourceTailBytes, 17);
  assert.equal(result.candidateTailBytes, 43);
  assert.deepEqual([sha(before), sha(after)], hashes);
});

for (const field of CPIO_FIELDS.filter(k => !['filesize', 'namesize', 'check'].includes(k))) {
  test(`reject changed fstab ${field}`, () => {
    const stock = archive(), parsed = inspectCandidateCpio(stock);
    const value = parsed.entries[1].fields[CPIO_FIELDS.indexOf(field)];
    assert.throws(() => compareCandidateCpio(stock, archive({ candidate: true, fields: { [field]: value + 1 } })), /metadata changed/);
  });
}

test('reject a directory-only patch, reordering and unrelated payload edits', () => {
  const stock = archive();
  assert.throws(() => compareCandidateCpio(stock, archive({ candidate: true,
    extra: [record('apex', '', { fields: { mode: 0o40755 } })] })), /member count changed/);
  assert.throws(() => compareCandidateCpio(stock, archive({ candidate: true, order: true })), /order\/name\/format/);
  assert.throws(() => compareCandidateCpio(stock, archive({ candidate: true, init: 'changed-inert-init-text' })), /record changed|metadata changed/);
});

test('reject fstab edits beyond the existing unencrypted candidate transformation', () => {
  const stock = archive();
  for (const fstab of [candidateFstab.replace('wait,avb,logical', 'wait,logical'), candidateFstab.replace('/system_ext', '/other'),
    candidateFstab.replace('check,quota', 'quota'), candidateFstab + '# unapproved extra change\n']) {
    assert.throws(() => compareCandidateCpio(stock, archive({ candidate: true, fstab })), /unreviewed change/);
  }
});

test('reject malformed names, duplicate members, truncated payloads and trailing nonzero data', () => {
  for (const name of ['../fstab.qcom', '/fstab.qcom', './fstab.qcom', 'a//fstab.qcom', 'a/../fstab.qcom', 'a\\fstab.qcom']) {
    assert.throws(() => inspectCandidateCpio(Buffer.concat([record(name), record('TRAILER!!!')])) , /unsafe CPIO name/);
  }
  assert.throws(() => inspectCandidateCpio(Buffer.concat([record('init'), record('init'), record('TRAILER!!!')])), /unsafe CPIO name/);
  assert.throws(() => inspectCandidateCpio(archive().subarray(0, 130)), /bounds/);
  const badTail = archive(); badTail[badTail.length - 1] = 1;
  assert.throws(() => inspectCandidateCpio(badTail), /trailer\/tail/);
  const badTerminator = archive(); badTerminator[114] = 1;
  assert.throws(() => inspectCandidateCpio(badTerminator), /terminator/);
});

test('verify checksums, format, bounded framing and special-file rejection without opening members', () => {
  const badCrc = archive({ crc: true }); badCrc[inspectCandidateCpio(badCrc).entries[0].headerAndName.length] ^= 1;
  assert.throws(() => inspectCandidateCpio(badCrc), /checksum/);
  const badCheck = archive(); badCheck.write('00000001', 102, 'ascii');
  assert.throws(() => inspectCandidateCpio(badCheck), /checksum/);
  const badMagic = archive(); badMagic.write('070707', 0, 'ascii');
  assert.throws(() => inspectCandidateCpio(badMagic), /header/);
  assert.throws(() => inspectCandidateCpio(Buffer.concat([record('device', '', { fields: { mode: 0o20600 } }), record('TRAILER!!!')])), /member type/);
  assert.throws(() => inspectCandidateCpio(Buffer.alloc(CANDIDATE_LIMITS.cpioBytes + 1)), /byte budget/);
  assert.throws(() => inspectCandidateCpio(Buffer.concat([record('init')])), /trailer missing/);
});

test('reject header text, trailer or untouched padding changes even when numeric metadata is unchanged', () => {
  const stock = archive(), candidate = archive({ candidate: true });
  const paddingChanged = Buffer.from(candidate), init = inspectCandidateCpio(candidate).entries[0];
  paddingChanged[init.record.length - 1] ^= 1;
  assert.throws(() => compareCandidateCpio(stock, paddingChanged), /Untouched CPIO record changed/);
  const trailerChanged = Buffer.from(candidate), trailerAt = candidate.length - 17 - inspectCandidateCpio(candidate).trailer.record.length;
  trailerChanged.write('00000001', trailerAt + 6, 'ascii');
  assert.throws(() => compareCandidateCpio(stock, trailerChanged), /trailer metadata/);
  const cased = Buffer.from(candidate), fstabAt = init.record.length;
  // 0x2a is the same inode; case changes are still outside the reviewed edit.
  cased.write('0000002A', fstabAt + 6, 'ascii');
  assert.throws(() => compareCandidateCpio(stock, cased), /header\/name bytes changed/);
});

test('existing candidate pins reject synthetic or substituted raw ramdisks', () => {
  assert.throws(() => verifyCandidateRamdisks(archive(), Buffer.from('fixture'), {}), /Pinned actual ramdisk/);
  assert.throws(() => authenticateCandidateReports({ profile: Buffer.from('{}') }), /Pinned candidate report differs/);
  assert.throws(() => candidateSourceContract({}), /Pinned contract source differs/);
});

const workspace = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
const runnerEnv = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64',
  GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_WORKSPACE: workspace, RUNNER_TEMP: '/home/runner/work/_temp',
  GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: 'a'.repeat(40) };
test('hosted guard rejects local environments, alternate repository/workspace and architectures', () => {
  requireCandidateRunner(runnerEnv, 'linux', 'x64', workspace);
  for (const [key, value] of [['GITHUB_ACTIONS', 'false'], ['RUNNER_ENVIRONMENT', 'self-hosted'],
    ['GITHUB_REPOSITORY', 'other/repo'], ['RUNNER_TEMP', '/tmp'], ['RUNNER_ARCH', 'ARM64']]) {
    assert.throws(() => requireCandidateRunner({ ...runnerEnv, [key]: value }, 'linux', 'x64', workspace));
  }
  assert.throws(() => requireCandidateRunner(runnerEnv, 'android', 'arm64', workspace));
  assert.throws(() => requireCandidateRunner({ ...runnerEnv, GITHUB_WORKSPACE: `${workspace}-other` }, 'linux', 'x64', `${workspace}-other`));
});

test('local CLI rejection happens before any output directory or cache access', () => {
  const before = fs.existsSync(path.join(project, 'first-stage-candidate-contract-reports'));
  const result = spawnSync(process.execPath, [path.join(project, 'scripts/first-stage-candidate-contract.mjs'), 'preflight'],
    { cwd: project, encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false' } });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /GitHub-hosted/);
  assert.equal(fs.existsSync(path.join(project, 'first-stage-candidate-contract-reports')), before);
});

const completedFields = { reportsAuthenticated: true, sourceContract: { checked: true }, ramdisk: { rawCpioCompared: true, ramdiskMetadataValidated: true } };
const registeredBaselines = CANDIDATE_REQUIRED_INPUTS.map(({ path, maximum }) => ({ path, maximum, baseline: 'registered' }));
const unchangedIntegrity = CANDIDATE_REQUIRED_INPUTS.map(({ path }) => ({ path, unchanged: true }));
test('finalization distinguishes a completed offline check from an unsatisfied candidate contract', () => {
  const report = finalizeCandidateReport({ ...completedFields, readyToFlash: true, candidateContractSatisfied: true }, [], unchangedIntegrity, true, registeredBaselines);
  assert.equal(report.auditCompleted, true);
  assert.equal(report.requiredInputCoverageComplete, true);
  assert.equal(report.inputRehashCompleted, true);
  assert.equal(report.status, 'completed-offline-check-candidate-contract-unresolved');
  for (const key of Object.keys(CANDIDATE_CLOSED_GATES)) assert.equal(report[key], false, key);
  assert.deepEqual(report.historicalNeverallow, { statements: 5350, failures: 16, conflictingAllows: 8, solved: false });
  for (const [errors, integrity, cleanup] of [[[new Error('fixture failure')], unchangedIntegrity, true],
    [[], [{ ...unchangedIntegrity[0], unchanged: false }, ...unchangedIntegrity.slice(1)], true],
    [[], [], true], [[], unchangedIntegrity, false]]) {
    assert.equal(finalizeCandidateReport(completedFields, errors, integrity, cleanup, registeredBaselines).auditCompleted, false);
  }
  assert.equal(finalizeCandidateReport({ reportsAuthenticated: true }, [], unchangedIntegrity, true, registeredBaselines).auditCompleted, false);
  for (const [integrity, baselines] of [[unchangedIntegrity, []], [unchangedIntegrity, registeredBaselines.slice(1)],
    [unchangedIntegrity.slice(1), registeredBaselines]]) {
    const incomplete = finalizeCandidateReport(completedFields, [], integrity, true, baselines);
    assert.equal(incomplete.inputRehashCompleted, false);
    assert.equal(incomplete.allInputsUnchanged, false);
    assert.equal(incomplete.auditCompleted, false);
  }
});

test('report pair binds summary to exact JSON and refuses existing outputs', () => {
  const directory = fs.mkdtempSync(path.join(project, 'compat/first-stage-candidate-contract/.test-'));
  try {
    const report = finalizeCandidateReport(completedFields, [], unchangedIntegrity, true, registeredBaselines);
    const outputs = writeCandidateReportPair(directory, report);
    assert.equal(outputs.length, 2);
    assert.ok(fs.readFileSync(path.join(directory, 'summary.md'), 'utf8').includes(outputs[0].sha256));
    assert.throws(() => writeCandidateReportPair(directory, report), /EEXIST/);
    for (const name of ['first-stage-candidate-contract.json', 'summary.md']) fs.unlinkSync(path.join(directory, name));
  } finally { fs.rmdirSync(directory); }
});

// All runner paths below are logical keys in memory. The shared production identity/read/rehash
// implementation receives this IO backend; no archive, image, extractor or phone path is opened.
const candidatePaths = CANDIDATE_REQUIRED_INPUTS.filter(entry => entry.group === 'candidate').map(entry => entry.path);
const combinedRoot = 'first-stage-candidate-contract-input/profile';
// Exact retained ZIP directory metadata from artifact 16139054313: 595 bytes, no payload.
const combinedEocd = Buffer.from('UEsFBgAAAAAIAAgAPQIAAB7JDAAAAA==', 'base64');
const combinedDirectory = Buffer.from('UEsBAi0DFAAIAAgAYTCIXaNqVZftAAAAbQEAABoAAAAAAAAAAAAgAKSBAAAAAGNhbmRpZGF0ZS9ib290LWNtZGxpbmUudHh0UEsBAi0DFAAIAAgAcDCIXa/cHWJ2DgAAgU8AAB8AAAAAAAAAAAAgAKSBNQEAAGNhbmRpZGF0ZS9wcm9maWxlLW1hbmlmZXN0Lmpzb25QSwECLQMUAAgACABhMIhdUKUWVEebDABinAwAJwAAAAAAAAAAACAApIH4DwAAY2FuZGlkYXRlL3JhbWRpc2stbm8tZW5jcnlwdGlvbi5jcGlvLmd6UEsBAi0DFAAIAAgAYzCIXRUvA+jaAwAA0Q0AAB8AAAAAAAAAAAAgAKSBlKsMAGNhbmRpZGF0ZS92ZW5kb3IvZXRjL2ZzdGFiLnFjb21QSwECLQMUAAgACABwMIhdr9wdYnYOAACBTwAAGQAAAAAAAAAAACAApIG7rwwAZXhwZXJpbWVudGFsLXByb2ZpbGUuanNvblBLAQItAxQACAAIAGEwiF0VLwPo2gMAANENAAAWAAAAAAAAAAAAIACkgXi+DAByYW1kaXNrLWZzdGFiLnFjb20udHh0UEsBAi0DFAAIAAgAcDCIXXXUcfEzAgAACAQAAAoAAAAAAAAAAAAgAKSBlsIMAHN1bW1hcnkubWRQSwECLQMUAAgACABjMIhdFS8D6NoDAADRDQAAFQAAAAAAAAAAACAApIEBxQwAdmVuZG9yLWZzdGFiLnFjb20udHh0', 'base64');
function combinedMembers() {
  const members = [];
  for (let offset = 0; offset < combinedDirectory.length;) {
    assert.ok(offset + 46 <= combinedDirectory.length);
    assert.equal(combinedDirectory.readUInt32LE(offset), 0x02014b50);
    const nameSize = combinedDirectory.readUInt16LE(offset + 28);
    const end = offset + 46 + nameSize + combinedDirectory.readUInt16LE(offset + 30) + combinedDirectory.readUInt16LE(offset + 32);
    assert.ok(end <= combinedDirectory.length);
    members.push({ name: combinedDirectory.subarray(offset + 46, offset + 46 + nameSize).toString('utf8'),
      bytes: combinedDirectory.readUInt32LE(offset + 24) });
    offset = end;
  }
  return members;
}

test('actual eight-member ZIP directory maps to one fixed historical profile download and direct candidate paths', () => {
  assert.equal(combinedEocd.length + combinedDirectory.length, 595);
  assert.equal(sha(combinedEocd), 'b2317770ef1dffacd8ae19896942a4d1f157ccb5b6a1e4f47c879f3f2d9ec235');
  assert.equal(sha(combinedDirectory), '1d90e60f797ff7ac1dc50aedcab121f25327e8c454cf795c6ae5d8d7e470d867');
  assert.equal(combinedEocd.readUInt32LE(0), 0x06054b50);
  assert.equal(combinedEocd.readUInt16LE(10), 8);
  assert.equal(combinedEocd.readUInt32LE(12), combinedDirectory.length);
  assert.equal(combinedEocd.readUInt32LE(16), 837918);
  assert.equal(combinedEocd.readUInt32LE(16) + combinedDirectory.length + combinedEocd.length, 838513);
  const members = combinedMembers();
  assert.equal(members.length, 8);
  assert.equal(new Set(members.map(member => member.name)).size, 8);
  const workflow = fs.readFileSync(path.join(project, '.github/workflows/first-stage-candidate-contract.yml'), 'utf8');
  const downloads = workflow.split(/(?=^      - )/m).filter(step => step.includes('uses: actions/download-artifact@v4')
    && /run-id: '47998854348'/.test(step));
  assert.equal(downloads.length, 1, 'Consume the combined artifact once');
  assert.match(downloads[0], /^          name: vayu-a10-experimental-profile$/m);
  assert.match(downloads[0], new RegExp(`^          path: ${combinedRoot}/$`, 'm'));
  assert.doesNotMatch(workflow, /vayu-a10-experimental-profile-candidate|first-stage-candidate-contract-input\/candidate\//);
  for (const [key, member] of [['manifest', 'candidate/profile-manifest.json'],
    ['gzip', 'candidate/ramdisk-no-encryption.cpio.gz'], ['cmdline', 'candidate/boot-cmdline.txt'],
    ['profile', 'experimental-profile.json']]) {
    const entry = CANDIDATE_REQUIRED_INPUTS.find(input => input.key === key);
    assert.equal(entry.path, `${combinedRoot}/${member}`);
    assert.ok(members.some(input => input.name === member && input.bytes <= entry.maximum));
  }
  assert.equal(members.find(member => member.name === 'candidate/profile-manifest.json').bytes,
    CANDIDATE_PINS.reports.find(pin => pin.id === 'profile').bytes);
  assert.equal(members.find(member => member.name === 'candidate/ramdisk-no-encryption.cpio.gz').bytes, CANDIDATE_PINS.candidate.gzipBytes);
  assert.equal(members.find(member => member.name === 'candidate/boot-cmdline.txt').bytes, 365);
});

function memoryInputs() {
  const files = new Map(), directories = new Set(), opened = new Map(), attempts = [], opens = [];
  const cmdline = 'synthetic inert cmdline';
  const profile = Buffer.from(JSON.stringify({ cmdline: { candidate: cmdline } }));
  let nextInode = 1, nextFd = 1;
  const put = (relative, bytes) => {
    const filename = path.join(project, relative);
    files.set(filename, { bytes: Buffer.from(bytes), inode: BigInt(nextInode++), type: 'regular' });
    for (let at = path.dirname(filename); ; at = path.dirname(at)) {
      directories.add(at); if (at === path.dirname(at)) break;
    }
  };
  for (const entry of CANDIDATE_REQUIRED_INPUTS) {
    if (entry.group === 'candidate' || entry.key === 'profile') continue;
    let bytes = Buffer.from('synthetic inert input text');
    if (entry.path === 'roms.json') bytes = Buffer.from('[]');
    if (entry.path === 'port-plan.json') bytes = Buffer.from('{}');
    put(entry.path, bytes);
  }
  // Seed the actual combined directory independently of the checker's path plan. Payloads are inert text.
  for (const member of combinedMembers()) {
    let bytes = Buffer.from('synthetic inert combined member');
    if (['experimental-profile.json', 'candidate/profile-manifest.json'].includes(member.name)) bytes = profile;
    if (member.name === 'candidate/boot-cmdline.txt') bytes = Buffer.from(`${cmdline}\n`);
    put(`${combinedRoot}/${member.name}`, bytes);
  }
  const missing = filename => Object.assign(new Error(`ENOENT: synthetic missing input ${filename}`), { code: 'ENOENT' });
  const get = filename => { const file = files.get(filename); if (!file) throw missing(filename); return file; };
  const stat = file => ({ dev: 1n, ino: file.inode, mode: 0o100600n, uid: 1n, gid: 1n, nlink: 1n,
    size: BigInt(file.reportedSize ?? file.bytes.length), mtimeNs: 1n, ctimeNs: 1n,
    isFile: () => file.type === 'regular', isDirectory: () => file.type === 'directory',
    isSymbolicLink: () => file.type === 'symlink', isFIFO: () => false, isSocket: () => false,
    isCharacterDevice: () => false, isBlockDevice: () => false });
  const io = {
    lstatSync: filename => files.has(filename) ? stat(get(filename)) : directories.has(filename)
      ? stat({ inode: 0n, type: 'directory', bytes: Buffer.alloc(0) }) : (() => { throw missing(filename); })(),
    openSync(filename) { get(filename); opens.push(filename); const fd = nextFd++; opened.set(fd, filename); return fd; },
    fstatSync: fd => stat(get(opened.get(fd))),
    createReadStream: (_name, { fd }) => (async function* () { yield Buffer.from(get(opened.get(fd)).bytes); })(),
    readFileSync: filename => Buffer.from(get(filename).bytes),
    closeSync: fd => opened.delete(fd),
  };
  const inputs = new (class extends DtAuditInputs {
    constructor() { super({ io }); }
    async track(filename, maximum) {
      attempts.push(path.relative(project, filename));
      const identity = await super.track(filename, maximum);
      // Model only the hosted checksum gate for inert cache text. The real rehash record keeps its real identity.
      return filename === path.join(project, CANDIDATE_REQUIRED_INPUTS[0].path)
        ? { ...identity, md5: DT_PINS.base.md5, sha256: DT_PINS.base.sha256 } : identity;
    }
  })();
  return { inputs, files, attempts, opens, opened, put, cmdline };
}

const checkerText = fs.readFileSync(path.join(project, 'scripts/first-stage-candidate-contract.mjs'), 'utf8');
const mainStart = checkerText.indexOf('export async function main()');
const mainEnd = checkerText.indexOf('\nif (process.argv[1]', mainStart);
assert.ok(mainStart >= 0 && mainEnd > mainStart);
const memoryMain = checkerText.slice(mainStart, mainEnd).replace('export async function main()', 'async function main()');
async function runMemoryFailure(scenario, missingCombinedMember) {
  const memory = memoryInputs(), calls = [], prefix = 'first-stage-candidate-contract';
  if (scenario === 'missing-later-report') memory.files.delete(path.join(project, `${prefix}-input/dt/first-stage-dt-audit.json`));
  if (scenario === 'corrupt-manifest') memory.put(candidatePaths[0], 'synthetic corrupt manifest');
  if (scenario === 'corrupt-cmdline') memory.put(`${combinedRoot}/candidate/boot-cmdline.txt`, 'synthetic corrupt cmdline');
  const missingPath = missingCombinedMember && `${combinedRoot}/${missingCombinedMember}`;
  if (missingPath) memory.files.delete(path.join(project, missingPath));
  let final;
  const unexpected = () => { calls.push('unexpected-image-or-process'); throw new Error('Unexpected image/process operation in memory regression'); };
  const context = { Buffer, path, project, prefix, MiB: 1024 ** 2, CANDIDATE_PINS, CANDIDATE_LIMITS,
    CANDIDATE_CLOSED_GATES, DT_PINS, registerCandidateInputs, finalizeCandidateReport,
    process: { argv: ['node', 'memory-checker.mjs'], env: { ...runnerEnv,
      FIRST_STAGE_CANDIDATE_CONTRACT_TESTS: scenario === 'focused-tests-failed' ? 'failure' : 'success' } },
    requireCandidateRunner() {}, canonical() {},
    DtAuditInputs: function () { return memory.inputs; },
    fs: { mkdirSync() {}, mkdtempSync: () => '/memory/inert-work', rmdirSync() {} },
    validateDtProject() {},
    authenticateCandidateReports() {
      calls.push('report-authentication');
      for (const filename of candidatePaths) assert.ok(memory.attempts.includes(filename), filename);
      return { profile: { cmdline: { candidate: memory.cmdline } }, boot: { boot: { header: { cmdline: memory.cmdline } } } };
    },
    reviewCandidateReports: () => ({ modeledOnly: true }),
    async fetchCandidateSource() { calls.push('source-fetch'); throw new Error('synthetic source-fetch error'); },
    candidateSourceContract: unexpected, exclusiveWrite: unexpected, execFileSync: unexpected,
    splitBootV2: unexpected, gunzipSync: unexpected, verifyCandidateRamdisks: unexpected, sha,
    writeCandidateReportPair(_directory, value) { final = value; },
  };
  await vm.runInNewContext(`${memoryMain}\nmain()`, context, { timeout: 1000 });
  assert.ok(final);
  assert.equal(final.auditCompleted, false);
  assert.equal(context.process.exitCode, 1);
  assert.equal(memory.opened.size, 0);
  assert.ok(!calls.includes('unexpected-image-or-process'));
  for (const filename of candidatePaths) {
    if (filename === missingPath) {
      assert.equal(final.inputCoverage.find(row => row.path === filename)?.baseline, 'missing', filename);
      assert.ok(!final.integrity.some(row => row.path === filename), filename);
      continue;
    }
    assert.equal(final.inputCoverage.find(row => row.path === filename)?.baseline, 'registered', filename);
    assert.equal(final.integrity.find(row => row.path === filename)?.unchanged, true, filename);
  }
  return { final, calls };
}

for (const [scenario, message] of [['missing-later-report', /Required pinned input\/cache/],
  ['focused-tests-failed', /Focused workflow tests/], ['source-fetch-failed', /synthetic source-fetch error/],
  ['corrupt-manifest', /Candidate manifest differs/], ['corrupt-cmdline', /Candidate cmdline binding differs/]]) {
  test(`memory main rehashes all restored candidate inputs after ${scenario}`, async () => {
    const { final, calls } = await runMemoryFailure(scenario);
    assert.ok(final.errors.some(error => message.test(error)), final.errors.join('\n'));
    const complete = scenario !== 'missing-later-report';
    assert.equal(final.requiredInputCoverageComplete, complete);
    assert.equal(final.inputRehashCompleted, complete);
    assert.equal(final.allInputsUnchanged, complete);
    if (scenario === 'missing-later-report') {
      assert.equal(final.inputCoverage.find(row => row.path.endsWith('/dt/first-stage-dt-audit.json')).baseline, 'missing');
      assert.ok(!calls.includes('report-authentication'));
    }
    assert.equal(calls.filter(call => call === 'source-fetch').length, scenario === 'source-fetch-failed' ? 1 : 0);
  });
}

for (const member of ['experimental-profile.json', 'candidate/profile-manifest.json',
  'candidate/ramdisk-no-encryption.cpio.gz', 'candidate/boot-cmdline.txt']) {
  test(`missing combined artifact member ${member} blocks coverage while registering all other inputs`, async () => {
    const { final, calls } = await runMemoryFailure('missing-combined-member', member);
    const missing = final.inputCoverage.find(row => row.path === `${combinedRoot}/${member}`);
    assert.equal(missing.baseline, 'missing');
    assert.equal(missing.rehashed, false);
    assert.equal(final.requiredInputCoverageComplete, false);
    assert.equal(final.inputRehashCompleted, false);
    assert.equal(final.allInputsUnchanged, false);
    assert.ok(!calls.includes('report-authentication'));
    assert.ok(!calls.includes('source-fetch'));
    assert.ok(final.errors.some(error => /Required pinned input\/cache/.test(error)));
    for (const entry of CANDIDATE_REQUIRED_INPUTS.filter(input => input.path !== missing.path)) {
      assert.equal(final.integrity.find(row => row.path === entry.path)?.unchanged, true, entry.path);
    }
  });
}

test('inert corrupt gzip at the real combined member path is registered but rejected by exact payload pins', async () => {
  const memory = memoryInputs(), errors = [], registrations = [];
  memory.put(`${combinedRoot}/candidate/ramdisk-no-encryption.cpio.gz`, 'corrupt gzip placeholder; never decompress');
  const values = await registerCandidateInputs(memory.inputs, errors, registrations);
  assert.equal(errors.length, 0);
  try { verifyCandidateRamdisks(Buffer.from('inert stock placeholder'), values.candidate.gzip, {}); }
  catch (error) { errors.push(error); }
  assert.equal(errors.length, 1);
  assert.match(errors[0].message, /Pinned actual ramdisk bytes differ/);
  const final = finalizeCandidateReport({ reportsAuthenticated: true }, errors, await memory.inputs.rehash(), true, registrations);
  assert.equal(final.integrity.find(row => row.path === `${combinedRoot}/candidate/ramdisk-no-encryption.cpio.gz`)?.unchanged, true);
  assert.equal(final.requiredInputCoverageComplete, true);
  assert.equal(final.inputRehashCompleted, true);
  assert.equal(final.auditCompleted, false);
  assert.equal(memory.opened.size, 0);
});

for (const [index, fault] of [[0, 'missing'], [1, 'over-budget'], [2, 'symlink']]) {
  test(`independent candidate registration retains ${fault} coverage and attempts remaining inputs`, async () => {
    const memory = memoryInputs(), filename = path.join(project, candidatePaths[index]);
    if (fault === 'missing') memory.files.delete(filename);
    if (fault === 'over-budget') memory.files.get(filename).reportedSize = CANDIDATE_LIMITS.gzipBytes + 1;
    if (fault === 'symlink') memory.files.get(filename).type = 'symlink';
    const errors = [], registrations = [];
    await registerCandidateInputs(memory.inputs, errors, registrations);
    assert.equal(errors.length, 1);
    assert.deepEqual(memory.attempts, CANDIDATE_REQUIRED_INPUTS.map(entry => entry.path));
    assert.ok(!memory.opens.includes(filename), 'Rejected or missing file must not be opened');
    const final = finalizeCandidateReport(completedFields, errors, await memory.inputs.rehash(), true, registrations);
    const coverage = final.inputCoverage.find(row => row.path === candidatePaths[index]);
    assert.equal(coverage.baseline, fault === 'missing' ? 'missing' : 'rejected');
    assert.equal(coverage.rehashed, false);
    assert.equal(coverage.rejection.path, filename);
    assert.equal(final.requiredInputCoverageComplete, false);
    assert.equal(final.inputRehashCompleted, false);
    assert.equal(final.allInputsUnchanged, false);
    assert.equal(final.auditCompleted, false);
    for (const other of candidatePaths.filter(file => file !== candidatePaths[index])) {
      assert.equal(final.integrity.find(row => row.path === other)?.unchanged, true, other);
    }
    assert.equal(memory.opened.size, 0);
  });
}

test('tracked repository inputs cover the locally loaded relative ESM import closure', () => {
  const closure = new Set();
  function visit(file) {
    if (closure.has(file)) return;
    closure.add(file);
    const text = fs.readFileSync(path.join(project, file), 'utf8');
    assert.doesNotMatch(text, /\bimport\s*\(/, `Review dynamic import tracking in ${file}`);
    for (const match of text.matchAll(/\b(?:import|export)\s+(?:[^;'\"]*?\s+from\s+)?['\"](\.[^'\"]+)['\"]/g)) {
      visit(path.posix.normalize(path.posix.join(path.posix.dirname(file), match[1])));
    }
  }
  visit('scripts/first-stage-candidate-contract.mjs');
  assert.ok(closure.has('scripts/stream-ota.mjs'));
  for (const file of closure) assert.ok(CANDIDATE_REPOSITORY_INPUTS.includes(file), `Untracked loaded source: ${file}`);
});

test('mutation of inert transitive stream-ota input fails the real cleanup rehash and final integrity', async () => {
  const memory = memoryInputs(), errors = [], registrations = [];
  await registerCandidateInputs(memory.inputs, errors, registrations);
  assert.equal(errors.length, 0);
  const filename = path.join(project, 'scripts/stream-ota.mjs');
  memory.files.get(filename).bytes[0] ^= 1;
  const final = finalizeCandidateReport(completedFields, errors, await memory.inputs.rehash(), true, registrations);
  assert.equal(final.requiredInputCoverageComplete, true);
  assert.equal(final.inputRehashCompleted, true);
  assert.equal(final.integrity.find(row => row.path === 'scripts/stream-ota.mjs')?.unchanged, false);
  assert.equal(final.allInputsUnchanged, false);
  assert.equal(final.auditCompleted, false);
  assert.equal(memory.opened.size, 0);
});

// Optional existing text/report files only. Neither variable enables hosted image/native work.
const reportFiles = process.env.FIRST_STAGE_CANDIDATE_CONTRACT_REPORT_FILES;
test('existing small combined manifest/cmdline match exact historical profile and reject corruption', { skip: !reportFiles }, () => {
  const files = JSON.parse(reportFiles), root = path.dirname(files.profile);
  const blobs = Object.fromEntries(CANDIDATE_PINS.reports.map(pin => [pin.id, fs.readFileSync(files[pin.id])]));
  const reports = authenticateCandidateReports(blobs);
  const manifest = fs.readFileSync(path.join(root, 'candidate/profile-manifest.json'));
  const cmdline = fs.readFileSync(path.join(root, 'candidate/boot-cmdline.txt'));
  assert.ok(manifest.equals(blobs.profile));
  assert.equal(sha(manifest), '0599a170a15a4dac71bad2432a53a6caa394b6fdac4a0b13706e790fb3f32ecd');
  assert.equal(cmdline.length, 365);
  assert.equal(sha(cmdline), '41de34b63d179b45d189b7c789dbd105cc56a3f87af4a9826514cb4b13c19c04');
  assert.equal(cmdline.toString(), `${reports.profile.cmdline.candidate}\n`);
  assert.equal(reports.boot.boot.header.cmdline, reports.profile.cmdline.candidate);
  const corruptManifest = Buffer.from(manifest); corruptManifest[0] ^= 1;
  assert.ok(!corruptManifest.equals(blobs.profile));
  assert.throws(() => authenticateCandidateReports({ ...blobs, profile: corruptManifest }), /Pinned candidate report differs: profile/);
  const corruptCmdline = Buffer.from(cmdline); corruptCmdline[0] ^= 1;
  assert.notEqual(corruptCmdline.toString(), `${reports.profile.cmdline.candidate}\n`);
});

test('authenticated actual small reports retain DT uncertainty and the synthetic-only parser limit', { skip: !reportFiles }, () => {
  const files = JSON.parse(reportFiles), blobs = Object.fromEntries(CANDIDATE_PINS.reports.map(pin => [pin.id, fs.readFileSync(files[pin.id])]));
  const reports = authenticateCandidateReports(blobs), review = reviewCandidateReports(reports);
  assert.equal(review.candidateRamdiskBoundToBootReport, true);
  assert.equal(review.ramdiskMetadataValidated, false);
  assert.equal(review.apexDirectoryInInitialRamdisk, false);
  assert.equal(review.firstStageRamdiskSubtreePresent, false);
  assert.equal(review.initialFallback.conditionalPath, '/fstab.qcom');
  assert.equal(review.forceNormalBootFallback.conditionalPath, null);
  assert.equal(review.forceNormalBootFallback.visibleFileCount, 0);
  assert.equal(review.dtScenarios.length, 5);
  for (const scenario of review.dtScenarios.slice(0, 4)) {
    assert.deepEqual(scenario.mountPointsIfDtAccepted, ['/vendor']);
    assert.ok(scenario.missingCandidateLogicalMountsIfDtAccepted.includes('/system'));
  }
  assert.equal(review.dtScenarios[4].mountPointsIfDtAccepted, null);
  assert.equal(review.nativeParserEvidence.passed, 7);
  assert.equal(review.nativeParserEvidence.actualCandidateOrDtFstabParsed, false);
  const altered = Buffer.from(blobs.boot); altered[altered.length - 1] ^= 1;
  assert.throws(() => authenticateCandidateReports({ ...blobs, boot: altered }), /Pinned candidate report differs/);
  for (const mutate of [r => { r.boot.components.find(c => c.name === 'ramdisk').sha256 = '0'.repeat(64); },
    r => { r.dt.actualDtSelectionKnown = true; }, r => { r.profile.ramdisk.entries[0].mode++; },
    r => { r.fstabNative.controls[0].passed = false; }, r => { r.profile.fstabs[0].review.firstStageMounts = []; }]) {
    const changed = structuredClone(reports); mutate(changed);
    assert.throws(() => reviewCandidateReports(changed));
  }
});

const sourceRoot = process.env.FIRST_STAGE_CANDIDATE_CONTRACT_SOURCE_TEXT;
test('actual pinned source puts Q namespace setup before RC loading and retains the mixed-source APEX gap', { skip: !sourceRoot }, () => {
  const sources = Object.fromEntries(CANDIDATE_PINS.sources.map(pin => [pin.id,
    fs.readFileSync(path.join(sourceRoot, `${pin.role}-${pin.member.replaceAll('/', '-')}`))]));
  const result = candidateSourceContract(sources);
  assert.equal(result.observations.length, 9);
  assert.equal(result.qNamespaceSetupPrecedesBootScripts, true);
  assert.equal(result.apexTmpfsProvidedAtPinnedRFirstQNextCreationSites, false);
  assert.equal(result.directoryAloneSuppliesRequiredMount, false);
  assert.equal(result.rcOnlyCorrectionReachesPrerequisiteInTimeOnPinnedSource, false);
  assert.equal(result.sourceFunctionsExecuted, false);
  const changed = { ...sources, 'q-init': Buffer.concat([sources['q-init'], Buffer.from('\n')]) };
  assert.throws(() => candidateSourceContract(changed), /Pinned contract source differs/);
});
