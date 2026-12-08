import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { DT_PINS, DT_LIMITS, DT_CLOSED_GATES, requireDtRunner, validateDtProject, fdtFrame,
  splitDtbSequence, parseDtboTable, avbPayloadBoundary, authenticateReport, validateReportSet,
  validateNativeInventory, observeDtFstab, ramdiskViews, observeFallback, sourceContractObservations,
  finalizedDtReport, persistDtReports, DtAuditInputs, DT_HOST_TOOLS, exclusiveWrite } from '../scripts/first-stage-dt-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
function framedTree() {
  // Framing fixture only. Native controls separately require dtc + fdt_check_full on the hosted runner.
  const bytes = Buffer.alloc(72);
  [0xd00dfeed, bytes.length, 56, 72, 40, 17, 16, 0, 0, 16].forEach((n, i) => bytes.writeUInt32BE(n, i * 4));
  bytes.writeUInt32BE(1, 56); bytes.writeUInt32BE(2, 64); bytes.writeUInt32BE(9, 68);
  return bytes;
}
function table(trees = [framedTree()], version = 0) {
  const start = 32 + trees.length * 32, total = start + trees.reduce((n, b) => n + b.length, 0);
  const bytes = Buffer.alloc(total);
  [0xd7b7ab1e, total, 32, 32, trees.length, 32, 4096, version].forEach((n, i) => bytes.writeUInt32BE(n, i * 4));
  let offset = start;
  trees.forEach((tree, i) => {
    [tree.length, offset, 0x10000 + i, 0xff, 0, 0x1234, 0, 0].forEach((n, j) => bytes.writeUInt32BE(n, 32 + i * 32 + j * 4));
    tree.copy(bytes, offset); offset += tree.length;
  });
  return bytes;
}
function withFooter(payload) {
  const bytes = Buffer.alloc(payload.length + 256 + 64); payload.copy(bytes);
  bytes.write('AVB0', payload.length); const at = bytes.length - 64;
  bytes.write('AVBf', at); bytes.writeUInt32BE(1, at + 4);
  bytes.writeBigUInt64BE(BigInt(payload.length), at + 12);
  bytes.writeBigUInt64BE(BigInt(payload.length), at + 20); bytes.writeBigUInt64BE(256n, at + 28);
  return bytes;
}
const prop = (name, value) => { const b = Buffer.from(`${value}\0`); return { name, bytes: b.length, hex: b.toString('hex'), offset: 0 }; };
const node = (where, values = {}) => ({ path: where, offset: 0, properties: Object.entries(values).map(([k, v]) => prop(k, v)) });
function inventory(children = { system: {} }, status) {
  const prefix = '/firmware/android/fstab';
  const nodes = [node('/'), node('/firmware/android', { compatible: 'android,firmware' }),
    node(prefix, { compatible: 'android,fstab', ...(status === undefined ? {} : { status }) })];
  for (const [name, values] of Object.entries(children)) nodes.push(node(`${prefix}/${name}`,
    { dev: name, type: 'ext4', mnt_flags: 'ro', fsmgr_flags: 'wait,logical,avb=vbmeta_system', ...values }));
  return { schema: 1, validator: 'libfdt:fdt_check_full', valid: true, totalsize: 72, nodes,
    nodeCount: nodes.length, propertyCount: nodes.reduce((n, x) => n + x.properties.length, 0) };
}
const runner = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted',
  GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_WORKSPACE: project, GITHUB_RUN_ID: '123',
  GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: 'a'.repeat(40), RUNNER_TEMP: '/hosted/temp' };

function packageFixture(t, owner = 'unzip', version = '6.0-28ubuntu4.1') {
  const temporary = process.platform === 'android' ? '/data/data/com.termux/files/usr/tmp/opencode' : tmpdir();
  const root = fs.mkdtempSync(path.join(fs.realpathSync(temporary), 'first-stage-dt-audit-package-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const mapped = name => path.join(root, name.slice(1));
  for (const name of ['/usr/bin', '/usr/lib/x86_64-linux-gnu', '/etc/alternatives']) fs.mkdirSync(mapped(name), { recursive: true });
  const opens = [], aliases = [], queries = [];
  const io = { ...fs, lstatSync: (name, options) => fs.lstatSync(mapped(name), options),
    readlinkSync: name => { aliases.push(name); return fs.readlinkSync(mapped(name)); },
    openSync: (name, flags) => { opens.push({ name, flags }); return fs.openSync(mapped(name), flags); },
    readFileSync: name => fs.readFileSync(mapped(name)) };
  const query = async (kind, value) => {
    queries.push({ kind, value });
    return kind === 'owner' ? `${owner}: ${value}\n` : `${owner}\t${version}\tamd64\tinstall ok installed\n`;
  };
  const text = 'ordinary small package-file fixture; no executable code\n';
  const put = name => fs.writeFileSync(mapped(name), text, { flag: 'wx' });
  return { root, mapped, io, opens, aliases, queries, query, text, put };
}
function identityRejection(error, expected) {
  assert.ok(error.inputIdentity);
  for (const [key, value] of Object.entries(expected)) assert.equal(error.inputIdentity[key], value, key);
  for (const key of ['path', 'type', 'nlink', 'size', 'maximum']) assert.ok(Object.hasOwn(error.inputIdentity, key), key);
  assert.ok(error.message.length < 4096);
  return true;
}

test('production tool registry hashes and rehashes a real hardlink only after exact package membership', async t => {
  const f = packageFixture(t); f.put('/usr/bin/unzip'); fs.linkSync(f.mapped('/usr/bin/unzip'), f.mapped('/usr/bin/zipinfo'));
  const inputs = new DtAuditInputs({ io: f.io }), identity = await inputs.trackPackageTool('/usr/bin/unzip', f.query);
  assert.equal(identity.nlink, '2'); assert.equal(identity.actual, '/usr/bin/unzip');
  assert.equal(identity.sha256, hash(Buffer.from(f.text))); assert.equal(identity.package.owner, 'unzip');
  assert.equal(identity.package.architecture, 'amd64'); assert.equal(identity.package.status, 'install ok installed');
  assert.deepEqual((await inputs.rehash()).map(r => [r.kind, r.nlink, r.unchanged]), [['host-package', '2', true]]);
  assert.equal(f.queries.length, 4, 'Ownership and installed status are checked again in cleanup');
  assert.ok(f.opens.every(o => (o.flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR)) === 0));
  assert.ok(f.opens.every(o => (o.flags & fs.constants.O_NOFOLLOW) !== 0));
  await assert.rejects(inputs.track('/usr/bin/unzip'), e => identityRejection(e, { kind: 'independent', type: 'regular', nlink: '2' }));
});
test('real linked source, archive and evidence fixtures retain nlink=1 requirement; linked outputs cannot be overwritten', async t => {
  const f = packageFixture(t), inputs = new DtAuditInputs();
  for (const name of ['source.txt', 'archive.fixture.txt', 'evidence.txt']) {
    const file = path.join(f.root, name); fs.writeFileSync(file, f.text); fs.linkSync(file, `${file}.alias`);
    await assert.rejects(inputs.track(file), e => identityRejection(e, { path: file, kind: 'independent', type: 'regular', nlink: '2', size: String(Buffer.byteLength(f.text)) }));
  }
  const output = path.join(f.root, 'output.txt'); fs.writeFileSync(output, f.text); fs.linkSync(output, `${output}.alias`);
  assert.throws(() => exclusiveWrite(output, 'overwrite', 100), { code: 'EEXIST' });
  assert.equal(fs.readFileSync(`${output}.alias`, 'utf8'), f.text); assert.equal(inputs.records.size, 0);
});
test('independent source cap is enforced on actual small text before opening', async t => {
  const f = packageFixture(t), file = path.join(f.root, 'bounded.txt'); fs.writeFileSync(file, f.text);
  let opened = false;
  const inputs = new DtAuditInputs({ io: { ...fs, openSync: () => { opened = true; throw new Error('must not open'); } } });
  await assert.rejects(inputs.track(file, 4), e => identityRejection(e, { path: file, maximum: '4', size: String(Buffer.byteLength(f.text)), nlink: '1' }));
  assert.equal(opened, false);
});
test('package hardlink rule retains the production 64 MiB cap before any read', async t => {
  const f = packageFixture(t); f.put('/usr/bin/unzip'); fs.linkSync(f.mapped('/usr/bin/unzip'), f.mapped('/usr/bin/zipinfo'));
  const baseStat = f.io.lstatSync;
  f.io.lstatSync = (name, options) => {
    const st = baseStat(name, options);
    // Inject only oversized metadata; do not create/download a large file locally.
    return name === '/usr/bin/unzip' ? new Proxy(st, { get: (target, key) => key === 'size' ? BigInt(DT_LIMITS.hostToolBytes) + 1n
      : typeof target[key] === 'function' ? target[key].bind(target) : target[key] }) : st;
  };
  await assert.rejects(new DtAuditInputs({ io: f.io }).trackPackageTool('/usr/bin/unzip', f.query), e => identityRejection(e,
    { path: '/usr/bin/unzip', kind: 'host-package', type: 'regular', nlink: '2', size: String(DT_LIMITS.hostToolBytes + 1), maximum: String(DT_LIMITS.hostToolBytes) }));
  assert.equal(f.opens.length, 0);
});
test('package exception requires one exact canonical dpkg owner and an installed amd64 package', async t => {
  const f = packageFixture(t); f.put('/usr/bin/unzip');
  for (const [owner, status] of [
    ['bash: /usr/bin/unzip\n', ''], ['unzip: /usr/bin/zipinfo\n', ''], ['unzip: /usr/bin/unzip\nother: /usr/bin/unzip\n', ''],
    ['unzip: /usr/bin/unzip\n', 'unzip\t6.0\tarm64\tinstall ok installed\n'],
    ['unzip: /usr/bin/unzip\n', 'unzip\t6.0\tamd64\tdeinstall ok config-files\n'],
    ['unzip: /usr/bin/unzip\n', 'other\t6.0\tamd64\tinstall ok installed\n'],
    ['x'.repeat(4097), ''], ['unzip: /usr/bin/unzip\n', 'x'.repeat(4097)],
  ]) {
    await assert.rejects(new DtAuditInputs({ io: f.io }).trackPackageTool('/usr/bin/unzip', async kind => kind === 'owner' ? owner : status),
      e => identityRejection(e, { path: '/usr/bin/unzip', requested: '/usr/bin/unzip', kind: 'host-package', type: 'regular', nlink: '1' }));
  }
  assert.equal(f.opens.length, 0);
});
test('known compiler leaf aliases and libfdt canonical filename are resolved without realpath or native tools', async t => {
  const f = packageFixture(t, 'gcc-13-x86-64-linux-gnu', '13.3.0-6ubuntu2~24.04'); f.put('/usr/bin/x86_64-linux-gnu-gcc-13');
  for (const [name, target] of [['/usr/bin/cc', '/etc/alternatives/cc'], ['/etc/alternatives/cc', '/usr/bin/gcc'],
    ['/usr/bin/gcc', 'gcc-13'], ['/usr/bin/gcc-13', 'x86_64-linux-gnu-gcc-13']]) fs.symlinkSync(target, f.mapped(name));
  const inputs = new DtAuditInputs({ io: f.io });
  assert.equal((await inputs.trackPackageTool('/usr/bin/cc', f.query)).actual, '/usr/bin/x86_64-linux-gnu-gcc-13');
  assert.deepEqual(f.aliases, ['/usr/bin/cc', '/etc/alternatives/cc', '/usr/bin/gcc', '/usr/bin/gcc-13']);
  const library = packageFixture(t, 'libfdt1:amd64', '1.7.0-2build1'); library.put('/usr/lib/x86_64-linux-gnu/libfdt-1.7.0.so');
  fs.symlinkSync('libfdt-1.7.0.so', library.mapped('/usr/lib/x86_64-linux-gnu/libfdt.so.1'));
  assert.equal((await new DtAuditInputs({ io: library.io }).trackPackageTool('/usr/lib/x86_64-linux-gnu/libfdt.so.1', library.query)).package.owner, 'libfdt1:amd64');
  assert.equal(DT_HOST_TOOLS.length, 4);
});
test('unlisted tool or leaf alias is rejected before any arbitrary target metadata or bytes are read', async t => {
  const f = packageFixture(t); fs.symlinkSync('/outside/untrusted', f.mapped('/usr/bin/unzip'));
  await assert.rejects(new DtAuditInputs({ io: f.io }).trackPackageTool('/usr/bin/unzip', f.query),
    e => identityRejection(e, { path: '/outside/untrusted', requested: '/usr/bin/unzip', type: 'unknown', nlink: null, size: null }));
  await assert.rejects(new DtAuditInputs({ io: f.io }).trackPackageTool('/usr/bin/zipinfo', f.query),
    e => identityRejection(e, { path: '/usr/bin/zipinfo', kind: 'host-package', type: 'unknown' }));
  assert.equal(f.queries.length, 0); assert.equal(f.opens.length, 0);
});
test('host package resolution rejects directory symlinks and nonregular leaves without following them', async t => {
  const f = packageFixture(t); fs.renameSync(f.mapped('/usr/bin'), f.mapped('/usr/real-bin'));
  fs.symlinkSync('real-bin', f.mapped('/usr/bin'));
  await assert.rejects(new DtAuditInputs({ io: f.io }).trackPackageTool('/usr/bin/unzip', f.query), e => identityRejection(e,
    { requested: '/usr/bin/unzip', type: 'unknown' }));
  assert.equal(f.aliases.length, 0); assert.equal(f.opens.length, 0); assert.equal(f.queries.length, 0);
  const directory = packageFixture(t); fs.mkdirSync(directory.mapped('/usr/bin/unzip'));
  await assert.rejects(new DtAuditInputs({ io: directory.io }).trackPackageTool('/usr/bin/unzip', directory.query),
    e => identityRejection(e, { path: '/usr/bin/unzip', type: 'directory' }));
  assert.equal(directory.opens.length, 0);
});
test('mutation through a package hardlink alias fails the real production cleanup rehash and closes the final result', async t => {
  const f = packageFixture(t); f.put('/usr/bin/unzip'); fs.linkSync(f.mapped('/usr/bin/unzip'), f.mapped('/usr/bin/zipinfo'));
  const inputs = new DtAuditInputs({ io: f.io }); await inputs.trackPackageTool('/usr/bin/unzip', f.query);
  fs.writeFileSync(f.mapped('/usr/bin/zipinfo'), 'changed through the other hardlink\n');
  const integrity = await inputs.rehash(); assert.equal(integrity[0].unchanged, false);
  const final = finalizedDtReport({ auditCompleted: true }, [], integrity, true);
  assert.equal(final.auditCompleted, false); assert.equal(final.allInputsUnchanged, false);
  for (const key of Object.keys(DT_CLOSED_GATES)) assert.equal(final[key], false, key);
});
test('ownership changes are checked again during the same production cleanup finalizer', async t => {
  const f = packageFixture(t); f.put('/usr/bin/unzip'); let changed = false;
  const query = async (kind, value) => changed && kind === 'owner' ? `other: ${value}\n` : f.query(kind, value);
  const inputs = new DtAuditInputs({ io: f.io }); await inputs.trackPackageTool('/usr/bin/unzip', query); changed = true;
  const integrity = await inputs.rehash(); assert.equal(integrity[0].unchanged, false); assert.match(integrity[0].error, /dpkg ownership/);
  assert.equal(integrity[0].rejection.path, '/usr/bin/unzip'); assert.equal(integrity[0].rejection.nlink, '1');
  assert.equal(integrity[0].rejection.maximum, String(DT_LIMITS.hostToolBytes));
  assert.equal(finalizedDtReport({ auditCompleted: true }, [], integrity, true).inputRejections.length, 1);
});
test('independent inputs reject nonregular leaves and an inode replaced between lstat and read-only open', async t => {
  const f = packageFixture(t), file = path.join(f.root, 'source.txt'), replacement = path.join(f.root, 'replacement.txt');
  fs.writeFileSync(file, f.text); fs.writeFileSync(replacement, f.text);
  const inputs = new DtAuditInputs({ io: { ...fs, openSync: (name, flags) => { fs.renameSync(replacement, file); return fs.openSync(name, flags); } } });
  await assert.rejects(inputs.track(file), e => identityRejection(e, { path: file, kind: 'independent', type: 'regular', nlink: '1' }));
  const link = path.join(f.root, 'source-link.txt'); fs.symlinkSync(file, link);
  await assert.rejects(new DtAuditInputs().track(link), e => identityRejection(e, { path: link, type: 'symlink' }));
  await assert.rejects(new DtAuditInputs().track(f.root), e => identityRejection(e, { path: f.root, type: 'directory' }));
});
test('rejection diagnostics preserve every requested field and survive bounded report finalization', async t => {
  const f = packageFixture(t); const file = path.join(f.root, 'x'.repeat(1800)); let rejection;
  try { await new DtAuditInputs().track(file, 12); } catch (error) { rejection = error; }
  assert.ok(rejection); identityRejection(rejection, { type: 'unknown', nlink: null, size: null, maximum: '12', pathTruncated: true });
  assert.equal(rejection.inputIdentity.path.length, 512);
  const final = finalizedDtReport({ auditCompleted: true }, [rejection], [{ unchanged: true }], true);
  assert.equal(final.auditCompleted, false); assert.equal(final.inputRejections.length, 1);
  assert.equal(final.inputRejections[0].maximum, '12');
  const outputs = new Map(); let once = true;
  const saved = persistDtReports(final, (name, bytes) => { outputs.set(name, bytes); if (name === 'summary.md' && once) { once = false; throw new Error('summary failed'); } });
  assert.deepEqual(saved.inputRejections, final.inputRejections); assert.equal(JSON.parse(outputs.get('first-stage-dt-audit.json')).inputRejections.length, 1);
});

test('exact hosted guard rejects Android, other repos, workspaces, architectures and forged partial context', () => {
  assert.doesNotThrow(() => requireDtRunner(runner, 'linux', 'x64'));
  for (const [key, value] of Object.entries({ GITHUB_REPOSITORY: 'other/vayu-miui-a10', RUNNER_ENVIRONMENT: 'self-hosted',
    GITHUB_WORKSPACE: `${project}/..`, GITHUB_ACTIONS: 'false', GITHUB_RUN_ID: '', GITHUB_RUN_ATTEMPT: '0',
    GITHUB_SHA: 'main', RUNNER_TEMP: '/hosted/../temp', RUNNER_OS: 'Android' })) {
    assert.throws(() => requireDtRunner({ ...runner, [key]: value }, 'linux', 'x64'), /before side effects/);
  }
  assert.throws(() => requireDtRunner(runner, 'android', 'arm64'), /before side effects/);
  assert.throws(() => requireDtRunner(runner, 'linux', 'arm64'), /before side effects/);
});
test('CLI guard fails before creating any audit output outside the authorized runner', () => {
  const outputs = ['first-stage-dt-audit-reports', 'first-stage-dt-audit-evidence'];
  const before = outputs.map(n => fs.existsSync(path.join(project, n)));
  assert.throws(() => execFileSync(process.execPath, ['scripts/first-stage-dt-audit.mjs'], { cwd: project,
    env: { ...process.env, GITHUB_ACTIONS: 'false' }, stdio: ['ignore', 'pipe', 'pipe'] }), error =>
    error.status === 1 && String(error.stderr).includes('before side effects'));
  assert.deepEqual(outputs.map(n => fs.existsSync(path.join(project, n))), before);
});
test('project gate requires the exact source pair and the offline profile', () => {
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json'))), plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  assert.doesNotThrow(() => validateDtProject(roms, plan));
  for (const key of ['readyToPackage', 'readyToFlash', 'deviceBootTested']) assert.throws(() => validateDtProject(roms, { ...plan, [key]: true }), /closed project gates/);
  assert.throws(() => validateDtProject(roms.map(x => ({ ...x, version: 'other' })), plan), /exact selected/i);
  assert.throws(() => validateDtProject([...roms, roms[0]], plan), /exact selected/i);
});

test('framing validates reserve/structure/string block offsets, size and version without claiming native validity', () => {
  const bytes = framedTree(); assert.equal(fdtFrame(bytes).totalsize, 72);
  for (const [at, value] of [[0, 0], [4, 73], [8, 40], [12, 4], [16, 41], [20, 18], [24, 18], [32, 1], [36, 17]]) {
    const bad = Buffer.from(bytes); bad.writeUInt32BE(value, at); assert.throws(() => fdtFrame(bad));
  }
  const tokenCorruption = Buffer.from(bytes); tokenCorruption.writeUInt32BE(0xdeadbeef, 56);
  assert.equal(fdtFrame(tokenCorruption).totalsize, 72, 'header framing intentionally cannot establish token validity');
});
test('reserve-map terminator must exist without overlapping other blocks', () => {
  const bad = framedTree(); bad.writeBigUInt64BE(1n, 40); bad.writeBigUInt64BE(1n, 48);
  assert.throws(() => fdtFrame(bad));
  const overlap = framedTree(); overlap.writeUInt32BE(48, 8); assert.throws(() => fdtFrame(overlap), /Overlapping/);
});
test('DTB framing enumerates every consecutive tree and rejects magic scans across unexplained bytes', () => {
  const tree = framedTree(), many = splitDtbSequence(Buffer.concat([tree, tree, Buffer.alloc(12)]));
  assert.equal(many.trees.length, 2); assert.deepEqual(many.trees.map(t => t.offset), [0, 72]); assert.equal(many.paddingBytes, 12);
  assert.throws(() => splitDtbSequence(Buffer.concat([Buffer.from('junk'), tree])), /declared boundary/);
  assert.throws(() => splitDtbSequence(Buffer.concat([tree, Buffer.from('junk'), tree])), /declared boundary/);
  assert.throws(() => splitDtbSequence(Buffer.alloc(64)), /no framed trees/);
  assert.throws(() => splitDtbSequence(Buffer.concat(Array.from({ length: DT_LIMITS.trees + 1 }, () => tree))), /count budget/);
});
test('DTBO table preserves every index and raw selection ID; no board or overlay is selected', () => {
  const result = parseDtboTable(table([framedTree(), framedTree()]));
  assert.equal(result.entries.length, 2); assert.equal(result.entries[0].id, 0x10000); assert.equal(result.entries[1].rev, 255);
  assert.deepEqual(result.entries[0].custom, [0, 0x1234, 0, 0]);
  assert.equal(Object.hasOwn(result, 'selectedIndex'), false);
});
test('DTBO size/count/table/entry bounds and unknown versions fail closed', () => {
  for (const [at, value] of [[0, 0], [4, 0xffffffff], [8, 64], [12, 64], [16, 0], [16, 257], [20, 4],
    [24, 3000], [28, 2], [32, 0], [32, 0xffffffff], [36, 32], [36, 0xffffffff]]) {
    const bad = table(); bad.writeUInt32BE(value, at); assert.throws(() => parseDtboTable(bad));
  }
  const inconsistent = table(); inconsistent.writeUInt32BE(71, 32); assert.throws(() => parseDtboTable(inconsistent));
});
test('DTBO exact shared payload ranges are inventoried, partial overlap is rejected', () => {
  const shared = table([framedTree(), framedTree()]); shared.writeUInt32BE(96, 68); shared.fill(0, 168);
  const result = parseDtboTable(shared); assert.equal(result.entries[0].offset, result.entries[1].offset);
  const partial = table([framedTree(), framedTree()]); partial.writeUInt32BE(100, 68);
  assert.throws(() => parseDtboTable(partial));
});
test('unreferenced nonzero DTBO data and compressed entries cannot silently disappear from inventory', () => {
  const bytes = table(), extra = Buffer.concat([bytes, Buffer.from('DT-not-referenced')]); extra.writeUInt32BE(extra.length, 4);
  assert.throws(() => parseDtboTable(extra), /Unparsed nonzero/);
  const v1 = table([framedTree()], 1); assert.equal(parseDtboTable(v1).entries[0].flags, 0);
  v1.writeUInt32BE(1, 48); assert.throws(() => parseDtboTable(v1), /Compressed/);
});
test('AVB footer original-image size bounds the table; metadata is not interpreted as another DT', () => {
  const stock = withFooter(table()); const result = parseDtboTable(stock);
  assert.equal(result.entries.length, 1); assert.equal(result.payloadLimit, table().length);
  const outside = Buffer.from(stock); outside.writeBigUInt64BE(BigInt(stock.length), stock.length - 64 + 12);
  assert.throws(() => avbPayloadBoundary(outside), /Invalid AVB/);
  const overflow = Buffer.from(stock); overflow.writeBigUInt64BE(1n << 63n, stock.length - 64 + 20);
  assert.throws(() => avbPayloadBoundary(overflow), /overflow/);
});

test('native inventory schema rejects ambiguous names and incomplete traversal counts', () => {
  const bytes = framedTree(), valid = inventory({}); assert.equal(validateNativeInventory(valid, bytes), valid);
  assert.throws(() => validateNativeInventory({ ...valid, valid: false }, bytes), /Incomplete native/);
  assert.throws(() => validateNativeInventory({ ...valid, propertyCount: 999 }, bytes), /counts/);
  assert.throws(() => validateNativeInventory({ ...valid, nodes: [...valid.nodes, valid.nodes[0]] }, bytes));
  const duplicates = inventory({}); duplicates.nodes[1].properties.push(duplicates.nodes[1].properties[0]);
  assert.throws(() => validateNativeInventory(duplicates, bytes), /Malformed native property/);
});
test('DT text subset remains separate from ramdisk entries and retains entries without first_stage_mount', () => {
  const result = observeDtFstab(inventory({ system: {} }));
  assert.equal(result.entries.length, 1); assert.equal(result.entries[0].mountPoint, '/system');
  assert.equal(result.entries[0].managerFlags.includes('first_stage_mount'), false);
  assert.equal(result.ifReadFstabFromDtSucceeds.appendsRamdisk, false);
  assert.equal(result.ifReadFstabFromDtSucceeds.filtersFirstStageFlag, false);
  assert.equal(result.readFstabFileExecuted, false); assert.equal(result.xiaomiBehaviorValidated, false);
  assert.match(result.outcome, /parser-not-executed/);
});
test('DT child mountpoints sort lexicographically with every raw mount and AVB flag preserved', () => {
  const result = observeDtFstab(inventory({ vendor: { fsmgr_flags: 'wait,avb,logical,first_stage_mount' },
    system_ext: {}, system: {}, nested: { mnt_point: '/vendor/child', mnt_flags: 'ro,nodev' } }));
  assert.deepEqual(result.entries.map(e => e.mountPoint), ['/system', '/system_ext', '/vendor', '/vendor/child']);
  assert.deepEqual(result.entries[2].managerFlags, ['wait', 'avb', 'logical', 'first_stage_mount']);
  assert.deepEqual(result.entries[3].mountFlags, ['ro', 'nodev']);
});
test('incompatible/disabled fstab and disabled children keep their distinct source rejection reasons', () => {
  for (const status of [undefined, 'ok', 'okay']) assert.match(observeDtFstab(inventory({ system: {} }, status)).outcome, /text-available/);
  assert.equal(observeDtFstab(inventory({ system: {} }, 'disabled')).reason, 'fstab-disabled');
  const bad = inventory(); bad.nodes[1].properties = [prop('compatible', 'other,firmware')];
  assert.equal(observeDtFstab(bad).reason, 'android-compatible-not-exact');
  const disabled = inventory({ system: {}, product: { status: 'disabled' } });
  disabled.nodes.at(-1).properties = [prop('status', 'disabled')];
  const result = observeDtFstab(disabled); assert.equal(result.entries.length, 1); assert.equal(result.disabledChildren.length, 1);
});
test('missing required DT property discards the whole text result; empty or malformed text is unresolved', () => {
  for (const name of ['dev', 'type', 'mnt_flags', 'fsmgr_flags']) {
    const i = inventory({ system: {}, vendor: {} }); i.nodes.at(-1).properties = i.nodes.at(-1).properties.filter(p => p.name !== name);
    const result = observeDtFstab(i); assert.match(result.reason, /required-property-missing/); assert.deepEqual(result.entries, []);
  }
  assert.equal(observeDtFstab(inventory({ system: { dev: '' } })).outcome, 'unresolved-source-fstab-parser');
  assert.equal(observeDtFstab(inventory({ system: { dev: 'two words' } })).outcome, 'unresolved-source-fstab-parser');
});
test('R ReadDtFile comparison removes one byte; multi-string compatibility is not accepted by substring', () => {
  const i = inventory(); i.nodes[1].properties = [prop('compatible', 'android,firmware\0extra')];
  assert.equal(observeDtFstab(i).reason, 'android-compatible-not-exact');
  const emptyStatus = inventory(); emptyStatus.nodes[2].properties.push({ name: 'status', bytes: 0, hex: '', offset: 0 });
  assert.match(observeDtFstab(emptyStatus).outcome, /text-available/);
});
test('alternate Android DT directory requires an explicit conditional assumption', () => {
  const i = inventory(); i.nodes.forEach(n => { n.path = n.path.replace('/firmware/android', '/custom/android'); });
  assert.equal(observeDtFstab(i).reason, 'android-compatible-not-exact');
  const alternative = observeDtFstab(i, '/custom/android');
  assert.match(alternative.outcome, /text-available/); assert.ok(alternative.assumptions.includes('android_dt_dir resolves to this directory'));
});

const ramdiskFile = (name, text = 'bytes', mode = 0o100644) => ({ name, bytes: Buffer.from(text), mode });
const fstabEntries = [{ mountPoint: '/system', managerFlags: ['logical', 'first_stage_mount'] },
  { mountPoint: '/metadata', managerFlags: ['first_stage_mount', 'formattable'] }, { mountPoint: '/data', managerFlags: ['check'] }];
test('fallback lookup observes the actual pre-mount ramdisk and excludes unmounted vendor/ODM images', () => {
  const views = ramdiskViews([ramdiskFile('fstab.qcom'), ramdiskFile('init')]);
  const result = observeFallback(views.initial, fstabEntries, 'androidboot.hardware=qcom');
  assert.deepEqual(result.qcomCandidates.map(p => p.exactRegularFileVisible), [false, false, true]);
  assert.equal(result.conditionalSelectedPath, '/fstab.qcom');
  assert.deepEqual(result.conditionalFileFirstStageEntries.map(e => e.mountPoint), ['/system', '/metadata']);
  assert.equal(result.actualSelectionKnown, false); assert.equal(result.vendorImageBytesDoNotEstablishPreMountVisibility, true);
});
test('fallback path order and force-normal-boot root view remain conditional and distinct', () => {
  const entries = [ramdiskFile('fstab.qcom'), ramdiskFile('vendor/etc/fstab.qcom'), ramdiskFile('first_stage_ramdisk/fstab.qcom')];
  const views = ramdiskViews(entries);
  assert.equal(observeFallback(views.initial, fstabEntries, '').conditionalSelectedPath, '/vendor/etc/fstab.qcom');
  assert.equal(observeFallback(views.forceNormalBoot, fstabEntries, '').conditionalSelectedPath, '/fstab.qcom');
  assert.equal(observeFallback(ramdiskViews([entries[0]]).forceNormalBoot, fstabEntries, '').conditionalSelectedPath, null);
  assert.deepEqual(observeFallback([], [], '').suffixOrder, ['fstab_suffix', 'hardware', 'hardware.platform']);
});
test('ramdisk links stay metadata and suppress exact-file-only selection conclusions', () => {
  const views = ramdiskViews([ramdiskFile('fstab.qcom'), ramdiskFile('vendor', '/vendor', 0o120777)]);
  assert.equal(views.symlinks[0].targetHex, Buffer.from('/vendor').toString('hex'));
  const result = observeFallback(views.initial, fstabEntries, '', true);
  assert.equal(result.conditionalSelectedPath, null); assert.deepEqual(result.conditionalFileFirstStageEntries, []);
  for (const name of ['../fstab.qcom', '/fstab.qcom', 'a//b', 'a/./b']) assert.throws(() => ramdiskViews([ramdiskFile(name)]), /Ambiguous/);
  assert.throws(() => ramdiskViews([ramdiskFile('fstab.qcom'), ramdiskFile('./fstab.qcom')]), /Ambiguous/);
});

test('report authentication uses exact byte count, SHA-256, run and closed gates', () => {
  const bytes = Buffer.from(JSON.stringify({ run: '123', readyToPackage: false, deviceBootTested: false }));
  const pin = { id: 'fixture', bytes: bytes.length, sha256: hash(bytes), run: '123' };
  assert.equal(authenticateReport(bytes, pin).run, '123');
  assert.throws(() => authenticateReport(Buffer.concat([bytes, Buffer.from('\n')]), pin), /Pinned report/);
  assert.throws(() => authenticateReport(bytes, { ...pin, run: '456' }), /identity/);
});
test('source observations require every exact authenticated Q/R and table-format file', () => {
  assert.throws(() => sourceContractObservations({}), /Authenticated source missing/);
  assert.throws(() => sourceContractObservations({ 'q-first': Buffer.from('untrusted source') }), /Authenticated source missing/);
});
test('actual small reports authenticate without reading ROM images', { skip: !process.env.FIRST_STAGE_DT_AUDIT_REPORT_ROOT }, () => {
  const reports = Object.fromEntries(DT_PINS.reports.map(pin => [pin.id, authenticateReport(fs.readFileSync(path.join(
    process.env.FIRST_STAGE_DT_AUDIT_REPORT_ROOT, `vayu-reports-${pin.run}`, pin.file)), pin)]));
  assert.equal(validateReportSet(reports).checksum.sha256, DT_PINS.base.sha256);
  assert.ok(reports.init.proofObligations.every(p => p.proven === false));
});
test('actual failed hosted report preserves the unknown rejected path and unopened native/DT gates', { skip: !process.env.FIRST_STAGE_DT_AUDIT_FAILED_REPORT }, () => {
  const bytes = fs.readFileSync(process.env.FIRST_STAGE_DT_AUDIT_FAILED_REPORT);
  assert.equal(bytes.length, 33845); assert.equal(hash(bytes), '4f1a3ab3437dcac74d7f5ed0a680c4f27a1b1e7cc7a51b14fb21b71a864d5a12');
  const report = JSON.parse(bytes); assert.equal(report.run, '48092842374'); assert.equal(report.commit, '4d08ce1d5d1cc971e670590ae6a87c4c59548e63');
  assert.deepEqual(report.tools.identities.map(r => r.actual), ['/usr/bin/dtc', '/usr/bin/x86_64-linux-gnu-gcc-13']);
  assert.deepEqual(report.errors, ['Bounded independent ordinary input required']);
  assert.equal(Object.hasOwn(report, 'inputRejections'), false); assert.equal(Object.hasOwn(report, 'nativeControls'), false);
  assert.equal(report.integrity.length, 34); assert.equal(report.allInputsUnchanged, true); assert.equal(report.temporaryCleanupPassed, true);
  assert.equal(report.dtInventoryCompleted, false); assert.equal(report.readyToPackage, false);
});
test('actual pinned source text retains the R-first/Q-next APEX and missing-partition obligations', { skip: !process.env.FIRST_STAGE_DT_AUDIT_SOURCE_TEXT }, () => {
  const sources = Object.fromEntries(DT_PINS.sources.map(p => [p.id, fs.readFileSync(path.join(process.env.FIRST_STAGE_DT_AUDIT_SOURCE_TEXT, `${p.id}.txt`))]));
  const observations = sourceContractObservations(sources);
  assert.equal(observations.combinedRFirstQNextApexMountProvidedAtTheseLocations, false);
  assert.equal(observations.sourceFunctionsExecuted, false); assert.equal(observations.nativeSourceReplayImplemented, false);
  assert.ok(observations.observations.some(p => p.id === 'r-missing-partitions-fallback'));
});
test('failure, changed cache, or cleanup failure is finalized before any success is written', () => {
  const base = { auditCompleted: true, dtInventoryCompleted: true }, integrity = [{ unchanged: true }];
  for (const result of [finalizedDtReport(base, [new Error('blocked')], integrity, true),
    finalizedDtReport(base, [], [{ unchanged: false }], true), finalizedDtReport(base, [], integrity, false)]) {
    assert.equal(result.auditCompleted, false); assert.match(result.status, /blocked/);
    for (const key of Object.keys(DT_CLOSED_GATES)) assert.equal(result[key], false, key);
  }
  assert.equal(finalizedDtReport(base, [], integrity, true).auditCompleted, true);
});
test('summary write-then-throw retries both final outputs as blocked', () => {
  const outputs = new Map(); let once = true;
  const initial = finalizedDtReport({ auditCompleted: true }, [], [{ unchanged: true }], true);
  const result = persistDtReports(initial, (name, bytes) => {
    outputs.set(name, bytes); if (name === 'summary.md' && once) { once = false; throw new Error('write-then-throw'); }
  });
  assert.equal(result.auditCompleted, false);
  assert.equal(JSON.parse(outputs.get('first-stage-dt-audit.json')).auditCompleted, false);
  assert.match(outputs.get('summary.md'), /blocked-offline-audit-incomplete/);
});
test('oversized detailed report cannot leave a stale successful summary', () => {
  const outputs = new Map(), initial = finalizedDtReport({ auditCompleted: true, trees: ['x'.repeat(DT_LIMITS.reportBytes)] }, [], [{ unchanged: true }], true);
  const result = persistDtReports(initial, (name, bytes) => {
    if (Buffer.byteLength(bytes) > DT_LIMITS.reportBytes) throw new Error('Output size budget exceeded');
    outputs.set(name, bytes);
  });
  assert.equal(result.auditCompleted, false); assert.equal(result.perTreeDetailsRetainedInEvidenceOnly, true);
  assert.equal(JSON.parse(outputs.get('first-stage-dt-audit.json')).status, 'blocked-offline-audit-incomplete');
});
test('workflow keeps large inputs/inventories on the runner and has no image output or Android execution step', () => {
  const workflow = fs.readFileSync(path.join(project, '.github/workflows/first-stage-dt-audit.yml'), 'utf8');
  assert.match(workflow, /fail-on-cache-miss: true/); assert.match(workflow, /RUNNER_ENVIRONMENT/);
  assert.match(workflow, /vayu-a10-first-stage-dt-audit-reports/); assert.match(workflow, /vayu-a10-first-stage-dt-audit-evidence/);
  assert.doesNotMatch(workflow, /(?:chroot|qemu|proot|fastboot|adb |mkbootimg|mount -|cache\/save|gh workflow)/);
  const c = fs.readFileSync(path.join(project, 'compat/first-stage-dt-audit/inventory.c'), 'utf8');
  assert.match(c, /fdt_check_full\(blob, size\)/); assert.match(c, /O_RDONLY \| O_NOFOLLOW/);
  assert.doesNotMatch(c, /\b(?:mount|execv|execve|system|reboot|setenforce)\s*\(/);
});
