import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import test from 'node:test';
import { CALLER_PINS, GATES, ROM_PINS, assertInspectionRunner, checkTrackedFiles, classifyElfScope, consumerEvidence, createReportDirectories, crossCheckReadelf, definitionEvidence,
  elfHeaderEvidence, inspectElf, neededClosure, parseElf, scanElfTree, summarizeConsumers, summarizeElfScope,
  verifyCallerSources, versionProviderObligations, walkTree } from '../scripts/vintf-consumer-closure.mjs';

// Small real ELF table fixtures. Every test constructs fresh bytes for ARM32 or
// ARM64; no ROM, image, compiler, linker, emulator or driver is used locally.
function fixture(wide) {
  const bytes = Buffer.alloc(8192), width = wide ? 8 : 4, eh = wide ? 64 : 52, sh = wide ? 64 : 40, ph = wide ? 56 : 32;
  const putWord = (p, n) => wide ? bytes.writeBigUInt64LE(BigInt(n), p) : bytes.writeUInt32LE(n, p);
  bytes.write('\x7fELF', 0, 'latin1'); bytes[4] = wide ? 2 : 1; bytes[5] = 1; bytes[6] = 1;
  bytes.writeUInt16LE(3, 16); bytes.writeUInt16LE(wide ? 183 : 40, 18); bytes.writeUInt32LE(1, 20);
  bytes.writeUInt16LE(eh, wide ? 52 : 40); bytes.writeUInt16LE(sh, wide ? 58 : 46);
  putWord(wide ? 32 : 28, eh); bytes.writeUInt16LE(ph, wide ? 54 : 42); bytes.writeUInt16LE(2, wide ? 56 : 44);
  const text = '\0q_api\0optional\0optional_local\0dl_api\0dl_api_new\0converter\0resolver\0libvintf.so\0libc.so\0libdl.so\0consumer.so\0VINTF_Q\0LIBC\0LIBC_N\0$ORIGIN\0';
  const str = name => text.indexOf(`${name}\0`), strAt = 256; bytes.write(text, strAt, 'latin1');
  const symAt = 512, symSize = wide ? 24 : 16;
  const sym = (i, name, binding, type, section, size) => {
    const p = symAt + symSize * i; bytes.writeUInt32LE(str(name), p); bytes[p + (wide ? 4 : 12)] = binding * 16 + type;
    bytes.writeUInt16LE(section, p + (wide ? 6 : 14)); putWord(p + (wide ? 16 : 8), size);
  };
  sym(1, 'q_api', 1, 2, 0, 0); sym(2, 'optional', 2, 0, 0, 0); sym(3, 'optional_local', 2, 0, 0, 0);
  sym(4, 'dl_api', 1, 2, 0, 0); sym(5, 'dl_api_new', 2, 2, 0, 0);
  sym(6, 'converter', 1, 1, 7, width); sym(7, 'resolver', 2, 10, 7, 36);
  const verAt = 768;
  // Converter has the named VINTF_Q definition; resolver stays unversioned.
  [0, 1, 1, 0, 10, 11, 2, 1].forEach((n, i) => bytes.writeUInt16LE(n, verAt + i * 2));
  const needAt = 800;
  bytes.writeUInt16LE(1, needAt); bytes.writeUInt16LE(2, needAt + 2); bytes.writeUInt32LE(str('libdl.so'), needAt + 4);
  bytes.writeUInt32LE(16, needAt + 8);
  for (const [version, index, offset, next] of [['LIBC', 10, 16, 16], ['LIBC_N', 11, 32, 0]]) {
    const p = needAt + offset;
    bytes.writeUInt16LE(0, p + 4); bytes.writeUInt16LE(index, p + 6);
    bytes.writeUInt32LE(str(version), p + 8); bytes.writeUInt32LE(next, p + 12);
  }
  const defAt = 896;
  bytes.writeUInt16LE(1, defAt); bytes.writeUInt16LE(1, defAt + 2); bytes.writeUInt16LE(1, defAt + 4); bytes.writeUInt16LE(1, defAt + 6);
  bytes.writeUInt32LE(20, defAt + 12); bytes.writeUInt32LE(28, defAt + 16); bytes.writeUInt32LE(str('libc.so'), defAt + 20);
  const namedDef = defAt + 28;
  bytes.writeUInt16LE(1, namedDef); bytes.writeUInt16LE(2, namedDef + 4); bytes.writeUInt16LE(1, namedDef + 6);
  bytes.writeUInt32LE(20, namedDef + 12); bytes.writeUInt32LE(str('VINTF_Q'), namedDef + 20);
  const dynAt = 960, dynamic = [[1, str('libvintf.so')], [1, str('libc.so')], [1, str('libdl.so')], [14, str('consumer.so')], [29, str('$ORIGIN')],
    [5, strAt], [10, text.length], [6, symAt], [11, symSize], [0x6ffffff0, verAt], [0x6ffffffe, needAt], [0x6fffffff, 2],
    [0x6ffffffc, defAt], [0x6ffffffd, 2], [0, 0]];
  for (const [i, [tag, value]] of dynamic.entries()) { putWord(dynAt + i * width * 2, tag); putWord(dynAt + i * width * 2 + width, value); }
  const shoff = 2048, length = shoff + sh * 9; putWord(wide ? 40 : 32, shoff); bytes.writeUInt16LE(9, wide ? 60 : 48); bytes.writeUInt16LE(8, wide ? 62 : 50);
  const sectionNames = '\0.dynstr\0.dynsym\0.gnu.version\0.gnu.version_r\0.gnu.version_d\0.dynamic\0.data\0.shstrtab\0';
  bytes.write(sectionNames, 1408, 'latin1');
  const section = (i, type, offset, size, link = 0, info = 0, entsize = 0, name = '') => {
    const p = shoff + sh * i; bytes.writeUInt32LE(name ? sectionNames.indexOf(`${name}\0`) : 0, p);
    bytes.writeUInt32LE(type, p + 4); putWord(p + (wide ? 24 : 16), offset); putWord(p + (wide ? 32 : 20), size);
    putWord(p + (wide ? 16 : 12), offset);
    bytes.writeUInt32LE(link, p + (wide ? 40 : 24)); bytes.writeUInt32LE(info, p + (wide ? 44 : 28)); putWord(p + (wide ? 56 : 36), entsize);
  };
  section(0, 0, 0, 0); section(1, 3, strAt, text.length, 0, 0, 0, '.dynstr'); section(2, 11, symAt, symSize * 8, 1, 1, symSize, '.dynsym');
  section(3, 0x6fffffff, verAt, 16, 2, 0, 2, '.gnu.version'); section(4, 0x6ffffffe, needAt, 48, 1, 1, 0, '.gnu.version_r');
  section(5, 0x6ffffffd, defAt, 56, 1, 2, 0, '.gnu.version_d'); section(6, 6, dynAt, dynamic.length * width * 2, 1, 0, width * 2, '.dynamic');
  section(7, 1, 1280, 8, 0, 0, 0, '.data'); section(8, 3, 1408, sectionNames.length, 0, 0, 0, '.shstrtab');
  for (const [i, type, offset, size] of [[0, 1, 0, length], [1, 2, dynAt, dynamic.length * width * 2]]) {
    const p = eh + i * ph; bytes.writeUInt32LE(type, p);
    if (wide) { bytes.writeUInt32LE(4, p + 4); putWord(p + 8, offset); putWord(p + 16, offset); putWord(p + 32, size); putWord(p + 40, size); putWord(p + 48, 8); }
    else { putWord(p + 4, offset); putWord(p + 8, offset); putWord(p + 16, size); putWord(p + 20, size); putWord(p + 24, 4); putWord(p + 28, 4); }
  }
  return { bytes: bytes.subarray(0, length), shoff, sh, symAt, symSize, needAt, verAt, defAt };
}
const arm32 = 'ELF32-machine40', arm64 = 'ELF64-machine183';
function symbol(name, options = {}) {
  return { name, version: null, versionIndex: 1, versionProvider: null, binding: 'GLOBAL', type: 'FUNC', size: 0, default: true, ...options };
}
function elf(filename, options = {}) {
  return { role: 'donorSystem', path: filename, abi: arm64, sha256: 'a'.repeat(64), soname: path.basename(filename), needed: [],
    imports: [], exports: [], ...options };
}

function readelfFixtureText(wide) {
  return ` 0x00000001 (NEEDED) Shared library: [libvintf.so]
 0x00000001 (NEEDED) Shared library: [libc.so]
 0x00000001 (NEEDED) Shared library: [libdl.so]
 0x0000000e (SONAME) Library soname: [consumer.so]
 1: 00000000 0 FUNC GLOBAL DEFAULT UND q_api
 4: 00000000 0 FUNC GLOBAL DEFAULT UND dl_api@LIBC (10)
 6: 00000000 ${wide ? 8 : 4} OBJECT GLOBAL DEFAULT 7 converter@@VINTF_Q
 7: 00000000 36 <OS specific>: 10 WEAK DEFAULT 7 resolver
`;
}

function scanState(root, readelf) {
  const evidence = path.join(root, 'evidence'), events = [];
  fs.mkdirSync(evidence);
  return { evidence, index: [], relevant: [], providers: [], packages: [], exclusions: [], omissions: [], trees: [],
    readelf, events, progress: event => events.push(event) };
}

test('machine/type scope classifies both ARM ABIs and only known ELF32 Hexagon headers outside the target', () => {
  for (const wide of [false, true]) for (const type of [2, 3]) {
    const { bytes } = fixture(wide); bytes.writeUInt16LE(type, 16);
    const result = classifyElfScope(bytes);
    assert.equal(result.classification, 'target-arm'); assert.equal(result.abi, wide ? arm64 : arm32);
    assert.equal(result.headerValidated, true); assert.equal(result.type, type);
  }
  for (const type of [2, 3]) {
    const { bytes } = fixture(false); bytes.writeUInt16LE(164, 18); bytes.writeUInt16LE(type, 16);
    const result = classifyElfScope(bytes);
    assert.equal(result.classification, 'excluded-non-target'); assert.equal(result.machineName, 'EM_HEXAGON');
    assert.equal(result.abi, null); assert.match(result.reason, /tables are not audited/);
    assert.throws(() => parseElf(bytes), /ABI/); // Exclusion never broadens the ARM table parser.
  }
});

test('invalid class, endian, version, type and class/machine pairs fail scope classification even for Hexagon', () => {
  for (const wide of [false, true]) {
    for (const mutate of [bytes => { bytes[0] = 0; }, bytes => { bytes[4] = 0; }, bytes => { bytes[4] = 3; },
      bytes => { bytes[5] = 0; }, bytes => { bytes[5] = 2; }, bytes => { bytes[6] = 2; },
      bytes => bytes.writeUInt32LE(2, 20), bytes => bytes.writeUInt16LE(0, wide ? 52 : 40),
      ...[0, 1, 4, 0xffff].map(type => bytes => bytes.writeUInt16LE(type, 16)),
      bytes => bytes.writeUInt16LE(wide ? 40 : 183, 18),
      ...[0, 62, 0xffff].map(machine => bytes => bytes.writeUInt16LE(machine, 18))]) {
      const { bytes } = fixture(wide); mutate(bytes);
      assert.throws(() => classifyElfScope(bytes), /ELF/);
      assert.throws(() => parseElf(bytes), /ELF/);
    }
  }
  for (const mutate of [bytes => { bytes[4] = 2; }, bytes => { bytes[5] = 2; }, bytes => { bytes[6] = 2; },
    bytes => bytes.writeUInt32LE(0, 20), bytes => bytes.writeUInt16LE(0, 40), bytes => bytes.writeUInt16LE(1, 16)]) {
    const { bytes } = fixture(false); bytes.writeUInt16LE(164, 18); mutate(bytes);
    assert.throws(() => classifyElfScope(bytes), /ELF/);
  }
});

test('truncated ARM and Hexagon headers fail with bounded raw diagnostics; ARM table truncation remains fatal', () => {
  for (const wide of [false, true]) {
    const { bytes } = fixture(wide), headerBytes = wide ? 64 : 52;
    for (const length of [0, 4, 15, 20, headerBytes - 1]) {
      const truncated = bytes.subarray(0, length), observed = elfHeaderEvidence(truncated);
      assert.equal(observed.capturedBytes, Math.min(length, 64)); assert.ok(observed.hex.length <= 128);
      assert.throws(() => classifyElfScope(truncated), /bounds/);
    }
    assert.equal(classifyElfScope(bytes.subarray(0, headerBytes)).classification, 'target-arm');
    assert.throws(() => parseElf(bytes.subarray(0, headerBytes)), /bounds/);
    assert.throws(() => parseElf(bytes.subarray(0, bytes.length - 1)), /bounds/);
  }
  const { bytes } = fixture(false); bytes.writeUInt16LE(164, 18);
  assert.throws(() => classifyElfScope(bytes.subarray(0, 51)), /bounds/);
  assert.equal(elfHeaderEvidence(bytes).machine, 164);
  const big = Buffer.from(bytes); big[5] = 2; big.writeUInt16BE(164, 18); big.writeUInt16BE(3, 16);
  assert.equal(elfHeaderEvidence(big).machine, 164); assert.equal(elfHeaderEvidence(big).type, 3);
  assert.throws(() => classifyElfScope(big), /little-endian/);
});

test('non-target inspection records header identity without GNU/ARM parsing or fabricated imports', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-hexagon-header-'));
  try {
    const { bytes } = fixture(false); bytes.writeUInt16LE(164, 18);
    const filename = path.join(root, 'firmware.so'), state = scanState(root);
    fs.writeFileSync(filename, bytes);
    const item = inspectElf(filename, '/system/lib/rfsa/adsp/firmware.so', 'donorSystem', state.evidence,
      { readelf: () => assert.fail('A non-target header must not reach GNU ARM table cross-checks') });
    assert.equal(item.elfScope.classification, 'excluded-non-target'); assert.equal(item.armTablesParsed, false);
    for (const name of ['abi', 'imports', 'exports', 'symbols', 'parsedEvidence', 'readelfEvidence']) assert.equal(Object.hasOwn(item, name), false, name);
    const saved = JSON.parse(fs.readFileSync(path.join(state.evidence, item.headerEvidence)));
    assert.equal(saved.header.machine, 164); assert.equal(saved.header.type, 3);
    assert.equal(saved.path, item.path); assert.equal(saved.sha256, createHash('sha256').update(bytes).digest('hex'));
    assert.equal(saved.sourceMetadataModified, false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('malformed ARM evidence under rfsa and unknown machines remain fatal with bounded header diagnostics', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-scope-rejection-'));
  try {
    const state = scanState(root), filename = path.join(root, 'native.so');
    for (const wide of [false, true]) for (const kind of ['tables', 'truncated', 'machine', 'type']) {
      const f = fixture(wide);
      if (kind === 'tables') f.bytes.writeUInt16LE(12, f.verAt + 2);
      if (kind === 'machine') f.bytes.writeUInt16LE(62, 18);
      if (kind === 'type') f.bytes.writeUInt16LE(1, 16);
      fs.writeFileSync(filename, kind === 'truncated' ? f.bytes.subarray(0, 20) : f.bytes);
      assert.throws(() => inspectElf(filename, '/system/lib/rfsa/adsp/native.so', 'donorSystem', state.evidence, {
        readelf: () => { assert.equal(kind, 'tables', 'Invalid headers fail before external tools'); return readelfFixtureText(wide); },
      }), error => {
        assert.match(error.message, /ELF evidence rejected/);
        const diagnostic = error.elfDiagnostic;
        assert.equal(diagnostic.phase, kind === 'tables' ? 'arm-tables' : 'header-classification');
        assert.equal(diagnostic.header.machine, kind === 'machine' ? 62 : wide ? 183 : 40);
        assert.ok(diagnostic.header.hex.length <= 128); assert.ok(JSON.stringify(diagnostic).length < 4096);
        assert.deepEqual(JSON.parse(fs.readFileSync(path.join(state.evidence, diagnostic.failureEvidence))), diagnostic);
        return true;
      });
    }
    assert.deepEqual(state.exclusions, []); assert.deepEqual(state.index, []);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('tree counts separate both parsed ARM ABIs from Hexagon firmware and provider candidates stay same-ABI', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-scope-tree-'));
  try {
    const state = scanState(root, filename => readelfFixtureText(filename.includes('arm64')));
    fs.mkdirSync(path.join(root, 'lib/rfsa/adsp'), { recursive: true });
    for (const [name, wide] of [['arm32.so', false], ['arm64.so', true], ['dsp.so', false]]) {
      const { bytes } = fixture(wide); if (name === 'dsp.so') bytes.writeUInt16LE(164, 18);
      fs.writeFileSync(path.join(root, 'lib/rfsa/adsp', name), bytes);
    }
    fs.writeFileSync(path.join(root, 'lib/readme'), 'not ELF');
    const result = scanElfTree(root, 'lib', '/system', 'donorSystem', state);
    assert.deepEqual([result.status, result.regularFiles, result.observedElfFiles, result.elfFiles, result.excludedElfFiles, result.rejectedElfFiles],
      ['completed', 4, 3, 2, 1, 0]);
    assert.deepEqual(state.index.map(item => item.abi), [arm32, arm64]); assert.equal(state.exclusions.length, 1);
    assert.equal(state.exclusions[0].elfScope.machine, 164); assert.equal(state.exclusions[0].path, '/system/lib/rfsa/adsp/dsp.so');
    for (const entry of state.index) {
      const parsed = JSON.parse(gunzipSync(fs.readFileSync(path.join(state.evidence, entry.parsedEvidence))));
      assert.equal(parsed.armTablesParsed, true); assert.equal(parsed.imports.length, 5);
    }
    const client = elf('/system/bin/client', { abi: arm32, needed: ['consumer.so'] });
    const closure = neededClosure([client], state.index, item => item, { roles: ['donorSystem'] });
    assert.deepEqual(closure.edges[0].candidates.map(item => item.path), ['/system/lib/rfsa/adsp/arm32.so']);
    assert.equal(state.events.filter(item => item.stage === 'excluded-non-target-elf').length, 1);
    const summary = summarizeElfScope(state.index, state.exclusions);
    assert.equal(summary.parsedArmElfFiles, 2); assert.equal(summary.excludedElfFiles, 1);
    assert.equal(summary.allElfCoverageComplete, false); assert.equal(summary.nonTargetTablesAudited, false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('a failed tree preserves earlier ARM/exclusion counts, omissions and machine/path/reason evidence', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-scope-partial-'));
  try {
    const state = scanState(root, () => readelfFixtureText(false)); fs.mkdirSync(path.join(root, 'lib'));
    fs.symlinkSync('/system/lib/missing.so', path.join(root, 'lib/00-alias.so'));
    for (const name of ['01-dsp.so', '02-arm.so', '03-broken.so']) {
      const f = fixture(false);
      if (name === '01-dsp.so') f.bytes.writeUInt16LE(164, 18);
      if (name === '03-broken.so') f.bytes.writeUInt16LE(12, f.verAt + 2);
      fs.writeFileSync(path.join(root, 'lib', name), f.bytes);
    }
    assert.throws(() => scanElfTree(root, 'lib', '/system', 'donorSystem', state), /exactly one provider or definition/);
    const [result] = state.trees;
    assert.deepEqual([result.status, result.regularFiles, result.observedElfFiles, result.elfFiles, result.excludedElfFiles, result.rejectedElfFiles, result.omittedEntries],
      ['failed', 3, 3, 1, 1, 1, 1]);
    assert.equal(state.index.length, 1); assert.equal(state.exclusions.length, 1); assert.equal(state.omissions.length, 1);
    assert.equal(state.events.at(-1).stage, 'scan-failed');
    const summary = summarizeElfScope(state.index, state.exclusions), [sample] = summary.excludedSamples;
    assert.equal(sample.machine, 164); assert.equal(sample.path, '/system/lib/01-dsp.so'); assert.match(sample.reason, /outside ARM32\/ARM64/);
    assert.equal(summary.parsedArmElfFiles, 1); assert.equal(summary.excludedMachines[0].files, 1);
    const many = summarizeElfScope(state.index, Array.from({ length: 100 }, (_, i) => ({ ...state.exclusions[0], path: `/system/lib/${i}.so` })));
    assert.equal(many.excludedSamples.length, 8); assert.equal(many.excludedSamplesOmitted, 92);
    assert.equal(many.excludedElfFiles, 100); assert.ok(JSON.stringify(many).length < 16 * 1024);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('actual binary tables keep reserved indices unbound and map verneed 10/11 to libdl.so on both ARM ABIs', () => {
  for (const wide of [false, true]) {
    const item = parseElf(fixture(wide).bytes);
    assert.equal(item.abi, wide ? arm64 : arm32);
    assert.deepEqual(item.needed, ['libvintf.so', 'libc.so', 'libdl.so']);
    assert.equal(item.soname, 'consumer.so');
    assert.deepEqual(item.searchPaths, [{ kind: 'RUNPATH', value: '$ORIGIN' }]);
    assert.deepEqual(item.imports.map(({ name, binding, type, size, version, versionIndex, versionSource, versionProvider, versionDefinition }) =>
      ({ name, binding, type, size, version, versionIndex, versionSource, versionProvider, versionDefinition })), [
      { name: 'q_api', binding: 'GLOBAL', type: 'FUNC', size: 0, version: null, versionIndex: 1, versionSource: 'global', versionProvider: null, versionDefinition: null },
      { name: 'optional', binding: 'WEAK', type: 'NOTYPE', size: 0, version: null, versionIndex: 1, versionSource: 'global', versionProvider: null, versionDefinition: null },
      { name: 'optional_local', binding: 'WEAK', type: 'NOTYPE', size: 0, version: null, versionIndex: 0, versionSource: 'local', versionProvider: null, versionDefinition: null },
      { name: 'dl_api', binding: 'GLOBAL', type: 'FUNC', size: 0, version: 'LIBC', versionIndex: 10, versionSource: 'verneed', versionProvider: 'libdl.so', versionDefinition: null },
      { name: 'dl_api_new', binding: 'WEAK', type: 'FUNC', size: 0, version: 'LIBC_N', versionIndex: 11, versionSource: 'verneed', versionProvider: 'libdl.so', versionDefinition: null },
    ]);
    assert.equal(item.exports.find(item => item.name === 'converter').size, wide ? 8 : 4);
    assert.equal(item.exports.find(item => item.name === 'resolver').type, 'IFUNC');
    assert.deepEqual(item.versionDefinitions.map(item => [item.index, item.name]), [[1, 'libc.so'], [2, 'VINTF_Q']]);
    assert.deepEqual(item.versionNeeds.map(item => [item.index, item.name, item.provider]), [[10, 'LIBC', 'libdl.so'], [11, 'LIBC_N', 'libdl.so']]);
    assert.equal(item.symbolParser, 2);
  }
});

test('binary table parser rejects truncation, unsupported ABI, missing tables and invalid symbol version indices', () => {
  for (const wide of [false, true]) {
    const f = fixture(wide);
    assert.throws(() => parseElf(f.bytes.subarray(0, 100)), /bounds/);
    let broken = Buffer.from(f.bytes); broken[5] = 2; assert.throws(() => parseElf(broken), /little-endian/);
    broken = Buffer.from(f.bytes); broken.writeUInt16LE(62, 18); assert.throws(() => parseElf(broken), /ABI/);
    broken = Buffer.from(f.bytes); broken.fill(0, wide ? 40 : 32, wide ? 48 : 36); assert.throws(() => parseElf(broken), /section evidence/);
    broken = Buffer.from(f.bytes); broken.writeUInt16LE(12, f.verAt + 2); assert.throws(() => parseElf(broken), /exactly one provider or definition/);
  }
});

test('a synthetic >1 undefined verdef row remains local-definition evidence, separate from run 48071507057', () => {
  for (const wide of [false, true]) {
    const f = fixture(wide), bytes = Buffer.from(f.bytes);
    // This separate synthetic case exercises a >1 lookup through VERDEF.
    // Run 48071507057's __loader_shared_globals row has reserved index 1.
    bytes.writeUInt16LE(2, f.verAt + 2);
    const parsed = parseElf(bytes);
    const row = parsed.imports.find(item => item.name === 'q_api');
    assert.equal(row.versionSource, 'verdef');
    assert.equal(row.versionProvider, null);
    assert.equal(row.versionDefinition.index, 2);
    assert.equal(row.undefined, true);
  }
});

test('unknown verdef/verneed index remains a hard malformed-table failure on both ABIs', () => {
  for (const wide of [false, true]) {
    const f = fixture(wide), bytes = Buffer.from(f.bytes);
    bytes.writeUInt16LE(12, f.verAt + 2);
    assert.throws(() => parseElf(bytes), /exactly one provider or definition/);
  }
});

test('overlapping verneed and verdef indices remain a hard malformed-table failure on both ABIs', () => {
  for (const wide of [false, true]) {
    const f = fixture(wide), bytes = Buffer.from(f.bytes);
    bytes.writeUInt16LE(10, f.defAt + 28 + 4);
    assert.throws(() => parseElf(bytes), /conflicting ELF version-definition index/);
  }
});

test('version chains cannot silently truncate, loop, duplicate indices or leave their section', () => {
  for (const wide of [false, true]) {
    const f = fixture(wide);
    for (const [offset, value, format] of [[f.needAt + 12, 4, 'u32'], [f.needAt + 8, 10000, 'u32'],
      [f.needAt + 32 + 6, 10, 'u16'], [f.needAt + 28, 0, 'u32'], [f.needAt + 32 + 12, 16, 'u32'],
      [f.defAt + 24, 8, 'u32']]) {
      const broken = Buffer.from(f.bytes);
      broken[format === 'u16' ? 'writeUInt16LE' : 'writeUInt32LE'](value, offset);
      assert.throws(() => parseElf(broken), /chain|index|count|bounds|progress/);
    }
  }
});

test('static ET_EXEC without dynsym is observed separately and cannot prove no imports or caller use', () => {
  for (const wide of [false, true]) {
    const f = fixture(wide), bytes = Buffer.from(f.bytes), eh = wide ? 64 : 52, ph = wide ? 56 : 32;
    bytes.writeUInt16LE(2, 16); bytes.writeUInt32LE(0, eh + ph); // Remove PT_DYNAMIC.
    for (const i of [2, 3, 4, 5, 6]) bytes.writeUInt32LE(1, f.shoff + f.sh * i + 4);
    let item = parseElf(bytes);
    assert.equal(item.staticExecutableObserved, true); assert.equal(item.dynamicSymbolsAvailable, false);
    assert.equal(item.undefinedImportCoverage, 'unobservable-no-dynamic-symbol-table'); assert.equal(item.strongImportAbsenceProven, false);
    assert.deepEqual(item.imports, []);
    bytes.fill(0, wide ? 40 : 32, wide ? 48 : 36); // Sectionless static EXEC still preserves lack of visibility.
    item = parseElf(bytes); assert.equal(item.staticExecutableObserved, true); assert.equal(item.strongImportAbsenceProven, false);
    bytes.writeUInt32LE(2, eh + ph);
    assert.throws(() => parseElf(bytes), /section evidence/);
  }
});

test('extended symbol and version metadata stays separate from corrected symbolParser 2', () => {
  const item = parseElf(fixture(false).bytes);
  const text = readelfFixtureText(false);
  assert.equal(crossCheckReadelf(item, text), true);
  assert.throws(() => crossCheckReadelf(item, text.replace('dl_api@LIBC', 'dl_api@WRONG')), /imports differ/);
  assert.throws(() => crossCheckReadelf(item, text.replace('[libc.so]', '[other.so]')), /dynamic metadata differ/);
  assert.equal(item.imports.filter(item => item.binding === 'WEAK').length, 3);
});

test('synthetic export mismatch keeps strict rejection and records both exact set differences on both ARM ABIs', () => {
  // Run 48087991382 recorded only the generic error, not its differing keys.
  // This regression reproduces that proven diagnostic gap, not its unknown cause.
  for (const wide of [false, true]) {
    const item = parseElf(fixture(wide).bytes), originalText = readelfFixtureText(wide);
    assert.equal(crossCheckReadelf(item, originalText), true);
    const output = originalText.replace('converter@@VINTF_Q', 'readelf_only');
    assert.throws(() => crossCheckReadelf(item, output), error => {
      assert.equal(error.message, 'Binary ELF and corrected readelf exports differ');
      const detail = error.readelfComparison;
      assert.equal(detail.kind, 'exports'); assert.equal(detail.binaryRows, 2); assert.equal(detail.readelfRows, 2);
      assert.equal(detail.binaryOnlyCount, 1); assert.equal(detail.readelfOnlyCount, 1);
      const [binary] = detail.binaryOnlySamples, [gnu] = detail.readelfOnlySamples;
      assert.equal(binary.name.text, 'converter'); assert.equal(binary.version.text, 'VINTF_Q');
      assert.deepEqual(binary.binarySymbol, { index: 6, binding: 'GLOBAL', type: 'OBJECT', size: wide ? 8 : 4,
        visibility: 'DEFAULT', sectionIndex: 7, undefined: false, versionIndex: 2, versionSource: 'verdef', versionHidden: false, default: true });
      assert.match(binary.gnuRowAtBinaryIndex.text, /readelf_only/); assert.equal(binary.gnuRowWithKey, null);
      assert.equal(gnu.name.text, 'readelf_only'); assert.equal(gnu.version, null);
      assert.equal(gnu.gnuRowWithKey.index, 6); assert.match(gnu.gnuRowWithKey.line.text, /readelf_only/);
      assert.equal(detail.fullReadelfSha256, createHash('sha256').update(output).digest('hex'));
      assert.equal(detail.comparisonPassed, false); assert.equal(detail.actualMismatchCauseEstablished, false);
      assert.ok(Buffer.byteLength(JSON.stringify(detail)) < detail.maxDiagnosticBytes);
      return true;
    });
  }
});

test('mismatch previews cannot hide differing long names or versions or produce unbounded failure reports', () => {
  for (const field of ['name', 'version']) {
    const parsed = parseElf(fixture(true).bytes), prefix = '\\"'.repeat(2048);
    const binaryValue = `${prefix}binary`, gnuValue = `${prefix}readelf`;
    const item = { ...parsed, exports: parsed.exports.map(row => row.name === 'converter' ? { ...row, [field]: binaryValue } : row) };
    const rawName = field === 'name' ? `${gnuValue}@@VINTF_Q` : `converter@@${gnuValue}`;
    const output = readelfFixtureText(true).replace('converter@@VINTF_Q', rawName);
    assert.throws(() => crossCheckReadelf(item, output), error => {
      assert.match(error.message, /exports differ/);
      const detail = error.readelfComparison, [binary] = detail.binaryOnlySamples, [gnu] = detail.readelfOnlySamples;
      assert.equal(detail.binaryOnlyCount, 1); assert.equal(detail.readelfOnlyCount, 1);
      assert.equal(binary[field].text, gnu[field].text); assert.notEqual(binary[field].sha256, gnu[field].sha256);
      assert.notEqual(binary.keySha256, gnu.keySha256);
      assert.equal(binary[field].truncated, true); assert.equal(gnu[field].truncated, true);
      assert.ok(Buffer.byteLength(binary[field].text) <= 131); assert.ok(Buffer.byteLength(JSON.stringify(detail)) <= 24 * 1024);
      return true;
    });
  }
  const parsed = parseElf(fixture(true).bytes), item = { ...parsed, exports: Array.from({ length: 100 }, (_, index) =>
    ({ ...parsed.exports[0], index, name: `binary_${index}` })) };
  assert.throws(() => crossCheckReadelf(item, readelfFixtureText(true)), error => {
    const detail = error.readelfComparison;
    assert.equal(detail.binaryOnlyCount, 100); assert.equal(detail.readelfOnlyCount, 2);
    assert.equal(detail.binaryOnlySamples.length, 4); assert.equal(detail.sampleLimit, 4);
    assert.ok(Buffer.byteLength(JSON.stringify(detail)) <= 24 * 1024);
    return true;
  });
});

test('import mismatches and unsupported GNU row representations stay fatal; weak/type/size rows are retained', () => {
  const parsed = parseElf(fixture(false).bytes), original = readelfFixtureText(false);
  assert.throws(() => crossCheckReadelf(parsed, original.replace('dl_api@LIBC', 'dl_api@WRONG')), error => {
    assert.equal(error.message, 'Binary ELF and corrected readelf imports differ');
    assert.equal(error.readelfComparison.kind, 'imports');
    assert.equal(error.readelfComparison.binaryOnlySamples[0].version.text, 'LIBC');
    assert.equal(error.readelfComparison.readelfOnlySamples[0].version.text, 'WRONG');
    return true;
  });
  const output = original.replace('OBJECT GLOBAL DEFAULT 7 converter', 'OBJECT UNKNOWN_BINDING DEFAULT 7 converter');
  assert.throws(() => crossCheckReadelf(parsed, output), error => {
    assert.match(error.message, /exports differ/);
    assert.equal(error.readelfComparison.binaryOnlyCount, 1); assert.equal(error.readelfComparison.readelfOnlyCount, 0);
    assert.match(error.readelfComparison.binaryOnlySamples[0].gnuRowAtBinaryIndex.text, /UNKNOWN_BINDING/);
    return true;
  });
  // An intentionally omitted WEAK undefined row is described accurately in a
  // diagnostic and does not acquire a GLOBAL obligation or an exemption.
  const weakText = `${original} 2: 00000000 0 NOTYPE WEAK DEFAULT UND optional\n`;
  assert.equal(crossCheckReadelf(parsed, weakText), true);
  assert.throws(() => crossCheckReadelf(parsed, weakText.replace('converter@@VINTF_Q', 'other')), error => {
    assert.equal(error.readelfComparison.rowsWithoutFrozenInventoryEntryCount, 1);
    assert.match(error.readelfComparison.omittedRowMeaning, /intentionally omitted weak undefined/);
    return true;
  });
  assert.equal(parsed.imports.find(item => item.name === 'optional').binding, 'WEAK');
  assert.equal(parsed.exports.find(item => item.name === 'converter').type, 'OBJECT');
  assert.equal(parsed.exports.find(item => item.name === 'converter').size, 4);
});

test('GNU rejection saves bounded comparison and rejected binary tables without entering accepted ARM inventory', () => {
  for (const wide of [false, true]) {
    const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-gnu-mismatch-'));
    try {
      const output = readelfFixtureText(wide).replace('converter@@VINTF_Q', 'readelf_only');
      const state = scanState(root, () => output); fs.mkdirSync(path.join(root, 'lib'));
      fs.writeFileSync(path.join(root, 'lib/synthetic.so'), fixture(wide).bytes);
      assert.throws(() => scanElfTree(root, 'lib', '/system', 'donorSystem', state), error => {
        const diagnostic = error.elfDiagnostic;
        assert.equal(diagnostic.phase, 'gnu-cross-check'); assert.equal(diagnostic.header.machine, wide ? 183 : 40);
        assert.equal(diagnostic.readelfComparison.binaryOnlyCount, 1);
        const comparisonBytes = fs.readFileSync(path.join(state.evidence, diagnostic.comparisonEvidence));
        assert.ok(comparisonBytes.length <= 64 * 1024);
        const comparison = JSON.parse(comparisonBytes);
        assert.equal(comparison.path, '/system/lib/synthetic.so');
        assert.equal(comparison.sha256, diagnostic.sha256);
        assert.deepEqual(comparison.comparison, diagnostic.readelfComparison);
        assert.equal(comparison.rejectedParsedEvidence, diagnostic.rejectedParsedEvidence);
        const rejected = JSON.parse(gunzipSync(fs.readFileSync(path.join(state.evidence, diagnostic.rejectedParsedEvidence))));
        assert.equal(rejected.readelfCrossCheckPassed, false); assert.equal(rejected.acceptedIntoArmInventory, false);
        assert.equal(rejected.abi, wide ? arm64 : arm32); assert.equal(rejected.exports.length, 2);
        assert.equal(rejected.imports.length, 5); assert.equal(rejected.versionNeeds[0].provider, 'libdl.so');
        assert.equal(rejected.imports.filter(row => row.binding === 'WEAK').length, 3);
        const savedFailure = JSON.parse(fs.readFileSync(path.join(state.evidence, diagnostic.failureEvidence)));
        assert.deepEqual(savedFailure, diagnostic);
        return true;
      });
      assert.deepEqual(state.index, []); assert.deepEqual(state.exclusions, []); assert.deepEqual(state.relevant, []);
      const [tree] = state.trees;
      assert.deepEqual([tree.status, tree.observedElfFiles, tree.elfFiles, tree.excludedElfFiles, tree.rejectedElfFiles], ['failed', 1, 0, 0, 1]);
      assert.equal(summarizeElfScope(state.index, state.exclusions).parsedArmElfFiles, 0);
      for (const value of Object.values(GATES)) assert.equal(value, false);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  }
});

test('real GNU readelf agrees with ARM table fixtures and the excluded Hexagon machine/type header', t => {
  const reader = ['/usr/bin/readelf', '/system/bin/readelf'].find(filename => {
    try { fs.accessSync(filename, fs.constants.X_OK); return /GNU readelf/.test(spawnSync(filename, ['--version'], { encoding: 'utf8' }).stdout ?? ''); }
    catch { return false; }
  });
  if (process.env.VINTF_CONSUMER_REQUIRE_GNU_READELF === '1') assert.ok(reader, 'Hosted workflow requires an actual executable GNU readelf');
  if (!reader) { t.skip('GNU readelf unavailable locally; both binary-table fixtures still run'); return; }
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-consumer-readelf-'));
  try {
    for (const wide of [false, true]) {
      const { bytes } = fixture(wide), filename = path.join(root, wide ? 'arm64-fixture.so' : 'arm32-fixture.so');
      fs.writeFileSync(filename, bytes);
      const result = spawnSync(reader, ['--wide', '--dynamic', '--dyn-syms', '--version-info', filename], { encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(crossCheckReadelf(parseElf(bytes), result.stdout), true);
    }
    for (const type of [2, 3]) {
      const { bytes } = fixture(false), filename = path.join(root, `hexagon-${type}-fixture.so`);
      bytes.writeUInt16LE(164, 18); bytes.writeUInt16LE(type, 16); fs.writeFileSync(filename, bytes);
      const result = spawnSync(reader, ['--wide', '--file-header', filename], { encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr);
      assert.match(result.stdout, /Class:\s+ELF32/); assert.match(result.stdout, /Data:\s+.*little endian/);
      assert.match(result.stdout, /Machine:\s+.*(?:Hexagon|QUALCOMM|DSP6)/i);
      assert.match(result.stdout, type === 2 ? /Type:\s+EXEC/ : /Type:\s+DYN/);
      const scope = classifyElfScope(bytes); assert.equal(scope.machine, 164); assert.equal(scope.type, type);
      assert.equal(scope.classification, 'excluded-non-target');
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('type and data sizes are obligations independent of function length and matching names', () => {
  const request = { ...symbol('api'), abi: arm64 };
  let provider = elf('/system/lib64/provider.so', { exports: [symbol('api', { size: 200 })] });
  assert.equal(definitionEvidence(request, provider).reason, null);
  assert.equal(definitionEvidence({ ...request, abi: arm32 }, provider).reason, 'wrong-abi');
  provider = { ...provider, exports: [symbol('api', { type: 'OBJECT', size: 8 })] };
  assert.equal(definitionEvidence(request, provider).reason, 'symbol-type-differs');
  assert.equal(definitionEvidence({ ...request, type: 'OBJECT', size: 4 }, provider).reason, 'symbol-data-size-differs');
  assert.equal(definitionEvidence({ ...request, type: 'OBJECT', size: 0 }, provider).reason, 'request-data-size-unspecified');
  assert.equal(definitionEvidence({ ...request, type: 'OBJECT', size: 8 }, provider).reason, null);
  assert.equal(definitionEvidence({ ...request, type: 'NOTYPE' }, provider).reason, 'request-type-unspecified');
});

test('named versions, default versions and version-index-zero definitions cannot substitute for each other', () => {
  const request = { ...symbol('api', { version: 'Q' }), abi: arm64 };
  const provider = elf('/system/lib64/libvintf.so', { exports: [symbol('api')] });
  assert.equal(definitionEvidence(request, provider).reason, 'version-or-default-absent');
  const versioned = { ...provider, exports: [symbol('api', { version: 'Q', default: false })] };
  assert.equal(definitionEvidence(request, versioned).reason, null);
  assert.equal(definitionEvidence({ ...request, version: null }, versioned).reason, 'version-or-default-absent');
  const local = { ...provider, exports: [symbol('api', { versionIndex: 0 })] };
  assert.equal(definitionEvidence({ ...request, version: null }, local).reason, 'version-or-default-absent');
});

test('executable imports and weak rows supplement the direct set without fabricating a runtime binding', () => {
  const original = elf('/system/lib64/libvintf.so', { exports: [symbol('GetDeviceHalManifest'), symbol('optional')] });
  const candidate = elf('/candidate/libvintf_backport_full.so', { role: 'candidate', exports: [] });
  const executable = elf('/system/bin/hwservicemanager', { soname: null, needed: ['libvintf.so'],
    imports: [symbol('GetDeviceHalManifest'), symbol('optional', { binding: 'WEAK' })] });
  const result = summarizeConsumers([executable], original, candidate);
  assert.equal(result.strongNameVersionGapCount, 1); assert.equal(result.weakNameVersionGapCount, 1);
  assert.equal(result.directConsumers[0].path, executable.path);
  assert.equal(result.consumers[0].requests[0].risks.includes('returned-Q-model-ownership-and-inline-access'), true);
  for (const [key, value] of Object.entries(GATES)) assert.equal(result[key], value, key);
  const indirect = consumerEvidence({ ...executable, needed: [] }, original, candidate);
  assert.equal(indirect.requests.every(item => !item.staticVintfObligation), true);
  const elsewhere = consumerEvidence({ ...executable, imports: [symbol('optional', { version: 'OTHER', versionProvider: 'other.so' })] }, original, candidate);
  assert.equal(elsewhere.requests[0].staticVintfObligation, false);
  assert.equal(elsewhere.requests[0].versionNamesAnotherProvider, true);
});

test('transitive DT_NEEDED graph preserves per-role ambiguity, ABI separation, cycles and unresolved edges', () => {
  const root = elf('/system/bin/hwservicemanager', { needed: ['libvintf.so', 'not-seen.so'] });
  const q = elf('/system/lib64/libvintf.so', { needed: ['helper.so'] });
  const alt = elf('/system/apex/runtime/lib64/libvintf.so');
  const wrong = elf('/system/lib/libvintf.so', { abi: arm32 });
  const dsp = elf('/system/lib/rfsa/adsp/libvintf.so', { abi: 'ELF32-machine164' });
  const vendor = elf('/vendor/lib64/libvintf.so', { role: 'baseVendor' });
  const helper = elf('/system/lib64/helper.so', { needed: ['libvintf.so'] });
  const index = [q, alt, wrong, dsp, vendor, helper], result = neededClosure([root], index, item => item, { roles: ['donorSystem'] });
  assert.equal(result.objects.length, 4);
  const vintfEdge = result.edges.find(item => item.from.endsWith(root.path) && item.needed === 'libvintf.so');
  assert.equal(vintfEdge.status, 'ambiguous-static-candidates'); assert.equal(vintfEdge.candidates.length, 2);
  assert.equal(result.objects.every(item => item.abi === arm64), true);
  assert.equal(vintfEdge.candidates.some(item => [wrong.path, dsp.path].includes(item.path)), false);
  assert.equal(result.edges.some(item => item.status === 'not-observed'), true);
  assert.equal(result.runtimeBindingValidated, false);
  assert.throws(() => neededClosure([root], index, item => item, { roles: ['donorSystem'], limit: 1 }), /exceeds bound/);
});

test('version-provider requirements retain their named library and weak status even when another library defines a name', () => {
  const root = elf('/system/bin/client', { needed: ['libc.so'], imports: [symbol('api', { version: 'LIBC', versionProvider: 'libc.so', binding: 'WEAK' }),
    symbol('missing-provider', { version: 'Q', versionProvider: 'libvintf.so' })] });
  const correct = elf('/system/lib64/libc.so', { exports: [symbol('api', { version: 'LIBC' })] });
  const other = elf('/system/lib64/other.so', { exports: [symbol('missing-provider', { version: 'Q' })] });
  const obligations = versionProviderObligations(root, { objects: [root, correct, other], edges: [
    { from: `donorSystem:${root.path}`, candidates: [{ role: 'donorSystem', path: correct.path }] },
  ] });
  assert.equal(obligations[0].requiredAtLoad, false); assert.equal(obligations[0].binding, 'WEAK');
  assert.equal(obligations[0].providerEvidence.length, 1); assert.equal(obligations[0].providerEvidence[0].provider.path, correct.path);
  assert.equal(obligations[1].declaredVersionProvider, false); assert.equal(obligations[1].providerEvidence.length, 0);
  assert.equal(obligations.every(item => !item.runtimeBindingValidated), true);
});

test('synthetic >1 verdef-sourced undefined row retains local definition evidence and never invents a provider candidate', () => {
  const fixtureData = fixture(false), bytes = Buffer.from(fixtureData.bytes);
  bytes.writeUInt16LE(2, fixtureData.verAt + 2);
  const parsed = parseElf(bytes), root = {
    role: 'donorSystem', path: '/system/lib/bootstrap/libc.so', abi: parsed.abi, sha256: 'b'.repeat(64), soname: 'libc.so',
    needed: ['libc.so'], imports: parsed.imports, exports: parsed.exports,
  };
  const provider = { role: 'donorSystem', path: '/system/lib64/libc.so', abi: parsed.abi, sha256: 'c'.repeat(64), soname: 'libc.so',
    needed: [], imports: [], exports: parsed.exports };
  const obligations = versionProviderObligations(root, { objects: [root, provider], edges: [
    { from: `donorSystem:${root.path}`, candidates: [{ role: provider.role, path: provider.path }] },
  ] });
  assert.equal(obligations[0].versionSource, 'verdef');
  assert.equal(obligations[0].localVersionDefinition.index, 2);
  assert.deepEqual(obligations[0].providerEvidence, []);
  assert.equal(obligations[0].runtimeBindingValidated, false);
});

test('unversioned provider evidence excludes unrelated roots even when they export the same name', () => {
  const root = elf('/system/bin/client', { needed: ['liba.so'], imports: [symbol('api')] });
  const a = elf('/system/lib64/liba.so', { needed: ['libb.so'] });
  const b = elf('/system/lib64/libb.so', { exports: [symbol('api')] });
  const unrelated = elf('/system/bin/other-client', { exports: [symbol('api')] });
  const closure = neededClosure([root, unrelated], [a, b], item => item, { roles: ['donorSystem'] });
  const obligation = versionProviderObligations(root, closure)[0];
  assert.deepEqual(obligation.providerEvidence.map(item => item.provider.path), [b.path]);
  assert.equal(obligation.runtimeBindingValidated, false);
});

test('tree enumeration includes bin/hw and product bins, records links and refuses ancestor symlinks or traversal', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-consumer-fixture-'));
  try {
    fs.mkdirSync(path.join(root, 'bin/hw'), { recursive: true }); fs.mkdirSync(path.join(root, 'product/bin'), { recursive: true });
    fs.writeFileSync(path.join(root, 'bin/hw/hwservicemanager'), 'fixture'); fs.writeFileSync(path.join(root, 'product/bin/checkvintf'), 'fixture');
    fs.symlinkSync('/system/bin/init', path.join(root, 'bin/init')); fs.symlinkSync('/vendor', path.join(root, 'vendor'));
    const seen = [], omitted = [];
    for (const tree of ['bin', 'product/bin', 'vendor/bin']) walkTree(root, tree, (_, name) => seen.push(name), omitted);
    assert.deepEqual(seen, ['bin/hw/hwservicemanager', 'product/bin/checkvintf']);
    assert.equal(omitted.some(item => item.path === 'bin/init' && item.target === '/system/bin/init'), true);
    assert.equal(omitted.some(item => item.path === 'vendor/bin' && item.reason === 'ancestor-absent-or-symlink'), true);
    assert.throws(() => walkTree(root, '../outside', () => {}, []), /Unsafe/);
    assert.throws(() => walkTree(root, 'bin', () => {}, [], { maxEntries: 1 }), /scan bounds/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('directory EACCES remains a fatal scan error without an absence or skipped-tree result', t => {
  // The workflow runs fixture tests as the normal runner user, before sudo is
  // used for actual image inspection. Restrict only a generated tiny fixture.
  if (process.geteuid?.() === 0) { t.skip('Directory mode denial requires an unprivileged fixture-test process'); return; }
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-consumer-access-'));
  const directory = path.join(root, 'bin'), seen = [], omitted = [];
  try {
    fs.mkdirSync(directory); fs.writeFileSync(path.join(directory, 'hwservicemanager'), 'unexecuted fixture');
    fs.chmodSync(directory, 0);
    const before = fs.lstatSync(directory);
    assert.throws(() => walkTree(root, 'bin', (_, name) => seen.push(name), omitted), error => error.code === 'EACCES' && error.syscall === 'scandir');
    const after = fs.lstatSync(directory);
    assert.deepEqual([after.mode, after.uid, after.gid], [before.mode, before.uid, before.gid]);
    assert.deepEqual(seen, []); assert.deepEqual(omitted, []);
  } finally {
    fs.chmodSync(directory, 0o700); fs.rmSync(root, { recursive: true, force: true });
  }
});

test('actual image inspection requires effective root plus the exact hosted repository and platform', () => {
  const env = { GITHUB_ACTIONS: 'true', GITHUB_RUN_ID: '48061411154', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_ENVIRONMENT: 'github-hosted' };
  assert.doesNotThrow(() => assertInspectionRunner(env, 'linux', 'x64', 0));
  for (const effectiveUid of [1001, 10277, -1, null]) {
    assert.throws(() => assertInspectionRunner(env, 'linux', 'x64', effectiveUid), /effective uid 0/);
  }
  for (const change of [{ GITHUB_ACTIONS: 'false' }, { GITHUB_RUN_ID: '' }, { GITHUB_REPOSITORY: 'other/repo' }, { RUNNER_ENVIRONMENT: 'self-hosted' }]) {
    assert.throws(() => assertInspectionRunner({ ...env, ...change }, 'linux', 'x64', 0), /GitHub-hosted Linux x64/);
  }
  assert.throws(() => assertInspectionRunner(env, 'android', 'arm64', 0), /GitHub-hosted Linux x64/);
  assert.throws(() => assertInspectionRunner(env, 'linux', 'arm64', 0), /GitHub-hosted Linux x64/);
});

test('report and evidence outputs remain readable under a restrictive inherited sudo umask', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-consumer-output-modes-')), previousUmask = process.umask(0o077);
  try {
    const directories = createReportDirectories(root);
    for (const [kind, directory] of Object.entries(directories)) {
      const output = path.join(directory, 'small-fixture.json'); fs.writeFileSync(output, JSON.stringify({ kind }));
      assert.equal(fs.lstatSync(directory).mode & 0o7777, 0o755);
      assert.equal(fs.lstatSync(output).mode & 0o7777, 0o644);
      assert.equal(JSON.parse(fs.readFileSync(output)).kind, kind);
    }
    // The private work directory retains mkdtemp's private mode.
    const work = fs.mkdtempSync(path.join(root, 'work-'));
    assert.equal(fs.lstatSync(work).mode & 0o7777, 0o700);
  } finally { process.umask(previousUmask); fs.rmSync(root, { recursive: true, force: true }); }
});

test('input integrity is rechecked after failure and cannot silently replace a corrupted cache', async () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-consumer-integrity-'));
  try {
    const filename = path.join(root, 'small-source'), before = createHash('sha256').update('original').digest('hex');
    fs.writeFileSync(filename, 'original');
    assert.equal((await checkTrackedFiles([{ filename, label: 'fixture', before, expected: before }])).unchanged, true);
    fs.writeFileSync(filename, 'changed');
    const result = await checkTrackedFiles([{ filename, label: 'fixture', before, expected: before }]);
    assert.equal(result.unchanged, false); assert.equal(result.files[0].pinMatched, false);
    assert.equal(fs.readFileSync(filename, 'utf8'), 'changed');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('caller source pins reject changed metadata and changed source bytes without fallback', async () => {
  await assert.rejects(verifyCallerSources({ fetchBytes: async () => Buffer.from(JSON.stringify({ commit: 'other', tree: 'other' })) }), /commit\/tree differs/);
  const pin = CALLER_PINS.sources[0];
  await assert.rejects(verifyCallerSources({ fetchBytes: async url => Buffer.from(url.endsWith('format=JSON')
    ? JSON.stringify({ commit: pin.revision, tree: pin.tree }) : Buffer.from('changed source').toString('base64')) }), /Pinned checksum differs/);
  assert.equal(ROM_PINS.donor.version, 'V12.0.6.0.QFKMIXM');
});

test('phone CLI is rejected before any runtime directory creation or external command', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-consumer-guard-'));
  try {
    const filename = path.resolve('scripts/vintf-consumer-closure.mjs');
    const result = spawnSync(process.execPath, [filename], { cwd: root, encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false', RUNNER_TEMP: root } });
    assert.equal(result.status, 1); assert.match(result.stderr, /GitHub-hosted Linux x64/);
    assert.deepEqual(fs.readdirSync(root), []);
    const guard = spawnSync(process.execPath, [filename, '--guard-only'], { cwd: root, encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false' } });
    assert.equal(guard.status, 1); assert.deepEqual(fs.readdirSync(root), []);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('nonroot CLI with hosted environment markers is rejected before writes or tool execution', t => {
  if (process.geteuid?.() === 0) { t.skip('Nonroot CLI regression requires an unprivileged fixture-test process'); return; }
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-consumer-nonroot-'));
  try {
    const script = path.resolve('scripts/vintf-consumer-closure.mjs');
    const env = { ...process.env, GITHUB_ACTIONS: 'true', GITHUB_RUN_ID: '48061411154', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10',
      RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_TEMP: root, PATH: '' };
    const result = spawnSync(process.execPath, [script], { cwd: root, encoding: 'utf8', env });
    assert.equal(result.status, 1);
    assert.match(result.stderr, process.platform === 'linux' && process.arch === 'x64' ? /effective uid 0/ : /GitHub-hosted Linux x64/);
    assert.deepEqual(fs.readdirSync(root), []);
    if (process.platform === 'linux' && process.arch === 'x64') {
      const guard = spawnSync(process.execPath, [script, '--guard-only'], { cwd: root, encoding: 'utf8', env });
      assert.equal(guard.status, 0, guard.stderr); assert.deepEqual(fs.readdirSync(root), []);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
