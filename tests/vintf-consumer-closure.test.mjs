import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import test from 'node:test';
import { CALLER_PINS, GATES, ROM_PINS, assertInspectionRunner, checkTrackedFiles, classifyElfScope, consumerEvidence, createReportDirectories, crossCheckReadelf, definitionEvidence,
  createGnuVersionLabelDiagnosticProjection, elfHeaderEvidence, inspectElf, neededClosure, parseElf, scanElfTree, summarizeConsumers, summarizeElfScope,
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
  const text = '\0q_api\0optional\0optional_local\0dl_api\0dl_api_new\0converter\0resolver\0libvintf.so\0libc.so\0libdl.so\0consumer.so\0VINTF_Q\0LIBC\0LIBC_N\0$ORIGIN\0DOCDET_1.0\0DOCDET_1.0\0';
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

function versionLabelFixture(wide, { separateNameOffset = false } = {}) {
  const item = fixture(wide), label = 'DOCDET_1.0', offset = item.bytes.indexOf(Buffer.from(`${label}\0`), 256) - 256;
  item.bytes.writeUInt32LE(offset, item.symAt + item.symSize * 6);
  item.bytes.writeUInt16LE(0xfff1, item.symAt + item.symSize * 6 + (wide ? 6 : 14));
  if (wide) item.bytes.writeBigUInt64LE(0n, item.symAt + item.symSize * 6 + 16);
  else item.bytes.writeUInt32LE(0, item.symAt + item.symSize * 6 + 8);
  item.bytes.writeUInt32LE(offset + (separateNameOffset ? label.length + 1 : 0), item.defAt + 28 + 20);
  return item;
}

function versionLabelReadelfText(wide) {
  const text = readelfFixtureText(wide), start = text.indexOf(' 1:');
  return `${text.slice(0, start)}Symbol table '.dynsym' contains 8 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
 0: 00000000 0 NOTYPE LOCAL DEFAULT UND
 1: 00000000 0 FUNC GLOBAL DEFAULT UND q_api
 2: 00000000 0 NOTYPE WEAK DEFAULT UND optional
 3: 00000000 0 NOTYPE WEAK DEFAULT UND optional_local
 4: 00000000 0 FUNC GLOBAL DEFAULT UND dl_api@LIBC (10)
 5: 00000000 0 FUNC WEAK DEFAULT UND dl_api_new@LIBC_N (11)
 6: 00000000 0 OBJECT GLOBAL DEFAULT ABS DOCDET_1.0
 7: 00000000 36 <OS specific>: 10 WEAK DEFAULT 7 resolver
Version symbols section '.gnu.version' contains 8 entries:
 Addr: 0x00000300  Offset: 0x00000300  Link: 2 (.dynsym)
  000: 0 (*local*) 1 (*global*) 1 (*global*) 0 (*local*)
  004: a (LIBC) b (LIBC_N) 2 (DOCDET_1.0) 1 (*global*)
Version definition section '.gnu.version_d' contains 2 entries:
 Addr: 0x00000380  Offset: 0x00000380  Link: 1 (.dynstr)
  000000: Rev: 1 Flags: BASE Index: 1 Cnt: 1 Name: libc.so
  0x001c: Rev: 1 Flags: none Index: 2 Cnt: 1 Name: DOCDET_1.0
Version needs section '.gnu.version_r' contains 1 entry:
 Addr: 0x00000320  Offset: 0x00000320  Link: 1 (.dynstr)
  000000: Version: 1 File: libdl.so Cnt: 2
  0x0010: Name: LIBC Flags: none Version: 10
  0x0020: Name: LIBC_N Flags: none Version: 11
`;
}

function localSectionVersionLabelFixture(wide) {
  const item = versionLabelFixture(wide), p = item.symAt + item.symSize;
  item.bytes.writeUInt32LE(0, p); item.bytes[p + (wide ? 4 : 12)] = 3;
  item.bytes.writeUInt16LE(7, p + (wide ? 6 : 14)); item.bytes.writeUInt16LE(0, item.verAt + 2);
  if (wide) item.bytes.writeBigUInt64LE(0x56820n, p + 8); else item.bytes.writeUInt32LE(0x56820, p + 4);
  const sectionNameOffset = item.bytes.readUInt32LE(item.shoff + item.sh * 7);
  item.bytes.write('.text\0', 1408 + sectionNameOffset, 'latin1');
  const output = versionLabelReadelfText(wide)
    .replace(' 1: 00000000 0 FUNC GLOBAL DEFAULT UND q_api', ' 1: 00056820 0 SECTION LOCAL DEFAULT 7 .text')
    .replace('0 (*local*) 1 (*global*)', '0 (*local*) 0 (*local*)');
  return { ...item, output, sectionNameOffset };
}

function highOrdinalVersionLabelFixture({ mismatchFirstOrdinaryRow = false } = {}) {
  const source = versionLabelFixture(true), bytes = Buffer.alloc(16384); bytes.set(source.bytes);
  const width = 8, eh = 64, ph = 56, sh = 64, oldSh = source.shoff, newSh = 12000, dynAt = 4096, verAt = 11000, dynamicAt = 960, count = 282;
  const symSize = source.symSize, symAt = source.symAt;
  const label = Buffer.from(bytes.subarray(symAt + symSize * 6, symAt + symSize * 7));
  const resolver = Buffer.from(bytes.subarray(symAt + symSize * 7, symAt + symSize * 8));
  const weakUndefined = Buffer.from(bytes.subarray(symAt + symSize * 2, symAt + symSize * 3));
  const oldDynstr = Number(bytes.readBigUInt64LE(oldSh + sh + 24)), oldDynstrSize = Number(bytes.readBigUInt64LE(oldSh + sh + 32));
  const weakNameOffset = oldDynstrSize;
  bytes.write('pthread_once\0', oldDynstr + weakNameOffset, 'latin1');
  bytes.copy(bytes, dynAt, symAt, symAt + symSize * 6);
  bytes.writeUInt32LE(weakNameOffset, symAt + symSize * 2);
  for (let i = 6; i < count; ++i) resolver.copy(bytes, dynAt + symSize * i);
  label.copy(bytes, dynAt + symSize * 280);
  weakUndefined.copy(bytes, dynAt + symSize * 52); bytes.writeUInt32LE(weakNameOffset, dynAt + symSize * 52);
  for (let i = 0; i < count; ++i) bytes.writeUInt16LE(i < 6 ? bytes.readUInt16LE(source.verAt + i * 2) : i === 280 ? 2 : 1, verAt + i * 2);
  bytes.writeUInt16LE(10, verAt + 52 * 2);
  const oldHeaders = Buffer.from(bytes.subarray(oldSh, oldSh + sh * 9)); oldHeaders.copy(bytes, newSh);
  bytes.writeBigUInt64LE(BigInt(newSh), 40);
  const section = (index, field, value, wordWidth = width) => {
    const p = newSh + index * sh + field;
    if (wordWidth === 8) bytes.writeBigUInt64LE(BigInt(value), p); else bytes.writeUInt32LE(value, p);
  };
  for (const index of [2, 3]) section(index, 24, index === 2 ? dynAt : verAt);
  section(1, 32, oldDynstrSize + Buffer.byteLength('pthread_once\0'));
  section(2, 32, count * symSize); section(3, 32, count * 2);
  const dynSize = bytes.readBigUInt64LE(newSh + 6 * sh + 32);
  for (let p = dynamicAt; p < dynamicAt + Number(dynSize); p += 16) {
    const tag = bytes.readBigUInt64LE(p);
    if (tag === 10n) bytes.writeBigUInt64LE(BigInt(oldDynstrSize + Buffer.byteLength('pthread_once\0')), p + 8);
    if (tag === 6n) bytes.writeBigUInt64LE(BigInt(dynAt), p + 8);
    if (tag === 0x6ffffff0n) bytes.writeBigUInt64LE(BigInt(verAt), p + 8);
  }
  const total = newSh + sh * 9;
  bytes.writeBigUInt64LE(BigInt(total), eh + 32); bytes.writeBigUInt64LE(BigInt(total), eh + 40);
  const prefix = versionLabelReadelfText(true).slice(0, versionLabelReadelfText(true).indexOf("Symbol table '.dynsym'"));
  const dynRows = ['   Num:    Value          Size Type    Bind   Vis      Ndx Name',
    '     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND',
    '     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND q_api',
    '     2: 0000000000000000     0 NOTYPE  WEAK   DEFAULT  UND optional',
    '     3: 0000000000000000     0 NOTYPE  WEAK   DEFAULT  UND optional_local',
    '     4: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND dl_api@LIBC (10)',
    '     5: 0000000000000000     0 FUNC    WEAK   DEFAULT  UND dl_api_new@LIBC_N (11)'];
  for (let i = 6; i < count; ++i) dynRows.push(i === 52
    ? '    52: 0000000000000000     0 NOTYPE  WEAK   DEFAULT  UND pthread_once@LIBC (10)'
    : i === 280
    ? '   280: 0000000000000000     0 OBJECT  GLOBAL DEFAULT  ABS DOCDET_1.0'
    : `   ${String(i).padStart(3)}: 0000000000000000    36 <OS specific>: 10 WEAK   DEFAULT    7 resolver`);
  const versionRows = [];
  for (let start = 0; start < count; start += 4) {
    const entries = [];
    for (let i = start; i < Math.min(start + 4, count); ++i) {
      const index = i < 6 ? bytes.readUInt16LE(verAt + i * 2) : i === 280 ? 2 : i === 52 ? 10 : 1;
      const name = index === 0 ? '*local*' : index === 1 ? '*global*' : index === 2 ? 'DOCDET_1.0' : index === 10 ? 'LIBC' : 'LIBC_N';
      entries.push(`${index.toString(16)} (${name})`);
    }
    versionRows.push(`  ${start.toString(16).padStart(3, '0')}: ${entries.join(' ')}`);
  }
  const output = `${prefix}Symbol table '.dynsym' contains ${count} entries:\n${dynRows.join('\n')}\n`
    + `Version symbols section '.gnu.version' contains ${count} entries:\n`
    + ` Addr: 0x0000000000002af8  Offset: 0x00002af8  Link: 2 (.dynsym)\n${versionRows.join('\n')}\n`
    + `Version definition section '.gnu.version_d' contains 2 entries:\n`
    + ` Addr: 0x00000000000003a0  Offset: 0x000003a0  Link: 1 (.dynstr)\n`
    + `  000000: Rev: 1 Flags: BASE Index: 1 Cnt: 1 Name: libc.so\n`
    + `  0x001c: Rev: 1 Flags: none Index: 2 Cnt: 1 Name: DOCDET_1.0\n`
    + `Version needs section '.gnu.version_r' contains 1 entry:\n`
    + ` Addr: 0x0000000000000320  Offset: 0x00000320  Link: 1 (.dynstr)\n`
    + `  000000: Version: 1 File: libdl.so Cnt: 2\n`
    + `  0x0010: Name: LIBC Flags: none Version: 10\n`
    + `  0x0020: Name: LIBC_N Flags: none Version: 11\n`;
  const changedOutput = mismatchFirstOrdinaryRow ? output.replace('     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND q_api',
    '     1: 0000000000000001     0 FUNC    GLOBAL DEFAULT  UND q_api') : output;
  return { bytes: bytes.subarray(0, total), output: changedOutput, candidateIndex: 280, mismatchIndex: mismatchFirstOrdinaryRow ? 1 : null,
    dynsymOffset: dynAt, versymOffset: verAt, sectionHeaderOffset: newSh };
}

function groupedVersionNeeds(wide) {
  const f = versionLabelFixture(wide), b = f.bytes, nameOffset = name => b.indexOf(Buffer.from(`${name}\0`), 256) - 256;
  b.fill(0, f.needAt, f.needAt + 80);
  for (const [group, provider, name, index, flags] of [[0, 'libdl.so', 'LIBC', 10, 0], [1, 'libc.so', 'LIBC_N', 11, 2]]) {
    const p = f.needAt + group * 32;
    b.writeUInt16LE(1, p); b.writeUInt16LE(1, p + 2); b.writeUInt32LE(nameOffset(provider), p + 4);
    b.writeUInt32LE(16, p + 8); b.writeUInt32LE(group === 0 ? 32 : 0, p + 12);
    b.writeUInt16LE(flags, p + 20); b.writeUInt16LE(index, p + 22); b.writeUInt32LE(nameOffset(name), p + 24);
  }
  const section = f.shoff + f.sh * 4;
  if (wide) b.writeBigUInt64LE(64n, section + 32); else b.writeUInt32LE(64, section + 20);
  b.writeUInt32LE(2, section + (wide ? 44 : 28));
  const output = versionLabelReadelfText(wide).replace("Version needs section '.gnu.version_r' contains 1 entry:", "Version needs section '.gnu.version_r' contains 2 entries:")
    .replace('File: libdl.so Cnt: 2', 'File: libdl.so Cnt: 1')
    .replace('  0x0020: Name: LIBC_N Flags: none Version: 11', '  0x0020: Version: 1 File: libc.so Cnt: 1\n  0x0030: Name: LIBC_N Flags: WEAK Version: 11');
  return { ...f, output };
}

function unusedParentedDefinition(wide) {
  const f = versionLabelFixture(wide), b = f.bytes, defAt = 1536, width = wide ? 8 : 4;
  const nameOffset = name => b.indexOf(Buffer.from(`${name}\0`), 256) - 256;
  b.copy(b, defAt, f.defAt, f.defAt + 56);
  b.writeUInt32LE(28, defAt + 28 + 16);
  const p = defAt + 56;
  b.writeUInt16LE(1, p); b.writeUInt16LE(2, p + 2); b.writeUInt16LE(3, p + 4); b.writeUInt16LE(2, p + 6);
  b.writeUInt32LE(20, p + 12); b.writeUInt32LE(nameOffset('LIBC_N'), p + 20); b.writeUInt32LE(8, p + 24);
  b.writeUInt32LE(nameOffset('libc.so'), p + 28);
  const section = f.shoff + f.sh * 5, word = (at, n) => wide ? b.writeBigUInt64LE(BigInt(n), at) : b.writeUInt32LE(n, at);
  word(section + (wide ? 16 : 12), defAt); word(section + (wide ? 24 : 16), defAt); word(section + (wide ? 32 : 20), 92);
  b.writeUInt32LE(3, section + (wide ? 44 : 28));
  word(960 + 12 * width * 2 + width, defAt); word(960 + 13 * width * 2 + width, 3);
  const output = versionLabelReadelfText(wide)
    .replace("Version definition section '.gnu.version_d' contains 2 entries:", "Version definition section '.gnu.version_d' contains 3 entries:")
    .replace('Addr: 0x00000380  Offset: 0x00000380', 'Addr: 0x00000600  Offset: 0x00000600')
    .replace('Version needs section', '  0x0038: Rev: 1 Flags: WEAK Index: 3 Cnt: 2 Name: LIBC_N\n  0x0054: Parent 1: libc.so\nVersion needs section');
  return { ...f, defAt, output };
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

test('validated ARM ET_REL modules are explicit non-runtime exclusions, while unknown types remain fatal', () => {
  for (const wide of [false, true]) {
    const { bytes } = fixture(wide); bytes.writeUInt16LE(1, 16);
    const result = classifyElfScope(bytes);
    assert.equal(result.classification, 'excluded-non-runtime');
    assert.equal(result.elfType, 'REL'); assert.equal(result.abi, null);
    assert.match(result.reason, /outside runtime ARM consumer inventory/);
    assert.throws(() => parseElf(bytes), /ABI/);
  }
  const unknown = fixture(true); unknown.bytes.writeUInt16LE(4, 16);
  assert.throws(() => classifyElfScope(unknown.bytes), /Unexpected ELF file type/);
});

test('invalid class, endian, version, type and class/machine pairs fail scope classification even for Hexagon', () => {
  for (const wide of [false, true]) {
    for (const mutate of [bytes => { bytes[0] = 0; }, bytes => { bytes[4] = 0; }, bytes => { bytes[4] = 3; },
      bytes => { bytes[5] = 0; }, bytes => { bytes[5] = 2; }, bytes => { bytes[6] = 2; },
      bytes => bytes.writeUInt32LE(2, 20), bytes => bytes.writeUInt16LE(0, wide ? 52 : 40),
       ...[0, 4, 0xffff].map(type => bytes => bytes.writeUInt16LE(type, 16)),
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
       if (kind === 'type') {
         const item = inspectElf(filename, '/system/lib/rfsa/adsp/native.so', 'donorSystem', state.evidence,
           { readelf: () => assert.fail('ET_REL must not reach GNU ARM table cross-checks') });
         assert.equal(item.elfScope.classification, 'excluded-non-runtime');
         assert.equal(item.armTablesParsed, false);
         continue;
       }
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

test('tree counts ET_REL modules separately and does not admit them as consumers', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-scope-rel-'));
  try {
    const state = scanState(root, () => readelfFixtureText(false)); fs.mkdirSync(path.join(root, 'lib'));
    const arm = fixture(false); fs.writeFileSync(path.join(root, 'lib/arm.so'), arm.bytes);
    const module = fixture(true); module.bytes.writeUInt16LE(1, 16); fs.writeFileSync(path.join(root, 'lib/module.ko'), module.bytes);
    const result = scanElfTree(root, 'lib', '/vendor', 'donorVendor', state);
    assert.equal(result.status, 'completed'); assert.equal(result.observedElfFiles, 2);
    assert.equal(result.elfFiles, 1); assert.equal(result.excludedElfFiles, 1); assert.equal(result.rejectedElfFiles, 0);
    assert.equal(state.exclusions.length, 1); assert.equal(state.exclusions[0].elfScope.classification, 'excluded-non-runtime');
    assert.equal(state.exclusions[0].elfScope.elfType, 'REL');
    const summary = summarizeElfScope(state.index, state.exclusions);
    assert.equal(summary.parsedArmElfFiles, 1); assert.equal(summary.excludedNonRuntimeFiles, 1);
    assert.equal(summary.allElfCoverageComplete, false);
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

test('GNU self-named ABS version-label presentation is decoded only with independent index and VERDEF evidence', () => {
  for (const wide of [false, true]) {
    const item = parseElf(versionLabelFixture(wide).bytes), output = versionLabelReadelfText(wide), before = JSON.stringify(item);
    const label = item.exports.find(row => row.name === 'DOCDET_1.0');
    assert.equal(label.sectionIndex, 0xfff1); assert.equal(label.version, 'DOCDET_1.0');
    assert.equal(label.versionDefinition.nameOffset, label.nameOffset);
    assert.equal(label.stringTableSection, label.versionDefinition.stringTableSection);
    let labels;
    assert.equal(crossCheckReadelf(item, output, { onVersionLabels: value => { labels = value; } }), true);
    assert.equal(labels.length, 1); assert.equal(labels[0].dynsymIndex, 6); assert.equal(labels[0].versionIndex, 2);
    assert.equal(labels[0].nameSha256, createHash('sha256').update('DOCDET_1.0').digest('hex'));
    assert.match(labels[0].gnuDynsymRow, /OBJECT GLOBAL DEFAULT ABS DOCDET_1\.0$/);
    assert.match(labels[0].gnuVersymRow, /2 \(DOCDET_1\.0\)/);
    assert.match(labels[0].gnuVerdefRow, /Index: 2 Cnt: 1 Name: DOCDET_1\.0/);
    assert.match(labels[0].gnuVerneedLink, /Link: 1 \(\.dynstr\)/);
    assert.equal(labels[0].rawBinaryMetadataPreserved, true); assert.equal(JSON.stringify(item), before);
    assert.equal(label.versionSource, 'verdef'); assert.equal(label.default, true);
    assert.equal(item.imports.find(row => row.name === 'dl_api_new').binding, 'WEAK');
    assert.equal(item.imports.find(row => row.name === 'dl_api_new').versionProvider, 'libdl.so');
  }
});

test('unnamed local SECTION display requires its binary section name and preserves every other row check', () => {
  for (const wide of [false, true]) {
    const f = localSectionVersionLabelFixture(wide), item = parseElf(f.bytes), before = JSON.stringify(item);
    const raw = item.rawDynamicSymbols[1];
    assert.equal(raw.name, ''); assert.equal(raw.nameOffset, 0); assert.equal(raw.value, '56820');
    assert.equal(raw.typeCode, 3); assert.equal(raw.bindingCode, 0); assert.equal(raw.versionIndex, 0);
    assert.equal(raw.sectionNameEvidence.name, '.text'); assert.equal(raw.sectionNameEvidence.sectionIndex, 7);
    assert.equal(raw.sectionNameEvidence.nameOffset, f.sectionNameOffset);
    assert.equal(raw.sectionNameEvidence.stringTableSection, 8);
    assert.equal(raw.sectionNameEvidence.sectionHeaderOffset, f.shoff + f.sh * 7);
    assert.equal(raw.sectionNameEvidence.stringTableOffset, 1408);
    let labels;
    assert.equal(crossCheckReadelf(item, f.output, { onVersionLabels: value => { labels = value; } }), true);
    assert.deepEqual(labels.map(row => row.dynsymIndex), [6]);
    assert.equal(item.imports.filter(row => row.binding === 'WEAK').length, 3);
    assert.equal(item.exports.find(row => row.name === 'DOCDET_1.0').version, 'DOCDET_1.0');
    assert.equal(item.rawDynamicSymbols.length, 8); assert.equal(JSON.stringify(item), before);
    const row = ' 1: 00056820 0 SECTION LOCAL DEFAULT 7 .text';
    for (const altered of [row.replace('.text', '.wrong'), row.replace('.text', ''), row.replace('56820', '56821'),
      row.replace(' 0 SECTION', ' 1 SECTION'), row.replace('SECTION', 'NOTYPE'), row.replace('LOCAL', 'WEAK'),
      row.replace('DEFAULT', 'PROTECTED'), row.replace(' 7 ', ' 6 '), row.replace('.text', '.text@@DOCDET_1.0')]) {
      const output = f.output.replace(row, altered); assert.notEqual(output, f.output);
      assert.throws(() => crossCheckReadelf(item, output), /exports differ/);
      assert.equal(JSON.stringify(item), before);
    }
    const changedType = Buffer.from(f.bytes); changedType[f.symAt + f.symSize + (wide ? 4 : 12)] = 0;
    assert.throws(() => crossCheckReadelf(parseElf(changedType), f.output), /exports differ/);
    const ignoredName = Buffer.from(f.bytes);
    ignoredName.writeUInt32LE(ignoredName.readUInt32LE(f.symAt + f.symSize * 3), f.symAt + f.symSize);
    assert.equal(crossCheckReadelf(parseElf(ignoredName), f.output), true); // STT_SECTION uses its section-name table, not st_name.
    const wrongSectionName = Buffer.from(f.bytes); wrongSectionName.write('.data\0', 1408 + f.sectionNameOffset, 'latin1');
    assert.throws(() => crossCheckReadelf(parseElf(wrongSectionName), f.output), /exports differ/);
    const invalidSectionIndex = Buffer.from(f.bytes);
    invalidSectionIndex.writeUInt16LE(0xfff1, f.symAt + f.symSize + (wide ? 6 : 14));
    assert.throws(() => parseElf(invalidSectionIndex), /Invalid ELF section symbol section index/);
    for (const binding of [1, 2]) {
      const bytes = Buffer.from(f.bytes); bytes[f.symAt + f.symSize + (wide ? 4 : 12)] = binding * 16 + 3;
      assert.throws(() => parseElf(bytes), /Unnamed externally bound ELF symbol/);
    }
    for (const shstrndx of [0, 7, 9]) {
      const bytes = Buffer.from(f.bytes); bytes.writeUInt16LE(shstrndx, wide ? 62 : 50);
      assert.throws(() => parseElf(bytes), /section-name string table/);
    }
    const invalidName = Buffer.from(f.bytes);
    invalidName.writeUInt32LE(0xffffffff, f.shoff + f.sh * 7);
    assert.throws(() => parseElf(invalidName), /string-table reference/);
    const missingName = Buffer.from(f.bytes); missingName.writeUInt32LE(0, f.shoff + f.sh * 7);
    assert.throws(() => parseElf(missingName), /Empty ELF section name/);
    const extended = Buffer.from(f.bytes); extended.writeUInt16LE(0xffff, wide ? 62 : 50);
    extended.writeUInt32LE(8, f.shoff + (wide ? 40 : 24));
    assert.equal(crossCheckReadelf(parseElf(extended), f.output), true);
  }
});

test('R1/R2: production projection binds base and unused complete version records, providers, flags and grouping to raw tables', () => {
  for (const wide of [false, true]) {
    const f = versionLabelFixture(wide), output = versionLabelReadelfText(wide), elf = parseElf(f.bytes), before = JSON.stringify(elf);
    assert.equal(elf.versionTableEvidence.definitions.count, 2); assert.equal(elf.versionTableEvidence.needs.count, 1);
    assert.deepEqual(elf.versionNeedRecords, [{ version: 1, provider: 'libdl.so', entries: [
      { index: 10, name: 'LIBC', flags: 0 }, { index: 11, name: 'LIBC_N', flags: 0 },
    ] }]);
    for (const broken of [output.replace('File: libdl.so Cnt: 2', 'File: libWRONG.so Cnt: 2'),
      output.replace("Version definition section '.gnu.version_d' contains 2 entries:", "Version definition section '.gnu.version_d' contains 1 entry:")
        .replace('  000000: Rev: 1 Flags: BASE Index: 1 Cnt: 1 Name: libc.so\n', ''),
      output.replace('Name: libc.so', 'Name: WRONG_BASE'), output.replace('Flags: BASE Index: 1', 'Flags: none Index: 1'),
      output.replace('Name: LIBC Flags: none Version: 10', 'Name: LIBC Flags: WEAK Version: 10'),
      output.replace('Name: LIBC_N Flags: none Version: 11', 'Name: OTHER_UNUSED Flags: none Version: 11')]) {
      assert.throws(() => crossCheckReadelf(elf, broken), error => {
        assert.match(error.message, /exports differ/); assert.equal(error.gnuVersionLabelEvidence.status, 'rejected');
        assert.equal(error.gnuVersionLabelEvidence.tablesInferredFromBinary, false); return true;
      });
      assert.equal(JSON.stringify(elf), before);
    }
    const unused = versionLabelFixture(wide);
    unused.bytes.writeUInt16LE(1, unused.verAt + 4 * 2); unused.bytes.writeUInt16LE(1, unused.verAt + 5 * 2);
    const unusedElf = parseElf(unused.bytes), unusedOutput = output.replace('dl_api@LIBC (10)', 'dl_api').replace('dl_api_new@LIBC_N (11)', 'dl_api_new')
      .replace('a (LIBC) b (LIBC_N)', '1 (*global*) 1 (*global*)');
    assert.equal(crossCheckReadelf(unusedElf, unusedOutput), true); // Unused raw needs still require their independent section.
    assert.throws(() => crossCheckReadelf(unusedElf, unusedOutput.slice(0, unusedOutput.indexOf('Version needs section'))), /exports differ/);
    assert.throws(() => crossCheckReadelf(unusedElf, unusedOutput
      .replace('File: libdl.so Cnt: 2', 'File: libdl.so Cnt: 1').replace('  0x0020: Name: LIBC_N Flags: none Version: 11\n', '')), /exports differ/);
    const grouped = groupedVersionNeeds(wide), groupedElf = parseElf(grouped.bytes);
    let labels;
    assert.equal(crossCheckReadelf(groupedElf, grouped.output, { onVersionLabels: value => { labels = value; } }), true);
    assert.deepEqual(labels[0].completeEvidence, { dynsymRows: 8, versionDefinitionRecords: 2, versionNeedRecords: 2,
      versionNeedEntries: 2, allOrdinalsAndVersionSourcesMatched: true, allVersionRecordsAndProvidersMatched: true });
    assert.equal(groupedElf.versionNeeds[1].provider, 'libc.so'); assert.equal(groupedElf.versionNeeds[1].flags, 2);
    for (const broken of [grouped.output.replace('File: libc.so', 'File: libdl.so'), grouped.output.replace('Flags: WEAK Version: 11', 'Flags: none Version: 11'),
      grouped.output.replace("contains 2 entries:\n Addr: 0x00000320", "contains 1 entry:\n Addr: 0x00000320")
        .replace('File: libdl.so Cnt: 1', 'File: libdl.so Cnt: 2').replace('  0x0020: Version: 1 File: libc.so Cnt: 1\n', ''),
      grouped.output.replace('Link: 1 (.dynstr)\n  000000: Version:', 'Link: 7 (.dynstr)\n  000000: Version:')]) {
      assert.throws(() => crossCheckReadelf(groupedElf, broken), /exports differ/);
    }
  }
});

test('R3: complete GNU dynsym grammar and ordinal/version/hidden/source associations include weak and local rows', () => {
  for (const wide of [false, true]) {
    const f = versionLabelFixture(wide), elf = parseElf(f.bytes), output = versionLabelReadelfText(wide), before = JSON.stringify(elf);
    assert.equal(elf.rawDynamicSymbols.length, 8); assert.equal(elf.rawDynamicSymbols[0].bindingCode, 0);
    for (const broken of [output.replace(' 2: 00000000 0 NOTYPE WEAK DEFAULT UND optional', ' 2: malformed'),
      output.replace('a (LIBC)', '1 (*global*)'), output.replace('b (LIBC_N)', '1 (*global*)'),
      output.replace('a (LIBC)', 'ah(LIBC)'), output.replace('0 (*local*) 1 (*global*)', '1 (*global*) 1 (*global*)'),
      output.replace('dl_api@LIBC (10)', 'dl_api@LIBC (11)'), output.replace('dl_api@LIBC (10)', 'dl_api@@LIBC'),
      output.replace('dl_api_new@LIBC_N (11)', 'dl_api_new@LIBC (10)'),
      output.replace('0 FUNC GLOBAL DEFAULT UND dl_api', '0 OBJECT GLOBAL DEFAULT UND dl_api'),
      output.replace('0 NOTYPE WEAK DEFAULT UND optional', '0 NOTYPE GLOBAL DEFAULT UND optional'),
      output.replace(' 0: 00000000 0 NOTYPE LOCAL DEFAULT UND', ' 0: malformed'),
      output.replace('0 NOTYPE LOCAL DEFAULT UND', '0 OBJECT LOCAL DEFAULT UND'),
      output.replace(' 2: 00000000 0 NOTYPE', ' 2: 00000001 0 NOTYPE'),
      output.replace('0 NOTYPE WEAK DEFAULT UND optional', '8 NOTYPE WEAK DEFAULT UND optional'),
      output.replace('0 NOTYPE WEAK DEFAULT UND optional', '0 NOTYPE WEAK HIDDEN UND optional'),
      output.slice(0, output.indexOf('Version needs section')).replace('a (LIBC) b (LIBC_N)', '1 (*global*) 1 (*global*)')]) {
      assert.throws(() => crossCheckReadelf(elf, broken), error => {
        assert.match(error.message, /exports differ/); assert.ok(error.gnuVersionLabelEvidence, error.stack); assert.equal(error.gnuVersionLabelEvidence.status, 'rejected'); return true;
      });
      assert.equal(JSON.stringify(elf), before);
    }
    const local = versionLabelFixture(wide); local.bytes[local.symAt + local.symSize * 3 + (wide ? 4 : 12)] = 0;
    const localElf = parseElf(local.bytes), localOutput = output.replace('0 NOTYPE WEAK DEFAULT UND optional_local', '0 NOTYPE LOCAL DEFAULT UND optional_local');
    assert.equal(crossCheckReadelf(localElf, localOutput), true);
    assert.throws(() => crossCheckReadelf(localElf, localOutput.replace('0 NOTYPE LOCAL DEFAULT UND optional_local', '0 FUNC LOCAL DEFAULT UND optional_local')), /exports differ/);
    const hidden = versionLabelFixture(wide); hidden.bytes.writeUInt16LE(0x800b, hidden.verAt + 5 * 2);
    const hiddenElf = parseElf(hidden.bytes), hiddenOutput = output.replace('b (LIBC_N)', 'bh(LIBC_N)');
    assert.equal(crossCheckReadelf(hiddenElf, hiddenOutput), true);
    assert.throws(() => crossCheckReadelf(hiddenElf, output), /exports differ/);
    assert.equal(hiddenElf.imports.find(row => row.name === 'dl_api_new').binding, 'WEAK');
    for (const versionHidden of [false, true]) {
      const defined = versionLabelFixture(wide); defined.bytes.writeUInt16LE(versionHidden ? 0x8002 : 2, defined.verAt + 7 * 2);
      const definedElf = parseElf(defined.bytes), suffix = versionHidden ? '@' : '@@';
      const definedOutput = output.replace('DEFAULT 7 resolver', `DEFAULT 7 resolver${suffix}DOCDET_1.0`)
        .replace('2 (DOCDET_1.0) 1 (*global*)', `2 (DOCDET_1.0) ${versionHidden ? '2h' : '2'} (DOCDET_1.0)`);
      assert.equal(crossCheckReadelf(definedElf, definedOutput), true);
      const resolver = definedElf.exports.find(row => row.name === 'resolver');
      assert.equal(resolver.binding, 'WEAK'); assert.equal(resolver.default, !versionHidden); assert.equal(resolver.versionSource, 'verdef');
      assert.throws(() => crossCheckReadelf(definedElf, definedOutput.replace(`resolver${suffix}`, `resolver${versionHidden ? '@@' : '@'}`)), /exports differ/);
      assert.throws(() => crossCheckReadelf(definedElf, definedOutput.replace(`resolver${suffix}DOCDET_1.0`, `resolver${suffix}DOCDET_1.0 (2)`)), /exports differ/);
    }
  }
});

test('R1: unused VERDEF flags and parent grouping require complete independent records on both ABIs', () => {
  for (const wide of [false, true]) {
    const f = unusedParentedDefinition(wide), elf = parseElf(f.bytes), before = JSON.stringify(elf);
    assert.deepEqual(elf.versionDefinitions.map(({ index, name, flags, parents }) => ({ index, name, flags, parents })), [
      { index: 1, name: 'libc.so', flags: 1, parents: [] }, { index: 2, name: 'DOCDET_1.0', flags: 0, parents: [] },
      { index: 3, name: 'LIBC_N', flags: 2, parents: ['libc.so'] },
    ]);
    assert.equal(crossCheckReadelf(elf, f.output), true);
    for (const broken of [f.output.replace('Flags: WEAK Index: 3', 'Flags: none Index: 3'),
      f.output.replace('Parent 1: libc.so', 'Parent 1: libdl.so'), f.output.replace('Parent 1:', 'Parent 2:'),
      f.output.replace('Index: 3 Cnt: 2', 'Index: 3 Cnt: 1').replace('  0x0054: Parent 1: libc.so\n', ''),
      f.output.replace("contains 3 entries:\n Addr: 0x00000600", "contains 2 entries:\n Addr: 0x00000600")
        .replace('  0x0038: Rev: 1 Flags: WEAK Index: 3 Cnt: 2 Name: LIBC_N\n  0x0054: Parent 1: libc.so\n', '')]) {
      assert.notEqual(broken, f.output);
      assert.throws(() => crossCheckReadelf(elf, broken), error => {
        assert.match(error.message, /exports differ/); assert.equal(error.gnuVersionLabelEvidence.status, 'rejected'); return true;
      });
      assert.equal(JSON.stringify(elf), before);
    }
  }
});

test('actual GNU table format diagnostic binds candidate 280 separately from the first ordinary row mismatch', () => {
  const valid = highOrdinalVersionLabelFixture(), parsed = parseElf(valid.bytes), before = JSON.stringify(parsed);
  assert.equal(parsed.dynamicSymbolCount, 282);
  assert.equal(parsed.rawDynamicSymbols[280].name, 'DOCDET_1.0');
  assert.equal(parsed.rawDynamicSymbols[280].versionIndex, 2);
  assert.equal(parsed.rawDynamicSymbols[280].sectionIndex, 0xfff1);
  let labels;
  assert.equal(crossCheckReadelf(parsed, valid.output, { onVersionLabels: value => { labels = value; } }), true);
  assert.deepEqual(labels.map(item => item.dynsymIndex), [280]);
  assert.equal(JSON.stringify(parsed), before);

  const broken = highOrdinalVersionLabelFixture({ mismatchFirstOrdinaryRow: true }), brokenElf = parseElf(broken.bytes), brokenBefore = JSON.stringify(brokenElf);
  assert.throws(() => crossCheckReadelf(brokenElf, broken.output), error => {
    const evidence = error.gnuVersionLabelEvidence, mismatch = evidence.firstDynsymMismatch;
    assert.equal(error.message, 'Binary ELF and corrected readelf exports differ');
    assert.deepEqual(evidence.candidateIndices, [280]);
    assert.equal(mismatch.index, 1); assert.deepEqual(mismatch.differingFields, ['value']);
    assert.equal(mismatch.raw.value, '0'); assert.equal(mismatch.gnu.value, '1');
    assert.match(mismatch.gnu.line, /^\s*1:/); assert.equal(mismatch.versym.index, 1);
    assert.equal(error.readelfComparison.binaryOnlyCount, 1); assert.equal(error.readelfComparison.readelfOnlyCount, 1);
    const weak = error.readelfComparison.rowsWithoutFrozenInventoryEntrySamples.find(item => item.index === 52);
    assert.match(weak.line.text, /pthread_once@LIBC \(10\)/);
    const identity = { role: 'donorSystem', path: '/system/lib64/libdoc_photo.so', bytes: broken.bytes.length,
      sha256: createHash('sha256').update(broken.bytes).digest('hex') };
    const projection = createGnuVersionLabelDiagnosticProjection({ identity, bytes: broken.bytes, elf: brokenElf, output: broken.output,
      gnuEvidence: evidence, comparison: error.readelfComparison,
      target: { path: identity.path, sha256: identity.sha256 } });
    assert.equal(projection.kind, 'rejected-gnu-version-label-diagnostic-projection');
    assert.equal(projection.accepted, false); assert.equal(projection.affectsComparisonOrInventory, false);
    assert.equal(projection.firstDynsymMismatch.index, 1); assert.deepEqual(projection.candidateIndices, [280]);
    assert.equal(projection.gnuEvidenceCompleteness.completeWithinCaptureBounds, true);
    assert.deepEqual(projection.gnuEvidenceCompleteness.omittedRows,
      { dynsymRows: 0, versymRows: 0, verdefRows: 0, verneedRows: 0, tableLinks: 0, versionHeaders: 0 });
    assert.ok(projection.rawTables.dynsym.offset > 0); assert.ok(projection.rawTables.versym.offset > 0);
    assert.ok(projection.rawTables.verdef.offset > 0); assert.ok(projection.rawTables.verneed.offset > 0);
    const candidate = projection.rawDynamicRows.find(row => row.index === 280);
    assert.equal(candidate.candidate, true); assert.equal(candidate.raw.versionIndex, 2);
    assert.equal(candidate.raw.nameOffset, brokenElf.versionDefinitions.find(item => item.index === 2).nameOffset);
    assert.match(candidate.gnuDynsymRow.line, /ABS DOCDET_1\.0$/);
    assert.match(candidate.gnuVersymRow.line, /^\s*118:/);
    assert.equal(candidate.entry.fileOffset, projection.rawTables.dynsym.offset + 280 * 24);
    assert.equal(candidate.rawVersym.entry.fileOffset, projection.rawTables.versym.offset + 280 * 2);
    const first = projection.rawDynamicRows.find(row => row.index === 1);
    assert.equal(first.firstMismatch, true); assert.notEqual(first.raw.value, mismatch.gnu.value);
    assert.match(first.gnuDynsymRow.line, /^\s*1:/);
    assert.equal(first.gnuDynsymRow.sha256, createHash('sha256').update(first.gnuDynsymRow.line).digest('hex'));
    assert.deepEqual(projection.gnuRows.tableLinks.map(item => item.section), ['.gnu.version', '.gnu.version_d', '.gnu.version_r']);
    assert.equal(projection.gnuRows.headers.length, 3);
    for (const row of [...projection.gnuRows.headers, ...projection.gnuRows.verdef, ...projection.gnuRows.verneed,
      ...projection.gnuRows.tableLinks]) {
      assert.equal(row.bytes, Buffer.byteLength(row.line));
      assert.equal(row.sha256, createHash('sha256').update(row.line).digest('hex'));
    }
    assert.equal(projection.gnuRows.verdef.length, 2);
    assert.equal(projection.gnuRows.verneed.length, 3);
    assert.ok(projection.gnuRows.verdef.some(row => /Index: 2 Cnt: 1 Name: DOCDET_1\.0/.test(row.line)));
    assert.ok(projection.gnuRows.verneed.some(row => /File: libdl\.so Cnt: 2/.test(row.line)));
    assert.equal(first.entry.fileOffset, projection.rawTables.dynsym.offset + 24);
    assert.equal(first.rawVersym.entry.fileOffset, projection.rawTables.versym.offset + 2);
    assert.ok(projection.rawVersionDefinitions.some(item => item.index === 2 && item.rawRecord.hex.length > 0));
    assert.ok(projection.rawVersionNeeds[0].rawRecord.hex.length > 0);
    assert.equal(projection.strings.find(item => item.text === 'DOCDET_1.0').nameOffset, candidate.raw.nameOffset);
    const projectedWeak = projection.rawDynamicRows.find(row => row.index === 52);
    assert.equal(projectedWeak.uncataloguedGnuRow, true); assert.equal(projectedWeak.raw.bindingCode, 2);
    assert.match(projectedWeak.gnuDynsymRow.line, /pthread_once@LIBC \(10\)/);
    assert.equal(Buffer.byteLength(JSON.stringify(projection)) <= projection.limits.maxProjectionBytes, true);
    assert.equal(createGnuVersionLabelDiagnosticProjection({ identity: { ...identity, path: '/system/lib64/other.so' },
      bytes: broken.bytes, elf: brokenElf, output: broken.output, gnuEvidence: evidence, comparison: error.readelfComparison,
      target: { path: identity.path, sha256: identity.sha256 } }), null);
    assert.equal(JSON.stringify(brokenElf), brokenBefore);
    return true;
  });
});

test('rejection-only GNU projection reports missing selected versym rows without replacing the strict failure', () => {
  const fixtureRow = highOrdinalVersionLabelFixture({ mismatchFirstOrdinaryRow: true });
  const missingVersym = fixtureRow.output.replace(/^  000:.*\n/m, '');
  assert.notEqual(missingVersym, fixtureRow.output);
  const parsed = parseElf(fixtureRow.bytes);
  assert.throws(() => crossCheckReadelf(parsed, missingVersym), error => {
    assert.equal(error.message, 'Binary ELF and corrected readelf exports differ');
    assert.match(error.gnuVersionLabelEvidence.reason, /GNU versym rows duplicate, skip or have invalid indices/);
    const identity = { role: 'donorSystem', path: '/system/lib64/libdoc_photo.so', bytes: fixtureRow.bytes.length,
      sha256: createHash('sha256').update(fixtureRow.bytes).digest('hex') };
    const projection = createGnuVersionLabelDiagnosticProjection({ identity, bytes: fixtureRow.bytes, elf: parsed,
      output: missingVersym, gnuEvidence: error.gnuVersionLabelEvidence, comparison: error.readelfComparison,
      target: { path: identity.path, sha256: identity.sha256 } });
    assert.equal(projection.accepted, false); assert.equal(projection.affectsComparisonOrInventory, false);
    assert.equal(projection.firstDynsymMismatch, null);
    assert.ok(projection.gnuRows.versym.filter(item => item.row.missing).length >= 4);
    assert.ok(projection.gnuEvidenceCompleteness.missingRows.versymRows >= 4);
    assert.equal(projection.gnuEvidenceCompleteness.completeWithinCaptureBounds, false);
    assert.equal(projection.gnuEvidenceCompleteness.lineDigestsAndLengthsComplete, true);
    assert.equal(JSON.stringify(projection).includes('lineEvidence(null)'), false);
    return true;
  });
});

test('rejection-only GNU projection hashes full selected lines before byte-bounded previews', () => {
  const fixtureRow = highOrdinalVersionLabelFixture({ mismatchFirstOrdinaryRow: true });
  const padded = fixtureRow.output.split('\n').map(line => {
    if (/^Symbol table '\.dynsym' contains /.test(line) || /^Version (?:symbols|definition|needs) section /.test(line)
      || /\bLink:/.test(line) || /^\s*1:/.test(line) || /^\s*000:/.test(line)
      || /\b(?:Rev:|Parent \d+:)/.test(line) || /\b(?:File:|Name:|Version:|Flags:)/.test(line)) return line + ' '.repeat(700);
    return line;
  }).join('\n');
  const parsed = parseElf(fixtureRow.bytes);
  assert.throws(() => crossCheckReadelf(parsed, padded), error => {
    assert.equal(error.message, 'Binary ELF and corrected readelf exports differ');
    const identity = { role: 'donorSystem', path: '/system/lib64/libdoc_photo.so', bytes: fixtureRow.bytes.length,
      sha256: createHash('sha256').update(fixtureRow.bytes).digest('hex') };
    const projection = createGnuVersionLabelDiagnosticProjection({ identity, bytes: fixtureRow.bytes, elf: parsed,
      output: padded, gnuEvidence: error.gnuVersionLabelEvidence, comparison: error.readelfComparison,
      target: { path: identity.path, sha256: identity.sha256 } });
    const expected = padded.split('\n');
    const verify = (evidence, fullLine) => {
      assert.equal(evidence.bytes, Buffer.byteLength(fullLine));
      assert.equal(evidence.sha256, createHash('sha256').update(fullLine).digest('hex'));
      assert.equal(evidence.truncated, true); assert.equal(evidence.byteCapApplied, true);
      assert.ok(Buffer.byteLength(evidence.line) <= 512); assert.equal(evidence.previewBytes, Buffer.byteLength(evidence.line));
    };
    verify(projection.dynsymHeader, expected.find(line => /^Symbol table '\.dynsym' contains /.test(line)));
    verify(projection.gnuRows.headers.find(row => /Version symbols section/.test(row.line)),
      expected.find(line => /^Version symbols section /.test(line)));
    verify(projection.gnuRows.tableLinks[0], expected.find(line => /\bLink:/.test(line)));
    verify(projection.gnuRows.versym.find(row => row.index === 0).row, expected.find(line => /^\s*000:/.test(line)));
    verify(projection.gnuRows.verdef[0], expected.find(line => /\bRev:/.test(line)));
    verify(projection.gnuRows.verneed[0], expected.find(line => /\bFile:/.test(line)));
    verify(projection.firstDynsymMismatch.gnu, expected.find(line => /^\s*1:/.test(line)));
    for (const row of [...projection.gnuRows.headers, ...projection.gnuRows.tableLinks,
      ...projection.gnuRows.verdef, ...projection.gnuRows.verneed]) {
      verify(row, expected.find(line => line.startsWith(row.line)));
    }
    for (const row of projection.gnuRows.failureLines) {
      verify(row.dynsym, expected.find(line => line.startsWith(row.dynsym.line)));
      verify(row.versym, expected.find(line => line.startsWith(row.versym.line)));
    }
    assert.ok(projection.gnuEvidenceCompleteness.linePreviewTruncatedCount >= 8);
    assert.ok(projection.gnuEvidenceCompleteness.lineByteCapAppliedCount >= 8);
    assert.equal(projection.gnuEvidenceCompleteness.allSelectedLinePreviewsComplete, false);
    assert.equal(projection.gnuEvidenceCompleteness.lineDigestsAndLengthsComplete, true);
    assert.equal(projection.accepted, false); assert.equal(projection.affectsComparisonOrInventory, false);
    return true;
  });
});

test('rejection-only GNU projection marks selected-row capture overflow as incomplete', () => {
  const fixtureRow = highOrdinalVersionLabelFixture();
  const marker = 'Version needs section';
  const at = fixtureRow.output.indexOf(marker);
  const excess = Array.from({ length: 40 }, (_, index) => `  0x${(0x40 + index * 8).toString(16)}: Parent 1: overflow_${index}`).join('\n');
  const output = `${fixtureRow.output.slice(0, at)}${excess}\n${fixtureRow.output.slice(at)}`;
  const parsed = parseElf(fixtureRow.bytes);
  assert.throws(() => crossCheckReadelf(parsed, output), error => {
    assert.equal(error.gnuVersionLabelEvidence.status, 'rejected');
    const identity = { role: 'donorSystem', path: '/system/lib64/libdoc_photo.so', bytes: fixtureRow.bytes.length,
      sha256: createHash('sha256').update(fixtureRow.bytes).digest('hex') };
    const projection = createGnuVersionLabelDiagnosticProjection({ identity, bytes: fixtureRow.bytes, elf: parsed, output,
      gnuEvidence: error.gnuVersionLabelEvidence, comparison: error.readelfComparison,
      target: { path: identity.path, sha256: identity.sha256 } });
    assert.equal(projection.accepted, false);
    assert.equal(projection.gnuEvidenceCompleteness.completeWithinCaptureBounds, false);
    assert.equal(projection.gnuEvidenceCompleteness.omittedRows.verdefRows, 10);
    assert.equal(Buffer.byteLength(JSON.stringify(projection)) <= projection.limits.maxProjectionBytes, true);
    return true;
  });
});

test('rejection-only GNU projection counts missing headers, links and grouped auxiliary rows independently', () => {
  const identityFor = bytes => ({ role: 'donorSystem', path: '/system/lib64/libdoc_photo.so', bytes: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex') });
  for (const wide of [false, true]) {
    const source = versionLabelFixture(wide), parsed = parseElf(source.bytes), baseOutput = versionLabelReadelfText(wide);
    const cases = [
      { name: 'VERDEF header and records', output: baseOutput.replace(/Version definition section[\s\S]*?Version needs section/, 'Version needs section'),
        missing: { versionHeaders: 1, verdefRows: 2, verneedRows: 0, tableLinks: 1 } },
      { name: 'VERNEED header and records', output: baseOutput.slice(0, baseOutput.indexOf('Version needs section')),
        missing: { versionHeaders: 1, verdefRows: 0, verneedRows: 3, tableLinks: 1 } },
      { name: 'VERDEF link', output: baseOutput.replace('Addr: 0x00000380  Offset: 0x00000380  Link: 1 (.dynstr)\n', ''),
        missing: { versionHeaders: 0, verdefRows: 0, verneedRows: 0, tableLinks: 1 } },
      { name: 'grouped VERNEED auxiliary row', output: groupedVersionNeeds(wide).output.replace(
        '  0x0030: Name: LIBC_N Flags: WEAK Version: 11\n', ''),
        missing: { versionHeaders: 0, verdefRows: 0, verneedRows: 1, tableLinks: 0 }, grouped: true },
    ];
    for (const current of cases) {
      const currentElf = current.grouped ? parseElf(groupedVersionNeeds(wide).bytes) : parsed;
      assert.throws(() => crossCheckReadelf(currentElf, current.output), error => {
        const identity = identityFor(current.grouped ? groupedVersionNeeds(wide).bytes : source.bytes);
        const projection = createGnuVersionLabelDiagnosticProjection({ identity,
          bytes: current.grouped ? groupedVersionNeeds(wide).bytes : source.bytes, elf: currentElf, output: current.output,
          gnuEvidence: error.gnuVersionLabelEvidence, comparison: error.readelfComparison,
          target: { path: identity.path, sha256: identity.sha256 } });
        assert.equal(error.message, 'Binary ELF and corrected readelf exports differ', current.name);
        assert.equal(projection.accepted, false); assert.equal(projection.affectsComparisonOrInventory, false);
        for (const [key, value] of Object.entries(current.missing)) assert.equal(projection.gnuEvidenceCompleteness.missingRows[key], value, current.name);
        assert.equal(projection.gnuEvidenceCompleteness.completeWithinCaptureBounds, false, current.name);
        assert.equal(projection.gnuEvidenceCompleteness.omittedRows.versionHeaders, 0, current.name);
        return true;
      });
    }
  }
});

test('rejection-only GNU projection reports candidate and string evidence caps without weakening strict equality', () => {
  const fixtureRow = highOrdinalVersionLabelFixture({ mismatchFirstOrdinaryRow: true }), parsed = parseElf(fixtureRow.bytes);
  assert.throws(() => crossCheckReadelf(parsed, fixtureRow.output), error => {
    const identity = { role: 'donorSystem', path: '/system/lib64/libdoc_photo.so', bytes: fixtureRow.bytes.length,
      sha256: createHash('sha256').update(fixtureRow.bytes).digest('hex') };
    const manyCandidates = Array.from({ length: 20 }, (_, index) => index);
    const cappedCandidates = createGnuVersionLabelDiagnosticProjection({ identity, bytes: fixtureRow.bytes, elf: parsed,
      output: fixtureRow.output, gnuEvidence: { ...error.gnuVersionLabelEvidence, candidateIndices: manyCandidates, candidateCount: manyCandidates.length },
      comparison: error.readelfComparison, target: { path: identity.path, sha256: identity.sha256 } });
    assert.deepEqual(cappedCandidates.candidateIndices, manyCandidates.slice(0, 8));
    assert.equal(cappedCandidates.gnuEvidenceCompleteness.candidateIndicesOmitted, 12);
    assert.equal(cappedCandidates.gnuEvidenceCompleteness.completeWithinCaptureBounds, false);

    const spacedCandidates = [20, 40, 60, 80, 100, 120, 140, 160];
    const cappedOrdinals = createGnuVersionLabelDiagnosticProjection({ identity, bytes: fixtureRow.bytes, elf: parsed,
      output: fixtureRow.output, gnuEvidence: { ...error.gnuVersionLabelEvidence, candidateIndices: spacedCandidates,
        candidateCount: spacedCandidates.length }, comparison: error.readelfComparison,
      target: { path: identity.path, sha256: identity.sha256 } });
    assert.equal(cappedOrdinals.gnuEvidenceCompleteness.selectedOrdinalsOmitted > 0, true);
    assert.equal(cappedOrdinals.gnuEvidenceCompleteness.completeWithinCaptureBounds, false);

    const inflated = { ...parsed, versionDefinitions: [...parsed.versionDefinitions,
      ...Array.from({ length: 40 }, (_, index) => ({ index: 100 + index, name: `SYNTHETIC_${index}`,
        flags: 0, parents: [], nameOffset: index + 1, stringTableSection: parsed.dynamicStringTableSection }))] };
    const cappedStrings = createGnuVersionLabelDiagnosticProjection({ identity, bytes: fixtureRow.bytes, elf: inflated,
      output: fixtureRow.output, gnuEvidence: error.gnuVersionLabelEvidence, comparison: error.readelfComparison,
      target: { path: identity.path, sha256: identity.sha256 } });
    assert.equal(cappedStrings.strings.length, cappedStrings.limits.maxStrings);
    assert.ok(cappedStrings.gnuEvidenceCompleteness.stringsOmitted > 0);
    assert.equal(cappedStrings.gnuEvidenceCompleteness.completeWithinCaptureBounds, false);
    assert.equal(cappedStrings.accepted, false); assert.equal(cappedStrings.affectsComparisonOrInventory, false);
    return true;
  });
});

test('self-named ABS labels cannot borrow missing GNU version tables, row ordinals, counts or links from binary metadata', () => {
  for (const wide of [false, true]) {
    const item = parseElf(versionLabelFixture(wide).bytes), output = versionLabelReadelfText(wide);
    for (const broken of [output.slice(0, output.indexOf('Version symbols section')),
      output.replace(/Version symbols section[\s\S]*?Version definition section/, 'Version definition section'),
      output.replace(/Version definition section[\s\S]*?Version needs section/, 'Version needs section'),
      output.replace("Symbol table '.dynsym' contains 8 entries:", "Symbol table '.dynsym' contains 9 entries:"),
      output.replace("Version symbols section '.gnu.version' contains 8 entries:", "Version symbols section '.gnu.version' contains 9 entries:"),
      output.replace('Link: 2 (.dynsym)', 'Link: 7 (.dynsym)'), output.replace('Link: 1 (.dynstr)', 'Link: 7 (.dynstr)'),
      output.replace(' 6: 00000000', ' 5: 00000000'), output.replace(' 6: 00000000', ' 8: 00000000'),
      output.replace(' 004: a (LIBC)', ' 008: a (LIBC)'),
      output.replace("Version symbols section '.gnu.version' contains 8 entries:", "Version symbols section '.wrong' contains 8 entries:"),
      `${output}\nSymbol table '.dynsym' contains 8 entries:\n`,
      `${output}\nVersion definition section '.gnu.version_d' contains 2 entries:\n`]) {
      assert.throws(() => crossCheckReadelf(item, broken), error => {
        assert.equal(error.message, 'Binary ELF and corrected readelf exports differ');
        assert.equal(error.gnuVersionLabelEvidence.status, 'rejected');
        assert.equal(error.gnuVersionLabelEvidence.tablesInferredFromBinary, false);
        assert.equal(error.readelfComparison.comparisonPassed, false);
        assert.ok(Buffer.byteLength(JSON.stringify(error.gnuVersionLabelEvidence)) < 8 * 1024);
        return true;
      });
    }
  }
});

test('GNU version-label proof rejects reserved, hidden, malformed, conflicting and genuinely different version evidence', () => {
  const item = parseElf(versionLabelFixture(true).bytes), output = versionLabelReadelfText(true);
  for (const broken of [output.replace('2 (DOCDET_1.0)', '1 (*global*)'), output.replace('2 (DOCDET_1.0)', '0 (*local*)'),
    output.replace('2 (DOCDET_1.0)', '1 (DOCDET_1.0)'), output.replace('2 (DOCDET_1.0)', '2h(DOCDET_1.0)'),
    output.replace('2 (DOCDET_1.0)', 'c (DOCDET_1.0)'), output.replace('2 (DOCDET_1.0)', '2 (OTHER_VERSION)'),
    output.replace('2 (DOCDET_1.0)', '2 (DOCDET_1.0) trailing-junk'),
    output.replace('0 OBJECT GLOBAL DEFAULT ABS DOCDET_1.0', '8 OBJECT GLOBAL DEFAULT ABS DOCDET_1.0'),
    output.replace('0 OBJECT GLOBAL DEFAULT ABS DOCDET_1.0', '0 FUNC GLOBAL DEFAULT ABS DOCDET_1.0'),
    output.replace('0 OBJECT GLOBAL DEFAULT ABS DOCDET_1.0', '0 OBJECT WEAK DEFAULT ABS DOCDET_1.0'),
    output.replace('Index: 2 Cnt: 1 Name: DOCDET_1.0', 'Index: 3 Cnt: 1 Name: DOCDET_1.0'),
    output.replace('Index: 2 Cnt: 1 Name: DOCDET_1.0', 'Index: 0 Cnt: 1 Name: DOCDET_1.0'),
    output.replace('Flags: none Index: 2', 'Flags: BASE Index: 2'), output.replace('Index: 2 Cnt: 1', 'Index: 2 Cnt: 2'),
    output.replace('Rev: 1 Flags: none Index: 2', 'Rev: 2 Flags: none Index: 2'),
    output.replace('Name: DOCDET_1.0\nVersion needs', 'Name: OTHER_VERSION\nVersion needs'),
    output.replace('Flags: BASE Index: 1', 'Flags: BASE Index: 2'),
    output.replace('Name: LIBC Flags: none Version: 10', 'Name: LIBC Flags: none Version: 2'),
    output.replace('Name: LIBC_N Flags: none Version: 11', 'Name: LIBC_N Flags: none Version: 1'),
    output.replace('Name: LIBC_N Flags: none Version: 11', 'Name: LIBC_N Flags: none Version: 10'),
    output.replace('a (LIBC)', 'c (LIBC)'), output.replace('a (LIBC)', 'a (DIFFERENT_LIBC)'),
    output.slice(0, output.indexOf('Version needs section')),
    output.replace('File: libdl.so Cnt: 2', 'File: libdl.so Cnt: 3'),
    output.replace(' 0x0020: Name: LIBC_N Flags: none Version: 11', '')]) {
    assert.throws(() => crossCheckReadelf(item, broken), error => {
      assert.match(error.message, /exports differ/); assert.equal(error.gnuVersionLabelEvidence.status, 'rejected'); return true;
    });
  }
  for (const wide of [false, true]) {
    const f = versionLabelFixture(wide); f.bytes.writeUInt16LE(1, f.needAt + 16 + 6);
    assert.throws(() => parseElf(f.bytes), /reserved ELF version-need index/);
    f.bytes.writeUInt16LE(10, f.needAt + 16 + 6); f.bytes.writeUInt16LE(12, f.verAt + 6 * 2);
    assert.throws(() => parseElf(f.bytes), /exactly one provider or definition/);
  }
});

test('presentation decoding does not normalize ordinary ABS symbols, separate string offsets or type/size/binding lookalikes', () => {
  for (const wide of [false, true]) {
    const output = versionLabelReadelfText(wide);
    for (const mutate of [f => f.bytes.writeUInt16LE(7, f.symAt + f.symSize * 6 + (wide ? 6 : 14)),
      f => { f.bytes[f.symAt + f.symSize * 6 + (wide ? 4 : 12)] = 0x12; },
      f => { f.bytes[f.symAt + f.symSize * 6 + (wide ? 4 : 12)] = 0x21; },
      f => { f.bytes[f.symAt + f.symSize * 6 + (wide ? 5 : 13)] = 3; },
      f => wide ? f.bytes.writeBigUInt64LE(8n, f.symAt + f.symSize * 6 + 16) : f.bytes.writeUInt32LE(4, f.symAt + f.symSize * 6 + 8),
      f => f.bytes.writeUInt16LE(0x8002, f.verAt + 6 * 2),
      f => f.bytes.writeUInt16LE(2, f.defAt + 28 + 2)]) {
      const f = versionLabelFixture(wide); mutate(f);
      assert.throws(() => crossCheckReadelf(parseElf(f.bytes), output), /exports differ/);
    }
    const separate = parseElf(versionLabelFixture(wide, { separateNameOffset: true }).bytes);
    assert.throws(() => crossCheckReadelf(separate, output), /exports differ/);
    let labels;
    assert.equal(crossCheckReadelf(separate, output.replace('ABS DOCDET_1.0', 'ABS DOCDET_1.0@@DOCDET_1.0'),
      { onVersionLabels: value => { labels = value; } }), true);
    assert.deepEqual(labels, []);
    const ordinary = fixture(wide); ordinary.bytes.writeUInt16LE(0xfff1, ordinary.symAt + ordinary.symSize * 6 + (wide ? 6 : 14));
    const item = parseElf(ordinary.bytes), text = readelfFixtureText(wide).replace('DEFAULT 7 converter', 'DEFAULT ABS converter');
    assert.equal(crossCheckReadelf(item, text), true);
    assert.throws(() => crossCheckReadelf(item, text.replace('converter@@VINTF_Q', 'converter')), /exports differ/);
  }
});

test('a decoded version label cannot waive another import/export mismatch or introduce a cross-ABI provider', () => {
  const item = parseElf(versionLabelFixture(true).bytes), output = versionLabelReadelfText(true);
  assert.throws(() => crossCheckReadelf(item, output.replace('dl_api@LIBC', 'dl_api@WRONG')), error => {
    assert.match(error.message, /exports differ/);
    assert.ok(error.gnuVersionLabelEvidence, error.stack);
    assert.match(error.gnuVersionLabelEvidence.reason, /VERNEED dynsym row 4 suffix\/index\/source association differs/); return true;
  });
  assert.throws(() => crossCheckReadelf(item, output.replace('DEFAULT 7 resolver', 'DEFAULT 7 different_export')), /exports differ/);
  const label = item.exports.find(row => row.name === 'DOCDET_1.0');
  const provider = elf('/system/lib/labels.so', { abi: arm32, exports: [label] });
  const request = { ...symbol('DOCDET_1.0', { version: 'DOCDET_1.0', type: 'OBJECT' }), abi: arm64 };
  assert.equal(definitionEvidence(request, provider).reason, 'wrong-abi');
});

test('synthetic inspection retains independent GNU label proofs and saves bounded rejected evidence if they are missing', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vintf-version-label-proof-'));
  try {
    const filename = path.join(root, 'label.so'), state = scanState(root), output = versionLabelReadelfText(true);
    fs.writeFileSync(filename, versionLabelFixture(true).bytes);
    const item = inspectElf(filename, '/system/lib64/synthetic.so', 'donorSystem', state.evidence, { readelf: () => output });
    assert.equal(item.gnuVersionLabelPresentations.length, 1); assert.equal(item.exports.find(row => row.name === 'DOCDET_1.0').version, 'DOCDET_1.0');
    const summary = summarizeElfScope([item], []);
    assert.equal(summary.gnuVersionLabelPresentation.files, 1); assert.equal(summary.gnuVersionLabelPresentation.rows, 1);
    assert.equal(summary.gnuVersionLabelPresentation.independentGnuTablesRequired, true);
    assert.throws(() => inspectElf(filename, '/system/lib64/missing.so', 'donorSystem', state.evidence,
      { readelf: () => output.slice(0, output.indexOf('Version symbols section')) }), error => {
      const diagnostic = error.elfDiagnostic;
      assert.equal(diagnostic.phase, 'gnu-cross-check'); assert.equal(diagnostic.gnuVersionLabelEvidence.status, 'rejected');
      assert.match(diagnostic.gnuVersionLabelEvidence.reason, /Independent GNU versym and VERDEF/);
      assert.deepEqual(JSON.parse(fs.readFileSync(path.join(state.evidence, diagnostic.failureEvidence))), diagnostic);
      const rejected = JSON.parse(gunzipSync(fs.readFileSync(path.join(state.evidence, diagnostic.rejectedParsedEvidence))));
      assert.equal(rejected.acceptedIntoArmInventory, false);
      assert.equal(rejected.exports.find(row => row.name === 'DOCDET_1.0').version, 'DOCDET_1.0');
      return true;
    });
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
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
        visibility: 'DEFAULT', sectionIndex: 7, undefined: false, versionIndex: 2, versionSource: 'verdef', versionHidden: false, default: true,
        nameOffset: item.exports[0].nameOffset, stringTableSection: 1,
        versionDefinitionNameOffset: item.exports[0].versionDefinition.nameOffset, versionDefinitionStringTableSection: 1 });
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

test('exact symbol-version comparison preserves duplicate row multiplicity and symbol identity', () => {
  const parsed = parseElf(fixture(false).bytes), output = readelfFixtureText(false);
  const duplicateBinary = { ...parsed, exports: [...parsed.exports, { ...parsed.exports[0] }] };
  assert.throws(() => crossCheckReadelf(duplicateBinary, output), error => {
    assert.equal(error.readelfComparison.binaryRows, parsed.exports.length + 1);
    assert.equal(error.readelfComparison.readelfRows, parsed.exports.length);
    assert.equal(error.readelfComparison.binaryUniqueKeys, parsed.exports.length);
    assert.equal(error.readelfComparison.binaryOnlyCount, 1);
    assert.equal(error.readelfComparison.readelfOnlyCount, 0);
    assert.equal(error.readelfComparison.binaryOnlySamples[0].name.text, parsed.exports[0].name);
    return true;
  });
  const duplicateGnu = `${output} 6: 00000000 4 OBJECT GLOBAL DEFAULT 7 converter@@VINTF_Q\n`;
  assert.throws(() => crossCheckReadelf(parsed, duplicateGnu), error => {
    assert.equal(error.readelfComparison.binaryOnlyCount, 0);
    assert.equal(error.readelfComparison.readelfOnlyCount, 1);
    assert.equal(error.readelfComparison.readelfOnlySamples[0].name.text, parsed.exports.find(item => item.name === 'converter').name);
    assert.equal(error.readelfComparison.equality.includes('multisets'), true);
    return true;
  });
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
  const hosted = process.platform === 'linux' && process.arch === 'x64' && process.env.GITHUB_ACTIONS === 'true'
    && /^\d+$/.test(process.env.GITHUB_RUN_ID ?? '') && process.env.GITHUB_REPOSITORY === 'lyanteo/vayu-miui-a10'
    && process.env.RUNNER_ENVIRONMENT === 'github-hosted';
  if (!hosted) {
    assert.notEqual(process.env.VINTF_CONSUMER_REQUIRE_GNU_READELF, '1', 'Actual GNU fixtures require the GitHub-hosted repository and platform');
    t.skip('Actual GNU readelf fixtures run only on GitHub; local source fixtures still run'); return;
  }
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
    for (const wide of [false, true]) {
      const f = localSectionVersionLabelFixture(wide), filename = path.join(root, `local-section-${wide ? 'arm64' : 'arm32'}.so`);
      fs.writeFileSync(filename, f.bytes);
      const result = spawnSync(reader, ['--wide', '--dynamic', '--dyn-syms', '--version-info', filename], { encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr); assert.match(result.stdout, /SECTION\s+LOCAL\s+DEFAULT\s+7\s+\.text/);
      const item = parseElf(f.bytes), before = JSON.stringify(item);
      assert.equal(item.rawDynamicSymbols[1].name, '');
      assert.equal(crossCheckReadelf(item, result.stdout), true);
      const altered = result.stdout.replace(/(SECTION\s+LOCAL\s+DEFAULT\s+7\s+)\.text/, '$1.wrong');
      assert.notEqual(altered, result.stdout); assert.throws(() => crossCheckReadelf(item, altered), /exports differ/);
      assert.equal(JSON.stringify(item), before);
    }
    for (const wide of [false, true]) for (const separateNameOffset of [false, true]) {
      const { bytes } = versionLabelFixture(wide, { separateNameOffset });
      const filename = path.join(root, `version-label-${wide ? 'arm64' : 'arm32'}-${separateNameOffset ? 'separate' : 'shared'}.so`);
      fs.writeFileSync(filename, bytes);
      const result = spawnSync(reader, ['--wide', '--dynamic', '--dyn-syms', '--version-info', filename], { encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr);
      assert.match(result.stdout, separateNameOffset ? /ABS DOCDET_1\.0@@DOCDET_1\.0/ : /ABS DOCDET_1\.0\s*\n/);
      assert.match(result.stdout, /Index:\s+2\s+Cnt:\s+1\s+Name:\s+DOCDET_1\.0/);
      assert.match(result.stdout, /2 \(DOCDET_1\.0\)/);
      let labels;
      assert.equal(crossCheckReadelf(parseElf(bytes), result.stdout, { onVersionLabels: value => { labels = value; } }), true);
      assert.equal(labels.length, separateNameOffset ? 0 : 1);
      if (!separateNameOffset) {
        assert.throws(() => crossCheckReadelf(parseElf(bytes), result.stdout.slice(0, result.stdout.indexOf('Version symbols section'))), /exports differ/);
        assert.throws(() => crossCheckReadelf(parseElf(bytes), result.stdout.replace(/Index:\s+2\s+Cnt:\s+1\s+Name:\s+DOCDET_1\.0/,
          'Index: 3 Cnt: 1 Name: DOCDET_1.0')), /exports differ/);
        for (const mutate of [text => text.replace(/File:\s+libdl\.so/, 'File: libWRONG.so'),
          text => text.replace(/Version definition section '.gnu.version_d' contains 2 entries:/, "Version definition section '.gnu.version_d' contains 1 entry:")
            .replace(/^.*Rev:\s+1\s+Flags:\s+BASE\s+Index:\s+1\s+Cnt:\s+1\s+Name:.*\n/m, ''),
          text => text.replace(/^\s*2:.*$/m, ' 2: malformed'),
          text => text.replace(/\ba\s+\(LIBC\)/, '1 (*global*)')]) {
          const altered = mutate(result.stdout); assert.notEqual(altered, result.stdout, 'Hosted negative control must change its independent output');
          assert.throws(() => crossCheckReadelf(parseElf(bytes), altered), /exports differ/);
        }
      }
    }
    for (const wide of [false, true]) {
      const f = versionLabelFixture(wide), filename = path.join(root, `unused-needs-${wide ? 'arm64' : 'arm32'}.so`);
      f.bytes.writeUInt16LE(1, f.verAt + 4 * 2); f.bytes.writeUInt16LE(1, f.verAt + 5 * 2); fs.writeFileSync(filename, f.bytes);
      const result = spawnSync(reader, ['--wide', '--dynamic', '--dyn-syms', '--version-info', filename], { encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr); assert.equal(crossCheckReadelf(parseElf(f.bytes), result.stdout), true);
      assert.match(result.stdout, /Version needs section/);
      assert.throws(() => crossCheckReadelf(parseElf(f.bytes), result.stdout.slice(0, result.stdout.indexOf('Version needs section'))), /exports differ/);
      const grouped = groupedVersionNeeds(wide), groupedFile = path.join(root, `grouped-needs-${wide ? 'arm64' : 'arm32'}.so`);
      fs.writeFileSync(groupedFile, grouped.bytes);
      const groupedResult = spawnSync(reader, ['--wide', '--dynamic', '--dyn-syms', '--version-info', groupedFile], { encoding: 'utf8' });
      assert.equal(groupedResult.status, 0, groupedResult.stderr); assert.equal(crossCheckReadelf(parseElf(grouped.bytes), groupedResult.stdout), true);
      assert.match(groupedResult.stdout, /File:\s+libc.so/); assert.match(groupedResult.stdout, /Flags:\s+WEAK\s+Version:\s+11/);
      assert.throws(() => crossCheckReadelf(parseElf(grouped.bytes), groupedResult.stdout.replace(/File:\s+libc.so/, 'File: libdl.so')), /exports differ/);
      const parented = unusedParentedDefinition(wide), parentedFile = path.join(root, `parented-definition-${wide ? 'arm64' : 'arm32'}.so`);
      fs.writeFileSync(parentedFile, parented.bytes);
      const parentedResult = spawnSync(reader, ['--wide', '--dynamic', '--dyn-syms', '--version-info', parentedFile], { encoding: 'utf8' });
      assert.equal(parentedResult.status, 0, parentedResult.stderr);
      assert.equal(crossCheckReadelf(parseElf(parented.bytes), parentedResult.stdout), true);
      assert.match(parentedResult.stdout, /Parent 1:\s+libc\.so/);
      const alteredParent = parentedResult.stdout.replace(/Parent 1:\s+libc\.so/, 'Parent 1: libdl.so');
      assert.notEqual(alteredParent, parentedResult.stdout);
      assert.throws(() => crossCheckReadelf(parseElf(parented.bytes), alteredParent), /exports differ/);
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
