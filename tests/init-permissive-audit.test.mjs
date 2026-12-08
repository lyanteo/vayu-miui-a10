import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { INPUTS, REFERENCES, parseElf64, decodeAarch64, parseObjdump, parseFrameRanges, reviewFrameRanges, markerAddresses,
  mapPlt, localFacts, syntacticPath, analyzeStatic, assessKernelConfig, enforcementArgumentRelation,
  reviewReportExcerpts, fetchSourceReference, sourceReferenceEndpoints, sourceReferenceCacheKey,
  parseAndroidPackedRela, analyzePermissiveDataflow, firstStageHandoffCandidate, reviewBoundedCandidate } from '../scripts/init-permissive-audit.mjs';

// Small synthetic ELF, not a ROM executable. Virtual/file addresses are equal.
function fixture() {
  const bytes = Buffer.alloc(0x1400);
  Buffer.from('7f454c4602010100', 'hex').copy(bytes);
  bytes.writeUInt16LE(3, 16);
  bytes.writeUInt16LE(183, 18);
  bytes.writeUInt32LE(1, 20);
  bytes.writeBigUInt64LE(0x200n, 24);
  bytes.writeBigUInt64LE(64n, 32);
  bytes.writeBigUInt64LE(0x1000n, 40);
  for (const [offset, value] of [[52, 64], [54, 56], [56, 1], [58, 64], [60, 8], [62, 7]]) bytes.writeUInt16LE(value, offset);
  bytes.writeUInt32LE(1, 64);
  bytes.writeUInt32LE(5, 68);
  bytes.writeBigUInt64LE(BigInt(bytes.length), 96);
  bytes.writeBigUInt64LE(BigInt(bytes.length), 104);
  bytes.writeBigUInt64LE(4096n, 112);
  const names = Buffer.from('\0.text\0.plt\0.rodata\0.dynstr\0.dynsym\0.rela.plt\0.shstrtab\0');
  names.copy(bytes, 0x900);
  function section(index, name, type, flags, offset, size, link = 0, entrySize = 0) {
    const p = 0x1000 + index * 64;
    bytes.writeUInt32LE(names.indexOf(Buffer.from(`${name}\0`)), p);
    bytes.writeUInt32LE(type, p + 4);
    bytes.writeBigUInt64LE(BigInt(flags), p + 8);
    bytes.writeBigUInt64LE(BigInt(offset), p + 16);
    bytes.writeBigUInt64LE(BigInt(offset), p + 24);
    bytes.writeBigUInt64LE(BigInt(size), p + 32);
    bytes.writeUInt32LE(link, p + 40);
    bytes.writeBigUInt64LE(BigInt(entrySize), p + 56);
  }
  section(1, '.text', 1, 6, 0x200, 0x80);
  section(2, '.plt', 1, 6, 0x300, 0x10);
  section(3, '.rodata', 1, 2, 0x400, 0x80);
  const strings = Buffer.from('\0security_setenforce\0security_getenforce\0execv\0');
  section(4, '.dynstr', 3, 2, 0x500, strings.length);
  section(5, '.dynsym', 11, 2, 0x600, 4 * 24, 4, 24);
  section(6, '.rela.plt', 4, 2, 0x680, 24, 5, 24);
  section(7, '.shstrtab', 3, 0, 0x900, names.length);
  strings.copy(bytes, 0x500);
  ['security_setenforce', 'security_getenforce', 'execv'].forEach((name, index) => {
    bytes.writeUInt32LE(strings.indexOf(Buffer.from(`${name}\0`)), 0x600 + (index + 1) * 24);
    bytes[0x600 + (index + 1) * 24 + 4] = 0x12;
  });
  bytes.writeBigUInt64LE(0x800n, 0x680);
  bytes.writeBigUInt64LE((1n << 32n) | 1026n, 0x688);
  Buffer.from('androidboot.selinux\0permissive\0selinux_setup\0/system/bin/init\0').copy(bytes, 0x400);
  const words = new Map([[0x200, 0x90000001], [0x204, 0x91100021], // x1 = key address
    [0x208, 0x52800000], [0x20c, 0x9400003d], [0x210, 0xd65f03c0],
    [0x300, 0x90000010], [0x304, 0xf9440211], [0x308, 0x91200210], [0x30c, 0xd61f0220]]);
  for (const [address, word] of words) bytes.writeUInt32LE(word, address);
  return { bytes, words };
}

function sleb(value) {
  let remaining = BigInt(value), bytes = [];
  while (true) {
    let byte = Number(remaining & 0x7fn);
    remaining >>= 7n;
    const sign = (byte & 0x40) !== 0;
    const done = (remaining === 0n && !sign) || (remaining === -1n && sign);
    if (!done) byte |= 0x80;
    bytes.push(byte);
    if (done) return Buffer.from(bytes);
  }
}

function appendNamedSection(bytes, name, type, data, link = 0, entrySize = 0) {
  const oldNameEnd = bytes.indexOf(0, 0x900);
  const oldShstr = bytes.subarray(0x900, 0x1000).indexOf(Buffer.from('\0', 'utf8'), 1);
  const existingNamesEnd = (() => {
    const currentSize = Number(bytes.readBigUInt64LE(0x1000 + 7 * 64 + 32));
    return 0x900 + currentSize;
  })();
  assert.ok(oldNameEnd > 0 && oldShstr > 0 && existingNamesEnd < 0x1000);
  const nameOffset = existingNamesEnd - 0x900;
  const nameBytes = Buffer.from(`${name}\0`);
  nameBytes.copy(bytes, existingNamesEnd);
  const shstr = 0x1000 + 7 * 64;
  bytes.writeBigUInt64LE(BigInt(bytes.readBigUInt64LE(shstr + 32) + BigInt(nameBytes.length)), shstr + 32);
  const dataOffset = 0xa00;
  data.copy(bytes, dataOffset);
  const count = bytes.readUInt16LE(60);
  const p = 0x1000 + count * 64;
  bytes.writeUInt32LE(nameOffset, p);
  bytes.writeUInt32LE(type, p + 4);
  bytes.writeBigUInt64LE(2n, p + 8);
  bytes.writeBigUInt64LE(BigInt(dataOffset), p + 24);
  bytes.writeBigUInt64LE(BigInt(data.length), p + 32);
  bytes.writeUInt32LE(link, p + 40);
  bytes.writeBigUInt64LE(BigInt(entrySize), p + 56);
  bytes.writeUInt16LE(count + 1, 60);
}

function ins(words) {
  return [...words].sort(([a], [b]) => a - b).map(([address, word]) => ({ address, word,
    text: `${address.toString(16)}: synthetic`, ...decodeAarch64(word, address) }));
}

test('ELF parser checks ABI, address mappings, symbols and relocation indexes', () => {
  const { bytes } = fixture(), elf = parseElf64(bytes);
  assert.equal(elf.entry, 0x200);
  assert.equal(elf.offsetFor(0x200, 4), 0x200);
  assert.equal(elf.offsetFor(0x13ff, 8), null);
  assert.equal(elf.relocations[0].symbol, 'security_setenforce');
  assert.deepEqual(markerAddresses(elf, 'androidboot.selinux'), [0x400]);
  assert.deepEqual(markerAddresses(elf, 'not-present'), []);
  const wrongAbi = Buffer.from(bytes);
  wrongAbi.writeUInt16LE(40, 18);
  assert.throws(() => parseElf64(wrongAbi), /AArch64/);
  const wrongSymbol = Buffer.from(bytes);
  wrongSymbol.writeBigUInt64LE((99n << 32n) | 1026n, 0x688);
  assert.throws(() => parseElf64(wrongSymbol), /symbol index/);
  const truncated = bytes.subarray(0, 100);
  assert.throws(() => parseElf64(truncated), /Truncated/);
});

test('packed Android RELA decodes grouped fields, zero-addend groups, padding and drift', () => {
  const values = [
    Buffer.from('APS2'), sleb(3), sleb(0x1000),
    sleb(2), sleb(0xb), sleb(8), sleb(1027), sleb(0x10), sleb(0x20),
    sleb(1), sleb(0x3), sleb(8), sleb(1027),
  ];
  const relocations = parseAndroidPackedRela(Buffer.concat(values));
  assert.deepEqual(relocations.map(item => [item.address, item.type, item.addend, item.format]), [
    [0x1008, 1027, '16', 'android-packed-rela'],
    [0x1010, 1027, '48', 'android-packed-rela'],
    [0x1018, 1027, '0', 'android-packed-rela'],
  ]);
  assert.deepEqual(parseAndroidPackedRela(Buffer.concat([...values, Buffer.from([0, 0])])).length, 3);
  assert.throws(() => parseAndroidPackedRela(Buffer.concat([...values, Buffer.from([1])])), /Trailing nonzero/);
  assert.throws(() => parseAndroidPackedRela(Buffer.concat([Buffer.from('APS2'), sleb(2), sleb(0), sleb(1), sleb(8)])), /Truncated/);
  assert.throws(() => parseAndroidPackedRela(Buffer.concat([Buffer.from('APS2'), sleb(1), sleb(0), sleb(1), sleb(16)])), /Invalid Android packed RELA group/);
  assert.throws(() => parseAndroidPackedRela(Buffer.concat([Buffer.from('APS2'), sleb(1), sleb(0), sleb(1), sleb(3), sleb(0), sleb(1027)])), /offset delta must increase/);
});

test('ELF parser expands RELR base and bitmap entries into relocation bindings', () => {
  const { bytes } = fixture();
  bytes.writeBigUInt64LE(0x200n, 0x480);
  const relr = Buffer.alloc(16);
  relr.writeBigUInt64LE(0x480n, 0);
  relr.writeBigUInt64LE(1n | (1n << 1n) | (1n << 3n), 8);
  appendNamedSection(bytes, '.relr.dyn', 19, relr, 0, 8);
  const elf = parseElf64(bytes);
  assert.deepEqual(elf.relocations.filter(item => item.format === 'relr').map(item => [item.address, item.pointer]), [
    [0x480, 0x200], [0x488, 0], [0x498, 0],
  ]);
});

test('ELF parser rejects ambiguous virtual mappings and executable file/VA disagreement', () => {
  const { bytes } = fixture();
  const ambiguous = Buffer.from(bytes);
  ambiguous.writeUInt16LE(2, 56);
  ambiguous.copy(ambiguous, 120, 64, 120);
  assert.throws(() => parseElf64(ambiguous), /Ambiguous/);
  const unmapped = Buffer.from(bytes);
  unmapped.writeBigUInt64LE(0x201n, 0x1000 + 64 + 16);
  assert.throws(() => parseElf64(unmapped), /executable section/);
});

test('raw AArch64 decoder handles signed branches and PC-relative addressing', () => {
  assert.deepEqual(decodeAarch64(0x17ffffff, 0x200), { kind: 'branch', target: 0x1fc });
  assert.deepEqual(decodeAarch64(0x94000002, 0x200), { kind: 'call', target: 0x208 });
  assert.equal(decodeAarch64(0xb4ffffe0, 0x200).target, 0x1fc); // cbz x0, previous
  assert.equal(decodeAarch64(0x54000040, 0x200).target, 0x208); // b.eq next + 4
  assert.equal(decodeAarch64(0x90000001, 0x2345).value, 0x2000);
  assert.equal(decodeAarch64(0x90ffffe1, 0x2345).value, -0x2000); // large negative page immediate
  assert.deepEqual(decodeAarch64(0xd63f0200, 0), { kind: 'indirect-call', rn: 16 });
  assert.deepEqual(decodeAarch64(0xd4000001, 0), { kind: 'svc', immediate: 0 });
  assert.equal(decodeAarch64(0xffffffff, 0).kind, 'unknown');
});

test('objdump parser validates code addresses and reads encodings from ELF bytes', () => {
  const elf = parseElf64(fixture().bytes);
  const parsed = parseObjdump('0000000000000200 <function>:\n 200: adrp x1, 0x0\n 204: add x1, x1, #0x400\n', elf);
  assert.equal(parsed[0].kind, 'constant');
  assert.equal(parsed[1].value, 0x400);
  assert.throws(() => parseObjdump('400: ret\n', elf), /disassembly address/);
  assert.throws(() => parseObjdump('200: nop\n200: nop\n', elf), /duplicate/);
  assert.throws(() => parseObjdump('200: 01 00 00 90 adrp x1, 0\n', elf), /raw-byte/);
  assert.equal(parseObjdump('200: dc cvau, x0\n', elf)[0].mnemonic, 'dc');
  assert.throws(() => parseObjdump('not disassembly', elf), /No AArch64/);
});

test('unwind grouping accepts validated FDE ranges and rejects non-code/truncated ranges', () => {
  const elf = parseElf64(fixture().bytes);
  assert.deepEqual(parseFrameRanges('00000018 0000001c FDE cie=00000000 pc=00000200..00000214', elf),
    [{ start: 0x200, end: 0x214, source: 'readelf-FDE' }]);
  assert.throws(() => parseFrameRanges('FDE cie=0 pc=00000400..00000420', elf), /unwind code range/);
  assert.throws(() => parseFrameRanges('FDE cie=0 pc=00000200..00000213', elf), /unwind code range/);
});

test('unwind review reports unusable FDEs while grouping only independently validated code', () => {
  const elf = parseElf64(fixture().bytes);
  const review = reviewFrameRanges('FDE cie=0 pc=00000000..00000000\n'
    + 'FDE cie=0 pc=00000400..00000420\nFDE cie=0 pc=00000200..00000214\n'
    + 'FDE cie=0 pc=00000200..00000213', elf);
  assert.deepEqual(review.ranges, [{ start: 0x200, end: 0x214, source: 'readelf-FDE' }]);
  assert.equal(review.rejected.length, 3);
  assert.deepEqual(review.rejected[0], { start: '00000000', end: '00000000',
    reason: 'not-an-aligned-file-backed-range-within-one-executable-section' });
  assert.equal(analyzeStatic(elf, ins(fixture().words), review.ranges).report.permissiveControlFlowProven, false);
});

test('PLT proof binds the exact GOT relocation and rejects inconsistent ADD displacement', () => {
  const { bytes, words } = fixture(), elf = parseElf64(bytes);
  const binding = mapPlt(elf, ins(words)).get(0x300);
  assert.equal(binding.symbol, 'security_setenforce');
  assert.equal(binding.got, 0x800);
  words.set(0x308, 0x91202210); // wrong x16 add immediate (0x808)
  assert.equal(mapPlt(elf, ins(words)).size, 0);
});

test('local constant proof records an address xref and x0=0 at a relocation-bound call', () => {
  const { bytes, words } = fixture(), elf = parseElf64(bytes), instructions = ins(words);
  const facts = localFacts(elf, instructions, mapPlt(elf, instructions));
  assert.equal(facts.xrefs.find(item => item.marker === 'androidboot.selinux').address, 0x204);
  const call = facts.calls.find(item => item.symbol === 'security_setenforce');
  assert.equal(call.arguments[0].value, 0);
  assert.deepEqual(call.arguments[0].instructions, [0x208]);
  assert.equal(call.arguments[1].value, 0x400);
});

test('unknown instructions and incoming branch targets invalidate stale x0 facts', () => {
  for (const extra of [new Map([[0x208, 0x52800000], [0x20c, 0xffffffff], [0x210, 0x9400003c]]),
    new Map([[0x208, 0x52800000], [0x20c, 0xd503201f], [0x210, 0x9400003c], [0x240, 0x17fffff4]])]) {
    const { bytes, words } = fixture(), elf = parseElf64(bytes);
    for (const [address, word] of extra) words.set(address, word);
    const instructions = ins(words), facts = localFacts(elf, instructions, mapPlt(elf, instructions));
    assert.equal(facts.calls.find(item => item.symbol === 'security_setenforce').arguments[0], null);
  }
});

test('calls clobber caller-saved registers; zero register and SP have distinct meanings', () => {
  const { bytes, words } = fixture(), elf = parseElf64(bytes);
  words.set(0x210, 0x9400003c); // second call without redefining x0
  let instructions = ins(words);
  let calls = localFacts(elf, instructions, mapPlt(elf, instructions)).calls.filter(item => item.symbol === 'security_setenforce');
  assert.equal(calls[0].arguments[0].value, 0);
  assert.equal(calls[1].arguments[0], null);
  words.set(0x208, 0x910003e0); // add x0, sp, #0: cannot infer zero
  instructions = ins(words);
  calls = localFacts(elf, instructions, mapPlt(elf, instructions)).calls.filter(item => item.symbol === 'security_setenforce');
  assert.equal(calls[0].arguments[0], null);
  words.set(0x208, 0x2a1f03e0); // mov w0, wzr: can infer zero
  instructions = ins(words);
  calls = localFacts(elf, instructions, mapPlt(elf, instructions)).calls.filter(item => item.symbol === 'security_setenforce');
  assert.equal(calls[0].arguments[0].value, 0);
});

test('syntactic CFG path follows branch edges and never assumes predicate feasibility', () => {
  const words = new Map([[0x200, 0x14000003], [0x204, 0xd503201f], [0x208, 0xd65f03c0],
    [0x20c, 0x54000040], [0x210, 0xd65f03c0], [0x214, 0xd65f03c0]]);
  const instructions = ins(words);
  assert.deepEqual(syntacticPath(instructions, 0x200, 0x214), [0x200, 0x20c, 0x214]);
  assert.equal(syntacticPath(instructions, 0x200, 0x204), null);
  assert.equal(syntacticPath(instructions, 0x200, 0x214, 1), null);
});

test('positive local argument evidence leaves complete permissive proof and execution false', () => {
  const { bytes, words } = fixture(), elf = parseElf64(bytes);
  const result = analyzeStatic(elf, ins(words), [{ start: 0x200, end: 0x214, source: 'readelf-FDE' }]);
  assert.equal(result.report.setenforceCalls[0].localX0IsZero, true);
  assert.equal(result.report.permissiveControlFlowProven, false);
  assert.equal(result.report.executed, false);
  assert.equal(result.report.completeDisassemblyCoverage, false);
  assert.equal(result.report.setenforceCalls.length, 1);
  assert.equal(result.report.setenforceCalls[0].transferRole, 'direct-call');
  assert.equal(result.report.setenforcePltDispatches.length, 1);
  assert.equal(result.report.setenforcePltDispatches[0].address, 0x30c);
  assert.equal(result.report.setenforcePltDispatches[0].invocationSite, false);
  assert.equal(result.report.donorSetupDispatch.proven, false);
  assert.equal(result.report.commandLineToEnforcementDataflow.callbackToArgumentDataflowProven, false);
});

function conditionalArgumentFixture() {
  const { bytes, words } = fixture();
  for (const [address, word] of [[0x208, 0xb94023f7], [0x20c, 0x7100069f], [0x210, 0x1a9f17e8],
    [0x214, 0x710006ff], [0x218, 0x1a9f17e9], [0x21c, 0x6b09011f], [0x220, 0x54000100],
    [0x224, 0x710006ff], [0x228, 0x1a9f17e0], [0x22c, 0x94000035], [0x230, 0xd503201f], [0x240, 0xd65f03c0]]) {
    words.set(address, word);
    bytes.writeUInt32LE(word, address);
  }
  return { bytes, words };
}

test('CMP/CSET proof reports a symbolic boolean argument and the exact mismatch-guard truth table', () => {
  const { bytes, words } = conditionalArgumentFixture(), elf = parseElf64(bytes), instructions = ins(words);
  const report = analyzeStatic(elf, instructions).report;
  const call = report.setenforceCalls[0], relation = call.argumentRelation;
  assert.equal(report.setenforceCalls.length, 1);
  assert.equal(call.address, 0x22c);
  assert.equal(call.localX0IsZero, false);
  assert.equal(relation.expression, 'w0 = (uint32(w23) == 1) ? 1 : 0');
  assert.equal(relation.rawEncodingValidated, true);
  assert.equal(relation.precedingStackLoad.offset, 0x20);
  assert.equal(relation.precedingStackLoad.callbackWritesThisSlotProven, false);
  assert.equal(relation.mismatchGuard.kernelRegister, 20);
  assert.deepEqual(relation.mismatchGuard.truthTable.map(row => [row.callsSetenforce, row.argument]),
    [[false, null], [true, 0], [true, 1], [false, null]]);
  assert.equal(relation.commandLineDependencyProven, false);
  assert.equal(report.permissiveControlFlowProven, false);
});

test('CMP/CSET proof rejects NE, X-register and noncontiguous suffixes and reports bypass entries', () => {
  for (const wrong of [0x1a9f07e0, 0x9a9f17e0, 0xd503201f]) {
    const { words } = conditionalArgumentFixture();
    words.set(0x228, wrong);
    assert.equal(enforcementArgumentRelation(ins(words), { address: 0x22c, kind: 'call' }), null);
  }
  const { words } = conditionalArgumentFixture();
  words.set(0x260, 0x17fffff2); // branch to cset at 0x228, bypassing CMP
  const relation = enforcementArgumentRelation(ins(words), { address: 0x22c, kind: 'call' });
  assert.deepEqual(relation.knownDirectEntriesBypassingCompare, [{ from: 0x260, to: 0x228 }]);
  assert.equal(relation.wholeProgramReachabilityProven, false);
  words.set(0x220, 0x54000101); // B.NE skips, incompatible with the equality guard
  assert.equal(enforcementArgumentRelation(ins(words), { address: 0x22c, kind: 'call' }).mismatchGuard, undefined);
});

test('a tail transfer outside PLT is a separate invocation site; the PLT BR is never double-counted', () => {
  const { bytes, words } = fixture(), elf = parseElf64(bytes);
  words.set(0x220, 0x14000038); // B 0x300 from 0x220
  words.set(0x224, 0x14000001); // plain intra-image branch to 0x228
  const report = analyzeStatic(elf, ins(words)).report;
  assert.equal(report.setenforceCalls.length, 2);
  assert.equal(report.setenforceCalls.find(item => item.address === 0x220).transferRole, 'direct-tail-transfer');
  assert.equal(report.setenforcePltDispatches.length, 1);
  const internal = localFacts(elf, ins(words), mapPlt(elf, ins(words))).calls.find(item => item.address === 0x224);
  assert.equal(internal.invocationSite, false);
  assert.equal(internal.transferRole, 'unclassified-control-transfer');
});

test('replay of old report excerpts distinguishes text-derived relations from raw encoding proof', () => {
  const excerpt = ['72750: ldr w23, [sp, #0x20]', '72754: cmp w20, #0x1', '72758: cset w8, eq',
    '7275c: cmp w23, #0x1', '72760: cset w9, eq', '72764: cmp w8, w9', '72768: b.eq 0x72788 <label>',
    '7276c: cmp w23, #0x1', '72770: cset w0, eq', '72774: bl 0xb2410 <security_setenforce@plt>', '72788: nop'];
  const report = { run: 'fixture', inits: { firstStage: { bytes: INPUTS.base.bytes, sha256: INPUTS.base.sha256 },
    donor: { bytes: INPUTS.donor.bytes, sha256: INPUTS.donor.sha256,
      pltBindings: [{ address: 0xb2410, got: 0xb6f18, symbol: 'security_setenforce', instructions: [0xb2410, 0xb2414, 0xb2418, 0xb241c] }],
      setenforceCalls: [{ address: 0x72774, kind: 'call', got: 0xb6f18, symbol: 'security_setenforce', context: excerpt },
        { address: 0xb241c, kind: 'indirect-branch', got: 0xb6f18, symbol: 'security_setenforce', context: [] }] } } };
  const reviewed = reviewReportExcerpts(report);
  assert.equal(reviewed.setenforceInvocationSiteCount, 1);
  assert.equal(reviewed.setenforcePltDispatchCount, 1);
  assert.equal(reviewed.setenforceCalls[0].argumentRelation.rawEncodingValidated, false);
  assert.equal(reviewed.setenforceCalls[0].argumentRelation.precedingStackLoad.offset, 0x20);
  assert.equal(reviewed.setenforceCalls[0].argumentRelation.mismatchGuard.rawEncodingValidated, false);
  assert.equal(reviewed.permissiveControlFlowProven, false);
  const incompatible = structuredClone(report);
  incompatible.inits.donor.sha256 = '0'.repeat(64);
  assert.throws(() => reviewReportExcerpts(incompatible), /identity differs/);
});

test('dataflow helpers fail closed without checksum-pinned raw regions', () => {
  const { bytes, words } = fixture(), elf = parseElf64(bytes), instructions = ins(words);
  const frames = [{ start: 0x200, end: 0x214, source: 'synthetic' }];
  const facts = localFacts(elf, instructions, mapPlt(elf, instructions), frames);
  const call = facts.calls.find(item => item.symbol === 'security_setenforce');
  const dataflow = analyzePermissiveDataflow(elf, instructions, frames, facts, call);
  assert.equal(dataflow.callbackToArgumentDataflowProven, false);
  assert.equal(firstStageHandoffCandidate(elf, instructions, frames, facts).status, 'unresolved');
  assert.equal(dataflow.policyOrKernelAcceptanceProven, false);
});

test('bounded callback candidate records branch targets without opening proof', () => {
  const instructions = ins(new Map([
    [0x200, 0x35000040], // cbnz w0, 0x208
    [0x204, 0xb90023e8], // str w8, [sp, #0x20]
    [0x208, 0xd65f03c0],
  ]));
  const review = reviewBoundedCandidate(instructions, { mismatchAddresses: [0x200], zeroStoreAddress: 0x204 });
  assert.deepEqual(review.mismatchBranches, [{ address: 0x200, target: 0x208, targetSkipsZeroStore: true }]);
  assert.equal(review.allMismatchBranchesSkipZeroStore, true);
  assert.equal(review.proofEligible, false);

  const nonSkipping = reviewBoundedCandidate(instructions, { mismatchAddresses: [0x200], zeroStoreAddress: 0x20c });
  assert.equal(nonSkipping.mismatchBranches[0].targetSkipsZeroStore, false);
  assert.equal(nonSkipping.allMismatchBranchesSkipZeroStore, false);
  assert.equal(nonSkipping.proofEligible, false);
});

test('bounded callback candidate records recognized register and stack clobbers', () => {
  const instructions = ins(new Map([
    [0x200, 0x91008129], // add x9, x9, #0x20
    [0x204, 0xb90023e8], // str w8, [sp, #0x20]
    [0x208, 0xd65f03c0],
  ]));
  const review = reviewBoundedCandidate(instructions, { start: 0x200, end: 0x20c,
    watchedRegisters: [9], watchedStackOffsets: [0x20] });
  assert.deepEqual(review.recognizedClobbers, [
    { address: 0x200, kind: 'add', register: 9, stackOffset: null },
    { address: 0x204, kind: 'store-word', register: 8, stackOffset: 0x20 },
  ]);
  assert.equal(review.proofEligible, false);
});

test('first-stage candidate uses xref targets when decoded ADRP/ADD records lack target fields', () => {
  const frame = { start: 0x200, end: 0x224, source: 'synthetic' };
  const { bytes } = fixture(), elf = parseElf64(bytes);
  const pathTarget = markerAddresses(elf, '/system/bin/init')[0];
  const modeTarget = markerAddresses(elf, 'selinux_setup')[0];
  const words = new Map([
    [0x200, 0x90000013], // adrp x19, 0x0
    [0x204, (0x91000000 | (pathTarget << 10) | (19 << 5) | 19) >>> 0], // add x19, x19, #path; no target field
    [0x208, 0x90000008], // adrp x8, 0x0
    [0x20c, (0x91000000 | (modeTarget << 10) | (8 << 5) | 8) >>> 0], // add x8, x8, #mode; no target field
    [0x210, 0xa93d23b3], // stp x19, x8, [x29, #-0x30]
    [0x214, 0xf81e03bf], // stur xzr, [x29, #-0x20]
    [0x218, 0xd100c3a1], // sub x1, x29, #0x30
    [0x21c, 0xaa1303e0], // mov x0, x19
    [0x220, 0x94000002], // bl 0x228
  ]);
  for (const [address, word] of words) bytes.writeUInt32LE(word, address);
  const instructions = ins(words);
  const facts = localFacts(elf, instructions, new Map(), [frame]);
  assert.equal(instructions.find(item => item.address === 0x204).target, undefined);
  assert.equal(instructions.find(item => item.address === 0x20c).target, undefined);
  const candidate = firstStageHandoffCandidate(elf, instructions, [frame], facts);
  assert.equal(candidate.status, 'argv-shaped-first-stage-call-candidate');
  assert.equal(candidate.pathAddress, `0x${pathTarget.toString(16)}`);
  assert.equal(candidate.modeAddress, `0x${modeTarget.toString(16)}`);
  assert.equal(candidate.callsite.target, '0x228');
  assert.equal(candidate.sourceDisassemblyArgvShapeProven, false);

  const missingInstruction = firstStageHandoffCandidate(elf,
    instructions.filter(item => item.address !== 0x204), [frame], facts);
  assert.equal(missingInstruction.status, 'unresolved');
  assert.equal(missingInstruction.pathAddress, null);
  assert.equal(missingInstruction.modeAddress, `0x${modeTarget.toString(16)}`);

  const partial = firstStageHandoffCandidate(elf,
    instructions.filter(item => item.address !== 0x214), [frame], facts);
  assert.equal(partial.status, 'unresolved');
  assert.equal(partial.argvStorage.nullStore, null);
  assert.equal(partial.sourceDisassemblyArgvShapeProven, false);

  const unsupportedWords = new Map(words);
  unsupportedWords.set(0x204, 0xffffffff);
  const unsupportedBytes = Buffer.from(bytes);
  unsupportedBytes.writeUInt32LE(0xffffffff, 0x204);
  const unsupported = firstStageHandoffCandidate(parseElf64(unsupportedBytes), ins(unsupportedWords), [frame], facts);
  assert.equal(unsupported.pathAddress, null);
  assert.equal(unsupported.pathReference.decodedKind, 'unknown');
  assert.equal(unsupported.sourceDisassemblyArgvShapeProven, false);

  for (const badTarget of [undefined, null, -1, 1.5, modeTarget]) {
    const changedFacts = structuredClone(facts);
    changedFacts.xrefs.find(item => item.marker === '/system/bin/init').target = badTarget;
    const changed = firstStageHandoffCandidate(elf, instructions, [frame], changedFacts);
    assert.equal(changed.pathAddress, null);
    assert.equal(changed.sourceDisassemblyArgvShapeProven, false);
  }
});

test('PC-relative addresses include an unknown load bias and cannot prove a literal zero argument', () => {
  const { bytes, words } = fixture(), elf = parseElf64(bytes);
  words.set(0x208, 0x90000000); // adrp x0, virtual page zero, actual PIE load bias unknown
  const result = analyzeStatic(elf, ins(words));
  assert.equal(result.report.setenforceCalls[0].arguments[0].kind, 'address');
  assert.equal(result.report.setenforceCalls[0].arguments[0].value, 0);
  assert.equal(result.report.setenforceCalls[0].localX0IsZero, false);
});

test('LDR literal preserves its instruction PC and loads a readonly integer constant', () => {
  const { bytes, words } = fixture();
  const word = 0x580013c0; // ldr x0, 0x480 from PC 0x208
  bytes.writeUInt32LE(word, 0x208);
  words.set(0x208, word);
  const elf = parseElf64(bytes);
  const parsed = parseObjdump('208: ldr x0, 0x480\n', elf);
  assert.equal(parsed[0].address, 0x208);
  assert.equal(parsed[0].loadAddress, 0x480);
  const result = analyzeStatic(elf, ins(words));
  assert.equal(result.report.setenforceCalls[0].localX0IsZero, true);
});

test('DEVELOP permits configured userspace toggling independently of BOOTPARAM enable/disable', () => {
  const result = assessKernelConfig({ found: true, options: { CONFIG_SECURITY_SELINUX: 'y',
    CONFIG_SECURITY_SELINUX_DEVELOP: 'y', CONFIG_SECURITY_SELINUX_BOOTPARAM: 'n' } });
  assert.equal(result.userspaceEnforcementToggleConfigured, true);
  assert.equal(result.implementationMatchedToReference, false);
  assert.equal(result.policyAllowsSetenforceProven, false);
  assert.equal(result.permissiveBootValidated, false);
  assert.equal(assessKernelConfig({ found: false }).userspaceEnforcementToggleConfigured, false);
  assert.equal(assessKernelConfig({ found: true, options: { CONFIG_SECURITY_SELINUX: 'y',
    CONFIG_SECURITY_SELINUX_DEVELOP: 'n' } }).userspaceEnforcementToggleConfigured, false);
});

test('source identities and immutable source reference digests are fixed', () => {
  assert.equal(INPUTS.profileRun, '47998854348');
  assert.equal(INPUTS.bootRun, '48000222985');
  assert.equal(INPUTS.donor.bytes, 771760);
  assert.equal(INPUTS.base.bytes, 1778624);
  for (const reference of REFERENCES) {
    assert.match(reference.revision, /^[a-f0-9]{40}$/);
    assert.match(reference.sha256, /^[a-f0-9]{64}$/);
  }
});

function sourceFixture(repository = 'https://github.com/torvalds/linux') {
  const bytes = Buffer.from('pinned source reference\n');
  return { bytes, reference: { id: 'fixture', repository, member: 'security/selinux/Kconfig', revision: '1'.repeat(40),
    sha256: createHash('sha256').update(bytes).digest('hex') } };
}

test('source fetch retries 429/5xx with bounded Retry-After and identical pinned URL', async () => {
  const { bytes, reference } = sourceFixture();
  const requests = [], delays = [], statuses = [429, 503, 200];
  const result = await fetchSourceReference(reference, { fetchImpl: async (url, options) => {
    requests.push(url);
    assert.ok(options.signal instanceof AbortSignal);
    const status = statuses.shift();
    return new Response(status === 200 ? bytes : 'retry', { status, headers: { 'retry-after': '99999' } });
  }, sleep: async ms => { delays.push(ms); } });
  assert.deepEqual(result.bytes, bytes);
  assert.equal(requests.length, 3);
  assert.equal(new Set(requests).size, 1);
  assert.deepEqual(delays, [2000, 2000]);
  assert.deepEqual(result.retrieval.attempts.map(item => item.status), [429, 503, 200]);
});

test('source fetch falls back from exhausted Github retries to exact commit/path kernel Gitiles base64', async () => {
  const { bytes, reference } = sourceFixture();
  const requests = [];
  const result = await fetchSourceReference(reference, { fetchImpl: async url => {
    requests.push(url);
    return url.startsWith('https://raw.githubusercontent.com/') ? new Response('rate limited', { status: 429 })
      : new Response(bytes.toString('base64'));
  }, sleep: async () => {} });
  assert.equal(requests.length, 4);
  assert.equal(requests[3], `https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/${reference.revision}/${reference.member}?format=TEXT`);
  assert.deepEqual(result.bytes, bytes);
  assert.equal(result.retrieval.source, 'pinned-kernel-gitiles-mirror');
});

test('source fetch retries network failure, fails over permanent HTTP without retries, and bounds total attempts', async () => {
  const { bytes, reference } = sourceFixture();
  let calls = 0;
  const success = await fetchSourceReference(reference, { fetchImpl: async () => {
    if (++calls === 1) throw new TypeError('network fixture');
    return new Response(bytes);
  }, sleep: async () => {} });
  assert.equal(calls, 2);
  assert.deepEqual(success.bytes, bytes);
  calls = 0;
  await fetchSourceReference(reference, { fetchImpl: async () => ++calls === 1 ? new Response('', { status: 404 })
    : new Response(bytes.toString('base64')), sleep: async () => { assert.fail('404 must not be retried'); } });
  assert.equal(calls, 2);
  calls = 0;
  await assert.rejects(fetchSourceReference(reference, { fetchImpl: async () => {
    calls++;
    return new Response('', { status: 503 });
  }, sleep: async () => {} }), /Pinned source unavailable/);
  assert.equal(calls, 6);
});

test('source fetch fails closed on wrong checksum, malformed base64 and oversized content without caching it', async t => {
  const { bytes, reference } = sourceFixture();
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'init-source-test-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  let calls = 0;
  await assert.rejects(fetchSourceReference(reference, { cacheDirectory: directory, fetchImpl: async () => {
    calls++;
    return new Response('wrong bytes');
  }, sleep: async () => { assert.fail('integrity errors must not retry'); } }), /checksum differs/);
  assert.equal(calls, 1);
  assert.deepEqual(fs.readdirSync(directory), []);
  for (const body of ['not base64!', Buffer.from('wrong decoded bytes').toString('base64')]) {
    calls = 0;
    await assert.rejects(fetchSourceReference(reference, { cacheDirectory: directory, fetchImpl: async () =>
      ++calls === 1 ? new Response('', { status: 404 }) : new Response(body), sleep: async () => {} }), /encoding|checksum differs/);
    assert.deepEqual(fs.readdirSync(directory), []);
  }
  await assert.rejects(fetchSourceReference(reference, { fetchImpl: async () => new Response(bytes,
    { headers: { 'content-length': String(3 * 1024 * 1024) } }), sleep: async () => {} }), /exceeds limit/);
});

test('source cache rechecks SHA-256 on every hit and rejects corrupt cached bytes before refetch', async t => {
  const { bytes, reference } = sourceFixture();
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'init-source-test-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  await fetchSourceReference(reference, { cacheDirectory: directory, fetchImpl: async () => new Response(bytes) });
  const cached = await fetchSourceReference(reference, { cacheDirectory: directory, fetchImpl: async () => {
    assert.fail('verified cache should avoid network');
  } });
  assert.equal(cached.retrieval.source, 'checksum-verified-runner-cache');
  const filename = path.join(directory, fs.readdirSync(directory)[0]);
  fs.writeFileSync(filename, 'corrupt');
  let calls = 0;
  const recovered = await fetchSourceReference(reference, { cacheDirectory: directory, fetchImpl: async () => {
    calls++;
    return new Response(bytes);
  } });
  assert.equal(calls, 1);
  assert.deepEqual(recovered.bytes, bytes);
  assert.deepEqual(fs.readFileSync(filename), bytes);
});

test('source cache key and mirror paths bind repository, revision, member and SHA-256', async () => {
  const { reference } = sourceFixture();
  const key = sourceReferenceCacheKey([reference]);
  for (const replacement of [{ sha256: '2'.repeat(64) }, { revision: '2'.repeat(40) }, { member: 'security/selinux/hooks.c' },
    { repository: 'https://android.googlesource.com/platform/system/core' }]) {
    assert.notEqual(sourceReferenceCacheKey([{ ...reference, ...replacement }]), key);
  }
  const aosp = REFERENCES.find(item => item.id === 'a10-selinux');
  assert.equal(sourceReferenceEndpoints(aosp).length, 1);
  assert.equal(sourceReferenceEndpoints(aosp)[0].url, `${aosp.repository}/+/${aosp.revision}/${aosp.member}?format=TEXT`);
  for (const replacement of [{ revision: 'main' }, { member: '../Kconfig' }, { repository: 'https://example.com/linux' }]) {
    await assert.rejects(fetchSourceReference({ ...reference, ...replacement }, { fetchImpl: async () => {
      assert.fail('invalid reference must not make a request');
    } }), /Invalid pinned source/);
  }
});
