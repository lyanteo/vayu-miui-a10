import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { spawnSync } from 'node:child_process';
import { brotliCompressSync } from 'node:zlib';
import test from 'node:test';
import { assertHosted, authenticatePreviousReport, captureReferencedPlt, collectExactWindow, collectDonorWindows,
  observePointer, requireClosedPlan, validatePortPlan, verifyInitialSourceInputs, verifyFinalPlanSource,
  stringObservation, authenticateSourceClosure, copyAuthenticatedSourceClosure,
  verifySourceClosure, importAuthenticatedSourceClosure, extractDonorSystem, writeHostedResult, SOURCE_CLOSURE_PINS,
  DONOR_WINDOW_REQUESTS, EXTRACTION_COMPRESSED_OVERHEAD_BYTES, OUTPUT_MAX_BYTES, PORT_PLAN_MAX_BYTES, PINS,
  collectApexReferences, collectMountCallSites } from '../scripts/init-handoff-proof-followup.mjs';
import * as followup from '../scripts/init-handoff-proof-followup.mjs';
import { decodeAarch64, mapPlt } from '../scripts/init-permissive-audit.mjs';

function apexElf(words = [0x10008200, 0xb0000003, 0x91018061], codeSize = 0x180) {
  const dataOffset = Math.max(0x200, codeSize + 0x100), bytes = Buffer.alloc(dataOffset + 0x100);
  for (let offset = 0; offset < codeSize; offset += 4) bytes.writeUInt32LE(0xd503201f, offset);
  words.forEach((word, index) => bytes.writeUInt32LE(word, index * 4));
  Buffer.from('/apex\0').copy(bytes, dataOffset + 0x40);
  Buffer.from('tmpfs\0').copy(bytes, dataOffset + 0x60);
  const offsetFor = (address, length = 1) => {
    if (address >= 0x1000 && address + length <= 0x1000 + codeSize) return address - 0x1000;
    if (address >= 0x2000 && address + length <= 0x2100) return dataOffset + address - 0x2000;
    return null;
  };
  return { bytes, segments: [{ type: 1, address: 0x1000, offset: 0, fileSize: codeSize },
    { type: 1, address: 0x2000, offset: dataOffset, fileSize: 0x100 }],
    executable: [{ address: 0x1000, size: codeSize }], offsetFor,
    isCode: address => address >= 0x1000 && address < 0x1000 + codeSize, decodeWord: decodeAarch64 };
}

test('APEX collection preserves real ADR and adjacent ADRP ADD bytes without claiming a mount or ordering', () => {
  const result = collectApexReferences(apexElf(), [{ start: 0x1000, end: 0x1180 }]);
  assert.deepEqual(result.references.map(item => [item.marker, item.target]), [['/apex', '0x2040'], ['tmpfs', '0x2060']]);
  assert.deepEqual(result.references[1].rawWords, ['b0000003', '91018061']);
  assert.equal(result.windows.length, 2);
  assert.ok(result.windows.every(item => item.completeRequestedWindow));
  assert.equal(result.scanInstructions, 96);
  for (const field of ['completeReferenceCoverage', 'mountArgumentsProven', 'preRcOrderingProven', 'patchLocationSelected']) {
    assert.equal(result[field], false, field);
  }
});

test('Adjacent APEX references exclude nonadjacent, wrong-base-register and 32-bit ADD pairs', () => {
  for (const words of [[0xb0000003, 0xd503201f, 0x91018061],
    [0xb0000003, 0x91018081], [0xb0000003, 0x11018061]]) {
    const result = collectApexReferences(apexElf(words), []);
    assert.deepEqual(result.references, []);
    assert.equal(result.completeReferenceCoverage, false);
  }
  const nonAdjacent = collectApexReferences(apexElf([0xb0000003, 0xd503201f, 0x91018061]), []);
  assert.equal(nonAdjacent.nonAdjacentCandidates.length, 1);
  assert.equal(nonAdjacent.nonAdjacentCandidates[0].defUseProven, false);
});

test('APEX collection rejects unmapped code and an observation-budget overflow instead of hiding omissions', () => {
  const elf = apexElf([0xd503201f]), offsetFor = elf.offsetFor;
  elf.offsetFor = (address, length) => address === 0x1004 ? null : offsetFor(address, length);
  assert.throws(() => collectApexReferences(elf, []), /mapped executable/);
  const repeated = Array.from({ length: 65 }, (_, index) => {
    const displacement = 0x2040 - (0x1000 + index * 4);
    return (0x10000000 | ((displacement & 3) << 29) | ((displacement >>> 2) << 5)) >>> 0;
  });
  assert.throws(() => collectApexReferences(apexElf(repeated), []), /APEX reference budget/);
});

function encodeAdrp(pc, target, rd) {
  const pages = Math.floor(target / 4096) - Math.floor(pc / 4096), immediate = pages & 0x1fffff;
  return (0x90000000 | ((immediate & 3) << 29) | ((immediate >>> 2) << 5) | rd) >>> 0;
}

function encodeAdd(rd, rn, immediate, wide = true) {
  return ((wide ? 0x91000000 : 0x11000000) | (immediate << 10) | (rn << 5) | rd) >>> 0;
}

function encodeBl(pc, target) {
  return (0x94000000 | (((target - pc) >> 2) & 0x3ffffff)) >>> 0;
}

test('APEX scan reports bounded non-adjacent ADRP+ADD syntax without claiming register dataflow', () => {
  const words = [encodeAdrp(0x1000, 0x2040, 2), 0xd503201f, encodeAdd(2, 2, 0x40)];
  const result = collectApexReferences(apexElf(words), []);
  assert.deepEqual(result.references, []);
  assert.deepEqual(result.nonAdjacentCandidates.map(item => [item.marker, item.address, item.target, item.gapWords]),
    [['/apex', '0x1000', '0x2040', 1]]);
  assert.deepEqual(result.nonAdjacentCandidates[0].rawWords, ['b0000002', 'd503201f', '91010042']);
  assert.equal(result.nonAdjacentCandidates[0].defUseProven, false);
  assert.equal(result.mountArgumentsProven, false);
  assert.equal(result.preRcOrderingProven, false);
});

test('APEX non-adjacent candidates reject wrong registers, 32-bit ADDs and pairs beyond eight instructions', () => {
  const nonAdjacent = words => collectApexReferences(apexElf(words), []).nonAdjacentCandidates;
  assert.deepEqual(nonAdjacent([encodeAdrp(0x1000, 0x2040, 2), 0xd503201f, encodeAdd(3, 3, 0x40)]), []);
  assert.deepEqual(nonAdjacent([encodeAdrp(0x1000, 0x2040, 2), 0xd503201f, encodeAdd(2, 2, 0x40, false)]), []);
  assert.deepEqual(nonAdjacent([encodeAdrp(0x1000, 0x2040, 2), ...Array(8).fill(0xd503201f), encodeAdd(2, 2, 0x40)]), []);
});

test('APEX non-adjacent candidate overflow fails closed', () => {
  const words = [];
  for (let index = 0; index < 65; index++) {
    const pc = 0x1000 + index * 12;
    words.push(encodeAdrp(pc, 0x2040, 2), 0xd503201f, encodeAdd(2, 2, 0x40));
  }
  assert.throws(() => collectApexReferences(apexElf(words, 0x400), []), /APEX non-adjacent candidate budget/);
  assert.throws(() => collectApexReferences(apexElf([], 512 * 1024 * 4 + 4), []), /APEX instruction scan budget/);
});

test('mount-call collection distinguishes PLT mount calls from restorecon and keeps proof gates closed', () => {
  const words = [encodeBl(0x1000, 0x1100), encodeBl(0x1004, 0x1120), 0xd2800508, 0xd4000001];
  const elf = apexElf(words), mapPlt = () => new Map([
    [0x1100, { symbol: 'mount', got: 0x2200, relocationType: 1026 }],
    [0x1120, { symbol: 'selinux_android_restorecon', got: 0x2208, relocationType: 1026 }],
  ]);
  const result = collectMountCallSites(elf, [{ start: 0x1000, end: 0x1010, source: 'accepted-FDE' }], mapPlt);
  assert.deepEqual(result.pltCalls.map(item => [item.symbol, item.category, item.callAddress]),
    [['mount', 'mount-api-candidate', '0x1000']]);
  assert.equal(result.pltCalls[0].rawWord, '94000040');
  assert.equal(result.svcCandidates.length, 1);
  assert.equal(result.svcCandidates[0].rawWord, 'd4000001');
  assert.equal(result.completeCallCoverage, false);
  assert.equal(result.callerReachabilityProven, false);
  assert.equal(result.mountArgumentsProven, false);
  assert.equal(result.preRcOrderingProven, false);
  assert.equal(result.patchLocationSelected, false);
});

test('real PLT mapper connects mount-call collection to raw PLT/GOT reread and rejects a mismatched ADD', () => {
  const elf = apexElf([encodeBl(0x1000, 0x1100)]);
  const words = [0xb0000010, 0xf9400211, 0x91000210, 0xd61f0220];
  words.forEach((word, index) => elf.bytes.writeUInt32LE(word, 0x100 + index * 4));
  elf.bytes.fill(0, elf.offsetFor(0x2000, 8), elf.offsetFor(0x2000, 8) + 8);
  elf.relocationAt = address => address === 0x2000
    ? { address, type: 1026, symbol: 'mount', addend: '0', pointer: 0, format: 'rela' } : null;
  const result = collectMountCallSites(elf, [{ start: 0x1000, end: 0x1004 }], mapPlt);
  assert.deepEqual(result.pltCalls.map(item => [item.callAddress, item.target, item.got]),
    [['0x1000', '0x1100', '0x2000']]);
  const bindings = captureReferencedPlt(elf, decodeAarch64, mapPlt, result.callWindows);
  assert.equal(bindings.entries.length, 1);
  assert.deepEqual(bindings.entries[0].instructions.map(item => item.rawWord),
    words.map(word => word.toString(16)));
  assert.equal(bindings.entries[0].gotBytes, '0000000000000000');
  assert.equal(bindings.entries[0].importedImplementationSemanticsProven, false);
  elf.bytes.writeUInt32LE(encodeAdd(16, 16, 8), 0x108);
  assert.deepEqual(collectMountCallSites(elf, [], mapPlt).pltCalls, []);
  assert.deepEqual(captureReferencedPlt(elf, decodeAarch64, mapPlt, result.callWindows).entries, []);
});

test('mount-call collection fails closed above 64 matched call sites', () => {
  const words = Array.from({ length: 65 }, (_, index) => encodeBl(0x1000 + index * 4, 0x1100));
  const elf = apexElf(words), mapPlt = () => new Map([[0x1100, { symbol: 'mount', got: 0x2200, relocationType: 1026 }]]);
  assert.throws(() => collectMountCallSites(elf, [], mapPlt), /[Mm]ount-call observation budget/);
});

test('mount-call collection records only direct transfers targeting accepted caller FDE starts', () => {
  const words = [encodeBl(0x1000, 0x1010), 0xd503201f, 0xd503201f, 0xd503201f,
    0xd503201f, encodeBl(0x1014, 0x1100)];
  const elf = apexElf(words), mapPlt = () => new Map([
    [0x1100, { symbol: 'mount', got: 0x2200, relocationType: 1026 }],
  ]);
  const result = collectMountCallSites(elf, [{ start: 0x1010, end: 0x1018, source: 'accepted-FDE' }], mapPlt);
  assert.deepEqual(result.functionEntryTransfers.map(item => [item.transferAddress, item.targetFdeStart, item.rawWord]),
    [['0x1000', '0x1010', '94000004']]);
  assert.equal(result.callerReachabilityProven, false);
  assert.equal(result.preRcOrderingProven, false);
});

test('static mount syscall syntax retains its adjacent X8 word and direct inbound transfer without proving execution', () => {
  const words = [encodeBl(0x1000, 0x1010), 0xd503201f, 0xd503201f, 0xd503201f,
    0xd2800508, 0xd4000001, 0xd65f03c0];
  const result = collectMountCallSites(apexElf(words), [{ start: 0x1010, end: 0x101c }], () => new Map());
  assert.equal(result.svcSitesScanned, 1);
  assert.equal(result.unclassifiedSvcSites, 0);
  assert.deepEqual(result.svcCandidates.map(item => [item.address, item.numberDefinitionAddress,
    item.numberDefinitionRawWord, item.adjacentNumberValue, item.syscallNameCandidate]),
  [['0x1014', '0x1010', 'd2800508', 40, 'mount']]);
  assert.equal(result.svcCandidates[0].syscallNumberProven, false);
  assert.deepEqual(result.svcCandidates[0].acceptedFdeCoverage.map(frame => [frame.start, frame.end]), [[0x1010, 0x101c]]);
  assert.deepEqual(result.functionEntryTransfers.map(item => [item.transferAddress, item.targetFdeStart]),
    [['0x1000', '0x1010']]);
  assert.equal(result.functionEntryTransfers[0].reachabilityProven, false);
  assert.equal(result.svcWindows[0].rows.find(row => row.address === '0x1010').rawWord, 'd2800508');
  assert.equal(result.mountArgumentsProven, false);
});

test('static syscall candidate filtering excludes unrelated, separated, wrong-register, nonzero-SVC and address constants', () => {
  const fixtures = [
    [0xd28007e8, 0xd4000001],
    [0xd2800508, 0xd503201f, 0xd4000001],
    [0xd2800507, 0xd4000001],
    [0xd2800508, 0xd4000021],
    [0x10000148, 0xd4000001],
    [0xf2800508, 0xd4000001],
    [0xd4000001],
  ];
  for (const words of fixtures) {
    const result = collectMountCallSites(apexElf(words), [], () => new Map());
    assert.deepEqual(result.svcCandidates, [], words.map(word => word.toString(16)).join(','));
    assert.equal(result.svcSitesScanned, 1);
    assert.equal(result.unclassifiedSvcSites, 1);
    assert.deepEqual(result.functionEntryTransfers, []);
  }
  const words = [0x52800508, 0xd4000001, 0xd28004e8, 0xd4000001, 0xd2800528, 0xd4000001,
    0xd2800c28, 0xd4000001, 0xd2802188, 0xd4000001];
  const result = collectMountCallSites(apexElf(words), [], () => new Map());
  assert.deepEqual(result.svcCandidates.map(item => item.syscallNameCandidate), ['mount', 'umount2', 'pivot_root', 'unshare', 'setns']);
});

test('candidate inbound grouping requires one accepted covering FDE and retains ambiguous or absent coverage', () => {
  const words = [encodeBl(0x1000, 0x1010), encodeBl(0x1004, 0x1014), 0xd503201f, 0xd503201f,
    0xd2800508, 0xd4000001, encodeBl(0x1018, 0x1100)];
  const mapPlt = () => new Map([[0x1100, { symbol: 'mount', got: 0x2200, relocationType: 1026 }]]);
  for (const frames of [[], [{ start: 0x1010, end: 0x1020 }, { start: 0x1014, end: 0x1020 }]]) {
    const result = collectMountCallSites(apexElf(words), frames, mapPlt);
    assert.deepEqual(result.functionEntryTransfers, []);
    assert.equal(result.svcCandidates[0].acceptedFdeCoverage.length, frames.length);
    assert.equal(result.pltCalls[0].acceptedFdeCoverage.length, frames.length);
    assert.equal(result.callerReachabilityProven, false);
  }
});

test('static syscall evidence overflow fails closed without spending candidate budget on unrelated SVC sites', () => {
  const repeated = (count, numberWord) => Array.from({ length: count }, () => [numberWord, 0xd4000001]).flat();
  assert.throws(() => collectMountCallSites(apexElf(repeated(65, 0xd2800508), 0x400), [], () => new Map()),
    /SVC candidate observation budget/);
  const result = collectMountCallSites(apexElf(repeated(65, 0xd28007e8), 0x400), [], () => new Map());
  assert.equal(result.svcSitesScanned, 65);
  assert.equal(result.unclassifiedSvcSites, 65);
  assert.deepEqual(result.svcCandidates, []);
});

test('mount-call scan rejects unmapped code and scan-budget overflow', () => {
  const missing = apexElf([0xd503201f]), offsetFor = missing.offsetFor;
  missing.offsetFor = (address, length) => address === 0x1004 ? null : offsetFor(address, length);
  assert.throws(() => collectMountCallSites(missing, [], () => new Map()), /mapped executable mount-call/);
  assert.throws(() => collectMountCallSites(apexElf([], 512 * 1024 * 4 + 4), [], () => new Map()),
    /Mount-call instruction scan budget/);
});

function syntheticElf() {
  const bytes = Buffer.alloc(0x200);
  bytes.writeUInt32LE(0x94000001, 0);
  bytes.writeBigUInt64LE(0x24214n, 0x100);
  const relocation = { address: 0x1100, type: 1026, symbol: 'fixture_import', addend: '0', pointer: 0, format: 'rela' };
  return { bytes, segments: [{ type: 1, address: 0x1000, offset: 0, fileSize: 0x200, memorySize: 0x200, flags: 6 },
    { type: 0x6474e552, address: 0x1100, memorySize: 8 }],
  offsetFor: (address, length = 1) => address >= 0x1000 && address + length <= 0x1200 ? address - 0x1000 : null,
  isCode: address => address >= 0x1000 && address < 0x1200,
  relocationAt: address => address === 0x1100 ? relocation : null,
  decodeWord: (word, address) => ({ op: 'raw', word, address }) };
}

function removeTestTree(directory) {
  if (!fs.existsSync(directory)) return;
  const info = fs.lstatSync(directory);
  if (info.isDirectory() && !info.isSymbolicLink()) {
    fs.chmodSync(directory, 0o700);
    for (const item of fs.readdirSync(directory)) removeTestTree(path.join(directory, item));
    fs.rmdirSync(directory);
  } else {
    fs.chmodSync(directory, 0o600);
    fs.unlinkSync(directory);
  }
}

test('host guard refuses local execution before reading hosted roots', () => {
  assert.throws(() => assertHosted({}, 'android'), /Exact manual GitHub-hosted/);
  assert.equal(OUTPUT_MAX_BYTES, 2 * 1024 * 1024);
  assert.equal(PINS.previousReport.run, '48127701380');
});

test('previous report authentication rejects changed bytes and malformed data', () => {
  assert.throws(() => authenticatePreviousReport(Buffer.from('{}')), /checksum\/size differs/);
  assert.throws(() => authenticatePreviousReport(Buffer.alloc(PINS.previousReport.bytes)), /checksum\/size differs/);
});

test('exact code collection retains raw words and accepted FDE overlap without inventing identity', () => {
  const elf = syntheticElf(), frames = [{ start: 0x1000, end: 0x1010, source: 'accepted-readelf-FDE' }];
  const result = collectExactWindow(elf, frames, 0x1000, 0x1010, 'synthetic-window');
  assert.equal(result.completeRequestedWindow, true);
  assert.equal(result.completeAcceptedFunction, true);
  assert.deepEqual(result.acceptedFdeCoverage, [{ start: 0x1000, end: 0x1010, functionStart: 0x1000,
    functionEnd: 0x1010, source: 'accepted-readelf-FDE' }]);
  assert.equal(result.rows.length, 4);
  assert.equal(result.rows[0].rawWord, '94000001');
  assert.equal(result.rows[0].op, 'raw');
  assert.equal(collectExactWindow(elf, frames, 0x1000, 0x1018, 'cross-function').completeAcceptedFunction, false);
  assert.throws(() => collectExactWindow(elf, frames, 0x1000, 0x2004, 'too-large', 128), /Invalid bounded/);
  assert.throws(() => collectExactWindow(elf, frames, 0x1200, 0x1204, 'not-code'), /not executable/);
});

function syntheticDonorWindows() {
  let size = 0;
  const mappings = DONOR_WINDOW_REQUESTS.map(({ start, end }) => {
    const mapping = { start, end, offset: size };
    size += end - start;
    return mapping;
  });
  const bytes = Buffer.alloc(size);
  const offsetFor = (address, length = 1) => {
    const matched = mappings.filter(item => address >= item.start && address + length <= item.end);
    return matched.length === 1 ? matched[0].offset + address - matched[0].start : null;
  };
  for (let offset = 0; offset < bytes.length; offset += 4) bytes.writeUInt32LE(0xd503201f, offset);
  bytes.writeUInt32LE(0xd65f03c0, offsetFor(0x24210, 4));
  bytes.writeUInt32LE(0x94000001, offsetFor(0x752c4, 4));
  if (offsetFor(0x40b48, 4) !== null) bytes.writeUInt32LE(0x9401c232, offsetFor(0x40b48, 4));
  return { bytes, offsetFor, isCode: address => offsetFor(address, 4) !== null,
    decodeWord: word => ({ kind: 'synthetic-inert-word', word }) };
}

test('donor collection preserves eight windows and adds the exact mount owner without claiming function identity', () => {
  assert.deepEqual(DONOR_WINDOW_REQUESTS.slice(0, 8), [
    { reason: 'first-stage-reader', start: 0x9ba24, end: 0x9bc5c },
    { reason: 'donor-setup', start: 0x72690, end: 0x72bd0 },
    { reason: 'donor-startup-entry', start: 0x24000, end: 0x2405c },
    { reason: 'donor-dispatch-fde', start: 0x2405c, end: 0x24210 },
    { reason: 'alternate-destructor-thunk', start: 0x24214, end: 0x24218 },
    { reason: 'donor-policy-helper-full-fde', start: 0x7358c, end: 0x75178 },
    { reason: 'cleanup-word', start: 0x24210, end: 0x24214 },
    { reason: 'cmdline-callback-full-fde', start: 0x752c4, end: 0x75364 },
  ]);
  const elf = syntheticDonorWindows();
  const windows = collectDonorWindows(elf, [{ start: 0x752c4, end: 0x75364 }, { start: 0x3ffa4, end: 0x415b0 }]);
  assert.equal(windows.length, 9);
  assert.equal(windows.reduce((total, window) => total + window.rows.length, 0), 3850);
  const callback = windows.find(window => window.reason === 'cmdline-callback-full-fde');
  assert.equal(callback.start, '0x752c4');
  assert.equal(callback.end, '0x75364');
  assert.equal(callback.rows.length, 40);
  assert.equal(callback.rows[0].rawWord, '94000001');
  assert.equal(callback.rows.at(-1).address, '0x75360');
  assert.equal(callback.completeRequestedWindow, true);
  assert.equal(callback.completeAcceptedFunction, true);
  const cleanup = windows.find(window => window.reason === 'cleanup-word');
  assert.equal(cleanup.start, '0x24210');
  assert.equal(cleanup.end, '0x24214');
  assert.equal(cleanup.rows.length, 1);
  assert.equal(cleanup.rows[0].rawWord, 'd65f03c0');
  assert.equal(cleanup.completeRequestedWindow, true);
  assert.equal(cleanup.completeAcceptedFunction, false);
  const owner = windows.find(window => window.reason === 'donor-mount-owner-full-fde');
  assert.equal(owner.start, '0x3ffa4');
  assert.equal(owner.end, '0x415b0');
  assert.equal(owner.rows.length, 1411);
  assert.equal(owner.rows.at(-1).address, '0x415ac');
  assert.equal(owner.rows.find(row => row.address === '0x40b48').rawWord, '9401c232');
  assert.equal(owner.completeRequestedWindow, true);
  assert.equal(owner.completeAcceptedFunction, true);
  assert.equal(new Set(windows.flatMap(window => window.rows.map(row => row.address))).size, 3850);
  assert.ok(collectDonorWindows(elf, []).every(window => window.completeAcceptedFunction === false));
});

function syntheticFirstStageOwner() {
  const start = 0x2644dc, end = 0x265c2c, bytes = Buffer.alloc(end - start);
  for (let offset = 0; offset < bytes.length; offset += 4) bytes.writeUInt32LE(0xd503201f, offset);
  bytes.writeUInt32LE(0x9403b5a1, 0x2645fc - start);
  return { bytes, offsetFor: (address, length = 1) => address >= start && address + length <= end ? address - start : null,
    isCode: address => address >= start && address < end, decodeWord: decodeAarch64 };
}

test('first-stage collection retains only the exact 1492-word owner and distinguishes byte and FDE coverage', () => {
  assert.equal(typeof followup.collectFirstStageWindows, 'function');
  assert.deepEqual(followup.FIRST_STAGE_WINDOW_REQUESTS,
    [{ reason: 'first-stage-mount-caller-full-fde', start: 0x2644dc, end: 0x265c2c }]);
  const elf = syntheticFirstStageOwner(), frames = [{ start: 0x2644dc, end: 0x265c2c }];
  const windows = followup.collectFirstStageWindows(elf, frames);
  assert.equal(windows.length, 1);
  assert.equal(windows[0].start, '0x2644dc');
  assert.equal(windows[0].end, '0x265c2c');
  assert.equal(windows[0].rows.length, 1492);
  assert.equal(windows[0].rows.at(-1).address, '0x265c28');
  assert.equal(windows[0].rows.find(row => row.address === '0x2645fc').rawWord, '9403b5a1');
  assert.equal(windows[0].completeRequestedWindow, true);
  assert.equal(windows[0].completeAcceptedFunction, true);
  for (const coverage of [[], [{ start: 0x2644dc, end: 0x265c28 }], [...frames, ...frames]]) {
    assert.equal(followup.collectFirstStageWindows(elf, coverage)[0].completeAcceptedFunction, false);
  }
  const offsetFor = elf.offsetFor;
  elf.offsetFor = (address, length) => address === 0x265c28 ? null : offsetFor(address, length);
  assert.throws(() => followup.collectFirstStageWindows(elf, frames), /unique file mapping: 0x265c28/);
  const donor = syntheticDonorWindows(), isCode = donor.isCode;
  donor.isCode = address => address !== 0x415ac && isCode(address);
  assert.throws(() => collectDonorWindows(donor, []), /not executable: 0x415ac/);
});

test('pointed string observation keeps exact NUL bytes and never treats the address as a pointer slot or runtime argument', () => {
  assert.equal(typeof followup.observePointedString, 'function');
  const elf = syntheticElf(), content = Buffer.from('fixture options\0');
  content.copy(elf.bytes, 0x41);
  elf.relocationAt = () => { throw new Error('Pointed bytes must not be read as a relocation slot'); };
  const result = followup.observePointedString(elf, 0x1041, 'synthetic-pointed-data');
  assert.equal(result.address, '0x1041');
  assert.equal(result.fileOffset, 0x41);
  assert.equal(result.reason, 'synthetic-pointed-data');
  assert.equal(result.rawHex, content.toString('hex'));
  assert.equal(result.bytesIncludingNul, content.length);
  assert.equal(result.nulTerminated, true);
  assert.equal(result.maxBytes, 256);
  assert.equal(result.runtimeUseProven, false);
  const boundary = syntheticElf();
  boundary.bytes.fill(0x61, 0, 256); boundary.bytes[255] = 0;
  assert.equal(followup.observePointedString(boundary, 0x1000, 'boundary').bytesIncludingNul, 256);
});

test('pointed strings fail closed on invalid address, missing or discontinuous mapping and absent bounded NUL', () => {
  assert.equal(typeof followup.observePointedString, 'function');
  for (const address of [-1, 0.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => followup.observePointedString(syntheticElf(), address, 'invalid'), /Invalid pointed string address/);
  }
  assert.throws(() => followup.observePointedString(syntheticElf(), 0x1200, 'absent'), /mapped pointed string/);
  const unterminated = syntheticElf(); unterminated.bytes.fill(0x61);
  assert.throws(() => followup.observePointedString(unterminated, 0x1000, 'over-bound'), /256 byte bound/);
  assert.throws(() => followup.observePointedString(unterminated, 0x11fe, 'segment-end'), /mapped pointed string/);
  for (const mismatch of [null, 0x20]) {
    const missing = syntheticElf(), offsetFor = missing.offsetFor;
    missing.bytes.fill(0x61, 0x40, 0x44); missing.bytes[0x44] = 0;
    missing.offsetFor = (address, length) => address === 0x1040 && length === 3 ? mismatch : offsetFor(address, length);
    assert.throws(() => followup.observePointedString(missing, 0x1040, 'mapping-hole'), /mapped pointed string/);
  }
});

test('handoff strings preserve legacy markers, collect dispatch markers for both roles and retain five exact donor targets', () => {
  assert.equal(typeof followup.collectHandoffStrings, 'function');
  const bytes = Buffer.alloc(0x18000), segments = [{ type: 1, address: 0, offset: 0, fileSize: bytes.length }];
  const targets = [0xb48b, 0xc2f2, 0xe1f4, 0xd2c3, 0xca12];
  ['synthetic mount data', 'ueventd', 'subcontext', 'selinux_setup', 'second_stage']
    .forEach((text, index) => Buffer.from(`${text}\0`).copy(bytes, targets[index]));
  ['/system/bin/init', '/proc/cmdline', 'androidboot.selinux', 'permissive']
    .forEach((text, index) => Buffer.from(`${text}\0`).copy(bytes, 0x16000 + index * 64));
  const elf = { bytes, segments,
    offsetFor: (address, length = 1) => address >= 0 && address + length <= bytes.length ? address : null };
  const donor = followup.collectHandoffStrings(elf, 'donor');
  assert.deepEqual(donor.stringBytes.slice(0, 4).map(item => item.marker),
    ['selinux_setup', '/proc/cmdline', 'androidboot.selinux', 'permissive']);
  assert.ok(donor.stringBytes.some(item => item.marker === 'second_stage' && item.exactBytesFound));
  assert.deepEqual(donor.pointedStrings.map(item => Number.parseInt(item.address, 16)), targets);
  assert.equal(donor.pointedStrings[0].rawHex, Buffer.from('synthetic mount data\0').toString('hex'));
  assert.ok(donor.pointedStrings.every(item => item.nulTerminated && item.runtimeUseProven === false && item.maxBytes === 256));
  const first = followup.collectHandoffStrings(elf, 'firstStage');
  assert.deepEqual(first.stringBytes.map(item => item.marker), ['selinux_setup', 'second_stage', '/system/bin/init']);
  assert.ok(first.stringBytes.every(item => item.exactBytesFound));
  assert.deepEqual(first.pointedStrings, []);
  assert.throws(() => followup.collectHandoffStrings(elf, 'unknown-role'), /Unknown init role/);
  bytes.fill(0, 0xd2c3, 0xd2c3 + 14);
  assert.equal(followup.collectHandoffStrings(elf, 'firstStage').stringBytes[0].exactBytesFound, false);
  const offsetFor = elf.offsetFor;
  elf.offsetFor = (address, length) => address === 0xb48b ? null : offsetFor(address, length);
  assert.throws(() => followup.collectHandoffStrings(elf, 'donor'), /mapped pointed string: 0xb48b/);
});

test('added raw owner and string observations cannot open any global proof, execution or readiness gate', () => {
  const fields = ['argvEnvpNoClobberProven', 'firstStageHandoffProven', 'donorEntryDispatchProven',
    'cmdlineToEnforcementArgumentProven', 'kernelAndPolicyAcceptanceProven', 'permissiveControlFlowProven',
    'permissiveBootValidated', 'firstStageMountsValidated', 'policyLoadValidated', 'completeRomAssembled',
    'installable', 'namespaceValidated', 'binderDriverIpcTested', 'fullVintfCompatibilityValidated',
    'safeBootPathValidated', 'readyToPackage', 'readyToFlash', 'deviceBootTested', 'initExecuted',
    'kernelExecuted', 'phonePartitionsWritten', 'currentPhoneSelinuxChanged'];
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'init-followup-owner-gates-'));
  try {
    const result = writeHostedResult({ status: 'static-evidence-collected-global-proof-obligations-still-blocked', errors: [],
      ...Object.fromEntries(fields.map(field => [field, true])), boundedRelations: {
        donorMountOwnerWindowCollected: true, firstStageMountCallerWindowCollected: true, donorPointedStringsCollected: true } },
    { project: root, output: path.join(root, 'init-handoff-proof-followup-reports') });
    assert.equal(result.committed, true);
    for (const field of fields) assert.equal(result.report[field], false, field);
    assert.equal(OUTPUT_MAX_BYTES, 2 * 1024 * 1024);
  } finally { removeTestTree(root); }
});

test('donor collection rejects an unmapped cleanup word or missing final callback instruction', () => {
  const cleanup = syntheticDonorWindows(), offsetFor = cleanup.offsetFor;
  cleanup.offsetFor = (address, length) => address === 0x24210 ? null : offsetFor(address, length);
  assert.throws(() => collectDonorWindows(cleanup, []), /unique file mapping: 0x24210/);
  const callback = syntheticDonorWindows(), isCode = callback.isCode;
  callback.isCode = address => address !== 0x75360 && isCode(address);
  assert.throws(() => collectDonorWindows(callback, []), /not executable: 0x75360/);
});

test('pointer observation keeps raw bytes, RELR target and runtime uncertainty separate', () => {
  const result = observePointer(syntheticElf(), 0x1100);
  assert.equal(result.rawLittleEndian, '1442020000000000');
  assert.equal(result.rawUnsigned, '147988');
  assert.equal(result.relocation.type, 1026);
  assert.equal(result.relativeTarget, null);
  assert.equal(result.runtimeValueOrNoClobberProven, false);
  const elf = syntheticElf();
  elf.relocationAt = address => address === 0x1100
    ? { address, type: 1027, pointer: 0x24214, addend: '148' , format: 'relr' } : null;
  assert.equal(observePointer(elf, 0x1100).relativeTarget, '0x24214');
  assert.throws(() => observePointer(elf, 0x1101), /Unaligned/);
});

test('referenced direct transfer retains only an independently matched PLT/GOT record', () => {
  const elf = syntheticElf();
  const decode = (_word, address) => address === 0x1020 ? { kind: 'call', target: 0x1080 } : { kind: 'nop' };
  const mapPlt = (_binary, rows) => rows[0]?.address === 0x1080
    ? new Map([[0x1080, { symbol: 'fixture_import', got: 0x1100, relocationType: 1026 }]]) : new Map();
  const result = captureReferencedPlt(elf, decode, mapPlt,
    [{ rows: [{ address: '0x1020', rawWord: '94000001' }] }]);
  assert.deepEqual(result.directTransferTargets, ['0x1080']);
  assert.deepEqual(result.unmatchedDirectTransferTargets, []);
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].symbol, 'fixture_import');
  assert.equal(result.entries[0].gotBytes, '1442020000000000');
  assert.equal(result.entries[0].rawPltAndGotBindingObserved, true);
  assert.equal(result.entries[0].importedImplementationSemanticsProven, false);
  const noBinding = captureReferencedPlt(elf, decode, () => new Map(),
    [{ rows: [{ address: '0x1020', rawWord: '94000001' }] }]);
  assert.deepEqual(noBinding.unmatchedDirectTransferTargets, ['0x1080']);
});

test('string bytes are reported as observations and missing markers remain explicit', () => {
  const elf = syntheticElf();
  const marker = Buffer.from('selinux_setup\0');
  marker.copy(elf.bytes, 0x40);
  const present = stringObservation(elf, elf.bytes, 'selinux_setup');
  assert.equal(present.exactBytesFound, true);
  assert.equal(present.occurrences[0].address, '0x1040');
  const absent = stringObservation(elf, elf.bytes, 'androidboot.selinux');
  assert.equal(absent.exactBytesFound, false);
  assert.deepEqual(absent.occurrences, []);
});

test('plan validation permits unrelated metadata and formatting changes without a snapshot pin', () => {
  const planBytes = fs.readFileSync(new URL('../port-plan.json', import.meta.url));
  const original = JSON.parse(planBytes);
  assert.deepEqual(validatePortPlan(planBytes), original);
  const changed = structuredClone(original);
  changed.reviewMetadata = { reviewer: 'synthetic-fixture', note: 'Unrelated integration notes may change.' };
  const changedBytes = Buffer.from(JSON.stringify(changed, null, 2) + '\n');
  assert.notEqual(createHash('sha256').update(changedBytes).digest('hex'),
    createHash('sha256').update(planBytes).digest('hex'));
  assert.deepEqual(validatePortPlan(changedBytes), changed);
  assert.deepEqual(validatePortPlan(Buffer.concat([planBytes, Buffer.from('\n')])), original);
  assert.equal(Object.hasOwn(PINS, 'portPlan'), false);
});

function closedPlanFixture() {
  return { readyToPackage: false, readyToFlash: false, deviceBootTested: false,
    experimentalProfile: { selinux: 'permissive', dataEncryption: 'disabled' },
    policyCandidate: { neverallowStatementsInStock: 5350, neverallowConflictChecks: 16, conflictingCandidateAllows: 8 } };
}

test('altered selected plan fields, missing values and malformed or oversized JSON are rejected', () => {
  const plan = closedPlanFixture();
  requireClosedPlan(plan);
  const fields = [
    ['readyToPackage', true], ['readyToFlash', true], ['deviceBootTested', true],
    ['experimentalProfile.selinux', 'enforcing'], ['experimentalProfile.dataEncryption', 'enabled'],
    ['policyCandidate.neverallowStatementsInStock', 0], ['policyCandidate.neverallowConflictChecks', 0],
    ['policyCandidate.conflictingCandidateAllows', 0],
  ];
  for (const [field, replacement] of fields) {
    for (const value of [replacement, undefined]) {
      const changed = structuredClone(plan), parts = field.split('.'), key = parts.pop();
      const owner = parts.reduce((object, part) => object[part], changed);
      if (value === undefined) delete owner[key]; else owner[key] = value;
      assert.throws(() => validatePortPlan(Buffer.from(JSON.stringify(changed))), /contract differs/, field);
    }
  }
  for (const input of ['null', '[]', '{}', 'true']) {
    assert.throws(() => validatePortPlan(Buffer.from(input)), /contract differs/);
  }
  assert.throws(() => validatePortPlan(Buffer.from('{malformed')), SyntaxError);
  assert.throws(() => validatePortPlan(Buffer.alloc(PORT_PLAN_MAX_BYTES + 1)), /512 KiB bound/);
  assert.throws(() => validatePortPlan('{}'), /512 KiB bound/);
});

test('source preflight reports selected-field validation while helper, collector and ROM pins remain required', async () => {
  const project = path.resolve(new URL('..', import.meta.url).pathname);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'init-followup-plan-preflight-'));
  const copy = relative => {
    const destination = path.join(root, relative);
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    fs.copyFileSync(path.join(project, relative), destination);
    fs.chmodSync(destination, 0o600);
  };
  try {
    for (const relative of [...SOURCE_CLOSURE_PINS.map(pin => pin.path),
      'scripts/init-handoff-proof-followup.mjs', 'roms.json']) copy(relative);
    const filename = path.join(root, 'port-plan.json');
    fs.writeFileSync(filename, JSON.stringify({ ...closedPlanFixture(), notes: 'New integration metadata.' }));
    const env = { INIT_HANDOFF_FOLLOWUP_SCRIPT_SHA256:
      createHash('sha256').update(fs.readFileSync(path.join(root, 'scripts/init-handoff-proof-followup.mjs'))).digest('hex') };
    const initial = await verifyInitialSourceInputs(root, env);
    const record = initial.observations.find(item => item.path === 'port-plan.json');
    assert.equal(record.validatedBeforeFirstHelperImport, true);
    assert.equal(record.validation, 'selected-closed-field-contract-only');
    assert.equal(record.externallyAuthenticated, false);
    assert.equal(record.sha256, createHash('sha256').update(fs.readFileSync(filename)).digest('hex'));
    assert.equal(Object.hasOwn(record, 'expectedSha256'), false);
    assert.equal(Object.hasOwn(record, 'authenticatedBeforeFirstHelperImport'), false);
    assert.ok(initial.observations.filter(item => item.path !== 'port-plan.json')
      .every(item => item.authenticatedBeforeFirstHelperImport === true));
    assert.ok(initial.observations.filter(item => SOURCE_CLOSURE_PINS.some(pin => pin.path === item.path))
      .every(item => item.importedFromAuthenticatedCopy === false));
    const rejectField = async field => assert.rejects(verifyInitialSourceInputs(root, env), error => {
      assert.ok(error.sourceObservations.some(item => item.path === field
        && (field === 'port-plan.json' ? item.validatedBeforeFirstHelperImport === false
          : item.authenticatedBeforeFirstHelperImport === false)));
      return true;
    });
    fs.writeFileSync(filename, JSON.stringify({ ...closedPlanFixture(), readyToFlash: true }));
    await rejectField('port-plan.json');
    fs.writeFileSync(filename, JSON.stringify(closedPlanFixture()));
    await assert.rejects(verifyInitialSourceInputs(root, { INIT_HANDOFF_FOLLOWUP_SCRIPT_SHA256: '0'.repeat(64) }),
      /workflow-pinned source identity/);
    const romsPath = path.join(root, 'roms.json'), romsBytes = fs.readFileSync(romsPath);
    const alteredRoms = Buffer.from(romsBytes); alteredRoms[alteredRoms.length - 1] ^= 0x29;
    fs.writeFileSync(romsPath, alteredRoms);
    await rejectField('roms.json');
    fs.writeFileSync(romsPath, romsBytes);
    const helper = path.join(root, SOURCE_CLOSURE_PINS[0].path), helperBytes = fs.readFileSync(helper);
    helperBytes[helperBytes.length - 1] ^= 0x20;
    fs.writeFileSync(helper, helperBytes);
    await rejectField(SOURCE_CLOSURE_PINS[0].path);
  } finally { removeTestTree(root); }
});

test('final plan checks retain before/after hashes and flag any within-run drift without an authentication claim', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'init-followup-plan-final-'));
  try {
    const filename = path.join(root, 'port-plan.json'), bytes = Buffer.from(JSON.stringify(closedPlanFixture()));
    fs.writeFileSync(filename, bytes);
    const digest = createHash('sha256').update(bytes).digest('hex');
    const same = verifyFinalPlanSource(root, digest);
    assert.equal(same.unchangedSincePreflight, true);
    assert.equal(same.selectedFieldsValidated, true);
    assert.equal(same.sha256, digest);
    assert.equal(Object.hasOwn(same, 'authenticated'), false);
    assert.equal(Object.hasOwn(same, 'expectedSha256'), false);
    fs.appendFileSync(filename, '\n');
    const drift = verifyFinalPlanSource(root, digest);
    assert.equal(drift.unchangedSincePreflight, false);
    assert.equal(drift.selectedFieldsValidated, true);
    assert.notEqual(drift.sha256, digest);
    assert.equal(drift.bytes, bytes.length + 1);
    fs.writeFileSync(filename, JSON.stringify({ ...closedPlanFixture(), deviceBootTested: true }));
    const invalid = verifyFinalPlanSource(root, digest);
    assert.equal(invalid.unchangedSincePreflight, false);
    assert.equal(invalid.selectedFieldsValidated, false);
    assert.match(invalid.error, /contract differs/);
    fs.unlinkSync(filename);
    assert.equal(verifyFinalPlanSource(root, digest).unchangedSincePreflight, false);
    assert.equal(verifyFinalPlanSource(root, digest).sha256, null);
    fs.writeFileSync(filename, bytes);
    assert.equal(verifyFinalPlanSource(root).unchangedSincePreflight, false);
  } finally { removeTestTree(root); }
});

test('CLI collection refuses outside GitHub Actions before any ROM or ELF subprocess', () => {
  const child = spawnSync(process.execPath, ['scripts/init-handoff-proof-followup.mjs', 'collect'],
    { cwd: new URL('..', import.meta.url), env: { ...process.env, GITHUB_ACTIONS: 'false' },
      encoding: 'utf8', timeout: 10000 });
  assert.equal(child.error, undefined);
  assert.equal(child.status, 1);
  assert.equal(child.stdout, '');
  assert.match(child.stderr, /Exact manual GitHub-hosted repository runner required/);
});

test('complete transitive helper closure authenticates before copies can be imported', async () => {
  const closure = authenticateSourceClosure(path.resolve(new URL('..', import.meta.url).pathname));
  assert.equal(closure.authenticated, true);
  assert.equal(closure.records.length, 7);
  assert.deepEqual(closure.records.map(item => item.path), SOURCE_CLOSURE_PINS.map(item => item.path));
  assert.equal(closure.records.find(item => item.path === 'scripts/build-boot-candidate.mjs').sha256,
    'a699fe6598dc6b0a563fe1ca633ab1c3b070e711f3598191668441b5149788ac');
    assert.equal(closure.records.find(item => item.path === 'scripts/boot-path-audit.mjs').sha256,
    '0c68f14941252e0dd0595b708f62660ab53b91a99597b88848fc44b09cd5250b');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'init-followup-closure-'));
  try {
    const copyRoot = path.join(root, 'copy');
    const runtime = await importAuthenticatedSourceClosure(closure, copyRoot);
    const copies = runtime.copied;
    assert.equal(copies.copies.length, 7);
    assert.ok(copies.copies.every(item => item.mode === '0400'));
    assert.equal(verifySourceClosure(copyRoot, closure.records).authenticated, true);
    assert.equal(typeof runtime.helper.parseElf64, 'function');
    assert.equal(typeof runtime.helper.decodeAarch64, 'function');
    assert.equal(typeof runtime.cache.checkChecksum, 'function');
    assert.equal(typeof runtime.layout.bootHeader, 'function');
    assert.equal(typeof runtime.streamOta.reconstructStream, 'function');
    assert.ok(runtime.importedSourceClosure.every(item => item.importedFromAuthenticatedCopy === true));
    assert.throws(() => copyAuthenticatedSourceClosure({ ...closure, authenticated: false }, path.join(root, 'rejected')),
      /Complete authenticated helper closure/);
    const changed = fs.readFileSync(path.join(copyRoot, 'scripts/build-boot-candidate.mjs'));
    fs.chmodSync(path.join(copyRoot, 'scripts'), 0o700);
    fs.chmodSync(path.join(copyRoot, 'scripts/build-boot-candidate.mjs'), 0o600);
    fs.appendFileSync(path.join(copyRoot, 'scripts/build-boot-candidate.mjs'), '\n// synthetic changed dependency\n');
    const drift = authenticateSourceClosure(copyRoot);
    assert.equal(drift.authenticated, false);
    assert.equal(drift.records.find(item => item.path === 'scripts/build-boot-candidate.mjs').authenticated, false);
    assert.equal(changed.length, SOURCE_CLOSURE_PINS.find(item => item.path === 'scripts/build-boot-candidate.mjs').bytes);
  } finally { removeTestTree(root); }
});

test('output transaction falls back to blocked pair after summary open or JSON fsync failure', () => {
  const cases = [
    { id: 'C07', fail: 'summary-open', error: 'Synthetic ENOSPC at summary open' },
    { id: 'C08', fail: 'json-fsync', error: 'Synthetic EIO at JSON fsync' },
  ];
  for (const scenario of cases) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), `init-followup-${scenario.id}-`));
    const output = path.join(root, 'init-handoff-proof-followup-reports');
    const descriptors = new Map(); let failedOnce = false, summaryAttempts = 0, jsonOpenAttempts = 0, jsonSyncAttempts = 0;
    const io = { ...fs };
    io.openSync = (filename, ...args) => {
      if (path.basename(filename) === 'summary.md' && (args[0] & fs.constants.O_CREAT)) {
        summaryAttempts++;
        if (scenario.fail === 'summary-open' && !failedOnce) { failedOnce = true; const error = new Error(scenario.error); error.code = 'ENOSPC'; throw error; }
      }
      if (path.basename(filename) === 'init-handoff-proof-followup.json' && (args[0] & fs.constants.O_CREAT)) jsonOpenAttempts++;
      const fd = fs.openSync(filename, ...args); descriptors.set(fd, filename); return fd;
    };
    io.fsyncSync = fd => {
      if (scenario.fail === 'json-fsync' && path.basename(descriptors.get(fd) ?? '') === 'init-handoff-proof-followup.json') {
        jsonSyncAttempts++;
        if (!failedOnce) { failedOnce = true; const error = new Error(scenario.error); error.code = 'EIO'; throw error; }
      }
      return fs.fsyncSync(fd);
    };
    try {
      const planSource = { path: 'port-plan.json', bytes: 123, sha256: 'a'.repeat(64),
        validatedBeforeFirstHelperImport: true, unchangedAtFinalCheck: true };
      const finalPlanSource = { path: 'port-plan.json', bytes: 123, sha256: 'a'.repeat(64),
        selectedFieldsValidated: true, unchangedSincePreflight: true };
      const result = writeHostedResult({ status: 'static-evidence-collected-global-proof-obligations-still-blocked',
        errors: [], readyToPackage: true, sourceChecks: [planSource], finalPlanSource }, { project: root, output }, io);
      assert.equal(result.fallback, true, scenario.id);
      assert.equal(result.report.status, 'blocked-output-transaction');
      assert.match(result.report.errors.join('\n'), new RegExp(scenario.error));
      const saved = JSON.parse(fs.readFileSync(path.join(output, 'init-handoff-proof-followup.json')));
      assert.equal(saved.status, 'blocked-output-transaction');
      assert.ok(saved.errors.length > 0);
      assert.equal(saved.readyToPackage, false);
      assert.equal(saved.sourceChecks[0].validatedBeforeFirstHelperImport, true);
      assert.equal(saved.sourceChecks[0].authenticatedBeforeFirstHelperImport, false);
      assert.equal(saved.sourceChecks[0].sha256, planSource.sha256);
      assert.equal(saved.sourceChecks[0].unchangedAtFinalCheck, true);
      assert.deepEqual(saved.finalPlanSource, finalPlanSource);
      assert.ok(fs.readFileSync(path.join(output, 'summary.md'), 'utf8').startsWith('Status: blocked-output-transaction\n'));
      assert.equal(summaryAttempts, 2, `${scenario.id}: summary attempted on initial and fallback commits`);
      assert.equal(jsonOpenAttempts, scenario.fail === 'summary-open' ? 1 : 2,
        `${scenario.id}: failed summary must not be followed by a success JSON attempt`);
      if (scenario.fail === 'json-fsync') assert.equal(jsonSyncAttempts, 2);
    } finally { removeTestTree(root); }
  }
});

test('output failure cannot publish success when blocked fallback also fails and preserves foreign output', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'init-followup-output-fail-'));
  const output = path.join(root, 'init-handoff-proof-followup-reports');
  const io = { ...fs };
  io.openSync = (filename, ...args) => {
    if (path.basename(filename) === 'summary.md') { const error = new Error('Persistent ENOSPC'); error.code = 'ENOSPC'; throw error; }
    return fs.openSync(filename, ...args);
  };
  try {
    assert.throws(() => writeHostedResult({ status: 'static-evidence-collected-global-proof-obligations-still-blocked', errors: [] },
      { project: root, output }, io), /blocked fallback failed/);
    assert.equal(fs.existsSync(output), false);
    fs.mkdirSync(output);
    fs.writeFileSync(path.join(output, 'foreign.txt'), 'keep me');
    assert.throws(() => writeHostedResult({ status: 'static-evidence-collected-global-proof-obligations-still-blocked', errors: [] },
      { project: root, output }, fs), /blocked fallback failed/);
    assert.equal(fs.readFileSync(path.join(output, 'foreign.txt'), 'utf8'), 'keep me');
  } finally { removeTestTree(root); }
});

test('workflow pre-authenticates the pinned collector/closure and uploads only successful collection output', () => {
  const workflow = fs.readFileSync(new URL('../.github/workflows/init-handoff-proof-followup.yml', import.meta.url), 'utf8');
  const script = fs.readFileSync(new URL('../scripts/init-handoff-proof-followup.mjs', import.meta.url));
  const scriptHash = createHash('sha256').update(script).digest('hex');
  const pins = [...workflow.matchAll(/INIT_HANDOFF_FOLLOWUP_SCRIPT_SHA256: ([a-f0-9]{64})/g)].map(match => match[1]);
  assert.deepEqual(pins, [scriptHash, scriptHash]);
  assert.ok(workflow.indexOf('node scripts/init-handoff-proof-followup.mjs verify-source')
    < workflow.indexOf('actions/cache/restore@v4'));
  assert.match(workflow, /steps\.collect\.outcome == 'success'/);
  assert.equal((workflow.match(/INIT_HANDOFF_FOLLOWUP_SCRIPT_SHA256:/g) ?? []).length, 2);
});

function fakeUnzip({ onKill = () => {}, initialOutput = null } = {}) {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.killedSignals = [];
  child.kill = signal => { child.killedSignals.push(signal); onKill(child, signal); return true; };
  if (initialOutput !== null) queueMicrotask(() => child.stdout.end(initialOutput));
  return child;
}

test('owned extractor kills and reaps unzip on invalid Brotli while preserving decompression error', async () => {
  const child = fakeUnzip({ initialOutput: Buffer.from('fabricated invalid brotli') });
  child.kill = signal => { child.killedSignals.push(signal); queueMicrotask(() => child.emit('close', 143, signal)); return true; };
  await assert.rejects(extractDonorSystem('synthetic.zip', '/not-created.img', 'synthetic transfer list', {
    spawnProcess: () => child, planFullOta: () => ({ imageBytes: 8192, dataBytes: 4096 }),
      reconstructStream: async (_plan, source) => { for await (const _chunk of source) {} },
    deadlineMs: 1000, terminateGraceMs: 50, reapGraceMs: 50,
    fileSystem: { ...fs, lstatSync(filename) { if (filename === '/not-created.img') { const error = new Error('missing'); error.code = 'ENOENT'; throw error; } return fs.lstatSync(filename); },
      statfsSync: () => ({ bavail: 10 ** 9, bsize: 4096 }) },
  }), error => {
    assert.match(error.message, /Decompression failed/i);
    assert.deepEqual(error.extractionTermination.requestedSignals, ['SIGTERM']);
    assert.equal(error.extractionTermination.closeObserved, true);
    assert.equal(error.extractionTermination.pipelineSettled, true);
    return true;
  });
});

test('owned extractor applies deadline, SIGKILL escalation, bounded reap and compressed-byte budget', async () => {
  const makeOptions = child => ({ spawnProcess: () => child, planFullOta: () => ({ imageBytes: 8192, dataBytes: 4096 }),
    reconstructStream: async (_plan, source) => { for await (const _chunk of source) {} },
    deadlineMs: 12, terminateGraceMs: 8, reapGraceMs: 20, compressedByteLimit: 16,
    fileSystem: { ...fs, lstatSync(filename) { if (filename === '/timeout.img' || filename === '/budget.img') { const error = new Error('missing'); error.code = 'ENOENT'; throw error; } return fs.lstatSync(filename); },
      statfsSync: () => ({ bavail: 10 ** 9, bsize: 4096 }) } });
  const timed = fakeUnzip({ onKill(child, signal) { if (signal === 'SIGKILL') queueMicrotask(() => child.emit('close', 137, signal)); } });
  const before = Date.now();
  await assert.rejects(extractDonorSystem('synthetic.zip', '/timeout.img', 'x', makeOptions(timed)), error => {
    assert.match(error.message, /deadline/);
    assert.deepEqual(error.extractionTermination.requestedSignals, ['SIGTERM', 'SIGKILL']);
    assert.equal(error.extractionTermination.closeObserved, true);
    return true;
  });
  assert.ok(Date.now() - before < 500);
  const limited = fakeUnzip({ initialOutput: Buffer.alloc(17, 0x61) });
  limited.kill = signal => { limited.killedSignals.push(signal); queueMicrotask(() => limited.emit('close', 143, signal)); return true; };
  await assert.rejects(extractDonorSystem('synthetic.zip', '/budget.img', 'x', makeOptions(limited)), error => {
    assert.match(error.message, /exceeded 16 byte limit/);
    assert.deepEqual(error.extractionTermination.requestedSignals, ['SIGTERM']);
    assert.equal(error.extractionTermination.closeObserved, true);
    return true;
  });
  assert.equal(EXTRACTION_COMPRESSED_OVERHEAD_BYTES, 512 * 1024 * 1024);
});

test('owned extractor bounded success waits for both stream completion and child close without termination', async () => {
  const compressed = brotliCompressSync(Buffer.from('tiny synthetic payload'));
  const child = fakeUnzip({ initialOutput: compressed });
  child.stdout.once('end', () => queueMicrotask(() => child.emit('close', 0, null)));
  let output = Buffer.alloc(0);
  const result = await extractDonorSystem('synthetic.zip', '/success.img', 'x', {
    spawnProcess: () => child,
    planFullOta: () => ({ imageBytes: 8192, dataBytes: 4096 }),
    reconstructStream: async (_plan, source) => { for await (const chunk of source) output = Buffer.concat([output, chunk]); },
    deadlineMs: 1000, terminateGraceMs: 25, reapGraceMs: 25,
    compressedByteLimit: compressed.length + 1,
    fileSystem: { ...fs, lstatSync(filename) { if (filename === '/success.img') { const error = new Error('missing'); error.code = 'ENOENT'; throw error; } return fs.lstatSync(filename); },
      statfsSync: () => ({ bavail: 10 ** 9, bsize: 4096 }) },
  });
  assert.equal(result.status, 'extracted-within-bounds');
  assert.equal(result.childCloseObserved, true);
  assert.deepEqual(child.killedSignals, []);
  assert.equal(output.toString(), 'tiny synthetic payload');
});

test('owned extractor reports unconfirmed child close after bounded SIGTERM/SIGKILL grace', async () => {
  const child = fakeUnzip();
  await assert.rejects(extractDonorSystem('synthetic.zip', '/unreaped.img', 'x', {
    spawnProcess: () => child, planFullOta: () => ({ imageBytes: 8192, dataBytes: 4096 }),
    reconstructStream: async (_plan, source) => { for await (const _chunk of source) {} },
    deadlineMs: 8, terminateGraceMs: 4, reapGraceMs: 5,
    fileSystem: { ...fs, lstatSync(filename) { if (filename === '/unreaped.img') { const error = new Error('missing'); error.code = 'ENOENT'; throw error; } return fs.lstatSync(filename); },
      statfsSync: () => ({ bavail: 10 ** 9, bsize: 4096 }) },
  }), error => {
    assert.match(error.message, /deadline/);
    assert.match(error.message, /child close\/reap was not confirmed/);
    assert.deepEqual(error.extractionTermination.requestedSignals, ['SIGTERM', 'SIGKILL']);
    assert.equal(error.extractionTermination.closeObserved, false);
    return true;
  });
});
