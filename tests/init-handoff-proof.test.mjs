import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import test from 'node:test';
import { PIN, decodeWord, hex, pointer, symbol, projectReport, reviewEvidence, sha256, storeCell,
  tracePath, validateFrames } from '../scripts/init-handoff-proof.mjs';

const fixture = JSON.parse(fs.readFileSync(new URL('../compat/init-handoff-proof/report-projection.json', import.meta.url)));
const fresh = () => structuredClone(fixture);
const int = value => ({ kind: 'integer', value: BigInt.asUintN(64, BigInt(value)).toString() });
function binary(words, start = 0x1000) { return { frames: [{ start, end: start + words.length * 4, words }], imports: [] }; }
function change(evidence, name, address, word) {
  const f = evidence.inits[name].frames.find(f => address >= f.start && address < f.end);
  assert.ok(f); f.words[(address - f.start) / 4] = word;
}

test('report projection keeps only measured raw windows and exact original identity', () => {
  assert.equal(fixture.sourceReport.sha256, PIN.sha256);
  assert.equal(fixture.sourceReport.bytes, 473509);
  assert.equal(validateFrames(fixture.inits.firstStage.frames).size, 26);
  assert.equal(validateFrames(fixture.inits.donor.frames).size, 211);
  assert.throws(() => projectReport(Buffer.from(JSON.stringify(fixture))), /checksum\/size/);
  assert.throws(() => hex(undefined), /no undefined-to-zero/);
  assert.throws(() => hex(null), /Invalid address/);
  assert.throws(() => decodeWord(-1, 0), /raw instruction/);
});

test('actual small report authenticates and reproduces the checked-in projection', { skip: !process.env.INIT_HANDOFF_PROOF_REPORT }, () => {
  const bytes = fs.readFileSync(process.env.INIT_HANDOFF_PROOF_REPORT);
  assert.equal(sha256(bytes), PIN.sha256);
  assert.deepEqual(projectReport(bytes), fixture);
  const changed = Buffer.from(bytes); changed[100] ^= 1;
  assert.throws(() => projectReport(changed), /checksum\/size/);
});

test('independent decoder validates signed transfers, offsets, width, SP and reserved encodings', () => {
  assert.deepEqual(decodeWord(0x17ffffff, 0x1000), { op: 'branch', target: 0xffc });
  assert.deepEqual(decodeWord(0x94000002, 0x1000), { op: 'call', target: 0x1008 });
  assert.deepEqual(decodeWord(0x3387c8, 0x1000), { op: 'unsupported' });
  assert.deepEqual(decodeWord(0x90fffd53, 0x2658e8), { op: 'address', rd: 19, valueAddress: 0x20d000 });
  assert.deepEqual(decodeWord(0xa93d23b3, 0x265908), { op: 'store-pair', rd: 19, rn: 29, rt2: 8,
    bytes: 8, offset: -48, mode: 'offset' });
  assert.deepEqual(decodeWord(0xf81e03bf, 0x26590c), { op: 'store', rd: 31, rn: 29, bytes: 8, offset: -32, mode: 'offset' });
  assert.equal(decodeWord(0xd100c3a1, 0).rn, 29);
  assert.equal(decodeWord(0x1a9f17e0, 0).condition, 0);
  assert.equal(decodeWord(0x52c00000, 0).op, 'unsupported'); // MOVZ W0, reserved shift 32
  assert.equal(decodeWord(0xd4000001, 0).op, 'svc');
  assert.equal(decodeWord(0x910003e0, 0).op, 'arithmetic'); // MOV X0,SP is ADD, not ORR XZR
  assert.equal(decodeWord(0xaa1f03e0, 0).op, 'move');
});

test('raw windows reject missing words, overlapping frames, invalid bounds and missing boundary code', () => {
  assert.throws(() => validateFrames([{ start: 0x1000, end: 0x1008, words: [0xd503201f] }]), /Incomplete/);
  assert.throws(() => validateFrames([binary([0xd503201f]).frames[0], binary([0xd503201f]).frames[0]]), /Overlapping/);
  assert.throws(() => validateFrames([{ ...binary([0xd503201f]).frames[0], functionBounds: { start: 0x1004, end: 0x1008 } }]), /outside/);
  assert.throws(() => tracePath(binary([0xd503201f]), { start: 0x1000, stop: 0x1004 }), /boundary outside/);
});

test('unsupported encodings and missing branch predicates stop without presumed fallthrough', () => {
  const unknown = tracePath(binary([0x52800020, 0xffffffff, 0xd65f03c0]), { start: 0x1000, stop: 0x1008 });
  assert.equal(unknown.status, 'blocked'); assert.match(unknown.reason, /Unsupported/);
  const conditional = tracePath(binary([0x34000040, 0xd503201f, 0xd65f03c0]), { start: 0x1000, stop: 0x1008 });
  assert.equal(conditional.status, 'blocked'); assert.match(conditional.reason, /not supplied/);
  const escaped = tracePath(binary([0x14000008, 0xd65f03c0]), { start: 0x1000 });
  assert.equal(escaped.status, 'blocked'); assert.match(escaped.reason, /leaves/);
  const loop = tracePath(binary([0x14000000]), { start: 0x1000 });
  assert.equal(loop.status, 'blocked'); assert.match(loop.reason, /loop invariant/);
});

test('concrete compare predicates reject impossible branch assumptions', () => {
  const b = binary([0x52800020, 0x7100081f, 0x5400004b, 0xd503201f, 0xd65f03c0]);
  const invalid = tracePath(b, { start: 0x1000, stop: 0x1010, branches: { '0x1008': false } });
  assert.equal(invalid.status, 'blocked'); assert.match(invalid.reason, /contradicts/);
  const valid = tracePath(b, { start: 0x1000, stop: 0x1010, branches: { '0x1008': true } });
  assert.equal(valid.status, 'reached-boundary'); assert.equal(valid.predicates[0].concreteValidated, true);
});

test('AL/NV conditions always branch and reject false outcomes with concrete, symbolic or absent flags', () => {
  for (const condition of [14, 15]) for (const prefix of [
    [0x52800020, 0x7100041f], // The independent review's concrete MOV W0,1; CMP W0,1.
    [0xd503201f, 0x7100043f], // CMP W1,1 with an unknown input.
    [0xd503201f, 0xd503201f], // No flags have a definition.
  ]) {
    const b = binary([...prefix, 0x54000040 | condition, 0xd503201f, 0xd65f03c0]);
    const falseOutcome = tracePath(b, { start: 0x1000, stop: 0x100c, branches: { '0x1008': false } });
    assert.equal(falseOutcome.status, 'blocked'); assert.match(falseOutcome.reason, /contradicts/);
    assert.equal(falseOutcome.stop, 0x1008);
    const trueOutcome = tracePath(b, { start: 0x1000, stop: 0x1010, branches: { '0x1008': true } });
    assert.equal(trueOutcome.status, 'reached-boundary');
    assert.equal(trueOutcome.predicates[0].successor, '0x1010'); assert.equal(trueOutcome.predicates[0].concreteValidated, true);
    const noOutcome = tracePath(b, { start: 0x1000, stop: 0x100c });
    assert.equal(noOutcome.status, 'blocked'); assert.match(noOutcome.reason, /not supplied/);
  }
  const eqWithoutFlags = tracePath(binary([0xd503201f, 0xd503201f, 0x54000040, 0xd503201f, 0xd65f03c0]),
    { start: 0x1000, stop: 0x1010, branches: { '0x1008': true } });
  assert.equal(eqWithoutFlags.status, 'blocked'); assert.match(eqWithoutFlags.reason, /flags have no definition/);
  for (const b of Object.values(fixture.inits)) assert.equal([...validateFrames(b.frames).values()]
    .some(row => row.op === 'conditional' && row.condition >= 14), false);
});

test('AL/NV conditional selects do not require NZCV while ordinary predicates still do', () => {
  for (const condition of [14, 15]) {
    const word = (0x9a810000 | (condition << 12)) >>> 0; // CSEL X0,X0,X1,AL/NV
    const result = tracePath(binary([word, 0xd503201f]), { start: 0x1000, stop: 0x1004,
      registers: { 0: int(7), 1: int(9) } });
    assert.equal(result.status, 'reached-boundary'); assert.deepEqual(result.registers[0], int(7));
  }
  const eq = tracePath(binary([0x9a810000, 0xd503201f]), { start: 0x1000, stop: 0x1004 });
  assert.equal(eq.status, 'blocked'); assert.match(eq.reason, /flags have no definition/);
});

test('historical 237-word replay remains exactly bound to its measured result digest', () => {
  assert.equal(sha256(Buffer.from(JSON.stringify(reviewEvidence(fresh()), null, 2) + '\n')),
    '9b922be8c99b440006e6127f9ce6da2e0233ddfd06a358ac954fccc7e8d18595');
});

test('calls erase mutable memory and caller-saved facts while preserving explicit AAPCS64 values', () => {
  const b = binary([0x94000010, 0xd503201f]);
  const result = tracePath(b, { start: 0x1000, stop: 0x1004,
    registers: { 1: pointer('argv'), 19: pointer('preserved'), 31: pointer('stack') },
    memory: [{ address: pointer('stack', 32), bytes: 4, value: int(0) }] });
  assert.equal(result.memory.length, 0);
  assert.equal(result.registers[1], undefined);
  assert.deepEqual(result.registers[19], pointer('preserved'));
  assert.deepEqual(result.registers[31], pointer('stack'));
  assert.equal(result.calls[0].memoryFactsInvalidated, 1);
  assert.match(result.assumptions.join(' '), /AAPCS64/);
});

test('overlapping byte/halfword/word stores and unknown pointer aliases invalidate old cells', () => {
  const before = [{ address: pointer('stack', 32), bytes: 8, value: pointer('elf', 0x20d744) },
    { address: pointer('stack', 40), bytes: 8, value: int(0) }];
  for (const bytes of [1, 2, 4, 8]) {
    const changed = storeCell(before, pointer('stack', 35), bytes, int(1));
    assert.equal(changed.some(c => c.address.offset === 32), false);
  }
  assert.equal(storeCell(before, symbol('may-alias'), 4, int(0)).length, 1);
  assert.equal(storeCell(before, pointer('possibly-same-other-space', 0), 4, int(0)).length, 1);
  assert.equal(storeCell(before, pointer('stack', 0), 4, int(0)).length, 3);
});

test('load epoch changes after stores; distinct mutable reads cannot be equated', () => {
  const b = binary([0xb9400020, 0xb900007f, 0xb9400022, 0xd503201f]);
  const r = tracePath(b, { start: 0x1000, stop: 0x100c, registers: { 1: pointer('maybe-aliased'), 3: symbol('unknown-target') } });
  assert.notDeepEqual(r.registers[0], r.registers[2]);
});

test('positive bounded report relations preserve all full handoff, dataflow and runtime blockers', () => {
  const r = reviewEvidence(fresh());
  for (const value of [r.firstStage.argvAtInitializationProven, r.firstStage.conditionalArgumentRegistersProven,
    r.firstStage.wrapperPreservesX0X1Proven, r.donorDispatch.conditionalArgvCompareAndTransferProven,
    r.cmdline.closureAtReaderCallProven, r.cmdline.kernelReturnSavedInW20Proven,
    r.cmdline.conditionalCompareArgumentsProven, r.cmdline.conditionalZeroStoreThroughCaptureProven,
    r.cmdline.allFourMismatchPathsReachRetWithoutCaptureStore, r.cmdline.conditionalReaderDispatchArgumentsProven,
    r.cmdline.readFileArgumentRegistersProven, r.cmdline.enforcementSuffixRelationReplayed,
    r.cmdline.zeroArgumentFromAssumedStatusAndKernelStateProven]) assert.equal(value, true);
  assert.equal(r.firstStage.wrapperTailTarget, '0x350fe0');
  assert.equal(r.traces.handoff.calls.length, 4);
  assert.deepEqual(r.traces.handoff.memory, []);
  assert.deepEqual(r.traces.setup.memory.find(c => c.address.offset === 0x48).value, pointer('setup-stack', 0x20));
  assert.equal(r.cmdline.zeroArgumentFromCmdlineProven, false);
  for (const key of ['firstStageHandoffProven', 'donorEntryDispatchProven', 'cmdlineToEnforcementArgumentProven',
    'permissiveControlFlowProven', 'permissiveBootValidated', 'readyToPackage', 'readyToFlash', 'deviceBootTested',
    'kernelAndPolicyAcceptanceProven', 'firstStageMountsValidated', 'policyLoadValidated', 'completeRomAssembled', 'installable',
    'namespaceValidated', 'binderDriverIpcTested', 'fullVintfCompatibilityValidated', 'safeBootPathValidated',
    'initExecuted', 'kernelExecuted', 'phonePartitionsWritten', 'currentPhoneSelinuxChanged']) assert.equal(r[key], false);
  assert.equal(r.kernelAndPolicy.historicalNeverallowStatements, 5350);
  assert.equal(r.kernelAndPolicy.historicalConflictChecks, 16); assert.equal(r.kernelAndPolicy.historicalConflictingAllows, 8);
});

test('clobbers and changed stores defeat first-stage initialization and dispatch proofs', () => {
  const x = fresh(); change(x, 'firstStage', 0x265900, 0x52800033); // clobber W19 before STP
  assert.equal(reviewEvidence(x).firstStage.argvAtInitializationProven, false);
  const y = fresh(); change(y, 'firstStage', 0x26590c, 0xf81e03a0); // store X0 instead of NULL
  assert.equal(reviewEvidence(y).firstStage.argvAtInitializationProven, false);
  const z = fresh(); change(z, 'donor', 0x240c8, 0xaa1f03e0); // compare NULL instead of argv[1]
  assert.equal(reviewEvidence(z).donorDispatch.conditionalArgvCompareAndTransferProven, false);
  const w = fresh(); change(w, 'donor', 0x240d0, 0x35000520); // nonzero branch changes dispatch condition
  assert.equal(reviewEvidence(w).donorDispatch.conditionalArgvCompareAndTransferProven, false);
});

test('nearby MOV #1 is insufficient when a clobber reaches status initialization', () => {
  const x = fresh(); change(x, 'donor', 0x72708, 0x52800048); // MOV W8,2 between constant and STR
  assert.equal(reviewEvidence(x).cmdline.closureAtReaderCallProven, false);
  const y = fresh(); change(y, 'donor', 0x72710, 0x91008128); // vtable address point changed from +0x10 to +0x20
  assert.equal(reviewEvidence(y).cmdline.closureAtReaderCallProven, false);
});

test('mismatch target ordering alone cannot prove bypass of the zero store', () => {
  const x = fresh(); change(x, 'donor', 0x75310, 0x35000200); // CBNZ W0 targets 0x75350 instead of epilogue
  assert.equal(reviewEvidence(x).cmdline.allFourMismatchPathsReachRetWithoutCaptureStore, false);
  const y = fresh(); change(y, 'donor', 0x75350, 0xf9400a88); // closure offset is +16 rather than +8
  assert.equal(reviewEvidence(y).cmdline.conditionalZeroStoreThroughCaptureProven, false);
  const z = fresh(); change(z, 'donor', 0x75344, 0xaa1303e1); // compare position becomes an object pointer
  assert.equal(reviewEvidence(z).cmdline.conditionalCompareArgumentsProven, false);
});

test('reader vtable slot and enforcement guard encodings are checked exactly', () => {
  const x = fresh(); change(x, 'donor', 0x9bb6c, 0xf9401d08); // slot +0x38
  assert.equal(reviewEvidence(x).cmdline.conditionalReaderDispatchArgumentsProven, false);
  const y = fresh(); change(y, 'donor', 0x72768, 0x54000101); // B.NE
  assert.equal(reviewEvidence(y).cmdline.enforcementSuffixRelationReplayed, false);
  assert.equal(reviewEvidence(y).cmdline.zeroArgumentFromAssumedStatusAndKernelStateProven, false);
});
