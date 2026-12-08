import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const PIN = Object.freeze({ run: '48082060990', bytes: 473509,
  sha256: '734221083c27de7263ce13dd8efb3e78cbce259f268b64106be80697326e8d9e',
  firstStage: { bytes: 1778624, sha256: '8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f' },
  donor: { bytes: 771760, sha256: '9b3598d47639fdbb37277036450a0be9f715ae0071863c1a32714adc6751a069' } });
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const hex = value => {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('Invalid address; no undefined-to-zero fallback');
  return `0x${value.toString(16)}`;
};
const masked = (word, mask, expected) => ((word & mask) >>> 0) === expected;
const signed = (value, bits) => value >= 2 ** (bits - 1) ? value - 2 ** bits : value;
const integer = value => ({ kind: 'integer', value: BigInt.asUintN(64, BigInt(value)).toString() });
export const pointer = (space, offset = 0) => ({ kind: 'pointer', space, offset });
export const symbol = name => ({ kind: 'symbol', name });
const expression = (op, ...args) => ({ kind: 'expression', op, args });
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const numeric = value => value?.kind === 'integer' ? BigInt(value.value) : null;
const sized = (value, width) => width === 64 ? value : numeric(value) !== null
  ? integer(BigInt.asUintN(width, numeric(value))) : value?.op === `uint${width}` ? value : expression(`uint${width}`, value);
const plus = (value, offset) => value?.kind === 'pointer' ? pointer(value.space, value.offset + offset)
  : numeric(value) !== null ? integer(numeric(value) + BigInt(offset)) : offset === 0 ? value : expression('offset', value, offset);

// Independent narrow decoder. No mnemonic, nearest symbol, or candidate flag is input to semantics.
function logicalImmediate(word, width) {
  const n = (word >>> 22) & 1, r = (word >>> 16) & 63, s = (word >>> 10) & 63;
  const len = 31 - Math.clz32((n << 6) | ((~s) & 63));
  if (len < 1 || (!n && width === 64 && len > 5) || (width === 32 && n)) return null;
  const bits = 2 ** len, levels = bits - 1;
  if (bits > width || (s & levels) === levels) return null;
  const mask = (1n << BigInt(bits)) - 1n, ones = (1n << BigInt((s & levels) + 1)) - 1n;
  const rotate = r & levels;
  const elem = ((ones >> BigInt(rotate)) | (ones << BigInt((bits - rotate) % bits))) & mask;
  let value = 0n;
  for (let bit = 0; bit < width; bit += bits) value |= elem << BigInt(bit);
  return value;
}

export function decodeWord(word, pc) {
  if (!Number.isInteger(word) || word < 0 || word > 0xffffffff || !Number.isSafeInteger(pc) || pc < 0 || pc % 4) {
    throw new Error('Invalid raw instruction word/address');
  }
  const rd = word & 31, rn = (word >>> 5) & 31, rm = (word >>> 16) & 31, width = word >>> 31 ? 64 : 32;
  if (masked(word, 0x9f000000, 0x10000000) || masked(word, 0x9f000000, 0x90000000)) {
    const page = Boolean(word >>> 31), imm = signed(((word >>> 5) & 0x7ffff) * 4 + ((word >>> 29) & 3), 21);
    const address = page ? Math.floor(pc / 4096) * 4096 + imm * 4096 : pc + imm;
    return { op: 'address', rd, valueAddress: address };
  }
  if (masked(word, 0x1f800000, 0x11000000)) {
    const subtract = Boolean(word & 0x40000000), flags = Boolean(word & 0x20000000);
    return { op: flags && rd === 31 ? 'compare-immediate' : 'arithmetic', rd, rn, width, flags, subtract,
      immediate: ((word >>> 10) & 4095) * (word & 0x400000 ? 4096 : 1) };
  }
  for (const [bits, op] of [[0x52800000, 'movz'], [0x12800000, 'movn'], [0x72800000, 'movk']]) {
    if (!masked(word, 0x7f800000, bits)) continue;
    const shift = ((word >>> 21) & 3) * 16;
    return shift >= width ? { op: 'unsupported' } : { op, rd, width, shift, immediate: (word >>> 5) & 65535 };
  }
  if (masked(word, 0x7fe0ffe0, 0x2a0003e0)) return { op: 'move', rd, rn: rm, width };
  if (masked(word, 0x7f800000, 0x32000000) && rn === 31) {
    const immediate = logicalImmediate(word, width);
    if (immediate !== null) return { op: 'movz', rd, width, shift: 0, immediate: immediate.toString() };
  }
  if (masked(word, 0x7f80001f, 0x7200001f)) {
    const immediate = logicalImmediate(word, width);
    if (immediate !== null) return { op: 'test', rn, width, immediate: immediate.toString() };
  }
  if (masked(word, 0x7f800000, 0x53000000) && ((word >>> 22) & 1) === (width === 64 ? 1 : 0)
    && ((word >>> 10) & 63) === width - 1 && ((word >>> 16) & 63) < width) {
    return { op: 'lsr', rd, rn, width, shift: (word >>> 16) & 63 };
  }
  if (masked(word, 0x7fe00c00, 0x1a800000)) return { op: 'csel', rd, rn, rm, width, condition: (word >>> 12) & 15 };
  if (masked(word, 0x7fff0fe0, 0x1a9f07e0) && ((word >>> 12) & 15) < 14) {
    return { op: 'cset', rd, width, condition: ((word >>> 12) & 15) ^ 1 };
  }
  if (masked(word, 0x7fe0fc1f, 0x6b00001f)) return { op: 'compare', rn, rm, width };
  if (masked(word, 0x3b000000, 0x39000000) && !(word & 0x04000000) && ((word >>> 22) & 3) < 2) {
    const bytes = 2 ** (word >>> 30);
    return { op: word & 0x400000 ? 'load' : 'store', rd, rn, bytes, offset: ((word >>> 10) & 4095) * bytes, mode: 'offset' };
  }
  if (masked(word, 0x3b200000, 0x38000000) && !(word & 0x04000000) && ((word >>> 22) & 3) < 2
    && ((word >>> 10) & 3) !== 2) {
    return { op: word & 0x400000 ? 'load' : 'store', rd, rn, bytes: 2 ** (word >>> 30),
      offset: signed((word >>> 12) & 511, 9), mode: ['offset', 'post', null, 'pre'][(word >>> 10) & 3] };
  }
  if (masked(word, 0x3a000000, 0x28000000) && !(word & 0x04000000) && [0, 2].includes(word >>> 30)
    && ((word >>> 23) & 3) !== 0) {
    const bytes = word >>> 30 ? 8 : 4;
    return { op: word & 0x400000 ? 'load-pair' : 'store-pair', rd, rn, rt2: (word >>> 10) & 31, bytes,
      offset: signed((word >>> 15) & 127, 7) * bytes, mode: [null, 'post', 'offset', 'pre'][(word >>> 23) & 3] };
  }
  if (masked(word, 0x7c000000, 0x14000000)) return { op: word >>> 31 ? 'call' : 'branch', target: pc + signed(word & 0x3ffffff, 26) * 4 };
  if (masked(word, 0xff000010, 0x54000000)) return { op: 'conditional', condition: word & 15,
    target: pc + signed((word >>> 5) & 0x7ffff, 19) * 4 };
  if (masked(word, 0x7e000000, 0x34000000)) return { op: 'cb', rn: rd, width, nonzero: Boolean(word & 0x01000000),
    target: pc + signed((word >>> 5) & 0x7ffff, 19) * 4 };
  if (masked(word, 0x7e000000, 0x36000000)) return { op: 'tb', rn: rd,
    bit: ((word >>> 19) & 31) + (word >>> 31 ? 32 : 0), nonzero: Boolean(word & 0x01000000),
    target: pc + signed((word >>> 5) & 0x3fff, 14) * 4 };
  if (masked(word, 0xfffffc1f, 0xd63f0000)) return { op: 'indirect-call', rn };
  if (masked(word, 0xfffffc1f, 0xd61f0000)) return { op: 'indirect-branch', rn };
  if (masked(word, 0xfffffc1f, 0xd65f0000)) return { op: 'return', rn };
  if (masked(word, 0xffe0001f, 0xd4000001)) return { op: 'svc', immediate: (word >>> 5) & 65535 };
  if (word === 0xd53bd056) return { op: 'tls', rd: 22 };
  if (word === 0xd503201f) return { op: 'nop' };
  return { op: 'unsupported' };
}

export function validateFrames(frames) {
  if (!Array.isArray(frames) || frames.length > 16) throw new Error('Frame budget exceeded');
  const at = new Map();
  for (const frame of frames) {
    if (!Number.isSafeInteger(frame.start) || !Number.isSafeInteger(frame.end) || frame.start < 0
      || frame.start % 4 || frame.end % 4 || frame.start >= frame.end || !Array.isArray(frame.words)
      || frame.words.length !== (frame.end - frame.start) / 4 || frame.words.length > 4096) throw new Error('Incomplete/invalid bounded frame');
    if (frame.functionBounds && (!Number.isSafeInteger(frame.functionBounds.start) || !Number.isSafeInteger(frame.functionBounds.end)
      || frame.functionBounds.start % 4 || frame.functionBounds.end % 4 || frame.functionBounds.start > frame.start
      || frame.functionBounds.end < frame.end)) throw new Error('Window outside accepted function bounds');
    for (let i = 0; i < frame.words.length; i++) {
      const address = frame.start + i * 4, word = frame.words[i];
      decodeWord(word, address);
      if (at.has(address)) throw new Error('Overlapping/duplicate function bounds');
      at.set(address, { address, word, frame, ...decodeWord(word, address) });
    }
  }
  return at;
}

export function projectReport(bytes) {
  if (bytes.length !== PIN.bytes || sha256(bytes) !== PIN.sha256) throw new Error('Pinned init report checksum/size differs');
  const report = JSON.parse(bytes);
  if (report.run !== PIN.run) throw new Error('Pinned init report run differs');
  const result = { schema: 1, sourceReport: { run: PIN.run, bytes: PIN.bytes, sha256: PIN.sha256 }, inits: {} };
  const wanted = { firstStage: [[0x2644dc, 0x2658e8, 0x265940], [0x3387c8, 0x3387c8, 0x3387d8]],
    donor: [[0x2405c, 0x2405c, 0x24210], [0x72690, 0x726f0, 0x72788], [0x752c4, 0x752c4, 0x75364],
      [0x9ba24, 0x9ba5c, 0x9ba9c], [0x9ba24, 0x9bb54, 0x9bb74]] };
  for (const name of ['firstStage', 'donor']) {
    const init = report.inits?.[name];
    if (init?.sha256 !== PIN[name].sha256 || init.bytes !== PIN[name].bytes || init.executed !== false) throw new Error('Pinned init identity differs');
    const frames = wanted[name].map(([start, from, end]) => {
      const hits = init.focusedCodeRegions.filter(f => f.start === start);
      if (hits.length !== 1 || !hits[0].complete) throw new Error('Missing/ambiguous complete raw frame');
      const f = hits[0];
      const words = f.instructions.map((line, i) => {
        const m = line.match(/^0x([0-9a-f]+): ([0-9a-f]{8})(?: |$)/);
        if (!m || parseInt(m[1], 16) !== start + i * 4) throw new Error('Invalid raw-word sequence');
        return parseInt(m[2], 16);
      });
      validateFrames([{ start, end: f.end, words }]);
      return { start: from, end, functionBounds: { start, end: f.end },
        boundSource: 'window-within-report-accepted-readelf-FDE', words: words.slice((from - start) / 4, (end - start) / 4) };
    });
    validateFrames(frames);
    result.inits[name] = { bytes: init.bytes, sha256: init.sha256, entry: init.entry, frames,
      strings: init.strings.map(({ marker, addresses }) => ({ marker, addresses })),
      imports: init.pltBindings.filter(x => [0xb1090, 0xb10a0, 0xb12f0, 0xb1760, 0xb2400, 0xb2410].includes(x.address))
        .map(({ address, symbol, got, relocationType }) => ({ address, symbol, got, relocationType })),
      rawSyscallStubAvailable: false };
  }
  return result;
}

// Every call discards all mutable memory and caller-saved facts. ABI preservation is explicit.
// A memory store invalidates every possibly-aliasing cell, including partially overlapping cells.
export function storeCell(memory, address, bytes, value) {
  const disjoint = cell => cell.address?.kind === 'pointer' && address?.kind === 'pointer'
    && cell.address.space === address.space
    && (cell.address.offset + cell.bytes <= address.offset || address.offset + bytes <= cell.address.offset);
  const remaining = memory.filter(disjoint);
  remaining.push({ address, bytes, value });
  return remaining;
}
const readCell = (memory, address, bytes, epoch) => memory.find(c => equal(c.address, address) && c.bytes === bytes)?.value
  ?? expression('load', address, bytes, epoch);
const snapshot = (registers, memory) => ({ registers: Object.fromEntries(registers), memory: structuredClone(memory) });

function evaluateCondition(condition, flags) {
  // AArch64 ConditionHolds treats both AL and NV as true, independently of NZCV.
  if (condition === 14 || condition === 15) return true;
  if (!flags) return null;
  const [left, right, width, subtract] = flags.args, l = numeric(left), r = numeric(right);
  if (l === null || r === null) return null;
  const a = BigInt.asUintN(width, l), b = BigInt.asUintN(width, r);
  const value = BigInt.asUintN(width, flags.op === 'test' ? a & b : subtract ? a - b : a + b);
  const sign = 1n << BigInt(width - 1), n = Boolean(value & sign), z = value === 0n;
  const c = flags.op === 'test' ? false : subtract ? a >= b : a + b >= (1n << BigInt(width));
  const v = flags.op === 'test' ? false : subtract ? Boolean(((a ^ b) & (a ^ value)) & sign)
    : Boolean((~(a ^ b) & (a ^ value)) & sign);
  return [z, !z, c, !c, n, !n, v, !v, c && !z, !c || z, n === v, n !== v, !z && n === v, z || n !== v][condition];
}

export function tracePath(binary, { start, stop = null, registers = {}, memory = [], branches = {}, maxSteps = 256 } = {}) {
  const at = validateFrames(binary.frames), frame = at.get(start)?.frame;
  if (!frame || !Number.isInteger(maxSteps) || maxSteps < 1 || maxSteps > 4096) throw new Error('Invalid trace entry/budget');
  if (stop !== null && at.get(stop)?.frame !== frame) throw new Error('Trace boundary outside the complete code window');
  const regs = new Map(Object.entries(registers).map(([r, v]) => [Number(r), v]));
  const initial = snapshot(regs, memory), steps = [], calls = [], stores = [], predicates = [];
  let pc = start, epoch = 0, flags = null;
  const visited = new Set();
  const get = (r, width = 64, sp = false) => sized(r === 31 && !sp ? integer(0) : regs.get(r) ?? symbol(`unknown-x${r}@epoch${epoch}`), width);
  const put = (r, value, width = 64, sp = false) => { if (r !== 31 || sp) regs.set(r, sized(value, width)); };
  const finish = (status, reason = null) => ({ status, reason, start, stop: pc, frame: { start: frame.start, end: frame.end },
    initial, ...snapshot(regs, memory), steps, calls, stores, predicates,
    assumptions: ['Execution enters at the stated trace start with its supplied symbolic inputs.',
      'A returning call obeys AAPCS64 callee-saved register/SP preservation; every call erases mutable memory facts.',
      'Branch outcomes listed as predicates are assumptions unless concrete operands determine them.'],
    actualElfEntryReachabilityProven: false, unknownIndirectEntriesExcluded: false });
  while (steps.length < maxSteps) {
    if (pc === stop) return finish('reached-boundary');
    if (visited.has(pc)) return finish('blocked', 'A repeated instruction needs a loop invariant; one trace cannot prove iteration semantics');
    visited.add(pc);
    const ins = at.get(pc);
    if (!ins || ins.frame !== frame) return finish('blocked', 'Instruction/fallthrough/branch leaves the validated function bounds');
    const { op, rd, rn, width } = ins;
    steps.push({ address: hex(pc), rawWord: ins.word.toString(16).padStart(8, '0'), op });
    if (op === 'unsupported') return finish('blocked', 'Unsupported raw encoding discards the proof path');
    if (op === 'address') {
      if (!Number.isSafeInteger(ins.valueAddress) || ins.valueAddress < 0) return finish('blocked', 'Unsafe PC-relative address');
      put(rd, pointer('elf', ins.valueAddress));
    } else if (op === 'move') put(rd, get(rn, width), width);
    else if (['movz', 'movn', 'movk'].includes(op)) {
      const immediate = BigInt(ins.immediate) << BigInt(ins.shift);
      const old = numeric(get(rd, width));
      if (op === 'movk' && old === null) put(rd, expression('movk', get(rd, width), ins.immediate, ins.shift), width);
      else put(rd, integer(BigInt.asUintN(width, op === 'movn' ? ~immediate
        : op === 'movk' ? (old & ~(65535n << BigInt(ins.shift))) | immediate : immediate)), width);
    } else if (op === 'arithmetic') {
      const input = get(rn, width, true), value = plus(input, ins.subtract ? -ins.immediate : ins.immediate);
      put(rd, value, width, !ins.flags);
      if (ins.flags) flags = expression('compare', input, integer(ins.immediate), width, ins.subtract);
    } else if (op === 'compare-immediate') flags = expression('compare', get(rn, width, true), integer(ins.immediate), width, ins.subtract);
    else if (op === 'compare') flags = expression('compare', get(rn, width), get(ins.rm, width), width, true);
    else if (op === 'test') flags = expression('test', get(rn, width), integer(ins.immediate), width);
    else if (op === 'lsr') put(rd, numeric(get(rn, width)) !== null ? integer(numeric(get(rn, width)) >> BigInt(ins.shift))
      : expression('lsr', get(rn, width), ins.shift), width);
    else if (op === 'csel') {
      if (!flags && ins.condition < 14) return finish('blocked', 'CSEL flags have no definition');
      const choice = evaluateCondition(ins.condition, flags);
      put(rd, choice === null ? expression('select-condition', ins.condition, flags, get(rn, width), get(ins.rm, width))
        : choice ? get(rn, width) : get(ins.rm, width), width);
    } else if (op === 'cset') {
      if (!flags) return finish('blocked', 'CSET flags have no definition');
      const choice = evaluateCondition(ins.condition, flags);
      put(rd, choice === null ? expression('condition-boolean', ins.condition, flags) : integer(choice ? 1 : 0), width);
    } else if (['load', 'store', 'load-pair', 'store-pair'].includes(op)) {
      const base = get(rn, 64, true), address = plus(base, ins.mode === 'post' ? 0 : ins.offset);
      if (ins.mode !== 'offset' && (rn === rd || rn === ins.rt2)) return finish('blocked', 'Constrained-unpredictable base/writeback overlap');
      const pair = op.endsWith('pair'), load = op.startsWith('load');
      if (pair && load && rd === ins.rt2) return finish('blocked', 'Constrained-unpredictable duplicate LDP destination');
      for (let index = 0; index < (pair ? 2 : 1); index++) {
        const reg = index ? ins.rt2 : rd, location = plus(address, index * ins.bytes);
        if (load) put(reg, readCell(memory, location, ins.bytes, epoch), ins.bytes === 8 ? 64 : 32);
        else {
          const value = sized(get(reg, ins.bytes === 8 ? 64 : 32), ins.bytes * 8);
          memory = storeCell(memory, location, ins.bytes, value);
          stores.push({ address: hex(pc), location, bytes: ins.bytes, value });
          epoch++;
        }
      }
      if (ins.mode !== 'offset') put(rn, plus(base, ins.offset), 64, true);
    } else if (op === 'tls') put(rd, symbol('TPIDR_EL0'));
    else if (op === 'call' || op === 'indirect-call') {
      const binding = op === 'call' ? binary.imports?.find(x => x.address === ins.target) : null;
      calls.push({ address: hex(pc), target: op === 'call' ? hex(ins.target) : get(rn),
        import: binding ?? null, arguments: [0, 1, 2, 3, 4].map(r => get(r)),
        memoryFactsInvalidated: memory.length, assumption: 'call-returns-obeying-AAPCS64' });
      for (let r = 0; r <= 18; r++) regs.delete(r);
      regs.delete(30); memory = []; epoch++; flags = null;
      put(0, symbol(`return@${hex(pc)}`));
    } else if (op === 'conditional' || op === 'cb' || op === 'tb') {
      const taken = branches[hex(pc)];
      if (typeof taken !== 'boolean') return finish('blocked', 'Branch predicate was not supplied; no assumed fallthrough');
      if (op === 'conditional' && ins.condition < 14 && !flags) return finish('blocked', 'Branch flags have no definition');
      const condition = op === 'conditional' ? expression('condition', ins.condition, flags)
        : op === 'cb' ? expression(ins.nonzero ? 'nonzero' : 'zero', get(rn, width))
          : expression(ins.nonzero ? 'bit-set' : 'bit-clear', get(rn), ins.bit);
      const concrete = op === 'conditional' ? evaluateCondition(ins.condition, flags) : op === 'cb' && numeric(get(rn, width)) !== null
        ? (numeric(get(rn, width)) !== 0n) === ins.nonzero : op === 'tb' && numeric(get(rn)) !== null
          ? Boolean((numeric(get(rn)) >> BigInt(ins.bit)) & 1n) === ins.nonzero : null;
      if (concrete !== null && concrete !== taken) return finish('blocked', 'Supplied branch contradicts its architectural condition');
      const next = taken ? ins.target : pc + 4;
      predicates.push({ address: hex(pc), condition, taken, successor: hex(next), concreteValidated: concrete !== null });
      pc = next; continue;
    } else if (op === 'branch') { pc = ins.target; continue; }
    else if (op === 'return') return finish('return-instruction-reached', 'The RET target and actual return are not proved');
    else if (op === 'svc') return finish('blocked', 'SVC is only an observation; no ROM/kernel operation is performed');
    else if (op === 'indirect-branch') return finish('blocked', 'Indirect branch target is not proved');
    pc += 4;
  }
  return finish('blocked', 'Trace instruction budget exceeded');
}

const reg = (trace, number) => trace.registers[number];
const boundary = trace => trace.status === 'reached-boundary';
const expectedPointer = (value, space, offset) => equal(value, pointer(space, offset));
const memoryIs = (trace, space, offset, bytes, value) => trace.memory.some(c => c.bytes === bytes
  && expectedPointer(c.address, space, offset) && equal(c.value, value));
const marker = (binary, text, address) => binary.strings.some(s => s.marker === text && s.addresses.includes(hex(address)));

export function reviewEvidence(evidence) {
  const first = evidence.inits.firstStage, donor = evidence.inits.donor;
  const firstAt = validateFrames(first.frames), donorAt = validateFrames(donor.frames);
  const rawPattern = (at, rows) => rows.every(([address, expected]) =>
    Object.entries(expected).every(([key, value]) => at.get(address)?.[key] === value));
  const handoff = tracePath(first, { start: 0x2658e8, stop: 0x26593c,
    registers: { 29: pointer('first-stage-frame'), 31: pointer('first-stage-stack') } });
  const initialized = tracePath(first, { start: 0x2658e8, stop: 0x265910,
    registers: { 29: pointer('first-stage-frame'), 31: pointer('first-stage-stack') } });
  const wrapper = tracePath(first, { start: 0x3387c8, stop: 0x3387d4,
    registers: { 0: symbol('handoff-path'), 1: symbol('handoff-argv') } });
  const dispatch = tracePath(donor, { start: 0x2405c, stop: 0x24178,
    registers: { 0: symbol('entry-argc'), 1: pointer('entry-argv'), 31: pointer('donor-stack') },
    branches: { '0x2409c': false, '0x240a4': false, '0x240bc': false, '0x240d0': true } });
  const setup = tracePath(donor, { start: 0x726f0, stop: 0x72724, registers: { 31: pointer('setup-stack') } });
  const callbackRegisters = { 0: pointer('callback-object'), 1: pointer('key-object'), 2: pointer('value-object'), 31: pointer('callback-stack') };
  const callback = tracePath(donor, { start: 0x752c4, stop: 0x75358, registers: callbackRegisters,
    branches: { '0x752e8': false, '0x75310': false, '0x7532c': false, '0x7534c': false } });
  const mismatchPaths = [0x752e8, 0x75310, 0x7532c, 0x7534c].map(address => {
    const branches = Object.fromEntries([0x752e8, 0x75310, 0x7532c, 0x7534c].filter(x => x <= address).map(x => [hex(x), x === address]));
    return tracePath(donor, { start: 0x752c4, registers: callbackRegisters, branches });
  });
  const readerDispatch = tracePath(donor, { start: 0x9bb54, stop: 0x9bb70,
    registers: { 19: pointer('setup-stack', 0x40), 21: pointer('parsed-pair'), 31: pointer('reader-stack') }, memory: setup.memory,
    branches: { '0x9bb58': false } });
  const reload = tracePath(donor, { start: 0x72750, stop: 0x72774,
    registers: { 20: symbol('kernel-state'), 31: pointer('setup-stack') }, branches: { '0x72768': false } });
  const zeroSuffix = tracePath(donor, { start: 0x72750, stop: 0x72774,
    registers: { 20: integer(1), 31: pointer('setup-stack') },
    memory: [{ address: pointer('setup-stack', 0x20), bytes: 4, value: integer(0) }], branches: { '0x72768': false } });
  const readFileArgs = tracePath(donor, { start: 0x9ba5c, stop: 0x9ba98, registers: { 31: pointer('reader-stack') } });
  const compare = callback.calls.filter(c => c.import?.address === 0xb12f0);
  const compareContract = '_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareEmmPKcm';
  const strcmp = dispatch.calls.find(c => c.address === '0x240cc');
  const result = {
    schema: 1, status: 'bounded-static-relations-with-explicit-barriers', sourceReport: evidence.sourceReport,
    evidenceMeaning: 'Raw words replayed from the authenticated small report; original ELF bytes and omitted code are not locally available.',
    reportWordsReplayed: true, originalElfBytesLocallyRechecked: false,
    importBindingMeaning: 'Historical report relocation/PLT assertions; raw PLT/GOT/relocation data must be rechecked by the hosted diagnostic.',
    firstStage: {
      argvAtInitializationProven: boundary(initialized) && marker(first, '/system/bin/init', 0x20d744) && marker(first, 'selinux_setup', 0x20454c)
        && memoryIs(initialized, 'first-stage-frame', -48, 8, pointer('elf', 0x20d744))
        && memoryIs(initialized, 'first-stage-frame', -40, 8, pointer('elf', 0x20454c))
        && memoryIs(initialized, 'first-stage-frame', -32, 8, integer(0)),
      conditionalArgumentRegistersProven: boundary(handoff) && firstAt.get(0x26593c)?.op === 'call'
        && firstAt.get(0x26593c)?.target === 0x3387c8 && expectedPointer(reg(handoff, 0), 'elf', 0x20d744)
        && expectedPointer(reg(handoff, 1), 'first-stage-frame', -48),
      argvMemorySurvivesInterveningCallsProven: false,
      wrapperPreservesX0X1Proven: boundary(wrapper) && equal(reg(wrapper, 0), symbol('handoff-path'))
        && equal(reg(wrapper, 1), symbol('handoff-argv')),
      wrapperTailTarget: (() => { const row = validateFrames(first.frames).get(0x3387d4); return row?.op === 'branch' ? hex(row.target) : null; })(),
      execveSyscallRawEncodingProven: false, environmentPointerIdentityProven: false,
      firstStageHandoffProven: false,
      blockers: ['Four calls after the array stores erase mutable-memory facts: 0x265910, 0x26591c, 0x265928, 0x265930.',
        'Wrapper loads x2 through 0x3a39f0; relocation/target storage and environment identity are absent.',
        'Tail branch targets 0x350fe0, whose MOV/SVC are only textual context in the historical report.',
        'Actual ELF entry, mount success, switch-root and reachability of the trace start are unproved.'] },
    donorDispatch: {
      conditionalArgvCompareAndTransferProven: boundary(dispatch) && expectedPointer(reg(dispatch, 0), 'entry-argv', 0)
        && strcmp?.import?.symbol === 'strcmp' && expectedPointer(strcmp.arguments[1], 'elf', 0xd2c3)
        && equal(strcmp.arguments[0], reg(dispatch, 21)) && marker(donor, 'selinux_setup', 0xd2c3)
        && rawPattern(donorAt, [[0x240a4, { op: 'conditional', condition: 11, target: 0x240e8 }],
          [0x240d0, { op: 'cb', rn: 0, width: 32, nonzero: false, target: 0x24174 }],
          [0x24178, { op: 'call', target: 0x72690 }]]),
      condition: 'Entering FDE 0x2405c, earlier basename/subcontext compares return nonzero, signed argc >= 2, and the setup strcmp returns zero.',
      transferTarget: '0x72690', actualEntry: donor.entry, actualElfEntryToFdeProven: false,
      strcmpLibrarySemanticsIndependentlyProven: false, donorEntryDispatchProven: false },
    cmdline: {
      closureAtReaderCallProven: boundary(setup) && donorAt.get(0x72724)?.op === 'call'
        && donorAt.get(0x72724)?.target === 0x9ba24 && expectedPointer(reg(setup, 1), 'setup-stack', 0x40)
        && equal(reg(setup, 0), integer(0)) && memoryIs(setup, 'setup-stack', 0x20, 4, integer(1))
        && memoryIs(setup, 'setup-stack', 0x40, 8, pointer('elf', 0xb5220))
        && memoryIs(setup, 'setup-stack', 0x48, 8, pointer('setup-stack', 0x20))
        && memoryIs(setup, 'setup-stack', 0x60, 8, pointer('setup-stack', 0x40)),
      kernelReturnSavedInW20Proven: boundary(setup) && setup.calls[0]?.import?.symbol === 'security_getenforce'
        && equal(reg(setup, 20), sized(symbol('return@0x726f0'), 32)),
      conditionalCompareArgumentsProven: boundary(callback) && marker(donor, 'androidboot.selinux', 0x13be1)
        && marker(donor, 'permissive', 0xfb8a) && compare.length === 2 && compare.every(c => c.import?.symbol === compareContract)
        && expectedPointer(compare[0].arguments[0], 'key-object', 0) && expectedPointer(compare[1].arguments[0], 'value-object', 0)
        && compare.every(c => equal(c.arguments[1], integer(0)) && equal(c.arguments[2], integer(-1)))
        && expectedPointer(compare[0].arguments[3], 'elf', 0x13be1) && equal(compare[0].arguments[4], integer(19))
        && expectedPointer(compare[1].arguments[3], 'elf', 0xfb8a) && equal(compare[1].arguments[4], integer(10)),
      conditionalZeroStoreThroughCaptureProven: boundary(callback) && callback.stores.some(s => s.address === '0x75354'
        && s.location.op === 'load' && equal(s.location.args[0], pointer('callback-object', 8))
        && s.location.args[1] === 8 && equal(s.value, integer(0)) && s.bytes === 4),
      allFourMismatchPathsReachRetWithoutCaptureStore: mismatchPaths.every(t => t.status === 'return-instruction-reached'
        && !t.stores.some(s => s.address === '0x75354')),
      conditionalReaderDispatchArgumentsProven: boundary(readerDispatch) && expectedPointer(reg(readerDispatch, 0), 'setup-stack', 0x40)
        && expectedPointer(reg(readerDispatch, 1), 'parsed-pair', 0) && expectedPointer(reg(readerDispatch, 2), 'parsed-pair', 0x18)
        && equal(reg(readerDispatch, 8), expression('load', pointer('elf', 0xb5250), 8, 0)),
      readFileArgumentRegistersProven: boundary(readFileArgs) && expectedPointer(reg(readFileArgs, 0), 'reader-stack', 0x38)
        && expectedPointer(reg(readFileArgs, 1), 'reader-stack', 0x50) && equal(reg(readFileArgs, 2), integer(0)),
      callbackVtableSlot: '0xb5250', callbackTargetRelocationPresentInSmallReport: false,
      readOnlyStringBytesLocallyRechecked: false, cppStringLayoutAndLibrarySemanticsProven: false,
      readerAndDestructorNoClobberProven: false,
      enforcementSuffixRelationReplayed: boundary(reload) && rawPattern(donorAt, [
        [0x72750, { op: 'load', rd: 23, rn: 31, bytes: 4, offset: 32 }],
        [0x72754, { op: 'compare-immediate', rn: 20, width: 32, immediate: 1 }],
        [0x72758, { op: 'cset', rd: 8, width: 32, condition: 0 }],
        [0x7275c, { op: 'compare-immediate', rn: 23, width: 32, immediate: 1 }],
        [0x72760, { op: 'cset', rd: 9, width: 32, condition: 0 }],
        [0x72764, { op: 'compare', rn: 8, rm: 9, width: 32 }],
        [0x72768, { op: 'conditional', condition: 0, target: 0x72788 }],
        [0x7276c, { op: 'compare-immediate', rn: 23, width: 32, immediate: 1 }],
        [0x72770, { op: 'cset', rd: 0, width: 32, condition: 0 }],
        [0x72774, { op: 'call', target: 0xb2410 }]]),
      zeroArgumentFromAssumedStatusAndKernelStateProven: boundary(zeroSuffix) && equal(reg(zeroSuffix, 0), integer(0)),
      argumentRelation: 'w0 = (uint32(load32(setup_sp+0x20)) == 1) ? 1 : 0; branch 0x72768 skips call when (w20==1)==(w23==1).',
      zeroArgumentFromCmdlineProven: false,
      blockers: ['Vtable slot 0xb5250 has no raw relocation/pointer in the small report.',
        'Reader dispatch replay is conditional on setup memory surviving ReadFileToString, split helpers and parser calls.',
        'Reader call 0x72724 and indirect destructor 0x7274c may clobber captured status; no summaries prove otherwise.',
        'Length/tag checks and compare arguments are machine relations; C++ string layout, parser semantics and imported compare behavior are separate obligations.',
        'The reload cannot reuse the pre-reader initial value or a callback write across unproved calls.'] },
    kernelAndPolicy: { configSuggestsUserspaceToggleOnly: true, kernelImplementationMatched: false,
      policyLoadValidated: false, permissionAndReturnSuccessProven: false, kernelAndPolicyAcceptanceProven: false,
      historicalNeverallowStatements: 5350, historicalConflictChecks: 16, historicalConflictingAllows: 8 },
    traces: { initialized, handoff, wrapper, dispatch, setup, callback, mismatchPaths, readerDispatch, reload, zeroSuffix, readFileArgs },
    firstStageHandoffProven: false, donorEntryDispatchProven: false, cmdlineToEnforcementArgumentProven: false,
    kernelAndPolicyAcceptanceProven: false, firstStageMountsValidated: false, policyLoadValidated: false,
    completeRomAssembled: false, installable: false, namespaceValidated: false,
    binderDriverIpcTested: false, fullVintfCompatibilityValidated: false, safeBootPathValidated: false,
    permissiveControlFlowProven: false, permissiveBootValidated: false, readyToPackage: false, readyToFlash: false,
    deviceBootTested: false, initExecuted: false, kernelExecuted: false, phonePartitionsWritten: false, currentPhoneSelinuxChanged: false,
  };
  return result;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.length !== 4 || process.argv[2] !== 'review') throw new Error('Usage: node scripts/init-handoff-proof.mjs review PINNED_SMALL_REPORT');
    const filename = process.argv[3], info = fs.lstatSync(filename);
    if (!info.isFile() || info.isSymbolicLink() || info.size !== PIN.bytes) throw new Error('Expected the pinned small regular report');
    console.log(JSON.stringify(reviewEvidence(projectReport(fs.readFileSync(filename))), null, 2));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
