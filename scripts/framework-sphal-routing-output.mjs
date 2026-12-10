import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { types } from 'node:util';
import { gzipSync } from 'node:zlib';

const MiB = 1024 * 1024;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
export const SELECTED_ELF_INVENTORY = 'selected-elf-inventory.json.gz';
export const OUTPUT_LIMITS = Object.freeze({ normalFiles: 2048, normalBytes: 512 * MiB, rawEvidenceBytes: 512 * MiB,
  readFiles: 4096, readBytes: 4 * 1024 * MiB, fileBytes: 128 * MiB,
  finalFiles: 16, finalBytes: 12 * MiB, finalFileBytes: 2 * MiB, diagnosticBytes: 64 * 1024,
  diagnosticFiles: 4, diagnosticTotalBytes: 128 * 1024,
  diskHeadroom: 16 * MiB, diagnosticCount: 128 });

export function outputError(error, cap = 300) {
  // Do not invoke a foreign message getter, toString, or Symbol.toPrimitive.
  try {
    if (typeof error === 'string') return error.slice(0, cap);
    const descriptor = error && Object.getOwnPropertyDescriptor(error, 'message');
    if (descriptor && typeof descriptor.value === 'string') return descriptor.value.slice(0, cap);
  } catch {}
  return '<unprintable error; no foreign diagnostic code was invoked>';
}
function identity(stat) {
  return { dev: stat.dev, ino: stat.ino, mode: stat.mode, uid: stat.uid, gid: stat.gid };
}
function same(a, b) { return a && b && Object.keys(a).every(key => a[key] === b[key]); }
function ordinary(stat, uid) { return stat?.isFile() && !stat.isSymbolicLink() && stat.nlink === 1 && stat.uid === uid; }
function basename(name) {
  if (typeof name !== 'string' || name.length > 180 || !(name === '__properties__' || /^[A-Za-z0-9][A-Za-z0-9_.+-]*$/.test(name)) || name.includes('..')) throw new Error('Confined flat output basename required');
  return name;
}
function ancestors(directory) {
  if (!path.isAbsolute(directory) || path.normalize(directory) !== directory) throw new Error('Absolute normalized output directory required');
  const result = []; let current = path.parse(directory).root;
  for (const component of directory.slice(current.length).split('/').filter(Boolean)) {
    current = path.join(current, component); const stat = fs.lstatSync(current);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Output directory ancestor is an alias or non-directory');
    result.push({ path: current, identity: identity(stat) });
  }
  if (fs.realpathSync(directory) !== directory) throw new Error('Canonical output directory required');
  return result;
}
export class OutputBudget {
  constructor(limits = {}) {
    for (const [key, value] of Object.entries(limits)) if (!Object.hasOwn(OUTPUT_LIMITS, key) || !Number.isSafeInteger(value)
      || value < 0 || value > OUTPUT_LIMITS[key]) throw new Error('Fixture output budgets may only lower known limits');
    this.limits = Object.freeze({ ...OUTPUT_LIMITS, ...limits });
    for (const value of Object.values(this.limits)) if (!Number.isSafeInteger(value) || value < 0) throw new Error('Nonnegative integer output budgets required');
    this.normalFiles = this.normalBytes = this.finalFiles = this.finalBytes = this.rawBytes = this.readFiles = this.readBytes = 0;
    this.diagnosticFiles = this.diagnosticBytes = 0;
    this.reservations = new WeakMap();
  }
  category(category) {
    if (category === 'normal') return { files: 'normalFiles', bytes: 'normalBytes', total: this.limits.normalBytes, cap: this.limits.fileBytes };
    if (category === 'final') return { files: 'finalFiles', bytes: 'finalBytes', total: this.limits.finalBytes, cap: this.limits.finalFileBytes };
    if (category === 'diagnostic') return { files: 'diagnosticFiles', bytes: 'diagnosticBytes', total: this.limits.diagnosticTotalBytes, cap: this.limits.diagnosticBytes };
    throw new Error('Known output budget category required');
  }
  check(bytes, category = 'normal', files = 1) {
    if (!Number.isSafeInteger(bytes) || bytes < 0 || !Number.isSafeInteger(files) || files < 0) throw new Error('Bounded byte/count request required');
    const row = this.category(category);
    if (bytes > row.cap || this[row.bytes] + bytes > row.total || this[row.files] + files > this.limits[row.files]) throw new Error(`${category} output byte/count budget exhausted`);
  }
  consume(bytes, category = 'normal', reservation) {
    if (reservation) {
      const record = this.reservations.get(reservation);
      if (!record || record.used || record.category !== category || !Number.isSafeInteger(bytes) || bytes < 0 || bytes > record.maximum) throw new Error('Unused matching output reservation required');
      record.used = true; return;
    }
    this.check(bytes, category);
    const row = this.category(category); this[row.files]++; this[row.bytes] += bytes;
  }
  reserve(maximum, category = 'final') {
    if (!Number.isSafeInteger(maximum) || maximum < 1) throw new Error('Positive bounded serialization reservation required');
    const row = this.category(category), cap = Math.min(maximum, row.cap, row.total - this[row.bytes]);
    this.check(Math.max(1, cap), category);
    // Charge the full cap before visiting data, including failed serializations
    // and pair rerenders. Unused capacity is never recycled into another attempt.
    this.consume(cap, category);
    const token = Object.freeze({ category, maximum: cap });
    this.reservations.set(token, { category, maximum: cap, used: false }); return token;
  }
  checkReservation(reservation, bytes, category) {
    const row = this.reservations.get(reservation);
    if (!row || row.used || row.category !== category || bytes > row.maximum) throw new Error('Unused matching output reservation required');
  }
  beforeRead(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > this.limits.fileBytes || this.readFiles + 1 > this.limits.readFiles
      || this.readBytes + bytes > this.limits.readBytes) throw new Error('Bounded inspection read budget exhausted');
    this.readFiles++; this.readBytes += bytes;
  }
  raw(bytes) {
    this.checkRaw(bytes);
    this.rawBytes += bytes;
  }
  checkRaw(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 0 || this.rawBytes + bytes > this.limits.rawEvidenceBytes) throw new Error('Aggregate uncompressed evidence budget exhausted');
  }
  snapshot() { return { normalFiles: this.normalFiles, normalBytes: this.normalBytes, finalFiles: this.finalFiles, finalBytes: this.finalBytes,
    diagnosticFiles: this.diagnosticFiles, diagnosticBytes: this.diagnosticBytes,
    rawBytes: this.rawBytes, readFiles: this.readFiles, readBytes: this.readBytes, limits: { ...this.limits } }; }
}
// Plain data only: no toJSON, getters, proxies or foreign coercion. Byte, node
// and depth limits apply while emitting small chunks, before a full text exists.
export function boundedJsonBytes(value, maximum, { pretty = false, elfTableReference = null } = {}) {
  if (!Number.isSafeInteger(maximum) || maximum < 1) throw new Error('Positive bounded JSON byte cap required');
  if (elfTableReference !== null && elfTableReference !== SELECTED_ELF_INVENTORY) {
    throw new Error('Exact selected ELF inventory reference required');
  }
  const chunks = [], active = new WeakSet(); let bytes = 0, visits = 0;
  // The selected ELF catalogs contain more than a million field/value visits
  // while remaining inside the existing per-file byte ceiling. Keep a finite
  // traversal ceiling proportional to that byte allowance, including failures.
  const nodeLimit = Math.min(16 * 1024 * 1024, maximum);
  const write = text => {
    const size = Buffer.byteLength(text);
    if (bytes + size > maximum) throw new Error('JSON serialization exceeded bounded bytes');
    bytes += size; chunks.push(text);
  };
  const quote = text => {
    if (text.length + 2 > maximum - bytes) throw new Error('JSON string exceeds bounded bytes before escaping');
    write('"'); let chunk = '';
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i), char = text[i];
      if (char === '"' || char === '\\') chunk += `\\${char}`;
      else if (code < 32 || code >= 0xd800 && code <= 0xdfff) {
        if (code >= 0xd800 && code <= 0xdbff && text.charCodeAt(i + 1) >= 0xdc00 && text.charCodeAt(i + 1) <= 0xdfff) chunk += char + text[++i];
        else chunk += `\\u${code.toString(16).padStart(4, '0')}`;
      } else chunk += char;
      if (chunk.length >= 1024) { write(chunk); chunk = ''; }
    }
    if (chunk) write(chunk); write('"');
  };
  const newline = depth => { if (pretty) write(`\n${'  '.repeat(depth)}`); };
  const omitted = item => ['undefined', 'function', 'symbol'].includes(typeof item);
  const visit = (item, depth) => {
    if (++visits > nodeLimit || depth > 64) throw new Error('JSON serialization exceeded bounded nodes/depth');
    if (item === null || omitted(item)) { write('null'); return; }
    if (typeof item === 'string') { quote(item); return; }
    if (typeof item === 'boolean' || typeof item === 'number') { write(Number.isFinite(item) || typeof item === 'boolean' ? String(item) : 'null'); return; }
    if (typeof item !== 'object' || types.isProxy(item)) throw new Error('Bounded JSON requires plain data');
    const array = Array.isArray(item), proto = Object.getPrototypeOf(item);
    if (!array && proto !== null && proto !== Object.prototype || active.has(item)) throw new Error('Bounded JSON requires acyclic plain data');
    active.add(item); write(array ? '[' : '{'); let count = 0;
    const elfFields = ['needed', 'searchPaths', 'programHeaders', 'imports', 'exports', 'symbols', 'versionNeeds', 'versionDefinitions', 'runpath'];
    const field = key => { const descriptor = Object.getOwnPropertyDescriptor(item, key); return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined; };
    const elfIdentity = elfTableReference !== null && !array && !Object.hasOwn(item, 'elfTablesEvidence')
      && typeof field('path') === 'string' && /^\/(?:system|system_ext|vendor|odm|apex)\//.test(field('path'))
      && typeof field('sha256') === 'string' && /^[a-f0-9]{64}$/.test(field('sha256'))
      && typeof field('abi') === 'string' && /^(?:ELF32-machine40|ELF64-machine183)$/.test(field('abi'))
      && typeof field('soname') === 'string' && elfFields.every(key => Array.isArray(field(key)));
    const member = (name, descriptor) => {
      if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new Error('Bounded JSON refuses accessor properties');
      if (!array && omitted(descriptor.value)) return;
      if (!array && elfIdentity && elfFields.includes(name)) return;
      if (count++) write(','); newline(depth + 1);
      if (!array) { quote(name); write(pretty ? ': ' : ':'); }
      visit(descriptor.value, depth + 1);
    };
    if (array) {
      const length = Object.getOwnPropertyDescriptor(item, 'length').value;
      if (length > nodeLimit - visits) throw new Error('JSON array exceeds bounded nodes before inspection');
      for (let i = 0; i < length; i++) member(String(i), Object.getOwnPropertyDescriptor(item, String(i)) ?? { value: null });
    } else for (const name in item) {
      if (!Object.hasOwn(item, name)) continue;
      if (++visits > nodeLimit) throw new Error('JSON object exceeds bounded nodes');
      member(name, Object.getOwnPropertyDescriptor(item, name));
    }
    if (elfIdentity) {
      if (count++) write(','); newline(depth + 1); quote('elfTablesEvidence'); write(pretty ? ': ' : ':');
      visit({ filename: elfTableReference, path: field('path'), sha256: field('sha256'), abi: field('abi'), soname: field('soname'), fields: elfFields,
        availability: 'see-final-report.inventory.evidence.status' }, depth + 1);
    }
    if (count) newline(depth); write(array ? ']' : '}'); active.delete(item);
  };
  visit(value, 0); return Buffer.from(chunks.join(''));
}
export function boundedEvidenceBytes(value, budget, maximum = budget.limits.fileBytes, { elfTableReference = null } = {}) {
  budget.check(1); budget.checkRaw(1);
  const cap = Math.min(maximum, budget.limits.rawEvidenceBytes - budget.rawBytes, budget.limits.normalBytes - budget.normalBytes);
  if (cap < 1) throw new Error('Evidence serialization budget exhausted before inspection');
  if (typeof value === 'string' && (value.length > cap || Buffer.byteLength(value) > cap)) throw new Error('Evidence byte cap exceeded');
  const bytes = typeof value === 'string' ? Buffer.from(value) : boundedJsonBytes(value, cap, { elfTableReference });
  budget.raw(bytes.length); return bytes;
}

function unavailableInventory(evidence, error) {
  for (const key of ['bytes', 'sha256', 'compressedBytes', 'compressedSha256', 'keptOnGitHub']) delete evidence[key];
  Object.assign(evidence, { filename: SELECTED_ELF_INVENTORY, status: 'unavailable', reason: outputError(error) });
}
export function verifySelectedElfInventory(output, evidence) {
  try {
    if (evidence.filename !== SELECTED_ELF_INVENTORY || evidence.status !== 'available') throw new Error('Selected ELF inventory availability is unconfirmed');
    const receipt = output.receipts.get(SELECTED_ELF_INVENTORY);
    if (!receipt || receipt.bytes !== evidence.compressedBytes || receipt.sha256 !== evidence.compressedSha256) throw new Error('Selected ELF inventory commit receipt differs');
    output.readExact(SELECTED_ELF_INVENTORY, receipt);
  } catch (error) { unavailableInventory(evidence, error); throw error; }
  return evidence;
}
export function persistSelectedElfInventory(inventories, output, { boundary = () => {} } = {}) {
  const evidence = { filename: SELECTED_ELF_INVENTORY, status: 'unavailable', reason: 'Selected ELF inventory persistence is unconfirmed' }, failures = [];
  let bytes, compressed;
  try {
    boundary();
    // This catalog always retains the full arrays; only closure copies project them.
    bytes = boundedEvidenceBytes(inventories, output.budget);
    output.budget.check(bytes.length + 1024); boundary(bytes.length + 1024);
    compressed = gzipSync(bytes);
    output.write(SELECTED_ELF_INVENTORY, compressed, { maximum: OUTPUT_LIMITS.fileBytes });
  } catch (error) { failures.push(new Error(`Selected ELF inventory persistence: ${outputError(error)}`)); unavailableInventory(evidence, error); }
  if (compressed) try {
    // A writer can commit and then throw. Re-read only the exact owned receipt;
    // keep the writer failure sticky even when its retained bytes are recoverable.
    output.verify(SELECTED_ELF_INVENTORY, compressed);
    Object.assign(evidence, { status: 'available', bytes: bytes.length, sha256: hash(bytes), compressedBytes: compressed.length,
      compressedSha256: hash(compressed), keptOnGitHub: true });
    delete evidence.reason;
  } catch (error) { failures.push(new Error(`Selected ELF inventory retained verification: ${outputError(error)}`)); unavailableInventory(evidence, error); }
  return { evidence, failures };
}

// All actual file operations use an open directory descriptor. The published
// path and every ancestor are revalidated as well; changing a parent cannot
// redirect a write into an external directory. No existing ordinary file is
// adopted merely because it contains identical bytes.
export class OwnedOutputRoot {
  constructor(directory, { budget = new OutputBudget(), create = false, hooks = {}, uid = process.geteuid?.() } = {}) {
    this.directory = directory; this.budget = budget; this.hooks = hooks; this.uid = uid;
    this.receipts = new Map(); this.temps = new Map(); this.events = []; this.closed = false;
    if (create) {
      ancestors(path.dirname(directory));
      fs.mkdirSync(directory, { mode: 0o755, recursive: false });
    }
    this.parents = ancestors(directory);
    const stat = fs.lstatSync(directory);
    if (stat.uid !== uid || stat.mode & 0o022) throw new Error('Owned non-writable-by-others output root required');
    this.rootIdentity = identity(stat);
    this.fd = fs.openSync(directory, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
    this.anchor = `/proc/self/fd/${this.fd}`;
    this.assert();
  }
  event(phase, details = {}) { this.hooks[phase]?.({ root: this, ...details }); }
  assert() {
    if (this.closed) throw new Error('Output directory descriptor is closed');
    for (const parent of this.parents) {
      const stat = fs.lstatSync(parent.path);
      if (!stat.isDirectory() || stat.isSymbolicLink() || !same(parent.identity, identity(stat))) throw new Error('Output parent identity changed');
    }
    if (!same(this.rootIdentity, identity(fs.fstatSync(this.fd))) || fs.realpathSync(this.anchor) !== this.directory) throw new Error('Output directory descriptor/path identity changed');
    return true;
  }
  headroom(bytes = 0) {
    this.assert();
    if (!Number.isSafeInteger(bytes) || bytes < 0) throw new Error('Bounded headroom request required');
    const disk = fs.statfsSync(this.anchor);
    if (disk.bavail * disk.bsize < this.budget.limits.diskHeadroom + bytes) throw new Error('Diagnostic disk headroom would be consumed');
  }
  reserve(maximum, category = 'final') {
    return this.budget.reserve(maximum, category);
  }
  path(name) { return path.join(this.directory, basename(name)); }
  anchored(name) { return path.join(this.anchor, basename(name)); }
  lstat(name) { this.assert(); return fs.lstatSync(this.anchored(name), { throwIfNoEntry: false }); }
  owns(name, stat = this.lstat(name)) {
    const receipt = this.receipts.get(name);
    return Boolean(receipt && ordinary(stat, this.uid) && same(receipt.identity, identity(stat)));
  }
  target(name) {
    const stat = this.lstat(name), receipt = this.receipts.get(name);
    if (stat && !this.owns(name, stat)) throw new Error(`Foreign or aliased final output preserved: ${name}`);
    if (!stat && receipt) throw new Error(`Owned final output was silently removed: ${name}`);
    return stat;
  }
  tempOwned(name, record, fd) {
    this.assert();
    const stat = fs.lstatSync(this.anchored(name), { throwIfNoEntry: false }), opened = fs.fstatSync(fd);
    if (!ordinary(stat, this.uid) || !ordinary(opened, this.uid) || !same(record.identity, identity(stat)) || !same(record.identity, identity(opened))) throw new Error('Exclusive temporary descriptor/path identity changed');
    return opened;
  }
  readExact(name, receipt, expected) {
    this.assert(); const stat = this.lstat(name);
    if (!ordinary(stat, this.uid) || !same(receipt.identity, identity(stat)) || stat.size !== receipt.bytes || receipt.bytes > this.budget.limits.fileBytes) throw new Error(`Retained output identity/size differs: ${name}`);
    const fd = fs.openSync(this.anchored(name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const before = fs.fstatSync(fd);
      if (!ordinary(before, this.uid) || !same(receipt.identity, identity(before)) || before.size !== receipt.bytes) throw new Error('Retained descriptor identity differs');
      const bytes = Buffer.alloc(receipt.bytes); let at = 0;
      while (at < bytes.length) { const n = fs.readSync(fd, bytes, at, bytes.length - at, at); if (!n) throw new Error('Retained output truncated'); at += n; }
      const after = fs.fstatSync(fd), final = this.lstat(name);
      if (!ordinary(after, this.uid) || !ordinary(final, this.uid) || !same(identity(before), identity(after)) || !same(receipt.identity, identity(final))
        || after.size !== receipt.bytes || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || hash(bytes) !== receipt.sha256
        || expected && !bytes.equals(expected)) throw new Error(`Retained exact bytes/digest differ: ${name}`);
      return bytes;
    } finally { fs.closeSync(fd); }
  }
  verify(name, expected) {
    const receipt = this.receipts.get(name);
    if (!receipt) throw new Error(`No owned commit receipt: ${name}`);
    return this.readExact(name, receipt, Buffer.from(expected));
  }
  verifyAll() {
    this.assert();
    for (const [name, receipt] of this.receipts) this.readExact(name, receipt);
    if (this.temps.size) throw new Error('Unreleased owned temporary output remains');
    if (this.events.length) throw new Error('Output cleanup/descriptor errors remain recorded');
    return this.receipts.size;
  }
  write(name, value, { category = 'normal', maximum = this.budget.limits.fileBytes, reservation } = {}) {
    basename(name); const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
    if (bytes.length > maximum) throw new Error(`Per-file output cap exceeded: ${name}`);
    if (reservation) this.budget.checkReservation(reservation, bytes.length, category);
    else this.budget.check(bytes.length, category);
    this.headroom(bytes.length); this.target(name);
    this.event('beforeAttempt', { name, bytes, category }); this.assert(); this.target(name);
    const temporary = `stage-${randomUUID()}.tmp`;
    let fd, record, failure;
    try {
      this.event('beforeTempOpen', { name, temporary }); this.assert(); this.target(name);
      fd = fs.openSync(this.anchored(temporary), fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW | fs.constants.O_RDWR, 0o644);
      record = { identity: identity(fs.fstatSync(fd)), finalName: name }; this.temps.set(temporary, record);
      this.event('afterTempOpen', { name, temporary, fd }); this.tempOwned(temporary, record, fd);
      this.budget.consume(bytes.length, category, reservation); // Reservations already charged the entire rendering cap.
      this.event('beforeWrite', { name, temporary, fd }); this.tempOwned(temporary, record, fd);
      let at = 0;
      while (at < bytes.length) { const n = fs.writeSync(fd, bytes, at, bytes.length - at, at); if (!n) throw new Error('Short temporary write'); at += n; }
      fs.fsyncSync(fd);
      this.event('afterWrite', { name, temporary, fd }); const written = this.tempOwned(temporary, record, fd);
      if (written.size !== bytes.length) throw new Error('Temporary byte count differs');
      const receipt = { identity: record.identity, bytes: bytes.length, sha256: hash(bytes) };
      this.readExact(temporary, receipt, bytes);
      this.event('beforeCommit', { name, temporary, fd }); this.tempOwned(temporary, record, fd); this.target(name);
      fs.renameSync(this.anchored(temporary), this.anchored(name));
      this.temps.delete(temporary); this.receipts.set(name, receipt);
      this.event('afterCommit', { name, temporary, fd }); this.verify(name, bytes);
      return { ...receipt, identity: { ...receipt.identity } };
    } catch (error) { failure = error; throw error; }
    finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd); }
        catch (error) { this.events.push({ phase: 'descriptor-close', name, message: outputError(error) }); if (!failure) throw error; }
      }
      if (record && this.temps.has(temporary)) {
        try { this.removeTemp(temporary); }
        catch (error) { this.events.push({ phase: 'temporary-cleanup', name: temporary, message: outputError(error) }); if (!failure) throw error; }
      }
    }
  }
  removeTemp(name) {
    const record = this.temps.get(name); if (!record) return false;
    this.assert(); const stat = this.lstat(name);
    if (!stat) { this.temps.delete(name); return true; }
    if (!ordinary(stat, this.uid) || !same(record.identity, identity(stat))) throw new Error(`Foreign temporary substitution preserved: ${name}`);
    this.event('beforeRemove', { name, temporary: true }); this.assert();
    const current = this.lstat(name);
    if (!ordinary(current, this.uid) || !same(record.identity, identity(current))) throw new Error('Temporary ownership changed before removal');
    fs.unlinkSync(this.anchored(name)); this.temps.delete(name); return true;
  }
  invalidate(name) {
    this.assert(); const stat = this.lstat(name);
    if (!stat) { this.receipts.delete(name); return { removed: false, absent: true }; }
    if (!this.owns(name, stat)) throw new Error(`Foreign final substitution preserved; cannot invalidate: ${name}`);
    this.event('beforeRemove', { name, temporary: false }); this.assert();
    if (!this.owns(name)) throw new Error('Final ownership changed before invalidation');
    fs.unlinkSync(this.anchored(name)); this.receipts.delete(name); return { removed: true, absent: true };
  }
  cleanupTemps() {
    const errors = [];
    for (const name of [...this.temps.keys()]) try { this.removeTemp(name); } catch (error) { errors.push({ name, message: outputError(error) }); }
    return errors;
  }
  close() { if (!this.closed) { fs.closeSync(this.fd); this.closed = true; } }
}
