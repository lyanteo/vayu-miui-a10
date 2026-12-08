import * as fs from 'node:fs';
import * as path from 'node:path';
import { digest } from './first-stage-fstab-replay-sources.mjs';

export const WORKSPACE = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
export const TEMP = '/home/runner/work/_temp';
export const CLOSED_GATES = Object.freeze(Object.fromEntries([
  'actualDtSelectionKnown', 'actualFstabSelectionKnown', 'overlaysApplied', 'xiaomiBinaryEquivalenceProven',
  'nativeBinaryEquivalenceProven', 'firstStageHandoffProven', 'donorEntryDispatchProven',
  'cmdlineToEnforcementArgumentProven', 'kernelAndPolicyAcceptanceProven', 'firstStageMountsValidated',
  'permissiveBootValidated', 'unencryptedDataBootValidated', 'selinuxValidated', 'binderValidated',
  'vintfValidated', 'fullVintfValidated', 'avbReady', 'romValidated', 'readyToPackage', 'readyToFlash',
  'deviceBootTested', 'romInitExecuted', 'initExecuted', 'androidMountExecuted', 'androidExecExecuted',
  'rebootExecuted', 'policyWritten', 'phonePartitionsRead', 'phonePartitionsWritten',
  'currentPhoneSelinuxChanged', 'currentDataDecrypted', 'candidateImagesCreated', 'installerIncluded',
].map(k => [k, false])));

export function requireHosted(env = process.env, platform = process.platform, arch = process.arch,
  root = WORKSPACE, cwd = process.cwd()) {
  if (platform !== 'linux' || arch !== 'x64' || env.GITHUB_ACTIONS !== 'true'
    || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10' || env.RUNNER_ENVIRONMENT !== 'github-hosted'
    || env.RUNNER_OS !== 'Linux' || env.RUNNER_ARCH !== 'X64' || env.GITHUB_WORKSPACE !== WORKSPACE
    || root !== WORKSPACE || cwd !== WORKSPACE || env.RUNNER_TEMP !== TEMP
    || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID ?? '') || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT ?? '')
    || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '')) throw new Error('Exact hosted repository/workspace/CWD/temp required');
}

export function canonicalDirectory(directory) {
  if (!path.isAbsolute(directory) || path.normalize(directory) !== directory) throw new Error('Canonical absolute directory required');
  let current = '/';
  for (const part of directory.split('/').filter(Boolean)) {
    current = path.join(current, part);
    const st = fs.lstatSync(current);
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('Directory symlink/non-directory rejected');
  }
}
const identity = st => Object.fromEntries(['dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtimeNs', 'ctimeNs']
  .map(k => [k, String(st[k])]));
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);

export function ordinaryBytes(filename, maximum) {
  canonicalDirectory(path.dirname(filename));
  const before = fs.lstatSync(filename, { bigint: true });
  if (!before.isFile() || before.nlink !== 1n || before.size < 0n || before.size > BigInt(maximum)) {
    throw new Error('Bounded independent ordinary nlink=1 input required');
  }
  const baseline = identity(before);
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    if (!equal(identity(fs.fstatSync(fd, { bigint: true })), baseline)) throw new Error('Input changed while opening');
    const bytes = Buffer.alloc(Number(before.size));
    let used = 0;
    while (used < bytes.length) {
      const n = fs.readSync(fd, bytes, used, bytes.length - used, null);
      if (!n) throw new Error('Short ordinary input');
      used += n;
    }
    if (fs.readSync(fd, Buffer.alloc(1), 0, 1, null) !== 0
      || !equal(identity(fs.fstatSync(fd, { bigint: true })), baseline)
      || !equal(identity(fs.lstatSync(filename, { bigint: true })), baseline)) throw new Error('Input changed while hashing');
    return { bytes, identity: baseline, sha256: digest(bytes) };
  } finally { fs.closeSync(fd); }
}

export class ReplayInputs {
  rows = [];
  read(filename, maximum = 1024 * 1024) {
    if (this.rows.length >= 512) throw new Error('Input identity budget exhausted');
    const row = { file: filename, maximum };
    this.rows.push(row); // Missing, malformed and failed baseline attempts remain visible.
    try {
      const result = ordinaryBytes(filename, maximum);
      row.before = { identity: result.identity, sha256: result.sha256 };
      return result.bytes;
    } catch (error) { row.baselineError = String(error.message).slice(0, 1024); throw error; }
  }
  rehash() {
    return this.rows.map(row => {
      try {
        const after = ordinaryBytes(row.file, row.maximum);
        return { ...row, after: { identity: after.identity, sha256: after.sha256 },
          unchanged: Boolean(row.before && equal(row.before.identity, after.identity) && row.before.sha256 === after.sha256) };
      } catch (error) { return { ...row, unchanged: false, rehashError: String(error.message).slice(0, 1024) }; }
    });
  }
}

// All writes are fresh exclusive ordinary files. Registry includes partial/failed writes.
export class ReplayOutputs {
  owned = new Map();
  directories = new Map();
  serial = 0;
  captureDirectory(directory) {
    canonicalDirectory(directory);
    const st = fs.lstatSync(directory, { bigint: true });
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('Ordinary output directory required');
    const current = Object.fromEntries(['dev', 'ino', 'mode', 'uid', 'gid'].map(k => [k, String(st[k])]));
    const expected = this.directories.get(directory);
    if (expected && !equal(current, expected)) throw new Error('Captured output directory identity changed');
    if (!expected) this.directories.set(directory, current);
  }
  write(filename, bytes, maximum = 1024 * 1024) {
    if (Buffer.byteLength(bytes) > maximum) throw new Error('Output budget exhausted');
    if (this.owned.size >= 1024) throw new Error('Owned output budget exhausted');
    const expectedBytes = Buffer.from(bytes), directory = path.dirname(filename);
    this.captureDirectory(directory);
    const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    try {
      const st = fs.fstatSync(fd, { bigint: true });
      if (!st.isFile() || st.nlink !== 1n) throw new Error('Exclusive ordinary output required');
      const expected = { identity: Object.fromEntries(['dev', 'ino', 'mode', 'uid', 'gid'].map(k => [k, String(st[k])])),
        bytes: expectedBytes, length: expectedBytes.length, sha256: digest(expectedBytes), maximum };
      this.owned.set(filename, { expected, candidates: [expected] });
      this.captureDirectory(directory);
      fs.writeFileSync(fd, expectedBytes);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    this.verifyFile(filename, expectedBytes);
  }
  checkOwned(filename) {
    const record = this.owned.get(filename);
    if (!record) throw new Error('Output is not owned by this invocation');
    this.captureDirectory(path.dirname(filename));
    const st = fs.lstatSync(filename, { bigint: true });
    if (!st.isFile() || st.nlink !== 1n || !record.candidates.some(expected =>
      Object.entries(expected.identity).every(([key, value]) => String(st[key]) === value))) {
      throw new Error('Owned output identity changed');
    }
    return st;
  }
  verifyFile(filename, pairBytes) {
    const expected = this.owned.get(filename)?.expected;
    if (!expected) throw new Error('Output has no captured expected identity/bytes');
    const directory = path.dirname(filename);
    this.captureDirectory(directory);
    const observed = ordinaryBytes(filename, expected.maximum);
    this.captureDirectory(directory);
    if (!Object.entries(expected.identity).every(([key, value]) => observed.identity[key] === value)
      || observed.bytes.length !== expected.length || observed.sha256 !== expected.sha256
      || !observed.bytes.equals(expected.bytes) || !observed.bytes.equals(Buffer.from(pairBytes))) {
      throw new Error('Committed output identity/length/bytes/digest differs');
    }
    return observed.identity;
  }
  verifyPair(directory, pair) {
    const failures = [], observed = new Map();
    // Try both readbacks independently even if the earlier check/directory fails.
    for (const name of ['first-stage-fstab-replay.json', 'summary.md']) {
      try {
        if (!pair.has(name)) throw new Error('Expected pair bytes unavailable');
        observed.set(name, this.verifyFile(path.join(directory, name), pair.get(name)));
      } catch (error) { failures.push(`${name}: ${String(error.message).slice(0, 512)}`); }
    }
    // Confirm neither entry changed during the other readback, then recheck the directory.
    for (const [name, expected] of observed) {
      try {
        if (!equal(identity(this.checkOwned(path.join(directory, name))), expected)) throw new Error('Pair member changed during later readback');
      } catch (error) { failures.push(`${name}: ${String(error.message).slice(0, 512)}`); }
    }
    try { this.captureDirectory(directory); } catch (error) { failures.push(String(error.message).slice(0, 512)); }
    if (failures.length) throw new Error(`Final pair readback failed: ${failures.join('; ')}`);
  }
  remove(filename) {
    if (!this.owned.has(filename)) return;
    try { this.checkOwned(filename); fs.unlinkSync(filename); this.owned.delete(filename); }
    catch (error) { if (error.code !== 'ENOENT') throw error; this.owned.delete(filename); }
  }
  replace(directory, name, bytes) {
    if (!['first-stage-fstab-replay.json', 'summary.md'].includes(name)) throw new Error('Unowned final basename');
    this.captureDirectory(directory);
    const temporary = path.join(directory, `.first-stage-fstab-replay-final-${++this.serial}`);
    const target = path.join(directory, name);
    this.write(temporary, bytes);
    let present = false;
    try { fs.lstatSync(target); present = true; } catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (present) this.checkOwned(target); // Never replace an unowned foreign entry, even with identical bytes.
    const pending = this.owned.get(temporary), prior = this.owned.get(target)?.candidates ?? [];
    if (prior.length >= 4) throw new Error('Rename ownership candidate budget exhausted');
    // Capture only inodes created by this invocation before rename, including write-then-throw.
    // Retain old own candidates for safe cleanup/retry if rename fails before committing.
    this.owned.set(target, { expected: pending.expected, candidates: [pending.expected, ...prior] });
    fs.renameSync(temporary, target);
    this.owned.delete(temporary);
    this.verifyFile(target, bytes);
  }
  removeFinals(directory) {
    const errors = [];
    for (const filename of [...this.owned.keys()]) if (path.dirname(filename) === directory) {
      try { this.remove(filename); } catch (error) { if (errors.length < 8) errors.push({ file: path.basename(filename), error: String(error.message).slice(0, 512) }); }
    }
    if (errors.length) {
      const error = new Error(`Owned final cleanup failures: ${errors.map(e => `${e.file}: ${e.error}`).join('; ')}`);
      error.outputCleanupFailures = errors;
      throw error;
    }
  }
}

export function finalizeReplay(report, failures, integrity, cleanupPassed) {
  const errors = [...new Set(failures.map(e => String(e.message ?? e).slice(0, 2048)))].slice(0, 32);
  const unchanged = integrity.length > 0 && integrity.every(r => r.unchanged === true);
  const passed = report.nativeReplayCompleted === true && !errors.length && unchanged && cleanupPassed;
  return { ...report, ...CLOSED_GATES, nativeReplayCompleted: passed,
    status: passed ? 'completed-native-source-mocks-only-actual-selection-unknown' : 'blocked-native-source-replay-incomplete',
    inputRehashCompleted: true, allInputsUnchanged: unchanged, temporaryCleanupPassed: cleanupPassed,
    integrity, errors };
}
export function replaySummary(report) {
  return `Host first-stage fstab source replay: ${report.status}.\n\n`
    + `Native source mock replay completed: ${report.nativeReplayCompleted === true}; controls: ${report.controls?.length ?? 0}. `
    + 'The parser and selection function bodies are pinned AOSP projections; file/property/directory I/O is mocked. '
    + 'Xiaomi DT/fstab selection, overlays, mount behavior, binary equivalence and device boot remain unproved. '
    + 'No init mount loop or root switch executes. R-first/Q-next /apex and missing Q fallback obligations remain open.\n\n'
    + `Inputs unchanged: ${report.allInputsUnchanged}; cleanup: ${report.temporaryCleanupPassed}. `
    + 'Historical SELinux neverallow 5350/16/8 remains unresolved. All ROM/package/flash/boot gates remain false.\n'
    + (report.errors.length ? `\nBlocked: ${report.errors.join('\n')}\n` : '');
}

// Each attempt independently tries JSON, summary and full committed pair readback.
// The closed order option exercises both output orders with the same production implementation.
export function persistReplay(report, outputs, directory, order = ['first-stage-fstab-replay.json', 'summary.md']) {
  if (!(outputs instanceof ReplayOutputs) || order.length !== 2 || new Set(order).size !== 2
    || order.some(name => !['first-stage-fstab-replay.json', 'summary.md'].includes(name))) throw new Error('Owned final pair writer/order required');
  let current = report;
  const attempts = [];
  for (let attempt = 0; attempt < 2; attempt++) {
    const failures = [], pair = new Map();
    for (const name of order) {
      try {
        const bytes = name === 'summary.md' ? replaySummary(current) : JSON.stringify(current, null, 2) + '\n';
        if (Buffer.byteLength(bytes) > 1024 * 1024) throw new Error('Final report budget exhausted');
        pair.set(name, Buffer.from(bytes));
        outputs.replace(directory, name, bytes);
      } catch (error) { failures.push(error); }
    }
    try { ReplayOutputs.prototype.verifyPair.call(outputs, directory, pair); } catch (error) { failures.push(error); }
    if (!failures.length) return current;
    attempts.push(...failures.map(e => String(e.message).slice(0, 2048)));
    current = finalizeReplay(current, [...current.errors, ...failures], current.integrity, current.temporaryCleanupPassed);
    if (Buffer.byteLength(JSON.stringify(current)) > 900000) {
      delete current.scenarios; delete current.sources; delete current.projections;
      current.integrity = current.integrity.map(({ file, unchanged, baselineError, rehashError }) => ({ file, unchanged, baselineError, rehashError }));
      current.detailsRetainedInEvidence = true;
    }
  }
  let cleanup;
  try { outputs.removeFinals(directory); } catch (error) { cleanup = error; }
  const error = new Error(`Both bounded final pair attempts failed; ${cleanup ? cleanup.message : 'own final outputs removed'}`);
  error.outputFailures = attempts.slice(0, 8);
  error.outputCleanupFailures = cleanup?.outputCleanupFailures ?? [];
  throw error;
}

export function cleanupPrivate(work, parent, prefix) {
  if (path.dirname(work) !== parent || !path.basename(work).startsWith(prefix)) throw new Error('Unowned private cleanup target');
  canonicalDirectory(work);
  let count = 0;
  const remove = (directory, depth) => {
    if (depth > 8) throw new Error('Cleanup depth budget');
    canonicalDirectory(directory);
    for (const name of fs.readdirSync(directory)) {
      if (++count > 2048) throw new Error('Cleanup file budget');
      const filename = path.join(directory, name), st = fs.lstatSync(filename);
      if (st.isDirectory() && !st.isSymbolicLink()) remove(filename, depth + 1);
      else if (st.isFile() && st.nlink === 1) fs.unlinkSync(filename);
      else throw new Error('Nonordinary/linked private cleanup leaf rejected');
    }
    fs.rmdirSync(directory);
  };
  remove(work, 0);
}
