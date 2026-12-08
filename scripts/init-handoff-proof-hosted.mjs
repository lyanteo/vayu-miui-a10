import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { PIN, sha256, hex, decodeWord, projectReport, reviewEvidence } from './init-handoff-proof.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = path.join(project, 'init-handoff-proof-reports');
const hostedProject = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
const hostedTemp = '/home/runner/work/_temp';
export const OUTPUT_MAX_BYTES = 1024 * 1024;
const ERROR_LIMIT = 8, ERROR_MAX_BYTES = 1024, PREVIEW_MAX_BYTES = 4096;
const helperHash = '5a2ce00064858d9a9cb0ccf5b64210f6f48921a85ab6865e850a3c2bd66f5f3d';
const fixedRoms = {
  base: { md5: 'eccd7da42b35f027c314b508d4675e31', sha256: 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339',
    device: 'vayu', android: '11', version: 'V12.0.6.0.RJUMIXM' },
  donor: { md5: '07255317488e52a0962470a8e2622475', sha256: 'a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56',
    device: 'raphael', android: '10', version: 'V12.0.6.0.QFKMIXM' },
};
const regular = (filename, limit) => {
  const st = fs.lstatSync(filename);
  if (!st.isFile() || st.isSymbolicLink() || st.size > limit) throw new Error('Expected bounded regular input');
  return fs.readFileSync(filename);
};
const closed = () => ({ firstStageHandoffProven: false, donorEntryDispatchProven: false, cmdlineToEnforcementArgumentProven: false,
  kernelAndPolicyAcceptanceProven: false, permissiveControlFlowProven: false, permissiveBootValidated: false,
  firstStageMountsValidated: false, policyLoadValidated: false, completeRomAssembled: false, installable: false,
  namespaceValidated: false, binderDriverIpcTested: false, fullVintfCompatibilityValidated: false, safeBootPathValidated: false,
  readyToPackage: false, readyToFlash: false, deviceBootTested: false, initExecuted: false, kernelExecuted: false,
  phonePartitionsWritten: false, currentPhoneSelinuxChanged: false });

export function assertHosted(env = process.env, platform = process.platform) {
  if (env.GITHUB_ACTIONS !== 'true' || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
    || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.RUNNER_OS !== 'Linux'
    || env.GITHUB_EVENT_NAME !== 'workflow_dispatch' || platform !== 'linux'
    || !/^\d+$/.test(env.GITHUB_RUN_ID ?? '') || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '')
    || env.GITHUB_WORKSPACE !== hostedProject || project !== hostedProject || process.cwd() !== hostedProject
    || env.RUNNER_TEMP !== hostedTemp) {
    throw new Error('Only the exact repository manual GitHub-hosted Linux diagnostic is allowed');
  }
  // Only fixed-root metadata may be read before this guard completes. No input,
  // output, cache, helper or subprocess access is allowed on a failed binding.
  for (const directory of [hostedProject, hostedTemp]) {
    const info = fs.lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || fs.realpathSync(directory) !== directory) {
      throw new Error('Canonical hosted workspace/temporary directory required');
    }
  }
  return Object.freeze({ project: hostedProject, output, temp: hostedTemp });
}

function boundedText(value, maxBytes = ERROR_MAX_BYTES) {
  const text = typeof value === 'string' ? value : typeof value?.message === 'string' ? value.message : 'Unavailable diagnostic';
  const prefix = text.slice(0, maxBytes);
  if (prefix.length === text.length && Buffer.byteLength(prefix) <= maxBytes) return prefix;
  const suffix = ' [truncated]', budget = maxBytes - Buffer.byteLength(suffix);
  let kept = '', bytes = 0;
  for (const character of prefix) {
    const size = Buffer.byteLength(character);
    if (bytes + size > budget) break;
    kept += character; bytes += size;
  }
  return kept + suffix;
}

function retainedErrors(errors) {
  if (!Array.isArray(errors)) return ['Unavailable error list'];
  const selected = errors.slice(0, ERROR_LIMIT).map(error => boundedText(error));
  if (errors.length > ERROR_LIMIT) selected[ERROR_LIMIT - 1] = `${errors.length - ERROR_LIMIT + 1} additional errors omitted`;
  return selected;
}

function addError(report, error) { report.errors = retainedErrors([...report.errors, boundedText(error)]); }

function assertOutput(directory) {
  const roots = assertHosted();
  if (directory !== roots.output) throw new Error('Exact hosted report directory required');
  const info = fs.lstatSync(directory);
  if (!info.isDirectory() || info.isSymbolicLink() || fs.realpathSync(directory) !== directory) {
    throw new Error('Canonical hosted report directory required');
  }
  if (!Number.isSafeInteger(info.dev) || !Number.isSafeInteger(info.ino) || info.ino <= 0) throw new Error('Unavailable hosted directory identity');
  return { dev: info.dev, ino: info.ino };
}

export function authenticateHostedReport() {
  assertHosted();
  return projectReport(regular(path.join(project, 'init-handoff-proof-input/init-permissive.json'), OUTPUT_MAX_BYTES));
}

export function requireClosedPlan(plan) {
  if (['readyToPackage', 'readyToFlash', 'deviceBootTested'].some(key => plan[key] !== false)
    || plan.experimentalProfile?.selinux !== 'permissive' || plan.experimentalProfile.dataEncryption !== 'disabled'
    || plan.policyCandidate?.neverallowStatementsInStock !== 5350 || plan.policyCandidate.neverallowConflictChecks !== 16
    || plan.policyCandidate.conflictingCandidateAllows !== 8) throw new Error('Readiness/profile/historical policy contract differs');
}

export function collectCodeWindow(elf, frames, address, { limit = 256, start = null, end = null, reason = '' } = {}) {
  const containing = frames.filter(f => address >= f.start && address < f.end);
  if (containing.length > 1) throw new Error('Ambiguous accepted function bounds');
  const frame = containing[0] ?? null;
  const from = start ?? frame?.start ?? address;
  const requestedEnd = end ?? frame?.end ?? address + 0x80;
  if (!Number.isSafeInteger(from) || !Number.isSafeInteger(requestedEnd) || from < 0 || from % 4 || requestedEnd % 4
    || from >= requestedEnd || !Number.isInteger(limit) || limit < 1 || limit > 512
    || (frame && (from < frame.start || requestedEnd > frame.end)) || address < from || address >= requestedEnd) {
    throw new Error('Invalid bounded code request');
  }
  const to = Math.min(requestedEnd, from + limit * 4), rows = [];
  for (let pc = from; pc < to; pc += 4) {
    if (!elf.isCode(pc)) throw new Error('Requested diagnostic address is not executable');
    const offset = elf.offsetFor(pc, 4);
    if (offset === null) throw new Error('Diagnostic code lacks unambiguous file mapping');
    const word = elf.bytes.readUInt32LE(offset);
    rows.push({ address: hex(pc), fileOffset: offset, rawWord: word.toString(16).padStart(8, '0'), ...decodeWord(word, pc) });
  }
  return { reason, address: hex(address), start: hex(from), end: hex(to), requestedEnd: hex(requestedEnd),
    functionBounds: frame ? { start: hex(frame.start), end: hex(frame.end), source: 'accepted-readelf-FDE' } : null,
    completeRequestedWindow: to === requestedEnd, completeAcceptedFunction: Boolean(frame && from === frame.start && to === frame.end),
    functionIdentityProven: false, rows };
}

export function observePointer(elf, address) {
  const offset = elf.offsetFor(address, 8);
  if (offset === null || address % 8) throw new Error('Unmapped/unaligned diagnostic pointer');
  const reloc = elf.relocationAt(address), raw = elf.bytes.subarray(offset, offset + 8);
  const covering = elf.segments.filter(s => s.type === 1 && address >= s.address && address + 8 <= s.address + s.fileSize);
  if (covering.length !== 1) throw new Error('Ambiguous diagnostic data mapping');
  const target = reloc?.type === 1027 && Number.isSafeInteger(reloc.pointer) && reloc.pointer >= 0 ? reloc.pointer : null;
  const relro = elf.segments.some(s => s.type === 0x6474e552 && address >= s.address && address + 8 <= s.address + s.memorySize);
  return { address: hex(address), fileOffset: offset, rawLittleEndian: raw.toString('hex'),
    rawUnsigned: elf.bytes.readBigUInt64LE(offset).toString(), relocation: reloc ?? null,
    relativeTarget: target === null ? null : hex(target), targetExecutable: target !== null && elf.isCode(target),
    segmentWritableAtLoad: Boolean(covering[0].flags & 2), inGnuRelroSegment: relro,
    runtimeValueOrNoClobberProven: false };
}

export function checkProjectedBytes(elf, projected) {
  let count = 0;
  for (const frame of projected.frames) for (let i = 0; i < frame.words.length; i++) {
    const address = frame.start + i * 4, offset = elf.offsetFor(address, 4);
    if (offset === null || !elf.isCode(address) || elf.bytes.readUInt32LE(offset) !== frame.words[i]) throw new Error('Actual ELF/report raw words differ');
    count++;
  }
  return count;
}

export function checkProjectedBounds(frames, projected) {
  const bounds = new Map(projected.frames.map(f => [JSON.stringify(f.functionBounds), f.functionBounds]));
  for (const bound of bounds.values()) {
    if (!bound || frames.filter(f => f.start === bound.start && f.end === bound.end).length !== 1
      || frames.some(f => f.start < bound.end && f.end > bound.start && (f.start !== bound.start || f.end !== bound.end))) {
      throw new Error('Actual accepted function bounds differ/overlap');
    }
  }
  return bounds.size;
}

export function validateBindings(elf, instructions, projected, mapPlt) {
  const mapped = mapPlt(elf, instructions);
  return projected.imports.map(expected => {
    const actual = mapped.get(expected.address);
    if (!actual || ['symbol', 'got', 'relocationType'].some(k => actual[k] !== expected[k])) throw new Error('Actual raw PLT/relocation binding differs');
    return { ...expected, rawRelocation: elf.relocationAt(expected.got), instructions: actual.instructions.map(address => {
      const file = elf.offsetFor(address, 4);
      if (file === null) throw new Error('Unmapped PLT encoding');
      return { address: hex(address), fileOffset: file, rawWord: elf.bytes.readUInt32LE(file).toString(16).padStart(8, '0') };
    }), boundByRawPltAndRelocation: true, libraryImplementationBehaviorProven: false };
  });
}

export function syscallStubRelation(window) {
  const [number, trap] = window?.rows ?? [];
  return { instructionNumbersAreStaticOnly: true,
    rawExecveNumberAndTrapProven: window?.completeRequestedWindow === true && number?.address === '0x350fe0'
      && number.op === 'movz' && number.rd === 8 && number.width === 64 && number.shift === 0 && number.immediate === 221
      && trap?.address === '0x350fe4' && trap.op === 'svc' && trap.immediate === 0,
    syscallActuallyReached: false, pathArgvAtSyscallProven: false, environmentIdentityProven: false,
    execveAcceptedOrExecuted: false };
}

export function writeHostedResult(report, directory, io = fs) {
  // Guard exported/programmatic writes too. Refusal here must never enter a
  // fallback writer. Every later retry revalidates these same fixed roots.
  const directoryIdentity = assertOutput(directory);
  const sameIdentity = (left, right) => left.dev === right.dev && left.ino === right.ino;
  const checkDirectory = () => {
    if (!sameIdentity(assertOutput(directory), directoryIdentity)) throw new Error('Captured hosted report directory identity changed');
  };
  const ordinary = info => info.isFile() && !info.isSymbolicLink() && info.nlink === 1
    && Number.isSafeInteger(info.dev) && Number.isSafeInteger(info.ino) && info.ino > 0;
  const candidates = new Map(), confirmed = new Map();
  let cleanupDiagnostics = [];
  const recordCleanupFailure = (temporary, operation, error) => {
    cleanupDiagnostics = retainedErrors([...cleanupDiagnostics,
      boundedText(`${operation} (${path.basename(temporary)}): ${boundedText(error)}`)]);
  };
  let sequence = 0;
  const summary = value => `Status: ${value.status}\n\nRaw code, pointer, PLT and relocation observations only. All handoff/dataflow/kernel-policy and ROM/package/flash/boot gates remain false. Historical neverallow: 5350/16/8.\n\n${value.errors.join('\n')}\n`;
  const inspect = filename => {
    try { return io.lstatSync(filename); }
    catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  };
  const validateFile = (filename, expected) => {
    checkDirectory();
    const info = inspect(filename);
    if (!info || !ordinary(info) || !sameIdentity(info, expected) || info.size !== expected.bytes.length) {
      throw new Error(`Unconfirmed ordinary single-link output identity: ${path.basename(filename)}`);
    }
    const fd = io.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      const opened = io.fstatSync(fd);
      if (!ordinary(opened) || !sameIdentity(opened, expected) || opened.size !== expected.bytes.length) throw new Error('Output descriptor identity differs');
      const bytes = Buffer.alloc(expected.bytes.length);
      let cursor = 0;
      while (cursor < bytes.length) {
        const count = io.readSync(fd, bytes, cursor, bytes.length - cursor, cursor);
        if (!count) throw new Error('Truncated output readback');
        cursor += count;
      }
      const after = io.fstatSync(fd), linked = inspect(filename);
      if (!ordinary(after) || !linked || !ordinary(linked) || !sameIdentity(after, expected)
        || !sameIdentity(linked, expected) || after.size !== bytes.length || linked.size !== bytes.length
        || !bytes.equals(expected.bytes) || sha256(bytes) !== expected.sha256) throw new Error('Output bytes/digest or identity changed');
    } finally { io.closeSync(fd); }
    checkDirectory();
  };
  const write = (name, text) => {
    const bytes = Buffer.from(text);
    if (bytes.length > OUTPUT_MAX_BYTES) throw new Error('Static evidence output exceeds 1 MiB');
    checkDirectory();
    const filename = path.join(directory, name), temporary = path.join(directory, `.init-handoff-proof-${++sequence}-${name}`);
    let descriptor = null, identity = null;
    try {
      descriptor = io.openSync(temporary, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL
        | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK, 0o600);
      const info = io.fstatSync(descriptor);
      if (!ordinary(info)) throw new Error('Temporary output is not an ordinary single-link file');
      identity = { dev: info.dev, ino: info.ino, bytes, sha256: sha256(bytes) };
      io.writeFileSync(descriptor, bytes);
      io.closeSync(descriptor); descriptor = null;
      validateFile(temporary, identity);
      const prior = inspect(filename);
      if (prior && (!ordinary(prior) || !(candidates.get(name) ?? []).some(candidate => sameIdentity(prior, candidate)))) {
        throw new Error(`Refusing substituted or unowned output: ${name}`);
      }
      checkDirectory();
      candidates.set(name, [...(candidates.get(name) ?? []), identity]);
      io.renameSync(temporary, filename);
      validateFile(filename, identity);
      confirmed.set(name, identity);
    } finally {
      if (descriptor !== null) {
        try { io.closeSync(descriptor); }
        catch (error) { recordCleanupFailure(temporary, 'Temporary descriptor close failed', error); }
      }
      // Never remove substituted aliases, foreign files, or files under a new directory identity.
      try {
        checkDirectory();
        const remaining = inspect(temporary);
        if (identity && remaining && ordinary(remaining) && sameIdentity(remaining, identity)) {
          // Ownership is proved here. An actual unlink failure must not be
          // confused with the safe refusal to remove a substituted entry.
          try { io.unlinkSync(temporary); }
          catch (error) { recordCleanupFailure(temporary, 'Owned temporary cleanup failed', error); }
        }
      } catch { /* A refusal cannot authorize cleanup of an unowned entry. */ }
    }
  };
  const validatePair = () => {
    for (const name of ['init-handoff-proof.json', 'summary.md']) {
      const expected = confirmed.get(name);
      if (!expected) throw new Error(`Output pair has no confirmed identity: ${name}`);
      validateFile(path.join(directory, name), expected);
    }
    checkDirectory();
  };
  const errors = retainedErrors(report.errors);
  const clean = { ...report, ...closed(), historicalNeverallow: { statements: 5350, conflictChecks: 16, conflictingAllows: 8 },
    status: errors.length ? 'blocked-static-evidence-collection' : boundedText(report.status, PREVIEW_MAX_BYTES), errors };
  try {
    write('init-handoff-proof.json', JSON.stringify(clean, null, 2));
    write('summary.md', summary(clean));
    validatePair(); // Re-read the earlier output after the later commit; cached writer flags are insufficient.
    if (cleanupDiagnostics.length) throw new Error('Output temporary cleanup failed');
    return errors.length ? new Error('Static collection reported errors; retained diagnostics are bounded') : null;
  } catch (error) {
    let failures = retainedErrors([boundedText(error), ...errors]);
    // Keep cleanup causes ahead of older diagnostics so their basename/cause
    // remains visible within the existing eight-message/byte limits.
    const diagnostics = () => retainedErrors([...new Set([...cleanupDiagnostics, ...failures])]);
    const rememberFailure = failure => { failures = retainedErrors([...failures, boundedText(failure)]); };
    const blockedResult = () => new Error(boundedText(`Output transaction blocked: ${diagnostics().join('; ')}`));
    // Retry each ordering once, with sticky blocked status. All commits use the same writer.
    for (const order of [['summary.md', 'init-handoff-proof.json'], ['init-handoff-proof.json', 'summary.md']]) {
      // The diagnostic artifact is optional. Its failure must not suppress
      // either independently writable member of the required output pair.
      try { write('error.txt', `Blocked static evidence output: ${diagnostics().join('\n')}\n`); }
      catch (diagnosticError) { rememberFailure(diagnosticError); }
      const retained = diagnostics();
      const blocked = { schema: 1, status: 'blocked-output-transaction', ...closed(),
        historicalNeverallow: { statements: 5350, conflictChecks: 16, conflictingAllows: 8 }, errors: retained };
      let mainOutputFailed = false;
      for (const name of order) {
        try { write(name, name.endsWith('.json') ? JSON.stringify(blocked, null, 2) : summary(blocked)); }
        catch (mainError) { mainOutputFailed = true; rememberFailure(mainError); }
      }
      try {
        validatePair();
        if (!mainOutputFailed && JSON.stringify(retained) === JSON.stringify(diagnostics())) return blockedResult();
      } catch (retryError) { rememberFailure(retryError); }
    }
    const exhausted = () => boundedText(`Output retries exhausted; final output pair unconfirmed: init-handoff-proof.json, summary.md. ${diagnostics().join('; ')}`);
    try { write('error.txt', exhausted() + '\n'); }
    catch (diagnosticError) { rememberFailure(diagnosticError); }
    try { validatePair(); }
    catch (pairError) { rememberFailure(pairError); }
    // Return/CLI failure names unconfirmed outputs and cleanup failures even
    // when no diagnostic artifact is writable.
    return new Error(exhausted());
  }
}

export async function runHosted() {
  const roots = assertHosted();
  const projection = authenticateHostedReport();
  // Root binding and report authentication precede even the output directory.
  fs.mkdirSync(output, { recursive: false });
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA,
    status: 'blocked-before-collection', ...closed(), historicalNeverallow: { statements: 5350, conflictChecks: 16, conflictingAllows: 8 },
    errors: [], originalZipCachesUnchanged: false, temporaryCleanupPassed: false, sourceChecks: [] };
  let work = null, failure = null, sources = [];
  let checkChecksum, fileHash;
  try {
    requireClosedPlan(JSON.parse(regular(path.join(project, 'port-plan.json'), 256 * 1024)));
    const helper = regular(path.join(project, 'scripts/init-permissive-audit.mjs'), 256 * 1024);
    if (sha256(helper) !== helperHash) throw new Error('Historical read-only ELF helper source changed');
    report.sourceChecks.push({ path: 'scripts/init-permissive-audit.mjs', sha256: helperHash });
    const audit = await import('./init-permissive-audit.mjs');
    const cache = await import('./cache.mjs'); ({ checkChecksum, fileHash } = cache);
    const { bootHeader, cpioEntries } = await import('./layout-audit.mjs');
    const { extractMember } = await import('./native-audit.mjs');
    for (const file of ['scripts/init-handoff-proof.mjs', 'scripts/init-handoff-proof-hosted.mjs', 'scripts/cache.mjs',
      'scripts/layout-audit.mjs', 'scripts/native-audit.mjs', 'scripts/stream-ota.mjs']) {
      report.sourceChecks.push({ path: file, sha256: sha256(regular(path.join(project, file), 256 * 1024)) });
    }
    const roms = JSON.parse(regular(path.join(project, 'roms.json'), 16384));
    for (const role of ['base', 'donor']) {
      const rom = roms.filter(r => r.role === role), pin = fixedRoms[role];
      if (rom.length !== 1 || ['md5', 'device', 'android', 'version'].some(k => rom[0][k] !== pin[k])) throw new Error('Fixed ROM selection differs');
      const archive = path.join(project, '.rom-cache/roms', `${pin.md5}.zip`);
      const info = fs.lstatSync(archive);
      if (!info.isFile() || info.isSymbolicLink()) throw new Error('ROM cache is not a regular source archive');
      sources.push({ role, archive, expected: pin.sha256 });
      if ((await checkChecksum(archive, pin.md5)).sha256 !== pin.sha256) throw new Error('Actual ROM archive SHA-256 differs');
    }
    work = fs.mkdtempSync(path.join(roots.temp, 'init-handoff-proof-'));
    const child = (command, args, maxBuffer = 1024 * 1024) => execFileSync(command, args,
      { encoding: 'utf8', timeout: 120000, maxBuffer });
    const base = sources.find(s => s.role === 'base'), donor = sources.find(s => s.role === 'donor');
    const boot = execFileSync('unzip', ['-p', base.archive, 'boot.img'], { maxBuffer: 192 * 1024 * 1024, timeout: 120000 });
    const header = bootHeader(boot);
    if (header.headerVersion !== 2) throw new Error('Expected verified vayu boot v2');
    const cpio = gunzipSync(boot.subarray(header.ramdiskOffset, header.ramdiskOffset + header.ramdiskSize), { maxOutputLength: 128 * 1024 * 1024 });
    const found = cpioEntries(cpio).filter(e => e.name === 'init');
    if (found.length !== 1 || (found[0].mode & 0xf000) !== 0x8000) throw new Error('Expected one regular stock ramdisk init');
    const system = path.join(work, 'donor-system.img');
    const transfer = child('unzip', ['-p', donor.archive, 'system.transfer.list'], 16 * 1024 * 1024);
    await extractMember(donor.archive, 'system.new.dat.br', system, transfer);
    const extracted = path.join(work, 'donor-init');
    const metadata = child('debugfs', ['-R', 'stat /system/bin/init', system]);
    if (!/Inode:\s+\d+\s+Type:\s+regular\b/.test(metadata)) throw new Error('Pinned donor init is not the expected regular source path');
    child('debugfs', ['-R', `dump /system/bin/init ${extracted}`, system]);
    const binaries = { firstStage: found[0].bytes, donor: regular(extracted, PIN.donor.bytes) };
    report.inits = {};
    const requests = {
      firstStage: [[0x25d000, { start: 0x25d000, limit: 64, reason: 'actual-ELF-entry-window' }],
        [0x3387c8, { reason: 'handoff-environment-wrapper' }], [0x350fe0, { reason: 'raw-execve-syscall-stub' }],
        [0x33ba34, { reason: 'first-post-argv-call' }], [0x3386c4, { reason: 'second-and-third-post-argv-call' }],
        [0x339c54, { reason: 'fourth-post-argv-call' }]],
      donor: [[0x24000, { start: 0x24000, limit: 64, reason: 'actual-ELF-entry-before-dispatch-FDE' }],
        [0x7358c, { reason: 'pre-enforcement-helper-policy-identity-unproved' }]],
    };
    for (const name of ['firstStage', 'donor']) {
      const bytes = binaries[name];
      if (bytes.length !== PIN[name].bytes || sha256(bytes) !== PIN[name].sha256) throw new Error('Extracted init bytes/hash differ');
      const elf = audit.parseElf64(bytes), filename = path.join(work, `${name}-data-only.elf`);
      fs.writeFileSync(filename, bytes, { mode: 0o600 });
      const frames = audit.reviewFrameRanges(child('readelf', ['--wide', '--debug-dump=frames', filename], 16 * 1024 * 1024), elf);
      const bindingsInstructions = [];
      for (const binding of projection.inits[name].imports) for (let address = binding.address; address < binding.address + 16; address += 4) {
        const offset = elf.offsetFor(address, 4);
        if (offset === null) throw new Error('Unmapped PLT entry');
        const word = bytes.readUInt32LE(offset);
        bindingsInstructions.push({ address, word, ...audit.decodeAarch64(word, address) });
      }
      const pointers = name === 'firstStage' ? [observePointer(elf, 0x3a39f0)]
        : Array.from({ length: 10 }, (_, i) => observePointer(elf, 0xb5210 + i * 8));
      const windows = requests[name].map(([address, options]) => collectCodeWindow(elf, frames.ranges, address, options));
      if (name === 'donor') {
        for (const slot of [0xb5240, 0xb5248, 0xb5250]) {
          const observed = pointers.find(p => p.address === hex(slot));
          if (observed?.targetExecutable) windows.push(collectCodeWindow(elf, frames.ranges, Number.parseInt(observed.relativeTarget, 16),
            { limit: 128, reason: `relative-vtable-slot-${hex(slot)}` }));
        }
      }
      const stringBytes = projection.inits[name].strings.flatMap(({ marker, addresses }) => addresses.map(text => {
        const address = Number.parseInt(text, 16), expected = Buffer.from(`${marker}\0`), offset = elf.offsetFor(address, expected.length);
        if (offset === null || !bytes.subarray(offset, offset + expected.length).equals(expected)) throw new Error('Actual ELF marker bytes differ');
        return { marker, address: text, fileOffset: offset, rawHex: expected.toString('hex'), sha256: sha256(expected) };
      }));
      const projectedWordsChecked = checkProjectedBytes(elf, projection.inits[name]);
      const projectedFunctionBoundsChecked = checkProjectedBounds(frames.ranges, projection.inits[name]);
      const importBindings = validateBindings(elf, bindingsInstructions, projection.inits[name], audit.mapPlt);
      if (windows.reduce((sum, w) => sum + w.rows.length, 0) > 2048) throw new Error('Hosted raw-code budget exceeded');
      report.inits[name] = { bytes: bytes.length, sha256: sha256(bytes), entry: hex(elf.entry), projectedWordsChecked,
        projectedFunctionBoundsChecked, rejectedFdeRanges: frames.rejected, stringBytes, pointers, importBindings, windows };
      if (name === 'firstStage') report.inits[name].syscallStubRelation = syscallStubRelation(windows.find(w => w.address === '0x350fe0'));
    }
    report.boundedRelations = reviewEvidence(projection);
    report.rawElfRecheckedOnRunner = true;
    report.status = 'static-evidence-collected-proof-obligations-still-blocked';
    report.tools = { node: process.version, readelf: boundedText(child('readelf', ['--version']).trim(), PREVIEW_MAX_BYTES),
      toolPackages: boundedText(child('dpkg-query', ['-W', 'binutils', 'e2fsprogs', 'unzip']).trim(), PREVIEW_MAX_BYTES) };
  } catch (error) {
    failure = error; addError(report, error); report.status = 'blocked-static-evidence-collection';
  } finally {
    if (sources.length && fileHash) {
      const checked = await Promise.allSettled(sources.map(async s => ({ role: s.role, sha256: await fileHash(s.archive), expected: s.expected })));
      report.finalSourceChecks = checked.map((r, i) => r.status === 'fulfilled' ? r.value : { role: sources[i].role, error: boundedText(r.reason) });
      report.originalZipCachesUnchanged = checked.length === 2 && checked.every(r => r.status === 'fulfilled' && r.value.sha256 === r.value.expected);
      if (!report.originalZipCachesUnchanged) { failure ??= new Error('Final source archive verification failed'); addError(report, failure); }
    }
    try { if (work) fs.rmSync(work, { recursive: true }); report.temporaryCleanupPassed = true; }
    catch (error) { failure ??= error; addError(report, `Temporary cleanup: ${boundedText(error)}`); }
    if (failure) report.status = 'blocked-static-evidence-collection';
    const outputError = writeHostedResult(report, output);
    failure ??= outputError;
  }
  if (failure) throw failure;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const command = process.argv[2];
  Promise.resolve().then(() => {
    assertHosted();
    if (process.argv.length !== 3) throw new Error('Usage: hosted script authenticate|collect');
    if (command === 'authenticate') { authenticateHostedReport(); console.log('Pinned small init report authenticated'); }
    else if (command === 'collect') return runHosted();
    else throw new Error('Usage: hosted script authenticate|collect');
  }).catch(error => { console.error(boundedText(error)); process.exitCode = 1; });
}
