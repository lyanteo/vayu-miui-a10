import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const owned = 'compat/first-stage-fstab-native-audit';
const prefix = 'first-stage-fstab-native-audit-';
const freezePaths = [`${owned}/backend.h`, `${owned}/harness.cpp`, `${owned}/pins.json`,
  'docs/first-stage-fstab-native-audit.md', '.github/workflows/first-stage-fstab-native-audit.yml',
  'scripts/first-stage-fstab-native-audit.mjs', 'tests/first-stage-fstab-native-audit.test.mjs'].sort();
const MiB = 1024 ** 2;
const TEMP = '/home/runner/work/_temp';
const tools = { compiler: '/usr/bin/x86_64-linux-gnu-g++-13', readelf: '/usr/bin/x86_64-linux-gnu-readelf', packages: '/usr/bin/dpkg-query' };
export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
export const gitBlobId = bytes => createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
export const CLOSED_GATES = Object.freeze({ actualDtSelectionKnown: false, actualFstabSelectionKnown: false,
  overlaysApplied: false, xiaomiBinaryEquivalenceProven: false, nativeBinaryEquivalenceProven: false,
  firstStageMountsValidated: false, firstStageHandoffProven: false, donorEntryDispatchProven: false,
  cmdlineToEnforcementArgumentProven: false, kernelAndPolicyAcceptanceProven: false,
  permissiveBootValidated: false, unencryptedDataBootValidated: false,
  romInitExecuted: false, initExecuted: false, androidMountExecuted: false, androidExecExecuted: false,
  rebootExecuted: false, policyWritten: false, phonePartitionsRead: false, phonePartitionsWritten: false,
  deviceBootTested: false, readyToPackage: false, readyToFlash: false, installerIncluded: false,
  currentPhoneSelinuxChanged: false, currentDataDecrypted: false, candidateImagesCreated: false,
  selinuxValidated: false, binderValidated: false, vintfValidated: false, fullVintfValidated: false,
  avbReady: false, romValidated: false });
export const HISTORICAL_NEVERALLOW_BASELINE = Object.freeze({ checks: 5350, failures: 16, conflictingAllows: 8, bypassUsed: false });

export const FAILURE_DIAGNOSTIC_MAX_BYTES = 4096;
const diagnosticJson = value => JSON.stringify(value).replace(/[\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
  character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
const withheldFailureDiagnostic = diagnosticJson({ schema: 1, event: 'first-stage-fstab-native-audit-failure',
  failureOnly: true, auditSucceeded: false, finalPairReadbackVerified: false,
  notice: 'Verified final report pair unavailable; failure details withheld.' }) + '\n';

export function formatFailureDiagnostic(report, pairVerified = false) {
  if (pairVerified !== true || !report) return withheldFailureDiagnostic;
  if (report.nativeParserCompleted === true && Array.isArray(report.errors) && report.errors.length === 0) return '';
  const stageKeys = ['nativeHarnessBuilt', 'nativeHarnessExecuted', 'parserExecuted'];
  if (report.status !== 'blocked-native-parser-audit-incomplete' || report.nativeParserCompleted !== false
    || !Array.isArray(report.errors) || report.errors.some(error => typeof error !== 'string')
    || !Array.isArray(report.controls) || stageKeys.some(key => typeof report[key] !== 'boolean')
    || Object.keys(CLOSED_GATES).some(key => report[key] !== false)) return withheldFailureDiagnostic;
  const build = report.nativeBuildFailureDiagnostic;
  if (build !== undefined && (!build || (!Number.isInteger(build.exitCode) && build.exitCode !== null)
    || (build.signal !== null && (typeof build.signal !== 'string' || !/^SIG[A-Z0-9]{1,12}$/.test(build.signal)))
    || (build.spawnErrorCode !== null && (typeof build.spawnErrorCode !== 'string' || !/^[A-Z0-9_]{1,40}$/.test(build.spawnErrorCode)))
    || !Array.isArray(build.lines) || build.lines.length > 4 || build.lines.some(line => typeof line !== 'string')
    || Buffer.byteLength(diagnosticJson(build.lines), 'utf8') > 900 || typeof build.truncated !== 'boolean'
    || (build.exitCode === 0 && build.signal === null && build.spawnErrorCode === null))) return withheldFailureDiagnostic;
  let errorTextTruncated = false;
  const errorBudget = build ? 480 : 768;
  const errors = report.errors.slice(0, 4).map(error => {
    let text = '';
    for (const character of error) {
      if (Buffer.byteLength(diagnosticJson(text + character), 'utf8') > errorBudget) { errorTextTruncated = true; break; }
      text += character;
    }
    return text;
  });
  // Stage facts come only from the verified serialized report; they do not establish audit success or readiness.
  const line = diagnosticJson({ schema: 1, event: 'first-stage-fstab-native-audit-failure', failureOnly: true,
    auditSucceeded: false, finalPairReadbackVerified: true, readinessEstablished: false,
    stageFacts: { ...Object.fromEntries(stageKeys.map(key => [key, report[key]])), controlsRecorded: report.controls.length },
    ...(build ? { nativeBuildFailureDiagnostic: { exitCode: build.exitCode, signal: build.signal,
      spawnErrorCode: build.spawnErrorCode, lines: build.lines, truncated: build.truncated } } : {}),
    errors, errorsOmitted: report.errors.length - errors.length, errorTextTruncated }) + '\n';
  return Buffer.byteLength(line, 'utf8') <= FAILURE_DIAGNOSTIC_MAX_BYTES ? line : withheldFailureDiagnostic;
}

export function summarizeNativeBuildFailure(result) {
  if (!result || (result.status === 0 && !result.signal && !result.error)) return undefined;
  const raw = typeof result.stderr === 'string' && result.stderr.trim() ? result.stderr : result.stdout ?? '';
  const clean = raw
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/(?:[A-Za-z]:)?\/(?:[^\s:()]+\/)*[^\s:()]+/g, value => path.basename(value))
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, ' ');
  const lines = clean.split(/\r?\n/).map(line => line.replace(/\s+/g, ' ').trim()).filter(Boolean);
  const compilerErrors = lines.filter(line => /(?:error:|fatal error:|undefined reference|collect2:|(^|\s)ld:|cannot find|multiple definition)/i.test(line));
  const candidates = compilerErrors.length ? compilerErrors : lines;
  const kept = []; let truncated = candidates.length > 4;
  for (const value of candidates.slice(0, 4)) {
    let text = '';
    for (const character of value) {
      if (Buffer.byteLength(diagnosticJson([...kept, text + character]), 'utf8') > 900) { truncated = true; break; }
      text += character;
    }
    if (text) kept.push(text);
    if (kept.length === 4 || Buffer.byteLength(diagnosticJson(kept), 'utf8') >= 900) {
      truncated ||= candidates.length > kept.length;
      break;
    }
  }
  return {
    exitCode: Number.isInteger(result.status) ? result.status : null,
    signal: typeof result.signal === 'string' && /^SIG[A-Z0-9]{1,12}$/.test(result.signal) ? result.signal : null,
    spawnErrorCode: typeof result.error?.code === 'string' && /^[A-Z0-9_]{1,40}$/.test(result.error.code) ? result.error.code : null,
    lines: kept,
    truncated,
  };
}

export function requireHosted(env = process.env, platform = process.platform, arch = process.arch,
  cwd = process.cwd()) {
  if (platform !== 'linux' || arch !== 'x64' || env.GITHUB_ACTIONS !== 'true'
    || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10' || env.RUNNER_ENVIRONMENT !== 'github-hosted'
    || env.RUNNER_OS !== 'Linux' || env.RUNNER_ARCH !== 'X64'
    || env.GITHUB_WORKSPACE !== '/home/runner/work/vayu-miui-a10/vayu-miui-a10'
    || cwd !== env.GITHUB_WORKSPACE || env.RUNNER_TEMP !== TEMP
    || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID ?? '') || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT ?? '')
    || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '')) throw new Error('Exact hosted repository/workspace/CWD/temp required');
}

function canonicalDirectory(directory) {
  if (!path.isAbsolute(directory) || path.normalize(directory) !== directory) throw new Error('Canonical absolute directory required');
  let current = '/';
  for (const part of directory.split('/').filter(Boolean)) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Directory symlink/non-directory rejected');
  }
}

export function createIncludeDirectories(work) {
  canonicalDirectory(work);
  for (const relative of ['include', 'include/android-base', 'include/fstab']) {
    const directory = path.join(work, relative);
    fs.mkdirSync(directory, { mode: 0o700 });
    canonicalDirectory(directory);
  }
}

const identity = stat => Object.fromEntries(['dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtimeNs', 'ctimeNs']
  .map(key => [key, String(stat[key])]));
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function ordinaryBytes(filename, maximum) {
  canonicalDirectory(path.dirname(filename));
  const before = fs.lstatSync(filename, { bigint: true });
  if (!before.isFile() || before.nlink !== 1n || before.size > BigInt(maximum)) throw new Error('Bounded ordinary nlink=1 input required');
  const baseline = identity(before);
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    if (!equal(identity(fs.fstatSync(fd, { bigint: true })), baseline)) throw new Error('Input changed while opening');
    const bytes = Buffer.alloc(Number(before.size)); let used = 0;
    while (used < bytes.length) { const count = fs.readSync(fd, bytes, used, bytes.length - used, null); if (!count) throw new Error('Short ordinary input'); used += count; }
    if (fs.readSync(fd, Buffer.alloc(1), 0, 1, null) !== 0 || !equal(identity(fs.fstatSync(fd, { bigint: true })), baseline)
      || !equal(identity(fs.lstatSync(filename, { bigint: true })), baseline)) throw new Error('Input changed while reading');
    return { bytes, identity: baseline, sha256: digest(bytes) };
  } finally { fs.closeSync(fd); }
}

class InputLedger {
  rows = [];
  read(filename, maximum = MiB) {
    if (this.rows.length >= 256) throw new Error('Input identity budget exhausted');
    const row = { file: filename, maximum }; this.rows.push(row);
    try { const result = ordinaryBytes(filename, maximum); row.before = { identity: result.identity, sha256: result.sha256 }; return result.bytes; }
    catch (error) { row.baselineError = String(error.message).slice(0, 1024); throw error; }
  }
  rehash() {
    return this.rows.map(row => {
      try { const after = ordinaryBytes(row.file, row.maximum); return { ...row, after: { identity: after.identity, sha256: after.sha256 },
        unchanged: Boolean(row.before && equal(row.before.identity, after.identity) && row.before.sha256 === after.sha256) }; }
      catch (error) { return { ...row, unchanged: false, rehashError: String(error.message).slice(0, 1024) }; }
    });
  }
}

class OutputLedger {
  owned = new Map();
  directories = new Map();
  captureDirectory(directory) {
    canonicalDirectory(directory);
    const stat = fs.lstatSync(directory, { bigint: true });
    const current = Object.fromEntries(['dev', 'ino', 'mode', 'uid', 'gid'].map(key => [key, String(stat[key])]));
    const previous = this.directories.get(directory);
    if (previous && !equal(previous, current)) throw new Error('Captured output directory identity changed');
    if (!previous) this.directories.set(directory, current);
  }
  write(filename, bytes, maximum = MiB) {
    const expectedBytes = Buffer.from(bytes);
    if (expectedBytes.length > maximum) throw new Error('Output budget exhausted');
    const directory = path.dirname(filename); this.captureDirectory(directory);
    const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    try {
      const stat = fs.fstatSync(fd, { bigint: true });
      if (!stat.isFile() || stat.nlink !== 1n) throw new Error('Ordinary output required');
      const captured = { identity: Object.fromEntries(['dev', 'ino', 'mode', 'uid', 'gid'].map(k => [k, String(stat[k])])), bytes: expectedBytes, maximum };
      this.owned.set(filename, captured); this.captureDirectory(directory); fs.writeFileSync(fd, expectedBytes); fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    this.verify(filename);
  }
  verify(filename) {
    const expected = this.owned.get(filename); if (!expected) throw new Error('Unowned output');
    this.captureDirectory(path.dirname(filename));
    const actual = ordinaryBytes(filename, expected.maximum);
    this.captureDirectory(path.dirname(filename));
    if (!Object.entries(expected.identity).every(([key, value]) => actual.identity[key] === value) || !actual.bytes.equals(expected.bytes)) throw new Error('Output changed');
  }
  remove(filename) {
    const expected = this.owned.get(filename); if (!expected) return;
    this.captureDirectory(path.dirname(filename));
    let stat;
    try { stat = fs.lstatSync(filename, { bigint: true }); } catch (error) { if (error.code === 'ENOENT') return; throw error; }
    if (!stat.isFile() || stat.nlink !== 1n || !Object.entries(expected.identity).every(([key, value]) => String(stat[key]) === value)) {
      throw new Error('Refusing to remove an output with changed identity');
    }
    fs.unlinkSync(filename);
  }
}

export function writePairVerifiedOutput(outputPath = process.env.GITHUB_OUTPUT, runnerTemp = TEMP) {
  if (typeof outputPath !== 'string' || !path.isAbsolute(outputPath) || path.normalize(outputPath) !== outputPath
    || path.dirname(path.dirname(outputPath)) !== runnerTemp
    || path.basename(path.dirname(outputPath)) !== '_runner_file_commands'
    || !/^set_output_[A-Za-z0-9_-]+$/.test(path.basename(outputPath))) {
    throw new Error('Canonical hosted runner output file required');
  }
  const commandDirectory = path.dirname(outputPath);
  canonicalDirectory(runnerTemp);
  canonicalDirectory(commandDirectory);
  const before = fs.lstatSync(outputPath, { bigint: true });
  if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1n || before.size > 1024n * 1024n) {
    throw new Error('Bounded ordinary hosted runner output file required');
  }
  const initialIdentity = identity(before);
  const fd = fs.openSync(outputPath, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW);
  try {
    if (!equal(identity(fs.fstatSync(fd, { bigint: true })), initialIdentity)
      || !equal(identity(fs.lstatSync(outputPath, { bigint: true })), initialIdentity)) {
      throw new Error('Hosted runner output identity changed before marker write');
    }
    const marker = Buffer.from('pair_verified=true\n');
    let offset = 0;
    while (offset < marker.length) offset += fs.writeSync(fd, marker, offset, marker.length - offset, null);
    fs.fsyncSync(fd);
    const after = identity(fs.fstatSync(fd, { bigint: true }));
    const pathAfter = identity(fs.lstatSync(outputPath, { bigint: true }));
    const expectedSize = before.size + BigInt(marker.length);
    if (!equal(after, pathAfter) || after.dev !== initialIdentity.dev || after.ino !== initialIdentity.ino
      || after.nlink !== '1' || after.size !== String(expectedSize)) {
      throw new Error('Hosted runner output marker readback failed');
    }
  } finally { fs.closeSync(fd); }
}

function parseGitiles(bytes) {
  if (bytes.length > MiB || !bytes.toString('utf8').startsWith(")]}'\n")) throw new Error('Bounded Gitiles JSON required');
  return JSON.parse(bytes.toString('utf8').slice(5));
}
function normalizedTreeEntries(entries) {
  if (!Array.isArray(entries) || entries.length > 4096) throw new Error('Bounded Git tree entries required');
  const names = new Set();
  return entries.map(entry => {
    const mode = typeof entry.mode === 'string' ? Number.parseInt(entry.mode, 8) : entry.mode;
    if (typeof entry.name !== 'string' || !entry.name || /[\0/]/.test(entry.name) || !/^[a-f0-9]{40}$/.test(entry.id)
      || ![16384, 33188, 33261, 40960, 57344].includes(mode)
      || (mode === 16384 ? entry.type !== 'tree' : mode === 57344 ? entry.type !== 'commit' : entry.type !== 'blob')) throw new Error('Malformed Git tree row');
    if (names.has(entry.name)) throw new Error('Duplicate Git tree name');
    names.add(entry.name);
    return { ...entry, mode };
  });
}
export function gitTreeId(entries) {
  const normalized = normalizedTreeEntries(entries).map(entry => ({ ...entry, order: Buffer.from(entry.name + (entry.type === 'tree' ? '/' : '')) }))
    .sort((a, b) => Buffer.compare(a.order, b.order));
  const body = Buffer.concat(normalized.flatMap(entry => [Buffer.from(`${entry.mode.toString(8)} ${entry.name}\0`), Buffer.from(entry.id, 'hex')]));
  return createHash('sha1').update(`tree ${body.length}\0`).update(body).digest('hex');
}
export function verifyTree(source, files, commit, trees) {
  if (commit.commit !== source.commit || commit.tree !== source.rootTree) throw new Error('Pinned commit/root tree differs');
  for (const pin of source.trees) {
    const tree = trees[pin.path];
    if (!tree || tree.id !== pin.id || gitTreeId(tree.entries) !== pin.id) throw new Error(`Pinned tree differs: ${pin.path}`);
    if (pin.path) {
      const slash = pin.path.lastIndexOf('/'), parent = trees[slash < 0 ? '' : pin.path.slice(0, slash)];
      const row = parent && normalizedTreeEntries(parent.entries).find(entry => entry.name === pin.path.slice(slash + 1));
      if (!row || row.type !== 'tree' || row.id !== pin.id) throw new Error('Pinned tree ancestry differs');
    }
  }
  for (const file of files) {
    const slash = file.path.lastIndexOf('/'), parent = trees[file.path.slice(0, slash)];
    const row = parent && normalizedTreeEntries(parent.entries).find(entry => entry.name === file.path.slice(slash + 1));
    if (!row || row.type !== 'blob' || row.mode !== 33188 || row.id !== file.gitBlob) throw new Error(`Pinned source blob differs: ${file.id}`);
  }
}
export function authenticate(bytes, pin, label) {
  if (bytes.length !== pin.bytes || digest(bytes) !== pin.sha256) throw new Error(`${label}: length/SHA-256 mismatch`);
  if (gitBlobId(bytes) !== pin.gitBlob) throw new Error(`${label}: Git blob mismatch`);
}
function projectRange(bytes, range) {
  const lines = bytes.toString('utf8').match(/[^\n]*\n|[^\n]+$/g) ?? [];
  if (!Number.isInteger(range.firstLine) || !Number.isInteger(range.lastLine) || range.firstLine < 1 || range.lastLine < range.firstLine || range.lastLine > lines.length) throw new Error('Invalid AOSP source range');
  const result = Buffer.from(lines.slice(range.firstLine - 1, range.lastLine).join(''));
  if (result.length !== range.bytes || digest(result) !== range.sha256) throw new Error(`${range.id}: pinned range mismatch`);
  return result.toString('utf8');
}
function projectionText(sources, pins) {
  const source = pins.files.find(file => file.id === 'fstab-parser');
  if (!source || source.ranges?.length !== 2) throw new Error('Two pinned parser ranges required');
  const bodies = source.ranges.map(range => projectRange(sources[source.id], range));
  return 'using android::base::ParseByteCount;\nusing android::base::ParseInt;\nusing android::base::Split;\nusing android::base::StartsWith;\n'
    + bodies.join('') + '\n';
}
export async function fetchBounded(url, maximum, { fetchImpl = fetch, pause = delay, now = () => performance.now() } = {}) {
  const endpoint = new URL(url);
  if (endpoint.protocol !== 'https:' || endpoint.hostname !== 'android.googlesource.com' || endpoint.username || endpoint.password
      || !Number.isSafeInteger(maximum) || maximum <= 0 || maximum > 2 * MiB) throw new Error('Pinned source endpoint/budget required');
  const deadline = now() + 65000, retryStatus = new Set([429, 500, 502, 503, 504]);
  const transientCodes = new Set(['ECONNRESET', 'ETIMEDOUT', 'EAI_AGAIN', 'UND_ERR_SOCKET',
    'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT']);
  const checkDeadline = () => { if (now() >= deadline) throw new Error('Pinned source request deadline exhausted'); };
  for (let attempt = 0; attempt < 3; attempt++) {
    const remaining = deadline - now();
    if (remaining <= 0) throw new Error('Pinned source request deadline exhausted');
    const signal = AbortSignal.timeout(Math.min(20000, Math.ceil(remaining)));
    let response;
    try {
      response = await fetchImpl(url, { redirect: 'error', signal });
      if (!response.ok || !response.body) {
        const error = new Error(`Pinned source request failed: ${response.status}`);
        error.retryableSourceRequest = retryStatus.has(response.status); throw error;
      }
      checkDeadline(); signal.throwIfAborted();
      const chunks = []; let length = 0;
      // Release the reader on failure; the catch below cancels without awaiting transport cleanup.
      for await (const chunk of response.body.values({ preventCancel: true })) {
        length += chunk.length;
        if (length > maximum) throw new Error('Source response budget exhausted');
        checkDeadline(); signal.throwIfAborted(); chunks.push(chunk);
      }
      checkDeadline(); signal.throwIfAborted();
      return Buffer.concat(chunks, length);
    } catch (error) {
      // Cleanup cannot replace a permanent status/size error or extend the request deadline.
      try { response?.body?.cancel().catch(() => {}); } catch { /* best-effort cancellation */ }
      const retry = error?.retryableSourceRequest ?? (['TimeoutError', 'AbortError'].includes(error?.name)
        || transientCodes.has(error?.cause?.code ?? error?.code));
      if (retry !== true || attempt === 2) throw error;
    }
    const backoff = 1000 * (attempt + 1);
    if (now() + backoff >= deadline) throw new Error('Pinned source request deadline exhausted');
    await pause(backoff);
  }
}
function host(command, args, cwd, input) {
  const native = path.dirname(command) === cwd && /^fstab-parser-[a-z0-9-]+$/.test(path.basename(command));
  if (!native && !Object.values(tools).includes(command)) throw new Error('Unlisted host executable');
  return spawnSync(command, args, { cwd, input, encoding: 'utf8', timeout: command === tools.compiler ? 60000 : 15000,
    maxBuffer: 4 * MiB, env: { PATH: '/usr/bin:/bin', LC_ALL: 'C', LANG: 'C', TMPDIR: cwd } });
}
function requireExit(result, label) {
  if (result.error || result.signal || result.status !== 0) throw new Error(`${label} failed (${result.status ?? result.signal ?? result.error?.code})`);
}
function validateElf(bytes, symbols) {
  if (bytes.length < 64 || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[4] !== 2 || bytes[5] !== 1
    || ![2, 3].includes(bytes.readUInt16LE(16)) || bytes.readUInt16LE(18) !== 62) throw new Error('Host x86_64 ELF required');
  const forbidden = /^(?:mount|umount|umount2|reboot|execv|execve|execvp|ioctl|open|open64|openat|opendir|readdir|closedir|access|fopen|fopen64|readlink|stat|lstat|sysconf|security_setenforce|setcon)$/;
  const imports = [...symbols.matchAll(/\bUND\s+(\S+)/g)].map(match => match[1].split('@')[0]);
  if (!imports.length || imports.some(name => forbidden.test(name))) throw new Error('Forbidden direct filesystem/device import');
  return { bytes: bytes.length, sha256: digest(bytes), class: 'ELF64', machine: 'x86_64', directForbiddenImports: [],
    imports: [...new Set(imports)].sort(), androidBinary: false };
}

const boolFlags = () => ({ wait: false, check: false, firstStageMount: false, logical: false, avb: false, formattable: false,
  crypt: false, forceCrypt: false, forceFdeOrFbe: false, fileEncryption: false, slotSelect: false, slotSelectOther: false,
  quota: false, lateMount: false, noFail: false });
function expectedEntry({ source, mountPoint, fsType, mountFlags = 0, fsOptions = '', logicalName = '', keyLoc = '', metadataKeyDir = '',
  metadataEncryption = '', encryptionOptions = '', vbmetaPartition = '', avbKeys = '', length = 0, reservedSize = 0, zramSize = 0, flags = {} }) {
  return { source, mountPoint, fsType, mountFlags, fsOptions, logicalName, keyLoc, metadataKeyDir, metadataEncryption, encryptionOptions,
    vbmetaPartition, avbKeys, length, reservedSize, zramSize, flags: { ...boolFlags(), ...flags } };
}
function fixture(text) { return Buffer.from(text.endsWith('\n') ? text : `${text}\n`); }
const cases = [
  { id: 'valid-ordinary-flags-and-order', input: fixture('# synthetic only\n/dev/block/by-name/system /system ext4 ro,discard wait,first_stage_mount,logical,avb=vbmeta_system,length=4096,reservedsize=4096\n/dev/block/by-name/vendor /vendor ext4 ro,barrier=1 wait,first_stage_mount\ntmpfs /mnt tmpfs nosuid,nodev,noexec defaults\n'),
    expected: { ok: true, entries: [
      expectedEntry({ source: '/dev/block/by-name/system', mountPoint: '/system', fsType: 'ext4', mountFlags: 1, fsOptions: 'discard', logicalName: '/dev/block/by-name/system', vbmetaPartition: 'vbmeta_system', length: 4096, reservedSize: 4096, flags: { wait: true, firstStageMount: true, logical: true, avb: true } }),
      expectedEntry({ source: '/dev/block/by-name/vendor', mountPoint: '/vendor', fsType: 'ext4', mountFlags: 1, fsOptions: 'barrier=1', flags: { wait: true, firstStageMount: true } }),
      expectedEntry({ source: 'tmpfs', mountPoint: '/mnt', fsType: 'tmpfs', mountFlags: 14 }),
    ] }, stderr: '' },
  { id: 'encryption-and-metadata-fields', input: fixture('/dev/block/by-name/userdata /data f2fs rw,discard wait,check,forceencrypt=/metadata\n/dev/block/by-name/meta /metadata ext4 noatime wait,first_stage_mount,logical\n/dev/block/by-name/secure /secure ext4 ro,noatime wait,first_stage_mount,fileencryption=aes-256-xts:aes-256-cts+inlinecrypt,metadata_encryption=aes-256-xts,keydirectory=/metadata/vold\n'),
    expected: { ok: true, entries: [
      expectedEntry({ source: '/dev/block/by-name/userdata', mountPoint: '/data', fsType: 'f2fs', fsOptions: 'discard', keyLoc: '/metadata', flags: { wait: true, check: true, forceCrypt: true } }),
      expectedEntry({ source: '/dev/block/by-name/meta', mountPoint: '/metadata', fsType: 'ext4', mountFlags: 1024, logicalName: '/dev/block/by-name/meta', flags: { wait: true, firstStageMount: true, logical: true } }),
      expectedEntry({ source: '/dev/block/by-name/secure', mountPoint: '/secure', fsType: 'ext4', mountFlags: 1025, keyLoc: '', metadataKeyDir: '/metadata/vold', metadataEncryption: 'aes-256-xts', encryptionOptions: 'aes-256-xts:aes-256-cts+inlinecrypt', flags: { wait: true, firstStageMount: true, fileEncryption: true } }),
    ] }, stderr: '' },
  { id: 'missing-fs-manager-column', input: fixture('/dev/block/by-name/system /system ext4 ro'), expected: { ok: false, entries: [] }, stderr: 'Error parsing fs_mgr_options\n' },
  { id: 'slot-selection-stub-rejects-boundary', input: fixture('/dev/block/system /system ext4 ro wait,slotselect'), expected: { ok: false, entries: [] }, stderr: 'Error updating for slotselect\n' },
  { id: 'comment-only-no-entries', input: fixture('# synthetic comment, no rows'), expected: { ok: false, entries: [] }, stderr: 'No entries found in fstab\n' },
  { id: 'percent-zram-host-query-blocked', input: fixture('/dev/block/zram0 none swap defaults zramsize=20%'), expected: { boundary: true }, stderr: 'native parser harness rejected: host sysconf is outside the parser audit boundary\n' },
];

export function makeFixtures() { return Object.fromEntries(cases.map(row => [row.id, row.input])); }

export const SECCOMP_CONTROL_INPUT = '/dev/block/synthetic /synthetic ext4 ro wait\n';

export function validateNativeResult(result, expected) {
  const expectedStatus = expected.boundary ? 2 : 0;
  if (result.error || result.signal || result.status !== expectedStatus || Buffer.byteLength(result.stdout ?? '') > MiB
    || Buffer.byteLength(result.stderr ?? '') > 65536 || result.stderr !== expected.stderr) throw new Error(`${expected.id ?? 'native'} process metadata/stderr differs`);
  if (expected.boundary) {
    if (result.stdout !== '') throw new Error('Blocked host query emitted parser output');
    return { boundary: 'host-sysconf-rejected', stderr: result.stderr };
  }
  if (!result.stdout.endsWith('\n')) throw new Error('Native parser output must have one final newline');
  const value = JSON.parse(result.stdout);
  if (!value || Object.keys(value).sort().join(',') !== 'entries,entryCount,ok,sandbox,schema' || value.schema !== 1 || value.sandbox !== true
    || value.ok !== expected.ok || value.entryCount !== expected.entries.length || !Array.isArray(value.entries)
    || JSON.stringify(value.entries) !== JSON.stringify(expected.entries)) throw new Error(`${expected.id ?? 'native'} parser observation differs`);
  return value;
}

export function validateFixtureResult(id, result) {
  const scenario = cases.find(row => row.id === id);
  if (!scenario) throw new Error('Known native parser fixture required');
  return validateNativeResult(result, { id, ...scenario.expected, stderr: scenario.stderr });
}

export function validateProject(roms, plan) {
  const expected = { donor: ['raphael', '10', 'V12.0.6.0.QFKMIXM', '07255317488e52a0962470a8e2622475'],
    base: ['vayu', '11', 'V12.0.6.0.RJUMIXM', 'eccd7da42b35f027c314b508d4675e31'] };
  if (!Array.isArray(roms) || roms.length !== 2 || !plan || plan.target !== 'vayu'
    || ['readyToPackage', 'readyToFlash', 'deviceBootTested'].some(key => plan[key] !== false)
    || plan.deviceWriteAuthorization?.partitionWritesAuthorized !== false || plan.deviceWriteAuthorization?.phonePartitionsWritten !== false) throw new Error('Fixed offline project identity/closed gates required');
  for (const [role, values] of Object.entries(expected)) {
    const rows = roms.filter(row => row.role === role);
    if (rows.length !== 1 || ['device', 'android', 'version', 'md5'].some((key, i) => rows[0][key] !== values[i])) throw new Error('Selected ROM identity differs');
  }
}

export function validatePins(pins) {
  const expectedTrees = [
    ['', 'a8c5c6b5144cb27cd55cb602c231840dd3d1905e'],
    ['base', 'f647c2306e843acdf705db93e6cdda153ecafd32'],
    ['base/include', '5f7a48b2f902accb9bc770fbeca415ec24d14e07'],
    ['base/include/android-base', 'a728ac3de76484c9653d174b6d85cf4a5502ffa2'],
    ['fs_mgr', '4cb87612ffc3c8d6d4269aeed326cb2684dce956'],
    ['fs_mgr/include_fstab', '00cdf4cc3019519702405b0b5abac53ab6c2b3d2'],
    ['fs_mgr/include_fstab/fstab', '3fb916cb42f53ab3c9f20b825236df832558bd2f'],
  ];
  const wanted = new Map([
    ['fstab-parser', ['fs_mgr/fs_mgr_fstab.cpp', 31673, 'b9f125c286641c8e3bb029f1857e200f4761cb395181cf9842c934735d2d3748', '8a2207870fc5e2fbb1a20ec32a07378d6e9e04b1']],
    ['strings-library', ['base/strings.cpp', 3970, 'b3d60f990bd11741f0c9e4651e99122331b64f9d38adc9c66415857c007e2c39', '40b2bf2705af991ecaf8468ed1808091c2983e16']],
    ['fstab-header', ['fs_mgr/include_fstab/fstab/fstab.h', 4057, '6afb8b99f59b588b7e0a189a955b7f0d9ceedbeadd5f5c08ad35e94bef97e9f6', '7cf4f8997190dca1f0b6ca7395fab334dfd7d1e0']],
    ['strings-header', ['base/include/android-base/strings.h', 3401, 'f6a44856aabdfb7934ef318f2289eed4162cc409ed196921c1f1ad31d1b664f9', '14d534a3b302ba0bc1e54344279c676c812d0b14']],
    ['file-header', ['base/include/android-base/file.h', 3945, '675ebb4c31bced4f7342e40844e435c985c1df53da0428bb569a04ae2e76c903', 'c62256277ac764522915f7ff0f5fafd7cd39f65d']],
    ['macros-header', ['base/include/android-base/macros.h', 5816, 'ed5e0d7ae3ce9ed19f87ffcec27c31c11b26f5778c4dd92c2eecd30c6af6ede6', '5abf5141f40c9b262f65a3a047331b1dd1ee5f91']],
    ['off64-header', ['base/include/android-base/off64_t.h', 761, '0a9a2d66fea5f064f3138a9208e8939cc38cfb3a9a60564f5888eb9e3d05d1ae', 'e6b71b81e1fb055059bd0e1df4835e2c31a95d83']],
    ['unique-fd-header', ['base/include/android-base/unique_fd.h', 9103, 'a0f7d9f723d916fa8ae368581a48694cc5c739bb583d8013585de531300c550f', 'c4a0aad0f2376d67019aef562a9b8998a8720ca1']],
    ['parseint-header', ['base/include/android-base/parseint.h', 4001, 'b6a36222e79416e514f160ee2c45387bd88b2b9310feeef3d1ab08132f571f6b', 'be8b97b788eed9f93e2be4346278f3cafcac3711']],
  ]);
  if (pins.schema !== 1 || pins.repository !== 'lyanteo/vayu-miui-a10' || pins.source?.id !== 'core'
    || pins.source.url !== 'https://android.googlesource.com/platform/system/core'
    || pins.source.commit !== '6072de17cd812daf238092695f26a552d3122f8c'
    || pins.source.rootTree !== 'a8c5c6b5144cb27cd55cb602c231840dd3d1905e' || pins.files.length !== wanted.size
    || pins.source.trees.length !== expectedTrees.length
    || expectedTrees.some(([treePath, id], index) => pins.source.trees[index]?.path !== treePath || pins.source.trees[index]?.id !== id)) {
    throw new Error('Fixed AOSP R source pin set required');
  }
  for (const [id, values] of wanted) {
    const file = pins.files.find(row => row.id === id);
    if (!file || [file.path, file.bytes, file.sha256, file.gitBlob].some((value, i) => value !== values[i])) throw new Error(`Source pin changed: ${id}`);
  }
  const parser = pins.files.find(file => file.id === 'fstab-parser');
  const expectedRanges = [
    ['parser-helpers', 52, 296, 9935, '25bfdff30563bc4e7c60b3243e011477ac196c960cbb727620b9dc2cbff9c707'],
    ['read-fstab-file', 425, 509, 2264, 'cf1ddf22df448c2131b786f04c038d50b9920b0e862389790ebc0ac1aed40950'],
  ];
  if (parser.ranges?.length !== expectedRanges.length || expectedRanges.some((row, i) => {
    const actual = parser.ranges[i]; return [actual.id, actual.firstLine, actual.lastLine, actual.bytes, actual.sha256].some((value, j) => value !== row[j]);
  })) throw new Error('Pinned AOSP parser source ranges changed');
}

function writeOrdinary(filename, bytes, maximum = 2 * MiB) {
  const contents = Buffer.from(bytes); if (contents.length > maximum) throw new Error('Private build input budget exceeded');
  const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, contents); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  const persisted = ordinaryBytes(filename, maximum).bytes;
  if (!persisted.equals(contents)) throw new Error('Persisted build input differs');
  return persisted;
}
function cleanupPrivate(directory) {
  if (!directory || path.dirname(directory) !== TEMP || !path.basename(directory).startsWith(prefix)) throw new Error('Private cleanup target identity required');
  canonicalDirectory(directory); let count = 0;
  const visit = (current, depth) => {
    if (depth > 8) throw new Error('Private cleanup depth budget');
    canonicalDirectory(current);
    for (const name of fs.readdirSync(current)) {
      if (++count > 512) throw new Error('Private cleanup count budget');
      const filename = path.join(current, name), stat = fs.lstatSync(filename);
      if (stat.isDirectory() && !stat.isSymbolicLink()) visit(filename, depth + 1);
      else if (stat.isFile() && stat.nlink === 1) fs.unlinkSync(filename);
      else throw new Error('Private cleanup link/nonordinary leaf rejected');
    }
    fs.rmdirSync(current);
  };
  visit(directory, 0);
}

function summary(report) {
  return `# Native first-stage fstab parser audit\n\nStatus: ${report.status}.\n\n`
    + `Pinned parser executed: ${report.parserExecuted}; parser paths exercised: 1 (ReadFstabFile, proc_mounts=false); native controls: ${report.controls.length}. `
    + 'Fixture equality covers only the selected harness JSON projection, not every FstabEntry member. '
    + 'This is parser behavior on synthetic memory fixtures only. Historical run 48129382363 was a separate source-function replay with mocked filesystem/property/directory I/O; neither run establishes Xiaomi DT/fstab selection, mount/device behavior, init execution, encryption support or boot. '
    + 'Historical SELinux neverallow baseline remains 5350 checks, 16 failures, eight conflicting allows; no -N bypass was used. '
    + 'Phone writes and every readiness gate remain false.\n'
    + (report.errors.length ? `\nBlocked: ${report.errors.join('; ')}\n` : '');
}

export async function main() {
  requireHosted();
  const command = process.argv[2]; if (process.argv.length > 3 || (command && command !== 'preflight')) throw new Error('Only audit or preflight is supported');
  canonicalDirectory(root); canonicalDirectory(TEMP);
  const ledger = new InputLedger();
  const baseFiles = ['port-plan.json', 'roms.json', ...freezePaths, `${owned}/freeze-manifest.json`];
  const loaded = {};
  for (const file of baseFiles) loaded[file] = ledger.read(path.join(root, file), 2 * MiB);
  const pins = JSON.parse(loaded[`${owned}/pins.json`]), roms = JSON.parse(loaded['roms.json']), plan = JSON.parse(loaded['port-plan.json']);
  validatePins(pins); validateProject(roms, plan);
  const freeze = JSON.parse(loaded[`${owned}/freeze-manifest.json`]);
  if (freeze.schema !== 1 || freeze.selfHash === true || freeze.files.length !== freezePaths.length
    || JSON.stringify(freeze.files.map(row => row.path).sort()) !== JSON.stringify(freezePaths)
    || freeze.files.some(row => typeof row.path !== 'string' || !/^[a-f0-9]{64}$/.test(row.sha256))) throw new Error('Hash-bound owned-file freeze manifest required');
  for (const row of freeze.files) {
    const bytes = loaded[row.path] ?? ledger.read(path.join(root, row.path), 2 * MiB);
    if (digest(bytes) !== row.sha256) throw new Error(`Frozen source file changed: ${row.path}`);
  }
  if (command === 'preflight') return;
  if (process.env.FIRST_STAGE_FSTAB_NATIVE_AUDIT_TESTS !== 'success' || process.env.FIRST_STAGE_FSTAB_NATIVE_AUDIT_TOOLS !== 'success') throw new Error('Required hosted tests/toolchain prerequisite missing');

  const reportDir = path.join(root, `${prefix}reports`), evidenceDir = path.join(root, `${prefix}evidence`);
  fs.mkdirSync(reportDir, { mode: 0o700 });
  try { fs.mkdirSync(evidenceDir, { mode: 0o700 }); } catch (error) { fs.rmdirSync(reportDir); throw error; }
  const output = new OutputLedger(), failures = [], controls = [], sourceEvidence = [];
  const evidenceManifest = [];
  const privateInputs = [];
  const report = { schema: 1, status: 'blocked-native-parser-audit-incomplete', run: process.env.GITHUB_RUN_ID,
    attempt: process.env.GITHUB_RUN_ATTEMPT, commit: process.env.GITHUB_SHA,
    scope: 'One pinned AOSP ReadFstabFile parser path (proc_mounts=false) with synthetic memory fixtures',
    parserPath: { function: 'ReadFstabFile', procMounts: false, variantsExercised: 1 },
    observationScope: 'Fixture equality covers only the selected JSON projection emitted by harness.cpp, not every FstabEntry member.',
    sourceRevision: pins.source.commit, sourceRootTree: pins.source.rootTree, nativeHarnessBuilt: false, nativeHarnessExecuted: false, parserExecuted: false, controls,
    sourceEvidence, evidence: evidenceManifest, inputs: [], privateInputs: [], errors: [], neverallowBaseline: HISTORICAL_NEVERALLOW_BASELINE,
    remainingObligations: ['Xiaomi proprietary DT/fstab selection and AOSP binary equivalence are unknown',
      'Mount/device behavior, init execution, encryption support, SELinux acceptance and boot are not exercised'], ...CLOSED_GATES };
  let work;
  let evidenceBytes = 0;
  const stageWork = (relative, bytes, maximum = 2 * MiB) => {
    const filename = path.join(work, relative), persisted = writeOrdinary(filename, bytes, maximum), measured = ordinaryBytes(filename, maximum);
    privateInputs.push({ file: relative, identity: measured.identity, sha256: measured.sha256, maximum });
    return persisted;
  };
  const saveEvidence = (name, bytes, maximum = MiB) => {
    if (!/^[A-Za-z0-9_.-]+$/.test(name) || evidenceBytes + Buffer.byteLength(bytes) > 32 * MiB) throw new Error('Evidence name/aggregate budget exceeded');
    const filename = path.join(evidenceDir, name), expected = Buffer.from(bytes); output.write(filename, expected, maximum);
    const persisted = ledger.read(filename, maximum); if (!persisted.equals(expected)) throw new Error('Persisted evidence differs');
    evidenceBytes += persisted.length; evidenceManifest.push({ file: name, bytes: persisted.length, sha256: digest(persisted) }); return persisted;
  };
  try {
    work = fs.mkdtempSync(path.join(TEMP, prefix)); canonicalDirectory(work);
    const commitBytes = await fetchBounded(`${pins.source.url}/+/${pins.source.commit}?format=JSON`, MiB);
    saveEvidence('aosp-commit.json', commitBytes); const commit = parseGitiles(commitBytes), trees = {};
    for (const treePin of pins.source.trees) {
      const url = `${pins.source.url}/+/${pins.source.commit}/${treePin.path}${treePin.path ? '/' : ''}?format=JSON`;
      const bytes = await fetchBounded(url, MiB); saveEvidence(`tree-${treePin.path.replaceAll('/', '__') || 'root'}.json`, bytes);
      trees[treePin.path] = parseGitiles(bytes);
    }
    verifyTree(pins.source, pins.files, commit, trees);
    const sources = {};
    for (const file of pins.files) {
      const response = await fetchBounded(`${pins.source.url}/+/${pins.source.commit}/${file.path}?format=TEXT`, 2 * MiB);
      const encoded = response.toString('ascii').trim();
      if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error(`Malformed source encoding: ${file.id}`);
      const bytes = Buffer.from(encoded, 'base64'); authenticate(bytes, file, file.id);
      const persisted = saveEvidence(`source-${file.id}.txt`, bytes, 2 * MiB); authenticate(persisted, file, `${file.id} evidence`);
      sources[file.id] = persisted;
      sourceEvidence.push({ id: file.id, path: file.path, bytes: persisted.length, sha256: digest(persisted), gitBlob: gitBlobId(persisted), commit: pins.source.commit });
    }
    const projectionBytes = Buffer.from(projectionText(sources, pins));
    saveEvidence('parser-projection.inc', projectionBytes, 2 * MiB);
    const projectionManifest = { source: 'fs_mgr/fs_mgr_fstab.cpp', commit: pins.source.commit,
      ranges: pins.files.find(file => file.id === 'fstab-parser').ranges, projectionBytes: projectionBytes.length, projectionSha256: digest(projectionBytes),
      parserBodiesByteIdentical: true };
    saveEvidence('parser-projection.json', Buffer.from(JSON.stringify(projectionManifest, null, 2) + '\n'));

    createIncludeDirectories(work);
    const workFiles = [
      ['parser-projection.inc', projectionBytes], ['backend.h', loaded[`${owned}/backend.h`]], ['harness.cpp', loaded[`${owned}/harness.cpp`]],
      ['strings.cpp', sources['strings-library']], ['include/android-base/strings.h', sources['strings-header']],
      ['include/android-base/file.h', sources['file-header']], ['include/android-base/macros.h', sources['macros-header']],
      ['include/android-base/off64_t.h', sources['off64-header']], ['include/android-base/unique_fd.h', sources['unique-fd-header']],
      ['include/android-base/parseint.h', sources['parseint-header']], ['include/fstab/fstab.h', sources['fstab-header']],
    ];
    for (const [relative, bytes] of workFiles) stageWork(relative, bytes);

    const packageNames = ['g++-13', 'gcc-13', 'binutils', 'libc6', 'libc6-dev', 'libstdc++6', 'libstdc++-13-dev'];
    const packageArgs = ['-W', '-f=${Package}\t${Version}\t${Architecture}\t${Status}\n', ...packageNames];
    const packages = host(tools.packages, packageArgs, work); requireExit(packages, 'host package inventory');
    const packageRows = packages.stdout.trim().split('\n').filter(Boolean);
    const installed = packageRows.map(row => row.split('\t'));
    if (installed.length !== packageNames.length || installed.some(row => row.length !== 4 || !packageNames.includes(row[0])
      || !row[1] || row[2] !== 'amd64' || row[3] !== 'install ok installed')
      || packageNames.some(name => installed.filter(row => row[0] === name).length !== 1)) throw new Error('Required installed amd64 compiler packages differ');
    report.toolchain = installed.map(([name, version, architecture]) => ({ name, version, architecture }));
    saveEvidence('host-packages.log', Buffer.from(packages.stdout + packages.stderr));
    for (const [name, command] of [['compiler-version', tools.compiler], ['readelf-version', tools.readelf]]) {
      const version = host(command, ['--version'], work); requireExit(version, `${name} measurement`); saveEvidence(`${name}.log`, Buffer.from(version.stdout + version.stderr));
    }

    const executable = path.join(work, 'fstab-parser-native');
    const compilerArgs = ['-std=c++17', '-D_GNU_SOURCE', '-O1', '-g0', '-pipe', '-Wall', '-Wextra', '-Werror=return-type',
      '-fno-omit-frame-pointer', '-fstack-protector-strong', '-Wl,-z,relro,-z,now', '-I', path.join(work, 'include'),
      path.join(work, 'harness.cpp'), path.join(work, 'strings.cpp'), '-o', executable];
    const build = host(tools.compiler, compilerArgs, work);
    saveEvidence('native-build.json', Buffer.from(JSON.stringify({ command: tools.compiler, args: compilerArgs, status: build.status,
      signal: build.signal, error: build.error?.message, stdout: build.stdout, stderr: build.stderr }, null, 2) + '\n'));
    report.nativeBuildFailureDiagnostic = summarizeNativeBuildFailure(build);
    requireExit(build, 'pinned parser compile/link');
    report.nativeHarnessBuilt = true;
    const initialElf = ordinaryBytes(executable, 16 * MiB), elf = initialElf.bytes;
    privateInputs.push({ file: path.basename(executable), identity: initialElf.identity, sha256: initialElf.sha256, maximum: 16 * MiB });
    saveEvidence('native-parser-x86_64.elf', elf, 16 * MiB);
    const symbolResult = host(tools.readelf, ['--wide', '--symbols', executable], work); requireExit(symbolResult, 'ELF import inspection');
    saveEvidence('native-symbols.log', Buffer.from(symbolResult.stdout + symbolResult.stderr), 4 * MiB);
    const metadata = validateElf(elf, symbolResult.stdout); saveEvidence('native-elf.json', Buffer.from(JSON.stringify(metadata, null, 2) + '\n'));
    const headerResult = host(tools.readelf, ['--wide', '--file-header', '--program-headers', '--dynamic', executable], work);
    requireExit(headerResult, 'ELF metadata inspection'); saveEvidence('native-elf-details.log', Buffer.from(headerResult.stdout + headerResult.stderr), 4 * MiB);

    const openControl = host(executable, ['--blocked-open-control'], work, SECCOMP_CONTROL_INPUT);
    controls.push({ id: 'seccomp-blocked-openat', status: openControl.status, signal: openControl.signal,
      passed: !openControl.error && openControl.status === null && openControl.signal === 'SIGSYS' && openControl.stdout === '' });
    saveEvidence('control-seccomp-open.json', Buffer.from(JSON.stringify(controls.at(-1), null, 2) + '\n'));
    if (!controls.at(-1).passed) throw new Error('Blocked openat syscall control failed');
    report.nativeHarnessExecuted = true;

    for (const scenario of cases) {
      const fixtureFile = saveEvidence(`fixture-${scenario.id}.txt`, scenario.input, 65536);
      const persistedFixture = stageWork(`fixture-${scenario.id}.txt`, fixtureFile, 65536);
      if (!persistedFixture.equals(scenario.input)) throw new Error(`Fixture persisted bytes differ: ${scenario.id}`);
      const result = host(executable, [], work, persistedFixture);
      report.parserExecuted = true;
      const observed = validateFixtureResult(scenario.id, result);
      const row = { id: scenario.id, inputBytes: persistedFixture.length, inputSha256: digest(persistedFixture),
        status: result.status, signal: result.signal, stderr: result.stderr, observation: observed };
      controls.push({ ...row, passed: true }); saveEvidence(`native-${scenario.id}.json`, Buffer.from(JSON.stringify(row, null, 2) + '\n'));
    }
    const afterElf = ordinaryBytes(executable, 16 * MiB);
    if (!afterElf.bytes.equals(elf) || !equal(afterElf.identity, initialElf.identity)) throw new Error('Native ELF bytes/metadata changed during parser controls');
  } catch (error) { failures.push(String(error.message).slice(0, 2048)); }

  const privateIntegrity = privateInputs.map(row => {
    try { const after = ordinaryBytes(path.join(work, row.file), row.maximum); return { file: row.file, sha256Before: row.sha256,
      sha256After: after.sha256, identityUnchanged: equal(row.identity, after.identity), unchanged: row.sha256 === after.sha256 && equal(row.identity, after.identity) }; }
    catch (error) { return { file: row.file, sha256Before: row.sha256, unchanged: false, error: String(error.message).slice(0, 512) }; }
  });
  if (privateIntegrity.some(row => row.unchanged !== true)) failures.push('One or more private compiler/parser inputs changed or failed metadata recheck');
  report.privateInputs = privateIntegrity;
  const integrity = ledger.rehash();
  if (integrity.some(row => !row.before || row.unchanged !== true)) failures.push('One or more project/evidence inputs changed or failed final rehash');
  report.inputs = integrity.map(row => ({ file: row.file.startsWith(root + path.sep) ? path.relative(root, row.file) : 'runner-evidence',
    sha256Before: row.before?.sha256 ?? null, sha256After: row.after?.sha256 ?? null, unchanged: row.unchanged === true,
    baselineError: row.baselineError, rehashError: row.rehashError }));
  report.errors = [...new Set(failures)].slice(0, 32);
  const completed = report.parserExecuted && report.controls.length === cases.length + 1 && report.controls.every(control => control.passed === true)
    && report.errors.length === 0;
  report.status = completed ? 'completed-native-pinned-aosp-parser-behavior-only' : 'blocked-native-parser-audit-incomplete';
  report.nativeParserCompleted = completed;
  report.sourceEvidence = sourceEvidence;
  report.evidenceBytes = evidenceBytes;
  if (work) { try { cleanupPrivate(work); } catch (error) { report.errors.push(`private cleanup: ${String(error.message).slice(0, 1024)}`); report.nativeParserCompleted = false; report.status = 'blocked-native-parser-audit-incomplete'; } }
  let verifiedReport;
  try {
    const json = Buffer.from(JSON.stringify(report, null, 2) + '\n'), text = Buffer.from(summary(report));
    const reportPath = path.join(reportDir, 'first-stage-fstab-native-audit.json'), summaryPath = path.join(reportDir, 'summary.md');
    try {
      output.write(summaryPath, text, MiB);
      output.write(reportPath, json, MiB);
      output.verify(summaryPath); output.verify(reportPath);
    } catch (error) {
      for (const filename of [reportPath, summaryPath]) {
        try { output.remove(filename); } catch { /* retain only identity-uncertain output and fail the run */ }
      }
      throw error;
    }
    writePairVerifiedOutput();
    process.stdout.write('first-stage-fstab-native-audit-final-pair-verified\n');
    verifiedReport = JSON.parse(json.toString('utf8'));
  } catch (error) { report.errors.push(`report persistence: ${String(error.message).slice(0, 1024)}`); }
  if (!report.nativeParserCompleted || report.errors.length) {
    process.exitCode = 1;
    process.stderr.write(formatFailureDiagnostic(verifiedReport, verifiedReport !== undefined));
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => { process.exitCode = 1; process.stderr.write(formatFailureDiagnostic()); });
}
