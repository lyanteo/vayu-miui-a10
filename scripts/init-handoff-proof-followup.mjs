import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { createBrotliDecompress, gunzipSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = path.join(project, 'init-handoff-proof-followup-reports');
const hostedProject = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
const hostedTemp = '/home/runner/work/_temp';
export const OUTPUT_MAX_BYTES = 2 * 1024 * 1024;
export const EXTRACTION_DEADLINE_MS = 25 * 60 * 1000;
export const EXTRACTION_TERMINATE_GRACE_MS = 2000;
export const EXTRACTION_REAP_GRACE_MS = 5000;
export const EXTRACTION_COMPRESSED_OVERHEAD_BYTES = 512 * 1024 * 1024;
export const PORT_PLAN_MAX_BYTES = 512 * 1024;
export const PINS = Object.freeze({
  previousReport: { run: '48127701380', bytes: 330820,
    sha256: '1cf00f49c654593dbc36d2c62990b5684da0691070e46f86210b9870e38c5f81' },
  firstStage: { bytes: 1778624, sha256: '8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f', entry: 0x25d000 },
  donor: { bytes: 771760, sha256: '9b3598d47639fdbb37277036450a0be9f715ae0071863c1a32714adc6751a069', entry: 0x24000 },
  base: { md5: 'eccd7da42b35f027c314b508d4675e31', sha256: 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339',
    device: 'vayu', android: '11', version: 'V12.0.6.0.RJUMIXM' },
  donorRom: { md5: '07255317488e52a0962470a8e2622475', sha256: 'a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56',
    device: 'raphael', android: '10', version: 'V12.0.6.0.QFKMIXM' },
  historicalElfParser: '5a2ce00064858d9a9cb0ccf5b64210f6f48921a85ab6865e850a3c2bd66f5f3d',
  roms: { bytes: 633, sha256: '499ad8e367f2a6f099c7e0dbc2dce1c8fa7b95e5045c652e95d7dc338ad3c863' },
});

export const SOURCE_CLOSURE_PINS = Object.freeze([
  { path: 'scripts/init-permissive-audit.mjs', bytes: 102423, sha256: '5a2ce00064858d9a9cb0ccf5b64210f6f48921a85ab6865e850a3c2bd66f5f3d' },
  { path: 'scripts/cache.mjs', bytes: 4227, sha256: 'cc36148f9826bfa07b8074831902810d04e3a467169149258e2306250acf00b9' },
  { path: 'scripts/layout-audit.mjs', bytes: 7315, sha256: 'cdbe24f3139cce1598d2ddd52b5abd87bd986adacedf4bed40dfd529faa05bbd' },
  { path: 'scripts/native-audit.mjs', bytes: 15443, sha256: '272b7b3499629d84038b00a4a260c47394a9346c78fbd1b5258ad67c8933c550' },
  { path: 'scripts/stream-ota.mjs', bytes: 3293, sha256: 'aef2e654f6847b0b54a4bf36a60e2e47942f8fd25b0d5169067c5f9421de124d' },
  { path: 'scripts/build-boot-candidate.mjs', bytes: 16854, sha256: 'a699fe6598dc6b0a563fe1ca633ab1c3b070e711f3598191668441b5149788ac' },
  { path: 'scripts/boot-path-audit.mjs', bytes: 17347, sha256: '0c68f14941252e0dd0595b708f62660ab53b91a99597b88848fc44b09cd5250b' },
]);

export const DONOR_WINDOW_REQUESTS = Object.freeze([
  { reason: 'first-stage-reader', start: 0x9ba24, end: 0x9bc5c },
  { reason: 'donor-setup', start: 0x72690, end: 0x72bd0 },
  { reason: 'donor-startup-entry', start: 0x24000, end: 0x2405c },
  { reason: 'donor-dispatch-fde', start: 0x2405c, end: 0x24210 },
  { reason: 'alternate-destructor-thunk', start: 0x24214, end: 0x24218 },
  { reason: 'donor-policy-helper-full-fde', start: 0x7358c, end: 0x75178 },
  { reason: 'cleanup-word', start: 0x24210, end: 0x24214 },
  { reason: 'cmdline-callback-full-fde', start: 0x752c4, end: 0x75364 },
  { reason: 'donor-mount-owner-full-fde', start: 0x3ffa4, end: 0x415b0 },
].map(request => Object.freeze(request)));

export const FIRST_STAGE_WINDOW_REQUESTS = Object.freeze([
  Object.freeze({ reason: 'first-stage-mount-caller-full-fde', start: 0x2644dc, end: 0x265c2c }),
]);

const DONOR_POINTED_STRING_REQUESTS = Object.freeze([
  { reason: 'mount-data-candidate-at-0x40b48', address: 0xb48b },
  { reason: 'dispatch-compare-at-0x24098', address: 0xc2f2 },
  { reason: 'dispatch-compare-at-0x240b8', address: 0xe1f4 },
  { reason: 'dispatch-compare-at-0x240cc', address: 0xd2c3 },
  { reason: 'dispatch-compare-at-0x240e0', address: 0xca12 },
].map(request => Object.freeze(request)));

const closed = () => ({
  argvEnvpNoClobberProven: false, firstStageHandoffProven: false, donorEntryDispatchProven: false,
  cmdlineToEnforcementArgumentProven: false, kernelAndPolicyAcceptanceProven: false,
  permissiveControlFlowProven: false, permissiveBootValidated: false,
  firstStageMountsValidated: false, policyLoadValidated: false, completeRomAssembled: false,
  installable: false, namespaceValidated: false, binderDriverIpcTested: false,
  fullVintfCompatibilityValidated: false, safeBootPathValidated: false,
  readyToPackage: false, readyToFlash: false, deviceBootTested: false,
  initExecuted: false, kernelExecuted: false, phonePartitionsWritten: false,
  currentPhoneSelinuxChanged: false,
});

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = value => {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('Invalid address');
  return `0x${value.toString(16)}`;
};
const boundedText = (value, maxBytes = 1024) => {
  const input = typeof value === 'string' ? value : typeof value?.message === 'string' ? value.message : 'Unavailable diagnostic';
  let result = '';
  for (const character of input) {
    if (Buffer.byteLength(result + character) > maxBytes - 16) break;
    result += character;
  }
  return result.length === input.length ? result : `${result} [truncated]`;
};
const regular = (filename, limit) => {
  const info = fs.lstatSync(filename);
  if (!info.isFile() || info.isSymbolicLink() || info.size > limit) throw new Error('Expected bounded regular input');
  return fs.readFileSync(filename);
};

function inspectPinnedFile(root, pin, retainBytes) {
  const filename = path.join(root, pin.path);
  try {
    const rootInfo = fs.lstatSync(root);
    if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink() || fs.realpathSync(root) !== root) throw new Error('Pinned source root is not canonical');
    const parts = pin.path.split('/');
    if (!parts.length || parts.some(part => !part || part === '.' || part === '..')) throw new Error('Unsafe pinned source path');
    let current = root, info;
    for (let index = 0; index < parts.length; index++) {
      current = path.join(current, parts[index]);
      info = fs.lstatSync(current);
      if (info.isSymbolicLink() || (index + 1 < parts.length ? !info.isDirectory() : !info.isFile())) {
        throw new Error('Pinned source path contains a symlink or unexpected node');
      }
    }
    if (!info.isFile() || info.isSymbolicLink() || info.size !== pin.bytes) {
      return { record: { path: pin.path, bytes: info.size, expectedBytes: pin.bytes, sha256: null,
        expectedSha256: pin.sha256, authenticated: false, error: 'regular-file-or-exact-size-mismatch' }, bytes: null };
    }
    const bytes = fs.readFileSync(filename);
    const digest = sha256(bytes);
    const authenticated = bytes.length === pin.bytes && digest === pin.sha256;
    return { record: { path: pin.path, bytes: bytes.length, expectedBytes: pin.bytes, sha256: digest,
      expectedSha256: pin.sha256, authenticated }, bytes: retainBytes && authenticated ? bytes : null };
  } catch (error) {
    return { record: { path: pin.path, bytes: null, expectedBytes: pin.bytes, sha256: null,
      expectedSha256: pin.sha256, authenticated: false, error: boundedText(error) }, bytes: null };
  }
}

export function authenticateSourceClosure(root = project) {
  const records = [], bytesByPath = Object.create(null);
  for (const pin of SOURCE_CLOSURE_PINS) {
    const observed = inspectPinnedFile(root, pin, true);
    records.push(observed.record);
    if (observed.bytes) bytesByPath[pin.path] = observed.bytes;
  }
  return { authenticated: records.length === SOURCE_CLOSURE_PINS.length && records.every(item => item.authenticated),
    records, bytesByPath };
}

export function verifySourceClosure(root = project, expectedRecords = null) {
  const records = SOURCE_CLOSURE_PINS.map(pin => inspectPinnedFile(root, pin, false).record);
  if (expectedRecords) {
    const expected = new Map(expectedRecords.map(item => [item.path, item.sha256]));
    for (const record of records) record.unchangedSincePreflight = record.authenticated
      && expected.get(record.path) === record.sha256;
  }
  return { authenticated: records.length === SOURCE_CLOSURE_PINS.length && records.every(item => item.authenticated), records };
}

export function copyAuthenticatedSourceClosure(closure, destination) {
  if (!closure?.authenticated || SOURCE_CLOSURE_PINS.some(pin => !Buffer.isBuffer(closure.bytesByPath?.[pin.path]))) {
    throw new Error('Complete authenticated helper closure required before copying/import');
  }
  fs.mkdirSync(destination, { recursive: false, mode: 0o700 });
  const directories = new Set([destination]);
  const copies = [];
  for (const pin of SOURCE_CLOSURE_PINS) {
    const filename = path.join(destination, pin.path);
    const parent = path.dirname(filename), missing = [];
    for (let current = parent; current !== destination && !fs.existsSync(current); current = path.dirname(current)) missing.push(current);
    for (const directory of missing.reverse()) { fs.mkdirSync(directory, { mode: 0o700 }); directories.add(directory); }
    const bytes = closure.bytesByPath[pin.path];
    if (bytes.length !== pin.bytes || sha256(bytes) !== pin.sha256) throw new Error(`Authenticated source bytes changed before copy: ${pin.path}`);
    fs.writeFileSync(filename, bytes, { flag: 'wx', mode: 0o400 });
    fs.chmodSync(filename, 0o400);
    const copyBytes = regular(filename, pin.bytes);
    if (copyBytes.length !== pin.bytes || sha256(copyBytes) !== pin.sha256) throw new Error(`Private source copy verification failed: ${pin.path}`);
    copies.push({ path: pin.path, bytes: copyBytes.length, sha256: sha256(copyBytes), mode: '0400' });
  }
  for (const directory of [...directories].sort((left, right) => right.length - left.length)) fs.chmodSync(directory, 0o500);
  return { root: destination, copies };
}

export async function importAuthenticatedSourceClosure(closure, destination) {
  if (!closure?.authenticated || closure.records?.length !== SOURCE_CLOSURE_PINS.length
    || SOURCE_CLOSURE_PINS.some(pin => {
      const record = closure.records.find(item => item.path === pin.path);
      return !record?.authenticated || record.bytes !== pin.bytes || record.sha256 !== pin.sha256
        || record.expectedSha256 !== pin.sha256;
    })) throw new Error('Complete expected source closure must authenticate before helper imports');
  const copied = copyAuthenticatedSourceClosure(closure, destination);
  const sourcePath = relative => pathToFileURL(path.join(copied.root, relative)).href;
  const [helper, cache, layout, streamOta] = await Promise.all([
    import(sourcePath('scripts/init-permissive-audit.mjs')),
    import(sourcePath('scripts/cache.mjs')),
    import(sourcePath('scripts/layout-audit.mjs')),
    import(sourcePath('scripts/stream-ota.mjs')),
  ]);
  const importedSourceClosure = closure.records.map(({ path: relative, bytes, sha256: digest, expectedSha256, authenticated }) =>
    ({ path: relative, bytes, sha256: digest, expectedSha256,
      authenticatedBeforeFirstHelperImport: authenticated, importedFromAuthenticatedCopy: true }));
  return { helper, cache, layout, streamOta, copied, importedSourceClosure };
}

function waitForClose(closed, milliseconds) {
  return new Promise(resolve => {
    let finished = false;
    const finish = result => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve(result);
    };
    const timer = setTimeout(() => finish(null), Math.max(0, milliseconds));
    closed.then(finish, () => finish(null));
  });
}

export async function extractDonorSystem(archive, destination, transferText, options = {}) {
  const { planFullOta, reconstructStream, spawnProcess = spawn, fileSystem = fs,
    brotliFactory = createBrotliDecompress, pipelineFn = pipeline,
    deadlineMs = EXTRACTION_DEADLINE_MS, terminateGraceMs = EXTRACTION_TERMINATE_GRACE_MS,
    reapGraceMs = EXTRACTION_REAP_GRACE_MS, compressedByteLimit = null } = options;
  if (typeof planFullOta !== 'function' || typeof reconstructStream !== 'function') throw new Error('Pinned transfer-list and stream reconstructor required');
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs < 1 || !Number.isSafeInteger(terminateGraceMs) || terminateGraceMs < 0
    || !Number.isSafeInteger(reapGraceMs) || reapGraceMs < 0) throw new Error('Invalid bounded extraction deadlines');
  if (typeof transferText !== 'string' || Buffer.byteLength(transferText) > 16 * 1024 * 1024) throw new Error('Transfer list exceeds the 16 MiB bound');
  const plan = planFullOta(transferText);
  const maxImageBytes = 12 * 1024 * 1024 * 1024;
  if (!Number.isSafeInteger(plan.imageBytes) || plan.imageBytes < 1 || plan.imageBytes > maxImageBytes
    || !Number.isSafeInteger(plan.dataBytes) || plan.dataBytes < 1 || plan.dataBytes > maxImageBytes) {
    throw new Error('Transfer plan exceeds the 12 GiB image/data budget');
  }
  if (typeof fileSystem.statfsSync === 'function') {
    const disk = fileSystem.statfsSync(path.dirname(destination));
    if (disk.bavail * disk.bsize < plan.imageBytes + 512 * 1024 * 1024) throw new Error('Not enough disk space for the donor system image');
  }
  try { fileSystem.lstatSync(destination); throw new Error('Refusing an existing donor image destination'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }

  const byteLimit = compressedByteLimit ?? plan.dataBytes + EXTRACTION_COMPRESSED_OVERHEAD_BYTES;
  if (!Number.isSafeInteger(byteLimit) || byteLimit < 1 || byteLimit > maxImageBytes + EXTRACTION_COMPRESSED_OVERHEAD_BYTES) {
    throw new Error('Compressed archive-member byte budget is invalid');
  }
  const startedAt = Date.now(), deadlineAt = startedAt + deadlineMs;
  const child = spawnProcess('unzip', ['-p', archive, 'system.new.dat.br'], { stdio: ['ignore', 'pipe', 'ignore'] });
  if (!child?.stdout || typeof child.kill !== 'function' || typeof child.once !== 'function') throw new Error('Archive extractor did not provide a cancellable child stream');
  const controller = new AbortController();
  let firstFailure = null, closeInfo = null, terminationPromise = null, pipelineSettled = false, compressedBytes = 0;
  let resolveFailure;
  const failureSignal = new Promise(resolve => { resolveFailure = resolve; });
  const closed = new Promise(resolve => child.once('close', (code, signal) => { closeInfo = { code, signal }; resolve(closeInfo); }));
  const terminateAndReap = async () => {
    const requestedSignals = [];
    const request = signal => {
      requestedSignals.push(signal);
      try { child.kill(signal); } catch { /* The child close record below remains authoritative. */ }
    };
    if (!closeInfo) request('SIGTERM');
    let observedClose = closeInfo ?? await waitForClose(closed, terminateGraceMs);
    if (!observedClose) {
      request('SIGKILL');
      observedClose = await waitForClose(closed, reapGraceMs);
    }
    return { requestedSignals, closeObserved: Boolean(observedClose), closeInfo: closeInfo ?? observedClose,
      terminateGraceMs, reapGraceMs };
  };
  const fail = error => {
    if (firstFailure) return;
    firstFailure = error instanceof Error ? error : new Error(boundedText(error));
    resolveFailure(firstFailure);
    try { controller.abort(firstFailure); } catch { /* The original failure is retained. */ }
    if (!child.stdout.destroyed) child.stdout.destroy();
    terminationPromise = terminateAndReap();
  };
  child.once('error', fail);
  child.once('close', (code, signal) => {
    if (!firstFailure && code !== 0) fail(new Error(`unzip system.new.dat.br exited ${code ?? 'null'} (${signal ?? 'no signal'})`));
  });
  const counter = new Transform({ transform(chunk, _encoding, callback) {
    compressedBytes += chunk.length;
    if (compressedBytes > byteLimit) callback(new Error(`Compressed archive member exceeded ${byteLimit} byte limit`));
    else callback(null, chunk);
  } });
  let deadlineTimer;
  const deadlineFailure = new Error(`Donor image extraction exceeded ${deadlineMs} ms deadline`);
  try {
    const reconstruct = async function* (source) {
      await reconstructStream(plan, source, destination);
    };
    const sink = new Writable({ write(_chunk, _encoding, callback) { callback(); } });
    const pipelinePromise = pipelineFn(child.stdout, counter, brotliFactory(), reconstruct, sink, { signal: controller.signal });
    const observedPipeline = pipelinePromise.then(() => {
      pipelineSettled = true;
      return { ok: true };
    }, error => {
      pipelineSettled = true;
      fail(error);
      return { ok: false, error };
    });
    deadlineTimer = setTimeout(() => fail(deadlineFailure), deadlineMs);
    const outcome = await Promise.race([observedPipeline,
      failureSignal.then(error => ({ ok: false, error }))]);
    if (outcome.ok && !firstFailure) {
      const remaining = Math.max(0, deadlineAt - Date.now());
      const ended = await waitForClose(closed, remaining);
      if (!ended && !firstFailure) fail(deadlineFailure);
    }
    if (!firstFailure && closeInfo?.code !== 0) fail(new Error(`unzip system.new.dat.br exited ${closeInfo?.code ?? 'null'}`));
    if (firstFailure) {
      if (!terminationPromise) terminationPromise = terminateAndReap();
      const termination = await terminationPromise;
      if (!pipelineSettled) {
        await waitForClose(observedPipeline, reapGraceMs);
      }
      firstFailure.extractionTermination = { ...termination, pipelineSettled, compressedBytes, byteLimit,
        deadlineMs, planImageBytes: plan.imageBytes, planDataBytes: plan.dataBytes };
      if (!termination.closeObserved) firstFailure.message = boundedText(`${firstFailure.message}; child close/reap was not confirmed within the termination bound`);
      throw firstFailure;
    }
    return { status: 'extracted-within-bounds', compressedBytes, byteLimit, elapsedMs: Date.now() - startedAt,
      deadlineMs, planImageBytes: plan.imageBytes, planDataBytes: plan.dataBytes, childExitCode: closeInfo.code,
      childSignal: closeInfo.signal, childCloseObserved: true, pipelineSettled: true };
  } catch (error) {
    if (!firstFailure) fail(error);
    if (firstFailure && !firstFailure.extractionTermination) {
      if (!terminationPromise) terminationPromise = terminateAndReap();
      const termination = await terminationPromise;
      firstFailure.extractionTermination = { ...termination, pipelineSettled, compressedBytes, byteLimit,
        deadlineMs, planImageBytes: plan.imageBytes, planDataBytes: plan.dataBytes };
      if (!termination.closeObserved) firstFailure.message = boundedText(`${firstFailure.message}; child close/reap was not confirmed within the termination bound`);
    }
    throw firstFailure ?? error;
  } finally {
    if (deadlineTimer) clearTimeout(deadlineTimer);
  }
}

export function assertHosted(env = process.env, platform = process.platform, cwd = process.cwd(), moduleProject = project) {
  if (env.GITHUB_ACTIONS !== 'true' || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
    || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.RUNNER_OS !== 'Linux'
    || env.GITHUB_EVENT_NAME !== 'workflow_dispatch' || platform !== 'linux'
    || !/^\d+$/.test(env.GITHUB_RUN_ID ?? '') || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '')
    || env.GITHUB_WORKSPACE !== hostedProject || cwd !== hostedProject || moduleProject !== hostedProject
    || env.RUNNER_TEMP !== hostedTemp) throw new Error('Exact manual GitHub-hosted repository runner required');
  for (const directory of [hostedProject, hostedTemp]) {
    const info = fs.lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || fs.realpathSync(directory) !== directory) {
      throw new Error('Canonical hosted workspace and temporary roots required');
    }
  }
  return Object.freeze({ project: hostedProject, output, temp: hostedTemp });
}

export function authenticatePreviousReport(bytes) {
  const pin = PINS.previousReport;
  if (!Buffer.isBuffer(bytes) || bytes.length !== pin.bytes || sha256(bytes) !== pin.sha256) {
    throw new Error('Pinned previous static report checksum/size differs');
  }
  const report = JSON.parse(bytes);
  if (report.run !== pin.run || report.status !== 'static-evidence-collected-proof-obligations-still-blocked'
    || !Array.isArray(report.errors) || report.errors.length !== 0
    || report.originalZipCachesUnchanged !== true || report.temporaryCleanupPassed !== true) {
    throw new Error('Previous static report status or cleanup record differs');
  }
  for (const name of ['firstStage', 'donor']) {
    const expected = PINS[name], actual = report.inits?.[name];
    if (actual?.bytes !== expected.bytes || actual?.sha256 !== expected.sha256 || actual?.entry !== hex(expected.entry)) {
      throw new Error(`Previous ${name} identity differs`);
    }
  }
  return report;
}

export function validatePortPlan(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2 || bytes.length > PORT_PLAN_MAX_BYTES) {
    throw new Error('Expected port-plan.json bytes within the 512 KiB bound');
  }
  const plan = JSON.parse(bytes);
  requireClosedPlan(plan);
  return plan;
}

export function requireClosedPlan(plan) {
  if (!plan || typeof plan !== 'object' || Array.isArray(plan)
    || plan.readyToPackage !== false || plan.readyToFlash !== false || plan.deviceBootTested !== false
    || plan.experimentalProfile?.selinux !== 'permissive' || plan.experimentalProfile?.dataEncryption !== 'disabled'
    || plan.policyCandidate?.neverallowStatementsInStock !== 5350 || plan.policyCandidate?.neverallowConflictChecks !== 16
    || plan.policyCandidate?.conflictingCandidateAllows !== 8) throw new Error('Readiness/profile/historical policy contract differs');
}

export function collectExactWindow(elf, frames, start, end, reason, maxInstructions = 4096) {
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start % 4
    || end % 4 || end <= start || (end - start) / 4 > maxInstructions) throw new Error('Invalid bounded code window');
  const covering = frames.filter(frame => frame.start < end && frame.end > start)
    .map(frame => ({ start: Math.max(frame.start, start), end: Math.min(frame.end, end),
      functionStart: frame.start, functionEnd: frame.end, source: frame.source ?? 'accepted-readelf-FDE' }));
  const rows = [];
  for (let address = start; address < end; address += 4) {
    if (!elf.isCode(address)) throw new Error(`Requested address is not executable: ${hex(address)}`);
    const fileOffset = elf.offsetFor(address, 4);
    if (fileOffset === null) throw new Error(`Requested address lacks a unique file mapping: ${hex(address)}`);
    const rawWord = elf.bytes.readUInt32LE(fileOffset);
    rows.push({ address: hex(address), fileOffset, rawWord: rawWord.toString(16).padStart(8, '0'),
      ...elf.decodeWord(rawWord, address) });
  }
  const completeAcceptedFunction = covering.length === 1 && covering[0].functionStart === start && covering[0].functionEnd === end;
  return { reason, start: hex(start), end: hex(end), completeRequestedWindow: rows.length === (end - start) / 4,
    completeAcceptedFunction, acceptedFdeCoverage: covering, rows };
}

export function collectDonorWindows(elf, frames) {
  return DONOR_WINDOW_REQUESTS.map(({ reason, start, end }) => collectExactWindow(elf, frames, start, end, reason));
}

export function collectFirstStageWindows(elf, frames) {
  return FIRST_STAGE_WINDOW_REQUESTS.map(({ reason, start, end }) => collectExactWindow(elf, frames, start, end, reason));
}

export function observePointer(elf, address) {
  if (!Number.isSafeInteger(address) || address < 0 || address % 8) throw new Error('Unaligned pointer slot');
  const offset = elf.offsetFor(address, 8);
  if (offset === null) throw new Error(`Unmapped pointer slot: ${hex(address)}`);
  const bytes = elf.bytes.subarray(offset, offset + 8);
  const relocation = elf.relocationAt(address);
  const relativeTarget = relocation?.type === 1027 && Number.isSafeInteger(relocation.pointer) && relocation.pointer >= 0
    ? relocation.pointer : null;
  const loads = elf.segments.filter(segment => segment.type === 1 && address >= segment.address
    && address + 8 <= segment.address + segment.fileSize);
  if (loads.length !== 1) throw new Error(`Ambiguous pointer slot mapping: ${hex(address)}`);
  return { address: hex(address), fileOffset: offset, rawLittleEndian: bytes.toString('hex'),
    rawUnsigned: elf.bytes.readBigUInt64LE(offset).toString(), relocation: relocation ?? null,
    relativeTarget: relativeTarget === null ? null : hex(relativeTarget),
    targetExecutable: relativeTarget !== null && elf.isCode(relativeTarget),
    segmentWritableAtLoad: Boolean(loads[0].flags & 2),
    inGnuRelroSegment: elf.segments.some(segment => segment.type === 0x6474e552
      && address >= segment.address && address + 8 <= segment.address + segment.memorySize),
    runtimeValueOrNoClobberProven: false };
}

export function captureReferencedPlt(elf, decodeAarch64, mapPlt, windows, maxEntries = 512) {
  const transfers = new Set();
  for (const window of windows) for (const row of window.rows) {
    const instruction = decodeAarch64(Number.parseInt(row.rawWord, 16), Number.parseInt(row.address, 16));
    if (['call', 'branch'].includes(instruction.kind) && Number.isSafeInteger(instruction.target)) transfers.add(instruction.target);
  }
  const entries = [];
  for (const target of [...transfers].sort((a, b) => a - b)) {
    const instructions = [];
    let available = true;
    for (let offset = 0; offset < 16; offset += 4) {
      const address = target + offset, fileOffset = elf.offsetFor(address, 4);
      if (!elf.isCode(address) || fileOffset === null) { available = false; break; }
      const word = elf.bytes.readUInt32LE(fileOffset);
      instructions.push({ address, word, ...decodeAarch64(word, address) });
    }
    if (!available) continue;
    const binding = mapPlt(elf, instructions).get(target);
    if (!binding) continue;
    const gotOffset = elf.offsetFor(binding.got, 8);
    if (gotOffset === null) throw new Error(`PLT GOT slot is unmapped: ${hex(binding.got)}`);
    const relocation = elf.relocationAt(binding.got);
    entries.push({ address: hex(target), symbol: binding.symbol, got: hex(binding.got), relocationType: binding.relocationType,
      relocation: relocation ?? null,
      instructions: instructions.map(item => ({ address: hex(item.address), fileOffset: elf.offsetFor(item.address, 4),
        rawWord: item.word.toString(16).padStart(8, '0') })),
      gotBytes: elf.bytes.subarray(gotOffset, gotOffset + 8).toString('hex'),
      rawPltAndGotBindingObserved: true, importedImplementationSemanticsProven: false });
    if (entries.length > maxEntries) throw new Error('Referenced PLT evidence budget exceeded');
  }
  const boundAddresses = new Set(entries.map(entry => entry.address));
  return { directTransferTargets: [...transfers].map(hex), entries,
    unmatchedDirectTransferTargets: [...transfers].filter(target => !boundAddresses.has(hex(target))).map(hex) };
}

export function stringObservation(elf, bytes, marker) {
  const expected = Buffer.from(`${marker}\0`), addresses = [];
  for (const segment of elf.segments.filter(item => item.type === 1)) {
    const region = bytes.subarray(segment.offset, segment.offset + segment.fileSize);
    for (let offset = region.indexOf(expected); offset >= 0; offset = region.indexOf(expected, offset + 1)) {
      addresses.push(segment.address + offset);
    }
  }
  return { marker, occurrences: addresses.map(address => {
    const fileOffset = elf.offsetFor(address, expected.length);
    return { address: hex(address), fileOffset, rawHex: expected.toString('hex') };
  }), exactBytesFound: addresses.length > 0 };
}

export function observePointedString(elf, address, reason) {
  if (!Number.isSafeInteger(address) || address < 0) throw new Error('Invalid pointed string address');
  const maxBytes = 256, fileOffset = elf.offsetFor(address, 1);
  for (let length = 1; length <= maxBytes; length++) {
    if (!Number.isSafeInteger(address + length) || !Number.isSafeInteger(fileOffset) || fileOffset < 0
      || fileOffset + length > elf.bytes.length || elf.offsetFor(address, length) !== fileOffset) {
      throw new Error(`Expected uniquely mapped pointed string: ${hex(address)}`);
    }
    if (elf.bytes[fileOffset + length - 1] === 0) {
      return { reason, address: hex(address), fileOffset, bytesIncludingNul: length,
        rawHex: elf.bytes.subarray(fileOffset, fileOffset + length).toString('hex'),
        nulTerminated: true, maxBytes, runtimeUseProven: false };
    }
  }
  throw new Error(`Pointed string exceeds the ${maxBytes} byte bound: ${hex(address)}`);
}

export function collectHandoffStrings(elf, name) {
  if (!['donor', 'firstStage'].includes(name)) throw new Error('Unknown init role for handoff strings');
  const markers = name === 'donor'
    ? ['selinux_setup', '/proc/cmdline', 'androidboot.selinux', 'permissive', 'ueventd', 'subcontext', 'second_stage', '/system/bin/init']
    : ['selinux_setup', 'second_stage', '/system/bin/init'];
  return { stringBytes: markers.map(marker => stringObservation(elf, elf.bytes, marker)),
    pointedStrings: name === 'donor'
      ? DONOR_POINTED_STRING_REQUESTS.map(({ address, reason }) => observePointedString(elf, address, reason)) : [] };
}

export function collectApexReferences(elf, frames) {
  const markers = ['/apex', 'tmpfs'].map(marker => stringObservation(elf, elf.bytes, marker));
  const targets = new Map(markers.flatMap(item => item.occurrences.map(found =>
    [Number.parseInt(found.address, 16), item.marker])));
  const references = [], windows = [], nonAdjacentCandidates = [], nonAdjacentWindows = [];
  let scanInstructions = 0;
  for (const section of elf.executable) {
    const end = section.address + section.size;
    for (let address = section.address; address + 4 <= end; address += 4) {
      if (++scanInstructions > 512 * 1024) throw new Error('APEX instruction scan budget exceeded');
      const offset = elf.offsetFor(address, 4);
      if (!elf.isCode(address) || offset === null) throw new Error('Expected mapped executable APEX scan word');
      const word = elf.bytes.readUInt32LE(offset), instruction = elf.decodeWord(word, address);
      let target = null, register = instruction.rd, last = address;
      const rawWords = [word.toString(16).padStart(8, '0')];
      if (instruction.kind === 'constant' && instruction.addressing === 'adr' && register !== 31) {
        target = instruction.value;
      } else if (instruction.kind === 'constant' && instruction.addressing === 'adrp'
        && register !== 31 && address + 8 <= end) {
        const nextOffset = elf.offsetFor(address + 4, 4);
        if (nextOffset === null || !elf.isCode(address + 4)) throw new Error('Expected mapped executable APEX ADD word');
        const nextWord = elf.bytes.readUInt32LE(nextOffset), next = elf.decodeWord(nextWord, address + 4);
        if (next.kind === 'add' && next.wide && next.rn === register && next.rd !== 31) {
          target = instruction.value + next.value;
          register = next.rd;
          last += 4;
          rawWords.push(nextWord.toString(16).padStart(8, '0'));
        }
      }
      if (!targets.has(target)) continue;
      if (references.length >= 64) throw new Error('APEX reference budget exceeded');
      references.push({ marker: targets.get(target), address: hex(address), target: hex(target), register, rawWords });
      windows.push(collectExactWindow(elf, frames, Math.max(section.address, address - 32),
        Math.min(end, last + 36), `apex-string-reference-${references.length}`));
    }
    for (let address = section.address; address + 4 <= end; address += 4) {
      const offset = elf.offsetFor(address, 4);
      if (!elf.isCode(address) || offset === null) throw new Error('Expected mapped executable APEX candidate word');
      const word = elf.bytes.readUInt32LE(offset);
      const instruction = elf.decodeWord(word, address);
      if (instruction.kind !== 'constant' || instruction.addressing !== 'adrp' || instruction.rd === 31) continue;
      for (let gapWords = 1; gapWords <= 7; gapWords++) {
        const addAddress = address + (gapWords + 1) * 4;
        if (addAddress + 4 > end) break;
        const addOffset = elf.offsetFor(addAddress, 4);
        if (addOffset === null || !elf.isCode(addAddress)) throw new Error('Expected mapped executable APEX ADD candidate');
        const addWord = elf.bytes.readUInt32LE(addOffset), add = elf.decodeWord(addWord, addAddress);
        if (add.kind !== 'add' || !add.wide || add.rn !== instruction.rd || add.rd === 31) continue;
        const target = instruction.value + add.value;
        if (!targets.has(target)) continue;
        if (nonAdjacentCandidates.length >= 64) throw new Error('APEX non-adjacent candidate budget exceeded');
        const rawWords = [];
        for (let cursor = address; cursor <= addAddress; cursor += 4) {
          const cursorOffset = elf.offsetFor(cursor, 4);
          if (!elf.isCode(cursor) || cursorOffset === null) throw new Error('Expected mapped executable APEX pair word');
          rawWords.push(elf.bytes.readUInt32LE(cursorOffset).toString(16).padStart(8, '0'));
        }
        nonAdjacentCandidates.push({ marker: targets.get(target), address: hex(address), addAddress: hex(addAddress),
          target: hex(target), baseRegister: instruction.rd, resultRegister: add.rd, gapWords, rawWords,
          defUseProven: false });
        nonAdjacentWindows.push(collectExactWindow(elf, frames, Math.max(section.address, address - 32),
          Math.min(end, addAddress + 36), `apex-nonadjacent-candidate-${nonAdjacentCandidates.length}`));
      }
    }
  }
  return { markers, scanInstructions, references, windows, nonAdjacentCandidates, nonAdjacentWindows,
    coverage: 'Direct ADR, adjacent ADRP+ADD references, and bounded non-adjacent ADRP+ADD syntax candidates only; no def-use or call-argument proof.',
    completeReferenceCoverage: false, mountArgumentsProven: false, preRcOrderingProven: false,
    patchLocationSelected: false };
}

export function collectMountCallSites(elf, frames, mapPlt) {
  if (typeof mapPlt !== 'function') throw new Error('Pinned PLT mapper required for mount-call collection');
  const instructions = [], sectionsByAddress = new Map();
  let scanInstructions = 0;
  for (const section of elf.executable) {
    const end = section.address + section.size;
    for (let address = section.address; address + 4 <= end; address += 4) {
      if (++scanInstructions > 512 * 1024) throw new Error('Mount-call instruction scan budget exceeded');
      const offset = elf.offsetFor(address, 4);
      if (!elf.isCode(address) || offset === null) throw new Error('Expected mapped executable mount-call scan word');
      const word = elf.bytes.readUInt32LE(offset);
      instructions.push({ address, word, ...elf.decodeWord(word, address) });
      sectionsByAddress.set(address, section);
    }
  }
  const plt = mapPlt(elf, instructions), pltCalls = [], callWindows = [], svcCandidates = [], svcWindows = [];
  const candidateFdeStarts = new Set();
  const syscallNames = new Map([[39, 'umount2'], [40, 'mount'], [41, 'pivot_root'], [97, 'unshare'], [268, 'setns']]);
  const framesAt = address => frames.filter(frame => address >= frame.start && address < frame.end);
  let svcSitesScanned = 0, unclassifiedSvcSites = 0;
  const categoryForSymbol = symbol => /(?:^|_)mount(?:_|$)|umount/i.test(symbol)
    ? 'mount-api-candidate' : /setns|unshare/i.test(symbol) ? 'namespace-api-candidate' : null;
  for (const [index, instruction] of instructions.entries()) {
    if (['call', 'branch'].includes(instruction.kind) && Number.isSafeInteger(instruction.target)) {
      const binding = plt.get(instruction.target);
      const category = categoryForSymbol(binding?.symbol ?? '');
      if (!binding || !category) continue;
      if (pltCalls.length >= 64) throw new Error('mount-call observation budget exceeded');
      const section = sectionsByAddress.get(instruction.address), end = section.address + section.size;
      const offset = elf.offsetFor(instruction.address, 4);
      const fileWindow = collectExactWindow(elf, frames, Math.max(section.address, instruction.address - 32),
        Math.min(end, instruction.address + 36), `mount-plt-call-${pltCalls.length + 1}`);
      const acceptedFdeCoverage = framesAt(instruction.address);
      pltCalls.push({ symbol: binding.symbol, category, callAddress: hex(instruction.address), target: hex(instruction.target),
        rawWord: instruction.word.toString(16).padStart(8, '0'), fileOffset: offset, got: hex(binding.got),
        relocationType: binding.relocationType, acceptedFdeCoverage });
      callWindows.push(fileWindow);
      if (acceptedFdeCoverage.length === 1) candidateFdeStarts.add(acceptedFdeCoverage[0].start);
    }
    if (instruction.kind !== 'svc') continue;
    svcSitesScanned++;
    const section = sectionsByAddress.get(instruction.address), end = section.address + section.size;
    const previous = instructions[index - 1];
    if (instruction.immediate !== 0 || previous?.address !== instruction.address - 4
      || sectionsByAddress.get(previous.address) !== section || previous.kind !== 'constant'
      || previous.addressing || previous.rd !== 8 || !syscallNames.has(previous.value)) {
      unclassifiedSvcSites++;
      continue;
    }
    if (svcCandidates.length >= 64) throw new Error('SVC candidate observation budget exceeded');
    const offset = elf.offsetFor(instruction.address, 4);
    const acceptedFdeCoverage = framesAt(instruction.address);
    svcCandidates.push({ address: hex(instruction.address), immediate: instruction.immediate,
      rawWord: instruction.word.toString(16).padStart(8, '0'), fileOffset: offset,
      numberDefinitionAddress: hex(previous.address), numberDefinitionFileOffset: elf.offsetFor(previous.address, 4),
      numberDefinitionRawWord: previous.word.toString(16).padStart(8, '0'), adjacentNumberValue: previous.value,
      syscallNameCandidate: syscallNames.get(previous.value), acceptedFdeCoverage, syscallNumberProven: false });
    svcWindows.push(collectExactWindow(elf, frames, Math.max(section.address, instruction.address - 32),
      Math.min(end, instruction.address + 36), `init-svc-candidate-${svcCandidates.length}`));
    if (acceptedFdeCoverage.length === 1) candidateFdeStarts.add(acceptedFdeCoverage[0].start);
  }
  const functionEntryTransfers = [], functionEntryWindows = [];
  for (const instruction of instructions) {
    if (!['call', 'branch', 'conditional'].includes(instruction.kind)
      || !candidateFdeStarts.has(instruction.target)) continue;
    if (functionEntryTransfers.length >= 64) throw new Error('Function-entry transfer observation budget exceeded');
    const section = sectionsByAddress.get(instruction.address), end = section.address + section.size;
    const sourceFrames = frames.filter(frame => instruction.address >= frame.start && instruction.address < frame.end);
    functionEntryTransfers.push({ transferAddress: hex(instruction.address), targetFdeStart: hex(instruction.target),
      kind: instruction.kind, rawWord: instruction.word.toString(16).padStart(8, '0'),
      sourceFdeStarts: sourceFrames.map(frame => hex(frame.start)), reachabilityProven: false });
    functionEntryWindows.push(collectExactWindow(elf, frames, Math.max(section.address, instruction.address - 32),
      Math.min(end, instruction.address + 36), `mount-candidate-fde-entry-${functionEntryTransfers.length}`));
  }
  return { scanInstructions, pltCalls, callWindows, svcSitesScanned, unclassifiedSvcSites, svcCandidates, svcWindows,
    functionEntryTransfers, functionEntryWindows, callerReachabilityProven: false,
    coverage: 'Direct mount/namespace PLT transfers, adjacent constant-X8/SVC-0 syscall syntax candidates, and direct transfers to uniquely covering accepted FDE starts only; no argument or reachability proof.',
    completeCallCoverage: false,
    mountArgumentsProven: false, preRcOrderingProven: false, patchLocationSelected: false };
}

const ordinaryFile = info => info.isFile() && !info.isSymbolicLink() && info.nlink === 1
  && Number.isSafeInteger(info.dev) && Number.isSafeInteger(info.ino) && info.ino > 0;
const sameIdentity = (left, right) => left.dev === right.dev && left.ino === right.ino;

function entry(io, filename) {
  try { return io.lstatSync(filename); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

function removeOwnedDirectory(directory, directoryIdentity, ownedFiles, io) {
  const notes = [];
  try {
    const current = entry(io, directory);
    if (!current) return notes;
    if (!current.isDirectory() || current.isSymbolicLink() || !sameIdentity(current, directoryIdentity)) {
      return [`preserved non-owned or substituted directory ${path.basename(directory)}`];
    }
    for (const [name, identity] of ownedFiles) {
      const filename = path.join(directory, name), currentFile = entry(io, filename);
      if (!currentFile) continue;
      if (!ordinaryFile(currentFile) || !sameIdentity(currentFile, identity)) {
        notes.push(`preserved substituted output ${name}`);
        continue;
      }
      try { io.unlinkSync(filename); }
      catch (error) { notes.push(`owned output cleanup failed ${name}: ${boundedText(error)}`); }
    }
    const remaining = io.readdirSync(directory);
    if (remaining.length) return [...notes, `preserved directory with unowned entries ${path.basename(directory)}`];
    const after = entry(io, directory);
    if (!after || !after.isDirectory() || after.isSymbolicLink() || !sameIdentity(after, directoryIdentity)) {
      return [...notes, `directory identity changed during cleanup ${path.basename(directory)}`];
    }
    try { io.rmdirSync(directory); }
    catch (error) { notes.push(`owned directory cleanup failed ${path.basename(directory)}: ${boundedText(error)}`); }
  } catch (error) { notes.push(`owned output cleanup inspection failed: ${boundedText(error)}`); }
  return notes;
}

function readBack(io, filename, expected) {
  const current = io.lstatSync(filename);
  if (!ordinaryFile(current) || !sameIdentity(current, expected.identity) || current.size !== expected.bytes.length) {
    throw new Error(`Output identity/length differs: ${path.basename(filename)}`);
  }
  const fd = io.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const opened = io.fstatSync(fd);
    if (!ordinaryFile(opened) || !sameIdentity(opened, expected.identity) || opened.size !== expected.bytes.length) {
      throw new Error(`Output descriptor differs: ${path.basename(filename)}`);
    }
    const actual = Buffer.alloc(expected.bytes.length);
    let offset = 0;
    while (offset < actual.length) {
      const count = io.readSync(fd, actual, offset, actual.length - offset, offset);
      if (!count) throw new Error(`Output readback truncated: ${path.basename(filename)}`);
      offset += count;
    }
    if (!actual.equals(expected.bytes) || sha256(actual) !== expected.sha256) {
      throw new Error(`Output readback bytes/digest differ: ${path.basename(filename)}`);
    }
  } finally { io.closeSync(fd); }
}

function commitOutputPair(report, roots, io) {
  if (!roots || roots.output !== path.join(roots.project, 'init-handoff-proof-followup-reports')) {
    throw new Error('Output must be the exact report child of the selected project root');
  }
  const projectInfo = io.lstatSync(roots.project);
  if (!projectInfo.isDirectory() || projectInfo.isSymbolicLink() || io.realpathSync(roots.project) !== roots.project) {
    throw new Error('Canonical output project directory required');
  }
  if (entry(io, roots.output)) throw new Error('Refusing pre-existing output directory');
  io.mkdirSync(roots.output, { recursive: false, mode: 0o700 });
  const directory = roots.output;
  const directoryInfo = io.lstatSync(directory), directoryIdentity = { dev: directoryInfo.dev, ino: directoryInfo.ino };
  if (!directoryInfo.isDirectory() || directoryInfo.isSymbolicLink() || io.realpathSync(directory) !== directory) {
    throw new Error('Fresh canonical output directory required');
  }
  const ownedFiles = new Map(), errors = [];
  const clean = { ...report, ...closed() };
  if (!Array.isArray(clean.errors)) clean.errors = ['Invalid report error list'];
  clean.errors = clean.errors.slice(0, 8).map(error => boundedText(error));
  const summary = `Status: ${clean.status}\n\nRaw bounded ELF observations only. argv/envp no-clobber, handoff, donor dispatch, cmdline enforcement, kernel/policy acceptance, package, flash and device gates remain false.\n\n${clean.errors.join('\n')}\n`;
  // Commit JSON last, after the summary. It is the machine-readable completion
  // marker. Both outputs still require explicit byte/identity readback.
  const files = [['summary.md', Buffer.from(summary)],
    ['init-handoff-proof-followup.json', Buffer.from(JSON.stringify(clean, null, 2) + '\n')]];
  try {
    for (const [name, bytes] of files) {
      // Do not create the machine-readable completion marker unless the
      // preceding summary transaction completed. In particular, a failed
      // summary open/readback must never be followed by a success JSON write.
      if (errors.length) break;
      if (bytes.length > OUTPUT_MAX_BYTES) { errors.push(new Error(`Output exceeds ${OUTPUT_MAX_BYTES} bytes: ${name}`)); continue; }
      const filename = path.join(directory, name);
      let fd = null;
      try {
        fd = io.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL
          | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK, 0o600);
        const opened = io.fstatSync(fd);
        if (!ordinaryFile(opened)) throw new Error(`Output is not an ordinary single-link file: ${name}`);
        const identity = { dev: opened.dev, ino: opened.ino };
        ownedFiles.set(name, identity);
        io.writeFileSync(fd, bytes);
        io.fsyncSync(fd);
        io.closeSync(fd); fd = null;
        const expected = { identity, bytes, sha256: sha256(bytes) };
        readBack(io, filename, expected);
      } catch (error) { errors.push(error); }
      finally {
        if (fd !== null) {
          try { io.closeSync(fd); } catch (error) { errors.push(error); }
        }
      }
    }
    if (!errors.length) {
      const directoryFd = io.openSync(directory, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
      try { io.fsyncSync(directoryFd); } finally { io.closeSync(directoryFd); }
      const latest = io.lstatSync(directory);
      if (!latest.isDirectory() || latest.isSymbolicLink() || !sameIdentity(latest, directoryIdentity)
        || io.realpathSync(directory) !== directory) throw new Error('Output directory identity changed before commit');
      for (const [name, bytes] of files) readBack(io, path.join(directory, name),
        { ...ownedFiles.get(name), identity: ownedFiles.get(name), bytes, sha256: sha256(bytes) });
      return { report: clean, output: roots.output, committed: true };
    }
    throw new AggregateError(errors, `Output pair write/readback failed: ${errors.map(error => boundedText(error)).join('; ')}`);
  } catch (error) {
    const cleanup = removeOwnedDirectory(directory, directoryIdentity, ownedFiles, io);
    const details = [...(error instanceof AggregateError ? error.errors.map(item => boundedText(item)) : [boundedText(error)]), ...cleanup];
    throw new Error(boundedText(`Output transaction failed: ${details.join('; ')}`));
  }
}

export function writeHostedResult(report, roots, io = fs) {
  const first = (() => { try { return commitOutputPair(report, roots, io); } catch (error) { return error; } })();
  if (!(first instanceof Error)) return { ...first, fallback: false, outputFailure: null };
  const blocked = { schema: report.schema ?? 1, run: report.run ?? null, commit: report.commit ?? null,
    previousReport: report.previousReport ?? null, status: 'blocked-output-transaction', ...closed(),
    historicalNeverallow: { statements: 5350, conflictChecks: 16, conflictingAllows: 8 },
    originalZipCachesUnchanged: report.originalZipCachesUnchanged === true,
    temporaryCleanupPassed: report.temporaryCleanupPassed === true,
    sourceChecks: Array.isArray(report.sourceChecks) ? report.sourceChecks.map(item => ({ path: item.path ?? null,
      bytes: item.bytes ?? null, sha256: item.sha256 ?? null,
      authenticatedBeforeFirstHelperImport: item.authenticatedBeforeFirstHelperImport === true,
      validatedBeforeFirstHelperImport: item.validatedBeforeFirstHelperImport === true,
      unchangedAtFinalCheck: item.unchangedAtFinalCheck === true,
      ...(typeof item.importedFromAuthenticatedCopy === 'boolean'
        ? { importedFromAuthenticatedCopy: item.importedFromAuthenticatedCopy } : {}),
      ...(typeof item.externallyAuthenticated === 'boolean'
        ? { externallyAuthenticated: item.externallyAuthenticated } : {}) })) : [],
    finalPlanSource: report.finalPlanSource ?? null,
    evidenceOmittedForBlockedFallback: true,
    errors: [boundedText(first), ...(Array.isArray(report.errors) ? report.errors.map(error => boundedText(error)) : [])]
      .filter((item, index, all) => all.indexOf(item) === index).slice(0, 8) };
  const fallback = (() => { try { return commitOutputPair(blocked, roots, io); } catch (error) { return error; } })();
  if (!(fallback instanceof Error)) return { ...fallback, fallback: true, outputFailure: boundedText(first) };
  throw new Error(boundedText(`Output transaction and blocked fallback failed: ${boundedText(first)}; ${boundedText(fallback)}`));
}

async function sha256File(filename) {
  const hash = createHash('sha256');
  for await (const chunk of fs.createReadStream(filename)) hash.update(chunk);
  return hash.digest('hex');
}

function sourceError(message, observations) {
  const error = new Error(message);
  error.sourceObservations = observations;
  return error;
}

export async function verifyInitialSourceInputs(root = project, env = process.env) {
  const planPath = path.join(root, 'port-plan.json'), romsPath = path.join(root, 'roms.json');
  const selfPath = path.join(root, 'scripts/init-handoff-proof-followup.mjs');
  const observations = [], problems = [];
  let planBytes = null, planSha256 = null, plan = null, selfBytes = null, selfSha256 = null;
  let romsBytes = null, romsSha256 = null, roms = null;
  try {
    planBytes = regular(planPath, PORT_PLAN_MAX_BYTES); planSha256 = sha256(planBytes);
    plan = validatePortPlan(planBytes);
    observations.push({ path: 'port-plan.json', bytes: planBytes.length, sha256: planSha256,
      validatedBeforeFirstHelperImport: true, validation: 'selected-closed-field-contract-only', externallyAuthenticated: false });
  } catch (error) {
    problems.push(`port-plan preflight: ${boundedText(error)}`);
    observations.push({ path: 'port-plan.json', bytes: planBytes?.length ?? null, sha256: planSha256,
      validatedBeforeFirstHelperImport: false, validation: 'selected-closed-field-contract-only',
      externallyAuthenticated: false, error: boundedText(error) });
  }
  try {
    selfBytes = regular(selfPath, 256 * 1024); selfSha256 = sha256(selfBytes);
    const expectedSelfSha256 = env.INIT_HANDOFF_FOLLOWUP_SCRIPT_SHA256;
    const authenticated = /^[a-f0-9]{64}$/.test(expectedSelfSha256 ?? '') && expectedSelfSha256 === selfSha256;
    observations.push({ path: 'scripts/init-handoff-proof-followup.mjs', bytes: selfBytes.length, sha256: selfSha256,
      expectedSha256: expectedSelfSha256 ?? null, authenticatedBeforeFirstHelperImport: authenticated,
      pinSource: 'workflow-source-pin' });
    if (!authenticated) problems.push('follow-up script differs from the workflow-pinned source identity');
  } catch (error) {
    problems.push(`follow-up script preflight: ${boundedText(error)}`);
    observations.push({ path: 'scripts/init-handoff-proof-followup.mjs', bytes: null, sha256: null,
      expectedSha256: env.INIT_HANDOFF_FOLLOWUP_SCRIPT_SHA256 ?? null,
      authenticatedBeforeFirstHelperImport: false, error: boundedText(error) });
  }
  const closure = authenticateSourceClosure(root);
  observations.push(...closure.records.map(item => ({ ...item,
    authenticatedBeforeFirstHelperImport: item.authenticated, importedFromAuthenticatedCopy: false })));
  if (!closure.authenticated) problems.push('complete imported helper closure failed its expected hashes');
  try {
    romsBytes = regular(romsPath, PINS.roms.bytes); romsSha256 = sha256(romsBytes); roms = JSON.parse(romsBytes);
    const authenticated = romsBytes.length === PINS.roms.bytes && romsSha256 === PINS.roms.sha256;
    observations.push({ path: 'roms.json', bytes: romsBytes.length, sha256: romsSha256,
      expectedSha256: PINS.roms.sha256, authenticatedBeforeFirstHelperImport: authenticated });
    if (!authenticated) problems.push('pinned roms.json identity differs');
  } catch (error) {
    problems.push(`roms.json preflight: ${boundedText(error)}`);
    observations.push({ path: 'roms.json', bytes: romsBytes?.length ?? null, sha256: romsSha256,
      expectedSha256: PINS.roms.sha256, authenticatedBeforeFirstHelperImport: false, error: boundedText(error) });
  }
  if (problems.length) throw sourceError(problems.join('; '), observations);
  return { plan, planBytes, planSha256, selfBytes, selfSha256, romsBytes, romsSha256, roms, closure, observations };
}

export function verifyFinalPlanSource(root = project, initialSha256 = null) {
  const record = { path: 'port-plan.json', bytes: null, sha256: null,
    validation: 'selected-closed-field-contract-only', selectedFieldsValidated: false,
    externallyAuthenticated: false, unchangedSincePreflight: false };
  try {
    const bytes = regular(path.join(root, 'port-plan.json'), PORT_PLAN_MAX_BYTES);
    record.bytes = bytes.length;
    record.sha256 = sha256(bytes);
    record.unchangedSincePreflight = initialSha256 !== null && record.sha256 === initialSha256;
    validatePortPlan(bytes);
    record.selectedFieldsValidated = true;
  } catch (error) { record.error = boundedText(error); }
  return record;
}

function sourceReport(initial) {
  return initial.observations;
}

function cleanupOwnedWork(work, identity) {
  if (!work) return;
  const info = fs.lstatSync(work);
  if (!info.isDirectory() || info.isSymbolicLink() || !sameIdentity(info, identity)
    || path.dirname(work) !== hostedTemp || fs.realpathSync(work) !== work) throw new Error('Runner temporary workspace identity changed; preserved');
  const makeWritable = directory => {
    for (const child of fs.readdirSync(directory, { withFileTypes: true })) {
      const filename = path.join(directory, child.name);
      if (child.isDirectory() && !child.isSymbolicLink()) { fs.chmodSync(filename, 0o700); makeWritable(filename); }
      else if (child.isFile()) fs.chmodSync(filename, 0o600);
    }
  };
  fs.chmodSync(work, 0o700);
  makeWritable(work);
  fs.rmSync(work, { recursive: true });
  if (entry(fs, work)) throw new Error('Owned runner temporary workspace remains after cleanup');
}

export async function runHosted() {
  const roots = assertHosted();
  const historicalPath = path.join(project, 'init-handoff-proof-followup-input/init-handoff-proof.json');
  const prior = authenticatePreviousReport(regular(historicalPath, PINS.previousReport.bytes));
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA,
    previousReport: { run: PINS.previousReport.run, bytes: PINS.previousReport.bytes, sha256: PINS.previousReport.sha256,
      priorCommit: prior.commit },
    status: 'blocked-before-collection', ...closed(), errors: [], sourceChecks: [], importedSourceClosure: [],
    executionCopies: [], inits: {}, originalZipCachesUnchanged: false, temporaryCleanupPassed: false,
    extractionLimits: { deadlineMs: EXTRACTION_DEADLINE_MS, terminateGraceMs: EXTRACTION_TERMINATE_GRACE_MS,
      reapGraceMs: EXTRACTION_REAP_GRACE_MS, compressedOverheadBytes: EXTRACTION_COMPRESSED_OVERHEAD_BYTES,
      transferImageMaxBytes: 12 * 1024 * 1024 * 1024, transferListMaxBytes: 16 * 1024 * 1024 },
    boundedRelations: { readerWindowCollected: false, setupWindowCollected: false,
      alternateDestructorSlotObserved: false, donorStartupAndDispatchWindowsCollected: false,
      cleanupWordCollected: false, cmdlineCallbackSlotObserved: false,
      cmdlineCallbackWindowCollected: false, cmdlineCallbackAcceptedFdeMatched: false,
      donorMountOwnerWindowCollected: false, firstStageMountCallerWindowCollected: false,
      donorPointedStringsCollected: false,
      helperTailCollected: false, argvEnvpNoClobberProven: false, donorEntryDispatchProven: false,
      cmdlineToEnforcementArgumentProven: false, kernelAndPolicyAcceptanceProven: false,
      unknowns: ['No register or memory no-clobber summary is inferred from code-window collection.',
        'PLT/GOT bytes identify dynamic bindings only; imported function semantics remain unknown.',
        'No runtime, syscall, init, kernel, policy load, or device operation is performed.'] } };
  const sources = [];
  let work = null, workIdentity = null, failure = null, initial = null, parser = null;
  try {
    initial = await verifyInitialSourceInputs();
    report.sourceChecks = sourceReport(initial);
    report.importedSourceClosure = initial.closure.records.map(({ path: relative, bytes, sha256: digest, expectedSha256, authenticated }) =>
      ({ path: relative, bytes, sha256: digest, expectedSha256,
        authenticatedBeforeFirstHelperImport: authenticated, importedFromAuthenticatedCopy: false }));
    const workPath = fs.mkdtempSync(path.join(roots.temp, 'init-handoff-proof-followup-'));
    work = workPath;
    const workInfo = fs.lstatSync(work);
    workIdentity = { dev: workInfo.dev, ino: workInfo.ino };
    const runtime = await importAuthenticatedSourceClosure(initial.closure, path.join(work, 'authenticated-source'));
    report.importedSourceClosure = runtime.importedSourceClosure;
    const importedPaths = new Set(runtime.importedSourceClosure.map(item => item.path));
    for (const item of report.sourceChecks) {
      if (importedPaths.has(item.path)) item.importedFromAuthenticatedCopy = true;
    }
    const { helper, cache, layout, streamOta, copied } = runtime;
    report.executionCopies = copied.copies;
    parser = helper;
    for (const role of ['base', 'donor']) {
      const pin = role === 'base' ? PINS.base : PINS.donorRom;
      const selected = initial.roms.filter(item => item.role === role);
      if (selected.length !== 1 || ['md5', 'device', 'android', 'version'].some(key => selected[0][key] !== pin[key])) {
        throw new Error(`Fixed ${role} ROM selection differs`);
      }
      const archive = path.join(project, '.rom-cache/roms', `${pin.md5}.zip`);
      const archiveInfo = fs.lstatSync(archive);
      if (!archiveInfo.isFile() || archiveInfo.isSymbolicLink()) throw new Error('ROM cache input is not a regular archive');
      const checked = await cache.checkChecksum(archive, pin.md5);
      if (checked.sha256 !== pin.sha256) throw new Error(`Pinned ${role} ROM SHA-256 differs`);
      sources.push({ role, archive, expected: pin.sha256 });
    }
    const child = (command, args, maxBuffer = 2 * 1024 * 1024) => execFileSync(command, args,
      { encoding: 'utf8', timeout: 120000, maxBuffer });
    const base = sources.find(item => item.role === 'base'), donor = sources.find(item => item.role === 'donor');
    const boot = execFileSync('unzip', ['-p', base.archive, 'boot.img'],
      { maxBuffer: 192 * 1024 * 1024, timeout: 120000 });
    const header = layout.bootHeader(boot);
    if (header.headerVersion !== 2) throw new Error('Expected pinned vayu boot image version 2');
    const cpio = gunzipSync(boot.subarray(header.ramdiskOffset, header.ramdiskOffset + header.ramdiskSize),
      { maxOutputLength: 128 * 1024 * 1024 });
    const firstInit = layout.cpioEntries(cpio).filter(item => item.name === 'init');
    if (firstInit.length !== 1 || (firstInit[0].mode & 0xf000) !== 0x8000) throw new Error('Expected one regular vayu ramdisk init');
    const transfer = child('unzip', ['-p', donor.archive, 'system.transfer.list'], 16 * 1024 * 1024);
    const system = path.join(work, 'donor-system.img');
    report.extraction = await extractDonorSystem(donor.archive, system, transfer,
      { planFullOta: streamOta.planFullOta, reconstructStream: streamOta.reconstructStream });
    const donorInitPath = path.join(work, 'donor-init');
    const stat = child('debugfs', ['-R', 'stat /system/bin/init', system]);
    if (!/Inode:\s+\d+\s+Type:\s+regular\b/.test(stat)) throw new Error('Pinned donor init is not a regular file');
    child('debugfs', ['-R', `dump /system/bin/init ${donorInitPath}`, system]);
    const binaries = { firstStage: firstInit[0].bytes, donor: regular(donorInitPath, PINS.donor.bytes) };
    for (const name of ['firstStage', 'donor']) {
      const bytes = binaries[name], pin = PINS[name];
      if (bytes.length !== pin.bytes || sha256(bytes) !== pin.sha256) throw new Error(`Extracted ${name} ELF identity differs`);
      const elf = helper.parseElf64(bytes);
      if (elf.entry !== pin.entry) throw new Error(`Extracted ${name} ELF entry differs`);
      const elfPath = path.join(work, `${name}-read-only-data.elf`);
      fs.writeFileSync(elfPath, bytes, { mode: 0o600, flag: 'wx' });
      const frameReview = helper.reviewFrameRanges(child('readelf', ['--wide', '--debug-dump=frames', elfPath], 24 * 1024 * 1024), elf);
      const frames = frameReview.ranges;
      elf.decodeWord = helper.decodeAarch64;
      const windows = name === 'donor' ? collectDonorWindows(elf, frames) : collectFirstStageWindows(elf, frames);
      const pointers = name === 'donor' ? Array.from({ length: 10 }, (_, index) => observePointer(elf, 0xb5210 + index * 8)) : [];
      const { stringBytes, pointedStrings } = collectHandoffStrings(elf, name);
      const plt = captureReferencedPlt(elf, helper.decodeAarch64, helper.mapPlt, windows);
      const apexReferences = collectApexReferences(elf, frames);
      apexReferences.referencedPltAndGot = captureReferencedPlt(elf, helper.decodeAarch64, helper.mapPlt,
        [...apexReferences.windows, ...apexReferences.nonAdjacentWindows]);
      const mountCallSites = collectMountCallSites(elf, frames, helper.mapPlt);
      mountCallSites.referencedPltAndGot = captureReferencedPlt(elf, helper.decodeAarch64, helper.mapPlt,
        mountCallSites.callWindows);
      report.inits[name] = { bytes: bytes.length, sha256: sha256(bytes), entry: hex(elf.entry),
         acceptedFdeCount: frames.length, rejectedFdeRanges: frameReview.rejected,
         windows, pointers, stringBytes, pointedStrings, referencedPltAndGot: plt, apexReferences, mountCallSites,
        completeRequestedWindows: windows.every(window => window.completeRequestedWindow),
        functionIdentityProven: false, importedImplementationSemanticsProven: false };
    }
    const donorEvidence = report.inits.donor;
    const window = reason => donorEvidence.windows.find(item => item.reason === reason);
    report.boundedRelations = { readerWindowCollected: window('first-stage-reader')?.completeRequestedWindow === true,
      setupWindowCollected: window('donor-setup')?.completeRequestedWindow === true,
      alternateDestructorSlotObserved: donorEvidence.pointers.find(pointer => pointer.address === '0xb5248')?.relativeTarget === '0x24214',
      alternateDestructorCodeCollected: window('alternate-destructor-thunk')?.rows[0]?.target === 0xb10d0,
      alternateDestructorPltGotObserved: donorEvidence.referencedPltAndGot.entries.some(entry => entry.address === '0xb10d0'),
      donorStartupAndDispatchWindowsCollected: ['donor-startup-entry', 'donor-dispatch-fde']
        .every(reason => window(reason)?.completeRequestedWindow === true),
      cleanupWordCollected: window('cleanup-word')?.completeRequestedWindow === true,
      cmdlineCallbackSlotObserved: donorEvidence.pointers.find(pointer => pointer.address === '0xb5250')?.relativeTarget === '0x752c4',
      cmdlineCallbackWindowCollected: window('cmdline-callback-full-fde')?.completeRequestedWindow === true,
      cmdlineCallbackAcceptedFdeMatched: window('cmdline-callback-full-fde')?.completeAcceptedFunction === true,
      donorMountOwnerWindowCollected: window('donor-mount-owner-full-fde')?.completeRequestedWindow === true,
      firstStageMountCallerWindowCollected: report.inits.firstStage.windows
        .find(item => item.reason === 'first-stage-mount-caller-full-fde')?.completeRequestedWindow === true,
      donorPointedStringsCollected: donorEvidence.pointedStrings.length === DONOR_POINTED_STRING_REQUESTS.length
        && donorEvidence.pointedStrings.every(item => item.nulTerminated),
      helperTailCollected: window('donor-policy-helper-full-fde')?.completeRequestedWindow === true,
      argvEnvpNoClobberProven: false, firstStageHandoffProven: false, donorEntryDispatchProven: false,
      cmdlineToEnforcementArgumentProven: false, kernelAndPolicyAcceptanceProven: false,
      unknowns: ['The reader and setup instruction windows are complete byte collections; their imported callees, parser behavior, and memory lifetime are not proved.',
         'The donor actual entry and dispatch FDE are adjacent evidence windows; dynamic startup behavior and full entry reachability remain unresolved.',
         'The alternate destructor slot preserves its raw bytes and RELR observation; destructor lifetime and effects remain unresolved.',
         'The callback and cleanup windows retain raw bytes only; capture aliasing, invocation, status preservation and destructor effects remain unproved.',
          'The policy helper FDE is retained through its accepted end, but its complete control-flow, call semantics, and policy identity are not established.',
          'The fixed mount-owner windows and pointed/dispatch bytes are partial raw coverage only; unsupported words, branch premises, actual handoff, mount dataflow, pre-RC ordering and patch selection remain unresolved.',
         'No kernel implementation, policy load, setenforce result, boot, or device behavior is evaluated.'] };
    if (donorEvidence.windows.length !== DONOR_WINDOW_REQUESTS.length
      || DONOR_WINDOW_REQUESTS.some(({ reason, start, end }) => window(reason)?.rows.length !== (end - start) / 4)
      || report.inits.firstStage.windows.length !== FIRST_STAGE_WINDOW_REQUESTS.length
      || FIRST_STAGE_WINDOW_REQUESTS.some(({ reason, start, end }) => report.inits.firstStage.windows
        .find(item => item.reason === reason)?.rows.length !== (end - start) / 4)) {
      throw new Error('One or more exact bounded window lengths differ');
    }
    if (donorEvidence.pointers.length !== 10 || donorEvidence.pointers.find(item => item.address === '0xb5248')?.relativeTarget !== '0x24214'
      || donorEvidence.pointers.find(item => item.address === '0xb5250')?.relativeTarget !== '0x752c4'
      || window('alternate-destructor-thunk')?.rows[0]?.target !== 0xb10d0
      || !donorEvidence.referencedPltAndGot.entries.some(entry => entry.address === '0xb10d0')) {
      throw new Error('Donor pointer-slot inventory, callback or alternate destructor relocation is incomplete');
    }
    if (Object.values(report.inits).some(item => !item.completeRequestedWindows)) throw new Error('At least one exact requested code window is incomplete');
    report.rawElfBytesRecheckedOnRunner = true;
    report.status = 'static-evidence-collected-global-proof-obligations-still-blocked';
  } catch (error) {
    failure = error;
    report.errors.push(boundedText(error));
    if (error.sourceObservations) report.sourceChecks = error.sourceObservations;
    if (error.extractionTermination) report.extractionFailure = { primaryError: boundedText(error), ...error.extractionTermination };
    report.status = 'blocked-static-evidence-collection';
  } finally {
    if (sources.length) {
      const checks = await Promise.allSettled(sources.map(async item => ({ role: item.role,
        sha256: await sha256File(item.archive), expected: item.expected })));
      report.finalSourceChecks = checks.map((result, index) => result.status === 'fulfilled' ? result.value
        : { role: sources[index].role, error: boundedText(result.reason) });
      report.originalZipCachesUnchanged = checks.length === 2 && checks.every(result => result.status === 'fulfilled'
        && result.value.sha256 === result.value.expected);
      if (!report.originalZipCachesUnchanged) {
        failure ??= new Error('Final source archive verification failed');
        report.errors.unshift(boundedText(failure)); report.status = 'blocked-static-evidence-collection';
      }
    }
    const closureBaseline = SOURCE_CLOSURE_PINS.map(pin => ({ path: pin.path,
      sha256: report.sourceChecks.find(item => item.path === pin.path)?.sha256 ?? pin.sha256 }));
    const finalClosure = verifySourceClosure(project, closureBaseline);
    report.finalImportedSourceClosure = finalClosure.records;
    const initialRomsSha = initial?.romsSha256 ?? report.sourceChecks.find(item => item.path === 'roms.json')?.sha256 ?? null;
    const romsCurrent = inspectPinnedFile(project, { path: 'roms.json', bytes: PINS.roms.bytes, sha256: PINS.roms.sha256 }, false).record;
    report.finalRomsSource = { ...romsCurrent, unchangedSincePreflight: initialRomsSha !== null && romsCurrent.sha256 === initialRomsSha };
    const initialPlanSha = initial?.planSha256 ?? report.sourceChecks.find(item => item.path === 'port-plan.json')?.sha256 ?? null;
    const planCurrent = verifyFinalPlanSource(project, initialPlanSha);
    const initialSelfSha = initial?.selfSha256 ?? report.sourceChecks.find(item => item.path === 'scripts/init-handoff-proof-followup.mjs')?.sha256 ?? null;
    const planUnchanged = planCurrent.unchangedSincePreflight;
    const selfUnchanged = initialSelfSha !== null && (() => {
      try { return sha256(regular(path.join(project, 'scripts/init-handoff-proof-followup.mjs'), 256 * 1024)) === initialSelfSha; }
      catch { return false; }
    })();
    const planRecord = report.sourceChecks.find(item => item.path === 'port-plan.json');
    if (planRecord) planRecord.unchangedAtFinalCheck = planUnchanged;
    const selfRecord = report.sourceChecks.find(item => item.path === 'scripts/init-handoff-proof-followup.mjs');
    if (selfRecord) selfRecord.unchangedAtFinalCheck = selfUnchanged;
    report.finalPlanSource = planCurrent;
    const changed = !finalClosure.authenticated || finalClosure.records.some(item => item.unchangedSincePreflight !== true)
      || report.finalRomsSource.unchangedSincePreflight !== true || !planUnchanged
      || !planCurrent.selectedFieldsValidated || !selfUnchanged;
    if (work && initial) {
      const copiedClosure = verifySourceClosure(path.join(work, 'authenticated-source'), initial.closure.records);
      report.finalExecutionCopies = copiedClosure.records;
      if (!copiedClosure.authenticated || copiedClosure.records.some(item => item.unchangedSincePreflight !== true)) {
        failure ??= new Error('Private authenticated helper copy changed during collection');
        report.errors.unshift(boundedText(failure)); report.status = 'blocked-static-evidence-collection';
      }
    }
    if (changed) {
      failure ??= new Error('Source identity authentication, plan field validation, or before/after input checks failed');
      report.errors.unshift(boundedText(failure)); report.status = 'blocked-static-evidence-collection';
    }
    try { cleanupOwnedWork(work, workIdentity); report.temporaryCleanupPassed = true; }
    catch (error) { failure ??= error; report.errors.unshift(boundedText(`Temporary cleanup: ${error.message}`)); report.status = 'blocked-static-evidence-collection'; }
    report.errors = [...new Set(report.errors.map(error => boundedText(error)))].slice(0, 8);
    try {
      const written = writeHostedResult(report, roots);
      if (written.outputFailure) failure ??= new Error(`Output transaction recovered with blocked report: ${written.outputFailure}`);
    } catch (error) { failure ??= error; }
  }
  if (failure) throw failure;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  Promise.resolve().then(async () => {
    const roots = assertHosted();
    if (process.argv.length !== 3 || !['authenticate', 'verify-source', 'collect'].includes(process.argv[2])) {
      throw new Error('Usage: node scripts/init-handoff-proof-followup.mjs authenticate|verify-source|collect');
    }
    if (process.argv[2] === 'authenticate') {
      authenticatePreviousReport(regular(path.join(project, 'init-handoff-proof-followup-input/init-handoff-proof.json'), PINS.previousReport.bytes));
      console.log('Pinned previous init static report authenticated');
      return;
    }
    if (process.argv[2] === 'verify-source') {
      const initial = await verifyInitialSourceInputs();
      console.log(JSON.stringify({ scriptSha256: initial.selfSha256, importedClosure: initial.closure.records,
        roms: { bytes: initial.romsBytes.length, sha256: initial.romsSha256 },
        plan: initial.observations.find(item => item.path === 'port-plan.json') }));
      return;
    }
    return runHosted(roots);
  }).catch(error => { console.error(boundedText(error)); process.exitCode = 1; });
}
